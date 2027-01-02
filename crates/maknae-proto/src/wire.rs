//! Versioned CBOR request/response contract (spec §3).
use crate::error::ProtoCodecError;
use crate::frame::FrameClass;
use crate::whole::released;
use crate::SealedKey;
use crate::Whole;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

// PROTOCOL_VERSION STAYS 1 (#77): adding `Verb::Read`/
// `ProtoErrCode::TooLarge` are ADDITIVE CBOR enum variants — no version bump.
// #162 adds `Payload::{ConfigView, Status, SubjectList}` the same way, appended
// at the tail. A client built before them has no subcommand that can elicit
// one. (Corrected 2026-09-02, #181: this comment claimed a newer client
// against an older daemon "gets `NotImplemented` from the `NoBehaviour` arm"
// — false twice over. The older daemon cannot DECODE the unknown `Verb`
// variant at all; that path is the decode-failure class. And `NoBehaviour` is
// reached only after a Permit, which no shipped operand can produce for an
// unbuilt term — see `handler.rs`'s `Dispatch::NoBehaviour` doc.)
// A pre-#77 CLI never sends `Read`, so it keeps interoperating with a #77
// daemon for `ping`/`whoami` (same wire version); only the new read verb
// needs the new CLI. A version bump would be an irreversible hard mutual
// break (strict-equality check both directions) and was NOT authorized.
pub const PROTOCOL_VERSION: u16 = 1;

/// Upper bound on the loop's conversation identifier (#241). 32, not 64: it is
/// written into every egress audit record, and the macOS unified-log line cap was measured with
/// this bound (`record_widths` tests in maknae-kernel `run.rs`).
pub const MAX_CONVERSATION_ID_BYTES: usize = 32;

/// `[A-Za-z0-9._-]{1,32}`: it reaches audit records and terminals, so no
/// whitespace, no control bytes, no path separators. Enforced by the kernel
/// before the PDP sees the request; the decoder stays shape-only. A
/// kernel-assigned [`crate::ConversationId`] always satisfies it.
pub fn conversation_id_is_acceptable(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CONVERSATION_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    pub offset_line: u64,
    pub limit_lines: u32,
    pub column: u64,
}

pub const WHOLE_FILE: PageRequest = PageRequest {
    offset_line: 1,
    limit_lines: u32::MAX,
    column: 0,
};

pub fn page_request_is_acceptable(p: &PageRequest) -> bool {
    p.offset_line >= 1 && p.limit_lines >= 1
}

pub const MAX_CONTEXT_TOKENS: u64 = 16_777_216;
pub const DEFAULT_BYTES_PER_TOKEN: u64 = 4;
pub const PREAMBLE_ALLOWANCE_TOKENS: u64 = 3_712;

pub fn output_tokens_is_acceptable(n: u64) -> bool {
    (1..=MAX_CONTEXT_TOKENS).contains(&n)
}

/// Prompt text: secret-adjacent like file content (`Bytes`), so it zeroizes
/// on drop and `Debug` redacts; unlike `Bytes` it is a CBOR TEXT string,
/// because ACP's `text` is a string and a peer must not have to re-encode.
/// Decode intermediates are not wiped — ciborium's growth copies and
/// error-path buffer, and the scratch `from_reader` supplies (ADR-0026).
///
/// ```
/// use maknae_proto::SecretText;
/// let t = SecretText::new("p");
/// assert_eq!(t.expose(), "p");
/// ```
///
/// ```compile_fail,E0423
/// use maknae_proto::SecretText;
/// let _ = SecretText(zeroize::Zeroizing::new(String::new()));
/// ```
///
/// ```compile_fail,E0616
/// use maknae_proto::SecretText;
/// let t = SecretText::new("p");
/// let _ = &t.0;
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(zeroize::Zeroizing<String>);

impl SecretText {
    pub fn new(text: impl Into<String>) -> Self {
        Self(zeroize::Zeroizing::new(text.into()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> zeroize::Zeroizing<String> {
        self.0
    }
}

impl From<zeroize::Zeroizing<String>> for SecretText {
    fn from(text: zeroize::Zeroizing<String>) -> Self {
        Self(text)
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}
impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|s| SecretText(zeroize::Zeroizing::new(s)))
    }
}

/// ACP content blocks at pin `9f40e018` (`docs/protocol/v1/content.mdx`): the
/// five types, variant names tracking ACP's `type` values. The CBOR tagging is
/// serde's default (externally tagged), NOT ACP's `{"type": …}` JSON shape;
/// the egress process (#240) owns the ACP translation. Only `Text` is admitted
/// in Cooky, in BOTH directions: a prompt carrying another kind is refused
/// before the PDP, and a reply carrying one is refused for delivery after the
/// send is recorded (#153: images defeat structural marking; nothing stamps
/// markings yet, #229). Fields are the ones Maknae would ever read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentBlock {
    Text {
        text: SecretText,
    },
    Image {
        data: String,
        mime_type: String,
    },
    Audio {
        data: String,
        mime_type: String,
    },
    Resource {
        uri: String,
        text: Option<SecretText>,
    },
    ResourceLink {
        uri: String,
        name: String,
    },
}

impl ContentBlock {
    /// ACP's `type` value for this variant, as a Rust-side label (used in refusal reasons).
    pub fn kind(&self) -> &'static str {
        match self {
            ContentBlock::Text { .. } => "text",
            ContentBlock::Image { .. } => "image",
            ContentBlock::Audio { .. } => "audio",
            ContentBlock::Resource { .. } => "resource",
            ContentBlock::ResourceLink { .. } => "resource_link",
        }
    }
}

/// Upper bound on a proposed tool call's argument payload (#240a). It rides
/// the reply frame and is counted by `reply_capacity`, so it is part of the
/// no-reallocation bound, not a style preference. Sized so one call at every
/// field's bound, alone in a reply, fits the smallest
/// `transport.prompt_max_bytes` (#423), with a deliberate margin below the
/// exact fit; the kernel pins that, and `write_file`'s description states
/// this number.
pub const MAX_TOOL_CALL_ARGS_BYTES: usize = 61_440;
/// Upper bound on the tool name. It reaches audit records and terminals.
pub const MAX_TOOL_CALL_NAME_BYTES: usize = 64;
/// Upper bound on a reply's or an assistant turn's reasoning.
pub const MAX_REASONING_BYTES: usize = MAX_TOOL_CALL_ARGS_BYTES;

pub fn reasoning_is_acceptable(r: &Option<SecretText>) -> bool {
    r.as_ref().is_none_or(|t| t.0.len() <= MAX_REASONING_BYTES)
}
/// Upper bound on the provider's opaque correlation id for the call.
pub const MAX_TOOL_CALL_ID_BYTES: usize = 64;

/// A tool call the model PROPOSED. It is content, never an instruction: the
/// model informs, the PDP authorizes (`design/model-conduit-policy.md`). There
/// is deliberately no method here that executes anything — under case 4 a reply
/// may say "now call provider:X", and the deputy must be structurally incapable
/// of acting on it. `Proposed` is in the name so a later reader cannot mistake
/// this for a command.
///
/// `arguments` is [`SecretText`], NOT `String`, and that is the load-bearing
/// choice: `PromptReply` derives `Debug`, and `bins/maknae/src/cli.rs` renders
/// a mismatched payload as `{p:?}` into an operator-visible error string. Tool
/// arguments routinely echo prompt content, so a plain `String` would print
/// them to the terminal and the operator's shell history — and would not
/// zeroize on drop either.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposedToolCall {
    pub name: String,
    pub call_id: String,
    pub arguments: SecretText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<CallRefusal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<crate::forms::FormRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallRefusal {
    ArgumentsOverBound { bytes: u64 },
    NotOffered,
}

/// Shape-only admission for a proposed tool call. Every field is bounded: the
/// payload rides the reply frame and is counted by `reply_capacity`.
pub fn proposed_tool_call_is_acceptable(c: &ProposedToolCall) -> bool {
    !c.name.is_empty()
        && c.name.len() <= MAX_TOOL_CALL_NAME_BYTES
        && !c.call_id.is_empty()
        && c.call_id.len() <= MAX_TOOL_CALL_ID_BYTES
        && c.form
            .as_ref()
            .is_none_or(crate::forms::form_ref_is_acceptable)
        && match c.refused {
            None => c.arguments.0.len() <= MAX_TOOL_CALL_ARGS_BYTES,
            Some(CallRefusal::ArgumentsOverBound { bytes }) => {
                c.arguments.0.is_empty() && bytes > MAX_TOOL_CALL_ARGS_BYTES as u64
            }
            Some(CallRefusal::NotOffered) => c.arguments.0.is_empty() && c.form.is_none(),
        }
}

/// One turn of the transcript the loop re-sends every call (ADR-0023 d7: the
/// loop is stateless; the kernel holds no conversation). Roles are the
/// PROVIDER's vocabulary — `user`, `assistant`, `tool` — and there is
/// deliberately **no `System` variant**: the trusted preamble is composed inside
/// `maknae-egress` (#264), so a client cannot even express a system turn. That
/// makes "the client cannot emit a system message" a fact of the type rather
/// than of a mapping.
///
/// Why roles are on the wire at all (#241): a tool RESULT sent as `user`
/// content tells the model the human said it — a file's contents at the
/// user's authority, which contradicts the compiled prompt's own rule that tool
/// output is data. The `Tool` role is what keeps a poisoned file from speaking
/// as the user, and what lets the model see which call a result answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Turn {
    User {
        content: Vec<ContentBlock>,
    },
    /// The model's own prior output, echoed back so the provider can see which
    /// tool calls the tool turns below answer. `content` may be empty when the
    /// reply was tool calls only.
    Assistant {
        content: Vec<ContentBlock>,
        tool_calls: Vec<ProposedToolCall>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reasoning: Option<SecretText>,
    },
    /// A tool result answering `call_id` from the preceding assistant turn. `launch` is the
    /// front end's own account of a configured launch: the kernel checks and records it, and
    /// never sends it on.
    Tool {
        call_id: String,
        content: Vec<ContentBlock>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        launch: Option<LaunchResultMeta>,
    },
}

/// What the front end released of one configured launch (#767).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchResultMeta {
    pub invocation: crate::InvocationId,
    pub exit: MetaExit,
    pub captured: u32,
    pub released: u32,
    pub cut: bool,
    pub withheld: Withheld,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetaExit {
    Code(i32),
}

/// Why nothing of a launch's output reached the model; `Credential` names what matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Withheld {
    None,
    Credential(Vec<String>),
    FileCredential,
    StatusOnly,
}

pub const MAX_WITHHELD_LABELS: usize = 16;
pub const MAX_WITHHELD_LABEL_BYTES: usize = 32;

pub fn launch_meta_is_acceptable(m: &LaunchResultMeta) -> bool {
    match &m.withheld {
        Withheld::Credential(labels) => {
            labels.len() <= MAX_WITHHELD_LABELS
                && labels.iter().all(|l| l.len() <= MAX_WITHHELD_LABEL_BYTES)
        }
        Withheld::None | Withheld::FileCredential | Withheld::StatusOnly => true,
    }
}

/// Shape-only admission for one turn — every field bounded before anything
/// reads it. Client-supplied tool calls are bounded HERE, because on the
/// prompt leg the untrusted loop is their author; `admitted_reply` bounds the
/// provider's. Content ADMISSION (text only, content-bearing) is the kernel's
/// `admitted_turns`.
pub fn turn_is_acceptable(t: &Turn) -> bool {
    match t {
        Turn::User { content } => !content.is_empty(),
        Turn::Assistant {
            content,
            tool_calls,
            reasoning,
        } => {
            (!content.is_empty() || !tool_calls.is_empty())
                && tool_calls.iter().all(proposed_tool_call_is_acceptable)
                && reasoning_is_acceptable(reasoning)
        }
        Turn::Tool {
            call_id,
            content,
            launch,
        } => {
            !call_id.is_empty()
                && call_id.len() <= MAX_TOOL_CALL_ID_BYTES
                && !content.is_empty()
                && launch.as_ref().is_none_or(launch_meta_is_acceptable)
        }
    }
}

/// The response leg of `session.prompt`. In Cooky the release to the requesting
/// loop is the prompt verdict itself (ADR-0023); the shape exists so #240 has
/// something to fill. `Unavailable` never returns one.
///
/// `tool_calls` is a SIBLING of `blocks`, not a `ContentBlock` variant (#240a
/// D5): a tool call is not *what the model said*, it is *what the model wants
/// done*, which is exactly the inform/authorize line. Folding it into
/// `ContentBlock` would force widening `admitted_reply`'s `NonText` refusal —
/// loosening a security check to carry a new capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptReply {
    pub blocks: Vec<ContentBlock>,
    pub tool_calls: Vec<ProposedToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<SecretText>,
    #[serde(default, skip_serializing_if = "menu_bytes_absent")]
    pub menu_bytes: u32,
}

fn menu_bytes_absent(n: &u32) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
}

/// Why a provider's answer could not be used (#524). Describes the provider's reply, never a kernel decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplyDefect {
    Malformed,
    NoChoices,
    Empty,
    ReasoningOnly,
    TokenLimit,
    UnknownTool,
    OverBound,
    ProviderAuth,
    ProviderRateLimit,
    ProviderRejected,
    ProviderError,
}

pub const REPLY_UNUSABLE_MESSAGE: &str = "the provider's reply was unusable";

pub const EGRESS_UNAVAILABLE_MESSAGE: &str =
    "the model service is at capacity or restarting; nothing was sent";

pub const HOST_SENSITIVE_LIST: &str = "/etc/maknae/sensitive.yaml";
pub const PERSONAL_SENSITIVE_LIST: &str = "~/.maknae/sensitive.yaml";

/// A `Protected` refusal's message: the list and the entry, for the user's client only.
pub fn protected_message(list: &str, entry: &str) -> String {
    format!("{list}: {entry}")
}

/// The list and entry of a `Protected` message, `None` for any other shape.
pub fn protected_parts(message: &str) -> Option<(&str, &str)> {
    let (list, entry) = message.split_once(": ")?;
    [HOST_SENSITIVE_LIST, PERSONAL_SENSITIVE_LIST]
        .contains(&list)
        .then_some((list, entry))
}

impl ReplyDefect {
    pub const ALL: [ReplyDefect; 11] = [
        ReplyDefect::Malformed,
        ReplyDefect::NoChoices,
        ReplyDefect::Empty,
        ReplyDefect::ReasoningOnly,
        ReplyDefect::TokenLimit,
        ReplyDefect::UnknownTool,
        ReplyDefect::OverBound,
        ReplyDefect::ProviderAuth,
        ReplyDefect::ProviderRateLimit,
        ReplyDefect::ProviderRejected,
        ReplyDefect::ProviderError,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ReplyDefect::Malformed => "malformed",
            ReplyDefect::NoChoices => "no-choices",
            ReplyDefect::Empty => "empty",
            ReplyDefect::ReasoningOnly => "reasoning-only",
            ReplyDefect::TokenLimit => "token-limit",
            ReplyDefect::UnknownTool => "unknown-tool",
            ReplyDefect::OverBound => "over-bound",
            ReplyDefect::ProviderAuth => "provider-auth",
            ReplyDefect::ProviderRateLimit => "provider-rate-limit",
            ReplyDefect::ProviderRejected => "provider-rejected",
            ReplyDefect::ProviderError => "provider-error",
        }
    }

    pub fn from_status(code: u16) -> ReplyDefect {
        match code {
            401 | 403 => ReplyDefect::ProviderAuth,
            429 => ReplyDefect::ProviderRateLimit,
            400..=499 => ReplyDefect::ProviderRejected,
            _ => ReplyDefect::ProviderError,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderChoice {
    pub provider: String,
    pub model: String,
    pub key_subpath: String,
    pub key_field: String,
    pub sealed_key: SealedKey,
}

impl std::fmt::Debug for ProviderChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderChoice")
            .field("provider", &format_args!("<{} bytes>", self.provider.len()))
            .field("model", &format_args!("<{} bytes>", self.model.len()))
            .field("key_subpath", &"<omitted>")
            .field("key_field", &"<omitted>")
            .field("sealed_key", &self.sealed_key)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verb {
    /// The daemon is reachable and serving. Discloses its existence and, via the
    /// response envelope, its protocol version — nothing more.
    Ping,
    /// Return the peer's plane URI SAN and uid as the daemon authenticated them.
    /// It does NOT return the resolved role — it discloses identity, not
    /// entitlement.
    Whoami,
    /// The subject's tool catalog: the tools, forges and patterns it may use, as a hint.
    ToolCatalog {},
    /// Runtime posture: version, protocol version, listener, policy load time,
    /// active authz backend, and the identity problems of the last applied load as
    /// counts by kind, with no names or uids. A disclosure of trust-plane state — useful to an
    /// operator, and useful to an attacker fingerprinting the deployment.
    AdminStatus,
    /// The effective composed configuration. Discloses deployment shape,
    /// including what the policy permits.
    AdminConfigShow,
    /// Read the audit trail. Permitting it discloses deny reasons and object
    /// paths that ADR-0019 makes audit-only — the one term whose grant re-exports
    /// the trail over the wire. Recipient scoping is an open constraint.
    AdminAuditTail,
    /// Reload the policy over the wire: re-read `authz.yaml` and `bindings.yaml`,
    /// re-resolve the bindings and install the compiled snapshot, as the daemon's
    /// `SIGHUP` reload does. Permitting it lets the holder make a policy edit or a
    /// newly-added host principal effective without root's signal — lifting the
    /// root-paced boundary #85 §3 relies on. Both files are root-owned, so this
    /// term confers no ability to write them.
    AdminPolicyReload,
    /// Enumerate the subjects `bindings.yaml` names, one entry per subject with its
    /// uid, label and state, unbound and unresolved names included. Discloses who
    /// holds what.
    AdminSubjectList,
    /// The pending baseline change set, as a diff through the `admin.config.show`
    /// disclosure rules, with the hash an accept must name. A disclosure of what root
    /// changed and whether it applies live or by restart.
    AdminBaselineShow,
    /// Accept the pending baseline change set whose hash is `hash`. A change to the
    /// running configuration: written ahead, recorded as an `operator` transition;
    /// a hash that is not the current pending set's is refused.
    AdminBaselineAccept {
        hash: String,
    },
    /// Bind a subject to a role. A policy mutation — write-ahead audit applies.
    /// MUST refuse the `adversary` role: containment has its own sanctioned
    /// spelling below, and admitting it here would grant containment to anyone
    /// holding this term while bypassing the constraints written on it. MUST
    /// refuse a username the host cannot resolve.
    AdminSubjectBind,
    /// Remove a subject's role binding. A policy mutation, and the sharper edge:
    /// unbinding the last admin locks out the WIRE until an out-of-band root edit
    /// of the root-owned policy file, applied by a `SIGHUP` reload or a restart.
    /// A serviceability cliff, not an unrecoverable one; recovery is local and
    /// always available precisely because it needs no request. MUST refuse the
    /// `adversary` role — otherwise it becomes an unconstrained `admin.release`.
    AdminSubjectUnbind,
    /// Place a subject under containment (deny-all) by operator decision.
    /// Containment IS a role binding (`adversary`) in the shipped model, so this
    /// and `admin.release` are the ONLY sanctioned spellings —
    /// `subject.bind`/`.unbind` refuse that role precisely so the constraints
    /// live in one place. `target` names the subject, `reason` is recorded in the trail.
    AdminContain {
        target: ContainTarget,
        reason: ContainReason,
    },
    /// Lift containment. The recovery path for induced containment; must not
    /// depend on the credential that was contained. `target` names the subject.
    AdminRelease {
        target: ContainTarget,
    },
    /// List the tasks containment holds, decided as `admin.release`.
    AdminHeldList {
        filter: Option<crate::HeldFilter>,
        after: Option<crate::TaskCursor>,
    },
    /// Release the held tasks `target` names, decided as `admin.release`.
    AdminHeldRelease {
        target: crate::HeldTarget,
        after: Option<crate::TaskCursor>,
    },
    /// A page of the open reports of one kind, ids above `after` (#775).
    AdminNoticeList {
        kind: crate::NoticeKind,
        after: Option<u64>,
    },
    /// Clear the open stop notice or containment incident `id` (#775).
    AdminNoticeAcknowledge {
        id: u64,
    },
    /// Revoke the leaf whose serial is `serial`, 1 to [`CERT_SERIAL_MAX_BYTES`] bytes.
    AdminCertRevoke {
        serial: crate::Bytes,
    },
    /// Rotate the daemon's own credentials.
    AdminCredentialRotate,
    /// Enumerate the model providers available to the agent runtime. A disclosure
    /// of what destinations exist. Maps to ACP's top-level `providers/list` — an
    /// agent method, so Maknae is the caller. *(Corrected 2026-09-07, ADR-0023:
    /// NOT built in Cooky — the provider registry lives in the trust plane
    /// (#243) and `admin.config.show` is its view; building this needs the same
    /// `GRANTABLE_ACTIONS` extension as `.set`/`.disable` and is #169's later
    /// work; the ACP call toward an external Agent is not built either.)*
    AdminProviderList,
    /// Maknae selecting the agent runtime's model provider — a trust-plane
    /// destination choice, not the agent's preference. Egress on the same axis as
    /// `session.prompt` (#153). *(ADR-0023 decision 3: NOT built in Cooky — the
    /// provider is registered in root-owned `/etc/maknae` YAML (#243) the
    /// subject cannot write, and this term is not grantable (ADR-0010); a wire
    /// term that could re-target egress from the subject's uid would undo that
    /// custody control.)*
    AdminProviderSet,
    /// Remove a provider from the agent's available destinations. Destination
    /// selection by elimination, same axis. *(ADR-0023 decision 3: not built in
    /// Cooky, for the same reason as `admin.provider.set`.)*
    AdminProviderDisable,
    /// Enumerate daemon-side session records (connections to `maknaed`, per #115)
    /// — not agent conversations. A disclosure of who is connected.
    AdminSessionList,
    /// End a daemon-side session record. A denial of service by design — the
    /// operator's tool for cutting off a connection, and therefore abusable as
    /// one.
    AdminSessionTerminate,
    /// Open a conversation the kernel records; `cwd` is recorded, never decided on or confined.
    /// `sensitive` is the user's personal `sensitive.yaml` entries, applied to the
    /// conversation's file requests.
    SessionNew {
        cwd: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sensitive: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bindings: Vec<crate::BindingRequest>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        forges: Vec<crate::PersonalForge>,
    },
    /// Reattach to an existing conversation. The caller obtains its content and
    /// history — a disclosure, and for a conversation the caller may not have
    /// started, that is the authorization-relevant fact. Inherits the provenance
    /// and high-water mark already on it.
    SessionResume,
    /// End a conversation, leaving its record intact.
    SessionClose {
        conversation: crate::ConversationId,
    },
    /// Destroy conversation state. Irreversible.
    SessionDelete {
        conversation: crate::ConversationId,
    },
    /// Enumerate conversations. Discloses their existence and metadata.
    SessionList {
        cursor: Option<crate::ConversationId>,
    },
    /// Branch a conversation. The mechanism #7 proposed for per-subject replies
    /// in a shared audience (#147). The fork inherits the parent's provenance and
    /// high-water mark; forking is never a way to shed them.
    SessionFork,
    /// ~~Send content to an agent runtime.~~ *Corrected 2026-09-07 (ADR-0023
    /// decision 3): the SUBJECT — Maknae's own runtime loop, the ACP Agent,
    /// untrusted, holding no egress credential — asks the trust plane to send
    /// content to the model. The kernel decides, appends the write-ahead
    /// record, hands the turn to the `maknae-egress` process (which holds the
    /// key and makes the call), and returns the reply on the response leg,
    /// which is decided as a release. This REVERSES ACP's
    /// direction, where `session/prompt` is an agent method the Client calls;
    /// the ADR owns the reversal. The user → loop hop is not this term.* This
    /// is EGRESS — content leaving the trust plane toward a model endpoint. The
    /// term #147's destination governance attaches to; its default is #153's.
    /// Un-recallable once sent — which is why it is two-phase, not audited
    /// after the fact. **Operands (#172, Cooky):** `conversation` is the loop's
    /// identifier, bounded by [`conversation_id_is_acceptable`]; `turns` is the transcript — text
    /// only in Cooky, roles per [`Turn`]. Additive payload on the existing
    /// variant name.
    SessionPrompt {
        conversation: String,
        turns: Vec<Turn>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        choice: Option<ProviderChoice>,
    },
    /// Ask the agent to stop work in progress. *(ADR-0023 decision 3: NOT built
    /// in Cooky — the operand names a session and no session identity exists
    /// there; stopping the loop is the subject stopping its own process. #172's
    /// rule — granted wherever `session.prompt` is, never the scarcer grant,
    /// best-effort, never a recall — applies once a session identity exists.)*
    SessionCancel,
    /// Change a conversation-scoped setting. Open: whether any option can
    /// redirect the model endpoint — if so this is a parallel destination surface
    /// to `session.prompt` and must be decided as one (#153). The pinned
    /// reference did not read payload shapes, so this cannot be settled from
    /// artifacts on disk. Until settled, treat it as egress.
    SessionSetconfigoption,
    /// Change the agent's operating mode. ACP v1 only. Open, and
    /// authority-relevant: a mode may gate what the agent may attempt. Until its
    /// domain is pinned, treat it as egress.
    SessionSetmode,
    /// Rehydrate a stored conversation, restoring its content and the provenance
    /// that came with it. ACP v1 only.
    SessionLoad,
    /// Agent output arriving and being relayed onward. A DISCLOSURE on the relay
    /// leg — to whatever audience receives it. *(ADR-0023 decision 3: in Cooky
    /// the model's reply returns to the requesting subject's own loop on the
    /// `session.prompt` response leg, decided as a release by that verdict; a
    /// relay to any OTHER audience is this term and stays #172's.)*
    SessionUpdate,
    /// The agent asking a human to approve something. A UX affordance and NEVER a
    /// PDP verdict — approval proves intent at one moment, never entitlement. The
    /// request itself is a disclosure — what is asked reveals what the agent
    /// holds and intends.
    SessionRequestpermission,
    /// The agent asking a human for structured input. The request itself is a
    /// disclosure — what is asked reveals what the agent holds and is doing.
    SessionElicitCreate,
    /// The human's answer returning to the agent. Content entering the agent's
    /// context from outside the trust plane — inform-but-not-authorize applies.
    SessionElicitComplete,
    /// Summarize or compact conversation history. A derivation: the compacted
    /// form inherits the provenance and high-water mark of everything it derives
    /// from. A summary of restricted content is still restricted, and compaction
    /// must not be a laundering step (#147, #8).
    SessionCompact,
    /// Read a file. A subject-side attempt: the daemon decides and records it, and the
    /// subject reads under its own credentials and reports the byte count (#365). ACP
    /// v1's counterpart is text-only — a divergence the mapping carries.
    Read {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        page: Option<PageRequest>,
    },
    /// Create or replace a file. The subject writes the bytes under its own credentials;
    /// the request carries only their length, a client claim recorded on the intent (#365).
    FsWrite {
        path: String,
        content_length: u64,
        mode: crate::WriteMode,
        /// The loop's conversation identifier (#265), under the same rule as
        /// `SessionPrompt`'s.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// Destroy file content. Irreversible, and the strongest argument for
    /// two-phase audit.
    FsDelete {
        path: String,
        recursive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// Relocate content to a new path. A mutation, and a laundering route if
    /// decided against the source alone: deny matching is lexical over paths, so
    /// moving a denied object to a permitted path makes it readable under a rule
    /// that never named it. Decided against BOTH source and destination; a
    /// permitted destination is never a route around a denied source. Applies
    /// equally to `fs.link` and to any future copy term.
    FsMove,
    /// Enumerate a directory, decided as `fs.read` on the kernel-reported path of the
    /// subject's delegated, search-only descriptor and again on every entry the subject
    /// reports (#161). After the grant the subject sends [`crate::ListChunk`]s; the
    /// kernel answers [`Payload::ListContinue`] or, once its record lands, the permitted
    /// names after `after` as [`Payload::ListGrant`]. A withheld entry is absent.
    FsList {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// File metadata without content, decided as `fs.read` on the kernel-reported path
    /// of the subject's delegated, unfollowed descriptor (#161). A permit discloses size,
    /// mtime and kind only; every refusal but `Protected` is the one uniform answer, so a
    /// denied object reads as a missing one.
    FsStat {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// Create a directory. It also creates a destination later terms are decided
    /// against.
    FsMkdir {
        path: String,
        parents: bool,
        /// Intended suffix beneath the delegated existing directory. The daemon
        /// validates every component and decides paths from the descriptor's
        /// kernel-reported location; this sequence supplies no OS authority.
        components: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// Create a symbolic or hard link. A mutation and an aliasing primitive — the
    /// exact class `maknae-io` exists to defend against, and a second laundering
    /// route alongside `fs.move`. Decided against both link and target. Note the
    /// hard-link defence is a per-call-site named requirement in `maknae-io`, not
    /// structural — a PEP that omits it silently reopens the alias.
    FsLink,
    /// Change a file's mode. Can alter preconditions other controls rest on — the
    /// read anchor's own mode requirement among them.
    FsChmod,
    /// Change a file's owner. A distinct precondition from mode: the read anchor
    /// requires a specific owner AND a mode mask, and they are separate checks.
    FsChown,
    /// Start a command. The moment Maknae causes arbitrary code to run at a
    /// subject's request — the highest-consequence term a client can reach. It is
    /// also unbounded egress: a command can send anything anywhere, with less
    /// mediation than `mcp.tool.call`.
    TerminalCreate,
    /// Read a running command's output. A disclosure of whatever the command
    /// produced, bounded by nothing the deny list can see.
    TerminalOutput,
    /// Block until the command exits and return its exit status. A disclosure —
    /// exit status is an oracle over whatever the command inspected.
    TerminalWaitforexit,
    /// Signal a running command.
    TerminalKill,
    /// Release a terminal's resources.
    TerminalRelease,
    /// Write to a running command's stdin. The primitive that turns
    /// `terminal.create` into an interactive shell — what makes a single
    /// permitted command open-ended.
    TerminalInput,
    /// Open a connection to an MCP server, local or external. A destination
    /// decision in itself. It MUST NOT receive a trust-plane-held credential:
    /// every credential is the subject's own (ADR-0028).
    McpConnect,
    /// Tear down a connection.
    McpDisconnect,
    /// Carry a tunnelled MCP payload. Bidirectional — the pinned inventory lists
    /// it as both a client and an agent method, so it conveys content in each
    /// direction and is a disclosure inbound and egress outbound. A single grant
    /// covers both.
    McpMessage,
    /// Invoke a tool on a connected server. Brokering the call makes Maknae the
    /// proximate cause of the tool's effect — the decision is over the triple
    /// (server, tool, arguments), and the tool's own consequence model is never a
    /// substitute for the verdict.
    McpToolCall,
    /// Read a resource a server exposes. A disclosure, and the content is
    /// server-authored — provenance travels with it.
    McpResourceRead,
    /// Retrieve a server-supplied prompt. Server-authored content entering the
    /// agent's context — inform-but-not-authorize applies (#8).
    McpPromptGet,
    /// A server asking the client to run a model inference. An inversion, and
    /// EGRESS — content leaving toward a model endpoint on a server's initiative
    /// rather than a subject's.
    McpSamplingCreate,
    /// Give a task to an enrolled agent (#609): decided as `session.task`. Its
    /// behaviour and delivery are #610's; a prompt frame because it carries the ask.
    TaskSubmit {
        task: crate::TaskSubmission,
        #[serde(default, skip_serializing_if = "crate::ForgeTokens::is_empty")]
        forge_tokens: crate::ForgeTokens,
    },
    TaskAdd {
        task: crate::TaskRef,
        text: SecretText,
        #[serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            deserialize_with = "crate::task::bounded_requests"
        )]
        bindings: Vec<crate::BindingRequest>,
        #[serde(default, skip_serializing_if = "crate::ForgeTokens::is_empty")]
        forge_tokens: crate::ForgeTokens,
    },
    TaskStatus {
        task: crate::TaskRef,
    },
    TaskList {
        agent: String,
        after: Option<crate::TaskCursor>,
    },
    TaskStop {
        task: crate::TaskRef,
    },
    TaskDrop {
        task: crate::TaskRef,
    },
    /// Stops all of the caller's own work; decided as `session.task`, else as `session.prompt`.
    StopAll,
    /// `task`, when set, narrows the page and the acknowledgement to that one task.
    TaskCollect {
        agent: String,
        after: Option<crate::TaskCursor>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task: Option<crate::TaskRef>,
    },
    TaskClaim {
        seen_follow_ups: Option<u32>,
    },
    /// `seen_follow_ups`: refused while the task holds more follow-ups than this; `None` skips the check.
    TaskReport {
        text: SecretText,
        seen_follow_ups: Option<u32>,
    },
    AgentList {
        after: Option<String>,
    },
    /// Post to the board of the cited task's root tasker (ADR-0040).
    BoardPost {
        post: crate::PostDraft,
    },
    /// The next page of that board after the reader's cursor; `seen_through` acknowledges what was read.
    BoardRead {
        seen_through: Option<crate::PostId>,
    },
    /// An operation on the caller's own board.
    BoardManage {
        op: crate::BoardOp,
    },
    /// The newest page of the caller's own board below `before`; `None` from the top. With
    /// `new`, only posts above the caller's seen mark.
    BoardList {
        before: Option<u64>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        new: bool,
    },
    /// A tool call by entry (#770). A kernel entry is unwrapped to today's verb and decided
    /// as it; any other entry is a configured call (#771).
    ToolInvoke {
        call: crate::ToolCall,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    WebFetch {
        url: SecretText,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    WebSearch {
        query: SecretText,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// Lists the subject's granted entries, or loads one entry's forms into the conversation's
    /// menu (#764). Decided as `tool.catalog`.
    ToolForms {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// A configured call the kernel orders and relays (#874), decided as `tool.invoke`. A permit
    /// is answered [`Payload::RunCredentials`]; the front end then sends one credential frame
    /// holding exactly what it names and one `LaunchInputsWire` frame of class
    /// [`FrameClass::LaunchInput`], and is answered [`Payload::RunStarted`], then the relay's
    /// `RunOutput` frames through `End`, then one `RunDown` exit, each a launch-wire frame.
    /// The front end keeps its write side open until the exit: the kernel reads end of stream
    /// as the front end gone, and stops the launch.
    ToolRun {
        call: crate::ToolCall,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },
    /// Re-asks for a launch the kernel ordered before the connection dropped (#874); a permit
    /// is answered as [`Verb::ToolRun`]'s is, and its write side is kept open the same way.
    /// On the agent channel it cites a working task.
    ToolReattach {
        invocation: crate::InvocationId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoamiView {
    pub peer_plane_uri_san: Option<String>,
    pub peer_uid: u32,
}

impl Whole for WhoamiView {
    const FIELDS: () = {
        if let Some(Self {
            peer_plane_uri_san,
            peer_uid,
        }) = None::<&Self>
        {
            // The caller's own verified plane identity; it is who they already are.
            let _: &&Option<String> = &peer_plane_uri_san;
            // The caller's own uid, which they can read with getuid().
            let _: &&u32 = &peer_uid;
        }
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::large_enum_variant)]
pub enum Payload {
    Pong,
    Whoami(WhoamiView),
    /// The effective configuration for a permitted `admin.config.show`:
    /// section → (dotted field path → rendered value).
    ///
    /// **Values arrive here ALREADY REDACTED.** The disclosure rule lives in
    /// `maknae_config::effective_view` — deny-by-default over a code-declared
    /// allowlist, three states (disclosed / masked / omitted-entirely) plus a
    /// `<not set>` marker — and this type deliberately carries none of it:
    /// a second redaction implementation on the wire side is a second thing to
    /// drift. Never construct this from raw configuration.
    ConfigView(std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>),
    /// Runtime posture for a permitted `admin.status`.
    Status(StatusView),
    /// Role bindings for a permitted `admin.subject.list`, one entry per subject.
    /// Each binding is the PDP's RIGHT NOW, never a boot copy -- a reload replaces
    /// the bindings, and disclosing stale authz is worse than none. Labels, and the
    /// subjects that hold no binding, come from the last applied policy load.
    SubjectList(Vec<RoleBindingView>),
    /// Durable policy authorization for a subject-side attempt, never OS approval.
    MutationAttempt(crate::MutationGrant),
    /// The provider's reply to a permitted `session.prompt` (#172): released to
    /// the requesting loop only on the PDP's Permit and after the outcome record
    /// landed. Text only in Cooky; `Unavailable` never produces one.
    PromptReply(PromptReply),
    /// A permitted `admin.baseline.show` or `admin.baseline.accept`. `changes` is
    /// already rendered through the config.show classifier; never construct it from raw configuration.
    Baseline(BaselineView),
    /// The outcome of a permitted `admin.contain` or `admin.release` (#165).
    Containment(ContainmentView),
    ConversationOpened(crate::ConversationView),
    ConversationClosed(crate::ConversationView),
    ConversationList(crate::ConversationPage),
    ConversationDeleted {
        conversation: crate::ConversationId,
    },
    /// A permitted `fs.stat`, from the kernel's own descriptor (#161).
    Stat(StatView),
    /// The permitted page of an `fs.list`, after its record landed (#161).
    ListGrant(crate::ListGrant),
    /// The kernel decided a non-final [`crate::ListChunk`] and wants the next.
    ListContinue,
    TaskAccepted(crate::TaskView),
    TaskState(crate::TaskView),
    TaskAcknowledged(crate::TaskView),
    StoppedAll(crate::StoppedAllView),
    TaskList(crate::TaskPage),
    TaskReports(crate::TaskReportPage),
    TaskDelivered(crate::TaskDelivery),
    TaskFollowUps(crate::TaskFollowUps),
    TaskIdle,
    Agents(crate::AgentPage),
    HeldTasks(crate::HeldPage),
    HeldReleased(crate::ReleasePage),
    Incidents(crate::IncidentPage),
    Notices(crate::NoticePage),
    NoticeAcknowledged(crate::NoticeAcknowledged),
    CertRevoked(crate::CertRevoked),
    /// The requesting subject's catalog, released only on the `tool.catalog` Permit.
    ToolCatalog(ToolCatalogReply),
    /// A `tool_forms` listing or load (#764).
    ToolForms(crate::forms::ToolFormsReply),
    BoardPosted(crate::PostId),
    BoardPage(crate::BoardPage),
    /// A person's own board settings, after a permitted `board.manage` read or write.
    BoardSettings(crate::BoardSettings),
    /// What a permitted `board.manage` clear removed.
    BoardCleared(crate::BoardCleared),
    /// A page of the caller's own board, each post released only on its own `board.read` Permit.
    BoardListing(crate::BoardListing),
    /// The caller's own seen mark was set.
    BoardSeen,
    /// A configured tool call was permitted; its signed launch is the response's one obligation.
    /// `pull` is the helper's pull bearer, `None` only off the local lane.
    ToolPermitted {
        pull: Option<crate::ProxyIdentityHex>,
    },
    /// [`Payload::ToolPermitted`] for a launch whose entry reaches the network through the
    /// proxy; `identity` is the bearer the front end hands the tool, never part of the obligation.
    ToolPermittedProxy {
        identity: crate::ProxyIdentityHex,
        pull: crate::ProxyIdentityHex,
    },
    /// A permitted `ToolRun`'s ask for the front end's credential frame: `own_forge` is the
    /// front end's own forge credential the signed launch delivers, `None` an empty frame.
    RunCredentials {
        #[serde(default)]
        own_forge: Option<crate::run_order::OwnForge>,
    },
    /// A `ToolRun` or `ToolReattach` the kernel ordered; the launch's output follows, as
    /// `release` allows.
    RunStarted {
        invocation: crate::InvocationId,
        #[serde(default)]
        release: crate::run_order::Release,
    },
    /// A permitted `web.fetch` or `web.search`; for a search, `url` is the backend request
    /// `maknaed` built.
    WebPermitted {
        identity: crate::ProxyIdentityHex,
        proxy: std::net::SocketAddr,
        url: SecretText,
        max_bytes: u64,
        deadline_ms: u64,
    },
}

pub const TOOL_CATALOG_ENVELOPE: usize = 1024;
pub const TOOL_CATALOG_MAX_BYTES: usize =
    crate::frame::CONTROL_RESPONSE_MAX - TOOL_CATALOG_ENVELOPE;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CatalogDigest(pub [u8; 48]);

impl std::fmt::Debug for CatalogDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CatalogDigest(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

impl Serialize for CatalogDigest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for CatalogDigest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = CatalogDigest;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 48-byte byte string")
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<CatalogDigest, E> {
                <[u8; 48]>::try_from(v.as_slice())
                    .map(CatalogDigest)
                    .map_err(|_| E::invalid_length(v.len(), &self))
            }
        }
        d.deserialize_byte_buf(V)
    }
}

/// The `maknae-graph` format-v1 bytes of a subject's catalog, and their digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCatalogReply {
    pub digest: CatalogDigest,
    #[serde(deserialize_with = "bounded_catalog_graph")]
    pub graph: crate::Bytes,
}

fn bounded_catalog_graph<'de, D: Deserializer<'de>>(d: D) -> Result<crate::Bytes, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = crate::Bytes;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(
                f,
                "a catalog graph of at most {TOOL_CATALOG_MAX_BYTES} bytes"
            )
        }
        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<crate::Bytes, E> {
            let v = zeroize::Zeroizing::new(v);
            if v.len() > TOOL_CATALOG_MAX_BYTES {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(crate::Bytes::new(v))
        }
    }
    d.deserialize_byte_buf(V)
}

/// What a permitted `fs.stat` discloses: never uid, gid, mode, inode or link count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatView {
    pub size: u64,
    pub mtime_secs: i64,
    pub kind: StatKind,
}

impl Whole for StatView {
    const FIELDS: () = {
        if let Some(Self {
            size,
            mtime_secs,
            kind,
        }) = None::<&Self>
        {
            // The byte size of an object whose Read the caller is permitted (ADR-0034 releases
            // size, mtime and kind only).
            let _: &&u64 = &size;
            // The modification time, epoch seconds, of an object whose Read the caller is
            // permitted.
            let _: &&i64 = &mtime_secs;
            // One fixed token, file, directory, symlink or other; never uid, gid, mode, inode or
            // link count.
            let _: &&StatKind = &kind;
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatKind {
    File,
    Directory,
    Symlink,
    /// A fifo, socket or device.
    Other,
}

/// The reason's byte limit, measured after normalisation.
pub const CONTAIN_REASON_MAX_BYTES: usize = 384;
/// The user name's byte limit, measured after normalisation.
pub const CONTAIN_NAME_MAX_BYTES: usize = 256;
/// The longest serial a certificate may carry (RFC 5280 section 4.1.2.2).
pub const CERT_SERIAL_MAX_BYTES: usize = 20;
/// How long past its certificate's end a revoked serial stays listed: the longest a leaf
/// lives, so a clock that is ahead erases no live revocation.
pub const CERT_REVOKED_KEPT_SECS: u64 = 259_200;

/// `serial` without its leading zero bytes, one listed value having one form, when 1 to
/// [`CERT_SERIAL_MAX_BYTES`] bytes remain.
pub fn cert_serial(serial: &[u8]) -> Option<&[u8]> {
    let start = serial.iter().position(|b| *b != 0)?;
    let serial = &serial[start..];
    (serial.len() <= CERT_SERIAL_MAX_BYTES).then_some(serial)
}
/// Format (Cf) characters the operand rule admits; bidi overrides never are.
pub const CONTAIN_ALLOWED_FORMAT: &[char] = &[];

/// The subject an `admin.contain` or `admin.release` names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainTarget {
    Name(String),
    Uid(u32),
}

/// The containment reason: free text, so `Debug` prints its length only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContainReason(String);

impl ContainReason {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for ContainReason {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for ContainReason {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl std::fmt::Debug for ContainReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// A free-text operand of the containment verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Reason,
    Name,
}

impl Operand {
    fn noun(self) -> &'static str {
        match self {
            Operand::Reason => "the reason",
            Operand::Name => "the user name",
        }
    }

    fn max(self) -> usize {
        match self {
            Operand::Reason => CONTAIN_REASON_MAX_BYTES,
            Operand::Name => CONTAIN_NAME_MAX_BYTES,
        }
    }
}

/// Why a containment operand was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandError {
    Empty(Operand),
    TooLong(Operand),
    Control(Operand, u32),
    Format(Operand, u32),
    Separator(Operand, u32),
    PrivateUse(Operand, u32),
    EdgeWhitespace,
}

impl std::fmt::Display for OperandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            OperandError::Empty(w) => {
                write!(f, "{} must not be empty or whitespace only", w.noun())
            }
            OperandError::TooLong(w) => {
                let max = w.max();
                write!(
                    f,
                    "{} must be 1 to {max} bytes of UTF-8 (about {} Hangul syllables or {max} Latin characters)",
                    w.noun(),
                    max / 3
                )
            }
            OperandError::Control(w, c) => {
                write!(f, "{} contains a control character (U+{c:04X})", w.noun())
            }
            OperandError::Format(w, c) => write!(
                f,
                "{} contains an invisible or formatting character (U+{c:04X})",
                w.noun()
            ),
            OperandError::Separator(w, c) => write!(
                f,
                "{} contains a line or paragraph separator (U+{c:04X})",
                w.noun()
            ),
            OperandError::PrivateUse(w, c) => write!(
                f,
                "{} contains a private-use character (U+{c:04X})",
                w.noun()
            ),
            OperandError::EdgeWhitespace => {
                f.write_str("the user name must not begin or end with whitespace")
            }
        }
    }
}

impl std::error::Error for OperandError {}

fn is_bidi_override(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn format_allowed(c: char, allowed: &[char]) -> bool {
    !is_bidi_override(c) && allowed.contains(&c)
}

fn checked(raw: &str, what: Operand, max: usize) -> Result<String, OperandError> {
    checked_with(raw, what, max, CONTAIN_ALLOWED_FORMAT)
}

fn checked_with(
    raw: &str,
    what: Operand,
    max: usize,
    allowed: &[char],
) -> Result<String, OperandError> {
    use icu_properties::props::GeneralCategory;
    let text = icu_normalizer::ComposingNormalizerBorrowed::new_nfc()
        .normalize(raw)
        .into_owned();
    let gc = icu_properties::CodePointMapData::<GeneralCategory>::new();
    for c in text.chars() {
        match gc.get(c) {
            GeneralCategory::Control => return Err(OperandError::Control(what, c as u32)),
            GeneralCategory::Format if !format_allowed(c, allowed) => {
                return Err(OperandError::Format(what, c as u32))
            }
            GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator => {
                return Err(OperandError::Separator(what, c as u32))
            }
            GeneralCategory::PrivateUse => return Err(OperandError::PrivateUse(what, c as u32)),
            _ => {}
        }
    }
    if text.trim().is_empty() {
        return Err(OperandError::Empty(what));
    }
    if text.len() > max {
        return Err(OperandError::TooLong(what));
    }
    Ok(text)
}

/// NFC-normalise and validate a containment reason.
pub fn contain_reason(raw: &str) -> Result<String, OperandError> {
    checked(raw, Operand::Reason, CONTAIN_REASON_MAX_BYTES)
}

/// NFC-normalise and validate a user name operand.
pub fn contain_name(raw: &str) -> Result<String, OperandError> {
    let name = checked(raw, Operand::Name, CONTAIN_NAME_MAX_BYTES)?;
    if name.trim() != name {
        return Err(OperandError::EdgeWhitespace);
    }
    Ok(name)
}

/// Validate a target; a uid needs no rule.
pub fn contain_target(t: &ContainTarget) -> Result<ContainTarget, OperandError> {
    match t {
        ContainTarget::Name(n) => contain_name(n).map(ContainTarget::Name),
        ContainTarget::Uid(u) => Ok(ContainTarget::Uid(*u)),
    }
}

/// The fixed result of a containment request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainmentOutcome {
    Contained,
    Released,
    AlreadyContained,
    NotContained,
    LastReleaser,
    SelfContainWithoutRelease,
    Busy,
    Stopping,
    NoExplicitBindings,
    UnknownAccount,
    LookupUnavailable,
}

impl ContainmentOutcome {
    /// The stable, machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Contained => "contained",
            Self::Released => "released",
            Self::AlreadyContained => "already-contained",
            Self::NotContained => "not-contained",
            Self::LastReleaser => "last-releaser",
            Self::SelfContainWithoutRelease => "self-contain-without-release",
            Self::Busy => "busy",
            Self::Stopping => "stopping",
            Self::NoExplicitBindings => "no-explicit-bindings",
            Self::UnknownAccount => "unknown-account",
            Self::LookupUnavailable => "lookup-unavailable",
        }
    }

    /// The fixed human-readable sentence.
    pub fn text(self) -> &'static str {
        match self {
            Self::Contained => "subject is contained",
            Self::Released => "subject is released",
            Self::AlreadyContained => "subject is already contained",
            Self::NotContained => "subject is not contained",
            Self::LastReleaser => "refused: this would leave no subject able to release",
            Self::SelfContainWithoutRelease => {
                "refused: you may contain yourself only if you hold admin.release"
            }
            Self::Busy => "refused: the daemon is busy, try again",
            Self::Stopping => "refused: the daemon is stopping",
            Self::NoExplicitBindings => {
                "refused: this host has no explicit bindings; re-enroll first"
            }
            Self::UnknownAccount => "refused: no such account",
            Self::LookupUnavailable => "refused: the account lookup is unavailable",
        }
    }

    /// Whether the request left the subject in the state it asked for.
    pub fn is_success(self) -> bool {
        matches!(
            self,
            Self::Contained | Self::Released | Self::AlreadyContained | Self::NotContained
        )
    }
}

/// The reply to `admin.contain` and `admin.release`: one code, never free text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentView {
    pub outcome: ContainmentOutcome,
    pub target_uid: Option<u32>,
    pub revision: Option<u64>,
}

impl Whole for ContainmentView {
    const FIELDS: () = {
        if let Some(Self {
            outcome,
            target_uid,
            revision,
        }) = None::<&Self>
        {
            // One fixed code (#165); the caller holds the verb, so the code discloses nothing it
            // may not know.
            let _: &&ContainmentOutcome = &outcome;
            // The uid the caller named or whose name it gave.
            let _: &&Option<u32> = &target_uid;
            // The store revision of the change, which correlates the trail.
            let _: &&Option<u64> = &revision;
        }
    };
}

/// The pending baseline change set (#490), or the outcome of accepting it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineView {
    /// `root-file`, or empty when nothing is pending.
    pub source: String,
    /// The change set's hash (96 lowercase hex), or empty.
    pub hash: String,
    /// `none`, `pending`, `invalid`, `accepted`, `stale`.
    pub state: String,
    /// `live`, `restart`, or empty.
    pub apply: String,
    pub changes: Vec<String>,
}

impl Whole for BaselineView {
    const FIELDS: () = {
        if let Some(Self {
            source,
            hash,
            state,
            apply,
            changes,
        }) = None::<&Self>
        {
            // Which source proposed the change set (#490): a fixed token.
            let _: &&String = &source;
            // The change set's digest (#490): what an accept must name; derived from the values,
            // discloses none of them.
            let _: &&String = &hash;
            // None, pending, invalid, accepted or stale (#490): fixed kernel vocabulary.
            let _: &&String = &state;
            // Live or restart (#490): fixed kernel vocabulary.
            let _: &&String = &apply;
            // One line per changed leaf rendered through effective_view's classifier; never a raw
            // value the classifier did not clear.
            let _: &&Vec<String> = &changes;
        }
    };
}

/// What `admin.status` discloses: deployment shape an operator debugs with, never a
/// credential. The term is admin-only (the shipped `authz.yaml` grants it to `admin`),
/// and its grant is independent of `admin.config.show`'s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusView {
    /// The daemon's crate version.
    pub version: String,
    /// The wire protocol version this daemon speaks.
    pub protocol_version: u16,
    /// The listening socket path.
    pub listener: String,
    /// Which authorization backend decided this request (`Authorizer::
    /// backend_name`). An operator debugging a verdict needs to know WHICH
    /// PDP produced it; with the DCS library present this is not `-basic`.
    pub authz_backend: String,
    /// Which classification SYSTEM this enclave operates under
    /// (`core.handling.policy`, ADR-0022): the name the kernel's registry
    /// selected at boot -- `US` unless the operator declared another this
    /// build carries. An operator reading a ceiling refusal needs to know
    /// which ladder ranked it.
    pub classification_policy: String,
    /// The plane identity's key algorithm, `vault.plane_key` (#573).
    #[serde(default)]
    pub plane_key: Option<String>,
    /// The kernel graph store's revision counter (#488). Absent from a daemon
    /// that predates the store.
    #[serde(default)]
    pub kernel_graph_revision: Option<u64>,
    /// The rollback-anchor state at boot: `seeded`, `reseeded`, `verified`,
    /// `advanced` or `rollback-anchor-unavailable`.
    #[serde(default)]
    pub kernel_graph_anchor: Option<String>,
    /// How many per-subject problems of each kind `bindings.yaml` had at the last
    /// applied load (#496), one `<kind>=<count>` entry per kind; never a name or uid.
    #[serde(default)]
    pub identity_problem_counts: Vec<String>,
    /// `baseline: <n> pending (live|restart|invalid)` per pending set: a count and a class,
    /// never a section name, a hash or a value.
    #[serde(default)]
    pub baseline_pending: Vec<String>,
    /// Counts only (#491): `unsynced=<n>`, `conflict=<n>`, `file=lost` while bindings.yaml is
    /// missing or keyless over explicit bindings, and `mirror=stale` while the last mirror
    /// render failed.
    #[serde(default)]
    pub identity_sync: Vec<String>,
    /// `subjects=<n>` and `kernel_refused=<n>`: counts only, never a uid or name (#165).
    #[serde(default)]
    pub containment: Vec<String>,
    /// The standing links (#875): `members=<n>`, `lost=<n>` and `kernel_channel=<ok|lost>`;
    /// then the policy graphs (#944): `graph:<component>=<current|behind>` for each of `egress`,
    /// `proxy`, `runner-people` and `runner-agents` that is held, then `graph_agents=<n>/<held>`
    /// and `graph_people=<n>/<held>`. No agent or person is named.
    #[serde(default)]
    pub control: Vec<String>,
    /// What the replies released unrecorded leave instead (#881): one `<counter>=<n>` per
    /// exemption, then, for each of the 256 agents answered last, `seen:<agent>=<unix seconds>`
    /// with that agent's own counts, then `agents_left_out=<n>` when more were answered.
    #[serde(default)]
    pub liveness: Vec<String>,
    /// How many containment incidents and stop notices are open (#775); counts only.
    #[serde(default)]
    pub incidents: u64,
    #[serde(default)]
    pub notices: u64,
    /// The clients' side of `tls` as `maknaed` started under it: `ca=<name>`, `profile=<name>`
    /// and `refuse_256_bit_curves=<bool>`.
    #[serde(default)]
    pub external: Vec<String>,
    /// The control plane's side of `tls` as `maknaed` started under it: the same three lines, and
    /// `warning=<text>` under a profile weaker than `cnsa2`.
    #[serde(default)]
    pub internal: Vec<String>,
}

impl Whole for StatusView {
    const FIELDS: () = {
        if let Some(Self {
            version,
            protocol_version,
            listener,
            authz_backend,
            classification_policy,
            plane_key,
            kernel_graph_revision,
            kernel_graph_anchor,
            identity_problem_counts,
            baseline_pending,
            identity_sync,
            containment,
            control,
            liveness,
            incidents,
            notices,
            external,
            internal,
        }) = None::<&Self>
        {
            // The daemon's own version; an operator debugging needs it and any peer that
            // handshook knows the protocol already.
            let _: &&String = &version;
            // Every peer that completed a handshake already has it.
            let _: &&u16 = &protocol_version;
            // The socket the caller is already connected to.
            let _: &&String = &listener;
            // Which PDP produced a verdict; the point of the field.
            let _: &&String = &authz_backend;
            // Which classification SYSTEM ranked a ceiling (ADR-0022); a name from the build's
            // registry, never a level or a marking.
            let _: &&String = &classification_policy;
            // The plane identity key algorithm name (#573); the same value vault.plane_key
            // discloses.
            let _: &&Option<String> = &plane_key;
            // The kernel graph store's revision counter; no key, digest or content.
            let _: &&Option<u64> = &kernel_graph_revision;
            // The rollback-anchor state at boot.
            let _: &&Option<String> = &kernel_graph_anchor;
            // How many identity events of each kind the last applied load produced (#496), as
            // "<kind>=<count>" entries: counts only, never a name, uid or role.
            let _: &&Vec<String> = &identity_problem_counts;
            // How many baseline change sets are pending and their class (#490): never a section
            // name, a hash or a value.
            let _: &&Vec<String> = &baseline_pending;
            // Counts of bindings entries not yet in bindings.yaml or in conflict, and whether
            // bindings.yaml is lost or the mirror stale (#491): never a name, uid, entry or hash.
            let _: &&Vec<String> = &identity_sync;
            // How many subjects are contained and how many kernel containments were refused
            // (#165): counts only, never a uid, name or reason.
            let _: &&Vec<String> = &containment;
            // How many members the kernel links, how many have not answered, how many are lost,
            // and whether its own channel is (#875): counts only, never a member's name.
            let _: &&Vec<String> = &control;
            // How many replies each exemption released unrecorded, and when each agent was last
            // answered (#881): agent ids an admin already reads in `admin.subject.list`.
            let _: &&Vec<String> = &liveness;
            // How many are open, never an id, agent or task (#775).
            let _: &&u64 = &incidents;
            let _: &&u64 = &notices;
            // Each side's CA, profile and curve refusal; the same values a file every account
            // can read holds.
            let _: &&Vec<String> = &external;
            let _: &&Vec<String> = &internal;
        }
    };
}

/// One subject `bindings.yaml` names (#496). `members` holds its binding (`uid:N`),
/// empty for a subject that holds none; a daemon that predates #496 sent one entry
/// per role and none of the defaulted fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBindingView {
    pub role: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    /// Escaped, from the last applied policy load; never a live account lookup.
    #[serde(default)]
    pub label: String,
    /// `bound <role>`, `contained`, `contained (carried forward)`,
    /// `unbound (conflict: <roles>)`, `unresolved (no account)` or
    /// `unresolved adversary (no account, not contained)`.
    #[serde(default)]
    pub state: String,
    /// The enrolled agent's id, for a subject an agent runs as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The enrolled principal, admin because `bindings.yaml` has no `bindings:` key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub principal: bool,
}

impl Whole for RoleBindingView {
    const FIELDS: () = {
        if let Some(Self {
            role,
            members,
            uid,
            label,
            state,
            agent,
            principal,
        }) = None::<&Self>
        {
            // The policy-file role token an operator would grep for.
            let _: &&String = &role;
            // The identities bound to it; the answer admin.subject.list exists to give.
            let _: &&Vec<String> = &members;
            // The subject's uid when the last applied load knew one (#496).
            let _: &&Option<u32> = &uid;
            // The subject's name as bindings.yaml spelled it, escaped, from the last applied load,
            // never a live account lookup (#496).
            let _: &&String = &label;
            // What the last applied load made of the subject (#496): fixed kernel vocabulary plus
            // role keys.
            let _: &&String = &state;
            // The enrolled agent id of a subject an agent runs as (#609).
            let _: &&Option<String> = &agent;
            // Whether the row is the enrolled principal (#609), so the listing never hides the
            // only admin.
            let _: &&bool = &principal;
        }
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtoErrCode {
    /// Declared for the decode-refusal class and currently EMITTED NOWHERE
    /// (#181, honest-record note 2026-09-02, corrected same day by diff-CR):
    /// the decode-failure path audits the refusal and CLOSES with no response
    /// frame at all (`run.rs`, the decode arm); `BadRequest` is emitted only
    /// by the post-decode lexical pre-gate on `Read`. This variant is dead,
    /// kept additive. A record that claims behaviour that does not occur is
    /// the defect class #181 removed — and the first draft of THIS doc line
    /// did exactly that, claiming the decode path answers `BadRequest`.
    UnknownVerb,
    Unauthorized,
    BadRequest,
    Internal,
    /// A permitted response that exceeds the frame budget — delivery refused, never truncated.
    TooLarge,
    /// An enumerated term the daemon decided and PERMITTED, but whose behaviour
    /// is not built. Returned ONLY after a Permit — a denied caller receives
    /// `Unauthorized` and learns nothing about implementation state (#67 D7).
    /// EMITTED NOWHERE since the 2026-09-02 wire ruling (#181): a permitted
    /// unbuilt term now answers `Unauthorized` like every refusal — build
    /// state is not a wire disclosure on any path. Dead, kept additive, same
    /// honest-record treatment as `UnknownVerb` below.
    NotImplemented,
    ReplyUnusable(ReplyDefect),
    /// A permitted board request that was not carried out; the message is [`crate::board_refused_message`].
    BoardRefused(crate::BoardDefect),
    /// The exchange could not be attempted for lack of capacity: the Egress
    /// Daemon was at capacity, restarting or down, or the daemon's own egress
    /// budget was spent. Nothing left the host. Availability is not
    /// confidential, so it is named (#321).
    EgressUnavailable,
    /// The asked path is on a `sensitive.yaml` list, whether or not it exists.
    /// The message is [`protected_message`]; a client never shows it to the model.
    Protected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoError {
    pub code: ProtoErrCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::large_enum_variant)]
pub enum RespResult {
    Ok(Payload),
    Err(ProtoError),
}

pub fn admits(declared: FrameClass, verb: &Verb) -> bool {
    class_of(verb) == declared
}

/// Whether `verb` is held to the task request cap rather than the prompt request cap.
pub fn takes_task_request_cap(verb: &Verb) -> bool {
    match verb {
        Verb::TaskSubmit { .. } | Verb::TaskAdd { .. } => true,
        Verb::ToolInvoke { .. } => {
            crate::tool::kernel_tool_of(verb) == Some(crate::KernelTool::TaskAgent)
        }
        Verb::Ping
        | Verb::Whoami
        | Verb::ToolCatalog { .. }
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
        | Verb::WebFetch { .. }
        | Verb::WebSearch { .. }
        | Verb::ToolForms { .. }
        | Verb::ToolRun { .. }
        | Verb::ToolReattach { .. } => false,
    }
}

/// Whether a person's reply to `verb` carries their board's unseen count: the requests a
/// person types, not the ones a client polls.
pub fn carries_board_unseen(verb: &Verb) -> bool {
    matches!(
        verb,
        Verb::SessionNew { .. }
            | Verb::TaskSubmit { .. }
            | Verb::TaskAdd { .. }
            | Verb::TaskStatus { .. }
            | Verb::TaskStop { .. }
            | Verb::TaskDrop { .. }
    ) || crate::tool::kernel_tool_of(verb) == Some(crate::KernelTool::TaskAgent)
}

pub fn class_of(verb: &Verb) -> FrameClass {
    match verb {
        Verb::ToolInvoke { .. } => crate::tool::kernel_tool_of(verb)
            .map_or(FrameClass::Prompt, |tool| tool.signature().class),
        Verb::SessionPrompt { .. }
        | Verb::TaskSubmit { .. }
        | Verb::TaskAdd { .. }
        | Verb::TaskReport { .. }
        | Verb::TaskClaim { .. }
        | Verb::TaskCollect { .. }
        | Verb::BoardPost { .. }
        | Verb::BoardRead { .. }
        | Verb::BoardList { .. }
        | Verb::ToolRun { .. } => FrameClass::Prompt,
        Verb::SessionNew { .. }
        | Verb::WebFetch { .. }
        | Verb::WebSearch { .. }
        | Verb::Read { .. }
        | Verb::FsWrite { .. }
        | Verb::FsDelete { .. }
        | Verb::FsMove
        | Verb::FsList { .. }
        | Verb::FsStat { .. }
        | Verb::FsMkdir { .. }
        | Verb::FsLink
        | Verb::FsChmod
        | Verb::FsChown => FrameClass::Attempt,
        Verb::Ping
        | Verb::Whoami
        | Verb::ToolCatalog {}
        | Verb::ToolForms { .. }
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
        | Verb::SessionResume
        | Verb::SessionClose { .. }
        | Verb::SessionDelete { .. }
        | Verb::SessionList { .. }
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
        | Verb::TaskStatus { .. }
        | Verb::TaskList { .. }
        | Verb::TaskStop { .. }
        | Verb::TaskDrop { .. }
        | Verb::StopAll
        | Verb::AgentList { .. }
        | Verb::BoardManage { .. }
        | Verb::ToolReattach { .. } => FrameClass::Control,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub protocol_version: u16,
    pub verb: Verb,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<crate::TaskId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireAttr {
    Str(String),
    Int(i64),
    Bool(bool),
    Set(Vec<String>),
    List(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireObligation {
    pub id: String,
    pub params: std::collections::BTreeMap<String, WireAttr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<crate::TaskSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub protocol_version: u16,
    pub result: RespResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_digest: Option<CatalogDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obligations: Option<Vec<WireObligation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_unseen: Option<crate::BoardUnseen>,
}

impl Response {
    pub fn new(
        protocol_version: u16,
        result: RespResult,
        catalog_digest: Option<CatalogDigest>,
    ) -> Self {
        Self {
            protocol_version,
            result,
            catalog_digest,
            obligations: None,
            board_unseen: None,
        }
    }
}

pub(crate) fn enc<T: Serialize>(v: &T) -> Result<Vec<u8>, ProtoCodecError> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    Ok(buf)
}
pub fn encode_request(r: &Request) -> Result<Vec<u8>, ProtoCodecError> {
    enc(r)
}
/// Encode content-bearing requests without reallocating secret bytes or
/// exceeding the configured frame budget, including the CBOR envelope.
pub fn encode_request_zeroizing(
    r: &Request,
    max_bytes: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoCodecError> {
    let mut buf = zeroize::Zeroizing::new(vec![0; max_bytes]);
    let mut writer = std::io::Cursor::new(buf.as_mut_slice());
    ciborium::into_writer(r, &mut writer).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    let len = writer.position() as usize;
    buf.truncate(len);
    Ok(buf)
}
pub fn encode_response(r: &Response) -> Result<Vec<u8>, ProtoCodecError> {
    if let RespResult::Ok(payload) = &r.result {
        match payload {
            Payload::Whoami(v) => released(v),
            Payload::Status(v) => released(v),
            Payload::SubjectList(v) => released(v),
            Payload::Baseline(v) => released(v),
            Payload::Containment(v) => released(v),
            Payload::ConversationOpened(v) | Payload::ConversationClosed(v) => released(v),
            Payload::ConversationList(v) => released(v),
            Payload::Stat(v) => released(v),
            Payload::ListGrant(v) => released(v),
            Payload::TaskAccepted(v) | Payload::TaskState(v) | Payload::TaskAcknowledged(v) => {
                released(v)
            }
            Payload::StoppedAll(v) => released(v),
            Payload::TaskList(v) => released(v),
            Payload::TaskReports(v) => released(v),
            Payload::TaskDelivered(v) => released(v),
            Payload::TaskFollowUps(v) => released(v),
            Payload::Agents(v) => released(v),
            Payload::HeldTasks(v) => released(v),
            Payload::HeldReleased(v) => released(v),
            Payload::Incidents(v) => released(v),
            Payload::Notices(v) => released(v),
            Payload::NoticeAcknowledged(v) => released(v),
            Payload::CertRevoked(v) => released(v),
            Payload::BoardSettings(v) => released(v),
            Payload::BoardCleared(v) => released(v),
            Payload::Pong | Payload::ListContinue | Payload::TaskIdle | Payload::BoardSeen => {}
            // Already rendered through maknae_config::effective_view's classifier.
            Payload::ConfigView(_) => {}
            // The id the caller named on session.delete (#170).
            Payload::ConversationDeleted { conversation } => {
                let _: &&crate::ConversationId = &conversation;
            }
            // Per-request grant scope, outside this trait (#291).
            Payload::MutationAttempt(_) => {}
            // Content whose release is decided by its own verb's Permit.
            Payload::PromptReply(_)
            | Payload::ToolCatalog(_)
            | Payload::ToolForms(_)
            | Payload::BoardPosted(_)
            | Payload::BoardPage(_)
            | Payload::BoardListing(_) => {}
            Payload::ToolPermitted { pull } => {
                let _: &&Option<crate::ProxyIdentityHex> = &pull;
            }
            Payload::ToolPermittedProxy { identity, pull } => {
                let _: &&crate::ProxyIdentityHex = &identity;
                let _: &&crate::ProxyIdentityHex = &pull;
            }
            Payload::RunCredentials { own_forge } => {
                let _: &&Option<crate::run_order::OwnForge> = &own_forge;
            }
            Payload::RunStarted {
                invocation,
                release,
            } => {
                let _: &&crate::InvocationId = &invocation;
                let _: &&crate::run_order::Release = &release;
            }
            Payload::WebPermitted {
                identity,
                proxy,
                url,
                max_bytes,
                deadline_ms,
            } => {
                let _: &&crate::ProxyIdentityHex = &identity;
                let _: &&std::net::SocketAddr = &proxy;
                let _: &&SecretText = &url;
                let _: &&u64 = &max_bytes;
                let _: &&u64 = &deadline_ms;
            }
        }
    }
    enc(r)
}

pub fn encode_mutation_report(r: &crate::MutationReport) -> Result<Vec<u8>, ProtoCodecError> {
    enc(r)
}
pub fn encode_mutation_ack(r: &crate::MutationAck) -> Result<Vec<u8>, ProtoCodecError> {
    enc(r)
}

fn decode_followup<T: serde::de::DeserializeOwned>(mut bytes: &[u8]) -> Result<T, ProtoCodecError> {
    let value =
        ciborium::from_reader(&mut bytes).map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    if !bytes.is_empty() {
        return Err(ProtoCodecError::Decode(
            "trailing mutation frame data".into(),
        ));
    }
    Ok(value)
}
pub fn decode_mutation_report(bytes: &[u8]) -> Result<crate::MutationReport, ProtoCodecError> {
    decode_followup(bytes)
}
pub fn decode_mutation_ack(bytes: &[u8]) -> Result<crate::MutationAck, ProtoCodecError> {
    decode_followup(bytes)
}
pub fn encode_list_chunk(c: &crate::ListChunk) -> Result<Vec<u8>, ProtoCodecError> {
    enc(c)
}
pub fn decode_list_chunk(bytes: &[u8]) -> Result<crate::ListChunk, ProtoCodecError> {
    decode_followup(bytes)
}
/// Encode into a pre-sized zeroizing buffer. Pre-sizing prevents realloc from leaving
/// un-zeroized partial copies of content in freed heap, so `capacity` must be at least
/// the encoded size; a caller that counts the response first passes that exact size.
pub fn encode_response_zeroizing(
    r: &Response,
    capacity: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoCodecError> {
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    ciborium::into_writer(r, &mut *buf).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    Ok(buf)
}
/// Encode a request into a zeroizing buffer. The codec lives here, with the
/// rest of the wire, so `maknae-kernel` needs no CBOR dependency of its own —
/// a new dependency in the TCB is a security decision, not a convenience.
///
/// BOUNDED and PREALLOCATED on `encode_request_zeroizing`'s precedent — the
/// fixed `max_bytes` buffer written through a `Cursor`, not the
/// `capacity`-hinted growable `Vec` of `encode_response_zeroizing`, which is
/// the weaker discipline and is the function this one directly follows in the
/// file — and for the reason [`crate::EGRESS_REQUEST_FRAME_ENCODE_BYTES`]
/// records: this buffer carries kernel-served file content once a step's
/// `Tool` turns ride the frame, and the growing `Vec` it replaces freed a
/// partly-written copy of that content on every realloc. A frame that will
/// not fit in `max_bytes` is an [`ProtoCodecError::Encode`], never a silent
/// growth — and, at every caller, a PRE-SEND failure.
pub fn encode_egress_frame(
    r: &crate::EgressFrame,
    max_bytes: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoCodecError> {
    let mut buf = zeroize::Zeroizing::new(vec![0; max_bytes]);
    let mut writer = std::io::Cursor::new(buf.as_mut_slice());
    ciborium::into_writer(r, &mut writer).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    let len = writer.position() as usize;
    buf.truncate(len);
    Ok(buf)
}

/// How many bytes [`encode_egress_frame`] will produce, WITHOUT
/// producing them (#241, codex round 2 item C).
///
/// A counting `io::Write` sink: ciborium serializes through it exactly as it
/// would to a real buffer, and every byte is added to a total and discarded.
/// No allocation holds frame content at any point, so this is safe to run on a
/// frame far too large to encode — which is the whole purpose.
///
/// **Why the kernel needs it.** The frame cap is refused by the KERNEL, with
/// an operator-readable message naming the measured size and the cap
/// (`egress_socket.rs`). With a fixed encode buffer that refusal was reachable
/// only while the frame fit the buffer: anything further over died inside the
/// encoder as an opaque `failed to write whole buffer`, with no size, no cap
/// and no operator line. Measuring first makes the kernel's own refusal what
/// EVERY over-cap frame meets, and removes the headroom the buffer needed to
/// avoid shadowing it.
pub fn egress_frame_encoded_len(r: &crate::EgressFrame) -> Result<usize, ProtoCodecError> {
    /// Counts, stores nothing. Not `io::sink()`, which discards without
    /// reporting, and not a `Vec`, which would hold the content this exists
    /// to avoid allocating.
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    ciborium::into_writer(r, &mut counter).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    Ok(counter.0)
}

pub fn decode_egress_frame(b: &[u8]) -> Result<crate::EgressFrame, ProtoCodecError> {
    ciborium::from_reader(b).map_err(|e| ProtoCodecError::Decode(e.to_string()))
}

/// Encode a reply into a zeroizing buffer, BOUNDED and PREALLOCATED on
/// `encode_egress_frame`'s precedent — the fixed `max_bytes` buffer
/// through a `Cursor`, not `encode_response_zeroizing`'s growable
/// `Vec::with_capacity` form — and for the reason
/// [`crate::EGRESS_REPLY_FRAME_ENCODE_BYTES`] records (#241, codex round 2
/// item B): a reply carries whatever kernel-served content the model quoted
/// back, and the growing `Vec` this replaces freed a partly-written copy of it
/// on every realloc. A reply that will not fit in `max_bytes` is a
/// [`ProtoCodecError::Encode`] — never a panic, never a silent growth — and at
/// its one production caller it is a pre-write failure: the deputy has read
/// nothing to the kernel yet.
pub fn encode_egress_socket_reply(
    r: &crate::EgressSocketReply,
    max_bytes: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoCodecError> {
    let mut buf = zeroize::Zeroizing::new(vec![0; max_bytes]);
    let mut writer = std::io::Cursor::new(buf.as_mut_slice());
    ciborium::into_writer(r, &mut writer).map_err(|e| ProtoCodecError::Encode(e.to_string()))?;
    let len = writer.position() as usize;
    buf.truncate(len);
    Ok(buf)
}

pub fn decode_egress_socket_reply(b: &[u8]) -> Result<crate::EgressSocketReply, ProtoCodecError> {
    ciborium::from_reader(b).map_err(|e| ProtoCodecError::Decode(e.to_string()))
}

pub fn decode_request(b: &[u8]) -> Result<Request, ProtoCodecError> {
    let r: Request =
        ciborium::from_reader(b).map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    if r.protocol_version != PROTOCOL_VERSION {
        return Err(ProtoCodecError::UnsupportedVersion(r.protocol_version));
    }
    Ok(r)
}
pub fn decode_response(b: &[u8]) -> Result<Response, ProtoCodecError> {
    let r: Response =
        ciborium::from_reader(b).map_err(|e| ProtoCodecError::Decode(e.to_string()))?;
    if r.protocol_version != PROTOCOL_VERSION {
        return Err(ProtoCodecError::UnsupportedVersion(r.protocol_version));
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_reply_defect_has_its_kebab_name() {
        let names: Vec<&str> = ReplyDefect::ALL.iter().map(|d| d.name()).collect();
        assert_eq!(
            names,
            [
                "malformed",
                "no-choices",
                "empty",
                "reasoning-only",
                "token-limit",
                "unknown-tool",
                "over-bound",
                "provider-auth",
                "provider-rate-limit",
                "provider-rejected",
                "provider-error",
            ]
        );
    }

    #[test]
    fn the_wire_spelling_of_a_reply_defect_is_its_name() {
        for d in ReplyDefect::ALL {
            let mut buf = Vec::new();
            ciborium::into_writer(&d, &mut buf).unwrap();
            let v: ciborium::Value = ciborium::from_reader(buf.as_slice()).unwrap();
            assert_eq!(v.as_text(), Some(d.name()), "{d:?}");
        }
    }

    #[test]
    fn a_status_maps_to_its_closed_class() {
        for (code, want) in [
            (401, ReplyDefect::ProviderAuth),
            (403, ReplyDefect::ProviderAuth),
            (429, ReplyDefect::ProviderRateLimit),
            (400, ReplyDefect::ProviderRejected),
            (404, ReplyDefect::ProviderRejected),
            (499, ReplyDefect::ProviderRejected),
            (500, ReplyDefect::ProviderError),
            (503, ReplyDefect::ProviderError),
            (302, ReplyDefect::ProviderError),
            (600, ReplyDefect::ProviderError),
        ] {
            assert_eq!(ReplyDefect::from_status(code), want, "{code}");
        }
    }

    #[test]
    fn egress_unavailable_round_trips() {
        let resp = Response::new(
            PROTOCOL_VERSION,
            RespResult::Err(ProtoError {
                code: ProtoErrCode::EgressUnavailable,
                message: EGRESS_UNAVAILABLE_MESSAGE.into(),
            }),
            None,
        );
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let back: Response = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back, resp);
    }

    #[test]
    fn protected_round_trips_with_its_list_and_entry() {
        let resp = Response::new(
            PROTOCOL_VERSION,
            RespResult::Err(ProtoError {
                code: ProtoErrCode::Protected,
                message: protected_message(HOST_SENSITIVE_LIST, "~/.ssh/**"),
            }),
            None,
        );
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let back: Response = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back, resp);
        let RespResult::Err(e) = back.result else {
            unreachable!()
        };
        assert_eq!(
            protected_parts(&e.message),
            Some((HOST_SENSITIVE_LIST, "~/.ssh/**"))
        );
        assert_eq!(
            protected_parts(&protected_message(PERSONAL_SENSITIVE_LIST, "/a: b")),
            Some((PERSONAL_SENSITIVE_LIST, "/a: b"))
        );
        assert_eq!(protected_parts("not authorized"), None);
        assert_eq!(protected_parts("/elsewhere.yaml: ~/.ssh/**"), None);
    }

    #[test]
    fn reply_unusable_round_trips_for_every_defect() {
        for d in ReplyDefect::ALL {
            let resp = Response::new(
                PROTOCOL_VERSION,
                RespResult::Err(ProtoError {
                    code: ProtoErrCode::ReplyUnusable(d),
                    message: REPLY_UNUSABLE_MESSAGE.into(),
                }),
                None,
            );
            let mut buf = Vec::new();
            ciborium::into_writer(&resp, &mut buf).unwrap();
            let back: Response = ciborium::from_reader(&buf[..]).unwrap();
            assert_eq!(back, resp, "{d:?}");
        }
    }

    #[test]
    fn a_board_refusal_round_trips_for_each_defect() {
        use crate::{board_refused_message, BoardDefect};
        let messages: Vec<&str> = BoardDefect::ALL
            .iter()
            .map(|d| board_refused_message(*d))
            .collect();
        assert_eq!(
            messages,
            [
                "try again",
                "outcome unknown",
                "board full",
                "author at cap",
                "no such post"
            ]
        );
        for d in BoardDefect::ALL {
            let resp = Response::new(
                PROTOCOL_VERSION,
                RespResult::Err(ProtoError {
                    code: ProtoErrCode::BoardRefused(d),
                    message: board_refused_message(d).into(),
                }),
                None,
            );
            let mut buf = Vec::new();
            ciborium::into_writer(&resp, &mut buf).unwrap();
            let back: Response = ciborium::from_reader(&buf[..]).unwrap();
            assert_eq!(back, resp, "{d:?}");
        }
    }

    fn status(kernel_graph: Option<(u64, String)>) -> Response {
        Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::Status(StatusView {
                version: "v".into(),
                protocol_version: PROTOCOL_VERSION,
                listener: "/run/maknae.sock".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
                plane_key: None,
                kernel_graph_revision: kernel_graph.as_ref().map(|k| k.0),
                kernel_graph_anchor: kernel_graph.map(|k| k.1),
                identity_problem_counts: vec![],
                baseline_pending: vec![],
                identity_sync: vec![],
                containment: vec![],
                control: vec![],
                liveness: vec![],
                incidents: 0,
                notices: 0,
                external: vec![],
                internal: vec![],
            })),
            None,
        )
    }

    #[test]
    fn a_status_round_trips_with_and_without_the_kernel_graph() {
        for kg in [None, Some((7, "verified".to_string()))] {
            let r = status(kg);
            assert_eq!(decode_response(&encode_response(&r).unwrap()).unwrap(), r);
        }
    }

    #[derive(Serialize, Deserialize)]
    struct OldStatusView {
        version: String,
        protocol_version: u16,
        listener: String,
        authz_backend: String,
        classification_policy: String,
    }

    #[derive(Serialize, Deserialize)]
    struct OldRoleBinding {
        role: String,
        members: Vec<String>,
    }

    #[test]
    fn a_subject_entry_decodes_across_old_and_new_readers() {
        let mut bytes = Vec::new();
        ciborium::into_writer(
            &OldRoleBinding {
                role: "user".into(),
                members: vec!["uid:1001".into(), "uid:1002".into()],
            },
            &mut bytes,
        )
        .unwrap();
        let new: RoleBindingView = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(
            new,
            RoleBindingView {
                role: "user".into(),
                members: vec!["uid:1001".into(), "uid:1002".into()],
                uid: None,
                label: String::new(),
                state: String::new(),
                agent: None,
                principal: false,
            }
        );
        let entry = RoleBindingView {
            role: "adversary".into(),
            members: vec!["uid:666".into()],
            uid: Some(666),
            label: "uid 666 (mallory)".into(),
            state: "contained (carried forward)".into(),
            agent: None,
            principal: false,
        };
        let mut new_bytes = Vec::new();
        ciborium::into_writer(&entry, &mut new_bytes).unwrap();
        let old: OldRoleBinding = ciborium::from_reader(new_bytes.as_slice()).unwrap();
        assert_eq!(
            (old.role.as_str(), old.members),
            ("adversary", vec!["uid:666".to_string()])
        );
        let mut plain = Vec::new();
        ciborium::into_writer(&entry, &mut plain).unwrap();
        let fields: ciborium::Value = ciborium::from_reader(plain.as_slice()).unwrap();
        assert!(
            !format!("{fields:?}").contains("agent"),
            "an absent agent is not written"
        );
        assert!(
            !format!("{fields:?}").contains("principal"),
            "a non-principal is not marked"
        );
        let agent = RoleBindingView {
            agent: Some("hobi".into()),
            ..entry.clone()
        };
        let principal = RoleBindingView {
            principal: true,
            ..entry.clone()
        };
        let r = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::SubjectList(vec![entry, agent, principal])),
            None,
        );
        assert_eq!(decode_response(&encode_response(&r).unwrap()).unwrap(), r);
    }

    #[test]
    fn a_status_with_identity_problem_counts_round_trips() {
        let mut r = status(Some((7, "verified".into())));
        if let RespResult::Ok(Payload::Status(s)) = &mut r.result {
            s.identity_problem_counts = vec!["unbound_conflict=2".into(), "released=1".into()];
        }
        assert_eq!(decode_response(&encode_response(&r).unwrap()).unwrap(), r);
    }

    #[test]
    fn a_status_without_the_problems_key_decodes_empty_and_an_older_reader_ignores_it() {
        let mut bytes = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: PROTOCOL_VERSION,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut bytes,
        )
        .unwrap();
        let view: StatusView = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert!(view.identity_problem_counts.is_empty());
        let mut new = Vec::new();
        ciborium::into_writer(
            &StatusView {
                identity_problem_counts: vec!["unresolved=1".into()],
                ..view
            },
            &mut new,
        )
        .unwrap();
        let old: OldStatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(old.classification_policy, "US");
    }

    #[test]
    fn status_view_baseline_pending_is_additive() {
        let mut bytes = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: PROTOCOL_VERSION,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut bytes,
        )
        .unwrap();
        let view: StatusView = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(view.baseline_pending, Vec::<String>::new());
        assert_eq!(view.identity_sync, Vec::<String>::new());
        let mut new = Vec::new();
        ciborium::into_writer(
            &StatusView {
                baseline_pending: vec!["baseline: 1 pending (restart)".into()],
                identity_sync: vec!["unsynced=1".into(), "conflict=0".into()],
                ..view
            },
            &mut new,
        )
        .unwrap();
        let old: OldStatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(old.listener, "l");
        let back: StatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(back.baseline_pending, vec!["baseline: 1 pending (restart)"]);
        assert_eq!(back.identity_sync, vec!["unsynced=1", "conflict=0"]);
    }

    #[test]
    fn a_baseline_payload_round_trips() {
        let r = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::Baseline(BaselineView {
                source: "root-file".into(),
                hash: "ab".repeat(32),
                state: "pending".into(),
                apply: "live".into(),
                changes: vec!["principal.uid: 1000 -> 1001".into()],
            })),
            None,
        );
        assert_eq!(decode_response(&encode_response(&r).unwrap()).unwrap(), r);
    }

    #[test]
    fn a_status_from_a_daemon_without_the_kernel_graph_key_decodes_as_none() {
        let mut bytes = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: PROTOCOL_VERSION,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut bytes,
        )
        .unwrap();
        let view: StatusView = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(view.kernel_graph_revision, None);
        assert_eq!(view.kernel_graph_anchor, None);
        assert_eq!(view.classification_policy, "US");
    }

    #[test]
    fn a_prompt_carries_its_reply_cap_only_when_set_and_the_cap_is_bounded() {
        let with = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::SessionPrompt {
                conversation: "c".into(),
                turns: vec![],
                output_tokens: Some(4096),
                choice: None,
            },
        };
        let bytes = encode_request(&with).unwrap();
        assert_eq!(decode_request(&bytes).unwrap().verb, with.verb);
        let without = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::SessionPrompt {
                conversation: "c".into(),
                turns: vec![],
                output_tokens: None,
                choice: None,
            },
        };
        assert!(!encode_request(&without)
            .unwrap()
            .windows(13)
            .any(|w| w == b"output_tokens"));
        assert!(output_tokens_is_acceptable(1) && output_tokens_is_acceptable(MAX_CONTEXT_TOKENS));
        assert!(
            !output_tokens_is_acceptable(0) && !output_tokens_is_acceptable(MAX_CONTEXT_TOKENS + 1)
        );
    }

    #[test]
    fn a_reply_carries_usage_only_when_reported() {
        let r = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![],
            usage: Some(Usage {
                prompt_tokens: 7,
                completion_tokens: None,
            }),
        };
        let bytes = encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::PromptReply(r.clone())),
            None,
        ))
        .unwrap();
        let RespResult::Ok(Payload::PromptReply(back)) = decode_response(&bytes).unwrap().result
        else {
            panic!()
        };
        assert_eq!(back, r);
        let none = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![],
            usage: None,
        };
        let bytes = encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::PromptReply(none)),
            None,
        ))
        .unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"usage"));
    }

    #[test]
    fn a_reply_carries_menu_bytes_only_when_a_menu_rode_the_frame() {
        let encode = |r: &PromptReply| {
            encode_response(&Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::PromptReply(r.clone())),
                None,
            ))
            .unwrap()
        };
        let mut r = PromptReply {
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![],
            usage: None,
            menu_bytes: 0,
        };
        assert!(!encode(&r).windows(10).any(|w| w == b"menu_bytes"));
        r.menu_bytes = 4_242;
        let RespResult::Ok(Payload::PromptReply(back)) =
            decode_response(&encode(&r)).unwrap().result
        else {
            panic!()
        };
        assert_eq!(back, r);
    }

    #[test]
    fn a_paged_read_round_trips_and_an_unpaged_one_omits_the_field() {
        let page = PageRequest {
            offset_line: 42,
            limit_lines: 2000,
            column: 65_536,
        };
        let paged = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::Read {
                path: "/h/f".into(),
                conversation: None,
                page: Some(page),
            },
        };
        let bytes = encode_request(&paged).unwrap();
        assert_eq!(decode_request(&bytes).unwrap().verb, paged.verb);
        let plain = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::Read {
                path: "/h/f".into(),
                conversation: None,
                page: None,
            },
        };
        let bytes = encode_request(&plain).unwrap();
        assert!(!bytes.windows(4).any(|w| w == b"page"));
        assert_eq!(decode_request(&bytes).unwrap().verb, plain.verb);
    }

    #[test]
    fn a_page_request_needs_a_first_line_and_a_line_count() {
        let ok = PageRequest {
            offset_line: 1,
            limit_lines: 1,
            column: 0,
        };
        assert!(page_request_is_acceptable(&ok));
        assert!(!page_request_is_acceptable(&PageRequest {
            offset_line: 0,
            ..ok
        }));
        assert!(!page_request_is_acceptable(&PageRequest {
            limit_lines: 0,
            ..ok
        }));
        assert!(page_request_is_acceptable(&WHOLE_FILE));
        assert_eq!(
            WHOLE_FILE,
            PageRequest {
                offset_line: 1,
                limit_lines: u32::MAX,
                column: 0
            }
        );
    }

    #[test]
    fn request_secret_encoding_enforces_actual_frame_limit() {
        let request = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::SessionPrompt {
                conversation: "frame-limit".into(),
                turns: vec![Turn::User {
                    content: vec![text("frame-limit-sentinel")],
                }],
                output_tokens: None,
                choice: None,
            },
        };
        let expected = encode_request(&request).unwrap();
        let encoded = encode_request_zeroizing(&request, expected.len()).unwrap();
        assert_eq!(&*encoded, &expected);
        assert_eq!(decode_request(&encoded).unwrap(), request);
        assert!(encode_request_zeroizing(&request, expected.len() - 1).is_err());
        assert!(encode_request_zeroizing(&request, 0).is_err());
    }
    use super::*;

    #[test]
    fn a_write_request_carries_its_length_and_never_its_content() {
        let request = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::FsWrite {
                path: "/p".into(),
                content_length: 365,
                mode: crate::WriteMode::Existing,
                conversation: None,
            },
        };
        let encoded = encode_request(&request).unwrap();
        let value: ciborium::Value = ciborium::from_reader(encoded.as_slice()).unwrap();
        let rendered = format!("{value:?}");
        assert!(rendered.contains("\"content_length\""), "{rendered}");
        assert!(!rendered.contains("\"content\""), "{rendered}");
        assert_eq!(decode_request(&encoded).unwrap(), request);
    }

    #[test]
    fn a_writes_conversation_is_omitted_when_none_and_round_trips_when_set() {
        let write = |conversation: Option<&str>| Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::FsWrite {
                path: "/p".into(),
                content_length: 1,
                mode: crate::WriteMode::Existing,
                conversation: conversation.map(str::to_string),
            },
        };
        let none = encode_request(&write(None)).unwrap();
        assert!(!none.windows(12).any(|w| w == b"conversation"));
        assert_eq!(decode_request(&none).unwrap(), write(None));
        let some = encode_request(&write(Some("conv-265"))).unwrap();
        assert_eq!(decode_request(&some).unwrap(), write(Some("conv-265")));
    }

    #[test]
    fn stat_returns_size_mtime_and_kind_only() {
        let reply = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::Stat(StatView {
                size: 161,
                mtime_secs: -2,
                kind: StatKind::Symlink,
            })),
            None,
        );
        let encoded = encode_response(&reply).unwrap();
        assert_eq!(decode_response(&encoded).unwrap(), reply);
        let value: ciborium::Value = ciborium::from_reader(encoded.as_slice()).unwrap();
        let field = |m: &ciborium::Value, k: &str| -> ciborium::Value {
            m.as_map()
                .unwrap()
                .iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| panic!("no {k} in {m:?}"))
        };
        let stat = field(&field(&field(&value, "result"), "Ok"), "Stat");
        let mut keys: Vec<_> = stat
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_text().unwrap().to_string())
            .collect();
        keys.sort();
        assert_eq!(keys, ["kind", "mtime_secs", "size"]);
        for kind in [
            StatKind::File,
            StatKind::Directory,
            StatKind::Symlink,
            StatKind::Other,
        ] {
            let reply = Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::Stat(StatView {
                    size: 0,
                    mtime_secs: 0,
                    kind,
                })),
                None,
            );
            assert_eq!(
                decode_response(&encode_response(&reply).unwrap()).unwrap(),
                reply
            );
        }
    }

    #[test]
    fn a_listings_cursor_and_conversation_are_omitted_when_none_and_round_trip_when_set() {
        let list = |after: Option<&str>, conversation: Option<&str>| Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::FsList {
                path: "/p".into(),
                after: after.map(str::to_string),
                conversation: conversation.map(str::to_string),
            },
        };
        let none = encode_request(&list(None, None)).unwrap();
        assert!(!none.windows(5).any(|w| w == b"after"));
        assert!(!none.windows(12).any(|w| w == b"conversation"));
        assert_eq!(decode_request(&none).unwrap(), list(None, None));
        let some = encode_request(&list(Some("b-161"), Some("conv-161"))).unwrap();
        assert_eq!(
            decode_request(&some).unwrap(),
            list(Some("b-161"), Some("conv-161"))
        );
        assert_eq!(class_of(&list(None, None).verb), FrameClass::Attempt);
    }

    #[test]
    fn a_list_chunk_and_a_list_grant_round_trip_and_the_grant_has_no_total() {
        let entry = |name: &str, dir: bool| crate::ListEntry {
            name: name.into(),
            dir,
        };
        let chunk = crate::ListChunk {
            entries: vec![entry("a-161", false), entry("b-161", true)],
            last: true,
            dropped: 2,
            unlisted: false,
            vanished: 0,
        };
        let bytes = encode_list_chunk(&chunk).unwrap();
        assert_eq!(decode_list_chunk(&bytes).unwrap(), chunk);
        assert!(!bytes.windows(8).any(|w| w == b"unlisted"));
        let without: ciborium::Value = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("entries".into()),
                ciborium::Value::Array(vec![]),
            ),
            (
                ciborium::Value::Text("last".into()),
                ciborium::Value::Bool(true),
            ),
            (
                ciborium::Value::Text("dropped".into()),
                ciborium::Value::Integer(0.into()),
            ),
        ]);
        let mut older = Vec::new();
        ciborium::into_writer(&without, &mut older).unwrap();
        assert_eq!(
            decode_list_chunk(&older).unwrap().vanished,
            0,
            "a chunk without vanished decodes as none"
        );
        let unlisted = crate::ListChunk {
            entries: Vec::new(),
            last: true,
            dropped: 0,
            unlisted: true,
            vanished: 0,
        };
        assert_eq!(
            decode_list_chunk(&encode_list_chunk(&unlisted).unwrap()).unwrap(),
            unlisted
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_list_chunk(&trailing).is_err());
        let grant = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::ListGrant(crate::ListGrant {
                entries: vec![entry("b-161", true)],
                truncated: true,
            })),
            None,
        );
        let encoded = encode_response(&grant).unwrap();
        assert_eq!(decode_response(&encoded).unwrap(), grant);
        let value: ciborium::Value = ciborium::from_reader(encoded.as_slice()).unwrap();
        let ok = value.as_map().unwrap()[1].1.as_map().unwrap()[0].1.clone();
        let listed = ok.as_map().unwrap()[0].1.clone();
        let mut keys: Vec<_> = listed
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_text().unwrap().to_string())
            .collect();
        keys.sort();
        assert_eq!(keys, ["entries", "truncated"]);
        let more = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::ListContinue),
            None,
        );
        assert_eq!(
            decode_response(&encode_response(&more).unwrap()).unwrap(),
            more
        );
        assert_eq!(
            (crate::LIST_RELEASE_MAX, crate::LIST_RECEIVE_MAX),
            (1024, 65_536)
        );
    }

    #[test]
    fn a_stats_conversation_is_omitted_when_none_and_round_trips_when_set() {
        let stat = |conversation: Option<&str>| Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::FsStat {
                path: "/p".into(),
                conversation: conversation.map(str::to_string),
            },
        };
        let none = encode_request(&stat(None)).unwrap();
        assert!(!none.windows(12).any(|w| w == b"conversation"));
        assert_eq!(decode_request(&none).unwrap(), stat(None));
        let some = encode_request(&stat(Some("conv-161"))).unwrap();
        assert_eq!(decode_request(&some).unwrap(), stat(Some("conv-161")));
        assert_eq!(class_of(&stat(None).verb), FrameClass::Attempt);
    }

    #[test]
    fn a_mkdirs_and_a_deletes_conversation_is_omitted_when_none_and_round_trips_when_set() {
        let request = |verb: Verb| Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb,
        };
        let mkdir = |conversation: Option<&str>| {
            request(Verb::FsMkdir {
                path: "/p/q".into(),
                parents: true,
                components: vec!["q".into()],
                conversation: conversation.map(str::to_string),
            })
        };
        let delete = |conversation: Option<&str>| {
            request(Verb::FsDelete {
                path: "/p/q".into(),
                recursive: true,
                conversation: conversation.map(str::to_string),
            })
        };
        for build in [&mkdir as &dyn Fn(Option<&str>) -> Request, &delete] {
            let none = encode_request(&build(None)).unwrap();
            assert!(!none.windows(12).any(|w| w == b"conversation"));
            assert_eq!(decode_request(&none).unwrap(), build(None));
            let some = encode_request(&build(Some("conv-660"))).unwrap();
            assert!(some.windows(12).any(|w| w == b"conversation"));
            assert_eq!(decode_request(&some).unwrap(), build(Some("conv-660")));
            assert_eq!(class_of(&build(None).verb), FrameClass::Attempt);
        }
    }

    fn text(s: &str) -> ContentBlock {
        ContentBlock::Text {
            text: SecretText(zeroize::Zeroizing::new(s.to_string())),
        }
    }

    #[test]
    fn session_prompt_round_trips_and_debug_redacts_content() {
        let req = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::SessionPrompt {
                conversation: "conv-1".into(),
                turns: vec![Turn::User {
                    content: vec![text("the secret plan")],
                }],
                output_tokens: None,
                choice: None,
            },
        };
        let bytes = encode_request(&req).unwrap();
        assert_eq!(decode_request(&bytes).unwrap(), req);
        let dbg = format!("{:?}", req.verb);
        assert!(
            !dbg.contains("secret plan"),
            "content leaked through Debug: {dbg}"
        );
        assert!(
            dbg.contains("conv-1") && dbg.contains("<15 bytes>"),
            "{dbg}"
        );
    }

    fn choice() -> ProviderChoice {
        ProviderChoice {
            provider: "openai".into(),
            model: "gpt-5.6-luna".into(),
            key_subpath: "subpath-sentinel/personal".into(),
            key_field: "field-sentinel".into(),
            sealed_key: SealedKey::new(vec![0x5a; crate::SEALED_KEY_MIN_BYTES]).unwrap(),
        }
    }

    #[test]
    fn a_prompt_carries_its_provider_choice_only_when_set() {
        let with = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::SessionPrompt {
                conversation: "c".into(),
                turns: vec![],
                output_tokens: None,
                choice: Some(choice()),
            },
        };
        let bytes = encode_request(&with).unwrap();
        assert!(bytes.windows(6).any(|w| w == b"choice"));
        assert_eq!(decode_request(&bytes).unwrap(), with);
        let without = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::SessionPrompt {
                conversation: "c".into(),
                turns: vec![],
                output_tokens: None,
                choice: None,
            },
        };
        let bytes = encode_request(&without).unwrap();
        assert!(!bytes.windows(6).any(|w| w == b"choice"));
        assert_eq!(decode_request(&bytes).unwrap(), without);
    }

    #[test]
    fn a_provider_choice_debug_prints_only_lengths_and_never_the_key_location() {
        assert_eq!(
            format!("{:?}", choice()),
            "ProviderChoice { provider: <6 bytes>, model: <12 bytes>, \
             key_subpath: \"<omitted>\", key_field: \"<omitted>\", \
             sealed_key: SealedKey(<1598 bytes>) }"
        );
        let verb = Verb::SessionPrompt {
            conversation: "c".into(),
            turns: vec![],
            output_tokens: None,
            choice: Some(choice()),
        };
        let dbg = format!("{verb:?}");
        assert!(
            !dbg.contains("openai")
                && !dbg.contains("gpt-5.6-luna")
                && !dbg.contains("sentinel")
                && !dbg.contains("90, 90"),
            "{dbg}"
        );
    }

    #[test]
    fn secret_text_new_expose_into_inner_and_from_agree() {
        let t = SecretText::new("sentinel-751");
        assert_eq!(t.expose(), "sentinel-751");
        let back = SecretText::from(t.clone().into_inner());
        assert!(back == t);
        assert_eq!(&*back.into_inner(), "sentinel-751");
    }

    #[test]
    fn secret_text_is_a_cbor_text_string_not_a_byte_string() {
        // ACP's `text` is a string; a byte-string would make every ACP peer re-encode.
        let mut buf = Vec::new();
        ciborium::into_writer(&SecretText(zeroize::Zeroizing::new("ab".into())), &mut buf).unwrap();
        assert_eq!(buf, [0x62, b'a', b'b'], "major type 3 (text), length 2");
    }

    #[test]
    fn every_acp_content_block_kind_decodes_and_names_itself() {
        let blocks = vec![
            text("t"),
            ContentBlock::Image {
                data: "AA==".into(),
                mime_type: "image/png".into(),
            },
            ContentBlock::Audio {
                data: "AA==".into(),
                mime_type: "audio/wav".into(),
            },
            ContentBlock::Resource {
                uri: "file:///x".into(),
                text: Some(SecretText(zeroize::Zeroizing::new("body".into()))),
            },
            ContentBlock::ResourceLink {
                uri: "https://x".into(),
                name: "x".into(),
            },
        ];
        assert_eq!(
            blocks.iter().map(ContentBlock::kind).collect::<Vec<_>>(),
            ["text", "image", "audio", "resource", "resource_link"]
        );
        let req = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::SessionPrompt {
                conversation: "c".into(),
                turns: vec![Turn::User { content: blocks }],
                output_tokens: None,
                choice: None,
            },
        };
        let bytes = encode_request(&req).unwrap();
        assert_eq!(decode_request(&bytes).unwrap(), req);
    }

    #[test]
    fn conversation_id_grammar_is_bounded() {
        assert!(conversation_id_is_acceptable("a"));
        assert!(conversation_id_is_acceptable("conv-2026.09.08_x"));
        assert!(conversation_id_is_acceptable(
            &"a".repeat(MAX_CONVERSATION_ID_BYTES)
        ));
        for bad in ["", "has space", "é", "a/b", "a\tb"] {
            assert!(!conversation_id_is_acceptable(bad), "{bad:?}");
        }
        assert!(!conversation_id_is_acceptable(
            &"a".repeat(MAX_CONVERSATION_ID_BYTES + 1)
        ));
    }

    #[test]
    fn prompt_reply_payload_round_trips_and_redacts() {
        let resp = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::PromptReply(PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![text("hi there")],
                usage: None,
            })),
            None,
        );
        let bytes = encode_response(&resp).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), resp);
        assert!(!format!("{resp:?}").contains("hi there"));
    }

    #[test]
    fn the_other_session_verbs_keep_their_unit_encoding_and_the_version_is_one() {
        for (v, name) in [
            (Verb::SessionCancel, &b"SessionCancel"[..]),
            (Verb::SessionUpdate, &b"SessionUpdate"[..]),
        ] {
            let bytes = encode_request(&Request {
                task: None,
                protocol_version: PROTOCOL_VERSION,
                verb: v,
            })
            .unwrap();
            // Unit variants encode as the bare variant-name text string inside the request map.
            assert!(bytes.windows(name.len()).any(|w| w == name));
        }
        assert_eq!(PROTOCOL_VERSION, 1);
    }

    #[test]
    fn no_client_frame_can_name_the_kernel_containment() {
        use ciborium::value::Value;
        for verb in [
            Value::Text("KernelContain".into()),
            Value::Map(vec![(Value::Text("KernelContain".into()), Value::Null)]),
        ] {
            let mut buf = Vec::new();
            ciborium::into_writer(
                &Value::Map(vec![
                    (
                        Value::Text("protocol_version".into()),
                        Value::Integer(1.into()),
                    ),
                    (Value::Text("verb".into()), verb),
                ]),
                &mut buf,
            )
            .unwrap();
            assert!(decode_request(&buf).is_err());
        }
        let mut ok = Vec::new();
        ciborium::into_writer(
            &Value::Map(vec![
                (
                    Value::Text("protocol_version".into()),
                    Value::Integer(1.into()),
                ),
                (Value::Text("verb".into()), Value::Text("Ping".into())),
            ]),
            &mut ok,
        )
        .unwrap();
        assert!(decode_request(&ok).is_ok());
    }

    #[test]
    fn an_unknown_verb_name_fails_to_decode() {
        // Spec §6 test 28: an unknown verb is a codec error, refused before any behaviour.
        // NOT red-first: decode_request already refuses an unknown variant; this pins the obligation.
        use ciborium::value::Value;
        let mut buf = Vec::new();
        ciborium::into_writer(
            &Value::Map(vec![
                (
                    Value::Text("protocol_version".into()),
                    Value::Integer(1.into()),
                ),
                (
                    Value::Text("verb".into()),
                    Value::Text("SessionGhost".into()),
                ),
            ]),
            &mut buf,
        )
        .unwrap();
        assert!(decode_request(&buf).is_err());
    }
    #[test]
    fn mutation_operands_round_trip_without_exposing_content_in_debug() {
        let verbs = [
            Verb::FsWrite {
                path: "/home/u/projects/x".into(),
                content_length: 20,
                mode: crate::WriteMode::CreateExclusive,
                conversation: None,
            },
            Verb::FsDelete {
                path: "/home/u/projects/x".into(),
                recursive: true,
                conversation: None,
            },
            Verb::FsMkdir {
                path: "/home/u/projects/a/b".into(),
                parents: true,
                components: vec!["a".into(), "b".into()],
                conversation: None,
            },
        ];
        for verb in verbs {
            assert!(!format!("{verb:?}").contains("private-mutation-158"));
            let req = Request {
                task: None,
                protocol_version: PROTOCOL_VERSION,
                verb,
            };
            assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
        }
    }

    #[test]
    fn mutation_followups_round_trip_and_refuse_trailing_messages() {
        let id = crate::MutationId {
            session_id: 7,
            intent_seq: 2,
        };
        let report = crate::MutationReport::Finished {
            id,
            next_index: 1,
            outcome: crate::ReportedFinish::Success,
            stopped_at: None,
        };
        let bytes = encode_mutation_report(&report).unwrap();
        assert_eq!(decode_mutation_report(&bytes).unwrap(), report);
        let mut doubled = bytes.clone();
        doubled.extend_from_slice(&bytes);
        assert!(decode_mutation_report(&doubled).is_err());
        assert!(decode_mutation_report(&[0xff]).is_err());
        let ack = crate::MutationAck { id, next_index: 1 };
        let mut bytes = encode_mutation_ack(&ack).unwrap();
        assert_eq!(decode_mutation_ack(&bytes).unwrap(), ack);
        bytes.push(0);
        assert!(decode_mutation_ack(&bytes).is_err());
        assert!(decode_mutation_ack(&[0xff]).is_err());
        let grant = Payload::MutationAttempt(crate::MutationGrant {
            id,
            scope: crate::MutationScope::Exact {
                path: "/home/u/projects/x".into(),
                effect: crate::ReportedEffect::CreatedFile,
            },
            limits: crate::MutationLimits {
                max_effects: 1,
                max_depth: 1,
                deadline_ms: 5000,
                max_bytes: 0,
            },
            label: crate::ObjectLabel {
                level: "UNCLASSIFIED".into(),
                categories: vec![],
            },
        });
        let response = Response::new(PROTOCOL_VERSION, RespResult::Ok(grant), None);
        assert_eq!(
            decode_response(&encode_response(&response).unwrap()).unwrap(),
            response
        );
    }

    #[test]
    fn request_round_trips() {
        let r = Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::Whoami,
        };
        let bytes = encode_request(&r).unwrap();
        let back = decode_request(&bytes).unwrap();
        assert_eq!(back.verb, Verb::Whoami);
        assert_eq!(back.protocol_version, PROTOCOL_VERSION);
    }
    #[test]
    fn response_round_trips() {
        let r = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::Whoami(WhoamiView {
                peer_plane_uri_san: Some("spiffe://d/plane/cli".into()),
                peer_uid: 501,
            })),
            None,
        );
        let bytes = encode_response(&r).unwrap();
        match decode_response(&bytes).unwrap().result {
            RespResult::Ok(Payload::Whoami(w)) => {
                assert_eq!(w.peer_uid, 501);
            }
            _ => panic!("wrong variant"),
        }
    }
    #[test]
    fn decode_rejects_wrong_version() {
        let mut r = Request {
            task: None,
            protocol_version: 999,
            verb: Verb::Ping,
        };
        let bytes = {
            let mut b = Vec::new();
            ciborium::into_writer(&r, &mut b).unwrap();
            b
        };
        assert!(matches!(
            decode_request(&bytes),
            Err(ProtoCodecError::UnsupportedVersion(999))
        ));
        r.protocol_version = PROTOCOL_VERSION; // silence unused-mut on some toolchains
        let _ = r;
    }
    #[test]
    fn decode_response_rejects_wrong_version() {
        let r = Response::new(999, RespResult::Ok(Payload::Pong), None);
        let bytes = {
            let mut b = Vec::new();
            ciborium::into_writer(&r, &mut b).unwrap();
            b
        };
        assert!(matches!(
            decode_response(&bytes),
            Err(ProtoCodecError::UnsupportedVersion(999))
        ));
    }
    #[test]
    fn decode_rejects_malformed_cbor() {
        assert!(matches!(
            decode_request(&[0xff, 0xff, 0xff]),
            Err(ProtoCodecError::Decode(_))
        ));
    }
    #[test]
    fn decode_response_rejects_malformed_cbor() {
        assert!(matches!(
            decode_response(&[0xff, 0xff, 0xff]),
            Err(ProtoCodecError::Decode(_))
        ));
    }

    /// A type whose `Serialize` impl always errors — the only way to exercise
    /// `enc`'s `Encode` branch, since `ciborium::into_writer` never fails for
    /// this crate's own well-formed types.
    struct AlwaysFailsToSerialize;
    impl Serialize for AlwaysFailsToSerialize {
        fn serialize<S: Serializer>(&self, _s: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("deliberate test failure"))
        }
    }
    #[test]
    fn enc_surfaces_serialize_failure_as_encode_error() {
        assert!(matches!(
            enc(&AlwaysFailsToSerialize),
            Err(ProtoCodecError::Encode(_))
        ));
    }
    mod v2 {
        use super::super::*;

        #[test]
        fn read_verb_round_trips_with_path() {
            for conversation in [Some("c1".to_string()), None] {
                let r = Request {
                    task: None,
                    protocol_version: PROTOCOL_VERSION,
                    verb: Verb::Read {
                        path: "/home/op/notes.txt".into(),
                        conversation: conversation.clone(),
                        page: None,
                    },
                };
                let bytes = encode_request(&r).unwrap();
                assert_eq!(
                    bytes.windows(12).any(|w| w == b"conversation"),
                    conversation.is_some()
                );
                let back = decode_request(&bytes).unwrap();
                assert_eq!(
                    back.verb,
                    Verb::Read {
                        path: "/home/op/notes.txt".into(),
                        conversation,
                        page: None,
                    }
                );
            }
        }

        #[test]
        fn too_large_code_round_trips() {
            let r = Response::new(
                PROTOCOL_VERSION,
                RespResult::Err(ProtoError {
                    code: ProtoErrCode::TooLarge,
                    message: "resource too large".into(),
                }),
                None,
            );
            match decode_response(&encode_response(&r).unwrap())
                .unwrap()
                .result
            {
                RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::TooLarge),
                other => panic!("wrong variant: {other:?}"),
            }
        }

        #[test]
        fn adding_read_is_additive_no_version_bump() {
            // #77 stays on wire version 1: PROTOCOL_VERSION is 1, so a pre-#77
            // CLI's Ping (version 1, the unchanged verbs) still decodes on a
            // #77 daemon — no hard break — and the NEW Read verb round-trips at
            // the SAME version.
            assert_eq!(PROTOCOL_VERSION, 1, "no unauthorized wire bump");
            let ping = Request {
                task: None,
                protocol_version: 1,
                verb: Verb::Ping,
            };
            let mut b = Vec::new();
            ciborium::into_writer(&ping, &mut b).unwrap();
            assert_eq!(decode_request(&b).unwrap().verb, Verb::Ping);

            let read = Request {
                task: None,
                protocol_version: 1,
                verb: Verb::Read {
                    path: "/home/op/x".into(),
                    conversation: None,
                    page: None,
                },
            };
            let mut b = Vec::new();
            ciborium::into_writer(&read, &mut b).unwrap();
            assert_eq!(
                decode_request(&b).unwrap().verb,
                Verb::Read {
                    path: "/home/op/x".into(),
                    conversation: None,
                    page: None,
                }
            );
        }

        #[test]
        fn new_baseline_verbs_are_additive_no_version_bump() {
            assert_eq!(PROTOCOL_VERSION, 1, "no unauthorized wire bump");
            for verb in [Verb::Ping, Verb::AdminStatus, Verb::AdminSubjectList] {
                let mut b = Vec::new();
                ciborium::into_writer(
                    &Request {
                        task: None,
                        protocol_version: 1,
                        verb: verb.clone(),
                    },
                    &mut b,
                )
                .unwrap();
                assert_eq!(decode_request(&b).unwrap().verb, verb);
            }
            for verb in [
                Verb::AdminBaselineShow,
                Verb::AdminBaselineAccept {
                    hash: "f".repeat(64),
                },
            ] {
                let b = encode_request(&Request {
                    task: None,
                    protocol_version: 1,
                    verb: verb.clone(),
                })
                .unwrap();
                assert!(b.len() <= crate::frame::CONTROL_REQUEST_MAX);
                assert_eq!(decode_request(&b).unwrap().verb, verb);
            }
        }

        #[test]
        fn a_genuinely_wrong_version_still_refuses_cleanly() {
            // The version guard still exists for a real mismatch (a future
            // deliberate bump, or garbage) — typed, never a panic.
            let req = Request {
                task: None,
                protocol_version: 999,
                verb: Verb::Ping,
            };
            let mut b = Vec::new();
            ciborium::into_writer(&req, &mut b).unwrap();
            assert!(matches!(
                decode_request(&b),
                Err(ProtoCodecError::UnsupportedVersion(999))
            ));
        }

        #[test]
        fn encode_response_zeroizing_carries_content_and_does_not_grow() {
            let content = "a".repeat(1000);
            let r = Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::PromptReply(PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    blocks: vec![ContentBlock::Text {
                        text: SecretText(zeroize::Zeroizing::new(content.clone())),
                    }],
                    tool_calls: vec![],
                    usage: None,
                })),
                None,
            );
            let cap = 1000 + 1024;
            let buf = encode_response_zeroizing(&r, cap).unwrap();
            // Pre-sizing held: no realloc means capacity is exactly what we asked.
            assert_eq!(
                buf.capacity(),
                cap,
                "encode grew the buffer — realloc leaves un-zeroized copies"
            );
            // And the content actually rides inside.
            let back = decode_response(&buf).unwrap();
            match back.result {
                RespResult::Ok(Payload::PromptReply(p)) => assert_eq!(
                    p.blocks,
                    vec![ContentBlock::Text {
                        text: SecretText(zeroize::Zeroizing::new(content))
                    }]
                ),
                other => panic!("wrong variant: {other:?}"),
            }
        }
    }

    // ---- #240a Task 1: tool-call proposals ------------------------------
    // RED before ProposedToolCall exists: these do not compile, which is the
    // correct RED for a type that must be introduced.

    /// The disclosure guard. `PromptReply` derives `Debug`, and that is safe
    /// today ONLY because `ContentBlock::Text.text` is `SecretText`.
    /// `bins/maknae/src/cli.rs:493` formats a `Payload::PromptReply(_)` as
    /// `{p:?}` into an operator-visible protocol-error string, so a derived
    /// `Debug` over a plain `String` would print model-proposed tool-call
    /// arguments — which routinely echo prompt content — to the terminal and
    /// the operator's shell history.
    #[test]
    fn a_proposed_tool_call_debug_redacts_its_arguments() {
        let c = ProposedToolCall {
            form: None,
            name: "read_file".into(),
            call_id: "call_1".into(),
            arguments: SecretText(zeroize::Zeroizing::new(
                "{\"path\":\"/etc/maknae/authz.yaml\"}".into(),
            )),
            refused: None,
        };
        let rendered = format!("{c:?}");
        assert!(
            !rendered.contains("authz.yaml"),
            "tool-call arguments leaked into Debug: {rendered}"
        );
        assert!(
            rendered.contains("bytes"),
            "expected the <N bytes> redaction, got: {rendered}"
        );
        // The whole reply, as the CLI actually renders it.
        let reply = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![c],
            usage: None,
        };
        assert!(!format!("{reply:?}").contains("authz.yaml"));
    }

    #[test]
    fn a_tool_call_reply_round_trips() {
        let reply = PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![ProposedToolCall {
                form: None,
                name: "read_file".into(),
                call_id: "call_1".into(),
                arguments: SecretText(zeroize::Zeroizing::new("{}".into())),
                refused: None,
            }],
            usage: None,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&reply, &mut buf).unwrap();
        let back: PromptReply = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back, reply);
    }

    #[test]
    fn a_tool_call_over_the_arg_bound_is_refused() {
        let c = ProposedToolCall {
            form: None,
            name: "x".into(),
            call_id: "c".into(),
            arguments: SecretText(zeroize::Zeroizing::new(
                "a".repeat(MAX_TOOL_CALL_ARGS_BYTES + 1),
            )),
            refused: None,
        };
        assert!(!proposed_tool_call_is_acceptable(&c));
        let ok = ProposedToolCall {
            arguments: SecretText(zeroize::Zeroizing::new(
                "a".repeat(MAX_TOOL_CALL_ARGS_BYTES),
            )),
            ..c
        };
        assert!(proposed_tool_call_is_acceptable(&ok));
    }

    fn stub(bytes: u64, args: &str) -> ProposedToolCall {
        ProposedToolCall {
            form: None,
            name: "write_file".into(),
            call_id: "c".into(),
            arguments: SecretText(zeroize::Zeroizing::new(args.into())),
            refused: Some(CallRefusal::ArgumentsOverBound { bytes }),
        }
    }

    #[test]
    fn a_stub_is_acceptable_only_with_empty_arguments_and_a_count_over_the_bound() {
        let over = MAX_TOOL_CALL_ARGS_BYTES as u64 + 1;
        assert!(proposed_tool_call_is_acceptable(&stub(over, "")));
        assert!(!proposed_tool_call_is_acceptable(&stub(
            MAX_TOOL_CALL_ARGS_BYTES as u64,
            ""
        )));
        assert!(!proposed_tool_call_is_acceptable(&stub(over, "{}")));
        assert!(!proposed_tool_call_is_acceptable(&ProposedToolCall {
            call_id: String::new(),
            ..stub(over, "")
        }));
        assert!(!proposed_tool_call_is_acceptable(&ProposedToolCall {
            name: "n".repeat(MAX_TOOL_CALL_NAME_BYTES + 1),
            ..stub(over, "")
        }));
    }

    #[test]
    fn a_not_offered_stub_carries_no_arguments_and_no_form_and_a_form_is_bounded() {
        let form = crate::forms::FormRef {
            entry: "gh".into(),
            program: "gh".into(),
            shape: "issue.list".into(),
            argv: false,
        };
        let call = |args: &str, refused, form| ProposedToolCall {
            name: "gh__issue_list".into(),
            call_id: "c".into(),
            arguments: SecretText(zeroize::Zeroizing::new(args.into())),
            refused,
            form,
        };
        let not_offered = Some(CallRefusal::NotOffered);
        assert!(proposed_tool_call_is_acceptable(&call(
            "",
            not_offered,
            None
        )));
        assert!(!proposed_tool_call_is_acceptable(&call(
            "{}",
            not_offered,
            None
        )));
        assert!(!proposed_tool_call_is_acceptable(&call(
            "",
            not_offered,
            Some(form.clone())
        )));
        assert!(proposed_tool_call_is_acceptable(&call(
            "{}",
            None,
            Some(form.clone())
        )));
        let wide = crate::forms::FormRef {
            shape: "s".repeat(crate::forms::FORM_REF_FIELD_MAX + 1),
            ..form.clone()
        };
        assert!(!proposed_tool_call_is_acceptable(&call(
            "{}",
            None,
            Some(wide)
        )));
        let stub = call("", not_offered, None);
        let mut buf = Vec::new();
        ciborium::into_writer(&stub, &mut buf).unwrap();
        assert!(buf.windows(11).any(|w| w == b"not-offered"));
        assert!(!buf.windows(4).any(|w| w == b"form"));
        let back: ProposedToolCall = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back, stub);
        let formed = call("{}", None, Some(form));
        let mut buf = Vec::new();
        ciborium::into_writer(&formed, &mut buf).unwrap();
        let back: ProposedToolCall = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back, formed);
    }

    #[test]
    fn an_unmarked_call_encodes_without_a_refused_key_and_a_stub_round_trips() {
        let plain = ProposedToolCall {
            form: None,
            name: "read_file".into(),
            call_id: "c".into(),
            arguments: SecretText(zeroize::Zeroizing::new("{}".into())),
            refused: None,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&plain, &mut buf).unwrap();
        assert!(!buf.windows(7).any(|w| w == b"refused"));
        let s = stub(70_000, "");
        let mut buf = Vec::new();
        ciborium::into_writer(&s, &mut buf).unwrap();
        assert!(buf.windows(20).any(|w| w == b"arguments-over-bound"));
        let back: ProposedToolCall = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn an_assistant_turn_carrying_a_stub_is_acceptable_only_while_the_stub_is() {
        let turn = |c: ProposedToolCall| Turn::Assistant {
            content: vec![],
            tool_calls: vec![c],
            reasoning: None,
        };
        assert!(turn_is_acceptable(&turn(stub(
            MAX_TOOL_CALL_ARGS_BYTES as u64 + 1,
            ""
        ))));
        assert!(!turn_is_acceptable(&turn(stub(
            MAX_TOOL_CALL_ARGS_BYTES as u64 + 1,
            "{}"
        ))));
    }

    fn t_call(id: &str) -> ProposedToolCall {
        ProposedToolCall {
            form: None,
            name: "read_file".into(),
            call_id: id.into(),
            arguments: SecretText(zeroize::Zeroizing::new("{}".into())),
            refused: None,
        }
    }

    #[test]
    fn a_turn_has_no_system_variant_and_round_trips_through_cbor() {
        let turns = vec![
            Turn::User {
                content: vec![text("hi")],
            },
            Turn::Assistant {
                reasoning: None,
                content: vec![],
                tool_calls: vec![t_call("c1")],
            },
            Turn::Tool {
                call_id: "c1".into(),
                content: vec![text("contents")],
                launch: None,
            },
        ];
        let v = Verb::SessionPrompt {
            conversation: "c".into(),
            turns: turns.clone(),
            output_tokens: None,
            choice: None,
        };
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&v, &mut buf).unwrap();
        let back: Verb = ciborium::de::from_reader(&buf[..]).unwrap();
        assert_eq!(back, v);
        // A compile-time assertion, not a runtime one: adding a `System`
        // variant to `Turn` makes this match non-exhaustive and the test
        // fails to COMPILE. That is the point; do not "clean it up".
        for t in &turns {
            match t {
                Turn::User { .. } | Turn::Assistant { .. } | Turn::Tool { .. } => {}
            }
        }
    }

    #[test]
    fn turn_shape_admission_is_per_role_and_bounds_client_supplied_tool_calls() {
        assert!(turn_is_acceptable(&Turn::User {
            content: vec![text("x")]
        }));
        assert!(
            !turn_is_acceptable(&Turn::User { content: vec![] }),
            "a user turn must carry content"
        );
        assert!(turn_is_acceptable(&Turn::Assistant {
            reasoning: None,
            content: vec![],
            tool_calls: vec![t_call("c1")]
        }));
        assert!(
            !turn_is_acceptable(&Turn::Assistant {
                reasoning: None,
                content: vec![],
                tool_calls: vec![]
            }),
            "says nothing"
        );
        // Client-supplied tool calls are bounded HERE, on the prompt leg —
        // the loop is untrusted and this is the first predicate that sees them.
        let over = ProposedToolCall {
            form: None,
            name: "x".repeat(MAX_TOOL_CALL_NAME_BYTES + 1),
            call_id: "c1".into(),
            arguments: SecretText(zeroize::Zeroizing::new("{}".into())),
            refused: None,
        };
        assert!(!turn_is_acceptable(&Turn::Assistant {
            reasoning: None,
            content: vec![],
            tool_calls: vec![over]
        }));
        assert!(turn_is_acceptable(&Turn::Tool {
            call_id: "c1".into(),
            content: vec![text("r")],
            launch: None,
        }));
        assert!(!turn_is_acceptable(&Turn::Tool {
            call_id: "".into(),
            content: vec![text("r")],
            launch: None,
        }));
        assert!(!turn_is_acceptable(&Turn::Tool {
            call_id: "c".repeat(MAX_TOOL_CALL_ID_BYTES + 1),
            content: vec![text("r")],
            launch: None,
        }));
    }

    fn meta(withheld: Withheld) -> LaunchResultMeta {
        LaunchResultMeta {
            invocation: crate::InvocationId([0x67; 16]),
            exit: MetaExit::Code(3),
            captured: 11,
            released: 11,
            cut: false,
            withheld,
        }
    }

    fn tool_with(launch: Option<LaunchResultMeta>) -> Turn {
        Turn::Tool {
            call_id: "c1".into(),
            content: vec![text("r")],
            launch,
        }
    }

    #[test]
    fn a_tool_turns_launch_meta_round_trips_and_its_absence_encodes_as_before() {
        for withheld in [
            Withheld::None,
            Withheld::Credential(vec!["env".into(), "proxy-basic".into()]),
            Withheld::FileCredential,
            Withheld::StatusOnly,
        ] {
            let turn = tool_with(Some(meta(withheld)));
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&turn, &mut buf).unwrap();
            let back: Turn = ciborium::de::from_reader(&buf[..]).unwrap();
            assert_eq!(back, turn);
        }
        #[derive(Serialize)]
        enum Before {
            Tool {
                call_id: String,
                content: Vec<ContentBlock>,
            },
        }
        let mut before = Vec::new();
        ciborium::ser::into_writer(
            &Before::Tool {
                call_id: "c1".into(),
                content: vec![text("r")],
            },
            &mut before,
        )
        .unwrap();
        let mut now = Vec::new();
        ciborium::ser::into_writer(&tool_with(None), &mut now).unwrap();
        assert_eq!(now, before);
        let back: Turn = ciborium::de::from_reader(&before[..]).unwrap();
        assert_eq!(back, tool_with(None));
    }

    #[test]
    fn withheld_labels_are_bounded_in_admission() {
        let labels = |n: usize, len: usize| Withheld::Credential(vec!["l".repeat(len); n]);
        for (withheld, ok) in [
            (labels(MAX_WITHHELD_LABELS, MAX_WITHHELD_LABEL_BYTES), true),
            (labels(MAX_WITHHELD_LABELS + 1, 1), false),
            (labels(1, MAX_WITHHELD_LABEL_BYTES + 1), false),
            (Withheld::None, true),
            (Withheld::FileCredential, true),
            (Withheld::StatusOnly, true),
        ] {
            let shown = format!("{withheld:?}");
            assert_eq!(
                turn_is_acceptable(&tool_with(Some(meta(withheld)))),
                ok,
                "{shown}"
            );
        }
        assert_eq!((MAX_WITHHELD_LABELS, MAX_WITHHELD_LABEL_BYTES), (16, 32));
    }

    #[test]
    fn the_containment_verbs_carry_their_operands_and_stay_control_plane() {
        assert_eq!(PROTOCOL_VERSION, 1);
        for verb in [
            Verb::AdminContain {
                target: ContainTarget::Name("mallory".into()),
                reason: "token theft".into(),
            },
            Verb::AdminContain {
                target: ContainTarget::Uid(4242),
                reason: "r".into(),
            },
            Verb::AdminRelease {
                target: ContainTarget::Uid(4242),
            },
            Verb::AdminRelease {
                target: ContainTarget::Name("mallory".into()),
            },
        ] {
            assert_eq!(class_of(&verb), FrameClass::Control);
            let b = encode_request(&Request {
                task: None,
                protocol_version: 1,
                verb: verb.clone(),
            })
            .unwrap();
            assert_eq!(decode_request(&b).unwrap().verb, verb);
        }
    }

    #[test]
    fn a_serial_is_taken_without_its_leading_zero_bytes_and_held_to_twenty() {
        let twenty = [0x7f; CERT_SERIAL_MAX_BYTES];
        let mut padded = vec![0, 0];
        padded.extend_from_slice(&twenty);
        assert_eq!(cert_serial(&[]), None);
        assert_eq!(cert_serial(&[0, 0]), None);
        assert_eq!(cert_serial(&[0, 0, 5, 0xab]), Some(&[5, 0xab][..]));
        assert_eq!(cert_serial(&[5, 0, 0xab]), Some(&[5, 0, 0xab][..]));
        assert_eq!(cert_serial(&twenty), Some(&twenty[..]));
        assert_eq!(cert_serial(&padded), Some(&twenty[..]));
        assert_eq!(cert_serial(&[0x7f; CERT_SERIAL_MAX_BYTES + 1]), None);
    }

    #[test]
    fn the_revoke_verb_and_its_answer_fit_a_control_frame() {
        let verb = Verb::AdminCertRevoke {
            serial: crate::Bytes::new(vec![0xff; CERT_SERIAL_MAX_BYTES].into()),
        };
        assert_eq!(class_of(&verb), FrameClass::Control);
        let req = Request {
            task: None,
            protocol_version: crate::PROTOCOL_VERSION,
            verb,
        };
        let b = encode_request(&req).unwrap();
        assert!(b.len() <= crate::frame::CONTROL_REQUEST_MAX, "{}", b.len());
        assert_eq!(decode_request(&b).unwrap(), req);
        let resp = Response::new(
            crate::PROTOCOL_VERSION,
            RespResult::Ok(Payload::CertRevoked(crate::CertRevoked { until: u64::MAX })),
            None,
        );
        let b = encode_response(&resp).unwrap();
        assert!(b.len() <= crate::CONTROL_RESPONSE_MAX, "{}", b.len());
        assert_eq!(decode_response(&b).unwrap(), resp);
    }

    #[test]
    fn the_worst_case_contain_fits_a_control_frame() {
        let name =
            "\u{d55c}".repeat(CONTAIN_NAME_MAX_BYTES / 3) + &"n".repeat(CONTAIN_NAME_MAX_BYTES % 3);
        let reason = "\u{d55c}".repeat(CONTAIN_REASON_MAX_BYTES / 3);
        assert_eq!(
            (name.len(), reason.len()),
            (CONTAIN_NAME_MAX_BYTES, CONTAIN_REASON_MAX_BYTES)
        );
        let target = contain_target(&ContainTarget::Name(name)).unwrap();
        let reason = contain_reason(&reason).unwrap();
        let b = encode_request(&Request {
            task: None,
            protocol_version: 1,
            verb: Verb::AdminContain {
                target,
                reason: reason.into(),
            },
        })
        .unwrap();
        assert!(
            b.len() <= crate::frame::CONTROL_REQUEST_MAX,
            "{} > {}",
            b.len(),
            crate::frame::CONTROL_REQUEST_MAX
        );
    }

    #[test]
    fn a_hangul_reason_is_accepted_and_recorded_as_given() {
        let r = "\u{d1a0}\u{d070} \u{d0c8}\u{cde8} \u{c758}\u{c2ec}"; // "토큰 탈취 의심"
        assert_eq!(contain_reason(r).as_deref(), Ok(r));
        assert_eq!(
            contain_reason("lost clearance: ticket #12, see IR-4").as_deref(),
            Ok("lost clearance: ticket #12, see IR-4")
        );
    }

    #[test]
    fn decomposed_jamo_and_precomposed_hangul_normalise_to_identical_bytes() {
        let precomposed = "\u{d55c}\u{ae00}"; // 한글
        let jamo = "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}";
        assert_ne!(precomposed.as_bytes(), jamo.as_bytes());
        assert_eq!(
            contain_reason(jamo).unwrap().as_bytes(),
            contain_reason(precomposed).unwrap().as_bytes()
        );
        assert_eq!(contain_name(jamo).unwrap(), precomposed);
        assert_eq!(contain_reason("e\u{301}").unwrap(), "\u{e9}");
    }

    #[test]
    fn control_and_format_characters_are_refused_in_both_operands() {
        for (c, class) in [
            ('\u{0}', 'c'),
            ('\u{7}', 'c'),
            ('\t', 'c'),
            ('\n', 'c'),
            ('\u{7f}', 'c'),
            ('\u{85}', 'c'),
            ('\u{200b}', 'f'),
            ('\u{200e}', 'f'),
            ('\u{202a}', 'f'),
            ('\u{202e}', 'f'),
            ('\u{2066}', 'f'),
            ('\u{2069}', 'f'),
            ('\u{feff}', 'f'),
        ] {
            let text = format!("ab{c}cd");
            let (r, n) = (contain_reason(&text), contain_name(&text));
            match class {
                'c' => {
                    assert_eq!(
                        r,
                        Err(OperandError::Control(Operand::Reason, c as u32)),
                        "{:04X}",
                        c as u32
                    );
                    assert_eq!(
                        n,
                        Err(OperandError::Control(Operand::Name, c as u32)),
                        "{:04X}",
                        c as u32
                    );
                }
                _ => {
                    assert_eq!(
                        r,
                        Err(OperandError::Format(Operand::Reason, c as u32)),
                        "{:04X}",
                        c as u32
                    );
                    assert_eq!(
                        n,
                        Err(OperandError::Format(Operand::Name, c as u32)),
                        "{:04X}",
                        c as u32
                    );
                }
            }
        }
    }

    #[test]
    fn line_and_paragraph_separators_and_private_use_are_refused_in_both_operands() {
        type Code = fn(Operand, u32) -> OperandError;
        let cases: [(char, Code); 6] = [
            ('\u{2028}', OperandError::Separator),
            ('\u{2029}', OperandError::Separator),
            ('\u{e000}', OperandError::PrivateUse),
            ('\u{f8ff}', OperandError::PrivateUse),
            ('\u{f0000}', OperandError::PrivateUse),
            ('\u{10fffd}', OperandError::PrivateUse),
        ];
        for (c, code) in cases {
            let text = format!("ab{c}cd");
            assert_eq!(
                contain_reason(&text),
                Err(code(Operand::Reason, c as u32)),
                "{:04X}",
                c as u32
            );
            assert_eq!(
                contain_name(&text),
                Err(code(Operand::Name, c as u32)),
                "{:04X}",
                c as u32
            );
            assert_eq!(
                contain_reason(&c.to_string()),
                Err(code(Operand::Reason, c as u32)),
                "{:04X} alone",
                c as u32
            );
        }
    }

    #[test]
    fn the_contain_reason_never_prints_in_debug() {
        let verb = Verb::AdminContain {
            target: ContainTarget::Uid(1),
            reason: "sentinel-token-theft".into(),
        };
        let dbg = format!("{verb:?}");
        assert!(!dbg.contains("sentinel"), "{dbg}");
        assert!(dbg.contains("<20 bytes>"), "{dbg}");
        let b = encode_request(&Request {
            task: None,
            protocol_version: 1,
            verb: verb.clone(),
        })
        .unwrap();
        assert_eq!(decode_request(&b).unwrap().verb, verb);
        assert_eq!(
            ContainReason::from(String::from("ab")).as_str(),
            "ab",
            "the text itself is reachable for the trail"
        );
    }

    #[test]
    fn an_empty_operand_is_named_as_empty() {
        assert_eq!(
            OperandError::Empty(Operand::Name).to_string(),
            "the user name must not be empty or whitespace only"
        );
    }

    #[test]
    fn the_permitted_format_list_is_empty_today() {
        assert_eq!(CONTAIN_ALLOWED_FORMAT, &[] as &[char]);
    }

    #[test]
    fn a_listed_format_character_is_admitted_and_a_bidi_override_never_is() {
        let zwj = &['\u{200D}', '\u{200C}'];
        assert_eq!(
            checked_with("a\u{200D}b", Operand::Reason, CONTAIN_REASON_MAX_BYTES, zwj).as_deref(),
            Ok("a\u{200D}b")
        );
        assert_eq!(
            checked_with("a\u{200D}b", Operand::Reason, CONTAIN_REASON_MAX_BYTES, &[]),
            Err(OperandError::Format(Operand::Reason, 0x200D))
        );
        let overrides: Vec<char> = ('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}')
            .collect();
        for c in &overrides {
            assert_eq!(
                checked_with(
                    &format!("a{c}b"),
                    Operand::Reason,
                    CONTAIN_REASON_MAX_BYTES,
                    &overrides
                ),
                Err(OperandError::Format(Operand::Reason, *c as u32)),
                "U+{:04X} is a hard floor",
                *c as u32
            );
        }
        assert!(
            !format_allowed('\u{200B}', zwj),
            "an unlisted Cf stays refused"
        );
    }

    #[test]
    fn empty_whitespace_and_edge_whitespace_are_refused() {
        assert_eq!(
            contain_reason(""),
            Err(OperandError::Empty(Operand::Reason))
        );
        assert_eq!(
            contain_reason("   "),
            Err(OperandError::Empty(Operand::Reason))
        );
        assert_eq!(contain_name(""), Err(OperandError::Empty(Operand::Name)));
        assert_eq!(contain_name(" alice"), Err(OperandError::EdgeWhitespace));
        assert_eq!(contain_name("alice "), Err(OperandError::EdgeWhitespace));
        assert!(
            contain_reason(" spaced reason ").is_ok(),
            "a reason may carry edge spaces"
        );
        assert_eq!(
            contain_target(&ContainTarget::Uid(0)),
            Ok(ContainTarget::Uid(0))
        );
    }

    #[test]
    fn the_byte_limits_are_inclusive_and_measured_after_normalisation() {
        assert!(contain_reason(&"x".repeat(CONTAIN_REASON_MAX_BYTES)).is_ok());
        assert_eq!(
            contain_reason(&"x".repeat(CONTAIN_REASON_MAX_BYTES + 1)),
            Err(OperandError::TooLong(Operand::Reason))
        );
        assert!(contain_name(&"n".repeat(CONTAIN_NAME_MAX_BYTES)).is_ok());
        assert_eq!(
            contain_name(&"n".repeat(CONTAIN_NAME_MAX_BYTES + 1)),
            Err(OperandError::TooLong(Operand::Name))
        );
        let jamo = "\u{1112}\u{1161}\u{11ab}".repeat(CONTAIN_REASON_MAX_BYTES / 3);
        assert!(
            jamo.len() > CONTAIN_REASON_MAX_BYTES,
            "the raw text is over the limit"
        );
        assert_eq!(
            contain_reason(&jamo).unwrap().len(),
            CONTAIN_REASON_MAX_BYTES,
            "normalised, it fits"
        );
    }

    #[test]
    fn the_error_text_states_the_byte_limit_and_approximate_counts() {
        assert_eq!(OperandError::TooLong(Operand::Reason).to_string(),
            format!("the reason must be 1 to {} bytes of UTF-8 (about {} Hangul syllables or {} Latin characters)",
                CONTAIN_REASON_MAX_BYTES, CONTAIN_REASON_MAX_BYTES / 3, CONTAIN_REASON_MAX_BYTES));
        assert_eq!(
            OperandError::Format(Operand::Reason, 0x202e).to_string(),
            "the reason contains an invisible or formatting character (U+202E)"
        );
        assert_eq!(
            OperandError::Control(Operand::Name, 7).to_string(),
            "the user name contains a control character (U+0007)"
        );
        assert_eq!(
            OperandError::Separator(Operand::Reason, 0x2028).to_string(),
            "the reason contains a line or paragraph separator (U+2028)"
        );
        assert_eq!(
            OperandError::PrivateUse(Operand::Name, 0xe000).to_string(),
            "the user name contains a private-use character (U+E000)"
        );
    }

    fn every_outcome() -> Vec<ContainmentOutcome> {
        use serde::de::IntoDeserializer;
        use ContainmentOutcome::*;
        let next = |o| match o {
            Contained => Some(Released),
            Released => Some(AlreadyContained),
            AlreadyContained => Some(NotContained),
            NotContained => Some(LastReleaser),
            LastReleaser => Some(SelfContainWithoutRelease),
            SelfContainWithoutRelease => Some(Busy),
            Busy => Some(Stopping),
            Stopping => Some(NoExplicitBindings),
            NoExplicitBindings => Some(UnknownAccount),
            UnknownAccount => Some(LookupUnavailable),
            LookupUnavailable => None,
        };
        let all: Vec<_> = std::iter::successors(Some(Contained), |&o| next(o)).collect();
        for (i, o) in all.iter().enumerate() {
            assert_eq!(*o as usize, i, "{o:?} is out of declaration order");
        }
        let at = |i: u32| -> Result<ContainmentOutcome, serde::de::value::Error> {
            ContainmentOutcome::deserialize(i.into_deserializer())
        };
        let n = all.len() as u32;
        assert_eq!(at(n - 1).unwrap(), all[all.len() - 1]);
        assert!(
            at(n).is_err(),
            "the enum has a variant the list does not reach"
        );
        all
    }

    #[test]
    fn every_outcome_has_its_fixed_code_and_text() {
        use ContainmentOutcome::*;
        let all = every_outcome();
        let codes: Vec<&str> = all.iter().map(|o| o.code()).collect();
        assert_eq!(
            codes,
            [
                "contained",
                "released",
                "already-contained",
                "not-contained",
                "last-releaser",
                "self-contain-without-release",
                "busy",
                "stopping",
                "no-explicit-bindings",
                "unknown-account",
                "lookup-unavailable"
            ]
        );
        assert_eq!(AlreadyContained.text(), "subject is already contained");
        assert_eq!(NotContained.text(), "subject is not contained");
        let texts: std::collections::BTreeSet<&str> = all.iter().map(|o| o.text()).collect();
        assert_eq!(texts.len(), all.len(), "each text is distinct");
        for &o in &all {
            assert_eq!(
                o.is_success(),
                matches!(o, Contained | Released | AlreadyContained | NotContained),
                "{o:?}"
            );
        }
    }

    #[test]
    fn every_outcome_encodes_as_a_plain_cbor_text_string() {
        for o in every_outcome() {
            let mut b = Vec::new();
            ciborium::into_writer(&o, &mut b).unwrap();
            let v: ciborium::Value = ciborium::from_reader(b.as_slice()).unwrap();
            assert!(v.is_text(), "{o:?} encodes as {v:?}");
        }
    }

    #[test]
    fn a_containment_payload_round_trips_and_carries_no_free_text() {
        let view = ContainmentView {
            outcome: ContainmentOutcome::Contained,
            target_uid: Some(1003),
            revision: Some(12),
        };
        let r = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::Containment(view.clone())),
            None,
        );
        assert_eq!(decode_response(&encode_response(&r).unwrap()).unwrap(), r);
        let mut b = Vec::new();
        ciborium::into_writer(&view, &mut b).unwrap();
        let v: ciborium::Value = ciborium::from_reader(b.as_slice()).unwrap();
        let keys: Vec<String> = v
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_text().unwrap().to_string())
            .collect();
        assert_eq!(keys, ["outcome", "target_uid", "revision"]);
        let outcome = &v.as_map().unwrap()[0].1;
        assert_eq!(outcome.as_text(), Some("Contained"), "{outcome:?}");
    }

    #[test]
    fn a_status_without_the_containment_field_decodes_empty() {
        let mut old = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: 1,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut old,
        )
        .unwrap();
        let back: StatusView = ciborium::from_reader(old.as_slice()).unwrap();
        assert!(back.containment.is_empty());
        let mut new = Vec::new();
        ciborium::into_writer(
            &StatusView {
                containment: vec!["subjects=1".into(), "kernel_refused=0".into()],
                control: vec![],
                ..back
            },
            &mut new,
        )
        .unwrap();
        let old: OldStatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(old.listener, "l");
        let again: StatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(again.containment, ["subjects=1", "kernel_refused=0"]);
    }

    #[test]
    fn a_status_without_the_liveness_field_decodes_empty_and_an_older_reader_ignores_it() {
        let mut old = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: 1,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut old,
        )
        .unwrap();
        let back: StatusView = ciborium::from_reader(old.as_slice()).unwrap();
        assert!(back.liveness.is_empty());
        let liveness = vec!["idle_claim=4".to_string(), "seen:hobi=1700000000".into()];
        let mut new = Vec::new();
        ciborium::into_writer(
            &StatusView {
                liveness: liveness.clone(),
                ..back
            },
            &mut new,
        )
        .unwrap();
        let old: OldStatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(old.listener, "l");
        let again: StatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(again.liveness, liveness);
    }

    #[test]
    fn a_status_without_the_two_counts_decodes_zero_and_an_older_reader_ignores_them() {
        let mut old = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: 1,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut old,
        )
        .unwrap();
        let back: StatusView = ciborium::from_reader(old.as_slice()).unwrap();
        assert_eq!((back.incidents, back.notices), (0, 0));
        let mut new = Vec::new();
        ciborium::into_writer(
            &StatusView {
                incidents: 2,
                notices: 3,
                ..back
            },
            &mut new,
        )
        .unwrap();
        let old: OldStatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(old.listener, "l");
        let again: StatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!((again.incidents, again.notices), (2, 3));
    }

    #[test]
    fn an_old_kernels_status_decodes_with_no_external_lines() {
        let mut old = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: 1,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut old,
        )
        .unwrap();
        let back: StatusView = ciborium::from_reader(old.as_slice()).unwrap();
        assert!(back.external.is_empty());
        let external = vec![
            "profile=fips1403".to_string(),
            "refuse_256_bit_curves=true".into(),
        ];
        let mut new = Vec::new();
        ciborium::into_writer(
            &StatusView {
                external: external.clone(),
                ..back
            },
            &mut new,
        )
        .unwrap();
        let old: OldStatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(old.listener, "l");
        let again: StatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(again.external, external);
    }

    #[test]
    fn an_old_kernels_status_decodes_with_no_internal_lines() {
        let mut old = Vec::new();
        ciborium::into_writer(
            &OldStatusView {
                version: "v".into(),
                protocol_version: 1,
                listener: "l".into(),
                authz_backend: "b".into(),
                classification_policy: "US".into(),
            },
            &mut old,
        )
        .unwrap();
        let back: StatusView = ciborium::from_reader(old.as_slice()).unwrap();
        assert!(back.internal.is_empty());
        let internal = vec![
            "ca=vault".to_string(),
            "profile=preferred".into(),
            "refuse_256_bit_curves=true".into(),
            "warning=the internal profile is preferred, weaker than cnsa2".into(),
        ];
        let mut new = Vec::new();
        ciborium::into_writer(
            &StatusView {
                internal: internal.clone(),
                ..back
            },
            &mut new,
        )
        .unwrap();
        let old: OldStatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(old.listener, "l");
        let again: StatusView = ciborium::from_reader(new.as_slice()).unwrap();
        assert_eq!(again.internal, internal);
    }

    mod class_tests {
        use super::*;
        use crate::frame::{ATTEMPT_REQUEST_MAX, ATTEMPT_RESPONSE_MAX, CONTROL_REQUEST_MAX};
        use crate::mutation::{
            MutationGrant, MutationId, MutationLimits, MutationScope, WriteMode,
            MAX_MUTATION_DEPTH, MAX_MUTATION_PATH_BYTES,
        };

        fn cid() -> crate::ConversationId {
            crate::ConversationId::parse(&"0123456789abcdef".repeat(2)).unwrap()
        }

        fn view(cwd: String) -> crate::ConversationView {
            crate::ConversationView {
                conversation: cid(),
                cwd,
                opened_at: u64::MAX,
                last_active: u64::MAX,
                turns: u64::MAX,
                bytes: u64::MAX,
                chain_head: "f".repeat(96),
                bindings: Vec::new(),
            }
        }

        fn round_trip(verb: Verb) -> Verb {
            let bytes = encode_request(&Request {
                protocol_version: PROTOCOL_VERSION,
                task: None,
                verb,
            })
            .unwrap();
            decode_request(&bytes).unwrap().verb
        }

        #[test]
        fn the_session_verbs_carry_their_operands() {
            let cases = [
                (
                    Verb::SessionNew {
                        cwd: "/work".into(),
                        sensitive: vec![],
                        bindings: Vec::new(),
                        forges: Vec::new(),
                    },
                    FrameClass::Attempt,
                ),
                (
                    Verb::SessionClose {
                        conversation: cid(),
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::SessionDelete {
                        conversation: cid(),
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::SessionList {
                        cursor: Some(cid()),
                    },
                    FrameClass::Control,
                ),
                (Verb::SessionList { cursor: None }, FrameClass::Control),
            ];
            for (verb, class) in cases {
                assert_eq!(class_of(&verb), class, "{verb:?}");
                assert_eq!(round_trip(verb.clone()), verb);
            }
        }

        #[test]
        fn the_personal_list_is_an_additive_field_of_session_new() {
            let listed = Verb::SessionNew {
                cwd: "/work".into(),
                sensitive: vec!["~/sentinel-617/**".into()],
                bindings: Vec::new(),
                forges: Vec::new(),
            };
            assert_eq!(round_trip(listed.clone()), listed);
            let encode = |v: &ciborium::Value| {
                let mut b = Vec::new();
                ciborium::into_writer(v, &mut b).unwrap();
                b
            };
            let before = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("protocol_version".into()),
                    ciborium::Value::Integer(PROTOCOL_VERSION.into()),
                ),
                (
                    ciborium::Value::Text("verb".into()),
                    ciborium::Value::Map(vec![(
                        ciborium::Value::Text("SessionNew".into()),
                        ciborium::Value::Map(vec![(
                            ciborium::Value::Text("cwd".into()),
                            ciborium::Value::Text("/work".into()),
                        )]),
                    )]),
                ),
            ]);
            let unlisted = Verb::SessionNew {
                cwd: "/work".into(),
                sensitive: vec![],
                bindings: Vec::new(),
                forges: Vec::new(),
            };
            assert_eq!(decode_request(&encode(&before)).unwrap().verb, unlisted);
            assert_eq!(
                encode_request(&Request {
                    protocol_version: PROTOCOL_VERSION,
                    task: None,
                    verb: unlisted,
                })
                .unwrap(),
                encode(&before)
            );
        }

        fn git(server: &str, base: &str) -> crate::BindingRequest {
            crate::BindingRequest::Git(crate::GitRef {
                server: server.into(),
                base: base.into(),
                change: None,
            })
        }

        #[test]
        fn session_new_without_scope_encodes_as_before() {
            let bytes = encode_request(&Request {
                protocol_version: PROTOCOL_VERSION,
                task: None,
                verb: Verb::SessionNew {
                    cwd: "/work".into(),
                    sensitive: vec![],
                    bindings: vec![],
                    forges: vec![],
                },
            })
            .unwrap();
            let expected: Vec<u8> = [
                &[0xa2, 0x70][..],
                b"protocol_version",
                &[PROTOCOL_VERSION as u8, 0x64],
                b"verb",
                &[0xa1, 0x6a],
                b"SessionNew",
                &[0xa1, 0x63],
                b"cwd",
                &[0x65],
                b"/work",
            ]
            .concat();
            assert_eq!(bytes, expected);
        }

        #[test]
        fn session_new_round_trips_bindings_and_forges() {
            let verb = Verb::SessionNew {
                cwd: "/work".into(),
                sensitive: vec![],
                bindings: vec![git("git.example", "o/r")],
                forges: vec![crate::PersonalForge {
                    name: "mine".into(),
                    kind: "gitea".into(),
                    host: "git.example".into(),
                    provider: "gitea".into(),
                }],
            };
            assert_eq!(round_trip(verb.clone()), verb);
        }

        #[test]
        fn session_new_carries_no_cap_on_bindings() {
            let nine: Vec<_> = (0..9)
                .map(|i| git("git.example", &format!("o/r{i}")))
                .collect();
            assert!(nine.len() > crate::TASK_BINDINGS_MAX);
            let verb = Verb::SessionNew {
                cwd: "/work".into(),
                sensitive: vec![],
                bindings: nine,
                forges: vec![],
            };
            assert_eq!(round_trip(verb.clone()), verb);
        }

        #[test]
        fn a_conversation_view_without_bindings_decodes() {
            let mut v = view("/work".into());
            let bytes = encode_response(&Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::ConversationOpened(v.clone())),
                None,
            ))
            .unwrap();
            let back = decode_response(&bytes).unwrap();
            v.bindings = vec![];
            assert_eq!(back.result, RespResult::Ok(Payload::ConversationOpened(v)));
            assert!(!String::from_utf8_lossy(&bytes).contains("bindings"));
        }

        #[test]
        fn a_conversation_id_is_exactly_32_lowercase_hex() {
            let good = "0123456789abcdef0123456789abcdef";
            let id = crate::ConversationId::parse(good).unwrap();
            assert_eq!(id.as_str(), good);
            assert!(conversation_id_is_acceptable(id.as_str()));
            for bad in [
                &good[..31],
                &format!("{good}0"),
                &good.to_uppercase(),
                &format!("c{good}"),
                &format!("g{}", &good[1..]),
                "",
            ] {
                assert!(crate::ConversationId::parse(bad).is_none(), "{bad}");
                assert!(crate::ConversationId::try_from(bad.to_owned()).is_err());
            }
        }

        #[test]
        fn a_malformed_id_fails_decode() {
            let value = |id: &str| {
                ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text("protocol_version".into()),
                        ciborium::Value::Integer(PROTOCOL_VERSION.into()),
                    ),
                    (
                        ciborium::Value::Text("verb".into()),
                        ciborium::Value::Map(vec![(
                            ciborium::Value::Text("SessionClose".into()),
                            ciborium::Value::Map(vec![(
                                ciborium::Value::Text("conversation".into()),
                                ciborium::Value::Text(id.into()),
                            )]),
                        )]),
                    ),
                ])
            };
            let encode = |v: &ciborium::Value| {
                let mut b = Vec::new();
                ciborium::into_writer(v, &mut b).unwrap();
                b
            };
            assert!(decode_request(&encode(&value("x"))).is_err());
            let ok = decode_request(&encode(&value(cid().as_str()))).unwrap();
            assert_eq!(
                ok.verb,
                Verb::SessionClose {
                    conversation: cid()
                }
            );
        }

        #[test]
        fn session_verbs_fit_their_frames() {
            assert_eq!(PROTOCOL_VERSION, 1);
            let new = encode_request(&Request {
                protocol_version: PROTOCOL_VERSION,
                task: None,
                verb: Verb::SessionNew {
                    cwd: "a".repeat(MAX_MUTATION_PATH_BYTES),
                    sensitive: vec![],
                    bindings: Vec::new(),
                    forges: Vec::new(),
                },
            })
            .unwrap();
            assert!(new.len() <= ATTEMPT_REQUEST_MAX);
            let list = encode_request(&Request {
                protocol_version: PROTOCOL_VERSION,
                task: None,
                verb: Verb::SessionList {
                    cursor: Some(cid()),
                },
            })
            .unwrap();
            assert!(list.len() <= CONTROL_REQUEST_MAX);
            let page = Payload::ConversationList(crate::ConversationPage {
                entries: (0..12)
                    .map(|_| view("a".repeat(MAX_MUTATION_PATH_BYTES)))
                    .collect(),
                next: Some(cid()),
            });
            let resp =
                encode_response(&Response::new(PROTOCOL_VERSION, RespResult::Ok(page), None))
                    .unwrap();
            assert!(
                resp.len() <= crate::frame::CONTROL_RESPONSE_MAX,
                "{}",
                resp.len()
            );
        }

        fn every_verb() -> Vec<(Verb, FrameClass)> {
            vec![
                (Verb::Ping, FrameClass::Control),
                (Verb::Whoami, FrameClass::Control),
                (Verb::ToolCatalog {}, FrameClass::Control),
                (Verb::AdminStatus, FrameClass::Control),
                (Verb::AdminConfigShow, FrameClass::Control),
                (Verb::AdminAuditTail, FrameClass::Control),
                (Verb::AdminPolicyReload, FrameClass::Control),
                (Verb::AdminSubjectList, FrameClass::Control),
                (Verb::AdminBaselineShow, FrameClass::Control),
                (
                    Verb::AdminBaselineAccept {
                        hash: "0".repeat(64),
                    },
                    FrameClass::Control,
                ),
                (Verb::AdminSubjectBind, FrameClass::Control),
                (Verb::AdminSubjectUnbind, FrameClass::Control),
                (
                    Verb::AdminContain {
                        target: ContainTarget::Uid(1),
                        reason: "r".into(),
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::AdminRelease {
                        target: ContainTarget::Name("n".into()),
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::AdminHeldList {
                        filter: Some(crate::HeldFilter::User(ContainTarget::Name(
                            "n".repeat(CONTAIN_NAME_MAX_BYTES),
                        ))),
                        after: Some(crate::TaskCursor::from_seq(u64::MAX)),
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::AdminHeldRelease {
                        target: crate::HeldTarget::Agent("a".repeat(32)),
                        after: Some(crate::TaskCursor::from_seq(u64::MAX)),
                    },
                    FrameClass::Control,
                ),
                (Verb::AdminCredentialRotate, FrameClass::Control),
                (Verb::AdminProviderList, FrameClass::Control),
                (Verb::AdminProviderSet, FrameClass::Control),
                (Verb::AdminProviderDisable, FrameClass::Control),
                (Verb::AdminSessionList, FrameClass::Control),
                (Verb::AdminSessionTerminate, FrameClass::Control),
                (
                    Verb::SessionNew {
                        cwd: "/p".into(),
                        sensitive: vec![],
                        bindings: Vec::new(),
                        forges: Vec::new(),
                    },
                    FrameClass::Attempt,
                ),
                (Verb::SessionResume, FrameClass::Control),
                (
                    Verb::SessionClose {
                        conversation: cid(),
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::SessionDelete {
                        conversation: cid(),
                    },
                    FrameClass::Control,
                ),
                (Verb::SessionList { cursor: None }, FrameClass::Control),
                (Verb::SessionFork, FrameClass::Control),
                (
                    Verb::SessionPrompt {
                        conversation: "c".into(),
                        turns: vec![],
                        output_tokens: None,
                        choice: None,
                    },
                    FrameClass::Prompt,
                ),
                (Verb::SessionCancel, FrameClass::Control),
                (Verb::SessionSetconfigoption, FrameClass::Control),
                (Verb::SessionSetmode, FrameClass::Control),
                (Verb::SessionLoad, FrameClass::Control),
                (Verb::SessionUpdate, FrameClass::Control),
                (Verb::SessionRequestpermission, FrameClass::Control),
                (Verb::SessionElicitCreate, FrameClass::Control),
                (Verb::SessionElicitComplete, FrameClass::Control),
                (Verb::SessionCompact, FrameClass::Control),
                (
                    Verb::Read {
                        path: "/p".into(),
                        conversation: None,
                        page: None,
                    },
                    FrameClass::Attempt,
                ),
                (
                    Verb::FsWrite {
                        path: "/p".into(),
                        content_length: 0,
                        mode: WriteMode::Existing,
                        conversation: None,
                    },
                    FrameClass::Attempt,
                ),
                (
                    Verb::FsDelete {
                        path: "/p".into(),
                        recursive: false,
                        conversation: None,
                    },
                    FrameClass::Attempt,
                ),
                (Verb::FsMove, FrameClass::Attempt),
                (
                    Verb::FsList {
                        path: "/p".into(),
                        after: None,
                        conversation: None,
                    },
                    FrameClass::Attempt,
                ),
                (
                    Verb::FsStat {
                        path: "/p".into(),
                        conversation: None,
                    },
                    FrameClass::Attempt,
                ),
                (
                    Verb::FsMkdir {
                        path: "/p".into(),
                        parents: false,
                        components: vec![],
                        conversation: None,
                    },
                    FrameClass::Attempt,
                ),
                (Verb::FsLink, FrameClass::Attempt),
                (Verb::FsChmod, FrameClass::Attempt),
                (Verb::FsChown, FrameClass::Attempt),
                (Verb::TerminalCreate, FrameClass::Control),
                (Verb::TerminalOutput, FrameClass::Control),
                (Verb::TerminalWaitforexit, FrameClass::Control),
                (Verb::TerminalKill, FrameClass::Control),
                (Verb::TerminalRelease, FrameClass::Control),
                (Verb::TerminalInput, FrameClass::Control),
                (Verb::McpConnect, FrameClass::Control),
                (Verb::McpDisconnect, FrameClass::Control),
                (Verb::McpMessage, FrameClass::Control),
                (Verb::McpToolCall, FrameClass::Control),
                (Verb::McpResourceRead, FrameClass::Control),
                (Verb::McpPromptGet, FrameClass::Control),
                (Verb::McpSamplingCreate, FrameClass::Control),
                (
                    Verb::BoardPost {
                        post: crate::PostDraft {
                            kind: crate::PostKind::Note,
                            to: crate::Addressee::Board,
                            in_reply_to: None,
                            body: SecretText(zeroize::Zeroizing::new("b".into())),
                            attachments: vec![],
                        },
                    },
                    FrameClass::Prompt,
                ),
                (
                    Verb::BoardRead {
                        seen_through: Some(crate::PostId([7; 16])),
                    },
                    FrameClass::Prompt,
                ),
                (
                    Verb::BoardManage {
                        op: crate::BoardOp::Settings { set: None },
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::BoardManage {
                        op: crate::BoardOp::Settings {
                            set: Some(crate::BoardSettings {
                                enabled: true,
                                report: crate::BoardReport::Every,
                            }),
                        },
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::BoardManage {
                        op: crate::BoardOp::Clear,
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::BoardManage {
                        op: crate::BoardOp::Seen { through: 7 },
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::BoardList {
                        before: None,
                        new: false,
                    },
                    FrameClass::Prompt,
                ),
                (
                    Verb::BoardList {
                        before: Some(7),
                        new: false,
                    },
                    FrameClass::Prompt,
                ),
                (
                    Verb::BoardList {
                        before: None,
                        new: true,
                    },
                    FrameClass::Prompt,
                ),
                (
                    crate::tool::wrap(Verb::FsStat {
                        path: "/p".into(),
                        conversation: None,
                    })
                    .unwrap(),
                    FrameClass::Attempt,
                ),
                (
                    Verb::ToolRun {
                        call: crate::ToolCall {
                            entry: "sentinel-874-run".into(),
                            program: Some("gh".into()),
                            shape: crate::tool::ARGV_SHAPE.into(),
                            slots: std::collections::BTreeMap::new(),
                        },
                        conversation: Some("c".repeat(MAX_CONVERSATION_ID_BYTES)),
                    },
                    FrameClass::Prompt,
                ),
                (
                    Verb::ToolReattach {
                        invocation: crate::InvocationId([0xff; 16]),
                    },
                    FrameClass::Control,
                ),
                (
                    Verb::ToolForms {
                        entry: Some("e".repeat(crate::forms::ENTRY_NAME_MAX)),
                        conversation: Some("c".repeat(crate::MAX_CONVERSATION_ID_BYTES)),
                    },
                    FrameClass::Control,
                ),
            ]
        }

        #[test]
        fn no_session_admin_or_filesystem_verb_takes_the_task_request_cap() {
            for (verb, _) in every_verb() {
                assert!(!takes_task_request_cap(&verb), "{verb:?}");
            }
        }

        fn every_task_verb() -> Vec<Verb> {
            let task = crate::TaskRef::from_id(&crate::TaskId([3; 16]));
            let text = || SecretText(zeroize::Zeroizing::new("t".into()));
            vec![
                task_submit(1),
                Verb::TaskAdd {
                    task: task.clone(),
                    text: text(),
                    bindings: vec![],
                    forge_tokens: crate::ForgeTokens::default(),
                },
                Verb::TaskStatus { task: task.clone() },
                Verb::TaskList {
                    agent: "hobi".into(),
                    after: None,
                },
                Verb::TaskStop { task: task.clone() },
                Verb::TaskDrop { task },
                Verb::StopAll,
                Verb::TaskCollect {
                    agent: "hobi".into(),
                    after: None,
                    task: None,
                },
                Verb::TaskClaim {
                    seen_follow_ups: None,
                },
                Verb::TaskReport {
                    text: text(),
                    seen_follow_ups: None,
                },
                Verb::AgentList { after: None },
            ]
        }

        #[test]
        fn only_the_persons_task_commands_and_session_new_carry_the_count() {
            let carried: std::collections::BTreeSet<String> = every_verb()
                .into_iter()
                .map(|(verb, _)| verb)
                .chain(every_task_verb())
                .filter(carries_board_unseen)
                .map(|verb| {
                    format!("{verb:?}")
                        .split(|c: char| !c.is_alphanumeric())
                        .next()
                        .unwrap_or_default()
                        .to_string()
                })
                .collect();
            assert_eq!(
                carried,
                [
                    "SessionNew",
                    "TaskAdd",
                    "TaskDrop",
                    "TaskStatus",
                    "TaskStop",
                    "TaskSubmit",
                ]
                .map(String::from)
                .into()
            );
        }

        #[test]
        fn class_of_pins_every_verb() {
            let all = every_verb();
            assert_eq!(all.len(), 74);
            let configured = Verb::ToolInvoke {
                call: crate::ToolCall {
                    entry: "sentinel-771-tool".into(),
                    program: Some("gh".into()),
                    shape: crate::tool::ARGV_SHAPE.into(),
                    slots: std::collections::BTreeMap::new(),
                },
                conversation: None,
            };
            assert_eq!(class_of(&configured), FrameClass::Prompt);
            for (verb, class) in all {
                assert_eq!(class_of(&verb), class, "{verb:?}");
            }
        }

        #[test]
        fn every_control_verb_encodes_under_the_control_request_cap_and_round_trips() {
            for (verb, class) in every_verb() {
                let request = Request {
                    task: None,
                    protocol_version: PROTOCOL_VERSION,
                    verb,
                };
                let bytes = encode_request(&request).unwrap();
                assert_eq!(decode_request(&bytes).unwrap(), request);
                if class == FrameClass::Control {
                    assert!(bytes.len() <= CONTROL_REQUEST_MAX);
                }
            }
        }

        fn deepest_path() -> (String, Vec<String>) {
            let depth = MAX_MUTATION_DEPTH as usize;
            let ancestor = format!("/{}", "a".repeat(MAX_MUTATION_PATH_BYTES - 1 - 2 * depth));
            let components: Vec<String> = (0..depth).map(|_| "b".to_string()).collect();
            let path = format!("{ancestor}/{}", components.join("/"));
            assert_eq!(path.len(), MAX_MUTATION_PATH_BYTES);
            (ancestor, components)
        }

        #[test]
        fn an_attempt_request_at_the_path_limit_fits_the_attempt_request_cap() {
            let (ancestor, components) = deepest_path();
            let path = format!("{ancestor}/{}", components.join("/"));
            for verb in [
                Verb::Read {
                    path: path.clone(),
                    conversation: Some("c".repeat(MAX_CONVERSATION_ID_BYTES)),
                    page: Some(PageRequest {
                        offset_line: u64::MAX,
                        limit_lines: u32::MAX,
                        column: u64::MAX,
                    }),
                },
                Verb::FsMkdir {
                    path: path.clone(),
                    parents: true,
                    components,
                    conversation: Some("c".repeat(MAX_CONVERSATION_ID_BYTES)),
                },
                Verb::FsDelete {
                    path: path.clone(),
                    recursive: true,
                    conversation: Some("c".repeat(MAX_CONVERSATION_ID_BYTES)),
                },
                Verb::FsWrite {
                    path,
                    content_length: u64::MAX,
                    mode: WriteMode::CreateExclusive,
                    conversation: Some("c".repeat(MAX_CONVERSATION_ID_BYTES)),
                },
            ] {
                let bytes = encode_request(&Request {
                    task: None,
                    protocol_version: PROTOCOL_VERSION,
                    verb,
                })
                .unwrap();
                assert!(bytes.len() <= ATTEMPT_REQUEST_MAX, "{}", bytes.len());
            }
        }

        #[test]
        fn the_worst_case_grant_fits_the_attempt_response_cap() {
            let (ancestor, components) = deepest_path();
            let mut paths = Vec::new();
            let mut prefix = ancestor;
            for c in &components {
                prefix = format!("{prefix}/{c}");
                paths.push(prefix.clone());
            }
            let grant = MutationGrant {
                id: MutationId {
                    session_id: u64::MAX,
                    intent_seq: u64::MAX,
                },
                scope: MutationScope::Directories { paths },
                limits: MutationLimits {
                    max_effects: u32::MAX,
                    max_depth: u16::MAX,
                    deadline_ms: u64::MAX,
                    max_bytes: u64::MAX,
                },
                label: crate::ObjectLabel {
                    level: "OFFICIAL: SENSITIVE".into(),
                    categories: vec![],
                },
            };
            let bytes = encode_response(&Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::MutationAttempt(grant)),
                None,
            ))
            .unwrap();
            assert!(bytes.len() <= ATTEMPT_RESPONSE_MAX);
        }

        #[test]
        fn the_attempt_response_cap_by_value() {
            assert_eq!(ATTEMPT_RESPONSE_MAX, 524_288);
        }

        #[test]
        fn admits_only_the_verbs_own_class() {
            for (verb, class) in every_verb() {
                for declared in [
                    FrameClass::Control,
                    FrameClass::Attempt,
                    FrameClass::Prompt,
                    FrameClass::LaunchInput,
                ] {
                    assert_eq!(
                        admits(declared, &verb),
                        declared == class,
                        "{verb:?} as {declared:?}"
                    );
                }
            }
        }
    }

    fn reasoning(s: &str) -> Option<SecretText> {
        Some(SecretText(zeroize::Zeroizing::new(s.into())))
    }

    fn one_text() -> Vec<ContentBlock> {
        vec![ContentBlock::Text {
            text: SecretText(zeroize::Zeroizing::new("a".into())),
        }]
    }

    #[test]
    fn an_assistant_turn_with_over_bound_reasoning_is_not_acceptable() {
        let turn = |n: usize| Turn::Assistant {
            content: one_text(),
            tool_calls: vec![],
            reasoning: reasoning(&"r".repeat(n)),
        };
        assert!(turn_is_acceptable(&turn(MAX_REASONING_BYTES)));
        assert!(!turn_is_acceptable(&turn(MAX_REASONING_BYTES + 1)));
    }

    #[test]
    fn reasoning_alone_does_not_make_an_assistant_turn_acceptable() {
        let t = Turn::Assistant {
            content: vec![],
            tool_calls: vec![],
            reasoning: reasoning("r"),
        };
        assert!(!turn_is_acceptable(&t));
    }

    #[test]
    fn reasoning_round_trips_and_its_absence_is_not_encoded() {
        let with = PromptReply {
            menu_bytes: 0,
            blocks: one_text(),
            tool_calls: vec![],
            usage: None,
            reasoning: reasoning("why"),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&with, &mut buf).unwrap();
        let back: PromptReply = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(back, with);

        let without = PromptReply {
            reasoning: None,
            ..with.clone()
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&without, &mut buf).unwrap();
        assert!(!buf.windows(9).any(|w| w == b"reasoning"));
        let back: PromptReply = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(back.reasoning, None);
    }

    #[test]
    fn reasoning_debug_prints_a_length_not_the_text() {
        let t = Turn::Assistant {
            content: vec![],
            tool_calls: vec![],
            reasoning: reasoning("SENTINEL-REASONING"),
        };
        assert!(!format!("{t:?}").contains("SENTINEL-REASONING"));
    }

    const PROMPT_MAX_BYTES_FLOOR: usize = 65_536;

    fn task_submit(prompt_bytes: usize) -> Verb {
        Verb::TaskSubmit {
            task: crate::TaskSubmission {
                schema: crate::TASK_SCHEMA.into(),
                version: crate::TASK_VERSION,
                agent: "hobi".into(),
                ask: crate::Ask::Prompt {
                    prompt: SecretText(zeroize::Zeroizing::new("p".repeat(prompt_bytes))),
                },
                labels: crate::Labels {},
                bindings: vec![],
            },
            forge_tokens: crate::ForgeTokens::default(),
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn a_submit_without_tokens_encodes_as_before() {
        let submit = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::TaskSubmit {
                task: crate::TaskSubmission {
                    schema: crate::TASK_SCHEMA.into(),
                    version: crate::TASK_VERSION,
                    agent: "hobi".into(),
                    ask: crate::Ask::Prompt {
                        prompt: SecretText(zeroize::Zeroizing::new("hi".into())),
                    },
                    labels: crate::Labels {},
                    bindings: vec![crate::BindingRequest::Git(crate::GitRef {
                        server: "forge.example".into(),
                        base: "o/r".into(),
                        change: Some(7),
                    })],
                },
                forge_tokens: crate::ForgeTokens::default(),
            },
            task: None,
        };
        let add = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::TaskAdd {
                task: crate::TaskRef::parse(&"a5".repeat(16)).unwrap(),
                text: SecretText(zeroize::Zeroizing::new("more".into())),
                bindings: vec![],
                forge_tokens: crate::ForgeTokens::default(),
            },
            task: None,
        };
        for (request, golden) in [(submit, SUBMIT_BEFORE_TOKENS), (add, ADD_BEFORE_TOKENS)] {
            let golden = unhex(golden);
            assert_eq!(encode_request(&request).unwrap(), golden);
            assert_eq!(decode_request(&golden).unwrap(), request);
        }
    }

    const SUBMIT_BEFORE_TOKENS: &str = "a27070726f746f636f6c5f76657273696f6e016476657262a16a5461736b5375626d6974a1647461736ba666736368656d616b6d616b6e61652e7461736b6776657273696f6e01656167656e7464686f62696361736ba16650726f6d7074a16670726f6d7074626869666c6162656c73a06862696e64696e677381a163476974a3667365727665726d666f7267652e6578616d706c656462617365636f2f72666368616e676507";
    const ADD_BEFORE_TOKENS: &str = "a27070726f746f636f6c5f76657273696f6e016476657262a1675461736b416464a2647461736b782061356135613561356135613561356135613561356135613561356135613561356474657874646d6f7265";

    #[test]
    fn a_request_without_a_task_still_decodes() {
        let bytes: [u8; 29] = [
            0xa2, 0x70, b'p', b'r', b'o', b't', b'o', b'c', b'o', b'l', b'_', b'v', b'e', b'r',
            b's', b'i', b'o', b'n', 0x01, 0x64, b'v', b'e', b'r', b'b', 0x64, b'P', b'i', b'n',
            b'g',
        ];
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::Ping,
            task: None,
        };
        assert_eq!(decode_request(&bytes).unwrap(), request);
        assert_eq!(encode_request(&request).unwrap(), bytes.to_vec());
    }

    #[test]
    fn a_request_with_a_task_round_trips() {
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::Read {
                path: "/home/u/notes".into(),
                conversation: None,
                page: None,
            },
            task: Some(crate::TaskId([0xa5; 16])),
        };
        let bytes = encode_request(&request).unwrap();
        assert_eq!(decode_request(&bytes).unwrap(), request);
        let value: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let task = value
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("task"))
            .map(|(_, v)| v.clone());
        assert_eq!(task, Some(ciborium::Value::Bytes(vec![0xa5; 16])));
    }

    #[test]
    fn a_task_id_fits_the_frame_budget() {
        let without = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: task_submit(16),
            task: None,
        };
        let with = Request {
            task: Some(crate::TaskId([7; 16])),
            ..without.clone()
        };
        let plain = encode_request(&without).unwrap().len();
        let cited = encode_request(&with).unwrap().len();
        assert_eq!(cited - plain, 1 + 4 + 1 + 16);
        let encoded = encode_request_zeroizing(&with, PROMPT_MAX_BYTES_FLOOR).unwrap();
        assert_eq!(encoded.len(), cited);
        assert_eq!(decode_request(&encoded).unwrap(), with);
        assert!(encode_request_zeroizing(&with, cited - 1).is_err());
    }

    fn board_text(n: usize) -> SecretText {
        SecretText(zeroize::Zeroizing::new("s".repeat(n)))
    }

    fn max_board_draft() -> crate::PostDraft {
        let attachments: Vec<crate::Attachment> = (0..crate::BOARD_ATTACHMENTS_MAX)
            .map(|i| crate::Attachment {
                label: format!("{i}").repeat(crate::BOARD_LABEL_MAX_BYTES),
                media: crate::Media::TextMarkdown,
                content: board_text(1000),
            })
            .collect();
        let used: usize = attachments
            .iter()
            .map(|a| a.label.len() + a.content.0.len())
            .sum();
        crate::PostDraft {
            kind: crate::PostKind::Question,
            to: crate::Addressee::Agents(
                (0..crate::BOARD_ADDRESSEES_MAX)
                    .map(|i| format!("{i}").repeat(32))
                    .collect(),
            ),
            in_reply_to: Some(crate::PostId([0xff; 16])),
            body: board_text(crate::BOARD_POST_MAX_BYTES - used),
            attachments,
        }
    }

    fn board_post(draft: crate::PostDraft) -> crate::Post {
        crate::Post {
            id: crate::PostId([0xee; 16]),
            author: crate::Author::Agent("a".repeat(32)),
            task: Some(crate::TaskId([0xdd; 16])),
            at_secs: i64::MIN,
            labels: crate::Labels {},
            draft,
        }
    }

    fn encoded_len<T: Serialize>(v: &T) -> usize {
        let mut buf = Vec::new();
        ciborium::into_writer(v, &mut buf).unwrap();
        buf.len()
    }

    #[test]
    fn a_max_size_board_post_fits_the_prompt_request_at_the_floor() {
        let draft = max_board_draft();
        assert_eq!(draft.content_len(), crate::BOARD_POST_MAX_BYTES);
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            verb: Verb::BoardPost { post: draft },
            task: Some(crate::TaskId([0xa5; 16])),
        };
        assert_eq!(class_of(&request.verb), FrameClass::Prompt);
        let cap = crate::prompt_request_cap(PROMPT_MAX_BYTES_FLOOR);
        let encoded = encode_request_zeroizing(&request, cap).unwrap();
        assert!(encoded.len() <= cap, "{}", encoded.len());
        assert_eq!(decode_request(&encoded).unwrap(), request);
    }

    #[test]
    fn a_page_of_max_posts_ended_by_the_byte_budget_fits_the_prompt_response_at_the_floor() {
        let budget = crate::board_page_budget(PROMPT_MAX_BYTES_FLOOR);
        let mut posts = Vec::new();
        let mut used = 0usize;
        loop {
            let post = board_post(max_board_draft());
            let size = encoded_len(&post);
            if used + size > budget || posts.len() == crate::BOARD_READ_PAGE_POSTS {
                break;
            }
            used += size;
            posts.push(post);
        }
        assert!(!posts.is_empty());
        assert!(posts.len() < crate::BOARD_READ_PAGE_POSTS);
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::BoardPage(crate::BoardPage { posts, more: true })),
            Some(CatalogDigest([0xff; 48])),
        );
        let bytes = encode_response(&response).unwrap();
        assert!(
            bytes.len() <= crate::prompt_response_cap(PROMPT_MAX_BYTES_FLOOR),
            "{}",
            bytes.len()
        );
        assert_eq!(decode_response(&bytes).unwrap(), response);
    }

    fn listing_entry(draft: crate::PostDraft) -> crate::BoardEntry {
        crate::BoardEntry {
            seq: u64::MAX,
            post: board_post(draft),
            held: vec![crate::BoardHold::Author, crate::BoardHold::Person],
        }
    }

    #[test]
    fn a_listing_of_max_entries_ended_by_the_byte_budget_fits_the_prompt_response_at_the_floor() {
        let budget = crate::board_page_budget(PROMPT_MAX_BYTES_FLOOR);
        let mut entries = Vec::new();
        let mut used = 0usize;
        loop {
            let entry = listing_entry(max_board_draft());
            let size = encoded_len(&entry);
            if used + size > budget || entries.len() == crate::BOARD_READ_PAGE_POSTS {
                break;
            }
            used += size;
            entries.push(entry);
        }
        assert!(!entries.is_empty());
        assert!(entries.len() < crate::BOARD_READ_PAGE_POSTS);
        let decoded_entries: Vec<crate::BoardEntry> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| crate::BoardEntry {
                seq: u64::MAX - u64::try_from(entries.len() - 1 - i).unwrap(),
                ..e.clone()
            })
            .collect();
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::BoardListing(crate::BoardListing {
                entries: decoded_entries,
                older: Some(u64::MAX),
            })),
            Some(CatalogDigest([0xff; 48])),
        );
        let bytes = encode_response(&response).unwrap();
        assert!(
            bytes.len() <= crate::prompt_response_cap(PROMPT_MAX_BYTES_FLOOR),
            "{}",
            bytes.len()
        );
        assert_eq!(decode_response(&bytes).unwrap(), response);
    }

    #[test]
    fn a_listing_of_32_minimum_entries_fits_the_floor() {
        let mut draft = max_board_draft();
        draft.attachments.clear();
        draft.body = board_text(1);
        let entry = listing_entry(draft);
        let entries = crate::BOARD_READ_PAGE_POSTS + 1;
        assert!(
            entries * encoded_len(&entry) <= crate::board_page_budget(PROMPT_MAX_BYTES_FLOOR),
            "{}",
            encoded_len(&entry)
        );
    }

    #[test]
    fn the_board_manage_replies_round_trip_under_the_control_response_cap() {
        for payload in [
            Payload::BoardSettings(crate::BoardSettings {
                enabled: true,
                report: crate::BoardReport::Summary,
            }),
            Payload::BoardSettings(crate::BoardSettings::default()),
            Payload::BoardCleared(crate::BoardCleared {
                removed: u32::MAX,
                more: true,
            }),
            Payload::BoardCleared(crate::BoardCleared {
                removed: 0,
                more: false,
            }),
            Payload::BoardSeen,
        ] {
            let response = Response::new(PROTOCOL_VERSION, RespResult::Ok(payload), None);
            let bytes = encode_response(&response).unwrap();
            assert!(bytes.len() <= crate::frame::CONTROL_RESPONSE_MAX);
            assert_eq!(decode_response(&bytes).unwrap(), response);
        }
    }

    #[test]
    fn a_board_list_without_new_encodes_as_before() {
        use ciborium::Value;
        let text = |s: &str| Value::Text(s.into());
        let body = |fields: Vec<(Value, Value)>| {
            let mut out = Vec::new();
            ciborium::into_writer(
                &Value::Map(vec![(text("BoardList"), Value::Map(fields))]),
                &mut out,
            )
            .unwrap();
            out
        };
        let encoded = |verb: &Verb| {
            let mut out = Vec::new();
            ciborium::into_writer(verb, &mut out).unwrap();
            out
        };
        let decoded = |b: &[u8]| ciborium::from_reader::<Verb, _>(b).unwrap();
        for (before, value) in [(None, Value::Null), (Some(7), Value::Integer(7.into()))] {
            let old = body(vec![(text("before"), value.clone())]);
            let verb = Verb::BoardList { before, new: false };
            assert_eq!(encoded(&verb), old);
            assert_eq!(decoded(&old), verb);
            let marked = body(vec![
                (text("before"), value),
                (text("new"), Value::Bool(true)),
            ]);
            let verb = Verb::BoardList { before, new: true };
            assert_eq!(encoded(&verb), marked);
            assert_eq!(decoded(&marked), verb);
        }
    }

    #[test]
    fn a_page_of_min_posts_is_ended_by_the_count_cap() {
        let mut draft = max_board_draft();
        draft.attachments.clear();
        draft.body = board_text(1);
        let post = board_post(draft);
        let posts = crate::BOARD_READ_PAGE_POSTS + 1;
        assert!(
            posts * encoded_len(&post) <= crate::board_page_budget(PROMPT_MAX_BYTES_FLOOR),
            "{}",
            encoded_len(&post)
        );
    }

    #[test]
    fn a_task_submission_over_1_kib_is_a_prompt_frame() {
        let verb = task_submit(2048);
        assert_eq!(class_of(&verb), FrameClass::Prompt);
        assert!(admits(FrameClass::Prompt, &verb));
        assert!(!admits(FrameClass::Control, &verb));
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            verb,
            task: None,
        };
        let encoded = encode_request_zeroizing(&request, PROMPT_MAX_BYTES_FLOOR).unwrap();
        assert!(encoded.len() > crate::CONTROL_REQUEST_MAX);
        assert_eq!(decode_request(&encoded).unwrap(), request);
    }

    fn catalog_view(n: usize) -> ToolCatalogReply {
        ToolCatalogReply {
            digest: CatalogDigest([0x5a; 48]),
            graph: crate::Bytes::new(zeroize::Zeroizing::new(vec![0x47; n])),
        }
    }

    #[test]
    fn the_catalog_budget_is_the_control_frame_less_its_envelope() {
        assert_eq!(TOOL_CATALOG_ENVELOPE, 1024);
        assert_eq!(
            TOOL_CATALOG_MAX_BYTES,
            crate::frame::CONTROL_RESPONSE_MAX - 1024
        );
    }

    #[test]
    fn a_max_size_catalog_reply_fits_the_control_frame() {
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::ToolCatalog(catalog_view(TOOL_CATALOG_MAX_BYTES))),
            Some(CatalogDigest([0xa5; 48])),
        );
        let bytes = encode_response(&response).unwrap();
        assert!(
            bytes.len() <= crate::frame::CONTROL_RESPONSE_MAX,
            "{}",
            bytes.len()
        );
        assert_eq!(decode_response(&bytes).unwrap(), response);
    }

    #[test]
    fn an_oversize_graph_does_not_decode() {
        let encode = |n| {
            let mut buf = Vec::new();
            ciborium::into_writer(&catalog_view(n), &mut buf).unwrap();
            buf
        };
        let at_max = encode(TOOL_CATALOG_MAX_BYTES);
        let back: ToolCatalogReply = ciborium::from_reader(at_max.as_slice()).unwrap();
        assert_eq!(back, catalog_view(TOOL_CATALOG_MAX_BYTES));
        let over = encode(TOOL_CATALOG_MAX_BYTES + 1);
        assert!(ciborium::from_reader::<ToolCatalogReply, _>(over.as_slice()).is_err());
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::ToolCatalog(catalog_view(
                TOOL_CATALOG_MAX_BYTES + 1,
            ))),
            None,
        );
        let bytes = encode_response(&response).unwrap();
        assert!(decode_response(&bytes).is_err());
    }

    #[test]
    fn a_response_without_a_digest_encodes_byte_identically() {
        let pinned: [u8; 35] = [
            0xa2, 0x70, b'p', b'r', b'o', b't', b'o', b'c', b'o', b'l', b'_', b'v', b'e', b'r',
            b's', b'i', b'o', b'n', 0x01, 0x66, b'r', b'e', b's', b'u', b'l', b't', 0xa1, 0x62,
            b'O', b'k', 0x64, b'P', b'o', b'n', b'g',
        ];
        let response = Response::new(PROTOCOL_VERSION, RespResult::Ok(Payload::Pong), None);
        assert_eq!(encode_response(&response).unwrap(), pinned.to_vec());
        assert_eq!(decode_response(&pinned).unwrap(), response);
    }

    #[test]
    fn a_digest_is_a_cbor_byte_string() {
        let mut buf = Vec::new();
        ciborium::into_writer(&CatalogDigest([0x11; 48]), &mut buf).unwrap();
        let value: ciborium::Value = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(value, ciborium::Value::Bytes(vec![0x11; 48]));
        for n in [32, 47, 49] {
            let mut buf = Vec::new();
            ciborium::into_writer(&ciborium::Value::Bytes(vec![0; n]), &mut buf).unwrap();
            assert!(ciborium::from_reader::<CatalogDigest, _>(buf.as_slice()).is_err());
        }
    }

    #[test]
    fn a_refused_digest_or_graph_names_what_was_expected() {
        let mut buf = Vec::new();
        ciborium::into_writer(&ciborium::Value::Bytes(vec![0; 32]), &mut buf).unwrap();
        let err = ciborium::from_reader::<CatalogDigest, _>(buf.as_slice()).unwrap_err();
        assert!(
            format!("{err:?}").contains("expected a 48-byte byte string"),
            "{err:?}"
        );
        let reply = ciborium::Value::Map(vec![
            ("digest".into(), ciborium::Value::Bytes(vec![0; 48])),
            (
                "graph".into(),
                ciborium::Value::Bytes(vec![0; TOOL_CATALOG_MAX_BYTES + 1]),
            ),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&reply, &mut buf).unwrap();
        let err = ciborium::from_reader::<ToolCatalogReply, _>(buf.as_slice()).unwrap_err();
        let want = format!("expected a catalog graph of at most {TOOL_CATALOG_MAX_BYTES} bytes");
        assert!(format!("{err:?}").contains(&want), "{err:?}");
    }

    #[test]
    fn a_response_with_a_digest_round_trips() {
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::TaskIdle),
            Some(CatalogDigest([0x3c; 48])),
        );
        let bytes = encode_response(&response).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), response);
        let value: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let digest = value
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("catalog_digest"))
            .map(|(_, v)| v.clone());
        assert_eq!(digest, Some(ciborium::Value::Bytes(vec![0x3c; 48])));
    }

    fn launch_obligations() -> Vec<WireObligation> {
        let params = std::collections::BTreeMap::from([
            (
                "argv".to_string(),
                WireAttr::List(vec!["pr".into(), "view".into()]),
            ),
            ("forge.base".to_string(), WireAttr::Set(vec!["read".into()])),
            ("mode".to_string(), WireAttr::Str("shape".into())),
            ("subject.uid".to_string(), WireAttr::Int(1000)),
            ("verified".to_string(), WireAttr::Bool(true)),
        ]);
        vec![
            WireObligation {
                id: "tool.launch".into(),
                params,
                signature: None,
            },
            WireObligation {
                id: "workspace.mask".into(),
                params: std::collections::BTreeMap::new(),
                signature: None,
            },
        ]
    }

    #[test]
    fn response_with_obligations_round_trips() {
        let response = Response {
            obligations: Some(launch_obligations()),
            ..Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::TaskIdle),
                Some(CatalogDigest([0x3c; 48])),
            )
        };
        let bytes = encode_response(&response).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), response);
        let bare = Response::new(PROTOCOL_VERSION, RespResult::Ok(Payload::TaskIdle), None);
        assert_eq!(bare.obligations, None);
        let bare_bytes = encode_response(&bare).unwrap();
        assert!(!bare_bytes
            .windows(b"obligations".len())
            .any(|w| w == b"obligations"));
        assert_eq!(decode_response(&bare_bytes).unwrap(), bare);
    }

    #[test]
    fn pre_change_response_type_decodes_a_frame_with_obligations() {
        #[derive(Debug, Deserialize)]
        struct PreChangeResponse {
            protocol_version: u16,
            result: RespResult,
            #[serde(default)]
            catalog_digest: Option<CatalogDigest>,
        }
        let response = Response {
            obligations: Some(launch_obligations()),
            ..Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::Pong),
                Some(CatalogDigest([0x11; 48])),
            )
        };
        let bytes = encode_response(&response).unwrap();
        assert!(bytes
            .windows(b"obligations".len())
            .any(|w| w == b"obligations"));
        let old: PreChangeResponse = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(old.protocol_version, PROTOCOL_VERSION);
        assert_eq!(old.result, RespResult::Ok(Payload::Pong));
        assert_eq!(old.catalog_digest, Some(CatalogDigest([0x11; 48])));
    }

    #[test]
    fn a_response_without_board_unseen_encodes_as_before() {
        let bare = Response::new(PROTOCOL_VERSION, RespResult::Ok(Payload::TaskIdle), None);
        assert_eq!(bare.board_unseen, None);
        let bytes = encode_response(&bare).unwrap();
        assert!(!bytes
            .windows(b"board_unseen".len())
            .any(|w| w == b"board_unseen"));
        #[derive(Serialize)]
        struct PreChangeResponse {
            protocol_version: u16,
            result: RespResult,
        }
        let before = PreChangeResponse {
            protocol_version: PROTOCOL_VERSION,
            result: RespResult::Ok(Payload::TaskIdle),
        };
        assert_eq!(bytes, encode_response_value(&before));
        assert_eq!(decode_response(&bytes).unwrap(), bare);
        for unseen in [crate::BoardUnseen::Exact(3), crate::BoardUnseen::Over] {
            let counted = Response {
                board_unseen: Some(unseen),
                ..bare.clone()
            };
            let bytes = encode_response(&counted).unwrap();
            assert_eq!(decode_response(&bytes).unwrap(), counted);
        }
    }

    fn encode_response_value<T: Serialize>(v: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(v, &mut buf).unwrap();
        buf
    }

    #[test]
    fn a_pre_change_response_type_decodes_a_frame_with_board_unseen() {
        #[derive(Debug, Deserialize)]
        struct PreChangeResponse {
            protocol_version: u16,
            result: RespResult,
            #[serde(default)]
            catalog_digest: Option<CatalogDigest>,
        }
        for unseen in [crate::BoardUnseen::Exact(32), crate::BoardUnseen::Over] {
            let response = Response {
                board_unseen: Some(unseen),
                ..Response::new(
                    PROTOCOL_VERSION,
                    RespResult::Ok(Payload::Pong),
                    Some(CatalogDigest([0x11; 48])),
                )
            };
            let bytes = encode_response(&response).unwrap();
            assert!(bytes
                .windows(b"board_unseen".len())
                .any(|w| w == b"board_unseen"));
            let old: PreChangeResponse = ciborium::from_reader(bytes.as_slice()).unwrap();
            assert_eq!(old.protocol_version, PROTOCOL_VERSION);
            assert_eq!(old.result, RespResult::Ok(Payload::Pong));
            assert_eq!(old.catalog_digest, Some(CatalogDigest([0x11; 48])));
        }
    }

    #[test]
    fn a_response_with_an_exact_count_over_32_never_decodes() {
        use ciborium::Value;
        let bytes = encode_response(&Response {
            board_unseen: Some(crate::BoardUnseen::Exact(32)),
            ..Response::new(PROTOCOL_VERSION, RespResult::Ok(Payload::Pong), None)
        })
        .unwrap();
        let mut value: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let Value::Map(fields) = &mut value else {
            panic!("a response is a map");
        };
        for (k, v) in fields.iter_mut() {
            if *k == Value::Text("board_unseen".into()) {
                *v = Value::Map(vec![(
                    Value::Text("exact".into()),
                    Value::Integer(33.into()),
                )]);
            }
        }
        let widened = encode_response_value(&value);
        let refused = decode_response(&widened).unwrap_err().to_string();
        assert!(refused.contains("is over 32"), "{refused}");
    }

    #[test]
    fn debug_shows_no_graph_bytes() {
        let view = ToolCatalogReply {
            digest: CatalogDigest([0xab; 48]),
            graph: crate::Bytes::new(zeroize::Zeroizing::new(b"SENTINEL-GRAPH".to_vec())),
        };
        let shown = format!("{:?}", Payload::ToolCatalog(view));
        assert!(!shown.contains("SENTINEL-GRAPH"), "{shown}");
        assert!(shown.contains("<14 bytes>"), "{shown}");
        assert!(shown.contains(&"ab".repeat(32)), "{shown}");
    }

    fn signed_launch(sig_byte: u8) -> WireObligation {
        WireObligation {
            signature: Some(crate::TaskSignature {
                alg: "sentinel-771-alg".into(),
                leaf: crate::Bytes::new(zeroize::Zeroizing::new(vec![sig_byte; 8])),
                chain: vec![crate::Bytes::new(zeroize::Zeroizing::new(vec![2; 4]))],
                sig: crate::Bytes::new(zeroize::Zeroizing::new(vec![sig_byte; 64])),
            }),
            ..launch_obligations().remove(0)
        }
    }

    #[test]
    fn a_response_with_a_signed_obligation_round_trips() {
        let response = Response {
            obligations: Some(vec![signed_launch(7)]),
            ..Response::new(
                PROTOCOL_VERSION,
                RespResult::Ok(Payload::ToolPermitted { pull: None }),
                None,
            )
        };
        let bytes = encode_response(&response).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), response);
        let unsigned = encode_response_value(&launch_obligations().remove(0));
        assert!(!unsigned
            .windows(b"signature".len())
            .any(|w| w == b"signature"));
    }

    #[test]
    fn a_pre_change_obligation_type_decodes_a_signed_one() {
        #[derive(Debug, Deserialize)]
        struct PreChangeObligation {
            id: String,
            params: std::collections::BTreeMap<String, WireAttr>,
        }
        let signed = signed_launch(7);
        let bytes = encode_response_value(&signed);
        assert!(bytes.windows(b"signature".len()).any(|w| w == b"signature"));
        let old: PreChangeObligation = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(old.id, signed.id);
        assert_eq!(old.params, signed.params);
    }

    #[test]
    fn tool_permitted_carries_the_pull_identity_and_debug_hides_it() {
        let id = |tail: &str| {
            let hex = format!("5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe{tail}");
            crate::ProxyIdentityHex::new(zeroize::Zeroizing::new(hex)).unwrap()
        };
        let proxied = Payload::ToolPermittedProxy {
            identity: id("0001"),
            pull: id("9002"),
        };
        let unproxied = Payload::ToolPermitted {
            pull: Some(id("9003")),
        };
        for payload in [
            proxied.clone(),
            unproxied.clone(),
            Payload::ToolPermitted { pull: None },
        ] {
            let response = Response {
                obligations: Some(vec![signed_launch(7)]),
                ..Response::new(PROTOCOL_VERSION, RespResult::Ok(payload.clone()), None)
            };
            let bytes = encode_response(&response).unwrap();
            assert_eq!(decode_response(&bytes).unwrap(), response);
            assert!(!format!("{response:?}").contains("5e17e1d0"));
        }
        let Payload::ToolPermittedProxy { identity, pull } = &proxied else {
            unreachable!()
        };
        assert!(identity.as_str().ends_with("0001") && pull.as_str().ends_with("9002"));
        assert_ne!(proxied, unproxied);
        assert_ne!(unproxied, Payload::ToolPermitted { pull: None });
    }

    #[test]
    fn a_run_started_that_names_no_release_releases_the_exit_only() {
        fn without_release(v: &mut ciborium::Value) {
            match v {
                ciborium::Value::Map(entries) => {
                    entries.retain(|(k, _)| k.as_text() != Some("release"));
                    entries.iter_mut().for_each(|(_, v)| without_release(v));
                }
                ciborium::Value::Array(items) => items.iter_mut().for_each(without_release),
                _ => {}
            }
        }
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::RunStarted {
                invocation: crate::InvocationId([0x88; 16]),
                release: crate::run_order::Release::Output,
            }),
            None,
        );
        let bytes = encode_response(&response).unwrap();
        let mut value: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
        without_release(&mut value);
        let mut stripped = Vec::new();
        ciborium::into_writer(&value, &mut stripped).unwrap();
        assert_ne!(stripped, bytes);
        assert_eq!(
            decode_response(&stripped).unwrap().result,
            RespResult::Ok(Payload::RunStarted {
                invocation: crate::InvocationId([0x88; 16]),
                release: crate::run_order::Release::StatusOnly,
            })
        );
    }

    #[test]
    fn run_credentials_round_trips_and_an_absent_forge_asks_for_none() {
        let asked = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::RunCredentials {
                own_forge: Some(crate::run_order::OwnForge {
                    server: "sentinel-874.forge".into(),
                    delivery: ["env:GH_TOKEN".to_owned(), "git-credential-file".to_owned()].into(),
                }),
            }),
            None,
        );
        let bytes = encode_response(&asked).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), asked);
        assert!(bytes.len() <= crate::frame::CONTROL_RESPONSE_MAX);
        let none = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::RunCredentials { own_forge: None }),
            None,
        );
        let mut value: ciborium::Value =
            ciborium::from_reader(&encode_response(&none).unwrap()[..]).unwrap();
        fn without_forge(v: &mut ciborium::Value) {
            match v {
                ciborium::Value::Map(entries) => {
                    entries.retain(|(k, _)| k.as_text() != Some("own_forge"));
                    entries.iter_mut().for_each(|(_, v)| without_forge(v));
                }
                ciborium::Value::Array(items) => items.iter_mut().for_each(without_forge),
                _ => {}
            }
        }
        without_forge(&mut value);
        let mut stripped = Vec::new();
        ciborium::into_writer(&value, &mut stripped).unwrap();
        assert_eq!(decode_response(&stripped).unwrap(), none);
    }

    #[test]
    fn run_started_names_the_invocation_and_carries_no_obligation() {
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::RunStarted {
                invocation: crate::InvocationId([0x87; 16]),
                release: crate::run_order::Release::Output,
            }),
            None,
        );
        let bytes = encode_response(&response).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), response);
        assert!(bytes.len() <= crate::frame::CONTROL_RESPONSE_MAX);
        assert_eq!(response.obligations, None);
    }

    #[test]
    fn web_verbs_round_trip_cbor() {
        for verb in [
            Verb::WebFetch {
                url: SecretText::new("https://example.com/sentinel-566"),
                conversation: Some("c-1".into()),
            },
            Verb::WebFetch {
                url: SecretText::new("http://docs.rs:8080/"),
                conversation: None,
            },
            Verb::WebSearch {
                query: SecretText::new("sentinel-566 query"),
                conversation: Some("c-1".into()),
            },
            Verb::WebSearch {
                query: SecretText::new(""),
                conversation: None,
            },
        ] {
            let request = Request {
                protocol_version: PROTOCOL_VERSION,
                verb: verb.clone(),
                task: None,
            };
            let bytes = encode_request(&request).unwrap();
            assert_eq!(decode_request(&bytes).unwrap(), request);
            assert_eq!(
                bytes
                    .windows(b"conversation".len())
                    .any(|w| w == b"conversation"),
                matches!(
                    verb,
                    Verb::WebFetch {
                        conversation: Some(_),
                        ..
                    } | Verb::WebSearch {
                        conversation: Some(_),
                        ..
                    }
                ),
                "{verb:?}"
            );
            assert_eq!(class_of(&verb), FrameClass::Attempt, "{verb:?}");
            assert!(!format!("{verb:?}").contains("sentinel-566"), "{verb:?}");
            assert!(!takes_task_request_cap(&verb), "{verb:?}");
            assert!(!carries_board_unseen(&verb), "{verb:?}");
        }
        let hex = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0566";
        let payload = Payload::WebPermitted {
            identity: crate::ProxyIdentityHex::new(zeroize::Zeroizing::new(hex.into())).unwrap(),
            proxy: "127.0.0.1:8899".parse().unwrap(),
            url: SecretText::new("https://search.example/search?q=sentinel-566-url"),
            max_bytes: 65_536,
            deadline_ms: 15_000,
        };
        let response = Response::new(PROTOCOL_VERSION, RespResult::Ok(payload.clone()), None);
        let bytes = encode_response(&response).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), response);
        assert!(!format!("{response:?}").contains("5e17e1d0"));
        assert!(!format!("{response:?}").contains("sentinel-566-url"));
        let RespResult::Ok(Payload::WebPermitted {
            proxy,
            max_bytes,
            deadline_ms,
            ..
        }) = decode_response(&bytes).unwrap().result
        else {
            unreachable!()
        };
        assert_eq!(
            (proxy, max_bytes, deadline_ms),
            ("127.0.0.1:8899".parse().unwrap(), 65_536, 15_000)
        );
    }

    #[test]
    fn tool_permitted_is_its_own_payload() {
        let response = Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(Payload::ToolPermitted { pull: None }),
            None,
        );
        let bytes = encode_response(&response).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), response);
        assert_ne!(Payload::ToolPermitted { pull: None }, Payload::BoardSeen);
        assert_ne!(Payload::ToolPermitted { pull: None }, Payload::TaskIdle);
    }
}
