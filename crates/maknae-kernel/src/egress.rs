//! The seam between the PDP and the egress process (#172, ADR-0023 decision 3).
//! `maknaed` never terminates outbound TLS and never holds the provider key; a
//! permitted `session.prompt` is handed to an [`Egress`] backend. The
//! write-ahead ordering (ADR-0019 §41) is a TYPE here, not a statement order:
//! [`Egress::send`] takes a [`DurableEgressIntent`], which only
//! [`commit_intent`] constructs, and only after the audit append succeeded.
//! Reversing the order does not compile. In Cooky the only production backend
//! is [`Unavailable`]; it fails `ready()` BEFORE any intent exists, so a
//! refusal is never recorded as a send. #240 supplies the real backend.

use crate::blocking_guard::AUDIT_APPEND_TIMEOUT;
use maknae_audit_append::{AuditEmit, AuditError, AuditRecord, EgressStatus};
use maknae_proto::{ContentBlock, PromptReply, Turn};
use std::borrow::Cow;
use std::sync::Arc;

#[derive(Clone, PartialEq, Eq)]
pub struct EgressRequest {
    /// `provider:<name>`, per request (#240a I1).
    pub destination: String,
    /// The admitted provider's endpoint, resolved by the kernel; the deputy parses no provider set.
    pub endpoint: String,
    pub model: String,
    /// Composed from the admitted choice and the session's subject, never from root configuration.
    pub key_vault_path: String,
    /// From the user's admitted choice, never from root configuration.
    pub key_field: String,
    pub sealed_key: maknae_proto::SealedKey,
    /// #242: the registry's reasoning level, carried per request like `model`.
    pub reasoning_effort: Option<String>,
    pub output_tokens: Option<u64>,
    pub output_tokens_field: Option<maknae_proto::OutputTokensField>,
    pub conversation: String,
    pub scope: maknae_proto::desired::WorkScope,
    pub turns: Vec<Turn>,
    pub menu: maknae_proto::forms::MenuFrame,
}

impl EgressRequest {
    pub fn for_choice(
        c: &crate::provider_choice::AdmittedChoice<'_>,
        destination: String,
        conversation: String,
        turns: Vec<Turn>,
        output_tokens: Option<u64>,
        scope: maknae_proto::desired::WorkScope,
    ) -> Self {
        let output_tokens_field =
            output_tokens.map(|_| match c.provider.output_tokens_field.as_deref() {
                Some("max_tokens") => maknae_proto::OutputTokensField::MaxTokens,
                _ => maknae_proto::OutputTokensField::MaxCompletionTokens,
            });
        EgressRequest {
            destination,
            endpoint: c.provider.endpoint.clone(),
            model: c.model.to_string(),
            key_vault_path: c.key_vault_path.clone(),
            key_field: c.key_field.to_string(),
            sealed_key: c.sealed_key.clone(),
            reasoning_effort: c.provider.reasoning_effort.clone(),
            output_tokens,
            output_tokens_field,
            conversation,
            scope,
            turns: crate::launch_meta::without_meta(turns),
            menu: maknae_proto::forms::MenuFrame::default(),
        }
    }
}

impl std::fmt::Debug for EgressRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressRequest")
            .field("destination", &self.destination)
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("key_vault_path", &"<omitted>")
            .field("key_field", &"<omitted>")
            .field("sealed_key", &"<omitted>")
            .field("reasoning_effort", &self.reasoning_effort)
            .field("output_tokens", &self.output_tokens)
            .field("output_tokens_field", &self.output_tokens_field)
            .field("conversation", &self.conversation)
            .field("scope", &self.scope)
            .field("turns", &format_args!("<{} turns>", self.turns.len()))
            .field("menu", &format_args!("<{} forms>", self.menu.forms.len()))
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressReply {
    pub reply: PromptReply,
}

/// Why a send did not complete — and, the part the trail depends on, WHEN.
/// `Transport` is a failure BEFORE the request left (nothing sent);
/// `AfterSend` is a failure after it left, so delivery is unknown;
/// `DeadlineExpired` is the backend's own budget running out after the
/// request left (the kernel's outer timeout maps to the same outcome).
/// [`SendOutcome::LandedUndelivered`] is the kernel's own
/// refusal to deliver a reply that DID arrive, or the Egress Daemon's report
/// that the provider's answer was unusable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressFailure {
    NotConfigured,
    Transport(String),
    /// The backend's own deadline ran out once the kernel had begun writing
    /// the request — from that point delivery is unknown, exactly as under
    /// the kernel's outer timeout on the same value. (Spent before the first
    /// write it is the same variant: conservative, never "nothing left".) Distinguished from `Transport` so the trail records
    /// `DeadlineExpired` rather than `Failed` (which claims nothing left) and
    /// the egress breaker counts it as an expiry, not a success (codex on
    /// #240: the inner budget usually fires first).
    DeadlineExpired,
    /// Something failed from the point the kernel began writing the request
    /// to the deputy: the deputy closed the connection, the reply was
    /// malformed, or its frame was over the cap. Bytes may or may
    /// not have crossed; the record is conservative. Recorded as
    /// [`SendOutcome::OutcomeUnknown`], never `Failed`: "nothing left" would
    /// be a false statement about content that did (codex on #240).
    AfterSend(String),
    /// The deputy refused before any provider I/O: nothing left, recorded `Failed`.
    RefusedBeforeSend,
    /// The deputy had no free slot and refused before any provider I/O: nothing left, recorded `Failed`.
    DeputyAtCapacity,
    /// The daemon's own egress worker budget was spent; refused without spawning, recorded `Failed`.
    KernelAtCapacity,
    /// The egress breaker is open after repeated deadlines; refused without spawning, recorded `Failed`.
    CircuitOpen,
    /// The deputy could not be connected to (down or restarting); nothing was written, recorded `Failed`.
    DeputyUnreachable(String),
    /// The Egress Daemon stopped the call before any provider I/O: recorded `Failed`.
    Stopped,
    /// The Egress Daemon stopped the call during provider I/O: recorded `OutcomeUnknown`.
    StoppedInFlight,
    /// The deputy holds a provider answer it could not use: recorded `LandedUndelivered` (#427).
    ReplyUnusable {
        defect: maknae_proto::ReplyDefect,
        usage: Option<maknae_proto::Usage>,
    },
    /// The Egress Daemon's policy graph refused the call before any provider I/O: recorded `Failed`.
    Graph(maknae_proto::GraphRefusal),
}

/// Proof of a durable intent. No public constructor: a value exists only
/// because `commit_intent` appended its record and the sink said Ok.
pub struct DurableEgressIntent {
    record: AuditRecord,
}

impl DurableEgressIntent {
    pub fn record(&self) -> &AuditRecord {
        &self.record
    }
    /// Test-only. Production still has NO public constructor: a value exists
    /// only because `commit_intent` appended its record and the sink said Ok.
    #[cfg(test)]
    pub(crate) fn for_test(record: AuditRecord) -> Self {
        Self { record }
    }
    /// Test-only canned intent, shared with `egress_socket`'s tests. An
    /// associated fn rather than a free one so its `#[cfg(test)]` is not at
    /// column 0 — the coverage gate requires a column-0 `#[cfg(test)]` to be
    /// followed by `mod `, which keeps test code unambiguously excludable.
    #[cfg(test)]
    pub(crate) fn canned_for_test() -> Self {
        Self::for_test(self::tests::intent_record())
    }
}

pub async fn commit_intent<E: AuditEmit>(
    emit: &E,
    record: AuditRecord,
) -> Result<DurableEgressIntent, AuditError> {
    emit.emit_within(&record, AUDIT_APPEND_TIMEOUT).await?;
    Ok(DurableEgressIntent { record })
}

pub trait Egress: Send + Sync {
    /// Cheap and side-effect-free: may this backend be asked to send at all?
    fn ready(&self) -> Result<(), EgressFailure>;
    /// The outer bound the kernel places on one `send` (#240: the
    /// egress-specific deadline #172 handed over by name — `transport.
    /// read_timeout_ms` was never a provider deadline). The backend states
    /// it, so `handle`'s signature and its many call sites stay unchanged.
    fn deadline(&self) -> std::time::Duration;
    /// Send. The intent is the caller's proof that the trail already holds it.
    /// Blocking is allowed: the kernel calls this on a blocking worker under a deadline.
    fn send(
        &self,
        intent: &DurableEgressIntent,
        req: EgressRequest,
    ) -> Result<EgressReply, EgressFailure>;
}

/// The backend when NO provider is registered (#240): nothing can leave, so
/// nothing is configured to carry it. Also every test's default.
pub struct Unavailable;

impl Egress for Unavailable {
    fn ready(&self) -> Result<(), EgressFailure> {
        Err(EgressFailure::NotConfigured)
    }
    /// Never consulted: `ready()` refuses first. Zero, so a caller that
    /// somehow reached `send` would not wait on a backend that cannot send.
    fn deadline(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
    fn send(
        &self,
        _: &DurableEgressIntent,
        _: EgressRequest,
    ) -> Result<EgressReply, EgressFailure> {
        Err(EgressFailure::NotConfigured)
    }
}

/// The account the deputy runs as (`packaging/common/maknae.sysusers`); the
/// only peer the kernel will write a prompt to.
pub const EGRESS_USER: &str = "_maknae-egress";
/// The largest reply frame the kernel accepts from the deputy — mirrors the
/// deputy's own request cap (`serve.rs`). A DoS bound on allocation only: the
/// delivered reply is bounded again by `transport.prompt_max_bytes`.
///
/// The VALUE is `maknae-proto`'s, shared with the deputy so the two ends
/// cannot drift (corrected 2026-09-22, #241 item B: this was its own
/// `1024 * 1024` literal, and the deputy's reply encoder now needs the same
/// number to size its fixed buffer — two copies of `1024 * 1024` drifting
/// apart is the failure `EGRESS_REQUEST_FRAME_MAX_BYTES` already records on
/// the other leg).
pub const EGRESS_MAX_REPLY_FRAME_BYTES: usize = maknae_proto::EGRESS_REPLY_FRAME_MAX_BYTES;

/// The largest request frame the kernel will WRITE to the deputy — the
/// deputy's own `MAX_REQUEST_FRAME_BYTES`, checked here BEFORE the first byte
/// leaves. Without it a prompt that fills `transport.prompt_max_bytes` at its
/// 16 MiB ceiling re-wraps into a larger egress frame, the deputy refuses it
/// as oversize after reading it, and the trail says "outcome unknown" for a
/// prompt that provably never reached a provider (review round 3). Refused
/// here it is a pre-send failure: `Failed`, the true record. The VALUE is
/// `maknae-proto`'s, shared with the deputy so the two ends cannot drift.
pub const EGRESS_MAX_REQUEST_FRAME_BYTES: usize = maknae_proto::EGRESS_REQUEST_FRAME_MAX_BYTES;

/// Which send failures the egress breaker counts as an EXPIRY (toward its
/// trip) rather than a completed attempt: only the backend's own deadline.
/// A pre-send failure and a post-send failure both mean the worker came back
/// promptly; a stall is what the breaker exists to bound. Pure and T1 so the
/// arm in `run.rs` (mutation-excluded) is pinned here.
pub fn failure_counts_as_expiry(f: &EgressFailure) -> bool {
    matches!(f, EgressFailure::DeadlineExpired)
}

/// Which failures the subject is told are a matter of availability
/// (`ProtoErrCode::EgressUnavailable`) rather than a refusal: each one
/// provably sent nothing, so the subject can simply try again.
pub fn failure_is_unavailability(f: &EgressFailure) -> bool {
    match f {
        EgressFailure::DeputyAtCapacity
        | EgressFailure::KernelAtCapacity
        | EgressFailure::CircuitOpen
        | EgressFailure::DeputyUnreachable(_)
        | EgressFailure::Graph(maknae_proto::GraphRefusal::Unconfirmed { .. }) => true,
        EgressFailure::NotConfigured
        | EgressFailure::Transport(_)
        | EgressFailure::DeadlineExpired
        | EgressFailure::AfterSend(_)
        | EgressFailure::RefusedBeforeSend
        | EgressFailure::Stopped
        | EgressFailure::StoppedInFlight
        | EgressFailure::ReplyUnusable { .. }
        | EgressFailure::Graph(maknae_proto::GraphRefusal::NotListed { .. }) => false,
    }
}

/// The cause a stopped call is named by, for a failure that is a stop.
pub fn stop_cause(f: &EgressFailure) -> Option<&'static str> {
    match f {
        EgressFailure::Stopped | EgressFailure::StoppedInFlight => {
            Some(crate::egress_socket::EGRESS_STOPPED)
        }
        EgressFailure::NotConfigured
        | EgressFailure::Transport(_)
        | EgressFailure::DeadlineExpired
        | EgressFailure::AfterSend(_)
        | EgressFailure::RefusedBeforeSend
        | EgressFailure::DeputyAtCapacity
        | EgressFailure::KernelAtCapacity
        | EgressFailure::CircuitOpen
        | EgressFailure::DeputyUnreachable(_)
        | EgressFailure::ReplyUnusable { .. }
        | EgressFailure::Graph(_) => None,
    }
}

/// The outcome record's reason and posture for a call the Egress Daemon's graph refused.
pub fn graph_refusal(f: &EgressFailure) -> Option<(String, &'static str)> {
    match f {
        EgressFailure::Graph(r) => Some(graph_reason(r)),
        EgressFailure::NotConfigured
        | EgressFailure::Transport(_)
        | EgressFailure::DeadlineExpired
        | EgressFailure::AfterSend(_)
        | EgressFailure::RefusedBeforeSend
        | EgressFailure::DeputyAtCapacity
        | EgressFailure::KernelAtCapacity
        | EgressFailure::CircuitOpen
        | EgressFailure::DeputyUnreachable(_)
        | EgressFailure::Stopped
        | EgressFailure::StoppedInFlight
        | EgressFailure::ReplyUnusable { .. } => None,
    }
}

pub(crate) fn graph_reason(r: &maknae_proto::GraphRefusal) -> (String, &'static str) {
    match r {
        maknae_proto::GraphRefusal::NotListed { graph } => (
            format!(
                "egress: the provider and address are not in its policy graph {}",
                graph_version(graph)
            ),
            "unauthorized",
        ),
        maknae_proto::GraphRefusal::Unconfirmed { held } => (
            format!(
                "egress: no confirmed policy graph (held {})",
                held.as_ref().map_or_else(|| "none".into(), graph_version)
            ),
            "unavailable",
        ),
    }
}

fn graph_version(v: &maknae_proto::desired::GraphVersion) -> String {
    let hex: String = v.0 .0[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("sha384:{hex}")
}

pub fn outcome_for_failure(f: &EgressFailure) -> SendOutcome {
    match f {
        EgressFailure::DeadlineExpired => SendOutcome::DeadlineExpired,
        EgressFailure::AfterSend(_) | EgressFailure::StoppedInFlight => SendOutcome::OutcomeUnknown,
        EgressFailure::ReplyUnusable { defect, usage } => SendOutcome::LandedUndelivered {
            reply_length: None,
            refusal: ReplyRefusal::Unusable(*defect),
            usage: *usage,
        },
        EgressFailure::NotConfigured
        | EgressFailure::Transport(_)
        | EgressFailure::RefusedBeforeSend
        | EgressFailure::Stopped
        | EgressFailure::DeputyAtCapacity
        | EgressFailure::KernelAtCapacity
        | EgressFailure::CircuitOpen
        | EgressFailure::DeputyUnreachable(_)
        | EgressFailure::Graph(_) => SendOutcome::Failed,
    }
}

/// Why the kernel refused to BOOT over its egress backend (#240). Only
/// reachable with providers authorized: with none, there is nothing to send
/// and `Unavailable` is the honest backend.
#[derive(Debug, PartialEq, Eq)]
pub enum EgressBootRefusal {
    /// The deputy's account does not exist on this host.
    NoSuchAccount(String),
    /// The account could not be looked up at all (NSS down).
    Resolve(String),
}

impl std::fmt::Display for EgressBootRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EgressBootRefusal::NoSuchAccount(name) => write!(
                f,
                "providers are authorized but the egress deputy's account '{name}' does not exist on this host"
            ),
            EgressBootRefusal::Resolve(e) => write!(
                f,
                "providers are authorized but the egress deputy's account could not be resolved: {e}"
            ),
        }
    }
}

/// The backend with no providers authorized — and every test's default.
pub fn unavailable_egress() -> Arc<dyn Egress> {
    Arc::new(Unavailable)
}

/// THE production choice, as a pure decision over an injected resolver so it
/// can be pinned on a host that has no `_maknae-egress` account (the same
/// seam `authz_boot_gate_with` uses). No providers authorized → `Unavailable`, and the
/// account is never looked up. Any authorized → `SocketEgress` under the deputy's
/// uid, resolved ONCE here at boot, before the first request — never on an
/// async worker — and fail-closed by NAME.
pub fn production_egress_with(
    providers: &maknae_config::ProviderSet,
    cfg: &maknae_config::EgressConfig,
    web: Option<&maknae_config::WebConfig>,
    resolve_uid: impl FnOnce(&str) -> Result<Option<u32>, String>,
) -> Result<Arc<dyn Egress>, EgressBootRefusal> {
    if providers.is_empty() {
        return Ok(unavailable_egress());
    }
    let uid = match resolve_uid(EGRESS_USER) {
        Ok(Some(uid)) => uid,
        Ok(None) => return Err(EgressBootRefusal::NoSuchAccount(EGRESS_USER.to_string())),
        Err(e) => return Err(EgressBootRefusal::Resolve(e)),
    };
    Ok(Arc::new(
        crate::egress_socket::SocketEgress::new(
            cfg.socket_path.clone(),
            uid,
            std::time::Duration::from_millis(cfg.deadline_ms),
            EGRESS_MAX_REPLY_FRAME_BYTES,
        )
        .with_web(web),
    ))
}

/// The real resolver over NSS: the account's uid, `None` when no such
/// account exists, and the library's error text when NSS itself fails.
pub(crate) fn resolve_account_uid(name: &str) -> Result<Option<u32>, String> {
    maknae_vault::account_uid(name)
}

/// The one production choice, in one place: the real resolver over NSS.
pub fn production_egress(
    providers: &maknae_config::ProviderSet,
    cfg: &maknae_config::EgressConfig,
    web: Option<&maknae_config::WebConfig>,
) -> Result<Arc<dyn Egress>, EgressBootRefusal> {
    production_egress_with(providers, cfg, web, resolve_account_uid)
}

/// Text only in Cooky (#153, #229). Names the FIRST non-text kind; an empty
/// prompt is refused too, so "sent nothing" cannot masquerade as a turn.
///
/// **Amended 2026-09-21 by #264 (critical review round 3).** The emptiness test
/// was on the content VEC only: a `Text("")` or `Text("   ")` block satisfied
/// it, and nothing else in the tree tested the text itself. That was harmless
/// while the deputy's request would have been rejected by the provider for
/// having no messages — and stopped being harmless the moment #264 prepended a
/// trusted preamble, because the request then becomes well formed and the
/// provider ANSWERS it from the system prompt alone. The sentence above would
/// have been false on a path needing no kernel bug.
///
/// It is fixed HERE rather than only in the deputy because this is where the
/// property is stated, where it is T1 and mutation-visible, and where a
/// refusal produces an accurate `deny` record **before** the write-ahead
/// intent is appended — the deputy can only close the connection, which the
/// kernel records as `OutcomeUnknown` ("the provider may have received the
/// prompt"), and that would be false for a prompt that was never sent. The
/// deputy keeps its own guard as defence in depth.
///
/// *#241: this is now the PER-TURN primitive — [`admitted_turns`] is the
/// production entry point and shape-checks every turn first, so a `Turn`
/// reaching here always carries at least one block and the "prompt carries no
/// content" branch is unreachable from the production chain. Its direct unit
/// test is its only remaining killer; do not delete it.*
pub fn admitted_blocks(content: &[ContentBlock]) -> Result<(), String> {
    if content.is_empty() {
        return Err("prompt carries no content".into());
    }
    // CONTENT-BEARING, not merely present. `str::trim` is Unicode
    // `White_Space`; a zero-width character (U+200B, U+FEFF, U+2060) is NOT
    // whitespace by that definition and counts as content here, deliberately —
    // this predicate refuses the "nothing to send" case, it is not a
    // meaningfulness judgement about the prompt.
    if content.iter().all(|b| match b {
        ContentBlock::Text { text } => text.expose().trim().is_empty(),
        _ => false,
    }) {
        return Err("prompt carries no text to send".into());
    }
    match content
        .iter()
        .find(|b| !matches!(b, ContentBlock::Text { .. }))
    {
        None => Ok(()),
        Some(b) => Err(format!(
            "content block type not admitted in this deployment: {}",
            b.kind()
        )),
    }
}

/// The transcript must be the USER's and every turn must be admissible: the
/// first turn is a user turn bearing text (the #264 property — "the preamble
/// must never be the whole request" — extended across roles), every turn
/// passes shape admission (client-supplied tool calls are bounded HERE,
/// before any intent record and before the PDP), and content is text only.
pub fn admitted_turns(turns: &[Turn]) -> Result<(), String> {
    let Some(first) = turns.first() else {
        return Err("prompt carries no turns".into());
    };
    if turns.iter().any(|t| !maknae_proto::turn_is_acceptable(t)) {
        return Err("turn fails shape admission".into());
    }
    match first {
        Turn::User { content } => admitted_blocks(content)?,
        _ => return Err("prompt must begin with a user turn".into()),
    }
    for t in &turns[1..] {
        match t {
            Turn::User { content } => admitted_blocks(content)?,
            Turn::Assistant { content, .. } => {
                if let Some(b) = content
                    .iter()
                    .find(|b| !matches!(b, ContentBlock::Text { .. }))
                {
                    return Err(format!(
                        "content block type not admitted in this deployment: {}",
                        b.kind()
                    ));
                }
            }
            Turn::Tool { content, .. } => admitted_blocks(content).map_err(|e| {
                if e == "prompt carries no text to send" {
                    "tool result carries no text".to_string()
                } else {
                    e
                }
            })?,
        }
    }
    Ok(())
}

/// What the trail holds about content. Never the text; the digest is fed
/// incrementally so no second copy of secret text is made, and truncated to
/// 32 hex characters for the macOS unified-log cap (record.rs says why).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentMeasure {
    pub length: u64,
    pub digest32: String,
}

/// What the trail holds about content. Digests every `Text` block AND every
/// tool call's arguments, across every turn in order — arguments ride the wire
/// as `tool_calls[].function.arguments`, so the content a prompt actually
/// carries is attested rather than only its user-visible half.
///
/// *Scoped 2026-09-22, #241: this said "so trail == wire", which overclaims.
/// What the digest covers is stated as a rule below. A tool call's `name` and `call_id`, and a `Tool`
/// turn's `call_id`, also leave the process and are NOT digest input: they are
/// length-bounded and shape-admitted (`turn_is_acceptable`,
/// `proposed_tool_call_is_acceptable`, `MAX_TOOL_CALL_NAME_BYTES`,
/// `MAX_TOOL_CALL_ID_BYTES`) but not attested by this value. The digest is an
/// identifier for the content, never an integrity control over the whole frame
/// — record.rs says why, and the 32-hex truncation is why it could not be one.*
///
/// *(Corrected 2026-09-22, #344: the rider list above reads as exhaustive and
/// is not, and two other sites had each grown their own partial copy of it.
/// The RULE, stated as a rule: the digest covers exactly the `Text` bytes and
/// every proposed tool call's `arguments` and each assistant turn's reasoning,
/// in order. Everything else on the
/// frame and on the wire leaves the process undigested — among them the tool
/// call's `name` and `call_id`, a `Tool` turn's `call_id`, the message roles
/// and the tool call's `"function"` type, the frame's `model`, the `{}` the
/// deputy sends in place of a refused call's empty `arguments` (#426), and the
/// preamble and tool definitions the deputy adds after the kernel is done
/// with the frame. One consequence, stated because it is easy to assume
/// otherwise: the feed carries NO separator and NO role tag, so
/// `[User("ab"), Tool("c")]` and `[User("abc")]` digest identically and to the
/// same length. The trail attests the bytes, not which role each block rode
/// under.)*
///
/// Never the text; fed incrementally so no second copy of secret text is
/// made, and truncated to 32 hex characters (record.rs says why).
pub fn content_measure(turns: &[Turn]) -> ContentMeasure {
    let mut length = 0u64;
    let mut h = maknae_crypto::sha384_hasher();
    let mut feed = |bytes: &[u8]| {
        length += bytes.len() as u64;
        h.update(bytes);
    };
    for t in turns {
        let (content, tool_calls, reasoning): (
            &[ContentBlock],
            &[maknae_proto::ProposedToolCall],
            Option<&maknae_proto::SecretText>,
        ) = match t {
            Turn::User { content } | Turn::Tool { content, .. } => (content, &[], None),
            Turn::Assistant {
                content,
                tool_calls,
                reasoning,
            } => (content, tool_calls, reasoning.as_ref()),
        };
        for b in content {
            if let ContentBlock::Text { text } = b {
                feed(text.expose().as_bytes());
            }
        }
        for c in tool_calls {
            feed(c.arguments.expose().as_bytes());
        }
        if let Some(r) = reasoning {
            feed(r.expose().as_bytes());
        }
    }
    let mut digest32: String = h.finish().iter().map(|b| format!("{b:02x}")).collect();
    digest32.truncate(32);
    ContentMeasure { length, digest32 }
}

/// Why a reply that arrived was not delivered: over the frame
/// cap (`TooLarge` on the wire), carrying a block kind this deployment does
/// not admit, or empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyRefusal {
    Oversize,
    NonText,
    Empty,
    /// A proposed tool call failed shape admission — an unbounded name, id or
    /// argument payload. Distinct from `NonText`, which is about `blocks`: a
    /// record must never call a bad tool call "non-text" (#240a D1-A).
    ToolCallUnacceptable,
    /// Reasoning over `MAX_REASONING_BYTES`; the deputy drops it, so this is a deputy defect.
    ReasoningUnacceptable,
    Unusable(maknae_proto::ReplyDefect),
    ConversationFull,
    ConversationChanged,
    ConversationOutcomeUnknown,
    /// The request's guard tripped once the reply had landed.
    Stopped,
}

pub fn refusal_answer(r: ReplyRefusal) -> (maknae_proto::ProtoErrCode, &'static str) {
    use maknae_proto::{ProtoErrCode as C, ReplyDefect as D, REPLY_UNUSABLE_MESSAGE as U};
    match r {
        ReplyRefusal::Oversize => (C::TooLarge, "response exceeds the configured frame limit"),
        ReplyRefusal::NonText => (C::Unauthorized, "not authorized"),
        ReplyRefusal::Empty => (C::ReplyUnusable(D::Empty), U),
        ReplyRefusal::ToolCallUnacceptable | ReplyRefusal::ReasoningUnacceptable => {
            (C::ReplyUnusable(D::OverBound), U)
        }
        ReplyRefusal::Unusable(d) => (C::ReplyUnusable(d), U),
        ReplyRefusal::ConversationFull => {
            let b = crate::conversation::bounds::BoundRefusal::ConversationFull;
            (b.wire_code(), b.message())
        }
        ReplyRefusal::ConversationChanged
        | ReplyRefusal::ConversationOutcomeUnknown
        | ReplyRefusal::Stopped => (C::Unauthorized, "not authorized"),
    }
}

/// The reply-direction admission. `admitted_turns` is the prompt direction
/// and says "prompt" in its reason; a reply gets its own so the record never
/// calls an empty reply "non-text". Text only, at least one block.
pub fn admitted_reply(reply: &PromptReply) -> Result<(), ReplyRefusal> {
    // #240a D1-B: `Empty` means BOTH lists empty. A reply that is only tool
    // calls is legitimate — the model proposed an action and said nothing.
    // Reverting this to `blocks.is_empty()` refuses every tool-call reply.
    if reply.blocks.is_empty() && reply.tool_calls.is_empty() {
        return Err(ReplyRefusal::Empty);
    }
    if reply
        .blocks
        .iter()
        .any(|b| !matches!(b, ContentBlock::Text { .. }))
    {
        return Err(ReplyRefusal::NonText);
    }
    // Proposals are bounded here, BEFORE `reply_capacity` is consulted and
    // before anything is encoded: the capacity bound below assumes every call
    // is within `MAX_TOOL_CALL_ARGS_BYTES`.
    if !reply
        .tool_calls
        .iter()
        .all(maknae_proto::proposed_tool_call_is_acceptable)
    {
        return Err(ReplyRefusal::ToolCallUnacceptable);
    }
    if !maknae_proto::reasoning_is_acceptable(&reply.reasoning) {
        return Err(ReplyRefusal::ReasoningUnacceptable);
    }
    Ok(())
}

/// What a send came back as, AFTER the kernel's admission and cap checks on
/// the reply. Narrower than `EgressStatus` on purpose: `IntentOnly` and
/// `BackendUnavailable` are never outcomes of a send, so no arm below is
/// unreachable (T1: every arm must be killable). `DeadlineExpired`: the
/// egress deadline (`egress.deadline_ms`) passed with no answer, delivery to
/// the provider unknown. `LandedUndelivered`: the reply arrived and the kernel refuses to
/// deliver it or the deputy found it unusable, ADR-0023 decision 3's meaning, for the
/// [`ReplyRefusal`] named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Sent {
        reply_length: u64,
        usage: Option<maknae_proto::Usage>,
    },
    Failed,
    DeadlineExpired,
    /// The exchange failed once the kernel had begun writing the request,
    /// short of the deadline: delivery to the provider is unknown
    /// (`EgressFailure::AfterSend`).
    OutcomeUnknown,
    LandedUndelivered {
        reply_length: Option<u64>,
        refusal: ReplyRefusal,
        usage: Option<maknae_proto::Usage>,
    },
}

/// The outcome record derived from the intent: same identity, new seq and ts,
/// `result`/`reason`/`posture` per outcome. A send that did NOT go out, or
/// whose delivery is unknown (`Failed`, `DeadlineExpired`, `OutcomeUnknown`),
/// is a `deny`, never a `permit` that reads
/// "send failed"; a reply that was not delivered (`LandedUndelivered`)
/// stays `permit`, because the content DID leave and the trail must say so.
/// Every posture is inside ADR-0019's pinned domain; the egress-specific fact is
/// `egress.status`.
pub fn outcome_for(
    intent: &DurableEgressIntent,
    seq: u64,
    ts: String,
    outcome: SendOutcome,
) -> AuditRecord {
    let mut r = intent.record.clone();
    r.seq = seq;
    r.ts = ts;
    let usage = match &outcome {
        SendOutcome::Sent { usage, .. } | SendOutcome::LandedUndelivered { usage, .. } => *usage,
        _ => None,
    };
    let (status, reply_length, result, reason, posture) = match outcome {
        SendOutcome::Sent { reply_length, .. } => (
            EgressStatus::Sent,
            Some(reply_length),
            "permit",
            Cow::from("sent"),
            "authorized",
        ),
        SendOutcome::Failed => (
            EgressStatus::Failed,
            None,
            "deny",
            "send failed".into(),
            "unavailable",
        ),
        SendOutcome::DeadlineExpired => (
            EgressStatus::DeadlineExpired,
            None,
            "deny",
            "send deadline expired".into(),
            "unavailable",
        ),
        SendOutcome::OutcomeUnknown => (
            EgressStatus::OutcomeUnknown,
            None,
            "deny",
            "send outcome unknown".into(),
            "unavailable",
        ),
        // `permit` + `refused-oversize`: the pairing ADR-0019 pins for a permit
        // whose delivery is refused.
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::Oversize,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: oversize".into(),
            "refused-oversize",
        ),
        // `permit` + `unauthorized`: the content left; the reply is not
        // admissible in this deployment (#153).
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::NonText,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: non-text".into(),
            "unauthorized",
        ),
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::Empty,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: empty".into(),
            "unauthorized",
        ),
        // `permit` + `unauthorized`, the NonText pairing: the content left and
        // the reply carries a proposal this deployment does not admit. No
        // ADR-0019 amendment is owed — `unauthorized` is already in the pinned
        // posture domain and this is the same refusal shape as NonText.
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::ToolCallUnacceptable,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: tool call".into(),
            "unauthorized",
        ),
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::ReasoningUnacceptable,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: reasoning".into(),
            "unauthorized",
        ),
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::Unusable(d),
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            format!("reply unusable: {}", d.name()).into(),
            "unavailable",
        ),
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::ConversationFull,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: conversation full".into(),
            "refused-oversize",
        ),
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::ConversationChanged,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: conversation changed".into(),
            "unavailable",
        ),
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::ConversationOutcomeUnknown,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: conversation outcome unknown".into(),
            "unavailable",
        ),
        SendOutcome::LandedUndelivered {
            reply_length,
            refusal: ReplyRefusal::Stopped,
            ..
        } => (
            EgressStatus::LandedUndelivered,
            reply_length,
            "permit",
            "reply refused: stopped".into(),
            "stopped",
        ),
    };
    r.outcome.result = result.into();
    r.outcome.reason = reason.into_owned();
    r.outcome.posture = posture.into();
    if let Some(e) = r.egress.as_mut() {
        e.status = status;
        e.reply_length = reply_length;
        e.prompt_tokens = usage.map(|u| u.prompt_tokens);
        e.completion_tokens = usage.and_then(|u| u.completion_tokens);
    }
    r
}

/// CBOR envelope allowance for a reply's `usage` at its widest (#372).
pub const USAGE_ENVELOPE: usize = 64;

pub const MENU_BYTES_ENVELOPE: usize = 16;

/// CBOR envelope allowance per content block (variant tag, map header, field
/// name, text-string header): generous, and pinned by a test that encodes
/// replies of many shapes and asserts the buffer never grew.
pub const REPLY_BLOCK_ENVELOPE: usize = 32;

/// Per-tool-call CBOR overhead (map header + three key strings + three value
/// headers): generous, and pinned by the widest-legal-reply no-grow test.
pub const TOOL_CALL_ENVELOPE: usize = 64;

pub const CALL_REFUSAL_ENVELOPE: usize = 64;

pub const FORM_REF_ENVELOPE: usize = 64;

/// CBOR overhead for a reply's reasoning: its key and a text-string header.
pub const REASONING_ENVELOPE: usize = 32;

/// The reply's TEXT length: the audit `reply_length`.
pub fn reply_text_length(reply: &PromptReply) -> u64 {
    reply
        .blocks
        .iter()
        .map(|b| match b {
            ContentBlock::Text { text } => text.expose().len() as u64,
            _ => 0,
        })
        .sum()
}

/// The zeroizing encode buffer's capacity for a TEXT-ONLY reply (the kernel
/// refuses any other before consulting this): an upper bound, so
/// `encode_response_zeroizing` never reallocates. Compared against `prompt_max_bytes`
/// BEFORE encoding: an over-cap reply is refused without ever being copied.
/// The bound is padded, so the effective ceiling is
/// `prompt_max_bytes - 512 - 32*blocks` of text: fail-closed by a margin,
/// deliberately (#240 inherits this boundary; `write_frame_bounded` re-checks
/// the encoded length as defence in depth).
pub fn reply_capacity(reply: &PromptReply) -> usize {
    reply_text_length(reply) as usize
        + reply.blocks.len() * REPLY_BLOCK_ENVELOPE
        // #240a D1-A. Tool-call proposals ride the same frame and are NOT
        // counted by `reply_text_length`. Omitting this term is a
        // memory-disclosure defect, not a sizing nit: a reply with no blocks
        // and a full-size call computes FRAME_ENVELOPE_MARGIN, passes the
        // pre-encode oversize check, then reallocates inside
        // `encode_response_zeroizing` — leaving the payload in freed heap.
        + reply
            .tool_calls
            .iter()
            .map(|c| {
                c.name.len()
                    + c.call_id.len()
                    + c.arguments.expose().len()
                    + TOOL_CALL_ENVELOPE
                    + if c.refused.is_some() {
                        CALL_REFUSAL_ENVELOPE
                    } else {
                        0
                    }
                    + c.form.as_ref().map_or(0, |f| {
                        f.entry.len() + f.program.len() + f.shape.len() + FORM_REF_ENVELOPE
                    })
            })
            .sum::<usize>()
        + if reply.usage.is_some() { USAGE_ENVELOPE } else { 0 }
        + if reply.menu_bytes == 0 {
            0
        } else {
            MENU_BYTES_ENVELOPE
        }
        + reply
            .reasoning
            .as_ref()
            .map_or(0, |r| r.expose().len() + REASONING_ENVELOPE)
        + crate::handler::FRAME_ENVELOPE_MARGIN as usize
}

/// Drops an admitted reply's reasoning when it is over `cap`; `true` if the reply then fits (#512 R6).
pub fn shed_reasoning_to_fit(reply: &mut PromptReply, cap: usize) -> bool {
    if reply_capacity(reply) <= cap {
        return true;
    }
    reply.reasoning = None;
    reply_capacity(reply) <= cap
}

/// Is a length the deputy DECLARED small enough to allocate for?
///
/// Pure, and in the T1 module rather than beside its one caller in
/// `egress_socket.rs` (T2), because it is a security decision and the tier
/// contract is what proves it exact. The failure that put it here: as an inline
/// `n > self.max_frame_bytes` inside `SocketEgress::send`, the comparison could
/// only be reached through a socket, so the only test that distinguished `>`
/// from `==`/`<` was one declaring `u32::MAX` — and a mutant that removed the
/// guard made the kernel allocate and zeroize **4 GiB**, blowing the mutation
/// timeout. The operators were caught by the CLOCK, not by an assertion:
/// `cargo mutants` reported TIMEOUT (exit 3), which is a machine-dependent
/// result, not a kill. As a pure predicate the same operators die on a table of
/// integers in microseconds, `u32::MAX` included, and cost nothing.
///
/// `n <= cap` admits a frame EXACTLY at the cap: the cap is the largest
/// ACCEPTABLE frame, not the first refused one.
pub fn frame_len_within_cap(n: usize, cap: usize) -> bool {
    n <= cap
}

pub fn refused_tool_calls(reply: &PromptReply) -> Vec<maknae_audit_append::RefusedToolCall> {
    reply
        .tool_calls
        .iter()
        .enumerate()
        .filter_map(|(i, c)| match c.refused? {
            maknae_proto::CallRefusal::ArgumentsOverBound { bytes } => {
                Some(maknae_audit_append::RefusedToolCall {
                    index: i as u64,
                    name: c.name.clone(),
                    arguments_bytes: bytes,
                })
            }
            maknae_proto::CallRefusal::NotOffered => None,
        })
        .collect()
}

pub fn record_refused_tool_calls(outcome: &mut AuditRecord, reply: Option<&PromptReply>) {
    if let (Some(e), Some(r)) = (outcome.egress.as_mut(), reply) {
        e.refused_tool_calls = refused_tool_calls(r);
    }
}

#[cfg(test)]
mod tests {
    fn sha384_hex(data: &[u8]) -> String {
        maknae_crypto::sha384(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    // ---- the declared-length cap, as integers ----------------------------

    /// Every operator `cargo mutants` substitutes for `<=` here, killed on a
    /// table rather than on the clock. `u32::MAX` is the DoS witness Hobi's
    /// review asked for and it costs nothing at this layer — no socket, no
    /// allocation, no 20-second budget.
    #[test]
    fn the_declared_length_cap_admits_at_the_cap_and_refuses_above_it() {
        use super::frame_len_within_cap as within;
        let cap = 64 * 1024usize;

        // Below and AT the cap: acceptable. `cap` itself is the discriminator
        // between `<=` and `<`.
        assert!(within(0, cap), "an empty frame is within any cap");
        assert!(within(1, cap));
        assert!(within(cap - 1, cap));
        assert!(within(cap, cap), "the cap is the largest ACCEPTABLE frame");

        // Above it: refused. `cap + 1` is the discriminator between `<=` and
        // `==`, and against a mutant returning a constant `true`.
        assert!(!within(cap + 1, cap), "one byte over the cap is refused");
        assert!(
            !within(u32::MAX as usize, cap),
            "four bytes must not become a 4 GiB allocation"
        );
        assert!(!within(usize::MAX, cap));

        // A zero cap admits nothing but the empty frame — the fail-closed
        // reading, and it pins `<=` against `<` at the degenerate end too.
        assert!(within(0, 0));
        assert!(!within(1, 0));
    }

    // ---- #240a Task 1: tool-call proposals in the reply -------------------

    fn tc(args_len: usize) -> maknae_proto::ProposedToolCall {
        maknae_proto::ProposedToolCall {
            form: None,
            name: "read_file".into(),
            call_id: "call_1".into(),
            arguments: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(
                "a".repeat(args_len),
            )),
            refused: None,
        }
    }

    /// THE memory-disclosure guard (#240a D1-A). `reply_capacity` counted TEXT
    /// blocks only and its own doc said so ("the capacity for a TEXT-ONLY
    /// reply ... #240 inherits this boundary"). A reply with no blocks and a
    /// full-size tool call computed 512, passed the pre-encode oversize check,
    /// then REALLOCATED inside `encode_response_zeroizing` — leaving the
    /// payload in freed heap, un-zeroized. Caught in review, not in the field.
    #[test]
    fn a_widest_legal_tool_call_reply_encodes_without_growing() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![tc(maknae_proto::MAX_TOOL_CALL_ARGS_BYTES)],
            usage: None,
        };
        let cap = reply_capacity(&reply);

        // INDEPENDENT ORACLE, as a literal. #295: this assertion used to be
        // `buf.capacity() == cap` and NOTHING ELSE, with `cap` taken from the
        // function under test — so both sides moved together and five
        // arithmetic mutants on `reply_capacity`'s `+` operators survived
        // (`+`→`-` and `+`→`*` at three operand positions). A self-referential
        // assertion can only ever catch a capacity that is too SMALL, and only
        // when the encode happens to exceed it.
        //
        // The expected value is spelled as a NUMBER, not as a sum: an oracle
        // written with the same operators as the implementation mutates in
        // sympathy with it. Derivation, for the reader:
        //     name "read_file"            9
        //   + call_id "call_1"            6
        //   + arguments  (MAX_TOOL_CALL_ARGS_BYTES)  61440
        //   + TOOL_CALL_ENVELOPE                        64
        //   + FRAME_ENVELOPE_MARGIN                    512
        //   + text length 0, blocks 0 × REPLY_BLOCK_ENVELOPE
        //   = 62031
        assert_eq!(
            cap, 62031,
            "reply_capacity's arithmetic changed; recompute the oracle deliberately \
             rather than copying the new value"
        );

        let r = maknae_proto::Response::new(
            maknae_proto::PROTOCOL_VERSION,
            maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply)),
            None,
        );
        let buf = maknae_proto::encode_response_zeroizing(&r, cap).unwrap();
        assert_eq!(
            buf.capacity(),
            cap,
            "encode grew the buffer — realloc leaves an un-zeroized copy of the \
             tool-call payload in freed heap"
        );
        // And the bound must actually BOUND: the encoded frame fits inside it.
        // Without this, an oversized capacity satisfies the no-grow check while
        // saying nothing about correctness.
        assert!(
            buf.len() <= cap,
            "the encoded reply ({}) exceeds the capacity it was sized with ({cap})",
            buf.len()
        );
    }

    /// Each operand of `reply_capacity` is load-bearing, pinned by a literal.
    /// #295: three `+` positions survived mutation because no test ever
    /// asserted the VALUE the function computes — only that an encode fitted
    /// inside whatever it returned.
    #[test]
    fn reply_capacity_counts_every_operand() {
        // text only: 5 bytes of text, one block
        let text_only = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![text("hello")],
            tool_calls: vec![],
            usage: None,
        };
        // 5 + (1 × 32) + 512 = 549
        assert_eq!(reply_capacity(&text_only), 549);

        // one minimal tool call: name 1, id 1, args 1, envelope 64, margin 512
        let one_call = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![maknae_proto::ProposedToolCall {
                form: None,
                name: "a".into(),
                call_id: "b".into(),
                arguments: maknae_proto::SecretText::from(maknae_io::Zeroizing::new("c".into())),
                refused: None,
            }],
            usage: None,
        };
        // 1 + 1 + 1 + 64 + 512 = 579
        assert_eq!(reply_capacity(&one_call), 579);

        // TWO calls: the per-call envelope is counted per call, not once.
        let two_calls = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![
                maknae_proto::ProposedToolCall {
                    form: None,
                    name: "a".into(),
                    call_id: "b".into(),
                    arguments: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(
                        "c".into(),
                    )),
                    refused: None,
                },
                maknae_proto::ProposedToolCall {
                    form: None,
                    name: "a".into(),
                    call_id: "b".into(),
                    arguments: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(
                        "c".into(),
                    )),
                    refused: None,
                },
            ],
            usage: None,
        };
        // (1+1+1+64) × 2 + 512 = 646
        assert_eq!(reply_capacity(&two_calls), 646);
    }

    /// `Empty` now means BOTH lists empty. A reply that is only tool calls is
    /// legitimate and must not be refused as empty.
    #[test]
    fn a_tool_call_only_reply_is_not_empty() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![tc(16)],
            usage: None,
        };
        assert_eq!(admitted_reply(&reply), Ok(()));
        assert_eq!(
            admitted_reply(&maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                blocks: vec![],
                tool_calls: vec![],
                usage: None,
            }),
            Err(ReplyRefusal::Empty),
        );
    }

    /// The existing text-only rule on `blocks` is untouched by the new field.
    #[test]
    fn a_reply_whose_blocks_are_non_text_is_still_nontext() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![maknae_proto::ContentBlock::Image {
                data: "x".into(),
                mime_type: "image/png".into(),
            }],
            tool_calls: vec![tc(16)],
            usage: None,
        };
        assert_eq!(admitted_reply(&reply), Err(ReplyRefusal::NonText));
    }

    #[test]
    fn a_six_kilobyte_write_file_proposal_is_admitted() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![maknae_proto::ProposedToolCall {
                name: "write_file".into(),
                ..tc(6 * 1024)
            }],
            usage: None,
        };
        assert_eq!(admitted_reply(&reply), Ok(()));
    }

    #[test]
    fn a_proposal_at_every_bound_fits_the_smallest_configurable_reply_frame() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![maknae_proto::ProposedToolCall {
                form: None,
                name: "n".repeat(maknae_proto::MAX_TOOL_CALL_NAME_BYTES),
                call_id: "i".repeat(maknae_proto::MAX_TOOL_CALL_ID_BYTES),
                arguments: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(
                    "a".repeat(maknae_proto::MAX_TOOL_CALL_ARGS_BYTES),
                )),
                refused: None,
            }],
            usage: Some(maknae_proto::Usage {
                prompt_tokens: u64::MAX,
                completion_tokens: Some(u64::MAX),
            }),
        };
        assert_eq!(admitted_reply(&reply), Ok(()));
        let cap = reply_capacity(&reply);
        assert!(cap <= maknae_config::PROMPT_MAX_BYTES_FLOOR);
        let r = maknae_proto::Response::new(
            maknae_proto::PROTOCOL_VERSION,
            maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply)),
            None,
        );
        let buf = maknae_proto::encode_response_zeroizing(&r, cap).unwrap();
        assert_eq!(buf.capacity(), cap);
        assert!(buf.len() <= cap);
    }

    /// An over-bound tool call is refused BEFORE anything is encoded.
    #[test]
    fn a_tool_call_over_the_arg_bound_is_refused_before_encoding() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![tc(maknae_proto::MAX_TOOL_CALL_ARGS_BYTES + 1)],
            usage: None,
        };
        assert_eq!(
            admitted_reply(&reply),
            Err(ReplyRefusal::ToolCallUnacceptable)
        );
    }

    use super::*;
    use maknae_audit_append::{AuditEmit, AuditError, AuditRecord, EgressAudit, EgressStatus};
    use maknae_proto::{
        ContentBlock, ProposedToolCall, ReplyDefect, SecretText, Turn, MAX_TOOL_CALL_ARGS_BYTES,
    };
    // `Arc` arrives via `use super::*`; a second import is `unused_imports` under -D warnings.
    use std::sync::Mutex;

    // The kernel has no `zeroize` dependency; `maknae_io::Zeroizing` is the same type, re-exported.
    fn text(s: &str) -> ContentBlock {
        ContentBlock::Text {
            text: SecretText::from(maknae_io::Zeroizing::new(s.into())),
        }
    }

    struct Sink {
        records: Mutex<Vec<AuditRecord>>,
        fail: bool,
    }
    impl AuditEmit for Sink {
        fn emit(
            &self,
            r: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
            self.records.lock().unwrap().push(r.clone());
            let fail = self.fail;
            async move {
                if fail {
                    Err(AuditError::WritePrimary("injected".into()))
                } else {
                    Ok(())
                }
            }
        }
    }

    #[derive(Default)]
    struct Recording {
        calls: Mutex<Vec<&'static str>>,
    }
    impl Egress for Recording {
        fn ready(&self) -> Result<(), EgressFailure> {
            self.calls.lock().unwrap().push("ready");
            Ok(())
        }
        fn deadline(&self) -> std::time::Duration {
            std::time::Duration::from_secs(5)
        }
        fn send(
            &self,
            _i: &DurableEgressIntent,
            _r: EgressRequest,
        ) -> Result<EgressReply, EgressFailure> {
            self.calls.lock().unwrap().push("send");
            Ok(EgressReply {
                reply: maknae_proto::PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    tool_calls: vec![],
                    blocks: vec![text("ok")],
                    usage: None,
                },
            })
        }
    }

    pub(crate) fn intent_record() -> AuditRecord {
        // record.rs's test module is private to its crate, so the literal is
        // written here from the exported types.
        use maknae_audit_append::{Integrity, Outcome, Source, Subject, Where};
        AuditRecord {
            ts: "2026-09-09T00:00:00.000Z".into(),
            event: "request".into(),
            where_: Where {
                host: "maknaed-01".into(),
                component: "maknaed".into(),
                socket: "/run/maknae/plane.sock".into(),
            },
            source: Source {
                uid: 1002,
                gid: None,
                pid: None,
                plane_uri_san: Some("spiffe://d/plane/cli".into()),
            },
            subject: Subject {
                user: None,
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
            action: "session.prompt".into(),
            object: Some("provider:openai".into()),
            object_requested: None,
            mutation: None,
            board: None,
            connection: None,
            web: None,
            launch: None,
            launch_result: None,
            control: None,
            outcome: Outcome {
                result: "permit".into(),
                reason: "intent recorded".into(),
                posture: "authorized".into(),
            },
            session_id: 718,
            seq: 2,
            au3_1: serde_json::json!({"mutation": "untrusted extension"}),
            integrity: Integrity {
                prev_hash: None,
                sig: None,
            },
            egress: Some(EgressAudit {
                status: EgressStatus::IntentOnly,
                content_length: 3,
                content_digest: "a".repeat(32),
                conversation: "c".into(),
                model: None,
                reply_length: None,
                output_tokens: None,
                prompt_tokens: None,
                completion_tokens: None,
                refused_tool_calls: vec![],
            }),
            conversation: None,
            graph: None,
            rule: None,
            mount_rule: None,
            entry: None,
            program: None,
            policy_sha384: None,
        }
    }

    fn persons_scope() -> maknae_proto::desired::WorkScope {
        maknae_proto::desired::WorkScope {
            uid: 1000,
            agent: None,
            task: None,
            since: 0,
        }
    }

    fn req() -> EgressRequest {
        EgressRequest {
            destination: "provider:x".into(),
            endpoint: "https://api.example.test/v1".into(),
            model: "m".into(),
            key_vault_path: "maknae/providers/x".into(),
            key_field: "api-key".into(),
            sealed_key: maknae_proto::SealedKey::new(vec![
                0x5a;
                maknae_proto::SEALED_KEY_MIN_BYTES
            ])
            .unwrap(),
            reasoning_effort: None,
            output_tokens: None,
            output_tokens_field: None,
            conversation: "c".into(),
            scope: persons_scope(),
            turns: vec![Turn::User {
                content: vec![text("a")],
            }],
            menu: maknae_proto::forms::MenuFrame::default(),
        }
    }

    fn set_with(extra: Vec<(String, maknae_config::Value)>) -> maknae_config::ProviderSet {
        use maknae_config::Value;
        let mut entry = vec![
            ("name".to_string(), Value::Str("openai".into())),
            (
                "endpoint".to_string(),
                Value::Str("https://api.example.test/v1".into()),
            ),
            (
                "models".to_string(),
                Value::Seq(vec![Value::Str("m".into()), Value::Str("m2".into())]),
            ),
        ];
        entry.extend(extra);
        maknae_config::providers_from_section(Some(&Value::Seq(vec![Value::Map(entry)]))).unwrap()
    }

    fn set() -> maknae_config::ProviderSet {
        set_with(vec![])
    }

    fn chosen(model: &str) -> maknae_proto::ProviderChoice {
        maknae_proto::ProviderChoice {
            provider: "openai".into(),
            model: model.into(),
            key_subpath: "openai/personal".into(),
            key_field: "api_key".into(),
            sealed_key: maknae_proto::SealedKey::new(vec![
                0x5a;
                maknae_proto::SEALED_KEY_MIN_BYTES
            ])
            .unwrap(),
        }
    }

    #[test]
    fn a_request_for_a_choice_carries_the_providers_record_the_choices_model_and_the_admitted_path()
    {
        let s = set_with(vec![(
            "reasoning_effort".into(),
            maknae_config::Value::Str("none".into()),
        )]);
        let c = chosen("m2");
        let a = crate::provider_choice::admit_choice(
            &s,
            Some(&c),
            crate::provider_choice::KeyOwner::User(Some("alice")),
            "maknae/users",
            None,
        )
        .unwrap();
        let turns = vec![Turn::User {
            content: vec![text("a")],
        }];
        let r = EgressRequest::for_choice(
            &a,
            "provider:openai".into(),
            "c".into(),
            turns.clone(),
            None,
            persons_scope(),
        );
        assert_eq!(
            r,
            EgressRequest {
                destination: "provider:openai".into(),
                endpoint: "https://api.example.test/v1".into(),
                model: "m2".into(),
                key_vault_path: "maknae/users/alice/openai/personal".into(),
                key_field: "api_key".into(),
                sealed_key: c.sealed_key.clone(),
                reasoning_effort: Some("none".into()),
                output_tokens: None,
                output_tokens_field: None,
                conversation: "c".into(),
                scope: persons_scope(),
                turns,
                menu: maknae_proto::forms::MenuFrame::default(),
            }
        );
    }

    /// THE production choice, pinned (#240): no provider → `Unavailable`, and
    /// the deputy's account is never looked up; a provider → the socket
    /// backend under `_maknae-egress`'s uid, resolved ONCE at boot and
    /// fail-closed BY NAME when the account is missing or NSS is down.
    #[test]
    fn production_egress_is_unavailable_with_an_empty_set_and_the_socket_with_one() {
        let cfg = maknae_config::EgressConfig::default();
        let never = |_: &str| -> Result<Option<u32>, String> {
            panic!("no providers authorized: the account must not be resolved")
        };
        assert_eq!(
            production_egress_with(&maknae_config::ProviderSet::empty(), &cfg, None, never)
                .unwrap()
                .ready(),
            Err(EgressFailure::NotConfigured)
        );
        let p = set();
        match production_egress_with(&p, &cfg, None, |_| Ok(None)) {
            Err(EgressBootRefusal::NoSuchAccount(name)) => assert_eq!(name, EGRESS_USER),
            Err(other) => panic!("a missing account must refuse by name, got {other:?}"),
            Ok(_) => panic!("a missing account must refuse"),
        }
        match production_egress_with(&p, &cfg, None, |_| Err("nss down".into())) {
            Err(EgressBootRefusal::Resolve(m)) => assert!(m.contains("nss down"), "{m}"),
            Err(other) => panic!("an NSS failure must refuse, got {other:?}"),
            Ok(_) => panic!("an NSS failure must refuse"),
        }
        // with a resolvable account the backend is the socket one: ready()
        // follows the socket's existence, and the deadline is the config's
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let cfg = maknae_config::EgressConfig {
            socket_path: d.path().join("egress.sock"),
            deadline_ms: 7_000,
            reach_deadline_ms: 20_000,
        };
        let b = production_egress_with(&p, &cfg, None, |name| {
            assert_eq!(name, EGRESS_USER);
            Ok(Some(4242))
        })
        .unwrap();
        assert_eq!(b.ready(), Err(EgressFailure::NotConfigured));
        assert_eq!(b.deadline(), std::time::Duration::from_millis(7_000));
        let l = std::os::unix::net::UnixListener::bind(&cfg.socket_path).unwrap();
        assert_eq!(b.ready(), Ok(()));
        // and the RESOLVED uid is the one the backend checks the listener
        // against: a listener under this test's uid refuses the 4242 backend
        // by identity, and a backend resolved to this uid gets past the check
        // (to fail on the closed connection instead). A mutant handing the
        // backend a constant instead of the resolved uid fails the second
        // assertion — `me` is then not what the backend expects.
        // The peer HOLDS each connection until the client is done with it:
        // dropping at once races the client's credential capture, which on
        // macOS answers ENOTCONN for a peer that has already gone.
        std::thread::spawn(move || {
            use std::io::Read;
            for _ in 0..2 {
                if let Ok((mut c, _)) = l.accept() {
                    let mut b = [0u8; 1];
                    let _ = c.read(&mut b);
                }
            }
        });
        let intent = DurableEgressIntent {
            record: intent_record(),
        };
        let me = nix::unistd::getuid().as_raw();
        if me != 0 {
            let e = b.send(&intent, req()).unwrap_err();
            assert_eq!(
                e,
                EgressFailure::Transport("egress peer is not the expected uid".into())
            );
        }
        let mine = production_egress_with(&p, &cfg, None, |_| Ok(Some(me))).unwrap();
        let e = mine.send(&intent, req()).unwrap_err();
        assert!(
            matches!(e, EgressFailure::AfterSend(_)),
            "the resolved uid did not reach the backend, or a post-send failure was not classed as one: {e:?}"
        );
    }

    #[test]
    fn production_egress_with_carries_the_web_section_onto_the_frame() {
        use std::io::{Read, Write};
        let p = set();
        let mut web = maknae_config::WebConfig {
            proxy: "127.0.0.1:8899".parse().unwrap(),
            sites: vec![maknae_config::Site::parse("example.com").unwrap()],
            max_bytes: 65_536,
            timeout_ms: 15_000,
            search: None,
        };
        let sent = |web: Option<&maknae_config::WebConfig>| {
            let d = tempfile::tempdir_in("/tmp").unwrap();
            let cfg = maknae_config::EgressConfig {
                socket_path: d.path().join("egress.sock"),
                deadline_ms: 5_000,
                reach_deadline_ms: 20_000,
            };
            let l = std::os::unix::net::UnixListener::bind(&cfg.socket_path).unwrap();
            let me = nix::unistd::getuid().as_raw();
            let b = production_egress_with(&p, &cfg, web, |_| Ok(Some(me))).unwrap();
            let deputy = std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let mut len = [0u8; 4];
                c.read_exact(&mut len).unwrap();
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                c.read_exact(&mut body).unwrap();
                let out = maknae_proto::encode_egress_socket_reply(
                    &maknae_proto::EgressSocketReply::RefusedBeforeSend,
                    maknae_proto::EGRESS_REPLY_FRAME_ENCODE_BYTES,
                )
                .unwrap();
                c.write_all(&(out.len() as u32).to_be_bytes()).unwrap();
                c.write_all(&out).unwrap();
                match maknae_proto::decode_egress_frame(&body).unwrap() {
                    maknae_proto::EgressFrame::Prompt(f) => f.web_tools,
                    other => panic!("{other:?}"),
                }
            });
            let intent = DurableEgressIntent {
                record: intent_record(),
            };
            let _ = b.send(&intent, req());
            deputy.join().unwrap()
        };
        let on = |fetch, search| maknae_proto::WebTools { fetch, search };
        assert_eq!(sent(None), on(false, false));
        assert_eq!(sent(Some(&web)), on(true, false));
        web.search = Some(maknae_config::SearchBackend::DuckDuckGo);
        assert_eq!(sent(Some(&web)), on(true, true));
    }

    /// The two frame caps by VALUE, mirroring the deputy's
    /// `MAX_REQUEST_FRAME_BYTES`; a mutant changing either survives every test
    /// that uses them symbolically (measured: two such mutants missed until this test).
    #[test]
    fn the_frame_caps_by_value() {
        assert_eq!(EGRESS_MAX_REPLY_FRAME_BYTES, 1_048_576);
        assert_eq!(EGRESS_MAX_REQUEST_FRAME_BYTES, 16_842_752);
    }

    /// Only the backend's own deadline is an expiry to the breaker; every
    /// other failure is a completed attempt. Each arm of the table kills the
    /// mutant that swaps it.
    #[test]
    fn only_the_backends_own_deadline_counts_as_an_expiry() {
        assert!(failure_counts_as_expiry(&EgressFailure::DeadlineExpired));
        assert!(!failure_counts_as_expiry(&EgressFailure::NotConfigured));
        assert!(!failure_counts_as_expiry(&EgressFailure::Transport(
            "x".into()
        )));
        assert!(!failure_counts_as_expiry(&EgressFailure::AfterSend(
            "x".into()
        )));
        assert!(!failure_counts_as_expiry(&EgressFailure::RefusedBeforeSend));
        assert!(!failure_counts_as_expiry(&EgressFailure::DeputyAtCapacity));
        assert!(!failure_counts_as_expiry(&EgressFailure::KernelAtCapacity));
        assert!(!failure_counts_as_expiry(&EgressFailure::CircuitOpen));
        assert!(!failure_counts_as_expiry(
            &EgressFailure::DeputyUnreachable("x".into())
        ));
    }

    /// Only failures that provably sent nothing, for want of capacity, are
    /// named to the subject; a refusal or a send of unknown outcome is not.
    #[test]
    fn only_capacity_failures_that_sent_nothing_are_named_unavailable() {
        for f in [
            EgressFailure::DeputyAtCapacity,
            EgressFailure::KernelAtCapacity,
            EgressFailure::CircuitOpen,
            EgressFailure::DeputyUnreachable("x".into()),
        ] {
            assert!(failure_is_unavailability(&f), "{f:?}");
            assert_eq!(outcome_for_failure(&f), SendOutcome::Failed, "{f:?}");
        }
        for f in [
            EgressFailure::NotConfigured,
            EgressFailure::Transport("x".into()),
            EgressFailure::DeadlineExpired,
            EgressFailure::AfterSend("x".into()),
            EgressFailure::RefusedBeforeSend,
            EgressFailure::ReplyUnusable {
                defect: maknae_proto::ReplyDefect::Empty,
                usage: None,
            },
        ] {
            assert!(!failure_is_unavailability(&f), "{f:?}");
        }
    }

    #[test]
    fn each_send_failure_maps_to_the_outcome_its_timing_proves() {
        assert_eq!(
            outcome_for_failure(&EgressFailure::DeadlineExpired),
            SendOutcome::DeadlineExpired
        );
        assert_eq!(
            outcome_for_failure(&EgressFailure::AfterSend("x".into())),
            SendOutcome::OutcomeUnknown
        );
        assert_eq!(
            outcome_for_failure(&EgressFailure::RefusedBeforeSend),
            SendOutcome::Failed
        );
        assert_eq!(
            outcome_for_failure(&EgressFailure::Transport("x".into())),
            SendOutcome::Failed
        );
        assert_eq!(
            outcome_for_failure(&EgressFailure::NotConfigured),
            SendOutcome::Failed
        );
        assert_eq!(
            outcome_for_failure(&EgressFailure::DeputyAtCapacity),
            SendOutcome::Failed
        );
    }

    #[test]
    fn a_graph_refusal_sent_nothing_and_only_an_unconfirmed_graph_is_unavailability() {
        use maknae_proto::desired::GraphVersion;
        use maknae_proto::GraphRefusal;
        let v = GraphVersion::from([0xab; 48]);
        for (refusal, unavailable) in [
            (GraphRefusal::NotListed { graph: v }, false),
            (GraphRefusal::Unconfirmed { held: Some(v) }, true),
            (GraphRefusal::Unconfirmed { held: None }, true),
        ] {
            let f = EgressFailure::Graph(refusal);
            assert_eq!(outcome_for_failure(&f), SendOutcome::Failed, "{f:?}");
            assert_eq!(stop_cause(&f), None, "{f:?}");
            assert!(!failure_counts_as_expiry(&f), "{f:?}");
            assert_eq!(failure_is_unavailability(&f), unavailable, "{f:?}");
        }
    }

    #[test]
    fn a_graph_refusal_names_its_reason_posture_and_the_graphs_version() {
        use maknae_proto::desired::GraphVersion;
        use maknae_proto::GraphRefusal;
        let mut digest = [0xee; 48];
        digest[..6].copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
        let v = GraphVersion::from(digest);
        let cases = [
            (
                GraphRefusal::NotListed { graph: v },
                "egress: the provider and address are not in its policy graph sha384:0123456789ab",
                "unauthorized",
            ),
            (
                GraphRefusal::Unconfirmed { held: Some(v) },
                "egress: no confirmed policy graph (held sha384:0123456789ab)",
                "unavailable",
            ),
            (
                GraphRefusal::Unconfirmed { held: None },
                "egress: no confirmed policy graph (held none)",
                "unavailable",
            ),
        ];
        for (refusal, reason, posture) in cases {
            assert_eq!(
                graph_refusal(&EgressFailure::Graph(refusal)),
                Some((reason.to_string(), posture))
            );
        }
        for f in [
            EgressFailure::NotConfigured,
            EgressFailure::Transport("x".into()),
            EgressFailure::DeadlineExpired,
            EgressFailure::AfterSend("x".into()),
            EgressFailure::RefusedBeforeSend,
            EgressFailure::DeputyAtCapacity,
            EgressFailure::KernelAtCapacity,
            EgressFailure::CircuitOpen,
            EgressFailure::DeputyUnreachable("x".into()),
            EgressFailure::Stopped,
            EgressFailure::StoppedInFlight,
            EgressFailure::ReplyUnusable {
                defect: maknae_proto::ReplyDefect::Empty,
                usage: None,
            },
        ] {
            assert_eq!(graph_refusal(&f), None, "{f:?}");
        }
    }

    /// Both refusals render by name — the account, and the resolver's reason.
    #[test]
    fn the_boot_refusals_name_the_account_and_the_reason() {
        let m = EgressBootRefusal::NoSuchAccount(EGRESS_USER.into()).to_string();
        assert!(m.contains("_maknae-egress"), "{m}");
        let m = EgressBootRefusal::Resolve("nss down".into()).to_string();
        assert!(m.contains("nss down"), "{m}");
    }

    #[test]
    fn the_egress_account_lookup_is_the_classified_one() {
        let src = include_str!("egress.rs");
        let production = &src[..src.find("\n#[cfg(test)]").unwrap()];
        assert!(!production.contains("User::from_name("));
        assert!(production.contains("maknae_vault::account_uid("));
    }

    /// The real resolver, over NSS, with values this host actually has: the
    /// running account resolves to the running uid, and a name no host has
    /// resolves to `None` — the arm `production_egress` refuses on by name.
    /// Then the production entry point itself: on a host without the deputy's
    /// account the refusal names it; on a packaged host it is the socket
    /// backend under that account, with the configured deadline.
    #[test]
    fn the_account_resolver_finds_the_running_account_and_not_an_invented_one() {
        let me = nix::unistd::getuid();
        let name = nix::unistd::User::from_uid(me).unwrap().unwrap().name;
        assert_eq!(resolve_account_uid(&name), Ok(Some(me.as_raw())));
        assert_eq!(
            resolve_account_uid("no-such-account-maknae-240-test"),
            Ok(None)
        );
        let p = set();
        let cfg = maknae_config::EgressConfig::default();
        match production_egress(&p, &cfg, None) {
            Err(EgressBootRefusal::NoSuchAccount(n)) => {
                assert_eq!(n, EGRESS_USER);
                assert_eq!(resolve_account_uid(EGRESS_USER), Ok(None));
            }
            Ok(b) => {
                assert!(resolve_account_uid(EGRESS_USER).unwrap().is_some());
                assert_eq!(
                    b.deadline(),
                    std::time::Duration::from_millis(cfg.deadline_ms)
                );
            }
            Err(EgressBootRefusal::Resolve(m)) => panic!("NSS is expected to answer here: {m}"),
        }
        // and no provider never resolves, through the real entry point too
        assert_eq!(
            production_egress(&maknae_config::ProviderSet::empty(), &cfg, None)
                .unwrap()
                .ready(),
            Err(EgressFailure::NotConfigured)
        );
    }

    #[test]
    fn unavailable_is_the_no_provider_backend_and_neither_readies_nor_sends() {
        assert_eq!(Unavailable.ready(), Err(EgressFailure::NotConfigured));
        assert_eq!(
            unavailable_egress().ready(),
            Err(EgressFailure::NotConfigured)
        );
        // never consulted, and zero so nothing could wait on it if it were
        assert_eq!(Unavailable.deadline(), std::time::Duration::ZERO);
        assert_eq!(unavailable_egress().deadline(), std::time::Duration::ZERO);
        // same module: the private constructor is reachable here only
        let i = DurableEgressIntent {
            record: intent_record(),
        };
        assert_eq!(
            Unavailable.send(&i, req()).unwrap_err(),
            EgressFailure::NotConfigured
        );
        // The other production-reachable failure is constructed and compared
        // here too (T1 regions on the derives).
        assert_ne!(
            EgressFailure::Transport("peer reset".into()),
            EgressFailure::NotConfigured
        );
        assert!(
            format!("{:?}", EgressFailure::Transport("peer reset".into())).contains("peer reset")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_egress_intent_record_gives_up_and_no_intent_is_durable() {
        struct Stall;
        impl AuditEmit for Stall {
            fn emit(
                &self,
                _: &AuditRecord,
            ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
                std::future::pending()
            }
        }
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            commit_intent(&Stall, intent_record()),
        )
        .await;
        assert!(
            matches!(got, Ok(Err(_))),
            "the intent append must give up within its bound"
        );
    }

    #[tokio::test]
    async fn a_failed_append_yields_no_intent_and_a_successful_one_yields_the_record() {
        let bad = Sink {
            records: Mutex::new(vec![]),
            fail: true,
        };
        assert!(
            matches!(commit_intent(&bad, intent_record()).await, Err(AuditError::WritePrimary(ref m)) if m == "injected"),
            "the sink's error is carried, not discarded"
        );
        let good = Sink {
            records: Mutex::new(vec![]),
            fail: false,
        };
        let i = commit_intent(&good, intent_record()).await.unwrap();
        assert!(i.record().egress.as_ref().unwrap().is_intent());
        assert_eq!(good.records.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn send_takes_a_durable_intent_by_type() {
        // The order proof is the COMPILER: `send` has no overload without a
        // `DurableEgressIntent`, and the struct has no public constructor, so a
        // send before the append does not compile. This test only shows the
        // happy path type-checks and the backend is reached. `ready()` is NOT
        // called here on purpose: the readiness gate is the kernel's, this
        // test is the type gate, so `calls == ["send"]` is the expectation.
        let good = Sink {
            records: Mutex::new(vec![]),
            fail: false,
        };
        let e = Recording::default();
        let i = commit_intent(&good, intent_record()).await.unwrap();
        assert!(e.send(&i, req()).is_ok());
        assert_eq!(e.calls.lock().unwrap().clone(), vec!["send"]);
    }

    #[test]
    fn only_text_blocks_are_admitted_and_the_first_offender_is_named() {
        assert_eq!(admitted_blocks(&[text("a")]), Ok(()));
        let err = admitted_blocks(&[
            text("a"),
            ContentBlock::Image {
                data: "".into(),
                mime_type: "image/png".into(),
            },
            ContentBlock::Audio {
                data: "".into(),
                mime_type: "audio/wav".into(),
            },
        ])
        .unwrap_err();
        assert_eq!(
            err,
            "content block type not admitted in this deployment: image"
        );
        assert_eq!(
            admitted_blocks(&[]).unwrap_err(),
            "prompt carries no content"
        );
    }

    /// #264 round 3: the emptiness test was on the content VEC, so a block
    /// bearing no text satisfied it. Harmless until #264 prepended a trusted
    /// preamble to the provider request — after which a text-less prompt
    /// becomes a well-formed request the provider ANSWERS from the system
    /// prompt alone, and this function's own doc sentence ("an empty prompt is
    /// refused too, so 'sent nothing' cannot masquerade as a turn") would have
    /// been false on a path needing no kernel bug.
    #[test]
    fn a_prompt_bearing_no_text_cannot_masquerade_as_a_turn() {
        for blank in ["", " ", "   ", "\n", "\t", " \n\t ", "\r\n"] {
            assert_eq!(
                admitted_blocks(&[text(blank)]).unwrap_err(),
                "prompt carries no text to send",
                "a Text({blank:?}) block must not be admitted"
            );
        }
        // Several blank blocks are still nothing to send.
        assert_eq!(
            admitted_blocks(&[text(""), text("  "), text("\n")]).unwrap_err(),
            "prompt carries no text to send"
        );
        // ONE content-bearing block is enough, wherever it sits.
        assert_eq!(admitted_blocks(&[text(""), text("real")]), Ok(()));
        assert_eq!(admitted_blocks(&[text("real"), text("")]), Ok(()));
        // A zero-width character is NOT Unicode White_Space and is therefore
        // content by this predicate. Deliberate and asserted so the boundary is
        // recorded rather than discovered: this refuses "nothing to send", it
        // is not a meaningfulness judgement about the prompt.
        assert_eq!(admitted_blocks(&[text("\u{200b}")]), Ok(()));
        // The non-text refusal still takes precedence and still names the kind.
        assert_eq!(
            admitted_blocks(&[
                text(""),
                ContentBlock::Image {
                    data: "".into(),
                    mime_type: "image/png".into(),
                }
            ])
            .unwrap_err(),
            "content block type not admitted in this deployment: image"
        );
    }

    #[test]
    fn content_measure_is_length_and_a_32_hex_digest_never_the_text() {
        let m = content_measure(&[Turn::User {
            content: vec![text("abc"), text("de")],
        }]);
        assert_eq!(m.length, 5);
        assert_eq!(m.digest32, &sha384_hex(b"abcde")[..32]);
        assert_eq!(m.digest32.len(), 32);
        let m2 = content_measure(&[Turn::User {
            content: vec![text("the secret plan")],
        }]);
        assert!(
            !format!("{m2:?}").contains("secret"),
            "a Debug of the measure must not carry plaintext"
        );
        // A non-text block contributes no length and no digest input (the
        // pre-gate refuses it before this runs; the measure must still not lie
        // if it ever saw one).
        let m = content_measure(&[Turn::User {
            content: vec![
                text("abc"),
                ContentBlock::ResourceLink {
                    uri: "https://x".into(),
                    name: "x".into(),
                },
            ],
        }]);
        assert_eq!(
            (m.length, m.digest32.as_str()),
            (3, &sha384_hex(b"abc")[..32])
        );
    }

    fn call(id: &str, args: &str) -> ProposedToolCall {
        ProposedToolCall {
            form: None,
            name: "read_file".into(),
            call_id: id.into(),
            arguments: SecretText::from(maknae_io::Zeroizing::new(args.into())),
            refused: None,
        }
    }

    #[test]
    fn admitted_turns_holds_the_preamble_is_never_the_whole_request_across_roles() {
        let u = |s: &str| Turn::User {
            content: vec![text(s)],
        };
        let tool = |s: &str| Turn::Tool {
            call_id: "c1".into(),
            content: vec![text(s)],
            launch: None,
        };
        let asst = || Turn::Assistant {
            reasoning: None,
            content: vec![],
            tool_calls: vec![call("c1", "{}")],
        };
        assert_eq!(admitted_turns(&[]).unwrap_err(), "prompt carries no turns");
        assert_eq!(
            admitted_turns(&[u("  ")]).unwrap_err(),
            "prompt carries no text to send"
        );
        assert_eq!(
            admitted_turns(&[asst(), tool("r")]).unwrap_err(),
            "prompt must begin with a user turn"
        );
        assert_eq!(
            admitted_turns(&[u("q"), asst(), tool("   ")]).unwrap_err(),
            "tool result carries no text"
        );
        let img_b = || ContentBlock::Image {
            data: "".into(),
            mime_type: "image/png".into(),
        };
        let img = Turn::User {
            content: vec![img_b()],
        };
        assert_eq!(
            admitted_turns(&[u("q"), img]).unwrap_err(),
            "content block type not admitted in this deployment: image"
        );
        // Non-text in an ASSISTANT turn and in a TOOL turn — each arm is its
        // own T1 region in a mutation-gated file, and every other row here
        // builds Assistant turns with `content: vec![]`, so without these the
        // Assistant arm's `find` is unconditionally `None` and its negation
        // survives mutation (#241, measured).
        let asst_img = Turn::Assistant {
            reasoning: None,
            content: vec![img_b()],
            tool_calls: vec![call("c1", "{}")],
        };
        assert_eq!(
            admitted_turns(&[u("q"), asst_img]).unwrap_err(),
            "content block type not admitted in this deployment: image"
        );
        let tool_img = Turn::Tool {
            call_id: "c1".into(),
            content: vec![img_b()],
            launch: None,
        };
        assert_eq!(
            admitted_turns(&[u("q"), asst(), tool_img]).unwrap_err(),
            "content block type not admitted in this deployment: image"
        );
        // An over-bound client-supplied tool call is refused at the
        // pre-gate — before any intent record, before the PDP.
        let over = Turn::Assistant {
            reasoning: None,
            content: vec![],
            tool_calls: vec![call("c1", &"a".repeat(MAX_TOOL_CALL_ARGS_BYTES + 1))],
        };
        assert_eq!(
            admitted_turns(&[u("q"), over]).unwrap_err(),
            "turn fails shape admission"
        );
        assert_eq!(admitted_turns(&[u("q"), asst(), tool("r")]), Ok(()));
        assert_eq!(admitted_turns(&[u("\u{200b}")]), Ok(()));
    }

    #[test]
    fn content_measure_covers_every_turn_and_every_tool_argument_in_order() {
        // Tool ARGUMENTS leave the process too, as
        // tool_calls[].function.arguments, so they are digested in order
        // alongside every `Text` block. Not "trail == wire": the names and ids
        // that ride with them are shape-admitted but not digest input —
        // `content_measure`'s own doc above states the scope.
        let turns = [
            Turn::User {
                content: vec![text("ab")],
            },
            Turn::Assistant {
                reasoning: None,
                content: vec![],
                tool_calls: vec![call("c1", "{\"p\":1}")],
            },
            Turn::Tool {
                call_id: "c1".into(),
                content: vec![text("cd")],
                launch: None,
            },
        ];
        let m = content_measure(&turns);
        assert_eq!(m.length, 11);
        assert_eq!(m.digest32, &sha384_hex(b"ab{\"p\":1}cd")[..32]);
        assert_eq!(m.digest32, "cdcb89598d01c9adf796013c8c77acaa");
    }

    #[test]
    fn reply_capacity_holds_for_many_small_and_few_large_blocks_so_encoding_never_grows() {
        // A realloc during a zeroizing encode leaves an un-zeroized copy of the
        // reply in freed heap; the capacity hint must therefore be an upper bound
        // for every reply shape. Text-only shapes only: the kernel refuses a reply
        // with a non-text block BEFORE reply_capacity is consulted.
        for blocks in [
            vec![text("")],
            vec![text("x")],
            (0..200).map(|_| text("ab")).collect::<Vec<_>>(),
            vec![text(&"y".repeat(70_000))],
            (0..50).map(|i| text(&"z".repeat(i * 100))).collect(),
        ] {
            let reply = maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: blocks.clone(),
                usage: None,
            };
            let cap = reply_capacity(&reply);
            let resp = maknae_proto::Response::new(
                maknae_proto::PROTOCOL_VERSION,
                maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply.clone())),
                None,
            );
            let buf = maknae_proto::encode_response_zeroizing(&resp, cap).unwrap();
            assert_eq!(
                buf.capacity(),
                cap,
                "the encoder grew the buffer for {} blocks: len {} > hint {cap}",
                blocks.len(),
                buf.len()
            );
            assert_eq!(
                reply_text_length(&reply),
                blocks
                    .iter()
                    .map(|b| match b {
                        ContentBlock::Text { text } => text.expose().len() as u64,
                        _ => 0,
                    })
                    .sum::<u64>()
            );
        }
        // The non-text arm of reply_text_length is still a region: it contributes nothing.
        assert_eq!(
            reply_text_length(&maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![
                    text("ab"),
                    ContentBlock::ResourceLink {
                        uri: "https://x".into(),
                        name: "x".into(),
                    },
                ],
                usage: None,
            }),
            2
        );
        assert_eq!(
            reply_capacity(&maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![],
                usage: None,
            }),
            crate::handler::FRAME_ENVELOPE_MARGIN as usize
        );
        // EXACT arithmetic on a multi-block reply: `buf.capacity() == cap` above
        // compares the buffer against the function's own output, so an
        // OVER-estimating mutant (`+` → `*` between the text length and the
        // block term: 5*64+512 = 832) would survive it. 581 kills that one and
        // re-kills the other operator mutants; an over-estimate is a real
        // defect, it refuses replies that fit.
        assert_eq!(
            reply_capacity(&maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![text("abc"), text("de")],
                usage: None,
            }),
            5 + 2 * REPLY_BLOCK_ENVELOPE + crate::handler::FRAME_ENVELOPE_MARGIN as usize
        );
    }

    #[test]
    fn a_reply_is_admitted_only_when_text_only_and_non_empty_and_the_refusal_is_named() {
        let ok = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            tool_calls: vec![],
            blocks: vec![text("a"), text("b")],
            usage: None,
        };
        assert_eq!(admitted_reply(&ok), Ok(()));
        assert_eq!(
            admitted_reply(&maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![],
                usage: None,
            }),
            Err(ReplyRefusal::Empty)
        );
        assert_eq!(
            admitted_reply(&maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![
                    text("a"),
                    ContentBlock::Image {
                        data: "".into(),
                        mime_type: "image/png".into(),
                    },
                ],
                usage: None,
            }),
            Err(ReplyRefusal::NonText)
        );
    }

    #[test]
    fn for_choice_sends_a_reply_cap_only_with_its_field() {
        let at = |s: &maknae_config::ProviderSet, o| {
            let c = chosen("m");
            let a = crate::provider_choice::admit_choice(
                s,
                Some(&c),
                crate::provider_choice::KeyOwner::User(Some("alice")),
                "maknae/users",
                None,
            )
            .unwrap();
            let r = EgressRequest::for_choice(
                &a,
                "provider:openai".into(),
                "c".into(),
                vec![],
                o,
                persons_scope(),
            );
            (r.output_tokens, r.output_tokens_field)
        };
        let plain = set();
        assert_eq!(at(&plain, None), (None, None));
        assert_eq!(
            at(&plain, Some(9)),
            (
                Some(9),
                Some(maknae_proto::OutputTokensField::MaxCompletionTokens)
            )
        );
        let max_tokens = set_with(vec![(
            "output_tokens_field".into(),
            maknae_config::Value::Str("max_tokens".into()),
        )]);
        assert_eq!(
            at(&max_tokens, Some(9)),
            (Some(9), Some(maknae_proto::OutputTokensField::MaxTokens))
        );
        assert_eq!(at(&max_tokens, None), (None, None));
    }

    #[test]
    fn a_sent_or_landed_outcome_records_the_providers_usage() {
        let i = DurableEgressIntent {
            record: intent_record(),
        };
        let usage = Some(maknae_proto::Usage {
            prompt_tokens: 11,
            completion_tokens: Some(2),
        });
        for outcome in [
            SendOutcome::Sent {
                reply_length: 3,
                usage,
            },
            SendOutcome::LandedUndelivered {
                reply_length: Some(3),
                refusal: ReplyRefusal::Oversize,
                usage,
            },
        ] {
            let e = outcome_for(&i, 9, "t".into(), outcome).egress.unwrap();
            assert_eq!((e.prompt_tokens, e.completion_tokens), (Some(11), Some(2)));
        }
        let e = outcome_for(
            &i,
            9,
            "t".into(),
            SendOutcome::Sent {
                reply_length: 3,
                usage: None,
            },
        )
        .egress
        .unwrap();
        assert_eq!((e.prompt_tokens, e.completion_tokens), (None, None));
    }

    #[test]
    fn a_usage_only_reply_has_an_exact_capacity() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![],
            usage: Some(maknae_proto::Usage {
                prompt_tokens: u64::MAX,
                completion_tokens: Some(u64::MAX),
            }),
        };
        let cap = reply_capacity(&reply);
        // USAGE_ENVELOPE 64 + FRAME_ENVELOPE_MARGIN 512.
        assert_eq!(cap, 576);
        let buf = maknae_proto::encode_response_zeroizing(
            &maknae_proto::Response::new(
                maknae_proto::PROTOCOL_VERSION,
                maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply)),
                None,
            ),
            cap,
        )
        .unwrap();
        assert_eq!(buf.capacity(), cap);
        assert!(buf.len() <= cap);
    }

    #[test]
    fn the_usage_envelope_covers_the_widest_encoded_usage() {
        let encoded = |usage| {
            maknae_proto::encode_response_zeroizing(
                &maknae_proto::Response::new(
                    maknae_proto::PROTOCOL_VERSION,
                    maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(
                        maknae_proto::PromptReply {
                            menu_bytes: 0,
                            reasoning: None,
                            blocks: vec![],
                            tool_calls: vec![],
                            usage,
                        },
                    )),
                    None,
                ),
                1 << 16,
            )
            .unwrap()
            .len()
        };
        let widest = encoded(Some(maknae_proto::Usage {
            prompt_tokens: u64::MAX,
            completion_tokens: Some(u64::MAX),
        }));
        assert!(
            widest - encoded(None) <= USAGE_ENVELOPE,
            "{}",
            widest - encoded(None)
        );
    }

    #[test]
    fn the_menu_bytes_envelope_covers_the_widest_menu_bytes_and_is_charged_only_when_set() {
        let reply = |menu_bytes| maknae_proto::PromptReply {
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![],
            usage: None,
            menu_bytes,
        };
        let encoded = |r: maknae_proto::PromptReply| {
            maknae_proto::encode_response_zeroizing(
                &maknae_proto::Response::new(
                    maknae_proto::PROTOCOL_VERSION,
                    maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(r)),
                    None,
                ),
                1 << 16,
            )
            .unwrap()
            .len()
        };
        assert_eq!(
            encoded(reply(u32::MAX)) - encoded(reply(0)),
            MENU_BYTES_ENVELOPE
        );
        assert_eq!(
            reply_capacity(&reply(1)) - reply_capacity(&reply(0)),
            MENU_BYTES_ENVELOPE
        );
    }

    #[test]
    fn an_outcome_whose_delivery_is_unknown_keeps_the_intents_rule() {
        let mut record = intent_record();
        record.rule = Some(maknae_audit_append::RuleAudit {
            node: 4,
            key: "rule:destinations.user:allow:0".into(),
            section: "/etc/maknae/authz.yaml#destinations.user".into(),
        });
        let i = DurableEgressIntent { record };
        for outcome in [SendOutcome::DeadlineExpired, SendOutcome::OutcomeUnknown] {
            let o = outcome_for(&i, 9, "2026-09-08T00:00:00Z".into(), outcome);
            assert_eq!(o.outcome.result, "deny");
            assert_eq!(
                o.rule.as_ref().map(|r| r.key.as_str()),
                Some("rule:destinations.user:allow:0"),
                "{:?}",
                o.egress.as_ref().map(|e| e.status)
            );
        }
    }

    #[test]
    fn outcome_for_sets_status_result_reason_and_posture_per_send_outcome() {
        let mut record = intent_record();
        record.rule = Some(maknae_audit_append::RuleAudit {
            node: 4,
            key: "rule:destinations.user:allow:0".into(),
            section: "/etc/maknae/authz.yaml#destinations.user".into(),
        });
        let i = DurableEgressIntent { record };
        for (outcome, status, result, reason, posture, reply_length) in [
            (
                SendOutcome::Sent {
                    reply_length: 2,
                    usage: None,
                },
                EgressStatus::Sent,
                "permit",
                "sent",
                "authorized",
                Some(2),
            ),
            (
                SendOutcome::Failed,
                EgressStatus::Failed,
                "deny",
                "send failed",
                "unavailable",
                None,
            ),
            (
                SendOutcome::DeadlineExpired,
                EgressStatus::DeadlineExpired,
                "deny",
                "send deadline expired",
                "unavailable",
                None,
            ),
            (
                SendOutcome::OutcomeUnknown,
                EgressStatus::OutcomeUnknown,
                "deny",
                "send outcome unknown",
                "unavailable",
                None,
            ),
            // permit: the decision WAS a permit and the content DID leave; only
            // delivery back was refused.
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(7),
                    refusal: ReplyRefusal::Oversize,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: oversize",
                "refused-oversize",
                Some(7),
            ),
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(7),
                    refusal: ReplyRefusal::NonText,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: non-text",
                "unauthorized",
                Some(7),
            ),
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(0),
                    refusal: ReplyRefusal::Empty,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: empty",
                "unauthorized",
                Some(0),
            ),
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(4),
                    refusal: ReplyRefusal::ConversationFull,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: conversation full",
                "refused-oversize",
                Some(4),
            ),
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(5),
                    refusal: ReplyRefusal::ConversationChanged,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: conversation changed",
                "unavailable",
                Some(5),
            ),
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(6),
                    refusal: ReplyRefusal::ConversationOutcomeUnknown,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: conversation outcome unknown",
                "unavailable",
                Some(6),
            ),
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(3),
                    refusal: ReplyRefusal::ToolCallUnacceptable,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: tool call",
                "unauthorized",
                Some(3),
            ),
            (
                SendOutcome::LandedUndelivered {
                    reply_length: Some(3),
                    refusal: ReplyRefusal::ReasoningUnacceptable,
                    usage: None,
                },
                EgressStatus::LandedUndelivered,
                "permit",
                "reply refused: reasoning",
                "unauthorized",
                Some(3),
            ),
        ] {
            let o = outcome_for(&i, 9, "2026-09-08T00:00:00Z".into(), outcome);
            assert_eq!((o.seq, o.ts.as_str()), (9, "2026-09-08T00:00:00Z"));
            assert_eq!(
                (
                    o.outcome.result.as_str(),
                    o.outcome.reason.as_str(),
                    o.outcome.posture.as_str()
                ),
                (result, reason, posture),
                "{status:?}"
            );
            assert_eq!(o.rule, i.record.rule, "{status:?}");
            let e = o.egress.as_ref().unwrap();
            assert_eq!(
                (e.status, e.reply_length, e.is_intent()),
                (status, reply_length, false)
            );
            assert_eq!(
                (
                    e.content_length,
                    e.content_digest.as_str(),
                    e.conversation.as_str()
                ),
                (3, "a".repeat(32).as_str(), "c"),
                "identity carried from the intent"
            );
        }
    }

    #[test]
    fn an_unusable_reply_is_landed_undelivered_with_no_length_and_the_providers_usage() {
        let usage = Some(maknae_proto::Usage {
            prompt_tokens: 11,
            completion_tokens: Some(5),
        });
        let f = EgressFailure::ReplyUnusable {
            defect: ReplyDefect::TokenLimit,
            usage,
        };
        assert_eq!(
            outcome_for_failure(&f),
            SendOutcome::LandedUndelivered {
                reply_length: None,
                refusal: ReplyRefusal::Unusable(ReplyDefect::TokenLimit),
                usage,
            }
        );
        assert!(!failure_counts_as_expiry(&f));
    }

    #[test]
    fn every_unusable_reason_is_a_permit_unavailable_landed_undelivered_record() {
        for d in ReplyDefect::ALL {
            let r = outcome_for(
                &DurableEgressIntent::canned_for_test(),
                2,
                "t".into(),
                SendOutcome::LandedUndelivered {
                    reply_length: None,
                    refusal: ReplyRefusal::Unusable(d),
                    usage: Some(maknae_proto::Usage {
                        prompt_tokens: 11,
                        completion_tokens: Some(5),
                    }),
                },
            );
            let e = r.egress.as_ref().unwrap();
            assert_eq!(
                (
                    r.outcome.result.as_str(),
                    r.outcome.reason.clone(),
                    r.outcome.posture.as_str(),
                    e.status,
                    e.reply_length,
                    e.prompt_tokens,
                    e.completion_tokens,
                ),
                (
                    "permit",
                    format!("reply unusable: {}", d.name()),
                    "unavailable",
                    EgressStatus::LandedUndelivered,
                    None,
                    Some(11),
                    Some(5),
                ),
                "{d:?}"
            );
        }
    }

    #[test]
    fn the_client_is_told_a_reply_defect_and_never_a_policy_refusal_as_one() {
        use maknae_proto::ProtoErrCode as C;
        let unusable = maknae_proto::REPLY_UNUSABLE_MESSAGE;
        for (refusal, want) in [
            (
                ReplyRefusal::Oversize,
                (C::TooLarge, "response exceeds the configured frame limit"),
            ),
            (ReplyRefusal::NonText, (C::Unauthorized, "not authorized")),
            (
                ReplyRefusal::Empty,
                (C::ReplyUnusable(ReplyDefect::Empty), unusable),
            ),
            (
                ReplyRefusal::ToolCallUnacceptable,
                (C::ReplyUnusable(ReplyDefect::OverBound), unusable),
            ),
            (
                ReplyRefusal::ReasoningUnacceptable,
                (C::ReplyUnusable(ReplyDefect::OverBound), unusable),
            ),
            (
                ReplyRefusal::Unusable(ReplyDefect::ProviderAuth),
                (C::ReplyUnusable(ReplyDefect::ProviderAuth), unusable),
            ),
            (
                ReplyRefusal::ConversationFull,
                (C::TooLarge, "conversation is full"),
            ),
            (
                ReplyRefusal::ConversationChanged,
                (C::Unauthorized, "not authorized"),
            ),
            (
                ReplyRefusal::ConversationOutcomeUnknown,
                (C::Unauthorized, "not authorized"),
            ),
        ] {
            assert_eq!(refusal_answer(refusal), want, "{refusal:?}");
        }
    }

    #[test]
    fn an_egress_request_debug_omits_the_key_location_and_the_sealed_key() {
        assert_eq!(
            format!("{:?}", req()),
            r#"EgressRequest { destination: "provider:x", endpoint: "https://api.example.test/v1", model: "m", key_vault_path: "<omitted>", key_field: "<omitted>", sealed_key: "<omitted>", reasoning_effort: None, output_tokens: None, output_tokens_field: None, conversation: "c", scope: WorkScope { uid: 1000, agent: None, task: None, since: 0 }, turns: <1 turns>, menu: <0 forms> }"#
        );
    }

    fn secret(s: &str) -> maknae_proto::SecretText {
        maknae_proto::SecretText::from(maknae_io::Zeroizing::new(s.into()))
    }

    fn encodes_without_growing(reply: maknae_proto::PromptReply, cap: usize) {
        let r = maknae_proto::Response::new(
            maknae_proto::PROTOCOL_VERSION,
            maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply)),
            None,
        );
        let buf = maknae_proto::encode_response_zeroizing(&r, cap).unwrap();
        assert_eq!(buf.capacity(), cap, "encode grew the buffer");
        assert!(buf.len() <= cap, "encoded {} > capacity {cap}", buf.len());
    }

    #[test]
    fn a_reply_carrying_over_bound_reasoning_is_refused_as_reasoning() {
        let mut reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            blocks: vec![text("a")],
            tool_calls: vec![],
            usage: None,
            reasoning: Some(secret(&"r".repeat(maknae_proto::MAX_REASONING_BYTES))),
        };
        assert_eq!(admitted_reply(&reply), Ok(()));
        reply.reasoning = Some(secret(&"r".repeat(maknae_proto::MAX_REASONING_BYTES + 1)));
        assert_eq!(
            admitted_reply(&reply),
            Err(ReplyRefusal::ReasoningUnacceptable)
        );
    }

    #[test]
    fn a_widest_legal_tool_call_reply_with_widest_reasoning_encodes_without_growing() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            blocks: vec![],
            tool_calls: vec![tc(maknae_proto::MAX_TOOL_CALL_ARGS_BYTES)],
            usage: None,
            reasoning: Some(secret(&"r".repeat(maknae_proto::MAX_REASONING_BYTES))),
        };
        let cap = reply_capacity(&reply);
        assert_eq!(
            cap, 123503,
            "reply_capacity's arithmetic changed; recompute the oracle deliberately"
        );
        encodes_without_growing(reply, cap);
    }

    #[test]
    fn reasoning_at_its_bound_with_a_minimal_answer_fits_the_smallest_reply_frame() {
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            blocks: vec![text("a")],
            tool_calls: vec![],
            usage: None,
            reasoning: Some(secret(&"r".repeat(maknae_proto::MAX_REASONING_BYTES))),
        };
        let cap = reply_capacity(&reply);
        assert!(cap <= maknae_config::PROMPT_MAX_BYTES_FLOOR, "{cap}");
        encodes_without_growing(reply, cap);
    }

    #[test]
    fn a_reply_over_the_cap_only_because_of_its_reasoning_is_delivered_without_it() {
        let mut reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            blocks: vec![text(&"a".repeat(4096))],
            tool_calls: vec![],
            usage: None,
            reasoning: Some(secret(&"r".repeat(maknae_proto::MAX_REASONING_BYTES))),
        };
        let cap = maknae_config::PROMPT_MAX_BYTES_FLOOR;
        assert!(reply_capacity(&reply) > cap);
        assert!(shed_reasoning_to_fit(&mut reply, cap));
        assert_eq!(reply.reasoning, None);
        assert_eq!(reply.blocks.len(), 1);
        assert!(reply_capacity(&reply) <= cap);
    }

    #[test]
    fn a_reply_that_fits_keeps_its_reasoning() {
        let mut reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            blocks: vec![text("a")],
            tool_calls: vec![],
            usage: None,
            reasoning: Some(secret("why")),
        };
        let cap = reply_capacity(&reply);
        assert!(shed_reasoning_to_fit(&mut reply, cap));
        assert_eq!(reply.reasoning, Some(secret("why")));
    }

    #[test]
    fn a_reply_too_large_without_its_reasoning_does_not_fit() {
        let mut reply = maknae_proto::PromptReply {
            menu_bytes: 0,
            blocks: vec![text(&"a".repeat(70_000))],
            tool_calls: vec![],
            usage: None,
            reasoning: Some(secret("why")),
        };
        assert!(!shed_reasoning_to_fit(
            &mut reply,
            maknae_config::PROMPT_MAX_BYTES_FLOOR
        ));
        let mut plain = maknae_proto::PromptReply {
            reasoning: None,
            ..reply.clone()
        };
        assert!(!shed_reasoning_to_fit(
            &mut plain,
            maknae_config::PROMPT_MAX_BYTES_FLOOR
        ));
    }

    #[test]
    fn content_measure_covers_assistant_reasoning_after_its_tool_arguments() {
        let turns = [
            Turn::User {
                content: vec![text("ab")],
            },
            Turn::Assistant {
                content: vec![],
                tool_calls: vec![call("c1", "{\"p\":1}")],
                reasoning: Some(secret("why")),
            },
            Turn::Tool {
                call_id: "c1".into(),
                content: vec![text("cd")],
                launch: None,
            },
        ];
        let m = content_measure(&turns);
        assert_eq!(m.length, 14);
        assert_eq!(m.digest32, &sha384_hex(b"ab{\"p\":1}whycd")[..32]);
    }

    fn stub_at(id: &str, bytes: u64) -> ProposedToolCall {
        ProposedToolCall {
            form: None,
            name: "w".repeat(maknae_proto::MAX_TOOL_CALL_NAME_BYTES),
            call_id: id.into(),
            arguments: SecretText::from(maknae_io::Zeroizing::new(String::new())),
            refused: Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes }),
        }
    }

    fn reply_of(tool_calls: Vec<ProposedToolCall>) -> PromptReply {
        PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls,
            usage: None,
        }
    }

    #[test]
    fn a_stubs_marker_fits_inside_its_envelope() {
        let id = "i".repeat(maknae_proto::MAX_TOOL_CALL_ID_BYTES);
        let marked = stub_at(&id, u64::MAX);
        let plain = ProposedToolCall {
            refused: None,
            ..marked.clone()
        };
        let len = |c: &ProposedToolCall| {
            maknae_proto::encode_response(&maknae_proto::Response::new(
                maknae_proto::PROTOCOL_VERSION,
                maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply_of(vec![
                    c.clone()
                ]))),
                None,
            ))
            .unwrap()
            .len()
        };
        assert!(len(&marked) - len(&plain) <= CALL_REFUSAL_ENVELOPE);
    }

    #[test]
    fn a_reply_of_many_stubs_at_the_widest_identifiers_encodes_without_growing() {
        let id = "i".repeat(maknae_proto::MAX_TOOL_CALL_ID_BYTES);
        let reply = reply_of((0..64).map(|_| stub_at(&id, u64::MAX)).collect());
        let cap = reply_capacity(&reply);
        let r = maknae_proto::Response::new(
            maknae_proto::PROTOCOL_VERSION,
            maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply)),
            None,
        );
        let buf = maknae_proto::encode_response_zeroizing(&r, cap).unwrap();
        assert_eq!(buf.capacity(), cap);
    }

    fn widest_form() -> maknae_proto::forms::FormRef {
        let w = "f".repeat(maknae_proto::forms::FORM_REF_FIELD_MAX);
        maknae_proto::forms::FormRef {
            entry: w.clone(),
            program: w.clone(),
            shape: w,
            argv: true,
        }
    }

    #[test]
    fn a_form_ref_fits_inside_its_envelope_and_is_charged_per_call() {
        let id = "i".repeat(maknae_proto::MAX_TOOL_CALL_ID_BYTES);
        let plain = ProposedToolCall {
            refused: None,
            arguments: SecretText::from(maknae_io::Zeroizing::new("{}".into())),
            ..stub_at(&id, 0)
        };
        let formed = ProposedToolCall {
            form: Some(widest_form()),
            ..plain.clone()
        };
        let len = |c: &ProposedToolCall| {
            maknae_proto::encode_response(&maknae_proto::Response::new(
                maknae_proto::PROTOCOL_VERSION,
                maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply_of(vec![
                    c.clone()
                ]))),
                None,
            ))
            .unwrap()
            .len()
        };
        assert!(len(&formed) - len(&plain) <= 3 * 64 + FORM_REF_ENVELOPE);
        assert_eq!(
            reply_capacity(&reply_of(vec![formed.clone(), formed.clone()]))
                - reply_capacity(&reply_of(vec![plain.clone(), plain])),
            2 * (3 * 64 + 64)
        );
        let reply = reply_of((0..64).map(|_| formed.clone()).collect());
        let cap = reply_capacity(&reply);
        let r = maknae_proto::Response::new(
            maknae_proto::PROTOCOL_VERSION,
            maknae_proto::RespResult::Ok(maknae_proto::Payload::PromptReply(reply)),
            None,
        );
        let buf = maknae_proto::encode_response_zeroizing(&r, cap).unwrap();
        assert_eq!(buf.capacity(), cap);
    }

    #[test]
    fn a_not_offered_stub_is_admitted_and_is_not_an_argument_bound_refusal() {
        let not_offered = ProposedToolCall {
            refused: Some(maknae_proto::CallRefusal::NotOffered),
            ..stub_at("n", 0)
        };
        let reply = reply_of(vec![not_offered, stub_at("b", 70_001)]);
        assert!(admitted_reply(&reply).is_ok());
        assert_eq!(
            refused_tool_calls(&reply),
            vec![maknae_audit_append::RefusedToolCall {
                index: 1,
                name: "w".repeat(maknae_proto::MAX_TOOL_CALL_NAME_BYTES),
                arguments_bytes: 70_001
            }]
        );
    }

    #[test]
    fn reply_capacity_counts_the_refusal_envelope_per_stub() {
        let plain = reply_of(vec![ProposedToolCall {
            refused: None,
            ..stub_at("c", 0)
        }]);
        let marked = reply_of(vec![stub_at("c", 70_000)]);
        assert_eq!(reply_capacity(&marked) - reply_capacity(&plain), 64);
    }

    #[test]
    fn refused_tool_calls_lists_each_stub_by_position_in_reply_order() {
        let ok = |id: &str| ProposedToolCall {
            form: None,
            name: "read_file".into(),
            call_id: id.into(),
            arguments: SecretText::from(maknae_io::Zeroizing::new("{}".into())),
            refused: None,
        };
        let reply = reply_of(vec![
            ok("a"),
            ProposedToolCall {
                name: "write_file".into(),
                ..stub_at("b", 70_001)
            },
            ok("c"),
            ProposedToolCall {
                name: "write_file".into(),
                ..stub_at("d", 99_999)
            },
        ]);
        assert_eq!(
            refused_tool_calls(&reply),
            vec![
                maknae_audit_append::RefusedToolCall {
                    index: 1,
                    name: "write_file".into(),
                    arguments_bytes: 70_001
                },
                maknae_audit_append::RefusedToolCall {
                    index: 3,
                    name: "write_file".into(),
                    arguments_bytes: 99_999
                },
            ]
        );
        assert!(refused_tool_calls(&reply_of(vec![ok("a")])).is_empty());
    }

    #[test]
    fn admitted_reply_admits_a_reply_made_only_of_stubs() {
        assert!(admitted_reply(&reply_of(vec![stub_at("c", 70_000)])).is_ok());
    }

    #[test]
    fn only_a_delivered_reply_fills_refused_tool_calls() {
        let reply = reply_of(vec![stub_at("c", 70_000)]);
        let mut rec = intent_record();
        record_refused_tool_calls(&mut rec, Some(&reply));
        assert_eq!(rec.egress.as_ref().unwrap().refused_tool_calls.len(), 1);
        let mut rec = intent_record();
        record_refused_tool_calls(&mut rec, None);
        assert!(rec.egress.as_ref().unwrap().refused_tool_calls.is_empty());
    }
}
