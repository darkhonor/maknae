//! The configured tool call (#771): the kernel decides it, then seals a permitted launch into
//! one signed obligation, or answers the one uniform refusal.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use maknae_config::{AgentId, LaunchFile, Registries, RuntimeMode, Site};
use maknae_io::DirectoryIdentity;
use maknae_proto::launch::{MAX_OBLIGATION_SPAN, VIA_PROXY};
use maknae_proto::tool::{ARGV_SHAPE, ARGV_SLOT, BINDING_SLOT};
use maknae_proto::{InvocationId, Payload, ProxyIdentityHex, SlotValue, ToolCall, WireObligation};
use maknae_security::{tool_launch as key, workspace_mask, AttrValue, Lane, Obligation};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::composition::CatalogNow;
use crate::conversation::store::ConversationStore;
use crate::handler::{Forwarded, Stamp, TaskStamp};
use crate::proxy_identity::{GrantOrigin, GrantStamp, MintRefusal, ProxyGrant, ProxyIdentities};
use crate::run::{decision_record, request_outcome_record, rule_audit, Trail};
use crate::task::{CitedTask, TaskSigner, TaskStore};
use crate::tool_call::{
    decide_tool_call, CallInput, ToolCallDecision, ToolCallRequest, Work, UNEVALUATED,
};
use crate::tool_launch::wire_obligation;
use crate::workspace::{Citation, SubjectFacts};
use maknae_audit_append::AuditEmit;

const ACTION: &str = "tool.invoke";
const NO_PIN: &str = "tool: the authorizer pins no policy";
const NO_DESCRIPTOR: &str = "workspace: descriptor missing";
pub(crate) const NO_TASK: &str = "tool: the agent's request cites no task";
pub(crate) const NOT_WORKING: &str = "tool.invoke: the cited task is no longer working";
/// An agent's configured call is ordered by the kernel, so its `ToolInvoke` mints nothing.
pub(crate) const AGENT_INVOKE: &str = "tool.invoke: an agent's configured call is a tool run";
pub(crate) const ROOTFUL_INVOKE: &str =
    "tool.invoke: a configured call on a rootful host is a tool run";

pub(crate) trait Wipe {
    fn wipe(&mut self);
}

impl Wipe for BTreeMap<String, String> {
    fn wipe(&mut self) {
        for value in self.values_mut() {
            drop(maknae_io::Zeroizing::new(std::mem::take(value)));
        }
    }
}

/// Holds secret-class values, wiped when it is dropped and never printed.
pub(crate) struct Wiped<T: Wipe>(pub(crate) T);

impl<T: Wipe> Drop for Wiped<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<T: Wipe> std::ops::Deref for Wiped<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> std::fmt::Debug for Wiped<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wiped(<redacted>)")
    }
}

/// Slot text the kernel renders from.
pub(crate) type SlotText = Wiped<BTreeMap<String, String>>;

fn take_text(text: maknae_proto::SecretText) -> String {
    std::mem::take(&mut *text.into_inner())
}

/// The kernel's request for a configured call, or the audit fragment it is refused with. A
/// grammar slot is `SlotValue::Text` only: no grammar marks a secret slot, so `Secret` is refused.
pub(crate) fn configured_request(call: ToolCall) -> Result<ToolCallRequest, &'static str> {
    let ToolCall {
        entry,
        program,
        shape,
        mut slots,
    } = call;
    let program = program.ok_or("no program")?;
    if shape == ARGV_SHAPE {
        let tokens = match (slots.remove(ARGV_SLOT), slots.is_empty()) {
            (Some(SlotValue::Args(argv)), true) if argv.overflowed() => {
                return Err("too many argv tokens")
            }
            (Some(SlotValue::Args(argv)), true) => argv.into_tokens(),
            _ => return Err("argv call: slots"),
        };
        let mut argv = maknae_io::Zeroizing::new(Vec::with_capacity(tokens.len()));
        argv.extend(tokens.into_iter().map(take_text));
        return Ok(ToolCallRequest {
            entry,
            program,
            binding: None,
            call: CallInput::Open { argv },
        });
    }
    let mut binding = None;
    let mut text = Wiped(BTreeMap::new());
    for (name, value) in slots {
        match (name.as_str(), value) {
            (BINDING_SLOT, SlotValue::Integer(n)) => {
                binding = Some(usize::try_from(n).map_err(|_| "binding")?);
            }
            (BINDING_SLOT, _) => return Err("binding"),
            (_, SlotValue::Text(value)) => {
                text.0.insert(name, take_text(value));
            }
            (
                _,
                SlotValue::Secret(_)
                | SlotValue::Integer(_)
                | SlotValue::Bool(_)
                | SlotValue::Mode(_)
                | SlotValue::Components(_)
                | SlotValue::Bindings(_)
                | SlotValue::Args(_),
            ) => return Err("slot kind"),
        }
    }
    Ok(ToolCallRequest {
        entry,
        program,
        binding,
        call: CallInput::Shape { shape, slots: text },
    })
}

/// The record's posture: `Unavailable` when the kernel could not decide or seal the call
/// (ADR-0019), `Unauthorized` for every other refusal. The wire answer is the same for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Posture {
    Unauthorized,
    Unavailable,
}

impl Posture {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Posture::Unauthorized => "unauthorized",
            Posture::Unavailable => "unavailable",
        }
    }

    fn of_home(cause: crate::authz::HomeUnavailable) -> Self {
        use crate::authz::HomeUnavailable as H;
        match cause {
            H::Unresolvable => Posture::Unauthorized,
            H::TimedOut | H::RequesterAtCapacity | H::AtCapacity => Posture::Unavailable,
        }
    }
}

/// A configured call's uniform refusal: the deny record with its precise reason, then
/// `Unauthorized` once the record is durable.
pub(crate) async fn refuse_tool_invoke<S, E>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    conversation: Option<&str>,
    named: Option<&Named>,
    cited: &Citation,
    reason: &str,
    posture: Posture,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
{
    let mut rec = decision_record(
        trail.record(ACTION, "deny", reason, posture.as_str()),
        cited.role,
        cited.rule.as_ref(),
    );
    rec.conversation = conversation.map(str::to_owned);
    if let Some(named) = named {
        named.stamp(&mut rec);
    }
    trail.unauthorized(stream, &rec).await;
}

/// The entry and program a parsed call names, for its record.
pub(crate) struct Named {
    entry: String,
    program: String,
    binding: Option<usize>,
}

impl Named {
    fn of(req: &ToolCallRequest) -> Self {
        Self {
            entry: req.entry.clone(),
            program: req.program.clone(),
            binding: req.binding,
        }
    }

    fn stamp(&self, rec: &mut maknae_audit_append::AuditRecord) {
        rec.entry = Some(self.entry.clone());
        rec.program = Some(self.program.clone());
    }
}

enum Outcome {
    Refused {
        audit: String,
        cited: Citation,
        posture: Posture,
    },
    Sealed {
        sealed: Box<Sealed>,
        cited: Citation,
        mount: Option<Box<Citation>>,
        bearers: Bearers,
    },
}

enum Bearers {
    Remote,
    Local {
        pull: ProxyIdentityHex,
        tool: Option<ProxyIdentityHex>,
    },
}

impl Bearers {
    fn payload(self) -> Payload {
        match self {
            Bearers::Remote => Payload::ToolPermitted { pull: None },
            Bearers::Local { pull, tool: None } => Payload::ToolPermitted { pull: Some(pull) },
            Bearers::Local {
                pull,
                tool: Some(identity),
            } => Payload::ToolPermittedProxy { identity, pull },
        }
    }
}

pub(crate) struct LocalSite<'a> {
    pub(crate) launch: &'a LaunchFile,
    pub(crate) proxy: Option<std::net::SocketAddr>,
}

fn refused(audit: impl Into<String>, cited: Citation) -> Outcome {
    Outcome::Refused {
        audit: audit.into(),
        cited,
        posture: Posture::Unauthorized,
    }
}

fn unevaluated() -> Outcome {
    Outcome::Refused {
        audit: UNEVALUATED.into(),
        cited: Citation::default(),
        posture: Posture::Unavailable,
    }
}

fn now_ms() -> Option<u64> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    u64::try_from(since.as_millis()).ok()
}

/// `decided_at` is the clock read before the decision, so `issued` and the deadline count from
/// the decision time, not the seal's.
fn sealed_or_refused(
    decision: Option<ToolCallDecision>,
    decided_at: Option<u64>,
    conversation: Option<&str>,
    context: Option<&str>,
    workspace: Option<DirectoryIdentity>,
    local: Option<&LocalSite<'_>>,
    signer: &dyn TaskSigner,
) -> Outcome {
    match decision {
        None => unevaluated(),
        Some(ToolCallDecision::Refused { audit, cited }) => refused(audit, cited),
        Some(ToolCallDecision::Permitted {
            obligations,
            cited,
            mount_cited,
            audited: _,
        }) => {
            let sealed = decided_at.ok_or(SealRefusal::Clock).and_then(|now| {
                seal(
                    obligations,
                    conversation,
                    context,
                    workspace,
                    now,
                    local,
                    signer,
                )
            });
            match sealed {
                Ok(sealed) => Outcome::Sealed {
                    sealed: Box::new(sealed),
                    cited,
                    mount: mount_cited,
                    bearers: Bearers::Remote,
                },
                Err(refusal) => Outcome::Refused {
                    audit: refusal.audit().into(),
                    cited,
                    posture: refusal.posture(),
                },
            }
        }
    }
}

/// The facts a configured call is decided on, owned so the decision can leave the runtime.
pub(crate) struct Deciding<P> {
    pub(crate) authorizer: Arc<P>,
    pub(crate) conversations: Arc<dyn ConversationStore>,
    pub(crate) signer: Arc<dyn TaskSigner>,
    pub(crate) lane: Lane,
    pub(crate) home: Result<PathBuf, crate::authz::HomeUnavailable>,
    pub(crate) cited: Option<CitedTask>,
    pub(crate) tasks: Arc<TaskStore>,
    pub(crate) stamped: Option<(AgentId, Option<TaskStamp>)>,
    pub(crate) timeout: Duration,
    pub(crate) forges: Arc<maknae_config::ForgeSet>,
    pub(crate) proxies: Arc<ProxyIdentities>,
    pub(crate) pulls: crate::run::Pulls,
    pub(crate) launches: Arc<crate::launch_ledger::LaunchLedger>,
}

/// What a `ToolRun` adds to a configured call's decision: the caller's security context for the
/// signed launch, and the relay budget the launch must hold a place in.
#[derive(Default)]
pub(crate) struct Extra {
    pub(crate) context: Option<String>,
    pub(crate) budget: Option<Arc<crate::relay::RelayBudget>>,
}

/// A configured call decided and sealed, its permit not yet recorded.
pub(crate) struct Decided {
    pub(crate) sealed: Box<Sealed>,
    pub(crate) cited: Citation,
    mount: Option<Box<Citation>>,
    bearers: Bearers,
    pub(crate) named: Named,
    pub(crate) conversation: Option<String>,
    pub(crate) workspace: Option<std::os::fd::OwnedFd>,
    pub(crate) hold: Option<crate::relay::RelayHold>,
}

impl Decided {
    /// The pull and tool proxy identities minted for the launch, on the local lane.
    pub(crate) fn identities(&mut self) -> (Option<ProxyIdentityHex>, Option<ProxyIdentityHex>) {
        match std::mem::replace(&mut self.bearers, Bearers::Remote) {
            Bearers::Remote => (None, None),
            Bearers::Local { pull, tool } => (Some(pull), tool),
        }
    }

    /// Holds the launch in the ledger, once its permit is recorded.
    pub(crate) fn hold<E>(
        &self,
        trail: &Trail<'_, E>,
        launches: &crate::launch_ledger::LaunchLedger,
        stamp: GrantStamp,
        lane: Lane,
    ) {
        launches.insert(
            self.sealed.invocation,
            crate::launch_ledger::Entry {
                uid: trail.uid,
                conversation: self.conversation.clone(),
                deadline: std::time::UNIX_EPOCH + Duration::from_millis(self.sealed.deadline_ms),
                stamp,
                lane,
                binding: self.named.binding,
            },
            std::time::SystemTime::now(),
        );
    }

    /// The permit record.
    pub(crate) fn permit<E>(&self, trail: &Trail<'_, E>) -> maknae_audit_append::AuditRecord {
        let invocation = self.sealed.invocation.to_hex();
        let mut rec = request_outcome_record(
            trail.host,
            trail.socket,
            trail.uid,
            trail.peer_uri,
            trail.peer_user,
            self.cited.role,
            self.cited.rule.as_ref(),
            trail.session_id,
            trail.seq.next(),
            (ACTION, Some(&invocation), None),
            ("permit", "authorized", "authorized"),
            trail.au3_1,
        );
        rec.mount_rule = self
            .mount
            .as_ref()
            .and_then(|m| m.rule.as_ref().map(rule_audit));
        rec.conversation = self.conversation.clone();
        self.named.stamp(&mut rec);
        rec
    }
}

/// A mounting entry is decided on the directory `delegated` holds, never on a path name.
pub(crate) async fn serve_tool_invoke<S, E, P>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    call: ToolCall,
    conversation: Option<String>,
    delegated: Option<std::os::fd::OwnedFd>,
    deciding: Deciding<P>,
    mut guard: crate::desired::guard::Guard,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
    P: CatalogNow + Send + Sync + 'static,
{
    let ordered = match (&deciding.stamped, deciding.pulls.launch_file().mode) {
        (Some(_), _) => Some(AGENT_INVOKE),
        (None, RuntimeMode::Rootful) => Some(ROOTFUL_INVOKE),
        (None, RuntimeMode::Rootless) => None,
    };
    if let Some(reason) = ordered {
        let recorded = conversation
            .as_deref()
            .filter(|c| maknae_proto::conversation_id_is_acceptable(c));
        let cited = Citation::default();
        let posture = Posture::Unauthorized;
        refuse_tool_invoke(stream, trail, recorded, None, &cited, reason, posture).await;
        return;
    }
    let launches = Arc::clone(&deciding.launches);
    let lane = deciding.lane;
    let stamp = grant_stamp(&deciding.stamped);
    let decided = decide_configured(
        stream,
        trail,
        call,
        conversation,
        delegated,
        deciding,
        Extra::default(),
    )
    .await;
    let Some(mut decided) = decided else {
        return;
    };
    let rec = decided.permit(trail);
    if !trail.record_bounded(&rec).await {
        return;
    }
    decided.hold(trail, &launches, stamp, lane);
    if let Some(tripped) = guard.check() {
        let reason = crate::launch_order::stopped_reason(tripped);
        let (recorded, named) = (decided.conversation.as_deref(), Some(&decided.named));
        let posture = Posture::Unauthorized;
        refuse_tool_invoke(
            stream,
            trail,
            recorded,
            named,
            &decided.cited,
            &reason,
            posture,
        )
        .await;
        return;
    }
    let bearers = std::mem::replace(&mut decided.bearers, Bearers::Remote);
    trail
        .reply_launch(
            stream,
            bearers.payload(),
            decided.cited.role,
            decided.cited.rule.as_ref(),
            ACTION,
            vec![decided.sealed.obligation],
        )
        .await;
}

pub(crate) fn grant_stamp(stamped: &Option<(AgentId, Option<TaskStamp>)>) -> GrantStamp {
    match stamped {
        None => GrantStamp::Client,
        Some((agent, task)) => GrantStamp::Agent {
            agent: agent.clone(),
            task: task.clone(),
        },
    }
}

/// Decides and seals a configured call; a refusal is recorded and answered here, and `None`
/// returned.
pub(crate) async fn decide_configured<S, E, P>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    call: ToolCall,
    conversation: Option<String>,
    delegated: Option<std::os::fd::OwnedFd>,
    deciding: Deciding<P>,
    extra: Extra,
) -> Option<Decided>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
    P: CatalogNow + Send + Sync + 'static,
{
    if conversation
        .as_deref()
        .is_some_and(|c| !maknae_proto::conversation_id_is_acceptable(c))
    {
        let reason = "tool: malformed request: conversation id";
        let posture = Posture::Unauthorized;
        let cited = Citation::default();
        refuse_tool_invoke(stream, trail, None, None, &cited, reason, posture).await;
        return None;
    }
    let cited_conversation = conversation.clone();
    let recorded = cited_conversation.as_deref();
    let req = match configured_request(call) {
        Ok(req) => req,
        Err(why) => {
            let reason = format!("tool: malformed request: {why}");
            let (cited, posture) = (Citation::default(), Posture::Unauthorized);
            refuse_tool_invoke(stream, trail, recorded, None, &cited, &reason, posture).await;
            return None;
        }
    };
    let named = Named::of(&req);
    let names = Some(&named);
    let (uid, since) = (trail.uid, trail.since);
    let Deciding {
        authorizer,
        conversations,
        signer,
        lane,
        home,
        cited,
        tasks,
        stamped,
        timeout,
        forges,
        proxies,
        pulls,
        launches: _,
    } = deciding;
    let Extra { context, budget } = extra;
    if stamped.is_some() && cited.is_none() {
        let (cited, posture) = (Citation::default(), Posture::Unauthorized);
        refuse_tool_invoke(stream, trail, recorded, names, &cited, NO_TASK, posture).await;
        return None;
    }
    let home = match home {
        Ok(home) => home,
        Err(cause) => {
            let (reason, posture) = (cause.reason(), Posture::of_home(cause));
            let cited = Citation::default();
            refuse_tool_invoke(stream, trail, recorded, names, &cited, &reason, posture).await;
            return None;
        }
    };
    let grantee = trail
        .peer_user
        .map_or_else(|| format!("uid:{uid}"), str::to_owned);
    let grant_stamp = grant_stamp(&stamped);
    let decided = crate::mutation::blocking(uid, timeout, move || {
        let decided_at = match &cited {
            None => now_ms(),
            Some(task) => match tasks.while_working(task, now_ms) {
                Some(now) => now,
                None => return (refused(NOT_WORKING, Citation::default()), delegated, None),
            },
        };
        let workspace = match &delegated {
            None => Err(NO_DESCRIPTOR.to_owned()),
            Some(fd) => crate::mutation::verify_cwd_identity(std::os::fd::AsFd::as_fd(fd))
                .map_err(|why| format!("workspace: {why}")),
        };
        let gathered =
            crate::conversation::facts::gather(&*conversations, uid, conversation.as_deref(), None);
        let personal = crate::mutation::owned_personal(
            gathered.as_ref().and_then(|(_, rec)| rec.as_ref()),
            uid,
        );
        let stamp = match &stamped {
            None => Stamp::Client,
            Some((agent, task)) => Stamp::Agent {
                agent,
                task: task.as_ref(),
            },
        };
        let subject = SubjectFacts {
            lane,
            uid,
            since,
            home: Some(&home),
            conversation: gathered.as_ref().map(|(facts, _)| facts),
            personal: personal.as_ref(),
            stamp: &stamp,
        };
        let mut decision = None;
        authorizer.with_pinned_tools(&mut |pinned| {
            let Some(pinned) = pinned else {
                decision = Some(ToolCallDecision::Refused {
                    audit: NO_PIN.into(),
                    cited: Citation::default(),
                });
                return;
            };
            let root = workspace.as_ref().map(|(root, _)| root.as_str());
            let work = Work::of(
                cited.as_ref(),
                gathered.as_ref().and_then(|(_, rec)| rec.as_ref()),
                uid,
                &stamp,
            );
            decision = Some(decide_tool_call(
                pinned.0,
                &subject,
                work,
                &req,
                root.map_err(String::as_str),
                &forges,
            ));
        });
        let identity = workspace.ok().map(|(_, identity)| identity);
        let site = pulls.launch_file();
        let local = LocalSite {
            launch: &site,
            proxy: pulls.proxy,
        };
        let outcome = sealed_or_refused(
            decision,
            decided_at,
            conversation.as_deref(),
            context.as_deref(),
            identity,
            (lane == Lane::Local).then_some(&local),
            &*signer,
        );
        let (outcome, hold) = held_in(outcome, budget.as_ref(), uid);
        let who = Grantee {
            subject: grantee,
            uid,
            lane,
            stamp: grant_stamp,
            since,
        };
        let outcome = minted(outcome, &proxies, who, std::time::SystemTime::now());
        (outcome, delegated, hold)
    })
    .await
    .unwrap_or_else(|_| (unevaluated(), None, None));
    let (decided, workspace, hold) = decided;
    match decided {
        Outcome::Refused {
            audit,
            cited,
            posture,
        } => {
            refuse_tool_invoke(stream, trail, recorded, names, &cited, &audit, posture).await;
            None
        }
        Outcome::Sealed {
            sealed,
            cited,
            mount,
            bearers,
        } => Some(Decided {
            sealed,
            cited,
            mount,
            bearers,
            named,
            conversation: cited_conversation,
            workspace,
            hold,
        }),
    }
}

/// A sealed launch takes its place in `budget` before any identity is minted for it.
fn held_in(
    outcome: Outcome,
    budget: Option<&Arc<crate::relay::RelayBudget>>,
    uid: u32,
) -> (Outcome, Option<crate::relay::RelayHold>) {
    let (Some(budget), Outcome::Sealed { cited, .. }) = (budget, &outcome) else {
        return (outcome, None);
    };
    match budget.take(uid) {
        Ok(hold) => (outcome, Some(hold)),
        Err(bound) => {
            let cited = cited.clone();
            let refused = Outcome::Refused {
                audit: bound.audit().into(),
                cited,
                posture: Posture::Unavailable,
            };
            (refused, None)
        }
    }
}

pub(crate) struct Sealed {
    pub(crate) obligation: WireObligation,
    pub(crate) invocation: InvocationId,
    pub(crate) deadline_ms: u64,
    pub(crate) reach: Option<Box<ProxyReach>>,
    pub(crate) pull: Option<Box<PullReach>>,
}

pub(crate) struct PullReach {
    pub(crate) entry: String,
    pub(crate) image_ref: String,
    pub(crate) sites: Vec<Site>,
    pub(crate) deadline_ms: u64,
}

/// What a signed proxy-network launch may reach, and until when.
pub(crate) struct ProxyReach {
    pub(crate) entry: String,
    pub(crate) sites: Vec<Site>,
    pub(crate) deadline_ms: u64,
}

pub(crate) struct Grantee {
    subject: String,
    uid: u32,
    lane: Lane,
    stamp: GrantStamp,
    since: u64,
}

/// A signed launch on the local lane gets a pull identity and, for a proxy entry, the tool's,
/// minted only after its signature exists; failing to mint either refuses the call. Off the
/// local lane the permit carries none.
fn minted(
    outcome: Outcome,
    proxies: &ProxyIdentities,
    who: Grantee,
    now: std::time::SystemTime,
) -> Outcome {
    let Outcome::Sealed {
        mut sealed,
        cited,
        mount,
        bearers: _,
    } = outcome
    else {
        return outcome;
    };
    let (reach, pull) = (sealed.reach.take(), sealed.pull.take());
    if who.lane != Lane::Local {
        return Outcome::Sealed {
            sealed,
            cited,
            mount,
            bearers: Bearers::Remote,
        };
    }
    let refuse = |refusal: SealRefusal, cited: Citation| Outcome::Refused {
        audit: refusal.audit().into(),
        cited,
        posture: refusal.posture(),
    };
    let Some(pull) = pull else {
        return refuse(SealRefusal::Malformed, cited);
    };
    let grant = |origin: GrantOrigin, sites: Vec<Site>, deadline_ms: u64| ProxyGrant {
        invocation: sealed.invocation,
        origin,
        subject: who.subject.clone(),
        role: cited.role.unwrap_or_default().to_owned(),
        stamp: who.stamp.clone(),
        lane: who.lane,
        run_as_uid: who.uid,
        since: who.since,
        sites,
        expires_at: std::time::UNIX_EPOCH + Duration::from_millis(deadline_ms),
    };
    let PullReach {
        entry,
        image_ref,
        sites,
        deadline_ms,
    } = *pull;
    let mut grants = vec![grant(
        GrantOrigin::Pull { entry, image_ref },
        sites,
        deadline_ms,
    )];
    if let Some(reach) = reach {
        let ProxyReach {
            entry,
            sites,
            deadline_ms,
        } = *reach;
        grants.push(grant(GrantOrigin::Tool(entry), sites, deadline_ms));
    }
    match proxies.mint_all(grants, now) {
        Ok(minted) => {
            let mut minted = minted.into_iter();
            match minted.next() {
                Some(pull) => Outcome::Sealed {
                    sealed,
                    cited,
                    mount,
                    bearers: Bearers::Local {
                        pull,
                        tool: minted.next(),
                    },
                },
                None => refuse(SealRefusal::Random, cited),
            }
        }
        Err(refusal) => {
            let refusal = match refusal {
                MintRefusal::Random => SealRefusal::Random,
                MintRefusal::Full => SealRefusal::Full,
            };
            refuse(refusal, cited)
        }
    }
}

pub(crate) fn pull_sites(
    registries: &Registries,
    image_ref: &str,
    lookaside: Option<&url::Url>,
) -> Result<Vec<Site>, SealRefusal> {
    let resolution = registries
        .resolve(image_ref)
        .map_err(|_| SealRefusal::Registries)?;
    let endpoints = resolution
        .mirrors
        .iter()
        .chain(resolution.default.as_ref())
        .map(|e| (e.host.as_str(), e.port));
    let looked = lookaside.and_then(|u| Some((u.host_str()?, u.port())));
    let mut sites = vec![Site::parse("*").map_err(|_| SealRefusal::Registries)?];
    for (host, port) in endpoints.chain(looked) {
        let Some(port) = port.filter(|p| !matches!(p, 443 | 80)) else {
            continue;
        };
        let mut site = Site::parse(host).map_err(|_| SealRefusal::Registries)?;
        site.port = Some(port);
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    Ok(sites)
}

fn pull_reach(
    site: &LaunchFile,
    params: &maknae_security::Attributes,
    deadline_ms: u64,
) -> Result<PullReach, SealRefusal> {
    let entry = params.str(key::ENTRY).ok_or(SealRefusal::Malformed)?;
    let image_ref = params.str(key::IMAGE_REF).ok_or(SealRefusal::Malformed)?;
    let registry = maknae_config::image_registry(image_ref).map_err(|_| SealRefusal::Registries)?;
    let sites = pull_sites(
        &site.registries,
        image_ref,
        site.images.lookaside.get(&registry),
    )?;
    Ok(PullReach {
        entry: entry.to_owned(),
        image_ref: image_ref.to_owned(),
        sites,
        deadline_ms,
    })
}

fn proxy_reach(
    params: &maknae_security::Attributes,
    deadline_ms: u64,
) -> Result<Option<ProxyReach>, SealRefusal> {
    if params.str(key::NETWORK_VIA) != Some(VIA_PROXY) {
        return Ok(None);
    }
    let entry = params
        .str(key::ENTRY)
        .ok_or(SealRefusal::Malformed)?
        .to_owned();
    let sites = params
        .set_of(key::NETWORK_SITES)
        .filter(|set| !set.is_empty())
        .ok_or(SealRefusal::Malformed)?
        .iter()
        .map(|text| Site::parse(text).map_err(|_| SealRefusal::Malformed))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(ProxyReach {
        entry,
        sites,
        deadline_ms,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealRefusal {
    Malformed,
    NoDeadline,
    OverSpan,
    NoWorkspace,
    Clock,
    Random,
    Full,
    Unsigned,
    Registries,
    NoProxyAddress,
}

impl SealRefusal {
    fn posture(self) -> Posture {
        match self {
            SealRefusal::Clock
            | SealRefusal::Random
            | SealRefusal::Full
            | SealRefusal::Unsigned
            | SealRefusal::NoProxyAddress => Posture::Unavailable,
            SealRefusal::Malformed
            | SealRefusal::NoDeadline
            | SealRefusal::OverSpan
            | SealRefusal::NoWorkspace
            | SealRefusal::Registries => Posture::Unauthorized,
        }
    }

    pub(crate) fn audit(self) -> &'static str {
        match self {
            SealRefusal::Malformed => "tool.invoke: the obligations could not be sealed",
            SealRefusal::NoDeadline => "tool.invoke: no deadline",
            SealRefusal::OverSpan => "tool.invoke: the deadline is past the longest launch span",
            SealRefusal::NoWorkspace => "tool.invoke: the workspace was not identified",
            SealRefusal::Clock => "tool.invoke: no clock",
            SealRefusal::Random => "tool.invoke: no invocation id",
            SealRefusal::Full => "tool.invoke: the proxy identity map is full",
            SealRefusal::Unsigned => "tool.invoke: the obligation could not be signed",
            SealRefusal::Registries => {
                "tool.invoke: the image reference is refused or resolves to no endpoint"
            }
            SealRefusal::NoProxyAddress => "tool.invoke: proxy.address is not set",
        }
    }
}

pub(crate) fn deadline_ms(
    entry_lifetime: Option<&str>,
    command_timeout: Option<&str>,
    now_ms: u64,
) -> Option<u64> {
    let parse = |text: Option<&str>| text.map(|t| maknae_config::duration_ms(t).ok_or(()));
    let span = match (
        parse(entry_lifetime).transpose().ok()?,
        parse(command_timeout).transpose().ok()?,
    ) {
        (Some(lifetime), Some(timeout)) => lifetime.min(timeout),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => return None,
    };
    now_ms.checked_add(span)
}

fn span_ms() -> u64 {
    u64::try_from(MAX_OBLIGATION_SPAN.as_millis()).unwrap_or(u64::MAX)
}

fn int(n: u64) -> Option<AttrValue> {
    i64::try_from(n).ok().map(AttrValue::Int)
}

/// `obligations` is what `discharge_for_tool_call` forwards: one `tool.launch` and at most
/// one `workspace.mask`. Anything else cannot be sealed.
pub(crate) fn seal(
    obligations: Vec<Obligation>,
    conversation: Option<&str>,
    context: Option<&str>,
    workspace: Option<DirectoryIdentity>,
    now_ms: u64,
    local: Option<&LocalSite<'_>>,
    signer: &dyn TaskSigner,
) -> Result<Sealed, SealRefusal> {
    let (mut launch, mut mask) = (None, None);
    for ob in obligations {
        let slot = match Forwarded::of(&ob.id) {
            Some(Forwarded::ToolLaunch) => &mut launch,
            Some(Forwarded::WorkspaceMask) => &mut mask,
            None => return Err(SealRefusal::Malformed),
        };
        if slot.replace(ob).is_some() {
            return Err(SealRefusal::Malformed);
        }
    }
    let mut launch: Obligation = launch.ok_or(SealRefusal::Malformed)?;
    let deadline = deadline_ms(
        launch.params.str(key::LIFETIME_MAX),
        launch.params.str(key::TIMEOUT),
        now_ms,
    )
    .ok_or(SealRefusal::NoDeadline)?;
    if deadline - now_ms > span_ms() {
        return Err(SealRefusal::OverSpan);
    }
    let reach = proxy_reach(&launch.params, deadline)?;
    let pull = match local {
        None => None,
        Some(local) => {
            let proxy = local.proxy.ok_or(SealRefusal::NoProxyAddress)?;
            let pull = pull_reach(local.launch, &launch.params, deadline)?;
            launch
                .params
                .insert(key::PROXY_ADDRESS, AttrValue::Str(proxy.to_string()));
            Some(Box::new(pull))
        }
    };
    let deadline_ms = deadline;
    let deadline = int(deadline).ok_or(SealRefusal::NoDeadline)?;
    let issued = int(now_ms).ok_or(SealRefusal::Clock)?;
    let mut id = [0u8; 16];
    maknae_crypto::random::fill(&mut id).map_err(|_| SealRefusal::Random)?;
    let invocation = InvocationId(id);
    let patterns = match &mask {
        Some(mask) => mask
            .params
            .list(workspace_mask::PATTERNS)
            .ok_or(SealRefusal::Malformed)?
            .to_vec(),
        None => Vec::new(),
    };
    let p = &mut launch.params;
    p.insert(key::INVOCATION_ID, AttrValue::Str(invocation.to_hex()));
    p.insert(key::DEADLINE, deadline);
    p.insert(key::ISSUED, issued);
    if let Some(conversation) = conversation {
        p.insert(key::CONVERSATION, AttrValue::Str(conversation.to_string()));
    }
    if let Some(context) = context {
        p.insert(key::SUBJECT_CONTEXT, AttrValue::Str(context.to_string()));
    }
    p.insert(key::WORKSPACE_MASK, AttrValue::List(patterns));
    if p.get(key::WORKSPACE_ROOT).is_some() {
        let dir = workspace.ok_or(SealRefusal::NoWorkspace)?;
        let dev = int(dir.dev).ok_or(SealRefusal::NoWorkspace)?;
        let ino = int(dir.ino).ok_or(SealRefusal::NoWorkspace)?;
        p.insert(key::WORKSPACE_DEV, dev);
        p.insert(key::WORKSPACE_INO, ino);
    }
    let obligation = signer
        .sign_launch(wire_obligation(&launch))
        .map_err(|_| SealRefusal::Unsigned)?;
    Ok(Sealed {
        obligation,
        invocation,
        deadline_ms,
        reach: reach.map(Box::new),
        pull,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::{TaskRefusal, UnverifiedSigner};
    use maknae_proto::{SignedAddendum, SignedTask, TaskAddendum, TaskObject, WireAttr};
    use maknae_security::Attributes;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recording(Mutex<Vec<WireObligation>>);

    impl TaskSigner for Recording {
        fn sign(&self, _task: TaskObject) -> Result<SignedTask, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn sign_addendum(&self, _a: TaskAddendum) -> Result<SignedAddendum, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn current_leaf(&self) -> Option<[u8; 48]> {
            None
        }
        fn sign_launch(&self, ob: WireObligation) -> Result<WireObligation, TaskRefusal> {
            self.0.lock().unwrap().push(ob.clone());
            UnverifiedSigner.sign_launch(ob)
        }
    }

    struct Defaulted;

    impl TaskSigner for Defaulted {
        fn sign(&self, _task: TaskObject) -> Result<SignedTask, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn sign_addendum(&self, _a: TaskAddendum) -> Result<SignedAddendum, TaskRefusal> {
            Err(TaskRefusal::Unsigned)
        }
        fn current_leaf(&self) -> Option<[u8; 48]> {
            None
        }
    }

    fn launch(fields: &[(&str, &str)]) -> Obligation {
        let mut params = Attributes::new();
        params.insert(key::ENTRY, AttrValue::Str("sentinel-771-entry".into()));
        for (k, v) in fields {
            params.insert(*k, AttrValue::Str((*v).to_string()));
        }
        Obligation {
            id: key::ID.into(),
            params,
        }
    }

    fn mask(patterns: &[&str]) -> Obligation {
        let mut params = Attributes::new();
        params.insert(
            workspace_mask::PATTERNS,
            AttrValue::List(patterns.iter().map(|p| (*p).to_string()).collect()),
        );
        Obligation {
            id: workspace_mask::ID.into(),
            params,
        }
    }

    const ID7: Option<DirectoryIdentity> = Some(DirectoryIdentity { dev: 7, ino: 11 });

    #[test]
    fn the_deadline_is_the_earlier_of_lifetime_and_timeout() {
        assert_eq!(deadline_ms(Some("10m"), Some("5m"), 1_000), Some(301_000));
        assert_eq!(deadline_ms(Some("5m"), Some("10m"), 1_000), Some(301_000));
        assert_eq!(deadline_ms(Some("5m"), None, 0), Some(300_000));
        assert_eq!(deadline_ms(None, Some("2m"), 0), Some(120_000));
        assert_eq!(deadline_ms(None, None, 0), None);
        assert_eq!(deadline_ms(Some("bad"), None, 0), None);
        assert_eq!(deadline_ms(Some("5m"), Some("bad"), 0), None);
        assert_eq!(deadline_ms(Some("1ms"), None, u64::MAX), None);
    }

    #[test]
    fn seal_refuses_an_entry_with_no_deadline() {
        let signer = Recording::default();
        for ob in [launch(&[]), launch(&[(key::TIMEOUT, "soon")])] {
            let got = seal(vec![ob], None, None, None, 0, None, &signer);
            assert_eq!(got.err(), Some(SealRefusal::NoDeadline));
        }
        let got = seal(
            vec![launch(&[(key::TIMEOUT, "1ms")])],
            None,
            None,
            None,
            i64::MAX as u64,
            None,
            &signer,
        );
        assert_eq!(got.err(), Some(SealRefusal::NoDeadline));
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn seal_refuses_an_obligation_set_it_cannot_seal() {
        let signer = Recording::default();
        let timed = || launch(&[(key::TIMEOUT, "5m")]);
        let foreign = Obligation {
            id: "audit".into(),
            params: Attributes::new(),
        };
        for set in [
            vec![],
            vec![mask(&[])],
            vec![timed(), timed()],
            vec![timed(), mask(&[]), mask(&[])],
            vec![timed(), foreign],
        ] {
            let got = seal(set, None, None, None, 0, None, &signer);
            assert_eq!(got.err(), Some(SealRefusal::Malformed));
        }
        let mut patternless = mask(&[]);
        patternless.params = Attributes::new();
        let got = seal(
            vec![timed(), patternless],
            None,
            None,
            None,
            0,
            None,
            &signer,
        );
        assert_eq!(got.err(), Some(SealRefusal::Malformed));
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn seal_folds_the_mask_and_binds_the_invocation_conversation_and_deadline() {
        let signer = Recording::default();
        let ob = launch(&[(key::TIMEOUT, "5m"), (key::WORKSPACE_ROOT, "/w")]);
        let sealed = seal(
            vec![mask(&["/w/.env"]), ob],
            Some("sentinel-771-conv"),
            None,
            ID7,
            1_000,
            None,
            &signer,
        )
        .unwrap();
        let recorded = signer.0.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let sent = &recorded[0];
        assert_eq!(sent.id, key::ID);
        assert_eq!(sent.signature, None);
        let p = &sent.params;
        let Some(WireAttr::Str(id)) = p.get(key::INVOCATION_ID) else {
            panic!("no invocation id: {p:?}");
        };
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(*id, sealed.invocation.to_hex());
        assert_eq!(p.get(key::DEADLINE), Some(&WireAttr::Int(301_000)));
        assert_eq!(p.get(key::ISSUED), Some(&WireAttr::Int(1_000)));
        assert_eq!(
            p.get(key::CONVERSATION),
            Some(&WireAttr::Str("sentinel-771-conv".into()))
        );
        assert_eq!(
            p.get(key::WORKSPACE_MASK),
            Some(&WireAttr::List(vec!["/w/.env".into()]))
        );
        assert_eq!(p.get(key::WORKSPACE_DEV), Some(&WireAttr::Int(7)));
        assert_eq!(p.get(key::WORKSPACE_INO), Some(&WireAttr::Int(11)));
        assert_eq!(
            p.get(key::ENTRY),
            Some(&WireAttr::Str("sentinel-771-entry".into()))
        );
        assert_eq!(sealed.obligation.params, sent.params);
        assert_eq!(sealed.obligation.id, key::ID);
        assert!(sealed.obligation.signature.is_some());
    }

    #[test]
    fn seal_without_a_mask_conversation_or_mount_binds_an_empty_mask_only() {
        let signer = Recording::default();
        let sealed = seal(
            vec![launch(&[(key::LIFETIME_MAX, "10m")])],
            None,
            None,
            ID7,
            0,
            None,
            &signer,
        )
        .unwrap();
        let p = &sealed.obligation.params;
        assert_eq!(p.get(key::WORKSPACE_MASK), Some(&WireAttr::List(vec![])));
        assert_eq!(p.get(key::DEADLINE), Some(&WireAttr::Int(600_000)));
        for absent in [key::CONVERSATION, key::WORKSPACE_DEV, key::WORKSPACE_INO] {
            assert_eq!(p.get(absent), None, "{absent}");
        }
    }

    #[test]
    fn seal_refuses_a_deadline_past_the_longest_span() {
        let signer = Recording::default();
        let span = span_ms();
        let at = |lifetime: String| launch(&[(key::LIFETIME_MAX, lifetime.as_str())]);
        let got = seal(
            vec![at(format!("{}ms", span + 1))],
            None,
            None,
            None,
            5,
            None,
            &signer,
        );
        assert_eq!(got.err(), Some(SealRefusal::OverSpan));
        assert!(signer.0.lock().unwrap().is_empty());
        let sealed = seal(
            vec![at(format!("{span}ms"))],
            None,
            None,
            None,
            5,
            None,
            &signer,
        )
        .unwrap();
        let p = &sealed.obligation.params;
        assert_eq!(p.get(key::ISSUED), Some(&WireAttr::Int(5)));
        assert_eq!(p.get(key::DEADLINE), Some(&WireAttr::Int(5 + span as i64)));
        assert!(
            span >= 30 * 60_000,
            "the longest shipped lifetime.max is 30m"
        );
    }

    #[test]
    fn seal_refuses_a_mounting_entry_with_no_workspace_identity() {
        let signer = Recording::default();
        let ob = launch(&[(key::TIMEOUT, "5m"), (key::WORKSPACE_ROOT, "/w")]);
        let got = seal(vec![ob], None, None, None, 0, None, &signer);
        assert_eq!(got.err(), Some(SealRefusal::NoWorkspace));
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn seal_refuses_an_identity_that_does_not_fit_an_int() {
        let signer = Recording::default();
        for dir in [
            DirectoryIdentity {
                dev: u64::MAX,
                ino: 1,
            },
            DirectoryIdentity {
                dev: 1,
                ino: u64::MAX,
            },
        ] {
            let ob = launch(&[(key::TIMEOUT, "5m"), (key::WORKSPACE_ROOT, "/w")]);
            let got = seal(vec![ob], None, None, Some(dir), 0, None, &signer);
            assert_eq!(got.err(), Some(SealRefusal::NoWorkspace), "{dir:?}");
        }
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn two_seals_draw_two_invocation_ids() {
        let signer = Recording::default();
        let one = || {
            seal(
                vec![launch(&[(key::TIMEOUT, "5m")])],
                None,
                None,
                None,
                0,
                None,
                &signer,
            )
        };
        let (a, b) = (one().unwrap(), one().unwrap());
        assert_ne!(a.invocation, b.invocation);
        assert_ne!(a.obligation.params, b.obligation.params);
    }

    #[test]
    fn an_unsigned_seal_is_refused() {
        let got = seal(
            vec![launch(&[(key::TIMEOUT, "5m")])],
            None,
            None,
            None,
            0,
            None,
            &Defaulted,
        );
        assert_eq!(got.err(), Some(SealRefusal::Unsigned));
    }

    fn wire_call(program: Option<&str>, shape: &str, slots: Vec<(&str, SlotValue)>) -> ToolCall {
        ToolCall {
            entry: "sentinel-771-entry".into(),
            program: program.map(str::to_owned),
            shape: shape.into(),
            slots: slots
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        }
    }

    fn secret(text: &str) -> maknae_proto::SecretText {
        maknae_proto::SecretText::new(text)
    }

    fn shape_of(req: &ToolCallRequest) -> (&str, &BTreeMap<String, String>) {
        match &req.call {
            CallInput::Shape { shape, slots } => (shape, slots),
            CallInput::Open { .. } => panic!("an argv call"),
        }
    }

    #[test]
    fn configured_request_maps_each_form() {
        let bound = configured_request(wire_call(
            Some("gh"),
            "issue.view",
            vec![
                ("number", SlotValue::Text(secret("7"))),
                (BINDING_SLOT, SlotValue::Integer(1)),
            ],
        ))
        .unwrap();
        assert_eq!(
            (bound.entry.as_str(), bound.program.as_str(), bound.binding),
            ("sentinel-771-entry", "gh", Some(1))
        );
        let (shape, slots) = shape_of(&bound);
        assert_eq!(shape, "issue.view");
        assert_eq!(
            slots,
            &BTreeMap::from([("number".to_string(), "7".to_string())])
        );
        let unbound = configured_request(wire_call(
            Some("gh"),
            "issue.list",
            vec![("state", SlotValue::Text(secret("open")))],
        ))
        .unwrap();
        assert_eq!(unbound.binding, None);
        assert_eq!(shape_of(&unbound).0, "issue.list");
        let argv = configured_request(wire_call(
            Some("cargo"),
            ARGV_SHAPE,
            vec![(
                ARGV_SLOT,
                SlotValue::Args(vec![secret("build"), secret("--release")].into()),
            )],
        ))
        .unwrap();
        assert_eq!((argv.program.as_str(), argv.binding), ("cargo", None));
        let CallInput::Open { argv } = &argv.call else {
            panic!("a shape call");
        };
        assert_eq!(**argv, ["build", "--release"]);
    }

    #[test]
    fn configured_request_refuses_each_fault() {
        let text = || SlotValue::Text(secret("x"));
        let args = || SlotValue::Args(vec![secret("build")].into());
        for (call, fragment) in [
            (wire_call(None, "issue.view", vec![]), "no program"),
            (
                wire_call(Some("gh"), "issue.view", vec![("number", args())]),
                "slot kind",
            ),
            (
                wire_call(Some("cargo"), ARGV_SHAPE, vec![(ARGV_SLOT, text())]),
                "argv call: slots",
            ),
            (
                wire_call(
                    Some("cargo"),
                    ARGV_SHAPE,
                    vec![(ARGV_SLOT, args()), ("extra", text())],
                ),
                "argv call: slots",
            ),
            (
                wire_call(Some("cargo"), ARGV_SHAPE, vec![]),
                "argv call: slots",
            ),
            (
                wire_call(
                    Some("gh"),
                    "issue.view",
                    vec![("number", SlotValue::Bool(true))],
                ),
                "slot kind",
            ),
            (
                wire_call(
                    Some("gh"),
                    "issue.view",
                    vec![("number", SlotValue::Secret(secret("7")))],
                ),
                "slot kind",
            ),
            (
                wire_call(Some("gh"), "issue.view", vec![(BINDING_SLOT, text())]),
                "binding",
            ),
        ] {
            assert_eq!(configured_request(call).err(), Some(fragment));
        }
    }

    struct Flag(Arc<std::sync::atomic::AtomicBool>);

    impl Wipe for Flag {
        fn wipe(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn slot_text_zeroizes_on_drop_and_never_prints() {
        let slots: SlotText = Wiped(BTreeMap::from([
            ("body".to_string(), "sentinel-771-slot".to_string()),
            ("title".to_string(), "sentinel-771-title".to_string()),
        ]));
        assert_eq!(format!("{slots:?}"), "Wiped(<redacted>)");
        assert_eq!(
            slots.get("body").map(String::as_str),
            Some("sentinel-771-slot")
        );
        let mut values = BTreeMap::clone(&slots);
        values.wipe();
        assert_eq!(values.len(), 2);
        assert!(values.values().all(String::is_empty), "{values:?}");
        let wiped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        drop(Wiped(Flag(Arc::clone(&wiped))));
        assert!(wiped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn the_wire_argv_bound_is_the_grammar_bound() {
        assert_eq!(
            maknae_proto::tool::TOOL_ARGS_MAX,
            maknae_config::OPEN_TOKENS_MAX
        );
    }

    #[test]
    fn an_undecided_call_is_refused_as_unevaluated() {
        let Outcome::Refused {
            audit,
            cited,
            posture,
        } = sealed_or_refused(None, Some(0), None, None, None, None, &Defaulted)
        else {
            panic!("sealed");
        };
        assert_eq!((audit.as_str(), cited), (UNEVALUATED, Citation::default()));
        assert_eq!(posture, Posture::Unavailable);
    }

    #[test]
    fn each_refusal_audits_its_reason() {
        for (refusal, text) in [
            (
                SealRefusal::Malformed,
                "tool.invoke: the obligations could not be sealed",
            ),
            (SealRefusal::NoDeadline, "tool.invoke: no deadline"),
            (
                SealRefusal::OverSpan,
                "tool.invoke: the deadline is past the longest launch span",
            ),
            (
                SealRefusal::NoWorkspace,
                "tool.invoke: the workspace was not identified",
            ),
            (SealRefusal::Clock, "tool.invoke: no clock"),
            (SealRefusal::Random, "tool.invoke: no invocation id"),
            (
                SealRefusal::Full,
                "tool.invoke: the proxy identity map is full",
            ),
            (
                SealRefusal::Unsigned,
                "tool.invoke: the obligation could not be signed",
            ),
        ] {
            assert_eq!(refusal.audit(), text);
        }
    }

    #[test]
    fn a_refusal_the_kernel_could_not_decide_or_seal_is_unavailable() {
        for (refusal, posture) in [
            (SealRefusal::Malformed, Posture::Unauthorized),
            (SealRefusal::NoDeadline, Posture::Unauthorized),
            (SealRefusal::OverSpan, Posture::Unauthorized),
            (SealRefusal::NoWorkspace, Posture::Unauthorized),
            (SealRefusal::Clock, Posture::Unavailable),
            (SealRefusal::Random, Posture::Unavailable),
            (SealRefusal::Full, Posture::Unavailable),
            (SealRefusal::Unsigned, Posture::Unavailable),
        ] {
            assert_eq!(refusal.posture(), posture, "{refusal:?}");
        }
        use crate::authz::HomeUnavailable as H;
        for (cause, posture) in [
            (H::Unresolvable, Posture::Unauthorized),
            (H::TimedOut, Posture::Unavailable),
            (H::RequesterAtCapacity, Posture::Unavailable),
            (H::AtCapacity, Posture::Unavailable),
        ] {
            assert_eq!(Posture::of_home(cause), posture, "{cause:?}");
        }
        assert_eq!(
            [
                Posture::Unauthorized.as_str(),
                Posture::Unavailable.as_str()
            ],
            ["unauthorized", "unavailable"]
        );
    }

    fn proxy_launch(sites: &[&str]) -> Obligation {
        let mut ob = launch(&[(key::TIMEOUT, "5m"), (key::NETWORK_VIA, VIA_PROXY)]);
        ob.params.insert(
            key::NETWORK_SITES,
            AttrValue::Set(sites.iter().map(|s| (*s).to_string()).collect()),
        );
        ob
    }

    fn who() -> Grantee {
        Grantee {
            subject: "alice".into(),
            uid: 501,
            lane: Lane::Local,
            stamp: GrantStamp::Client,
            since: 9,
        }
    }

    const REF: &str =
        "registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const SITE: &str = "schema_version: 1\nregistries:\n  mirrors:\n    registry.example:\n      endpoint: [\"https://mirror.lab\", \"https://harbor.lab:5000\"]\nimages:\n  lookaside:\n    registry.example: https://sigs.lab:8443/\n";

    fn site_file(text: &str) -> LaunchFile {
        maknae_config::parse_launch_file(text).unwrap()
    }

    fn local(launch: &LaunchFile) -> LocalSite<'_> {
        LocalSite {
            launch,
            proxy: Some("127.0.0.1:3128".parse().unwrap()),
        }
    }

    fn imaged(mut ob: Obligation) -> Obligation {
        ob.params.insert(key::IMAGE_REF, AttrValue::Str(REF.into()));
        ob
    }

    fn sealed_outcome(ob: Obligation, signer: &dyn TaskSigner) -> Outcome {
        let site = LaunchFile::default();
        sealed_outcome_at(imaged(ob), Some(&local(&site)), signer)
    }

    fn sealed_outcome_at(
        ob: Obligation,
        at: Option<&LocalSite<'_>>,
        signer: &dyn TaskSigner,
    ) -> Outcome {
        let cited = Citation {
            role: Some("user"),
            rule: None,
        };
        let decision = ToolCallDecision::Permitted {
            obligations: vec![ob],
            cited,
            mount_cited: None,
            audited: Default::default(),
        };
        sealed_or_refused(Some(decision), Some(1_000), None, None, None, at, signer)
    }

    #[test]
    fn seal_reports_a_proxy_entrys_sites_and_deadline_and_a_none_entry_has_no_reach() {
        let signer = Recording::default();
        let sealed = seal(
            vec![proxy_launch(&[
                "github.com",
                "[2001:db8::1]:443",
                "a.example:8080",
            ])],
            None,
            None,
            None,
            1_000,
            None,
            &signer,
        )
        .unwrap();
        let reach = sealed.reach.expect("a proxy reach");
        assert_eq!(reach.deadline_ms, 301_000);
        let mut shown: Vec<String> = reach.sites.iter().map(Site::canonical).collect();
        shown.sort();
        assert_eq!(shown, ["[2001:db8::1]:443", "a.example:8080", "github.com"]);
        let none = seal(
            vec![launch(&[(key::TIMEOUT, "5m"), (key::NETWORK_VIA, "none")])],
            None,
            None,
            None,
            1_000,
            None,
            &signer,
        )
        .unwrap();
        assert!(none.reach.is_none());
        let unspoken = seal(
            vec![launch(&[(key::TIMEOUT, "5m")])],
            None,
            None,
            None,
            1_000,
            None,
            &signer,
        );
        assert!(unspoken.unwrap().reach.is_none());
    }

    #[test]
    fn seal_refuses_a_proxy_entry_whose_sites_cannot_be_read_before_signing() {
        let signer = Recording::default();
        let mut unset = proxy_launch(&[]);
        unset.params = {
            let mut p = Attributes::new();
            p.insert(key::ENTRY, AttrValue::Str("e".into()));
            p.insert(key::TIMEOUT, AttrValue::Str("5m".into()));
            p.insert(key::NETWORK_VIA, AttrValue::Str(VIA_PROXY.into()));
            p
        };
        let mut unnamed = proxy_launch(&[]);
        unnamed.params = {
            let mut p = Attributes::new();
            p.insert(key::TIMEOUT, AttrValue::Str("5m".into()));
            p.insert(key::NETWORK_VIA, AttrValue::Str(VIA_PROXY.into()));
            p.insert(
                key::NETWORK_SITES,
                AttrValue::Set(["github.com".to_string()].into()),
            );
            p
        };
        for ob in [
            proxy_launch(&[]),
            proxy_launch(&["*.github.com"]),
            proxy_launch(&["github.com:0"]),
            unset,
            unnamed,
        ] {
            let got = seal(vec![ob], None, None, None, 0, None, &signer);
            assert_eq!(got.err(), Some(SealRefusal::Malformed));
        }
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn a_signed_proxy_launch_is_minted_an_identity_bound_to_its_grant() {
        let proxies = ProxyIdentities::new(64, 64);
        let now = std::time::UNIX_EPOCH + Duration::from_millis(1_000);
        let outcome = sealed_outcome(proxy_launch(&["github.com"]), &Recording::default());
        let Outcome::Sealed {
            sealed,
            bearers:
                Bearers::Local {
                    tool: Some(identity),
                    ..
                },
            ..
        } = minted(outcome, &proxies, who(), now)
        else {
            panic!("no identity");
        };
        assert!(sealed.reach.is_none() && sealed.pull.is_none());
        let grant = proxies.resolve(&identity, now).expect("resolves");
        assert_eq!(grant.invocation, sealed.invocation);
        assert_eq!(
            (
                grant.subject.as_str(),
                grant.role.as_str(),
                grant.run_as_uid
            ),
            ("alice", "user", 501)
        );
        assert_eq!(grant.stamp, GrantStamp::Client);
        assert_eq!(grant.lane, Lane::Local);
        assert_eq!(grant.origin, GrantOrigin::Tool("sentinel-771-entry".into()));
        assert_eq!(
            grant.expires_at,
            std::time::UNIX_EPOCH + Duration::from_millis(301_000)
        );
        assert_eq!(grant.sites.len(), 1);
        assert_eq!(proxies.len(), 2);
    }

    #[test]
    fn off_the_local_lane_no_identity_is_minted() {
        let proxies = ProxyIdentities::new(64, 64);
        let now = std::time::UNIX_EPOCH + Duration::from_millis(1_000);
        let signer = Recording::default();
        for ob in [
            proxy_launch(&["github.com"]),
            launch(&[(key::TIMEOUT, "5m"), (key::NETWORK_VIA, "none")]),
        ] {
            let outcome = sealed_outcome_at(imaged(ob), None, &signer);
            let remote = Grantee {
                lane: Lane::Remote,
                ..who()
            };
            let Outcome::Sealed {
                sealed, bearers, ..
            } = minted(outcome, &proxies, remote, now)
            else {
                panic!("a remote permit is still a permit");
            };
            assert!(matches!(bearers, Bearers::Remote));
            assert!(sealed.reach.is_none() && sealed.pull.is_none());
        }
        assert!(proxies.is_empty());
        for signed in signer.0.lock().unwrap().iter() {
            assert!(
                !signed.params.contains_key(key::PROXY_ADDRESS),
                "{signed:?}"
            );
        }
    }

    #[test]
    fn a_local_permit_sealed_without_its_site_is_refused() {
        let proxies = ProxyIdentities::new(64, 64);
        let outcome = sealed_outcome_at(
            imaged(launch(&[(key::TIMEOUT, "5m")])),
            None,
            &Recording::default(),
        );
        assert!(matches!(
            minted(outcome, &proxies, who(), std::time::UNIX_EPOCH),
            Outcome::Refused {
                posture: Posture::Unauthorized,
                ..
            }
        ));
        assert!(proxies.is_empty());
    }

    #[test]
    fn every_local_launch_mints_a_pull_identity_none_entries_included() {
        let now = std::time::UNIX_EPOCH + Duration::from_millis(1_000);
        let site = site_file(SITE);
        for (ob, proxied) in [
            (proxy_launch(&["github.com"]), true),
            (
                launch(&[(key::TIMEOUT, "5m"), (key::NETWORK_VIA, "none")]),
                false,
            ),
            (launch(&[(key::TIMEOUT, "5m")]), false),
        ] {
            let proxies = ProxyIdentities::new(64, 64);
            let outcome = sealed_outcome_at(imaged(ob), Some(&local(&site)), &Recording::default());
            let Outcome::Sealed {
                bearers: Bearers::Local { pull, tool },
                ..
            } = minted(outcome, &proxies, who(), now)
            else {
                panic!("no pull identity");
            };
            assert_eq!(tool.is_some(), proxied);
            let grant = proxies
                .resolve(&pull, now)
                .expect("the pull identity resolves");
            assert_eq!(
                grant.origin,
                GrantOrigin::Pull {
                    entry: "sentinel-771-entry".into(),
                    image_ref: REF.into(),
                }
            );
            assert_eq!(grant.origin.action(), "tool.invoke");
            let shown: Vec<String> = grant.sites.iter().map(Site::canonical).collect();
            assert_eq!(shown, ["*", "harbor.lab:5000", "sigs.lab:8443"]);
            assert_eq!(proxies.len(), if proxied { 2 } else { 1 });
            if let Some(tool) = tool {
                assert_ne!(tool.as_str(), pull.as_str());
            }
        }
    }

    #[test]
    fn the_pull_grant_shares_subject_uid_and_expiry_with_the_launch() {
        let proxies = ProxyIdentities::new(64, 64);
        let now = std::time::UNIX_EPOCH + Duration::from_millis(1_000);
        let agent = Grantee {
            stamp: GrantStamp::Agent {
                agent: AgentId::parse("sentinel-808-agent").unwrap(),
                task: None,
            },
            ..who()
        };
        let outcome = sealed_outcome(proxy_launch(&["github.com"]), &Recording::default());
        let Outcome::Sealed {
            sealed,
            bearers:
                Bearers::Local {
                    pull,
                    tool: Some(tool),
                },
            ..
        } = minted(outcome, &proxies, agent, now)
        else {
            panic!("both identities");
        };
        let (pull, tool) = (
            proxies.resolve(&pull, now).unwrap(),
            proxies.resolve(&tool, now).unwrap(),
        );
        assert_eq!(pull.invocation, sealed.invocation);
        assert_eq!(
            (
                &pull.subject,
                &pull.role,
                &pull.stamp,
                pull.lane,
                pull.run_as_uid,
                pull.expires_at
            ),
            (
                &tool.subject,
                &tool.role,
                &tool.stamp,
                tool.lane,
                tool.run_as_uid,
                tool.expires_at
            )
        );
        assert_eq!(
            pull.expires_at,
            std::time::UNIX_EPOCH + Duration::from_millis(301_000)
        );
        assert_ne!(pull.origin, tool.origin);
    }

    #[test]
    fn each_grant_a_launch_mints_carries_the_requests_since() {
        let proxies = ProxyIdentities::new(64, 64);
        let now = std::time::UNIX_EPOCH + Duration::from_millis(1_000);
        let outcome = sealed_outcome(proxy_launch(&["github.com"]), &Recording::default());
        let Outcome::Sealed {
            bearers:
                Bearers::Local {
                    pull,
                    tool: Some(tool),
                },
            ..
        } = minted(outcome, &proxies, who(), now)
        else {
            panic!("both identities");
        };
        for id in [pull, tool] {
            assert_eq!(proxies.resolve(&id, now).unwrap().since, who().since);
        }
    }

    #[test]
    fn a_pull_mint_failure_refuses_the_call() {
        let now = std::time::UNIX_EPOCH + Duration::from_millis(1_000);
        for (proxies, ob) in [
            (
                ProxyIdentities::new(0, 0),
                launch(&[(key::TIMEOUT, "5m"), (key::NETWORK_VIA, "none")]),
            ),
            (ProxyIdentities::new(64, 1), proxy_launch(&["github.com"])),
        ] {
            let outcome = sealed_outcome(ob, &Recording::default());
            let Outcome::Refused { audit, posture, .. } = minted(outcome, &proxies, who(), now)
            else {
                panic!("a call whose identities cannot both be minted is refused");
            };
            assert_eq!(audit, SealRefusal::Full.audit());
            assert_eq!(posture, Posture::Unavailable);
            assert_eq!(proxies.len(), 0);
        }
    }

    #[test]
    fn pull_sites_is_star_plus_non_default_ports() {
        let shown = |text: &str, lookaside: Option<&str>| -> Vec<String> {
            let url = lookaside.map(|u| url::Url::parse(u).unwrap());
            pull_sites(&site_file(text).registries, REF, url.as_ref())
                .unwrap()
                .iter()
                .map(Site::canonical)
                .collect()
        };
        let mirrored = |endpoints: &str| {
            format!("schema_version: 1\nregistries:\n  mirrors:\n    registry.example:\n      endpoint: [{endpoints}]\n")
        };
        assert_eq!(shown("schema_version: 1\n", None), ["*"]);
        assert_eq!(shown(&mirrored("\"https://mirror.lab\""), None), ["*"]);
        assert_eq!(
            shown(
                &mirrored("\"https://mirror.lab:443\", \"http://plain.lab:80\""),
                None
            ),
            ["*"]
        );
        assert_eq!(
            shown(&mirrored("\"https://harbor.lab:5000\""), None),
            ["*", "harbor.lab:5000"]
        );
        assert_eq!(
            shown("schema_version: 1\n", Some("https://sigs.lab:8443/")),
            ["*", "sigs.lab:8443"]
        );
        assert_eq!(
            shown(
                &mirrored("\"https://harbor.lab:5000\""),
                Some("https://harbor.lab:5000/sigs")
            ),
            ["*", "harbor.lab:5000"]
        );
        let ported = "registry.example:5443/x@sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let got = pull_sites(&LaunchFile::default().registries, ported, None).unwrap();
        assert_eq!(
            got.iter().map(Site::canonical).collect::<Vec<_>>(),
            ["*", "registry.example:5443"]
        );
        assert_eq!(
            pull_sites(&LaunchFile::default().registries, "not-a-ref", None),
            Err(SealRefusal::Registries)
        );
    }

    #[test]
    fn a_ref_the_registries_refuse_is_refused_before_signing() {
        let signer = Recording::default();
        let site = LaunchFile::default();
        for name in ["docker.io/alpine", "quay.io:443/a/b"] {
            let mut ob = launch(&[(key::TIMEOUT, "5m")]);
            ob.params.insert(
                key::IMAGE_REF,
                AttrValue::Str(format!("{name}@sha256:{}", "0".repeat(64))),
            );
            let got = seal(vec![ob], None, None, None, 0, Some(&local(&site)), &signer);
            assert_eq!(got.err(), Some(SealRefusal::Registries), "{name}");
        }
        let unimaged = seal(
            vec![launch(&[(key::TIMEOUT, "5m")])],
            None,
            None,
            None,
            0,
            Some(&local(&site)),
            &signer,
        );
        assert_eq!(unimaged.err(), Some(SealRefusal::Malformed));
        assert!(signer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn a_local_launch_signs_the_proxy_address() {
        let signer = Recording::default();
        let site = LaunchFile::default();
        let sealed = seal(
            vec![imaged(launch(&[(key::TIMEOUT, "5m")]))],
            None,
            None,
            None,
            0,
            Some(&local(&site)),
            &signer,
        )
        .unwrap();
        let address = sealed.obligation.params.get(key::PROXY_ADDRESS);
        assert_eq!(
            address,
            Some(&maknae_proto::WireAttr::Str("127.0.0.1:3128".into()))
        );
        let unsealed = seal(
            vec![imaged(launch(&[(key::TIMEOUT, "5m")]))],
            None,
            None,
            None,
            0,
            None,
            &signer,
        )
        .unwrap();
        assert_eq!(unsealed.obligation.params.get(key::PROXY_ADDRESS), None);
    }

    #[test]
    fn a_local_launch_without_proxy_address_is_refused() {
        let signer = Recording::default();
        let site = LaunchFile::default();
        let unset = LocalSite {
            launch: &site,
            proxy: None,
        };
        let got = seal(
            vec![imaged(launch(&[(key::TIMEOUT, "5m")]))],
            None,
            None,
            None,
            0,
            Some(&unset),
            &signer,
        );
        assert_eq!(got.err(), Some(SealRefusal::NoProxyAddress));
        assert!(signer.0.lock().unwrap().is_empty());
        assert_eq!(SealRefusal::NoProxyAddress.posture(), Posture::Unavailable);
        assert_eq!(
            SealRefusal::NoProxyAddress.audit(),
            "tool.invoke: proxy.address is not set"
        );
        assert_eq!(SealRefusal::Registries.posture(), Posture::Unauthorized);
        assert_eq!(
            SealRefusal::Registries.audit(),
            "tool.invoke: the image reference is refused or resolves to no endpoint"
        );
    }

    #[test]
    fn a_refusal_mints_nothing() {
        let proxies = ProxyIdentities::new(64, 64);
        let unsigned = sealed_outcome(proxy_launch(&["github.com"]), &Defaulted);
        assert!(matches!(
            minted(unsigned, &proxies, who(), std::time::UNIX_EPOCH),
            Outcome::Refused {
                posture: Posture::Unavailable,
                ..
            }
        ));
        assert!(proxies.is_empty());
    }
}
