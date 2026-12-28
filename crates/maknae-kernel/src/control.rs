//! The agent control channel (#746, #772, #875): one held session per agent, which serves
//! each state poll like any request, answers only as `crate::handler::control_reply`
//! allows, and rings the agent when its state changes.
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use maknae_audit_append::{AuditEmit, AuditRecord, ControlAudit};
use maknae_config::{AgentId, TransportConfig};
use maknae_proto::desired::{Ack, AgentResource, Applied, State};
use maknae_proto::{
    ControlDown, FrameCaps, FrameClass, ProtoErrCode, ProtoError, ProtoFrameError, StateResponse,
    CONTROL_REQUEST_MAX, PROTOCOL_VERSION,
};
use maknae_security::{finalize, Authorizer, Decision};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};

use crate::authz::{admission_facts, ending_reason, revalidate, DenyCause, Ending, Revalidation};
use crate::blocking_guard::BlockingBreaker;
use crate::desired::link::{next_part, Listing};
use crate::desired::{Acked, Component};
use crate::handler::{
    build_control_request, control_op, control_reply, discharge_plan, may_respond,
    may_respond_unrecorded, ControlOutcome, ControlReply, Drain, Exempt,
};
use crate::run::{
    close_bounded, decide_on, emit_or_report, emit_request_deny, record_ending, report_unanswered,
    request_outcome_record, AgentAdmission,
};
use crate::session::{gather, FactsGate, SessionRecord};

type Breaker = Arc<tokio::sync::Mutex<BlockingBreaker>>;

/// The control plane's shared state: its own breakers, so data-plane load can neither trip
/// nor exhaust them, and its seated sessions.
#[derive(Clone, Default)]
pub struct ControlState {
    pub(crate) decide: Breaker,
    pub(crate) lookup: Breaker,
    pub(crate) sessions: Arc<ControlSessions>,
}

/// One seat per agent: the session holding it and the sender whose drop closes it, and the
/// turn every live session of the agent, displaced or seated, takes to serve a frame.
#[derive(Default)]
pub struct ControlSessions(std::sync::Mutex<HashMap<AgentId, Seat>>);

struct Seat {
    holder: Option<(u64, oneshot::Sender<()>)>,
    turn: Arc<Semaphore>,
}

impl ControlSessions {
    // Each change is one insert, remove or field assignment, so a poisoned map is still consistent.
    fn seats(&self) -> std::sync::MutexGuard<'_, HashMap<AgentId, Seat>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Seats `session_id` for `agent`, calling `seated` while the seat is taken; the session
    /// it displaces sees its receiver resolve and keeps sharing the agent's turn until it ends.
    fn seat(
        &self,
        agent: &AgentId,
        session_id: u64,
        seated: impl FnOnce(),
    ) -> (oneshot::Receiver<()>, Arc<Semaphore>) {
        let (closer, closed) = oneshot::channel();
        let mut seats = self.seats();
        let seat = seats.entry(agent.clone()).or_insert_with(|| Seat {
            holder: None,
            turn: Arc::new(Semaphore::new(1)),
        });
        let displaced = seat.holder.replace((session_id, closer));
        let turn = Arc::clone(&seat.turn);
        seated();
        drop(seats);
        drop(displaced);
        (closed, turn)
    }

    // The entry outlives its holder while a displaced session still shares its turn.
    /// Calls `vacated` if `session_id` still held the seat.
    fn unseat(
        &self,
        agent: &AgentId,
        session_id: u64,
        turn: Arc<Semaphore>,
        vacated: impl FnOnce(),
    ) {
        let mut seats = self.seats();
        drop(turn);
        let Some(seat) = seats.get_mut(agent) else {
            return;
        };
        if seat
            .holder
            .as_ref()
            .is_some_and(|(id, _)| *id == session_id)
        {
            seat.holder = None;
            vacated();
        }
        if seat.holder.is_none() && Arc::strong_count(&seat.turn) == 1 {
            seats.remove(agent);
        }
    }

    /// Calls `holding` under the seats lock if `session_id` still holds `agent`'s seat.
    fn while_seated(&self, agent: &AgentId, session_id: u64, holding: impl FnOnce()) {
        let seats = self.seats();
        if seats
            .get(agent)
            .and_then(|seat| seat.holder.as_ref())
            .is_some_and(|(id, _)| *id == session_id)
        {
            holding();
        }
    }

    #[cfg(test)]
    pub(crate) fn seated(&self) -> Vec<(AgentId, u64)> {
        let mut seated: Vec<_> = self
            .seats()
            .iter()
            .filter_map(|(agent, seat)| seat.holder.as_ref().map(|(id, _)| (agent.clone(), *id)))
            .collect();
        seated.sort();
        seated
    }

    #[cfg(test)]
    pub(crate) fn entries(&self) -> usize {
        self.seats().len()
    }

    #[cfg(test)]
    pub(crate) fn turn_refs(&self, agent: &AgentId) -> usize {
        self.seats()
            .get(agent)
            .map_or(0, |seat| Arc::strong_count(&seat.turn))
    }
}

/// What ends a held session from outside it, and the accept permit it holds until seated.
pub(crate) struct Lifeline {
    pub(crate) stop: watch::Receiver<bool>,
    pub(crate) drain: watch::Receiver<Drain>,
    pub(crate) permit: Option<OwnedSemaphorePermit>,
}

impl Lifeline {
    /// No accept loop: nothing stops the session from outside it.
    pub(crate) fn detached() -> Self {
        Lifeline {
            stop: watch::channel(false).1,
            drain: watch::channel(Drain::Serving).1,
            permit: None,
        }
    }

    fn watch(&self) -> Self {
        Lifeline {
            stop: self.stop.clone(),
            drain: self.drain.clone(),
            permit: None,
        }
    }

    async fn ended(&mut self) {
        let stop = async { self.stop.wait_for(|s| *s).await.map(|_| ()) };
        let drain = async {
            let draining = self.drain.wait_for(|d| !crate::handler::admits(*d));
            draining.await.map(|_| ())
        };
        tokio::select! {
            Ok(()) = stop => {}
            Ok(()) = drain => {}
            else => std::future::pending().await,
        }
    }
}

/// Everything a control session decides, audits and writes with.
pub(crate) struct ControlCtx<'a, E, P> {
    pub(crate) emit: &'a Arc<E>,
    pub(crate) host: &'a str,
    pub(crate) socket: &'a str,
    pub(crate) peer_uri: Option<&'a str>,
    pub(crate) gate: &'a FactsGate,
    pub(crate) cfg: &'a TransportConfig,
    pub(crate) au3_1: &'a serde_json::Value,
    pub(crate) authorizer: &'a Arc<P>,
    pub(crate) live: &'a Arc<crate::live::LiveConfig>,
    pub(crate) timeout: Duration,
    pub(crate) agents: &'a AgentAdmission,
}

impl<E, P> ControlCtx<'_, E, P>
where
    E: AuditEmit + Send + Sync,
    P: Authorizer + Send + Sync + 'static,
{
    /// A seated session's writer handed `state` as one state reply, until its queue is empty.
    #[cfg(test)]
    pub(crate) async fn write_state_for_test<W: AsyncWrite + Unpin>(
        &self,
        w: &mut W,
        session: &SessionRecord,
        state: Arc<State<AgentResource>>,
        control: ControlAudit,
    ) {
        let (ready, queue) = oneshot::channel();
        let (done, finish) = oneshot::channel();
        let _ = (ready.send(()), done.send(()));
        self.write_state_when_for_test(w, session, state, control, (queue, finish))
            .await;
    }

    /// As `write_state_for_test`, with `state` queued once `queue` resolves and the queue
    /// closed once `finish` does.
    #[cfg(test)]
    pub(crate) async fn write_state_when_for_test<W: AsyncWrite + Unpin>(
        &self,
        w: &mut W,
        session: &SessionRecord,
        state: Arc<State<AgentResource>>,
        control: ControlAudit,
        (queue, finish): (oneshot::Receiver<()>, oneshot::Receiver<()>),
    ) {
        let (out_tx, out_rx) = mpsc::channel(1);
        let outgoing = Outgoing {
            result: Ok(state),
            undelivered: Some(Undelivered {
                user: session.user.clone(),
                op: maknae_security::CONTROL_OP_STATE_POLL,
                role: Some("user"),
                result: "permit",
                control: Some(control),
            }),
        };
        let feeding = async move {
            let _ = queue.await;
            out_tx
                .send(outgoing)
                .await
                .unwrap_or_else(|_| unreachable!("the receiver is held"));
            let _ = finish.await;
        };
        let (_ringer, rings) = watch::channel(0);
        let phase = watch::channel(Phase::Open).0;
        let writing = write_frames(
            w,
            (session, true),
            self,
            (out_rx, rings),
            (&phase, Lifeline::detached()),
        );
        tokio::join!(writing, feeding);
    }
}

pub(crate) fn control_request_caps() -> FrameCaps {
    FrameCaps {
        control: CONTROL_REQUEST_MAX,
        attempt: 0,
        prompt: 0,
        launch_input: 0,
    }
}

pub(crate) async fn decide_control<P: Authorizer + Send + Sync + 'static>(
    breaker: &Breaker,
    authorizer: &Arc<P>,
    live: &Arc<crate::live::LiveConfig>,
    req: maknae_security::Request,
    admitted_generation: u64,
    timeout: Duration,
) -> ControlOutcome {
    match decide_on(breaker, authorizer, live, req, admitted_generation, timeout).await {
        Ok((verdict, role, _)) => ControlOutcome::Decided { verdict, role },
        Err((reason, role)) => ControlOutcome::Unavailable { reason, role },
    }
}

fn outcome_role(outcome: &ControlOutcome) -> Option<&'static str> {
    match outcome {
        ControlOutcome::Decided { role, .. } | ControlOutcome::Unavailable { role, .. } => *role,
    }
}

fn permitted(outcome: &ControlOutcome) -> bool {
    match outcome {
        ControlOutcome::Decided { verdict, .. } => match verdict {
            maknae_security::Verdict::Permit { .. } => true,
            maknae_security::Verdict::Deny { .. }
            | maknae_security::Verdict::NotApplicable { .. }
            | maknae_security::Verdict::Indeterminate => false,
        },
        ControlOutcome::Unavailable { .. } => false,
    }
}

fn refusal_posture(outcome: &ControlOutcome) -> &'static str {
    match outcome {
        ControlOutcome::Unavailable { .. } => "unavailable",
        ControlOutcome::Decided { .. } => "unauthorized",
    }
}

fn outcome_reason(outcome: &ControlOutcome) -> String {
    match outcome {
        ControlOutcome::Unavailable { reason, .. } => (*reason).to_string(),
        ControlOutcome::Decided { verdict, .. } => match finalize(verdict.clone()) {
            Decision::Deny { reason } => reason,
            Decision::Permit { obligations } => match discharge_plan(&obligations) {
                Ok(()) => "authorized".into(),
                Err(unhonorable) => format!("unhonorable obligation: {}", unhonorable.0),
            },
        },
    }
}

/// A poll's request record: its operation and the state it was answered with.
#[allow(clippy::too_many_arguments)]
pub(crate) fn poll_record(
    (host, socket): (&str, &str),
    uid: u32,
    peer_uri: Option<&str>,
    user: Option<&str>,
    (op, role): (&'static str, Option<&'static str>),
    (session_id, seq): (u64, u64),
    (result, reason, posture): (&str, &str, &str),
    control: Option<ControlAudit>,
    au3_1: &serde_json::Value,
) -> AuditRecord {
    let mut rec = request_outcome_record(
        host,
        socket,
        uid,
        peer_uri,
        user,
        role,
        None,
        session_id,
        seq,
        (maknae_security::ACTION_AGENT_CONTROL, None, None),
        (result, reason, posture),
        au3_1,
    );
    rec.subject.control_op = Some(op.into());
    rec.control = control.map(Box::new);
    rec
}

/// Why a state poll is refused, and the audit code that names it.
type Refusal = (String, Option<&'static str>);

/// The agent's state once its acknowledgement is taken; whether a claim of what it applied
/// was left untaken as stale; and whether the acknowledgement changed nothing. A retirement
/// or a pass has already published the state it is answered with, and a report too far
/// ahead is refused.
fn acknowledged_state(
    desired: &crate::desired::Desired,
    (agent, uid, seat): (&AgentId, u32, Option<(&ControlSessions, u64)>),
    ack: &Ack,
) -> Result<(Arc<State<AgentResource>>, bool, bool), Refusal> {
    let c = Component::Agent {
        agent: agent.clone(),
        uid,
    };
    if let Some((seats, session_id)) = seat {
        seats.while_seated(agent, session_id, || desired.opened(&c, true));
    }
    desired.status().exchanged(&c);
    let acked = desired.acknowledged(&c, ack);
    let Some(state) = desired.agent(agent, uid) else {
        let why = format!(
            "state poll: agent {} on uid {uid} is not held",
            agent.as_str()
        );
        return Err((why, None));
    };
    match acked {
        Acked::Refused => Err((
            format!(
                "state poll refused: generation {} is beyond the kernel's {} by more than {}",
                ack.received,
                state.generation,
                crate::desired::RECEIVED_AHEAD_MAX
            ),
            Some("generation"),
        )),
        Acked::Resend => Ok((state, ack.applied != Applied::Nothing, false)),
        Acked::Kept => Ok((state, false, true)),
        Acked::Retired(_) | Acked::Passed { .. } => Ok((state, false, false)),
    }
}

/// A contained agent's state is released on a recorded `deny`: the order is never refused.
fn state_outcome(reply: ControlReply) -> (&'static str, &'static str) {
    match reply {
        ControlReply::Contained(_) => ("deny", "unauthorized"),
        ControlReply::State(_) | ControlReply::Unauthorized | ControlReply::None => {
            ("permit", "authorized")
        }
    }
}

/// The control block of a state poll's record: the state's generation, with no failure, or
/// the generation the agent reported with the code that refused it; and what `ack` claimed,
/// `stale` when that claim was not taken.
fn state_audit(
    (agent, uid): (&AgentId, u32),
    generation: u64,
    (ack, stale): (&Ack, bool),
    code: Option<&str>,
) -> ControlAudit {
    crate::desired::status::claimed(
        &Component::Agent {
            agent: agent.clone(),
            uid,
        },
        generation,
        Some((ack, stale)),
        code,
    )
}

/// The session checks the data plane makes before a decision, and the agent its leaf names.
async fn still_admitted<'s>(
    session: &'s SessionRecord,
    gate: &FactsGate,
) -> Result<(Option<String>, &'s AgentId), (Option<String>, Ending)> {
    if let Some(e) = session.expiry() {
        return Err((session.user.clone(), e));
    }
    let facts = gather(gate, session.admission, session.uid).await;
    let (_, user, _) = admission_facts(session.admission, &facts.membership);
    if let Revalidation::Deny(cause) =
        revalidate(session.admission, session.uid, session.uid, &facts)
    {
        report_unanswered(&cause, session.uid, session.session_id);
        return Err((user, Ending::Denied(cause)));
    }
    if let Some(e) = session.expiry() {
        return Err((user, e));
    }
    match session.agent() {
        Some(agent) => Ok((user, agent)),
        None => Err((user, Ending::Denied(DenyCause::NotEnrolled))),
    }
}

/// [`still_admitted`], and the agent still enrolled under the session's uid.
async fn seated_on<'s>(
    session: &'s SessionRecord,
    gate: &FactsGate,
    agents: &AgentAdmission,
) -> Result<(Option<String>, &'s AgentId), (Option<String>, Ending)> {
    let (user, agent) = still_admitted(session, gate).await?;
    if agents.view.agent_uid(agent) == Some(session.uid) {
        Ok((user, agent))
    } else {
        Err((user, Ending::Denied(DenyCause::NotEnrolled)))
    }
}

/// Who, what operation, what result and what state a release's record was written for, so
/// a reply that is never written is recorded as such.
pub(crate) struct Undelivered {
    user: Option<String>,
    op: &'static str,
    role: Option<&'static str>,
    result: &'static str,
    control: Option<ControlAudit>,
}

/// A reply handed to the session's writer.
pub(crate) struct Outgoing {
    result: Result<Arc<State<AgentResource>>, ProtoError>,
    undelivered: Option<Undelivered>,
}

/// Whether the session reads another frame after this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    Continue,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    Finishing,
    Closed,
}

type Framed = Result<Option<(FrameClass, maknae_io::Zeroizing<Vec<u8>>)>, ProtoFrameError>;

const NOT_WRITTEN: &str = "delivery failed: response not written";

async fn undelivered<E: AuditEmit + Send + Sync, P>(
    session: &SessionRecord,
    ctx: &ControlCtx<'_, E, P>,
    out: Outgoing,
    why: &str,
) {
    let (Ok(_), Some(u)) = (out.result, out.undelivered) else {
        return;
    };
    let rec = poll_record(
        (ctx.host, ctx.socket),
        session.uid,
        ctx.peer_uri,
        u.user.as_deref(),
        (u.op, u.role),
        (session.session_id, session.seq.next()),
        (u.result, why, "undelivered"),
        u.control,
        ctx.au3_1,
    );
    emit_or_report(
        ctx.emit,
        &rec,
        maknae_security::ACTION_AGENT_CONTROL,
        session.uid,
        session.session_id,
    )
    .await;
}

async fn write_down<W: AsyncWrite + Unpin>(
    w: &mut W,
    cfg: &TransportConfig,
    down: &ControlDown,
) -> bool {
    let Ok(bytes) = maknae_proto::encode_control_down(down) else {
        return false;
    };
    let written = tokio::time::timeout(
        Duration::from_millis(cfg.read_timeout_ms),
        maknae_proto::write_frame(w, FrameClass::Control, &bytes),
    )
    .await;
    matches!(written, Ok(Ok(())))
}

/// What a recorded state poll was answered with, and the generation it was answered at.
pub(crate) type Answered = (ControlReply, u64);

/// Serves one control frame on a held session: decides and audits a poll and hands its
/// reply to the writer. Nothing is handed over except the agent's state after its record
/// lands, or unrecorded as `Exempt::UnchangedStatePoll` when it answers what `last`
/// recorded, or `Unauthorized` per `control_reply`; every refusal but a contained agent's
/// state poll ends the session.
pub(crate) async fn serve_control<E, P>(
    (session, seated, last): (&SessionRecord, bool, &mut Option<Answered>),
    (class, body): (FrameClass, &[u8]),
    ctx: &ControlCtx<'_, E, P>,
    out: &mpsc::Sender<Outgoing>,
) -> Flow
where
    E: AuditEmit + Send + Sync,
    P: Authorizer + Send + Sync + 'static,
{
    let (uid, session_id) = (session.uid, session.session_id);
    let (host, socket, au3_1) = (ctx.host, ctx.socket, ctx.au3_1);
    let refuse = |reason: String| async move {
        emit_request_deny(
            ctx.emit,
            host,
            socket,
            uid,
            ctx.peer_uri,
            session.user.as_deref(),
            None,
            session_id,
            session.seq.next(),
            "decode",
            &reason,
            "unauthorized",
            au3_1,
        )
        .await;
    };
    if class != FrameClass::Control {
        refuse("frame class mismatch: the control plane takes Control".into()).await;
        return Flow::End;
    }
    let request = match maknae_proto::decode_control_request(body) {
        Ok(r) => r,
        Err(e) => {
            refuse(format!("malformed request: {}", e.category())).await;
            return Flow::End;
        }
    };
    let action = maknae_security::ACTION_AGENT_CONTROL;
    let (user, agent) = match still_admitted(session, ctx.gate).await {
        Ok(admitted) => admitted,
        Err((user, ending)) => {
            record_ending(
                ctx.emit,
                (host, socket),
                (session, user.as_deref()),
                ctx.peer_uri,
                action,
                &ending,
                au3_1,
            )
            .await;
            session.end(end_as(seated, ending));
            return Flow::End;
        }
    };
    let agents = ctx.agents;
    let (_, _, admitted_generation) = ctx.live.admission();
    let outcome = decide_control(
        &agents.control.decide,
        ctx.authorizer,
        ctx.live,
        build_control_request(uid, agent, &request.verb, session.lane),
        admitted_generation,
        ctx.timeout,
    )
    .await;
    if let Some(ending) = session.expiry() {
        record_ending(
            ctx.emit,
            (host, socket),
            (session, user.as_deref()),
            ctx.peer_uri,
            action,
            &ending,
            au3_1,
        )
        .await;
        session.end(end_as(seated, ending));
        return Flow::End;
    }
    let enrolled_now = agents.view.agent_uid(agent) == Some(uid);
    let op = control_op(&request.verb);
    let reply = control_reply(&outcome, enrolled_now, &request.verb);
    let role = outcome_role(&outcome);
    let moved = !enrolled_now && permitted(&outcome);
    let reason = if moved {
        session.end(Ending::Denied(DenyCause::NotEnrolled));
        format!(
            "agent {} is no longer enrolled on uid {uid}",
            agent.as_str()
        )
    } else {
        outcome_reason(&outcome)
    };
    let record = |(result, reason, posture): (&str, &str, &str), control: Option<ControlAudit>| {
        poll_record(
            (host, socket),
            uid,
            ctx.peer_uri,
            user.as_deref(),
            (op, role),
            (session_id, session.seq.next()),
            (result, reason, posture),
            control,
            au3_1,
        )
    };
    let ((control, posture), payload, result, answered, kept) = match reply {
        ControlReply::State(ack) | ControlReply::Contained(ack) => {
            let seat = seated.then_some((&*agents.control.sessions, session_id));
            let taken = acknowledged_state(&agents.desired, (agent, uid, seat), &ack);
            let (state, stale, kept) = match taken {
                Ok(taken) => taken,
                Err((refused, code)) => {
                    let control = state_audit((agent, uid), ack.received, (&ack, false), code);
                    let rec = record(("deny", &refused, "unauthorized"), Some(control));
                    emit_or_report(ctx.emit, &rec, action, uid, session_id).await;
                    return Flow::End;
                }
            };
            agents
                .liveness
                .seen(agent, u64::try_from(agents.tasks.now()).unwrap_or(0));
            let (result, posture) = state_outcome(reply);
            let control = state_audit((agent, uid), state.generation, (&ack, stale), None);
            let answered = (reply, state.generation);
            ((control, posture), state, result, answered, kept)
        }
        ControlReply::Unauthorized => {
            let rec = record(("deny", &reason, "unauthorized"), None);
            if !may_respond(emit_or_report(ctx.emit, &rec, action, uid, session_id).await) {
                return Flow::End;
            }
            let refused = Outgoing {
                result: Err(ProtoError {
                    code: ProtoErrCode::Unauthorized,
                    message: "not authorized".into(),
                }),
                undelivered: None,
            };
            return match out.send(refused).await {
                Ok(()) | Err(_) => Flow::End,
            };
        }
        ControlReply::None => {
            let rec = record(("deny", &reason, refusal_posture(&outcome)), None);
            emit_or_report(ctx.emit, &rec, action, uid, session_id).await;
            return Flow::End;
        }
    };
    if kept && *last == Some(answered) {
        if !may_respond_unrecorded(Exempt::UnchangedStatePoll) {
            return Flow::End;
        }
        agents.liveness.count(agent, Exempt::UnchangedStatePoll);
    } else {
        let rec = record((result, &reason, posture), Some(control.clone()));
        if !may_respond(emit_or_report(ctx.emit, &rec, action, uid, session_id).await) {
            return Flow::End;
        }
        *last = Some(answered);
    }
    let handed = Outgoing {
        result: Ok(payload),
        undelivered: Some(Undelivered {
            user: user.clone(),
            op,
            role,
            result,
            control: Some(control),
        }),
    };
    if let Some(ending) = session.expiry() {
        let why = format!("delivery withheld: {}", ending_reason(&ending));
        undelivered(session, ctx, handed, &why).await;
        session.end(end_as(seated, ending));
        return Flow::End;
    }
    match out.send(handed).await {
        Ok(()) => Flow::Continue,
        Err(mpsc::error::SendError(handed)) => {
            undelivered(session, ctx, handed, NOT_WRITTEN).await;
            Flow::End
        }
    }
}

/// Holds an admitted control session until it ends: seats it as its agent's one session,
/// releases the accept permit, then serves polls and rings until the peer leaves, a
/// refusal, its idle window, the session's expiry, a newer session of the agent, the end
/// of its enrollment, or the accept loop's stop or drain.
pub(crate) async fn hold<S, E, P>(
    mut stream: S,
    session: &SessionRecord,
    ctx: &ControlCtx<'_, E, P>,
    mut lifeline: Lifeline,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
    P: Authorizer + Send + Sync + 'static,
{
    let admitted = match session.agent() {
        None => Err((session.user.clone(), Ending::Denied(DenyCause::NotEnrolled))),
        Some(agent) => {
            let rings = ctx
                .agents
                .tasks
                .subscribe(agent, session.uid, &*ctx.agents.view);
            still_admitted(session, ctx.gate)
                .await
                .map(|_| (agent, rings))
        }
    };
    let (agent, rings) = match admitted {
        Ok(admitted) => admitted,
        Err((user, ending)) => {
            record_ending(
                ctx.emit,
                (ctx.host, ctx.socket),
                (session, user.as_deref()),
                ctx.peer_uri,
                maknae_security::ACTION_AGENT_CONTROL,
                &ending,
                ctx.au3_1,
            )
            .await;
            session.end(ending);
            close_bounded(&mut stream).await;
            return;
        }
    };
    // Never seated, the session keeps its permit, displaces no one, is never rung and
    // serves one frame.
    let seats = &ctx.agents.control.sessions;
    let (_unseated, mut displaced) = oneshot::channel();
    let (_unrung, mut rung) = watch::channel(0);
    let mut turn = None;
    let own = Component::Agent {
        agent: agent.clone(),
        uid: session.uid,
    };
    let desired = &ctx.agents.desired;
    if let Some(rings) = rings {
        let (closed, shared) = seats.seat(agent, session.session_id, || {
            desired.opened(&own, true);
        });
        (displaced, turn, rung) = (closed, Some(shared), rings);
        drop(lifeline.permit.take());
    }
    let seated = turn.is_some();
    let (rd, mut wr) = tokio::io::split(stream);
    let mid = Arc::new(AtomicBool::new(false));
    let mut rd = Partial {
        inner: rd,
        mid: Arc::clone(&mid),
    };
    let phase = watch::channel(Phase::Open).0;
    let (frames_tx, frames_rx) = mpsc::channel::<Framed>(1);
    let (out_tx, out_rx) = mpsc::channel::<Outgoing>(1);
    let (reading, writing) = (lifeline.watch(), lifeline.watch());
    tokio::join!(
        read_frames(&mut rd, frames_tx, session, (&phase, reading)),
        conduct(
            session,
            ctx,
            (&mut lifeline, displaced, turn.as_ref()),
            (frames_rx, &mid),
            out_tx,
            &phase
        ),
        write_frames(
            &mut wr,
            (session, seated),
            ctx,
            (out_rx, rung),
            (&phase, writing)
        ),
    );
    let mut stream = rd.inner.unsplit(wr);
    close_bounded(&mut stream).await;
    if let Some(turn) = turn {
        seats.unseat(agent, session.session_id, turn, || {
            desired.opened(&own, false);
        });
    }
}

/// A seated session's visit lifetime is a routine end: the agent reconnects on a fresh
/// handshake. A leaf that expires while seated stays a deny.
fn seated_end(ending: Ending) -> Ending {
    match ending {
        Ending::Lifetime => Ending::Revisit,
        Ending::Disconnect
        | Ending::Idle
        | Ending::Quiet
        | Ending::Stalled
        | Ending::Displaced
        | Ending::Shutdown
        | Ending::Revisit
        | Ending::LeafExpired
        | Ending::LeafRevoked
        | Ending::Denied(_) => ending,
    }
}

fn end_as(seated: bool, ending: Ending) -> Ending {
    if seated {
        seated_end(ending)
    } else {
        ending
    }
}

async fn closed(phase: &mut watch::Receiver<Phase>, at: impl Fn(Phase) -> bool) {
    if phase.wait_for(|p| at(*p)).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Whether the lifeline ended it, rather than the phase.
async fn halted(
    phase: &mut watch::Receiver<Phase>,
    at: impl Fn(Phase) -> bool,
    ends: &mut Lifeline,
) -> bool {
    tokio::select! {
        () = closed(phase, at) => false,
        () = ends.ended() => true,
    }
}

fn halt(session: &SessionRecord, stopped: bool) {
    if stopped {
        session.end(Ending::Shutdown);
    }
}

/// A frame reader that marks `mid` once a byte of a frame is read; the reader clears it at
/// each whole frame.
struct Partial<R> {
    inner: R,
    mid: Arc<AtomicBool>,
}

impl<R: AsyncRead + Unpin> AsyncRead for Partial<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.mid.store(true, Ordering::SeqCst);
        }
        polled
    }
}

async fn read_frames<R: AsyncRead + Unpin>(
    r: &mut Partial<R>,
    frames: mpsc::Sender<Framed>,
    session: &SessionRecord,
    (phase, mut ends): (&watch::Sender<Phase>, Lifeline),
) {
    let mut phase = phase.subscribe();
    let caps = control_request_caps();
    loop {
        let next = tokio::select! {
            biased;
            stopped = halted(&mut phase, |p| p != Phase::Open, &mut ends) => {
                halt(session, stopped);
                return;
            }
            next = maknae_proto::read_next_frame_zeroizing(r, &caps) => next,
        };
        r.mid.store(false, Ordering::SeqCst);
        if frames.send(next).await.is_err() {
            return;
        }
    }
}

async fn conduct<E, P>(
    session: &SessionRecord,
    ctx: &ControlCtx<'_, E, P>,
    (lifeline, displaced, turn): (
        &mut Lifeline,
        oneshot::Receiver<()>,
        Option<&Arc<Semaphore>>,
    ),
    (mut frames, mid): (mpsc::Receiver<Framed>, &AtomicBool),
    out: mpsc::Sender<Outgoing>,
    phase: &watch::Sender<Phase>,
) where
    E: AuditEmit + Send + Sync,
    P: Authorizer + Send + Sync + 'static,
{
    let seated = turn.is_some();
    let mut last = None;
    let mut watching = phase.subscribe();
    let read_timeout = Duration::from_millis(ctx.cfg.read_timeout_ms);
    let (idle, idled) = if seated {
        let floor = maknae_proto::CONTROL_POLL_EVERY * 3;
        (read_timeout.saturating_mul(3).max(floor), Ending::Quiet)
    } else {
        (read_timeout, Ending::Idle)
    };
    let expires = session
        .expires_at()
        .map(|at| tokio::time::Instant::from_std(at) + Duration::from_millis(1));
    let mut quiet = tokio::time::Instant::now() + idle;
    tokio::pin!(displaced);
    let mut ends = Interrupts {
        session,
        seated,
        lifeline,
        displaced,
        lists: session.revocation.changed(),
        expires,
    };
    let end = loop {
        tokio::select! {
            biased;
            ending = ends.next() => {
                session.end(ending);
                break Phase::Closed;
            }
            () = closed(&mut watching, |p| p == Phase::Closed) => break Phase::Closed,
            () = tokio::time::sleep_until(quiet) => {
                if mid.load(Ordering::SeqCst) {
                    session.end(Ending::Stalled);
                } else {
                    session.end(idled);
                }
                break Phase::Closed;
            }
            framed = frames.recv() => match framed {
                Some(Ok(Some((class, body)))) => {
                    quiet = tokio::time::Instant::now() + idle;
                    let _turn = match turn {
                        None => None,
                        Some(turn) => tokio::select! {
                            biased;
                            ending = ends.next() => {
                                session.end(ending);
                                break Phase::Closed;
                            }
                            taken = Arc::clone(turn).acquire_owned() => taken.ok(),
                        },
                    };
                    if serve_control((session, seated, &mut last), (class, &body), ctx, &out).await == Flow::End || !seated {
                        break Phase::Finishing;
                    }
                }
                Some(Ok(None)) | None => {
                    read_failed(session, ctx, None).await;
                    break Phase::Finishing;
                }
                Some(Err(e)) => {
                    read_failed(session, ctx, Some(&e)).await;
                    break Phase::Finishing;
                }
            },
        }
    };
    drop(out);
    phase.send_if_modified(|p| {
        let moves = *p == Phase::Open;
        if moves {
            *p = end;
        }
        moves
    });
}

/// What ends a held session from outside its frames, in precedence order.
struct Interrupts<'a, D> {
    session: &'a SessionRecord,
    seated: bool,
    lifeline: &'a mut Lifeline,
    displaced: D,
    lists: watch::Receiver<u64>,
    expires: Option<tokio::time::Instant>,
}

impl<D: std::future::Future + Unpin> Interrupts<'_, D> {
    async fn next(&mut self) -> Ending {
        let session = self.session;
        tokio::select! {
            biased;
            () = self.lifeline.ended() => Ending::Shutdown,
            _ = &mut self.displaced => Ending::Displaced,
            Ok(_) = self.lists.wait_for(|_| session.revoked()) => Ending::LeafRevoked,
            () = until(self.expires) => {
                end_as(self.seated, self.session.expiry().unwrap_or(Ending::Lifetime))
            }
        }
    }
}

async fn until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The record of a read that ended the session: a foreign sender's, or a frame error's.
/// A peer that leaves between frames, as itself, is recorded by the session's end alone.
async fn read_failed<E: AuditEmit + Send + Sync, P>(
    session: &SessionRecord,
    ctx: &ControlCtx<'_, E, P>,
    e: Option<&ProtoFrameError>,
) {
    if session.sender.mismatched() {
        let ending = Ending::Denied(DenyCause::SenderMismatch);
        record_ending(
            ctx.emit,
            (ctx.host, ctx.socket),
            (session, session.user.as_deref()),
            ctx.peer_uri,
            "read",
            &ending,
            ctx.au3_1,
        )
        .await;
        session.end(ending);
        return;
    }
    let Some(e) = e else {
        return;
    };
    emit_request_deny(
        ctx.emit,
        ctx.host,
        ctx.socket,
        session.uid,
        ctx.peer_uri,
        session.user.as_deref(),
        None,
        session.session_id,
        session.seq.next(),
        "read",
        &format!("frame read failed: {e}"),
        "unauthorized",
        ctx.au3_1,
    )
    .await;
}

fn down_of(result: &Result<Arc<State<AgentResource>>, ProtoError>) -> ControlDown {
    ControlDown::State(StateResponse {
        protocol_version: PROTOCOL_VERSION,
        result: match result {
            Ok(state) => Ok((**state).clone()),
            Err(e) => Err(e.clone()),
        },
    })
}

/// The session's one writer: at most one pending `Ring`, written ahead of any queued
/// reply and only to a session still seated on its agent.
async fn write_frames<W, E, P>(
    w: &mut W,
    (session, seated): (&SessionRecord, bool),
    ctx: &ControlCtx<'_, E, P>,
    (mut out, mut rings): (mpsc::Receiver<Outgoing>, watch::Receiver<u64>),
    (phase, mut ends): (&watch::Sender<Phase>, Lifeline),
) where
    W: AsyncWrite + Unpin,
    E: AuditEmit + Send + Sync,
    P: Authorizer + Send + Sync + 'static,
{
    let mut watching = phase.subscribe();
    let mut ring = false;
    let mut lists = session.revocation.changed();
    let mut listing = Listing::of(&session.revocation, &mut lists).filter(|_| seated);
    loop {
        if std::mem::take(&mut ring) {
            let still = tokio::select! {
                biased;
                stopped = halted(&mut watching, |p| p == Phase::Closed, &mut ends) => {
                    halt(session, stopped);
                    break;
                }
                still = seated_on(session, ctx.gate, ctx.agents) => still,
            };
            if let Err((_, ending)) = still {
                session.end(end_as(seated, ending));
                break;
            }
            let written = tokio::select! {
                biased;
                stopped = halted(&mut watching, |p| p == Phase::Closed, &mut ends) => {
                    halt(session, stopped);
                    break;
                }
                written = write_down(w, ctx.cfg, &ControlDown::Ring) => written,
            };
            if !written {
                break;
            }
            continue;
        }
        tokio::select! {
            biased;
            stopped = halted(&mut watching, |p| p == Phase::Closed, &mut ends) => {
                halt(session, stopped);
                break;
            }
            rung = rings.changed() => match rung {
                Ok(()) => ring = true,
                Err(_) => {
                    session.end(Ending::Denied(DenyCause::NotEnrolled));
                    break;
                }
            },
            next = out.recv() => match next {
                Some(next) => {
                    if let (Ok(_), Some(ending)) = (&next.result, session.expiry()) {
                        let why = format!("delivery withheld: {}", ending_reason(&ending));
                        undelivered(session, ctx, next, &why).await;
                        session.end(end_as(seated, ending));
                        break;
                    }
                    let down = down_of(&next.result);
                    let written = tokio::select! {
                        biased;
                        stopped = halted(&mut watching, |p| p == Phase::Closed, &mut ends) => {
                            halt(session, stopped);
                            false
                        }
                        written = write_down(w, ctx.cfg, &down) => written,
                    };
                    if !written {
                        undelivered(session, ctx, next, NOT_WRITTEN).await;
                        break;
                    }
                }
                None => break,
            },
            Ok(()) = lists.changed(), if seated => {
                listing = Listing::of(&session.revocation, &mut lists);
            }
            () = std::future::ready(()), if listing.is_some() => {
                let Some(part) = next_part(&mut listing).map(ControlDown::CrlPart) else {
                    continue;
                };
                let written = tokio::select! {
                    biased;
                    stopped = halted(&mut watching, |p| p == Phase::Closed, &mut ends) => {
                        halt(session, stopped);
                        false
                    }
                    written = write_down(w, ctx.cfg, &part) => written,
                };
                if !written {
                    break;
                }
            }
        }
    }
    phase.send_replace(Phase::Closed);
    out.close();
    while let Ok(next) = out.try_recv() {
        undelivered(session, ctx, next, NOT_WRITTEN).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_security::Verdict;
    use std::time::Instant;

    #[tokio::test]
    async fn a_reader_the_lifeline_stops_records_the_shutdown() {
        let session = SessionRecord::for_test(1, None);
        let (_draining, drain) = watch::channel(Drain::Begun);
        let (_stopping, stop) = watch::channel(false);
        let lifeline = Lifeline {
            stop,
            drain,
            permit: None,
        };
        let phase = watch::channel(Phase::Open).0;
        let (frames, _conductor) = mpsc::channel::<Framed>(1);
        let (_peer, stream) = tokio::io::duplex(64);
        let mut rd = Partial {
            inner: stream,
            mid: Arc::new(AtomicBool::new(false)),
        };
        read_frames(&mut rd, frames, &session, (&phase, lifeline)).await;
        assert_eq!(session.ending(), Ending::Shutdown);
    }

    #[test]
    fn only_the_session_holding_the_seat_acts_while_seated() {
        let sessions = ControlSessions::default();
        let hobi = AgentId::parse("hobi").unwrap();
        let acted = |id| {
            let mut acted = false;
            sessions.while_seated(&hobi, id, || acted = true);
            acted
        };
        assert!(!acted(1), "no seat yet");
        let (_first, first_turn) = sessions.seat(&hobi, 1, || {});
        assert!(acted(1));
        let (_second, second_turn) = sessions.seat(&hobi, 2, || {});
        assert!(!acted(1), "displaced");
        assert!(acted(2));
        sessions.unseat(&hobi, 1, first_turn, || {});
        assert!(acted(2), "a displaced session leaving vacates nothing");
        sessions.unseat(&hobi, 2, second_turn, || {});
        assert!(!acted(2), "left");
    }

    struct Fixed(Verdict, Option<&'static str>);

    impl Authorizer for Fixed {
        fn decide(&self, _req: &maknae_security::Request) -> Verdict {
            self.0.clone()
        }
        fn decide_reporting_role(
            &self,
            _req: &maknae_security::Request,
        ) -> (Verdict, Option<&'static str>) {
            (self.0.clone(), self.1)
        }
        fn decide_cited_all(
            &self,
            reqs: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            maknae_security::decide_each_cited(self, reqs)
        }
    }

    struct Panics;

    impl Authorizer for Panics {
        fn decide(&self, _req: &maknae_security::Request) -> Verdict {
            panic!("sentinel-746-decide-panics")
        }
        fn decide_cited_all(
            &self,
            reqs: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            maknae_security::decide_each_cited(self, reqs)
        }
    }

    struct Waits(std::sync::Mutex<std::sync::mpsc::Receiver<()>>);

    impl Authorizer for Waits {
        fn decide(&self, _req: &maknae_security::Request) -> Verdict {
            let _ = self.0.lock().unwrap().recv();
            Verdict::Indeterminate
        }
        fn decide_cited_all(
            &self,
            reqs: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            maknae_security::decide_each_cited(self, reqs)
        }
    }

    fn poll() -> maknae_security::Request {
        build_control_request(
            2001,
            &maknae_config::AgentId::parse("hobi").unwrap(),
            &maknae_proto::ControlVerb::StatePoll {
                epoch: 0,
                received: 0,
                applied: maknae_proto::desired::Applied::Nothing,
            },
            maknae_security::Lane::Local,
        )
    }

    fn live() -> Arc<crate::live::LiveConfig> {
        Arc::new(crate::live::LiveConfig::new(Default::default(), None))
    }

    fn breaker(trip_after: u8) -> Breaker {
        Arc::new(tokio::sync::Mutex::new(BlockingBreaker::new(trip_after)))
    }

    async fn decided<P: Authorizer + Send + Sync + 'static>(
        breaker: &Breaker,
        authorizer: P,
        generation_moves: bool,
    ) -> ControlOutcome {
        decided_within(
            breaker,
            authorizer,
            generation_moves,
            Duration::from_secs(5),
        )
        .await
    }

    async fn decided_within<P: Authorizer + Send + Sync + 'static>(
        breaker: &Breaker,
        authorizer: P,
        generation_moves: bool,
        timeout: Duration,
    ) -> ControlOutcome {
        let live = live();
        let admitted = live.generation() + u64::from(generation_moves);
        decide_control(
            breaker,
            &Arc::new(authorizer),
            &live,
            poll(),
            admitted,
            timeout,
        )
        .await
    }

    fn deny(reason: &str) -> Verdict {
        Verdict::Deny {
            reason: reason.into(),
        }
    }

    #[test]
    fn the_control_plane_reads_control_frames_only() {
        let caps = control_request_caps();
        assert_eq!(
            (caps.control, caps.attempt, caps.prompt),
            (CONTROL_REQUEST_MAX, 0, 0)
        );
    }

    #[tokio::test]
    async fn an_open_breaker_is_unavailable() {
        assert_eq!(
            decided(&breaker(0), Fixed(deny("r"), None), false).await,
            ControlOutcome::Unavailable {
                reason: "authorization decision circuit breaker open",
                role: None
            }
        );
    }

    #[tokio::test]
    async fn an_exhausted_worker_budget_is_unavailable() {
        let b = breaker(3);
        for _ in 0..crate::blocking_guard::BLOCKING_BREAKER_MAX_IN_FLIGHT {
            b.lock().await.begin_attempt_at(Instant::now());
        }
        assert_eq!(
            decided(&b, Fixed(deny("r"), None), false).await,
            ControlOutcome::Unavailable {
                reason: "authorization decision blocking worker budget exhausted",
                role: None
            }
        );
    }

    #[tokio::test]
    async fn a_decision_past_its_timeout_is_unavailable() {
        let (release, waiting) = std::sync::mpsc::channel();
        let got = decided_within(
            &breaker(3),
            Waits(std::sync::Mutex::new(waiting)),
            false,
            Duration::from_millis(50),
        )
        .await;
        let _ = release.send(());
        assert_eq!(
            got,
            ControlOutcome::Unavailable {
                reason: "authorization decision timed out",
                role: None
            }
        );
    }

    #[tokio::test]
    async fn a_baseline_change_during_the_decision_is_unavailable() {
        assert_eq!(
            decided(&breaker(3), Fixed(deny("r"), Some("user")), true).await,
            ControlOutcome::Unavailable {
                reason: "the live baseline changed between admission and decision",
                role: Some("user")
            }
        );
    }

    #[tokio::test]
    async fn a_decided_deny_is_decided() {
        assert_eq!(
            decided(
                &breaker(3),
                Fixed(deny("sentinel-746"), Some("adversary")),
                false
            )
            .await,
            ControlOutcome::Decided {
                verdict: deny("sentinel-746"),
                role: Some("adversary"),
            }
        );
        let permit = Verdict::Permit {
            obligations: Vec::new(),
        };
        assert_eq!(
            decided(&breaker(3), Fixed(permit.clone(), Some("user")), false).await,
            ControlOutcome::Decided {
                verdict: permit,
                role: Some("user"),
            }
        );
    }

    #[tokio::test]
    async fn a_panicking_operand_is_decided_not_unavailable() {
        assert_eq!(
            decided(&breaker(3), Panics, false).await,
            ControlOutcome::Decided {
                verdict: deny("indeterminate operand blocks (fail-closed)"),
                role: None,
            }
        );
    }

    #[test]
    fn each_outcome_names_the_role_it_was_decided_on() {
        for role in [None, Some("user"), Some("adversary")] {
            assert_eq!(
                outcome_role(&ControlOutcome::Unavailable { reason: "r", role }),
                role
            );
            assert_eq!(
                outcome_role(&ControlOutcome::Decided {
                    verdict: deny("r"),
                    role
                }),
                role
            );
        }
    }

    #[test]
    fn an_undecided_poll_is_unavailable_and_a_decided_refusal_unauthorized() {
        assert_eq!(
            refusal_posture(&ControlOutcome::Unavailable {
                reason: "r",
                role: None
            }),
            "unavailable"
        );
        assert_eq!(
            refusal_posture(&ControlOutcome::Decided {
                verdict: deny("r"),
                role: Some("user")
            }),
            "unauthorized"
        );
    }

    #[test]
    fn each_outcome_names_its_reason() {
        let ob = |id: &str| maknae_security::Obligation {
            id: id.into(),
            params: Default::default(),
        };
        let of = |verdict| {
            outcome_reason(&ControlOutcome::Decided {
                verdict,
                role: None,
            })
        };
        assert_eq!(
            outcome_reason(&ControlOutcome::Unavailable {
                reason: "sentinel-746",
                role: None
            }),
            "sentinel-746"
        );
        assert_eq!(of(deny("sentinel-746-deny")), "sentinel-746-deny");
        assert_eq!(of(Verdict::Indeterminate), "indeterminate (fail-closed)");
        assert_eq!(
            of(Verdict::Permit {
                obligations: vec![ob("audit")]
            }),
            "authorized"
        );
        assert_eq!(
            of(Verdict::Permit {
                obligations: vec![ob("audit"), ob("notify")]
            }),
            "unhonorable obligation: notify"
        );
    }
}
