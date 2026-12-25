//! The component socket (#772): a person's rootless launch helper reports why a launch it
//! accepted did not start. Each report is bound to a launch the kernel signed, decided as the
//! channel action `launch.report` on that launch's own subject, recorded, and acknowledged. A
//! report informs the audit and nothing acts on it. The connection stays open and is the
//! person's helper's standing session (#875): it is sent its stop state first, each change
//! after, and a beat each `CONTROL_POLL_EVERY`, and its acks come back beside the reports.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use maknae_audit_append::{AuditEmit, AuditError, LaunchReportAudit, SessionIds};
use maknae_launch_gate::throttle::{self, PerUid};
use maknae_proto::component::{
    ComponentEvent, ComponentReply, ComponentReport, ComponentUp, NotStartedCause, Resource,
};
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len};
use maknae_proto::InvocationId;
use maknae_security::{
    combine, finalize, Action, Attributes, Context, Decision, Request, RuleCitation,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::OwnedSemaphorePermit;

use crate::blocking_guard::{admit_blocking, BlockingBreaker};
use crate::desired::link::{Exchange, HelperSeat, Links};
use crate::desired::{Acked, Component};
use crate::handler::Stamp;
use crate::launch_ledger::{Entry, LaunchLedger};
use crate::proxy_identity::GrantStamp;
use crate::workspace::DecidesPinned;

pub(crate) const ACTION: &str = maknae_config::Action::LaunchReport.as_str();
pub(crate) const HELPER_DOMAIN: &str = "maknae_launch_user_t";
/// The (invocation, cause) pairs remembered for de-duplication.
pub(crate) const SEEN_MAX: usize = 16_384;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
/// How long a reporter's connection may sit with no report before it is closed.
pub(crate) const IDLE: Duration = Duration::from_secs(60);

/// The one kind of peer that reports: a person's rootless helper.
const PEER: &str = "helper";

/// `context` is the peer's SELinux context, `None` where SELinux is off. Only a non-root peer
/// reports, and with SELinux on only one in a person's helper domain. The peer is its uid.
pub(crate) fn admit(uid: u32, context: std::io::Result<Option<String>>) -> Result<u32, String> {
    let context = context.map_err(|e| format!("its SELinux context cannot be read: {e}"))?;
    let refused = || format!("uid {uid} in {context:?} is not a person's launch helper");
    if uid == 0 {
        return Err(refused());
    }
    match &context {
        None => Ok(uid),
        Some(c) if c.split(':').nth(2) == Some(HELPER_DOMAIN) => Ok(uid),
        Some(_) => Err(refused()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Binding {
    Bound(Entry),
    Unbound,
    Foreign(u32),
}

/// A helper may report only its own uid's launches.
pub(crate) fn bind(peer: u32, held: Option<Entry>) -> Binding {
    match held {
        None => Binding::Unbound,
        Some(entry) if entry.uid == peer => Binding::Bound(entry),
        Some(entry) => Binding::Foreign(entry.uid),
    }
}

/// The `launch.report` request: the subject, stamp and lane the launch was decided on, never
/// anything the reporting peer says of itself.
pub(crate) fn report_request(entry: &Entry) -> Request {
    let stamp = match &entry.stamp {
        GrantStamp::Client => Stamp::Client,
        GrantStamp::Agent { agent, task } => Stamp::Agent {
            agent,
            task: task.as_ref(),
        },
    };
    Request {
        subject: crate::handler::stamp_subject(entry.uid, None, &stamp),
        resource: maknae_security::Resource(Attributes::new()),
        action: Action(ACTION.into()),
        context: Context(crate::handler::lane_context(entry.lane)),
    }
}

/// One record of a report: its launch block and the outcome it is recorded with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub(crate) audit: LaunchReportAudit,
    pub(crate) result: &'static str,
    pub(crate) reason: String,
    pub(crate) posture: &'static str,
    pub(crate) role: Option<&'static str>,
    pub(crate) rule: Option<RuleCitation>,
    pub(crate) conversation: Option<String>,
    seen: Option<SeenKey>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Record(Box<Recorded>),
    Repeat,
}

pub(crate) const ANOTHER_UIDS: &str = "launch.report: the launch is another uid's";
pub(crate) const UNBOUND: &str = "launch.report: the launch is not held; recorded unbound";
const UNDECIDABLE: &str = "launch.report: the decision could not be made";

/// A permit holds only when every obligation it carries is discharged, as for `net.connect`.
fn outcome_of(decision: Decision) -> (&'static str, String, &'static str) {
    match decision {
        Decision::Deny { reason } => ("deny", reason, "unauthorized"),
        Decision::Permit { obligations } => match crate::handler::discharge_plan(&obligations) {
            Ok(()) => ("permit", "authorized".to_owned(), "authorized"),
            Err(u) => (
                "deny",
                format!("unhonorable obligation: {}", u.0),
                "unauthorized",
            ),
        },
    }
}

/// A report's dedup key: its invocation and cause kind.
type SeenKey = (InvocationId, &'static str);

fn audit_of(report: &ComponentReport) -> (SeenKey, LaunchReportAudit) {
    let Resource::Launch(invocation) = report.resource;
    let ComponentEvent::LaunchNotStarted { code, cause } = &report.body;
    let (step, text) = match cause {
        NotStartedCause::Confine { reason } => (None, reason.as_str()),
        NotStartedCause::Runtime { step, stderr } => {
            (Some(step.as_str().to_owned()), stderr.as_str())
        }
    };
    let audit = LaunchReportAudit {
        invocation: invocation.to_hex(),
        seq: report.seq,
        peer: PEER.into(),
        code: code.as_str().into(),
        cause: cause.kind().into(),
        step,
        text: text.into(),
        bound: false,
        decided: false,
        launch_uid: None,
        cut: false,
    };
    ((invocation, cause.kind()), audit)
}

#[derive(Default)]
struct Seen {
    keys: HashSet<SeenKey>,
    order: VecDeque<SeenKey>,
}

impl Seen {
    fn mark(&mut self, key: SeenKey) {
        if self.keys.insert(key) {
            self.order.push_back(key);
        }
        if self.order.len() > SEEN_MAX {
            if let Some(oldest) = self.order.pop_front() {
                self.keys.remove(&oldest);
            }
        }
    }
}

/// The seen pairs are added and removed whole under one lock hold, so a holder that panicked
/// leaves the set valid and the lock is recovered.
pub(crate) struct ComponentChannel<P> {
    authorizer: Arc<P>,
    ledger: Arc<LaunchLedger>,
    seen: Mutex<Seen>,
    repeats: AtomicU64,
    repeat_lines: PerUid,
    refused: PerUid,
    decide_timeout: Duration,
    deciding: Arc<tokio::sync::Mutex<BlockingBreaker>>,
}

impl<P: DecidesPinned + Send + Sync + 'static> ComponentChannel<P> {
    pub(crate) fn new(
        authorizer: Arc<P>,
        ledger: Arc<LaunchLedger>,
        decide_timeout: Duration,
    ) -> Self {
        Self {
            authorizer,
            ledger,
            seen: Mutex::default(),
            repeats: AtomicU64::new(0),
            repeat_lines: PerUid::default(),
            refused: PerUid::default(),
            decide_timeout,
            deciding: Arc::default(),
        }
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts `uid`'s repeat and returns its journal line at each power of `uid`'s count.
    fn count_repeat(&self, uid: u32) -> Option<String> {
        self.repeats.fetch_add(1, Ordering::Relaxed);
        let tally = self.repeat_lines.count(Some(uid))?;
        let line = throttle::line(tally, "repeated reports dropped", Some(uid));
        Some(format!("maknaed: component: {line}"))
    }

    /// Counts `uid`'s refusal and returns its journal line at each power of `uid`'s count.
    pub(crate) fn count_refused(&self, uid: u32, why: &str) -> Option<String> {
        let tally = self.refused.count(Some(uid))?;
        let line = throttle::line(tally, "peers refused", Some(uid));
        Some(format!("maknaed: component: {line}; the latest: {why}"))
    }

    #[cfg(test)]
    pub(crate) fn repeats(&self) -> u64 {
        self.repeats.load(Ordering::Relaxed)
    }

    pub(crate) async fn answer(
        &self,
        peer: u32,
        report: &ComponentReport,
        now: SystemTime,
    ) -> Answer {
        let (key, mut audit) = audit_of(report);
        let invocation = key.0;
        let entry = match bind(peer, self.ledger.lookup(&invocation, now)) {
            Binding::Foreign(owner) => {
                audit.launch_uid = Some(owner);
                return Answer::Record(Box::new(Recorded {
                    audit,
                    result: "deny",
                    reason: ANOTHER_UIDS.into(),
                    posture: "unauthorized",
                    role: None,
                    rule: None,
                    conversation: None,
                    seen: None,
                }));
            }
            _ if self.seen().keys.contains(&key) => return Answer::Repeat,
            Binding::Unbound => {
                return Answer::Record(Box::new(Recorded {
                    audit,
                    result: "recorded",
                    reason: UNBOUND.into(),
                    posture: "unbound",
                    role: None,
                    rule: None,
                    conversation: None,
                    seen: Some(key),
                }));
            }
            Binding::Bound(entry) => entry,
        };
        audit.bound = true;
        audit.launch_uid = Some(entry.uid);
        let conversation = entry.conversation.clone();
        let authorizer = Arc::clone(&self.authorizer);
        let req = report_request(&entry);
        let decided = admit_blocking(
            &self.deciding,
            self.decide_timeout,
            "component report decision",
            move || authorizer.with_pinned(|pinned| pinned.decide(&req)),
        )
        .await;
        let Ok(decided) = decided else {
            return Answer::Record(Box::new(Recorded {
                audit,
                result: "deny",
                reason: UNDECIDABLE.into(),
                posture: "unavailable",
                role: None,
                rule: None,
                conversation,
                seen: None,
            }));
        };
        audit.decided = true;
        let (result, reason, posture) = outcome_of(finalize(combine(vec![decided.verdict])));
        Answer::Record(Box::new(Recorded {
            audit,
            result,
            reason,
            posture,
            role: decided.role,
            rule: decided.rule,
            conversation,
            seen: Some(key),
        }))
    }

    /// Appends the record; only a durable one marks its pair seen. A repeat is counted.
    pub(crate) async fn settle<E: AuditEmit + Send + Sync>(
        &self,
        answer: Answer,
        trail: &ComponentTrail<E>,
        peer_uid: u32,
    ) -> Result<(), AuditError> {
        let recorded = match answer {
            Answer::Repeat => {
                if let Some(line) = self.count_repeat(peer_uid) {
                    eprintln!("{line}");
                }
                return Ok(());
            }
            Answer::Record(recorded) => recorded,
        };
        trail.record(&recorded, peer_uid).await?;
        if let Some(key) = recorded.seen {
            self.seen().mark(key);
        }
        Ok(())
    }
}

/// Where a component's records go, and what they say of the socket.
pub(crate) struct ComponentTrail<E> {
    pub(crate) emit: Arc<E>,
    pub(crate) host: String,
    pub(crate) socket: String,
    pub(crate) au3_1: serde_json::Value,
    pub(crate) session_ids: Arc<SessionIds>,
    pub(crate) append_bound: Duration,
}

impl<E: AuditEmit + Send + Sync> ComponentTrail<E> {
    async fn record(&self, recorded: &Recorded, peer_uid: u32) -> Result<(), AuditError> {
        let seq = maknae_audit_append::Seq::new();
        let mut rec = crate::run::request_outcome_record(
            &self.host,
            &self.socket,
            peer_uid,
            None,
            None,
            recorded.role,
            recorded.rule.as_ref(),
            self.session_ids.next_session(),
            seq.next(),
            (ACTION, Some(&recorded.audit.invocation), None),
            (recorded.result, &recorded.reason, recorded.posture),
            &self.au3_1,
        );
        rec.conversation = recorded.conversation.clone();
        rec.launch = Some(Box::new(recorded.audit.clone()));
        self.emit.emit_within(&rec, self.append_bound).await
    }
}

/// The connection's peer: its uid, and its SELinux context or `None` where SELinux is off.
pub(crate) type PeerOf = Arc<
    dyn Fn(&UnixStream) -> std::io::Result<(u32, std::io::Result<Option<String>>)> + Send + Sync,
>;

pub(crate) fn peer_of_socket() -> PeerOf {
    Arc::new(|stream| {
        let uid = maknae_io::peercred::capture(stream)?.uid;
        Ok((uid, maknae_io::peer_identity::peer_security_context(stream)))
    })
}

/// How long a connection may sit between reports, and how long one frame may take.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    pub(crate) idle: Duration,
    pub(crate) io: Duration,
}

async fn read_up<R: AsyncRead + Unpin>(stream: &mut R, bounds: Bounds) -> Option<ComponentUp> {
    let mut prefix = [0u8; 4];
    tokio::time::timeout(bounds.idle, stream.read_exact(&mut prefix))
        .await
        .ok()?
        .ok()?;
    let len = frame_len::<ComponentUp>(prefix).ok()?;
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&prefix);
    tokio::time::timeout(bounds.io, stream.read_exact(&mut frame[4..]))
        .await
        .ok()?
        .ok()?;
    decode_frame::<ComponentUp>(&frame).ok()
}

async fn read_one<R: AsyncRead + Unpin>(mut r: R, bounds: Bounds) -> (R, Option<ComponentUp>) {
    let up = read_up(&mut r, bounds).await;
    (r, up)
}

async fn write_reply<W: AsyncWrite + Unpin>(
    stream: &mut W,
    reply: &ComponentReply,
    bound: Duration,
) -> Option<()> {
    let frame = encode_frame(reply).ok()?;
    tokio::time::timeout(bound, stream.write_all(&frame))
        .await
        .ok()?
        .ok()
}

/// One connection: closed unread unless its peer is admitted, then seated as its uid's
/// standing session, which lets `permit` go, until it closes, is idle past `bounds.idle`,
/// sends a malformed frame, a record cannot be appended, or a newer connection of its uid
/// displaces it. Each recorded report is answered `Received` through the highest seq seen on
/// the connection; a pending state is written ahead of it.
pub(crate) async fn serve_connection<P, E>(
    stream: UnixStream,
    channel: &ComponentChannel<P>,
    trail: &ComponentTrail<E>,
    peer_of: &PeerOf,
    bounds: Bounds,
    links: &Links,
    permit: Option<OwnedSemaphorePermit>,
) where
    P: DecidesPinned + Send + Sync + 'static,
    E: AuditEmit + Send + Sync,
{
    let Ok((uid, context)) = peer_of(&stream) else {
        return;
    };
    let peer = match admit(uid, context) {
        Ok(peer) => peer,
        Err(why) => {
            if let Some(line) = channel.count_refused(uid, &why) {
                eprintln!("{line}");
            }
            return;
        }
    };
    let seat = links.seat(peer);
    drop(permit);
    serve_seated(stream, peer, channel, trail, bounds, links, &seat).await;
    links.unseat(peer, seat.id);
}

async fn serve_seated<P, E>(
    stream: UnixStream,
    peer: u32,
    channel: &ComponentChannel<P>,
    trail: &ComponentTrail<E>,
    bounds: Bounds,
    links: &Links,
    seat: &HelperSeat,
) where
    P: DecidesPinned + Send + Sync + 'static,
    E: AuditEmit + Send + Sync,
{
    let c = Component::PersonHelper(peer);
    let desired = links.desired();
    let mut exchange = Exchange::new(c.clone(), links.notes().clone());
    let Some(mut states) = desired.member(&c) else {
        return;
    };
    let mut state = Arc::clone(&states.borrow_and_update());
    let (r, mut w) = stream.into_split();
    let mut reading = Some(Box::pin(read_one(r, bounds)));
    type Settled = (tokio::net::unix::OwnedReadHalf, Result<u64, AuditError>);
    let mut settling: Option<
        std::pin::Pin<Box<dyn std::future::Future<Output = Settled> + Send + '_>>,
    > = None;
    let mut pending = Some(Arc::clone(&state));
    let mut received = None;
    let mut through = 0;
    let mut resend = false;
    let every = maknae_proto::CONTROL_POLL_EVERY;
    let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if states.has_changed().unwrap_or(false) {
            state = Arc::clone(&states.borrow_and_update());
            pending = Some(Arc::clone(&state));
            resend = false;
        }
        if let Some(s) = pending.take() {
            let reply = ComponentReply::State((*s).clone());
            if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                break;
            }
        }
        if let Some(through) = received.take() {
            let reply = ComponentReply::Received { through };
            if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                break;
            }
        }
        tokio::select! {
            biased;
            () = seat.displaced.notified() => break,
            (r, up) = async { reading.as_mut().expect("guarded").await }, if reading.is_some() => {
                reading = None;
                match up {
                    None => break,
                    Some(ComponentUp::Report(report)) => {
                        settling = Some(Box::pin(async move {
                            let answer = channel.answer(peer, &report, SystemTime::now()).await;
                            (r, channel.settle(answer, trail, peer).await.map(|()| report.seq))
                        }));
                    }
                    Some(ComponentUp::Ack(ack)) => {
                        match exchange.ack(desired, &ack) {
                            Acked::Resend => resend = true,
                            Acked::Refused => break,
                            Acked::Retired(_) | Acked::Passed { .. } | Acked::Kept => {}
                        }
                        reading = Some(Box::pin(read_one(r, bounds)));
                    }
                }
            }
            (r, settled) = async { settling.as_mut().expect("guarded").await }, if settling.is_some() => {
                settling = None;
                match settled {
                    Ok(seq) => {
                        through = through.max(seq);
                        received = Some(through);
                    }
                    Err(e) => {
                        eprintln!("maknaed: AUDIT WRITE FAILED on a component report: {e}");
                        break;
                    }
                }
                reading = Some(Box::pin(read_one(r, bounds)));
            }
            changed = states.changed() => {
                if changed.is_err() {
                    break;
                }
                state = Arc::clone(&states.borrow_and_update());
                pending = Some(Arc::clone(&state));
                resend = false;
            }
            _ = beat.tick() => {
                if std::mem::take(&mut resend) {
                    pending = Some(Arc::clone(&state));
                } else {
                    let reply = ComponentReply::Beat { epoch: state.epoch, generation: state.generation };
                    if write_reply(&mut w, &reply, bounds.io).await.is_none() {
                        break;
                    }
                }
            }
        }
    }
    if let Some(settling) = settling {
        if let (_, Err(e)) = settling.await {
            eprintln!("maknaed: AUDIT WRITE FAILED on a component report: {e}");
        }
    }
}

/// Serves `listener` until the task is aborted, at most `capacity` connections at once before
/// they are seated.
pub(crate) async fn serve_component<P, E>(
    listener: tokio::net::UnixListener,
    channel: Arc<ComponentChannel<P>>,
    trail: Arc<ComponentTrail<E>>,
    peer_of: PeerOf,
    bounds: Bounds,
    capacity: usize,
    links: Arc<Links>,
) where
    P: DecidesPinned + Send + Sync + 'static,
    E: AuditEmit + Send + Sync + 'static,
{
    let permits = Arc::new(tokio::sync::Semaphore::new(capacity));
    loop {
        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_BACKOFF).await;
            continue;
        };
        let (channel, trail, peer_of, links) = (
            Arc::clone(&channel),
            Arc::clone(&trail),
            Arc::clone(&peer_of),
            Arc::clone(&links),
        );
        tokio::spawn(async move {
            serve_connection(
                stream,
                &channel,
                &trail,
                &peer_of,
                bounds,
                &links,
                Some(permit),
            )
            .await;
        });
    }
}

pub(crate) fn not_bound(path: &std::path::Path, why: &str) -> String {
    format!(
        "maknaed: the component socket {:?} is not bound: {why}; launch helpers' reports are not received",
        path
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{shipped_composition_with, DirGuard};
    use maknae_audit_append::AuditRecord;
    use maknae_authz_basic::HermeticAuthorizer;
    use maknae_proto::component::{ReportText, RuntimeStep};
    use maknae_proto::launch_wire::LaunchRefusalCode;
    use maknae_security::Lane;
    use std::time::UNIX_EPOCH;

    type Pdp = crate::composition::Composition<HermeticAuthorizer>;

    const USER_BINDINGS: &str = "schema_version: 1\nbindings:\n  user: [\"nobody\"]\n";
    const SENTINEL: &[u8] = b"sentinel-848-cause";
    const HOBI_UID: u32 = 2001;

    fn nobody() -> u32 {
        nix::unistd::User::from_name("nobody")
            .unwrap()
            .expect("the nobody account exists on every supported host")
            .uid
            .as_raw()
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn inv(n: u8) -> InvocationId {
        InvocationId([n; 16])
    }

    fn entry(uid: u32, stamp: GrantStamp) -> Entry {
        Entry {
            uid,
            conversation: Some("sentinel-848-conversation".into()),
            deadline: at(2_000),
            stamp,
            lane: Lane::Local,
            binding: None,
        }
    }

    fn confine(seq: u64, invocation: InvocationId) -> ComponentReport {
        ComponentReport {
            seq,
            resource: Resource::Launch(invocation),
            body: ComponentEvent::LaunchNotStarted {
                code: LaunchRefusalCode::Confine,
                cause: NotStartedCause::Confine {
                    reason: ReportText::scrub(SENTINEL),
                },
            },
        }
    }

    fn runtime(seq: u64, invocation: InvocationId) -> ComponentReport {
        ComponentReport {
            seq,
            resource: Resource::Launch(invocation),
            body: ComponentEvent::LaunchNotStarted {
                code: LaunchRefusalCode::Runtime,
                cause: NotStartedCause::Runtime {
                    step: RuntimeStep::Create,
                    stderr: ReportText::from_tail(SENTINEL),
                },
            },
        }
    }

    struct Fixture {
        _guard: DirGuard,
        ledger: Arc<LaunchLedger>,
        channel: ComponentChannel<Pdp>,
        links: Arc<Links>,
    }

    /// Links over no dials, with a fresh empty control store and a view enrolling no one.
    fn links() -> Arc<Links> {
        links_over(Arc::new(
            crate::desired::Desired::open(Box::new(crate::task_store::MemTaskBlobs::default()), 7)
                .unwrap(),
        ))
    }

    fn links_over(desired: Arc<crate::desired::Desired>) -> Arc<Links> {
        Arc::new(Links::new(
            desired,
            Arc::new(crate::task::TaskStore::new()),
            Arc::new(crate::enrollment::FixedEnrollment(Default::default())),
            Arc::new(crate::desired::link::Fixed(Default::default())),
            crate::desired::status::Notes::channel().0,
        ))
    }

    fn fixture() -> Fixture {
        let (guard, pdp) = shipped_composition_with("", Some(USER_BINDINGS));
        let ledger = Arc::new(LaunchLedger::default());
        let channel =
            ComponentChannel::new(Arc::new(pdp), Arc::clone(&ledger), Duration::from_secs(5));
        Fixture {
            _guard: guard,
            ledger,
            channel,
            links: links(),
        }
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<AuditRecord>>);

    impl AuditEmit for Recorder {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
            self.0.lock().unwrap().push(rec.clone());
            async { Ok(()) }
        }
    }

    struct Refuses;

    impl AuditEmit for Refuses {
        async fn emit(&self, _: &AuditRecord) -> Result<(), AuditError> {
            Err(AuditError::WritePrimary("full".into()))
        }
    }

    fn trail<E>(emit: E) -> ComponentTrail<E> {
        ComponentTrail {
            emit: Arc::new(emit),
            host: "host-848".into(),
            socket: "/run/maknae/component.sock".into(),
            au3_1: serde_json::json!({}),
            session_ids: Arc::new(SessionIds::new()),
            append_bound: Duration::from_secs(5),
        }
    }

    fn records(t: &ComponentTrail<Recorder>) -> Vec<AuditRecord> {
        t.emit.0.lock().unwrap().clone()
    }

    fn recorded(a: Answer) -> Recorded {
        match a {
            Answer::Record(r) => *r,
            Answer::Repeat => panic!("a repeat"),
        }
    }

    async fn answered(f: &Fixture, peer: u32, report: &ComponentReport) -> Recorded {
        recorded(f.channel.answer(peer, report, at(1_000)).await)
    }

    #[test]
    fn admission_takes_only_a_persons_helper_at_its_own_uid() {
        assert_eq!(admit(1001, Ok(None)), Ok(1001));
        let ctx = |t: &str| Ok(Some(format!("system_u:system_r:{t}:s0")));
        assert_eq!(admit(1001, ctx("maknae_launch_user_t")), Ok(1001));
        assert_eq!(HELPER_DOMAIN, "maknae_launch_user_t");
        let why = admit(0, Ok(None)).unwrap_err();
        assert!(why.contains("uid 0"), "{why}");
    }

    #[test]
    fn a_peer_in_the_wrong_selinux_domain_is_refused() {
        let ctx = |t: &str| Ok(Some(format!("system_u:system_r:{t}:s0")));
        for (uid, t) in [
            (0, "maknae_tool_run_people_t"),
            (0, "maknae_launch_user_t"),
            (0, "unconfined_t"),
            (1001, "maknae_launch_t"),
            (1001, "maknae_tool_run_agents_t"),
            (1001, "maknae_tool_t"),
            (1001, "unconfined_t"),
        ] {
            let why = admit(uid, ctx(t)).unwrap_err();
            assert!(why.contains(t), "{why}");
        }
        assert!(admit(1001, Ok(Some("maknae_launch_t".into()))).is_err());
        let why = admit(0, Err(std::io::Error::other("sentinel-848-peersec"))).unwrap_err();
        assert!(why.contains("sentinel-848-peersec"), "{why}");
    }

    #[tokio::test]
    async fn a_peer_refused_admission_is_answered_and_recorded_with_nothing() {
        let f = fixture();
        f.ledger
            .insert(inv(1), entry(nobody(), GrantStamp::Client), at(1_000));
        let t = trail(Recorder::default());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let peer_of: PeerOf =
            Arc::new(|_| Ok((0, Ok(Some("system_u:system_r:maknae_tool_t:s0".to_owned())))));
        ours.write_all(&encode_frame(&ComponentUp::Report(confine(1, inv(1)))).unwrap())
            .await
            .unwrap();
        serve_connection(theirs, &f.channel, &t, &peer_of, bounds(), &f.links, None).await;
        assert!(drained(&mut ours).await.is_empty());
        assert!(records(&t).is_empty());
    }

    #[test]
    fn binding_follows_the_ledger_and_the_peer() {
        let e = entry(1001, GrantStamp::Client);
        assert_eq!(bind(1001, None), Binding::Unbound);
        assert_eq!(bind(1001, Some(e.clone())), Binding::Bound(e.clone()));
        assert_eq!(bind(1002, Some(e)), Binding::Foreign(1001));
    }

    #[test]
    fn the_request_is_the_launchs_own_subject_and_lane() {
        let mut e = entry(4242, GrantStamp::Client);
        e.lane = Lane::Remote;
        let r = report_request(&e);
        assert_eq!(r.action.0, "launch.report");
        assert_eq!(ACTION, "launch.report");
        assert_eq!(
            r.subject.0.get("uid"),
            Some(&maknae_security::AttrValue::Int(4242))
        );
        assert_eq!(
            r.subject.0.str(maknae_security::SUBJECT_CHANNEL),
            Some(maknae_security::CHANNEL_CLIENT)
        );
        assert_eq!(r.subject.0.str(maknae_security::SUBJECT_PLANE), None);
        assert_eq!(
            r.context.0.str(maknae_security::CONTEXT_DAC_LANE),
            Some("remote")
        );
        let agent = maknae_config::AgentId::parse("hobi").unwrap();
        let r = report_request(&entry(HOBI_UID, GrantStamp::Agent { agent, task: None }));
        assert_eq!(
            r.subject.0.str(maknae_security::SUBJECT_CHANNEL),
            Some(maknae_security::CHANNEL_AGENT)
        );
        assert_eq!(
            r.subject.0.str(maknae_security::SUBJECT_AGENT),
            Some("hobi")
        );
    }

    #[tokio::test]
    async fn launch_report_is_decided_through_the_composition() {
        let f = fixture();
        f.ledger
            .insert(inv(1), entry(nobody(), GrantStamp::Client), at(1_000));
        f.ledger
            .insert(inv(2), entry(4242, GrantStamp::Client), at(1_000));
        let permitted = answered(&f, nobody(), &confine(1, inv(1))).await;
        assert_eq!(
            (permitted.result, permitted.posture),
            ("permit", "authorized")
        );
        assert_eq!(permitted.role, Some("user"));
        assert!(permitted.audit.bound && permitted.audit.decided);
        assert_eq!(permitted.audit.launch_uid, Some(nobody()));
        assert_eq!(
            permitted.conversation.as_deref(),
            Some("sentinel-848-conversation")
        );
        let denied = answered(&f, 4242, &confine(2, inv(2))).await;
        assert_eq!((denied.result, denied.posture), ("deny", "unauthorized"));
        assert!(denied.audit.bound && denied.audit.decided);
        assert_eq!(
            denied.audit.text, "sentinel-848-cause",
            "a Deny still records the cause"
        );
        assert_eq!(denied.role, None);
    }

    #[tokio::test]
    async fn a_report_that_cannot_be_decided_is_denied_unavailable_and_not_seen() {
        let f = fixture();
        f.ledger
            .insert(inv(5), entry(nobody(), GrantStamp::Client), at(1_000));
        for _ in 0..crate::blocking_guard::BLOCKING_BREAKER_MAX_IN_FLIGHT {
            f.channel
                .deciding
                .lock()
                .await
                .begin_attempt_at(std::time::Instant::now());
        }
        for seq in [1, 2] {
            let r = answered(&f, nobody(), &confine(seq, inv(5))).await;
            assert_eq!(
                (r.result, r.reason.as_str(), r.posture),
                ("deny", UNDECIDABLE, "unavailable"),
                "{r:?}"
            );
            assert!(r.audit.bound && !r.audit.decided);
            assert_eq!(r.audit.launch_uid, Some(nobody()));
            assert_eq!((r.role, r.rule), (None, None));
            assert_eq!(r.conversation.as_deref(), Some("sentinel-848-conversation"));
            assert_eq!(r.seen, None, "an undecided report is answered again");
        }
    }

    #[tokio::test]
    async fn the_socket_peer_is_this_process() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let (uid, context) = peer_of_socket()(&ours).unwrap();
        assert_eq!(uid, nix::unistd::geteuid().as_raw());
        assert_eq!(
            context.unwrap(),
            maknae_io::peer_identity::peer_security_context(&ours).unwrap()
        );
    }

    #[tokio::test]
    async fn a_report_from_an_agents_helper_is_decided_with_the_stored_stamp() {
        let f = fixture();
        let agent = maknae_config::AgentId::parse("hobi").unwrap();
        f.ledger.insert(
            inv(3),
            entry(HOBI_UID, GrantStamp::Agent { agent, task: None }),
            at(1_000),
        );
        let r = answered(&f, HOBI_UID, &runtime(1, inv(3))).await;
        assert_eq!((r.result, r.posture), ("permit", "authorized"), "{r:?}");
        assert_eq!(r.role, Some("user"));
        f.ledger
            .insert(inv(4), entry(HOBI_UID, GrantStamp::Client), at(1_000));
        let off = answered(&f, HOBI_UID, &runtime(1, inv(4))).await;
        assert_eq!(off.result, "deny", "{off:?}");
    }

    #[tokio::test]
    async fn a_report_about_another_uids_launch_is_refused_and_audited() {
        let f = fixture();
        f.ledger
            .insert(inv(1), entry(nobody(), GrantStamp::Client), at(1_000));
        let t = trail(Recorder::default());
        let forged = f.channel.answer(4242, &confine(1, inv(1)), at(1_000)).await;
        let r = match &forged {
            Answer::Record(r) => r.clone(),
            Answer::Repeat => panic!("a repeat"),
        };
        assert_eq!((r.result, r.reason.as_str()), ("deny", ANOTHER_UIDS));
        assert!(r.audit.bound.eq(&false) && !r.audit.decided);
        assert_eq!(r.audit.launch_uid, Some(nobody()));
        f.channel.settle(forged, &t, 4242).await.unwrap();
        let real = f
            .channel
            .answer(nobody(), &confine(2, inv(1)), at(1_000))
            .await;
        assert!(
            matches!(&real, Answer::Record(r) if r.result == "permit"),
            "a forged report never suppresses the real one: {real:?}"
        );
        let rec = &records(&t)[0];
        assert_eq!(rec.source.uid, 4242);
        assert_eq!(rec.action, "launch.report");
        assert_eq!(rec.outcome.result, "deny");
        assert_eq!(rec.launch.as_ref().unwrap().peer, "helper");
    }

    #[tokio::test]
    async fn a_report_for_an_unknown_invocation_is_recorded_unbound_and_undecided() {
        let f = fixture();
        let t = trail(Recorder::default());
        let a = f
            .channel
            .answer(nobody(), &runtime(9, inv(7)), at(1_000))
            .await;
        f.channel.settle(a, &t, nobody()).await.unwrap();
        let rec = &records(&t)[0];
        assert_eq!(rec.outcome.result, "recorded");
        assert_eq!(rec.outcome.reason, UNBOUND);
        assert_eq!(rec.outcome.posture, "unbound");
        assert_eq!(rec.conversation, None);
        let launch = rec.launch.as_ref().unwrap();
        assert!(!launch.bound && !launch.decided);
        assert_eq!(launch.launch_uid, None);
        assert_eq!(launch.invocation, inv(7).to_hex());
        assert_eq!(launch.seq, 9);
        assert_eq!(launch.code, "runtime");
        assert_eq!(launch.cause, "runtime");
        assert_eq!(launch.step.as_deref(), Some("create"));
        assert_eq!(launch.text, "sentinel-848-cause");
    }

    #[tokio::test]
    async fn a_report_after_a_restart_is_recorded_unbound() {
        let before = fixture();
        before
            .ledger
            .insert(inv(1), entry(nobody(), GrantStamp::Client), at(1_000));
        let r = answered(&before, nobody(), &confine(1, inv(1))).await;
        assert!(r.audit.bound);
        let after = fixture();
        let r = answered(&after, nobody(), &confine(1, inv(1))).await;
        assert_eq!((r.result, r.reason.as_str()), ("recorded", UNBOUND));
        assert!(!r.audit.bound && !r.audit.decided);
        let expired = fixture();
        expired
            .ledger
            .insert(inv(1), entry(nobody(), GrantStamp::Client), at(1_000));
        let r = recorded(
            expired
                .channel
                .answer(nobody(), &confine(1, inv(1)), at(2_600))
                .await,
        );
        assert!(!r.audit.bound);
    }

    #[tokio::test]
    async fn a_repeat_from_the_same_peer_is_dropped_and_counted() {
        let f = fixture();
        f.ledger
            .insert(inv(1), entry(nobody(), GrantStamp::Client), at(1_000));
        let t = trail(Recorder::default());
        for (peer, report) in [
            (nobody(), confine(1, inv(1))),
            (nobody(), confine(2, inv(1))),
            (nobody(), runtime(3, inv(1))),
            (nobody(), runtime(1, inv(2))),
            (nobody(), runtime(2, inv(2))),
        ] {
            let a = f.channel.answer(peer, &report, at(1_000)).await;
            f.channel.settle(a, &t, 0).await.unwrap();
        }
        assert_eq!(records(&t).len(), 3);
        assert_eq!(f.channel.repeats(), 2);
    }

    #[tokio::test]
    async fn a_refused_report_never_suppresses_the_owners() {
        let f = fixture();
        f.ledger
            .insert(inv(1), entry(nobody(), GrantStamp::Client), at(1_000));
        let t = trail(Recorder::default());
        for (peer, report) in [
            (HOBI_UID, runtime(1, inv(1))),
            (nobody(), runtime(1, inv(1))),
        ] {
            let a = f.channel.answer(peer, &report, at(1_000)).await;
            f.channel.settle(a, &t, 0).await.unwrap();
        }
        let results: Vec<String> = records(&t).into_iter().map(|r| r.outcome.result).collect();
        assert_eq!(results, ["deny", "permit"]);
        assert_eq!(f.channel.repeats(), 0);
    }

    #[test]
    fn a_permit_holds_only_when_its_obligations_are_discharged() {
        let ob = |id: &str| maknae_security::Obligation {
            id: id.into(),
            params: Attributes::new(),
        };
        assert_eq!(
            outcome_of(Decision::Permit {
                obligations: vec![ob("audit")]
            }),
            ("permit", "authorized".to_owned(), "authorized")
        );
        assert_eq!(
            outcome_of(Decision::Permit {
                obligations: vec![ob("audit"), ob("sentinel-848-obligation")]
            }),
            (
                "deny",
                "unhonorable obligation: sentinel-848-obligation".to_owned(),
                "unauthorized"
            )
        );
        assert_eq!(
            outcome_of(Decision::Deny {
                reason: "sentinel-848-deny".into()
            }),
            ("deny", "sentinel-848-deny".to_owned(), "unauthorized")
        );
    }

    #[tokio::test]
    async fn a_record_that_is_not_appended_is_not_seen() {
        let f = fixture();
        let a = f
            .channel
            .answer(nobody(), &confine(1, inv(1)), at(1_000))
            .await;
        assert!(f.channel.settle(a, &trail(Refuses), 0).await.is_err());
        let again = f
            .channel
            .answer(nobody(), &confine(1, inv(1)), at(1_000))
            .await;
        assert!(matches!(again, Answer::Record(_)));
    }

    #[test]
    fn the_seen_set_keeps_its_newest_pairs() {
        assert_eq!(SEEN_MAX, 16_384);
        let mut seen = Seen::default();
        let n = u32::try_from(SEEN_MAX).unwrap();
        for i in 0..=n {
            let mut raw = [0; 16];
            raw[..4].copy_from_slice(&i.to_be_bytes());
            seen.mark((InvocationId(raw), "confine"));
        }
        seen.mark((InvocationId([0xff; 16]), "confine"));
        seen.mark((InvocationId([0xff; 16]), "confine"));
        assert_eq!(seen.order.len(), SEEN_MAX);
        assert_eq!(seen.keys.len(), SEEN_MAX);
        assert!(!seen.keys.contains(&(InvocationId([0; 16]), "confine")));
        let mut one = [0; 16];
        one[..4].copy_from_slice(&1u32.to_be_bytes());
        assert!(!seen.keys.contains(&(InvocationId(one), "confine")));
        let mut two = [0; 16];
        two[..4].copy_from_slice(&2u32.to_be_bytes());
        assert!(seen.keys.contains(&(InvocationId(two), "confine")));
    }

    #[test]
    fn a_refused_peer_is_journalled_at_each_power_of_its_uids_count() {
        let f = fixture();
        let lines: Vec<Option<String>> =
            (0..4).map(|_| f.channel.count_refused(7, "why")).collect();
        let line = |n: u64| {
            Some(format!(
                "maknaed: component: {n} peers refused from uid 7; the latest: why"
            ))
        };
        assert_eq!(lines, [line(1), line(2), None, line(4)]);
        assert_eq!(
            f.channel.count_refused(8, "other").as_deref(),
            Some("maknaed: component: 1 peers refused from uid 8; the latest: other")
        );
        let repeats: Vec<Option<String>> = (0..3).map(|_| f.channel.count_repeat(7)).collect();
        assert_eq!(repeats[2], None);
        assert_eq!(
            f.channel.count_repeat(8).as_deref(),
            Some("maknaed: component: 1 repeated reports dropped from uid 8")
        );
    }

    fn bounds() -> Bounds {
        Bounds {
            idle: Duration::from_secs(5),
            io: Duration::from_secs(5),
        }
    }

    fn as_helper(uid: u32) -> PeerOf {
        Arc::new(move |_| Ok((uid, Ok(None))))
    }

    /// Every byte until the peer closed; a close with our bytes unread resets on Linux.
    async fn drained(ours: &mut UnixStream) -> Vec<u8> {
        let mut out = Vec::new();
        match ours.read_to_end(&mut out).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("{e}"),
        }
        out
    }

    /// The acknowledgements of reports; the standing session's state and beats are passed over.
    async fn replies(ours: &mut UnixStream) -> Vec<ComponentReply> {
        every_reply(ours)
            .await
            .into_iter()
            .filter(|r| matches!(r, ComponentReply::Received { .. }))
            .collect()
    }

    async fn every_reply(ours: &mut UnixStream) -> Vec<ComponentReply> {
        let out = drained(ours).await;
        let mut got = Vec::new();
        let mut at = 0;
        while at < out.len() {
            let len = frame_len::<ComponentReply>(out[at..at + 4].try_into().unwrap()).unwrap();
            got.push(decode_frame::<ComponentReply>(&out[at..at + 4 + len]).unwrap());
            at += 4 + len;
        }
        got
    }

    #[tokio::test]
    async fn a_confine_report_for_a_signed_invocation_is_audited() {
        let f = fixture();
        let mut live = entry(nobody(), GrantStamp::Client);
        live.deadline = SystemTime::now() + Duration::from_secs(3_600);
        f.ledger.insert(inv(1), live, SystemTime::now());
        let t = trail(Recorder::default());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(&encode_frame(&ComponentUp::Report(confine(1, inv(1)))).unwrap())
            .await
            .unwrap();
        ours.shutdown().await.unwrap();
        serve_connection(
            theirs,
            &f.channel,
            &t,
            &as_helper(nobody()),
            bounds(),
            &f.links,
            None,
        )
        .await;
        assert_eq!(
            replies(&mut ours).await,
            [ComponentReply::Received { through: 1 }]
        );
        let recs = records(&t);
        assert_eq!(recs.len(), 1);
        let rec = &recs[0];
        assert_eq!(rec.action, "launch.report");
        assert_eq!(rec.object.as_deref(), Some(inv(1).to_hex().as_str()));
        assert_eq!(rec.source.uid, nobody());
        assert_eq!(rec.subject.role.as_deref(), Some("user"));
        assert_eq!(rec.outcome.result, "permit");
        assert_eq!(
            rec.conversation.as_deref(),
            Some("sentinel-848-conversation")
        );
        assert_eq!(
            rec.launch,
            Some(Box::new(LaunchReportAudit {
                invocation: inv(1).to_hex(),
                seq: 1,
                peer: "helper".into(),
                code: "confine".into(),
                cause: "confine".into(),
                step: None,
                text: "sentinel-848-cause".into(),
                bound: true,
                decided: true,
                launch_uid: Some(nobody()),
                cut: false,
            }))
        );
    }

    #[tokio::test]
    async fn received_acknowledges_through_the_highest_seq() {
        let f = fixture();
        let t = trail(Recorder::default());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        for r in [
            confine(3, inv(1)),
            runtime(2, inv(1)),
            confine(3, inv(1)),
            runtime(7, inv(2)),
        ] {
            ours.write_all(&encode_frame(&ComponentUp::Report(r)).unwrap())
                .await
                .unwrap();
        }
        ours.shutdown().await.unwrap();
        serve_connection(
            theirs,
            &f.channel,
            &t,
            &as_helper(nobody()),
            bounds(),
            &f.links,
            None,
        )
        .await;
        assert_eq!(
            replies(&mut ours).await,
            [3, 3, 3, 7].map(|through| ComponentReply::Received { through })
        );
        assert_eq!(records(&t).len(), 3);
    }

    #[tokio::test]
    async fn the_listener_serves_each_connection_it_accepts() {
        let Fixture {
            _guard,
            channel,
            links,
            ..
        } = fixture();
        let t = Arc::new(trail(Recorder::default()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let served = tokio::spawn(serve_component(
            listener,
            Arc::new(channel),
            Arc::clone(&t),
            as_helper(nobody()),
            bounds(),
            1,
            links,
        ));
        for seq in [1, 2] {
            let mut ours = UnixStream::connect(&path).await.unwrap();
            ours.write_all(
                &encode_frame(&ComponentUp::Report(confine(seq, inv(seq as u8)))).unwrap(),
            )
            .await
            .unwrap();
            ours.shutdown().await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(10), replies(&mut ours))
                .await
                .expect("the listener answered the connection");
            assert_eq!(got, [ComponentReply::Received { through: seq }]);
        }
        served.abort();
        assert_eq!(records(&t).len(), 2);
    }

    #[tokio::test]
    async fn a_session_displaced_while_its_report_is_appended_finishes_the_append() {
        let f = fixture();
        let mut live = entry(nobody(), GrantStamp::Client);
        live.deadline = SystemTime::now() + Duration::from_secs(3_600);
        f.ledger.insert(inv(1), live, SystemTime::now());
        let (release, held) = tokio::sync::oneshot::channel();
        let t = trail(HeldAppend {
            records: Mutex::default(),
            held: Mutex::new(Some(held)),
            appended: AtomicU64::new(0),
        });
        let helper = as_helper(nobody());
        let (mut a, theirs_a) = UnixStream::pair().unwrap();
        let (mut b, theirs_b) = UnixStream::pair().unwrap();
        let first = serve_connection(theirs_a, &f.channel, &t, &helper, bounds(), &f.links, None);
        let rest = async {
            assert_eq!(state_of(&mut a).await.generation, 0);
            up(&mut a, &ComponentUp::Report(confine(1, inv(1)))).await;
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while t.emit.records.lock().unwrap().is_empty() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the report is never appended"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let serving =
                serve_connection(theirs_b, &f.channel, &t, &helper, bounds(), &f.links, None);
            let client = async {
                assert_eq!(state_of(&mut b).await.generation, 0);
                let _ = release.send(());
                b.shutdown().await.unwrap();
            };
            tokio::join!(serving, client);
        };
        tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(first, rest) })
            .await
            .expect("both sessions end");
        assert_eq!(
            t.emit.appended.load(Ordering::SeqCst),
            1,
            "the append finished"
        );
        assert!(f.channel.seen().keys.contains(&(inv(1), "confine")));
    }

    #[tokio::test]
    async fn a_report_whose_record_fails_ends_the_session_it_came_on() {
        let f = fixture();
        let t = trail(Refuses);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let helper = as_helper(nobody());
        let serving = serve_connection(theirs, &f.channel, &t, &helper, bounds(), &f.links, None);
        let client = async {
            up(&mut ours, &ComponentUp::Report(confine(1, inv(1)))).await;
            let rest = tokio::time::timeout(Duration::from_secs(2), every_reply(&mut ours))
                .await
                .expect("the session ends with the client still open");
            assert!(
                rest.iter()
                    .all(|r| !matches!(r, ComponentReply::Received { .. })),
                "{rest:?}"
            );
        };
        tokio::join!(serving, client);
    }

    #[tokio::test]
    async fn a_report_whose_record_fails_is_never_acknowledged() {
        let f = fixture();
        let t = trail(Refuses);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(&encode_frame(&ComponentUp::Report(confine(1, inv(1)))).unwrap())
            .await
            .unwrap();
        ours.write_all(&encode_frame(&ComponentUp::Report(confine(2, inv(2)))).unwrap())
            .await
            .unwrap();
        ours.shutdown().await.unwrap();
        serve_connection(
            theirs,
            &f.channel,
            &t,
            &as_helper(nobody()),
            bounds(),
            &f.links,
            None,
        )
        .await;
        assert!(replies(&mut ours).await.is_empty());
    }

    #[tokio::test]
    async fn a_malformed_or_idle_connection_is_closed() {
        let f = fixture();
        let t = trail(Recorder::default());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(&[0, 0, 0xff, 0xff]).await.unwrap();
        serve_connection(
            theirs,
            &f.channel,
            &t,
            &as_helper(nobody()),
            bounds(),
            &f.links,
            None,
        )
        .await;
        assert!(replies(&mut ours).await.is_empty());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let idle = Bounds {
            idle: Duration::from_millis(50),
            io: Duration::from_secs(5),
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            serve_connection(
                theirs,
                &f.channel,
                &t,
                &as_helper(nobody()),
                idle,
                &f.links,
                None,
            ),
        )
        .await
        .expect("an idle connection is closed at its bound");
        assert!(replies(&mut ours).await.is_empty());
        assert!(records(&t).is_empty());
    }

    /// Holds each append until the test releases it.
    #[derive(Default)]
    struct Gated {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl AuditEmit for Gated {
        async fn emit(&self, _: &AuditRecord) -> Result<(), AuditError> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    async fn reply(ours: &mut UnixStream) -> ComponentReply {
        let read = async {
            let mut prefix = [0u8; 4];
            ours.read_exact(&mut prefix).await.unwrap();
            let len = frame_len::<ComponentReply>(prefix).unwrap();
            let mut frame = vec![0u8; 4 + len];
            frame[..4].copy_from_slice(&prefix);
            ours.read_exact(&mut frame[4..]).await.unwrap();
            decode_frame::<ComponentReply>(&frame).unwrap()
        };
        tokio::time::timeout(Duration::from_secs(20), read)
            .await
            .expect("a reply in time")
    }

    async fn state_of(
        ours: &mut UnixStream,
    ) -> maknae_proto::desired::State<maknae_proto::desired::Resource> {
        match reply(ours).await {
            ComponentReply::State(s) => s,
            other => panic!("{other:?} where a state was due"),
        }
    }

    fn site(links: &Links) {
        links.desired().inject_site(true);
        links
            .desired()
            .publish(&crate::task::StopFacts::default(), Vec::new());
    }

    async fn up(ours: &mut UnixStream, up: &ComponentUp) {
        ours.write_all(&encode_frame(up).unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn a_state_frame_passes_a_queued_reply() {
        let f = fixture();
        let t = trail(Gated::default());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = async {
            serve_connection(
                theirs,
                &f.channel,
                &t,
                &as_helper(nobody()),
                bounds(),
                &f.links,
                None,
            )
            .await;
        };
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            up(&mut ours, &ComponentUp::Report(confine(1, inv(1)))).await;
            t.emit.entered.notified().await;
            site(&f.links);
            t.emit.release.notify_one();
            let s = state_of(&mut ours).await;
            assert_eq!(s.stopped, [maknae_proto::desired::Resource::Site]);
            assert_eq!(
                reply(&mut ours).await,
                ComponentReply::Received { through: 1 }
            );
            ours.shutdown().await.unwrap();
        };
        tokio::join!(serving, client);
    }

    /// Keeps each record, the first append held until `release` is sent, and counts the
    /// appends that finished.
    struct HeldAppend {
        records: Mutex<Vec<AuditRecord>>,
        held: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        appended: AtomicU64,
    }

    impl AuditEmit for HeldAppend {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
            self.records.lock().unwrap().push(rec.clone());
            let held = self.held.lock().unwrap().take();
            async move {
                if let Some(held) = held {
                    let _ = held.await;
                }
                self.appended.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn a_helper_is_sent_its_stop_while_its_report_is_appended() {
        let f = fixture();
        let mut live = entry(nobody(), GrantStamp::Client);
        live.deadline = SystemTime::now() + Duration::from_secs(3_600);
        f.ledger.insert(inv(1), live, SystemTime::now());
        let (release, held) = tokio::sync::oneshot::channel();
        let t = trail(HeldAppend {
            records: Mutex::default(),
            held: Mutex::new(Some(held)),
            appended: AtomicU64::new(0),
        });
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let helper = as_helper(nobody());
        let serving = serve_connection(theirs, &f.channel, &t, &helper, bounds(), &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            up(&mut ours, &ComponentUp::Report(confine(1, inv(1)))).await;
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while t.emit.records.lock().unwrap().is_empty() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the report is never appended"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            f.links.desired().refresh(
                &crate::task::TaskStore::new(),
                &crate::enrollment::Containing(
                    crate::enrollment::FixedEnrollment(Default::default()),
                    [nobody()].into(),
                ),
            );
            let told = tokio::time::timeout(Duration::from_secs(2), state_of(&mut ours))
                .await
                .expect("the stop is sent while the append is held");
            assert!(
                told.stopped
                    .contains(&maknae_proto::desired::Resource::User(nobody())),
                "{told:?}"
            );
            release.send(()).unwrap();
            loop {
                match reply(&mut ours).await {
                    ComponentReply::Received { through } => break assert_eq!(through, 1),
                    ComponentReply::State(_) | ComponentReply::Beat { .. } => {}
                }
            }
            ours.shutdown().await.unwrap();
        };
        tokio::join!(serving, client);
    }

    #[tokio::test]
    async fn a_held_helper_connection_releases_its_capacity_permit() {
        let Fixture {
            _guard,
            channel,
            links,
            ..
        } = fixture();
        let t = Arc::new(trail(Recorder::default()));
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("c.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let uids = Arc::new(std::sync::atomic::AtomicU32::new(5_000));
        let peer_of: PeerOf = Arc::new(move |_| {
            Ok((
                uids.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                Ok(None),
            ))
        });
        let served = tokio::spawn(serve_component(
            listener,
            Arc::new(channel),
            t,
            peer_of,
            bounds(),
            1,
            Arc::clone(&links),
        ));
        let mut first = UnixStream::connect(&path).await.unwrap();
        assert_eq!(state_of(&mut first).await.generation, 0);
        let mut second = UnixStream::connect(&path).await.unwrap();
        assert_eq!(state_of(&mut second).await.generation, 0);
        assert!(links.desired().held().is_superset(
            &[
                Component::PersonHelper(5_000),
                Component::PersonHelper(5_001)
            ]
            .into()
        ));
        served.abort();
    }

    #[tokio::test]
    async fn a_second_connection_from_the_same_uid_displaces_the_first() {
        let f = fixture();
        let t = trail(Recorder::default());
        let helper = as_helper(nobody());
        let (mut a, theirs_a) = UnixStream::pair().unwrap();
        let (mut b, theirs_b) = UnixStream::pair().unwrap();
        let first = serve_connection(theirs_a, &f.channel, &t, &helper, bounds(), &f.links, None);
        let second = async {
            assert_eq!(state_of(&mut a).await.generation, 0);
            let serving =
                serve_connection(theirs_b, &f.channel, &t, &helper, bounds(), &f.links, None);
            let client = async {
                assert_eq!(state_of(&mut b).await.generation, 0);
                assert!(drained(&mut a).await.is_empty(), "the first is closed");
                site(&f.links);
                assert_eq!(state_of(&mut b).await.generation, 1);
                assert!(f
                    .links
                    .desired()
                    .held()
                    .contains(&Component::PersonHelper(nobody())));
                b.shutdown().await.unwrap();
            };
            tokio::join!(serving, client);
        };
        tokio::join!(first, second);
        assert!(!f
            .links
            .desired()
            .held()
            .contains(&Component::PersonHelper(nobody())));
    }

    #[tokio::test]
    async fn a_persons_helper_that_exits_is_not_reported_lost() {
        let f = fixture();
        let t = trail(Recorder::default());
        let helper = as_helper(nobody());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &t, &helper, bounds(), &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            let ack = maknae_proto::desired::Ack {
                epoch: f.links.desired().epoch(),
                received: 0,
                applied: maknae_proto::desired::Applied::Through(0),
            };
            up(&mut ours, &ComponentUp::Ack(ack)).await;
            assert!(f
                .links
                .desired()
                .held()
                .contains(&Component::PersonHelper(nobody())));
            let status = f.links.desired().status();
            for _ in 0..=maknae_proto::desired::CONTROL_MISSED_MAX {
                assert!(status.tick().is_empty(), "a silent helper is never lost");
            }
            assert_eq!(status.view()[0], "members=0");
            drop(ours);
        };
        tokio::join!(serving, client);
        let helper = Component::PersonHelper(nobody());
        assert!(!f.links.desired().held().contains(&helper));
        for _ in 0..=maknae_proto::desired::CONTROL_MISSED_MAX * 2 {
            assert!(f.links.desired().status().tick().is_empty());
        }
        assert_eq!(
            f.links.desired().status().view(),
            ["members=0", "lost=0", "kernel_channel=ok"]
        );
    }

    #[tokio::test]
    async fn a_lost_state_reply_on_the_component_socket_is_resent() {
        let f = fixture();
        let t = trail(Recorder::default());
        let helper = as_helper(nobody());
        let standing = Bounds {
            idle: IDLE,
            io: Duration::from_secs(5),
        };
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let serving = serve_connection(theirs, &f.channel, &t, &helper, standing, &f.links, None);
        let client = async {
            assert_eq!(state_of(&mut ours).await.generation, 0);
            site(&f.links);
            let lost = state_of(&mut ours).await;
            assert_eq!(lost.generation, 1);
            let ack = maknae_proto::desired::Ack {
                epoch: lost.epoch,
                received: 0,
                applied: maknae_proto::desired::Applied::Through(0),
            };
            up(&mut ours, &ComponentUp::Ack(ack)).await;
            assert_eq!(state_of(&mut ours).await, lost, "resent with the next beat");
            let ack = maknae_proto::desired::Ack {
                epoch: lost.epoch,
                received: 1,
                applied: maknae_proto::desired::Applied::Through(1),
            };
            up(&mut ours, &ComponentUp::Ack(ack)).await;
            assert_eq!(
                reply(&mut ours).await,
                ComponentReply::Beat {
                    epoch: lost.epoch,
                    generation: 1
                }
            );
            ours.shutdown().await.unwrap();
        };
        tokio::join!(serving, client);
    }

    #[test]
    fn an_unbound_socket_is_journalled_by_path() {
        assert_eq!(
            not_bound(std::path::Path::new("/run/x.sock"), "why"),
            "maknaed: the component socket \"/run/x.sock\" is not bound: why; launch helpers' reports are not received"
        );
    }
}
