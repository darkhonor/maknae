//! The engine's audit seam: an admitted ticket's one outcome goes to `maknaed` as a `Closed`
//! frame; a refusal before admission, which `maknaed` never saw, goes to the journal.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use maknae_proto::{ProxyFrame, ProxyReply};
use microkosmos_proxy_engine::{Audit, CloseReason, Direction, Event, EventKind, Stage};
use tokio::runtime::Handle;
use tokio::sync::Notify;

use crate::kernel::Kernel;
use crate::tickets::Tickets;

pub type Journal = Arc<dyn Fn(String) + Send + Sync>;

/// The reason a ticket the engine never reported is closed with.
pub(crate) const UNREPORTED: &str = "abandoned";
/// The reason a tunnel closed by its identity's expiry is reported with.
pub(crate) const EXPIRED: &str = "expired";
/// The reason a ticket `maknaed` admitted and the stop state refused is reported with.
pub(crate) const STOPPED: &str = "refused: stopped";
const NO_SUCH_TICKET: &str = "no such ticket";
/// How many abandoned tickets are remembered, so an outcome the engine reports late is journalled.
const ABANDONED_KEPT: usize = 1024;
const REPORT_ATTEMPTS: u32 = 3;
const REPORT_BACKOFF: Duration = Duration::from_millis(100);

/// Reports still being sent, so a shutdown can wait for them.
#[derive(Default)]
pub(crate) struct InFlight {
    count: AtomicUsize,
    idle: Notify,
}

struct Flight(Arc<InFlight>);

impl Drop for Flight {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl InFlight {
    fn start(self: &Arc<Self>) -> Flight {
        self.count.fetch_add(1, Ordering::SeqCst);
        Flight(Arc::clone(self))
    }

    /// True once no report is in flight; false if `bound` passed first.
    pub(crate) async fn settled(&self, bound: Duration) -> bool {
        tokio::time::timeout(bound, async {
            loop {
                let idle = self.idle.notified();
                tokio::pin!(idle);
                idle.as_mut().enable();
                if self.count.load(Ordering::SeqCst) == 0 {
                    return;
                }
                idle.await;
            }
        })
        .await
        .is_ok()
    }
}

pub(crate) struct Reporter {
    pub(crate) kernel: Arc<Kernel>,
    pub(crate) tickets: Arc<Tickets>,
    pub(crate) journal: Journal,
    pub(crate) runtime: Handle,
    pub(crate) in_flight: Arc<InFlight>,
    pub(crate) report_bound: Duration,
    pub(crate) abandoned: Mutex<VecDeque<String>>,
}

pub(crate) struct Outcome {
    pub(crate) reason: String,
    pub(crate) bytes_up: u64,
    pub(crate) bytes_down: u64,
    pub(crate) duration: Duration,
}

impl Reporter {
    /// Forgets a held ticket and reports its outcome; the outcome of one reported abandoned is
    /// journalled.
    pub(crate) fn closed(&self, ticket: &str, outcome: Outcome) {
        let released = {
            let mut kept = self.kept();
            match self.tickets.release(ticket) {
                Some(released) => Some(released),
                None if forget(&mut kept, ticket) => None,
                None => return,
            }
        };
        let Some(released) = released else {
            (self.journal)(format!(
                "maknae-proxy: ticket {ticket} ended after its outcome was reported: reason {}, {} bytes up, {} bytes down, {} ms",
                outcome.reason,
                outcome.bytes_up,
                outcome.bytes_down,
                duration_ms(outcome.duration)
            ));
            return;
        };
        let revoked = close_reason(CloseReason::Revoked);
        let reason = match outcome.reason.strip_prefix(revoked.as_str()) {
            Some(rest) if released.expired => format!("{EXPIRED}{rest}"),
            Some(_) | None => outcome.reason,
        };
        self.report(ticket, Outcome { reason, ..outcome });
    }

    /// Forgets a held ticket the engine never reported, and reports it abandoned.
    pub(crate) fn abandoned(&self, ticket: &str) {
        {
            let mut kept = self.kept();
            if self.tickets.release(ticket).is_none() {
                return;
            }
            remember(&mut kept, ticket);
        }
        self.report(
            ticket,
            Outcome {
                reason: UNREPORTED.into(),
                bytes_up: 0,
                bytes_down: 0,
                duration: Duration::ZERO,
            },
        );
    }

    // Held across `Tickets::release`, so a ticket is held or remembered, never neither. Entries
    // are pushed and removed whole, so a holder that panicked leaves the list valid.
    fn kept(&self) -> std::sync::MutexGuard<'_, VecDeque<String>> {
        self.abandoned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reports `ticket`'s outcome, held or not.
    pub(crate) fn report(&self, ticket: &str, outcome: Outcome) {
        let frame = ProxyFrame::Closed {
            ticket: ticket.to_owned(),
            reason: outcome.reason,
            bytes_up: outcome.bytes_up,
            bytes_down: outcome.bytes_down,
            duration_ms: duration_ms(outcome.duration),
        };
        let kernel = Arc::clone(&self.kernel);
        let journal = Arc::clone(&self.journal);
        let flight = self.in_flight.start();
        let bound = self.report_bound;
        self.runtime.spawn(async move {
            let _flight = flight;
            let why = match tokio::time::timeout(bound, deliver(&kernel, &frame)).await {
                Ok(Ok(Delivered::Recorded)) => return,
                Ok(Ok(Delivered::Taken)) => None,
                Ok(Err(why)) => Some(why),
                Err(_) => Some(format!("not answered within {}ms", bound.as_millis())),
            };
            if let ProxyFrame::Closed {
                ticket,
                reason,
                bytes_up,
                bytes_down,
                duration_ms,
            } = frame
            {
                journal(match why {
                    Some(why) => format!(
                        "maknae-proxy: the outcome of ticket {ticket} was not recorded: {why}"
                    ),
                    None => format!(
                        "maknae-proxy: the outcome of ticket {ticket} may not be recorded: a resend was answered {NO_SUCH_TICKET}; reason {reason}, {bytes_up} bytes up, {bytes_down} bytes down, {duration_ms} ms"
                    ),
                });
            }
        });
    }
}

fn remember(kept: &mut VecDeque<String>, ticket: &str) {
    if kept.len() == ABANDONED_KEPT {
        kept.pop_front();
    }
    kept.push_back(ticket.to_owned());
}

/// Whether `ticket` was remembered; it is forgotten.
fn forget(kept: &mut VecDeque<String>, ticket: &str) -> bool {
    match kept.iter().position(|t| t == ticket) {
        Some(at) => {
            kept.remove(at);
            true
        }
        None => false,
    }
}

enum Delivered {
    Recorded,
    /// A resend was refused `no such ticket`: an earlier send, a sweep or a stop took the
    /// ticket, so this outcome may not be the one recorded.
    Taken,
}

/// Sends `frame` until `maknaed` records it, sending again after a failure that may have left
/// it unrecorded.
async fn deliver(kernel: &Kernel, frame: &ProxyFrame) -> Result<Delivered, String> {
    let mut attempt = 1;
    loop {
        let why = match kernel.exchange(frame).await {
            Ok(ProxyReply::Recorded) => return Ok(Delivered::Recorded),
            Ok(ProxyReply::Refuse { reason, .. }) if attempt > 1 && reason == NO_SUCH_TICKET => {
                return Ok(Delivered::Taken)
            }
            Ok(ProxyReply::Refuse {
                status: 503,
                reason,
            }) => format!("refused 503: {reason}"),
            Ok(ProxyReply::Refuse { status, reason }) => {
                return Err(format!("refused {status}: {reason}"))
            }
            Ok(_) => return Err("answered out of turn".to_owned()),
            Err(e) => e,
        };
        if attempt == REPORT_ATTEMPTS {
            return Err(why);
        }
        attempt += 1;
        tokio::time::sleep(REPORT_BACKOFF).await;
    }
}

pub(crate) fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::PeerCapacity => "peer-capacity",
        Stage::Head => "head",
        Stage::Method => "method",
        Stage::Policy => "policy",
        Stage::Capacity => "capacity",
        Stage::Screen => "screen",
        Stage::Connect => "connect",
        Stage::Chain => "chain",
        _ => "unknown",
    }
}

/// The outcome of an admission the engine refused after `maknaed` admitted it. A revoked one
/// names its stage; at `chain` its CONNECT head may already have gone to the upstream proxy.
fn refused_after_admit(stage: Stage, reason: &str) -> String {
    let revoked = close_reason(CloseReason::Revoked);
    match (reason == revoked, stage) {
        (true, Stage::Chain) => format!("{revoked} at chain; the CONNECT head may have been sent"),
        (true, stage) => format!("{revoked} at {}", stage_name(stage)),
        (false, stage) => format!("refused: {}", stage_name(stage)),
    }
}

pub(crate) fn close_reason(reason: CloseReason) -> String {
    match reason {
        CloseReason::Done => "done".into(),
        CloseReason::PeerClosed => "peer-closed".into(),
        CloseReason::UpstreamClosed => "upstream-closed".into(),
        CloseReason::Idle => "idle".into(),
        CloseReason::Stall(Direction::Up) => "stall-up".into(),
        CloseReason::Stall(Direction::Down) => "stall-down".into(),
        CloseReason::Lifetime => "lifetime".into(),
        CloseReason::Revoked => "revoked".into(),
        CloseReason::Reclaimed => "reclaimed".into(),
        CloseReason::Shutdown => "shutdown".into(),
        CloseReason::Panicked => "panicked".into(),
        CloseReason::Io(kind) => format!("io: {kind}"),
        _ => "unknown".into(),
    }
}

pub(crate) fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) struct ProxyAudit {
    pub(crate) reporter: Arc<Reporter>,
}

impl Audit for ProxyAudit {
    fn record(&self, event: Event) {
        let r = &self.reporter;
        match (event.kind, event.ticket) {
            (
                EventKind::Closed {
                    bytes_up,
                    bytes_down,
                    duration,
                    reason,
                },
                Some(ticket),
            ) => r.closed(
                ticket.as_str(),
                Outcome {
                    reason: close_reason(reason),
                    bytes_up,
                    bytes_down,
                    duration,
                },
            ),
            (EventKind::Refused { stage, reason, .. }, Some(ticket)) => r.closed(
                ticket.as_str(),
                Outcome {
                    reason: refused_after_admit(stage, &reason),
                    bytes_up: 0,
                    bytes_down: 0,
                    duration: Duration::ZERO,
                },
            ),
            (
                EventKind::Refused {
                    stage,
                    status,
                    reason,
                },
                None,
            ) => {
                let target = event
                    .target
                    .map_or_else(|| "-".to_owned(), |(h, p)| format!("{h}:{p}"));
                let status = status.map_or_else(|| "-".to_owned(), |s| s.as_u16().to_string());
                (r.journal)(format!(
                    "maknae-proxy: refused {target} at {}: {status} {reason}",
                    stage_name(stage)
                ));
            }
            (EventKind::AcceptFailed { kind }, _) => {
                (r.journal)(format!("maknae-proxy: accept failed: {kind}"));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::SystemTime;

    use maknae_proto::ScreenRule;
    use microkosmos_proxy_engine::{Peer, PeerAddr, RequestKind, RouteKind, Ticket};

    use super::*;
    use crate::test_fakes::{journal as capture_journal, me, start, FakeKernel};

    struct Rig {
        fake: FakeKernel,
        tickets: Arc<Tickets>,
        lines: Arc<Mutex<Vec<String>>>,
        audit: ProxyAudit,
    }

    fn rig(reply: ProxyReply) -> Rig {
        let reply = Arc::new(Mutex::new(Some(reply)));
        let fake = start(
            Duration::ZERO,
            Arc::new(move |_| reply.lock().unwrap().take()),
        );
        rig_on(fake, fake_path_kernel)
    }

    fn fake_path_kernel(path: PathBuf) -> Kernel {
        Kernel {
            path,
            expected_uid: me(),
            bound: Duration::from_secs(5),
        }
    }

    fn rig_on(fake: FakeKernel, kernel: fn(PathBuf) -> Kernel) -> Rig {
        let tickets = Arc::new(Tickets::new(Duration::from_secs(60)));
        let (journal, lines) = capture_journal();
        let reporter = Arc::new(Reporter {
            kernel: Arc::new(kernel(fake.path())),
            tickets: Arc::clone(&tickets),
            journal,
            runtime: Handle::current(),
            in_flight: Arc::default(),
            report_bound: Duration::from_secs(5),
            abandoned: Default::default(),
        });
        Rig {
            fake,
            tickets,
            lines,
            audit: ProxyAudit { reporter },
        }
    }

    fn event(ticket: Option<&str>, kind: EventKind) -> Event {
        Event::new(
            SystemTime::now(),
            ticket.map(Ticket::new),
            Some(Peer::new(PeerAddr::Tcp {
                local: "127.0.0.1:3128".parse().unwrap(),
                remote: "127.0.0.1:50000".parse().unwrap(),
            })),
            Some(("example.com".into(), 443)),
            kind,
        )
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    fn hold(r: &Rig, ticket: &str) {
        let d = 7;
        let _ = r
            .tickets
            .admit(
                ticket.into(),
                ScreenRule::Named,
                d,
                Duration::from_secs(60),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn a_closed_relay_sends_one_closed_frame_and_forgets_the_ticket() {
        let r = rig(ProxyReply::Recorded);
        hold(&r, "t1");
        let closed = EventKind::Closed {
            bytes_up: 11,
            bytes_down: 22,
            duration: Duration::from_millis(1234),
            reason: CloseReason::UpstreamClosed,
        };
        r.audit.record(event(Some("t1"), closed.clone()));
        r.audit.record(event(Some("t1"), closed));
        settle().await;
        assert_eq!(
            r.fake.taken(),
            vec![ProxyFrame::Closed {
                ticket: "t1".into(),
                reason: "upstream-closed".into(),
                bytes_up: 11,
                bytes_down: 22,
                duration_ms: 1234,
            }]
        );
        assert_eq!(r.tickets.held(), 0);
        assert!(r.lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refusal_after_admit_sends_one_closed_frame_naming_its_stage() {
        let r = rig(ProxyReply::Recorded);
        hold(&r, "t2");
        let refused = EventKind::Refused {
            stage: Stage::Screen,
            status: Some(http::StatusCode::FORBIDDEN),
            reason: "address is loopback".into(),
        };
        r.audit.record(event(Some("t2"), refused));
        settle().await;
        assert_eq!(
            r.fake.taken(),
            vec![ProxyFrame::Closed {
                ticket: "t2".into(),
                reason: "refused: screen".into(),
                bytes_up: 0,
                bytes_down: 0,
                duration_ms: 0,
            }]
        );
        assert_eq!(r.tickets.held(), 0);
        assert!(r.lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refusal_before_admit_is_journaled_and_sends_nothing() {
        let r = rig(ProxyReply::Recorded);
        let refused = EventKind::Refused {
            stage: Stage::Policy,
            status: Some(http::StatusCode::SERVICE_UNAVAILABLE),
            reason: "maknaed unavailable".into(),
        };
        r.audit.record(event(None, refused));
        let unanswered = EventKind::Refused {
            stage: Stage::Head,
            status: None,
            reason: "head timed out".into(),
        };
        let mut e = event(None, unanswered);
        e.target = None;
        r.audit.record(e);
        r.audit.record(event(None, EventKind::Challenged));
        let opened = EventKind::Opened {
            kind: RequestKind::Tunnel,
            route: RouteKind::Direct,
        };
        r.audit.record(event(Some("t"), opened));
        r.audit.record(event(
            None,
            EventKind::AcceptFailed {
                kind: std::io::ErrorKind::ConnectionReset,
            },
        ));
        settle().await;
        assert!(r.fake.frames().is_empty());
        assert_eq!(
            *r.lines.lock().unwrap(),
            vec![
                "maknae-proxy: refused example.com:443 at policy: 503 maknaed unavailable"
                    .to_owned(),
                "maknae-proxy: refused - at head: - head timed out".to_owned(),
                "maknae-proxy: accept failed: connection reset".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn an_outcome_maknaed_does_not_record_is_journaled() {
        for (reply, line) in [
            (
                Some(ProxyReply::Refuse {
                    status: 400,
                    reason: "no such ticket".into(),
                }),
                "maknae-proxy: the outcome of ticket t3 was not recorded: refused 400: no such ticket",
            ),
            (
                Some(ProxyReply::Challenge),
                "maknae-proxy: the outcome of ticket t3 was not recorded: answered out of turn",
            ),
            (
                None,
                "maknae-proxy: the outcome of ticket t3 was not recorded: read: early eof",
            ),
        ] {
            let reply = Arc::new(Mutex::new(reply));
            let fake = start(
                Duration::ZERO,
                Arc::new(move |_| reply.lock().unwrap().take()),
            );
            let r = rig_on(fake, fake_path_kernel);
            hold(&r, "t3");
            r.audit.record(event(
                Some("t3"),
                EventKind::Closed {
                    bytes_up: 0,
                    bytes_down: 0,
                    duration: Duration::ZERO,
                    reason: CloseReason::Done,
                },
            ));
            assert!(r.audit.reporter.in_flight.settled(Duration::from_secs(5)).await);
            assert_eq!(*r.lines.lock().unwrap(), vec![line.to_owned()]);
        }
    }

    fn answering_in_turn(replies: Vec<Option<ProxyReply>>, delay: Duration) -> FakeKernel {
        let replies = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
        start(
            delay,
            Arc::new(move |_| replies.lock().unwrap().pop_front().flatten()),
        )
    }

    fn closed_done() -> EventKind {
        EventKind::Closed {
            bytes_up: 5,
            bytes_down: 6,
            duration: Duration::from_millis(7),
            reason: CloseReason::Done,
        }
    }

    fn reported() -> ProxyFrame {
        ProxyFrame::Closed {
            ticket: "t4".into(),
            reason: "done".into(),
            bytes_up: 5,
            bytes_down: 6,
            duration_ms: 7,
        }
    }

    async fn reported_after(fake: FakeKernel, bound: Duration) -> Rig {
        let mut r = rig_on(fake, fake_path_kernel);
        Arc::get_mut(&mut r.audit.reporter)
            .expect("the rig owns its reporter")
            .report_bound = bound;
        hold(&r, "t4");
        r.audit.record(event(Some("t4"), closed_done()));
        assert!(
            r.audit
                .reporter
                .in_flight
                .settled(Duration::from_secs(5))
                .await
        );
        r
    }

    #[tokio::test]
    async fn an_outcome_refused_unavailable_is_sent_again_and_recorded_once() {
        let unavailable = ProxyReply::Refuse {
            status: 503,
            reason: "the connection could not be recorded".into(),
        };
        let fake = answering_in_turn(
            vec![Some(unavailable), Some(ProxyReply::Recorded)],
            Duration::ZERO,
        );
        let r = reported_after(fake, Duration::from_secs(5)).await;
        assert_eq!(r.fake.taken(), vec![reported(), reported()]);
        assert!(r.lines.lock().unwrap().is_empty());
        assert_eq!(r.tickets.held(), 0);
    }

    #[tokio::test]
    async fn a_resend_answered_no_such_ticket_journals_the_outcome_and_stops() {
        let fake = answering_in_turn(
            vec![
                None,
                Some(ProxyReply::Refuse {
                    status: 400,
                    reason: "no such ticket".into(),
                }),
            ],
            Duration::ZERO,
        );
        let r = reported_after(fake, Duration::from_secs(5)).await;
        assert_eq!(r.fake.taken(), vec![reported(), reported()]);
        assert_eq!(
            *r.lines.lock().unwrap(),
            vec!["maknae-proxy: the outcome of ticket t4 may not be recorded: a resend was answered no such ticket; reason done, 5 bytes up, 6 bytes down, 7 ms".to_owned()]
        );
    }

    #[tokio::test]
    async fn an_outcome_is_sent_at_most_three_times() {
        let r = reported_after(
            answering_in_turn(Vec::new(), Duration::ZERO),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(r.fake.taken(), vec![reported(), reported(), reported()]);
        assert_eq!(
            *r.lines.lock().unwrap(),
            vec![
                "maknae-proxy: the outcome of ticket t4 was not recorded: read: early eof"
                    .to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn the_resends_end_within_the_report_bound() {
        let started = std::time::Instant::now();
        let fake = answering_in_turn(Vec::new(), Duration::from_secs(3));
        let r = reported_after(fake, Duration::from_millis(300)).await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            *r.lines.lock().unwrap(),
            vec!["maknae-proxy: the outcome of ticket t4 was not recorded: not answered within 300ms".to_owned()]
        );
    }

    #[test]
    fn every_stage_and_close_reason_has_its_name() {
        for (stage, name) in [
            (Stage::PeerCapacity, "peer-capacity"),
            (Stage::Head, "head"),
            (Stage::Method, "method"),
            (Stage::Policy, "policy"),
            (Stage::Capacity, "capacity"),
            (Stage::Screen, "screen"),
            (Stage::Connect, "connect"),
            (Stage::Chain, "chain"),
        ] {
            assert_eq!(stage_name(stage), name);
        }
        for (reason, name) in [
            (CloseReason::Done, "done"),
            (CloseReason::PeerClosed, "peer-closed"),
            (CloseReason::UpstreamClosed, "upstream-closed"),
            (CloseReason::Idle, "idle"),
            (CloseReason::Stall(Direction::Up), "stall-up"),
            (CloseReason::Stall(Direction::Down), "stall-down"),
            (CloseReason::Lifetime, "lifetime"),
            (CloseReason::Revoked, "revoked"),
            (CloseReason::Reclaimed, "reclaimed"),
            (CloseReason::Shutdown, "shutdown"),
            (CloseReason::Panicked, "panicked"),
            (
                CloseReason::Io(std::io::ErrorKind::BrokenPipe),
                "io: broken pipe",
            ),
        ] {
            assert_eq!(close_reason(reason), name);
        }
    }

    #[test]
    fn a_duration_past_u64_milliseconds_saturates() {
        assert_eq!(duration_ms(Duration::MAX), u64::MAX);
        assert_eq!(duration_ms(Duration::from_millis(5)), 5);
    }

    #[tokio::test]
    async fn settled_waits_for_every_report_in_flight_within_its_bound() {
        let in_flight = Arc::new(InFlight::default());
        assert!(in_flight.settled(Duration::from_millis(10)).await);
        let a = in_flight.start();
        let b = in_flight.start();
        assert!(!in_flight.settled(Duration::from_millis(50)).await);
        drop(a);
        assert!(!in_flight.settled(Duration::from_millis(50)).await);
        let waiter = {
            let in_flight = Arc::clone(&in_flight);
            tokio::spawn(async move { in_flight.settled(Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(b);
        assert!(waiter.await.unwrap());
    }

    #[tokio::test]
    async fn a_revoked_tickets_closed_frame_is_still_reported() {
        let r = rig(ProxyReply::Recorded);
        hold(&r, "t1");
        assert_eq!(
            r.tickets
                .replace_stops(vec![maknae_proto::desired::Resource::User(1000)]),
            1
        );
        let closed = EventKind::Closed {
            bytes_up: 5,
            bytes_down: 6,
            duration: Duration::from_millis(7),
            reason: CloseReason::Revoked,
        };
        r.audit.record(event(Some("t1"), closed));
        settle().await;
        assert_eq!(
            r.fake.taken(),
            vec![ProxyFrame::Closed {
                ticket: "t1".into(),
                reason: "revoked".into(),
                bytes_up: 5,
                bytes_down: 6,
                duration_ms: 7,
            }]
        );
        assert_eq!((r.tickets.held(), r.tickets.held_covered()), (0, 0));
    }

    #[tokio::test]
    async fn a_report_of_a_ticket_not_held_is_sent_with_its_own_outcome() {
        let r = rig(ProxyReply::Recorded);
        r.audit.reporter.report(
            "unheld",
            Outcome {
                reason: STOPPED.into(),
                bytes_up: 1,
                bytes_down: 2,
                duration: Duration::from_millis(3),
            },
        );
        settle().await;
        assert_eq!(
            r.fake.taken(),
            vec![ProxyFrame::Closed {
                ticket: "unheld".into(),
                reason: "refused: stopped".into(),
                bytes_up: 1,
                bytes_down: 2,
                duration_ms: 3,
            }]
        );
        assert!(r.lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_outcome_after_its_ticket_was_abandoned_is_journalled_with_its_counts() {
        let r = rig(ProxyReply::Recorded);
        hold(&r, "t1");
        r.audit.reporter.abandoned("t1");
        r.audit.reporter.abandoned("t1");
        settle().await;
        assert_eq!(
            r.fake.taken(),
            vec![ProxyFrame::Closed {
                ticket: "t1".into(),
                reason: "abandoned".into(),
                bytes_up: 0,
                bytes_down: 0,
                duration_ms: 0,
            }],
            "reported abandoned once"
        );
        let closed = EventKind::Closed {
            bytes_up: 5,
            bytes_down: 6,
            duration: Duration::from_millis(7),
            reason: CloseReason::Revoked,
        };
        r.audit.record(event(Some("t1"), closed));
        settle().await;
        assert_eq!(r.fake.taken(), vec![], "nothing is sent for it again");
        assert_eq!(
            *r.lines.lock().unwrap(),
            ["maknae-proxy: ticket t1 ended after its outcome was reported: reason revoked, 5 bytes up, 6 bytes down, 7 ms"]
        );
    }

    #[test]
    fn the_abandoned_tickets_remembered_are_the_latest_and_each_is_forgotten_once() {
        let mut kept = VecDeque::new();
        for n in 0..=ABANDONED_KEPT {
            remember(&mut kept, &format!("t{n}"));
        }
        assert_eq!(kept.len(), ABANDONED_KEPT);
        assert!(!forget(&mut kept, "t0"), "the oldest is dropped");
        assert!(forget(&mut kept, "t1"));
        assert!(!forget(&mut kept, "t1"));
        assert!(forget(&mut kept, &format!("t{ABANDONED_KEPT}")));
        assert_eq!(kept.len(), ABANDONED_KEPT - 2);
    }

    #[tokio::test]
    async fn a_revoked_admission_is_reported_revoked_at_its_stage_without_claiming_nothing_left() {
        for (stage, expires_in, reason) in [
            (Stage::Connect, 60_000, "revoked at connect"),
            (Stage::Screen, 60_000, "revoked at screen"),
            (
                Stage::Chain,
                60_000,
                "revoked at chain; the CONNECT head may have been sent",
            ),
            (Stage::Connect, 10, "expired at connect"),
        ] {
            let r = rig(ProxyReply::Recorded);
            let digest = 9;
            let _held = r
                .tickets
                .admit(
                    "t".into(),
                    ScreenRule::Named,
                    digest,
                    Duration::from_millis(expires_in),
                    String::new(),
                    crate::test_fakes::a_person(),
                )
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let refused = EventKind::Refused {
                stage,
                status: Some(http::StatusCode::FORBIDDEN),
                reason: "revoked".into(),
            };
            r.audit.record(event(Some("t"), refused));
            settle().await;
            assert_eq!(
                r.fake.taken(),
                vec![ProxyFrame::Closed {
                    ticket: "t".into(),
                    reason: reason.into(),
                    bytes_up: 0,
                    bytes_down: 0,
                    duration_ms: 0,
                }],
                "{stage:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_outcome_racing_its_abandonment_is_reported_or_journalled_never_lost() {
        const RACES: usize = 5_000;
        let fake = start(Duration::ZERO, Arc::new(|_| Some(ProxyReply::Recorded)));
        let r = rig_on(fake, fake_path_kernel);
        let tickets: Vec<String> = (0..RACES).map(|i| format!("t{i}")).collect();
        for t in &tickets {
            hold(&r, t);
        }
        let start = Arc::new(std::sync::Barrier::new(2));
        let racer = |abandons: bool| {
            let reporter = Arc::clone(&r.audit.reporter);
            let start = Arc::clone(&start);
            let tickets = tickets.clone();
            std::thread::spawn(move || {
                for t in &tickets {
                    start.wait();
                    if abandons {
                        reporter.abandoned(t);
                    } else {
                        let outcome = Outcome {
                            reason: "sentinel-875-outcome".into(),
                            bytes_up: 1,
                            bytes_down: 2,
                            duration: Duration::ZERO,
                        };
                        reporter.closed(t, outcome);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
        };
        let (abandoning, closing) = (racer(true), racer(false));
        abandoning.join().unwrap();
        closing.join().unwrap();
        let mut frames = Vec::new();
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while frames.len() < RACES && std::time::Instant::now() < until {
            settle().await;
            frames.extend(r.fake.taken());
        }
        let mut reasons = std::collections::BTreeMap::new();
        for frame in frames {
            let ProxyFrame::Closed { ticket, reason, .. } = frame else {
                panic!("{frame:?}");
            };
            assert!(reasons.insert(ticket, reason).is_none(), "reported once");
        }
        assert_eq!(reasons.len(), RACES, "every ticket is reported");
        let lines = r.lines.lock().unwrap().clone();
        for (ticket, reason) in &reasons {
            let journalled = format!(
                "maknae-proxy: ticket {ticket} ended after its outcome was reported: reason sentinel-875-outcome, 1 bytes up, 2 bytes down, 0 ms"
            );
            match reason.as_str() {
                "sentinel-875-outcome" => assert!(!lines.contains(&journalled), "{ticket}"),
                "abandoned" => assert!(lines.contains(&journalled), "{ticket}'s outcome is lost"),
                other => panic!("{ticket}: {other}"),
            }
        }
        assert_eq!(r.tickets.held(), 0);
    }
}
