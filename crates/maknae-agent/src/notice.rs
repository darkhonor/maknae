//! The agent's control-channel poller (#746, #772, #875, #881): one state poll every
//! [`CONTROL_POLL_EVERY`] in every state, at once when the control plane wakes it, and at once
//! after an answered poll when the acknowledgement moves from the one that poll carried. Each
//! poll carries what the agent has read and applied; the state it answers replaces the agent's
//! stops whole. A refused poll or an undecodable state stops everything; every other failure
//! changes nothing.
use crate::stops::StopsSender;
use crate::task_driver::Clock;
use maknae_proto::desired::{Ack, AgentResource, State};
use maknae_proto::{ProtoErrCode, ProtoError, CONTROL_POLL_EVERY};
use std::future::Future;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PollFailure {
    Dial,
    PeerCertificate,
    Handshake,
    Timeout,
    Write,
    /// The session ended before its reply.
    Closed,
    Undecodable,
    Code(ProtoErrCode),
}

impl PollFailure {
    pub fn class(&self) -> &'static str {
        match self {
            PollFailure::Dial => "dial",
            PollFailure::PeerCertificate => "peer-certificate",
            PollFailure::Handshake => "handshake",
            PollFailure::Timeout => "timeout",
            PollFailure::Write => "write",
            PollFailure::Closed => "closed",
            PollFailure::Undecodable => "undecodable",
            PollFailure::Code(_) => "refused-other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PollAnswer {
    State(State<AgentResource>),
    Refused,
    Failed(PollFailure),
}

pub fn read_reply(result: Result<State<AgentResource>, ProtoError>) -> PollAnswer {
    match result {
        Ok(state) => PollAnswer::State(state),
        Err(e) => match e.code {
            ProtoErrCode::Unauthorized => PollAnswer::Refused,
            code @ (ProtoErrCode::UnknownVerb
            | ProtoErrCode::BadRequest
            | ProtoErrCode::Internal
            | ProtoErrCode::TooLarge
            | ProtoErrCode::NotImplemented
            | ProtoErrCode::ReplyUnusable(_)
            | ProtoErrCode::BoardRefused(_)
            | ProtoErrCode::EgressUnavailable
            | ProtoErrCode::Protected) => PollAnswer::Failed(PollFailure::Code(code)),
        },
    }
}

/// How often a failure or refusal of an unchanged class is logged again while it persists.
pub const FAILURE_LOG_EVERY: Duration = Duration::from_secs(60);

/// The poller's log: a failure class or a refusal when it starts or changes, again at most
/// once per [`FAILURE_LOG_EVERY`] while it persists, and a state answer after either once.
#[derive(Debug, Default)]
pub struct PollLog {
    failing: Option<(&'static str, Duration)>,
}

impl PollLog {
    pub fn observe(&mut self, now: Duration, answer: &PollAnswer) -> Option<String> {
        let (class, line) = match answer {
            PollAnswer::State(_) => {
                return self.failing.take().map(|_| "state poll recovered".into());
            }
            PollAnswer::Refused => ("refused", "state poll refused: ceasing work".into()),
            PollAnswer::Failed(f) => (f.class(), format!("state poll failed: {}", f.class())),
        };
        if let Some((was, at)) = self.failing {
            if was == class && now.saturating_sub(at) < FAILURE_LOG_EVERY {
                return None;
            }
        }
        self.failing = Some((class, now));
        Some(line)
    }
}

/// What a poll carries, read once the session it goes out on is known.
pub trait AckSource: Send {
    /// `opened` when the poll goes out on a session it opened.
    fn read(self, opened: bool) -> Ack;
}

impl AckSource for Ack {
    fn read(self, _: bool) -> Ack {
        self
    }
}

impl AckSource for &StopsSender {
    fn read(self, opened: bool) -> Ack {
        if opened {
            self.session_opened();
        }
        self.ack()
    }
}

/// The poller's acknowledgement source, keeping what each poll carried.
struct Carried<'a> {
    stops: &'a StopsSender,
    sent: &'a mut Option<Ack>,
}

impl AckSource for Carried<'_> {
    fn read(self, opened: bool) -> Ack {
        let ack = self.stops.read(opened);
        *self.sent = Some(ack);
        ack
    }
}

pub trait ControlPlane {
    fn state_poll(&mut self, ack: impl AckSource) -> impl Future<Output = PollAnswer> + Send;
    /// Resolves when a poll is due before the next tick. Cancel-safe: dropped unresolved,
    /// it loses no wake.
    fn wake(&mut self) -> impl Future<Output = ()> + Send;
}

async fn tick_or_wake<CP: ControlPlane, C: Clock>(
    plane: &mut CP,
    clock: &mut C,
    moved: Option<crate::stops::Moved>,
) {
    let mut tick = pin!(clock.sleep(CONTROL_POLL_EVERY));
    let mut wake = pin!(plane.wake());
    let mut moved = pin!(moved);
    std::future::poll_fn(|cx| {
        if tick.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if wake.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        match moved.as_mut().as_pin_mut() {
            Some(moved) => moved.poll(cx),
            None => Poll::Pending,
        }
    })
    .await
}

pub async fn poll_state<CP: ControlPlane, C: Clock>(
    plane: &mut CP,
    clock: &mut C,
    stops: &StopsSender,
    log: &mut (impl FnMut(String) + Send),
) {
    let mut said = PollLog::default();
    loop {
        let mut sent = None;
        let answer = plane
            .state_poll(Carried {
                stops,
                sent: &mut sent,
            })
            .await;
        let line = said.observe(clock.now(), &answer);
        let answered = matches!(answer, PollAnswer::State(_));
        match answer {
            PollAnswer::State(state) => stops.replace(state),
            PollAnswer::Refused | PollAnswer::Failed(PollFailure::Undecodable) => {
                stops.stop_everything()
            }
            PollAnswer::Failed(
                PollFailure::Dial
                | PollFailure::PeerCertificate
                | PollFailure::Handshake
                | PollFailure::Timeout
                | PollFailure::Write
                | PollFailure::Closed
                | PollFailure::Code(_),
            ) => {}
        }
        if let Some(line) = line {
            log(line);
        }
        let carried = sent.filter(|_| answered);
        if carried.is_some_and(|ack| ack != stops.ack()) {
            continue;
        }
        tick_or_wake(plane, clock, carried.map(|ack| stops.moved(ack))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stops::{stops, Stops, Until};
    use crate::task_driver::POLL_EVERY;
    use maknae_proto::desired::{Applied, ApplyFailure, ResourceKind, TaskRun};
    use maknae_proto::{BoardDefect, ReplyDefect, TaskId};
    use std::collections::VecDeque;
    use std::pin::{pin, Pin};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    type Log = Arc<Mutex<Vec<String>>>;

    fn run_of(n: u8) -> TaskRun {
        TaskRun {
            task: TaskId([n; 16]),
            run: 1,
        }
    }

    fn state(generation: u64, stopped: Vec<AgentResource>) -> State<AgentResource> {
        State {
            epoch: 7,
            generation,
            stopped,
        }
    }

    fn stopping(generation: u64, n: u8) -> PollAnswer {
        PollAnswer::State(state(generation, vec![AgentResource::Task(run_of(n))]))
    }

    fn clear(generation: u64) -> PollAnswer {
        PollAnswer::State(state(generation, vec![]))
    }

    /// Answers each poll with the next scripted answer, then never answers again; never wakes.
    /// Each poll goes out on a session it opened if the next entry of `opens` says so.
    struct Script {
        answers: VecDeque<PollAnswer>,
        opens: VecDeque<bool>,
        acks: Vec<Ack>,
        log: Log,
    }

    impl ControlPlane for Script {
        fn state_poll(&mut self, ack: impl AckSource) -> impl Future<Output = PollAnswer> + Send {
            self.log.lock().unwrap().push("poll".into());
            self.acks
                .push(ack.read(self.opens.pop_front().unwrap_or(false)));
            let next = self.answers.pop_front();
            async move {
                match next {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            }
        }
        fn wake(&mut self) -> impl Future<Output = ()> + Send {
            std::future::pending()
        }
    }

    struct FakeClock {
        now: Duration,
        log: Log,
    }

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            self.now
        }
        fn sleep(&mut self, d: Duration) -> impl Future<Output = ()> + Send {
            self.now += d;
            self.log
                .lock()
                .unwrap()
                .push(format!("sleep {}ms", d.as_millis()));
            std::future::ready(())
        }
    }

    fn script(answers: Vec<PollAnswer>, log: &Log) -> Script {
        Script {
            answers: answers.into(),
            opens: VecDeque::new(),
            acks: vec![],
            log: Arc::clone(log),
        }
    }

    /// Polls until the script runs out; the log, and the ack each poll carried.
    fn run(answers: Vec<PollAnswer>, sender: &StopsSender) -> (Vec<String>, Vec<Ack>) {
        let log = Log::default();
        let mut plane = script(answers, &log);
        let mut clock = FakeClock {
            now: Duration::ZERO,
            log: Arc::clone(&log),
        };
        let lines = Arc::clone(&log);
        let mut said = move |line: String| lines.lock().unwrap().push(line);
        {
            let mut cx = Context::from_waker(Waker::noop());
            let polling = pin!(poll_state(&mut plane, &mut clock, sender, &mut said));
            assert!(polling.poll(&mut cx).is_pending(), "the poller returned");
        }
        let got = log.lock().unwrap().clone();
        (got, plane.acks)
    }

    fn cut(w: &mut Until) -> Option<ResourceKind> {
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(w).poll(&mut cx) {
            Poll::Ready(kind) => Some(kind),
            Poll::Pending => None,
        }
    }

    /// Stops with a first state of nothing stopped applied.
    fn running() -> (StopsSender, Stops) {
        let (sender, stops) = stops();
        sender.replace(state(1, vec![]));
        (sender, stops)
    }

    fn every_code() -> Vec<ProtoErrCode> {
        let all = vec![
            ProtoErrCode::UnknownVerb,
            ProtoErrCode::Unauthorized,
            ProtoErrCode::BadRequest,
            ProtoErrCode::Internal,
            ProtoErrCode::TooLarge,
            ProtoErrCode::NotImplemented,
            ProtoErrCode::ReplyUnusable(ReplyDefect::Malformed),
            ProtoErrCode::BoardRefused(BoardDefect::Full),
            ProtoErrCode::EgressUnavailable,
            ProtoErrCode::Protected,
        ];
        for code in &all {
            match code {
                ProtoErrCode::UnknownVerb
                | ProtoErrCode::Unauthorized
                | ProtoErrCode::BadRequest
                | ProtoErrCode::Internal
                | ProtoErrCode::TooLarge
                | ProtoErrCode::NotImplemented
                | ProtoErrCode::ReplyUnusable(_)
                | ProtoErrCode::BoardRefused(_)
                | ProtoErrCode::EgressUnavailable
                | ProtoErrCode::Protected => {}
            }
        }
        all
    }

    fn every_failure() -> Vec<PollFailure> {
        vec![
            PollFailure::Dial,
            PollFailure::PeerCertificate,
            PollFailure::Handshake,
            PollFailure::Timeout,
            PollFailure::Write,
            PollFailure::Closed,
            PollFailure::Undecodable,
            PollFailure::Code(ProtoErrCode::Internal),
        ]
    }

    #[test]
    fn the_control_poll_equals_the_claim_poll() {
        assert_eq!(CONTROL_POLL_EVERY, POLL_EVERY);
        assert_eq!(CONTROL_POLL_EVERY, Duration::from_secs(5));
    }

    #[test]
    fn a_poll_on_a_session_it_opened_carries_nothing_applied_and_its_state_is_taken_whole() {
        let (sender, stops) = running();
        let log = Log::default();
        let mut plane = script(vec![clear(1), stopping(1, 2)], &log);
        plane.opens = [false, true].into();
        let mut clock = FakeClock {
            now: Duration::ZERO,
            log: Arc::clone(&log),
        };
        let mut said = |_| {};
        {
            let mut cx = Context::from_waker(Waker::noop());
            let polling = pin!(poll_state(&mut plane, &mut clock, &sender, &mut said));
            assert!(polling.poll(&mut cx).is_pending(), "the poller returned");
        }
        let applied = |applied| Ack {
            epoch: 7,
            received: 1,
            applied,
        };
        assert_eq!(
            plane.acks[..2],
            [applied(Applied::Through(1)), applied(Applied::Nothing)]
        );
        assert_eq!(stops.covers(run_of(2)), Some(ResourceKind::Task));
    }

    #[test]
    fn a_state_replaces_the_stops_and_cuts_the_run_it_names() {
        let (sender, stops) = running();
        let mut worked = stops.until(run_of(1));
        let mut other = stops.until(run_of(3));
        let (log, _) = run(vec![stopping(2, 2), stopping(3, 1)], &sender);
        assert_eq!(log, ["poll", "poll", "poll"]);
        assert_eq!(cut(&mut worked), Some(ResourceKind::Task));
        assert_eq!(cut(&mut other), None);
        assert!(
            stops.covers(run_of(2)).is_some(),
            "the entry that left is kept"
        );
    }

    #[test]
    fn a_stop_read_before_the_step_begins_still_cuts_it() {
        let (sender, stops) = running();
        run(vec![stopping(2, 1)], &sender);
        let mut w = stops.until(run_of(1));
        assert_eq!(cut(&mut w), Some(ResourceKind::Task));
    }

    #[test]
    fn each_poll_carries_what_was_read_and_applied() {
        let (sender, stops) = stops();
        let worked = stops.working(run_of(1));
        let (_, acks) = run(
            vec![
                PollAnswer::Failed(PollFailure::Timeout),
                stopping(4, 1),
                PollAnswer::State(State {
                    epoch: 7,
                    generation: 3,
                    stopped: vec![],
                }),
            ],
            &sender,
        );
        let ack = |epoch, received, applied| Ack {
            epoch,
            received,
            applied,
        };
        assert_eq!(
            acks,
            [
                ack(0, 0, Applied::Nothing),
                ack(0, 0, Applied::Nothing),
                ack(7, 4, Applied::Nothing),
                ack(7, 4, Applied::Nothing),
            ]
        );
        drop(worked);
        assert_eq!(sender.ack(), ack(7, 4, Applied::Through(4)));
    }

    #[test]
    fn a_refused_poll_stops_everything_until_a_state_is_read() {
        let (sender, stops) = running();
        let mut w = stops.until(run_of(1));
        let (log, _) = run(vec![PollAnswer::Refused], &sender);
        assert_eq!(
            log,
            [
                "poll",
                "state poll refused: ceasing work",
                "sleep 5000ms",
                "poll"
            ]
        );
        assert_eq!(cut(&mut w), Some(ResourceKind::Site));
        assert!(!stops.may_claim());
        run(vec![clear(2)], &sender);
        assert!(stops.may_claim());
    }

    #[test]
    fn an_undecodable_state_stops_everything_and_the_next_state_lifts_it() {
        let (sender, stops) = running();
        let mut w = stops.until(run_of(1));
        let (log, _) = run(vec![PollAnswer::Failed(PollFailure::Undecodable)], &sender);
        assert_eq!(
            log,
            [
                "poll",
                "state poll failed: undecodable",
                "sleep 5000ms",
                "poll"
            ]
        );
        assert_eq!(cut(&mut w), Some(ResourceKind::Site));
        assert!(!stops.may_claim());
        let failed = Ack {
            epoch: 0,
            received: 1,
            applied: Applied::Failed {
                generation: 1,
                code: ApplyFailure::Undecodable,
                task: None,
            },
        };
        let (_, acks) = run(vec![clear(1)], &sender);
        assert_eq!(acks[0], failed);
        assert!(
            stops.may_claim(),
            "the same state read again was not applied"
        );
        assert_eq!(sender.ack().applied, Applied::Through(1));
        let mut later = stops.until(run_of(1));
        assert_eq!(cut(&mut later), None);
    }

    #[test]
    fn any_other_failed_poll_changes_nothing_and_polls_again_next_tick() {
        for f in every_failure() {
            if f == PollFailure::Undecodable {
                continue;
            }
            let (sender, stops) = running();
            let mut w = stops.until(run_of(1));
            let before = sender.ack();
            let (log, _) = run(vec![PollAnswer::Failed(f.clone())], &sender);
            assert_eq!(
                log,
                [
                    "poll".to_string(),
                    format!("state poll failed: {}", f.class()),
                    "sleep 5000ms".into(),
                    "poll".into()
                ],
                "{f:?}"
            );
            assert_eq!(cut(&mut w), None, "{f:?}");
            assert!(stops.may_claim(), "{f:?}");
            assert_eq!(sender.ack(), before, "{f:?}");
        }
    }

    #[test]
    fn the_poller_sleeps_the_poll_interval_between_polls() {
        let (sender, _stops) = running();
        let (log, _) = run(
            vec![
                clear(2),
                PollAnswer::Refused,
                PollAnswer::Failed(PollFailure::Dial),
                stopping(3, 3),
            ],
            &sender,
        );
        let sleeps: Vec<_> = log.iter().filter(|l| l.starts_with("sleep")).collect();
        assert_eq!(sleeps, ["sleep 5000ms"; 2]);
        assert_eq!(log.iter().filter(|l| *l == "poll").count(), 5);
    }

    #[test]
    fn an_unauthorized_reply_is_refused_and_any_other_code_is_failed() {
        for code in every_code() {
            let reply = Err(ProtoError {
                code: code.clone(),
                message: "sentinel-746-refused".into(),
            });
            let want = match code {
                ProtoErrCode::Unauthorized => PollAnswer::Refused,
                ref other => PollAnswer::Failed(PollFailure::Code(other.clone())),
            };
            assert_eq!(read_reply(reply), want, "{code:?}");
        }
    }

    #[test]
    fn a_state_reply_is_its_state() {
        let s = state(
            9,
            vec![AgentResource::Agent, AgentResource::Task(run_of(4))],
        );
        assert_eq!(read_reply(Ok(s.clone())), PollAnswer::State(s));
    }

    #[test]
    fn a_failure_is_logged_on_a_class_change_then_once_a_minute_and_its_recovery_once() {
        let at = Duration::from_secs;
        let failed = |f: PollFailure| PollAnswer::Failed(f);
        let ok = || clear(1);
        let mut log = PollLog::default();
        let mut seen = |now: Duration, a: PollAnswer| log.observe(now, &a);
        assert_eq!(seen(at(0), ok()), None);
        assert_eq!(
            seen(at(5), failed(PollFailure::Dial)).as_deref(),
            Some("state poll failed: dial")
        );
        assert_eq!(seen(at(10), failed(PollFailure::Dial)), None);
        assert_eq!(seen(at(64), failed(PollFailure::Dial)), None);
        assert_eq!(
            seen(at(65), failed(PollFailure::Dial)).as_deref(),
            Some("state poll failed: dial")
        );
        assert_eq!(seen(at(70), failed(PollFailure::Dial)), None);
        assert_eq!(
            seen(at(75), failed(PollFailure::Timeout)).as_deref(),
            Some("state poll failed: timeout")
        );
        assert_eq!(seen(at(80), failed(PollFailure::Timeout)), None);
        assert_eq!(seen(at(85), ok()).as_deref(), Some("state poll recovered"));
        assert_eq!(seen(at(90), ok()), None);
        assert_eq!(
            seen(at(95), failed(PollFailure::Timeout)).as_deref(),
            Some("state poll failed: timeout")
        );
    }

    #[test]
    fn a_refusal_is_its_own_line_logged_like_a_failure_class() {
        let at = Duration::from_secs;
        let mut log = PollLog::default();
        let mut seen = |now: Duration, a: PollAnswer| log.observe(now, &a);
        let refused = "state poll refused: ceasing work";
        assert_eq!(seen(at(0), PollAnswer::Refused).as_deref(), Some(refused));
        assert_eq!(seen(at(5), PollAnswer::Refused), None);
        assert_eq!(seen(at(60), PollAnswer::Refused).as_deref(), Some(refused));
        assert_eq!(
            seen(at(65), PollAnswer::Failed(PollFailure::Dial)).as_deref(),
            Some("state poll failed: dial")
        );
        assert_eq!(seen(at(70), PollAnswer::Refused).as_deref(), Some(refused));
        assert_eq!(
            seen(at(75), clear(1)).as_deref(),
            Some("state poll recovered")
        );
    }

    #[test]
    fn the_poller_logs_a_persisting_failure_once_then_the_refusal_then_the_recovery() {
        let (sender, _stops) = running();
        let mut answers = vec![PollAnswer::Failed(PollFailure::Dial); 3];
        answers.push(PollAnswer::Refused);
        answers.push(clear(2));
        let (log, _) = run(answers, &sender);
        let said: Vec<_> = log.iter().filter(|l| l.starts_with("state poll")).collect();
        assert_eq!(
            said,
            [
                "state poll failed: dial",
                "state poll refused: ceasing work",
                "state poll recovered"
            ]
        );
    }

    #[test]
    fn the_stop_is_taken_before_its_line_is_logged() {
        let cases = [
            (
                vec![PollAnswer::Refused],
                vec![("state poll refused: ceasing work", true)],
            ),
            (
                vec![PollAnswer::Failed(PollFailure::Undecodable)],
                vec![("state poll failed: undecodable", true)],
            ),
            (
                vec![PollAnswer::Failed(PollFailure::Dial), stopping(2, 1)],
                vec![
                    ("state poll failed: dial", false),
                    ("state poll recovered", true),
                ],
            ),
        ];
        for (answers, want) in cases {
            let (sender, stops) = running();
            let wait = Mutex::new(stops.until(run_of(1)));
            let mut seen: Vec<(String, bool)> = vec![];
            let mut plane = script(answers, &Log::default());
            let mut clock = FakeClock {
                now: Duration::ZERO,
                log: Log::default(),
            };
            let mut said =
                |line: String| seen.push((line, cut(&mut wait.lock().unwrap()).is_some()));
            {
                let mut cx = Context::from_waker(Waker::noop());
                let polling = pin!(poll_state(&mut plane, &mut clock, &sender, &mut said));
                assert!(polling.poll(&mut cx).is_pending());
            }
            let want: Vec<(String, bool)> = want.into_iter().map(|(l, h)| (l.into(), h)).collect();
            assert_eq!(seen, want);
        }
    }

    /// A clock whose tick never comes, so only a wake can start the next poll.
    struct Stalled(Log);

    impl Clock for Stalled {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
        fn sleep(&mut self, d: Duration) -> impl Future<Output = ()> + Send {
            self.0
                .lock()
                .unwrap()
                .push(format!("sleep {}ms", d.as_millis()));
            std::future::pending()
        }
    }

    /// Answers polls as scripted and wakes once per entry in `wakes`.
    struct Waking {
        answers: VecDeque<PollAnswer>,
        wakes: usize,
        log: Log,
    }

    impl ControlPlane for Waking {
        fn state_poll(&mut self, _: impl AckSource) -> impl Future<Output = PollAnswer> + Send {
            self.log.lock().unwrap().push("poll".into());
            let next = self.answers.pop_front();
            async move {
                match next {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            }
        }
        fn wake(&mut self) -> impl Future<Output = ()> + Send {
            let woke = self.wakes > 0;
            if woke {
                self.wakes -= 1;
                self.log.lock().unwrap().push("wake".into());
            }
            async move {
                if !woke {
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    #[test]
    fn a_wake_polls_at_once() {
        let (sender, stops) = running();
        let log = Log::default();
        let mut plane = Waking {
            answers: vec![clear(2), stopping(3, 1)].into(),
            wakes: 1,
            log: Arc::clone(&log),
        };
        let mut clock = Stalled(Arc::clone(&log));
        let mut ignore = |_| {};
        {
            let mut cx = Context::from_waker(Waker::noop());
            let polling = pin!(poll_state(&mut plane, &mut clock, &sender, &mut ignore));
            assert!(polling.poll(&mut cx).is_pending());
        }
        assert_eq!(
            *log.lock().unwrap(),
            ["poll", "sleep 5000ms", "wake", "poll", "sleep 5000ms"]
        );
        assert!(stops.covers(run_of(1)).is_some());
    }

    #[test]
    fn without_a_wake_the_next_poll_waits_for_the_tick() {
        let (sender, _stops) = running();
        let log = Log::default();
        let mut plane = Waking {
            answers: vec![clear(2); 3].into(),
            wakes: 0,
            log: Arc::clone(&log),
        };
        let mut clock = Stalled(Arc::clone(&log));
        let mut ignore = |_| {};
        {
            let mut cx = Context::from_waker(Waker::noop());
            let polling = pin!(poll_state(&mut plane, &mut clock, &sender, &mut ignore));
            assert!(polling.poll(&mut cx).is_pending());
        }
        assert_eq!(*log.lock().unwrap(), ["poll", "sleep 5000ms"]);
    }

    /// Polls as scripted against a tick that never comes; the log, and the ack each poll
    /// carried. `between` runs after the poller first rests, and the poller is polled again.
    fn rest_after(
        answers: Vec<PollAnswer>,
        sender: &StopsSender,
        between: impl FnOnce(),
    ) -> (Vec<String>, Vec<Ack>) {
        let log = Log::default();
        let mut plane = script(answers, &log);
        let mut clock = Stalled(Arc::clone(&log));
        let mut ignore = |_| {};
        {
            let mut cx = Context::from_waker(Waker::noop());
            let mut polling = pin!(poll_state(&mut plane, &mut clock, sender, &mut ignore));
            assert!(polling.as_mut().poll(&mut cx).is_pending());
            log.lock().unwrap().push("rest".into());
            between();
            assert!(polling.as_mut().poll(&mut cx).is_pending());
        }
        let got = log.lock().unwrap().clone();
        (got, plane.acks)
    }

    #[test]
    fn an_acknowledgement_that_moves_polls_at_once_and_one_that_does_not_rests() {
        let (sender, _stops) = running();
        let (log, acks) = rest_after(vec![clear(2), clear(2)], &sender, || {});
        assert_eq!(log, ["poll", "poll", "sleep 5000ms", "rest"]);
        let ack = |received, generation| Ack {
            epoch: 7,
            received,
            applied: Applied::Through(generation),
        };
        assert_eq!(acks, [ack(1, 1), ack(2, 2)]);
    }

    #[test]
    fn an_acknowledgement_that_moves_when_the_work_ends_polls_then() {
        let (sender, stops) = running();
        let worked = stops.working(run_of(1));
        let (log, acks) = rest_after(
            vec![stopping(2, 1), stopping(2, 1), stopping(2, 1)],
            &sender,
            || drop(worked),
        );
        assert_eq!(
            log,
            [
                "poll",
                "poll",
                "sleep 5000ms",
                "rest",
                "poll",
                "sleep 5000ms"
            ]
        );
        let ack = |received, generation| Ack {
            epoch: 7,
            received,
            applied: Applied::Through(generation),
        };
        assert_eq!(acks, [ack(1, 1), ack(2, 1), ack(2, 2)]);
    }

    #[test]
    fn a_failed_poll_never_polls_early_however_the_acknowledgement_moves() {
        for failed in [
            PollAnswer::Refused,
            PollAnswer::Failed(PollFailure::Undecodable),
            PollAnswer::Failed(PollFailure::Timeout),
        ] {
            let (sender, stops) = stops();
            let worked = stops.working(run_of(1));
            sender.replace(state(1, vec![AgentResource::Task(run_of(1))]));
            let before = sender.ack();
            let (log, _) = rest_after(vec![failed.clone()], &sender, || drop(worked));
            assert_eq!(log, ["poll", "sleep 5000ms", "rest"], "{failed:?}");
            assert_ne!(sender.ack(), before, "{failed:?}");
        }
    }

    #[test]
    fn each_failure_names_its_class() {
        let got: Vec<_> = every_failure().iter().map(PollFailure::class).collect();
        assert_eq!(
            got,
            [
                "dial",
                "peer-certificate",
                "handshake",
                "timeout",
                "write",
                "closed",
                "undecodable",
                "refused-other"
            ]
        );
    }
}
