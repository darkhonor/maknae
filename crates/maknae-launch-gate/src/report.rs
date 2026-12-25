//! A component's reporter (#772): what a launch helper or the runner tells `maknaed` about a
//! launch that did not start. Sending never waits: a report is queued, a background task delivers
//! it, and an unacknowledged report is sent again on the next connection. The queue is bounded,
//! and a report dropped from it is journaled with its text. The connection is held open, and the
//! kernel's stop state arrives on it (#875): it is applied beside the reports and acknowledged.
use maknae_proto::component::{
    ComponentEvent, ComponentReply, ComponentReport, ComponentUp, Resource, COMPONENT_FRAME_MAX,
};
use maknae_proto::desired::{Ack, StandingDown, StandingUp};
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len};
use maknae_vault::framed::read_framed;
use maknae_vault::standing::{serve_standing, Apply, Seat};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, Notify};

/// The unacknowledged reports a reporter holds; past it the oldest is dropped and journaled.
pub const REPORTS_HELD_MAX: usize = 64;
pub const BACKOFF_MIN: Duration = Duration::from_millis(100);
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// The bound on connecting, on writing one frame and on reading one frame's body.
pub const REPORT_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// What a stop state's frame is handed on as when it cannot be read.
const UNDECODABLE: [u8; 5] = [0, 0, 0, 1, 0xff];

pub type Say = Arc<dyn Fn(&str) + Send + Sync>;

struct Held {
    next_seq: u64,
    pending: VecDeque<ComponentReport>,
}

/// Reports are queued and removed whole under one lock hold, so a holder that panicked leaves
/// the queue valid and the lock is recovered.
struct Shared {
    held: Mutex<Held>,
    queued: Notify,
}

impl Shared {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct Reporter {
    shared: Arc<Shared>,
    say: Say,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Reporter {
    fn drop(&mut self) {
        self.task.abort();
        let pending = std::mem::take(&mut self.shared.held().pending);
        for gone in &pending {
            (self.say)(&dropped(gone));
        }
    }
}

/// The journal line for a report dropped unsent.
pub fn dropped(report: &ComponentReport) -> String {
    let Resource::Launch(invocation) = report.resource;
    let ComponentEvent::LaunchNotStarted { code, cause } = &report.body;
    let text = match cause {
        maknae_proto::component::NotStartedCause::Confine { reason } => reason.as_str(),
        maknae_proto::component::NotStartedCause::Runtime { stderr, .. } => stderr.as_str(),
    };
    format!(
        "launch {}: report {} ({}, {}) dropped unsent: {text}",
        invocation.to_hex(),
        report.seq,
        code.as_str(),
        cause.kind()
    )
}

impl Reporter {
    /// Connects to the component socket at `path` at once and holds the connection, applying
    /// the stop state the kernel sends on it through `apply`; must be called within a Tokio
    /// runtime.
    pub fn connect(path: PathBuf, say: Say, apply: Arc<dyn Apply>) -> Self {
        let shared = Arc::new(Shared {
            held: Mutex::new(Held {
                next_seq: 1,
                pending: VecDeque::new(),
            }),
            queued: Notify::new(),
        });
        let task = tokio::spawn(hold_forever(
            path,
            Arc::clone(&shared),
            Arc::clone(&say),
            apply,
        ));
        Self { shared, say, task }
    }

    /// Queues `report` under the reporter's next seq, which replaces the one it carries.
    pub fn send(&self, mut report: ComponentReport) {
        let dropped_report = {
            let mut held = self.shared.held();
            report.seq = held.next_seq;
            held.next_seq += 1;
            held.pending.push_back(report);
            (held.pending.len() > REPORTS_HELD_MAX)
                .then(|| held.pending.pop_front())
                .flatten()
        };
        if let Some(gone) = dropped_report {
            (self.say)(&dropped(&gone));
        }
        self.shared.queued.notify_one();
    }

    /// The reports not yet acknowledged, oldest first.
    pub fn unacknowledged(&self) -> Vec<ComponentReport> {
        self.shared.held().pending.iter().cloned().collect()
    }
}

/// Journals the first connect failure after each connection the kernel spoke on, not every
/// retry.
async fn hold_forever(path: PathBuf, shared: Arc<Shared>, say: Say, apply: Arc<dyn Apply>) {
    let seat = Arc::new(Seat::new());
    let mut backoff = BACKOFF_MIN;
    let mut journaled = false;
    loop {
        let heard = match tokio::time::timeout(REPORT_IO_TIMEOUT, UnixStream::connect(&path)).await
        {
            Ok(Ok(stream)) => hold(stream, &shared, &seat, &apply).await,
            Ok(Err(e)) => {
                unconnected(&mut journaled, &say, &path, &e.to_string());
                false
            }
            Err(_) => {
                unconnected(&mut journaled, &say, &path, "timed out");
                false
            }
        };
        if heard {
            backoff = BACKOFF_MIN;
            journaled = false;
        }
        tokio::time::sleep(backoff).await;
        if !heard {
            backoff = next_backoff(backoff);
        }
    }
}

fn unconnected(journaled: &mut bool, say: &Say, path: &std::path::Path, why: &str) {
    if !std::mem::replace(journaled, true) {
        say(&format!(
            "reports to {} cannot be delivered: it cannot be connected to ({why}); retrying",
            path.display()
        ));
    }
}

fn next_backoff(backoff: Duration) -> Duration {
    (backoff * 2).min(BACKOFF_MAX)
}

async fn write_up<W: AsyncWrite + Unpin>(w: &mut W, up: &ComponentUp) -> bool {
    let Ok(frame) = encode_frame(up) else {
        return false;
    };
    matches!(
        tokio::time::timeout(REPORT_IO_TIMEOUT, w.write_all(&frame)).await,
        Ok(Ok(()))
    )
}

/// One connection, until it closes or its standing session ends: every report not yet sent on
/// it, then each newly queued, and each of the session's acks. Whether the kernel sent anything.
async fn hold<S>(stream: S, shared: &Arc<Shared>, seat: &Arc<Seat>, apply: &Arc<dyn Apply>) -> bool
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (from_kernel, mut to_kernel) = tokio::io::split(stream);
    let (session, member) = tokio::io::duplex(COMPONENT_FRAME_MAX);
    let (from_session, to_session) = tokio::io::split(session);
    let heard = Arc::new(AtomicBool::new(false));
    let _standing = {
        let (seat, apply) = (Arc::clone(seat), Arc::clone(apply));
        crate::AbortOnDrop::spawn(async move {
            serve_standing(member, &seat, apply, REPORT_IO_TIMEOUT).await;
        })
    };
    let _reading = crate::AbortOnDrop::spawn(read_kernel(
        from_kernel,
        to_session,
        Arc::clone(shared),
        Arc::clone(&heard),
    ));
    let (acks_in, mut acks) = mpsc::channel(4);
    let _answering = crate::AbortOnDrop::spawn(read_acks(from_session, acks_in));
    let mut sent_through = 0;
    loop {
        let unsent: Vec<ComponentReport> = shared
            .held()
            .pending
            .iter()
            .filter(|r| r.seq > sent_through)
            .cloned()
            .collect();
        for report in unsent {
            let seq = report.seq;
            if !write_up(&mut to_kernel, &ComponentUp::Report(report)).await {
                return heard.load(Ordering::SeqCst);
            }
            sent_through = seq;
        }
        tokio::select! {
            ack = acks.recv() => match ack {
                Some(ack) => {
                    if !write_up(&mut to_kernel, &ComponentUp::Ack(ack)).await {
                        break;
                    }
                }
                None => break,
            },
            () = shared.queued.notified() => {}
        }
    }
    heard.load(Ordering::SeqCst)
}

enum Down {
    Reply(ComponentReply),
    Undecodable,
    Closed,
}

async fn read_down<R: AsyncRead + Unpin>(r: &mut R) -> Down {
    let mut prefix = [0u8; 4];
    if r.read_exact(&mut prefix).await.is_err() {
        return Down::Closed;
    }
    let Ok(len) = frame_len::<ComponentReply>(prefix) else {
        return Down::Undecodable;
    };
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&prefix);
    match tokio::time::timeout(REPORT_IO_TIMEOUT, r.read_exact(&mut frame[4..])).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) | Err(_) => return Down::Closed,
    }
    match decode_frame::<ComponentReply>(&frame) {
        Ok(reply) => Down::Reply(reply),
        Err(_) => Down::Undecodable,
    }
}

async fn write_bounded<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(REPORT_IO_TIMEOUT, w.write_all(frame)).await,
        Ok(Ok(()))
    )
}

/// The kernel's frames: `Received` retires reports, and a stop state or a beat is handed to the
/// standing session. A frame that cannot be read is handed on as one, and ends the reading; the
/// session reads the end of the kernel's frames as its close.
async fn read_kernel<R, W>(
    from_kernel: R,
    mut to_session: W,
    shared: Arc<Shared>,
    heard: Arc<AtomicBool>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward(from_kernel, &mut to_session, &shared, &heard).await;
    let _ = tokio::time::timeout(REPORT_IO_TIMEOUT, to_session.shutdown()).await;
}

async fn forward<R, W>(mut from_kernel: R, to_session: &mut W, shared: &Shared, heard: &AtomicBool)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let down = match read_down(&mut from_kernel).await {
            Down::Closed => return,
            Down::Undecodable => {
                write_bounded(to_session, &UNDECODABLE).await;
                return;
            }
            Down::Reply(reply) => reply,
        };
        heard.store(true, Ordering::SeqCst);
        let standing = match down {
            ComponentReply::Received { through } => {
                shared.held().pending.retain(|r| r.seq > through);
                continue;
            }
            ComponentReply::State(state) => StandingDown::State(state),
            ComponentReply::Beat { epoch, generation } => StandingDown::Beat { epoch, generation },
        };
        let Ok(frame) = encode_frame(&standing) else {
            return;
        };
        if !write_bounded(to_session, &frame).await {
            return;
        }
    }
}

async fn read_acks<R: AsyncRead + Unpin>(mut from_session: R, acks: mpsc::Sender<Ack>) {
    while let Ok(StandingUp::Ack(ack)) = read_framed::<StandingUp, _>(&mut from_session).await {
        if acks.send(ack).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_proto::component::{NotStartedCause, ReportText, RuntimeStep};
    use maknae_proto::desired::{self, Applied, ApplyFailure, State, APPLY_WITHIN};
    use maknae_proto::launch_wire::LaunchRefusalCode;
    use maknae_proto::InvocationId;
    use maknae_vault::standing::BoxFuture;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::UnixListener;

    #[derive(Default)]
    struct Fake {
        applied: Mutex<Vec<State<desired::Resource>>>,
        stopped_all: AtomicUsize,
        hang: AtomicBool,
        settled: AtomicBool,
    }

    impl Apply for Fake {
        fn apply(
            &self,
            state: State<desired::Resource>,
        ) -> BoxFuture<'_, Result<(), ApplyFailure>> {
            self.applied.lock().unwrap().push(state);
            let hang = self.hang.load(Ordering::SeqCst);
            Box::pin(async move {
                if hang {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }

        fn settled(&self) -> bool {
            self.settled.load(Ordering::SeqCst)
        }

        fn stop_everything(&self) -> BoxFuture<'_, ()> {
            self.stopped_all.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }
    }

    fn fake() -> Arc<Fake> {
        Arc::default()
    }

    fn reporter(path: PathBuf, say: Say) -> Reporter {
        Reporter::connect(path, say, fake())
    }

    fn stop_state(generation: u64) -> State<desired::Resource> {
        State {
            epoch: 9,
            generation,
            stopped: vec![desired::Resource::User(1001)],
        }
    }

    async fn send_down<W: AsyncWrite + Unpin>(stream: &mut W, reply: &ComponentReply) {
        stream
            .write_all(&encode_frame(reply).unwrap())
            .await
            .unwrap();
    }

    async fn read_up<R: AsyncRead + Unpin>(stream: &mut R) -> Option<ComponentUp> {
        let mut prefix = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut prefix))
            .await
            .ok()?
            .ok()?;
        let len = frame_len::<ComponentUp>(prefix).ok()?;
        let mut frame = vec![0u8; 4 + len];
        frame[..4].copy_from_slice(&prefix);
        stream.read_exact(&mut frame[4..]).await.ok()?;
        decode_frame::<ComponentUp>(&frame).ok()
    }

    async fn read_ack<R: AsyncRead + Unpin>(stream: &mut R) -> Ack {
        match read_up(stream).await {
            Some(ComponentUp::Ack(ack)) => ack,
            other => panic!("not an ack: {other:?}"),
        }
    }

    async fn quiet(stream: &mut UnixStream) -> bool {
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte))
            .await
            .is_err()
    }

    fn report(n: u8) -> ComponentReport {
        ComponentReport {
            seq: 0,
            resource: Resource::Launch(InvocationId([n; 16])),
            body: ComponentEvent::LaunchNotStarted {
                code: LaunchRefusalCode::Runtime,
                cause: NotStartedCause::Runtime {
                    step: RuntimeStep::Create,
                    stderr: ReportText::from_tail(format!("sentinel-848-{n}").as_bytes()),
                },
            },
        }
    }

    fn recording() -> (Say, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&lines);
        (
            Arc::new(move |l: &str| into.lock().unwrap().push(l.into())),
            lines,
        )
    }

    async fn read_report(stream: &mut UnixStream) -> Option<ComponentReport> {
        match read_up(stream).await? {
            ComponentUp::Report(report) => Some(report),
            ComponentUp::Ack(ack) => panic!("an ack where a report was due: {ack:?}"),
        }
    }

    async fn accepted(listener: &UnixListener) -> UnixStream {
        let accepting = tokio::time::timeout(Duration::from_secs(10), listener.accept());
        accepting.await.expect("the reporter connects").unwrap().0
    }

    async fn ack(stream: &mut UnixStream, through: u64) {
        let frame = encode_frame(&ComponentReply::Received { through }).unwrap();
        stream.write_all(&frame).await.unwrap();
    }

    fn seqs(reporter: &Reporter) -> Vec<u64> {
        reporter.unacknowledged().iter().map(|r| r.seq).collect()
    }

    async fn settled(reporter: &Reporter) {
        for _ in 0..200 {
            if reporter.unacknowledged().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("still held: {:?}", seqs(reporter));
    }

    #[test]
    fn the_bounds_are_pinned() {
        assert_eq!(REPORTS_HELD_MAX, 64);
        assert_eq!(BACKOFF_MIN, Duration::from_millis(100));
        assert_eq!(BACKOFF_MAX, Duration::from_secs(5));
        assert_eq!(REPORT_IO_TIMEOUT, Duration::from_secs(5));
    }

    #[test]
    fn the_backoff_doubles_up_to_its_bound() {
        assert_eq!(next_backoff(BACKOFF_MIN), Duration::from_millis(200));
        assert_eq!(next_backoff(Duration::from_secs(2)), Duration::from_secs(4));
        assert_eq!(next_backoff(Duration::from_secs(4)), BACKOFF_MAX);
        assert_eq!(next_backoff(BACKOFF_MAX), BACKOFF_MAX);
    }

    #[tokio::test]
    async fn the_reporter_keeps_at_most_64_and_journals_each_drop() {
        let dir = tempfile::tempdir().unwrap();
        let (say, lines) = recording();
        let reporter = reporter(dir.path().join("absent.sock"), say);
        for n in 0..70u8 {
            reporter.send(report(n));
        }
        let held = seqs(&reporter);
        assert_eq!(held.len(), REPORTS_HELD_MAX);
        assert_eq!(held.first(), Some(&7));
        assert_eq!(held.last(), Some(&70));
        let lines: Vec<String> = lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("dropped unsent"))
            .cloned()
            .collect();
        assert_eq!(lines.len(), 6);
        assert_eq!(
            lines[0],
            format!(
                "launch {}: report 1 (runtime, runtime) dropped unsent: sentinel-848-0",
                InvocationId([0; 16]).to_hex()
            )
        );
        assert!(lines[5].contains("report 6 ") && lines[5].ends_with("sentinel-848-5"));
    }

    #[tokio::test]
    async fn a_confine_drop_names_its_reason() {
        let mut r = report(9);
        r.seq = 4;
        r.body = ComponentEvent::LaunchNotStarted {
            code: LaunchRefusalCode::Confine,
            cause: NotStartedCause::Confine {
                reason: ReportText::scrub(b"sentinel-848-confine"),
            },
        };
        assert_eq!(
            dropped(&r),
            format!(
                "launch {}: report 4 (confine, confine) dropped unsent: sentinel-848-confine",
                InvocationId([9; 16]).to_hex()
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unheard_connections_back_off_and_one_the_kernel_spoke_on_resets_the_delay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let _reporter = reporter(path, say);
        let mut at = Vec::new();
        for n in 0..12 {
            let mut conn = accepted(&listener).await;
            at.push(tokio::time::Instant::now());
            if n == 8 {
                send_down(&mut conn, &ComponentReply::Received { through: 0 }).await;
            }
        }
        let gaps: Vec<u64> = at
            .windows(2)
            .map(|w| u64::try_from((w[1] - w[0]).as_millis()).unwrap())
            .collect();
        assert_eq!(
            (BACKOFF_MIN, BACKOFF_MAX),
            (Duration::from_millis(100), Duration::from_secs(5))
        );
        assert_eq!(
            gaps,
            [100, 200, 400, 800, 1600, 3200, 5000, 5000, 100, 100, 200]
        );
    }

    #[tokio::test]
    async fn the_reporter_holds_its_connection_open_with_nothing_to_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, lines) = recording();
        let _reporter = reporter(path, say);
        let mut conn = accepted(&listener).await;
        assert!(quiet(&mut conn).await, "open, and nothing sent");
        send_down(&mut conn, &ComponentReply::Received { through: 0 }).await;
        assert!(quiet(&mut conn).await, "still open after an answer");
        assert!(lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_state_frame_is_applied_while_reports_are_queued() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let apply = fake();
        let reporter = Reporter::connect(path, say, Arc::clone(&apply) as Arc<dyn Apply>);
        reporter.send(report(1));
        let mut conn = accepted(&listener).await;
        assert_eq!(read_report(&mut conn).await.unwrap().seq, 1);
        send_down(&mut conn, &ComponentReply::State(stop_state(1))).await;
        let first = read_ack(&mut conn).await;
        assert_eq!((first.epoch, first.received), (9, 1));
        let mut last = first;
        while last.applied != Applied::Through(1) {
            last = read_ack(&mut conn).await;
        }
        assert_eq!(*apply.applied.lock().unwrap(), [stop_state(1)]);
        assert_eq!(seqs(&reporter), [1], "the report is still held");
        reporter.send(report(2));
        assert_eq!(read_report(&mut conn).await.unwrap().seq, 2);
        ack(&mut conn, 2).await;
        settled(&reporter).await;
    }

    #[tokio::test]
    async fn a_lost_ack_is_sent_again_on_the_next_beat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let _reporter = reporter(path, say);
        let mut conn = accepted(&listener).await;
        send_down(&mut conn, &ComponentReply::State(stop_state(4))).await;
        let mut last = read_ack(&mut conn).await;
        while last.applied != Applied::Through(4) {
            last = read_ack(&mut conn).await;
        }
        for _ in 0..2 {
            let beat = ComponentReply::Beat {
                epoch: 9,
                generation: 4,
            };
            send_down(&mut conn, &beat).await;
            assert_eq!(read_ack(&mut conn).await, last);
        }
    }

    #[tokio::test]
    async fn an_undecodable_frame_stops_everything() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let apply = fake();
        let _reporter = Reporter::connect(path, say, Arc::clone(&apply) as Arc<dyn Apply>);
        for garbage in [
            vec![0, 0, 0, 2, 0xff, 0xff],
            u32::try_from(COMPONENT_FRAME_MAX + 1)
                .unwrap()
                .to_be_bytes()
                .to_vec(),
        ] {
            let mut conn = accepted(&listener).await;
            send_down(&mut conn, &ComponentReply::State(stop_state(1))).await;
            let mut last = read_ack(&mut conn).await;
            while last.applied != Applied::Through(1) {
                last = read_ack(&mut conn).await;
            }
            let before = apply.stopped_all.load(Ordering::SeqCst);
            conn.write_all(&garbage).await.unwrap();
            let failed = read_ack(&mut conn).await;
            assert_eq!(
                failed.applied,
                Applied::Failed {
                    generation: 1,
                    code: ApplyFailure::Undecodable
                }
            );
            assert_eq!(apply.stopped_all.load(Ordering::SeqCst), before + 1);
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut rest))
                .await
                .expect("the connection ends")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn after_an_undecodable_frame_the_state_sent_again_is_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let apply = fake();
        let _reporter = Reporter::connect(path, say, Arc::clone(&apply) as Arc<dyn Apply>);
        let mut conn = accepted(&listener).await;
        send_down(&mut conn, &ComponentReply::State(stop_state(1))).await;
        let mut last = read_ack(&mut conn).await;
        while last.applied != Applied::Through(1) {
            last = read_ack(&mut conn).await;
        }
        conn.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
        read_ack(&mut conn).await;
        drop(conn);
        let mut conn = accepted(&listener).await;
        send_down(&mut conn, &ComponentReply::State(stop_state(1))).await;
        let mut last = read_ack(&mut conn).await;
        while last.applied != Applied::Through(1) {
            last = read_ack(&mut conn).await;
        }
        assert_eq!(last.epoch, 9);
        assert_eq!(
            *apply.applied.lock().unwrap(),
            [stop_state(1), stop_state(1)],
            "the same state is applied whole again"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_still_running_stop_is_answered_again_on_each_beat() {
        let shared = Arc::new(Shared {
            held: Mutex::new(Held {
                next_seq: 1,
                pending: VecDeque::new(),
            }),
            queued: Notify::new(),
        });
        let apply = fake();
        apply.hang.store(true, Ordering::SeqCst);
        let seat = Arc::new(Seat::new());
        let (mut kernel, member) = tokio::io::duplex(4096);
        let applying: Arc<dyn Apply> = Arc::clone(&apply) as Arc<dyn Apply>;
        let holding = tokio::spawn(async move { hold(member, &shared, &seat, &applying).await });
        send_down(&mut kernel, &ComponentReply::State(stop_state(2))).await;
        assert_eq!(read_ack(&mut kernel).await.applied, Applied::Nothing);
        let began = tokio::time::Instant::now();
        let beat = ComponentReply::Beat {
            epoch: 9,
            generation: 2,
        };
        let between = Duration::from_secs(7);
        for _ in 0..4 {
            tokio::time::sleep(between).await;
            send_down(&mut kernel, &beat).await;
            assert_eq!(read_ack(&mut kernel).await.applied, Applied::Nothing);
        }
        tokio::time::sleep(between).await;
        send_down(&mut kernel, &beat).await;
        let still = Applied::Failed {
            generation: 2,
            code: ApplyFailure::StillRunning,
        };
        assert_eq!(read_ack(&mut kernel).await.applied, still, "at its bound");
        assert!(began.elapsed() >= APPLY_WITHIN);
        assert_eq!(
            read_ack(&mut kernel).await.applied,
            still,
            "the beat's answer"
        );
        tokio::time::sleep(between).await;
        send_down(&mut kernel, &beat).await;
        assert_eq!(read_ack(&mut kernel).await.applied, still, "asked again");
        apply.settled.store(true, Ordering::SeqCst);
        tokio::time::sleep(between).await;
        send_down(&mut kernel, &beat).await;
        assert_eq!(read_ack(&mut kernel).await.applied, Applied::Through(2));
        drop(kernel);
        assert!(holding.await.unwrap(), "the kernel was heard");
    }

    #[tokio::test]
    async fn received_acknowledges_through_the_highest_seq() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let reporter = reporter(path, say);
        reporter.send(report(1));
        reporter.send(report(2));
        let mut conn = accepted(&listener).await;
        let first = read_report(&mut conn).await.unwrap();
        let second = read_report(&mut conn).await.unwrap();
        assert_eq!((first.seq, second.seq), (1, 2));
        assert_eq!(first.resource, Resource::Launch(InvocationId([1; 16])));
        ack(&mut conn, 1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(seqs(&reporter), [2]);
        ack(&mut conn, 2).await;
        settled(&reporter).await;
        assert!(
            quiet(&mut conn).await,
            "nothing held: the connection stays open"
        );
    }

    #[tokio::test]
    async fn a_dropped_reporter_stops_delivering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let reporter = reporter(path, say);
        reporter.send(report(1));
        let mut conn = accepted(&listener).await;
        assert_eq!(read_report(&mut conn).await.unwrap().seq, 1);
        drop(reporter);
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(REPORT_IO_TIMEOUT / 2, conn.read_to_end(&mut rest));
        assert!(
            closed.await.is_ok(),
            "the delivery task ended with its reporter"
        );
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn a_dropped_reporter_journals_each_report_it_still_holds() {
        let dir = tempfile::tempdir().unwrap();
        let (say, lines) = recording();
        let reporter = reporter(dir.path().join("absent.sock"), say);
        reporter.send(report(1));
        reporter.send(report(2));
        drop(reporter);
        let dropped: Vec<String> = lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("dropped unsent"))
            .cloned()
            .collect();
        assert_eq!(
            dropped,
            [1u8, 2].map(|n| format!(
                "launch {}: report {n} (runtime, runtime) dropped unsent: sentinel-848-{n}",
                InvocationId([n; 16]).to_hex()
            ))
        );
    }

    async fn said_within(lines: &Mutex<Vec<String>>, n: usize) {
        for _ in 0..500 {
            if lines.lock().unwrap().len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("said {:?}, not {n} lines", lines.lock().unwrap());
    }

    #[tokio::test]
    async fn the_first_failed_connect_of_each_backoff_run_is_journaled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let (say, lines) = recording();
        let reporter = reporter(path.clone(), say);
        reporter.send(report(1));
        said_within(&lines, 1).await;
        tokio::time::sleep(BACKOFF_MIN * 4).await;
        let first = format!(
            "reports to {} cannot be delivered: it cannot be connected to (",
            path.display()
        );
        {
            let said = lines.lock().unwrap();
            assert_eq!(said.len(), 1, "one line per backoff run: {said:?}");
            assert!(said[0].starts_with(&first), "{said:?}");
            assert!(said[0].ends_with("); retrying"), "{said:?}");
        }
        let listener = UnixListener::bind(&path).unwrap();
        let mut conn = accepted(&listener).await;
        assert_eq!(read_report(&mut conn).await.unwrap().seq, 1);
        ack(&mut conn, 1).await;
        settled(&reporter).await;
        drop((conn, listener));
        std::fs::remove_file(&path).unwrap();
        reporter.send(report(2));
        said_within(&lines, 2).await;
        let said = lines.lock().unwrap().clone();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[1].starts_with(&first), "{said:?}");
    }

    #[tokio::test]
    async fn the_reporter_resends_unacknowledged_reports_on_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, lines) = recording();
        let reporter = reporter(path, say);
        reporter.send(report(1));
        let mut conn = accepted(&listener).await;
        assert_eq!(read_report(&mut conn).await.unwrap().seq, 1);
        drop(conn);
        let mut conn = accepted(&listener).await;
        let again = read_report(&mut conn).await.unwrap();
        assert_eq!(again.seq, 1);
        assert_eq!(again.resource, Resource::Launch(InvocationId([1; 16])));
        ack(&mut conn, 1).await;
        settled(&reporter).await;
        reporter.send(report(2));
        assert_eq!(
            read_report(&mut conn).await.unwrap().seq,
            2,
            "on the held connection"
        );
        ack(&mut conn, 2).await;
        settled(&reporter).await;
        assert!(lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sending_never_waits_on_an_absent_socket() {
        let dir = tempfile::tempdir().unwrap();
        let (say, _) = recording();
        let reporter = reporter(dir.path().join("absent.sock"), say);
        let sent = tokio::time::timeout(Duration::from_millis(100), async {
            reporter.send(report(1));
        })
        .await;
        assert!(sent.is_ok());
        assert_eq!(seqs(&reporter), [1]);
    }
}
