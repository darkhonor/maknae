//! A component's reporter (#772): what a launch helper or the runner tells `maknaed` about a
//! launch that did not start. Sending never waits: a report is queued, a background task delivers
//! it, and an unacknowledged report is sent again on the next connection. The queue is bounded,
//! and a report dropped from it is journaled with its text.
use maknae_proto::component::{ComponentEvent, ComponentReply, ComponentReport, Resource};
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Notify;

/// The unacknowledged reports a reporter holds; past it the oldest is dropped and journaled.
pub const REPORTS_HELD_MAX: usize = 64;
pub const BACKOFF_MIN: Duration = Duration::from_millis(100);
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// The bound on connecting, on writing one report and on reading one reply.
pub const REPORT_IO_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// Starts delivering to the component socket at `path`; must be called within a Tokio
    /// runtime. Nothing is connected until a report is queued.
    pub fn connect(path: PathBuf, say: Say) -> Self {
        let shared = Arc::new(Shared {
            held: Mutex::new(Held {
                next_seq: 1,
                pending: VecDeque::new(),
            }),
            queued: Notify::new(),
        });
        let task = tokio::spawn(deliver_forever(path, Arc::clone(&shared), Arc::clone(&say)));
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

/// Journals the first connect failure after each delivery, not every retry.
async fn deliver_forever(path: PathBuf, shared: Arc<Shared>, say: Say) {
    let mut backoff = BACKOFF_MIN;
    let mut journaled = false;
    loop {
        while shared.held().pending.is_empty() {
            shared.queued.notified().await;
        }
        let delivered =
            match tokio::time::timeout(REPORT_IO_TIMEOUT, UnixStream::connect(&path)).await {
                Ok(Ok(stream)) => deliver(stream, &shared).await,
                Ok(Err(e)) => {
                    unconnected(&mut journaled, &say, &path, &e.to_string());
                    false
                }
                Err(_) => {
                    unconnected(&mut journaled, &say, &path, "timed out");
                    false
                }
            };
        if delivered {
            backoff = BACKOFF_MIN;
            journaled = false;
            continue;
        }
        tokio::time::sleep(backoff).await;
        backoff = next_backoff(backoff);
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

/// Sends every queued report and reads acknowledgements until nothing is held. `false` when the
/// connection ended with a report still held.
async fn deliver(mut stream: UnixStream, shared: &Shared) -> bool {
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
            let Ok(frame) = encode_frame(&report) else {
                return false;
            };
            match tokio::time::timeout(REPORT_IO_TIMEOUT, stream.write_all(&frame)).await {
                Ok(Ok(())) => sent_through = report.seq,
                Ok(Err(_)) | Err(_) => return false,
            }
        }
        if shared.held().pending.is_empty() {
            return true;
        }
        match tokio::time::timeout(REPORT_IO_TIMEOUT, read_reply(&mut stream)).await {
            Ok(Some(ComponentReply::Received { through })) => {
                shared.held().pending.retain(|r| r.seq > through);
            }
            Ok(Some(ComponentReply::State(_) | ComponentReply::Beat { .. }))
            | Ok(None)
            | Err(_) => return false,
        }
    }
}

async fn read_reply(stream: &mut UnixStream) -> Option<ComponentReply> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await.ok()?;
    let len = frame_len::<ComponentReply>(prefix).ok()?;
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut frame[4..]).await.ok()?;
    decode_frame::<ComponentReply>(&frame).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::component::{NotStartedCause, ReportText, RuntimeStep};
    use maknae_proto::launch_wire::LaunchRefusalCode;
    use maknae_proto::InvocationId;
    use tokio::net::UnixListener;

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
        let mut prefix = [0u8; 4];
        stream.read_exact(&mut prefix).await.ok()?;
        let len = frame_len::<ComponentReport>(prefix).ok()?;
        let mut frame = vec![0u8; 4 + len];
        frame[..4].copy_from_slice(&prefix);
        stream.read_exact(&mut frame[4..]).await.ok()?;
        decode_frame::<ComponentReport>(&frame).ok()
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
        let reporter = Reporter::connect(dir.path().join("absent.sock"), say);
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

    #[tokio::test]
    async fn a_state_or_a_beat_ends_the_connection_with_the_report_still_held() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let reporter = Reporter::connect(path, say);
        reporter.send(report(1));
        let unserved = [
            ComponentReply::State(maknae_proto::desired::State {
                epoch: 1,
                generation: 1,
                stopped: vec![maknae_proto::desired::Resource::Site],
            }),
            ComponentReply::Beat {
                epoch: 1,
                generation: 1,
            },
        ];
        for reply in unserved {
            let mut conn = accepted(&listener).await;
            assert_eq!(read_report(&mut conn).await.unwrap().seq, 1);
            conn.write_all(&encode_frame(&reply).unwrap())
                .await
                .unwrap();
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut rest))
                .await
                .expect("the connection ends")
                .unwrap();
            assert_eq!(seqs(&reporter), [1]);
        }
    }

    #[tokio::test]
    async fn received_acknowledges_through_the_highest_seq() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let reporter = Reporter::connect(path, say);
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
        let mut rest = Vec::new();
        conn.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "nothing held: the connection is closed");
    }

    #[tokio::test]
    async fn a_dropped_reporter_stops_delivering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let reporter = Reporter::connect(path, say);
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
        let reporter = Reporter::connect(dir.path().join("absent.sock"), say);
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
        let reporter = Reporter::connect(path.clone(), say);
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
        let reporter = Reporter::connect(path, say);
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
        let mut conn = accepted(&listener).await;
        assert_eq!(read_report(&mut conn).await.unwrap().seq, 2);
        ack(&mut conn, 2).await;
        settled(&reporter).await;
        assert!(lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sending_never_waits_on_an_absent_socket() {
        let dir = tempfile::tempdir().unwrap();
        let (say, _) = recording();
        let reporter = Reporter::connect(dir.path().join("absent.sock"), say);
        let sent = tokio::time::timeout(Duration::from_millis(100), async {
            reporter.send(report(1));
        })
        .await;
        assert!(sent.is_ok());
        assert_eq!(seqs(&reporter), [1]);
    }
}
