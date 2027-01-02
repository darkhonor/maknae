//! A person's helper's standing session on the component socket (#875): the connection is held
//! open, and the kernel's stop state that arrives on it is applied and acknowledged.
use maknae_proto::component::{ComponentReply, ComponentUp, COMPONENT_FRAME_MAX};
use maknae_proto::desired::{StandingDown, StandingUp};
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len};
use maknae_vault::framed::read_framed;
use maknae_vault::graph_hold::GraphHold;
use maknae_vault::standing::{serve_standing, Apply, Seat};
use maknae_vault::Crl;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

pub const BACKOFF_MIN: Duration = Duration::from_millis(100);
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// The bound on connecting, on writing one frame and on reading one frame's body.
pub const REPORT_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// What a stop state's frame is handed on as when it cannot be read.
const UNDECODABLE: [u8; 5] = [0, 0, 0, 1, 0xff];

pub type Say = Arc<dyn Fn(&str) + Send + Sync>;
/// Whether the component socket a connection reached is served by the kernel's account.
pub type Serves = Arc<dyn Fn(&UnixStream) -> std::io::Result<bool> + Send + Sync>;

/// A listener made by `uid`, or by root for it.
pub fn served_by(uid: u32) -> Serves {
    Arc::new(move |stream| maknae_io::peer_identity::listener_uid_is(stream, uid))
}

pub struct Standing {
    _task: crate::AbortOnDrop,
}

impl Standing {
    /// Connects to the component socket at `path` at once and holds the connection, applying
    /// the stop state the kernel sends on it through `apply`; must be called within a Tokio
    /// runtime. Each revocation list the kernel sends is installed in `crl`, and each policy
    /// graph in `graph`. A connection whose listener `serves` does not vouch for is closed before
    /// anything on it is read.
    pub fn connect(
        path: PathBuf,
        say: Say,
        apply: Arc<dyn Apply>,
        crl: Arc<Crl>,
        graph: Arc<GraphHold>,
        serves: Serves,
    ) -> Self {
        Self {
            _task: crate::AbortOnDrop::spawn(hold_forever(path, say, apply, crl, graph, serves)),
        }
    }
}

/// Journals the first connect failure after each connection the kernel spoke on, not every
/// retry.
async fn hold_forever(
    path: PathBuf,
    say: Say,
    apply: Arc<dyn Apply>,
    crl: Arc<Crl>,
    graph: Arc<GraphHold>,
    serves: Serves,
) {
    let seat = Arc::new(Seat::new());
    let mut backoff = BACKOFF_MIN;
    let mut journaled = false;
    loop {
        let connected = tokio::time::timeout(REPORT_IO_TIMEOUT, UnixStream::connect(&path)).await;
        let reached = match connected {
            Ok(Ok(stream)) => match serves(&stream) {
                Ok(true) => Ok(stream),
                Ok(false) => Err("another account serves it".to_string()),
                Err(e) => Err(format!("its server cannot be identified ({e})")),
            },
            Ok(Err(e)) => Err(format!("it cannot be connected to ({e})")),
            Err(_) => Err("it cannot be connected to (timed out)".to_string()),
        };
        let heard = match reached {
            Ok(stream) => hold(stream, &seat, &apply, &crl, &graph).await,
            Err(why) => {
                unconnected(&mut journaled, &say, &path, &why);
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
            "the stop state on {} cannot be received: {why}; retrying",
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

/// One connection, until it closes or its standing session ends. Whether the kernel sent anything.
async fn hold<S>(
    stream: S,
    seat: &Arc<Seat>,
    apply: &Arc<dyn Apply>,
    crl: &Arc<Crl>,
    graph: &Arc<GraphHold>,
) -> bool
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (session, member) = tokio::io::duplex(COMPONENT_FRAME_MAX);
    let _standing = {
        let (seat, apply) = (Arc::clone(seat), Arc::clone(apply));
        let (crl, graph) = (Arc::clone(crl), Arc::clone(graph));
        crate::AbortOnDrop::spawn(async move {
            serve_standing(member, &seat, apply, &crl, &graph, REPORT_IO_TIMEOUT).await;
        })
    };
    bridge(stream, session).await
}

/// Carries the kernel's frames to `session` and its answers back. Whether the kernel sent anything.
async fn bridge<S>(stream: S, session: DuplexStream) -> bool
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (from_kernel, mut to_kernel) = tokio::io::split(stream);
    let (from_session, to_session) = tokio::io::split(session);
    let heard = Arc::new(AtomicBool::new(false));
    let _reading =
        crate::AbortOnDrop::spawn(read_kernel(from_kernel, to_session, Arc::clone(&heard)));
    let (ups_in, mut ups) = mpsc::channel(4);
    let _answering = crate::AbortOnDrop::spawn(read_session(from_session, ups_in));
    while let Some(up) = ups.recv().await {
        let up = match up {
            StandingUp::Ack(ack) => ComponentUp::Ack(ack),
            StandingUp::Graph(report) => ComponentUp::Graph(report),
        };
        if !write_up(&mut to_kernel, &up).await {
            break;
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

/// The kernel's frames, each handed to the standing session. A frame that cannot be read is
/// handed on as one, and ends the reading; the session reads the end of the kernel's frames as
/// its close.
async fn read_kernel<R, W>(from_kernel: R, mut to_session: W, heard: Arc<AtomicBool>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward(from_kernel, &mut to_session, &heard).await;
    let _ = tokio::time::timeout(REPORT_IO_TIMEOUT, to_session.shutdown()).await;
}

async fn forward<R, W>(mut from_kernel: R, to_session: &mut W, heard: &AtomicBool)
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
            ComponentReply::State(state) => StandingDown::State(state),
            ComponentReply::Beat {
                epoch,
                generation,
                graph,
            } => StandingDown::Beat {
                epoch,
                generation,
                graph,
            },
            ComponentReply::GraphPart(part) => StandingDown::GraphPart(part),
            ComponentReply::CrlPart(part) => StandingDown::CrlPart(part),
        };
        let Ok(frame) = encode_frame(&standing) else {
            return;
        };
        if !write_bounded(to_session, &frame).await {
            return;
        }
    }
}

async fn read_session<R: AsyncRead + Unpin>(mut from_session: R, ups: mpsc::Sender<StandingUp>) {
    while let Ok(up) = read_framed::<StandingUp, _>(&mut from_session).await {
        if ups.send(up).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::suite::no_graph;
    use maknae_proto::component::COMPONENT_REPLY_MAX;
    use maknae_proto::desired::{
        self, Ack, Applied, ApplyFailure, CrlPart, GraphReport, GraphVersion, State, APPLY_WITHIN,
        CRL_PART_MAX,
    };
    use maknae_vault::framed::write_framed;
    use maknae_vault::standing::BoxFuture;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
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

        fn running(&self) -> Vec<desired::TaskRun> {
            Vec::new()
        }
    }

    fn fake() -> Arc<Fake> {
        Arc::default()
    }

    fn mine() -> Serves {
        served_by(maknae_io::effective_uid())
    }

    fn vouched() -> Serves {
        Arc::new(|_| Ok(true))
    }

    fn standing(path: PathBuf, say: Say) -> Standing {
        Standing::connect(path, say, fake(), Crl::none(), no_graph(), vouched())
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
        let Some(ComponentUp::Ack(ack)) = read_up(stream).await else {
            panic!("no ack")
        };
        ack
    }

    async fn quiet(stream: &mut UnixStream) -> bool {
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte))
            .await
            .is_err()
    }

    fn recording() -> (Say, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&lines);
        (
            Arc::new(move |l: &str| into.lock().unwrap().push(l.into())),
            lines,
        )
    }

    async fn accepted(listener: &UnixListener) -> UnixStream {
        let accepting = tokio::time::timeout(Duration::from_secs(10), listener.accept());
        accepting
            .await
            .expect("the standing session connects")
            .unwrap()
            .0
    }

    const BEAT: ComponentReply = ComponentReply::Beat {
        epoch: 9,
        generation: 0,
        graph: None,
    };

    #[tokio::test]
    async fn a_graph_part_and_the_beats_version_reach_the_session_and_a_report_reaches_the_kernel()
    {
        let (mut kernel, ours) = tokio::io::duplex(COMPONENT_REPLY_MAX);
        let (session, mut member) = tokio::io::duplex(COMPONENT_REPLY_MAX);
        let _bridging = crate::AbortOnDrop::spawn(async move {
            bridge(ours, session).await;
        });
        let version = GraphVersion::from([7; 48]);
        let part = CrlPart {
            index: 0,
            last: true,
            bytes: maknae_proto::Bytes::new(vec![0xa5; CRL_PART_MAX].into()),
        };
        let beat = ComponentReply::Beat {
            epoch: 9,
            generation: 1,
            graph: Some(version),
        };
        send_down(&mut kernel, &beat).await;
        send_down(&mut kernel, &ComponentReply::GraphPart(part.clone())).await;
        let mut carried = Vec::new();
        for _ in 0..2 {
            let down = read_framed::<StandingDown, _>(&mut member);
            let down = tokio::time::timeout(REPORT_IO_TIMEOUT, down).await;
            carried.push(down.expect("a frame").unwrap());
        }
        assert_eq!(
            carried,
            [
                StandingDown::Beat {
                    epoch: 9,
                    generation: 1,
                    graph: Some(version),
                },
                StandingDown::GraphPart(part),
            ]
        );
        let report = GraphReport {
            received: Some(version),
            applied: None,
        };
        let ack = Ack {
            epoch: 9,
            received: 1,
            applied: Applied::Through(1),
        };
        for up in [StandingUp::Graph(report), StandingUp::Ack(ack)] {
            write_framed(&mut member, &up).await.unwrap();
        }
        assert_eq!(read_up(&mut kernel).await, Some(ComponentUp::Graph(report)));
        assert_eq!(read_up(&mut kernel).await, Some(ComponentUp::Ack(ack)));
    }

    #[tokio::test]
    async fn a_persons_helper_holds_the_graph_the_kernel_sends() {
        let rig = crate::suite::rig();
        let name = maknae_proto::component::person_graph_name(maknae_io::effective_uid());
        let graph = GraphHold::new(rig.trust(), rig.trust_domain(), &name);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, lines) = recording();
        let _standing =
            Standing::connect(path, say, fake(), Crl::none(), Arc::clone(&graph), mine());
        let mut conn = accepted(&listener).await;
        let (whole, v) = rig.ca().kernel_graph(&name, rig.trust_domain(), 1, &[]);
        let beat = ComponentReply::Beat {
            epoch: 9,
            generation: 0,
            graph: Some(v),
        };
        send_down(&mut conn, &beat).await;
        read_ack(&mut conn).await;
        for part in (0..).map_while(|i| CrlPart::of(&whole, i)) {
            send_down(&mut conn, &ComponentReply::GraphPart(part)).await;
        }
        let held = GraphReport {
            received: Some(v),
            applied: Some(v),
        };
        assert_eq!(read_up(&mut conn).await, Some(ComponentUp::Graph(held)));
        assert_eq!(graph.valid().map(|g| g.component.clone()), Some(name));
        assert!(lines.lock().unwrap().is_empty());
    }

    async fn applied(stream: &mut UnixStream, generation: u64) -> Ack {
        send_down(stream, &ComponentReply::State(stop_state(generation))).await;
        loop {
            let ack = read_ack(stream).await;
            if ack.applied == Applied::Through(generation) {
                return ack;
            }
        }
    }

    #[test]
    fn the_bounds_are_pinned() {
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

    #[tokio::test(start_paused = true)]
    async fn unheard_connections_back_off_and_one_the_kernel_spoke_on_resets_the_delay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let _standing = standing(path, say);
        let mut at = Vec::new();
        for n in 0..12 {
            let mut conn = accepted(&listener).await;
            at.push(tokio::time::Instant::now());
            if n == 8 {
                send_down(&mut conn, &BEAT).await;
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
    async fn the_standing_session_holds_its_connection_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, lines) = recording();
        let _standing = standing(path, say);
        let mut conn = accepted(&listener).await;
        assert!(quiet(&mut conn).await, "open, and nothing sent");
        applied(&mut conn, 1).await;
        assert!(quiet(&mut conn).await, "still open after an answer");
        assert!(lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_persons_helper_given_a_list_refuses_an_obligation_signed_by_a_listed_leaf() {
        let rig = crate::suite::rig();
        let crl = Crl::none();
        let gate = rig.open_gate_revoking(Arc::clone(&crl)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, lines) = recording();
        let _standing = Standing::connect(path, say, fake(), Arc::clone(&crl), no_graph(), mine());
        let mut conn = accepted(&listener).await;
        applied(&mut conn, 1).await;
        let signed = rig.signed(1, None);
        let admit = |seq| {
            let reg = gate
                .register(
                    maknae_proto::LauncherId([1; 16]),
                    maknae_proto::LaunchSeq(seq),
                )
                .unwrap();
            let credentials = maknae_io::credential::LaunchCredentials::new(
                crate::invocation_of(&signed).unwrap().0,
            );
            gate.admit(&reg, &signed, &credentials, &Default::default(), None)
        };
        assert!(
            !matches!(admit(1), Err(crate::Refusal::BadSignature(_))),
            "the kernel's signature holds before the list names it"
        );
        let mut changed = crl.changed();
        let list = rig.listing_the_kernel();
        for part in (0..).map_while(|i| maknae_proto::desired::CrlPart::of(&list, i)) {
            send_down(&mut conn, &ComponentReply::CrlPart(part)).await;
        }
        tokio::time::timeout(REPORT_IO_TIMEOUT, changed.changed())
            .await
            .expect("the list is installed")
            .unwrap();
        assert!(matches!(admit(2), Err(crate::Refusal::BadSignature(_))));
        assert!(lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_a_listener_made_by_the_uid_or_root_is_served_by_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let stream = UnixStream::connect(&path).await.unwrap();
        let me = maknae_io::effective_uid();
        assert!(served_by(me)(&stream).unwrap());
        assert_eq!(served_by(me + 1)(&stream).unwrap(), me == 0);
    }

    #[tokio::test]
    async fn a_component_socket_another_account_serves_is_closed_unheard() {
        let rig = crate::suite::rig();
        let list = rig.listing_the_kernel();
        for (serves, why) in [
            (
                Arc::new(|_: &UnixStream| Ok(false)) as Serves,
                "another account serves it",
            ),
            (
                Arc::new(|_: &UnixStream| Err(std::io::Error::other("sentinel-913"))),
                "its server cannot be identified (sentinel-913)",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("component.sock");
            let listener = UnixListener::bind(&path).unwrap();
            let (say, lines) = recording();
            let (apply, crl) = (fake(), Crl::none());
            let _standing = Standing::connect(
                path.clone(),
                say,
                Arc::clone(&apply) as Arc<dyn Apply>,
                Arc::clone(&crl),
                no_graph(),
                serves,
            );
            let mut conn = accepted(&listener).await;
            let _ = conn
                .write_all(&encode_frame(&ComponentReply::State(stop_state(1))).unwrap())
                .await;
            for part in (0..).map_while(|i| maknae_proto::desired::CrlPart::of(&list, i)) {
                let _ = conn
                    .write_all(&encode_frame(&ComponentReply::CrlPart(part)).unwrap())
                    .await;
            }
            let mut rest = Vec::new();
            let closed = tokio::time::timeout(REPORT_IO_TIMEOUT, conn.read_to_end(&mut rest));
            assert!(
                closed.await.is_ok(),
                "{why}: the helper closes the connection"
            );
            assert!(rest.is_empty(), "{why}: and answers nothing");
            said_within(&lines, 1).await;
            assert!(apply.applied.lock().unwrap().is_empty(), "{why}");
            assert_eq!(crl.entries(), None, "{why}");
            assert_eq!(
                lines.lock().unwrap()[0],
                format!(
                    "the stop state on {} cannot be received: {why}; retrying",
                    path.display()
                )
            );
        }
    }

    #[tokio::test]
    async fn a_dropped_standing_session_reconnects_and_applies_the_next_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, lines) = recording();
        let apply = fake();
        let _standing = Standing::connect(
            path,
            say,
            Arc::clone(&apply) as Arc<dyn Apply>,
            Crl::none(),
            no_graph(),
            mine(),
        );
        let mut conn = accepted(&listener).await;
        applied(&mut conn, 1).await;
        drop(conn);
        let mut conn = accepted(&listener).await;
        applied(&mut conn, 2).await;
        assert_eq!(
            *apply.applied.lock().unwrap(),
            [stop_state(1), stop_state(2)]
        );
        assert_eq!(apply.stopped_all.load(Ordering::SeqCst), 0);
        assert!(lines.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_lost_ack_is_sent_again_on_the_next_beat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let _standing = standing(path, say);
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
                graph: None,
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
        let _standing = Standing::connect(
            path,
            say,
            Arc::clone(&apply) as Arc<dyn Apply>,
            Crl::none(),
            no_graph(),
            mine(),
        );
        for garbage in [
            vec![0, 0, 0, 2, 0xff, 0xff],
            u32::try_from(maknae_proto::component::COMPONENT_REPLY_MAX + 1)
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
                    code: ApplyFailure::Undecodable,
                    task: None,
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
        let _standing = Standing::connect(
            path,
            say,
            Arc::clone(&apply) as Arc<dyn Apply>,
            Crl::none(),
            no_graph(),
            mine(),
        );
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
        let apply = fake();
        apply.hang.store(true, Ordering::SeqCst);
        let seat = Arc::new(Seat::new());
        let (mut kernel, member) = tokio::io::duplex(4096);
        let applying: Arc<dyn Apply> = Arc::clone(&apply) as Arc<dyn Apply>;
        let holding =
            tokio::spawn(
                async move { hold(member, &seat, &applying, &Crl::none(), &no_graph()).await },
            );
        send_down(&mut kernel, &ComponentReply::State(stop_state(2))).await;
        assert_eq!(read_ack(&mut kernel).await.applied, Applied::Nothing);
        let began = tokio::time::Instant::now();
        let beat = ComponentReply::Beat {
            epoch: 9,
            generation: 2,
            graph: None,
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
            task: None,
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
    async fn a_dropped_standing_handle_closes_its_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("component.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (say, _) = recording();
        let standing = standing(path, say);
        let mut conn = accepted(&listener).await;
        applied(&mut conn, 1).await;
        drop(standing);
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(REPORT_IO_TIMEOUT / 2, conn.read_to_end(&mut rest));
        assert!(closed.await.is_ok(), "the session ended with its handle");
        assert!(rest.is_empty());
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
        let _standing = standing(path.clone(), say);
        said_within(&lines, 1).await;
        tokio::time::sleep(BACKOFF_MIN * 4).await;
        let first = format!(
            "the stop state on {} cannot be received: it cannot be connected to (",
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
        applied(&mut conn, 1).await;
        drop((conn, listener));
        std::fs::remove_file(&path).unwrap();
        said_within(&lines, 2).await;
        let said = lines.lock().unwrap().clone();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[1].starts_with(&first), "{said:?}");
    }
}
