//! The agent's control-channel client (#746, #772, #875): one held session to the control
//! socket, polled for the agent's state with what it has read and applied. A `Ring` from the
//! kernel only wakes the poller; the state comes in poll replies alone, mapped by
//! `maknae_agent::notice::read_reply`.
use crate::plane::Dial;
use crate::send::class_wait;
use maknae_agent::notice::{read_reply, AckSource, ControlPlane, PollAnswer, PollFailure};
use maknae_config::TransportConfig;
use maknae_proto::desired::{AgentResource, State};
use maknae_proto::{
    control_state_cap, decode_control_down, encode_control_request, read_next_frame_zeroizing,
    write_frame, ControlDown, ControlRequest, ControlVerb, FrameCaps, FrameClass, ProtoError,
    ProtoFrameError, StateResponse, CONTROL_POLL_EVERY, PROTOCOL_VERSION,
};
use maknae_vault::standing::take_part;
use maknae_vault::{Crl, CrlParts};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

pub const RECONNECT_FIRST: Duration = Duration::from_millis(100);
pub const RECONNECT_MAX: Duration = Duration::from_secs(5);

enum Down {
    State(StateResponse),
    Ring,
    Undecodable,
}

struct Session<S> {
    opened: tokio::time::Instant,
    writer: WriteHalf<S>,
    downs: mpsc::Receiver<Down>,
    reader: tokio::task::JoinHandle<()>,
}

impl<S> Drop for Session<S> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Forwards each frame the kernel sends, and one that cannot be read as a control frame as
/// `Undecodable`; the channel closes at the stream's end. The session is dropped on
/// `Undecodable`, which ends this task. The CA's list it is sent in parts is installed into
/// `crl`, and not forwarded.
async fn read_downs<S: AsyncRead>(
    mut reader: ReadHalf<S>,
    downs: mpsc::Sender<Down>,
    crl: Arc<Crl>,
) {
    let mut parts = CrlParts::default();
    let caps = FrameCaps {
        control: control_state_cap(),
        attempt: 0,
        prompt: 0,
        launch_input: 0,
    };
    loop {
        let down = match read_next_frame_zeroizing(&mut reader, &caps).await {
            Ok(None) | Err(ProtoFrameError::Truncated | ProtoFrameError::Io(_)) => return,
            Ok(Some((FrameClass::Control, frame))) => match decode_control_down(&frame) {
                Ok(ControlDown::State(reply)) => Down::State(reply),
                Ok(ControlDown::Ring) => Down::Ring,
                Ok(ControlDown::CrlPart(part)) => {
                    if let Some(why) = take_part(&mut parts, &crl, &part) {
                        eprintln!(
                            "maknae-loop: the kernel's revocation list was dropped ({why}); \
                             the list held stays"
                        );
                    }
                    continue;
                }
                Err(_) => Down::Undecodable,
            },
            Ok(Some((FrameClass::Attempt | FrameClass::Prompt | FrameClass::LaunchInput, _)))
            | Err(
                ProtoFrameError::Oversize { .. }
                | ProtoFrameError::UnknownClass(_)
                | ProtoFrameError::UnexpectedClass { .. },
            ) => Down::Undecodable,
        };
        if downs.send(down).await.is_err() {
            return;
        }
    }
}

async fn connect<D: Dial>(
    dial: &D,
    transport: &TransportConfig,
    crl: &Arc<Crl>,
) -> Result<Session<D::Stream>, PollFailure>
where
    D::Stream: 'static,
{
    let stream = tokio::time::timeout(
        Duration::from_millis(transport.handshake_timeout_ms),
        dial.dial(),
    )
    .await
    .map_err(|_| PollFailure::Handshake)?
    .map_err(|e| match e {
        maknae_vault::VaultError::PeerCertificate(_) => PollFailure::PeerCertificate,
        _ => PollFailure::Dial,
    })?;
    let (reader, writer) = tokio::io::split(stream);
    let (tx, downs) = mpsc::channel(2);
    Ok(Session {
        opened: tokio::time::Instant::now(),
        writer,
        downs,
        reader: tokio::spawn(read_downs(reader, tx, Arc::clone(crl))),
    })
}

type Answered = Result<State<AgentResource>, ProtoError>;

pub struct ControlLink<D: Dial> {
    dial: D,
    transport: TransportConfig,
    crl: Arc<Crl>,
    session: Option<Session<D::Stream>>,
    rung: bool,
    backoff: Duration,
}

impl<D: Dial> ControlLink<D>
where
    D::Stream: 'static,
{
    /// Each list of the CA's the kernel sends on the session is installed into `crl`.
    pub fn new(dial: D, transport: TransportConfig, crl: Arc<Crl>) -> Self {
        Self {
            dial,
            transport,
            crl,
            session: None,
            rung: false,
            backoff: RECONNECT_FIRST,
        }
    }

    /// The session is out of `self` until its reply is read, so a poll dropped midway leaves
    /// no stream whose reply a later poll could take as its own. An answer that is not a
    /// state, nor a refusal, is undecodable. `ack` is read once the session is known.
    async fn poll(
        &mut self,
        ack: impl AckSource,
    ) -> Result<(Answered, Session<D::Stream>), PollFailure> {
        let (mut session, opened) = match self.session.take() {
            Some(session) => (session, false),
            None => (connect(&self.dial, &self.transport, &self.crl).await?, true),
        };
        let ack = ack.read(opened);
        let t = &self.transport;
        let body = encode_control_request(&ControlRequest {
            protocol_version: PROTOCOL_VERSION,
            verb: ControlVerb::StatePoll {
                epoch: ack.epoch,
                received: ack.received,
                applied: ack.applied,
            },
        })
        .map_err(|_| PollFailure::Write)?;
        tokio::time::timeout(
            Duration::from_millis(t.read_timeout_ms),
            write_frame(&mut session.writer, FrameClass::Control, &body),
        )
        .await
        .map_err(|_| PollFailure::Timeout)?
        .map_err(|_| PollFailure::Write)?;
        let rung = &mut self.rung;
        *rung = false;
        let reply = tokio::time::timeout(class_wait(FrameClass::Control, t), async {
            loop {
                match session.downs.recv().await {
                    Some(Down::State(reply)) => return Ok(reply.result),
                    Some(Down::Ring) => *rung = true,
                    Some(Down::Undecodable) => return Err(PollFailure::Undecodable),
                    None => return Err(PollFailure::Closed),
                }
            }
        })
        .await
        .map_err(|_| PollFailure::Timeout)??;
        Ok((reply, session))
    }
}

impl<D: Dial> ControlPlane for ControlLink<D>
where
    D::Stream: 'static,
{
    async fn state_poll(&mut self, ack: impl AckSource) -> PollAnswer {
        let (reply, session) = match self.poll(ack).await {
            Ok(polled) => polled,
            Err(failure) => {
                self.rung = false;
                return PollAnswer::Failed(failure);
            }
        };
        let answer = read_reply(reply);
        match answer {
            PollAnswer::State(_) => {
                if session.opened.elapsed() >= CONTROL_POLL_EVERY {
                    self.backoff = RECONNECT_FIRST;
                }
                self.session = Some(session);
            }
            PollAnswer::Refused => {
                self.rung = false;
                self.backoff = RECONNECT_MAX;
            }
            PollAnswer::Failed(_) => self.rung = false,
        }
        answer
    }

    async fn wake(&mut self) {
        loop {
            if std::mem::take(&mut self.rung) {
                return;
            }
            match &mut self.session {
                Some(session) => match session.downs.recv().await {
                    Some(Down::Ring) => return,
                    Some(Down::State(_) | Down::Undecodable) | None => self.session = None,
                },
                None => {
                    tokio::time::sleep(self.backoff).await;
                    self.backoff = (self.backoff * 2).min(RECONNECT_MAX);
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_agent::notice::poll_state;
    use maknae_agent::stops::{stops, StopsSender};
    use maknae_agent::task_driver::Clock;
    use maknae_proto::desired::{Ack, Applied, ResourceKind, TaskRun, AGENT_STOPPED_MAX};
    use maknae_proto::{ProtoErrCode, TaskId};
    use maknae_vault::VaultError;
    use std::future::Future;
    use std::sync::{Arc, Mutex};

    enum Reply {
        Answer(Box<ControlDown>),
        Frame(FrameClass, Vec<u8>),
        Header(u32, FrameClass),
        HeaderThenHangUp(u32),
        Hold,
        HangUp,
    }

    enum Dialled {
        Served(Reply),
        Refused,
        OffProfile,
        NeverConnects,
        NeverReads,
        Gone,
    }

    /// One connection per dial; reads the control request and answers as scripted.
    struct FakeControl {
        dialled: Mutex<Option<Dialled>>,
        seen: Arc<Mutex<Vec<(FrameClass, ControlRequest)>>>,
        servers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    }

    impl FakeControl {
        fn new(dialled: Dialled) -> Self {
            FakeControl {
                dialled: Mutex::new(Some(dialled)),
                seen: Arc::default(),
                servers: Mutex::default(),
            }
        }

        fn serving(reply: Reply) -> Self {
            Self::new(Dialled::Served(reply))
        }
    }

    impl Dial for FakeControl {
        type Stream = tokio::io::DuplexStream;
        fn dial(&self) -> impl Future<Output = Result<Self::Stream, VaultError>> + Send {
            let dialled = self.dialled.lock().unwrap().take();
            let reply = match dialled {
                Some(Dialled::Served(reply)) => reply,
                Some(Dialled::Refused) | None => {
                    return Box::pin(std::future::ready(Err(VaultError::Io {
                        path: "control.sock".into(),
                        source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                    }))) as Connecting
                }
                Some(Dialled::OffProfile) => {
                    return Box::pin(std::future::ready(Err(VaultError::PeerCertificate(
                        "outside cnsa2".into(),
                    ))))
                }
                Some(Dialled::NeverConnects) => return Box::pin(std::future::pending()),
                Some(Dialled::NeverReads) => {
                    let (client, server) = tokio::io::duplex(1);
                    self.servers.lock().unwrap().push(tokio::spawn(async move {
                        let _held = server;
                        std::future::pending::<()>().await
                    }));
                    return Box::pin(std::future::ready(Ok(client)));
                }
                Some(Dialled::Gone) => {
                    let (client, server) = tokio::io::duplex(1);
                    drop(server);
                    return Box::pin(std::future::ready(Ok(client)));
                }
            };
            let (client, mut server) = tokio::io::duplex(1 << 16);
            let seen = Arc::clone(&self.seen);
            self.servers.lock().unwrap().push(tokio::spawn(async move {
                let caps = FrameCaps {
                    control: 1 << 20,
                    attempt: 1 << 20,
                    prompt: 1 << 20,
                    launch_input: 0,
                };
                let Ok((class, body)) =
                    maknae_proto::read_frame_zeroizing(&mut server, &caps).await
                else {
                    return;
                };
                let request = maknae_proto::decode_control_request(&body).unwrap();
                seen.lock().unwrap().push((class, request));
                let header = |len: u32, class: FrameClass| {
                    let mut header = len.to_be_bytes().to_vec();
                    header.push(class as u8);
                    header
                };
                match reply {
                    Reply::Answer(d) => {
                        let body = maknae_proto::encode_control_down(&d).unwrap();
                        let _ = write_frame(&mut server, FrameClass::Control, &body).await;
                    }
                    Reply::Frame(class, body) => {
                        let _ = write_frame(&mut server, class, &body).await;
                    }
                    Reply::Header(len, class) => {
                        let _ =
                            tokio::io::AsyncWriteExt::write_all(&mut server, &header(len, class))
                                .await;
                        std::future::pending::<()>().await;
                    }
                    Reply::HeaderThenHangUp(len) => {
                        let _ = tokio::io::AsyncWriteExt::write_all(
                            &mut server,
                            &header(len, FrameClass::Control),
                        )
                        .await;
                    }
                    Reply::Hold => std::future::pending::<()>().await,
                    Reply::HangUp => {}
                }
            }));
            Box::pin(std::future::ready(Ok(client)))
        }
    }

    type Connecting =
        std::pin::Pin<Box<dyn Future<Output = Result<tokio::io::DuplexStream, VaultError>> + Send>>;

    fn link(fake: FakeControl) -> ControlLink<FakeControl> {
        ControlLink::new(fake, TransportConfig::default(), Crl::none())
    }

    fn state(epoch: u64, generation: u64, stopped: Vec<AgentResource>) -> State<AgentResource> {
        State {
            epoch,
            generation,
            stopped,
        }
    }

    fn state_down(result: Result<State<AgentResource>, ProtoError>) -> ControlDown {
        ControlDown::State(maknae_proto::StateResponse {
            protocol_version: PROTOCOL_VERSION,
            result,
        })
    }

    fn error(code: ProtoErrCode) -> ProtoError {
        ProtoError {
            code,
            message: "sentinel-875-refused".into(),
        }
    }

    fn answer(d: ControlDown) -> Reply {
        Reply::Answer(Box::new(d))
    }

    fn task_run(n: u8) -> TaskRun {
        TaskRun {
            task: TaskId([n; 16]),
            run: 1,
        }
    }

    fn naming(n: u8) -> Vec<AgentResource> {
        vec![AgentResource::Task(task_run(n))]
    }

    const ACK: Ack = Ack {
        epoch: 7,
        received: 3,
        applied: Applied::Through(2),
    };

    fn ack(epoch: u64, received: u64, applied: Applied) -> Ack {
        Ack {
            epoch,
            received,
            applied,
        }
    }

    fn poll_of(ack: Ack) -> ControlVerb {
        ControlVerb::StatePoll {
            epoch: ack.epoch,
            received: ack.received,
            applied: ack.applied,
        }
    }

    fn state_frame() -> Vec<u8> {
        maknae_proto::encode_control_down(&state_down(Ok(state(1, 1, vec![])))).unwrap()
    }

    #[tokio::test]
    async fn a_poll_sends_one_control_frame_with_its_ack_and_no_task_and_reads_the_state() {
        let s = state(7, 4, naming(1));
        let mut link = link(FakeControl::serving(answer(state_down(Ok(s.clone())))));
        assert_eq!(link.state_poll(ACK).await, PollAnswer::State(s));
        let servers = std::mem::take(&mut *link.dial.servers.lock().unwrap());
        for s in servers {
            s.await.unwrap();
        }
        let seen = link.dial.seen.lock().unwrap();
        assert_eq!(
            *seen,
            [(
                FrameClass::Control,
                ControlRequest {
                    protocol_version: PROTOCOL_VERSION,
                    verb: poll_of(ACK),
                }
            )]
        );
    }

    #[tokio::test]
    async fn an_undecodable_control_frame_is_undecodable() {
        let mut l = link(FakeControl::serving(Reply::Frame(
            FrameClass::Control,
            vec![0xff],
        )));
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Undecodable)
        );
    }

    #[tokio::test]
    async fn a_refusal_is_mapped_by_read_reply() {
        let mut l = link(FakeControl::serving(answer(state_down(Err(error(
            ProtoErrCode::Unauthorized,
        ))))));
        assert_eq!(l.state_poll(ACK).await, PollAnswer::Refused);
        let mut l = link(FakeControl::serving(answer(state_down(Err(error(
            ProtoErrCode::Internal,
        ))))));
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Code(ProtoErrCode::Internal))
        );
    }

    #[tokio::test]
    async fn a_full_state_is_read_and_an_oversized_reply_is_undecodable() {
        let full = state(7, 9, vec![AgentResource::Site; AGENT_STOPPED_MAX]);
        let mut l = link(FakeControl::serving(answer(state_down(Ok(full.clone())))));
        assert_eq!(l.state_poll(ACK).await, PollAnswer::State(full));
        let over = control_state_cap() as u32 + 1;
        let mut l = link(FakeControl::serving(Reply::Header(
            over,
            FrameClass::Control,
        )));
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Undecodable)
        );
    }

    #[tokio::test]
    async fn a_reply_of_another_class_is_undecodable() {
        for class in [
            FrameClass::Attempt,
            FrameClass::Prompt,
            FrameClass::LaunchInput,
        ] {
            for body in [state_frame(), vec![]] {
                let n = body.len();
                let mut l = link(FakeControl::serving(Reply::Frame(class, body)));
                assert_eq!(
                    l.state_poll(ACK).await,
                    PollAnswer::Failed(PollFailure::Undecodable),
                    "{class:?} {n}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_connection_closed_before_or_within_its_reply_is_closed_not_undecodable() {
        for reply in [Reply::HangUp, Reply::HeaderThenHangUp(64)] {
            let mut l = link(FakeControl::serving(reply));
            assert_eq!(
                l.state_poll(ACK).await,
                PollAnswer::Failed(PollFailure::Closed)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_write_times_out_at_the_read_timeout() {
        let mut l = link(FakeControl::new(Dialled::NeverReads));
        let start = tokio::time::Instant::now();
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Timeout)
        );
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(TransportConfig::default().read_timeout_ms)
        );
    }

    #[tokio::test]
    async fn a_failed_write_is_a_write_failure() {
        let mut l = link(FakeControl::new(Dialled::Gone));
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Write)
        );
    }

    #[tokio::test]
    async fn a_dial_failure_is_a_dial_failure() {
        let mut l = link(FakeControl::new(Dialled::Refused));
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Dial)
        );
    }

    #[tokio::test]
    async fn a_kernel_chain_outside_the_control_profile_is_its_own_failure() {
        let mut l = link(FakeControl::new(Dialled::OffProfile));
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::PeerCertificate)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_never_completes_fails_at_the_handshake_timeout() {
        let mut l = link(FakeControl::new(Dialled::NeverConnects));
        let start = tokio::time::Instant::now();
        assert_eq!(
            l.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Handshake)
        );
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(TransportConfig::default().handshake_timeout_ms)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_reply_times_out_within_the_control_wait() {
        for reply in [Reply::Hold, Reply::Header(64, FrameClass::Control)] {
            let mut l = link(FakeControl::serving(reply));
            let start = tokio::time::Instant::now();
            assert_eq!(
                l.state_poll(ACK).await,
                PollAnswer::Failed(PollFailure::Timeout)
            );
            assert_eq!(
                start.elapsed(),
                class_wait(FrameClass::Control, &TransportConfig::default())
            );
        }
    }

    /// Each dial takes the next outcome (accept or refuse; refuse once they run out). The far
    /// end of an accepted connection goes to the test, which plays the kernel.
    struct Kernel {
        outcomes: Mutex<std::collections::VecDeque<bool>>,
        accepted: mpsc::UnboundedSender<tokio::io::DuplexStream>,
        dials: Arc<Mutex<Vec<tokio::time::Instant>>>,
    }

    type Conns = mpsc::UnboundedReceiver<tokio::io::DuplexStream>;
    type Dials = Arc<Mutex<Vec<tokio::time::Instant>>>;

    fn kernel(outcomes: Vec<bool>) -> (ControlLink<Kernel>, Conns, Dials) {
        let (accepted, conns) = mpsc::unbounded_channel();
        let dials = Dials::default();
        let k = Kernel {
            outcomes: Mutex::new(outcomes.into()),
            accepted,
            dials: Arc::clone(&dials),
        };
        (link_over(k), conns, dials)
    }

    fn link_over(k: Kernel) -> ControlLink<Kernel> {
        ControlLink::new(k, TransportConfig::default(), Crl::none())
    }

    /// Far more dials or polls than any test makes, so a link that never waits ends.
    const DIALS_MAX: usize = 20_000;

    impl Dial for Kernel {
        type Stream = tokio::io::DuplexStream;
        fn dial(&self) -> impl Future<Output = Result<Self::Stream, VaultError>> + Send {
            let mut dials = self.dials.lock().unwrap();
            assert!(dials.len() < DIALS_MAX, "the link dialled without waiting");
            dials.push(tokio::time::Instant::now());
            drop(dials);
            let accept = self.outcomes.lock().unwrap().pop_front().unwrap_or(false);
            let dialled = if accept {
                let (client, server) = tokio::io::duplex(1 << 16);
                self.accepted.send(server).unwrap();
                Ok(client)
            } else {
                Err(VaultError::Io {
                    path: "control.sock".into(),
                    source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                })
            };
            std::future::ready(dialled)
        }
    }

    async fn bounded<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(60), f)
            .await
            .expect("bounded wait elapsed")
    }

    async fn next_conn(conns: &mut Conns) -> tokio::io::DuplexStream {
        bounded(conns.recv()).await.expect("no connection")
    }

    /// Reads the next poll on the kernel's end: the ack it carries.
    async fn next_ack(k: &mut tokio::io::DuplexStream) -> Ack {
        let caps = FrameCaps {
            control: 1 << 20,
            attempt: 0,
            prompt: 0,
            launch_input: 0,
        };
        let (class, body) = bounded(maknae_proto::read_frame_zeroizing(k, &caps))
            .await
            .expect("no poll");
        assert_eq!(class, FrameClass::Control);
        match maknae_proto::decode_control_request(&body).unwrap().verb {
            ControlVerb::StatePoll {
                epoch,
                received,
                applied,
            } => ack(epoch, received, applied),
        }
    }

    /// Reads the next poll on the kernel's end and says when it arrived.
    async fn next_poll(k: &mut tokio::io::DuplexStream) -> tokio::time::Instant {
        next_ack(k).await;
        tokio::time::Instant::now()
    }

    async fn down(k: &mut tokio::io::DuplexStream, d: ControlDown) {
        let body = maknae_proto::encode_control_down(&d).unwrap();
        write_frame(k, FrameClass::Control, &body).await.unwrap();
    }

    async fn reply(k: &mut tokio::io::DuplexStream, s: State<AgentResource>) {
        down(k, state_down(Ok(s))).await;
    }

    fn nothing(generation: u64) -> State<AgentResource> {
        state(7, generation, vec![])
    }

    struct TokioTime(tokio::time::Instant);

    impl Clock for TokioTime {
        fn now(&self) -> Duration {
            self.0.elapsed()
        }
        fn sleep(&mut self, d: Duration) -> impl Future<Output = ()> + Send {
            tokio::time::sleep(d)
        }
    }

    fn poller(mut link: ControlLink<Kernel>, sender: StopsSender) -> AbortOnDrop {
        AbortOnDrop(tokio::spawn(async move {
            let mut clock = TokioTime(tokio::time::Instant::now());
            poll_state(&mut link, &mut clock, &sender, &mut |_| {}).await
        }))
    }

    struct AbortOnDrop(tokio::task::JoinHandle<()>);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    const PROMPT: Duration = Duration::from_millis(100);

    #[tokio::test(start_paused = true)]
    async fn a_list_sent_before_a_reply_is_installed_and_the_reply_still_answers_the_poll() {
        maknae_crypto::init().unwrap();
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let serials: Vec<[u8; 20]> = (0u16..600)
            .map(|n| {
                let mut s = [0x40; 20];
                s[18..].copy_from_slice(&n.to_be_bytes());
                s
            })
            .collect();
        let der = ca.crl(&serials.iter().map(|s| s.as_slice()).collect::<Vec<_>>());
        let (accepted, mut conns) = mpsc::unbounded_channel();
        let crl = Crl::none();
        let k = Kernel {
            outcomes: Mutex::new(vec![true].into()),
            accepted,
            dials: Dials::default(),
        };
        let link = ControlLink::new(k, TransportConfig::default(), Arc::clone(&crl));
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        let mut changed = crl.changed();
        let parts: Vec<_> = (0..)
            .map_while(|i| maknae_proto::desired::CrlPart::of(&der, i))
            .collect();
        assert!(parts.len() > 1);
        for part in parts {
            down(&mut k, ControlDown::CrlPart(part)).await;
        }
        reply(&mut k, nothing(1)).await;
        bounded(stops.released()).await;
        bounded(changed.changed()).await.unwrap();
        assert_eq!(crl.der().as_deref(), Some(der.as_slice()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_ring_triggers_an_immediate_poll_and_the_stop_halts_the_task() {
        let (link, mut conns, _) = kernel(vec![true]);
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, nothing(1)).await;
        bounded(stops.released()).await;
        let w = stops.until(task_run(1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        down(&mut k, ControlDown::Ring).await;
        let rang = tokio::time::Instant::now();
        let polled = next_poll(&mut k).await;
        assert!(
            polled - rang < PROMPT,
            "polled {:?} after the ring",
            polled - rang
        );
        reply(&mut k, state(7, 2, naming(1))).await;
        assert_eq!(bounded(w).await, ResourceKind::Task);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_read_before_the_task_is_claimed_still_cuts_it() {
        let (link, mut conns, _) = kernel(vec![true]);
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, state(7, 1, naming(1))).await;
        down(&mut k, ControlDown::Ring).await;
        next_poll(&mut k).await;
        let w = stops.until(task_run(1));
        assert_eq!(bounded(w).await, ResourceKind::Task);
    }

    #[tokio::test(start_paused = true)]
    async fn each_poll_reports_the_epoch_and_generation_observed() {
        let (link, mut conns, _) = kernel(vec![true]);
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        assert_eq!(next_ack(&mut k).await, ack(0, 0, Applied::Nothing));
        reply(&mut k, state(5, 3, vec![])).await;
        assert_eq!(next_ack(&mut k).await, ack(5, 3, Applied::Through(3)));
        let worked = stops.working(task_run(1));
        reply(&mut k, state(5, 4, naming(1))).await;
        assert_eq!(next_ack(&mut k).await, ack(5, 4, Applied::Through(3)));
        drop(worked);
        reply(&mut k, state(5, 4, naming(1))).await;
        assert_eq!(next_ack(&mut k).await, ack(5, 4, Applied::Through(4)));
        reply(&mut k, state(5, 2, vec![])).await;
        assert_eq!(
            next_ack(&mut k).await,
            ack(5, 4, Applied::Through(4)),
            "a stale generation is not applied"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_reply_is_recovered_by_the_next_poll() {
        let (link, mut conns, _) = kernel(vec![true, true]);
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, nothing(1)).await;
        down(&mut k, ControlDown::Ring).await;
        assert_eq!(next_ack(&mut k).await, ack(7, 1, Applied::Through(1)));
        drop(k);
        let mut k = next_conn(&mut conns).await;
        assert_eq!(
            next_ack(&mut k).await,
            ack(7, 1, Applied::Nothing),
            "the lost reply was taken as read, and the new session claims nothing applied"
        );
        reply(&mut k, state(7, 2, naming(1))).await;
        let w = stops.until(task_run(1));
        assert_eq!(bounded(w).await, ResourceKind::Task);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stale_state_after_a_reconnect_is_replaced_whole() {
        let (link, mut conns, _) = kernel(vec![true, true]);
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, state(7, 5, vec![AgentResource::Agent])).await;
        assert_eq!(next_ack(&mut k).await, ack(7, 5, Applied::Through(5)));
        assert!(!stops.may_claim());
        drop(k);
        let mut k = next_conn(&mut conns).await;
        assert_eq!(next_ack(&mut k).await, ack(7, 5, Applied::Nothing));
        assert!(
            !stops.may_claim(),
            "the stop in force stays until the next state"
        );
        reply(&mut k, state(9, 2, vec![])).await;
        bounded(stops.released()).await;
        assert_eq!(next_ack(&mut k).await, ack(9, 5, Applied::Through(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_ring_during_a_poll_triggers_a_second_poll() {
        let (link, mut conns, _) = kernel(vec![true]);
        let (sender, _stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        down(&mut k, ControlDown::Ring).await;
        reply(&mut k, nothing(1)).await;
        let replied = tokio::time::Instant::now();
        let second = next_poll(&mut k).await;
        assert!(
            second - replied < PROMPT,
            "second poll {:?} after",
            second - replied
        );
        reply(&mut k, nothing(1)).await;
        let third = next_poll(&mut k).await;
        assert_eq!(
            third - second,
            CONTROL_POLL_EVERY,
            "one ring queues one poll"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn after_the_kernel_restarts_the_agent_reconnects_and_polls() {
        let (link, mut conns, dials) = kernel(vec![true, false, true]);
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, nothing(1)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(k);
        let gone = tokio::time::Instant::now();
        let mut k = next_conn(&mut conns).await;
        let polled = next_poll(&mut k).await;
        assert_eq!(polled - gone, RECONNECT_FIRST * 3);
        let dialled: Vec<_> = dials.lock().unwrap().iter().map(|d| *d - gone).collect();
        assert_eq!(dialled[1..], [RECONNECT_FIRST, RECONNECT_FIRST * 3]);
        reply(&mut k, state(8, 1, vec![])).await;
        let w = stops.until(task_run(2));
        down(&mut k, ControlDown::Ring).await;
        next_poll(&mut k).await;
        reply(&mut k, state(8, 2, naming(2))).await;
        assert_eq!(bounded(w).await, ResourceKind::Task);
    }

    #[tokio::test(start_paused = true)]
    async fn the_reconnect_backoff_is_bounded_at_five_seconds() {
        let mut outcomes = vec![false; 8];
        outcomes.extend([true, true, true]);
        let (mut link, mut conns, _) = kernel(outcomes);
        let mut waits = vec![];
        for _ in 0..8 {
            assert_eq!(
                link.state_poll(ACK).await,
                PollAnswer::Failed(PollFailure::Dial)
            );
            let t = tokio::time::Instant::now();
            bounded(link.wake()).await;
            waits.push(t.elapsed().as_millis());
        }
        assert_eq!(waits, [100, 200, 400, 800, 1600, 3200, 5000, 5000]);
        let (to_kernel, mut told) = mpsc::unbounded_channel::<()>();
        let served = tokio::spawn(async move {
            drop(next_conn(&mut conns).await);
            let mut young = next_conn(&mut conns).await;
            next_poll(&mut young).await;
            reply(&mut young, nothing(1)).await;
            told.recv().await;
            drop(young);
            let mut lasting = next_conn(&mut conns).await;
            for _ in 0..2 {
                next_poll(&mut lasting).await;
                reply(&mut lasting, nothing(1)).await;
            }
            told.recv().await;
            drop(lasting);
        });
        assert!(matches!(link.state_poll(ACK).await, PollAnswer::Failed(_)));
        assert_eq!(
            wake_after(&mut link).await,
            RECONNECT_MAX,
            "a connect alone resets the backoff"
        );
        assert_eq!(link.state_poll(ACK).await, PollAnswer::State(nothing(1)));
        to_kernel.send(()).unwrap();
        assert_eq!(
            wake_after(&mut link).await,
            RECONNECT_MAX,
            "a session that ended inside one poll interval resets the backoff"
        );
        assert_eq!(link.state_poll(ACK).await, PollAnswer::State(nothing(1)));
        tokio::time::sleep(CONTROL_POLL_EVERY).await;
        assert_eq!(link.state_poll(ACK).await, PollAnswer::State(nothing(1)));
        to_kernel.send(()).unwrap();
        assert_eq!(
            wake_after(&mut link).await,
            RECONNECT_FIRST,
            "a reply on a session that lasted a poll interval resets the backoff"
        );
        bounded(served).await.unwrap();
    }

    async fn wake_after(link: &mut ControlLink<Kernel>) -> Duration {
        let t = tokio::time::Instant::now();
        bounded(link.wake()).await;
        t.elapsed()
    }

    /// One seat for the agent: a newer connection closes the one before it.
    /// It answers at most `DIALS_MAX` polls in all, so a link that never waits is cut off.
    fn one_seat(mut conns: Conns) -> AbortOnDrop {
        AbortOnDrop(tokio::spawn(async move {
            let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut seated: Option<AbortOnDrop> = None;
            while let Some(mut k) = conns.recv().await {
                let served = Arc::clone(&served);
                seated = Some(AbortOnDrop(tokio::spawn(async move {
                    while served.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < DIALS_MAX {
                        next_poll(&mut k).await;
                        reply(&mut k, nothing(1)).await;
                    }
                })));
            }
            drop(seated);
        }))
    }

    #[tokio::test(start_paused = true)]
    async fn two_copies_of_one_agent_displace_each_other_at_most_once_per_poll_interval_each() {
        let (accepted, conns) = mpsc::unbounded_channel();
        let copy = || {
            let dials = Dials::default();
            let k = Kernel {
                outcomes: Mutex::new(vec![true; 10_000].into()),
                accepted: accepted.clone(),
                dials: Arc::clone(&dials),
            };
            (link_over(k), dials)
        };
        let ((a, a_dials), (b, b_dials)) = (copy(), copy());
        let _seat = one_seat(conns);
        let (sender, _stops) = stops();
        let _pa = poller(a, sender.clone());
        let _pb = poller(b, sender);
        let settled = Duration::from_secs(10);
        tokio::time::sleep(settled).await;
        let before = [a_dials.lock().unwrap().len(), b_dials.lock().unwrap().len()];
        let ran = Duration::from_secs(60);
        tokio::time::sleep(ran).await;
        let most = (ran.as_secs() / CONTROL_POLL_EVERY.as_secs()) as usize + 1;
        for (copy, (dials, before)) in [a_dials, b_dials].iter().zip(before).enumerate() {
            let n = dials.lock().unwrap().len() - before;
            assert!((2..=most).contains(&n), "copy {copy} dialled {n} times");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_ring_on_a_poll_that_fails_does_not_skip_the_backoff() {
        let (mut link, mut conns, _) = kernel(vec![true]);
        let served = tokio::spawn(async move {
            let mut k = next_conn(&mut conns).await;
            next_poll(&mut k).await;
            down(&mut k, ControlDown::Ring).await;
        });
        assert_eq!(
            link.state_poll(ACK).await,
            PollAnswer::Failed(PollFailure::Closed)
        );
        bounded(served).await.unwrap();
        let t = tokio::time::Instant::now();
        bounded(link.wake()).await;
        assert_eq!(t.elapsed(), RECONNECT_FIRST);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnected_session_first_polls_with_nothing_applied_and_takes_its_state_whole() {
        let (link, mut conns, _) = kernel(vec![true, true]);
        let (sender, stops) = stops();
        let _p = poller(link, sender);
        let mut first = next_conn(&mut conns).await;
        next_ack(&mut first).await;
        reply(&mut first, state(7, 3, vec![AgentResource::Site])).await;
        down(&mut first, ControlDown::Ring).await;
        assert_eq!(next_ack(&mut first).await, ack(7, 3, Applied::Through(3)));
        reply(&mut first, state(7, 3, vec![AgentResource::Site])).await;
        drop(first);
        let mut second = next_conn(&mut conns).await;
        assert_eq!(next_ack(&mut second).await, ack(7, 3, Applied::Nothing));
        assert!(!stops.may_claim(), "the stop in force stays in force");
        reply(&mut second, state(7, 3, naming(1))).await;
        bounded(stops.released()).await;
        assert_eq!(stops.covers(task_run(1)), Some(ResourceKind::Task));
    }

    #[tokio::test(start_paused = true)]
    async fn an_undecodable_reply_is_reported_on_the_first_poll_of_the_next_session() {
        let (link, mut conns, _) = kernel(vec![true, true]);
        let (sender, _stops) = stops();
        let _p = poller(link, sender);
        let mut first = next_conn(&mut conns).await;
        next_ack(&mut first).await;
        reply(&mut first, nothing(3)).await;
        down(&mut first, ControlDown::Ring).await;
        assert_eq!(next_ack(&mut first).await, ack(7, 3, Applied::Through(3)));
        write_frame(&mut first, FrameClass::Control, &[0xff])
            .await
            .unwrap();
        let mut second = next_conn(&mut conns).await;
        let failed = Applied::Failed {
            generation: 3,
            code: maknae_proto::desired::ApplyFailure::Undecodable,
            task: None,
        };
        assert_eq!(next_ack(&mut second).await, ack(0, 3, failed));
    }

    #[tokio::test(start_paused = true)]
    async fn a_poll_dropped_before_its_reply_leaves_no_stream_for_the_next_poll() {
        let (mut link, mut conns, dials) = kernel(vec![true, true]);
        let (to_kernel, mut told) = mpsc::unbounded_channel::<()>();
        let served = tokio::spawn(async move {
            let mut stale = next_conn(&mut conns).await;
            next_poll(&mut stale).await;
            told.recv().await;
            let _ = write_frame(
                &mut stale,
                FrameClass::Control,
                &maknae_proto::encode_control_down(&state_down(Ok(state(7, 8, naming(8)))))
                    .unwrap(),
            )
            .await;
            let mut fresh = next_conn(&mut conns).await;
            next_poll(&mut fresh).await;
            reply(&mut fresh, state(7, 9, naming(9))).await;
            (stale, fresh)
        });
        let dropped = tokio::time::timeout(Duration::from_secs(1), link.state_poll(ACK)).await;
        assert!(dropped.is_err(), "the poll was answered");
        to_kernel.send(()).unwrap();
        assert_eq!(
            link.state_poll(ACK).await,
            PollAnswer::State(state(7, 9, naming(9)))
        );
        assert_eq!(dials.lock().unwrap().len(), 2);
        drop(bounded(served).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unexpected_frame_between_polls_drops_the_stream_and_reconnects() {
        for frame in [state_frame(), vec![0xff]] {
            let (mut link, mut conns, _) = kernel(vec![true, true]);
            let served = tokio::spawn(async move {
                let mut k = next_conn(&mut conns).await;
                next_poll(&mut k).await;
                reply(&mut k, nothing(1)).await;
                (k, conns)
            });
            assert_eq!(link.state_poll(ACK).await, PollAnswer::State(nothing(1)));
            let (mut k, mut conns) = bounded(served).await.unwrap();
            write_frame(&mut k, FrameClass::Control, &frame)
                .await
                .unwrap();
            let t = tokio::time::Instant::now();
            bounded(link.wake()).await;
            assert_eq!(t.elapsed(), RECONNECT_FIRST, "{frame:?}");
            let mut rest = vec![];
            let read = bounded(tokio::io::AsyncReadExt::read_to_end(&mut k, &mut rest)).await;
            assert_eq!(read.unwrap(), 0, "the old stream was not closed");
            let served = tokio::spawn(async move {
                let mut k = next_conn(&mut conns).await;
                next_poll(&mut k).await;
                reply(&mut k, state(7, 6, naming(6))).await;
                k
            });
            assert_eq!(
                link.state_poll(ACK).await,
                PollAnswer::State(state(7, 6, naming(6)))
            );
            drop(bounded(served).await.unwrap());
        }
    }

    #[tokio::test]
    async fn a_ring_ahead_of_the_reply_makes_the_next_poll_due_at_once() {
        let (mut link, mut conns, _) = kernel(vec![true]);
        let served = tokio::spawn(async move {
            let mut k = next_conn(&mut conns).await;
            next_poll(&mut k).await;
            down(&mut k, ControlDown::Ring).await;
            reply(&mut k, state(7, 7, naming(7))).await;
            k
        });
        assert_eq!(
            link.state_poll(ACK).await,
            PollAnswer::State(state(7, 7, naming(7)))
        );
        let _k = served.await.unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::pin::pin!(link.wake()).poll(&mut cx).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_reply_drops_the_stream_and_waits_a_whole_tick() {
        let (mut link, mut conns, _) = kernel(vec![true]);
        let served = tokio::spawn(async move {
            let mut k = next_conn(&mut conns).await;
            next_poll(&mut k).await;
            down(&mut k, state_down(Err(error(ProtoErrCode::Unauthorized)))).await;
            let mut rest = vec![];
            bounded(tokio::io::AsyncReadExt::read_to_end(&mut k, &mut rest)).await
        });
        assert_eq!(link.state_poll(ACK).await, PollAnswer::Refused);
        assert_eq!(served.await.unwrap().unwrap(), 0);
        let t = tokio::time::Instant::now();
        bounded(link.wake()).await;
        assert_eq!(t.elapsed(), CONTROL_POLL_EVERY);
    }
}
