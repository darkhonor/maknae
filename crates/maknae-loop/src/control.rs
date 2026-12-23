//! The agent's control-channel client (#746, #772): one held session to the control
//! socket, polled for notices. A `Ring` from the kernel only wakes the poller; notices
//! come in poll replies alone, mapped by `maknae_agent::notice::read_reply`.
use crate::plane::Dial;
use crate::send::class_wait;
use maknae_agent::notice::{read_reply, ControlPlane, PollAnswer, PollFailure};
use maknae_config::TransportConfig;
use maknae_proto::{
    control_reply_cap, decode_control_down, encode_control_request, read_frame_of_class,
    write_frame, AgentNotice, ControlDown, ControlRequest, ControlResponse, ControlVerb, FrameCaps,
    FrameClass, CONTROL_POLL_EVERY, PROTOCOL_VERSION,
};
use std::time::Duration;
use tokio::io::{AsyncRead, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

pub const RECONNECT_FIRST: Duration = Duration::from_millis(100);
pub const RECONNECT_MAX: Duration = Duration::from_secs(5);

struct Session<S> {
    opened: tokio::time::Instant,
    writer: WriteHalf<S>,
    downs: mpsc::Receiver<ControlDown<AgentNotice>>,
    reader: tokio::task::JoinHandle<()>,
}

impl<S> Drop for Session<S> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Forwards each frame the kernel sends; the channel closes at the first frame that does not
/// decode, and at the stream's end.
async fn read_downs<S: AsyncRead>(
    mut reader: ReadHalf<S>,
    downs: mpsc::Sender<ControlDown<AgentNotice>>,
) {
    let caps = FrameCaps {
        control: control_reply_cap::<AgentNotice>(),
        attempt: 0,
        prompt: 0,
        launch_input: 0,
    };
    while let Ok(frame) = read_frame_of_class(&mut reader, FrameClass::Control, &caps).await {
        let Ok(down) = decode_control_down::<AgentNotice>(&frame) else {
            return;
        };
        if downs.send(down).await.is_err() {
            return;
        }
    }
}

async fn connect<D: Dial>(
    dial: &D,
    transport: &TransportConfig,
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
        reader: tokio::spawn(read_downs(reader, tx)),
    })
}

pub struct ControlLink<D: Dial> {
    dial: D,
    transport: TransportConfig,
    session: Option<Session<D::Stream>>,
    rung: bool,
    backoff: Duration,
}

impl<D: Dial> ControlLink<D>
where
    D::Stream: 'static,
{
    pub fn new(dial: D, transport: TransportConfig) -> Self {
        Self {
            dial,
            transport,
            session: None,
            rung: false,
            backoff: RECONNECT_FIRST,
        }
    }

    /// The session is out of `self` until its reply is read, so a poll dropped midway leaves
    /// no stream whose reply a later poll could take as its own.
    async fn poll(
        &mut self,
    ) -> Result<(ControlResponse<AgentNotice>, Session<D::Stream>), PollFailure> {
        let mut session = match self.session.take() {
            Some(session) => session,
            None => connect(&self.dial, &self.transport).await?,
        };
        let t = &self.transport;
        let body = encode_control_request(&ControlRequest {
            protocol_version: PROTOCOL_VERSION,
            verb: ControlVerb::NoticePoll {},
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
        let reply = tokio::time::timeout(class_wait(FrameClass::Control, t), async {
            loop {
                match session.downs.recv().await {
                    Some(ControlDown::Reply(reply)) => return Ok(reply),
                    Some(ControlDown::Ring) => *rung = true,
                    Some(ControlDown::State(_)) | None => return Err(PollFailure::Undecodable),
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
    async fn notice_poll(&mut self) -> PollAnswer {
        let (reply, session) = match self.poll().await {
            Ok(polled) => polled,
            Err(failure) => {
                self.rung = false;
                return PollAnswer::Failed(failure);
            }
        };
        let answer = read_reply(reply);
        match answer {
            PollAnswer::Notices(_) => {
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
                    Some(ControlDown::Ring) => return,
                    Some(ControlDown::Reply(_) | ControlDown::State(_)) | None => {
                        self.session = None
                    }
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
    use maknae_agent::halt::{halts, Halt, HaltSender, Until};
    use maknae_agent::notice::{poll_notices, NOTICE_POLL_EVERY};
    use maknae_agent::task_driver::Clock;
    use maknae_proto::{Notice, NoticeId, ProtoErrCode, ProtoError, TaskId};
    use maknae_vault::VaultError;
    use std::future::Future;
    use std::sync::{Arc, Mutex};

    enum Reply {
        Answer(Box<maknae_proto::ControlResponse<AgentNotice>>),
        Frame(FrameClass, Vec<u8>),
        Header(u32, FrameClass),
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
                match reply {
                    Reply::Answer(r) => {
                        let body =
                            maknae_proto::encode_control_down(&ControlDown::Reply(*r)).unwrap();
                        let _ = write_frame(&mut server, FrameClass::Control, &body).await;
                    }
                    Reply::Frame(class, body) => {
                        let _ = write_frame(&mut server, class, &body).await;
                    }
                    Reply::Header(len, class) => {
                        let mut header = len.to_be_bytes().to_vec();
                        header.push(class as u8);
                        let _ = tokio::io::AsyncWriteExt::write_all(&mut server, &header).await;
                        std::future::pending::<()>().await;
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
        ControlLink::new(fake, TransportConfig::default())
    }

    fn answer(result: Result<Vec<Notice<AgentNotice>>, ProtoError>) -> Reply {
        Reply::Answer(Box::new(maknae_proto::ControlResponse {
            protocol_version: PROTOCOL_VERSION,
            result,
        }))
    }

    fn stop(n: u8) -> Notice<AgentNotice> {
        Notice {
            id: NoticeId([n; 16]),
            task: Some(TaskId([n; 16])),
            body: AgentNotice::Stop,
        }
    }

    #[tokio::test]
    async fn a_poll_sends_one_control_frame_with_no_task_and_reads_the_notices() {
        let notices = vec![stop(1), stop(2)];
        let mut link = link(FakeControl::serving(answer(Ok(notices.clone()))));
        assert_eq!(link.notice_poll().await, PollAnswer::Notices(notices));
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
                    verb: ControlVerb::NoticePoll {},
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
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::Undecodable)
        );
    }

    #[tokio::test]
    async fn a_refused_reply_is_mapped_by_read_reply() {
        let refused = |code| {
            answer(Err(ProtoError {
                code,
                message: "sentinel-746".into(),
            }))
        };
        let mut l = link(FakeControl::serving(refused(ProtoErrCode::Unauthorized)));
        assert_eq!(l.notice_poll().await, PollAnswer::Refused);
        let mut l = link(FakeControl::serving(refused(ProtoErrCode::Internal)));
        assert_eq!(
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::Code(ProtoErrCode::Internal))
        );
    }

    #[tokio::test]
    async fn an_oversized_reply_is_undecodable() {
        let over = control_reply_cap::<AgentNotice>() as u32 + 1;
        let mut l = link(FakeControl::serving(Reply::Header(
            over,
            FrameClass::Control,
        )));
        assert_eq!(
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::Undecodable)
        );
    }

    #[tokio::test]
    async fn a_reply_of_another_class_is_undecodable() {
        let body = maknae_proto::encode_control_down(&ControlDown::Reply(
            maknae_proto::ControlResponse::<AgentNotice> {
                protocol_version: PROTOCOL_VERSION,
                result: Ok(vec![stop(3)]),
            },
        ))
        .unwrap();
        for class in [FrameClass::Attempt, FrameClass::Prompt] {
            let mut l = link(FakeControl::serving(Reply::Frame(class, body.clone())));
            assert_eq!(
                l.notice_poll().await,
                PollAnswer::Failed(PollFailure::Undecodable),
                "{class:?}"
            );
        }
    }

    fn state_frame() -> Vec<u8> {
        maknae_proto::encode_control_down(&ControlDown::<AgentNotice>::State(
            maknae_proto::StateResponse {
                protocol_version: PROTOCOL_VERSION,
                result: Ok(maknae_proto::desired::State {
                    epoch: 1,
                    generation: 1,
                    stopped: vec![],
                }),
            },
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn a_closed_connection_with_no_reply_is_undecodable() {
        let mut l = link(FakeControl::serving(Reply::HangUp));
        assert_eq!(
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::Undecodable)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_write_times_out_at_the_read_timeout() {
        let mut l = link(FakeControl::new(Dialled::NeverReads));
        let start = tokio::time::Instant::now();
        assert_eq!(
            l.notice_poll().await,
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
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::Write)
        );
    }

    #[tokio::test]
    async fn a_dial_failure_is_a_dial_failure() {
        let mut l = link(FakeControl::new(Dialled::Refused));
        assert_eq!(l.notice_poll().await, PollAnswer::Failed(PollFailure::Dial));
    }

    #[tokio::test]
    async fn a_kernel_chain_outside_the_control_profile_is_its_own_failure() {
        let mut l = link(FakeControl::new(Dialled::OffProfile));
        assert_eq!(
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::PeerCertificate)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_never_completes_fails_at_the_handshake_timeout() {
        let mut l = link(FakeControl::new(Dialled::NeverConnects));
        let start = tokio::time::Instant::now();
        assert_eq!(
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::Handshake)
        );
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(TransportConfig::default().handshake_timeout_ms)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_reply_times_out_within_the_control_wait() {
        let mut l = link(FakeControl::serving(Reply::Hold));
        let start = tokio::time::Instant::now();
        assert_eq!(
            l.notice_poll().await,
            PollAnswer::Failed(PollFailure::Timeout)
        );
        assert_eq!(
            start.elapsed(),
            class_wait(FrameClass::Control, &TransportConfig::default())
        );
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
        ControlLink::new(k, TransportConfig::default())
    }

    impl Dial for Kernel {
        type Stream = tokio::io::DuplexStream;
        fn dial(&self) -> impl Future<Output = Result<Self::Stream, VaultError>> + Send {
            self.dials.lock().unwrap().push(tokio::time::Instant::now());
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

    /// Reads the next poll on the kernel's end and says when it arrived.
    async fn next_poll(k: &mut tokio::io::DuplexStream) -> tokio::time::Instant {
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
        assert_eq!(
            maknae_proto::decode_control_request(&body).unwrap().verb,
            ControlVerb::NoticePoll {}
        );
        tokio::time::Instant::now()
    }

    async fn down(k: &mut tokio::io::DuplexStream, d: ControlDown<AgentNotice>) {
        let body = maknae_proto::encode_control_down(&d).unwrap();
        write_frame(k, FrameClass::Control, &body).await.unwrap();
    }

    async fn reply(k: &mut tokio::io::DuplexStream, notices: Vec<Notice<AgentNotice>>) {
        down(
            k,
            ControlDown::Reply(maknae_proto::ControlResponse {
                protocol_version: PROTOCOL_VERSION,
                result: Ok(notices),
            }),
        )
        .await;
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

    fn poller(mut link: ControlLink<Kernel>, halt: HaltSender) -> AbortOnDrop {
        AbortOnDrop(tokio::spawn(async move {
            let mut clock = TokioTime(tokio::time::Instant::now());
            poll_notices(&mut link, &mut clock, &halt, &mut |_| {}).await
        }))
    }

    struct AbortOnDrop(tokio::task::JoinHandle<()>);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    fn task(n: u8) -> TaskId {
        TaskId([n; 16])
    }

    fn still_waiting(w: &mut Until<'_>) -> bool {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        std::pin::Pin::new(w).poll(&mut cx).is_pending()
    }

    const PROMPT: Duration = Duration::from_millis(100);

    #[tokio::test(start_paused = true)]
    async fn a_ring_triggers_an_immediate_poll_and_the_stop_halts_the_task() {
        let (link, mut conns, _) = kernel(vec![true]);
        let (sender, halts) = halts();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, vec![]).await;
        let w = halts.until(task(1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        down(&mut k, ControlDown::Ring).await;
        let rang = tokio::time::Instant::now();
        let polled = next_poll(&mut k).await;
        assert!(
            polled - rang < PROMPT,
            "polled {:?} after the ring",
            polled - rang
        );
        reply(&mut k, vec![stop(1)]).await;
        assert_eq!(bounded(w).await, Halt::Stop);
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_claimed_after_the_poll_is_not_halted_by_its_reply() {
        let (link, mut conns, _) = kernel(vec![true]);
        let (sender, halts) = halts();
        let _p = poller(link, sender.clone());
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, vec![]).await;
        down(&mut k, ControlDown::Ring).await;
        next_poll(&mut k).await;
        let mut w = halts.until(task(1));
        reply(&mut k, vec![stop(1)]).await;
        down(&mut k, ControlDown::Ring).await;
        next_poll(&mut k).await;
        assert!(
            still_waiting(&mut w),
            "a reply halted a task claimed after its poll"
        );
        assert!(
            sender.stop(task(1), sender.mark()),
            "the wait is still live"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_ring_during_a_poll_triggers_a_second_poll() {
        let (link, mut conns, _) = kernel(vec![true]);
        let (sender, _halts) = halts();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        down(&mut k, ControlDown::Ring).await;
        reply(&mut k, vec![]).await;
        let replied = tokio::time::Instant::now();
        let second = next_poll(&mut k).await;
        assert!(
            second - replied < PROMPT,
            "second poll {:?} after",
            second - replied
        );
        reply(&mut k, vec![]).await;
        let third = next_poll(&mut k).await;
        assert_eq!(
            third - second,
            NOTICE_POLL_EVERY,
            "one ring queues one poll"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn after_the_kernel_restarts_the_agent_reconnects_and_polls() {
        let (link, mut conns, dials) = kernel(vec![true, false, true]);
        let (sender, halts) = halts();
        let _p = poller(link, sender);
        let mut k = next_conn(&mut conns).await;
        next_poll(&mut k).await;
        reply(&mut k, vec![]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(k);
        let gone = tokio::time::Instant::now();
        let mut k = next_conn(&mut conns).await;
        let polled = next_poll(&mut k).await;
        assert_eq!(polled - gone, RECONNECT_FIRST * 3);
        let dialled: Vec<_> = dials.lock().unwrap().iter().map(|d| *d - gone).collect();
        assert_eq!(dialled[1..], [RECONNECT_FIRST, RECONNECT_FIRST * 3]);
        reply(&mut k, vec![]).await;
        let w = halts.until(task(2));
        down(&mut k, ControlDown::Ring).await;
        next_poll(&mut k).await;
        reply(&mut k, vec![stop(2)]).await;
        assert_eq!(bounded(w).await, Halt::Stop);
    }

    #[tokio::test(start_paused = true)]
    async fn the_reconnect_backoff_is_bounded_at_five_seconds() {
        let mut outcomes = vec![false; 8];
        outcomes.extend([true, true, true]);
        let (mut link, mut conns, _) = kernel(outcomes);
        let mut waits = vec![];
        for _ in 0..8 {
            assert_eq!(
                link.notice_poll().await,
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
            reply(&mut young, vec![]).await;
            told.recv().await;
            drop(young);
            let mut lasting = next_conn(&mut conns).await;
            for _ in 0..2 {
                next_poll(&mut lasting).await;
                reply(&mut lasting, vec![]).await;
            }
            told.recv().await;
            drop(lasting);
        });
        assert!(matches!(link.notice_poll().await, PollAnswer::Failed(_)));
        assert_eq!(
            wake_after(&mut link).await,
            RECONNECT_MAX,
            "a connect alone resets the backoff"
        );
        assert_eq!(link.notice_poll().await, PollAnswer::Notices(vec![]));
        to_kernel.send(()).unwrap();
        assert_eq!(
            wake_after(&mut link).await,
            RECONNECT_MAX,
            "a session that ended inside one poll interval resets the backoff"
        );
        assert_eq!(link.notice_poll().await, PollAnswer::Notices(vec![]));
        tokio::time::sleep(CONTROL_POLL_EVERY).await;
        assert_eq!(link.notice_poll().await, PollAnswer::Notices(vec![]));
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
    fn one_seat(mut conns: Conns) -> AbortOnDrop {
        AbortOnDrop(tokio::spawn(async move {
            let mut seated: Option<AbortOnDrop> = None;
            while let Some(mut k) = conns.recv().await {
                seated = Some(AbortOnDrop(tokio::spawn(async move {
                    loop {
                        next_poll(&mut k).await;
                        reply(&mut k, vec![]).await;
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
        let (sender, _halts) = halts();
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
        assert!(matches!(link.notice_poll().await, PollAnswer::Failed(_)));
        bounded(served).await.unwrap();
        let t = tokio::time::Instant::now();
        bounded(link.wake()).await;
        assert_eq!(t.elapsed(), RECONNECT_FIRST);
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
                &maknae_proto::encode_control_down(&ControlDown::Reply(
                    maknae_proto::ControlResponse::<AgentNotice> {
                        protocol_version: PROTOCOL_VERSION,
                        result: Ok(vec![stop(8)]),
                    },
                ))
                .unwrap(),
            )
            .await;
            let mut fresh = next_conn(&mut conns).await;
            next_poll(&mut fresh).await;
            reply(&mut fresh, vec![stop(9)]).await;
            (stale, fresh)
        });
        let dropped = tokio::time::timeout(Duration::from_secs(1), link.notice_poll()).await;
        assert!(dropped.is_err(), "the poll was answered");
        to_kernel.send(()).unwrap();
        assert_eq!(link.notice_poll().await, PollAnswer::Notices(vec![stop(9)]));
        assert_eq!(dials.lock().unwrap().len(), 2);
        drop(bounded(served).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unexpected_frame_between_polls_drops_the_stream_and_reconnects() {
        let unsolicited = maknae_proto::encode_control_down(&ControlDown::Reply(
            maknae_proto::ControlResponse::<AgentNotice> {
                protocol_version: PROTOCOL_VERSION,
                result: Ok(vec![stop(5)]),
            },
        ))
        .unwrap();
        for frame in [unsolicited, state_frame(), vec![0xff]] {
            let (mut link, mut conns, _) = kernel(vec![true, true]);
            let served = tokio::spawn(async move {
                let mut k = next_conn(&mut conns).await;
                next_poll(&mut k).await;
                reply(&mut k, vec![]).await;
                (k, conns)
            });
            assert_eq!(link.notice_poll().await, PollAnswer::Notices(vec![]));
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
                reply(&mut k, vec![stop(6)]).await;
                k
            });
            assert_eq!(link.notice_poll().await, PollAnswer::Notices(vec![stop(6)]));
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
            reply(&mut k, vec![stop(7)]).await;
            k
        });
        assert_eq!(link.notice_poll().await, PollAnswer::Notices(vec![stop(7)]));
        let _k = served.await.unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::pin::pin!(link.wake()).poll(&mut cx).is_ready());
    }

    #[tokio::test]
    async fn a_state_answering_a_notice_poll_is_undecodable_whatever_follows() {
        let (mut link, mut conns, _) = kernel(vec![true]);
        let served = tokio::spawn(async move {
            let mut k = next_conn(&mut conns).await;
            next_poll(&mut k).await;
            write_frame(&mut k, FrameClass::Control, &state_frame())
                .await
                .unwrap();
            reply(&mut k, vec![stop(4)]).await;
            k
        });
        assert_eq!(
            link.notice_poll().await,
            PollAnswer::Failed(PollFailure::Undecodable)
        );
        drop(bounded(served).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_reply_drops_the_stream_and_waits_a_whole_tick() {
        let (mut link, mut conns, _) = kernel(vec![true]);
        let served = tokio::spawn(async move {
            let mut k = next_conn(&mut conns).await;
            next_poll(&mut k).await;
            down(
                &mut k,
                ControlDown::Reply(maknae_proto::ControlResponse {
                    protocol_version: PROTOCOL_VERSION,
                    result: Err(ProtoError {
                        code: ProtoErrCode::Unauthorized,
                        message: "sentinel-772-refused".into(),
                    }),
                }),
            )
            .await;
            let mut rest = vec![];
            bounded(tokio::io::AsyncReadExt::read_to_end(&mut k, &mut rest)).await
        });
        assert_eq!(link.notice_poll().await, PollAnswer::Refused);
        assert_eq!(served.await.unwrap().unwrap(), 0);
        let t = tokio::time::Instant::now();
        bounded(link.wake()).await;
        assert_eq!(t.elapsed(), NOTICE_POLL_EVERY);
    }
}
