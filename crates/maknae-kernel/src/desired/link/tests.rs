//! Standing links over fake members on in-memory duplexes, under paused time.
use super::*;
use crate::desired::notice::Raised;
use crate::desired::status::Transition;
use crate::desired::{MemControl, RECEIVED_AHEAD_MAX};
use crate::enrollment::{EnrollmentView, FixedEnrollment};
use crate::launch_order::{HelperTarget, LaunchError, LaunchTarget, RunnerTarget};
use crate::task::{CutCause, NewCut, StopFacts};

use crate::desired::graphs::Built;
use maknae_config::AgentId;
use maknae_proto::desired::{CrlPart, GraphReport, GraphVersion, CRL_PART_MAX};
use maknae_proto::desired::{TaskRun, CONTROL_MISSED_MAX};
use maknae_proto::{TaskClose, TaskId};
use maknae_vault::graph_sig::{check_graph, SignedGraph};
use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
use maknae_vault::Audience;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

const EPOCH: u64 = 7;
const WAIT: Duration = Duration::from_secs(120);

fn id(s: &str) -> AgentId {
    AgentId::parse(s).unwrap()
}

fn run(n: u32) -> TaskRun {
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&n.to_be_bytes());
    TaskRun {
        task: TaskId(b),
        run: 1,
    }
}

fn working(n: u32) -> StopFacts {
    StopFacts {
        working: [run(n)].into(),
        ..StopFacts::default()
    }
}

fn cut_of(n: u32) -> NewCut {
    NewCut {
        run: run(n),
        agent: id("hobi"),
        cause: CutCause::Close(TaskClose::Stopped),
        by: crate::desired::Initiator::Kernel,
        tasker: maknae_proto::Tasker::Uid(1002),
        held_for: None,
    }
}

/// A member endpoint: each open hands the member's end of a fresh duplex to the test.
struct Dial {
    conns: mpsc::UnboundedSender<DuplexStream>,
    opened: Mutex<Vec<Instant>>,
    refuse: AtomicBool,
    close: AtomicBool,
    buf: usize,
}

impl Dial {
    fn new() -> (Arc<Dial>, mpsc::UnboundedReceiver<DuplexStream>) {
        Self::sized(1 << 16)
    }

    fn sized(buf: usize) -> (Arc<Dial>, mpsc::UnboundedReceiver<DuplexStream>) {
        let (conns, rx) = mpsc::unbounded_channel();
        let dial = Dial {
            conns,
            opened: Mutex::default(),
            refuse: AtomicBool::new(false),
            close: AtomicBool::new(false),
            buf,
        };
        (Arc::new(dial), rx)
    }

    fn opened(&self) -> Vec<Instant> {
        self.opened.lock().unwrap().clone()
    }

    fn gaps(&self) -> Vec<Duration> {
        self.opened().windows(2).map(|w| w[1] - w[0]).collect()
    }
}

impl StandingDial for Dial {
    fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>> {
        Box::pin(async move {
            self.opened.lock().unwrap().push(Instant::now());
            if self.refuse.load(Ordering::SeqCst) {
                return Err("sentinel-875-refused".into());
            }
            let (ours, theirs) = tokio::io::duplex(self.buf);
            if !self.close.load(Ordering::SeqCst) {
                let _ = self.conns.send(theirs);
            }
            Ok(Box::new(ours) as StandingIo)
        })
    }
}

/// The member's side of one session.
struct Member {
    io: DuplexStream,
    read: usize,
}

/// More frames than any test here reads: a wait for a frame that never comes ends at it, since
/// beats go on arriving on paused time.
const FRAMES_MAX: usize = 1_000;

impl Member {
    /// The next connection, its opening frame checked.
    async fn accept(rx: &mut mpsc::UnboundedReceiver<DuplexStream>, c: &Component) -> Member {
        let mut io = timeout(WAIT, rx.recv())
            .await
            .expect("dialled in time")
            .expect("the dial is open");
        match c {
            Component::Egress => assert_eq!(
                read_framed::<EgressOrder, _>(&mut io).await.unwrap(),
                EgressOrder::Control
            ),
            Component::Runner(_) | Component::Helper { .. } => assert_eq!(
                read_framed::<RunUp, _>(&mut io).await.unwrap(),
                RunUp::Control
            ),
            Component::Proxy | Component::Agent { .. } | Component::PersonHelper(_) => {}
        }
        Member { io, read: 0 }
    }

    async fn down(&mut self) -> StandingDown {
        self.read += 1;
        assert!(self.read <= FRAMES_MAX, "no awaited frame in {FRAMES_MAX}");
        timeout(WAIT, read_framed::<StandingDown, _>(&mut self.io))
            .await
            .expect("a frame in time")
            .expect("a frame")
    }

    async fn state(&mut self) -> State<Resource> {
        match self.down().await {
            StandingDown::State(s) => s,
            other => panic!("{other:?} where a state was due"),
        }
    }

    async fn beat(&mut self) -> (u64, u64) {
        match self.down().await {
            StandingDown::Beat {
                epoch,
                generation,
                graph: None,
            } => (epoch, generation),
            other => panic!("{other:?} where a beat was due"),
        }
    }

    async fn part(&mut self) -> CrlPart {
        match self.down().await {
            StandingDown::CrlPart(part) => part,
            other => panic!("{other:?} where a list part was due"),
        }
    }

    /// The next frame, read with the kernel held after its length prefix while `between` runs.
    async fn down_split(&mut self, between: impl FnOnce()) -> StandingDown {
        let mut frame = vec![0u8; 4];
        timeout(WAIT, self.io.read_exact(&mut frame))
            .await
            .unwrap()
            .unwrap();
        between();
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        frame.resize(4 + len, 0);
        timeout(WAIT, self.io.read_exact(&mut frame[4..]))
            .await
            .unwrap()
            .unwrap();
        maknae_proto::launch_wire::decode_frame(&frame).unwrap()
    }

    /// Parts from `first` on, to the last, put back together.
    async fn rest_of_list(&mut self, first: CrlPart) -> Vec<u8> {
        let mut part = first;
        let mut whole = Vec::new();
        loop {
            whole.extend_from_slice(&part.bytes.0);
            if part.last {
                return whole;
            }
            let next = self.part().await;
            assert_eq!(next.index, part.index + 1);
            part = next;
        }
    }

    async fn ack_in(&mut self, epoch: u64, received: u64, applied: Applied) {
        let ack = Ack {
            epoch,
            received,
            applied,
        };
        write_framed(&mut self.io, &StandingUp::Ack(ack))
            .await
            .unwrap();
    }

    async fn ack(&mut self, received: u64, applied: Applied) {
        self.ack_in(EPOCH, received, applied).await;
    }

    /// Reads until the kernel closes the session.
    async fn closed(&mut self) {
        timeout(WAIT, async {
            while read_framed::<StandingDown, _>(&mut self.io).await.is_ok() {}
        })
        .await
        .expect("the session closed in time");
    }
}

fn failed(code: ApplyFailure, generation: u64) -> Applied {
    Applied::Failed {
        code,
        generation,
        task: None,
    }
}

struct Kit {
    desired: Arc<Desired>,
    links: Links,
    notes: mpsc::Receiver<Note>,
    crl: Arc<maknae_vault::Crl>,
}

impl Kit {
    fn over(
        desired: Arc<Desired>,
        view: Arc<dyn EnrollmentView>,
        wanting: Arc<dyn Wanting>,
        dialing: Option<Arc<dyn Dialing>>,
    ) -> Kit {
        let (tx, notes) = Notes::channel();
        let crl = maknae_vault::Crl::none();
        let links = Links::new(
            Arc::clone(&desired),
            Arc::new(TaskStore::new()),
            view,
            wanting,
            tx,
            Arc::clone(&crl),
        );
        if let Some(dialing) = dialing {
            links.dial(dialing);
        }
        Kit {
            desired,
            links,
            notes,
            crl,
        }
    }

    /// One cut of hobi's run `n`, owed by every held component that routes him.
    fn cut(&self, n: u32) {
        self.desired.publish(&working(n), vec![cut_of(n)]);
    }

    fn site(&self) {
        self.desired.inject_site(true);
        self.desired.publish(&StopFacts::default(), Vec::new());
    }

    fn notes(&mut self) -> Vec<Note> {
        let mut out = Vec::new();
        while let Ok(n) = self.notes.try_recv() {
            out.push(n);
        }
        out
    }

    fn applies(&mut self) -> Vec<(u64, String)> {
        self.notes()
            .into_iter()
            .filter_map(|n| match n {
                Note::Apply {
                    generation, reason, ..
                } => Some((generation, reason)),
                Note::Channel(_) => None,
            })
            .collect()
    }
}

fn fresh() -> Arc<Desired> {
    Desired::in_memory(EPOCH).unwrap()
}

fn fixed(dials: &[(Component, Arc<Dial>)]) -> Arc<Fixed> {
    Arc::new(Fixed(
        dials
            .iter()
            .map(|(c, d)| (c.clone(), Arc::clone(d) as Arc<dyn StandingDial>))
            .collect(),
    ))
}

impl Kit {
    fn fixed(desired: Arc<Desired>, view: Arc<dyn EnrollmentView>, fixed: Arc<Fixed>) -> Kit {
        Kit::over(desired, view, Arc::clone(&fixed) as _, Some(fixed))
    }
}

fn nobody() -> Arc<dyn EnrollmentView> {
    Arc::new(FixedEnrollment(BTreeMap::new()))
}

fn kit(dials: &[(Component, Arc<Dial>)]) -> Kit {
    Kit::fixed(fresh(), nobody(), fixed(dials))
}

/// Egress linked, its first state read, and one cut of hobi's published to it.
async fn egress_with_a_cut() -> (Kit, Arc<Dial>, Member, State<Resource>) {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    k.cut(1);
    let s = m.state().await;
    assert_eq!(s.stopped, vec![Resource::Task(run(1))]);
    (k, dial, m, s)
}

#[tokio::test(start_paused = true)]
async fn a_stop_reaches_every_member_concurrently_and_a_stalled_one_delays_none() {
    let (stalled, mut stalled_rx) = Dial::sized(1);
    let members = [
        Component::Proxy,
        Component::Runner(Audience::People),
        Component::Runner(Audience::Agents),
    ];
    let mut dials = vec![(Component::Egress, stalled)];
    let mut rxs = Vec::new();
    for c in &members {
        let (d, rx) = Dial::new();
        dials.push((c.clone(), d));
        rxs.push(rx);
    }
    let k = kit(&dials);
    k.links.follow();
    let _never_read = timeout(WAIT, stalled_rx.recv()).await.unwrap().unwrap();
    let mut held = Vec::new();
    for (c, rx) in members.iter().zip(&mut rxs) {
        let mut m = Member::accept(rx, c).await;
        assert_eq!(m.state().await.generation, 0);
        held.push(m);
    }
    let at = Instant::now();
    k.site();
    for m in &mut held {
        let s = m.state().await;
        assert!(s.generation > 0);
        assert_eq!(s.stopped, vec![Resource::Site]);
    }
    assert_eq!(Instant::now(), at, "no member waited on the stalled one");
}

/// The kernel's list naming `count` serials from `first`, several parts long at 400 or more.
fn listing(first: u16, count: u16) -> Vec<u8> {
    let serials: Vec<[u8; 20]> = (first..first + count)
        .map(|n| {
            let mut s = [0x40; 20];
            s[18..].copy_from_slice(&n.to_be_bytes());
            s
        })
        .collect();
    maknae_vault::encode_list(serials.iter().map(|s| s.as_slice()))
}

#[tokio::test(start_paused = true)]
async fn a_member_that_connects_is_sent_its_state_then_the_list_in_parts() {
    let der = listing(0, 600);
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, dial)]);
    k.crl.install(&der).unwrap();
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    let first = m.part().await;
    assert_eq!(first.index, 0);
    assert!(!first.last, "the list takes more than one part");
    assert_eq!(m.rest_of_list(first).await, der);
    assert_eq!(m.beat().await, (EPOCH, 0), "the list is sent once");
}

#[tokio::test(start_paused = true)]
async fn a_state_published_while_a_list_is_being_sent_goes_out_before_the_next_part() {
    let der = listing(0, 600);
    let (dial, mut rx) = Dial::sized(64);
    let k = kit(&[(Component::Egress, dial)]);
    k.crl.install(&der).unwrap();
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    let StandingDown::CrlPart(first) = m.down_split(|| k.site()).await else {
        panic!("part 0 was due");
    };
    assert_eq!(first.index, 0);
    let s = m.state().await;
    assert_eq!(
        s.stopped,
        vec![Resource::Site],
        "the stop goes before the next part"
    );
    let next = m.part().await;
    assert_eq!(next.index, 1, "the list goes on where it was");
    let mut whole = first.bytes.0.to_vec();
    whole.extend(m.rest_of_list(next).await);
    assert_eq!(whole, der);
}

#[tokio::test(start_paused = true)]
async fn a_list_installed_while_another_is_being_sent_starts_again_at_part_0() {
    let (older, newer) = (listing(0, 600), listing(1000, 700));
    let (dial, mut rx) = Dial::sized(64);
    let k = kit(&[(Component::Egress, dial)]);
    k.crl.install(&older).unwrap();
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    let StandingDown::CrlPart(first) = m.down_split(|| k.crl.install(&newer).unwrap()).await else {
        panic!("part 0 was due");
    };
    assert_eq!(first.bytes.0.as_slice(), &older[..CRL_PART_MAX]);
    let restart = m.part().await;
    assert_eq!(restart.index, 0, "the newer list starts again at part 0");
    assert_eq!(m.rest_of_list(restart).await, newer);
}

#[tokio::test(start_paused = true)]
async fn a_member_that_was_down_is_sent_its_whole_state_first_on_reconnect() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    drop(m);
    k.site();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    let s = m.state().await;
    assert_eq!((s.epoch, s.generation), (EPOCH, 1));
    assert_eq!(s.stopped, vec![Resource::Site]);
}

#[tokio::test(start_paused = true)]
async fn a_lost_ack_is_recovered_by_the_next_beat() {
    let (k, _dial, mut m, s) = egress_with_a_cut().await;
    assert_eq!(m.beat().await, (EPOCH, s.generation));
    assert!(k.desired.owes(&Component::Egress));
    m.ack(s.generation, Applied::Through(s.generation)).await;
    let after = m.state().await;
    assert_eq!(after.generation, s.generation + 1);
    assert!(after.stopped.is_empty());
    assert!(!k.desired.owes(&Component::Egress));
}

#[tokio::test(start_paused = true)]
async fn a_lost_state_frame_is_resent_when_the_beat_shows_the_member_behind() {
    let (_k, _dial, mut m, lost) = egress_with_a_cut().await;
    m.ack(0, Applied::Through(0)).await;
    let at = Instant::now();
    assert_eq!(m.state().await, lost);
    assert!(Instant::now() > at, "the state rides the next beat");
}

#[tokio::test(start_paused = true)]
async fn a_slow_apply_is_sent_its_state_once() {
    let (k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    m.ack(g, Applied::Nothing).await;
    let mut beats = 0;
    for _ in 0..5 {
        assert_eq!(m.beat().await, (EPOCH, g));
        beats += 1;
        m.ack(g, failed(ApplyFailure::StillRunning, g)).await;
    }
    assert_eq!(m.beat().await, (EPOCH, g));
    beats += 1;
    m.ack(g, Applied::Through(g)).await;
    assert_eq!(m.state().await.generation, g + 1);
    assert_eq!(beats, 6);
    assert!(!k.desired.owes(&Component::Egress));
}

#[tokio::test(start_paused = true)]
async fn a_member_behind_in_received_is_resent_at_most_once_per_beat() {
    let (_k, _dial, mut m, s) = egress_with_a_cut().await;
    for _ in 0..3 {
        m.ack(0, Applied::Through(0)).await;
    }
    assert_eq!(m.state().await, s);
    assert_eq!(m.beat().await, (EPOCH, s.generation));
}

#[tokio::test(start_paused = true)]
async fn a_still_running_failure_is_recorded_once_and_applied_when_the_member_says_so() {
    let (mut k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    for _ in 0..3 {
        m.ack(g, failed(ApplyFailure::StillRunning, g)).await;
        m.beat().await;
    }
    assert!(k.desired.owes(&Component::Egress));
    m.ack(g, Applied::Through(g)).await;
    assert_eq!(m.state().await.generation, g + 1);
    assert!(!k.desired.owes(&Component::Egress));
    assert_eq!(k.applies(), [(g, "failed: still-running".to_owned())]);
}

#[tokio::test(start_paused = true)]
async fn a_still_running_failure_is_noted_only_above_the_last_and_never_above_the_kernels() {
    let (mut k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    for reported in [g, g - 1, g, g - 1, g, g + 1, g + 7] {
        m.ack(g, failed(ApplyFailure::StillRunning, reported)).await;
        m.beat().await;
    }
    k.cut(2);
    let next = m.state().await.generation;
    m.ack(next, failed(ApplyFailure::StillRunning, next)).await;
    m.beat().await;
    assert_eq!(
        k.applies(),
        [
            (g, "failed: still-running".to_owned()),
            (next, "failed: still-running".to_owned())
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_member_alternating_recovery_and_an_undecodable_failure_is_noted_once_per_generation() {
    let (mut k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    m.ack(g, failed(ApplyFailure::Undecodable, g)).await;
    m.ack(g, Applied::Through(g)).await;
    let next = m.state().await.generation;
    for _ in 0..4 {
        m.ack(next, failed(ApplyFailure::Undecodable, next)).await;
        m.ack(next, Applied::Through(next)).await;
    }
    m.ack(next, failed(ApplyFailure::Undecodable, next + 3))
        .await;
    m.beat().await;
    assert_eq!(
        k.applies(),
        [
            (g, "failed: undecodable".to_owned()),
            (next, "failed: undecodable".to_owned())
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn an_apply_failure_is_recorded_and_retires_nothing() {
    let (mut k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    m.ack(g, failed(ApplyFailure::Undecodable, g)).await;
    m.beat().await;
    assert!(k.desired.owes(&Component::Egress));
    assert_eq!(k.applies(), [(g, "failed: undecodable".to_owned())]);
}

#[tokio::test(start_paused = true)]
async fn an_apply_note_carries_what_the_member_claimed_and_whether_it_was_taken() {
    let (mut k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    let stale = Ack {
        epoch: EPOCH + 1,
        received: g,
        applied: failed(ApplyFailure::Undecodable, g),
    };
    m.ack_in(stale.epoch, stale.received, stale.applied).await;
    assert_eq!(m.state().await.generation, g);
    let taken = Ack {
        epoch: EPOCH,
        received: g,
        applied: failed(ApplyFailure::StillRunning, g),
    };
    m.ack(taken.received, taken.applied).await;
    m.beat().await;
    let note = |reason: &str, claim| Note::Apply {
        component: Component::Egress,
        generation: g,
        reason: reason.into(),
        code: None,
        claim: Some(claim),
    };
    assert_eq!(
        k.notes(),
        [
            note("failed: undecodable", (stale, true)),
            note("failed: still-running", (taken, false)),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_report_that_cannot_be_passed_closes_the_session_and_is_recorded_once() {
    let (dial, mut rx) = Dial::new();
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    for received in [
        RECEIVED_AHEAD_MAX + 1,
        RECEIVED_AHEAD_MAX + 1,
        u64::MAX,
        RECEIVED_AHEAD_MAX + 1,
    ] {
        let mut m = Member::accept(&mut rx, &Component::Egress).await;
        assert_eq!(m.state().await.generation, 0);
        m.ack(received, Applied::Nothing).await;
        m.closed().await;
    }
    assert_eq!(
        k.applies(),
        [
            (RECEIVED_AHEAD_MAX + 1, "failed: generation".to_owned()),
            (u64::MAX, "failed: generation".to_owned())
        ],
        "each refusal once, rising"
    );
    assert_eq!(
        k.desired
            .member(&Component::Egress)
            .unwrap()
            .borrow()
            .generation,
        0
    );
}

#[tokio::test(start_paused = true)]
async fn a_report_above_the_kernels_generation_is_passed_and_republished() {
    let (dial, mut rx) = Dial::new();
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    m.ack(5, Applied::Nothing).await;
    assert_eq!(m.state().await.generation, 6);
    m.ack(6 + RECEIVED_AHEAD_MAX, Applied::Nothing).await;
    assert_eq!(m.state().await.generation, 7 + RECEIVED_AHEAD_MAX);
    assert!(k.applies().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_undecodable_failure_is_recorded_once_per_generation_across_sessions_and_recovery() {
    let (dial, mut rx) = Dial::new();
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    for _ in 0..3 {
        let mut m = Member::accept(&mut rx, &Component::Egress).await;
        assert_eq!(m.state().await.generation, 0);
        m.ack(0, failed(ApplyFailure::Undecodable, 0)).await;
        m.beat().await;
    }
    assert_eq!(k.applies().len(), 1);
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    m.ack(0, Applied::Through(0)).await;
    m.ack(0, failed(ApplyFailure::Undecodable, 0)).await;
    m.beat().await;
    assert!(
        k.applies().is_empty(),
        "the same generation again, after recovery"
    );
}

#[tokio::test(start_paused = true)]
async fn a_member_that_never_answers_is_lost_and_still_owed_its_cuts_until_it_answers() {
    let (dial, mut rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let mut k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    k.cut(1);
    for _ in 0..(CONTROL_MISSED_MAX + 2) {
        tokio::time::sleep(CONTROL_POLL_EVERY).await;
        k.links.tick();
    }
    let status = Arc::clone(k.desired.status());
    assert_eq!(status.lost(&Component::Egress), Some(true));
    assert!(k.desired.owes(&Component::Egress));
    assert_eq!(
        k.notes(),
        [
            Note::Channel(Transition::Lost(Component::Egress)),
            Note::Channel(Transition::KernelLost),
        ]
    );
    dial.refuse.store(false, Ordering::SeqCst);
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    let s = m.state().await;
    assert_eq!(s.stopped, vec![Resource::Task(run(1))]);
    m.ack(s.generation, Applied::Through(s.generation)).await;
    assert!(m.state().await.stopped.is_empty());
    assert!(!k.desired.owes(&Component::Egress));
    assert_eq!(status.lost(&Component::Egress), Some(false));
    k.links.tick();
    let channel: Vec<Note> = k
        .notes()
        .into_iter()
        .filter(|n| matches!(n, Note::Channel(_)))
        .collect();
    assert_eq!(
        channel,
        [
            Note::Channel(Transition::KernelRecovered),
            Note::Channel(Transition::Recovered(Component::Egress)),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn silence_withholds_nothing() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    k.cut(1);
    let s = m.state().await;
    m.ack(s.generation, Applied::Nothing).await;
    m.beat().await;
    drop(m);
    for _ in 0..=CONTROL_MISSED_MAX {
        k.links.tick();
    }
    let status = Arc::clone(k.desired.status());
    assert_eq!(status.lost(&Component::Egress), Some(true));
    assert!(k.desired.owes(&Component::Egress));
    let mut again = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(again.state().await, s);
    assert!(dial.opened().len() >= 2);
}

#[test]
fn the_redial_backoff_starts_at_one_second_and_is_bounded_at_five() {
    crate::test_fixtures::within_wait_paused(redial_backoff);
}

async fn redial_backoff() {
    let (dial, _rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    tokio::time::sleep(Duration::from_secs(30)).await;
    let secs: Vec<u64> = dial.gaps().iter().map(Duration::as_secs).collect();
    assert_eq!(secs[..6], [1, 2, 4, 5, 5, 5]);
    assert_eq!(LINK_REDIAL_FIRST, Duration::from_secs(1));
    assert_eq!(LINK_REDIAL_MAX, Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn a_member_that_closes_at_once_is_never_redialed_sooner_than_the_first_backoff() {
    let (dial, _rx) = Dial::new();
    dial.close.store(true, Ordering::SeqCst);
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    tokio::time::sleep(Duration::from_secs(20)).await;
    let gaps = dial.gaps();
    assert!(gaps.len() >= 4, "{gaps:?}");
    let secs: Vec<u64> = gaps.iter().map(Duration::as_secs).collect();
    assert_eq!(secs[..4], [1, 2, 4, 5]);
}

#[tokio::test(start_paused = true)]
async fn a_dial_that_never_answers_is_bounded_and_redialed() {
    struct Hangs(AtomicUsize);
    impl StandingDial for Hangs {
        fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
    }
    let hangs = Arc::new(Hangs(AtomicUsize::new(0)));
    let wanting = Arc::new(Fixed(
        [(
            Component::Egress,
            Arc::clone(&hangs) as Arc<dyn StandingDial>,
        )]
        .into(),
    ));
    let k = Kit::fixed(fresh(), nobody(), wanting);
    k.links.follow();
    tokio::time::sleep(LINK_IO_WITHIN + LINK_REDIAL_FIRST + Duration::from_millis(1)).await;
    assert_eq!(hangs.0.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_member_that_never_reads_is_closed_at_the_write_bound() {
    let (dial, mut rx) = Dial::sized(1);
    let k = kit(&[(Component::Proxy, Arc::clone(&dial))]);
    k.links.follow();
    let _never_read = timeout(WAIT, rx.recv()).await.unwrap().unwrap();
    tokio::time::sleep(LINK_IO_WITHIN - Duration::from_millis(1)).await;
    assert_eq!(dial.opened().len(), 1);
    tokio::time::sleep(LINK_REDIAL_FIRST + Duration::from_millis(2)).await;
    assert_eq!(dial.opened().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_ack_from_another_epoch_has_the_state_sent_again_and_retires_nothing() {
    let (k, _dial, mut m, s) = egress_with_a_cut().await;
    m.ack_in(EPOCH + 1, s.generation, Applied::Through(s.generation))
        .await;
    assert_eq!(m.state().await, s);
    assert!(k.desired.owes(&Component::Egress));
}

#[tokio::test(start_paused = true)]
async fn a_graph_report_leaves_the_session_open() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    m.state().await;
    let report = StandingUp::Graph(Default::default());
    write_framed(&mut m.io, &report).await.unwrap();
    m.beat().await;
    m.beat().await;
}

const KEY: maknae_crypto::plane_key::PlaneKey = maknae_crypto::plane_key::PlaneKey::MlDsa87;

/// `name`'s graph at policy `n`, whose endpoint alone is `len` bytes long.
fn graph_named(name: &str, n: u8, len: usize) -> Built {
    Built::of(
        maknae_graph::component::encode(&maknae_graph::component::ComponentGraph {
            component: name.into(),
            host: TRUST_DOMAIN.into(),
            policy: [n; 48],
            providers: vec![maknae_graph::component::Provider {
                name: "openai".into(),
                endpoint: format!("https://api.example.test/{}", "a".repeat(len)),
            }],
            tools: Vec::new(),
        })
        .unwrap(),
    )
}

/// Egress's graph at policy `n`, three parts or more once signed.
fn egress_graph(n: u8) -> Built {
    graph_named("maknae-egress", n, 10_000)
}

/// The kernel's identity as the links sign with it, which the test may replace.
struct Signer {
    ca: TestCa,
    slot: Arc<Mutex<Option<maknae_vault::PlaneIdentity>>>,
}

impl Signer {
    fn over(k: &Kit) -> Signer {
        let ca = TestCa::new(KEY);
        let slot = Arc::new(Mutex::new(Some(ca.kernel(KEY, None))));
        let held = Arc::clone(&slot);
        k.desired
            .graphs()
            .sign_with(Arc::new(move || held.lock().unwrap().clone()));
        Signer { ca, slot }
    }

    fn renew(&self) -> maknae_vault::PlaneIdentity {
        let identity = self.ca.kernel(KEY, None);
        *self.slot.lock().unwrap() = Some(identity.clone());
        identity
    }

    /// The whole as `component` checks it.
    fn checked(&self, whole: &[u8], component: &str) -> SignedGraph {
        let signed = SignedGraph::from_wire(whole).unwrap();
        check_graph(
            &self.ca.trust(),
            TRUST_DOMAIN,
            component,
            &signed,
            maknae_io::now_since_epoch().unwrap(),
        )
        .unwrap();
        signed
    }
}

fn named(graph: Option<GraphVersion>) -> StandingDown {
    StandingDown::Beat {
        epoch: EPOCH,
        generation: 0,
        graph,
    }
}

impl Member {
    async fn graph_part(&mut self) -> CrlPart {
        match self.down().await {
            StandingDown::GraphPart(part) => part,
            other => panic!("{other:?} where a graph part was due"),
        }
    }

    /// Graph parts from `first` on, to the last, put back together.
    async fn rest_of_graph(&mut self, first: CrlPart) -> Vec<u8> {
        let mut part = first;
        let mut whole = Vec::new();
        loop {
            whole.extend_from_slice(&part.bytes.0);
            if part.last {
                return whole;
            }
            let next = self.graph_part().await;
            assert_eq!(next.index, part.index + 1);
            part = next;
        }
    }

    /// The next graph part, past beats only.
    async fn next_graph_part(&mut self) -> CrlPart {
        loop {
            match self.down().await {
                StandingDown::GraphPart(part) => return part,
                StandingDown::Beat { .. } => {}
                other => panic!("{other:?} where a beat or a graph part was due"),
            }
        }
    }

    async fn report(&mut self, received: Option<GraphVersion>, applied: Option<GraphVersion>) {
        let up = StandingUp::Graph(GraphReport { received, applied });
        write_framed(&mut self.io, &up).await.unwrap();
    }

    /// Only beats until `until`.
    async fn only_beats_until(&mut self, until: Instant) {
        while Instant::now() < until {
            match self.down().await {
                StandingDown::Beat { .. } => {}
                other => panic!("{other:?} where only beats were due"),
            }
        }
    }
}

/// Egress linked over a pipe of `buf` bytes, wanting `built`, and read to its state.
async fn egress_wanting(buf: usize, built: Built) -> (Kit, Signer, Member) {
    let (dial, mut rx) = Dial::sized(buf);
    let k = kit(&[(Component::Egress, dial)]);
    let signer = Signer::over(&k);
    k.desired.graphs().publish(&Component::Egress, Some(built));
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    (k, signer, m)
}

#[tokio::test(start_paused = true)]
async fn a_session_names_the_version_at_once_then_sends_the_graph_in_parts() {
    let built = egress_graph(1);
    let v = built.version;
    let (_k, signer, mut m) = egress_wanting(1 << 16, built).await;
    let at = Instant::now();
    assert_eq!(m.down().await, named(Some(v)));
    assert_eq!(Instant::now(), at, "named at once, not at the next beat");
    let first = m.graph_part().await;
    assert_eq!((first.index, first.last), (0, false));
    let whole = m.rest_of_graph(first).await;
    let signed = signer.checked(&whole, "maknae-egress");
    assert_eq!(GraphVersion::from(signed.version()), v);
}

#[tokio::test(start_paused = true)]
async fn a_stop_published_while_a_graph_is_being_sent_goes_out_before_the_next_part() {
    let built = egress_graph(1);
    let v = built.version;
    let (k, signer, mut m) = egress_wanting(64, built).await;
    assert_eq!(m.down().await, named(Some(v)));
    let StandingDown::GraphPart(first) = m.down_split(|| k.site()).await else {
        panic!("part 0 was due");
    };
    assert_eq!(first.index, 0);
    let s = m.state().await;
    assert_eq!(
        s.stopped,
        vec![Resource::Site],
        "the stop goes before the next part"
    );
    let next = m.graph_part().await;
    assert_eq!(next.index, 1, "the graph goes on where it was");
    assert!(!next.last, "three parts or more");
    let mut whole = first.bytes.0.to_vec();
    whole.extend(m.rest_of_graph(next).await);
    signer.checked(&whole, "maknae-egress");
}

#[tokio::test(start_paused = true)]
async fn a_graph_built_while_another_is_being_sent_is_named_at_once_and_starts_at_part_0() {
    let (older, newer) = (egress_graph(1), egress_graph(2));
    let (v1, v2) = (older.version, newer.version);
    let (k, signer, mut m) = egress_wanting(64, older).await;
    assert_eq!(m.down().await, named(Some(v1)));
    let graphs = Arc::clone(k.desired.graphs());
    let mut newer = Some(newer);
    let StandingDown::GraphPart(first) = m
        .down_split(|| graphs.publish(&Component::Egress, newer.take()))
        .await
    else {
        panic!("part 0 was due");
    };
    assert_eq!(first.index, 0);
    assert_eq!(
        m.down().await,
        named(Some(v2)),
        "the newer graph is named at once"
    );
    let restart = m.graph_part().await;
    assert_eq!(restart.index, 0, "the newer graph starts at part 0");
    let whole = m.rest_of_graph(restart).await;
    let signed = signer.checked(&whole, "maknae-egress");
    assert_eq!(GraphVersion::from(signed.version()), v2);
}

#[tokio::test(start_paused = true)]
async fn every_beat_names_the_version_and_none_when_no_graph_can_be_built() {
    let built = egress_graph(1);
    let v = built.version;
    let (k, _signer, mut m) = egress_wanting(1 << 16, built).await;
    let at = Instant::now();
    assert_eq!(m.down().await, named(Some(v)));
    let first = m.graph_part().await;
    m.rest_of_graph(first).await;
    m.report(Some(v), Some(v)).await;
    assert_eq!(m.down().await, named(Some(v)));
    assert_eq!(Instant::now(), at + CONTROL_POLL_EVERY);
    k.desired.graphs().publish(&Component::Egress, None);
    let at = Instant::now();
    assert_eq!(m.down().await, named(None));
    assert_eq!(
        Instant::now(),
        at,
        "a graph that cannot be built is unnamed at once"
    );
    assert_eq!(m.down().await, named(None));
    assert_eq!(m.down().await, named(None));
}

#[tokio::test(start_paused = true)]
async fn a_member_whose_report_does_not_match_is_sent_the_graph_again_after_5_then_10_seconds() {
    let built = egress_graph(1);
    let v = built.version;
    let (_k, signer, mut m) = egress_wanting(1 << 16, built).await;
    assert_eq!(m.down().await, named(Some(v)));
    let first = m.graph_part().await;
    let once = m.rest_of_graph(first).await;
    let sent = Instant::now();
    let again = m.next_graph_part().await;
    assert_eq!(again.index, 0);
    assert_eq!(Instant::now(), sent + Duration::from_secs(5));
    let twice = m.rest_of_graph(again).await;
    let sent = Instant::now();
    let third = m.next_graph_part().await;
    assert_eq!(third.index, 0);
    assert_eq!(Instant::now(), sent + Duration::from_secs(10));
    assert_eq!(once, twice, "the same leaf's signature is sent again");
    signer.checked(&twice, "maknae-egress");
}

#[tokio::test(start_paused = true)]
async fn a_matching_report_ends_the_resends() {
    let built = egress_graph(1);
    let v = built.version;
    let (_k, _signer, mut m) = egress_wanting(256, built).await;
    assert_eq!(m.down().await, named(Some(v)));
    assert_eq!(m.graph_part().await.index, 0);
    m.report(Some(v), Some(v)).await;
    let in_flight = m.graph_part().await;
    assert_eq!(in_flight.index, 1);
    assert!(!in_flight.last, "parts were still owed");
    m.only_beats_until(Instant::now() + Duration::from_secs(300))
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_graph_is_signed_with_the_identity_held_when_it_is_sent() {
    let built = egress_graph(1);
    let v = built.version;
    let (_k, signer, mut m) = egress_wanting(1 << 16, built).await;
    assert_eq!(m.down().await, named(Some(v)));
    let first = m.graph_part().await;
    let once = signer.checked(&m.rest_of_graph(first).await, "maknae-egress");
    let renewed = signer.renew();
    let again = m.next_graph_part().await;
    let twice = signer.checked(&m.rest_of_graph(again).await, "maknae-egress");
    assert_eq!(
        twice.signature.leaf.0.as_slice(),
        maknae_vault::test_pki::identity_leaf_der(&renewed).as_slice()
    );
    assert_ne!(twice.signature.leaf, once.signature.leaf);
    assert_eq!(twice.version(), once.version());
    m.report(Some(v), Some(v)).await;
    signer.renew();
    m.only_beats_until(Instant::now() + Duration::from_secs(300))
        .await;
}

#[tokio::test(start_paused = true)]
async fn with_no_identity_held_nothing_is_sent_and_the_send_is_tried_again() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, dial)]);
    let built = egress_graph(1);
    let v = built.version;
    k.desired.graphs().publish(&Component::Egress, Some(built));
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    let at = Instant::now();
    m.state().await;
    assert_eq!(m.down().await, named(Some(v)));
    m.only_beats_until(at + Duration::from_secs(10)).await;
    let signer = Signer::over(&k);
    let first = m.next_graph_part().await;
    assert_eq!(first.index, 0);
    assert_eq!(
        Instant::now(),
        at + Duration::from_secs(15),
        "at the next retry"
    );
    signer.checked(&m.rest_of_graph(first).await, "maknae-egress");
}

#[tokio::test(start_paused = true)]
async fn a_list_part_goes_before_a_graph_part() {
    let der = listing(0, 600);
    let built = egress_graph(1);
    let v = built.version;
    let (k, _signer, mut m) = egress_wanting(64, built).await;
    assert_eq!(m.down().await, named(Some(v)));
    let StandingDown::GraphPart(first) = m.down_split(|| k.crl.install(&der).unwrap()).await else {
        panic!("graph part 0 was due");
    };
    assert_eq!(first.index, 0);
    let list = m.part().await;
    assert_eq!(list.index, 0);
    assert_eq!(m.rest_of_list(list).await, der);
    assert_eq!(m.graph_part().await.index, 1);
}

#[tokio::test(start_paused = true)]
async fn a_beat_due_with_a_policy_change_never_names_the_graph_before_it() {
    let built = egress_graph(1);
    let v = built.version;
    let (k, _signer, mut m) = egress_wanting(64, built).await;
    assert_eq!(m.down().await, named(Some(v)));
    for index in 0..2 {
        assert_eq!(m.graph_part().await.index, index);
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    k.desired.graphs().publish(&Component::Egress, None);
    assert_eq!(m.graph_part().await.index, 2, "the part being written");
    assert_eq!(m.down().await, named(None));
}

#[tokio::test(start_paused = true)]
async fn only_this_runs_answer_for_the_generation_last_received_can_be_late() {
    let (mut k, _dial, mut m, s) = egress_with_a_cut().await;
    let earlier = s.generation;
    m.ack(earlier, Applied::Nothing).await;
    k.cut(2);
    let s = loop {
        match m.down().await {
            StandingDown::State(s) if s.stopped.contains(&Resource::Task(run(2))) => break s,
            StandingDown::State(_)
            | StandingDown::Beat { .. }
            | StandingDown::CrlPart(_)
            | StandingDown::GraphPart(_) => {}
        }
    };
    let g = s.generation;
    m.ack(g, Applied::Nothing).await;
    while let StandingDown::State(_) = m.down().await {}
    tokio::time::sleep(APPLY_LATE_AFTER + Duration::from_millis(1_500)).await;
    m.ack_in(EPOCH + 1, g, Applied::Through(g)).await;
    m.ack(earlier, Applied::Through(earlier)).await;
    while let StandingDown::Beat { .. } = m.down().await {}
    assert!(k.applies().is_empty(), "{:?}", k.applies());
    m.ack(g, Applied::Through(g)).await;
    while let StandingDown::Beat { .. } = m.down().await {}
    let applies = k.applies();
    assert!(
        matches!(&applies[..], [(at, why)] if *at == g && why.starts_with("late: applied ")),
        "{applies:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_applied_later_than_thirty_seconds_is_recorded_once() {
    let (mut k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    m.ack(g, Applied::Nothing).await;
    tokio::time::sleep(APPLY_LATE_AFTER - Duration::from_secs(1)).await;
    m.ack(g, Applied::Through(g)).await;
    while let StandingDown::Beat { .. } = m.down().await {}
    assert!(k.applies().is_empty(), "29 seconds is not late");
    k.cut(2);
    let s = loop {
        match m.down().await {
            StandingDown::State(s) if s.stopped == vec![Resource::Task(run(2))] => break s,
            StandingDown::State(_)
            | StandingDown::Beat { .. }
            | StandingDown::CrlPart(_)
            | StandingDown::GraphPart(_) => {}
        }
    };
    let g = s.generation;
    m.ack(g, Applied::Nothing).await;
    tokio::time::sleep(APPLY_LATE_AFTER + Duration::from_millis(1_500)).await;
    m.ack(g, Applied::Through(g)).await;
    while let StandingDown::Beat { .. } = m.down().await {}
    let late = [(g, "late: applied 31s after received".to_owned())];
    assert_eq!(k.applies(), late);
    m.ack(g, Applied::Through(g)).await;
    assert_eq!(m.state().await.generation, g + 1);
    assert!(k.applies().is_empty(), "recorded once");
}

#[tokio::test(start_paused = true)]
async fn a_generation_applied_on_time_and_standing_past_the_bound_is_never_late() {
    let (dial, mut rx) = Dial::new();
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    let g = m.state().await.generation;
    m.ack(g, Applied::Through(g)).await;
    let began = Instant::now();
    while began.elapsed() < APPLY_LATE_AFTER + CONTROL_POLL_EVERY * 2 {
        m.beat().await;
        m.ack(g, Applied::Through(g)).await;
    }
    m.beat().await;
    assert_eq!(k.applies(), Vec::<(u64, String)>::new());
}

#[tokio::test(start_paused = true)]
async fn a_stop_applied_on_time_and_standing_past_the_bound_is_never_late() {
    let (dial, mut rx) = Dial::new();
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    k.site();
    let s = m.state().await;
    assert_eq!(s.stopped, vec![Resource::Site]);
    let g = s.generation;
    m.ack(g, Applied::Through(g)).await;
    let began = Instant::now();
    while began.elapsed() < APPLY_LATE_AFTER + CONTROL_POLL_EVERY * 2 {
        m.beat().await;
        m.ack(g, Applied::Through(g)).await;
    }
    m.beat().await;
    assert_eq!(
        k.desired.generation(&Component::Egress),
        g,
        "the stop stands"
    );
    assert_eq!(k.applies(), Vec::<(u64, String)>::new());
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_exchange_writes_no_record() {
    let (dial, mut rx) = Dial::new();
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    for _ in 0..3 {
        m.ack(0, Applied::Through(0)).await;
        m.beat().await;
    }
    assert!(k.notes().is_empty());
    assert!(k.desired.take_changes().is_empty());
}

/// A launch member whose order endpoint refuses, counting each dial.
#[derive(Default)]
struct Orders(AtomicUsize);

impl MemberDial for Orders {
    fn order(&self) -> BoxFuture<'_, Result<maknae_vault::AuthenticatedStream, LaunchError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(LaunchError::Dial("sentinel-875-order".into())) })
    }

    fn relay(&self) -> BoxFuture<'_, Result<tokio::net::UnixStream, LaunchError>> {
        Box::pin(async { Err(LaunchError::Unknown) })
    }
}

fn launching(orders: &Arc<Orders>) -> Launching {
    let dial = Arc::clone(orders) as Arc<dyn MemberDial>;
    let helper = Arc::clone(&dial);
    Launching {
        people: Some(Arc::new(RunnerTarget::new(
            Audience::People,
            Arc::clone(&dial),
        ))),
        agents: Some(Arc::new(RunnerTarget::new(Audience::Agents, dial))),
        helpers: Some(Arc::new(move |agent: &AgentId, uid: u32| {
            Some(
                Arc::new(HelperTarget::new(agent.clone(), uid, Arc::clone(&helper)))
                    as Arc<dyn LaunchTarget>,
            )
        })),
        ..Launching::default()
    }
}

fn hobi_view() -> FixedEnrollment {
    FixedEnrollment([(id("hobi"), 2001)].into())
}

#[test]
fn no_runner_or_helper_is_wanted_where_there_is_no_launcher() {
    let view = hobi_view();
    for mode in [RuntimeMode::Rootful, RuntimeMode::Rootless] {
        assert!(wanted(false, mode, &view.agents(), false, false).is_empty());
        assert_eq!(
            wanted(false, mode, &view.agents(), true, true),
            [Component::Egress, Component::Proxy].into()
        );
    }
    assert_eq!(
        wanted(true, RuntimeMode::Rootful, &view.agents(), false, false),
        [
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents)
        ]
        .into()
    );
    assert_eq!(
        wanted(true, RuntimeMode::Rootless, &view.agents(), false, false),
        [Component::helper_named("hobi")].into()
    );
    assert_eq!(launcher_here(), cfg!(target_os = "linux"));
}

#[test]
fn no_member_is_wanted_where_no_client_is_served() {
    let launch = Arc::new(std::sync::RwLock::new(Arc::new(
        maknae_config::LaunchFile::default(),
    )));
    let m = Members::new((true, false, false), launch, Some(1), true, Some(2));
    assert!(m.wanted(&hobi_view().agents()).is_empty());
}

#[test]
fn an_agents_own_session_is_held_only_where_the_agent_listener_is_bound() {
    let mut m = unready(RuntimeMode::Rootful, None, None);
    m.launcher = false;
    assert!(m.wanted(&hobi_view().agents()).is_empty());
    m.agents = true;
    assert_eq!(
        m.wanted(&hobi_view().agents()),
        [Component::agent_named("hobi")].into()
    );
}

/// An enrollment the test changes between reconciles.
#[derive(Default)]
struct Live(Mutex<BTreeMap<AgentId, u32>>);

impl Live {
    fn enroll(&self, agent: &str, uid: u32) {
        self.0.lock().unwrap().insert(id(agent), uid);
    }

    fn now(&self) -> FixedEnrollment {
        FixedEnrollment(self.0.lock().unwrap().clone())
    }
}

impl EnrollmentView for Live {
    fn agent_uid(&self, a: &AgentId) -> Option<u32> {
        self.now().agent_uid(a)
    }

    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.now().agents()
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.now().is_enrolled(uid)
    }

    fn contained(&self, _: u32) -> bool {
        false
    }

    fn contained_uids(&self) -> BTreeSet<u32> {
        BTreeSet::new()
    }

    fn unresolved(&self, _: u32) -> bool {
        false
    }

    fn board(&self, _: &AgentId) -> bool {
        false
    }
}

fn members(mode: RuntimeMode) -> Arc<Members> {
    let mut m = unready(mode, None, None);
    m.agents = true;
    Arc::new(m)
}

fn dials(launching: Launching) -> Option<Arc<dyn Dialing>> {
    Some(Arc::new(Dials {
        launching,
        egress: None,
        proxy: None,
    }))
}

fn unready(mode: RuntimeMode, egress: Option<u32>, proxy: Option<u32>) -> Members {
    let file = maknae_config::LaunchFile {
        mode,
        ..maknae_config::LaunchFile::default()
    };
    Members::new(
        (true, true, false),
        Arc::new(std::sync::RwLock::new(Arc::new(file))),
        egress,
        false,
        proxy,
    )
}

fn set_mode(m: &Members, mode: RuntimeMode) {
    let file = maknae_config::LaunchFile {
        mode,
        ..maknae_config::LaunchFile::default()
    };
    *m.launch.write().unwrap() = Arc::new(file);
}

#[tokio::test(start_paused = true)]
async fn an_agent_enrolled_after_boot_gets_a_helper_link() {
    let orders = Arc::new(Orders::default());
    let live = Arc::new(Live::default());
    let k = Kit::over(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        members(RuntimeMode::Rootless),
        dials(launching(&orders)),
    );
    k.links.follow();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(k.links.running().is_empty());
    assert_eq!(orders.0.load(Ordering::SeqCst), 0);
    live.enroll("hobi", 2001);
    k.links.follow();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(k.links.running(), [Component::helper_named("hobi")].into());
    assert_eq!(orders.0.load(Ordering::SeqCst), 1, "its helper is dialled");
    assert!(k.desired.held().contains(&Component::agent_named("hobi")));
}

#[tokio::test(start_paused = true)]
async fn an_agent_moved_to_another_uid_is_one_gone_and_another_present() {
    let orders = Arc::new(Orders::default());
    let asked: Arc<Mutex<Vec<(AgentId, u32)>>> = Arc::default();
    let m = members(RuntimeMode::Rootless);
    let helper = Arc::clone(&orders) as Arc<dyn MemberDial>;
    let record = Arc::clone(&asked);
    let launching = Launching {
        helpers: Some(Arc::new(move |agent: &AgentId, uid: u32| {
            record.lock().unwrap().push((agent.clone(), uid));
            Some(
                Arc::new(HelperTarget::new(agent.clone(), uid, Arc::clone(&helper)))
                    as Arc<dyn LaunchTarget>,
            )
        })),
        ..Launching::default()
    };
    let live = Arc::new(Live::default());
    let k = Kit::over(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        m,
        dials(launching),
    );
    live.enroll("hobi", 2001);
    k.links.follow();
    tokio::time::sleep(Duration::from_millis(1)).await;
    live.enroll("hobi", 2009);
    k.links.follow();
    tokio::time::sleep(Duration::from_millis(1)).await;
    let moved = |uid| Component::Helper {
        agent: id("hobi"),
        uid,
    };
    assert_eq!(k.links.running(), [moved(2009)].into());
    let held = k.desired.held();
    assert!(held.contains(&Component::Agent {
        agent: id("hobi"),
        uid: 2009
    }));
    assert!(!held.contains(&Component::agent_named("hobi")) && !held.contains(&moved(2001)));
    assert_eq!(
        *asked.lock().unwrap(),
        [(id("hobi"), 2001), (id("hobi"), 2009)],
        "each helper is dialled at its own uid"
    );
}

#[tokio::test(start_paused = true)]
async fn a_runtime_mode_change_swaps_the_runner_links_for_helper_links_and_back() {
    let orders = Arc::new(Orders::default());
    let m = members(RuntimeMode::Rootful);
    let k = Kit::over(
        fresh(),
        Arc::new(hobi_view()),
        Arc::clone(&m) as Arc<dyn Wanting>,
        dials(launching(&orders)),
    );
    let runners: BTreeSet<Component> = [
        Component::Runner(Audience::People),
        Component::Runner(Audience::Agents),
    ]
    .into();
    k.links.follow();
    assert_eq!(k.links.running(), runners);
    set_mode(&m, RuntimeMode::Rootless);
    k.links.follow();
    assert_eq!(k.links.running(), [Component::helper_named("hobi")].into());
    assert!(!k
        .desired
        .held()
        .contains(&Component::Runner(Audience::People)));
    set_mode(&m, RuntimeMode::Rootful);
    k.links.follow();
    assert_eq!(k.links.running(), runners);
}

#[test]
fn egress_is_linked_only_while_used_and_the_proxy_only_while_served() {
    let m = unready(RuntimeMode::Rootless, Some(1), Some(2));
    m.proxy_served.store(false, Ordering::SeqCst);
    let view = FixedEnrollment(BTreeMap::new());
    assert!(m.wanted(&view.agents()).is_empty());
    m.proxy_served.store(true, Ordering::SeqCst);
    assert_eq!(m.wanted(&view.agents()), [Component::Proxy].into());
    let mut m = m;
    m.egress_used = true;
    assert_eq!(
        m.wanted(&view.agents()),
        [Component::Egress, Component::Proxy].into()
    );
    assert_eq!(
        m.wanted(&hobi_view().agents()),
        [
            Component::helper_named("hobi"),
            Component::Egress,
            Component::Proxy
        ]
        .into()
    );
}

#[tokio::test(start_paused = true)]
async fn a_member_held_before_its_dials_exist_is_dialled_once_they_do() {
    let (egress, mut rx) = Dial::new();
    let mut m = unready(RuntimeMode::Rootful, Some(1), None);
    m.launcher = false;
    m.egress_used = true;
    let k = Kit::over(fresh(), nobody(), Arc::new(m), None);
    k.links.follow();
    assert!(k.desired.held().contains(&Component::Egress));
    assert!(
        k.links.running().is_empty(),
        "no link starts before the dials exist"
    );
    k.links.dial(Arc::new(Dials {
        launching: Launching::default(),
        egress: Some(Arc::clone(&egress) as Arc<dyn StandingDial>),
        proxy: None,
    }));
    assert!(k.links.running().is_empty(), "it starts on the next follow");
    k.links.follow();
    assert_eq!(k.links.running(), [Component::Egress].into());
    let mut member = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(member.state().await.generation, 0);
    assert_eq!(egress.opened().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_reload_that_changes_no_component_restarts_no_link() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    for _ in 0..3 {
        k.links.follow();
    }
    m.ack(0, Applied::Through(0)).await;
    m.beat().await;
    assert_eq!(dial.opened().len(), 1);
}

/// A control store left by a kernel that linked `c` and published one cut it still owes.
fn stored_owed_by(c: &Component) -> MemControl {
    let blobs = MemControl::default();
    let d = Desired::over(&blobs, EPOCH).unwrap();
    d.reconcile([c.clone()].into());
    d.publish(&working(1), vec![cut_of(1)]);
    d.save().unwrap();
    blobs
}

#[tokio::test(start_paused = true)]
async fn a_component_not_present_at_boot_has_everything_stored_for_it_dropped() {
    let runner = Component::Runner(Audience::Agents);
    let blobs = stored_owed_by(&runner);
    assert!(blobs.layer().components.contains_key(&runner.name()));
    let desired = Desired::over(&blobs, EPOCH + 1).unwrap();
    assert!(desired.owes(&runner));
    let k = Kit::fixed(desired, nobody(), fixed(&[]));
    k.links.follow();
    assert!(k.links.running().is_empty());
    assert!(!k.desired.held().contains(&runner));
    assert!(!k.desired.owes(&runner));
    assert!(!k.desired.published_for_test().contains(&runner));
    k.desired.save().unwrap();
    assert!(!blobs.layer().components.contains_key(&runner.name()));
    let again = Desired::over(&blobs, EPOCH + 2).unwrap();
    assert!(!again.held().contains(&runner));
    assert!(!again.owes(&runner));
}

const REMOVAL_BOUND: Duration = Duration::from_secs(2);

fn hobi_at(uid: u32) -> BTreeSet<(AgentId, u32)> {
    [(id("hobi"), uid)].into()
}

fn stopped_whole(k: &Kit, uid: u32) -> bool {
    k.desired
        .agent(&id("hobi"), uid)
        .unwrap()
        .stopped
        .contains(&maknae_proto::desired::AgentResource::Agent)
}

fn egress_stops_hobi(k: &Kit) -> bool {
    k.desired
        .member(&Component::Egress)
        .unwrap()
        .borrow()
        .stopped
        .contains(&Resource::Agent("hobi".into()))
}

/// Hobi enrolled at 2001 and egress linked over `dial`, its first state read.
async fn hobi_and_egress(
    dial: &Arc<Dial>,
    rx: &mut mpsc::UnboundedReceiver<DuplexStream>,
) -> (Kit, Arc<Live>, Member) {
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let k = Kit::fixed(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        fixed(&[(Component::Egress, Arc::clone(dial))]),
    );
    k.links.follow();
    let mut m = Member::accept(rx, &Component::Egress).await;
    m.state().await;
    for _ in 0..10_000 {
        if k.desired.is_open(&Component::Egress) {
            return (k, live, m);
        }
        tokio::task::yield_now().await;
    }
    panic!("the egress session never opened");
}

/// The removal of hobi at 2001, run beside the test: how long it took, and its guard.
fn removing(
    k: &Kit,
    live: &Arc<Live>,
) -> tokio::task::JoinHandle<(Duration, crate::desired::Removing)> {
    let (desired, live) = (Arc::clone(&k.desired), Arc::clone(live));
    tokio::spawn(async move {
        let began = Instant::now();
        let guard = desired
            .stop_before_removal(&TaskStore::new(), &*live, hobi_at(2001), REMOVAL_BOUND)
            .await;
        (began.elapsed(), guard)
    })
}

#[tokio::test(start_paused = true)]
async fn a_removal_waits_until_a_linked_member_applies_the_stop() {
    let (dial, mut rx) = Dial::new();
    let (k, live, mut m) = hobi_and_egress(&dial, &mut rx).await;
    let removal = removing(&k, &live);
    let s = m.state().await;
    assert!(s.stopped.contains(&Resource::Agent("hobi".into())));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!removal.is_finished(), "it waits for the member");
    m.ack(s.generation, Applied::Through(s.generation)).await;
    let (took, _guard) = removal.await.unwrap();
    assert!(
        took >= Duration::from_millis(300) && took < REMOVAL_BOUND,
        "{took:?}"
    );
    assert!(stopped_whole(&k, 2001));
}

#[tokio::test(start_paused = true)]
async fn a_removal_waits_for_no_member_without_an_open_session() {
    let (dial, _rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let k = Kit::fixed(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        fixed(&[(Component::Egress, dial)]),
    );
    k.links.follow();
    let (took, _guard) = removing(&k, &live).await.unwrap();
    assert_eq!(took, Duration::ZERO);
    assert!(egress_stops_hobi(&k), "it is still told");
}

#[tokio::test(start_paused = true)]
async fn a_removal_ends_its_wait_when_the_session_closes() {
    let (dial, mut rx) = Dial::new();
    dial.close.store(true, Ordering::SeqCst);
    let (k, live, m) = hobi_and_egress_kept(&dial, &mut rx).await;
    let removal = removing(&k, &live);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!removal.is_finished());
    drop(m);
    let (took, _guard) = removal.await.unwrap();
    assert!(
        took >= Duration::from_millis(300) && took < REMOVAL_BOUND,
        "{took:?}"
    );
}

/// As `hobi_and_egress`, with every later dial closed at once, so the session is not reopened.
async fn hobi_and_egress_kept(
    dial: &Arc<Dial>,
    rx: &mut mpsc::UnboundedReceiver<DuplexStream>,
) -> (Kit, Arc<Live>, Member) {
    dial.close.store(false, Ordering::SeqCst);
    let kept = hobi_and_egress(dial, rx).await;
    dial.close.store(true, Ordering::SeqCst);
    kept
}

#[tokio::test(start_paused = true)]
async fn a_removal_waits_for_no_member_that_is_lost() {
    let (dial, mut rx) = Dial::new();
    let (k, live, _m) = hobi_and_egress(&dial, &mut rx).await;
    for _ in 0..CONTROL_MISSED_MAX {
        k.links.tick();
    }
    assert_eq!(k.desired.status().lost(&Component::Egress), Some(true));
    assert!(k.desired.is_open(&Component::Egress));
    let (took, _guard) = removing(&k, &live).await.unwrap();
    assert_eq!(took, Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn an_agent_moved_while_its_removal_holds_is_never_stopped_at_its_new_uid() {
    let (dial, _rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let k = Kit::fixed(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        fixed(&[(Component::Egress, dial)]),
    );
    k.links.follow();
    let (_, guard) = removing(&k, &live).await.unwrap();
    assert!(stopped_whole(&k, 2001) && egress_stops_hobi(&k));
    live.enroll("hobi", 2002);
    k.links.follow();
    assert!(!stopped_whole(&k, 2002), "the guard still holds");
    assert!(!egress_stops_hobi(&k));
    drop(guard);
}

#[tokio::test(start_paused = true)]
async fn an_agent_still_enrolled_once_its_removal_is_dropped_is_no_longer_stopped() {
    let (dial, _rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let k = Kit::fixed(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        fixed(&[(Component::Egress, dial)]),
    );
    k.links.follow();
    let (_, guard) = removing(&k, &live).await.unwrap();
    assert!(stopped_whole(&k, 2001));
    drop(guard);
    k.links.follow();
    assert!(!stopped_whole(&k, 2001));
    assert!(!egress_stops_hobi(&k));
}

#[test]
fn a_silent_member_is_lost_at_the_sixth_period_of_the_ticker_and_not_before() {
    crate::test_fixtures::within_wait_paused(silent_member_lost_on_time);
}

async fn silent_member_lost_on_time() {
    let (dial, _rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let ctl = crate::desired::control_for_test(
        Arc::new(TaskStore::new()),
        nobody(),
        fresh(),
        [(Component::Egress, dial as Arc<dyn StandingDial>)].into(),
    );
    let lost_at = CONTROL_POLL_EVERY * CONTROL_MISSED_MAX;
    tokio::time::sleep(lost_at - Duration::from_millis(1)).await;
    assert_eq!(ctl.status.lost(&Component::Egress), Some(false));
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert_eq!(ctl.status.lost(&Component::Egress), Some(true));
}

#[test]
fn a_lost_members_recovery_is_recorded_when_it_answers_and_not_at_the_next_tick() {
    crate::test_fixtures::within_wait_paused(recovery_recorded_on_the_answer);
}

async fn recovery_recorded_on_the_answer() {
    let (dial, mut rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let ctl = crate::desired::control_for_test(
        Arc::new(TaskStore::new()),
        nobody(),
        fresh(),
        [(
            Component::Egress,
            Arc::clone(&dial) as Arc<dyn StandingDial>,
        )]
        .into(),
    );
    let started = Instant::now();
    tokio::time::sleep(CONTROL_POLL_EVERY * CONTROL_MISSED_MAX + Duration::from_millis(1)).await;
    assert_eq!(ctl.status.lost(&Component::Egress), Some(true));
    dial.refuse.store(false, Ordering::SeqCst);
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    let s = m.state().await;
    m.ack(s.generation, Applied::Through(s.generation)).await;
    let answered = started.elapsed();
    let recovered = || {
        ctl.records
            .records()
            .iter()
            .filter(|r| r.action == "control.channel" && r.outcome.reason == "recovered")
            .count()
    };
    while recovered() < 2 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let period = CONTROL_POLL_EVERY.as_millis();
    let next_tick = (answered.as_millis() / period + 1) * period;
    assert!(
        started.elapsed().as_millis() < next_tick,
        "answered at {answered:?}, recorded at {:?}",
        started.elapsed()
    );
}

/// Egress only while `on`, and the proxy always, which no dial reaches.
struct EgressWhile {
    on: AtomicBool,
}

impl Wanting for EgressWhile {
    fn wanted(&self, _: &[(AgentId, u32)]) -> BTreeSet<Component> {
        let mut wanted = BTreeSet::from([Component::Proxy]);
        if self.on.load(Ordering::SeqCst) {
            wanted.insert(Component::Egress);
        }
        wanted
    }
}

/// A member's stop state that records every state it is given.
#[derive(Default)]
struct Recorded(Mutex<Vec<(u64, Vec<Resource>)>>);

impl maknae_vault::standing::Apply for Recorded {
    fn apply(
        &self,
        state: State<Resource>,
    ) -> maknae_vault::standing::BoxFuture<'_, Result<(), ApplyFailure>> {
        self.0
            .lock()
            .unwrap()
            .push((state.generation, state.stopped));
        Box::pin(async { Ok(()) })
    }

    fn settled(&self) -> bool {
        true
    }

    fn stop_everything(&self) -> maknae_vault::standing::BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn running(&self) -> Vec<maknae_proto::desired::TaskRun> {
        Vec::new()
    }
}

impl Recorded {
    async fn until(&self, what: &str, done: impl Fn(&[(u64, Vec<Resource>)]) -> bool) {
        timeout(WAIT, async {
            while !done(&self.0.lock().unwrap()) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}: {:?}", self.0.lock().unwrap()));
    }
}

#[test]
fn a_member_passed_ahead_that_returns_at_the_number_it_finished_applies_what_it_is_sent() {
    crate::test_fixtures::within_wait_paused(passed_ahead_returns_at_its_number);
}

async fn passed_ahead_returns_at_its_number() {
    use maknae_vault::standing::{serve_standing, Apply, Seat};
    let seat = Arc::new(Seat::new());
    let recorded = Arc::new(Recorded::default());
    let apply: Arc<dyn Apply> = Arc::clone(&recorded) as _;
    let trust = crate::test_fixtures::client_issuer().trust();
    let graph = maknae_vault::graph_hold::GraphHold::new(trust, "d", "maknae-egress");
    let (kernel, member) = tokio::io::duplex(1 << 16);
    let earlier = tokio::spawn({
        let (seat, apply, graph) = (Arc::clone(&seat), Arc::clone(&apply), Arc::clone(&graph));
        async move {
            let crl = maknae_vault::Crl::none();
            serve_standing(member, &seat, apply, &crl, &graph, LINK_IO_WITHIN).await
        }
    });
    let mut earlier_kernel = Member {
        io: kernel,
        read: 0,
    };
    let ahead = State {
        epoch: EPOCH,
        generation: 2,
        stopped: Vec::new(),
    };
    write_framed(&mut earlier_kernel.io, &StandingDown::State(ahead))
        .await
        .unwrap();
    recorded
        .until("the earlier state applied", |r| r.len() == 1)
        .await;
    drop(earlier_kernel);
    timeout(WAIT, earlier).await.unwrap().unwrap();

    let (dial, mut rx) = Dial::new();
    tokio::spawn({
        let seat = Arc::clone(&seat);
        async move {
            while let Some(mut io) = rx.recv().await {
                let opening: EgressOrder = read_framed(&mut io).await.unwrap();
                assert_eq!(opening, EgressOrder::Control);
                let (seat, apply, graph) =
                    (Arc::clone(&seat), Arc::clone(&apply), Arc::clone(&graph));
                tokio::spawn(async move {
                    let crl = maknae_vault::Crl::none();
                    serve_standing(io, &seat, apply, &crl, &graph, LINK_IO_WITHIN).await
                });
            }
        }
    });
    let wanting = Arc::new(EgressWhile {
        on: AtomicBool::new(true),
    });
    let k = Kit::over(
        fresh(),
        nobody(),
        Arc::clone(&wanting) as _,
        Some(fixed(&[(Component::Egress, dial)])),
    );
    k.links.follow();
    recorded
        .until("passed ahead to 3 and applied", |r| {
            r.last().is_some_and(|(g, _)| *g == 3)
        })
        .await;
    wanting.on.store(false, Ordering::SeqCst);
    k.links.follow();
    k.cut(1);
    wanting.on.store(true, Ordering::SeqCst);
    k.links.follow();
    recorded
        .until("the returning state applied", |r| {
            r.contains(&(3, vec![Resource::Task(run(1))]))
        })
        .await;
}

/// Dials only components `Desired` already holds, and records any it was asked for early.
struct HeldFirst {
    desired: Arc<Desired>,
    dial: Arc<Dial>,
    early: Mutex<Vec<Component>>,
}

impl Dialing for HeldFirst {
    fn dial(&self, c: &Component) -> Option<Arc<dyn StandingDial>> {
        if !self.desired.published_for_test().contains(c) {
            self.early.lock().unwrap().push(c.clone());
        }
        Some(Arc::clone(&self.dial) as _)
    }
}

#[tokio::test(start_paused = true)]
async fn a_link_is_started_only_for_a_component_desired_already_holds() {
    let (dial, _rx) = Dial::new();
    let k = Kit::over(
        fresh(),
        nobody(),
        fixed(&[(Component::Egress, Arc::clone(&dial))]),
        None,
    );
    let first = Arc::new(HeldFirst {
        desired: Arc::clone(&k.desired),
        dial,
        early: Mutex::default(),
    });
    k.links.dial(Arc::clone(&first) as _);
    k.links.follow();
    assert_eq!(k.links.running(), [Component::Egress].into());
    assert_eq!(*first.early.lock().unwrap(), Vec::<Component>::new());
}

/// The first call sees egress wanted and waits, at most `HOLD`, for another follow to finish;
/// every later call sees only the proxy.
struct Racing {
    calls: AtomicUsize,
    other_done: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

const HOLD: Duration = Duration::from_millis(300);

impl Wanting for Racing {
    fn wanted(&self, _: &[(AgentId, u32)]) -> BTreeSet<Component> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = self.other_done.lock().unwrap().recv_timeout(HOLD);
            BTreeSet::from([Component::Egress])
        } else {
            BTreeSet::from([Component::Proxy])
        }
    }
}

#[test]
fn a_follow_that_read_the_facts_earlier_never_installs_over_a_later_one() {
    let (done, other_done) = std::sync::mpsc::channel();
    let racing = Arc::new(Racing {
        calls: AtomicUsize::new(0),
        other_done: std::sync::Mutex::new(other_done),
    });
    let (tx, _notes) = Notes::channel();
    let desired = fresh();
    let links = Arc::new(Links::new(
        Arc::clone(&desired),
        Arc::new(TaskStore::new()),
        nobody(),
        Arc::clone(&racing) as _,
        tx,
        maknae_vault::Crl::none(),
    ));
    let earlier = std::thread::spawn({
        let links = Arc::clone(&links);
        move || links.follow()
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while racing.calls.load(Ordering::SeqCst) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the first follow never read the facts"
        );
        std::thread::yield_now();
    }
    let later = std::thread::spawn({
        let links = Arc::clone(&links);
        move || {
            links.follow();
            let _ = done.send(());
        }
    });
    earlier.join().unwrap();
    later.join().unwrap();
    assert_eq!(desired.published_for_test(), [Component::Proxy].into());
}

#[tokio::test(start_paused = true)]
async fn a_mute_agents_runner_owed_a_persons_cut_has_not_applied_their_stop_at_the_bound() {
    let (dial, mut rx) = Dial::new();
    let runner = Component::Runner(Audience::Agents);
    let k = kit(&[(runner.clone(), dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &runner).await;
    assert_eq!(m.state().await.generation, 0);
    let tasks = TaskStore::new();
    let hobi = tasks
        .insert_for_test(
            maknae_proto::SignedTask {
                task: <maknae_proto::TaskObject as crate::task::TaskObjectForTest>::for_test(
                    "hobi", 1000,
                ),
                signature: maknae_proto::TaskSignature {
                    alg: "test".into(),
                    leaf: maknae_proto::Bytes::new(vec![1].into()),
                    chain: Vec::new(),
                    sig: maknae_proto::Bytes::new(vec![2].into()),
                },
            },
            2001,
        )
        .task
        .task_id;
    tasks.start_for_test(&hobi);
    let view = FixedEnrollment([(id("hobi"), 2001)].into());
    let all = tasks
        .stop_all_of(
            &*k.desired,
            &view,
            1000,
            crate::desired::Initiator::Person,
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(all.stopped, 1);
    assert!(tasks.record(&hobi).is_some());
    let due = k.desired.owing_person(&tasks, 1000);
    assert!(due.contains_key(&runner), "{due:?}");
    assert!(
        !k.desired
            .person_applied_within(&tasks, 1000, Duration::from_secs(2))
            .await
    );
    let s = m.state().await;
    m.ack(s.generation, Applied::Through(s.generation)).await;
    assert!(k.desired.person_applied_within(&tasks, 1000, WAIT).await);
}

#[tokio::test(start_paused = true)]
async fn a_member_connected_but_not_yet_sent_its_state_has_not_applied_a_persons_stop() {
    let (dial, mut rx) = Dial::sized(1);
    let k = kit(&[(Component::Proxy, dial)]);
    k.links.follow();
    let _never_read = timeout(WAIT, rx.recv()).await.unwrap().unwrap();
    tokio::task::yield_now().await;
    let tasks = TaskStore::new();
    tasks
        .stop_all_of(
            &*k.desired,
            &*nobody(),
            1000,
            crate::desired::Initiator::Person,
            Duration::from_secs(60),
        )
        .unwrap();
    assert!(k
        .desired
        .owing_person(&tasks, 1000)
        .contains_key(&Component::Proxy));
    assert!(
        !k.desired
            .person_applied_within(&tasks, 1000, Duration::from_secs(2))
            .await
    );
}

#[test]
fn an_agent_that_opens_its_session_as_its_enrollment_lands_is_waited_for() {
    let k = Kit::fixed(
        fresh(),
        Arc::new(FixedEnrollment([(id("hobi"), 2001)].into())),
        fixed(&[]),
    );
    let hobi = Component::Agent {
        agent: id("hobi"),
        uid: 2001,
    };
    k.links
        .follow_install(&[(id("hobi"), 2001)], || k.desired.opened(&hobi, true));
    assert!(k.desired.is_open(&hobi));
}

#[test]
fn a_stopped_agent_arriving_at_a_new_uid_does_not_ring_its_session_at_the_old_one() {
    let view = Arc::new(FixedEnrollment([(id("hobi"), 2001)].into()));
    let k = Kit::fixed(fresh(), Arc::clone(&view) as _, fixed(&[]));
    k.desired.lock().removing.insert((id("hobi"), 2001));
    k.links.follow();
    let old = k
        .links
        .tasks
        .subscribe(&id("hobi"), 2001, &*view)
        .expect("enrolled at 2001");
    let moved = Component::Agent {
        agent: id("hobi"),
        uid: 2002,
    };
    let (published, rung) = k.links.follow_install(&[(id("hobi"), 2002)], || {
        (k.desired.generation(&moved), old.has_changed())
    });
    assert!(published > 0, "its stop is published at the new uid");
    assert_eq!(rung.ok(), Some(false));
}

#[test]
fn a_replaced_links_late_close_leaves_its_successors_session_open() {
    let desired = fresh();
    let egress = Component::Egress;
    desired.reconcile([egress.clone()].into());
    let earlier = Open::new(&desired, &egress);
    let later = Open::new(&desired, &egress);
    drop(earlier);
    assert!(desired.is_open(&egress));
    drop(later);
    assert!(!desired.is_open(&egress));
}

fn still(generation: u64, task: TaskRun) -> Applied {
    Applied::Failed {
        code: ApplyFailure::StillRunning,
        generation,
        task: Some(task),
    }
}

fn contained(agents: &[&str], runs: &[TaskRun]) -> StopFacts {
    let agents: BTreeSet<AgentId> = agents.iter().map(|a| id(a)).collect();
    StopFacts {
        working: runs.iter().copied().collect(),
        agents: agents.clone(),
        contained: agents,
        ..StopFacts::default()
    }
}

fn held_of(agent: &str, n: u32, who: crate::task::Contained, held_for: &str) -> NewCut {
    NewCut {
        agent: id(agent),
        cause: CutCause::Hold(who),
        held_for: Some(held_for.into()),
        ..cut_of(n)
    }
}

/// The answer `applied`, read by the kernel before the beat after it.
async fn answered(m: &mut Member, received: u64, applied: Applied) {
    m.ack(received, applied).await;
    m.beat().await;
}

#[tokio::test(start_paused = true)]
async fn a_still_running_answer_naming_a_cut_run_opens_a_notice_naming_the_component() {
    let (k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    answered(&mut m, g, still(g, run(1))).await;
    let notices = k.desired.notices();
    assert_eq!(notices.len(), 1);
    let n = &notices[0];
    assert_eq!(
        (
            n.run,
            n.agent.as_str(),
            n.order.tasker.as_str(),
            n.trigger,
            n.component.as_deref(),
            n.refused
        ),
        (
            run(1),
            "hobi",
            "uid:1002",
            maknae_graph::control::Trigger::StillRunning,
            Some("egress"),
            0
        )
    );
    answered(&mut m, g, still(g, run(1))).await;
    assert_eq!(
        k.desired.notices(),
        notices,
        "a second answer changes nothing"
    );
    assert!(k.desired.incidents().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_still_running_answer_for_a_held_run_opens_an_incident_naming_the_component() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    m.state().await;
    let cuts = vec![
        held_of("hobi", 1, crate::task::Contained::Agent, "agent:hobi"),
        held_of("jin", 2, crate::task::Contained::Tasker, "uid:1002"),
    ];
    k.desired
        .publish(&contained(&["hobi"], &[run(1), run(2)]), cuts);
    let g = m.state().await.generation;
    let other = TaskRun { run: 2, ..run(1) };
    answered(&mut m, g, still(g, other)).await;
    assert!(
        k.desired.incidents().is_empty(),
        "a contained agent's run at another run number than its cut"
    );
    answered(&mut m, g, still(g, run(1))).await;
    answered(&mut m, g, still(g, run(2))).await;
    let got: Vec<_> = k
        .desired
        .incidents()
        .into_iter()
        .map(|i| {
            (
                i.agent.as_str().to_owned(),
                i.contained,
                i.trigger,
                i.component,
                i.task,
                i.refused,
            )
        })
        .collect();
    let still_running = maknae_graph::control::Trigger::StillRunning;
    assert_eq!(
        got,
        [
            (
                "hobi".into(),
                "agent:hobi".into(),
                still_running,
                Some("egress".into()),
                Some(run(1)),
                0
            ),
            (
                "jin".into(),
                "uid:1002".into(),
                still_running,
                Some("egress".into()),
                Some(run(2)),
                0
            ),
        ]
    );
    assert!(k.desired.notices().is_empty(), "a hold is no stop");
}

#[tokio::test(start_paused = true)]
async fn a_stopped_run_still_running_after_its_agent_is_contained_opens_one_incident_beside_the_notice(
) {
    let (k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    answered(&mut m, g, still(g, run(1))).await;
    let notices = k.desired.notices();
    assert_eq!(notices.len(), 1);
    k.desired
        .publish(&contained(&["hobi"], &[run(1)]), Vec::new());
    let told = m.state().await.generation;
    assert!(told > g);
    answered(&mut m, told, still(g, run(1))).await;
    assert!(
        k.desired.incidents().is_empty(),
        "an answer to the state before the containment"
    );
    answered(&mut m, told, still(told, run(1))).await;
    let since = k.desired.lock().contained[&id("hobi")].since;
    let incidents = k.desired.incidents();
    assert_eq!(incidents.len(), 1);
    let i = &incidents[0];
    assert_eq!(
        (
            i.agent.as_str(),
            i.contained.as_str(),
            i.since,
            i.trigger,
            i.component.as_deref(),
            i.task,
            i.refused
        ),
        (
            "hobi",
            "agent:hobi",
            since,
            maknae_graph::control::Trigger::StillRunning,
            Some("egress"),
            Some(run(1)),
            0
        )
    );
    assert_eq!(k.desired.notices(), notices, "the notice stays");
    answered(&mut m, told, still(told, run(1))).await;
    assert_eq!(k.desired.incidents(), incidents);
    assert_eq!(k.desired.notices(), notices);
}

#[tokio::test(start_paused = true)]
async fn a_component_still_reporting_after_the_acknowledgement_does_not_reopen() {
    let (k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    answered(&mut m, g, still(g, run(1))).await;
    let notice = k.desired.notices()[0].id;
    assert_eq!(
        k.desired.acknowledge(notice),
        Some(crate::desired::notice::Kind::Notice)
    );
    for _ in 0..3 {
        answered(&mut m, g, still(g, run(1))).await;
    }
    assert!(k.desired.notices().is_empty(), "the notice is not reopened");
    let held = held_of("jin", 2, crate::task::Contained::Tasker, "uid:1002");
    k.desired.publish(
        &StopFacts {
            working: [run(1), run(2)].into(),
            ..StopFacts::default()
        },
        vec![held],
    );
    let g = m.state().await.generation;
    answered(&mut m, g, still(g, run(2))).await;
    let incident = k.desired.incidents()[0].id;
    assert_eq!(
        k.desired.acknowledge(incident),
        Some(crate::desired::notice::Kind::Incident)
    );
    for _ in 0..3 {
        answered(&mut m, g, still(g, run(2))).await;
    }
    assert!(
        k.desired.incidents().is_empty(),
        "a held run's incident is not reopened"
    );
    k.desired
        .publish(&contained(&["hobi"], &[run(1), run(2)]), Vec::new());
    let told = m.state().await.generation;
    answered(&mut m, told, still(told, run(1))).await;
    let incident = k.desired.incidents()[0].id;
    assert_eq!(
        k.desired.acknowledge(incident),
        Some(crate::desired::notice::Kind::Incident)
    );
    for _ in 0..3 {
        answered(&mut m, told, still(told, run(1))).await;
    }
    assert!(
        k.desired.incidents().is_empty(),
        "the incident is not reopened"
    );
    assert!(k.desired.notices().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_still_running_answer_naming_a_run_not_published_to_its_component_opens_nothing() {
    let (k, _dial, mut m, s) = egress_with_a_cut().await;
    let g = s.generation;
    let nothing = |k: &Kit, what: &str| {
        assert!(k.desired.notices().is_empty(), "{what}");
        assert!(k.desired.incidents().is_empty(), "{what}");
    };
    m.ack_in(EPOCH + 1, g, still(g, run(1))).await;
    m.state().await;
    nothing(&k, "an answer from another kernel run");
    answered(&mut m, g, still(g, run(9))).await;
    nothing(&k, "a run with no cut");
    let other = TaskRun { run: 2, ..run(1) };
    answered(&mut m, g, still(g, other)).await;
    nothing(&k, "a cut run at another run number");
    let held = StopFacts {
        held: [(
            run(3).task,
            crate::task::HeldRun {
                agent: id("hobi"),
                run: 1,
            },
        )]
        .into(),
        working: [run(1), run(3)].into(),
        ..StopFacts::default()
    };
    k.desired.publish(&held, Vec::new());
    let g = m.state().await.generation;
    answered(&mut m, g, still(g, run(3))).await;
    nothing(&k, "an uncut run of an agent that is not contained");
    k.links.seat(1000);
    k.site();
    let helper = Component::PersonHelper(1000);
    let at = k.desired.generation(&helper);
    let (notes, _recorded) = Notes::channel();
    let mut seat = Exchange::new(helper, notes);
    for named in [run(1), run(3)] {
        seat.ack(
            &k.desired,
            &Ack {
                epoch: EPOCH,
                received: at,
                applied: still(at, named),
            },
        );
    }
    nothing(&k, "a person's helper under a site stop");
    k.desired.inject_site(false);
    k.desired.publish(&working(1), Vec::new());
    let mut g = loop {
        match m.down().await {
            StandingDown::State(s) if s.generation == k.desired.generation(&Component::Egress) => {
                break s.generation
            }
            StandingDown::State(_)
            | StandingDown::Beat { .. }
            | StandingDown::CrlPart(_)
            | StandingDown::GraphPart(_) => {}
        }
    };
    while k.desired.owes(&Component::Egress) {
        m.ack(g, Applied::Through(g)).await;
        g = m.state().await.generation;
    }
    answered(&mut m, g, still(g, run(1))).await;
    nothing(&k, "a run whose cut the component has applied");
}

#[tokio::test(start_paused = true)]
async fn a_run_turned_away_at_the_cap_is_raised_on_a_later_beat_once_a_notice_is_acknowledged() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    m.state().await;
    let max = crate::desired::notice::NOTICES_PER_AGENT_MAX as u32;
    let runs: Vec<TaskRun> = (1..=max + 1).map(run).collect();
    let cuts = (1..=max + 1).map(cut_of).collect();
    k.desired.publish(
        &StopFacts {
            working: runs.iter().copied().collect(),
            ..StopFacts::default()
        },
        cuts,
    );
    let g = m.state().await.generation;
    let hobi = id("hobi");
    for n in 1..=max {
        k.desired
            .raise(run(n), &hobi, crate::desired::notice::Raise::Unacknowledged);
    }
    let ninth = run(max + 1);
    answered(&mut m, g, still(g, ninth)).await;
    let notices = k.desired.notices();
    assert_eq!(notices.len(), max as usize);
    assert!(
        notices.iter().all(|n| n.run != ninth),
        "turned away at the cap"
    );
    k.desired.acknowledge(notices[0].id);
    answered(&mut m, g, still(g, ninth)).await;
    let opened: Vec<_> = k
        .desired
        .notices()
        .into_iter()
        .filter(|n| n.run == ninth)
        .map(|n| n.component)
        .collect();
    assert_eq!(
        opened,
        [Some("egress".to_owned())],
        "raised on a later beat"
    );
}

#[tokio::test(start_paused = true)]
async fn a_still_running_answer_from_before_a_run_was_cut_counts_only_from_the_cuts_generation() {
    for hold in [false, true] {
        let (dial, mut rx) = Dial::new();
        let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
        k.links.follow();
        let mut m = Member::accept(&mut rx, &Component::Egress).await;
        m.state().await;
        let whole = StopFacts {
            working: [run(1), run(2)].into(),
            agents: [id("hobi")].into(),
            ..StopFacts::default()
        };
        k.desired.publish(&whole, Vec::new());
        let g = m.state().await.generation;
        answered(&mut m, g, still(g, run(1))).await;
        let cut = if hold {
            held_of("hobi", 1, crate::task::Contained::Tasker, "uid:1002")
        } else {
            cut_of(1)
        };
        k.desired.publish(&whole, vec![cut]);
        let told = m.state().await.generation;
        assert!(told > g, "hold {hold}");
        answered(&mut m, told, still(g, run(1))).await;
        assert!(k.desired.notices().is_empty(), "hold {hold}");
        assert!(k.desired.incidents().is_empty(), "hold {hold}");
        k.desired.publish(&whole, vec![cut_of(2)]);
        let later = m.state().await.generation;
        assert!(later > told, "hold {hold}");
        answered(&mut m, later, still(told, run(1))).await;
        let notices: Vec<_> = k.desired.notices().into_iter().map(|n| n.run).collect();
        let incidents: Vec<_> = k
            .desired
            .incidents()
            .into_iter()
            .map(|i| (i.contained, i.task))
            .collect();
        if hold {
            assert!(notices.is_empty());
            assert_eq!(incidents, [("uid:1002".to_owned(), Some(run(1)))]);
        } else {
            assert_eq!(notices, [run(1)]);
            assert!(incidents.is_empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_still_running_answers_suppression_lasts_while_its_cut_is_held_and_goes_with_it() {
    let (dial, mut rx) = Dial::new();
    let k = kit(&[(Component::Egress, Arc::clone(&dial))]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    m.state().await;
    let (notes, _recorded) = Notes::channel();
    let mut ex = Exchange::new(Component::Egress, notes);
    let answer = |ex: &mut Exchange, named: TaskRun| {
        let at = k.desired.generation(&Component::Egress);
        ex.ack(
            &k.desired,
            &Ack {
                epoch: EPOCH,
                received: at,
                applied: still(at, named),
            },
        );
    };
    k.desired.publish(&working(1), vec![cut_of(1)]);
    let mut g = m.state().await.generation;
    answer(&mut ex, run(1));
    let first = k.desired.notices()[0].id;
    k.desired.acknowledge(first);
    answer(&mut ex, run(1));
    assert!(k.desired.notices().is_empty(), "suppressed while cut");
    assert_eq!(ex.raised, [((run(1), Raised::Notice), 0)].into());
    while k.desired.owes(&Component::Egress) {
        m.ack(g, Applied::Through(g)).await;
        g = m.state().await.generation;
    }
    k.desired.publish(&working(2), vec![cut_of(2)]);
    m.state().await;
    assert!(k.desired.lock().cuts.values().all(|c| c.run == run(2)));
    answer(&mut ex, run(2));
    assert_eq!(
        ex.raised,
        [((run(2), Raised::Notice), 0)].into(),
        "run 1 went"
    );
    let second = k.desired.notices()[0].id;
    k.desired.acknowledge(second);
    answer(&mut ex, run(2));
    assert!(k.desired.notices().is_empty(), "still suppressed");
    assert_eq!(ex.raised, [((run(2), Raised::Notice), 0)].into());
    let again = TaskRun { run: 2, ..run(2) };
    let facts = StopFacts {
        working: [again].into(),
        ..StopFacts::default()
    };
    k.desired.publish(
        &facts,
        vec![NewCut {
            run: again,
            ..cut_of(2)
        }],
    );
    m.state().await;
    answer(&mut ex, again);
    assert_eq!(
        ex.raised,
        [((again, Raised::Notice), 0)].into(),
        "the earlier run went"
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_containment_is_judged_afresh_for_a_run_still_cut() {
    let (k, _dial, mut m, _) = egress_with_a_cut().await;
    k.desired
        .publish(&contained(&["hobi"], &[run(1)]), Vec::new());
    let told = m.state().await.generation;
    answered(&mut m, told, still(told, run(1))).await;
    let first = k.desired.incidents()[0].id;
    assert_eq!(
        k.desired.acknowledge(first),
        Some(crate::desired::notice::Kind::Incident)
    );
    k.desired.publish(&working(1), Vec::new());
    m.state().await;
    k.desired
        .publish(&contained(&["hobi"], &[run(1)]), Vec::new());
    let again = m.state().await.generation;
    answered(&mut m, again, still(again, run(1))).await;
    let incidents: Vec<_> = k
        .desired
        .incidents()
        .into_iter()
        .map(|i| (i.contained, i.task, i.id > first))
        .collect();
    assert_eq!(incidents, [("agent:hobi".to_owned(), Some(run(1)), true)]);
}

#[tokio::test(start_paused = true)]
async fn a_release_does_not_reopen_an_acknowledged_incident_for_a_run_held_with_its_agent() {
    let (k, _dial, mut m, _) = egress_with_a_cut().await;
    let runs = [run(1), run(2)];
    let held = held_of("hobi", 2, crate::task::Contained::Agent, "agent:hobi");
    k.desired.publish(&contained(&["hobi"], &runs), vec![held]);
    let g = m.state().await.generation;
    answered(&mut m, g, still(g, run(2))).await;
    let first = k.desired.incidents()[0].id;
    k.desired.acknowledge(first);
    let released = StopFacts {
        working: runs.into(),
        ..StopFacts::default()
    };
    k.desired.publish(&released, Vec::new());
    let g = m.state().await.generation;
    answered(&mut m, g, still(g, run(2))).await;
    assert!(k.desired.incidents().is_empty(), "released");
    k.desired.publish(&contained(&["hobi"], &runs), Vec::new());
    let g = m.state().await.generation;
    answered(&mut m, g, still(g, run(2))).await;
    let ids: Vec<u64> = k.desired.incidents().iter().map(|i| i.id).collect();
    assert!(matches!(ids[..], [again] if again > first), "{ids:?}");
}
