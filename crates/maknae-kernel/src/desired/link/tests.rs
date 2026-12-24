//! Standing links over fake members on in-memory duplexes, under paused time.
use super::*;
use crate::desired::project::Projection;
use crate::desired::status::Channel;
use crate::desired::{store, RECEIVED_AHEAD_MAX};
use crate::enrollment::{EnrollmentView, FixedEnrollment};
use crate::launch_order::{HelperTarget, LaunchError, LaunchTarget, RunnerTarget};
use crate::task::{CutCause, NewCut, StopFacts};
use crate::task_store::MemTaskBlobs;
use maknae_config::AgentId;
use maknae_proto::desired::TaskRun;
use maknae_proto::{TaskClose, TaskId};
use maknae_vault::Audience;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::DuplexStream;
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
}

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
            Component::Runner(_) | Component::Helper(_) => assert_eq!(
                read_framed::<RunUp, _>(&mut io).await.unwrap(),
                RunUp::Control
            ),
            Component::Proxy | Component::Agent(_) | Component::PersonHelper(_) => {}
        }
        Member { io }
    }

    async fn down(&mut self) -> StandingDown {
        timeout(WAIT, read_framed::<StandingDown, _>(&mut self.io))
            .await
            .expect("a frame in time")
            .expect("a frame")
    }

    async fn state(&mut self) -> State<Resource> {
        match self.down().await {
            StandingDown::State(s) => s,
            beat @ StandingDown::Beat { .. } => panic!("{beat:?} where a state was due"),
        }
    }

    async fn beat(&mut self) -> (u64, u64) {
        match self.down().await {
            StandingDown::Beat { epoch, generation } => (epoch, generation),
            StandingDown::State(s) => panic!("{s:?} where a beat was due"),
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
    Applied::Failed { code, generation }
}

struct Kit {
    desired: Arc<Desired>,
    links: Links,
    notes: mpsc::Receiver<Note>,
}

impl Kit {
    fn over(desired: Desired, view: Arc<dyn EnrollmentView>, wanting: Arc<dyn Wanting>) -> Kit {
        let (tx, notes) = Notes::channel();
        let desired = Arc::new(desired);
        let links = Links::new(
            Arc::clone(&desired),
            Arc::new(TaskStore::new()),
            view,
            wanting,
            tx,
        );
        Kit {
            desired,
            links,
            notes,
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

fn fresh() -> Desired {
    Desired::open(Box::new(MemTaskBlobs::default()), EPOCH).unwrap()
}

fn fixed(dials: &[(Component, Arc<Dial>)]) -> Arc<dyn Wanting> {
    Arc::new(Fixed(
        dials
            .iter()
            .map(|(c, d)| (c.clone(), Arc::clone(d) as Arc<dyn StandingDial>))
            .collect(),
    ))
}

fn nobody() -> Arc<dyn EnrollmentView> {
    Arc::new(FixedEnrollment(BTreeMap::new()))
}

fn kit(dials: &[(Component, Arc<Dial>)]) -> Kit {
    Kit::over(fresh(), nobody(), fixed(dials))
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
        assert_eq!((s.generation, s.stopped), (1, vec![Resource::Site]));
    }
    assert_eq!(Instant::now(), at, "no member waited on the stalled one");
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
    assert_eq!(k.desired.member(&Component::Egress).borrow().generation, 0);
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

fn planted(generation: u64) -> MemTaskBlobs {
    let blobs = MemTaskBlobs::default();
    let content = Projection::Member(BTreeSet::new());
    let plain = store::encode_component(&Component::Egress, generation, &content).unwrap();
    blobs.put("egress", &plain);
    blobs
}

#[tokio::test(start_paused = true)]
async fn a_component_whose_generation_is_spent_is_closed_and_never_dialled_again() {
    let (dial, mut rx) = Dial::new();
    let desired = Desired::open(Box::new(planted(u64::MAX - 1)), EPOCH).unwrap();
    let mut k = Kit::over(
        desired,
        nobody(),
        fixed(&[(Component::Egress, Arc::clone(&dial))]),
    );
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, u64::MAX - 1);
    k.cut(1);
    assert_eq!(m.state().await.generation, u64::MAX);
    k.cut(2);
    assert!(k.desired.spent(&Component::Egress));
    m.closed().await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(dial.opened().len(), 1);
    assert_eq!(k.applies(), [(u64::MAX, "failed: generation".to_owned())]);
}

#[tokio::test(start_paused = true)]
async fn a_component_spent_before_its_link_starts_is_never_dialled() {
    let (dial, _rx) = Dial::new();
    let desired = Desired::open(Box::new(planted(u64::MAX - 1)), EPOCH).unwrap();
    desired.reconcile([Component::Egress].into());
    for n in [1, 2] {
        desired.publish(&working(n), vec![cut_of(n)]);
    }
    assert!(desired.spent(&Component::Egress));
    let mut k = Kit::over(
        desired,
        nobody(),
        fixed(&[(Component::Egress, Arc::clone(&dial))]),
    );
    k.links.follow();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(dial.opened().is_empty());
    assert_eq!(k.applies(), [(u64::MAX, "failed: generation".to_owned())]);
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
async fn an_absent_member_is_still_owed_its_cuts_and_applies_them_when_it_first_answers() {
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
    assert_eq!(status.channel(&Component::Egress), Some(Channel::Absent));
    assert!(k.desired.owes(&Component::Egress));
    assert!(k.notes().is_empty(), "an absent member makes no transition");
    dial.refuse.store(false, Ordering::SeqCst);
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    let s = m.state().await;
    assert_eq!(s.stopped, vec![Resource::Task(run(1))]);
    m.ack(s.generation, Applied::Through(s.generation)).await;
    assert!(m.state().await.stopped.is_empty());
    assert!(!k.desired.owes(&Component::Egress));
    assert_eq!(status.channel(&Component::Egress), Some(Channel::Ok));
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
    assert_eq!(status.channel(&Component::Egress), Some(Channel::Lost));
    assert!(k.desired.owes(&Component::Egress));
    let mut again = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(again.state().await, s);
    assert!(dial.opened().len() >= 2);
}

#[tokio::test(start_paused = true)]
async fn the_redial_backoff_starts_at_one_second_and_is_bounded_at_five() {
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
    let wanting: Arc<dyn Wanting> = Arc::new(Fixed(
        [(
            Component::Egress,
            Arc::clone(&hangs) as Arc<dyn StandingDial>,
        )]
        .into(),
    ));
    let k = Kit::over(fresh(), nobody(), wanting);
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
            StandingDown::State(_) | StandingDown::Beat { .. } => {}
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

fn keys(m: &BTreeMap<Component, Arc<dyn StandingDial>>) -> BTreeSet<Component> {
    m.keys().cloned().collect()
}

fn hobi_view() -> FixedEnrollment {
    FixedEnrollment([(id("hobi"), 2001)].into())
}

#[test]
fn no_runner_or_helper_is_wanted_where_there_is_no_launcher() {
    let view = hobi_view();
    for mode in [RuntimeMode::Rootful, RuntimeMode::Rootless] {
        assert!(wanted(false, mode, &view, false, false).is_empty());
        assert_eq!(
            wanted(false, mode, &view, true, true),
            [Component::Egress, Component::Proxy].into()
        );
    }
    assert_eq!(
        wanted(true, RuntimeMode::Rootful, &view, false, false),
        [
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents)
        ]
        .into()
    );
    assert_eq!(
        wanted(true, RuntimeMode::Rootless, &view, false, false),
        [Component::Helper(id("hobi"))].into()
    );
    assert_eq!(launcher_here(), cfg!(target_os = "linux"));
}

#[test]
fn no_member_is_wanted_where_no_client_is_served() {
    let launch = Arc::new(std::sync::RwLock::new(Arc::new(
        maknae_config::LaunchFile::default(),
    )));
    let m = Members::new(true, false, launch, Some(1), true, Some(2));
    assert!(m.wanted(&hobi_view()).is_empty());
    assert!(m.dial(&Component::Egress, &hobi_view()).is_none());
    assert!(m.dial(&Component::Proxy, &hobi_view()).is_none());
    assert!(m
        .dial(&Component::Runner(Audience::People), &hobi_view())
        .is_none());
}

/// An enrollment the test changes between reconciles.
#[derive(Default)]
struct Live(Mutex<BTreeMap<AgentId, u32>>);

impl Live {
    fn enroll(&self, agent: &str, uid: u32) {
        self.0.lock().unwrap().insert(id(agent), uid);
    }

    fn unenroll(&self, agent: &str) {
        self.0.lock().unwrap().remove(&id(agent));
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

fn members(orders: &Arc<Orders>, mode: RuntimeMode) -> Arc<Members> {
    let m = unready(mode, None, None);
    m.ready(Dials {
        launching: launching(orders),
        egress: None,
        proxy: None,
    });
    Arc::new(m)
}

fn unready(mode: RuntimeMode, egress: Option<u32>, proxy: Option<u32>) -> Members {
    let file = maknae_config::LaunchFile {
        mode,
        ..maknae_config::LaunchFile::default()
    };
    Members::new(
        true,
        true,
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
        members(&orders, RuntimeMode::Rootless),
    );
    k.links.follow();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(k.links.running().is_empty());
    assert_eq!(orders.0.load(Ordering::SeqCst), 0);
    live.enroll("hobi", 2001);
    k.links.follow();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(k.links.running(), [Component::Helper(id("hobi"))].into());
    assert_eq!(orders.0.load(Ordering::SeqCst), 1, "its helper is dialled");
    assert!(k.desired.held().contains(&Component::Agent(id("hobi"))));
}

/// Each uid's helper dialled on its own counted endpoint.
fn helpers_by_uid(uids: &[(u32, Arc<Orders>)]) -> Launching {
    let by: BTreeMap<u32, Arc<Orders>> = uids.iter().cloned().collect();
    Launching {
        helpers: Some(Arc::new(move |agent: &AgentId, uid: u32| {
            let dial = Arc::clone(by.get(&uid)?) as Arc<dyn MemberDial>;
            Some(Arc::new(HelperTarget::new(agent.clone(), uid, dial)) as Arc<dyn LaunchTarget>)
        })),
        ..Launching::default()
    }
}

#[tokio::test(start_paused = true)]
async fn an_agent_moved_to_another_uid_has_its_helper_dialled_at_the_new_uid() {
    let (old, new) = (Arc::new(Orders::default()), Arc::new(Orders::default()));
    let m = unready(RuntimeMode::Rootless, None, None);
    m.ready(Dials {
        launching: helpers_by_uid(&[(2001, Arc::clone(&old)), (2002, Arc::clone(&new))]),
        egress: None,
        proxy: None,
    });
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let k = Kit::over(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        Arc::new(m),
    );
    k.links.follow();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(old.0.load(Ordering::SeqCst), 1);
    live.enroll("hobi", 2002);
    k.links.follow();
    tokio::time::sleep(LINK_REDIAL_MAX * 3).await;
    assert!(new.0.load(Ordering::SeqCst) >= 1, "the new uid is dialled");
    let at_old = old.0.load(Ordering::SeqCst);
    tokio::time::sleep(LINK_REDIAL_MAX * 3).await;
    assert_eq!(old.0.load(Ordering::SeqCst), at_old, "the old uid is not");
}

/// A fake member's dial, reached at `uid`.
struct At(u32, Arc<Dial>);

impl StandingDial for At {
    fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>> {
        self.1.open()
    }

    fn endpoint(&self) -> Option<u32> {
        Some(self.0)
    }
}

/// Each enrolled agent's helper, on the fake member dial of its uid.
struct ByUid(BTreeMap<u32, Arc<Dial>>);

impl Wanting for ByUid {
    fn wanted(&self, view: &dyn EnrollmentView) -> BTreeMap<Component, Arc<dyn StandingDial>> {
        view.agents()
            .into_iter()
            .filter_map(|(a, _)| {
                let c = Component::Helper(a);
                let dial = self.dial(&c, view)?;
                Some((c, dial))
            })
            .collect()
    }

    fn dial(&self, c: &Component, view: &dyn EnrollmentView) -> Option<Arc<dyn StandingDial>> {
        let Component::Helper(a) = c else {
            return None;
        };
        let uid = view.agent_uid(a)?;
        Some(Arc::new(At(uid, Arc::clone(self.0.get(&uid)?))))
    }
}

#[tokio::test(start_paused = true)]
async fn a_helper_moved_to_another_uid_is_sent_its_whole_state_there_and_the_old_answer_is_not_taken(
) {
    let helper = Component::Helper(id("hobi"));
    let ((old, mut old_rx), (new, mut new_rx)) = (Dial::new(), Dial::new());
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let mut k = Kit::over(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        Arc::new(ByUid([(2001, old), (2002, Arc::clone(&new))].into())),
    );
    k.links.follow();
    let mut was = Member::accept(&mut old_rx, &helper).await;
    assert_eq!(was.state().await.generation, 0);
    k.cut(1);
    let s = was.state().await;
    assert_eq!(s.stopped, vec![Resource::Task(run(1))]);
    let applied = Ack {
        epoch: EPOCH,
        received: s.generation,
        applied: Applied::Through(s.generation),
    };
    was.ack(applied.received, applied.applied).await;
    assert!(was.state().await.stopped.is_empty());
    assert!(!k.desired.owed_of(&run(1).task).unwrap().contains(&helper));
    assert_eq!(
        k.desired.status().view(),
        ["members=2", "absent=1", "lost=0", "kernel_channel=ok"],
        "hobi's own session has not polled"
    );
    live.enroll("hobi", 2002);
    k.links.follow();
    assert!(
        k.desired.owed_of(&run(1).task).unwrap().contains(&helper),
        "the new endpoint owes what is still in force"
    );
    assert_eq!(
        k.desired.status().view(),
        ["members=2", "absent=2", "lost=0", "kernel_channel=ok"],
        "absent at the new uid until it answers"
    );
    let mut now = Member::accept(&mut new_rx, &helper).await;
    let whole = now.state().await;
    assert_eq!(whole.stopped, vec![Resource::Task(run(1))]);
    assert_eq!(
        k.desired.acknowledged_from(
            &helper,
            Some(2001),
            &Ack {
                received: whole.generation,
                applied: Applied::Through(whole.generation),
                ..applied
            }
        ),
        Acked::Kept,
        "an answer from the old uid is not taken"
    );
    assert!(k.desired.owed_of(&run(1).task).unwrap().contains(&helper));
    assert_eq!(new.opened().len(), 1);
    now.ack(whole.generation, Applied::Through(whole.generation))
        .await;
    assert!(now.state().await.stopped.is_empty());
    assert!(k.notes().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_retiring_helper_whose_agent_returns_at_another_uid_is_dialled_there() {
    let helper = Component::Helper(id("hobi"));
    let ((old, mut old_rx), (new, mut new_rx)) = (Dial::new(), Dial::new());
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let k = Kit::over(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        Arc::new(ByUid(
            [(2001, Arc::clone(&old)), (2002, Arc::clone(&new))].into(),
        )),
    );
    k.links.follow();
    let mut was = Member::accept(&mut old_rx, &helper).await;
    assert_eq!(was.state().await.generation, 0);
    k.cut(1);
    assert_eq!(was.state().await.stopped, vec![Resource::Task(run(1))]);
    live.unenroll("hobi");
    k.links.follow();
    assert_eq!(k.links.retiring(), [helper.clone()].into());
    live.enroll("hobi", 2002);
    k.links.follow();
    let mut now = Member::accept(&mut new_rx, &helper).await;
    assert_eq!(now.state().await.stopped, vec![Resource::Task(run(1))]);
    was.closed().await;
    assert_eq!(old.opened().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_agent_moved_to_another_uid_owes_its_stops_again_and_its_old_uid_is_not_heard() {
    let agent = Component::Agent(id("hobi"));
    let live = Arc::new(Live::default());
    live.enroll("hobi", 2001);
    let (egress, _unanswered) = Dial::new();
    let k = Kit::over(
        fresh(),
        Arc::clone(&live) as Arc<dyn EnrollmentView>,
        fixed(&[(Component::Egress, egress)]),
    );
    k.links.follow();
    k.cut(1);
    let applied = |d: &Desired| {
        let g = d.member(&agent).borrow().generation;
        Ack {
            epoch: EPOCH,
            received: g,
            applied: Applied::Through(g),
        }
    };
    let ack = applied(&k.desired);
    assert_eq!(
        k.desired.acknowledged_from(&agent, Some(2001), &ack),
        Acked::Retired(1)
    );
    assert!(k
        .desired
        .acted_under(&id("hobi"), Some(run(1).task), None, Instant::now())
        .is_some());
    live.enroll("hobi", 2002);
    k.links.follow();
    assert!(k.desired.owed_of(&run(1).task).unwrap().contains(&agent));
    assert_eq!(
        k.desired
            .acted_under(&id("hobi"), Some(run(1).task), None, Instant::now()),
        None,
        "what the old uid acknowledged is forgotten"
    );
    let ack = applied(&k.desired);
    assert_eq!(
        k.desired.acknowledged_from(&agent, Some(2001), &ack),
        Acked::Kept
    );
    assert!(k.desired.owed_of(&run(1).task).unwrap().contains(&agent));
    assert_eq!(
        k.desired.acknowledged_from(&agent, Some(2002), &ack),
        Acked::Retired(1)
    );
}

#[tokio::test(start_paused = true)]
async fn a_runtime_mode_change_swaps_the_runner_links_for_helper_links_and_back() {
    let orders = Arc::new(Orders::default());
    let m = members(&orders, RuntimeMode::Rootful);
    let k = Kit::over(
        fresh(),
        Arc::new(hobi_view()),
        Arc::clone(&m) as Arc<dyn Wanting>,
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
    assert_eq!(k.links.running(), [Component::Helper(id("hobi"))].into());
    assert!(!k
        .desired
        .held()
        .contains(&Component::Runner(Audience::People)));
    set_mode(&m, RuntimeMode::Rootful);
    k.links.follow();
    assert_eq!(k.links.running(), runners);
}

#[tokio::test(start_paused = true)]
async fn egress_is_linked_only_as_the_backend_and_the_proxy_only_while_served() {
    let orders = Arc::new(Orders::default());
    let (egress, _e) = Dial::new();
    let (proxy, _p) = Dial::new();
    let m = unready(RuntimeMode::Rootless, Some(1), Some(2));
    m.ready(Dials {
        launching: launching(&orders),
        egress: Some(egress as Arc<dyn StandingDial>),
        proxy: Some(proxy as Arc<dyn StandingDial>),
    });
    m.proxy_served.store(false, Ordering::SeqCst);
    let view = FixedEnrollment(BTreeMap::new());
    assert!(m.wanted(&view).is_empty());
    m.proxy_served.store(true, Ordering::SeqCst);
    assert_eq!(keys(&m.wanted(&view)), [Component::Proxy].into());
    let mut m = m;
    m.egress_backend = true;
    assert_eq!(
        keys(&m.wanted(&view)),
        [Component::Egress, Component::Proxy].into()
    );
    assert!(m.dial(&Component::Agent(id("hobi")), &view).is_none());
    assert!(m.dial(&Component::PersonHelper(1000), &view).is_none());
    assert!(m.dial(&Component::Egress, &view).is_some());
    assert!(m.dial(&Component::Helper(id("hobi")), &view).is_none());
    assert!(m
        .dial(&Component::Helper(id("hobi")), &hobi_view())
        .is_some());
    assert!(m
        .dial(&Component::Runner(Audience::People), &view)
        .is_some());
}

#[tokio::test(start_paused = true)]
async fn a_member_held_before_its_dials_exist_is_dialled_once_they_do() {
    let (egress, mut rx) = Dial::new();
    let mut m = unready(RuntimeMode::Rootful, Some(1), None);
    m.launcher = false;
    m.egress_backend = true;
    let m = Arc::new(m);
    let k = Kit::over(fresh(), nobody(), Arc::clone(&m) as Arc<dyn Wanting>);
    k.links.follow();
    assert_eq!(k.links.running(), [Component::Egress].into());
    assert!(k.desired.held().contains(&Component::Egress));
    tokio::time::sleep(LINK_REDIAL_FIRST * 3).await;
    assert!(
        egress.opened().is_empty(),
        "nothing is dialled before the dials exist"
    );
    m.ready(Dials {
        launching: Launching::default(),
        egress: Some(Arc::clone(&egress) as Arc<dyn StandingDial>),
        proxy: None,
    });
    let start = Instant::now();
    let mut member = Member::accept(&mut rx, &Component::Egress).await;
    assert!(start.elapsed() <= LINK_REDIAL_MAX);
    assert_eq!(member.state().await.generation, 0);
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

/// Wants nothing, and dials what it is given for a component that still owes.
struct Owing(BTreeMap<Component, Arc<dyn StandingDial>>);

impl Wanting for Owing {
    fn wanted(&self, _: &dyn EnrollmentView) -> BTreeMap<Component, Arc<dyn StandingDial>> {
        BTreeMap::new()
    }

    fn dial(&self, c: &Component, _: &dyn EnrollmentView) -> Option<Arc<dyn StandingDial>> {
        self.0.get(c).cloned()
    }
}

/// A control store left by a kernel that linked `c` and published one cut it still owes.
fn stored_owed_by(c: &Component) -> MemTaskBlobs {
    let blobs = MemTaskBlobs::default();
    let d = Desired::open(Box::new(blobs.clone()), EPOCH).unwrap();
    d.reconcile([c.clone()].into());
    d.publish(&working(1), vec![cut_of(1)]);
    d.save().unwrap();
    blobs
}

fn booted_over(blobs: &MemTaskBlobs, wanting: Arc<dyn Wanting>) -> Kit {
    let desired = Desired::open(Box::new(blobs.clone()), EPOCH + 1).unwrap();
    Kit::over(desired, nobody(), wanting)
}

#[tokio::test(start_paused = true)]
async fn a_component_that_owes_a_stored_cut_and_is_not_wanted_at_boot_is_dialled_and_applies_it() {
    let runner = Component::Runner(Audience::Agents);
    let blobs = stored_owed_by(&runner);
    let (dial, mut rx) = Dial::new();
    let mut k = booted_over(
        &blobs,
        Arc::new(Owing(
            [(runner.clone(), dial as Arc<dyn StandingDial>)].into(),
        )),
    );
    k.links.follow();
    assert!(k.desired.owes(&runner));
    assert_eq!(k.links.retiring(), [runner.clone()].into());
    let mut m = Member::accept(&mut rx, &runner).await;
    let s = m.state().await;
    assert_eq!(s.stopped, vec![Resource::Task(run(1))]);
    m.ack_in(EPOCH + 1, s.generation, Applied::Through(s.generation))
        .await;
    assert!(m.state().await.stopped.is_empty());
    k.links.tick();
    assert!(k.links.retiring().is_empty());
    assert!(!k.desired.held().contains(&runner));
    assert_eq!(k.notes(), [Note::Channel(Transition::Retired(runner))]);
    m.closed().await;
}

#[tokio::test(start_paused = true)]
async fn a_component_not_wanted_at_boot_with_no_dial_is_retired_at_the_sixth_miss() {
    let helper = Component::Helper(id("hobi"));
    let blobs = stored_owed_by(&helper);
    let mut k = booted_over(&blobs, Arc::new(Owing(BTreeMap::new())));
    k.links.follow();
    assert!(k.links.running().is_empty());
    assert_eq!(k.links.retiring(), [helper.clone()].into());
    assert_eq!(
        k.desired.status().view(),
        ["members=0", "absent=0", "lost=0", "kernel_channel=ok"],
        "never counted absent"
    );
    for _ in 1..CONTROL_MISSED_MAX {
        k.links.tick();
    }
    assert!(k.desired.owes(&helper));
    assert!(k.notes().is_empty());
    k.links.tick();
    assert!(!k.desired.owes(&helper));
    assert!(k.links.retiring().is_empty());
    assert_eq!(k.notes(), [Note::Channel(Transition::Retired(helper))]);
}

#[tokio::test(start_paused = true)]
async fn a_component_not_wanted_is_kept_while_it_owes_and_retired_once_it_applies() {
    let (dial, mut rx) = Dial::new();
    let runner = Component::Runner(Audience::Agents);
    let all = fixed(&[(runner.clone(), Arc::clone(&dial))]);
    let mut k = Kit::over(fresh(), nobody(), Arc::clone(&all));
    k.links.follow();
    let mut m = Member::accept(&mut rx, &runner).await;
    assert_eq!(m.state().await.generation, 0);
    k.cut(1);
    let s = m.state().await;
    k.links.reconcile(BTreeMap::new());
    assert_eq!(k.links.retiring(), [runner.clone()].into());
    assert_eq!(k.links.running(), [runner.clone()].into());
    assert!(k.desired.held().contains(&runner));
    m.ack(s.generation, Applied::Through(s.generation)).await;
    assert!(m.state().await.stopped.is_empty());
    k.links.tick();
    assert!(k.links.retiring().is_empty());
    assert!(k.links.running().is_empty());
    assert!(!k.desired.held().contains(&runner));
    assert!(k
        .notes()
        .contains(&Note::Channel(Transition::Retired(runner.clone()))));
    m.closed().await;
}

#[tokio::test(start_paused = true)]
async fn a_component_not_wanted_that_owes_nothing_is_let_go_at_once() {
    let (dial, mut rx) = Dial::new();
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    let mut m = Member::accept(&mut rx, &Component::Egress).await;
    assert_eq!(m.state().await.generation, 0);
    k.links.reconcile(BTreeMap::new());
    assert!(k.links.retiring().is_empty());
    assert!(k.links.running().is_empty());
    assert!(!k.desired.held().contains(&Component::Egress));
    assert_eq!(
        k.notes(),
        [Note::Channel(Transition::Retired(Component::Egress))]
    );
    m.closed().await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_component_not_wanted_is_retired_at_the_sixth_miss_and_not_before() {
    let (dial, _rx) = Dial::new();
    dial.refuse.store(true, Ordering::SeqCst);
    let mut k = kit(&[(Component::Egress, dial)]);
    k.links.follow();
    k.cut(1);
    k.links.reconcile(BTreeMap::new());
    for _ in 1..CONTROL_MISSED_MAX {
        k.links.tick();
    }
    assert_eq!(k.links.retiring(), [Component::Egress].into());
    assert!(k.notes().is_empty());
    k.links.tick();
    assert!(k.links.retiring().is_empty());
    assert!(!k.desired.owes(&Component::Egress), "its marks are dropped");
    assert_eq!(
        k.notes(),
        [Note::Channel(Transition::Retired(Component::Egress))]
    );
}

#[tokio::test(start_paused = true)]
async fn a_component_not_wanted_is_never_counted_and_takes_no_part_in_the_verdict() {
    let (egress, mut erx) = Dial::new();
    let (proxy, mut prx) = Dial::new();
    let mut k = kit(&[
        (Component::Egress, egress),
        (Component::Proxy, Arc::clone(&proxy)),
    ]);
    k.links.follow();
    k.cut(1);
    let status = Arc::clone(k.desired.status());
    let mut e = Member::accept(&mut erx, &Component::Egress).await;
    let s = e.state().await;
    e.ack(s.generation, Applied::Nothing).await;
    e.beat().await;
    k.links
        .reconcile([(Component::Proxy, proxy as Arc<dyn StandingDial>)].into());
    assert_eq!(k.links.retiring(), [Component::Egress].into());
    assert_eq!(
        status.view(),
        ["members=1", "absent=1", "lost=0", "kernel_channel=ok"]
    );
    let mut p = Member::accept(&mut prx, &Component::Proxy).await;
    let s = p.state().await;
    p.ack(s.generation, Applied::Nothing).await;
    p.beat().await;
    drop(e);
    for _ in 0..=CONTROL_MISSED_MAX {
        p.ack(s.generation, Applied::Nothing).await;
        p.beat().await;
        k.links.tick();
    }
    assert_eq!(
        k.notes(),
        [Note::Channel(Transition::Retired(Component::Egress))]
    );
    assert_eq!(
        status.view(),
        ["members=1", "absent=0", "lost=0", "kernel_channel=ok"]
    );
}
