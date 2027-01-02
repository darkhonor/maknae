//! The kernel's standing link to each member (#875): one task per component, which dials with
//! backoff, sends the whole state first, then every change and a beat each `CONTROL_POLL_EVERY`,
//! and hands each answer to `Desired`. The set of links follows the live facts.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use maknae_audit_append::AuditEmit;
use maknae_config::{AgentId, RuntimeMode};
use maknae_proto::desired::{
    Ack, Applied, ApplyFailure, CrlPart, Resource, StandingDown, StandingUp, State,
    APPLY_LATE_AFTER,
};
use maknae_proto::launch_wire::encode_frame;
use maknae_proto::run_order::RunUp;
use maknae_proto::{EgressOrder, CONTROL_POLL_EVERY};
use maknae_vault::framed::{read_framed, write_framed};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::Instant;

use super::graphs::{replaced, Sending};
use super::notice::RaisedFor;
use super::status::{ControlTrail, Note, Notes};
use super::{Acked, Component, Desired};
use crate::enrollment::EnrollmentView;
use crate::launch_order::{BoxFuture, Launching, MemberDial, OrderIo};
use crate::task::TaskStore;
use maknae_launch_gate::AbortOnDrop;

/// Each write on a link, and each dial.
pub const LINK_IO_WITHIN: Duration = Duration::from_secs(5);
/// The wait before the first redial after a failure; it doubles to `LINK_REDIAL_MAX`.
pub const LINK_REDIAL_FIRST: Duration = Duration::from_secs(1);
pub const LINK_REDIAL_MAX: Duration = Duration::from_secs(5);

/// A member's control connection, once dialled and admitted.
pub type StandingIo = Box<dyn OrderIo>;

/// How the kernel reaches one member's control endpoint.
pub trait StandingDial: Send + Sync {
    fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>>;
}

/// A launch member's order endpoint, on which the standing session opens with `RunUp::Control`.
pub(crate) struct OrderEndpoint(pub(crate) Arc<dyn MemberDial>);

impl StandingDial for OrderEndpoint {
    fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>> {
        Box::pin(async move {
            let stream = self.0.order().await.map_err(|e| format!("{e:?}"))?;
            Ok(Box::new(stream) as StandingIo)
        })
    }
}

/// A member's own control socket, dialled under the control plane's trust.
pub(crate) struct PlaneEndpoint {
    pub(crate) end: maknae_vault::MemberEnd,
    pub(crate) path: std::path::PathBuf,
    pub(crate) client: Arc<maknae_vault::PlaneClient>,
    pub(crate) trust: Arc<maknae_vault::ControlTrust>,
}

impl StandingDial for PlaneEndpoint {
    fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>> {
        Box::pin(async move {
            let stream = self
                .end
                .connect(&self.path, &self.client, &self.trust)
                .await
                .map_err(|e| format!("{e:?}"))?;
            Ok(Box::new(stream) as StandingIo)
        })
    }
}

/// The frame a member reads first, or `None` where the endpoint serves only the session.
fn opening(c: &Component) -> Option<Vec<u8>> {
    match c {
        Component::Runner(_) | Component::Helper { .. } => {
            encode_frame(&RunUp::Control).ok().map(|f| f.to_vec())
        }
        Component::Egress => encode_frame(&EgressOrder::Control).ok().map(|f| f.to_vec()),
        Component::Proxy | Component::Agent { .. } | Component::PersonHelper(_) => None,
    }
}

/// Whether this host runs a launcher: `maknae-launch` refuses to start off Linux (#478).
pub(crate) fn launcher_here() -> bool {
    cfg!(target_os = "linux")
}

/// The members a host runs, from the live facts: the launch members only where `launcher`, as
/// `launcher_here` says of this host.
pub(crate) fn wanted(
    launcher: bool,
    mode: RuntimeMode,
    enrolled: &[(AgentId, u32)],
    egress: bool,
    proxy: bool,
) -> BTreeSet<Component> {
    let mut wanted = BTreeSet::new();
    if launcher {
        match mode {
            RuntimeMode::Rootful => {
                wanted.insert(Component::Runner(maknae_vault::Audience::People));
                wanted.insert(Component::Runner(maknae_vault::Audience::Agents));
            }
            RuntimeMode::Rootless => {
                wanted.extend(
                    enrolled
                        .iter()
                        .cloned()
                        .map(|(agent, uid)| Component::Helper { agent, uid }),
                );
            }
        }
    }
    if egress {
        wanted.insert(Component::Egress);
    }
    if proxy {
        wanted.insert(Component::Proxy);
    }
    wanted
}

fn runner_dial(
    launching: &Launching,
    audience: maknae_vault::Audience,
) -> Option<Arc<dyn StandingDial>> {
    let target = match audience {
        maknae_vault::Audience::People => launching.people.as_ref(),
        maknae_vault::Audience::Agents => launching.agents.as_ref(),
    }?;
    Some(Arc::new(OrderEndpoint(target.dial()?)))
}

fn helper_dial(
    launching: &Launching,
    agent: &maknae_config::AgentId,
    uid: u32,
) -> Option<Arc<dyn StandingDial>> {
    let target = (launching.helpers.as_ref()?)(agent, uid)?;
    Some(Arc::new(OrderEndpoint(target.dial()?)))
}

/// What the links follow: the components held now.
pub(crate) trait Wanting: Send + Sync {
    fn wanted(&self, enrolled: &[(AgentId, u32)]) -> BTreeSet<Component>;
}

/// How a held component is dialled; given to the links once the control plane's client exists.
pub(crate) trait Dialing: Send + Sync {
    fn dial(&self, c: &Component) -> Option<Arc<dyn StandingDial>>;
}

/// The dials to the daemon's members, which exist once the control plane's client does.
pub(crate) struct Dials {
    pub(crate) launching: Launching,
    pub(crate) egress: Option<Arc<dyn StandingDial>>,
    pub(crate) proxy: Option<Arc<dyn StandingDial>>,
}

impl Dialing for Dials {
    fn dial(&self, c: &Component) -> Option<Arc<dyn StandingDial>> {
        match c {
            Component::Runner(audience) => runner_dial(&self.launching, *audience),
            Component::Helper { agent, uid } => helper_dial(&self.launching, agent, *uid),
            Component::Egress => self.egress.clone(),
            Component::Proxy => self.proxy.clone(),
            Component::Agent { .. } | Component::PersonHelper(_) => None,
        }
    }
}

/// The daemon's members: the launch members on a launcher host, egress at its uid when it is
/// used, the proxy at its uid while its socket is served, and each enrolled agent's own
/// session where the agent listener is bound.
pub(crate) struct Members {
    pub(crate) launcher: bool,
    pub(crate) agents: bool,
    pub(crate) launch: crate::run::LaunchSite,
    pub(crate) egress: Option<u32>,
    pub(crate) egress_used: bool,
    pub(crate) proxy: Option<u32>,
    pub(crate) proxy_served: std::sync::atomic::AtomicBool,
}

impl Members {
    /// None is wanted where the host does not `serve` clients.
    pub(crate) fn new(
        (launcher, serve, agents): (bool, bool, bool),
        launch: crate::run::LaunchSite,
        egress: Option<u32>,
        egress_used: bool,
        proxy: Option<u32>,
    ) -> Self {
        let proxy = proxy.filter(|_| serve);
        Self {
            launcher: launcher && serve,
            agents,
            launch,
            egress: egress.filter(|_| serve),
            egress_used,
            proxy_served: std::sync::atomic::AtomicBool::new(proxy.is_some()),
            proxy,
        }
    }

    fn mode(&self) -> RuntimeMode {
        self.launch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .mode
    }
}

impl Wanting for Members {
    fn wanted(&self, enrolled: &[(AgentId, u32)]) -> BTreeSet<Component> {
        let served = self.proxy_served.load(std::sync::atomic::Ordering::SeqCst);
        let mut wanted = wanted(
            self.launcher,
            self.mode(),
            enrolled,
            self.egress.is_some() && self.egress_used,
            self.proxy.is_some() && served,
        );
        if self.agents {
            wanted.extend(agents(enrolled));
        }
        wanted
    }
}

fn agents(enrolled: &[(AgentId, u32)]) -> impl Iterator<Item = Component> + '_ {
    enrolled
        .iter()
        .cloned()
        .map(|(agent, uid)| Component::Agent { agent, uid })
}

/// Exactly the dials given, all wanted, and each enrolled agent's own session.
#[cfg(any(test, feature = "test-support"))]
pub(crate) struct Fixed(pub(crate) BTreeMap<Component, Arc<dyn StandingDial>>);

#[cfg(any(test, feature = "test-support"))]
impl Wanting for Fixed {
    fn wanted(&self, enrolled: &[(AgentId, u32)]) -> BTreeSet<Component> {
        self.0.keys().cloned().chain(agents(enrolled)).collect()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Dialing for Fixed {
    fn dial(&self, c: &Component) -> Option<Arc<dyn StandingDial>> {
        self.0.get(c).cloned()
    }
}

/// One component's answers, judged and noted: what persists across its sessions.
pub(crate) struct Exchange {
    c: Component,
    notes: Notes,
    /// The highest generation received, and when, until its first `Through` is judged.
    first_received: Option<(u64, Option<Instant>)>,
    still_running: Option<u64>,
    late: Option<u64>,
    refused: Option<u64>,
    undecodable: Option<u64>,
    /// What a still-running answer of this kernel run has left open, per run.
    raised: RaisedFor,
}

/// Whether `generation` is above the last one noted and at most the kernel's; if so, it is
/// the last one noted.
fn above(last: &mut Option<u64>, generation: u64, kernel: u64) -> bool {
    let fresh = generation <= kernel && last.is_none_or(|l| generation > l);
    if fresh {
        *last = Some(generation);
    }
    fresh
}

impl Exchange {
    pub(crate) fn new(c: Component, notes: Notes) -> Self {
        Self {
            c,
            notes,
            first_received: None,
            still_running: None,
            late: None,
            refused: None,
            undecodable: None,
            raised: RaisedFor::new(),
        }
    }

    fn apply(
        &self,
        generation: u64,
        reason: String,
        code: Option<&str>,
        claim: Option<(Ack, bool)>,
    ) {
        self.notes.send(Note::Apply {
            component: self.c.clone(),
            generation,
            reason,
            code: code.map(str::to_owned),
            claim,
        });
    }

    /// Hands one answer to `Desired` and notes what it says, each failure or late apply once
    /// per generation, rising, and never above the kernel's own generation.
    pub(crate) fn ack(&mut self, desired: &Desired, ack: &Ack) -> Acked {
        desired.status().exchanged(&self.c);
        let acked = desired.acknowledged(&self.c, ack);
        let kernel = desired.generation(&self.c);
        let ours = ack.epoch == desired.epoch();
        let claim = Some((*ack, acked == Acked::Resend));
        if ours && self.first_received.is_none_or(|(g, _)| ack.received > g) {
            self.first_received = Some((ack.received, Some(Instant::now())));
        }
        match ack.applied {
            Applied::Failed {
                code: ApplyFailure::Undecodable,
                generation,
                ..
            } => {
                if above(&mut self.undecodable, generation, kernel) {
                    let code = ApplyFailure::Undecodable.as_str();
                    self.apply(generation, format!("failed: {code}"), None, claim);
                }
            }
            Applied::Failed {
                code: ApplyFailure::StillRunning,
                generation,
                task,
            } => {
                if let Some(named) = task.filter(|_| ours) {
                    desired.still_running(&self.c, named, generation, &mut self.raised);
                }
                if ours && above(&mut self.still_running, generation, kernel) {
                    let code = ApplyFailure::StillRunning.as_str();
                    self.apply(generation, format!("failed: {code}"), None, claim);
                }
            }
            Applied::Through(generation) => {
                let late = match &mut self.first_received {
                    Some((g, at)) if ours && *g == generation => at.take().map(|at| at.elapsed()),
                    Some(_) | None => None,
                };
                if let Some(after) = late.filter(|after| *after >= APPLY_LATE_AFTER) {
                    if above(&mut self.late, generation, kernel) {
                        let reason = format!("late: applied {}s after received", after.as_secs());
                        self.apply(generation, reason, None, claim);
                    }
                }
            }
            Applied::Nothing => {}
        }
        if acked == Acked::Refused && self.refused.is_none_or(|r| ack.received > r) {
            self.refused = Some(ack.received);
            self.apply(
                ack.received,
                "failed: generation".into(),
                Some("generation"),
                claim,
            );
        }
        acked
    }
}

async fn bounded<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(LINK_IO_WITHIN, async {
            w.write_all(frame).await?;
            w.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, down: &StandingDown) -> bool {
    matches!(
        tokio::time::timeout(LINK_IO_WITHIN, write_framed(w, down)).await,
        Ok(Ok(()))
    )
}

async fn read_one<R: AsyncRead + Unpin>(mut r: R) -> (R, Option<StandingUp>) {
    let up = read_framed::<StandingUp, _>(&mut r).await.ok();
    (r, up)
}

/// How a session ended.
enum Ended {
    Heard,
    Silent,
}

fn whole(state: &State<Resource>) -> StandingDown {
    StandingDown::State(state.clone())
}

/// The kernel's revocation list going out one part a turn.
pub(crate) struct Listing {
    bytes: Arc<[u8]>,
    next: u32,
}

impl Listing {
    /// The list held now, from part 0; `seen` is marked so only a later install restarts it.
    pub(crate) fn of(
        crl: &maknae_vault::Crl,
        seen: &mut tokio::sync::watch::Receiver<u64>,
    ) -> Option<Self> {
        seen.borrow_and_update();
        crl.bytes().map(Self::whole)
    }

    pub(crate) fn whole(bytes: Arc<[u8]>) -> Self {
        Self { bytes, next: 0 }
    }
}

/// The next part of the list going out; the list is done once its last part is taken.
pub(crate) fn next_part(listing: &mut Option<Listing>) -> Option<CrlPart> {
    let going = listing.as_mut()?;
    let part = CrlPart::of(&going.bytes, going.next);
    going.next = going.next.saturating_add(1);
    if part.as_ref().is_none_or(|p| p.last) {
        *listing = None;
    }
    part
}

/// Marks `c`'s link session open for as long as it lives, unless a later session opened it.
struct Open<'a>(&'a Desired, &'a Component, u64);

impl<'a> Open<'a> {
    fn new(desired: &'a Desired, c: &'a Component) -> Self {
        let token = desired.session_opened(c);
        Open(desired, c, token)
    }
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.session_closed(self.1, self.2);
    }
}

fn beat(
    state: &State<Resource>,
    graph: Option<maknae_proto::desired::GraphVersion>,
) -> StandingDown {
    StandingDown::Beat {
        epoch: state.epoch,
        generation: state.generation,
        graph,
    }
}

/// One session on an open connection: the opening frame, the whole state, then each change,
/// and a beat or the state again each `CONTROL_POLL_EVERY`; the graph goes out behind them.
async fn session(
    c: &Component,
    io: StandingIo,
    desired: &Desired,
    crl: &maknae_vault::Crl,
    exchange: &mut Exchange,
) -> Ended {
    let Some(mut states) = desired.member(c) else {
        return Ended::Silent;
    };
    let _open = Open::new(desired, c);
    let (r, mut w): (ReadHalf<StandingIo>, WriteHalf<StandingIo>) = tokio::io::split(io);
    if let Some(frame) = opening(c) {
        if !bounded(&mut w, &frame).await {
            return Ended::Silent;
        }
    }
    let mut lists = crl.changed();
    let mut listing = Listing::of(crl, &mut lists);
    let mut state = Arc::clone(&states.borrow_and_update());
    if !send(&mut w, &whole(&state)).await {
        return Ended::Silent;
    }
    let mut sending = Sending::new(desired.graphs(), c);
    let mut wanted = desired.graphs().wanted(c);
    let now = wanted.as_mut().and_then(|w| w.borrow_and_update().clone());
    if let Some(line) = sending.want(now) {
        crate::run::journal(line);
    }
    if sending.named().is_some() && !send(&mut w, &beat(&state, sending.named())).await {
        return Ended::Silent;
    }
    let mut heard = false;
    let mut resend = false;
    let mut reading = Box::pin(read_one(r));
    let mut ticks =
        tokio::time::interval_at(Instant::now() + CONTROL_POLL_EVERY, CONTROL_POLL_EVERY);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let ended = |heard| if heard { Ended::Heard } else { Ended::Silent };
    loop {
        tokio::select! {
            biased;
            (r, up) = &mut reading => {
                let Some(up) = up else {
                    return ended(heard);
                };
                heard = true;
                match up {
                    StandingUp::Ack(ack) => match exchange.ack(desired, &ack) {
                        Acked::Resend => resend = true,
                        Acked::Refused => return Ended::Heard,
                        Acked::Retired(_) | Acked::Passed { .. } | Acked::Kept => {}
                    },
                    StandingUp::Graph(report) => {
                        if let Some(line) = sending.reported(report) {
                            crate::run::journal(line);
                        }
                    }
                }
                reading = Box::pin(read_one(r));
            }
            changed = states.changed() => {
                if changed.is_err() {
                    return ended(heard);
                }
                state = Arc::clone(&states.borrow_and_update());
                resend = false;
                if !send(&mut w, &whole(&state)).await {
                    return ended(heard);
                }
            }
            built = replaced(&mut wanted) => {
                if let Some(line) = sending.want(built) {
                    crate::run::journal(line);
                }
                if !send(&mut w, &beat(&state, sending.named())).await {
                    return ended(heard);
                }
            }
            _ = ticks.tick() => {
                let down = match std::mem::take(&mut resend) {
                    true => whole(&state),
                    false => beat(&state, sending.named()),
                };
                if !send(&mut w, &down).await {
                    return ended(heard);
                }
            }
            Ok(()) = lists.changed() => listing = Listing::of(crl, &mut lists),
            () = std::future::ready(()), if listing.is_some() => {
                if let Some(part) = next_part(&mut listing) {
                    if !send(&mut w, &StandingDown::CrlPart(part)).await {
                        return ended(heard);
                    }
                }
            }
            part = sending.part() => {
                if !send(&mut w, &StandingDown::GraphPart(part)).await {
                    return ended(heard);
                }
            }
        }
    }
}

/// One component's link, until it is aborted. A redial waits
/// `LINK_REDIAL_FIRST` after a session that was answered, and doubles from there after each
/// one that was not, to `LINK_REDIAL_MAX`.
async fn link(
    c: Component,
    dial: Arc<dyn StandingDial>,
    desired: Arc<Desired>,
    crl: Arc<maknae_vault::Crl>,
    notes: Notes,
) {
    let mut exchange = Exchange::new(c.clone(), notes);
    let mut backoff = LINK_REDIAL_FIRST;
    loop {
        let ended = match tokio::time::timeout(LINK_IO_WITHIN, dial.open()).await {
            Ok(Ok(io)) => session(&c, io, &desired, &crl, &mut exchange).await,
            Ok(Err(_)) | Err(_) => Ended::Silent,
        };
        match ended {
            Ended::Heard => backoff = LINK_REDIAL_FIRST,
            Ended::Silent => {}
        }
        tokio::time::sleep(backoff).await;
        if matches!(ended, Ended::Silent) {
            backoff = (backoff * 2).min(LINK_REDIAL_MAX);
        }
    }
}

#[derive(Default)]
struct Held {
    dialing: Option<Arc<dyn Dialing>>,
    running: BTreeMap<Component, AbortOnDrop>,
    wanted: BTreeSet<Component>,
    seated: BTreeMap<u32, (u64, Arc<tokio::sync::Notify>)>,
    seats: u64,
}

/// A person's helper connection's seat; `displaced` is notified when a newer one takes it.
pub(crate) struct HelperSeat {
    pub(crate) id: u64,
    pub(crate) displaced: Arc<tokio::sync::Notify>,
    /// Its graph session, given with the seat so a displaced connection never takes it back.
    pub(crate) graph: u64,
}

/// Owns one link task per dialled component and the set of components `Desired` holds.
pub(crate) struct Links {
    desired: Arc<Desired>,
    tasks: Arc<TaskStore>,
    view: Arc<dyn EnrollmentView>,
    wanting: Arc<dyn Wanting>,
    notes: Notes,
    crl: Arc<maknae_vault::Crl>,
    held: Mutex<Held>,
}

impl Links {
    pub(crate) fn new(
        desired: Arc<Desired>,
        tasks: Arc<TaskStore>,
        view: Arc<dyn EnrollmentView>,
        wanting: Arc<dyn Wanting>,
        notes: Notes,
        crl: Arc<maknae_vault::Crl>,
    ) -> Self {
        Self {
            desired,
            tasks,
            view,
            wanting,
            notes,
            crl,
            held: Mutex::default(),
        }
    }

    // Every change is made whole under the lock, so a poisoned guard still holds the sets.
    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn notes(&self) -> &Notes {
        &self.notes
    }

    pub(crate) fn desired(&self) -> &Arc<Desired> {
        &self.desired
    }

    pub(crate) fn crl(&self) -> &Arc<maknae_vault::Crl> {
        &self.crl
    }

    /// Reconciles against what the live facts want now, read under the lock so an earlier
    /// reading never installs over a later one.
    pub(crate) fn follow(&self) {
        self.desired.refresh(&self.tasks, &*self.view);
        let mut held = self.lock();
        let wanted = self.wanting.wanted(&self.view.agents());
        self.hold(&mut held, wanted);
    }

    /// Runs `install`, which makes `arriving` visible as enrolled, then follows it. The
    /// arriving agents are held first, under the same lock, so a session one of them opens is
    /// never to a component `Desired` does not yet publish to.
    pub(crate) fn follow_install<T>(
        &self,
        arriving: &[(AgentId, u32)],
        install: impl FnOnce() -> T,
    ) -> T {
        let installed = {
            let mut held = self.lock();
            let arriving = self.wanting.wanted(arriving);
            held.wanted.extend(arriving);
            self.settle(&mut held);
            install()
        };
        self.follow();
        installed
    }

    /// Gives the links their dials; a held component is dialled from the next `follow`.
    pub(crate) fn dial(&self, dialing: Arc<dyn Dialing>) {
        self.lock().dialing = Some(dialing);
    }

    #[cfg(test)]
    pub(crate) fn reconcile(&self, wanted: BTreeSet<Component>) {
        self.desired.refresh(&self.tasks, &*self.view);
        let mut held = self.lock();
        self.hold(&mut held, wanted);
    }

    /// Holds `wanted`: ends each link no longer wanted and passes the held set, with each
    /// seated person's helper, to `Desired::reconcile`; then, once the links have their dials,
    /// starts a link for each new member and keeps an unchanged one.
    fn hold(&self, held: &mut Held, wanted: BTreeSet<Component>) {
        held.wanted = wanted;
        self.settle(held);
        let Held {
            dialing,
            running,
            wanted,
            ..
        } = held;
        if let Some(dialing) = dialing {
            for c in wanted.iter() {
                if running.contains_key(c) {
                    continue;
                }
                if let Some(dial) = dialing.dial(c) {
                    let task = link(
                        c.clone(),
                        dial,
                        Arc::clone(&self.desired),
                        Arc::clone(&self.crl),
                        self.notes.clone(),
                    );
                    running.insert(c.clone(), AbortOnDrop::spawn(task));
                }
            }
        }
    }

    /// Ends every link for a component no longer wanted, and passes the held set.
    fn settle(&self, held: &mut Held) {
        let Held {
            running,
            wanted,
            seated,
            ..
        } = held;
        running.retain(|c, _| wanted.contains(c));
        self.desired.status().track(wanted);
        let all: BTreeSet<Component> = wanted
            .iter()
            .cloned()
            .chain(seated.keys().map(|uid| Component::PersonHelper(*uid)))
            .collect();
        self.desired.graphs().hold(&all);
        let changes = self.desired.reconcile(all);
        super::ring(&self.tasks, &changes);
    }

    /// One `CONTROL_POLL_EVERY`: the misses counted, and each channel transition noted.
    pub(crate) fn tick(&self) {
        for t in self.desired.status().tick() {
            self.notes.send(Note::Channel(t));
        }
    }

    /// Seats a person's helper: it is held, and told its state, until `unseat` with the same
    /// seat or a newer seating of its uid.
    pub(crate) fn seat(&self, uid: u32) -> HelperSeat {
        self.desired.refresh(&self.tasks, &*self.view);
        let mut held = self.lock();
        held.seats += 1;
        let id = held.seats;
        let displaced = Arc::default();
        if let Some((_, older)) = held.seated.insert(uid, (id, Arc::clone(&displaced))) {
            older.notify_one();
        }
        self.settle(&mut held);
        let c = Component::PersonHelper(uid);
        self.desired.opened(&c, true);
        HelperSeat {
            id,
            displaced,
            graph: self.desired.graphs().opened(&c),
        }
    }

    pub(crate) fn unseat(&self, uid: u32, seat: u64) {
        let mut held = self.lock();
        if held.seated.get(&uid).is_some_and(|(id, _)| *id == seat) {
            held.seated.remove(&uid);
            self.settle(&mut held);
            self.desired.opened(&Component::PersonHelper(uid), false);
        }
    }

    #[cfg(test)]
    pub(crate) fn running(&self) -> BTreeSet<Component> {
        self.lock().running.keys().cloned().collect()
    }
}

/// The tasks that keep the links: the ticker, the recorder, and the graph builder.
pub(crate) struct Running {
    _ticker: AbortOnDrop,
    _recorder: AbortOnDrop,
    _builder: AbortOnDrop,
}

/// Starts the ticker, the recorder and the graph builder for `links`, writing through `trail`.
pub(crate) fn run<E: AuditEmit + Send + Sync + 'static>(
    links: &Arc<Links>,
    trail: Arc<ControlTrail<E>>,
    notes: tokio::sync::mpsc::Receiver<Note>,
) -> Running {
    let ticking = Arc::clone(links);
    let ticker = AbortOnDrop::spawn(async move {
        let mut tick =
            tokio::time::interval_at(Instant::now() + CONTROL_POLL_EVERY, CONTROL_POLL_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => ticking.tick(),
                () = ticking.desired.status().woken() => {
                    for t in ticking.desired.status().drain() {
                        ticking.notes.send(Note::Channel(t));
                    }
                }
            }
        }
    });
    let recorder = AbortOnDrop::spawn(super::status::record(
        Arc::clone(&links.desired),
        trail,
        notes,
    ));
    Running {
        _ticker: ticker,
        _recorder: recorder,
        _builder: AbortOnDrop::spawn(Arc::clone(links.desired.graphs()).build()),
    }
}

#[cfg(test)]
mod tests;
