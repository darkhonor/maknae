//! The kernel's standing link to each member (#875): one task per component, which dials with
//! backoff, sends the whole state first, then every change and a beat each `CONTROL_POLL_EVERY`,
//! and hands each answer to `Desired`. The set of links follows the live facts.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use maknae_audit_append::AuditEmit;
use maknae_config::RuntimeMode;
use maknae_proto::desired::{
    Ack, Applied, ApplyFailure, Resource, StandingDown, StandingUp, State, APPLY_LATE_AFTER,
    CONTROL_MISSED_MAX,
};
use maknae_proto::launch_wire::encode_frame;
use maknae_proto::run_order::RunUp;
use maknae_proto::{EgressOrder, CONTROL_POLL_EVERY};
use maknae_vault::framed::{read_framed, write_framed};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::Instant;

use super::status::{ControlTrail, Note, Notes, Transition};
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
    /// The uid the member is reached at, where the component names no fixed account.
    fn endpoint(&self) -> Option<u32> {
        None
    }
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
        Component::Runner(_) | Component::Helper(_) => {
            encode_frame(&RunUp::Control).ok().map(|f| f.to_vec())
        }
        Component::Egress => encode_frame(&EgressOrder::Control).ok().map(|f| f.to_vec()),
        Component::Proxy | Component::Agent(_) | Component::PersonHelper(_) => None,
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
    view: &dyn EnrollmentView,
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
                wanted.extend(view.agents().into_iter().map(|(a, _)| Component::Helper(a)));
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

/// What the links follow: the members wanted now, and a dial for one no longer wanted that
/// still owes a cut.
pub(crate) trait Wanting: Send + Sync {
    fn wanted(&self, view: &dyn EnrollmentView) -> BTreeMap<Component, Arc<dyn StandingDial>>;
    fn dial(&self, c: &Component, view: &dyn EnrollmentView) -> Option<Arc<dyn StandingDial>>;
}

/// The dials to the daemon's members, which exist once the control plane's client does.
pub(crate) struct Dials {
    pub(crate) launching: Launching,
    pub(crate) egress: Option<Arc<dyn StandingDial>>,
    pub(crate) proxy: Option<Arc<dyn StandingDial>>,
}

impl Dials {
    fn of(&self, c: &Component, uid: Option<u32>) -> Option<Arc<dyn StandingDial>> {
        match c {
            Component::Runner(audience) => runner_dial(&self.launching, *audience),
            Component::Helper(agent) => helper_dial(&self.launching, agent, uid?),
            Component::Egress => self.egress.clone(),
            Component::Proxy => self.proxy.clone(),
            Component::Agent(_) | Component::PersonHelper(_) => None,
        }
    }
}

/// A member's dial, refused until `Members::ready` is given the dials.
struct Late {
    dials: Arc<OnceLock<Dials>>,
    c: Component,
    uid: Option<u32>,
}

impl StandingDial for Late {
    fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>> {
        Box::pin(async move {
            let dial = self
                .dials
                .get()
                .and_then(|d| d.of(&self.c, self.uid))
                .ok_or("no dial to the member yet")?;
            dial.open().await
        })
    }

    fn endpoint(&self) -> Option<u32> {
        self.uid
    }
}

/// The daemon's members: the launch members on a launcher host, egress at its uid when it is
/// the backend, and the proxy at its uid while its socket is served. They are held from boot,
/// before the control plane's client exists, and dialled once `ready`.
pub(crate) struct Members {
    pub(crate) launcher: bool,
    pub(crate) launch: crate::run::LaunchSite,
    pub(crate) egress: Option<u32>,
    pub(crate) egress_backend: bool,
    pub(crate) proxy: Option<u32>,
    pub(crate) proxy_served: std::sync::atomic::AtomicBool,
    dials: Arc<OnceLock<Dials>>,
}

impl Members {
    /// None is wanted where the host does not `serve` clients.
    pub(crate) fn new(
        launcher: bool,
        serve: bool,
        launch: crate::run::LaunchSite,
        egress: Option<u32>,
        egress_backend: bool,
        proxy: Option<u32>,
    ) -> Self {
        let proxy = proxy.filter(|_| serve);
        Self {
            launcher: launcher && serve,
            launch,
            egress: egress.filter(|_| serve),
            egress_backend,
            proxy_served: std::sync::atomic::AtomicBool::new(proxy.is_some()),
            proxy,
            dials: Arc::default(),
        }
    }

    /// Gives the members their dials; only the first call counts.
    pub(crate) fn ready(&self, dials: Dials) {
        let _ = self.dials.set(dials);
    }

    fn mode(&self) -> RuntimeMode {
        self.launch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .mode
    }

    fn late(&self, c: Component, uid: Option<u32>) -> Arc<dyn StandingDial> {
        Arc::new(Late {
            dials: Arc::clone(&self.dials),
            c,
            uid,
        })
    }
}

impl Wanting for Members {
    fn wanted(&self, view: &dyn EnrollmentView) -> BTreeMap<Component, Arc<dyn StandingDial>> {
        let served = self.proxy_served.load(std::sync::atomic::Ordering::SeqCst);
        wanted(
            self.launcher,
            self.mode(),
            view,
            self.egress.is_some() && self.egress_backend,
            self.proxy.is_some() && served,
        )
        .into_iter()
        .filter_map(|c| {
            let dial = self.dial(&c, view)?;
            Some((c, dial))
        })
        .collect()
    }

    fn dial(&self, c: &Component, view: &dyn EnrollmentView) -> Option<Arc<dyn StandingDial>> {
        let uid = match c {
            Component::Runner(_) => self.launcher.then_some(None),
            Component::Helper(agent) => self
                .launcher
                .then(|| view.agent_uid(agent))
                .flatten()
                .map(Some),
            Component::Egress => self.egress.map(|_| None),
            Component::Proxy => self.proxy.map(|_| None),
            Component::Agent(_) | Component::PersonHelper(_) => None,
        }?;
        Some(self.late(c.clone(), uid))
    }
}

/// Exactly the dials given, all wanted.
#[cfg(any(test, feature = "test-support"))]
pub(crate) struct Fixed(pub(crate) BTreeMap<Component, Arc<dyn StandingDial>>);

#[cfg(any(test, feature = "test-support"))]
impl Wanting for Fixed {
    fn wanted(&self, _: &dyn EnrollmentView) -> BTreeMap<Component, Arc<dyn StandingDial>> {
        self.0.clone()
    }

    fn dial(&self, c: &Component, _: &dyn EnrollmentView) -> Option<Arc<dyn StandingDial>> {
        self.0.get(c).cloned()
    }
}

/// One component's answers, judged and noted: what persists across its sessions.
pub(crate) struct Exchange {
    c: Component,
    from: Option<u32>,
    notes: Notes,
    first_received: Option<(u64, Instant)>,
    still_running: Option<u64>,
    late: Option<u64>,
    refused: Option<u64>,
    undecodable: Option<u64>,
    spent: bool,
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
    pub(crate) fn new(c: Component, from: Option<u32>, notes: Notes) -> Self {
        Self {
            c,
            from,
            notes,
            first_received: None,
            still_running: None,
            late: None,
            refused: None,
            undecodable: None,
            spent: false,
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
        let acked = desired.acknowledged_from(&self.c, self.from, ack);
        let kernel = desired.generation(&self.c);
        let ours = ack.epoch == desired.epoch();
        let claim = Some((*ack, acked == Acked::Resend));
        if ours && self.first_received.is_none_or(|(g, _)| ack.received > g) {
            self.first_received = Some((ack.received, Instant::now()));
        }
        match ack.applied {
            Applied::Failed {
                code: ApplyFailure::Undecodable,
                generation,
            } => {
                if above(&mut self.undecodable, generation, kernel) {
                    let code = ApplyFailure::Undecodable.as_str();
                    self.apply(generation, format!("failed: {code}"), None, claim);
                }
            }
            Applied::Failed {
                code: ApplyFailure::StillRunning,
                generation,
            } => {
                if ours && above(&mut self.still_running, generation, kernel) {
                    let code = ApplyFailure::StillRunning.as_str();
                    self.apply(generation, format!("failed: {code}"), None, claim);
                }
            }
            Applied::Through(generation) => {
                let late = match self.first_received {
                    Some((g, at)) if ours && g == generation => Some(at.elapsed()),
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

    /// The component's generation cannot advance: noted once.
    pub(crate) fn spent(&mut self, generation: u64) {
        if !std::mem::replace(&mut self.spent, true) {
            self.apply(
                generation,
                "failed: generation".into(),
                Some("generation"),
                None,
            );
        }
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
    Spent,
}

fn whole(state: &State<Resource>) -> StandingDown {
    StandingDown::State(state.clone())
}

/// One session on an open connection: the opening frame, the whole state, then each change,
/// and a beat or the state again each `CONTROL_POLL_EVERY`.
async fn session(
    c: &Component,
    io: StandingIo,
    desired: &Desired,
    exchange: &mut Exchange,
) -> Ended {
    let (r, mut w): (ReadHalf<StandingIo>, WriteHalf<StandingIo>) = tokio::io::split(io);
    if let Some(frame) = opening(c) {
        if !bounded(&mut w, &frame).await {
            return Ended::Silent;
        }
    }
    let mut states = desired.member(c);
    let mut state = Arc::clone(&states.borrow_and_update());
    if !send(&mut w, &whole(&state)).await {
        return Ended::Silent;
    }
    let mut heard = false;
    let mut resend = false;
    let mut reading = Box::pin(read_one(r));
    let mut beat =
        tokio::time::interval_at(Instant::now() + CONTROL_POLL_EVERY, CONTROL_POLL_EVERY);
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let ended = |heard| if heard { Ended::Heard } else { Ended::Silent };
    loop {
        tokio::select! {
            (r, up) = &mut reading => {
                let Some(StandingUp::Ack(ack)) = up else {
                    return ended(heard);
                };
                heard = true;
                match exchange.ack(desired, &ack) {
                    Acked::Resend => resend = true,
                    Acked::Refused => return Ended::Heard,
                    Acked::Retired(_) | Acked::Passed { .. } | Acked::Kept => {}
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
            _ = beat.tick() => {
                if desired.spent(c) {
                    exchange.spent(state.generation);
                    return Ended::Spent;
                }
                let down = match std::mem::take(&mut resend) {
                    true => whole(&state),
                    false => StandingDown::Beat { epoch: state.epoch, generation: state.generation },
                };
                if !send(&mut w, &down).await {
                    return ended(heard);
                }
            }
        }
    }
}

/// One component's link, until it is aborted or its generation is spent. A redial waits
/// `LINK_REDIAL_FIRST` after a session that was answered, and doubles from there after each
/// one that was not, to `LINK_REDIAL_MAX`.
async fn link(c: Component, dial: Arc<dyn StandingDial>, desired: Arc<Desired>, notes: Notes) {
    let mut exchange = Exchange::new(c.clone(), dial.endpoint(), notes);
    let mut backoff = LINK_REDIAL_FIRST;
    loop {
        if desired.spent(&c) {
            exchange.spent(desired.member(&c).borrow().generation);
            return;
        }
        let ended = match tokio::time::timeout(LINK_IO_WITHIN, dial.open()).await {
            Ok(Ok(io)) => session(&c, io, &desired, &mut exchange).await,
            Ok(Err(_)) | Err(_) => Ended::Silent,
        };
        match ended {
            Ended::Spent => return,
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
    running: BTreeMap<Component, (Option<u32>, AbortOnDrop)>,
    wanted: BTreeSet<Component>,
    agents: BTreeMap<Component, u32>,
    retiring: BTreeSet<Component>,
    seated: BTreeMap<u32, (u64, Arc<tokio::sync::Notify>)>,
    seats: u64,
}

/// A person's helper connection's seat; `displaced` is notified when a newer one takes it.
pub(crate) struct HelperSeat {
    pub(crate) id: u64,
    pub(crate) displaced: Arc<tokio::sync::Notify>,
}

/// Owns one link task per dialled component and the set of components `Desired` holds.
pub(crate) struct Links {
    desired: Arc<Desired>,
    tasks: Arc<TaskStore>,
    view: Arc<dyn EnrollmentView>,
    wanting: Arc<dyn Wanting>,
    notes: Notes,
    held: Mutex<Held>,
}

impl Links {
    pub(crate) fn new(
        desired: Arc<Desired>,
        tasks: Arc<TaskStore>,
        view: Arc<dyn EnrollmentView>,
        wanting: Arc<dyn Wanting>,
        notes: Notes,
    ) -> Self {
        Self {
            desired,
            tasks,
            view,
            wanting,
            notes,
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

    /// Reconciles against what the live facts want now.
    pub(crate) fn follow(&self) {
        self.reconcile(self.wanting.wanted(&*self.view));
    }

    /// Publishes inline what the stores say, then starts a link for each new component, keeps
    /// an unchanged one, keeps one no longer wanted while it owes a cut, and passes the held
    /// set, with each enrolled agent's own session and each seated person's helper, to
    /// `Desired::reconcile`.
    pub(crate) fn reconcile(&self, wanted: BTreeMap<Component, Arc<dyn StandingDial>>) {
        self.desired.refresh(&self.tasks, &*self.view);
        let agents: BTreeMap<Component, u32> = self
            .view
            .agents()
            .into_iter()
            .map(|(a, uid)| (Component::Agent(a), uid))
            .collect();
        let mut held = self.lock();
        let next: BTreeSet<Component> = wanted.keys().chain(agents.keys()).cloned().collect();
        held.agents = agents;
        let earlier: BTreeSet<Component> = self
            .desired
            .held()
            .into_iter()
            .chain(self.desired.owing())
            .chain(held.retiring.iter().cloned())
            .collect();
        let mut retired = Vec::new();
        for c in earlier.difference(&next) {
            let kept = match c {
                Component::Agent(_) | Component::PersonHelper(_) => false,
                Component::Helper(_)
                | Component::Runner(_)
                | Component::Egress
                | Component::Proxy => self.desired.owes(c),
            };
            match kept {
                true => {
                    held.retiring.insert(c.clone());
                }
                false => {
                    if held.retiring.remove(c) || held.wanted.contains(c) {
                        retired.push(c.clone());
                    }
                }
            }
        }
        held.retiring.retain(|c| !next.contains(c));
        held.wanted = next;
        for (c, dial) in &wanted {
            let endpoint = dial.endpoint();
            match held.running.get(c) {
                Some((now, _)) if *now == endpoint => continue,
                Some(_) => {
                    held.running.remove(c);
                    self.desired.status().reset(c);
                }
                None => {}
            }
            let task = link(
                c.clone(),
                Arc::clone(dial),
                Arc::clone(&self.desired),
                self.notes.clone(),
            );
            held.running
                .insert(c.clone(), (endpoint, AbortOnDrop::spawn(task)));
        }
        let retiring: Vec<Component> = held.retiring.iter().cloned().collect();
        for c in retiring {
            if held.running.contains_key(&c) {
                continue;
            }
            if let Some(dial) = self.wanting.dial(&c, &*self.view) {
                let endpoint = dial.endpoint();
                let task = link(
                    c.clone(),
                    dial,
                    Arc::clone(&self.desired),
                    self.notes.clone(),
                );
                held.running.insert(c, (endpoint, AbortOnDrop::spawn(task)));
            }
        }
        self.settle(&mut held);
        drop(held);
        for c in retired {
            self.notes.send(Note::Channel(Transition::Retired(c)));
        }
    }

    /// Ends every link for a component neither wanted nor retiring, and passes the held set.
    fn settle(&self, held: &mut Held) {
        let Held {
            running,
            wanted,
            agents,
            retiring,
            seated,
            ..
        } = held;
        running.retain(|c, _| wanted.contains(c) || retiring.contains(c));
        self.desired.status().track(wanted, retiring);
        let all: BTreeSet<Component> = wanted
            .iter()
            .chain(retiring.iter())
            .cloned()
            .chain(seated.keys().map(|uid| Component::PersonHelper(*uid)))
            .collect();
        let endpoints = running
            .iter()
            .filter_map(|(c, (endpoint, _))| Some((c.clone(), (*endpoint)?)))
            .chain(agents.iter().map(|(c, uid)| (c.clone(), *uid)))
            .collect();
        let changes = self.desired.reconcile_at(all, endpoints);
        super::ring(&self.tasks, &changes);
    }

    /// One `CONTROL_POLL_EVERY`: the misses counted, and each retiring component that owes
    /// nothing or has missed `CONTROL_MISSED_MAX` exchanges let go.
    pub(crate) fn tick(&self) {
        let mut transitions = self.desired.status().tick();
        let mut held = self.lock();
        let gone: Vec<Component> = held
            .retiring
            .iter()
            .filter(|c| {
                !self.desired.owes(c) || self.desired.status().misses(c) >= CONTROL_MISSED_MAX
            })
            .cloned()
            .collect();
        if !gone.is_empty() {
            for c in &gone {
                held.retiring.remove(c);
            }
            self.settle(&mut held);
        }
        drop(held);
        transitions.extend(gone.into_iter().map(Transition::Retired));
        for t in transitions {
            self.notes.send(Note::Channel(t));
        }
    }

    /// Seats a person's helper: it is held, and told its state, until `unseat` with the same
    /// seat or a newer seating of its uid.
    pub(crate) fn seat(&self, uid: u32) -> HelperSeat {
        self.desired.refresh(&self.tasks, &*self.view);
        let mut held = self.lock();
        held.seats += 1;
        let seat = HelperSeat {
            id: held.seats,
            displaced: Arc::default(),
        };
        if let Some((_, older)) = held
            .seated
            .insert(uid, (seat.id, Arc::clone(&seat.displaced)))
        {
            older.notify_one();
        }
        self.settle(&mut held);
        seat
    }

    pub(crate) fn unseat(&self, uid: u32, seat: u64) {
        let mut held = self.lock();
        if held.seated.get(&uid).is_some_and(|(id, _)| *id == seat) {
            held.seated.remove(&uid);
            self.settle(&mut held);
        }
    }

    #[cfg(test)]
    pub(crate) fn running(&self) -> BTreeSet<Component> {
        self.lock().running.keys().cloned().collect()
    }

    #[cfg(test)]
    pub(crate) fn retiring(&self) -> BTreeSet<Component> {
        self.lock().retiring.clone()
    }
}

/// The tasks that keep the links: the ticker, and the recorder.
pub(crate) struct Running {
    _ticker: AbortOnDrop,
    _recorder: AbortOnDrop,
}

/// Starts the ticker and the recorder for `links`, writing through `trail`.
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
    }
}

#[cfg(test)]
mod tests;
