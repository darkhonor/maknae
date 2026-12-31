//! Whom the runner launches for: the signed subject's uid, its live group and class, the bound on
//! lookups, and the per-uid gate every launch is admitted through.
use crate::Audience;
use maknae_crypto::CryptoError;
use maknae_io::placement::PlacementError;
use maknae_io::{AnchorRequired, StrategyPref};
use maknae_launch_gate::{Clock, Gate, GateError};
use maknae_vault::ControlTrust;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub const LOOKUP_BOUND: Duration = Duration::from_secs(5);
pub const LOOKUPS_IN_FLIGHT: usize = 8;
pub const LOOKUPS_IN_FLIGHT_PER_UID: usize = LOOKUPS_IN_FLIGHT / 2;
pub const GATE_DIR: &str = "gate";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerRefusal {
    Root,
    NotInGroup(&'static str),
    WrongClass,
    Service,
    Lookup,
    Busy,
}

pub trait Identity: Send + Sync {
    fn in_group(&self, uid: u32, group: &str) -> io::Result<bool>;
    fn primary_gid(&self, uid: u32) -> io::Result<u32>;
    fn is_agent(&self, uid: u32) -> io::Result<bool>;
}

/// The host's own answers: NSS for groups, and the agent map under `etc`, read on every call.
pub struct Host {
    pub etc: PathBuf,
}

impl Identity for Host {
    fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
        maknae_io::in_group(uid, group)
    }

    fn primary_gid(&self, uid: u32) -> io::Result<u32> {
        maknae_io::primary_gid(uid)
    }

    fn is_agent(&self, uid: u32) -> io::Result<bool> {
        enrolled(maknae_config::load_agents(&self.etc), uid)
    }
}

fn enrolled(
    load: Result<maknae_config::AgentsLoad, maknae_config::ConfigError>,
    uid: u32,
) -> io::Result<bool> {
    let load = load.map_err(|e| io::Error::other(e.to_string()))?;
    Ok(load.enrollments.iter().any(|e| e.uid == uid))
}

#[derive(Debug)]
struct Saturated;

impl std::fmt::Display for Saturated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{LOOKUPS_IN_FLIGHT} lookups are already in flight")
    }
}

impl std::error::Error for Saturated {}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct PerUid {
    held: Mutex<BTreeMap<u32, usize>>,
    freed: Condvar,
}

struct UidSlot(Arc<PerUid>, u32);

impl Drop for UidSlot {
    fn drop(&mut self) {
        let mut held = self.0.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = held.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.1);
            }
        }
        self.0.freed.notify_all();
    }
}

impl PerUid {
    /// Waits until `deadline` for one of `uid`'s own [`LOOKUPS_IN_FLIGHT_PER_UID`] slots.
    fn take(self: &Arc<Self>, uid: u32, deadline: Instant) -> io::Result<UidSlot> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let n = held.entry(uid).or_default();
            if *n < LOOKUPS_IN_FLIGHT_PER_UID {
                *n += 1;
                return Ok(UidSlot(Arc::clone(self), uid));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            held = self
                .freed
                .wait_timeout(held, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the lookup did not answer in time")
}

/// Each lookup runs on its own thread and is answered within `wait`, with at most
/// [`LOOKUPS_IN_FLIGHT`] unanswered at once and at most [`LOOKUPS_IN_FLIGHT_PER_UID`] of them
/// for one uid; a uid at its own cap waits for its own slot within `wait`. A lookup that never
/// returns keeps both its slots.
pub struct Bounded {
    inner: Arc<dyn Identity>,
    in_flight: Arc<AtomicUsize>,
    per_uid: Arc<PerUid>,
    wait: Duration,
}

impl Bounded {
    pub fn new(inner: Arc<dyn Identity>) -> Self {
        Self::within(inner, LOOKUP_BOUND)
    }

    pub fn within(inner: Arc<dyn Identity>, wait: Duration) -> Self {
        Self {
            inner,
            in_flight: Arc::new(AtomicUsize::new(0)),
            per_uid: Arc::default(),
            wait,
        }
    }

    fn ask<T: Send + 'static>(
        &self,
        uid: u32,
        lookup: impl FnOnce(&dyn Identity) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let deadline = Instant::now() + self.wait;
        let own = self.per_uid.take(uid, deadline)?;
        self.in_flight
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < LOOKUPS_IN_FLIGHT).then_some(n + 1)
            })
            .map_err(|_| io::Error::other(Saturated))?;
        let slot = Slot(Arc::clone(&self.in_flight));
        let inner = Arc::clone(&self.inner);
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("maknae-tool-run-lookup".into())
            .spawn(move || {
                let _slots = (slot, own);
                let _ = tx.send(lookup(&*inner));
            })?;
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| timed_out())?
    }
}

impl Identity for Bounded {
    fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
        let group = group.to_owned();
        self.ask(uid, move |id| id.in_group(uid, &group))
    }

    fn primary_gid(&self, uid: u32) -> io::Result<u32> {
        self.ask(uid, move |id| id.primary_gid(uid))
    }

    fn is_agent(&self, uid: u32) -> io::Result<bool> {
        self.ask(uid, move |id| id.is_agent(uid))
    }
}

fn looked_up(e: &io::Error) -> RunnerRefusal {
    match e.get_ref().is_some_and(|inner| inner.is::<Saturated>()) {
        true => RunnerRefusal::Busy,
        false => RunnerRefusal::Lookup,
    }
}

/// The primary gid of `uid`, when it belongs to this audience now: the people's audience is a
/// `maknae` member that is not an agent, the agents' a `maknae-agents` member with an entry in
/// the agent map.
pub fn audience_gid(audience: Audience, uid: u32, id: &dyn Identity) -> Result<u32, RunnerRefusal> {
    if uid == 0 {
        return Err(RunnerRefusal::Root);
    }
    let group = audience.group();
    if !id.in_group(uid, group).map_err(|e| looked_up(&e))? {
        return Err(RunnerRefusal::NotInGroup(group));
    }
    let agent = id.is_agent(uid).map_err(|e| looked_up(&e))?;
    if agent != (audience == Audience::Agents) {
        return Err(RunnerRefusal::WrongClass);
    }
    id.primary_gid(uid).map_err(|e| looked_up(&e))
}

/// [`audience_gid`] for an order's signed subject, which is never a Maknae service account.
pub fn admit_subject(
    audience: Audience,
    uid: u32,
    id: &dyn Identity,
) -> Result<u32, RunnerRefusal> {
    let gid = audience_gid(audience, uid, id)?;
    for service in maknae_io::MAKNAE_DAEMON_ACCOUNTS {
        if id.in_group(uid, service).map_err(|e| looked_up(&e))? {
            return Err(RunnerRefusal::Service);
        }
    }
    Ok(gid)
}

#[derive(Debug)]
pub enum OpenError {
    Gate(GateError),
    Placement(PlacementError),
    Random(CryptoError),
}

/// One gate per uid under `root`, at `<root>/<uid>/gate`, opened on first use and kept.
pub struct Gates {
    root: PathBuf,
    trust: Arc<ControlTrust>,
    trust_domain: String,
    clock: Clock,
    open: Mutex<BTreeMap<u32, Arc<Gate>>>,
}

impl Gates {
    pub fn new(root: &Path, trust: Arc<ControlTrust>, trust_domain: &str, clock: Clock) -> Self {
        Self {
            root: root.to_path_buf(),
            trust,
            trust_domain: trust_domain.to_owned(),
            clock,
            open: Mutex::default(),
        }
    }

    /// Every directory on the gate's path is the runner's own; the uid's is traversable, as the
    /// rootful layout leaves it, and the gate's is closed to every other uid.
    pub fn for_uid(&self, uid: u32) -> Result<Arc<Gate>, OpenError> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(gate) = open.get(&uid) {
            return Ok(Arc::clone(gate));
        }
        let root = maknae_io::open_anchor(
            &self.root,
            AnchorRequired {
                owner: Some(maknae_io::effective_uid()),
                mode_mask: Some(0o022),
            },
            StrategyPref::Auto,
        )
        .map_err(|e| OpenError::Gate(GateError::StateDir(e)))?;
        let dir = self.root.join(uid.to_string()).join(GATE_DIR);
        let mine = maknae_io::placement::traversable_dir(&root, &uid.to_string())
            .map_err(OpenError::Placement)?;
        maknae_io::placement::private_dir(&mine, GATE_DIR).map_err(OpenError::Placement)?;
        let gate = Arc::new(
            Gate::open(
                &dir,
                Arc::clone(&self.trust),
                &self.trust_domain,
                uid,
                Arc::clone(&self.clock),
            )
            .map_err(OpenError::Gate)?,
        );
        open.insert(uid, Arc::clone(&gate));
        Ok(gate)
    }

    /// Cuts, in every open gate, each launch past its deadline.
    pub fn tick(&self) {
        let open: Vec<Arc<Gate>> = self
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for gate in open {
            gate.tick();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::tests::fixture::{runner, sign, Fake, Runner, ANN, BOB, DOMAIN, KEY};
    use maknae_io::IoError;
    use maknae_launch_gate::suite::{self, MINUTE};
    use maknae_launch_gate::{Admitted, LaunchInputs, Refusal};
    use maknae_proto::{InvocationId, WireObligation};
    use maknae_vault::launch_sig::LaunchSignatureError;
    use maknae_vault::test_pki::TestCa;
    use maknae_vault::Plane;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn uid_zero_is_refused() {
        let mut every = Fake::person(0);
        every.groups.insert((0, maknae_io::MAKNAE_AGENTS_GROUP));
        every.agents.insert(0);
        assert_eq!(
            audience_gid(Audience::People, 0, &every),
            Err(RunnerRefusal::Root)
        );
        assert_eq!(
            audience_gid(Audience::Agents, 0, &every),
            Err(RunnerRefusal::Root)
        );
    }

    #[test]
    fn a_member_of_the_right_class_is_admitted_with_its_primary_gid() {
        assert_eq!(
            audience_gid(Audience::People, ANN, &Fake::person(ANN)),
            Ok(ANN + 7)
        );
        assert_eq!(
            audience_gid(Audience::Agents, BOB, &Fake::agent(BOB)),
            Ok(BOB + 7)
        );
    }

    #[test]
    fn a_lookup_that_fails_refuses() {
        let failing = Fake {
            failing: true,
            ..Fake::person(ANN)
        };
        assert_eq!(
            audience_gid(Audience::People, ANN, &failing),
            Err(RunnerRefusal::Lookup)
        );
        let mut in_group_only = Fake::person(ANN);
        in_group_only.failing = false;
        struct NoGid(Fake);
        impl Identity for NoGid {
            fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
                self.0.in_group(uid, group)
            }
            fn primary_gid(&self, _: u32) -> io::Result<u32> {
                Err(io::Error::other("sentinel-845-passwd"))
            }
            fn is_agent(&self, uid: u32) -> io::Result<bool> {
                self.0.is_agent(uid)
            }
        }
        struct NoMap(Fake);
        impl Identity for NoMap {
            fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
                self.0.in_group(uid, group)
            }
            fn primary_gid(&self, uid: u32) -> io::Result<u32> {
                self.0.primary_gid(uid)
            }
            fn is_agent(&self, _: u32) -> io::Result<bool> {
                Err(io::Error::other("sentinel-845-agents"))
            }
        }
        assert_eq!(
            audience_gid(Audience::People, ANN, &NoGid(in_group_only)),
            Err(RunnerRefusal::Lookup)
        );
        assert_eq!(
            audience_gid(Audience::People, ANN, &NoMap(Fake::person(ANN))),
            Err(RunnerRefusal::Lookup)
        );
    }

    #[test]
    fn a_lookup_that_does_not_answer_refuses() {
        let (release, held) = mpsc::channel();
        let hung = Fake {
            hold: Some(Mutex::new(held)),
            ..Fake::person(ANN)
        };
        let bounded = Bounded::within(Arc::new(hung), Duration::from_millis(50));
        assert_eq!(
            audience_gid(Audience::People, ANN, &bounded),
            Err(RunnerRefusal::Lookup)
        );
        drop(release);
    }

    #[test]
    fn past_the_lookups_in_flight_the_next_is_busy_until_one_answers() {
        let (release, held) = mpsc::channel();
        let hung = Fake {
            hold: Some(Mutex::new(held)),
            ..Fake::person(ANN)
        };
        let bounded = Bounded::within(Arc::new(hung), Duration::from_millis(20));
        for uid in [BOB, BOB + 1] {
            for _ in 0..LOOKUPS_IN_FLIGHT_PER_UID {
                assert_eq!(
                    audience_gid(Audience::People, uid, &bounded),
                    Err(RunnerRefusal::Lookup)
                );
            }
        }
        assert_eq!(
            audience_gid(Audience::People, ANN, &bounded),
            Err(RunnerRefusal::Busy)
        );
        drop(release);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while bounded.in_flight.load(Ordering::SeqCst) > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the held lookups never ended"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(audience_gid(Audience::People, ANN, &bounded), Ok(ANN + 7));
    }

    #[test]
    fn a_uids_lookup_slots_are_counted_until_its_last_is_freed() {
        let per_uid = Arc::<PerUid>::default();
        let deadline = Instant::now() + Duration::from_millis(10);
        let first = per_uid.take(ANN, deadline).unwrap();
        let rest: Vec<UidSlot> = (1..LOOKUPS_IN_FLIGHT_PER_UID)
            .map(|_| per_uid.take(ANN, deadline).unwrap())
            .collect();
        drop(first);
        let count = || per_uid.held.lock().unwrap().get(&ANN).copied();
        assert_eq!(count(), Some(LOOKUPS_IN_FLIGHT_PER_UID - 1));
        drop(rest);
        assert_eq!(count(), None);
    }

    #[test]
    fn one_uid_at_its_lookups_in_flight_waits_for_its_own_and_another_uid_still_looks_up() {
        struct Split(Fake, Fake);
        impl Split {
            fn of(&self, uid: u32) -> &Fake {
                if uid == ANN {
                    &self.0
                } else {
                    &self.1
                }
            }
        }
        impl Identity for Split {
            fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
                self.of(uid).in_group(uid, group)
            }
            fn primary_gid(&self, uid: u32) -> io::Result<u32> {
                self.of(uid).primary_gid(uid)
            }
            fn is_agent(&self, uid: u32) -> io::Result<bool> {
                self.of(uid).is_agent(uid)
            }
        }
        let (release, held) = mpsc::channel::<()>();
        let hung = Fake {
            hold: Some(Mutex::new(held)),
            ..Fake::person(ANN)
        };
        let bounded = Bounded::within(
            Arc::new(Split(hung, Fake::person(BOB))),
            Duration::from_millis(40),
        );
        for _ in 0..LOOKUPS_IN_FLIGHT {
            assert_eq!(
                audience_gid(Audience::People, ANN, &bounded),
                Err(RunnerRefusal::Lookup),
                "a uid at its own cap waits for its own slot and is not refused Busy"
            );
        }
        assert_eq!(
            bounded.in_flight.load(Ordering::SeqCst),
            LOOKUPS_IN_FLIGHT_PER_UID
        );
        assert_eq!(audience_gid(Audience::People, BOB, &bounded), Ok(BOB + 7));
        drop(release);
    }

    #[test]
    fn the_bounds_are_the_rulings_numbers() {
        assert_eq!(LOOKUP_BOUND, Duration::from_secs(5));
        assert_eq!(LOOKUPS_IN_FLIGHT, 8);
        assert_eq!(
            io::Error::other(Saturated).to_string(),
            "8 lookups are already in flight"
        );
    }

    #[test]
    fn the_host_bound_answers_within_its_bound() {
        let bounded = Bounded::new(Arc::new(Fake::agent(BOB)));
        assert_eq!(bounded.wait, LOOKUP_BOUND);
        assert_eq!(audience_gid(Audience::Agents, BOB, &bounded), Ok(BOB + 7));
        assert_eq!(
            audience_gid(Audience::People, BOB, &bounded),
            Err(RunnerRefusal::NotInGroup(maknae_io::MAKNAE_GROUP))
        );
        let person = Bounded::new(Arc::new(Fake::person(ANN)));
        assert_eq!(audience_gid(Audience::People, ANN, &person), Ok(ANN + 7));
    }

    #[test]
    fn an_agent_uid_on_the_people_socket_is_refused() {
        let mut both = Fake::agent(BOB);
        both.groups.insert((BOB, maknae_io::MAKNAE_GROUP));
        assert_eq!(
            audience_gid(Audience::People, BOB, &both),
            Err(RunnerRefusal::WrongClass)
        );
    }

    #[test]
    fn a_person_uid_on_the_agents_socket_is_refused() {
        let mut grouped = Fake::person(ANN);
        grouped.groups.insert((ANN, maknae_io::MAKNAE_AGENTS_GROUP));
        assert_eq!(
            audience_gid(Audience::Agents, ANN, &grouped),
            Err(RunnerRefusal::WrongClass)
        );
    }

    #[test]
    fn the_host_answers_from_nss_and_its_agent_map() {
        let me = maknae_io::effective_uid();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let host = Host {
            etc: dir.path().to_path_buf(),
        };
        let gid = maknae_io::primary_gid(me).unwrap();
        let own = maknae_io::group_by_gid(gid).unwrap().unwrap().name;
        assert!(host.in_group(me, &own).unwrap());
        assert!(!host.in_group(me, "no-such-group-maknae-845").unwrap());
        assert_eq!(host.primary_gid(me).unwrap(), gid);
        assert!(!host.is_agent(me).unwrap());
        if me != 0 {
            std::fs::create_dir(dir.path().join("agents")).unwrap();
            assert!(host.is_agent(me).is_err());
        }
    }

    #[test]
    fn an_agent_is_a_uid_the_map_enrolls() {
        let load = |uids: &[u32]| {
            Ok(maknae_config::AgentsLoad {
                enrollments: uids
                    .iter()
                    .map(|uid| maknae_config::AgentEnrollment {
                        id: maknae_config::AgentId::parse(&format!("a{uid}")).unwrap(),
                        account: format!("a{uid}"),
                        uid: *uid,
                        role: maknae_config::AgentRole::User,
                    })
                    .collect(),
                policies: Vec::new(),
                skipped: Vec::new(),
            })
        };
        assert!(enrolled(load(&[ANN, BOB]), BOB).unwrap());
        assert!(!enrolled(load(&[ANN]), BOB).unwrap());
        assert!(enrolled(
            Err(maknae_config::ConfigError::Io("sentinel-845".into())),
            BOB
        )
        .is_err());
    }

    impl Runner {
        fn admit(&self, uid: u32, ob: &WireObligation) -> Result<Admitted, Refusal> {
            let id = maknae_launch_gate::invocation_of(ob).unwrap();
            self.gates.for_uid(uid).unwrap().admit_ordered(
                ob,
                &suite::credentials(id.0),
                &LaunchInputs::default(),
                None,
            )
        }
    }

    #[test]
    fn a_subject_that_is_root_or_a_service_account_is_refused() {
        let mut every = Fake::person(0);
        every.groups.insert((0, maknae_io::MAKNAE_AGENTS_GROUP));
        every.agents.insert(0);
        for audience in [Audience::People, Audience::Agents] {
            assert_eq!(admit_subject(audience, 0, &every), Err(RunnerRefusal::Root));
        }
        for service in maknae_io::MAKNAE_DAEMON_ACCOUNTS {
            let mut daemon = Fake::person(ANN);
            daemon.groups.insert((ANN, service));
            assert_eq!(
                admit_subject(Audience::People, ANN, &daemon),
                Err(RunnerRefusal::Service),
                "{service}"
            );
            let mut agent = Fake::agent(BOB);
            agent.groups.insert((BOB, service));
            assert_eq!(
                admit_subject(Audience::Agents, BOB, &agent),
                Err(RunnerRefusal::Service),
                "{service}"
            );
        }
        assert_eq!(
            admit_subject(Audience::People, ANN, &Fake::person(ANN)),
            Ok(ANN + 7)
        );
        assert_eq!(
            admit_subject(Audience::Agents, BOB, &Fake::agent(BOB)),
            Ok(BOB + 7)
        );
        assert_eq!(
            admit_subject(Audience::People, BOB, &Fake::agent(BOB)),
            Err(RunnerRefusal::NotInGroup(maknae_io::MAKNAE_GROUP))
        );
        let failing = Fake {
            failing: true,
            ..Fake::person(ANN)
        };
        assert_eq!(
            admit_subject(Audience::People, ANN, &failing),
            Err(RunnerRefusal::Lookup)
        );
    }

    #[test]
    fn a_signed_obligation_for_the_peer_is_admitted() {
        let r = runner();
        let admitted = r.admit(ANN, &r.signed(1, ANN)).unwrap();
        assert_eq!(admitted.invocation, InvocationId([1; 16]));
        assert!(admitted.cut.now().is_none());
    }

    #[test]
    fn an_obligation_for_another_uid_is_refused() {
        let r = runner();
        assert_eq!(
            r.admit(ANN, &r.signed(1, BOB)).err(),
            Some(Refusal::NotMine)
        );
    }

    #[test]
    fn a_replayed_obligation_is_refused() {
        let r = runner();
        let ob = r.signed(1, ANN);
        assert!(r.admit(ANN, &ob).is_ok());
        assert_eq!(r.admit(ANN, &ob).err(), Some(Refusal::Replayed));
    }

    #[test]
    fn an_unsigned_obligation_is_refused() {
        let r = runner();
        assert_eq!(
            r.admit(ANN, &r.unsigned(1, ANN)).err(),
            Some(Refusal::BadSignature(LaunchSignatureError::Unsigned))
        );
    }

    #[test]
    fn an_obligation_signed_by_another_key_is_refused() {
        let r = runner();
        let stranger = TestCa::new(KEY).leaf(&Plane::Kernel.uri_san(DOMAIN), KEY, None);
        assert!(matches!(
            r.admit(ANN, &sign(&stranger, r.unsigned(1, ANN))),
            Err(Refusal::BadSignature(_))
        ));
        assert!(r.admit(ANN, &r.signed(1, ANN)).is_ok());
    }

    #[test]
    fn an_expired_obligation_is_refused() {
        let r = runner();
        let ob = r.signed(1, ANN);
        r.rig.advance(MINUTE);
        assert_eq!(r.admit(ANN, &ob).err(), Some(Refusal::Expired));
    }

    #[test]
    fn an_obligation_from_another_deployment_is_refused() {
        let r = runner();
        let elsewhere =
            r.ca.leaf(&Plane::Kernel.uri_san("sentinel-845-elsewhere"), KEY, None);
        assert_eq!(
            r.admit(ANN, &sign(&elsewhere, r.unsigned(1, ANN))).err(),
            Some(Refusal::BadSignature(LaunchSignatureError::NotKernel))
        );
    }

    #[test]
    fn two_gates_for_two_uids_do_not_share_state() {
        let r = runner();
        let ann = r.gates.for_uid(ANN).unwrap();
        assert!(Arc::ptr_eq(&ann, &r.gates.for_uid(ANN).unwrap()));
        let bob = r.gates.for_uid(BOB).unwrap();
        assert!(!Arc::ptr_eq(&ann, &bob));

        assert!(r.admit(ANN, &r.signed(1, ANN)).is_ok());
        assert!(r.admit(BOB, &r.signed(1, BOB)).is_ok());
        assert_eq!(ann.observe().launches.len(), 1);
        assert_eq!(bob.observe().launches.len(), 1);

        let root = r.root.path().canonicalize().unwrap();
        let mode = |dir: &Path| std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
        for uid in [ANN, BOB] {
            let mine = root.join(uid.to_string());
            assert_eq!(mode(&mine), 0o711, "{mine:?}");
            assert_eq!(mode(&mine.join(GATE_DIR)), 0o700, "{mine:?}");
        }
    }

    #[test]
    fn a_uid_past_its_launches_at_once_is_busy_and_another_uid_is_still_admitted() {
        let r = runner();
        let cap = maknae_launch_gate::MAX_CONCURRENT_LAUNCHES as u8;
        let running: Vec<Admitted> = (1..=cap)
            .map(|id| r.admit(ANN, &r.signed(id, ANN)).unwrap())
            .collect();
        assert_eq!(
            r.admit(ANN, &r.signed(cap + 1, ANN)).err(),
            Some(Refusal::Busy)
        );
        let bob = r.admit(BOB, &r.signed(1, BOB)).unwrap();
        assert!(bob.cut.now().is_none());
        drop(running);
        assert!(r.admit(ANN, &r.signed(cap + 1, ANN)).is_ok());
    }

    #[test]
    fn a_uid_directory_the_rootful_layout_left_traversable_opens_its_gate() {
        let r = runner();
        let mine = r.root.path().canonicalize().unwrap().join(ANN.to_string());
        std::fs::create_dir(&mine).unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o711)).unwrap();
        assert!(r.gates.for_uid(ANN).is_ok());
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o731)).unwrap();
        assert!(r.gates.for_uid(BOB).is_ok());
        let fresh = Gates::new(
            &r.root.path().canonicalize().unwrap(),
            r.ca.trust(),
            DOMAIN,
            r.rig.clock(),
        );
        assert!(matches!(
            fresh.for_uid(ANN).err(),
            Some(OpenError::Placement(_))
        ));
    }

    #[test]
    fn the_open_gates_are_ticked_past_their_deadlines() {
        let r = runner();
        let running = r.admit(ANN, &r.signed(1, ANN)).unwrap();
        r.gates.tick();
        assert!(running.cut.now().is_none());
        r.rig.advance(MINUTE);
        r.gates.tick();
        assert_eq!(running.cut.now(), Some(maknae_launch_gate::Cut::Deadline));
    }

    #[test]
    fn a_gate_whose_directory_cannot_be_made_is_an_error() {
        let r = runner();
        let root = r.root.path().canonicalize().unwrap();
        std::fs::write(root.join(ANN.to_string()), b"").unwrap();
        let refused = r.gates.for_uid(ANN).err();
        assert!(
            matches!(
                &refused,
                Some(OpenError::Placement(PlacementError::Io(IoError::Io {
                    kind: maknae_io::IoKind::NotADirectory,
                    path,
                }))) if *path == root.join(ANN.to_string())
            ),
            "{refused:?}"
        );
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            r.gates.for_uid(BOB).err(),
            Some(OpenError::Gate(GateError::StateDir(
                IoError::InsecurePermissions { .. }
            )))
        ));
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(r.gates.for_uid(BOB).is_ok());
    }
}
