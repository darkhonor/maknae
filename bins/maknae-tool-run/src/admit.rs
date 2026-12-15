//! Who the runner serves: the peer's uid, its live group and class, the bounds on connections and
//! lookups, and the per-uid gate every launch is admitted through.
use crate::Audience;
use maknae_crypto::CryptoError;
use maknae_io::credential::LaunchCredentials;
use maknae_io::placement::PlacementError;
use maknae_io::{AnchorRequired, StrategyPref};
use maknae_launch_gate::{
    Admitted, Clock, Gate, GateError, LaunchInputs, Refusal, MAX_CONCURRENT_LAUNCHES,
};
use maknae_proto::{LaunchSeq, LauncherId, WireObligation};
use maknae_vault::TrustBundle;
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub const LOOKUP_BOUND: Duration = Duration::from_secs(5);
pub const LOOKUPS_IN_FLIGHT: usize = 8;
pub const PER_UID: usize = MAX_CONCURRENT_LAUNCHES;
pub const PER_SOCKET: usize = 4 * MAX_CONCURRENT_LAUNCHES;
pub const GATE_DIR: &str = "gate";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerRefusal {
    Root,
    NotInGroup(&'static str),
    WrongClass,
    Lookup,
    Busy,
    Gate(Refusal),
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

/// Each lookup runs on its own thread and is answered within `wait`, with at most
/// [`LOOKUPS_IN_FLIGHT`] unanswered at once; a lookup that never returns keeps its slot.
pub struct Bounded {
    inner: Arc<dyn Identity>,
    in_flight: Arc<AtomicUsize>,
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
            wait,
        }
    }

    fn ask<T: Send + 'static>(
        &self,
        lookup: impl FnOnce(&dyn Identity) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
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
                let _slot = slot;
                let _ = tx.send(lookup(&*inner));
            })?;
        rx.recv_timeout(self.wait).map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "the lookup did not answer in time")
        })?
    }
}

impl Identity for Bounded {
    fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
        let group = group.to_owned();
        self.ask(move |id| id.in_group(uid, &group))
    }

    fn primary_gid(&self, uid: u32) -> io::Result<u32> {
        self.ask(move |id| id.primary_gid(uid))
    }

    fn is_agent(&self, uid: u32) -> io::Result<bool> {
        self.ask(move |id| id.is_agent(uid))
    }
}

fn looked_up(e: &io::Error) -> RunnerRefusal {
    match e.get_ref().is_some_and(|inner| inner.is::<Saturated>()) {
        true => RunnerRefusal::Busy,
        false => RunnerRefusal::Lookup,
    }
}

/// The peer's primary gid, when its uid may use this audience's socket now: the people's socket
/// takes a `maknae` member that is not an agent, the agents' socket a `maknae-agents` member
/// with an entry in the agent map.
pub fn admit_peer(
    audience: Audience,
    peer_uid: u32,
    id: &dyn Identity,
) -> Result<u32, RunnerRefusal> {
    if peer_uid == 0 {
        return Err(RunnerRefusal::Root);
    }
    let group = audience.group();
    if !id.in_group(peer_uid, group).map_err(|e| looked_up(&e))? {
        return Err(RunnerRefusal::NotInGroup(group));
    }
    let agent = id.is_agent(peer_uid).map_err(|e| looked_up(&e))?;
    if agent != (audience == Audience::Agents) {
        return Err(RunnerRefusal::WrongClass);
    }
    id.primary_gid(peer_uid).map_err(|e| looked_up(&e))
}

#[derive(Default)]
struct Counts {
    total: usize,
    per_uid: BTreeMap<u32, usize>,
}

/// The connections one socket serves at once: [`PER_UID`] for one uid, [`PER_SOCKET`] in all.
#[derive(Default)]
pub struct Bounds {
    counts: Arc<Mutex<Counts>>,
}

pub struct BoundGuard {
    counts: Arc<Mutex<Counts>>,
    uid: u32,
}

fn counted(counts: &Mutex<Counts>) -> MutexGuard<'_, Counts> {
    counts.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Bounds {
    pub fn enter(&self, uid: u32) -> Option<BoundGuard> {
        let mut counts = counted(&self.counts);
        let mine = counts.per_uid.get(&uid).copied().unwrap_or(0);
        if counts.total >= PER_SOCKET || mine >= PER_UID {
            return None;
        }
        counts.total += 1;
        counts.per_uid.insert(uid, mine + 1);
        Some(BoundGuard {
            counts: Arc::clone(&self.counts),
            uid,
        })
    }

    #[cfg(test)]
    fn uids(&self) -> usize {
        counted(&self.counts).per_uid.len()
    }
}

impl Drop for BoundGuard {
    fn drop(&mut self) {
        let mut counts = counted(&self.counts);
        counts.total -= 1;
        if let Some(n) = counts.per_uid.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                counts.per_uid.remove(&self.uid);
            }
        }
    }
}

/// A connection the runner will read frames from: its peer, within the bounds.
pub struct Peer {
    uid: u32,
    gid: u32,
    _bound: BoundGuard,
}

impl Peer {
    pub fn uid(&self) -> u32 {
        self.uid
    }

    pub fn gid(&self) -> u32 {
        self.gid
    }
}

/// Decides a connection from its `SO_PEERCRED` uid, before any byte of it is read.
pub fn admit_connection<Fd: AsFd>(
    audience: Audience,
    stream: &Fd,
    bounds: &Bounds,
    id: &dyn Identity,
) -> Result<Peer, RunnerRefusal> {
    let uid = maknae_io::peercred::capture(stream)
        .map_err(|_| RunnerRefusal::Lookup)?
        .uid;
    let bound = bounds.enter(uid).ok_or(RunnerRefusal::Busy)?;
    let gid = admit_peer(audience, uid, id)?;
    Ok(Peer {
        uid,
        gid,
        _bound: bound,
    })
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
    trust: Arc<TrustBundle>,
    trust_domain: String,
    clock: Clock,
    open: Mutex<BTreeMap<u32, Arc<Gate>>>,
}

impl Gates {
    pub fn new(root: &Path, trust: Arc<TrustBundle>, trust_domain: &str, clock: Clock) -> Self {
        Self {
            root: root.to_path_buf(),
            trust,
            trust_domain: trust_domain.to_owned(),
            clock,
            open: Mutex::default(),
        }
    }

    /// Every directory on the gate's path is the runner's own and closed to every other uid.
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
        let mine = maknae_io::placement::private_dir(&root, &uid.to_string())
            .map_err(OpenError::Placement)?;
        maknae_io::placement::private_dir(&mine, GATE_DIR).map_err(OpenError::Placement)?;
        let gate = Arc::new(
            Gate::open(
                &dir,
                Arc::clone(&self.trust),
                &self.trust_domain,
                uid,
                BTreeMap::new(),
                Arc::clone(&self.clock),
            )
            .map_err(OpenError::Gate)?,
        );
        open.insert(uid, Arc::clone(&gate));
        Ok(gate)
    }
}

/// One runner connection's launcher in its peer's gate: a fresh random id, dropped and pruned
/// when the connection ends, which is also when the peer's place in the bounds is freed.
pub struct Connection {
    gate: Arc<Gate>,
    launcher: LauncherId,
    seq: u64,
    peer: Peer,
}

impl Connection {
    pub fn open(gates: &Gates, peer: Peer) -> Result<Connection, OpenError> {
        let gate = gates.for_uid(peer.uid)?;
        let mut id = [0u8; 16];
        maknae_crypto::random::fill(&mut id).map_err(OpenError::Random)?;
        Ok(Connection {
            gate,
            launcher: LauncherId(id),
            seq: 0,
            peer,
        })
    }

    pub fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    pub fn admit(
        &mut self,
        signed: &WireObligation,
        credentials: &LaunchCredentials,
        inputs: &LaunchInputs,
        workspace: Option<&OwnedFd>,
    ) -> Result<Admitted, RunnerRefusal> {
        self.seq += 1;
        let reg = self
            .gate
            .register(self.launcher, LaunchSeq(self.seq))
            .map_err(RunnerRefusal::Gate)?;
        self.gate
            .admit(&reg, signed, credentials, inputs, workspace)
            .map_err(RunnerRefusal::Gate)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.gate.drop_launcher(self.launcher);
        self.gate.prune_dropped();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_io::IoError;
    use maknae_launch_gate::suite::{self, Rig, MINUTE};
    use maknae_proto::{InvocationId, WireAttr};
    use maknae_vault::launch_sig::LaunchSignatureError;
    use maknae_vault::test_pki::TestCa;
    use maknae_vault::{Plane, PlaneIdentity};
    use std::collections::BTreeSet;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    const DOMAIN: &str = "sentinel-845-runner";
    const KEY: PlaneKey = PlaneKey::EcdsaP384Sha384;
    const ANN: u32 = 4_100_000_101;
    const BOB: u32 = 4_100_000_102;

    #[derive(Default)]
    struct Fake {
        groups: BTreeSet<(u32, &'static str)>,
        agents: BTreeSet<u32>,
        failing: bool,
        hold: Option<Mutex<mpsc::Receiver<()>>>,
    }

    impl Fake {
        fn person(uid: u32) -> Fake {
            Fake {
                groups: BTreeSet::from([(uid, maknae_io::MAKNAE_GROUP)]),
                ..Fake::default()
            }
        }

        fn agent(uid: u32) -> Fake {
            Fake {
                groups: BTreeSet::from([(uid, maknae_io::MAKNAE_AGENTS_GROUP)]),
                agents: BTreeSet::from([uid]),
                ..Fake::default()
            }
        }

        fn answer<T>(&self, t: T) -> io::Result<T> {
            if let Some(hold) = &self.hold {
                let _ = hold.lock().unwrap_or_else(PoisonError::into_inner).recv();
            }
            match self.failing {
                true => Err(io::Error::other("sentinel-845-nss")),
                false => Ok(t),
            }
        }
    }

    impl Identity for Fake {
        fn in_group(&self, uid: u32, group: &str) -> io::Result<bool> {
            self.answer(self.groups.iter().any(|(u, g)| *u == uid && *g == group))
        }

        fn primary_gid(&self, uid: u32) -> io::Result<u32> {
            self.answer(uid + 7)
        }

        fn is_agent(&self, uid: u32) -> io::Result<bool> {
            self.answer(self.agents.contains(&uid))
        }
    }

    #[test]
    fn uid_zero_is_refused() {
        let mut every = Fake::person(0);
        every.groups.insert((0, maknae_io::MAKNAE_AGENTS_GROUP));
        every.agents.insert(0);
        assert_eq!(
            admit_peer(Audience::People, 0, &every),
            Err(RunnerRefusal::Root)
        );
        assert_eq!(
            admit_peer(Audience::Agents, 0, &every),
            Err(RunnerRefusal::Root)
        );
    }

    #[test]
    fn a_member_of_the_right_class_is_admitted_with_its_primary_gid() {
        assert_eq!(
            admit_peer(Audience::People, ANN, &Fake::person(ANN)),
            Ok(ANN + 7)
        );
        assert_eq!(
            admit_peer(Audience::Agents, BOB, &Fake::agent(BOB)),
            Ok(BOB + 7)
        );
    }

    #[test]
    fn a_uid_not_in_the_group_is_refused_before_any_byte() {
        let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
        std::io::Write::write_all(&mut client, b"sentinel-845-frame").unwrap();
        let me = maknae_io::effective_uid();
        let bounds = Bounds::default();
        let refused = admit_connection(Audience::People, &server, &bounds, &Fake::agent(me));
        assert_eq!(
            refused.err(),
            Some(RunnerRefusal::NotInGroup(maknae_io::MAKNAE_GROUP))
        );
        let refused = admit_connection(Audience::Agents, &server, &bounds, &Fake::person(me));
        assert_eq!(
            refused.err(),
            Some(RunnerRefusal::NotInGroup(maknae_io::MAKNAE_AGENTS_GROUP))
        );
        assert_eq!(bounds.uids(), 0);
        server.set_nonblocking(true).unwrap();
        let mut unread = Vec::new();
        let _ = (&server).read_to_end(&mut unread);
        assert_eq!(unread, b"sentinel-845-frame");

        let admitted = admit_connection(Audience::People, &server, &bounds, &Fake::person(me))
            .ok()
            .unwrap();
        assert_eq!((admitted.uid(), admitted.gid()), (me, me + 7));
        assert_eq!(bounds.uids(), 1);
    }

    #[test]
    fn a_lookup_that_fails_refuses() {
        let failing = Fake {
            failing: true,
            ..Fake::person(ANN)
        };
        assert_eq!(
            admit_peer(Audience::People, ANN, &failing),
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
            admit_peer(Audience::People, ANN, &NoGid(in_group_only)),
            Err(RunnerRefusal::Lookup)
        );
        assert_eq!(
            admit_peer(Audience::People, ANN, &NoMap(Fake::person(ANN))),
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
            admit_peer(Audience::People, ANN, &bounded),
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
        for _ in 0..LOOKUPS_IN_FLIGHT {
            assert_eq!(
                admit_peer(Audience::People, ANN, &bounded),
                Err(RunnerRefusal::Lookup)
            );
        }
        assert_eq!(
            admit_peer(Audience::People, ANN, &bounded),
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
        assert_eq!(admit_peer(Audience::People, ANN, &bounded), Ok(ANN + 7));
    }

    #[test]
    fn the_bounds_are_the_rulings_numbers() {
        assert_eq!(LOOKUP_BOUND, Duration::from_secs(5));
        assert_eq!(LOOKUPS_IN_FLIGHT, 8);
        assert_eq!(PER_UID, 16);
        assert_eq!(PER_SOCKET, 64);
        assert_eq!(
            io::Error::other(Saturated).to_string(),
            "8 lookups are already in flight"
        );
    }

    #[test]
    fn the_host_bound_answers_within_its_bound() {
        let bounded = Bounded::new(Arc::new(Fake::agent(BOB)));
        assert_eq!(bounded.wait, LOOKUP_BOUND);
        assert_eq!(admit_peer(Audience::Agents, BOB, &bounded), Ok(BOB + 7));
        assert_eq!(
            admit_peer(Audience::People, BOB, &bounded),
            Err(RunnerRefusal::NotInGroup(maknae_io::MAKNAE_GROUP))
        );
        let person = Bounded::new(Arc::new(Fake::person(ANN)));
        assert_eq!(admit_peer(Audience::People, ANN, &person), Ok(ANN + 7));
    }

    #[test]
    fn an_agent_uid_on_the_people_socket_is_refused() {
        let mut both = Fake::agent(BOB);
        both.groups.insert((BOB, maknae_io::MAKNAE_GROUP));
        assert_eq!(
            admit_peer(Audience::People, BOB, &both),
            Err(RunnerRefusal::WrongClass)
        );
    }

    #[test]
    fn a_person_uid_on_the_agents_socket_is_refused() {
        let mut grouped = Fake::person(ANN);
        grouped.groups.insert((ANN, maknae_io::MAKNAE_AGENTS_GROUP));
        assert_eq!(
            admit_peer(Audience::Agents, ANN, &grouped),
            Err(RunnerRefusal::WrongClass)
        );
    }

    #[test]
    fn the_per_uid_bound_refuses_the_next_connection_as_busy() {
        let bounds = Bounds::default();
        let mut held: Vec<BoundGuard> = (0..PER_UID).map(|_| bounds.enter(ANN).unwrap()).collect();
        assert!(bounds.enter(ANN).is_none());
        held.pop();
        held.push(
            bounds
                .enter(ANN)
                .expect("a closed connection frees its place"),
        );
        assert!(bounds.enter(ANN).is_none());
        let other = bounds.enter(BOB).expect("another uid has its own bound");

        let (server, _client) = std::os::unix::net::UnixStream::pair().unwrap();
        let me = maknae_io::effective_uid();
        let mine: Vec<BoundGuard> = (0..PER_UID).map(|_| bounds.enter(me).unwrap()).collect();
        let refused = admit_connection(Audience::People, &server, &bounds, &Fake::person(me));
        assert_eq!(refused.err(), Some(RunnerRefusal::Busy));
        drop(mine);
        assert!(admit_connection(Audience::People, &server, &bounds, &Fake::person(me)).is_ok());

        drop(held);
        drop(other);
        assert_eq!(bounds.uids(), 0);
        assert!(bounds.enter(ANN).is_some());
    }

    #[test]
    fn the_socket_bound_refuses_a_uid_under_its_own_bound() {
        let bounds = Bounds::default();
        let held: Vec<BoundGuard> = (0..PER_SOCKET as u32)
            .map(|n| bounds.enter(ANN + n % 4).unwrap())
            .collect();
        assert!(bounds.enter(BOB + 10).is_none());
        drop(held);
        assert!(bounds.enter(BOB + 10).is_some());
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

    struct Runner {
        rig: Rig,
        ca: TestCa,
        kernel: PlaneIdentity,
        root: tempfile::TempDir,
        gates: Gates,
        bounds: Bounds,
    }

    fn runner() -> Runner {
        let rig = suite::rig_in(Path::new("/tmp"));
        let ca = TestCa::new(KEY);
        let kernel = ca.leaf(&Plane::Kernel.uri_san(DOMAIN), KEY, None);
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o755))
            .tempdir_in("/tmp")
            .unwrap();
        let gates = Gates::new(
            &root.path().canonicalize().unwrap(),
            ca.trust(),
            DOMAIN,
            rig.clock(),
        );
        Runner {
            rig,
            ca,
            kernel,
            root,
            gates,
            bounds: Bounds::default(),
        }
    }

    impl Runner {
        fn open(&self, uid: u32) -> Connection {
            let peer = Peer {
                uid,
                gid: uid + 7,
                _bound: self.bounds.enter(uid).unwrap(),
            };
            Connection::open(&self.gates, peer).unwrap()
        }

        fn unsigned(&self, id: u8, uid: u32) -> WireObligation {
            let mut ob = self.rig.unsigned(id, None);
            ob.params
                .insert("subject.uid".into(), WireAttr::Int(i64::from(uid)));
            ob
        }

        fn signed(&self, id: u8, uid: u32) -> WireObligation {
            sign(&self.kernel, self.unsigned(id, uid))
        }

        fn admit(
            &self,
            conn: &mut Connection,
            ob: &WireObligation,
        ) -> Result<Admitted, RunnerRefusal> {
            let id = maknae_launch_gate::invocation_of(ob).unwrap();
            conn.admit(
                ob,
                &suite::credentials(id.0),
                &LaunchInputs::default(),
                None,
            )
        }
    }

    fn sign(by: &PlaneIdentity, ob: WireObligation) -> WireObligation {
        maknae_vault::launch_sig::sign_launch(by, ob).unwrap()
    }

    #[test]
    fn a_signed_obligation_for_the_peer_is_admitted() {
        let r = runner();
        let mut conn = r.open(ANN);
        let admitted = r.admit(&mut conn, &r.signed(1, ANN)).unwrap();
        assert_eq!(admitted.invocation, InvocationId([1; 16]));
        assert!(admitted.cut.now().is_none());
    }

    #[test]
    fn a_connection_is_admitted_through_its_peers_gate_and_no_other() {
        let r = runner();
        let me = maknae_io::effective_uid();
        let other = if me == ANN { BOB } else { ANN };
        let (server, _client) = std::os::unix::net::UnixStream::pair().unwrap();
        let admitted = |bounds: &Bounds| {
            admit_connection(Audience::People, &server, bounds, &Fake::person(me))
                .ok()
                .unwrap()
        };
        let mut conn = Connection::open(&r.gates, admitted(&r.bounds)).unwrap();
        assert_eq!(conn.peer().uid(), me);
        assert_eq!(
            r.admit(&mut conn, &r.signed(1, other)).err(),
            Some(RunnerRefusal::Gate(Refusal::NotMine))
        );
        assert!(r.admit(&mut conn, &r.signed(2, me)).is_ok());
        assert_eq!(r.gates.for_uid(me).unwrap().observe().launches.len(), 1);
        assert_eq!(r.bounds.uids(), 1);
        drop(conn);
        assert_eq!(r.bounds.uids(), 0);
    }

    #[test]
    fn an_obligation_for_another_uid_is_refused() {
        let r = runner();
        let mut conn = r.open(ANN);
        assert_eq!(
            r.admit(&mut conn, &r.signed(1, BOB)).err(),
            Some(RunnerRefusal::Gate(Refusal::NotMine))
        );
    }

    #[test]
    fn a_replayed_obligation_is_refused() {
        let r = runner();
        let ob = r.signed(1, ANN);
        let mut conn = r.open(ANN);
        assert!(r.admit(&mut conn, &ob).is_ok());
        assert_eq!(
            r.admit(&mut conn, &ob).err(),
            Some(RunnerRefusal::Gate(Refusal::Replayed))
        );
        drop(conn);
        let mut again = r.open(ANN);
        assert_eq!(
            r.admit(&mut again, &ob).err(),
            Some(RunnerRefusal::Gate(Refusal::Replayed))
        );
    }

    #[test]
    fn an_unsigned_obligation_is_refused() {
        let r = runner();
        let mut conn = r.open(ANN);
        assert_eq!(
            r.admit(&mut conn, &r.unsigned(1, ANN)).err(),
            Some(RunnerRefusal::Gate(Refusal::BadSignature(
                LaunchSignatureError::Unsigned
            )))
        );
    }

    #[test]
    fn an_obligation_signed_by_another_key_is_refused() {
        let r = runner();
        let stranger = TestCa::new(KEY).leaf(&Plane::Kernel.uri_san(DOMAIN), KEY, None);
        let mut conn = r.open(ANN);
        assert!(matches!(
            r.admit(&mut conn, &sign(&stranger, r.unsigned(1, ANN))),
            Err(RunnerRefusal::Gate(Refusal::BadSignature(_)))
        ));
        assert!(r.admit(&mut conn, &r.signed(1, ANN)).is_ok());
    }

    #[test]
    fn an_expired_obligation_is_refused() {
        let r = runner();
        let ob = r.signed(1, ANN);
        r.rig.advance(MINUTE);
        let mut conn = r.open(ANN);
        assert_eq!(
            r.admit(&mut conn, &ob).err(),
            Some(RunnerRefusal::Gate(Refusal::Expired))
        );
    }

    #[test]
    fn an_obligation_from_another_deployment_is_refused() {
        let r = runner();
        let elsewhere =
            r.ca.leaf(&Plane::Kernel.uri_san("sentinel-845-elsewhere"), KEY, None);
        let mut conn = r.open(ANN);
        assert_eq!(
            r.admit(&mut conn, &sign(&elsewhere, r.unsigned(1, ANN)))
                .err(),
            Some(RunnerRefusal::Gate(Refusal::BadSignature(
                LaunchSignatureError::NotKernel
            )))
        );
    }

    #[test]
    fn two_gates_for_two_uids_do_not_share_state() {
        let r = runner();
        let ann = r.gates.for_uid(ANN).unwrap();
        assert!(Arc::ptr_eq(&ann, &r.gates.for_uid(ANN).unwrap()));
        let bob = r.gates.for_uid(BOB).unwrap();
        assert!(!Arc::ptr_eq(&ann, &bob));

        let mut for_ann = r.open(ANN);
        let mut for_bob = r.open(BOB);
        assert!(r.admit(&mut for_ann, &r.signed(1, ANN)).is_ok());
        assert!(r.admit(&mut for_bob, &r.signed(1, BOB)).is_ok());
        assert_eq!(ann.observe().launches.len(), 1);
        assert_eq!(bob.observe().launches.len(), 1);

        let root = r.root.path().canonicalize().unwrap();
        for uid in [ANN, BOB] {
            for dir in [
                root.join(uid.to_string()),
                root.join(uid.to_string()).join(GATE_DIR),
            ] {
                let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "{dir:?}");
            }
        }
    }

    #[test]
    fn a_closed_connection_leaves_no_launcher_and_cuts_what_it_ran() {
        let r = runner();
        let gate = r.gates.for_uid(ANN).unwrap();
        let mut first = r.open(ANN);
        let mut second = r.open(ANN);
        assert_ne!(first.launcher, second.launcher);
        assert!(Arc::ptr_eq(first.gate(), &gate));
        let running = r.admit(&mut first, &r.signed(1, ANN)).unwrap();
        let other = r.admit(&mut second, &r.signed(2, ANN)).unwrap();
        assert_eq!(gate.observe().launchers, 2);
        drop(first);
        assert!(running.cut.now().is_some());
        assert!(other.cut.now().is_none());
        assert_eq!(gate.observe().launchers, 1);
        assert!(r.admit(&mut second, &r.signed(3, ANN)).is_ok());
        assert_eq!(second.seq, 2);
        drop(second);
        assert_eq!(gate.observe().launchers, 0);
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
