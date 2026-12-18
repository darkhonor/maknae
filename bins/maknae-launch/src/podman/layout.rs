//! Where a launch's files, stores and processes are, and whose they are: the rootless helper's
//! own trees, or a rootful runner's per-audience, per-uid ones (#845).
use super::conf::{RUNROOT, TMP_DIR};
use super::image::Store;
use super::render::{
    Baseline, Layout, RenderRefusal, Rootful, CONTAINER_CREDENTIALS, CONTAINER_HOME,
    CONTAINER_NETRC, PROXY_SOCKET_FILE, RULESET_FILE, STATUS_FILE,
};
use super::seam::ExecChild;
use super::target::{
    int_param, str_param, wiped, Places, Proc, CONMON_PID, EMPTY_DIR, EMPTY_FILE, PULL_TMP,
    STORE_RUNROOT, STORE_TMP, VOLUMES,
};
use crate::boot::{LAUNCHES, LAUNCH_CGROUP};
use crate::target::TargetError;
use maknae_io::cgroup::{CgroupOps, Limits};
use maknae_io::mask_walk::MaskSet;
use maknae_io::placement::{
    adopt, create, create_for, owned_dir, private_dir, traversable_dir, Owner, Placement,
    PlacementError, PlacementView,
};
use maknae_io::{Anchor, SockCreateError};
use maknae_proto::launch::confine::{CONFINE_PATH, PROXY_SOCKET, RULESET_PATH, STATUS_PATH};
use maknae_proto::launch::VIA_PROXY;
use maknae_proto::WireObligation;
use maknae_security::tool_launch;
use std::collections::BTreeSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const RUNNER_LEAF: &str = "runner";
pub const LAUNCHES_CGROUP: &str = "launches";
pub const RELAY_SOCKET_TYPE: &str = "maknae_tool_relay_sock_t";
pub const IMAGES: &str = "images";
pub const PULL_CGROUP: &str = "pull";
/// The helper unit's `MemoryMax=4G`, `MemorySwapMax=0`, `CPUQuota=200%` and `TasksMax=4096`,
/// on each uid's rootful launches together and on each of them.
pub const LAUNCH_LIMITS: Limits = Limits {
    memory_bytes: 4 << 30,
    swap_bytes: 0,
    cpu_quota_us: 200_000,
    cpu_period_us: 100_000,
    pids: 4096,
};

/// `launches/<uid>`, bounded by [`LAUNCH_LIMITS`] over every launch of the uid. It is never
/// removed while the runner runs, so no launch is made beneath one being removed; the start-up
/// sweep removes it.
pub fn uid_cgroup(launches: &dyn CgroupOps, uid: u32) -> io::Result<Box<dyn CgroupOps>> {
    let made = launches.child(&uid.to_string())?;
    made.limit(&LAUNCH_LIMITS)?;
    made.enable_controllers(&crate::boot::CONTROLLERS)?;
    Ok(made)
}

/// What a kept launch directory loses: the placed files and the registry logins a pull wrote.
pub const KEPT_CLEARED: [&str; 7] = [
    maknae_io::placement::PLACED[0],
    maknae_io::placement::PLACED[1],
    maknae_io::placement::PLACED[2],
    maknae_io::placement::PLACED[3],
    maknae_io::placement::PLACED[4],
    "config/auth.json",
    "config/docker/config.json",
];

pub struct LaunchDirs {
    pub run: Placement,
    run_parent: Arc<Anchor>,
    state: Option<(Placement, Arc<Anchor>)>,
    hex: String,
}

impl LaunchDirs {
    pub fn wipe(self) -> Vec<PathBuf> {
        let hex = self.hex;
        let mut left = wiped(self.run, || adopt(&self.run_parent, &hex));
        if let Some((state, parent)) = self.state {
            left.extend(wiped(state, || adopt(&parent, &hex)));
        }
        left
    }

    /// After a failed `podman rm`, a rootful launch keeps its own store, so the runner's next
    /// start can remove the container, and loses what was placed for the tool and the pull's
    /// registry logins ([`KEPT_CLEARED`]); a rootless launch's store is the helper's, and its
    /// directory is wiped whole. True when the store was kept.
    pub fn keep_store(self) -> (bool, Vec<PathBuf>) {
        let Some((state, _)) = self.state else {
            let hex = self.hex;
            return (false, wiped(self.run, || adopt(&self.run_parent, &hex)));
        };
        let mut run = self.run;
        let left = run.clear(&KEPT_CLEARED).failed;
        run.release();
        state.release();
        (true, left)
    }
}

pub struct PullProxy {
    pub addr: SocketAddrV4,
    pub relay: Option<Box<dyn ExecChild>>,
    pub cgroup: Option<Box<dyn CgroupOps>>,
}

/// One per uid: every pull into the uid's image store holds it (#845 Ruling 15).
pub type PullLock = Arc<tokio::sync::Mutex<()>>;

pub type PullLeaf<'a> = dyn FnMut() -> io::Result<Box<dyn CgroupOps>> + 'a;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Pasta,
    Socket,
}

pub struct Mounts<'a> {
    pub proc: &'a dyn Proc,
    pub pid: u32,
    pub signed: &'a WireObligation,
    pub masks: &'a MaskSet,
    pub layout: &'a Layout,
    pub host: &'a BTreeSet<u64>,
}

pub trait Relays: Send + Sync {
    fn start(
        &self,
        listener: OwnedFd,
        upstream: SocketAddrV4,
        into: &dyn CgroupOps,
    ) -> io::Result<Box<dyn ExecChild>>;
}

pub fn relay_context(own: &str) -> Option<String> {
    let fields: Vec<&str> = own.trim_end_matches(['\n', '\0']).splitn(4, ':').collect();
    match fields[..] {
        [user, role, _, level] if ![user, role, level].contains(&"") => {
            Some(format!("{user}:{role}:{RELAY_SOCKET_TYPE}:{level}"))
        }
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketLabel {
    Context(String),
    Unlabeled,
}

pub type SockCreate =
    fn(&str, &mut dyn FnMut() -> io::Result<OwnedFd>) -> Result<OwnedFd, SockCreateError>;

pub fn with_sockcreate(
    context: &str,
    make: &mut dyn FnMut() -> io::Result<OwnedFd>,
) -> Result<OwnedFd, SockCreateError> {
    maknae_io::with_sockcreate(context, make)
}

pub type Uncleared = fn(&SockCreateError) -> !;

pub fn abort_uncleared(why: &SockCreateError) -> ! {
    eprintln!("maknae-launch: {why}; this process ends rather than mislabel its next socket");
    std::process::abort()
}

pub trait LaunchLayout: Send + Sync + 'static {
    fn baseline(&self) -> &Baseline;
    fn launch_dir(&self, hex: &str) -> PathBuf;
    fn layout(&self, hex: &str, cgroup_parent: String, confine: PathBuf) -> Layout;
    fn cgroup_leaf(&self, hex: &str) -> String;
    fn launch_limits(&self) -> Option<Limits>;
    fn place(&self, hex: &str) -> Result<LaunchDirs, PlacementError>;
    fn store(&self) -> Store;
    fn pull_proxy(&self, upstream: SocketAddrV4, leaf: &mut PullLeaf<'_>) -> io::Result<PullProxy>;
    fn pull_lock(&self) -> Option<&PullLock>;
    fn route(&self) -> Route;
    fn tool_listener(&self, run: &mut Placement) -> io::Result<OwnedFd>;
    fn tool_relay(
        &self,
        listener: OwnedFd,
        upstream: SocketAddrV4,
        into: &dyn CgroupOps,
    ) -> io::Result<Box<dyn ExecChild>>;
    fn volumes_dir(&self) -> PathBuf;
    fn make_volume(&self, rel: &Path) -> Result<(), PlacementError>;
    fn workspace_check(&self, signed_path: &Path, fd: &OwnedFd) -> Result<(), RenderRefusal>;
    fn verify_own_mounts(&self, inspected: &Mounts<'_>) -> Result<(), TargetError>;
}

pub fn checked(m: &Mounts<'_>, view: &PlacementView) -> io::Result<bool> {
    let own = std::process::id();
    let id = |pid: u32, path: &Path| m.proc.reach(pid, path).ok().map(|r| r.id);
    let Ok(root) = str_param(m.signed, tool_launch::WORKSPACE_ROOT, TargetError::Mount) else {
        return Ok(false);
    };
    if let Some(root) = root {
        let signed_id = int_param(m.signed, tool_launch::WORKSPACE_DEV)
            .zip(int_param(m.signed, tool_launch::WORKSPACE_INO));
        if signed_id.is_none() || id(m.pid, Path::new(root)) != signed_id {
            return Ok(false);
        }
        let (Some(empty_file), Some(empty_dir)) =
            (id(own, &m.layout.empty_file), id(own, &m.layout.empty_dir))
        else {
            return Ok(false);
        };
        let root = Path::new(root);
        for (rel, want) in &m.masks.ancestors {
            if id(m.pid, &root.join(rel)) != Some(*want) {
                return Ok(false);
            }
        }
        for (rels, want) in [
            (&m.masks.dirs, empty_dir),
            (&m.masks.files, empty_file),
            (&m.masks.specials, empty_file),
        ] {
            for rel in rels {
                if id(m.pid, &root.join(rel)) != Some(want) {
                    return Ok(false);
                }
            }
        }
    }
    let ruleset = view.dir.join(RULESET_FILE);
    let status = view.dir.join(STATUS_FILE);
    for (placed, at) in [
        (view.credentials.as_deref(), CONTAINER_CREDENTIALS),
        (view.netrc.as_deref(), CONTAINER_NETRC),
        (Some(ruleset.as_path()), RULESET_PATH),
        (m.layout.status.then_some(status.as_path()), STATUS_PATH),
        (Some(m.layout.confine.as_path()), CONFINE_PATH),
    ] {
        if let Some(placed) = placed {
            match (id(m.pid, Path::new(at)), id(own, placed)) {
                (Some(inside), Some(outside)) if inside == outside => {}
                _ => return Ok(false),
            }
        }
    }
    let mut tmpfs = BTreeSet::new();
    for at in [CONTAINER_HOME, "/tmp"] {
        let reached = m.proc.reach(m.pid, Path::new(at))?;
        if !reached.tmpfs || m.host.contains(&reached.id.0) || !tmpfs.insert(reached.id.0) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn parts(rel: &Path) -> Result<Vec<&str>, PlacementError> {
    rel.iter()
        .map(|p| p.to_str().ok_or(PlacementError::BadDigest))
        .collect()
}

pub(super) fn mount_checked(passed: io::Result<bool>) -> Result<(), TargetError> {
    match passed {
        Ok(true) => Ok(()),
        _ => Err(TargetError::Mount),
    }
}

pub struct RootlessLayout {
    pub places: Places,
    pub baseline: Baseline,
}

impl LaunchLayout for RootlessLayout {
    fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    fn launch_dir(&self, hex: &str) -> PathBuf {
        self.places.launches_path.join(hex)
    }

    fn layout(&self, hex: &str, cgroup_parent: String, confine: PathBuf) -> Layout {
        let dir = self.launch_dir(hex);
        let roots = super::conf::Roots::within(&dir);
        Layout {
            root: roots.root,
            runroot: roots.runroot,
            image_store: self.places.image_store.clone(),
            cgroup_parent,
            volumes: self.volumes_dir(),
            empty_file: dir.join(EMPTY_FILE),
            empty_dir: dir.join(EMPTY_DIR),
            conmon_pid: dir.join(CONMON_PID),
            host_dirs: self.places.host_dirs(),
            confine,
            status: true,
            rootful: None,
        }
    }

    fn cgroup_leaf(&self, hex: &str) -> String {
        format!("{LAUNCH_CGROUP}{hex}")
    }

    fn launch_limits(&self) -> Option<Limits> {
        None
    }

    fn place(&self, hex: &str) -> Result<LaunchDirs, PlacementError> {
        Ok(LaunchDirs {
            run: create(&self.places.launches, hex)?,
            run_parent: Arc::clone(&self.places.launches),
            state: None,
            hex: hex.to_owned(),
        })
    }

    fn store(&self) -> Store {
        Store {
            roots: super::conf::Roots {
                root: self.places.image_store.clone(),
                runroot: self.places.store_runroot.clone(),
            },
            tmpdir: self.places.store_tmp.clone(),
            pull_tmp: self.places.pull_tmp.clone(),
        }
    }

    fn pull_proxy(
        &self,
        upstream: SocketAddrV4,
        _leaf: &mut PullLeaf<'_>,
    ) -> io::Result<PullProxy> {
        Ok(PullProxy {
            addr: upstream,
            relay: None,
            cgroup: None,
        })
    }

    fn pull_lock(&self) -> Option<&PullLock> {
        None
    }

    fn route(&self) -> Route {
        Route::Pasta
    }

    fn tool_listener(&self, _run: &mut Placement) -> io::Result<OwnedFd> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn tool_relay(
        &self,
        _listener: OwnedFd,
        _upstream: SocketAddrV4,
        _into: &dyn CgroupOps,
    ) -> io::Result<Box<dyn ExecChild>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn volumes_dir(&self) -> PathBuf {
        self.places.volumes_path.clone()
    }

    fn make_volume(&self, rel: &Path) -> Result<(), PlacementError> {
        let mut at: Option<Anchor> = None;
        for part in parts(rel)? {
            let parent = at.as_ref().unwrap_or(&self.places.volumes);
            at = Some(private_dir(parent, part)?);
        }
        Ok(())
    }

    fn workspace_check(&self, _signed_path: &Path, _fd: &OwnedFd) -> Result<(), RenderRefusal> {
        Ok(())
    }

    fn verify_own_mounts(&self, _inspected: &Mounts<'_>) -> Result<(), TargetError> {
        Ok(())
    }
}

pub struct AudienceTrees<'a> {
    pub audience: &'a str,
    pub state: &'a Anchor,
    pub state_path: &'a Path,
    pub run: &'a Anchor,
    pub run_path: &'a Path,
}

/// Every directory is the runner's; only the files the tool opens, its proxy socket's path and
/// its volume leaves are the uid's (#845 Rulings 7 and 8).
pub struct RootfulLayout {
    pub audience: String,
    pub owner: Owner,
    pub label: Vec<String>,
    pub(crate) socket: SocketLabel,
    pub(crate) sockcreate: SockCreate,
    pub(crate) uncleared: Uncleared,
    pub(crate) relays: Arc<dyn Relays>,
    pub(crate) pull_lock: PullLock,
    baseline: Baseline,
    run: Arc<Anchor>,
    run_path: PathBuf,
    state_path: PathBuf,
    launches: Arc<Anchor>,
    volumes: Anchor,
    host_dirs: Vec<PathBuf>,
}

impl RootfulLayout {
    pub fn open(
        trees: AudienceTrees<'_>,
        owner: Owner,
        label: Vec<String>,
        socket: SocketLabel,
        relays: Arc<dyn Relays>,
        pull_lock: PullLock,
    ) -> Result<RootfulLayout, PlacementError> {
        let uid = owner.uid.to_string();
        let state = traversable_dir(trees.state, &uid)?;
        let run = traversable_dir(trees.run, &uid)?;
        for (at, name) in [
            (&state, IMAGES),
            (&state, PULL_TMP),
            (&run, STORE_RUNROOT),
            (&run, STORE_TMP),
        ] {
            private_dir(at, name)?;
        }
        let (launches, volumes) = (
            private_dir(&state, LAUNCHES)?,
            traversable_dir(&state, VOLUMES)?,
        );
        let state_path = trees.state_path.join(&uid);
        let run_path = trees.run_path.join(&uid);
        let host_dirs = vec![
            trees.state_path.to_path_buf(),
            trees.run_path.to_path_buf(),
            state_path.clone(),
            run_path.clone(),
        ];
        Ok(RootfulLayout {
            audience: trees.audience.to_owned(),
            owner,
            baseline: Baseline::for_helper(owner.uid, owner.gid, label.clone()),
            label,
            socket,
            sockcreate: with_sockcreate,
            uncleared: abort_uncleared,
            relays,
            pull_lock,
            run_path,
            state_path,
            run: Arc::new(run),
            launches: Arc::new(launches),
            volumes,
            host_dirs,
        })
    }

    fn listen(&self, make: &mut dyn FnMut() -> io::Result<OwnedFd>) -> io::Result<OwnedFd> {
        match &self.socket {
            SocketLabel::Context(context) => match (self.sockcreate)(context, make) {
                Ok(made) => Ok(made),
                Err(SockCreateError::Failed(e)) => Err(e),
                Err(uncleared @ SockCreateError::Uncleared(_)) => (self.uncleared)(&uncleared),
            },
            SocketLabel::Unlabeled => make(),
        }
    }
}

fn identity_of(fd: &OwnedFd) -> Option<(u64, u64)> {
    maknae_io::directory_identity(fd.as_fd())
        .ok()
        .map(|id| (id.dev, id.ino))
}

/// Where root's Podman keeps one rootful launch's containers, from the uid's two trees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchStore {
    pub root: PathBuf,
    pub runroot: PathBuf,
    pub tmpdir: PathBuf,
    pub image_store: PathBuf,
}

impl LaunchStore {
    pub fn of(uid_state: &Path, uid_run: &Path, hex: &str) -> LaunchStore {
        let dir = uid_run.join(hex);
        LaunchStore {
            root: uid_state.join(LAUNCHES).join(hex).join(super::conf::ROOT),
            runroot: dir.join(RUNROOT),
            tmpdir: dir.join(TMP_DIR),
            image_store: uid_state.join(IMAGES),
        }
    }
}

impl LaunchLayout for RootfulLayout {
    fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    fn launch_dir(&self, hex: &str) -> PathBuf {
        self.run_path.join(hex)
    }

    fn layout(&self, hex: &str, cgroup_parent: String, confine: PathBuf) -> Layout {
        let dir = self.launch_dir(hex);
        let store = LaunchStore::of(&self.state_path, &self.run_path, hex);
        Layout {
            root: store.root,
            runroot: store.runroot,
            image_store: store.image_store,
            cgroup_parent,
            volumes: self.volumes_dir(),
            empty_file: dir.join(EMPTY_FILE),
            empty_dir: dir.join(EMPTY_DIR),
            conmon_pid: dir.join(CONMON_PID),
            host_dirs: self.host_dirs.clone(),
            confine,
            status: true,
            rootful: Some(Rootful {
                audience: self.audience.clone(),
                tmpdir: store.tmpdir,
                proxy_socket: dir.join(PROXY_SOCKET_FILE),
            }),
        }
    }

    fn cgroup_leaf(&self, hex: &str) -> String {
        hex.to_owned()
    }

    fn launch_limits(&self) -> Option<Limits> {
        Some(LAUNCH_LIMITS)
    }

    fn place(&self, hex: &str) -> Result<LaunchDirs, PlacementError> {
        let run = create_for(&self.run, hex, self.owner)?;
        let state = create(&self.launches, hex)?;
        Ok(LaunchDirs {
            run,
            run_parent: Arc::clone(&self.run),
            state: Some((state, Arc::clone(&self.launches))),
            hex: hex.to_owned(),
        })
    }

    fn store(&self) -> Store {
        Store {
            roots: super::conf::Roots {
                root: self.state_path.join(IMAGES),
                runroot: self.run_path.join(STORE_RUNROOT),
            },
            tmpdir: self.run_path.join(STORE_TMP),
            pull_tmp: self.state_path.join(PULL_TMP),
        }
    }

    fn pull_proxy(&self, upstream: SocketAddrV4, leaf: &mut PullLeaf<'_>) -> io::Result<PullProxy> {
        let listener = std::net::TcpListener::from(self.listen(&mut || {
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map(OwnedFd::from)
        })?);
        let port = listener.local_addr()?.port();
        let leaf = leaf()?;
        Ok(PullProxy {
            addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            relay: Some(self.relays.start(listener.into(), upstream, &*leaf)?),
            cgroup: Some(leaf),
        })
    }

    fn pull_lock(&self) -> Option<&PullLock> {
        Some(&self.pull_lock)
    }

    fn route(&self) -> Route {
        Route::Socket
    }

    fn tool_listener(&self, run: &mut Placement) -> io::Result<OwnedFd> {
        self.listen(&mut || {
            run.add_socket(PROXY_SOCKET_FILE)
                .map_err(|e| io::Error::other(e.to_string()))
        })
    }

    fn tool_relay(
        &self,
        listener: OwnedFd,
        upstream: SocketAddrV4,
        into: &dyn CgroupOps,
    ) -> io::Result<Box<dyn ExecChild>> {
        self.relays.start(listener, upstream, into)
    }

    fn volumes_dir(&self) -> PathBuf {
        self.state_path.join(VOLUMES)
    }

    fn make_volume(&self, rel: &Path) -> Result<(), PlacementError> {
        let parts = parts(rel)?;
        let (leaf, between) = parts.split_last().ok_or(PlacementError::BadDigest)?;
        let mut at: Option<Anchor> = None;
        for part in between {
            let parent = at.as_ref().unwrap_or(&self.volumes);
            at = Some(traversable_dir(parent, part)?);
        }
        owned_dir(at.as_ref().unwrap_or(&self.volumes), leaf, self.owner).map(drop)
    }

    fn workspace_check(&self, signed_path: &Path, fd: &OwnedFd) -> Result<(), RenderRefusal> {
        let now = maknae_io::open_directory_for_delegation(signed_path)
            .map_err(|_| RenderRefusal::Workspace)?;
        match identity_of(&now) {
            Some(id) if Some(id) == identity_of(fd) => Ok(()),
            _ => Err(RenderRefusal::Workspace),
        }
    }

    fn verify_own_mounts(&self, inspected: &Mounts<'_>) -> Result<(), TargetError> {
        let own = std::process::id();
        let id = |pid: u32, path: &Path| inspected.proc.reach(pid, path).ok().map(|r| r.id);
        let proxied = matches!(
            str_param(
                inspected.signed,
                tool_launch::NETWORK_VIA,
                TargetError::Mount
            ),
            Ok(Some(VIA_PROXY))
        );
        if proxied {
            let rootful = inspected
                .layout
                .rootful
                .as_ref()
                .ok_or(TargetError::Mount)?;
            let placed = id(own, &rootful.proxy_socket);
            if placed.is_none() || id(inspected.pid, Path::new(PROXY_SOCKET)) != placed {
                return Err(TargetError::Mount);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::CONTROLLERS;
    use maknae_io::cgroup::{CgroupCall, CgroupOp, RecordingCgroup};

    #[test]
    fn a_uids_launches_share_one_bounded_cgroup_that_holds_no_process() {
        let launches = RecordingCgroup::new("/r.service/launches");
        let uid = uid_cgroup(&launches, 1001).unwrap();
        let at = "/r.service/launches/1001".to_owned();
        assert_eq!(uid.relative(), at);
        assert_eq!(
            launches.calls(),
            [
                CgroupCall::Child(at.clone()),
                CgroupCall::Limit(at.clone(), LAUNCH_LIMITS),
                CgroupCall::Enable(
                    at.clone(),
                    CONTROLLERS.iter().map(|c| (*c).to_owned()).collect()
                ),
            ]
        );
        uid_cgroup(&launches, 1001).unwrap();
        assert_eq!(
            launches
                .calls()
                .iter()
                .filter(|c| **c == CgroupCall::Limit(at.clone(), LAUNCH_LIMITS))
                .count(),
            2
        );
    }

    #[test]
    fn a_uid_cgroup_that_cannot_be_bounded_refuses_and_is_left_in_place() {
        for op in [CgroupOp::Child, CgroupOp::Limit, CgroupOp::Enable] {
            let launches = RecordingCgroup::new("/r.service/launches");
            launches.fail(op);
            assert!(uid_cgroup(&launches, 1001).is_err(), "{op:?}");
            let calls = launches.calls();
            assert!(
                !calls
                    .iter()
                    .any(|c| matches!(c, CgroupCall::RemoveSubtree(_) | CgroupCall::Kill(_))),
                "{op:?}: {calls:?}"
            );
            if op == CgroupOp::Limit {
                assert!(!calls.iter().any(|c| matches!(c, CgroupCall::Enable(..))));
            }
        }
    }
}
