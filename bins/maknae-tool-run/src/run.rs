//! The runner's start (#845): the host checks the rootful helper does not run, the sweep of what
//! a previous run left, and the per-uid pieces each launch's rootful Podman target is built from.
use crate::admit::{Bounded, Gates, Host};
use crate::order::{Caller, Ordered, Targets};
use crate::trust::HostTrust;
use crate::Audience;
use maknae_config::LaunchFile;
use maknae_io::cgroup::CgroupOps;
use maknae_io::placement::{adopt, Owner, Placement, WipeReport};
use maknae_io::program::Program;
use maknae_io::{Anchor, AnchorRequired, StrategyPref};
use maknae_launch::boot::{self, CONTROLLERS};
use maknae_launch::podman::conf::SpawnDirs;
use maknae_launch::podman::layout::{
    relay_context, uid_cgroup, AudienceTrees, LaunchStore, PullLock, Relays, RootfulLayout,
    SocketLabel, KEPT_CLEARED, LAUNCHES_CGROUP, RUNNER_LEAF,
};
use maknae_launch::podman::render::TOOL_RUN_LABEL;
use maknae_launch::podman::runtime::{self, RuntimeRefusal};
use maknae_launch::podman::seam::{Exec, ExecChild, ExecSpec};
use maknae_launch::podman::target::{drained, rm_retried, Podman, PodmanHost, Site};
use maknae_launch::relay::{LISTEN_STDIN, SUBCOMMAND, UPSTREAM};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::net::SocketAddrV4;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

pub const RUN_ROOT: &str = "/run/maknae-tool-run";
pub const PROBE: &str = "probe";
const OWN_CONTEXT: &str = "/proc/self/attr/current";
pub const APPARMOR_ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
pub const RELAY_PROFILE: &str = "maknae-tool-relay";

/// Each uid's one pull lock (Ruling 15).
#[derive(Default)]
pub struct PullLocks(Mutex<BTreeMap<u32, PullLock>>);

impl PullLocks {
    pub fn for_uid(&self, uid: u32) -> PullLock {
        Arc::clone(
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(uid)
                .or_default(),
        )
    }
}

/// The relay's AppArmor profile when AppArmor is enabled on this host, and none otherwise.
pub fn relay_profile(enabled: &Path) -> Result<Option<&'static str>, String> {
    let refused = |e: &dyn std::fmt::Display| format!("{} cannot be read: {e}", enabled.display());
    if !maknae_io::presence(enabled).map_err(|e| refused(&e))? {
        return Ok(None);
    }
    let raw =
        maknae_io::read_kernel_attribute(enabled, maknae_io::TargetRequired::OS_DAC_REGULAR, 16)
            .map_err(|e| refused(&e))?;
    Ok((raw.trim_ascii() == b"Y").then_some(RELAY_PROFILE))
}

/// `setpriv` drops to the caller's uid and gid with no supplementary group, sets the relay's
/// AppArmor profile when there is one, then runs the relay on the listener root bound.
pub fn relay_spec(owner: Owner, upstream: SocketAddrV4, profile: Option<&str>) -> ExecSpec {
    let mut args: Vec<OsString> = vec![
        format!("--reuid={}", owner.uid).into(),
        format!("--regid={}", owner.gid).into(),
        "--clear-groups".into(),
    ];
    args.extend(profile.map(|p| format!("--apparmor-profile={p}").into()));
    args.extend([
        "--".into(),
        Program::MaknaeLaunch.path().into(),
        SUBCOMMAND.into(),
        LISTEN_STDIN.into(),
        UPSTREAM.into(),
        upstream.to_string().into(),
    ]);
    ExecSpec {
        program: Program::Setpriv,
        args,
        env: Vec::new(),
        stdin: None,
        cgroup: None,
    }
}

pub struct SetprivRelays {
    pub exec: Arc<dyn Exec>,
    pub owner: Owner,
    pub profile: Option<&'static str>,
}

/// The child joins `into` before it execs, so nothing it runs is ever outside it.
pub fn spawn_placed(
    exec: &dyn Exec,
    mut spec: ExecSpec,
    stdin: OwnedFd,
    into: &dyn CgroupOps,
) -> io::Result<Box<dyn ExecChild>> {
    spec.cgroup = Some(into.relative().to_owned());
    exec.spawn_reporting_from(spec, stdin)
}

impl Relays for SetprivRelays {
    fn start(
        &self,
        listener: OwnedFd,
        upstream: SocketAddrV4,
        into: &dyn CgroupOps,
    ) -> io::Result<Box<dyn ExecChild>> {
        spawn_placed(
            &*self.exec,
            relay_spec(self.owner, upstream, self.profile),
            listener,
            into,
        )
    }
}

/// The relays' sockets take the relay socket type, in the runner's own user, role and level.
pub fn socket_label(selinux: bool, own: &Path) -> Result<SocketLabel, String> {
    if !selinux {
        return Ok(SocketLabel::Unlabeled);
    }
    let raw =
        maknae_io::read_kernel_attribute(own, maknae_io::TargetRequired::OS_DAC_REGULAR, 4096)
            .map_err(|e| format!("the runner's SELinux context cannot be read: {e}"))?;
    std::str::from_utf8(&raw)
        .ok()
        .and_then(relay_context)
        .map(SocketLabel::Context)
        .ok_or_else(|| "the runner's SELinux context is not <user>:<role>:<type>:<range>".into())
}

fn root_owned() -> AnchorRequired {
    AnchorRequired {
        owner: Some(maknae_io::effective_uid()),
        mode_mask: Some(0o022),
    }
}

/// The audience's two trees, each held from its root.
pub struct Trees {
    pub audience: Audience,
    pub state: Anchor,
    pub state_path: PathBuf,
    pub run: Anchor,
    pub run_path: PathBuf,
}

impl Trees {
    pub fn open(audience: Audience, state_path: &Path, run_path: &Path) -> Result<Trees, String> {
        let open = |path: &Path| {
            maknae_io::open_anchor(path, root_owned(), StrategyPref::Auto)
                .map_err(|e| format!("{} cannot be used: {e}", path.display()))
        };
        Ok(Trees {
            audience,
            state: open(state_path)?,
            state_path: state_path.to_path_buf(),
            run: open(run_path)?,
            run_path: run_path.to_path_buf(),
        })
    }

    fn audience_trees(&self) -> AudienceTrees<'_> {
        AudienceTrees {
            audience: self.audience.name(),
            state: &self.state,
            state_path: &self.state_path,
            run: &self.run,
            run_path: &self.run_path,
        }
    }
}

fn uids(dir: &Path) -> Result<Vec<(u32, PathBuf)>, String> {
    let anchor = maknae_io::open_anchor(dir, root_owned(), StrategyPref::Auto)
        .map_err(|e| format!("{} cannot be swept: {e}", dir.display()))?;
    let entries = anchor
        .enumerate(Path::new(""), None)
        .map_err(|e| format!("{} cannot be listed: {e}", dir.display()))?;
    Ok(entries
        .value
        .into_iter()
        .filter_map(|e| {
            let uid = e.name.to_str()?.parse::<u32>().ok()?;
            Some((uid, dir.join(&e.name)))
        })
        .collect())
}

fn children(dir: &Path) -> Result<(Anchor, Vec<String>), String> {
    let anchor = maknae_io::open_anchor(dir, root_owned(), StrategyPref::Auto)
        .map_err(|e| format!("{} cannot be swept: {e}", dir.display()))?;
    let names = anchor
        .enumerate(Path::new(""), None)
        .map_err(|e| format!("{} cannot be listed: {e}", dir.display()))?
        .value
        .into_iter()
        .filter(|e| e.name != "." && e.name != "..")
        .filter_map(|e| e.name.into_string().ok())
        .collect();
    Ok((anchor, names))
}

/// The launches of one uid whose stores the sweep keeps.
enum Kept {
    None,
    Named(BTreeSet<String>),
    /// The uid's launches could not be listed, so every one of its launch directories is kept.
    All,
}

impl Kept {
    fn holds(&self, name: &str) -> bool {
        match self {
            Kept::None => false,
            Kept::Named(names) => names.contains(name),
            Kept::All => true,
        }
    }
}

/// Podman's records of a launch's containers in its root, which a build before
/// `transient_store` wrote with the tool's environment; zeroed before the root is unlinked.
pub const STATE_RECORDS: [&str; 4] = [
    "root/db.sql",
    "root/bolt_state.db",
    "root/libpod",
    "root/overlay-containers",
];

fn remove_state(mut held: Placement) -> WipeReport {
    let mut failed = held.clear(&STATE_RECORDS).failed;
    failed.extend(held.remove().failed);
    WipeReport {
        failed,
        ..WipeReport::default()
    }
}

/// Clears each child of `dir`; one `kept` holds loses only what [`KEPT_CLEARED`] names.
fn clear_children(
    dir: &Path,
    kept: &Kept,
    clear: fn(Placement) -> WipeReport,
    warnings: &mut Vec<String>,
) {
    let (anchor, names) = match children(dir) {
        Ok(found) => found,
        Err(why) => return warnings.push(why),
    };
    for name in names {
        let at = dir.join(&name);
        match adopt(&anchor, &name) {
            Ok(mut held) => {
                let left = match kept.holds(&name) {
                    true => {
                        let left = held.clear(&KEPT_CLEARED);
                        held.release();
                        left
                    }
                    false => clear(held),
                }
                .failed;
                if !left.is_empty() {
                    warnings.push(format!(
                        "{at:?} was not wholly removed; left: {}",
                        boot::listed(&left)
                    ));
                }
            }
            Err(e) => warnings.push(format!("{at:?} was left: {e}")),
        }
    }
}

fn arg(flag: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(flag);
    arg.push(path);
    arg
}

/// Root's Podman for launch `inv` of the uid whose trees are `uid_state` and `uid_run` removes
/// every container of this audience its store still records.
pub fn rm_spec(
    audience: Audience,
    uid_state: &Path,
    uid_run: &Path,
    inv: &str,
    dirs: &SpawnDirs,
) -> ExecSpec {
    let store = LaunchStore::of(uid_state, uid_run, inv);
    let mut args = vec![
        arg("--root=", &store.root),
        arg("--runroot=", &store.runroot),
        arg("--tmpdir=", &store.tmpdir),
        arg("--storage-opt=additionalimagestore=", &store.image_store),
    ];
    args.extend(
        [
            "--cgroup-manager=cgroupfs",
            "--events-backend=none",
            "rm",
            "--force",
            "--time=0",
            "--filter",
        ]
        .map(OsString::from),
    );
    args.push(format!("label={TOOL_RUN_LABEL}={}", audience.name()).into());
    ExecSpec {
        program: Program::Podman,
        args,
        env: maknae_launch::podman::conf::spawn_env(dirs),
        stdin: None,
        cgroup: None,
    }
}

/// Kills and removes each uid's cgroup a previous run left in the launches cgroup, has root's
/// Podman forget each launch's containers, then unlinks the per-launch state and zeroes and
/// unlinks every runtime directory under each uid. A launch whose containers Podman did not
/// forget keeps its store for the next start, losing only what was placed for its tool.
/// Only this audience's trees are walked, and only root-owned directories in them.
pub async fn sweep(
    exec: &dyn Exec,
    launches: &dyn CgroupOps,
    trees: &Trees,
    dirs: &SpawnDirs,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut stray = Vec::new();
    match launches.children() {
        Ok(names) => {
            for name in names {
                match launches.child(&name) {
                    Ok(cgroup) => stray.push(cgroup),
                    Err(e) => warnings.push(format!("the stray cgroup {name} cannot be held: {e}")),
                }
            }
        }
        Err(e) => warnings.push(format!("the launches cgroup cannot be listed: {e}")),
    }
    for cgroup in &stray {
        if let Err(e) = cgroup.kill() {
            warnings.push(format!(
                "the stray cgroup {} cannot be killed: {e}",
                cgroup.relative()
            ));
        }
    }
    let killed: Vec<&dyn CgroupOps> = stray.iter().map(|c| &**c).collect();
    drained(&killed).await;
    let mut kept: BTreeMap<u32, Kept> = BTreeMap::new();
    let (state_uids, state_listed) = match uids(&trees.state_path) {
        Ok(found) => (found, true),
        Err(why) => {
            warnings.push(why);
            (Vec::new(), false)
        }
    };
    for (uid, uid_state) in state_uids {
        let uid_run = trees.run_path.join(uid.to_string());
        let launches_dir = uid_state.join(boot::LAUNCHES);
        let names = match children(&launches_dir) {
            Ok((_, names)) => names,
            Err(why) => {
                warnings.push(why);
                kept.insert(uid, Kept::All);
                continue;
            }
        };
        let mut uid_kept = BTreeSet::new();
        for inv in &names {
            let rm = rm_spec(trees.audience, &uid_state, &uid_run, inv, dirs);
            if let Err(failed) = rm_retried(exec, rm).await {
                warnings.push(format!(
                    "podman rm for {launches_dir:?}/{inv} {failed}; its store is kept for the next \
                     start"
                ));
                uid_kept.insert(inv.clone());
            }
        }
        clear_children(
            &launches_dir,
            &Kept::Named(uid_kept.clone()),
            remove_state,
            &mut warnings,
        );
        kept.insert(uid, Kept::Named(uid_kept));
    }
    match uids(&trees.run_path) {
        Ok(run_uids) => {
            for (uid, uid_run) in run_uids {
                let uid_kept = kept.remove(&uid).unwrap_or(match state_listed {
                    true => Kept::None,
                    false => Kept::All,
                });
                clear_children(&uid_run, &uid_kept, Placement::wipe, &mut warnings);
            }
        }
        Err(why) => warnings.push(why),
    }
    for cgroup in &stray {
        if let Err(e) = cgroup.remove_subtree() {
            warnings.push(format!(
                "the stray cgroup {} cannot be removed: {e}",
                cgroup.relative()
            ));
        }
    }
    warnings
}

/// The host facts the runner checks at start, each against `root_owner` from `keys_from` down.
pub struct Checks<'a> {
    pub exec: &'a dyn Exec,
    pub euid: u32,
    pub own: &'a dyn CgroupOps,
    pub site: &'a LaunchFile,
    pub root_owner: u32,
    pub keys_from: &'a Path,
    pub drop_ins: &'a Path,
    pub pause: &'a [PathBuf],
    pub tmpfs: fn(&Anchor) -> io::Result<bool>,
}

/// What the rootful helper does not check (A8): the runtime paths, the cgroup and its
/// delegation, Podman's version and mode, catatonit and the site keys; then the sweep. The
/// launches cgroup every launch's is made under is returned.
pub async fn prepare(
    checks: &Checks<'_>,
    trees: &Trees,
) -> Result<(Box<dyn CgroupOps>, Vec<String>), String> {
    let refused = |e: RuntimeRefusal| e.to_string();
    let site = checks.site;
    runtime::runtime_paths(&site.runtime, checks.root_owner, checks.keys_from).map_err(refused)?;
    boot::no_swap(checks.own).map_err(|e| match e {
        boot::Swap::Shown(shown) => format!(
            "the runner's unit lets what it writes swap (memory.swap.max is {shown:?}); its unit \
             sets MemorySwapMax=0, which this host's systemd or kernel did not apply"
        ),
        boot::Swap::Unread(e) => format!(
            "the runner's unit's memory.swap.max cannot be read ({e}); without swap accounting \
             nothing shows that what the runner writes cannot swap"
        ),
    })?;
    let run = trees.run_path.display();
    match (checks.tmpfs)(&trees.run) {
        Ok(true) => {}
        Ok(false) => {
            return Err(format!(
                "{run} is not on tmpfs, so what is placed there could reach disk"
            ))
        }
        Err(e) => return Err(format!("{run} cannot be checked for tmpfs: {e}")),
    }
    boot::cgroups_beside(checks.own, RUNNER_LEAF).map_err(|e| e.to_string())?;
    let launches = checks
        .own
        .child(LAUNCHES_CGROUP)
        .and_then(|launches| launches.enable_controllers(&CONTROLLERS).map(|()| launches))
        .map_err(|e| boot::BootError::Cgroup(e).to_string())?;
    let made = boot::probe_dir(&trees.run, &site.runtime).map_err(|e| e.to_string())?;
    let drop_ins = runtime::DropIns {
        dir: checks.drop_ins,
        owner: checks.root_owner,
    };
    let mut facts = maknae_launch::podman::probe::probe_rootful(
        checks.exec,
        &made.dirs,
        &made.roots,
        &made.dirs.tmp,
        &drop_ins,
        runtime::cosign_probed(&site.images),
    )
    .await
    .map_err(|e| refused(e.into()))?;
    facts.euid = checks.euid;
    let mut warnings: Vec<String> = runtime::check_rootful(&facts, site)
        .map_err(refused)?
        .iter()
        .map(ToString::to_string)
        .collect();
    runtime::pause_binary(true, checks.pause, checks.root_owner, checks.keys_from)
        .map_err(refused)?;
    runtime::site_keys(&site.images.keys, checks.root_owner, checks.keys_from).map_err(refused)?;
    warnings.extend(sweep(checks.exec, &*launches, trees, &made.dirs).await);
    let left = made.held.wipe().failed;
    if !left.is_empty() {
        warnings.push(format!(
            "the runtime probe's directory was not wholly removed; left: {}",
            boot::listed(&left)
        ));
    }
    Ok((launches, warnings))
}

/// `host` with its launches made beneath `uid`'s bounded cgroup.
pub fn for_uid(host: &PodmanHost, uid: u32) -> Result<PodmanHost, String> {
    let made = uid_cgroup(&*host.cgroup, uid)
        .map_err(|e| format!("uid {uid}'s launches cgroup cannot be bounded: {e}"))?;
    Ok(PodmanHost {
        cgroup: Arc::from(made),
        ..host.clone()
    })
}

/// Each caller's launches run in its own trees, as its uid, under the label its helper's
/// context gives them.
pub fn targets(
    host: PodmanHost,
    trees: Arc<Trees>,
    socket: SocketLabel,
    site: Arc<dyn Fn() -> Site + Send + Sync>,
    locks: Arc<PullLocks>,
    profile: Option<&'static str>,
) -> Targets {
    Arc::new(move |caller: &Caller| {
        let owner = Owner {
            uid: caller.uid,
            gid: caller.gid,
        };
        let relays = Arc::new(SetprivRelays {
            exec: Arc::clone(&host.exec),
            owner,
            profile,
        });
        let layout = RootfulLayout::open(
            trees.audience_trees(),
            owner,
            caller.label.clone(),
            socket.clone(),
            relays,
            locks.for_uid(caller.uid),
        )
        .map_err(|e| e.to_string())?;
        Ok(
            Arc::new(Podman::on(for_uid(&host, caller.uid)?, layout, site()))
                as Arc<dyn maknae_launch::target::Target>,
        )
    })
}

pub const CA_FILES: [&str; 2] = ["tls/maknae-root-ca.crt", "tls/maknae-int-ca.crt"];

/// The CA pin, each file `owner`'s from `from` down with nothing on the way another may write.
pub fn trust_bundle(
    ca_dir: &Path,
    owner: u32,
    from: &Path,
) -> Result<Arc<maknae_vault::TrustBundle>, String> {
    for file in CA_FILES {
        let path = ca_dir.join(file);
        maknae_io::root_owned_target_from(from, &path, owner, maknae_io::Kind::File)
            .map_err(|e| format!("the CA pin {} cannot be trusted: {e}", path.display()))?;
    }
    let ca = maknae_vault::load_ca_pin(ca_dir).map_err(|e| e.to_string())?;
    maknae_vault::TrustBundle::from_pins(&[&ca]).map_err(|e| e.to_string())
}

/// The uid every launch's pulls must reach the proxy as.
pub fn proxy_uid(lookup: impl FnOnce(&str) -> io::Result<Option<u32>>) -> Result<u32, String> {
    let account = maknae_io::MAKNAE_PROXY_ACCOUNT;
    match lookup(account) {
        Ok(Some(uid)) => Ok(uid),
        Ok(None) => Err(format!(
            "the account {account} does not exist; every launch pulls through maknae-proxy"
        )),
        Err(e) => Err(format!("the account {account} could not be looked up: {e}")),
    }
}

/// The runner serves only a host whose `launch.yaml` sets `runtime.mode: rootful`; on any other
/// a connection must not start a root runtime.
pub fn rootful_only(site: &LaunchFile, file: &Path) -> Result<(), String> {
    match site.mode {
        maknae_config::RuntimeMode::Rootful => Ok(()),
        maknae_config::RuntimeMode::Rootless => Err(format!(
            "runtime.mode in {} is rootless; the runner serves only a host set to rootful",
            file.display()
        )),
    }
}

/// Reads what the runner trusts, checks the host and serves its sockets until one fails.
pub fn main(
    args: impl IntoIterator<Item = String>,
    etc: &Path,
) -> Result<std::convert::Infallible, String> {
    let audience = crate::parse_args(args)?;
    let (trust, document) = crate::trust::host_config(etc)?;
    start(audience, trust, document)
}

/// Runs the runner for `audience` until one of its sockets fails.
pub fn start(
    audience: Audience,
    trust: HostTrust,
    document: maknae_config::Document,
) -> Result<std::convert::Infallible, String> {
    use maknae_launch::podman::exec::{HostExec, HostProc};
    use maknae_launch::podman::render::CONFINE_BINARY;
    use maknae_launch::podman::runtime::{CATATONIT, REGISTRY_DROP_INS, SITE_KEYS_FROM};
    use maknae_launch::podman::target::Site;

    maknae_io::deny_core_dumps().map_err(|e| format!("core dumps cannot be denied: {e}"))?;
    maknae_crypto::init().map_err(|e| maknae_vault::crypto_refusal_message(&e))?;
    if maknae_io::effective_uid() != 0 {
        return Err(RuntimeRefusal::RunnerNotRoot.to_string());
    }
    let site_file = Path::new(maknae_config::LAUNCH_DIR).join(maknae_config::LAUNCH_FILE);
    let site = maknae_config::load_launch_file_if_present(&site_file).map_err(|e| e.to_string())?;
    let existed = site.is_some();
    let site = site.unwrap_or_default();
    rootful_only(&site, &site_file)?;
    let proxy_uid = proxy_uid(|name| {
        maknae_io::user_by_name(name)
            .map(|user| user.map(|user| user.uid.as_raw()))
            .map_err(io::Error::from)
    })?;
    let bundle = trust_bundle(&trust.ca_dir, 0, Path::new("/"))?;
    let selinux =
        boot::selinux(Path::new(maknae_io::SELINUX_ENFORCE)).map_err(|e| e.to_string())?;
    let socket = socket_label(selinux, Path::new(OWN_CONTEXT))?;
    let profile = relay_profile(Path::new(APPARMOR_ENABLED))?;
    let own =
        maknae_io::cgroup::Cgroupfs::own().map_err(|e| boot::BootError::Cgroup(e).to_string())?;
    let trees = Arc::new(Trees::open(
        audience,
        &audience.state_root(),
        &Path::new(RUN_ROOT).join(audience.name()),
    )?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let pause = CATATONIT.map(PathBuf::from);
    let checks = Checks {
        exec: &HostExec,
        euid: maknae_io::effective_uid(),
        own: &own,
        site: &site,
        root_owner: 0,
        keys_from: Path::new(SITE_KEYS_FROM),
        drop_ins: Path::new(REGISTRY_DROP_INS),
        pause: &pause,
        tmpfs: maknae_io::is_tmpfs,
    };
    let (launches, warnings) = runtime.block_on(prepare(&checks, &trees))?;
    for warning in warnings {
        eprintln!("maknae-tool-run: warning: {warning}");
    }
    let host = PodmanHost {
        exec: Arc::new(HostExec),
        proc: Arc::new(HostProc),
        cgroup: Arc::from(launches),
        runtime: site.runtime.clone(),
        drop_ins: REGISTRY_DROP_INS.into(),
        root_owner: 0,
        keys_from: SITE_KEYS_FROM.into(),
        proxy_uid,
        listener_owner: maknae_io::tcp_owner::listener_owner_uid,
        say: |line| eprintln!("{line}"),
        confine: CONFINE_BINARY.into(),
        landlock_abi: maknae_io::landlock_abi,
    };
    let gates = Arc::new(Gates::new(
        &audience.state_root(),
        bundle,
        &trust.trust_domain,
        boot::system_clock(),
    ));
    let say: maknae_launch_gate::ordered::Say = Arc::new(|line: &str| eprintln!("{line}"));
    let ordered = Ordered {
        audience,
        identity: Bounded::new(Arc::new(Host {
            etc: trust.ca_dir.clone(),
        })),
        gates: Arc::clone(&gates),
        targets: targets(
            host,
            trees,
            socket,
            Arc::new(move || Site::file(site_file.clone(), existed)),
            Arc::default(),
            profile,
        ),
        label: crate::order::label(selinux, audience),
        say: Arc::clone(&say),
    };
    let held = held_store(&audience.state_root(), &say)?;
    let kernel_uid = kernel_uid(|name| {
        maknae_io::user_by_name(name)
            .map(|user| user.map(|user| user.uid.as_raw()))
            .map_err(io::Error::from)
    })?;
    let kernel = maknae_vault::KernelOnly::for_host(kernel_uid)
        .map_err(|e| format!("whether SELinux enforces cannot be read: {e}"))?;
    let control = maknae_vault::load_ca_pin(&trust.ca_dir)
        .and_then(|ca| maknae_vault::ControlTrust::from_pin(&ca))
        .map_err(|e| e.to_string())?;
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let mut fds = listenfd::ListenFd::from_env();
    let (order, relay) = crate::serve::inherited(names.as_deref(), |n| fds.take_unix_listener(n))?;
    let server = maknae_launch_gate::ordered::OrderServer::new(
        Arc::new(ordered),
        kernel,
        held,
        Arc::new(maknae_io::RamLocks::process().clone()),
        say,
        maknae_launch_gate::ordered::relay_peer(),
        maknae_launch_gate::ordered::ORDER_IO_WITHIN,
    );
    let served = runtime.block_on(async move {
        let client = maknae_vault::PlaneClient::for_member(
            &document,
            &trust.ca_dir,
            maknae_vault::Member::Runner(audience.member()),
        )
        .map_err(|e| e.to_string())?;
        let served = serve_as(&client, server, order, relay, control, &trust, gates).await;
        let _ = client.shutdown().await;
        served
    })?;
    Err(served)
}

/// Logs in, attaches the member's leaf to the order socket and serves until a socket or the
/// leaf's supervisor fails.
async fn serve_as(
    client: &maknae_vault::PlaneClient,
    server: Arc<maknae_launch_gate::ordered::OrderServer>,
    order: OwnedFd,
    relay: std::os::unix::net::UnixListener,
    control: Arc<maknae_vault::ControlTrust>,
    trust: &HostTrust,
    gates: Arc<Gates>,
) -> Result<String, String> {
    client.mint().await.map_err(|e| e.to_string())?;
    let supervisor = client.spawn_supervisor();
    let identity = maknae_vault::ServerIdentity::attach(client).map_err(|e| e.to_string())?;
    let order = order_listener(order, identity, control, &trust.trust_domain)?;
    relay.set_nonblocking(true).map_err(|e| e.to_string())?;
    let relay = tokio::net::UnixListener::from_std(relay).map_err(|e| e.to_string())?;
    maknae_launch::notify::ready(std::env::var_os("NOTIFY_SOCKET"))
        .map_err(|e| format!("systemd cannot be told the runner is ready: {e}"))?;
    let served = tokio::select! {
        why = crate::serve::serve(server, order, relay, gates) => why,
        ended = supervisor => match ended {
            Ok(e) => format!("the runner's Vault identity lapsed: {e}"),
            Err(e) => format!("the runner's Vault supervisor ended: {e}"),
        },
    };
    Ok(served)
}

/// The order socket, serving `identity` over the control plane to the kernel's leaf alone.
pub fn order_listener(
    fd: OwnedFd,
    identity: Arc<maknae_vault::ServerIdentity>,
    control: Arc<maknae_vault::ControlTrust>,
    trust_domain: &str,
) -> Result<maknae_vault::PlaneListener, String> {
    maknae_vault::PlaneListener::control_from_inherited(
        fd,
        identity,
        control,
        maknae_vault::SanRule::for_plane(maknae_vault::Plane::Kernel, trust_domain),
    )
    .map_err(|e| e.to_string())
}

/// The uid the order socket's one peer, `maknaed`, runs as.
pub fn kernel_uid(lookup: impl FnOnce(&str) -> io::Result<Option<u32>>) -> Result<u32, String> {
    let account = maknae_io::MAKNAE_DAEMON_ACCOUNTS[0];
    match lookup(account) {
        Ok(Some(uid)) => Ok(uid),
        Ok(None) => Err(format!(
            "the account {account} does not exist; the runner serves only maknaed"
        )),
        Err(e) => Err(format!("the account {account} could not be looked up: {e}")),
    }
}

pub const HELD_DIR: &str = "held";

/// The held-output store under the audience's state root, private to the runner.
pub fn held_store(
    state_root: &Path,
    say: &maknae_launch_gate::ordered::Say,
) -> Result<Arc<maknae_launch_gate::held::HeldStore>, String> {
    let root = maknae_io::open_anchor(state_root, root_owned(), StrategyPref::Auto)
        .map_err(|e| format!("{} cannot be used: {e}", state_root.display()))?;
    let dir = maknae_io::placement::private_dir(&root, HELD_DIR)
        .map_err(|e| format!("{}/{HELD_DIR} cannot be made: {e}", state_root.display()))?;
    let said = Arc::clone(say);
    maknae_launch_gate::held::HeldStore::open(
        dir,
        boot::system_clock(),
        Arc::new(move |line: &str| said(line)),
    )
    .map(Arc::new)
    .map_err(|e| format!("{}/{HELD_DIR} cannot be read: {e}", state_root.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_io::cgroup::{CgroupCall, CgroupOp, RecordingCgroup};
    use maknae_launch::podman::layout::LAUNCH_LIMITS;
    use maknae_launch::podman::seam::{ExecOutput, RecordingExec, FAKE_PID};
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    const ANN: u32 = 4_100_000_101;
    const INFO: &[u8] = br#"{"host":{"cgroupVersion":"v2","security":{"rootless":false,"seccompEnabled":true,"seccompProfilePath":"/usr/share/containers/seccomp.json","selinuxEnabled":true,"apparmorEnabled":false},"idMappings":{}}}"#;
    const UNIT: &str = "system.slice/maknae-tool-run.service";
    const INV: &str = "0a1b2c3d";

    fn dir(path: &Path, mode: u32) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn base() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let at = t.path().canonicalize().unwrap();
        dir(&at, 0o755);
        (t, at)
    }

    fn listener() -> OwnedFd {
        OwnedFd::from(std::net::TcpListener::bind("127.0.0.1:0").unwrap())
    }

    fn owner() -> Owner {
        Owner {
            uid: ANN,
            gid: ANN + 7,
        }
    }

    #[test]
    fn the_relay_is_started_as_the_peer_uid() {
        let upstream: SocketAddrV4 = "127.0.0.1:3128".parse().unwrap();
        let spec = relay_spec(owner(), upstream, None);
        assert_eq!(spec.program, Program::Setpriv);
        assert_eq!(
            spec.args,
            [
                "--reuid=4100000101",
                "--regid=4100000108",
                "--clear-groups",
                "--",
                "/usr/bin/maknae-launch",
                "relay",
                "--listen-stdin",
                "--upstream",
                "127.0.0.1:3128",
            ]
            .map(OsString::from)
        );
        assert!(spec.env.is_empty() && spec.stdin.is_none());

        let exec = Arc::new(answering());
        let relays = SetprivRelays {
            exec: Arc::clone(&exec) as Arc<dyn Exec>,
            owner: owner(),
            profile: None,
        };
        let leaf = RecordingCgroup::new(&format!("{UNIT}/launches/{INV}/relay"));
        let relay = relays.start(listener(), upstream, &leaf).unwrap();
        assert_eq!(relay.pid(), Some(FAKE_PID));
        assert_eq!(exec.stdins().len(), 1);
        assert_eq!(
            exec.calls()[0].cgroup.as_deref(),
            Some(format!("{UNIT}/launches/{INV}/relay").as_str()),
            "the relay joins its leaf before it execs"
        );
        assert_eq!(leaf.calls(), [], "nothing is moved after it starts");
        assert_eq!(exec.kills(), 0);
    }

    #[test]
    fn under_apparmor_the_relay_is_started_in_its_profile() {
        let upstream: SocketAddrV4 = "127.0.0.1:3128".parse().unwrap();
        let exec = Arc::new(answering());
        let relays = SetprivRelays {
            exec: Arc::clone(&exec) as Arc<dyn Exec>,
            owner: owner(),
            profile: Some(RELAY_PROFILE),
        };
        let leaf = RecordingCgroup::new("relay");
        relays.start(listener(), upstream, &leaf).unwrap();
        let spawned = exec.calls();
        assert_eq!(spawned.len(), 1);
        assert_eq!(
            spawned[0].args,
            [
                "--reuid=4100000101",
                "--regid=4100000108",
                "--clear-groups",
                "--apparmor-profile=maknae-tool-relay",
                "--",
                "/usr/bin/maknae-launch",
                "relay",
                "--listen-stdin",
                "--upstream",
                "127.0.0.1:3128",
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn the_relay_has_a_profile_only_where_apparmor_is_enabled() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let enabled = dir.path().join("enabled");
        assert_eq!(relay_profile(&enabled), Ok(None));
        for (text, want) in [
            ("Y\n", Some(RELAY_PROFILE)),
            ("Y", Some(RELAY_PROFILE)),
            ("N\n", None),
            ("", None),
            ("YY\n", None),
        ] {
            std::fs::write(&enabled, text).unwrap();
            assert_eq!(relay_profile(&enabled), Ok(want), "{text:?}");
        }
        assert_eq!(APPARMOR_ENABLED, "/sys/module/apparmor/parameters/enabled");
        let profile = include_str!("../../../packaging/launch/deb/apparmor/maknae-tool-relay");
        assert!(profile
            .lines()
            .any(|l| l == format!("profile {RELAY_PROFILE} flags=(enforce) {{")));
        assert!(relay_profile(Path::new("relative/enabled")).is_err());
    }

    #[test]
    fn the_relay_socket_takes_the_runners_user_role_and_level() {
        let (_t, at) = base();
        assert_eq!(
            socket_label(false, &at.join("absent")),
            Ok(SocketLabel::Unlabeled)
        );
        let own = at.join("current");
        std::fs::write(&own, b"system_u:system_r:maknae_tool_run_t:s0\0").unwrap();
        assert_eq!(
            socket_label(true, &own),
            Ok(SocketLabel::Context(
                "system_u:system_r:maknae_tool_relay_sock_t:s0".into()
            ))
        );
        std::fs::write(&own, b"unlabeled").unwrap();
        assert_eq!(
            socket_label(true, &own),
            Err("the runner's SELinux context is not <user>:<role>:<type>:<range>".into())
        );
        let unread = socket_label(true, &at.join("absent")).unwrap_err();
        assert!(
            unread.starts_with("the runner's SELinux context cannot be read: "),
            "{unread}"
        );
    }

    #[tokio::test]
    async fn the_order_socket_serves_its_identity_to_the_kernel_alone() {
        use crate::tests::fixture::{DOMAIN, KEY};
        use maknae_crypto::rcgen::PKCS_ML_DSA_87;
        use maknae_vault::{
            Audience, ControlTrust, Plane, PlaneConnector, SanRule, ServerIdentity,
        };
        maknae_crypto::init().unwrap();
        let root = maknae_vault::test_pki::TestCa::new(KEY);
        let int = root.intermediate("maknae-int", &PKCS_ML_DSA_87);
        let trust = ControlTrust::from_pin(&root.pin_over(&int)).unwrap();
        let (chain, key) = int.leaf_der(
            &Plane::Runner(Audience::People).uri_san(DOMAIN),
            &PKCS_ML_DSA_87,
        );
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("order");
        let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = Arc::new(
            order_listener(
                fd,
                ServerIdentity::from_leaf_for_test(chain, key),
                Arc::clone(&trust),
                DOMAIN,
            )
            .unwrap(),
        );
        let served = tokio::spawn(async move {
            let mut admitted = Vec::new();
            for _ in 0..3 {
                let (raw, creds) = listener.accept_raw().await.unwrap();
                let done = listener
                    .finish_handshake(raw, creds, Duration::from_secs(5))
                    .await;
                admitted.push(done.is_ok());
            }
            admitted
        });
        let dial = |san: String, expect: Plane| {
            let (chain, key) = int.leaf_der(&san, &PKCS_ML_DSA_87);
            PlaneConnector::connect_control_as_for_test(
                &path,
                chain,
                key,
                &trust,
                SanRule::for_plane(expect, DOMAIN),
            )
        };
        let people = Plane::Runner(Audience::People);
        let kernel = dial(Plane::Kernel.uri_san(DOMAIN), people).await;
        assert!(kernel.is_ok(), "the kernel is served the runner's identity");
        let other = dial(Plane::Runner(Audience::Agents).uri_san(DOMAIN), people).await;
        let elsewhere = dial(
            Plane::Kernel.uri_san(DOMAIN),
            Plane::Runner(Audience::Agents),
        )
        .await;
        assert!(
            elsewhere.is_err(),
            "the identity served is the one attached"
        );
        let admitted = tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .unwrap()
            .unwrap();
        drop(other);
        assert_eq!(
            admitted[..2],
            [true, false],
            "only the kernel's leaf is admitted"
        );
    }

    #[test]
    fn the_order_sockets_one_peer_is_maknaeds_account() {
        assert_eq!(
            kernel_uid(|name| Ok((name == "_maknae").then_some(977))),
            Ok(977)
        );
        let absent = kernel_uid(|_| Ok(None)).unwrap_err();
        assert!(absent.contains("_maknae does not exist"), "{absent}");
        let failed = kernel_uid(|_| Err(io::Error::other("sentinel-874-nss"))).unwrap_err();
        assert!(failed.contains("sentinel-874-nss"), "{failed}");
    }

    #[test]
    fn the_held_store_is_private_beneath_the_audience_state_root() {
        let (_t, at) = base();
        let state = at.join("state");
        dir(&state, 0o755);
        let said: maknae_launch_gate::ordered::Say = Arc::new(|_: &str| {});
        held_store(&state, &said).unwrap();
        let mode = std::fs::metadata(state.join(HELD_DIR))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(
            held_store(&state, &said).is_ok(),
            "an existing store reopens"
        );
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(held_store(&state, &said).is_err());
    }

    #[test]
    fn each_uid_has_one_pull_lock() {
        let locks = PullLocks::default();
        assert!(Arc::ptr_eq(&locks.for_uid(ANN), &locks.for_uid(ANN)));
        assert!(!Arc::ptr_eq(&locks.for_uid(ANN), &locks.for_uid(ANN + 1)));
    }

    #[test]
    fn the_proxy_uid_is_its_accounts() {
        assert_eq!(proxy_uid(|_| Ok(Some(990))), Ok(990));
        let asked = std::cell::Cell::new(String::new());
        let _ = proxy_uid(|name| {
            asked.set(name.to_owned());
            Ok(Some(1))
        });
        assert_eq!(asked.take(), maknae_io::MAKNAE_PROXY_ACCOUNT);
        assert_eq!(
            proxy_uid(|_| Ok(None)),
            Err(format!(
                "the account {} does not exist; every launch pulls through maknae-proxy",
                maknae_io::MAKNAE_PROXY_ACCOUNT
            ))
        );
        assert_eq!(
            proxy_uid(|_| Err(io::Error::other("sentinel-845-nss"))),
            Err(format!(
                "the account {} could not be looked up: sentinel-845-nss",
                maknae_io::MAKNAE_PROXY_ACCOUNT
            ))
        );
    }

    #[test]
    fn the_ca_pin_must_be_its_owners_all_the_way_down() {
        let (_t, at) = base();
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let tls = at.join("etc/tls");
        dir(&at.join("etc"), 0o755);
        dir(&tls, 0o755);
        for file in CA_FILES {
            let pin = at.join("etc").join(file);
            std::fs::write(&pin, ca.pem()).unwrap();
            std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let me = maknae_io::effective_uid();
        assert!(trust_bundle(&at.join("etc"), me, &at).is_ok());
        let other = trust_bundle(&at.join("etc"), me + 1, &at).err().unwrap();
        assert!(
            other.starts_with(&format!(
                "the CA pin {} cannot be trusted: ",
                tls.join("maknae-root-ca.crt").display()
            )),
            "{other}"
        );
        std::fs::set_permissions(
            tls.join("maknae-int-ca.crt"),
            std::fs::Permissions::from_mode(0o664),
        )
        .unwrap();
        let writable = trust_bundle(&at.join("etc"), me, &at).err().unwrap();
        assert!(
            writable.starts_with(&format!(
                "the CA pin {} cannot be trusted: ",
                tls.join("maknae-int-ca.crt").display()
            )),
            "{writable}"
        );
        std::fs::set_permissions(
            tls.join("maknae-int-ca.crt"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::write(tls.join("maknae-int-ca.crt"), b"not a pem").unwrap();
        assert!(trust_bundle(&at.join("etc"), me, &at).is_err());
    }

    struct Planted {
        _t: tempfile::TempDir,
        at: PathBuf,
        state: PathBuf,
        run: PathBuf,
    }

    /// A previous run's launch `INV` for `ANN` in each audience, and the uid's kept trees.
    fn planted() -> Planted {
        let (t, at) = base();
        let (state, run) = (at.join("state"), at.join("run"));
        for aud in ["people", "agents"] {
            let uid_state = state.join(aud).join(ANN.to_string());
            let uid_run = run.join(aud).join(ANN.to_string());
            for d in [&state, &run, &state.join(aud), &run.join(aud)] {
                dir(d, 0o755);
            }
            dir(&uid_state, 0o711);
            dir(&uid_run, 0o711);
            dir(&uid_state.join("launches"), 0o700);
            dir(
                &uid_state.join("launches").join(INV).join("root/overlay"),
                0o700,
            );
            dir(&uid_state.join("images"), 0o700);
            std::fs::write(uid_state.join("images/kept"), b"kept").unwrap();
            dir(&uid_run.join(INV).join("runroot"), 0o700);
            std::fs::write(uid_run.join(INV).join("env"), b"GH_TOKEN=sentinel-845").unwrap();
            dir(&uid_run.join("store-runroot"), 0o700);
            dir(&run.join(aud).join(PROBE), 0o700);
        }
        Planted {
            _t: t,
            at,
            state,
            run,
        }
    }

    impl Planted {
        fn trees(&self, audience: Audience) -> Trees {
            Trees::open(
                audience,
                &self.state.join(audience.name()),
                &self.run.join(audience.name()),
            )
            .unwrap()
        }

        fn uid_state(&self, aud: &str) -> PathBuf {
            self.state.join(aud).join(ANN.to_string())
        }

        fn uid_run(&self, aud: &str) -> PathBuf {
            self.run.join(aud).join(ANN.to_string())
        }
    }

    fn answering() -> RecordingExec {
        RecordingExec::new(|spec| {
            let out = |b: &[u8]| {
                Ok(ExecOutput {
                    code: Some(0),
                    stdout: b.to_vec(),
                    stderr: Vec::new(),
                })
            };
            match (
                spec.program,
                spec.args.iter().any(|a| a == "version"),
                spec.args.iter().any(|a| a == "info"),
            ) {
                (Program::Cosign, _, _) => out(br#"{"gitVersion":"v3.1.6"}"#),
                (_, true, _) => out(br#"{"Client":{"Version":"5.8.2"}}"#),
                (_, _, true) => out(INFO),
                _ => out(b""),
            }
        })
    }

    fn dirs() -> SpawnDirs {
        SpawnDirs {
            config: "/probe/config".into(),
            runtime: "/probe/xdg".into(),
            tmp: "/probe/tmp".into(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweep_removes_leftover_containers_and_directories() {
        let p = planted();
        let exec = answering();
        let launches = RecordingCgroup::new(&format!("{UNIT}/launches"));
        launches.set_children(&[&ANN.to_string()]);
        let warnings = sweep(&exec, &launches, &p.trees(Audience::People), &dirs()).await;
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            exec.calls(),
            [rm_spec(
                Audience::People,
                &p.uid_state("people"),
                &p.uid_run("people"),
                INV,
                &dirs()
            )]
        );
        let rm = &exec.calls()[0];
        let at = |rel: &str| OsString::from(format!("{}", p.at.join(rel).display()));
        let flag = |name: &str, rel: &str| {
            let mut f = OsString::from(name);
            f.push(at(rel));
            f
        };
        assert_eq!(
            rm.args,
            [
                flag(
                    "--root=",
                    &format!("state/people/{ANN}/launches/{INV}/root")
                ),
                flag("--runroot=", &format!("run/people/{ANN}/{INV}/runroot")),
                flag("--tmpdir=", &format!("run/people/{ANN}/{INV}/tmp")),
                flag(
                    "--storage-opt=additionalimagestore=",
                    &format!("state/people/{ANN}/images")
                ),
                "--cgroup-manager=cgroupfs".into(),
                "--events-backend=none".into(),
                "rm".into(),
                "--force".into(),
                "--time=0".into(),
                "--filter".into(),
                "label=maknae.tool-run=people".into(),
            ]
        );
        assert_eq!(rm.env, maknae_launch::podman::conf::spawn_env(&dirs()));
        assert!(!p.uid_state("people").join("launches").join(INV).exists());
        assert!(p.uid_state("people").join("launches").exists());
        assert!(!p.uid_run("people").join(INV).exists());
        assert!(!p.uid_run("people").join("store-runroot").exists());
        assert!(p.uid_state("people").join("images/kept").exists());
        assert!(p.run.join("people").join(PROBE).exists());
        let calls = launches.calls();
        let stray = format!("{UNIT}/launches/{ANN}");
        let kill = calls
            .iter()
            .position(|c| *c == CgroupCall::Kill(stray.clone()));
        let removed = calls
            .iter()
            .position(|c| *c == CgroupCall::RemoveSubtree(stray.clone()));
        assert!(kill.unwrap() < removed.unwrap(), "{calls:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_agents_sweep_leaves_a_people_launch_running() {
        let p = planted();
        let exec = answering();
        let launches = RecordingCgroup::new("system.slice/maknae-tool-run-agent.service/launches");
        let warnings = sweep(&exec, &launches, &p.trees(Audience::Agents), &dirs()).await;
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(exec.calls().len(), 1);
        assert!(exec.calls()[0]
            .args
            .iter()
            .any(|a| a == "label=maknae.tool-run=agents"));
        assert!(!exec.calls()[0]
            .args
            .iter()
            .any(|a| a.to_string_lossy().contains("/people/")));
        assert!(!p.uid_state("agents").join("launches").join(INV).exists());
        assert!(p
            .uid_state("people")
            .join("launches")
            .join(INV)
            .join("root/overlay")
            .exists());
        assert!(p.uid_run("people").join(INV).join("env").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweep_walks_only_what_root_owns_and_carries_on() {
        let p = planted();
        let people = p.state.join("people");
        let named = people.join("not-a-uid");
        dir(&named.join("launches").join(INV), 0o700);
        let other_writable = p.uid_state("people").join("launches");
        std::fs::set_permissions(&other_writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        let exec = answering();
        let launches = RecordingCgroup::new("l");
        launches.fail(CgroupOp::Children);
        let warnings = sweep(&exec, &launches, &p.trees(Audience::People), &dirs()).await;
        assert!(exec.calls().is_empty(), "{:?}", exec.calls());
        assert!(named.join("launches").join(INV).exists());
        assert!(other_writable.join(INV).exists());
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].starts_with("the launches cgroup cannot be listed: "));
        assert!(warnings[1].starts_with(&format!("{} cannot be swept: ", other_writable.display())));
        let run = p.uid_run("people").join(INV);
        assert!(
            run.join("runroot").exists(),
            "a store the sweep could not list is kept"
        );
        assert!(!run.join("env").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn an_audience_whose_state_cannot_be_listed_keeps_every_runroot() {
        let p = planted();
        let people = p.state.join("people");
        let trees = p.trees(Audience::People);
        std::fs::set_permissions(&people, std::fs::Permissions::from_mode(0o777)).unwrap();
        let exec = answering();
        let launches = RecordingCgroup::new("l");
        let warnings = sweep(&exec, &launches, &trees, &dirs()).await;
        std::fs::set_permissions(&people, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(exec.calls().is_empty(), "{:?}", exec.calls());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with(&format!("{} cannot be swept: ", people.display())),
            "{}",
            warnings[0]
        );
        let run = p.uid_run("people").join(INV);
        assert!(run.join("runroot").exists(), "{run:?} lost its runroot");
        assert!(!run.join("env").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn an_audience_whose_run_tree_cannot_be_listed_is_warned_of() {
        let p = planted();
        let people = p.run.join("people");
        let trees = p.trees(Audience::People);
        std::fs::set_permissions(&people, std::fs::Permissions::from_mode(0o777)).unwrap();
        let launches = RecordingCgroup::new("l");
        let warnings = sweep(&answering(), &launches, &trees, &dirs()).await;
        std::fs::set_permissions(&people, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            warnings
                .iter()
                .filter(|w| w.starts_with(&format!("{} cannot be swept: ", people.display())))
                .count(),
            1,
            "{warnings:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_record_that_cannot_be_zeroed_is_warned_of() {
        let p = planted();
        let at = p.uid_state("people").join("launches").join(INV);
        let record = at.join("root/db.sql");
        std::fs::write(&record, b"GH_TOKEN=sentinel-845-record").unwrap();
        let link = p.at.join("db-link");
        std::fs::hard_link(&record, &link).unwrap();
        let launches = RecordingCgroup::new("l");
        let warnings = sweep(&answering(), &launches, &p.trees(Audience::People), &dirs()).await;
        let want = format!("{at:?} was not wholly removed; left: ");
        let state: Vec<&String> = warnings.iter().filter(|w| w.starts_with(&want)).collect();
        assert_eq!(state.len(), 1, "{warnings:?}");
        assert!(state[0].contains("root/db.sql"), "{}", state[0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_kept_runroot_is_zeroed_when_a_later_sweep_removes_it() {
        let p = planted();
        let launches_dir = p.uid_state("people").join("launches");
        std::fs::set_permissions(&launches_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let record = p.uid_run("people").join(INV).join("runroot/db.sql");
        std::fs::write(&record, b"GH_TOKEN=sentinel-845-kept").unwrap();
        let mut open = std::fs::File::open(&record).unwrap();
        let launches = RecordingCgroup::new("l");
        sweep(&answering(), &launches, &p.trees(Audience::People), &dirs()).await;
        assert_eq!(
            std::fs::read(&record).unwrap(),
            b"GH_TOKEN=sentinel-845-kept",
            "the first sweep keeps the runroot"
        );
        std::fs::set_permissions(&launches_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let warnings = sweep(&answering(), &launches, &p.trees(Audience::People), &dirs()).await;
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!p.uid_run("people").join(INV).exists());
        let mut seen = Vec::new();
        std::io::Read::read_to_end(&mut open, &mut seen).unwrap();
        assert!(!seen.is_empty() && seen.iter().all(|b| *b == 0), "{seen:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_rm_and_a_stray_that_will_not_go_are_warned_of() {
        let p = planted();
        let exec = RecordingExec::new(|_| {
            Ok(ExecOutput {
                code: Some(125),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        });
        let launches = RecordingCgroup::new("l");
        launches.set_children(&[INV]);
        launches.fail(CgroupOp::Kill);
        launches.fail(CgroupOp::RemoveSubtree);
        let warnings = sweep(&exec, &launches, &p.trees(Audience::People), &dirs()).await;
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].starts_with(&format!("the stray cgroup l/{INV} cannot be killed: ")));
        assert!(warnings[1].starts_with("podman rm for "), "{}", warnings[1]);
        assert!(
            warnings[1].ends_with("; its store is kept for the next start"),
            "{}",
            warnings[1]
        );
        assert!(warnings[2].starts_with(&format!("the stray cgroup l/{INV} cannot be removed: ")));
        let (state, run) = (
            p.uid_state("people").join("launches").join(INV),
            p.uid_run("people").join(INV),
        );
        assert!(state.join("root/overlay").exists());
        assert!(run.join("runroot").exists());
        assert!(!run.join("env").exists());

        let launches = RecordingCgroup::new("l");
        let warnings = sweep(&answering(), &launches, &p.trees(Audience::People), &dirs()).await;
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!state.exists() && !run.exists());
    }

    #[test]
    fn a_tree_the_runner_does_not_hold_alone_cannot_be_opened() {
        let p = planted();
        let (state, run) = (p.state.join("people"), p.run.join("people"));
        let missing = p.at.join("sentinel-845-missing");
        let refused =
            |state: &Path, run: &Path| Trees::open(Audience::People, state, run).err().unwrap();
        assert!(
            refused(&missing, &run).starts_with(&format!("{} cannot be used: ", missing.display()))
        );
        assert!(refused(&state, &missing)
            .starts_with(&format!("{} cannot be used: ", missing.display())));
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(refused(&state, &run).starts_with(&format!("{} cannot be used: ", run.display())));
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_sweep_cannot_take_is_warned_of_and_left() {
        use std::os::unix::ffi::OsStrExt;
        let p = planted();
        let shared = p.run.join("people").join((ANN + 1).to_string());
        dir(&shared.join(INV), 0o700);
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let elsewhere = p.at.join("sentinel-845-elsewhere");
        dir(&elsewhere, 0o700);
        let link = p.uid_run("people").join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let unnamed = p
            .state
            .join("people")
            .join(std::ffi::OsStr::from_bytes(b"\xff"));
        dir(&unnamed.join("launches").join(INV), 0o700);
        let launches = RecordingCgroup::new("l");
        launches.set_children(&[INV]);
        launches.fail(CgroupOp::Child);
        let warnings = sweep(&answering(), &launches, &p.trees(Audience::People), &dirs()).await;
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(
            warnings[0].starts_with(&format!("the stray cgroup {INV} cannot be held: ")),
            "{}",
            warnings[0]
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with(&format!("{link:?} was left: "))),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with(&format!("{} cannot be swept: ", shared.display()))),
            "{warnings:?}"
        );
        assert!(shared.join(INV).exists());
        assert!(elsewhere.exists());
        assert!(unnamed.join("launches").join(INV).exists());
        assert!(!p.uid_run("people").join(INV).exists());
        assert!(launches
            .calls()
            .iter()
            .all(|c| !matches!(c, CgroupCall::Kill(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_root_is_unlinked_unzeroed_and_its_run_tree_is_still_zeroed() {
        let p = planted();
        let layer = p
            .uid_state("people")
            .join("launches")
            .join(INV)
            .join("root/overlay/layer");
        std::fs::write(&layer, b"sentinel-845-layer").unwrap();
        let layer_link = p.at.join("layer-link");
        std::fs::hard_link(&layer, &layer_link).unwrap();
        let outside = p.at.join("outside");
        dir(&outside, 0o700);
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        std::os::unix::fs::symlink(&outside, layer.with_file_name("planted")).unwrap();
        let env_link = p.at.join("env-link");
        std::fs::hard_link(p.uid_run("people").join(INV).join("env"), &env_link).unwrap();
        let root = layer.parent().unwrap().parent().unwrap();
        let userdata = root.join("overlay-containers/c1/userdata");
        std::fs::create_dir_all(&userdata).unwrap();
        let records = [root.join("db.sql"), userdata.join("config.json")];
        let open: Vec<std::fs::File> = records
            .iter()
            .map(|r| {
                std::fs::write(r, b"GH_TOKEN=sentinel-845-record").unwrap();
                std::fs::File::open(r).unwrap()
            })
            .collect();
        let launches = RecordingCgroup::new("l");
        let warnings = sweep(&answering(), &launches, &p.trees(Audience::People), &dirs()).await;
        assert!(!p.uid_state("people").join("launches").join(INV).exists());
        for (mut f, r) in open.into_iter().zip(&records) {
            let mut seen = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut seen).unwrap();
            assert!(seen.iter().all(|b| *b == 0), "{r:?} was not zeroed");
        }
        assert_eq!(std::fs::read(&layer_link).unwrap(), b"sentinel-845-layer");
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with(&format!(
                "{:?} was not wholly removed; left: ",
                p.uid_run("people").join(INV)
            )),
            "{}",
            warnings[0]
        );
        assert_eq!(std::fs::read(&env_link).unwrap(), b"GH_TOKEN=sentinel-845");
    }

    fn planted_runtime(at: &Path) -> maknae_config::RuntimePaths {
        let rt = at.join("rt");
        dir(&rt.join("podman"), 0o755);
        dir(&rt, 0o755);
        let exe = |name: &str| {
            let path = rt.join(name);
            std::fs::write(&path, b"#!/bin/true\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        exe("catatonit");
        maknae_config::RuntimePaths {
            oci_runtime: "crun".into(),
            oci_runtime_path: exe("crun"),
            conmon: exe("conmon"),
            helper_binaries: rt.join("podman"),
        }
    }

    struct Start {
        p: Planted,
        exec: RecordingExec,
        own: RecordingCgroup,
        site: LaunchFile,
        pause: Vec<PathBuf>,
        drop_ins: PathBuf,
        tmpfs: fn(&Anchor) -> io::Result<bool>,
    }

    fn starting() -> Start {
        let p = planted();
        let site = LaunchFile {
            runtime: planted_runtime(&p.at),
            ..LaunchFile::default()
        };
        let pause = vec![p.at.join("rt/catatonit")];
        Start {
            drop_ins: p.at.join("no-drop-ins"),
            exec: answering(),
            own: RecordingCgroup::new(UNIT),
            site,
            pause,
            tmpfs: |_| Ok(true),
            p,
        }
    }

    impl Start {
        async fn prepare(&self) -> Result<(Box<dyn CgroupOps>, Vec<String>), String> {
            let checks = Checks {
                exec: &self.exec,
                euid: 0,
                own: &self.own,
                site: &self.site,
                root_owner: maknae_io::effective_uid(),
                keys_from: &self.p.at,
                drop_ins: &self.drop_ins,
                pause: &self.pause,
                tmpfs: self.tmpfs,
            };
            prepare(&checks, &self.p.trees(Audience::People)).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_runner_checks_its_host_then_sweeps() {
        let s = starting();
        s.own.set_children(&[]);
        let (launches, warnings) = s.prepare().await.unwrap();
        assert_eq!(launches.relative(), format!("{UNIT}/launches"));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            s.own.calls()[..4],
            [
                CgroupCall::EnterLeaf(format!("{UNIT}/runner")),
                CgroupCall::Enable(
                    UNIT.into(),
                    vec!["cpu".into(), "memory".into(), "pids".into()]
                ),
                CgroupCall::Child(format!("{UNIT}/launches")),
                CgroupCall::Enable(
                    format!("{UNIT}/launches"),
                    vec!["cpu".into(), "memory".into(), "pids".into()]
                ),
            ]
        );
        let calls = s.exec.calls();
        let probe = s.p.run.join("people").join(PROBE);
        let tmpdir = format!("--tmpdir={}", probe.join("tmp").display());
        assert!(
            calls[0].args.iter().any(|a| *a == *tmpdir),
            "{:?}",
            calls[0].args
        );
        assert!(calls[0].args.iter().any(|a| a == "version"));
        assert!(calls[1].args.iter().any(|a| a == "info"));
        assert_eq!(calls[2].program, Program::Cosign);
        assert!(calls[3].args.iter().any(|a| a == "rm"));
        assert_eq!(calls.len(), 4);
        assert!(!probe.exists());
        assert!(!s.p.uid_state("people").join("launches").join(INV).exists());
        assert!(s.p.uid_state("agents").join("launches").join(INV).exists());
    }

    #[tokio::test(start_paused = true)]
    async fn each_runner_check_refuses_the_start() {
        let refused = |s: &Start| {
            let calls = s.exec.calls();
            assert!(!calls.iter().any(|c| c.args.iter().any(|a| a == "rm")));
            assert!(s.p.uid_state("people").join("launches").join(INV).exists());
        };

        let mut s = starting();
        s.site.runtime.conmon = s.p.at.join("rt/absent");
        let why = s.prepare().await.err().unwrap();
        assert!(why.contains("absent"), "{why}");
        assert!(s.own.calls().is_empty());
        refused(&s);

        let s = starting();
        s.own.fail(CgroupOp::EnterLeaf);
        assert!(s.prepare().await.is_err());
        assert!(s.exec.calls().is_empty());
        refused(&s);

        let s = starting();
        s.own.fail(CgroupOp::Child);
        assert!(s.prepare().await.is_err());
        assert!(s.exec.calls().is_empty());

        let s = starting();
        s.own.fail(CgroupOp::Enable);
        assert!(s.prepare().await.is_err());

        let mut s = starting();
        s.exec = RecordingExec::new(|_| Err(io::Error::other("sentinel-845-podman")));
        let why = s.prepare().await.err().unwrap();
        assert!(why.contains("sentinel-845-podman"), "{why}");
        refused(&s);

        let mut s = starting();
        s.exec = RecordingExec::new(|spec| {
            let body: &[u8] = if spec.args.iter().any(|a| a == "info") {
                br#"{"host":{"cgroupVersion":"v2","security":{"rootless":true}}}"#
            } else if spec.program == Program::Cosign {
                br#"{"gitVersion":"v3.1.6"}"#
            } else {
                br#"{"Client":{"Version":"5.8.2"}}"#
            };
            Ok(ExecOutput {
                code: Some(0),
                stdout: body.to_vec(),
                stderr: Vec::new(),
            })
        });
        assert_eq!(
            s.prepare().await.err(),
            Some(RuntimeRefusal::RunnerNotRoot.to_string())
        );
        refused(&s);

        for (security, refusal) in [
            (
                r#""seccompEnabled":true,"seccompProfilePath":"unconfined","selinuxEnabled":true"#,
                RuntimeRefusal::Unconfined,
            ),
            (
                r#""seccompEnabled":false,"apparmorEnabled":true"#,
                RuntimeRefusal::Unconfined,
            ),
            (
                r#""seccompEnabled":true,"selinuxEnabled":false,"apparmorEnabled":false"#,
                RuntimeRefusal::NoMac,
            ),
        ] {
            let mut s = starting();
            let info = format!(
                r#"{{"host":{{"cgroupVersion":"v2","security":{{"rootless":false,{security}}}}}}}"#
            );
            s.exec = RecordingExec::new(move |spec| {
                let body: Vec<u8> = if spec.args.iter().any(|a| a == "info") {
                    info.clone().into_bytes()
                } else if spec.program == Program::Cosign {
                    br#"{"gitVersion":"v3.1.6"}"#.to_vec()
                } else {
                    br#"{"Client":{"Version":"5.8.2"}}"#.to_vec()
                };
                Ok(ExecOutput {
                    code: Some(0),
                    stdout: body,
                    stderr: Vec::new(),
                })
            });
            assert_eq!(
                s.prepare().await.err(),
                Some(refusal.to_string()),
                "{security}"
            );
            refused(&s);
        }

        let mut s = starting();
        s.exec = RecordingExec::new(|spec| {
            let body: &[u8] = if spec.args.iter().any(|a| a == "info") {
                br#"{"host":{"cgroupVersion":"v2","security":{"rootless":false}}}"#
            } else if spec.program == Program::Cosign {
                br#"{"gitVersion":"v3.1.6"}"#
            } else {
                br#"{"Client":{"Version":"5.3.0"}}"#
            };
            Ok(ExecOutput {
                code: Some(0),
                stdout: body.to_vec(),
                stderr: Vec::new(),
            })
        });
        assert_eq!(
            s.prepare().await.err(),
            Some(RuntimeRefusal::RuntimeTooOld((5, 3, 0), false).to_string())
        );
        refused(&s);

        let mut s = starting();
        s.pause = vec![s.p.at.join("rt/no-catatonit")];
        assert_eq!(
            s.prepare().await.err(),
            Some(RuntimeRefusal::NoCatatonit.to_string())
        );
        refused(&s);

        let s = starting();
        s.own.set_swap_max("max");
        assert_eq!(
            s.prepare().await.err(),
            Some(
                "the runner's unit lets what it writes swap (memory.swap.max is \"max\"); its unit \
                 sets MemorySwapMax=0, which this host's systemd or kernel did not apply"
                    .to_owned()
            )
        );
        assert!(s.own.calls().is_empty());
        assert!(s.exec.calls().is_empty());
        refused(&s);

        let s = starting();
        s.own.fail(CgroupOp::SwapMax);
        let why = s.prepare().await.err().unwrap();
        assert!(
            why.starts_with("the runner's unit's memory.swap.max cannot be read (")
                && why.contains("injected cgroup failure")
                && !why.contains("lets what it writes swap"),
            "{why}"
        );
        assert!(s.own.calls().is_empty());
        refused(&s);

        for tmpfs in [(|_| Ok(false)) as fn(&Anchor) -> io::Result<bool>, |_| {
            Err(io::Error::other("sentinel-845-statfs"))
        }] {
            let mut s = starting();
            s.tmpfs = tmpfs;
            let why = s.prepare().await.err().unwrap();
            let run = s.p.run.join("people");
            assert!(
                why.starts_with(&format!("{} ", run.display())) && why.contains("tmpfs"),
                "{why}"
            );
            assert!(s.own.calls().is_empty());
            assert!(s.exec.calls().is_empty());
            assert!(!run.join(PROBE).join("tmp").exists());
            refused(&s);
        }

        let mut s = starting();
        let key = s.p.at.join("keys/absent.pub");
        s.site.images.keys = vec![maknae_config::SiteKey {
            path: key.clone(),
            format: maknae_config::KeyFormat::Cosign,
        }];
        let why = s.prepare().await.err().unwrap();
        assert!(why.contains(&key.display().to_string()), "{why}");
        refused(&s);
    }

    #[tokio::test(start_paused = true)]
    async fn a_runner_check_warning_and_a_sweep_warning_are_both_returned() {
        let mut s = starting();
        s.site.images.sbom = false;
        s.own.set_children(&[]);
        let launches_dir = s.p.uid_state("people").join("launches");
        std::fs::set_permissions(&launches_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let (_, warnings) = s.prepare().await.unwrap();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert_eq!(
            warnings[0],
            maknae_launch::podman::runtime::Warning::CheckOff("sbom").to_string()
        );
        assert!(warnings[1].starts_with(&format!("{} cannot be swept: ", launches_dir.display())));
    }

    #[test]
    fn a_launch_target_is_built_in_its_callers_own_trees() {
        let p = planted();
        let exec: Arc<dyn Exec> = Arc::new(RecordingExec::new(|_| unreachable!()));
        let launches = RecordingCgroup::new("l");
        let host = PodmanHost {
            exec,
            proc: Arc::new(maknae_launch::podman::target::RecordingProc::default()),
            cgroup: Arc::new(launches.clone()),
            runtime: maknae_config::RuntimePaths::default(),
            drop_ins: p.at.join("d"),
            root_owner: 0,
            keys_from: "/".into(),
            proxy_uid: 990,
            listener_owner: |_| Ok(990),
            say: |_| {},
            confine: "/c".into(),
            landlock_abi: || Ok(6),
        };
        let built = targets(
            host.clone(),
            Arc::new(p.trees(Audience::People)),
            SocketLabel::Unlabeled,
            Arc::new(|| Site::fixed(LaunchFile::default())),
            Arc::default(),
            None,
        );
        let bob = ANN + 1;
        let caller = |uid| Caller {
            uid,
            gid: uid + 7,
            label: Vec::new(),
        };
        assert!(built(&caller(bob)).is_ok());
        let uid = format!("l/{bob}");
        assert_eq!(for_uid(&host, bob).unwrap().cgroup.relative(), uid);
        assert!(launches
            .calls()
            .contains(&CgroupCall::Limit(uid.clone(), LAUNCH_LIMITS)));
        for made in ["launches", "images", "volumes"] {
            assert!(
                p.uid_state("people")
                    .with_file_name(bob.to_string())
                    .join(made)
                    .exists(),
                "{made}"
            );
        }
        std::fs::write(p.state.join("people").join((bob + 1).to_string()), b"").unwrap();
        assert!(built(&caller(bob + 1)).is_err());
        launches.fail(CgroupOp::Limit);
        assert!(built(&caller(bob)).is_err());
        assert!(!launches.calls().contains(&CgroupCall::RemoveSubtree(uid)));
    }

    #[test]
    fn only_a_host_set_to_rootful_is_served() {
        let file = Path::new("/etc/maknae-launch/launch.yaml");
        let why = rootful_only(&LaunchFile::default(), file).unwrap_err();
        assert_eq!(
            why,
            "runtime.mode in /etc/maknae-launch/launch.yaml is rootless; the runner serves only \
             a host set to rootful"
        );
        let rootful = LaunchFile {
            mode: maknae_config::RuntimeMode::Rootful,
            ..LaunchFile::default()
        };
        assert_eq!(rootful_only(&rootful, file), Ok(()));
    }

    #[test]
    fn start_refuses_bad_arguments_and_an_untrusted_configuration() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let Err(usage) = main(args(&["--audience"]), dir.path());
        assert!(usage.starts_with("usage:"), "{usage}");
        let Err(untrusted) = main(args(&["--audience", "agents"]), dir.path());
        assert!(
            untrusted.contains("the host configuration in"),
            "{untrusted}"
        );
    }

    fn args(given: &[&str]) -> Vec<String> {
        given.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_runner_refuses_to_start_unless_it_is_root() {
        if maknae_io::effective_uid() == 0 {
            return;
        }
        let trust = HostTrust {
            trust_domain: "sentinel-845".into(),
            ca_dir: "/nonexistent-845".into(),
        };
        assert_eq!(
            start(
                Audience::People,
                trust,
                maknae_config::Document::from_sections_for_test(Vec::new())
            )
            .err(),
            Some(RuntimeRefusal::RunnerNotRoot.to_string())
        );
    }
}
