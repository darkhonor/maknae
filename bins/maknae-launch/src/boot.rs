//! Start-up: the host checks that refuse to hold a credential where it could reach disk, the
//! gate over the state directory, and the socket. Process hardening and the reading of host facts
//! stay in `main`, so each check here is reached by the test that names it.
use crate::podman::conf::{config_tree, Roots, SpawnDirs, CONFIG_DIR, TMP_DIR, XDG_DIR};
use crate::podman::runtime::{RuntimeRefusal, SITE_FILE};
use crate::podman::seam::Exec;
use crate::podman::target::{Proc, PAUSE_PID};
use maknae_config::{
    AgentClientConfig, AgentEnrollment, AgentId, ConfigError, LaunchFile, RuntimeMode,
    RuntimePaths, SectionSpec,
};
use maknae_io::cgroup::CgroupOps;
use maknae_io::placement::{Placement, PlacementError};
use maknae_io::{Anchor, AnchorRequired, HostAccount, IoError, StrategyPref, SwapDevice, SwapKind};
use maknae_launch_gate::{Clock, Gate, GateError, StopFeed};
use maknae_vault::{CaBundle, ControlTrust, VaultError};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const SOCKET: &str = "launch.sock";
const BACKLOG: i32 = 64;

pub struct GateInputs {
    pub trust: Arc<ControlTrust>,
    pub trust_domain: String,
    pub uid: u32,
    pub is_agent: bool,
    pub agents: Result<BTreeMap<AgentId, u32>, ConfigError>,
    pub clock: Clock,
}

pub struct Booted {
    pub gate: Arc<Gate>,
    pub stops: StopFeed,
    pub listener: UnixListener,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum BootError {
    NotTmpfs(PathBuf),
    UnencryptedSwap(Vec<String>),
    Agents(ConfigError),
    NotAnAgent(u32),
    NoAgentFlag(u32),
    AgentFlagForPerson,
    Gate(GateError),
    SocketDir(IoError),
    Live(PathBuf),
    Probe(PathBuf, io::Error),
    Bind(io::Error),
    NoHome(u32),
    AgentClient(ConfigError),
    PersonConfig(PathBuf, String),
    Runtime(RuntimeRefusal),
    Cgroup(io::Error),
    Swap(Swap),
    ProbeDir(PlacementError),
    Sweep(IoError),
    Dir(&'static str, IoError),
    NotCanonical(&'static str, PathBuf, PathBuf),
    Selinux(PathBuf, io::Error),
}

impl std::fmt::Display for BootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootError::NotTmpfs(dir) => write!(
                f,
                "{} is not on tmpfs; credentials may only be held in memory, so mount the runtime directory as tmpfs",
                dir.display()
            ),
            BootError::UnencryptedSwap(devices) => write!(
                f,
                "swap {} is not encrypted; use zram or dm-crypt swap, or set swap.allow_unencrypted in {SITE_FILE}",
                devices.join(", ")
            ),
            BootError::Agents(e) => write!(
                f,
                "this uid is in maknae-agents but its enrollment cannot be read: {e}"
            ),
            BootError::NoAgentFlag(uid) => write!(
                f,
                "uid {uid} is in maknae-agents but no --agent was given; run sudo maknae enroll agent <id> --refresh-access"
            ),
            BootError::AgentFlagForPerson => write!(f, "--agent is only for an agent's helper"),
            BootError::NotAnAgent(uid) => write!(
                f,
                "uid {uid} is in maknae-agents but no enrolled agent runs as it; enroll the agent or remove the account from the group"
            ),
            BootError::Gate(GateError::Held(dir)) => write!(
                f,
                "the state directory {} is held by a running helper; stop it before starting another",
                dir.display()
            ),
            BootError::Gate(e) => write!(
                f,
                "the state directory cannot be opened ({e:?}); it must be owned by this uid and private to it"
            ),
            BootError::SocketDir(e) => write!(
                f,
                "the socket directory cannot be used ({e}); it must be owned by this uid and private to it"
            ),
            BootError::Live(path) => write!(
                f,
                "{} is held by a running helper; stop it before starting another",
                path.display()
            ),
            BootError::Probe(path, e) => write!(
                f,
                "{} cannot be probed for a running helper ({e}); it is left in place",
                path.display()
            ),
            BootError::Bind(e) => write!(f, "cannot listen on {SOCKET}: {e}"),
            BootError::NoHome(uid) => write!(
                f,
                "uid {uid} has no usable home in its passwd record, so the maknae CLI's configuration cannot be found"
            ),
            BootError::AgentClient(e) => write!(
                f,
                "the agent's client file cannot be read ({e}); re-enroll the agent"
            ),
            BootError::PersonConfig(dir, e) => write!(
                f,
                "{} cannot be read ({e}); it must hold the configuration the maknae CLI uses",
                dir.display()
            ),
            BootError::Runtime(e) => e.fmt(f),
            BootError::Cgroup(e) => write!(
                f,
                "the helper's cgroup cannot be set up ({e}); run it as a systemd service with Delegate=yes on a cgroup v2 host"
            ),
            BootError::Swap(Swap::Shown(shown)) => write!(
                f,
                "the helper's unit lets its launches swap (memory.swap.max is {shown:?}); its unit sets MemorySwapMax=0, which this host's systemd or kernel did not apply"
            ),
            BootError::Swap(Swap::Unread(e)) => write!(
                f,
                "the helper's unit's memory.swap.max cannot be read ({e}); without swap accounting nothing shows that its launches cannot swap"
            ),
            BootError::ProbeDir(e) => write!(
                f,
                "the runtime directory's {PROBE} cannot be made ({e}); remove it"
            ),
            BootError::Sweep(e) => write!(
                f,
                "the runtime directory's {LAUNCHES} cannot be swept ({e}); it must be owned by this uid and private to it"
            ),
            BootError::Dir(flag, e) => write!(
                f,
                "the {flag} directory cannot be used ({e}); it must be owned by this uid and private to it"
            ),
            BootError::NotCanonical(flag, given, real) => write!(
                f,
                "{flag} {} is not the directory's real path; give {}",
                given.display(),
                real.display()
            ),
            BootError::Selinux(path, e) => write!(
                f,
                "whether SELinux is on cannot be read from {} ({e})",
                path.display()
            ),
        }
    }
}

/// SELinux is on when `enforce` exists, in enforcing or permissive mode alike.
pub fn selinux(enforce: &Path) -> Result<bool, BootError> {
    maknae_io::presence(enforce).map_err(|e| BootError::Selinux(enforce.to_path_buf(), e))
}

/// The labels a helper under SELinux gives its containers, from its own context in `attr`.
pub fn container_label(selinux: bool, attr: &Path, agent: bool) -> Result<Vec<String>, String> {
    if !selinux {
        return Ok(Vec::new());
    }
    let raw =
        maknae_io::read_kernel_attribute(attr, maknae_io::TargetRequired::OS_DAC_REGULAR, 4096)
            .map_err(|e| {
                format!(
                    "the helper's SELinux context cannot be read from {}: {e}",
                    attr.display()
                )
            })?;
    let context = std::str::from_utf8(&raw).map_err(|_| {
        format!(
            "the helper's SELinux context in {} is not UTF-8",
            attr.display()
        )
    })?;
    crate::podman::render::tool_label(context, agent)
}

pub fn boot(
    runtime_dir: &Path,
    socket_dir: &Path,
    state_dir: &Path,
    site: &LaunchFile,
    swaps: &[SwapDevice],
    tmpfs: bool,
    gate: GateInputs,
) -> Result<Booted, BootError> {
    let warnings = admissible(runtime_dir, site, swaps, tmpfs)?;
    enrolled(gate.is_agent, gate.uid, gate.agents)?;
    let (gate, stops) = Gate::open_fed(
        state_dir,
        gate.trust,
        &gate.trust_domain,
        gate.uid,
        gate.clock,
    )
    .map_err(BootError::Gate)?;
    let listener = bind(socket_dir)?;
    Ok(Booted {
        gate,
        stops,
        listener,
        warnings,
    })
}

/// A person's helper's gate comes with the feed for the kernel's stop state; an agent's has none.
pub struct Gated {
    pub gate: Arc<Gate>,
    pub stops: Option<StopFeed>,
    pub warnings: Vec<String>,
}

/// A person's helper boots to serve `launch.sock`; an agent's binds nothing and takes the
/// kernel's orders (#874).
pub fn boot_as(
    runtime_dir: &Path,
    socket_dir: &Path,
    state_dir: &Path,
    site: &LaunchFile,
    swaps: &[SwapDevice],
    tmpfs: bool,
    gate: GateInputs,
) -> Result<(Gated, Option<UnixListener>), BootError> {
    if gate.is_agent {
        return Ok((
            boot_for_orders(runtime_dir, state_dir, site, swaps, tmpfs, gate)?,
            None,
        ));
    }
    let booted = boot(runtime_dir, socket_dir, state_dir, site, swaps, tmpfs, gate)?;
    let gated = Gated {
        gate: booted.gate,
        stops: Some(booted.stops),
        warnings: booted.warnings,
    };
    Ok((gated, Some(booted.listener)))
}

/// [`boot`] for a rootless agent's helper (#874): the kernel orders it on the sockets systemd
/// passes, so it binds no launch socket of its own.
pub fn boot_for_orders(
    runtime_dir: &Path,
    state_dir: &Path,
    site: &LaunchFile,
    swaps: &[SwapDevice],
    tmpfs: bool,
    gate: GateInputs,
) -> Result<Gated, BootError> {
    let warnings = admissible(runtime_dir, site, swaps, tmpfs)?;
    enrolled(gate.is_agent, gate.uid, gate.agents)?;
    let opened = Gate::open(
        state_dir,
        gate.trust,
        &gate.trust_domain,
        gate.uid,
        gate.clock,
    )
    .map_err(BootError::Gate)?;
    Ok(Gated {
        gate: Arc::new(opened),
        stops: None,
        warnings,
    })
}

/// The host checks every helper passes before its gate opens; its warnings.
fn admissible(
    runtime_dir: &Path,
    site: &LaunchFile,
    swaps: &[SwapDevice],
    tmpfs: bool,
) -> Result<Vec<String>, BootError> {
    if !tmpfs {
        return Err(BootError::NotTmpfs(runtime_dir.to_path_buf()));
    }
    let exposed: Vec<String> = swaps
        .iter()
        .filter(|s| s.kind == SwapKind::Unencrypted)
        .map(|s| s.name.clone())
        .collect();
    if !exposed.is_empty() && !site.allow_unencrypted_swap {
        return Err(BootError::UnencryptedSwap(exposed));
    }
    Ok(exposed
        .iter()
        .map(|name| {
            format!("swap {name} is not encrypted; {SITE_FILE} swap.allow_unencrypted admits it")
        })
        .collect())
}

pub const PROBE: &str = "probe";
pub const LAUNCHES: &str = "launches";
pub const HELPER_CGROUP: &str = "helper";
pub const LAUNCH_CGROUP: &str = "launch-";
pub const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
pub const RM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The helper's own processes move to a leaf, so the unit's cgroup, the parent of every
/// launch's, can take the domain controllers.
pub fn cgroups(own: &dyn CgroupOps) -> Result<(), BootError> {
    cgroups_beside(own, HELPER_CGROUP)
}

/// [`cgroups`], with the process's own leaf named `leaf`.
pub fn cgroups_beside(own: &dyn CgroupOps, leaf: &str) -> Result<(), BootError> {
    own.enter_leaf(leaf).map_err(BootError::Cgroup)?;
    own.enable_controllers(&CONTROLLERS)
        .map_err(BootError::Cgroup)
}

/// The unit's `MemorySwapMax=0` holds in its cgroup, so no launch beneath it can swap.
/// Why a unit's cgroup does not show `memory.swap.max` as 0.
#[derive(Debug)]
pub enum Swap {
    Shown(String),
    Unread(io::Error),
}

pub fn no_swap(own: &dyn CgroupOps) -> Result<(), Swap> {
    match own.swap_max() {
        Ok(shown) if shown == "0" => Ok(()),
        Ok(shown) => Err(Swap::Shown(shown)),
        Err(e) => Err(Swap::Unread(e)),
    }
}

pub struct ProbeDir {
    pub held: Placement,
    pub dirs: SpawnDirs,
    pub roots: Roots,
}

pub fn probe_dir(runtime: &Anchor, paths: &RuntimePaths) -> Result<ProbeDir, BootError> {
    if let Ok(stale) = maknae_io::placement::adopt(runtime, PROBE) {
        if !crate::podman::target::wiped(stale, || maknae_io::placement::adopt(runtime, PROBE))
            .is_empty()
        {
            return Err(BootError::ProbeDir(crate::podman::target::left_behind(
                PROBE.into(),
            )));
        }
    }
    let mut held = maknae_io::placement::create(runtime, PROBE).map_err(BootError::ProbeDir)?;
    let base = held.view().dir;
    let roots = Roots::within(&base);
    for dir in [CONFIG_DIR, XDG_DIR, TMP_DIR] {
        held.add_dir(Path::new(dir)).map_err(BootError::ProbeDir)?;
    }
    let config = Path::new(CONFIG_DIR);
    for entry in config_tree(paths, &roots, &BTreeMap::new(), None, &[]) {
        match entry {
            crate::podman::conf::ConfigEntry::Dir(rel) => held.add_dir(&config.join(rel)),
            crate::podman::conf::ConfigEntry::File(rel, body) => {
                held.add_file(&config.join(rel), body.as_bytes())
            }
        }
        .map_err(BootError::ProbeDir)?;
    }
    Ok(ProbeDir {
        held,
        dirs: SpawnDirs::within(&base),
        roots,
    })
}

/// Nothing is followed out of `launches/`.
pub async fn sweep(
    host: &Host<'_>,
    runtime_dir: &Path,
    dirs: &SpawnDirs,
) -> Result<Vec<String>, BootError> {
    let own = host.own;
    let mut warnings = Vec::new();
    let mut stray = Vec::new();
    for name in own.children().map_err(BootError::Cgroup)? {
        if name.starts_with(LAUNCH_CGROUP) {
            stray.push(own.child(&name).map_err(BootError::Cgroup)?);
        }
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
    crate::podman::target::drained(&killed).await;
    let launches = runtime_dir.join(LAUNCHES);
    if let Some(anchor) = launches_anchor(&launches)? {
        let entries = anchor
            .enumerate(Path::new(""), None)
            .map_err(BootError::Sweep)?
            .value;
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let at = launches.join(&entry.name);
            let held = entry
                .name
                .to_str()
                .map(|name| maknae_io::placement::adopt(&anchor, name));
            match held {
                Some(Ok(held)) => warnings.extend(remove_launch(host, dirs, held, &at).await),
                Some(Err(e)) => warnings.push(format!(
                    "{at:?} is not a launch directory and was left ({e:?})"
                )),
                None => warnings.push(format!("{at:?} is not a launch directory and was left")),
            }
        }
    }
    for cgroup in &stray {
        if let Err(e) = cgroup.remove_subtree() {
            warnings.push(format!(
                "the stray cgroup {} cannot be removed: {e}",
                cgroup.relative()
            ));
        }
    }
    Ok(warnings)
}

/// `root_owner` must own the site keys, the registry drop-ins and the runtime paths, and every
/// directory from `keys_from` down to each key and runtime path.
pub struct Host<'a> {
    pub exec: &'a dyn Exec,
    pub proc: &'a dyn Proc,
    pub own: &'a dyn CgroupOps,
    pub root_owner: u32,
    pub keys_from: &'a Path,
    pub drop_ins: &'a Path,
    pub image_store: &'a Path,
    pub pause: &'a [PathBuf],
    pub euid: u32,
    pub user_namespaces: &'a Path,
}

pub async fn prepare(
    site: &LaunchFile,
    runtime_path: &Path,
    runtime_dir: &Anchor,
    host: Host<'_>,
) -> Result<Vec<String>, BootError> {
    if host.euid == 0 {
        return Err(BootError::Runtime(RuntimeRefusal::HelperIsRoot));
    }
    match site.mode {
        RuntimeMode::Rootful => Err(BootError::Runtime(RuntimeRefusal::Rootful)),
        RuntimeMode::Rootless => rootless(site, runtime_path, runtime_dir, host).await,
    }
}

async fn rootless(
    site: &LaunchFile,
    runtime_path: &Path,
    runtime_dir: &Anchor,
    host: Host<'_>,
) -> Result<Vec<String>, BootError> {
    use crate::podman::{probe, runtime};
    runtime::user_namespaces(host.user_namespaces).map_err(BootError::Runtime)?;
    runtime::runtime_paths(&site.runtime, host.root_owner, host.keys_from)
        .map_err(BootError::Runtime)?;
    no_swap(host.own).map_err(BootError::Swap)?;
    cgroups(host.own)?;
    let made = probe_dir(runtime_dir, &site.runtime)?;
    let drop_ins = runtime::DropIns {
        dir: host.drop_ins,
        owner: host.root_owner,
    };
    let facts = probe::probe(
        host.exec,
        &made.dirs,
        &made.roots,
        &drop_ins,
        runtime::cosign_probed(&site.images),
    )
    .await
    .map_err(|e| BootError::Runtime(e.into()))?;
    let mut warnings: Vec<String> = runtime::check(&facts, site)
        .map_err(BootError::Runtime)?
        .iter()
        .map(ToString::to_string)
        .collect();
    runtime::pause_binary(facts.rootless, host.pause, host.root_owner, host.keys_from)
        .map_err(BootError::Runtime)?;
    runtime::site_keys(&site.images.keys, host.root_owner, host.keys_from)
        .map_err(BootError::Runtime)?;
    warnings.extend(sweep(&host, runtime_path, &made.dirs).await?);
    let probe = made.held.view().dir;
    if let Err(e) = host.proc.end_pause(&probe.join(PAUSE_PID)) {
        warnings.push(format!(
            "the runtime probe's pause process cannot be ended: {e}"
        ));
    }
    let left = made.held.wipe().failed;
    if !left.is_empty() {
        warnings.push(format!(
            "the runtime probe's directory was not wholly removed; left: {}",
            listed(&left)
        ));
    }
    Ok(warnings)
}

fn launches_anchor(launches: &Path) -> Result<Option<Anchor>, BootError> {
    let private = AnchorRequired {
        owner: Some(maknae_io::effective_uid()),
        mode_mask: Some(0o077),
    };
    match maknae_io::open_anchor(launches, private, StrategyPref::Auto) {
        Err(IoError::Io {
            kind: maknae_io::IoKind::NotFound,
            ..
        }) => Ok(None),
        r => r.map(Some).map_err(BootError::Sweep),
    }
}

const SWEEP_STORE: &str = "tmp/sweep";

/// Podman runs under the launch's own `XDG_RUNTIME_DIR`, the one setting conmon's exit cleanup
/// shares, so the OCI runtime finds the launch's state. A dead pause is replaced by a fresh one
/// made over an empty store; otherwise podman tries to join the dead conmon.
async fn remove_launch(
    host: &Host<'_>,
    dirs: &SpawnDirs,
    mut held: Placement,
    at: &Path,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let own = SpawnDirs {
        runtime: at.join(XDG_DIR),
        ..dirs.clone()
    };
    match host.proc.pause_alive(&at.join(PAUSE_PID)) {
        Ok(true) => {}
        Ok(false) => {
            match held.remove_file(Path::new(PAUSE_PID)) {
                Ok(())
                | Err(PlacementError::Io(IoError::Io {
                    kind: maknae_io::IoKind::NotFound,
                    ..
                })) => {}
                Err(e) => warnings.push(format!(
                    "the pause pid file of {at:?} cannot be removed: {e}"
                )),
            }
            let info = crate::podman::probe::podman(
                &own,
                &Roots::within(&at.join(SWEEP_STORE)),
                &["info"],
            );
            if let Err(failed) = crate::podman::target::ran_within(host.exec, info).await {
                warnings.push(format!("podman info in {at:?} {failed}"));
            }
        }
        Err(e) => warnings.push(format!("the pause process of {at:?} cannot be read: {e}")),
    }
    let roots = Roots::within(at);
    let mut store = std::ffi::OsString::from("--storage-opt=additionalimagestore=");
    store.push(host.image_store);
    let mut rm = crate::podman::probe::podman(&own, &roots, &[]);
    rm.args.push(store);
    rm.args
        .extend(["rm", "--all", "--force"].map(std::ffi::OsString::from));
    if let Err(failed) = crate::podman::target::rm_retried(host.exec, rm, None).await {
        warnings.push(format!("podman rm in {at:?} {failed}"));
    }
    if let Err(e) = host.proc.end_pause(&at.join(PAUSE_PID)) {
        warnings.push(format!("the pause process of {at:?} cannot be ended: {e}"));
    }
    let left = held.wipe().failed;
    if !left.is_empty() {
        warnings.push(format!(
            "{at:?} was not wholly removed; left: {}",
            listed(&left)
        ));
    }
    warnings
}

const LISTED: usize = 8;

/// Names under a launch are chosen by the tool it ran, so each is escaped and the list capped.
pub fn listed(paths: &[PathBuf]) -> String {
    let mut said = paths
        .iter()
        .take(LISTED)
        .map(|p| format!("{p:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > LISTED {
        said.push_str(&format!(" and {} more", paths.len() - LISTED));
    }
    said
}

pub const PERSON_CONFIG_DIR: &str = ".maknae";

#[derive(Debug, PartialEq, Eq)]
pub enum TrustSource {
    Agent(AgentId),
    Person(PathBuf),
}

#[derive(Debug, PartialEq, Eq)]
pub struct TrustInputs {
    pub trust_domain: String,
    pub agent: Option<AgentClientConfig>,
}

/// The helper takes its trust domain from its subject's own client: an agent its client file, a
/// person the directory the `maknae` CLI reads by default.
pub fn trust_source(
    is_agent: bool,
    uid: u32,
    agents: &Result<BTreeMap<AgentId, u32>, ConfigError>,
    home: Option<PathBuf>,
) -> Result<TrustSource, BootError> {
    if !is_agent {
        return home
            .map(|h| TrustSource::Person(h.join(PERSON_CONFIG_DIR)))
            .ok_or(BootError::NoHome(uid));
    }
    let agents = agents.as_ref().map_err(|e| BootError::Agents(e.clone()))?;
    agents
        .iter()
        .find(|(_, u)| **u == uid)
        .map(|(id, _)| TrustSource::Agent(id.clone()))
        .ok_or(BootError::NotAnAgent(uid))
}

pub fn trust_inputs(
    source: &TrustSource,
    etc: &Path,
    agent_client: impl FnOnce(&Path, &AgentId) -> Result<AgentClientConfig, ConfigError>,
) -> Result<TrustInputs, BootError> {
    match source {
        TrustSource::Agent(id) => {
            let client = agent_client(etc, id).map_err(BootError::AgentClient)?;
            Ok(TrustInputs {
                trust_domain: client.trust_domain.clone(),
                agent: Some(client),
            })
        }
        TrustSource::Person(dir) => {
            let unreadable = |e: String| BootError::PersonConfig(dir.clone(), e);
            let document = maknae_config::load_config(dir, &person_specs())
                .map_err(|e| unreadable(e.to_string()))?;
            let trust_domain =
                maknae_vault::deployment_id_of(&document).map_err(|e| unreadable(e.to_string()))?;
            Ok(TrustInputs {
                trust_domain,
                agent: None,
            })
        }
    }
}

/// The internal issuer the helper anchors on: an agent's under `etc`, `owner`'s from `from` down,
/// a person's the host's public copy, which `public` reads.
pub fn issuer_pin(
    source: &TrustSource,
    etc: &Path,
    owner: u32,
    from: &Path,
    public: impl FnOnce() -> Result<CaBundle, VaultError>,
) -> Result<CaBundle, VaultError> {
    match source {
        TrustSource::Agent(_) => maknae_vault::load_owned_ca_pin_in(&etc.join("tls"), owner, from),
        TrustSource::Person(_) => public(),
    }
}

/// The registry `maknae`'s `cli_config_specs` loads under, so a file the CLI accepts loads here.
fn person_specs() -> [SectionSpec; 3] {
    [
        (maknae_vault::VAULT_SECTION, false),
        (maknae_config::TRANSPORT_SECTION, false),
        ("agent", false),
    ]
    .map(|(name, required)| SectionSpec {
        name: name.into(),
        required,
    })
}

/// A person's helper reads no agent map; an agent's helper must find its own uid in it.
fn enrolled(
    is_agent: bool,
    uid: u32,
    agents: Result<BTreeMap<AgentId, u32>, ConfigError>,
) -> Result<(), BootError> {
    if !is_agent {
        return Ok(());
    }
    let agents = agents.map_err(BootError::Agents)?;
    if agents.values().any(|u| *u == uid) {
        Ok(())
    } else {
        Err(BootError::NotAnAgent(uid))
    }
}

/// A socket left by a helper that is gone is removed; one a running helper answers on, or one
/// that cannot be probed, is not.
/// The mode is set on the socket before it is bound, so the entry never exists wider.
fn bind(socket_dir: &Path) -> Result<UnixListener, BootError> {
    let dir = maknae_io::open_anchor(
        socket_dir,
        AnchorRequired {
            owner: Some(maknae_io::effective_uid()),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    )
    .map_err(BootError::SocketDir)?;
    let name = OsStr::new(SOCKET);
    let path = socket_dir.join(SOCKET);
    if let Some(entry) = dir.entry_identity(name).map_err(BootError::SocketDir)? {
        match UnixStream::connect(&path) {
            Ok(_) => return Err(BootError::Live(path)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) => {}
            Err(e) => return Err(BootError::Probe(path, e)),
        }
        dir.remove_socket_if(name, entry)
            .map_err(BootError::SocketDir)?;
    }
    listen(&path).map_err(BootError::Bind)
}

fn listen(path: &Path) -> io::Result<UnixListener> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::fs::fchmod(&fd, rustix::fs::Mode::from_raw_mode(0o600))?;
    rustix::net::bind(&fd, &SocketAddrUnix::new(path)?)?;
    rustix::net::listen(&fd, BACKLOG)?;
    Ok(UnixListener::from(fd))
}

pub fn open_dir(flag: &'static str, given: &Path, uid: u32) -> Result<Anchor, BootError> {
    let dir = maknae_io::open_anchor(
        given,
        AnchorRequired {
            owner: Some(uid),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    )
    .map_err(|e| BootError::Dir(flag, e))?;
    let real = dir.kernel_path().map_err(|e| BootError::Dir(flag, e))?;
    match real == given {
        true => Ok(dir),
        false => Err(BootError::NotCanonical(flag, given.to_path_buf(), real)),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Dirs {
    pub runtime: PathBuf,
    pub socket: PathBuf,
    pub state: PathBuf,
    pub idle: Option<Duration>,
    pub agent: Option<AgentId>,
}

pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Dirs, String> {
    let mut runtime = None;
    let mut socket = None;
    let mut state = None;
    let mut idle = Some(crate::serve::IDLE_EXIT);
    let mut agent = None;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let slot = match flag.as_str() {
            "--no-idle-exit" => {
                idle = None;
                continue;
            }
            "--agent" => {
                let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
                let id = AgentId::parse(&value)
                    .map_err(|_| format!("--agent '{value}' is not an agent id"))?;
                if agent.replace(id).is_some() {
                    return Err(format!("{flag} is given twice; {USAGE}"));
                }
                continue;
            }
            "--runtime-dir" => &mut runtime,
            "--socket-dir" => &mut socket,
            "--state-dir" => &mut state,
            _ => return Err(format!("unknown argument '{flag}'; {USAGE}")),
        };
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(format!("{flag} is given twice; {USAGE}"));
        }
    }
    if agent.is_some() && socket.is_some() {
        return Err(format!(
            "--socket-dir is a person's; an agent's helper binds no launch socket; {USAGE}"
        ));
    }
    match (runtime, state) {
        (Some(runtime), Some(state)) => Ok(Dirs {
            socket: socket.unwrap_or_else(|| runtime.clone()),
            runtime,
            state,
            idle,
            agent,
        }),
        _ => Err(USAGE.to_owned()),
    }
}

const USAGE: &str =
    "usage: maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]";

/// A uid is an agent's when its account is in `maknae-agents`; a host with no such group has
/// no agents.
pub fn is_agent(account: &HostAccount, agents_gid: Option<u32>) -> bool {
    agents_gid.is_some_and(|gid| account.named_groups.contains(&gid))
}

/// An agent's helper reads its own enrollment only: an agent's account can read no other agent's
/// files.
pub fn agent_map(
    is_agent: bool,
    uid: u32,
    agent: Option<&AgentId>,
    load: impl FnOnce(&AgentId) -> Result<AgentEnrollment, ConfigError>,
) -> Result<BTreeMap<AgentId, u32>, BootError> {
    match (is_agent, agent) {
        (false, None) => Ok(BTreeMap::new()),
        (false, Some(_)) => Err(BootError::AgentFlagForPerson),
        (true, None) => Err(BootError::NoAgentFlag(uid)),
        (true, Some(id)) => match load(id) {
            Ok(e) => Ok(BTreeMap::from([(e.id, e.uid)])),
            Err(ConfigError::NotFound { .. }) => Err(BootError::NotAnAgent(uid)),
            Err(e) => Err(BootError::Agents(e)),
        },
    }
}

pub fn system_clock() -> Clock {
    Arc::new(|| {
        maknae_io::now_since_epoch()
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_config::{AgentEnrollment, AgentRole};
    use std::os::unix::fs::PermissionsExt;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_two_directories_are_required() {
        assert_eq!(
            parse_args(args(&["--state-dir", "/s", "--runtime-dir", "/r"])),
            Ok(Dirs {
                runtime: "/r".into(),
                socket: "/r".into(),
                state: "/s".into(),
                idle: Some(crate::serve::IDLE_EXIT),
                agent: None,
            })
        );
        assert_eq!(
            parse_args(args(&["--runtime-dir", "/r"])),
            Err(USAGE.into())
        );
        assert_eq!(parse_args(args(&["--state-dir", "/s"])), Err(USAGE.into()));
        assert_eq!(parse_args(args(&[])), Err(USAGE.into()));
        assert_eq!(
            parse_args(args(&["--state-dir", "/s", "--runtime-dir"])),
            Err("--runtime-dir needs a value".into())
        );
        assert_eq!(
            parse_args(args(&["--config", "/c"])),
            Err(format!("unknown argument '--config'; {USAGE}"))
        );
    }

    #[test]
    fn a_directory_given_twice_is_refused() {
        for flag in ["--runtime-dir", "--socket-dir", "--state-dir"] {
            let given = [
                "--runtime-dir",
                "/r",
                "--state-dir",
                "/s",
                "--socket-dir",
                "/k",
                flag,
                "/other",
            ];
            assert_eq!(
                parse_args(args(&given)),
                Err(format!("{flag} is given twice; {USAGE}")),
                "{flag}"
            );
        }
    }

    #[test]
    fn no_idle_exit_keeps_the_helper_up_without_a_value() {
        for given in [
            &["--no-idle-exit", "--runtime-dir", "/r", "--state-dir", "/s"][..],
            &["--runtime-dir", "/r", "--no-idle-exit", "--state-dir", "/s"],
            &["--runtime-dir", "/r", "--state-dir", "/s", "--no-idle-exit"],
        ] {
            assert_eq!(
                parse_args(args(given)),
                Ok(Dirs {
                    runtime: "/r".into(),
                    socket: "/r".into(),
                    state: "/s".into(),
                    idle: None,
                    agent: None,
                }),
                "{given:?}"
            );
        }
        assert_eq!(
            parse_args(args(&["--no-idle-exit", "--runtime-dir", "/r"])),
            Err(USAGE.into())
        );
        assert_eq!(
            USAGE,
            "usage: maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]"
        );
    }

    #[test]
    fn the_socket_dir_is_given_apart_from_the_runtime_dir() {
        assert_eq!(
            parse_args(args(&[
                "--runtime-dir",
                "/run/user/1001/maknae-launch",
                "--socket-dir",
                "/run/maknae-launch/1001",
                "--state-dir",
                "/s",
            ])),
            Ok(Dirs {
                runtime: "/run/user/1001/maknae-launch".into(),
                socket: "/run/maknae-launch/1001".into(),
                state: "/s".into(),
                idle: Some(crate::serve::IDLE_EXIT),
                agent: None,
            })
        );
        assert_eq!(
            parse_args(args(&[
                "--runtime-dir",
                "/r",
                "--state-dir",
                "/s",
                "--socket-dir"
            ])),
            Err("--socket-dir needs a value".into())
        );
    }

    #[test]
    fn an_agents_helper_takes_no_socket_dir() {
        let given = parse_args(args(&[
            "--runtime-dir",
            "/r",
            "--state-dir",
            "/s",
            "--agent",
            "hobi",
            "--socket-dir",
            "/run/maknae-launch/1001",
        ]));
        assert!(
            given
                .as_ref()
                .is_err_and(|e| e.starts_with("--socket-dir is a person's")),
            "{given:?}"
        );
    }

    #[test]
    fn a_helpers_container_label_is_read_from_its_own_context_only_under_selinux() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let attr = dir.join("current");
        assert_eq!(container_label(false, &attr, false), Ok(Vec::new()));
        assert!(container_label(true, &attr, false).is_err());
        std::fs::write(
            &attr,
            b"staff_u:staff_r:maknae_launch_user_t:s0-s0:c0.c1023\0",
        )
        .unwrap();
        assert_eq!(
            container_label(true, &attr, false),
            Ok(crate::podman::render::tool_label(
                "staff_u:staff_r:maknae_launch_user_t:s0-s0:c0.c1023",
                false
            )
            .unwrap())
        );
        assert!(container_label(true, &attr, true).is_err());
        assert_eq!(container_label(false, &attr, false), Ok(Vec::new()));
        std::fs::write(&attr, b"staff_u:staff_r:staff_t:s0").unwrap();
        let e = container_label(true, &attr, false).unwrap_err();
        assert!(e.contains("staff_t"), "{e}");
        std::fs::write(&attr, [0xff, 0xfe]).unwrap();
        let e = container_label(true, &attr, false).unwrap_err();
        assert!(e.contains("not UTF-8"), "{e}");
        assert!(e.contains(attr.to_str().unwrap()), "{e}");
    }

    #[test]
    fn selinux_is_on_where_its_enforce_file_exists() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let enforce = dir.join("enforce");
        assert!(!selinux(&enforce).unwrap());
        assert!(!selinux(&dir.join("absent/enforce")).unwrap());
        std::fs::write(&enforce, b"1").unwrap();
        assert!(selinux(&enforce).unwrap());
        std::fs::write(&enforce, b"0").unwrap();
        assert!(selinux(&enforce).unwrap());
        std::fs::remove_file(&enforce).unwrap();
        std::fs::create_dir(&enforce).unwrap();
        assert!(selinux(&enforce).unwrap());
        let under_a_file = dir.join("file");
        std::fs::write(&under_a_file, b"").unwrap();
        let unreadable = under_a_file.join("enforce");
        let e = selinux(&unreadable).unwrap_err();
        assert!(
            matches!(&e, BootError::Selinux(p, _) if *p == unreadable),
            "{e:?}"
        );
        assert!(
            e.to_string().starts_with(&format!(
                "whether SELinux is on cannot be read from {} (",
                unreadable.display()
            )),
            "{e}"
        );
        assert_eq!(maknae_io::SELINUX_ENFORCE, "/sys/fs/selinux/enforce");
        assert_eq!(
            selinux(Path::new(maknae_io::SELINUX_ENFORCE)).unwrap(),
            Path::new(maknae_io::SELINUX_ENFORCE).exists()
        );
    }

    fn account(groups: &[u32]) -> HostAccount {
        HostAccount {
            uid: 2001,
            name: "hobi".into(),
            primary_gid: groups[0],
            shell: "/usr/sbin/nologin".into(),
            dir: "/var/lib/maknae-agents/hobi".into(),
            named_groups: groups.to_vec(),
        }
    }

    #[test]
    fn an_agent_is_a_member_of_maknae_agents() {
        assert!(is_agent(&account(&[100, 950]), Some(950)));
        assert!(is_agent(&account(&[950]), Some(950)));
        assert!(!is_agent(&account(&[100, 951]), Some(950)));
        assert!(!is_agent(&account(&[950]), None));
    }

    #[test]
    fn an_agent_helper_reads_only_its_own_enrollment() {
        let src = include_str!("start.rs");
        assert!(
            !src.contains("load_agents("),
            "start.rs reads every agent's files"
        );
        assert!(src.contains("maknae_config::load_agent_enrollment"));
    }

    fn enrolled(id: &str, uid: u32) -> AgentEnrollment {
        AgentEnrollment {
            id: AgentId::parse(id).unwrap(),
            account: format!("maknae-{id}"),
            uid,
            role: AgentRole::User,
        }
    }

    #[test]
    fn an_agent_map_never_reads_another_agents_files() {
        let hobi = AgentId::parse("hobi").unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let map = agent_map(true, 2001, Some(&hobi), |id| {
            asked.borrow_mut().push(id.clone());
            match id.as_str() {
                "hobi" => Ok(enrolled("hobi", 2001)),
                _ => Err(ConfigError::Io("permission denied".into())),
            }
        })
        .unwrap();
        assert_eq!(map, BTreeMap::from([(hobi.clone(), 2001)]));
        assert_eq!(asked.into_inner(), vec![hobi]);
    }

    #[test]
    fn an_agent_helper_without_agent_refuses() {
        let r = agent_map(true, 2001, None, |_| panic!("no load without --agent"));
        assert!(matches!(r, Err(BootError::NoAgentFlag(2001))));
        assert_eq!(
            r.unwrap_err().to_string(),
            "uid 2001 is in maknae-agents but no --agent was given; run sudo maknae enroll agent <id> --refresh-access"
        );
    }

    #[test]
    fn a_persons_helper_with_agent_refuses() {
        let hobi = AgentId::parse("hobi").unwrap();
        let r = agent_map(false, 1000, Some(&hobi), |_| {
            panic!("a person loads no agent")
        });
        assert!(matches!(r, Err(BootError::AgentFlagForPerson)));
        assert_eq!(
            agent_map(false, 1000, None, |_| panic!("a person loads no agent")).unwrap(),
            BTreeMap::new()
        );
    }

    #[test]
    fn an_enrollment_for_another_uid_is_not_this_agent() {
        let jin = AgentId::parse("jin").unwrap();
        let map = agent_map(true, 2001, Some(&jin), |_| Ok(enrolled("jin", 2002)));
        let source = trust_source(
            true,
            2001,
            &map.map_err(|_| ConfigError::Io("x".into())),
            None,
        );
        assert!(matches!(source, Err(BootError::NotAnAgent(2001))));
    }

    #[test]
    fn an_absent_enrollment_is_not_an_agent() {
        let hobi = AgentId::parse("hobi").unwrap();
        let r = agent_map(true, 2001, Some(&hobi), |_| {
            Err(ConfigError::NotFound {
                path: "/etc/maknae/agents/hobi/enrollment.yaml".into(),
            })
        });
        assert!(matches!(r, Err(BootError::NotAnAgent(2001))));
        let r = agent_map(true, 2001, Some(&hobi), |_| {
            Err(ConfigError::Io("denied".into()))
        });
        assert!(matches!(r, Err(BootError::Agents(ConfigError::Io(_)))));
    }

    #[test]
    fn the_agent_flag_names_one_valid_agent() {
        let base = ["--runtime-dir", "/r", "--state-dir", "/s"];
        let with = |extra: &[&str]| parse_args(args(&[&base[..], extra].concat()));
        assert_eq!(
            with(&["--agent", "hobi"]).unwrap().agent,
            Some(AgentId::parse("hobi").unwrap())
        );
        assert_eq!(
            with(&["--agent", "hobi", "--agent", "jin"]),
            Err(format!("--agent is given twice; {USAGE}"))
        );
        assert_eq!(
            with(&["--agent", "../x"]),
            Err("--agent '../x' is not an agent id".into())
        );
        assert_eq!(with(&["--agent"]), Err("--agent needs a value".into()));
    }

    #[test]
    fn the_system_clock_is_unix_milliseconds() {
        let before = maknae_io::now_since_epoch().unwrap().as_millis() as u64;
        let read = system_clock()().unwrap();
        let after = maknae_io::now_since_epoch().unwrap().as_millis() as u64;
        assert!(before <= read && read <= after, "{before} {read} {after}");
    }

    const CLIENT: &str = "agent_id: hobi\nvault:\n  url: https://vault.example:8200\n  auth:\n    type: approle\n    mount: maknae-agent-approle\n    role_id: role-uuid-1\n  kv_mount: maknae-kv\n  agent_prefix: maknae/agents\ndeployment_id: sentinel-806-agent\nagent_socket_path: /run/maknae-agent/maknaed.sock\nprompt_max_bytes: 262144\nprovider:\n  provider: openai\n  model: gpt-5.6\n  key:\n    subpath: openai/hobi\n    field: api_key\n  context_tokens: 128000\n  output_tokens: 16000\npersona: self\n";

    fn id(s: &str) -> AgentId {
        AgentId::parse(s).unwrap()
    }

    fn map() -> Result<BTreeMap<AgentId, u32>, ConfigError> {
        Ok(BTreeMap::from([(id("hobi"), 2001), (id("jin"), 2002)]))
    }

    #[test]
    fn an_agent_takes_its_client_files_domain() {
        let source = trust_source(true, 2002, &map(), Some("/home/x".into())).unwrap();
        assert_eq!(source, TrustSource::Agent(id("jin")));
        let etc = Path::new("/etc/maknae");
        let mut asked = None;
        let inputs = trust_inputs(&source, etc, |dir, who| {
            asked = Some((dir.to_path_buf(), who.clone()));
            maknae_config::parse_agent_client(who, &CLIENT.replace("hobi", "jin"))
        })
        .unwrap();
        assert_eq!(asked, Some((etc.to_path_buf(), id("jin"))));
        assert_eq!(
            inputs,
            TrustInputs {
                trust_domain: "sentinel-806-agent".into(),
                agent: Some(
                    maknae_config::parse_agent_client(&id("jin"), &CLIENT.replace("hobi", "jin"))
                        .unwrap()
                ),
            }
        );
        let refused = trust_inputs(&source, etc, |_, _| {
            Err(ConfigError::InvalidAgent("sentinel-806-client".into()))
        });
        assert!(
            matches!(&refused, Err(BootError::AgentClient(ConfigError::InvalidAgent(w))) if w == "sentinel-806-client"),
            "{refused:?}"
        );
    }

    #[test]
    fn an_agent_missing_from_the_map_refuses() {
        assert!(matches!(
            trust_source(true, 2003, &map(), Some("/home/x".into())),
            Err(BootError::NotAnAgent(2003))
        ));
        let unread = Err(ConfigError::InvalidLaunchFile("sentinel-806".into()));
        assert!(matches!(
            trust_source(true, 2001, &unread, Some("/home/x".into())),
            Err(BootError::Agents(ConfigError::InvalidLaunchFile(_)))
        ));
    }

    #[test]
    fn a_person_takes_the_cli_configs_domain() {
        let home = tempfile::tempdir().unwrap();
        let unread = Err(ConfigError::InvalidLaunchFile("never read".into()));
        let source = trust_source(false, 1000, &unread, Some(home.path().into())).unwrap();
        let dir = home.path().join(".maknae");
        assert_eq!(source, TrustSource::Person(dir.clone()));

        let missing = trust_inputs(&source, Path::new("/etc/maknae"), |_, _| unreachable!());
        assert!(
            matches!(&missing, Err(BootError::PersonConfig(d, _)) if *d == dir),
            "{missing:?}"
        );

        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("maknae.yaml");
        std::fs::write(
            &file,
            "core:\n  deployment_id: sentinel-806-person\nvault:\n  url: https://v.example:8200\ntransport: {}\nagent: {}\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inputs =
            trust_inputs(&source, Path::new("/etc/maknae"), |_, _| unreachable!()).unwrap();
        assert_eq!(
            inputs,
            TrustInputs {
                trust_domain: "sentinel-806-person".into(),
                agent: None,
            }
        );

        std::fs::write(&file, "core:\n  deployment_id: d\n").unwrap();
        let no_vault =
            trust_inputs(&source, Path::new("/etc/maknae"), |_, _| unreachable!()).unwrap();
        assert_eq!(no_vault.trust_domain, "d");

        for body in [
            "core:\n  schema_version: 1\n",
            "vault:\n  url: https://v.example:8200\n  deployment_id: d\n",
        ] {
            std::fs::write(&file, body).unwrap();
            let refused = trust_inputs(&source, Path::new("/etc/maknae"), |_, _| unreachable!());
            assert!(
                matches!(&refused, Err(BootError::PersonConfig(d, e))
                    if *d == dir && e == "required config key absent: core.deployment_id"),
                "{refused:?}"
            );
        }
    }

    fn issuer_file(tls: &Path, ca: &maknae_vault::test_pki::TestCa) {
        std::fs::create_dir_all(tls).unwrap();
        std::fs::set_permissions(tls, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pin = tls.join(maknae_vault::INT_CA_FILE);
        std::fs::write(&pin, ca.pem()).unwrap();
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn test_ca() -> maknae_vault::test_pki::TestCa {
        maknae_crypto::init().unwrap();
        maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87)
    }

    #[test]
    fn a_persons_helper_with_no_tls_directory_of_its_own_starts_on_the_hosts_public_issuer() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(PERSON_CONFIG_DIR);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("maknae.yaml");
        std::fs::write(
            &file,
            "core:\n  deployment_id: sentinel-806-public\nvault:\n  url: https://v.example:8200\n  auth:\n    type: userpass\n    mount: userpass\n  kv_mount: maknae-kv\n  user_prefix: maknae/users\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let unread = Err(ConfigError::InvalidLaunchFile("never read".into()));
        let source = trust_source(false, 1000, &unread, Some(home.path().into())).unwrap();
        let etc = tempfile::tempdir().unwrap();
        let inputs = trust_inputs(&source, etc.path(), |_, _| unreachable!()).unwrap();
        assert_eq!(
            inputs,
            TrustInputs {
                trust_domain: "sentinel-806-public".into(),
                agent: None,
            }
        );
        let public = test_ca();
        let me = maknae_io::effective_uid();
        let pin = issuer_pin(&source, etc.path(), me, etc.path(), || Ok(public.pin())).unwrap();
        assert_eq!(pin.int_der, public.pin().int_der);

        let own = test_ca();
        issuer_file(&dir.join("tls"), &own);
        issuer_file(&etc.path().join("tls"), &own);
        let pin = issuer_pin(&source, etc.path(), me, etc.path(), || Ok(public.pin())).unwrap();
        assert_eq!(
            pin.int_der,
            public.pin().int_der,
            "a person's helper reads neither its own tls directory nor the one under etc"
        );
    }

    #[test]
    fn an_agents_helper_reads_the_issuer_under_etc_and_never_the_public_home() {
        let etc = tempfile::tempdir().unwrap();
        std::fs::set_permissions(etc.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = maknae_io::effective_uid();
        let source = TrustSource::Agent(id("jin"));
        assert!(issuer_pin(&source, etc.path(), me, etc.path(), || unreachable!()).is_err());
        let issuer = test_ca();
        issuer_file(&etc.path().join("tls"), &issuer);
        let pin = issuer_pin(&source, etc.path(), me, etc.path(), || {
            panic!("an agent's helper read the public home")
        })
        .unwrap();
        assert_eq!(pin.int_der, issuer.pin().int_der);
    }

    #[test]
    fn an_agents_issuer_pin_is_refused_by_name_unless_its_owner_alone_can_change_it() {
        let etc = tempfile::tempdir().unwrap();
        std::fs::set_permissions(etc.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = maknae_io::effective_uid();
        let source = TrustSource::Agent(id("jin"));
        let tls = etc.path().join("tls");
        issuer_file(&tls, &test_ca());
        let pin = tls.join(maknae_vault::INT_CA_FILE);
        let refused = |owner: u32| {
            issuer_pin(&source, etc.path(), owner, etc.path(), || unreachable!())
                .err()
                .expect("refused")
                .to_string()
        };
        let named = format!("the CA pin {} cannot be trusted: ", pin.display());
        let other = refused(me + 1);
        assert!(other.starts_with(&named), "{other}");
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o664)).unwrap();
        let writable = refused(me);
        assert!(writable.starts_with(&named), "{writable}");
    }

    #[test]
    fn a_person_with_no_home_refuses() {
        assert!(matches!(
            trust_source(false, 1000, &map(), None),
            Err(BootError::NoHome(1000))
        ));
    }

    use crate::podman::conf::spawn_env;
    use crate::podman::seam::{ExecOutput, ExecSpec, RecordingExec};
    use crate::podman::target::RecordingProc;
    use maknae_io::cgroup::{CgroupCall, CgroupOp, RecordingCgroup};
    use maknae_io::program::Program;

    const UNIT: &str = "/system.slice/maknae-launch@1001.service";

    #[test]
    fn the_helper_moves_to_a_leaf_before_the_unit_takes_controllers() {
        let own = RecordingCgroup::new(UNIT);
        cgroups(&own).unwrap();
        assert_eq!(
            own.calls(),
            [
                CgroupCall::EnterLeaf(format!("{UNIT}/helper")),
                CgroupCall::Enable(
                    UNIT.into(),
                    vec!["cpu".into(), "memory".into(), "pids".into()]
                ),
            ]
        );
        for op in [CgroupOp::EnterLeaf, CgroupOp::Enable] {
            let own = RecordingCgroup::new(UNIT);
            own.fail(op);
            let refused = cgroups(&own).unwrap_err();
            assert!(matches!(refused, BootError::Cgroup(_)), "{op:?}");
            assert!(refused.to_string().contains("Delegate=yes"), "{refused}");
        }
    }

    fn private_dir(path: &Path) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn runtime() -> (tempfile::TempDir, PathBuf, Anchor) {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        private_dir(&dir);
        let anchor = maknae_io::open_anchor(
            &dir,
            AnchorRequired {
                owner: Some(maknae_io::effective_uid()),
                mode_mask: Some(0o077),
            },
            StrategyPref::Auto,
        )
        .unwrap();
        (t, dir, anchor)
    }

    #[test]
    fn a_directory_given_through_a_symlink_is_refused_with_its_real_path() {
        let uid = maknae_io::effective_uid();
        for flag in ["--runtime-dir", "--state-dir"] {
            let (_t, base, _) = runtime();
            let real = base.join("parent/real");
            private_dir(&real);
            let link = base.join("link");
            std::os::unix::fs::symlink(base.join("parent"), &link).unwrap();
            let link = link.join("real");
            assert!(open_dir(flag, &real, uid).is_ok(), "{flag}");
            let refused = open_dir(flag, &link, uid).map(|_| ()).unwrap_err();
            assert!(
                matches!(&refused, BootError::NotCanonical(f, given, canon) if *f == flag && *given == link && *canon == real),
                "{flag}: {refused}"
            );
            let (_t, other, _) = runtime();
            assert!(matches!(
                open_dir(flag, &other.join("absent"), uid),
                Err(BootError::Dir(f, _)) if f == flag
            ));
        }
    }

    #[test]
    fn the_probe_gets_a_fresh_directory_of_generated_configuration() {
        let (_t, dir, anchor) = runtime();
        let probe = dir.join(PROBE);
        private_dir(&probe.join("root/overlay"));
        std::fs::write(probe.join("root/overlay/stale"), b"sentinel-807").unwrap();

        let made = probe_dir(&anchor, &RuntimePaths::default()).unwrap();
        assert!(!probe.join("root").exists());
        assert_eq!(made.roots, Roots::within(&probe));
        assert_eq!(
            made.dirs,
            SpawnDirs {
                config: probe.join("config"),
                runtime: probe.join("xdg"),
                tmp: probe.join("tmp"),
            }
        );
        for (_, value) in spawn_env(&made.dirs) {
            let value = PathBuf::from(value);
            if value.starts_with(&probe) {
                assert!(value.exists(), "{}", value.display());
            }
        }
        let storage =
            std::fs::read_to_string(probe.join("config/containers/storage.conf")).unwrap();
        assert_eq!(storage, crate::podman::conf::storage_conf(&made.roots));
        for d in [
            "xdg",
            "tmp",
            "config/docker",
            ".",
            "config/.config/containers/registries.d",
        ] {
            let mode = std::fs::metadata(probe.join(d))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "{d}");
        }

        assert!(!probe
            .join("config/.config/containers/registries.conf.d")
            .exists());
        made.held.wipe();
        assert!(!probe.exists());
        std::os::unix::fs::symlink(dir.join("elsewhere"), &probe).unwrap();
        let refused = probe_dir(&anchor, &RuntimePaths::default())
            .map(drop)
            .unwrap_err();
        assert!(matches!(refused, BootError::ProbeDir(_)));
        assert!(
            refused.to_string().contains("probe cannot be made"),
            "{refused}"
        );
        assert!(!dir.join("elsewhere").exists());
    }

    #[test]
    fn a_leftover_list_escapes_each_name_and_is_capped() {
        let forged = PathBuf::from("root/x\nmaknae-launch: forged");
        let said = listed(&[forged]);
        assert_eq!(said, r#""root/x\nmaknae-launch: forged""#);
        assert!(!said.contains('\n'));
        let many: Vec<PathBuf> = (0..20).map(|n| PathBuf::from(format!("f{n}"))).collect();
        let said = listed(&many);
        assert_eq!(
            said,
            r#""f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7" and 12 more"#
        );
        assert_eq!(
            listed(&many[..8]),
            r#""f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7""#
        );
    }

    #[test]
    fn a_stale_probe_that_cannot_be_wiped_refuses_the_start() {
        let (_t, dir, anchor) = runtime();
        let locked = dir.join(PROBE).join("root/overlay");
        private_dir(&locked);
        std::fs::write(locked.join("stale"), b"sentinel-807").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        let refused = probe_dir(&anchor, &RuntimePaths::default()).map(drop);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(
                &refused,
                Err(BootError::ProbeDir(PlacementError::Io(IoError::Io {
                    kind: maknae_io::IoKind::DirectoryNotEmpty,
                    ..
                })))
            ),
            "{refused:?}"
        );
    }

    fn dirs() -> SpawnDirs {
        SpawnDirs {
            config: "/run/maknae-launch/1001/probe/config".into(),
            runtime: "/run/maknae-launch/1001/probe/xdg".into(),
            tmp: "/run/maknae-launch/1001/probe/tmp".into(),
        }
    }

    const STORE: &str = "/var/lib/maknae-launch/1001/storage";

    fn hosted<'a>(
        exec: &'a dyn Exec,
        own: &'a RecordingCgroup,
        proc: &'a RecordingProc,
    ) -> Host<'a> {
        Host {
            exec,
            proc,
            own,
            root_owner: maknae_io::effective_uid(),
            keys_from: Path::new("/"),
            drop_ins: Path::new("/nonexistent"),
            image_store: Path::new(STORE),
            pause: pause(),
            euid: HELPER_UID,
            user_namespaces: Path::new(NO_USERNS),
        }
    }

    fn launch_env(dir: &Path) -> Vec<(&'static str, std::ffi::OsString)> {
        spawn_env(&SpawnDirs {
            runtime: dir.join("xdg"),
            ..dirs()
        })
    }

    fn rm_in(dir: &Path) -> ExecSpec {
        let roots = Roots::within(dir);
        let mut args = roots.args();
        args.push(format!("--storage-opt=additionalimagestore={STORE}").into());
        args.extend(["rm", "--all", "--force"].map(std::ffi::OsString::from));
        ExecSpec {
            program: Program::Podman,
            args,
            env: launch_env(dir),
            stdin: None,
            cgroup: None,
        }
    }

    fn pause_in(dir: &Path) -> ExecSpec {
        let mut args = Roots::within(&dir.join("tmp/sweep")).args();
        args.push("info".into());
        ExecSpec {
            program: Program::Podman,
            args,
            env: launch_env(dir),
            stdin: None,
            cgroup: None,
        }
    }

    fn per_launch(calls: &[ExecSpec], dir: &Path) -> Vec<ExecSpec> {
        let root = format!("--root={}/", dir.display());
        calls
            .iter()
            .filter(|c| c.args[0].to_str().unwrap().starts_with(&root))
            .cloned()
            .collect()
    }

    fn dead_helper(dir: &Path) -> PathBuf {
        let launches = dir.join(LAUNCHES);
        private_dir(&launches);
        for name in ["0a1b", "2c3d"] {
            private_dir(&launches.join(name).join("root/overlay"));
            private_dir(&launches.join(name).join("runroot"));
            std::fs::write(launches.join(name).join("env"), b"GH_TOKEN=sentinel-807").unwrap();
            private_dir(&launches.join(name).join("xdg/libpod/tmp"));
            std::fs::write(launches.join(name).join(PAUSE_PID), b"4242\n").unwrap();
        }
        let outside = dir.join("outside");
        private_dir(&outside);
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        std::os::unix::fs::symlink(&outside, launches.join("planted")).unwrap();
        std::fs::write(launches.join("junk"), b"j").unwrap();
        launches
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweep_removes_a_dead_helpers_launches() {
        let (_t, dir, _anchor) = runtime();
        let launches = dead_helper(&dir);
        let own = RecordingCgroup::new(UNIT);
        own.set_children(&["helper", "launch-0a1b", "launch-gone", "other", "launcher"]);
        let seen = own.clone();
        let exec = RecordingExec::new(move |spec| {
            let killed = seen
                .calls()
                .iter()
                .filter(|c| matches!(c, CgroupCall::Kill(_)))
                .count();
            assert_eq!(killed, 2, "the stray cgroups are killed before podman runs");
            let root = PathBuf::from(spec.args[0].to_str().unwrap().trim_start_matches("--root="));
            let launch = match spec.args.iter().any(|a| a == "info") {
                true => root.ancestors().nth(3).unwrap().to_path_buf(),
                false => root.parent().unwrap().to_path_buf(),
            };
            assert!(launch.join("env").exists(), "podman runs before the wipe");
            assert!(
                !launch.join(PAUSE_PID).exists(),
                "a dead pause's pid file is gone before podman runs"
            );
            Ok(ExecOutput {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        });

        let proc = RecordingProc::default();
        let warnings = sweep(&hosted(&exec, &own, &proc), &dir, &dirs())
            .await
            .unwrap();

        let calls = exec.calls();
        assert_eq!(calls.len(), 4);
        for name in ["0a1b", "2c3d"] {
            let at = launches.join(name);
            assert_eq!(per_launch(&calls, &at), [pause_in(&at), rm_in(&at)]);
        }
        assert!(!launches.join("0a1b").exists());
        assert!(!launches.join("2c3d").exists());
        let mut paused = proc.paused();
        paused.sort();
        assert_eq!(
            paused,
            [
                launches.join("0a1b/xdg/libpod/tmp/pause.pid"),
                launches.join("2c3d/xdg/libpod/tmp/pause.pid")
            ]
        );
        assert!(launches.join("junk").exists());
        assert!(std::fs::symlink_metadata(launches.join("planted")).is_ok());
        assert_eq!(std::fs::read(dir.join("outside/kept")).unwrap(), b"kept");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        for name in ["planted", "junk"] {
            let named = format!("{:?}", launches.join(name));
            assert!(
                warnings
                    .iter()
                    .any(|w| w.starts_with(&named) && w.contains("is not a launch directory")),
                "{name}: {warnings:?}"
            );
        }
        let a = format!("{UNIT}/launch-0a1b");
        let gone = format!("{UNIT}/launch-gone");
        assert_eq!(
            own.calls(),
            [
                CgroupCall::Children(UNIT.into()),
                CgroupCall::Child(a.clone()),
                CgroupCall::Child(gone.clone()),
                CgroupCall::Kill(a.clone()),
                CgroupCall::Kill(gone.clone()),
                CgroupCall::Populated(a.clone()),
                CgroupCall::Populated(gone.clone()),
                CgroupCall::RemoveSubtree(a),
                CgroupCall::RemoveSubtree(gone),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_sweep_that_cannot_finish_warns_and_carries_on() {
        let (_t, dir, _anchor) = runtime();
        let launches = dead_helper(&dir);
        std::fs::remove_file(launches.join("planted")).unwrap();
        std::fs::remove_file(launches.join("junk")).unwrap();
        private_dir(&launches.join("0a1b/root/locked"));
        std::fs::write(launches.join("0a1b/root/locked/f"), b"x").unwrap();
        std::fs::set_permissions(
            launches.join("0a1b/root/locked"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let own = RecordingCgroup::new(UNIT);
        own.set_children(&["launch-0a1b"]);
        own.fail(CgroupOp::Kill);
        own.fail(CgroupOp::RemoveSubtree);
        let exec =
            RecordingExec::new(
                |spec| match spec.args[0].to_str().unwrap().contains("0a1b") {
                    true => Ok(ExecOutput {
                        code: Some(125),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }),
                    false => Err(io::Error::other("sentinel-807-spawn")),
                },
            );

        let proc = RecordingProc::default().failing_pause().with_live_pause();
        let warnings = sweep(&hosted(&exec, &own, &proc), &dir, &dirs())
            .await
            .unwrap();
        std::fs::set_permissions(
            launches.join("0a1b/root/locked"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        let a = format!("{:?}", launches.join("0a1b"));
        let c = format!("{:?}", launches.join("2c3d"));
        assert_eq!(warnings.len(), 7, "{warnings:?}");
        assert!(warnings[0].starts_with(&format!(
            "the stray cgroup {UNIT}/launch-0a1b cannot be killed"
        )));
        assert!(warnings[6].starts_with(&format!(
            "the stray cgroup {UNIT}/launch-0a1b cannot be removed"
        )));
        for want in [
            format!("podman rm in {a} exited 125"),
            format!("the pause process of {a} cannot be ended: sentinel-807-pause"),
            format!("{a} was not wholly removed"),
            format!("podman rm in {c} could not run: sentinel-807-spawn"),
            format!("the pause process of {c} cannot be ended: sentinel-807-pause"),
        ] {
            assert!(
                warnings[1..6]
                    .iter()
                    .any(|w| w == &want || w.starts_with(&want)),
                "{want}: {warnings:?}"
            );
        }
        assert!(!launches.join("2c3d").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_live_pause_of_a_dead_launch_is_joined_not_replaced() {
        let (_t, dir, _anchor) = runtime();
        let launches = dead_helper(&dir);
        let own = RecordingCgroup::new(UNIT);
        let exec = RecordingExec::new(|spec| {
            let root = PathBuf::from(spec.args[0].to_str().unwrap().trim_start_matches("--root="));
            assert!(root.parent().unwrap().join(PAUSE_PID).exists());
            Ok(ExecOutput {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        });
        let proc = RecordingProc::default().with_live_pause();
        sweep(&hosted(&exec, &own, &proc), &dir, &dirs())
            .await
            .unwrap();
        let calls = exec.calls();
        for name in ["0a1b", "2c3d"] {
            let at = launches.join(name);
            assert_eq!(per_launch(&calls, &at), [rm_in(&at)]);
        }
        let mut asked = proc.pause_checked();
        asked.sort();
        assert_eq!(
            asked,
            [
                launches.join("0a1b").join(PAUSE_PID),
                launches.join("2c3d").join(PAUSE_PID)
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stray_that_never_empties_is_waited_for_once_however_many_launches() {
        let (_t, dir, _anchor) = runtime();
        dead_helper(&dir);
        let own = RecordingCgroup::new(UNIT);
        own.set_children(&["launch-0a1b"]);
        own.set_populated(true);
        own.set_populated_after_kill(usize::MAX);
        let exec = RecordingExec::new(|_| {
            Ok(ExecOutput {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        });
        let before = tokio::time::Instant::now();
        sweep(
            &hosted(&exec, &own, &RecordingProc::default().with_live_pause()),
            &dir,
            &dirs(),
        )
        .await
        .unwrap();
        let reads = own
            .calls()
            .iter()
            .filter(|c| matches!(c, CgroupCall::Populated(_)))
            .count();
        assert_eq!(reads, crate::podman::target::GRACE_POLLS as usize);
        assert_eq!(exec.calls().len(), 2);
        assert!(
            before.elapsed()
                < crate::podman::target::POPULATED_POLL * (crate::podman::target::GRACE_POLLS + 1)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweep_waits_for_killed_strays_to_empty_and_tries_a_refused_rm_again() {
        let (_t, dir, _anchor) = runtime();
        let launches = dead_helper(&dir);
        let own = RecordingCgroup::new(UNIT);
        own.set_children(&["launch-0a1b"]);
        own.set_populated(true);
        own.set_populated_after_kill(3);
        let seen = own.clone();
        let tried = std::sync::Arc::new(std::sync::Mutex::new(Vec::<std::ffi::OsString>::new()));
        let exec = {
            let tried = std::sync::Arc::clone(&tried);
            RecordingExec::new(move |spec| {
                let reads = seen
                    .calls()
                    .iter()
                    .filter(|c| matches!(c, CgroupCall::Populated(_)))
                    .count();
                assert!(reads >= 3, "the killed strays are empty before podman runs");
                let mut tried = tried.lock().unwrap();
                let again = tried.contains(&spec.args[0]);
                tried.push(spec.args[0].clone());
                Ok(ExecOutput {
                    code: Some(if again { 0 } else { 125 }),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            })
        };
        let warnings = sweep(
            &hosted(&exec, &own, &RecordingProc::default().with_live_pause()),
            &dir,
            &dirs(),
        )
        .await
        .unwrap();
        assert_eq!(exec.calls().len(), 4);
        assert_eq!(warnings.len(), 2, "only planted and junk: {warnings:?}");
        assert!(!launches.join("0a1b").exists());
        assert!(!launches.join("2c3d").exists());

        let (_t, dir, _anchor) = runtime();
        let launches = dead_helper(&dir);
        std::fs::remove_file(launches.join("planted")).unwrap();
        std::fs::remove_file(launches.join("junk")).unwrap();
        let refusing = RecordingExec::new(|_| {
            Ok(ExecOutput {
                code: Some(125),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        });
        let warnings = sweep(
            &hosted(
                &refusing,
                &RecordingCgroup::new(UNIT),
                &RecordingProc::default().with_live_pause(),
            ),
            &dir,
            &dirs(),
        )
        .await
        .unwrap();
        assert_eq!(refusing.calls().len(), 4);
        let mut want: Vec<String> = ["0a1b", "2c3d"]
            .iter()
            .map(|n| format!("podman rm in {:?} exited 125", launches.join(n)))
            .collect();
        let mut got = warnings;
        got.sort();
        want.sort();
        assert_eq!(got, want);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_or_killed_podman_rm_warns_and_the_launch_is_still_wiped() {
        let (_t, dir, _anchor) = runtime();
        let launches = dead_helper(&dir);
        std::fs::remove_file(launches.join("planted")).unwrap();
        std::fs::remove_file(launches.join("junk")).unwrap();
        let own = RecordingCgroup::new(UNIT);
        let hung = RecordingExec::new(|_| {
            Ok(ExecOutput {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        })
        .delayed(RM_TIMEOUT + std::time::Duration::from_secs(1));
        let warnings = sweep(
            &hosted(&hung, &own, &RecordingProc::default().with_live_pause()),
            &dir,
            &dirs(),
        )
        .await
        .unwrap();
        assert_eq!(RM_TIMEOUT, std::time::Duration::from_secs(60));
        assert_eq!(hung.kills(), 2);
        let mut want: Vec<String> = ["0a1b", "2c3d"]
            .iter()
            .map(|n| format!("podman rm in {:?} timed out after 60s", launches.join(n)))
            .collect();
        let mut got = warnings.clone();
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert!(!launches.join("0a1b").exists());
        assert!(!launches.join("2c3d").exists());

        let launches = dead_helper(&dir);
        std::fs::remove_file(launches.join("planted")).unwrap();
        std::fs::remove_file(launches.join("junk")).unwrap();
        let killed = RecordingExec::new(|_| Ok(ExecOutput::default()));
        let warnings = sweep(
            &hosted(&killed, &own, &RecordingProc::default().with_live_pause()),
            &dir,
            &dirs(),
        )
        .await
        .unwrap();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings
            .iter()
            .all(|w| w.ends_with(" was killed by a signal")));
    }

    #[test]
    fn what_is_left_is_listed_by_path() {
        assert_eq!(
            listed(&[PathBuf::from("/a b"), PathBuf::from("/c")]),
            r#""/a b", "/c""#
        );
        assert_eq!(listed(&[]), "");
    }

    #[tokio::test]
    async fn a_sweep_reaches_nothing_it_cannot_trust() {
        let (_t, dir, _anchor) = runtime();
        let own = RecordingCgroup::new(UNIT);
        let exec = RecordingExec::new(|_| unreachable!());
        assert_eq!(
            sweep(
                &hosted(&exec, &own, &RecordingProc::default()),
                &dir,
                &dirs()
            )
            .await
            .unwrap(),
            Vec::<String>::new()
        );

        std::fs::create_dir(dir.join(LAUNCHES)).unwrap();
        std::fs::set_permissions(dir.join(LAUNCHES), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let refused = sweep(
            &hosted(&exec, &own, &RecordingProc::default()),
            &dir,
            &dirs(),
        )
        .await
        .unwrap_err();
        assert!(matches!(refused, BootError::Sweep(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("launches cannot be swept"),
            "{refused}"
        );

        std::fs::remove_dir(dir.join(LAUNCHES)).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join(LAUNCHES)).unwrap();
        private_dir(&dir.join("elsewhere/x"));
        assert!(matches!(
            sweep(
                &hosted(&exec, &own, &RecordingProc::default()),
                &dir,
                &dirs()
            )
            .await,
            Err(BootError::Sweep(_))
        ));
        assert!(dir.join("elsewhere/x").exists());

        for op in [CgroupOp::Children, CgroupOp::Child] {
            let own = RecordingCgroup::new(UNIT);
            own.set_children(&["launch-1"]);
            own.fail(op);
            assert!(matches!(
                sweep(
                    &hosted(&exec, &own, &RecordingProc::default()),
                    &dir,
                    &dirs()
                )
                .await,
                Err(BootError::Cgroup(_))
            ));
        }
    }

    const VERSION: &[u8] = br#"{"Client":{"Version":"5.8.2"}}"#;
    const INFO: &[u8] = br#"{"host":{"cgroupVersion":"v2","security":{"rootless":true},"idMappings":{"uidmap":[{"container_id":0,"host_id":1001,"size":1},{"container_id":1,"host_id":165536,"size":65536}],"gidmap":[{"container_id":0,"host_id":1001,"size":1},{"container_id":1,"host_id":165536,"size":65536}]}}}"#;
    const INFO_NO_SUBIDS: &[u8] = br#"{"host":{"cgroupVersion":"v2","security":{"rootless":true},"idMappings":{"uidmap":[{"container_id":0,"host_id":1001,"size":1}],"gidmap":[{"container_id":0,"host_id":1001,"size":1}]}}}"#;

    fn runtime_answer(version: &'static [u8]) -> RecordingExec {
        runtime_answer_with(version, INFO)
    }

    fn runtime_answer_with(version: &'static [u8], info: &'static [u8]) -> RecordingExec {
        RecordingExec::new(move |s| {
            let out = |b: &[u8]| {
                Ok(ExecOutput {
                    code: Some(0),
                    stdout: b.to_vec(),
                    stderr: Vec::new(),
                })
            };
            match (
                s.program,
                s.args.iter().any(|a| a == "info"),
                s.args.iter().any(|a| a == "rm"),
            ) {
                (Program::Cosign, _, _) => out(br#"{"gitVersion":"v3.1.6"}"#),
                (_, true, _) => out(info),
                (_, _, true) => out(b""),
                _ => out(version),
            }
        })
    }

    fn launch_site(swap: bool, dir: &Path) -> LaunchFile {
        LaunchFile {
            allow_unencrypted_swap: swap,
            images: maknae_config::ImageChecks::default(),
            runtime: planted(dir),
            ..LaunchFile::default()
        }
    }

    fn planted(dir: &Path) -> RuntimePaths {
        let at = dir.join("rt");
        let helpers = at.join("podman");
        std::fs::create_dir_all(&helpers).unwrap();
        for d in [&at, &helpers] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let exe = |name: &str| {
            let path = at.join(name);
            std::fs::write(&path, b"#!/bin/true\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        exe("catatonit");
        RuntimePaths {
            oci_runtime: "crun".into(),
            oci_runtime_path: exe("crun"),
            conmon: exe("conmon"),
            helper_binaries: helpers,
        }
    }

    #[tokio::test]
    async fn the_start_up_sets_cgroups_probes_checks_then_sweeps() {
        let ns = userns("63229\n");
        let (_t, dir, anchor) = runtime();
        let launches = dead_helper(&dir);
        std::fs::remove_file(launches.join("planted")).unwrap();
        std::fs::remove_file(launches.join("junk")).unwrap();
        let own = RecordingCgroup::new(UNIT);
        own.set_children(&["launch-0a1b"]);
        let exec = runtime_answer(VERSION);
        let shortnames = dir.join("drop-ins");
        private_dir(&shortnames);
        crate::fixture::file(
            shortnames.join("000-shortnames.conf"),
            "[aliases]\n  \"alpine\" = \"docker.io/library/alpine\"\n",
        );
        let warnings = prepare(
            &launch_site(true, &dir),
            &dir,
            &anchor,
            host(ns.path(), &exec, &own, &dir, &shortnames),
        )
        .await
        .unwrap();
        assert_eq!(
            warnings,
            [crate::podman::runtime::Warning::SwapOverride.to_string()]
        );
        assert!(!dir.join(PROBE).exists());
        assert!(!launches.join("0a1b").exists());
        let programs: Vec<(Program, String)> = exec
            .calls()
            .iter()
            .map(|c| {
                (
                    c.program,
                    c.args.last().unwrap().to_string_lossy().into_owned(),
                )
            })
            .collect();
        assert_eq!(
            programs[..3],
            [
                (Program::Podman, "json".to_owned()),
                (Program::Podman, "json".to_owned()),
                (Program::Cosign, "--json".to_owned()),
            ]
        );
        let pause_then_rm = [
            (Program::Podman, "info".to_owned()),
            (Program::Podman, "--force".to_owned()),
        ];
        assert_eq!(
            programs[3..],
            [pause_then_rm.clone(), pause_then_rm].concat()
        );
        assert!(!launches.join("2c3d").exists());
        assert_eq!(
            own.calls()[..2],
            [
                CgroupCall::EnterLeaf(format!("{UNIT}/helper")),
                CgroupCall::Enable(
                    UNIT.into(),
                    vec!["cpu".into(), "memory".into(), "pids".into()]
                ),
            ]
        );
        assert!(own
            .calls()
            .contains(&CgroupCall::Kill(format!("{UNIT}/launch-0a1b"))));

        let no_sbom = LaunchFile {
            images: maknae_config::ImageChecks {
                sbom: false,
                ..maknae_config::ImageChecks::default()
            },
            ..launch_site(false, &dir)
        };
        let exec = runtime_answer(VERSION);
        let failing = RecordingProc::default().failing_pause();
        let warnings = prepare(
            &no_sbom,
            &dir,
            &anchor,
            Host {
                proc: &failing,
                ..host(ns.path(), &exec, &own, &dir, &shortnames)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            warnings,
            [
                crate::podman::runtime::Warning::CheckOff("sbom").to_string(),
                "the runtime probe's pause process cannot be ended: sentinel-807-pause".into()
            ]
        );
        assert_eq!(
            failing.paused(),
            [dir.join(PROBE).join("xdg/libpod/tmp/pause.pid")]
        );
        assert!(exec.calls().iter().all(|c| c.program == Program::Podman));
    }

    fn host<'a>(
        user_namespaces: &'a Path,
        exec: &'a RecordingExec,
        own: &'a RecordingCgroup,
        keys_from: &'a Path,
        drop_ins: &'a Path,
    ) -> Host<'a> {
        Host {
            exec,
            proc: Box::leak(Box::new(RecordingProc::default())),
            own,
            root_owner: maknae_io::effective_uid(),
            keys_from,
            drop_ins,
            image_store: Path::new(STORE),
            pause: Box::leak(Box::new([planted(keys_from)
                .oci_runtime_path
                .with_file_name("catatonit")])),
            euid: HELPER_UID,
            user_namespaces,
        }
    }

    const HELPER_UID: u32 = 1001;
    const NO_USERNS: &str = "/nonexistent-845/max_user_namespaces";

    struct UserNs {
        _dir: tempfile::TempDir,
        path: PathBuf,
    }

    impl UserNs {
        fn path(&self) -> &Path {
            &self.path
        }
    }

    fn userns(body: &str) -> UserNs {
        userns_in(&std::env::temp_dir(), body)
    }

    fn userns_in(root: &Path, body: &str) -> UserNs {
        let dir = tempfile::Builder::new().tempdir_in(root).unwrap();
        let path = dir.path().join("max_user_namespaces");
        std::fs::write(&path, body).unwrap();
        UserNs { _dir: dir, path }
    }

    #[test]
    fn the_userns_fixture_leaves_nothing_in_its_root() {
        let root = tempfile::tempdir().unwrap();
        let fixture = userns_in(root.path(), "63229\n");
        assert_eq!(std::fs::read_to_string(fixture.path()).unwrap(), "63229\n");
        drop(fixture);
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    fn rootful(site: LaunchFile) -> LaunchFile {
        LaunchFile {
            mode: RuntimeMode::Rootful,
            ..site
        }
    }

    fn never() -> RecordingExec {
        RecordingExec::new(|spec| panic!("sentinel-845-exec: {spec:?}"))
    }

    fn untouched(exec: &RecordingExec, own: &RecordingCgroup, dir: &Path, launches: &Path) {
        assert!(exec.calls().is_empty(), "{:?}", exec.calls());
        assert!(own.calls().is_empty(), "{:?}", own.calls());
        assert!(!dir.join(PROBE).exists());
        for name in ["0a1b", "2c3d"] {
            assert!(launches.join(name).join("env").exists(), "{name}");
        }
    }

    #[tokio::test]
    async fn a_helper_running_as_root_refuses_in_both_modes() {
        let ns = userns("63229\n");
        let (_t, dir, anchor) = runtime();
        let launches = dead_helper(&dir);
        for site in [launch_site(false, &dir), rootful(launch_site(false, &dir))] {
            let exec = never();
            let own = RecordingCgroup::new(UNIT);
            let refused = prepare(
                &site,
                &dir,
                &anchor,
                Host {
                    euid: 0,
                    ..host(ns.path(), &exec, &own, &dir, Path::new("/nonexistent"))
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(refused, BootError::Runtime(RuntimeRefusal::HelperIsRoot)),
                "{:?}: {refused}",
                site.mode
            );
            untouched(&exec, &own, &dir, &launches);
        }
    }

    #[tokio::test]
    async fn rootless_prepare_on_a_host_without_user_namespaces_refuses_before_any_exec() {
        let ns = userns("63229\n");
        let (_t, dir, anchor) = runtime();
        let launches = dead_helper(&dir);
        let zero = userns("0\n");
        for limit in [zero.path(), Path::new(NO_USERNS)] {
            let exec = never();
            let own = RecordingCgroup::new(UNIT);
            let refused = prepare(
                &launch_site(false, &dir),
                &dir,
                &anchor,
                Host {
                    user_namespaces: limit,
                    ..host(ns.path(), &exec, &own, &dir, Path::new("/nonexistent"))
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    refused,
                    BootError::Runtime(RuntimeRefusal::NoUserNamespaces)
                ),
                "{}: {refused}",
                limit.display()
            );
            assert_eq!(
                refused.to_string(),
                RuntimeRefusal::NoUserNamespaces.to_string()
            );
            untouched(&exec, &own, &dir, &launches);
        }
        let exec = never();
        let own = RecordingCgroup::new(UNIT);
        let unreadable = userns("sentinel-845-userns\n");
        let refused = prepare(
            &launch_site(false, &dir),
            &dir,
            &anchor,
            Host {
                user_namespaces: unreadable.path(),
                ..host(ns.path(), &exec, &own, &dir, Path::new("/nonexistent"))
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&refused, BootError::Runtime(RuntimeRefusal::Probe(why)) if why.contains(&unreadable.path().display().to_string())),
            "{refused}"
        );
        untouched(&exec, &own, &dir, &launches);
    }

    #[tokio::test]
    async fn a_rootless_helper_whose_unit_may_swap_never_starts() {
        let ns = userns("63229\n");
        let (_t, dir, anchor) = runtime();
        let launches = dead_helper(&dir);
        for (shown, fails) in [("max", false), ("1073741824", false), ("", true)] {
            let exec = never();
            let own = RecordingCgroup::new(UNIT);
            own.set_swap_max(shown);
            if fails {
                own.fail(CgroupOp::SwapMax);
            }
            let refused = prepare(
                &launch_site(false, &dir),
                &dir,
                &anchor,
                host(ns.path(), &exec, &own, &dir, Path::new("/nonexistent")),
            )
            .await
            .unwrap_err();
            let said = refused.to_string();
            match (&refused, fails) {
                (BootError::Swap(Swap::Unread(_)), true) => {
                    assert!(said.contains("memory.swap.max cannot be read"), "{said}");
                    assert!(!said.contains("lets its launches swap"), "{said}");
                }
                (BootError::Swap(Swap::Shown(seen)), false) => {
                    assert_eq!(seen, shown);
                    assert!(said.contains("MemorySwapMax=0"), "{said}");
                }
                _ => panic!("{shown:?}: {said}"),
            }
            untouched(&exec, &own, &dir, &launches);
        }
    }

    #[tokio::test]
    async fn a_rootful_host_runs_no_helper() {
        let zero_ns = userns("0\n");
        let ns = userns("63229\n");
        let (_t, dir, anchor) = runtime();
        let launches = dead_helper(&dir);
        for host_ns in [zero_ns.path(), ns.path()] {
            let exec = never();
            let own = RecordingCgroup::new(UNIT);
            let refused = prepare(
                &rootful(launch_site(true, &dir)),
                &dir,
                &anchor,
                Host {
                    user_namespaces: host_ns,
                    ..host(ns.path(), &exec, &own, &dir, Path::new("/nonexistent"))
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(refused, BootError::Runtime(RuntimeRefusal::Rootful)),
                "{refused}"
            );
            untouched(&exec, &own, &dir, &launches);
        }
    }

    fn pause() -> &'static [PathBuf] {
        Box::leak(Box::new([std::env::current_exe().unwrap()]))
    }

    #[tokio::test]
    async fn a_start_up_rule_refuses_before_the_sweep() {
        let ns = userns("63229\n");
        let (_t, dir, anchor) = runtime();
        let launches = dead_helper(&dir);
        let absent = Path::new("/nonexistent-807");
        let own = RecordingCgroup::new(UNIT);
        let old = runtime_answer(br#"{"Client":{"Version":"5.3.9"}}"#);
        let refused = prepare(
            &launch_site(false, &dir),
            &dir,
            &anchor,
            host(ns.path(), &old, &own, &dir, absent),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            refused,
            BootError::Runtime(RuntimeRefusal::RuntimeTooOld((5, 3, 9), false))
        ));
        assert_eq!(
            refused.to_string(),
            RuntimeRefusal::RuntimeTooOld((5, 3, 9), false).to_string()
        );

        let none = RecordingExec::new(|_| Err(io::Error::from(io::ErrorKind::NotFound)));
        let refused = prepare(
            &launch_site(false, &dir),
            &dir,
            &anchor,
            host(ns.path(), &none, &own, &dir, absent),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            refused,
            BootError::Runtime(RuntimeRefusal::NoRuntime)
        ));

        let untrusted = runtime_answer(VERSION);
        let site = launch_site(false, &dir);
        let planted_host = host(ns.path(), &untrusted, &own, &dir, absent);
        let loose = dir.join("rt/podman");
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o775)).unwrap();
        let refused = prepare(&site, &dir, &anchor, planted_host)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &refused,
                BootError::Runtime(RuntimeRefusal::RuntimePath(path, _)) if *path == loose
            ),
            "{refused}"
        );
        assert!(untrusted.calls().is_empty(), "{:?}", untrusted.calls());
        let conmon = LaunchFile {
            runtime: RuntimePaths {
                conmon: dir.join("absent-conmon"),
                ..planted(&dir)
            },
            ..launch_site(false, &dir)
        };
        let refused = prepare(
            &conmon,
            &dir,
            &anchor,
            host(ns.path(), &untrusted, &own, &dir, absent),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &refused,
                BootError::Runtime(RuntimeRefusal::RuntimePath(path, _)) if *path == dir.join("absent-conmon")
            ),
            "{refused}"
        );
        assert!(untrusted.calls().is_empty(), "{:?}", untrusted.calls());

        let good = runtime_answer(VERSION);
        let keyed = LaunchFile {
            images: maknae_config::ImageChecks {
                keys: vec![maknae_config::SiteKey {
                    path: dir.join("missing.pub"),
                    format: maknae_config::KeyFormat::Cosign,
                }],
                ..maknae_config::ImageChecks::default()
            },
            ..launch_site(false, &dir)
        };
        let refused = prepare(
            &keyed,
            &dir,
            &anchor,
            host(ns.path(), &good, &own, &dir, absent),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            refused,
            BootError::Runtime(RuntimeRefusal::KeyFile(..))
        ));

        let shortnames = dir.join("drop-ins");
        private_dir(&shortnames);
        crate::fixture::file(shortnames.join("000-shortnames.conf"), "[aliases]\n");
        crate::fixture::file(shortnames.join("50-mirror.conf"), "[[registry]]\n");
        let refused = prepare(
            &launch_site(false, &dir),
            &dir,
            &anchor,
            host(ns.path(), &good, &own, &dir, &shortnames),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            refused,
            BootError::Runtime(RuntimeRefusal::RegistryDropIns(file, _)) if file == shortnames.join("50-mirror.conf")
        ));

        let old_cosign = RecordingExec::new(|s| {
            let stdout: &[u8] = match (s.program, s.args.iter().any(|a| a == "info")) {
                (Program::Cosign, _) => br#"{"gitVersion":"v2.4.9"}"#,
                (_, true) => INFO,
                _ => VERSION,
            };
            Ok(ExecOutput {
                code: Some(0),
                stdout: stdout.to_vec(),
                stderr: Vec::new(),
            })
        });
        let sbom_off_with_a_cosign_key = LaunchFile {
            images: maknae_config::ImageChecks {
                sbom: false,
                keys: vec![maknae_config::SiteKey {
                    path: dir.join("missing.pub"),
                    format: maknae_config::KeyFormat::Cosign,
                }],
                ..maknae_config::ImageChecks::default()
            },
            ..launch_site(false, &dir)
        };
        let refused = prepare(
            &sbom_off_with_a_cosign_key,
            &dir,
            &anchor,
            host(ns.path(), &old_cosign, &own, &dir, absent),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                refused,
                BootError::Runtime(RuntimeRefusal::NoCosign(Some((2, 4, 9))))
            ),
            "{refused}"
        );

        let unmapped = runtime_answer_with(VERSION, INFO_NO_SUBIDS);
        let refused = prepare(
            &launch_site(false, &dir),
            &dir,
            &anchor,
            host(ns.path(), &unmapped, &own, &dir, absent),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                refused,
                BootError::Runtime(RuntimeRefusal::NoSubordinateIds)
            ),
            "{refused}"
        );
        assert!(unmapped
            .calls()
            .iter()
            .all(|c| !c.args.iter().any(|a| a == "rm")));

        let paused = runtime_answer(VERSION);
        let refused = prepare(
            &launch_site(false, &dir),
            &dir,
            &anchor,
            Host {
                pause: &[],
                ..host(ns.path(), &paused, &own, &dir, absent)
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(refused, BootError::Runtime(RuntimeRefusal::NoCatatonit)),
            "{refused}"
        );
        assert!(paused
            .calls()
            .iter()
            .all(|c| !c.args.iter().any(|a| a == "rm")));

        let broken = RecordingCgroup::new(UNIT);
        broken.fail(CgroupOp::Enable);
        let refused = prepare(
            &launch_site(false, &dir),
            &dir,
            &anchor,
            host(ns.path(), &good, &broken, &dir, absent),
        )
        .await
        .unwrap_err();
        assert!(matches!(refused, BootError::Cgroup(_)));

        assert!(good
            .calls()
            .iter()
            .all(|c| !c.args.iter().any(|a| a == "rm")));
        assert!(launches.join("0a1b").exists());
    }

    #[test]
    fn each_refusal_names_its_fix() {
        let root = || IoError::RootAnchor;
        let cases = [
            (
                BootError::NotTmpfs("/run/x".into()),
                "/run/x is not on tmpfs",
            ),
            (
                BootError::UnencryptedSwap(vec!["/dev/a".into(), "/dev/b".into()]),
                "swap /dev/a, /dev/b is not encrypted",
            ),
            (
                BootError::Agents(ConfigError::InvalidLaunchFile("sentinel-806".into())),
                "sentinel-806",
            ),
            (BootError::NotAnAgent(2001), "uid 2001 is in maknae-agents"),
            (
                BootError::Gate(GateError::StateDir(root())),
                "the state directory cannot be opened",
            ),
            (
                BootError::Gate(GateError::Held("/var/lib/x".into())),
                "the state directory /var/lib/x is held by a running helper",
            ),
            (
                BootError::SocketDir(root()),
                "the socket directory cannot be used",
            ),
            (
                BootError::Dir("--state-dir", root()),
                "the --state-dir directory cannot be used",
            ),
            (
                BootError::NotCanonical("--state-dir", "/a/link".into(), "/b/real".into()),
                "--state-dir /a/link is not the directory's real path; give /b/real",
            ),
            (
                BootError::Live("/run/x/launch.sock".into()),
                "/run/x/launch.sock is held by a running helper",
            ),
            (
                BootError::Probe(
                    "/run/x/launch.sock".into(),
                    io::Error::other("sentinel-809-probe"),
                ),
                "/run/x/launch.sock cannot be probed for a running helper (sentinel-809-probe); it is left in place",
            ),
            (
                BootError::Bind(io::Error::other("sentinel-806-bind")),
                "sentinel-806-bind",
            ),
            (BootError::NoHome(1000), "uid 1000 has no usable home"),
            (
                BootError::AgentClient(ConfigError::InvalidAgent("sentinel-806-c".into())),
                "sentinel-806-c",
            ),
            (
                BootError::PersonConfig("/home/p/.maknae".into(), "sentinel-806-p".into()),
                "/home/p/.maknae cannot be read (sentinel-806-p)",
            ),
            (
                BootError::Runtime(RuntimeRefusal::CgroupV1),
                "the host uses cgroup v1",
            ),
            (
                BootError::Cgroup(io::Error::other("sentinel-807-cg")),
                "the helper's cgroup cannot be set up (sentinel-807-cg)",
            ),
        ];
        for (e, want) in cases {
            assert!(e.to_string().contains(want), "{e}");
        }
        let swap = BootError::UnencryptedSwap(vec!["/dev/a".into()]).to_string();
        assert!(
            swap.ends_with("in /etc/maknae-launch/launch.yaml"),
            "{swap}"
        );
    }
}
