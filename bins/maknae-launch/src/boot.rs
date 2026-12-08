//! Start-up: the host checks that refuse to hold a credential where it could reach disk, the
//! gate over the state directory, and the socket. Process hardening and the reading of host facts
//! stay in `main`, so each check here is reached by the test that names it.
use maknae_config::{AgentId, AgentsLoad, ConfigError, LaunchFile};
use maknae_io::{AnchorRequired, HostAccount, IoError, StrategyPref, SwapDevice, SwapKind};
use maknae_launch_gate::{Clock, Gate, GateError};
use maknae_vault::TrustBundle;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const SOCKET: &str = "launch.sock";
const BACKLOG: i32 = 64;

pub struct GateInputs {
    pub trust: Arc<TrustBundle>,
    pub trust_domain: String,
    pub uid: u32,
    pub is_agent: bool,
    pub agents: Result<BTreeMap<AgentId, u32>, ConfigError>,
    pub clock: Clock,
}

pub struct Booted {
    pub gate: Arc<Gate>,
    pub listener: UnixListener,
    /// Printed at every start.
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum BootError {
    NotTmpfs(PathBuf),
    UnencryptedSwap(Vec<String>),
    Agents(ConfigError),
    NotAnAgent(u32),
    Gate(GateError),
    RuntimeDir(IoError),
    Live(PathBuf),
    Bind(io::Error),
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
                "swap {} is not encrypted; use zram or dm-crypt swap, or set swap.allow_unencrypted in /etc/maknae/launch.yaml",
                devices.join(", ")
            ),
            BootError::Agents(e) => write!(
                f,
                "this uid is in maknae-agents but the agents directory cannot be read: {e}"
            ),
            BootError::NotAnAgent(uid) => write!(
                f,
                "uid {uid} is in maknae-agents but no enrolled agent runs as it; enroll the agent or remove the account from the group"
            ),
            BootError::Gate(e) => write!(
                f,
                "the state directory cannot be opened ({e:?}); it must be owned by this uid and private to it"
            ),
            BootError::RuntimeDir(e) => write!(
                f,
                "the runtime directory cannot be used ({e}); it must be owned by this uid and private to it"
            ),
            BootError::Live(path) => write!(
                f,
                "{} is held by a running helper; stop it before starting another",
                path.display()
            ),
            BootError::Bind(e) => write!(f, "cannot listen on {SOCKET}: {e}"),
        }
    }
}

/// Refuses a runtime directory off tmpfs and an unencrypted swap device the site has not
/// admitted, then opens the gate and binds `launch.sock`, mode `0o600`.
pub fn boot(
    runtime_dir: &Path,
    state_dir: &Path,
    site: &LaunchFile,
    swaps: &[SwapDevice],
    tmpfs: bool,
    gate: GateInputs,
) -> Result<Booted, BootError> {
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
    let warnings = exposed
        .iter()
        .map(|name| {
            format!("swap {name} is not encrypted; launch.yaml swap.allow_unencrypted admits it")
        })
        .collect();
    let agents = agents_for(gate.is_agent, gate.uid, gate.agents)?;
    let opened = Gate::open(
        state_dir,
        gate.trust,
        &gate.trust_domain,
        gate.uid,
        agents,
        gate.clock,
    )
    .map_err(BootError::Gate)?;
    let listener = bind(runtime_dir)?;
    Ok(Booted {
        gate: Arc::new(opened),
        listener,
        warnings,
    })
}

/// A person's helper has no agent map, since no `Agent` scope can cover a person's uid. An
/// agent's helper must find its own uid in the map, or `Stop(Agent)` would never reach it.
fn agents_for(
    is_agent: bool,
    uid: u32,
    agents: Result<BTreeMap<AgentId, u32>, ConfigError>,
) -> Result<BTreeMap<AgentId, u32>, BootError> {
    if !is_agent {
        return Ok(BTreeMap::new());
    }
    let agents = agents.map_err(BootError::Agents)?;
    if agents.values().any(|u| *u == uid) {
        Ok(agents)
    } else {
        Err(BootError::NotAnAgent(uid))
    }
}

/// A socket left by a helper that is gone is removed; one a running helper answers on is not.
/// The mode is set on the socket before it is bound, so the entry never exists wider.
fn bind(runtime_dir: &Path) -> Result<UnixListener, BootError> {
    let dir = maknae_io::open_anchor(
        runtime_dir,
        AnchorRequired {
            owner: Some(maknae_io::effective_uid()),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    )
    .map_err(BootError::RuntimeDir)?;
    let name = OsStr::new(SOCKET);
    let path = runtime_dir.join(SOCKET);
    if let Some(entry) = dir.entry_identity(name).map_err(BootError::RuntimeDir)? {
        if UnixStream::connect(&path).is_ok() {
            return Err(BootError::Live(path));
        }
        dir.remove_socket_if(name, entry)
            .map_err(BootError::RuntimeDir)?;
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

#[derive(Debug, PartialEq, Eq)]
pub struct Dirs {
    pub runtime: PathBuf,
    pub state: PathBuf,
}

pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Dirs, String> {
    let mut runtime = None;
    let mut state = None;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let slot = match flag.as_str() {
            "--runtime-dir" => &mut runtime,
            "--state-dir" => &mut state,
            _ => return Err(format!("unknown argument '{flag}'; {USAGE}")),
        };
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        *slot = Some(PathBuf::from(value));
    }
    match (runtime, state) {
        (Some(runtime), Some(state)) => Ok(Dirs { runtime, state }),
        _ => Err(USAGE.to_owned()),
    }
}

const USAGE: &str = "usage: maknae-launch --runtime-dir <dir> --state-dir <dir>";

/// A uid is an agent's when its account is in `maknae-agents`; a host with no such group has
/// no agents.
pub fn is_agent(account: &HostAccount, agents_gid: Option<u32>) -> bool {
    agents_gid.is_some_and(|gid| account.named_groups.contains(&gid))
}

pub fn agent_uids(
    load: Result<AgentsLoad, ConfigError>,
) -> Result<BTreeMap<AgentId, u32>, ConfigError> {
    load.map(|l| l.enrollments.into_iter().map(|e| (e.id, e.uid)).collect())
}

/// Unix milliseconds; a clock that cannot be read reads as the end of time, so every launch
/// is past its deadline.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        maknae_io::now_since_epoch()
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(u64::MAX)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_config::{AgentEnrollment, AgentRole};

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_two_directories_are_required() {
        assert_eq!(
            parse_args(args(&["--state-dir", "/s", "--runtime-dir", "/r"])),
            Ok(Dirs {
                runtime: "/r".into(),
                state: "/s".into()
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
    fn the_agent_map_is_each_enrollments_uid() {
        let enrolled = |id: &str, uid| AgentEnrollment {
            id: AgentId::parse(id).unwrap(),
            account: format!("maknae-{id}"),
            uid,
            role: AgentRole::User,
        };
        let load = AgentsLoad {
            enrollments: vec![enrolled("hobi", 2001), enrolled("jin", 2002)],
            policies: Vec::new(),
            skipped: Vec::new(),
        };
        assert_eq!(
            agent_uids(Ok(load)).unwrap(),
            BTreeMap::from([
                (AgentId::parse("hobi").unwrap(), 2001),
                (AgentId::parse("jin").unwrap(), 2002),
            ])
        );
        let failed = agent_uids(Err(ConfigError::InvalidLaunchFile("x".into())));
        assert!(matches!(failed, Err(ConfigError::InvalidLaunchFile(_))));
    }

    #[test]
    fn the_system_clock_is_unix_milliseconds() {
        let before = maknae_io::now_since_epoch().unwrap().as_millis() as u64;
        let read = system_clock()();
        let after = maknae_io::now_since_epoch().unwrap().as_millis() as u64;
        assert!(before <= read && read <= after, "{before} {read} {after}");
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
                BootError::RuntimeDir(root()),
                "the runtime directory cannot be used",
            ),
            (
                BootError::Live("/run/x/launch.sock".into()),
                "/run/x/launch.sock is held by a running helper",
            ),
            (
                BootError::Bind(io::Error::other("sentinel-806-bind")),
                "sentinel-806-bind",
            ),
        ];
        for (e, want) in cases {
            assert!(e.to_string().contains(want), "{e}");
        }
    }
}
