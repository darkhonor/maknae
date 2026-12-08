//! Start-up: the host checks that refuse to hold a credential where it could reach disk, the
//! gate over the state directory, and the socket. Process hardening and the reading of host facts
//! stay in `main`, so each check here is reached by the test that names it.
use maknae_config::{AgentClientConfig, AgentId, AgentsLoad, ConfigError, LaunchFile, SectionSpec};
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
    NoHome(u32),
    AgentClient(ConfigError),
    PersonConfig(PathBuf, String),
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
            BootError::Gate(GateError::Held(dir)) => write!(
                f,
                "the state directory {} is held by a running helper; stop it before starting another",
                dir.display()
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
        }
    }
}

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

pub const PERSON_CONFIG_DIR: &str = ".maknae";

#[derive(Debug, PartialEq, Eq)]
pub enum TrustSource {
    Agent(AgentId),
    Person(PathBuf),
}

#[derive(Debug, PartialEq, Eq)]
pub struct TrustInputs {
    pub trust_domain: String,
    pub ca_dir: PathBuf,
}

/// The helper trusts what its subject's own client trusts: an agent its client file, a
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
                trust_domain: client.trust_domain,
                ca_dir: etc.to_path_buf(),
            })
        }
        TrustSource::Person(dir) => {
            let unreadable = |e: String| BootError::PersonConfig(dir.clone(), e);
            let document = maknae_config::load_config(dir, &person_specs())
                .map_err(|e| unreadable(e.to_string()))?;
            let vault = maknae_vault::vault_config_from_document(&document)
                .map_err(|e| unreadable(e.to_string()))?;
            Ok(TrustInputs {
                trust_domain: vault.deployment_id,
                ca_dir: dir.clone(),
            })
        }
    }
}

/// The registry `maknae`'s `cli_config_specs` loads under, so a file the CLI accepts loads here.
fn person_specs() -> [SectionSpec; 3] {
    [
        (maknae_vault::VAULT_SECTION, true),
        (maknae_config::TRANSPORT_SECTION, false),
        ("agent", false),
    ]
    .map(|(name, required)| SectionSpec {
        name: name.into(),
        required,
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

pub fn system_clock() -> Clock {
    Arc::new(|| {
        maknae_io::now_since_epoch()
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
    })
}

#[cfg(test)]
mod tests {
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
        let read = system_clock()().unwrap();
        let after = maknae_io::now_since_epoch().unwrap().as_millis() as u64;
        assert!(before <= read && read <= after, "{before} {read} {after}");
    }

    const CLIENT: &str = "agent_id: hobi\nvault:\n  addr: https://vault.example:8200\n  approle_mount: maknae-agent-approle\n  role_id: role-uuid-1\n  pki_int_mount: maknae-pki-int\n  plane_key: ml-dsa-87\n  kv_mount: maknae-kv\n  agent_prefix: maknae/agents\ntrust_domain: sentinel-806-agent\nagent_socket_path: /run/maknae-agent/maknaed.sock\nprompt_max_bytes: 262144\nprovider:\n  provider: openai\n  model: gpt-5.6\n  key:\n    subpath: openai/hobi\n    field: api_key\n  context_tokens: 128000\n  output_tokens: 16000\npersona: self\n";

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
                ca_dir: etc.to_path_buf(),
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
            "core:\n  deployment_id: sentinel-806-person\nvault:\n  addr: https://v.example:8200\ntransport: {}\nagent: {}\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inputs =
            trust_inputs(&source, Path::new("/etc/maknae"), |_, _| unreachable!()).unwrap();
        assert_eq!(
            inputs,
            TrustInputs {
                trust_domain: "sentinel-806-person".into(),
                ca_dir: dir.clone(),
            }
        );

        std::fs::write(&file, "core:\n  deployment_id: d\n").unwrap();
        let no_vault = trust_inputs(&source, Path::new("/etc/maknae"), |_, _| unreachable!());
        assert!(
            matches!(no_vault, Err(BootError::PersonConfig(..))),
            "{no_vault:?}"
        );
    }

    #[test]
    fn a_person_with_no_home_refuses() {
        assert!(matches!(
            trust_source(false, 1000, &map(), None),
            Err(BootError::NoHome(1000))
        ));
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
            (BootError::NoHome(1000), "uid 1000 has no usable home"),
            (
                BootError::AgentClient(ConfigError::InvalidAgent("sentinel-806-c".into())),
                "sentinel-806-c",
            ),
            (
                BootError::PersonConfig("/home/p/.maknae".into(), "sentinel-806-p".into()),
                "/home/p/.maknae cannot be read (sentinel-806-p)",
            ),
        ];
        for (e, want) in cases {
            assert!(e.to_string().contains(want), "{e}");
        }
    }
}
