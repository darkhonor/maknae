use crate::authz::{AuthzError, Pattern, SubjectPermissions, SubjectPolicy};
use crate::bindings::{name_fault, BindingEntry, Bindings};
use crate::value::Value;
use crate::ConfigError;
use maknae_io::{
    AnchorRequired, DaemonFacts, DescendantRequired, HostAccount, IoError, IoKind, Kind,
    StrategyPref, TargetRequired, Zeroizing,
};
use std::path::{Path, PathBuf};

pub const AGENTS_DIR: &str = "agents";
pub const ENROLLMENT_FILE: &str = "enrollment.yaml";
pub const POLICY_FILE: &str = "policy.yaml";
pub const NON_LOGIN_SHELLS: [&str; 5] = [
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/usr/bin/nologin",
    "/bin/false",
    "/usr/bin/false",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidAgentId(pub String);

impl std::fmt::Display for InvalidAgentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "agent id {:?} is not valid; use 1 to 32 characters of a-z, 0-9, '.', '_' or '-', starting and ending with a letter, digit or '_', and not \"data\" or \"list\"",
            self.0
        )
    }
}

pub const RESERVED_AGENT_IDS: [&str; 2] = ["data", "list"];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentId(String);

impl AgentId {
    pub fn parse(raw: &str) -> Result<Self, InvalidAgentId> {
        let bytes = raw.as_bytes();
        let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
        let inner = |b: u8| edge(b) || b == b'.' || b == b'-';
        let ok = (1..=maknae_proto::AGENT_ID_MAX_BYTES).contains(&bytes.len())
            && edge(bytes[0])
            && edge(bytes[bytes.len() - 1])
            && bytes.iter().all(|&b| inner(b))
            && !RESERVED_AGENT_IDS.contains(&raw);
        if ok {
            Ok(Self(raw.to_string()))
        } else {
            Err(InvalidAgentId(raw.to_string()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn role_name(&self) -> String {
        format!("agent-{}", self.0)
    }

    pub fn entity_name(&self) -> String {
        format!("{AGENT_ENTITY_PREFIX}{}", self.0)
    }
}

pub const AGENT_ENTITY_PREFIX: &str = maknae_proto::issue::AGENT_NAME_PREFIX;

pub const TASKS_RIGHT_PATHS: [&str; 3] =
    ["Read(~/tasks/**)", "Write(~/tasks)", "Write(~/tasks/**)"];
pub const TASKS_RIGHT_ACTIONS: [&str; 6] = [
    "session.new",
    "session.prompt",
    "session.close",
    "tool.catalog",
    "board.post",
    "board.read",
];

pub const STARTER_POLICY: &str = "\
schema_version: 1

## Every agent already holds, whatever this file says:
##   files:    Read(~/tasks/**), Write(~/tasks), Write(~/tasks/**)
##   actions:  session.new, session.prompt, session.close, tool.catalog, board.post, board.read
## Add only what the agent needs beyond its own ~/tasks.
## Lines starting with a single # are examples; remove the # to use one.

## `--persona self` reads <home>/persona.md, outside ~/tasks: list Read(~/persona.md) to allow it.
# permissions:
#   allow: [\"Read(~/notes/**)\", \"Read(~/persona.md)\"]
#   deny: [\"Write(~/notes/private/**)\"]

# actions:
#   allow: [\"fs.*\"]
#   deny: [\"fs.delete\"]

# models:
#   allow: [\"anthropic/claude-sonnet\"]

# taskers: [\"alice\", \"agent:jin\"]

# board: true
";

fn tasks_right_value() -> Value {
    let paths = TASKS_RIGHT_PATHS
        .iter()
        .map(|p| Value::Str((*p).to_string()))
        .collect();
    Value::Map(vec![(
        "permissions".to_string(),
        Value::Map(vec![("allow".to_string(), Value::Seq(paths))]),
    )])
}

pub fn tasks_right() -> Result<SubjectPermissions, AuthzError> {
    crate::authz::parse_subject_at("tasks-right", "tasks-right", &tasks_right_value())?
        .permissions
        .ok_or_else(|| AuthzError::Yaml("the tasks right has no permissions".into()))
}

pub fn tasks_right_canonical() -> String {
    crate::value::canonical_json(&tasks_right_value())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRole {
    User,
}

impl AgentRole {
    pub fn key(self) -> &'static str {
        match self {
            AgentRole::User => "user",
        }
    }

    pub fn parse(raw: &str) -> Option<AgentRole> {
        match raw {
            "user" => Some(AgentRole::User),
            _ => None,
        }
    }

    pub fn refusal(raw: &str) -> String {
        format!("role {raw:?} is refused; an agent is bound to `user`: edit `role:` to `user`")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentEnrollment {
    pub id: AgentId,
    pub account: String,
    pub uid: u32,
    pub role: AgentRole,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskerRef {
    Uid(u32),
    Account(String),
    Agent(AgentId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPolicy {
    pub id: AgentId,
    pub entry: SubjectPolicy,
    pub canonical: String,
    pub taskers: Option<Vec<TaskerRef>>,
    pub board: bool,
}

fn field<'a>(map: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn parse_agent_enrollment(dir: &AgentId, text: &str) -> Result<AgentEnrollment, ConfigError> {
    let what = format!("{AGENTS_DIR}/{}/{ENROLLMENT_FILE}", dir.as_str());
    let invalid = |why: &str| ConfigError::InvalidAgent(format!("{what}: {why}"));
    let root = crate::load_str(text).map_err(|e| invalid(&e.to_string()))?;
    let Value::Map(map) = root else {
        return Err(invalid("the root must be a mapping"));
    };
    let text_of = |key: &str| match field(&map, key) {
        Some(Value::Str(s)) => Ok(s.as_str()),
        Some(_) => Err(invalid(&format!("`{key}` must be a string"))),
        None => Err(invalid(&format!("`{key}` is missing"))),
    };
    let agent_id = text_of("agent_id")?;
    if agent_id != dir.as_str() {
        return Err(invalid(&format!(
            "the record names agent {agent_id:?}, not its directory's agent {:?}",
            dir.as_str()
        )));
    }
    let account = text_of("account")?;
    if name_fault(account).is_some() {
        return Err(invalid(&format!(
            "`account` {account:?} is not an account name"
        )));
    }
    let uid = match field(&map, "uid") {
        Some(Value::Int(n)) => u32::try_from(*n).ok(),
        _ => None,
    }
    .ok_or_else(|| invalid("`uid` must be a whole number from 0 to 4294967295"))?;
    let role = text_of("role")?;
    let role = AgentRole::parse(role).ok_or_else(|| invalid(&AgentRole::refusal(role)))?;
    Ok(AgentEnrollment {
        id: dir.clone(),
        account: account.to_string(),
        uid,
        role,
    })
}

fn tasker(raw: &str) -> Result<TaskerRef, AuthzError> {
    let bad = || {
        AuthzError::Yaml(format!(
            "taskers: {raw:?} is not `uid:<n>`, an account name or `agent:<id>`"
        ))
    };
    if let Some(n) = raw.strip_prefix("uid:") {
        let canonical = n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0'));
        return match n.parse::<u32>() {
            Ok(uid) if canonical => Ok(TaskerRef::Uid(uid)),
            _ => Err(bad()),
        };
    }
    if let Some(id) = raw.strip_prefix("agent:") {
        return AgentId::parse(id).map(TaskerRef::Agent).map_err(|_| bad());
    }
    match name_fault(raw) {
        None => Ok(TaskerRef::Account(raw.to_string())),
        Some(_) => Err(bad()),
    }
}

fn taskers(v: &Value) -> Result<Vec<TaskerRef>, AuthzError> {
    let Value::Seq(items) = v else {
        return Err(AuthzError::Yaml(
            "taskers must be a sequence (write `taskers: []` for nobody)".into(),
        ));
    };
    items
        .iter()
        .map(|item| match item {
            Value::Str(s) => tasker(s),
            _ => Err(AuthzError::Yaml(
                "taskers entries must be quoted strings".into(),
            )),
        })
        .collect()
}

fn refuse_denied_tasks(entry: &SubjectPolicy) -> Result<(), AuthzError> {
    let Some(perms) = &entry.permissions else {
        return Ok(());
    };
    for (pattern, source) in perms.deny.iter().zip(perms.deny_sources()) {
        let glob = match pattern {
            Pattern::Read(glob) | Pattern::Write(glob) => glob,
            Pattern::Tool(_) => continue,
        };
        if glob.within_home_tasks() {
            return Err(AuthzError::Yaml(format!(
                "permissions.deny {source:?} cannot deny the agent's own ~/tasks"
            )));
        }
    }
    Ok(())
}

pub fn parse_agent_policy(id: &AgentId, text: &str) -> Result<AgentPolicy, AuthzError> {
    let root = crate::load_str(text).map_err(|e| AuthzError::Yaml(e.to_string()))?;
    let Value::Map(map) = &root else {
        return Err(AuthzError::Yaml(format!(
            "{POLICY_FILE} root must be a mapping"
        )));
    };
    crate::reject_unknown_keys(
        "policy",
        map,
        &[
            "schema_version",
            "permissions",
            "actions",
            "models",
            "taskers",
            "board",
        ],
    )
    .map_err(AuthzError::Config)?;
    match field(map, "schema_version") {
        Some(Value::Int(1)) => {}
        Some(Value::Int(n)) => return Err(AuthzError::UnknownSchemaVersion(*n)),
        _ => return Err(AuthzError::UnknownSchemaVersion(0)),
    }
    let entry = map
        .iter()
        .filter(|(k, _)| matches!(k.as_str(), "permissions" | "actions" | "models"))
        .cloned()
        .collect();
    let entry = crate::authz::parse_subject_at("policy", id.as_str(), &Value::Map(entry))?;
    refuse_denied_tasks(&entry)?;
    Ok(AgentPolicy {
        id: id.clone(),
        entry,
        canonical: crate::value::canonical_json(&root),
        taskers: field(map, "taskers").map(taskers).transpose()?,
        board: match field(map, "board") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(AuthzError::Config(ConfigError::InvalidBoard(
                    "board: not a boolean".into(),
                )))
            }
        },
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkippedAgentEntry {
    NotADirectory(String),
    NoEnrollment(String),
    InvalidName(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AgentsLoad {
    pub enrollments: Vec<AgentEnrollment>,
    pub policies: Vec<AgentPolicy>,
    pub skipped: Vec<SkippedAgentEntry>,
}

pub(crate) fn agents_dir_required() -> AnchorRequired {
    AnchorRequired {
        owner: Some(0),
        mode_mask: Some(0o027),
    }
}

pub(crate) fn agent_file_required() -> TargetRequired {
    TargetRequired {
        owner: Some(0),
        mode_mask: Some(0o027),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(64 * 1024),
    }
}

pub fn load_agents(config_dir: &Path) -> Result<AgentsLoad, ConfigError> {
    load_agents_required(config_dir, agents_dir_required(), agent_file_required())
}

#[cfg(feature = "hermetic-test-seam")]
pub fn load_agents_with_requirement(
    config_dir: &Path,
    dir: AnchorRequired,
    target: TargetRequired,
) -> Result<AgentsLoad, ConfigError> {
    load_agents_required(config_dir, dir, target)
}

fn read_optional(
    anchor: &maknae_io::Anchor,
    agents: &Path,
    rel: &Path,
    desc: &DescendantRequired,
    target: &TargetRequired,
) -> Result<Option<String>, ConfigError> {
    let full = agents.join(rel);
    match anchor.read(rel, Some(desc.clone()), target.clone()) {
        Ok(out) => std::str::from_utf8(&out.value)
            .map(|s| Some(s.to_string()))
            .map_err(|e| ConfigError::Io(format!("{}: invalid UTF-8: {e}", full.display()))),
        Err(IoError::Io {
            kind: IoKind::NotFound,
            path,
        }) if path == full => Ok(None),
        Err(e) => Err(crate::loader::map_io(e)),
    }
}

fn load_agents_required(
    config_dir: &Path,
    dir: AnchorRequired,
    target: TargetRequired,
) -> Result<AgentsLoad, ConfigError> {
    let agents = std::path::absolute(config_dir.join(AGENTS_DIR))
        .map_err(|e| ConfigError::Io(e.to_string()))?;
    let desc = DescendantRequired {
        owner: dir.owner,
        mode_mask: dir.mode_mask,
    };
    let anchor = match maknae_io::open_anchor(&agents, dir, StrategyPref::Auto) {
        Ok(a) => a,
        Err(IoError::Io {
            kind: IoKind::NotFound,
            path,
        }) if path == agents => return Ok(AgentsLoad::default()),
        Err(e) => return Err(crate::loader::map_io(e)),
    };
    let mut entries = anchor
        .enumerate(Path::new(""), None)
        .map_err(crate::loader::map_io)?
        .value;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut load = AgentsLoad::default();
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        let shown = entry.name.to_string_lossy().into_owned();
        if entry.kind != Kind::Dir {
            load.skipped.push(SkippedAgentEntry::NotADirectory(shown));
            continue;
        }
        let Some(id) = entry.name.to_str().and_then(|n| AgentId::parse(n).ok()) else {
            load.skipped.push(SkippedAgentEntry::InvalidName(shown));
            continue;
        };
        let at = Path::new(id.as_str());
        let Some(text) =
            read_optional(&anchor, &agents, &at.join(ENROLLMENT_FILE), &desc, &target)?
        else {
            load.skipped.push(SkippedAgentEntry::NoEnrollment(shown));
            continue;
        };
        load.enrollments.push(parse_agent_enrollment(&id, &text)?);
        if let Some(text) = read_optional(&anchor, &agents, &at.join(POLICY_FILE), &desc, &target)?
        {
            let policy = parse_agent_policy(&id, &text).map_err(|e| {
                ConfigError::InvalidAgent(format!(
                    "{AGENTS_DIR}/{}/{POLICY_FILE}: {e}",
                    id.as_str()
                ))
            })?;
            load.policies.push(policy);
        }
    }
    Ok(load)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountRefusal {
    NoSuchAccount(String),
    RootAccount,
    IsPrincipal,
    MaknaeDaemonAccount(String),
    MaknaeGroupMember,
    LoginShell(String),
    AccountInUse { account: String, agent: String },
}

impl std::fmt::Display for AccountRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSuchAccount(a) => write!(
                f,
                "no account named {a} exists on this host; create a service account for the Agent Daemon first"
            ),
            Self::RootAccount => write!(
                f,
                "the account is root; run the Agent Daemon under its own unprivileged service account"
            ),
            Self::IsPrincipal => write!(
                f,
                "the account is the principal's own account; run the Agent Daemon under a separate service account"
            ),
            Self::MaknaeDaemonAccount(a) => write!(
                f,
                "account {a} belongs to a Maknae daemon or can read its files; run the Agent Daemon under its own service account"
            ),
            Self::MaknaeGroupMember => write!(
                f,
                "the account is in the maknae group, which grants read of Maknae's configuration; use an account outside it"
            ),
            Self::LoginShell(s) => write!(
                f,
                "the account's shell {s} is not a non-login shell; give the Agent Daemon account /usr/sbin/nologin (Linux) or /usr/bin/false (macOS)"
            ),
            Self::AccountInUse { account, agent } => write!(
                f,
                "account {account} is already enrolled for agent {agent}; each Agent Daemon needs its own account"
            ),
        }
    }
}

impl std::error::Error for AccountRefusal {}

pub struct HostAccounts<'a> {
    pub maknae_gid: Option<u32>,
    pub principal_uid: u32,
    pub daemons: &'a DaemonFacts,
    pub other_agents: &'a [(String, u32)],
}

pub fn service_account_check(
    acct: Option<&HostAccount>,
    account_name: &str,
    agent: &AgentId,
    host: &HostAccounts<'_>,
) -> Result<(), AccountRefusal> {
    let acct = acct.ok_or_else(|| AccountRefusal::NoSuchAccount(account_name.to_string()))?;
    if acct.uid == 0 {
        return Err(AccountRefusal::RootAccount);
    }
    if acct.uid == host.principal_uid {
        return Err(AccountRefusal::IsPrincipal);
    }
    let daemon = maknae_io::MAKNAE_DAEMON_ACCOUNTS.contains(&acct.name.as_str())
        || host.daemons.uids.contains(&acct.uid)
        || acct
            .named_groups
            .iter()
            .any(|g| host.daemons.gids.contains(g));
    if daemon {
        return Err(AccountRefusal::MaknaeDaemonAccount(acct.name.clone()));
    }
    if host
        .maknae_gid
        .is_some_and(|g| acct.named_groups.contains(&g))
    {
        return Err(AccountRefusal::MaknaeGroupMember);
    }
    let shell = acct.shell.trim();
    if !NON_LOGIN_SHELLS.contains(&shell) {
        let shown = if shell.is_empty() { "(empty)" } else { shell };
        return Err(AccountRefusal::LoginShell(shown.to_string()));
    }
    if let Some((other, _)) = host
        .other_agents
        .iter()
        .find(|(id, uid)| id != agent.as_str() && *uid == acct.uid)
    {
        return Err(AccountRefusal::AccountInUse {
            account: acct.name.clone(),
            agent: other.clone(),
        });
    }
    Ok(())
}

/// The highest of `admin`, `user` and `guest` whose entries name the account: by its name,
/// a `uid:` entry, or another name `uid_of` resolves to its uid.
pub fn bindings_conflict(
    bindings: &Bindings,
    account: &str,
    uid: u32,
    uid_of: impl Fn(&str) -> Option<u32>,
) -> Option<&'static str> {
    let roles = bindings.roles.as_ref()?;
    ["admin", "user", "guest"].into_iter().find(|role| {
        roles.get(*role).is_some_and(|members| {
            members.iter().any(|m| match m {
                BindingEntry::Name(n) => n == account || uid_of(n) == Some(uid),
                BindingEntry::Uid(u) => *u == uid,
            })
        })
    })
}

pub const AGENT_CLIENT_FILE: &str = "agent.yaml";
pub const PERSONA_FILE: &str = "persona.md";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaMode {
    Admin,
    SelfAuthored,
}

impl PersonaMode {
    pub fn key(self) -> &'static str {
        match self {
            PersonaMode::Admin => "admin",
            PersonaMode::SelfAuthored => "self",
        }
    }

    pub fn parse(raw: &str) -> Option<PersonaMode> {
        match raw {
            "admin" => Some(PersonaMode::Admin),
            "self" => Some(PersonaMode::SelfAuthored),
            _ => None,
        }
    }
}

/// `auth.type` of every Vault login a daemon or agent makes.
pub const APPROLE_AUTH_TYPE: &str = "approle";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentProvider {
    pub provider: String,
    pub model: String,
    pub key_subpath: String,
    pub key_field: String,
    pub context_tokens: u64,
    pub output_tokens: Option<u64>,
}

/// `agents/<id>/agent.yaml`: what `maknae-agentd` needs to log in and reach the kernel.
/// `vault_url` and `trust_domain` are shape-checked here and validated where they are
/// used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentClientConfig {
    pub agent: AgentId,
    pub vault_url: String,
    pub approle_mount: String,
    pub role_id: String,
    pub kv_mount: String,
    pub agent_prefix: String,
    pub trust_domain: String,
    pub agent_socket_path: PathBuf,
    /// The host's `transport.prompt_max_bytes`, as enrollment copied it.
    pub prompt_max_bytes: usize,
    pub provider: AgentProvider,
    pub persona: PersonaMode,
}

const CLIENT_KEYS: [&str; 7] = [
    "agent_id",
    "vault",
    "deployment_id",
    "agent_socket_path",
    "prompt_max_bytes",
    "provider",
    "persona",
];
const CLIENT_VAULT_KEYS: [&str; 4] = ["url", "auth", "kv_mount", "agent_prefix"];
const CLIENT_AUTH_KEYS: [&str; 3] = ["type", "mount", "role_id"];
const CLIENT_PROVIDER_KEYS: [&str; 5] = [
    "provider",
    "model",
    "key",
    "context_tokens",
    "output_tokens",
];
const CLIENT_KEY_KEYS: [&str; 2] = ["subpath", "field"];
const MAX_CLIENT_TEXT_BYTES: usize = 256;

pub fn parse_agent_client(dir: &AgentId, text: &str) -> Result<AgentClientConfig, ConfigError> {
    let what = format!("{AGENTS_DIR}/{}/{AGENT_CLIENT_FILE}", dir.as_str());
    let invalid = |why: &str| ConfigError::InvalidAgent(format!("{what}: {why}"));
    let root = crate::load_str(text).map_err(|e| invalid(&e.to_string()))?;
    let Value::Map(map) = root else {
        return Err(invalid("the root must be a mapping"));
    };
    crate::reject_unknown_keys("agent", &map, &CLIENT_KEYS)?;
    let section = |key: &str| match field(&map, key) {
        Some(Value::Map(m)) => Ok(m),
        Some(_) => Err(invalid(&format!("`{key}` must be a mapping"))),
        None => Err(invalid(&format!("`{key}` is missing"))),
    };
    let vault = section("vault")?;
    crate::reject_unknown_keys("agent.vault", vault, &CLIENT_VAULT_KEYS)?;
    let auth = match field(vault, "auth") {
        Some(Value::Map(m)) => m,
        Some(_) => return Err(invalid("`vault.auth` must be a mapping")),
        None => return Err(invalid("`vault.auth` is missing")),
    };
    crate::reject_unknown_keys("agent.vault.auth", auth, &CLIENT_AUTH_KEYS)?;
    let provider = section("provider")?;
    crate::reject_unknown_keys("agent.provider", provider, &CLIENT_PROVIDER_KEYS)?;
    let key = match field(provider, "key") {
        Some(Value::Map(m)) => m,
        Some(_) => {
            return Err(invalid(
                "`provider.key` must be a mapping of subpath and field; the API key itself is stored only in Vault",
            ))
        }
        None => return Err(invalid("`provider.key` is missing")),
    };
    crate::reject_unknown_keys("agent.provider.key", key, &CLIENT_KEY_KEYS)?;

    let text_in = |m: &[(String, Value)], at: &str, key: &str| -> Result<String, ConfigError> {
        let v = match field(m, key) {
            Some(Value::Str(s)) => s,
            Some(_) => return Err(invalid(&format!("`{at}{key}` must be a string"))),
            None => return Err(invalid(&format!("`{at}{key}` is missing"))),
        };
        if v.is_empty()
            || v.len() > MAX_CLIENT_TEXT_BYTES
            || v.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(invalid(&format!(
                "`{at}{key}` must be 1 to {MAX_CLIENT_TEXT_BYTES} bytes with no whitespace"
            )));
        }
        Ok(v.clone())
    };
    let approle_mount = || -> Result<String, ConfigError> {
        let kind = text_in(auth, "vault.auth.", "type")?;
        if kind != crate::APPROLE_AUTH_TYPE {
            return Err(invalid(&format!(
                "`vault.auth.type` {kind:?} is not `{}`",
                crate::APPROLE_AUTH_TYPE
            )));
        }
        let v = text_in(auth, "vault.auth.", "mount")?;
        crate::mount_path_is_acceptable(&v)
            .map_err(|why| invalid(&format!("`vault.auth.mount` {why}")))?;
        if !crate::vault_path_is_safe(&v) {
            return Err(invalid(
                "`vault.auth.mount` has a character outside [A-Za-z0-9._/-]",
            ));
        }
        Ok(v)
    };
    let kv = |key: &str| -> Result<String, ConfigError> {
        let v = text_in(vault, "vault.", key)?;
        crate::kv_fragment_is_acceptable(&v)
            .map_err(|why| invalid(&format!("`vault.{key}` {why}")))?;
        if !crate::vault_path_is_safe(&v) {
            return Err(invalid(&format!(
                "`vault.{key}` has a character outside [A-Za-z0-9._/-]"
            )));
        }
        Ok(v)
    };
    let tokens = |key: &str| -> Result<Option<u64>, ConfigError> {
        match field(provider, key) {
            None => Ok(None),
            Some(Value::Int(n)) => u64::try_from(*n)
                .map(Some)
                .map_err(|_| invalid(&format!("`provider.{key}` must not be negative"))),
            Some(_) => Err(invalid(&format!("`provider.{key}` must be an integer"))),
        }
    };

    let agent_id = match field(&map, "agent_id") {
        Some(Value::Str(s)) => s,
        Some(_) => return Err(invalid("`agent_id` must be a string")),
        None => return Err(invalid("`agent_id` is missing")),
    };
    if agent_id != dir.as_str() {
        return Err(invalid(&format!(
            "the file names agent {agent_id:?}, not its directory's agent {:?}",
            dir.as_str()
        )));
    }
    let socket = PathBuf::from(text_in(&map, "", "agent_socket_path")?);
    if !socket.is_absolute() {
        return Err(invalid("`agent_socket_path` must be an absolute path"));
    }
    if crate::transport::names_the_control_socket(&socket) {
        return Err(invalid(&format!(
            "`agent_socket_path` must not be named {}",
            crate::CONTROL_SOCKET_NAME
        )));
    }
    let prompt_max_bytes = match field(&map, "prompt_max_bytes") {
        Some(Value::Int(n)) => usize::try_from(*n)
            .ok()
            .filter(|n| (crate::PROMPT_MAX_BYTES_FLOOR..=crate::PROMPT_MAX_CEILING).contains(n)),
        _ => None,
    }
    .ok_or_else(|| {
        invalid(&format!(
            "`prompt_max_bytes` must be an integer from {} to {}",
            crate::PROMPT_MAX_BYTES_FLOOR,
            crate::PROMPT_MAX_CEILING
        ))
    })?;
    let provider_name = text_in(provider, "provider.", "provider")?;
    if !crate::provider_name_is_acceptable(&provider_name) {
        return Err(invalid(
            "`provider.provider` must name an authorized provider (ASCII letters, digits, '-', '_' and '.')",
        ));
    }
    let model = text_in(provider, "provider.", "model")?;
    if !crate::model_is_acceptable(&model) {
        return Err(invalid("`provider.model` is not an acceptable model name"));
    }
    let key_subpath = text_in(key, "provider.key.", "subpath")?;
    crate::key_subpath_is_acceptable(&key_subpath)
        .map_err(|why| invalid(&format!("`provider.key.subpath` {why}")))?;
    let key_field = text_in(key, "provider.key.", "field")?;
    if !crate::key_field_is_acceptable(&key_field) {
        return Err(invalid(
            "`provider.key.field` is not an acceptable field name",
        ));
    }
    let context_tokens = tokens("context_tokens")?.ok_or_else(|| {
        invalid(
            "`provider.context_tokens` is required: declare the model's context window in tokens",
        )
    })?;
    let persona = match field(&map, "persona") {
        None => PersonaMode::Admin,
        Some(Value::Str(s)) => PersonaMode::parse(s)
            .ok_or_else(|| invalid(&format!("persona {s:?} is neither `admin` nor `self`")))?,
        Some(_) => return Err(invalid("`persona` must be `admin` or `self`")),
    };
    Ok(AgentClientConfig {
        agent: dir.clone(),
        vault_url: text_in(vault, "vault.", "url")?,
        approle_mount: approle_mount()?,
        role_id: text_in(auth, "vault.auth.", "role_id")?,
        kv_mount: kv("kv_mount")?,
        agent_prefix: kv("agent_prefix")?,
        trust_domain: text_in(&map, "", "deployment_id")?,
        agent_socket_path: socket,
        prompt_max_bytes,
        provider: AgentProvider {
            provider: provider_name,
            model,
            key_subpath,
            key_field,
            context_tokens,
            output_tokens: tokens("output_tokens")?,
        },
        persona,
    })
}

fn read_agent_file(
    config_dir: &Path,
    id: &AgentId,
    file: &str,
    dir: AnchorRequired,
    target: TargetRequired,
) -> Result<Option<Zeroizing<Vec<u8>>>, ConfigError> {
    let agents = std::path::absolute(config_dir.join(AGENTS_DIR))
        .map_err(|e| ConfigError::Io(e.to_string()))?;
    let desc = DescendantRequired {
        owner: dir.owner,
        mode_mask: dir.mode_mask,
    };
    let anchor =
        maknae_io::open_anchor(&agents, dir, StrategyPref::Auto).map_err(crate::loader::map_io)?;
    let rel = Path::new(id.as_str()).join(file);
    let full = agents.join(&rel);
    match anchor.read(&rel, Some(desc), target) {
        Ok(out) => Ok(Some(out.value)),
        Err(IoError::Io {
            kind: IoKind::NotFound,
            path,
        }) if path == full => Ok(None),
        Err(e) => Err(crate::loader::map_io(e)),
    }
}

fn utf8_text(
    config_dir: &Path,
    id: &AgentId,
    file: &str,
    mut bytes: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<String>, ConfigError> {
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            ConfigError::Io(format!(
                "{}: invalid UTF-8",
                config_dir
                    .join(AGENTS_DIR)
                    .join(id.as_str())
                    .join(file)
                    .display()
            ))
        })
}

pub fn load_agent_client(
    config_dir: &Path,
    id: &AgentId,
) -> Result<AgentClientConfig, ConfigError> {
    load_agent_client_required(config_dir, id, agents_dir_required(), agent_file_required())
}

fn load_agent_client_required(
    config_dir: &Path,
    id: &AgentId,
    dir: AnchorRequired,
    target: TargetRequired,
) -> Result<AgentClientConfig, ConfigError> {
    let Some(bytes) = read_agent_file(config_dir, id, AGENT_CLIENT_FILE, dir, target)? else {
        let path = std::path::absolute(
            config_dir
                .join(AGENTS_DIR)
                .join(id.as_str())
                .join(AGENT_CLIENT_FILE),
        )
        .map_err(|e| ConfigError::Io(e.to_string()))?;
        return Err(ConfigError::NotFound {
            path: path.display().to_string(),
        });
    };
    parse_agent_client(id, &utf8_text(config_dir, id, AGENT_CLIENT_FILE, bytes)?)
}

/// `agents/<id>/enrollment.yaml`, read as `maknae-agentd` reads it: the one record whose
/// uid the agent's SecretID source is held to.
pub fn load_agent_enrollment(
    config_dir: &Path,
    id: &AgentId,
) -> Result<AgentEnrollment, ConfigError> {
    load_agent_enrollment_required(config_dir, id, agents_dir_required(), agent_file_required())
}

fn load_agent_enrollment_required(
    config_dir: &Path,
    id: &AgentId,
    dir: AnchorRequired,
    target: TargetRequired,
) -> Result<AgentEnrollment, ConfigError> {
    let Some(bytes) = read_agent_file(config_dir, id, ENROLLMENT_FILE, dir, target)? else {
        let path = std::path::absolute(
            config_dir
                .join(AGENTS_DIR)
                .join(id.as_str())
                .join(ENROLLMENT_FILE),
        )
        .map_err(|e| ConfigError::Io(e.to_string()))?;
        return Err(ConfigError::NotFound {
            path: path.display().to_string(),
        });
    };
    parse_agent_enrollment(id, &utf8_text(config_dir, id, ENROLLMENT_FILE, bytes)?)
}

pub fn read_persona(
    config_dir: &Path,
    id: &AgentId,
) -> Result<Option<Zeroizing<String>>, ConfigError> {
    read_persona_required(config_dir, id, agents_dir_required(), agent_file_required())
}

fn read_persona_required(
    config_dir: &Path,
    id: &AgentId,
    dir: AnchorRequired,
    target: TargetRequired,
) -> Result<Option<Zeroizing<String>>, ConfigError> {
    read_agent_file(config_dir, id, PERSONA_FILE, dir, target)?
        .map(|bytes| utf8_text(config_dir, id, PERSONA_FILE, bytes))
        .transpose()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::authz::{ActionPattern, ModelRef};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    fn account() -> HostAccount {
        HostAccount {
            uid: 990,
            name: "hobi-svc".into(),
            primary_gid: 990,
            shell: "/usr/sbin/nologin".into(),
            dir: "/var/empty".into(),
            named_groups: vec![990],
        }
    }

    fn daemons() -> DaemonFacts {
        DaemonFacts {
            uids: vec![970, 971],
            gids: vec![970, 971],
        }
    }

    fn check_with(
        a: Option<&HostAccount>,
        maknae_gid: Option<u32>,
        others: &[(String, u32)],
    ) -> Result<(), AccountRefusal> {
        let d = daemons();
        let host = HostAccounts {
            maknae_gid,
            principal_uid: 1000,
            daemons: &d,
            other_agents: others,
        };
        let name = a.map_or("ghost".to_string(), |a| a.name.clone());
        service_account_check(a, &name, &hobi(), &host)
    }

    fn check(a: &HostAccount, others: &[(String, u32)]) -> Result<(), AccountRefusal> {
        check_with(Some(a), Some(980), others)
    }

    #[test]
    fn list_and_data_are_reserved_agent_ids() {
        for reserved in RESERVED_AGENT_IDS {
            assert!(AgentId::parse(reserved).is_err(), "{reserved}");
        }
        assert!(AgentId::parse("list").is_err() && AgentId::parse("data").is_err());
        for ok in ["lists", "list1"] {
            assert!(AgentId::parse(ok).is_ok(), "{ok}");
        }
        let text = InvalidAgentId("list".into()).to_string();
        assert!(text.contains("not \"data\" or \"list\""), "{text}");
    }

    #[test]
    fn agent_id_keeps_the_enrollment_charset() {
        for ok in ["hobi", "a", "_x", "a.b-c_d", &"a".repeat(32)] {
            assert_eq!(AgentId::parse(ok).unwrap().as_str(), ok);
        }
        for bad in [
            "",
            "*",
            "a/b",
            "data",
            "Hobi",
            "-a",
            "a-",
            "a.",
            "a b",
            "a+b",
            &"a".repeat(33),
        ] {
            assert_eq!(
                AgentId::parse(bad),
                Err(InvalidAgentId(bad.into())),
                "{bad:?}"
            );
        }
        assert_eq!(hobi().role_name(), "agent-hobi");
        assert!(InvalidAgentId("Q".into()).to_string().contains("\"Q\""));
    }

    #[test]
    fn agent_role_parses_only_user() {
        assert_eq!(AgentRole::parse("user"), Some(AgentRole::User));
        for refused in ["guest", "admin", "adversary", ""] {
            assert_eq!(AgentRole::parse(refused), None, "{refused:?}");
        }
        assert_eq!(AgentRole::User.key(), "user");
    }

    #[test]
    fn a_guest_enrollment_is_refused_with_the_fix_named() {
        let text = enrollment("hobi", "hobi-svc", 990, "guest");
        let err = parse_agent_enrollment(&hobi(), &text)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(
                "role \"guest\" is refused; an agent is bound to `user`: edit `role:` to `user`"
            ),
            "{err}"
        );
    }

    #[test]
    fn the_tasks_right_parses_to_its_three_allow_entries() {
        let right = tasks_right().unwrap();
        assert_eq!(right.allow_sources(), TASKS_RIGHT_PATHS);
        assert!(right.deny_sources().is_empty() && right.deny.is_empty());
        assert!(tasks_right_canonical().contains("Write(~/tasks/**)"));
    }

    #[test]
    fn the_starter_policy_parses_and_grants_nothing() {
        let policy = parse_agent_policy(&AgentId::parse("jin").unwrap(), STARTER_POLICY).unwrap();
        assert_eq!(policy.entry.permissions, None);
        assert_eq!(policy.entry.actions, None);
        assert_eq!(policy.entry.models, None);
        assert_eq!(policy.taskers, None);
        assert!(!policy.board);
        for held in TASKS_RIGHT_PATHS.iter().chain(TASKS_RIGHT_ACTIONS.iter()) {
            assert!(STARTER_POLICY.contains(held), "{held}");
        }
        assert!(
            STARTER_POLICY.contains("# permissions:")
                && STARTER_POLICY.contains("Read(~/persona.md)")
        );
        for section in ["permissions:", "actions:", "models:", "taskers:", "board:"] {
            assert!(
                STARTER_POLICY.contains(&format!("# {section}")),
                "{section}"
            );
        }
    }

    #[test]
    fn every_uncommented_starter_example_parses() {
        let uncommented: String = STARTER_POLICY
            .lines()
            .filter(|l| !l.starts_with("##"))
            .map(|l| l.strip_prefix("# ").unwrap_or(l))
            .map(|l| format!("{l}\n"))
            .collect();
        let policy = parse_agent_policy(&AgentId::parse("jin").unwrap(), &uncommented)
            .unwrap_or_else(|e| panic!("{e}\n{uncommented}"));
        assert!(policy.entry.permissions.is_some(), "{uncommented}");
        assert!(policy.entry.actions.is_some(), "{uncommented}");
        assert!(policy.entry.models.is_some(), "{uncommented}");
        assert_eq!(policy.taskers.map(|t| t.len()), Some(2), "{uncommented}");
        assert!(policy.board, "{uncommented}");
    }

    #[test]
    fn a_policy_denying_inside_tasks_is_refused() {
        let policy = |deny: &str| {
            parse_agent_policy(
                &hobi(),
                &format!("schema_version: 1\npermissions:\n  deny: [\"{deny}\"]\n"),
            )
        };
        for denied in [
            "Write(~/tasks/**)",
            "Read(~/tasks)",
            "Write(~//tasks/agents/x)",
        ] {
            let err = policy(denied).unwrap_err().to_string();
            assert!(err.contains(denied), "{err}");
            assert!(err.contains("cannot deny the agent's own ~/tasks"), "{err}");
        }
        for fine in ["Write(~/taskslist/**)", "Write(~/**)"] {
            assert!(policy(fine).is_ok(), "{fine}");
        }
    }

    #[test]
    fn the_proxy_account_is_refused_by_name_alone() {
        let mut a = account();
        a.named_groups = vec![];
        a.name = "_maknae-proxy".into();
        assert_eq!(
            check(&a, &[]),
            Err(AccountRefusal::MaknaeDaemonAccount("_maknae-proxy".into()))
        );
    }

    #[test]
    fn each_refusal_in_order() {
        let in_use = vec![("suga".to_string(), 990), ("jin".to_string(), 0)];
        let mut worst = account();
        worst.named_groups = vec![990, 970, 980];
        worst.shell = "/bin/bash".into();

        assert_eq!(
            check_with(None, Some(980), &in_use),
            Err(AccountRefusal::NoSuchAccount("ghost".into()))
        );
        let mut a = worst.clone();
        a.uid = 0;
        a.name = "_maknae".into();
        assert_eq!(check(&a, &in_use), Err(AccountRefusal::RootAccount));
        let mut a = worst.clone();
        a.uid = 1000;
        a.name = "_maknae".into();
        assert_eq!(check(&a, &in_use), Err(AccountRefusal::IsPrincipal));
        let mut a = worst.clone();
        a.name = "_maknae-egress".into();
        assert_eq!(
            check(&a, &in_use),
            Err(AccountRefusal::MaknaeDaemonAccount("_maknae-egress".into()))
        );
        let mut a = worst.clone();
        a.named_groups = vec![990, 980];
        a.uid = 971;
        assert_eq!(
            check(&a, &in_use),
            Err(AccountRefusal::MaknaeDaemonAccount("hobi-svc".into()))
        );
        assert_eq!(
            check(&worst, &in_use),
            Err(AccountRefusal::MaknaeDaemonAccount("hobi-svc".into()))
        );
        let mut a = worst.clone();
        a.named_groups = vec![990, 980];
        assert_eq!(check(&a, &in_use), Err(AccountRefusal::MaknaeGroupMember));
        let mut a = worst.clone();
        a.named_groups = vec![990];
        assert_eq!(
            check(&a, &in_use),
            Err(AccountRefusal::LoginShell("/bin/bash".into()))
        );
        assert_eq!(
            check(&account(), &in_use),
            Err(AccountRefusal::AccountInUse {
                account: "hobi-svc".into(),
                agent: "suga".into()
            })
        );
        assert_eq!(check(&account(), &[]), Ok(()));
        let own = vec![("hobi".to_string(), 990)];
        assert_eq!(check(&account(), &own), Ok(()));
    }

    #[test]
    fn a_daemon_primary_group_is_a_daemon_account() {
        let mut a = account();
        a.primary_gid = 970;
        a.named_groups = vec![970];
        assert_eq!(
            check(&a, &[]),
            Err(AccountRefusal::MaknaeDaemonAccount("hobi-svc".into()))
        );
    }

    #[test]
    fn a_member_of_a_daemon_group_with_its_own_gid_is_a_daemon_account() {
        let daemons = DaemonFacts::assemble(&[(971, 971)], &[975]);
        let host = HostAccounts {
            maknae_gid: Some(980),
            principal_uid: 1000,
            daemons: &daemons,
            other_agents: &[],
        };
        let mut a = account();
        a.named_groups = vec![990, 975];
        assert_eq!(
            service_account_check(Some(&a), &a.name, &hobi(), &host),
            Err(AccountRefusal::MaknaeDaemonAccount("hobi-svc".into()))
        );
        assert_eq!(
            service_account_check(Some(&account()), "hobi-svc", &hobi(), &host),
            Ok(())
        );
    }

    #[test]
    fn a_supplementary_maknae_member_is_refused() {
        let mut a = account();
        a.named_groups = vec![990, 980];
        assert_eq!(check(&a, &[]), Err(AccountRefusal::MaknaeGroupMember));
        let mut a = account();
        a.primary_gid = 980;
        a.named_groups = vec![980];
        assert_eq!(check(&a, &[]), Err(AccountRefusal::MaknaeGroupMember));
        let mut a = account();
        a.named_groups = vec![990, 980];
        assert_eq!(check_with(Some(&a), None, &[]), Ok(()));
    }

    #[test]
    fn each_non_login_shell_passes() {
        for sh in NON_LOGIN_SHELLS {
            for spelled in [sh.to_string(), format!(" {sh} ")] {
                let mut a = account();
                a.shell = spelled.clone();
                assert_eq!(check(&a, &[]), Ok(()), "{spelled:?}");
            }
        }
        for sh in [
            "/bin/bash",
            "/usr/bin/zsh",
            "/bin/sh",
            "/usr/sbin/nologin2",
            "/usr/sbin/nologin/x",
        ] {
            let mut a = account();
            a.shell = format!(" {sh} ");
            assert_eq!(
                check(&a, &[]),
                Err(AccountRefusal::LoginShell(sh.into())),
                "{sh:?}"
            );
        }
    }

    #[test]
    fn an_empty_shell_is_a_login_shell() {
        for empty in ["", "  "] {
            let mut a = account();
            a.shell = empty.into();
            assert_eq!(
                check(&a, &[]),
                Err(AccountRefusal::LoginShell("(empty)".into())),
                "{empty:?}"
            );
        }
    }

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("maknae_agents_{tag}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
            Self { root }
        }

        fn agents(&self) -> PathBuf {
            let dir = self.root.join(AGENTS_DIR);
            if !dir.exists() {
                std::fs::create_dir(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
            }
            dir
        }

        fn dir(&self, name: &str) -> PathBuf {
            let dir = self.agents().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
            dir
        }

        fn file(&self, rel: &str, body: &str, mode: u32) {
            let path = self.agents().join(rel);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn enroll(&self, id: &str, body: &str) {
            self.dir(id);
            self.file(&format!("{id}/{ENROLLMENT_FILE}"), body, 0o640);
        }

        fn load(&self) -> Result<AgentsLoad, ConfigError> {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata(&self.root).unwrap().uid();
            load_agents_required(
                &self.root,
                AnchorRequired {
                    owner: Some(uid),
                    ..agents_dir_required()
                },
                TargetRequired {
                    owner: Some(uid),
                    ..agent_file_required()
                },
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn enrollment(id: &str, account: &str, uid: u32, role: &str) -> String {
        format!(
            "agent_id: {id}\naccount: {account}\nuid: {uid}\nrole: {role}\nauth:\n  type: approle\n  mount: maknae-agent-approle\n  role_id: r-1\nrole_name: agent-{id}\nbind_cidrs: [\"10.0.0.5/32\"]\nsource: tpm2\n"
        )
    }

    const POLICY: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/work/**)\"]\n  deny: [\"Write(/etc/**)\"]\nactions:\n  allow: [\"fs.*\", \"session.task\"]\n  deny: [\"fs.write\"]\nmodels:\n  allow: [\"anthropic/claude-opus\"]\n";

    #[test]
    fn production_requirements_are_root_owned_and_masked() {
        assert_eq!(
            agents_dir_required(),
            AnchorRequired {
                owner: Some(0),
                mode_mask: Some(0o027),
            }
        );
        assert_eq!(
            agent_file_required(),
            TargetRequired {
                owner: Some(0),
                mode_mask: Some(0o027),
                nlink_exactly_one: true,
                regular_file: true,
                max_bytes: Some(64 * 1024),
            }
        );
    }

    #[test]
    fn load_agents_reads_one_directory_per_agent() {
        let f = Fixture::new("reads");
        f.enroll("suga", &enrollment("suga", "suga-svc", 991, "user"));
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        f.file(&format!("hobi/{POLICY_FILE}"), POLICY, 0o640);
        let got = f.load().unwrap();
        assert_eq!(
            got.enrollments,
            vec![
                AgentEnrollment {
                    id: hobi(),
                    account: "hobi-svc".into(),
                    uid: 990,
                    role: AgentRole::User,
                },
                AgentEnrollment {
                    id: AgentId::parse("suga").unwrap(),
                    account: "suga-svc".into(),
                    uid: 991,
                    role: AgentRole::User,
                },
            ]
        );
        assert_eq!(
            got.policies,
            vec![parse_agent_policy(&hobi(), POLICY).unwrap()]
        );
        assert_eq!(got.skipped, vec![]);
    }

    #[test]
    fn a_directory_without_enrollment_is_skipped() {
        let f = Fixture::new("noenroll");
        f.dir("jin");
        f.file(&format!("jin/{POLICY_FILE}"), POLICY, 0o640);
        let got = f.load().unwrap();
        assert_eq!(
            got.skipped,
            vec![SkippedAgentEntry::NoEnrollment("jin".into())]
        );
        assert_eq!((got.enrollments, got.policies), (vec![], vec![]));
    }

    #[test]
    fn a_stray_file_in_agents_is_skipped() {
        let f = Fixture::new("stray");
        f.file(
            "hobi.yaml",
            &enrollment("hobi", "hobi-svc", 990, "user"),
            0o640,
        );
        let got = f.load().unwrap();
        assert_eq!(
            got.skipped,
            vec![SkippedAgentEntry::NotADirectory("hobi.yaml".into())]
        );
        assert_eq!(got.enrollments, vec![]);
    }

    #[test]
    fn an_invalid_directory_name_is_skipped() {
        let f = Fixture::new("badname");
        f.enroll("Hobi", &enrollment("Hobi", "hobi-svc", 990, "user"));
        f.enroll("data", &enrollment("data", "data-svc", 992, "user"));
        let got = f.load().unwrap();
        assert_eq!(
            got.skipped,
            vec![
                SkippedAgentEntry::InvalidName("Hobi".into()),
                SkippedAgentEntry::InvalidName("data".into()),
            ]
        );
        assert_eq!(got.enrollments, vec![]);
    }

    #[test]
    fn a_record_for_another_id_refuses_the_load() {
        let f = Fixture::new("otherid");
        f.enroll("hobi", &enrollment("suga", "hobi-svc", 990, "user"));
        assert!(
            matches!(f.load(), Err(ConfigError::InvalidAgent(ref m)) if m.contains("hobi") && m.contains("suga")),
            "{:?}",
            f.load()
        );
    }

    #[test]
    fn role_admin_refuses_the_load() {
        for role in ["admin", "adversary", "root"] {
            let f = Fixture::new(&format!("role_{role}"));
            f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, role));
            assert!(
                matches!(f.load(), Err(ConfigError::InvalidAgent(ref m)) if m.contains(role)),
                "{role}: {:?}",
                f.load()
            );
        }
    }

    #[test]
    fn a_malformed_enrollment_refuses_the_load() {
        let good = "agent_id: hobi\naccount: hobi-svc\nuid: 990\nrole: user\n";
        assert!(parse_agent_enrollment(&hobi(), good).is_ok());
        for bad in [
            "agent_id: hobi\naccount: hobi-svc\nuid: 990\n",
            "account: hobi-svc\nuid: 990\nrole: user\n",
            "agent_id: hobi\nuid: 990\nrole: user\n",
            "agent_id: hobi\naccount: hobi-svc\nrole: user\n",
            "agent_id: hobi\naccount: \"\"\nuid: 990\nrole: user\n",
            "agent_id: hobi\naccount: \"a:b\"\nuid: 990\nrole: user\n",
            "agent_id: hobi\naccount: hobi-svc\nuid: -1\nrole: user\n",
            "agent_id: hobi\naccount: hobi-svc\nuid: 4294967296\nrole: user\n",
            "agent_id: hobi\naccount: hobi-svc\nuid: \"990\"\nrole: user\n",
            "agent_id: hobi\naccount: 7\nuid: 990\nrole: user\n",
            "agent_id: hobi\naccount: hobi-svc\nuid: 990\nrole: [user]\n",
            "- agent_id: hobi\n",
            "agent_id: [\n",
        ] {
            assert!(
                matches!(
                    parse_agent_enrollment(&hobi(), bad),
                    Err(ConfigError::InvalidAgent(_))
                ),
                "{bad:?}"
            );
        }
        let f = Fixture::new("malformed");
        f.enroll("hobi", "agent_id: hobi\naccount: hobi-svc\nuid: 990\n");
        assert!(matches!(f.load(), Err(ConfigError::InvalidAgent(_))));
    }

    #[test]
    fn a_non_utf8_enrollment_refuses_the_load() {
        let f = Fixture::new("utf8");
        f.dir("hobi");
        let path = f.agents().join("hobi").join(ENROLLMENT_FILE);
        std::fs::write(&path, b"agent_id: \xff\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            matches!(f.load(), Err(ConfigError::Io(ref m)) if m.contains("UTF-8")),
            "{:?}",
            f.load()
        );
    }

    #[test]
    fn a_malformed_policy_refuses_the_load() {
        let f = Fixture::new("badpolicy");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        f.file(
            &format!("hobi/{POLICY_FILE}"),
            "schema_version: 1\nbogus: 1\n",
            0o640,
        );
        assert_eq!(
            f.load().map_err(|e| e.to_string()),
            Err("agent configuration refused: agents/hobi/policy.yaml: unknown key 'bogus' in 'policy'".into())
        );
        f.file(
            &format!("hobi/{POLICY_FILE}"),
            "schema_version: 1\npermissions:\n  extra: []\n",
            0o640,
        );
        assert_eq!(
            f.load().map_err(|e| e.to_string()),
            Err("agent configuration refused: agents/hobi/policy.yaml: unknown key 'extra' in 'policy.permissions'".into())
        );
    }

    #[test]
    fn an_insecure_or_linked_file_refuses_the_load() {
        let f = Fixture::new("groupw");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        std::fs::set_permissions(
            f.agents().join("hobi").join(ENROLLMENT_FILE),
            std::fs::Permissions::from_mode(0o660),
        )
        .unwrap();
        assert!(matches!(
            f.load(),
            Err(ConfigError::InsecurePermissions { .. })
        ));

        let f = Fixture::new("worldr");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        f.file(&format!("hobi/{POLICY_FILE}"), POLICY, 0o644);
        assert!(matches!(
            f.load(),
            Err(ConfigError::InsecurePermissions { .. })
        ));

        let f = Fixture::new("symlink");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        f.file("elsewhere.yaml", POLICY, 0o640);
        std::os::unix::fs::symlink(
            f.agents().join("elsewhere.yaml"),
            f.agents().join("hobi").join(POLICY_FILE),
        )
        .unwrap();
        assert!(
            matches!(f.load(), Err(ConfigError::Symlink { .. })),
            "{:?}",
            f.load()
        );

        let f = Fixture::new("hardlink");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        std::fs::hard_link(
            f.agents().join("hobi").join(ENROLLMENT_FILE),
            f.root.join("linked.yaml"),
        )
        .unwrap();
        assert!(
            matches!(f.load(), Err(ConfigError::Io(ref m)) if m.contains("link")),
            "{:?}",
            f.load()
        );

        let f = Fixture::new("big");
        let pad = format!("# {}\n", "x".repeat(64 * 1024));
        f.enroll(
            "hobi",
            &(enrollment("hobi", "hobi-svc", 990, "user") + &pad),
        );
        assert!(
            matches!(f.load(), Err(ConfigError::Io(ref m)) if m.contains("65536")),
            "{:?}",
            f.load()
        );

        let f = Fixture::new("dirmode");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        std::fs::set_permissions(
            f.agents().join("hobi"),
            std::fs::Permissions::from_mode(0o770),
        )
        .unwrap();
        assert!(matches!(
            f.load(),
            Err(ConfigError::InsecurePermissions { .. })
        ));

        let f = Fixture::new("agentsmode");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        std::fs::set_permissions(f.agents(), std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(matches!(
            f.load(),
            Err(ConfigError::InsecurePermissions { .. })
        ));
    }

    #[test]
    fn a_symlinked_agent_directory_is_skipped_never_followed() {
        let f = Fixture::new("dirlink");
        f.enroll("real", &enrollment("hobi", "hobi-svc", 990, "user"));
        std::os::unix::fs::symlink(f.agents().join("real"), f.agents().join("hobi")).unwrap();
        let got = f.load();
        assert!(
            matches!(&got, Err(ConfigError::InvalidAgent(_))),
            "the real directory's mismatched record refuses: {got:?}"
        );
        std::fs::write(
            f.agents().join("real").join(ENROLLMENT_FILE),
            enrollment("real", "real-svc", 993, "user"),
        )
        .unwrap();
        let got = f.load().unwrap();
        assert_eq!(
            got.skipped,
            vec![SkippedAgentEntry::NotADirectory("hobi".into())]
        );
        assert_eq!(got.enrollments.len(), 1);
    }

    #[test]
    fn load_agents_holds_the_tree_to_root_ownership() {
        use std::os::unix::fs::MetadataExt;
        let f = Fixture::new("production");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        let got = load_agents(&f.root);
        if std::fs::metadata(&f.root).unwrap().uid() == 0 {
            assert_eq!(got.unwrap().enrollments.len(), 1);
        } else {
            assert!(
                matches!(&got, Err(ConfigError::Io(m)) if m.contains("require 0")),
                "{got:?}"
            );
        }
    }

    #[cfg(feature = "hermetic-test-seam")]
    #[test]
    fn load_agents_with_requirement_reads_under_the_given_requirement() {
        use std::os::unix::fs::MetadataExt;
        let f = Fixture::new("seam");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        let uid = std::fs::metadata(&f.root).unwrap().uid();
        let got = load_agents_with_requirement(
            &f.root,
            AnchorRequired {
                owner: Some(uid),
                ..agents_dir_required()
            },
            TargetRequired {
                owner: Some(uid),
                ..agent_file_required()
            },
        )
        .unwrap();
        assert_eq!(got, f.load().unwrap());
        assert_eq!(got.enrollments[0].id, hobi());
    }

    #[test]
    fn a_missing_agent_directory_under_read_optional_is_an_error_not_absence() {
        use std::os::unix::fs::MetadataExt;
        let f = Fixture::new("gone_intermediate");
        let agents = f.agents();
        let uid = std::fs::metadata(&f.root).unwrap().uid();
        let dir = AnchorRequired {
            owner: Some(uid),
            ..agents_dir_required()
        };
        let desc = DescendantRequired {
            owner: dir.owner,
            mode_mask: dir.mode_mask,
        };
        let target = TargetRequired {
            owner: Some(uid),
            ..agent_file_required()
        };
        let abs = std::path::absolute(&agents).unwrap();
        let anchor = maknae_io::open_anchor(&abs, dir, StrategyPref::Auto).unwrap();
        let rel = Path::new("nope").join(ENROLLMENT_FILE);
        assert!(
            read_optional(&anchor, &abs, &rel, &desc, &target).is_err(),
            "a missing agent directory is not a missing enrollment"
        );
        f.dir("nope");
        assert_eq!(read_optional(&anchor, &abs, &rel, &desc, &target), Ok(None));
    }

    #[test]
    fn entity_name_is_the_prefixed_id() {
        assert_eq!(hobi().entity_name(), "maknae-agent-hobi");
        assert!(hobi().entity_name().starts_with(AGENT_ENTITY_PREFIX));
    }

    #[test]
    fn every_account_refusal_says_what_to_do() {
        let shown = [
            (
                AccountRefusal::NoSuchAccount("ghost".into()),
                "no account named ghost",
            ),
            (AccountRefusal::RootAccount, "the account is root"),
            (AccountRefusal::IsPrincipal, "principal's own account"),
            (
                AccountRefusal::MaknaeDaemonAccount("_maknae".into()),
                "account _maknae belongs to a Maknae daemon",
            ),
            (AccountRefusal::MaknaeGroupMember, "in the maknae group"),
            (
                AccountRefusal::LoginShell("/bin/bash".into()),
                "shell /bin/bash is not",
            ),
            (
                AccountRefusal::AccountInUse {
                    account: "hobi-svc".into(),
                    agent: "suga".into(),
                },
                "account hobi-svc is already enrolled for agent suga",
            ),
        ];
        for (refusal, want) in shown {
            let text = refusal.to_string();
            assert!(text.contains(want), "{text}");
        }
    }

    #[test]
    fn a_missing_agents_directory_is_no_agents() {
        let f = Fixture::new("missing");
        assert_eq!(f.load(), Ok(AgentsLoad::default()));
        let gone = Fixture::new("gone_root");
        let root = gone.root.join("nope");
        assert_eq!(
            load_agents_required(&root, agents_dir_required(), agent_file_required()),
            Err(ConfigError::NotFound {
                path: root.display().to_string()
            })
        );
    }

    #[test]
    fn agent_policy_parses_the_subjects_entry_grammar() {
        let got = parse_agent_policy(&hobi(), POLICY).unwrap();
        assert_eq!(got.id, hobi());
        assert_eq!(got.taskers, None);
        let p = got.entry.permissions.as_ref().unwrap();
        assert_eq!(p.allow_sources(), ["Read(~/work/**)"]);
        assert_eq!(p.deny_sources(), ["Write(/etc/**)"]);
        let a = got.entry.actions.as_ref().unwrap();
        assert_eq!(
            a.allow,
            vec![
                ActionPattern::Family("fs".into()),
                ActionPattern::Exact("session.task".into())
            ]
        );
        assert_eq!(a.deny, vec![ActionPattern::Exact("fs.write".into())]);
        assert_eq!(
            got.entry.models,
            Some(vec![ModelRef {
                provider: "anthropic".into(),
                model: "claude-opus".into()
            }])
        );
        let body = crate::load_str(POLICY).unwrap();
        let crate::value::Value::Map(m) = body else {
            panic!()
        };
        let entry: Vec<_> = m
            .into_iter()
            .filter(|(k, _)| k != "schema_version")
            .collect();
        assert_eq!(
            got.entry,
            crate::authz::parse_subject_entry("hobi", &crate::value::Value::Map(entry)).unwrap()
        );
        assert_eq!(
            got.canonical,
            crate::value::canonical_json(&crate::load_str(POLICY).unwrap())
        );
        let other = parse_agent_policy(&hobi(), "schema_version: 1\n").unwrap();
        assert_ne!(other.canonical, got.canonical);
    }

    #[test]
    fn agent_policy_refuses_an_unknown_key() {
        for unknown in ["subjects", "roles", "bindings", "destinations", "role"] {
            let text = format!("schema_version: 1\n{unknown}: {{}}\n");
            assert!(
                matches!(
                    parse_agent_policy(&hobi(), &text),
                    Err(AuthzError::Config(ConfigError::UnknownKey { ref key, .. })) if key == unknown
                ),
                "{text}"
            );
        }
        assert!(matches!(
            parse_agent_policy(
                &hobi(),
                "schema_version: 1\npermissions:\n  allow: []\n  extra: []\n"
            ),
            Err(AuthzError::Config(ConfigError::UnknownKey { .. }))
        ));
        assert_eq!(
            parse_agent_policy(&hobi(), "permissions: {}\n"),
            Err(AuthzError::UnknownSchemaVersion(0))
        );
        assert_eq!(
            parse_agent_policy(&hobi(), "schema_version: 2\n"),
            Err(AuthzError::UnknownSchemaVersion(2))
        );
        assert!(matches!(
            parse_agent_policy(&hobi(), "- 1\n"),
            Err(AuthzError::Yaml(_))
        ));
        assert!(matches!(
            parse_agent_policy(&hobi(), "schema_version: [\n"),
            Err(AuthzError::Yaml(_))
        ));
        assert!(matches!(
            parse_agent_policy(
                &hobi(),
                "schema_version: 1\nactions:\n  allow: [\"nope\"]\n"
            ),
            Err(AuthzError::BadPattern(_))
        ));
    }

    #[test]
    fn agent_policy_is_optional() {
        let f = Fixture::new("optional");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        let got = f.load().unwrap();
        assert_eq!(got.enrollments.len(), 1);
        assert_eq!(got.policies, vec![]);
        let bare = parse_agent_policy(&hobi(), "schema_version: 1\n").unwrap();
        assert_eq!(bare.entry, SubjectPolicy::default());
        assert_eq!(bare.taskers, None);
    }

    #[test]
    fn taskers_parse_uid_account_and_agent_forms() {
        let got = parse_agent_policy(
            &hobi(),
            "schema_version: 1\ntaskers: [\"uid:1001\", \"ann\", \"agent:suga\", \"uid:0\"]\n",
        )
        .unwrap();
        assert_eq!(
            got.taskers,
            Some(vec![
                TaskerRef::Uid(1001),
                TaskerRef::Account("ann".into()),
                TaskerRef::Agent(AgentId::parse("suga").unwrap()),
                TaskerRef::Uid(0),
            ])
        );
        let none = parse_agent_policy(&hobi(), "schema_version: 1\ntaskers: []\n").unwrap();
        assert_eq!(none.taskers, Some(vec![]));
    }

    #[test]
    fn a_malformed_tasker_refuses_the_policy() {
        for bad in [
            "\"uid:x\"",
            "\"agent:HOBI\"",
            "\"uid:\"",
            "\"uid:+1\"",
            "\"uid:01\"",
            "\"uid:4294967296\"",
            "\"agent:\"",
            "\"\"",
            "\"x:y\"",
            "\"a,b\"",
            "7",
            "{uid: 7}",
        ] {
            let text = format!("schema_version: 1\ntaskers: [{bad}]\n");
            assert!(parse_agent_policy(&hobi(), &text).is_err(), "{bad}");
        }
        assert!(parse_agent_policy(&hobi(), "schema_version: 1\ntaskers: ann\n").is_err());
    }

    fn board_of(text: &str) -> Result<bool, AuthzError> {
        parse_agent_policy(&hobi(), &format!("schema_version: 1\n{text}")).map(|p| p.board)
    }

    #[test]
    fn the_board_switch_is_carried_and_defaults_off() {
        assert_eq!(board_of("board: true\n"), Ok(true));
        assert_eq!(board_of("board: false\n"), Ok(false));
        assert_eq!(board_of(""), Ok(false));
    }

    #[test]
    fn a_board_value_that_is_not_a_boolean_refuses_the_load() {
        for bad in ["yes", "\"true\"", "1", "{}", "~", "", "[true]", "on"] {
            let err = board_of(&format!("board: {bad}\n")).unwrap_err();
            assert_eq!(
                err,
                AuthzError::Config(ConfigError::InvalidBoard("board: not a boolean".into())),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_board_switch_takes_the_yaml_boolean_spellings() {
        for (spelling, on) in [
            ("true", true),
            ("True", true),
            ("TRUE", true),
            ("false", false),
            ("False", false),
            ("FALSE", false),
        ] {
            assert_eq!(
                board_of(&format!("board: {spelling}\n")),
                Ok(on),
                "{spelling}"
            );
        }
    }

    #[test]
    fn a_bad_board_value_refuses_the_load_naming_the_file() {
        let f = Fixture::new("board-bad");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        f.file(
            &format!("hobi/{POLICY_FILE}"),
            "schema_version: 1\nboard: yes\n",
            0o640,
        );
        let err = f.load().unwrap_err();
        assert_eq!(
            err.to_string(),
            "agent configuration refused: agents/hobi/policy.yaml: invalid board config: board: not a boolean"
        );
    }

    #[test]
    fn the_board_key_moves_the_canonical_text() {
        let on = parse_agent_policy(&hobi(), "schema_version: 1\nboard: true\n").unwrap();
        let off = parse_agent_policy(&hobi(), "schema_version: 1\nboard: false\n").unwrap();
        assert_ne!(on.canonical, off.canonical);
        assert!(on.canonical.contains("\"board\":true"), "{}", on.canonical);
    }

    fn bindings(body: &str) -> Bindings {
        crate::bindings::parse_bindings(&format!("schema_version: 1\nbindings:\n{body}")).unwrap()
    }

    #[test]
    fn bindings_conflict_names_admin_user_and_guest_by_name_or_uid() {
        for role in ["admin", "user", "guest"] {
            let by_name = bindings(&format!("  {role}: [\"hobi-svc\"]\n"));
            assert_eq!(
                bindings_conflict(&by_name, "hobi-svc", 990, none),
                Some(role)
            );
            let by_uid = bindings(&format!("  {role}: [{{uid: 990}}]\n"));
            assert_eq!(
                bindings_conflict(&by_uid, "hobi-svc", 990, none),
                Some(role)
            );
            assert_eq!(bindings_conflict(&by_uid, "hobi-svc", 991, none), None);
            assert_eq!(bindings_conflict(&by_name, "suga-svc", 990, none), None);
        }
        let both = bindings("  user: [\"hobi-svc\"]\n  admin: [{uid: 990}]\n");
        assert_eq!(
            bindings_conflict(&both, "hobi-svc", 990, none),
            Some("admin")
        );
    }

    fn none(_: &str) -> Option<u32> {
        None
    }

    #[test]
    fn bindings_conflict_names_a_role_bound_by_a_uid_alias() {
        let alias = |n: &str| (n == "hobi-alt").then_some(990);
        let b = bindings("  user: [\"hobi-svc\"]\n  admin: [\"hobi-alt\"]\n");
        assert_eq!(bindings_conflict(&b, "hobi-svc", 990, alias), Some("admin"));
        assert_eq!(bindings_conflict(&b, "suga-svc", 991, alias), None);
    }

    #[test]
    fn bindings_conflict_ignores_adversary_and_absent() {
        let adv = bindings("  adversary: [\"hobi-svc\", {uid: 990}]\n");
        assert_eq!(bindings_conflict(&adv, "hobi-svc", 990, none), None);
        assert_eq!(
            bindings_conflict(&Bindings::absent(), "hobi-svc", 990, none),
            None
        );
        assert_eq!(
            bindings_conflict(&Bindings::missing(), "hobi-svc", 990, none),
            None
        );
        assert_eq!(
            bindings_conflict(&bindings("  admin: []\n"), "hobi-svc", 990, none),
            None
        );
    }

    const CLIENT: &str = "agent_id: hobi\nvault:\n  url: https://vault.example:8200\n  auth:\n    type: approle\n    mount: maknae-agent-approle\n    role_id: role-uuid-1\n  kv_mount: maknae-kv\n  agent_prefix: maknae/agents\ndeployment_id: maknae.example\nagent_socket_path: /run/maknae-agent/maknaed.sock\nprompt_max_bytes: 262144\nprovider:\n  provider: openai\n  model: gpt-5.6\n  key:\n    subpath: openai/hobi\n    field: api_key\n  context_tokens: 128000\n  output_tokens: 16000\npersona: self\n";

    fn client() -> AgentClientConfig {
        AgentClientConfig {
            agent: hobi(),
            vault_url: "https://vault.example:8200".into(),
            approle_mount: "maknae-agent-approle".into(),
            role_id: "role-uuid-1".into(),
            kv_mount: "maknae-kv".into(),
            agent_prefix: "maknae/agents".into(),
            trust_domain: "maknae.example".into(),
            agent_socket_path: PathBuf::from("/run/maknae-agent/maknaed.sock"),
            prompt_max_bytes: 262_144,
            provider: AgentProvider {
                provider: "openai".into(),
                model: "gpt-5.6".into(),
                key_subpath: "openai/hobi".into(),
                key_field: "api_key".into(),
                context_tokens: 128_000,
                output_tokens: Some(16_000),
            },
            persona: PersonaMode::SelfAuthored,
        }
    }

    impl Fixture {
        fn requirements(&self) -> (AnchorRequired, TargetRequired) {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata(&self.root).unwrap().uid();
            (
                AnchorRequired {
                    owner: Some(uid),
                    ..agents_dir_required()
                },
                TargetRequired {
                    owner: Some(uid),
                    ..agent_file_required()
                },
            )
        }

        fn client(&self, id: &str) -> Result<AgentClientConfig, ConfigError> {
            let (dir, target) = self.requirements();
            load_agent_client_required(&self.root, &AgentId::parse(id).unwrap(), dir, target)
        }

        fn enrollment(&self, id: &str) -> Result<AgentEnrollment, ConfigError> {
            let (dir, target) = self.requirements();
            load_agent_enrollment_required(&self.root, &AgentId::parse(id).unwrap(), dir, target)
        }

        fn persona(&self, id: &str) -> Result<Option<Zeroizing<String>>, ConfigError> {
            let (dir, target) = self.requirements();
            read_persona_required(&self.root, &AgentId::parse(id).unwrap(), dir, target)
        }
    }

    #[test]
    fn agent_client_parses_every_field() {
        assert_eq!(parse_agent_client(&hobi(), CLIENT), Ok(client()));
    }

    #[test]
    fn persona_defaults_to_admin_and_output_tokens_to_none() {
        let text = CLIENT
            .replace("persona: self\n", "")
            .replace("  output_tokens: 16000\n", "");
        let got = parse_agent_client(&hobi(), &text).unwrap();
        assert_eq!(got.persona, PersonaMode::Admin);
        assert_eq!(got.provider.output_tokens, None);
        let admin = CLIENT.replace("persona: self", "persona: admin");
        assert_eq!(
            parse_agent_client(&hobi(), &admin).unwrap().persona,
            PersonaMode::Admin
        );
    }

    #[test]
    fn prompt_max_bytes_is_read_at_both_ends_of_the_hosts_range() {
        for n in [crate::PROMPT_MAX_BYTES_FLOOR, crate::PROMPT_MAX_CEILING] {
            let text = CLIENT.replace(
                "prompt_max_bytes: 262144",
                &format!("prompt_max_bytes: {n}"),
            );
            assert_eq!(
                parse_agent_client(&hobi(), &text).unwrap().prompt_max_bytes,
                n
            );
        }
    }

    #[test]
    fn persona_mode_parses_only_admin_and_self() {
        for mode in [PersonaMode::Admin, PersonaMode::SelfAuthored] {
            assert_eq!(PersonaMode::parse(mode.key()), Some(mode));
        }
        assert_eq!(PersonaMode::Admin.key(), "admin");
        assert_eq!(PersonaMode::SelfAuthored.key(), "self");
        for refused in ["", "Admin", "self ", "agent", "user"] {
            assert_eq!(PersonaMode::parse(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn agent_client_refuses_an_unknown_key_at_every_level() {
        for (after, unknown, section, key) in [
            ("persona: self\n", "secret_id: x\n", "agent", "secret_id"),
            (
                "  agent_prefix: maknae/agents\n",
                "  token: x\n",
                "agent.vault",
                "token",
            ),
            (
                "  agent_prefix: maknae/agents\n",
                "  pki_int_mount: maknae-pki-int\n",
                "agent.vault",
                "pki_int_mount",
            ),
            (
                "  agent_prefix: maknae/agents\n",
                "  plane_key: ml-dsa-87\n",
                "agent.vault",
                "plane_key",
            ),
            (
                "    role_id: role-uuid-1\n",
                "    secret_id: x\n",
                "agent.vault.auth",
                "secret_id",
            ),
            (
                "  output_tokens: 16000\n",
                "  default: true\n",
                "agent.provider",
                "default",
            ),
            (
                "    field: api_key\n",
                "    api_key: x\n",
                "agent.provider.key",
                "api_key",
            ),
        ] {
            let text = CLIENT.replace(after, &format!("{after}{unknown}"));
            assert_eq!(
                parse_agent_client(&hobi(), &text),
                Err(ConfigError::UnknownKey {
                    section: section.into(),
                    key: key.into()
                }),
                "{unknown:?}"
            );
        }
    }

    #[test]
    fn an_old_spelling_is_refused_as_an_unknown_key() {
        for (after, line, section, old) in [
            (
                "  kv_mount: maknae-kv\n",
                "  approle_mount: maknae-agent-approle\n",
                "agent.vault",
                "approle_mount",
            ),
            (
                "  kv_mount: maknae-kv\n",
                "  role_id: role-uuid-1\n",
                "agent.vault",
                "role_id",
            ),
            (
                "deployment_id: maknae.example\n",
                "trust_domain: maknae.example\n",
                "agent",
                "trust_domain",
            ),
        ] {
            let text = CLIENT.replace(after, &format!("{after}{line}"));
            assert_ne!(text, CLIENT);
            assert_eq!(
                parse_agent_client(&hobi(), &text),
                Err(ConfigError::UnknownKey {
                    section: section.into(),
                    key: old.into()
                })
            );
        }
    }

    fn refusal(text: &str) -> String {
        assert_ne!(text, CLIENT);
        parse_agent_client(&hobi(), text).unwrap_err().to_string()
    }

    #[test]
    fn an_auth_type_other_than_approle_is_refused_by_name() {
        for other in ["userpass", "AppRole", "kubernetes"] {
            let e = refusal(&CLIENT.replace("type: approle", &format!("type: {other}")));
            assert!(
                e.contains(&format!("`vault.auth.type` {other:?} is not `approle`")),
                "{e}"
            );
        }
    }

    #[test]
    fn each_auth_key_is_required() {
        const AUTH: &str = "  auth:\n    type: approle\n    mount: maknae-agent-approle\n    role_id: role-uuid-1\n";
        for (line, key) in [
            ("    type: approle\n", "vault.auth.type"),
            ("    mount: maknae-agent-approle\n", "vault.auth.mount"),
            ("    role_id: role-uuid-1\n", "vault.auth.role_id"),
            (AUTH, "vault.auth"),
        ] {
            let e = refusal(&CLIENT.replace(line, ""));
            assert!(e.contains(&format!("`{key}` is missing")), "{e}");
        }
        let e = refusal(&CLIENT.replace(AUTH, "  auth: approle\n"));
        assert!(e.contains("`vault.auth` must be a mapping"), "{e}");
    }

    #[test]
    fn the_old_address_key_is_refused_as_unknown() {
        let old = CLIENT.replace(
            "  url: https://vault.example:8200\n",
            "  addr: https://vault.example:8200\n",
        );
        assert_eq!(
            parse_agent_client(&hobi(), &old),
            Err(ConfigError::UnknownKey {
                section: "agent.vault".into(),
                key: "addr".into(),
            })
        );
    }

    #[test]
    fn agent_client_refuses_each_malformed_field() {
        let long = format!("agent_prefix: {}", "a".repeat(MAX_CLIENT_TEXT_BYTES + 1));
        let cases: Vec<(&str, String)> = vec![
            ("agent_id: hobi\n", "agent_id: suga\n".into()),
            ("agent_id: hobi\n", String::new()),
            ("agent_id: hobi\n", "agent_id: 7\n".into()),
            ("url: https://vault.example:8200", "url: \"\"".into()),
            (
                "url: https://vault.example:8200",
                "url: \"https://v :8200\"".into(),
            ),
            ("  url: https://vault.example:8200\n", String::new()),
            ("mount: maknae-agent-approle", "mount: auth/agents".into()),
            ("mount: maknae-agent-approle", "mount: \"a%2fb\"".into()),
            ("role_id: role-uuid-1", "role_id: \"\"".into()),
            ("role_id: role-uuid-1", "role_id: \"a b\"".into()),
            ("role_id: role-uuid-1", "role_id: \"a\\x01b\"".into()),
            ("kv_mount: maknae-kv", "kv_mount: maknae-kv/data".into()),
            (
                "agent_prefix: maknae/agents",
                "agent_prefix: maknae/data/x".into(),
            ),
            (
                "agent_prefix: maknae/agents",
                "agent_prefix: \"maknae/a b\"".into(),
            ),
            (
                "agent_prefix: maknae/agents",
                "agent_prefix: \"maknae/a+b\"".into(),
            ),
            ("agent_prefix: maknae/agents", long),
            ("  agent_prefix: maknae/agents\n", String::new()),
            (
                "deployment_id: maknae.example",
                "deployment_id: \"\"".into(),
            ),
            ("deployment_id: maknae.example\n", String::new()),
            (
                "agent_socket_path: /run/maknae-agent/maknaed.sock",
                "agent_socket_path: run/maknaed.sock".into(),
            ),
            (
                "agent_socket_path: /run/maknae-agent/maknaed.sock",
                "agent_socket_path: \"\"".into(),
            ),
            ("  provider: openai", "  provider: \"open ai\"".into()),
            ("  provider: openai", "  provider: open+ai".into()),
            ("model: gpt-5.6", "model: \"\"".into()),
            ("model: gpt-5.6", "model: gpt-\u{e9}".into()),
            ("subpath: openai/hobi", "subpath: /openai".into()),
            ("field: api_key", "field: \"\"".into()),
            ("field: api_key", "field: fi\u{e9}ld".into()),
            ("context_tokens: 128000", "context_tokens: -1".into()),
            ("context_tokens: 128000", "context_tokens: \"1\"".into()),
            ("  context_tokens: 128000\n", String::new()),
            ("output_tokens: 16000", "output_tokens: -1".into()),
            ("output_tokens: 16000", "output_tokens: x".into()),
            ("prompt_max_bytes: 262144", "prompt_max_bytes: 65535".into()),
            (
                "prompt_max_bytes: 262144",
                "prompt_max_bytes: 16777217".into(),
            ),
            (
                "prompt_max_bytes: 262144",
                "prompt_max_bytes: \"262144\"".into(),
            ),
            ("prompt_max_bytes: 262144\n", String::new()),
            ("persona: self", "persona: root".into()),
            ("persona: self", "persona: 7".into()),
            (
                "  key:\n    subpath: openai/hobi\n    field: api_key\n",
                "  key: sk-123\n".into(),
            ),
        ];
        for (from, to) in cases {
            assert!(CLIENT.contains(from), "{from:?}");
            let text = CLIENT.replacen(from, &to, 1);
            let got = parse_agent_client(&hobi(), &text);
            assert!(
                matches!(&got, Err(ConfigError::InvalidAgent(m)) if m.starts_with("agents/hobi/agent.yaml: ")),
                "{from:?} -> {to:?}: {got:?}"
            );
        }
        let longest = CLIENT.replace(
            "agent_prefix: maknae/agents",
            &format!("agent_prefix: {}", "a".repeat(MAX_CLIENT_TEXT_BYTES)),
        );
        assert_eq!(
            parse_agent_client(&hobi(), &longest)
                .unwrap()
                .agent_prefix
                .len(),
            MAX_CLIENT_TEXT_BYTES
        );
        for whole in [
            "- 1\n",
            "agent_id: [\n",
            "agent_id: hobi\nvault: 7\n",
            "agent_id: hobi\nprovider: 7\n",
        ] {
            assert!(
                matches!(
                    parse_agent_client(&hobi(), whole),
                    Err(ConfigError::InvalidAgent(_))
                ),
                "{whole:?}"
            );
        }
    }

    #[test]
    fn an_agent_client_whose_socket_is_named_control_sock_is_refused() {
        let text = CLIENT.replacen(
            "agent_socket_path: /run/maknae-agent/maknaed.sock",
            "agent_socket_path: /run/maknae-agent/control.sock",
            1,
        );
        let got = parse_agent_client(&hobi(), &text);
        assert!(
            matches!(&got, Err(ConfigError::InvalidAgent(m)) if m.contains("`agent_socket_path`")),
            "{got:?}"
        );
    }

    #[test]
    fn load_agent_client_reads_the_agents_own_file() {
        let f = Fixture::new("client");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        f.file(&format!("hobi/{AGENT_CLIENT_FILE}"), CLIENT, 0o640);
        assert_eq!(f.client("hobi"), Ok(client()));
        f.dir("suga");
        f.file(&format!("suga/{AGENT_CLIENT_FILE}"), CLIENT, 0o640);
        assert!(
            matches!(f.client("suga"), Err(ConfigError::InvalidAgent(ref m)) if m.contains("suga")),
            "{:?}",
            f.client("suga")
        );
    }

    #[test]
    fn load_agent_client_refuses_missing_insecure_big_or_linked() {
        let f = Fixture::new("client_missing");
        f.dir("hobi");
        let path = f.agents().join("hobi").join(AGENT_CLIENT_FILE);
        assert_eq!(
            f.client("hobi"),
            Err(ConfigError::NotFound {
                path: std::path::absolute(&path).unwrap().display().to_string()
            })
        );
        for mode in [0o644, 0o660, 0o642] {
            f.file(&format!("hobi/{AGENT_CLIENT_FILE}"), CLIENT, mode);
            assert!(
                matches!(
                    f.client("hobi"),
                    Err(ConfigError::InsecurePermissions { .. })
                ),
                "{mode:o}: {:?}",
                f.client("hobi")
            );
        }
        f.file(
            &format!("hobi/{AGENT_CLIENT_FILE}"),
            &format!("{CLIENT}# {}\n", "x".repeat(64 * 1024)),
            0o640,
        );
        assert!(
            matches!(f.client("hobi"), Err(ConfigError::Io(ref m)) if m.contains("65536")),
            "{:?}",
            f.client("hobi")
        );
        std::fs::remove_file(&path).unwrap();
        f.file("elsewhere.yaml", CLIENT, 0o640);
        std::os::unix::fs::symlink(f.agents().join("elsewhere.yaml"), &path).unwrap();
        assert!(
            matches!(f.client("hobi"), Err(ConfigError::Symlink { .. })),
            "{:?}",
            f.client("hobi")
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"agent_id: \xff\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            matches!(f.client("hobi"), Err(ConfigError::Io(ref m)) if m.contains("UTF-8")),
            "{:?}",
            f.client("hobi")
        );
        std::fs::set_permissions(
            f.agents().join("hobi"),
            std::fs::Permissions::from_mode(0o770),
        )
        .unwrap();
        assert!(matches!(
            f.client("hobi"),
            Err(ConfigError::InsecurePermissions { .. })
        ));
    }

    #[test]
    fn load_agent_enrollment_reads_the_record_and_refuses_missing_insecure_or_foreign() {
        let f = Fixture::new("enrollment_load");
        f.dir("hobi");
        let path = f.agents().join("hobi").join(ENROLLMENT_FILE);
        assert_eq!(
            f.enrollment("hobi"),
            Err(ConfigError::NotFound {
                path: std::path::absolute(&path).unwrap().display().to_string()
            })
        );
        let record = "agent_id: hobi\naccount: hobi-svc\nuid: 12101\nrole: user\n";
        f.file(&format!("hobi/{ENROLLMENT_FILE}"), record, 0o640);
        assert_eq!(
            f.enrollment("hobi"),
            Ok(AgentEnrollment {
                id: hobi(),
                account: "hobi-svc".into(),
                uid: 12_101,
                role: AgentRole::User,
            })
        );
        f.file(&format!("hobi/{ENROLLMENT_FILE}"), record, 0o644);
        assert!(
            matches!(
                f.enrollment("hobi"),
                Err(ConfigError::InsecurePermissions { .. })
            ),
            "{:?}",
            f.enrollment("hobi")
        );
        f.dir("suga");
        f.file(&format!("suga/{ENROLLMENT_FILE}"), record, 0o640);
        assert!(
            matches!(f.enrollment("suga"), Err(ConfigError::InvalidAgent(ref m)) if m.contains("suga")),
            "{:?}",
            f.enrollment("suga")
        );
    }

    #[test]
    fn the_production_readers_hold_the_files_to_root_ownership() {
        use std::os::unix::fs::MetadataExt;
        let f = Fixture::new("client_root");
        f.dir("hobi");
        f.file(&format!("hobi/{AGENT_CLIENT_FILE}"), CLIENT, 0o640);
        f.file(&format!("hobi/{PERSONA_FILE}"), "You are hobi.\n", 0o640);
        let client = load_agent_client(&f.root, &hobi());
        let persona = read_persona(&f.root, &hobi());
        if std::fs::metadata(&f.root).unwrap().uid() == 0 {
            assert_eq!(client.unwrap(), self::client());
            assert_eq!(
                persona.unwrap().as_deref().map(String::as_str),
                Some("You are hobi.\n")
            );
        } else {
            assert!(
                matches!(&client, Err(ConfigError::Io(m)) if m.contains("require 0")),
                "{client:?}"
            );
            assert!(
                matches!(&persona, Err(ConfigError::Io(m)) if m.contains("require 0")),
                "{persona:?}"
            );
        }
    }

    #[test]
    fn read_persona_reads_an_absent_or_present_persona() {
        let f = Fixture::new("persona");
        f.dir("hobi");
        assert_eq!(
            f.persona("hobi").map(|p| p.map(|s| s.to_string())),
            Ok(None)
        );
        f.file(&format!("hobi/{PERSONA_FILE}"), "You are hobi.\n", 0o640);
        assert_eq!(
            f.persona("hobi").map(|p| p.map(|s| s.to_string())),
            Ok(Some("You are hobi.\n".to_string()))
        );
        assert!(
            f.persona("suga").is_err(),
            "a missing agent directory is not an absent persona"
        );
    }

    #[test]
    fn read_persona_refuses_insecure_big_or_non_utf8() {
        let f = Fixture::new("persona_bad");
        f.dir("hobi");
        let rel = format!("hobi/{PERSONA_FILE}");
        f.file(&rel, "You are hobi.\n", 0o644);
        assert!(matches!(
            f.persona("hobi"),
            Err(ConfigError::InsecurePermissions { .. })
        ));
        f.file(&rel, &"x".repeat(64 * 1024 + 1), 0o640);
        assert!(
            matches!(f.persona("hobi"), Err(ConfigError::Io(ref m)) if m.contains("65536")),
            "{:?}",
            f.persona("hobi")
        );
        f.file(&rel, &"x".repeat(64 * 1024), 0o640);
        assert_eq!(f.persona("hobi").unwrap().unwrap().len(), 64 * 1024);
        let path = f.agents().join(&rel);
        std::fs::write(&path, b"You are \xff\n").unwrap();
        assert!(
            matches!(f.persona("hobi"), Err(ConfigError::Io(ref m)) if m.contains("UTF-8")),
            "{:?}",
            f.persona("hobi")
        );
    }

    #[test]
    fn load_agents_ignores_the_client_config_and_persona() {
        let f = Fixture::new("ignores");
        f.enroll("hobi", &enrollment("hobi", "hobi-svc", 990, "user"));
        f.file(&format!("hobi/{AGENT_CLIENT_FILE}"), "garbage: [\n", 0o600);
        f.file(&format!("hobi/{PERSONA_FILE}"), "\u{0}not yaml", 0o644);
        let got = f.load().unwrap();
        assert_eq!(got.enrollments.len(), 1);
        assert_eq!(got.policies, vec![]);
        assert_eq!(got.skipped, vec![]);
    }
}
