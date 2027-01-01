use super::agent_access;
#[cfg(not(target_os = "macos"))]
use super::agent_apparmor;
use super::agent_fence;
#[cfg(target_os = "macos")]
use super::agent_launchd;
use super::agent_unit;
use super::artifact_table::{Artifact, ContentKind, Owner};
use super::artifact_write::{self, emit_yaml, yaml_map, OwnerResolver};
use super::secret_slot;
use super::EnrollError;
use crate::stderr::errln;
use clap::{Args, ValueEnum};
use maknae_config::{AgentClientConfig, AgentProvider, AgentRole, PersonaMode, Value};
use maknae_io::{
    AnchorRequired, FileOwner, FilterError, IoError, IoKind, MaknaeSecret, Mode, StrategyPref,
    TargetRequired, ValueFilter,
};
use maknae_msgs::{msg, Locale, MsgId};
use maknae_vault::agent_enroll::{AgentId, BindCidrs, HostAccounts, DEFAULT_AGENT_APPROLE_MOUNT};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use yaml_rust2::Yaml;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PersonaArg {
    Admin,
    #[value(name = "self")]
    SelfAuthored,
}

impl From<PersonaArg> for PersonaMode {
    fn from(p: PersonaArg) -> Self {
        match p {
            PersonaArg::Admin => PersonaMode::Admin,
            PersonaArg::SelfAuthored => PersonaMode::SelfAuthored,
        }
    }
}

/// `maknae enroll agent` — enroll one Agent Daemon on this host.
#[derive(Args, Debug, Clone)]
pub struct AgentArgs {
    /// The agent's id; its AppRole role is `agent-<ID>`.
    #[arg(value_name = "ID")]
    pub id: String,
    /// The service account the Agent Daemon runs as.
    #[arg(long, required_unless_present = "refresh_access")]
    pub account: Option<String>,
    /// An address or CIDR the SecretID may be used from (repeatable).
    #[arg(long = "bind-cidr", required_unless_present = "refresh_access")]
    pub bind_cidr: Vec<String>,
    /// The AppRole auth mount the agent's role lives on. Without the flag, `vault.auth.mount` in
    /// the agent's `agent.yaml`, else `maknae-agent-approle`.
    #[arg(long)]
    pub approle_mount: Option<String>,
    /// Read the Vault token from this file instead of an interactive prompt.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// The authorized provider the agent's model calls go to.
    #[arg(long, required_unless_present = "refresh_access")]
    pub provider: Option<String>,
    /// The model the agent uses.
    #[arg(long, required_unless_present = "refresh_access")]
    pub model: Option<String>,
    /// Where the agent's API key sits in Vault, below `<agent_prefix>/<ID>/`.
    #[arg(long, required_unless_present = "refresh_access")]
    pub key_subpath: Option<String>,
    /// The field of that secret that holds the API key.
    #[arg(long, required_unless_present = "refresh_access")]
    pub key_field: Option<String>,
    /// The model's context window, in tokens.
    #[arg(long, required_unless_present = "refresh_access")]
    pub context_tokens: Option<u64>,
    /// The most tokens one answer may hold. Without the flag, `provider.output_tokens` in the
    /// agent's `agent.yaml`, else no limit of its own.
    #[arg(long)]
    pub output_tokens: Option<u64>,
    /// Who writes the agent's persona: `admin` (only `persona.md` beside `agent.yaml`) or `self`.
    /// Without the flag, `persona` in the agent's `agent.yaml`, else `admin`.
    #[arg(long, value_enum)]
    pub persona: Option<PersonaArg>,
    /// Replace an enrolled agent's SecretID and destroy the earlier ones.
    #[arg(long)]
    pub rotate: bool,
    /// Replace the agent's seal key pair even if both halves are in place.
    #[arg(long)]
    pub rotate_seal_key: bool,
    /// Grant the enrolled agent's account its read access again; touches no Vault.
    #[arg(long, conflicts_with_all = [
        "account", "bind_cidr", "provider", "model", "key_subpath", "key_field",
        "context_tokens", "output_tokens", "persona", "rotate", "token_file",
        "approle_mount",
    ])]
    pub refresh_access: bool,
    /// Print raw operation detail.
    #[arg(long)]
    pub verbose: bool,
}

pub(crate) const PRIVATE_DIR: &str = "/etc/maknae/private";
pub(crate) const ETC_DIR: &str = "/etc/maknae";
const AGENTS_ENTRY: &str = "agents";
pub(crate) const AGENTS_DIR: &str = "/etc/maknae/agents";
const HOST_CONFIG: &str = "/etc/maknae/maknae.yaml";
pub(crate) const EGRESS_BOUNDS: &str = "/etc/maknae/egress-bounds.yaml";
pub(crate) const VAULT_CA: &str = "/etc/maknae/tls/vault-ca.crt";
#[cfg(target_os = "macos")]
pub(crate) const RELOAD_COMMAND: &str = "sudo launchctl kill SIGHUP system/io.maknae.maknaed";
#[cfg(not(target_os = "macos"))]
pub(crate) const RELOAD_COMMAND: &str = "sudo systemctl reload maknaed";
const SMALL_FILE: u64 = 64 * 1024;

pub(crate) fn state_file(agent: &AgentId) -> String {
    format!("agent-{}-enroll-state.yaml", agent.as_str())
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn cred_path(agent: &AgentId) -> PathBuf {
    Path::new(PRIVATE_DIR).join(format!("agent-{}-secret-id.cred", agent.as_str()))
}

pub(crate) fn state_path(agent: &AgentId) -> PathBuf {
    Path::new(PRIVATE_DIR).join(state_file(agent))
}

pub(crate) fn record_path(agent: &AgentId) -> PathBuf {
    Path::new(AGENTS_DIR)
        .join(agent.as_str())
        .join(maknae_config::ENROLLMENT_FILE)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostEnrollment {
    pub vault_url: String,
    pub principal_uid: u32,
    pub trust_domain: String,
    pub agent_socket_path: PathBuf,
    pub prompt_max_bytes: usize,
}

/// The host facts an agent's enrollment copies: `maknae.yaml`'s, with each section a `config.d/`
/// member supplies taken from `config_d` instead, and the Vault address from `egress-bounds.yaml`.
pub(crate) fn parse_host_enrollment(
    text: &str,
    config_d: &dyn Fn(&str) -> Result<Option<Value>, EnrollError>,
    vault_url: String,
) -> Result<HostEnrollment, EnrollError> {
    let doc = maknae_config::load_str(text)
        .map_err(|e| EnrollError::State(format!("maknae.yaml: {e:?}")))?;
    let section = |name: &str| -> Result<Option<Value>, EnrollError> {
        Ok(config_d(name)?.or_else(|| field(&doc, name).cloned()))
    };
    let missing = |key: &str| EnrollError::HostNotEnrolled(format!("maknae.yaml has no {key}"));
    let principal = section("principal")?;
    let principal = principal.as_ref().ok_or_else(|| missing("principal"))?;
    let principal_uid = match field(principal, "uid") {
        Some(Value::Int(n)) => u32::try_from(*n).ok(),
        _ => None,
    }
    .ok_or_else(|| missing("principal.uid"))?;
    let trust_domain = field(&doc, "core")
        .and_then(|c| str_field(c, "deployment_id"))
        .ok_or_else(|| missing("core.deployment_id"))?;
    maknae_vault::validate_deployment_id(&trust_domain)?;
    let transport = maknae_config::transport_from_section(section("transport")?.as_ref())
        .map_err(|e| EnrollError::State(format!("maknae.yaml: {e}")))?;
    Ok(HostEnrollment {
        vault_url,
        principal_uid,
        trust_domain,
        agent_socket_path: transport.agent_socket_path,
        prompt_max_bytes: transport.prompt_max_bytes,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientPlan {
    pub kv_mount: String,
    pub agent_prefix: String,
    pub provider: AgentProvider,
    pub persona: PersonaMode,
}

pub(crate) fn client_plan(
    bounds: &maknae_config::EgressBounds,
    args: &AgentArgs,
    prior: Option<&AgentClientConfig>,
) -> Result<ClientPlan, EnrollError> {
    let agent_prefix = bounds
        .agent_prefix
        .clone()
        .ok_or(EnrollError::AgentPrefixMissing)?;
    let context_tokens = given(&args.context_tokens, "--context-tokens")?;
    let output_tokens = args
        .output_tokens
        .or(prior.and_then(|p| p.provider.output_tokens));
    maknae_agent::budget::ContextBudget::new(context_tokens, output_tokens).map_err(|e| {
        let kept = match (args.output_tokens, output_tokens) {
            (None, Some(_)) => format!(
                ", with the provider.output_tokens kept from {AGENTS_DIR}/{}/{} (remove it there to clear it)",
                args.id,
                maknae_config::AGENT_CLIENT_FILE
            ),
            _ => String::new(),
        };
        EnrollError::State(format!(
            "--context-tokens and --output-tokens{kept}: {e}"
        ))
    })?;
    Ok(ClientPlan {
        kv_mount: bounds.kv_mount.clone(),
        agent_prefix,
        provider: AgentProvider {
            provider: given(&args.provider, "--provider")?,
            model: given(&args.model, "--model")?,
            key_subpath: given(&args.key_subpath, "--key-subpath")?,
            key_field: given(&args.key_field, "--key-field")?,
            context_tokens,
            output_tokens,
        },
        persona: args
            .persona
            .map(PersonaMode::from)
            .or(prior.map(|p| p.persona))
            .unwrap_or(PersonaMode::Admin),
    })
}

pub(crate) fn plan_mount(args: &AgentArgs, prior: Option<&AgentClientConfig>) -> String {
    args.approle_mount
        .clone()
        .or(prior.map(|p| p.approle_mount.clone()))
        .unwrap_or_else(|| DEFAULT_AGENT_APPROLE_MOUNT.to_string())
}

fn client_file(owner: u32) -> TargetRequired {
    TargetRequired {
        owner: Some(owner),
        ..root_file(0o027, SMALL_FILE)
    }
}

pub(crate) fn read_client(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    owner: u32,
) -> Result<Option<AgentClientConfig>, EnrollError> {
    let rel = Path::new(agent.as_str()).join(maknae_config::AGENT_CLIENT_FILE);
    let path = Path::new(AGENTS_DIR).join(&rel);
    let bytes = match agents.read(&rel, None, client_file(owner)) {
        Ok(out) => out.value,
        Err(e) if is_not_found(&e) => return Ok(None),
        Err(e) => return Err(io_error(&path, e)),
    };
    maknae_config::parse_agent_client(agent, &utf8(&path, &bytes)?)
        .map(Some)
        .map_err(|e| {
            EnrollError::State(format!(
                "{}: {e}; correct or remove it, then enroll again",
                path.display()
            ))
        })
}

fn given<T: Clone>(v: &Option<T>, flag: &str) -> Result<T, EnrollError> {
    v.clone()
        .ok_or_else(|| EnrollError::State(format!("{flag} is required")))
}

fn yaml_tokens(n: u64) -> Yaml {
    Yaml::Integer(i64::try_from(n).unwrap_or(i64::MAX))
}

pub(crate) fn agent_client_yaml(c: &AgentClientConfig) -> String {
    let s = |v: &str| Yaml::String(v.to_string());
    let mut provider = vec![
        ("provider", s(&c.provider.provider)),
        ("model", s(&c.provider.model)),
        (
            "key",
            yaml_map(vec![
                ("subpath", s(&c.provider.key_subpath)),
                ("field", s(&c.provider.key_field)),
            ]),
        ),
        ("context_tokens", yaml_tokens(c.provider.context_tokens)),
    ];
    if let Some(n) = c.provider.output_tokens {
        provider.push(("output_tokens", yaml_tokens(n)));
    }
    emit_yaml(yaml_map(vec![
        ("agent_id", s(c.agent.as_str())),
        (
            "vault",
            yaml_map(vec![
                ("url", s(&c.vault_url)),
                ("auth", auth_yaml(&c.approle_mount, Some(&c.role_id))),
                ("kv_mount", s(&c.kv_mount)),
                ("agent_prefix", s(&c.agent_prefix)),
            ]),
        ),
        ("deployment_id", s(&c.trust_domain)),
        (
            "agent_socket_path",
            s(&c.agent_socket_path.to_string_lossy()),
        ),
        (
            "prompt_max_bytes",
            Yaml::Integer(i64::try_from(c.prompt_max_bytes).unwrap_or(i64::MAX)),
        ),
        ("provider", yaml_map(provider)),
        ("persona", s(c.persona.key())),
    ]))
}

fn checked_client(client: AgentClientConfig) -> Result<AgentClientConfig, EnrollError> {
    match maknae_config::parse_agent_client(&client.agent, &agent_client_yaml(&client)) {
        Ok(read) if read == client => Ok(client),
        Ok(_) => Err(EnrollError::State(format!(
            "{}/{}/{}: the written file would not read back as written",
            AGENTS_DIR,
            client.agent.as_str(),
            maknae_config::AGENT_CLIENT_FILE
        ))),
        Err(e) => Err(EnrollError::State(e.to_string())),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AgentState {
    pub approle_mount: String,
    pub role: String,
    pub live: Vec<String>,
    pub pending: Vec<String>,
    pub retiring: Vec<String>,
    pub uid: Option<u32>,
    pub retired_uids: Vec<u32>,
}

impl AgentState {
    pub(crate) fn to_yaml(&self) -> String {
        let mut pairs = vec![
            ("auth", auth_yaml(&self.approle_mount, None)),
            ("role", Yaml::String(self.role.clone())),
            ("live", yaml_list(&self.live)),
            ("pending", yaml_list(&self.pending)),
            ("retiring", yaml_list(&self.retiring)),
        ];
        if let Some(uid) = self.uid {
            pairs.push(("uid", Yaml::Integer(i64::from(uid))));
        }
        if !self.retired_uids.is_empty() {
            pairs.push((
                "retired_uids",
                Yaml::Array(
                    self.retired_uids
                        .iter()
                        .map(|u| Yaml::Integer(i64::from(*u)))
                        .collect(),
                ),
            ));
        }
        emit_yaml(yaml_map(pairs))
    }

    pub(crate) fn parse(text: &str) -> Result<Self, EnrollError> {
        const WHAT: &str = "agent enroll state";
        let doc = load(text, WHAT)?;
        Ok(Self {
            approle_mount: approle_mount_of(&doc, WHAT)?,
            role: req_str(&doc, "role", WHAT)?,
            live: req_list(&doc, "live", WHAT)?,
            pending: req_list(&doc, "pending", WHAT)?,
            retiring: req_list(&doc, "retiring", WHAT)?,
            uid: match field(&doc, "uid") {
                None => None,
                Some(Value::Int(n)) => Some(
                    u32::try_from(*n)
                        .map_err(|_| EnrollError::State(format!("{WHAT}: uid is not a uid")))?,
                ),
                Some(_) => return Err(EnrollError::State(format!("{WHAT}: uid is not a uid"))),
            },
            retired_uids: match field(&doc, "retired_uids") {
                None => Vec::new(),
                Some(Value::Seq(items)) => items
                    .iter()
                    .map(|i| match i {
                        Value::Int(n) => u32::try_from(*n).ok(),
                        _ => None,
                    })
                    .collect::<Option<Vec<u32>>>()
                    .ok_or_else(|| {
                        EnrollError::State(format!("{WHAT}: retired_uids is not a list of uids"))
                    })?,
                Some(_) => {
                    return Err(EnrollError::State(format!(
                        "{WHAT}: retired_uids is not a list of uids"
                    )))
                }
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretSource {
    Tpm2,
    Keychain,
}

impl SecretSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Tpm2 => "tpm2",
            Self::Keychain => "keychain",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentRecord {
    pub agent_id: String,
    pub account: String,
    pub uid: u32,
    pub approle_mount: String,
    pub role_name: String,
    pub role_id: String,
    pub bind_cidrs: Vec<String>,
    pub role: AgentRole,
    pub source: SecretSource,
}

impl AgentRecord {
    pub(crate) fn to_yaml(&self) -> String {
        emit_yaml(yaml_map(vec![
            ("agent_id", Yaml::String(self.agent_id.clone())),
            ("account", Yaml::String(self.account.clone())),
            ("uid", Yaml::Integer(i64::from(self.uid))),
            ("auth", auth_yaml(&self.approle_mount, Some(&self.role_id))),
            ("role_name", Yaml::String(self.role_name.clone())),
            ("bind_cidrs", yaml_list(&self.bind_cidrs)),
            ("role", Yaml::String(self.role.key().to_string())),
            ("source", Yaml::String(self.source.as_str().to_string())),
        ]))
    }

    pub(crate) fn parse(text: &str) -> Result<Self, EnrollError> {
        const WHAT: &str = "agent record";
        let doc = load(text, WHAT)?;
        let uid = match field(&doc, "uid") {
            Some(Value::Int(n)) => u32::try_from(*n).ok(),
            _ => None,
        }
        .ok_or_else(|| EnrollError::State(format!("{WHAT}: uid is not a uid")))?;
        let source = match req_str(&doc, "source", WHAT)?.as_str() {
            "tpm2" => SecretSource::Tpm2,
            "keychain" => SecretSource::Keychain,
            other => {
                return Err(EnrollError::State(format!(
                    "{WHAT}: unknown source {other:?}"
                )))
            }
        };
        let role = req_str(&doc, "role", WHAT)?;
        let role = AgentRole::parse(&role)
            .ok_or_else(|| EnrollError::State(format!("{WHAT}: {}", AgentRole::refusal(&role))))?;
        Ok(Self {
            agent_id: req_str(&doc, "agent_id", WHAT)?,
            account: req_str(&doc, "account", WHAT)?,
            uid,
            approle_mount: approle_mount_of(&doc, WHAT)?,
            role_name: req_str(&doc, "role_name", WHAT)?,
            role_id: auth_str(&doc, "role_id", WHAT)?,
            bind_cidrs: req_list(&doc, "bind_cidrs", WHAT)?,
            role,
            source,
        })
    }
}

fn auth_yaml(mount: &str, role_id: Option<&str>) -> Yaml {
    let s = |v: &str| Yaml::String(v.to_string());
    let mut pairs = vec![
        ("type", s(maknae_config::APPROLE_AUTH_TYPE)),
        ("mount", s(mount)),
    ];
    if let Some(role_id) = role_id {
        pairs.push(("role_id", s(role_id)));
    }
    yaml_map(pairs)
}

fn auth_str(doc: &Value, key: &str, what: &str) -> Result<String, EnrollError> {
    field(doc, "auth")
        .and_then(|auth| str_field(auth, key))
        .ok_or_else(|| EnrollError::State(format!("{what}: auth.{key} is missing")))
}

fn approle_mount_of(doc: &Value, what: &str) -> Result<String, EnrollError> {
    let kind = auth_str(doc, "type", what)?;
    if kind != maknae_config::APPROLE_AUTH_TYPE {
        return Err(EnrollError::State(format!(
            "{what}: auth.type {kind:?} is not {:?}",
            maknae_config::APPROLE_AUTH_TYPE
        )));
    }
    auth_str(doc, "mount", what)
}

fn yaml_list(items: &[String]) -> Yaml {
    Yaml::Array(items.iter().cloned().map(Yaml::String).collect())
}

fn load(text: &str, what: &str) -> Result<Value, EnrollError> {
    let doc =
        maknae_config::load_str(text).map_err(|e| EnrollError::State(format!("{what}: {e:?}")))?;
    match doc {
        Value::Map(_) => Ok(doc),
        _ => Err(EnrollError::State(format!("{what} is not a map"))),
    }
}

fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn str_field(v: &Value, key: &str) -> Option<String> {
    match field(v, key) {
        Some(Value::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn req_str(doc: &Value, key: &str, what: &str) -> Result<String, EnrollError> {
    str_field(doc, key).ok_or_else(|| EnrollError::State(format!("{what}: {key} is missing")))
}

fn req_list(doc: &Value, key: &str, what: &str) -> Result<Vec<String>, EnrollError> {
    let bad = || EnrollError::State(format!("{what}: {key} is not a list of strings"));
    match field(doc, key) {
        Some(Value::Seq(items)) => items
            .iter()
            .map(|i| match i {
                Value::Str(s) => Ok(s.clone()),
                _ => Err(bad()),
            })
            .collect(),
        _ => Err(bad()),
    }
}

pub(crate) trait AgentVaultOps {
    async fn read_role_id(&self, mount: &str, role: &str) -> Result<String, EnrollError>;
    async fn find_role_id(&self, mount: &str, role: &str) -> Result<Option<String>, EnrollError>;
    async fn destroy(&self, mount: &str, role: &str, accessor: &str) -> Result<(), EnrollError>;
    async fn list_accessors(&self, mount: &str, role: &str) -> Result<Vec<String>, EnrollError>;
    fn write_state(&self, agent: &AgentId, state: &AgentState) -> Result<(), EnrollError>;
    async fn entity(&self, name: &str) -> Result<Option<maknae_vault::EntityFacts>, EnrollError>;
    async fn set_entity_disabled(&self, name: &str, disabled: bool) -> Result<(), EnrollError>;
}

pub(crate) trait AgentOps: AgentVaultOps {
    async fn mint(
        &self,
        mount: &str,
        role: &str,
        cidrs: &BindCidrs,
    ) -> Result<(MaknaeSecret, String), EnrollError>;
    async fn seal(
        &self,
        agent: &AgentId,
        secret: &MaknaeSecret,
    ) -> Result<SecretSource, EnrollError>;
    fn write_record(&self, record: &AgentRecord) -> Result<(), EnrollError>;
    fn write_client(&self, client: &AgentClientConfig) -> Result<(), EnrollError>;
    fn write_policy_if_absent(&self, agent: &AgentId) -> Result<bool, EnrollError>;
    fn grant_access(
        &self,
        agent: &AgentId,
        account: &agent_access::Account,
    ) -> Result<(), EnrollError>;
    /// Reads only: refuses each key and host file the later steps would refuse, before Vault is
    /// changed.
    async fn check_host(&self, agent: &AgentId, rotate_seal_key: bool) -> Result<(), EnrollError>;
    async fn place_seal_key(&self, agent: &AgentId, rotate: bool) -> Result<(), EnrollError>;
    async fn place_identity(&self, agent: &AgentId) -> Result<(), EnrollError>;
    fn gather_fence(
        &self,
        agent: &AgentId,
        account: &str,
        uid: u32,
        vault_url: &str,
    ) -> Result<agent_fence::Fence, EnrollError>;
    fn start_agent(
        &self,
        agent: &AgentId,
        account: &agent_unit::ServiceAccount,
        fence: &agent_fence::Fence,
    ) -> Result<(), EnrollError>;
    fn retire_uid(&self, agent: &AgentId, old: &agent_access::Account) -> Result<(), EnrollError>;
}

pub(crate) fn has_alias_on(entity: &maknae_vault::EntityFacts, mount: &str, role_id: &str) -> bool {
    let want = format!("auth/{}", mount.trim_matches('/'));
    entity
        .aliases
        .iter()
        .any(|a| a.mount_path.trim_matches('/') == want && a.name == role_id)
}

pub(crate) struct AgentPlan {
    pub agent: AgentId,
    pub account: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub mount: String,
    pub cidrs: BindCidrs,
    pub role: AgentRole,
    pub rotate: bool,
    pub rotate_seal_key: bool,
    pub client: ClientPlan,
}

#[derive(Debug)]
pub(crate) struct AgentOutcome {
    pub record: AgentRecord,
    pub retired: usize,
}

pub(crate) async fn enroll_agent<O: AgentOps>(
    ops: &O,
    plan: &AgentPlan,
    host: &HostEnrollment,
    prior_record: Option<&AgentRecord>,
    prior_state: AgentState,
) -> Result<AgentOutcome, EnrollError> {
    let id = plan.agent.as_str();
    let refuse =
        |field: &'static str, recorded: &str, given: &str| EnrollError::AgentRekeyRefused {
            agent: id.to_string(),
            field,
            recorded: recorded.to_string(),
            given: given.to_string(),
        };
    if let Some(r) = prior_record {
        if !plan.rotate {
            return Err(EnrollError::AgentAlreadyEnrolled(id.to_string()));
        }
        if r.account != plan.account {
            return Err(refuse("account", &r.account, &plan.account));
        }
        if r.approle_mount != plan.mount {
            return Err(refuse("auth.mount", &r.approle_mount, &plan.mount));
        }
    }
    if !prior_state.approle_mount.is_empty() && prior_state.approle_mount != plan.mount {
        return Err(refuse(
            "auth.mount",
            &prior_state.approle_mount,
            &plan.mount,
        ));
    }

    let mount = plan.mount.as_str();
    let role = plan.agent.role_name();
    let role_id = ops.read_role_id(mount, &role).await?;
    let client = checked_client(AgentClientConfig {
        agent: plan.agent.clone(),
        vault_url: host.vault_url.clone(),
        approle_mount: plan.mount.clone(),
        role_id: role_id.clone(),
        kv_mount: plan.client.kv_mount.clone(),
        agent_prefix: plan.client.agent_prefix.clone(),
        trust_domain: host.trust_domain.clone(),
        agent_socket_path: host.agent_socket_path.clone(),
        prompt_max_bytes: host.prompt_max_bytes,
        provider: plan.client.provider.clone(),
        persona: plan.client.persona,
    })?;
    let entity = plan.agent.entity_name();
    let reenable = match ops.entity(&entity).await? {
        Some(facts) if has_alias_on(&facts, mount, &role_id) => facts.disabled,
        _ => {
            return Err(EnrollError::AgentEntityMissing {
                agent: id.to_string(),
                entity,
                mount: plan.mount.clone(),
                remains: Vec::new(),
            })
        }
    };
    let mut retired_uids = prior_state.retired_uids.clone();
    for old in [prior_record.map(|r| r.uid), prior_state.uid]
        .into_iter()
        .flatten()
    {
        if !retired_uids.contains(&old) {
            retired_uids.push(old);
        }
    }
    retired_uids.retain(|u| *u != plan.uid);
    let base = AgentState {
        approle_mount: plan.mount.clone(),
        role: role.clone(),
        uid: Some(plan.uid),
        retired_uids,
        ..prior_state
    };
    let fence = ops.gather_fence(&plan.agent, &plan.account, plan.uid, &host.vault_url)?;
    ops.check_host(&plan.agent, plan.rotate_seal_key).await?;
    let slot = AgentSlot {
        ops,
        plan,
        role: &role,
    };
    let (acc, source) = secret_slot::mint_and_seal(&slot, &base).await?;

    let listed = ops.list_accessors(mount, &role).await?;
    let retiring = secret_slot::retiring(&base, &listed, &acc);
    let record = AgentRecord {
        agent_id: id.to_string(),
        account: plan.account.clone(),
        uid: plan.uid,
        approle_mount: plan.mount.clone(),
        role_name: role.clone(),
        role_id,
        bind_cidrs: plan.cidrs.as_slice().to_vec(),
        role: plan.role,
        source,
    };
    ops.write_record(&record)?;
    ops.write_client(&client)?;
    ops.write_policy_if_absent(&plan.agent)?;
    let live = AgentState {
        live: vec![acc],
        pending: Vec::new(),
        retiring: retiring.clone(),
        ..base
    };
    ops.write_state(&plan.agent, &live)?;

    let (mut settled, failures) = secret_slot::retire(&slot, live).await?;
    let retired = retiring.len() - failures.len();
    if reenable && failures.is_empty() {
        ops.set_entity_disabled(&entity, false).await?;
    }
    let granted = ops.grant_access(
        &plan.agent,
        &agent_access::Account {
            name: plan.account.clone(),
            uid: plan.uid,
        },
    );
    if !failures.is_empty() {
        return Err(EnrollError::AgentRetireFailed {
            agent: id.to_string(),
            accessors: failures,
            access: granted.err().map(Box::new),
        });
    }
    granted?;
    ops.place_seal_key(&plan.agent, plan.rotate_seal_key)
        .await?;
    ops.place_identity(&plan.agent).await?;
    ops.start_agent(
        &plan.agent,
        &agent_unit::ServiceAccount {
            name: plan.account.clone(),
            uid: plan.uid,
            gid: plan.gid,
            home: plan.home.clone(),
        },
        &fence,
    )?;
    retire_recorded_uids(
        &mut settled,
        Some(plan.uid),
        |uid| {
            ops.retire_uid(
                &plan.agent,
                &agent_access::Account {
                    name: plan.account.clone(),
                    uid,
                },
            )
        },
        |s| ops.write_state(&plan.agent, s),
    )?;
    Ok(AgentOutcome { record, retired })
}

/// The agent's identity key and, on Linux, its helper's, by first start's rule: the key decides.
pub(crate) async fn place_identity_keys(
    store: &impl crate::first_start::KeyStore,
    layout: &crate::first_start::Layout<'_>,
    agent: &AgentId,
) -> Result<(), EnrollError> {
    let holders = super::artifact_table::Component::of_agent(agent, layout.macos);
    crate::first_start::place_identities(store, layout, &holders)
        .await
        .map_err(identity_error)
}

/// Refuses, writing nothing, an identity key or registry file [`place_identity_keys`] refuses.
pub(crate) async fn check_identity_keys(
    store: &impl crate::first_start::KeyStore,
    layout: &crate::first_start::Layout<'_>,
    agent: &AgentId,
) -> Result<(), EnrollError> {
    let holders = super::artifact_table::Component::of_agent(agent, layout.macos);
    crate::first_start::survey_identities(store, layout, &holders)
        .await
        .map(drop)
        .map_err(identity_error)
}

fn identity_error(e: crate::first_start::Error) -> EnrollError {
    match e {
        crate::first_start::Error::Enroll(e) => e,
        e => EnrollError::State(e.to_string()),
    }
}

static ROOT_OWNED: artifact_write::RealOwnerResolver = artifact_write::RealOwnerResolver {
    operator_uid: 0,
    operator_gid: 0,
};

/// Where this host keeps identity keys; every one is root's, so no operator is resolved.
fn host_keys() -> Result<crate::first_start::Layout<'static>, EnrollError> {
    let home = super::seal_pub_home(cfg!(target_os = "macos"), super::read_os_release)?;
    Ok(crate::first_start::Layout::host(home, &ROOT_OWNED))
}

/// Each uid leaves the state file only once what it held is gone, so a failure is retried by
/// the next enroll or `--refresh-access`. `current`, the uid the agent runs under, is dropped
/// unretired.
pub(crate) fn retire_recorded_uids(
    state: &mut AgentState,
    current: Option<u32>,
    mut retire: impl FnMut(u32) -> Result<(), EnrollError>,
    mut write: impl FnMut(&AgentState) -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    if let Some(current) = current.filter(|u| state.retired_uids.contains(u)) {
        state.retired_uids.retain(|u| *u != current);
        write(state)?;
    }
    while let Some(&old) = state.retired_uids.first() {
        retire(old)?;
        state.retired_uids.remove(0);
        write(state)?;
    }
    Ok(())
}

struct AgentSlot<'a, O> {
    ops: &'a O,
    plan: &'a AgentPlan,
    role: &'a str,
}

impl<O: AgentOps> secret_slot::SecretSlot for AgentSlot<'_, O> {
    type Sealed = SecretSource;

    async fn mint(&self) -> Result<(MaknaeSecret, String), EnrollError> {
        self.ops
            .mint(&self.plan.mount, self.role, &self.plan.cidrs)
            .await
    }

    fn write_state(&self, state: &AgentState) -> Result<(), EnrollError> {
        self.ops.write_state(&self.plan.agent, state)
    }

    async fn seal(&self, secret: &MaknaeSecret) -> Result<SecretSource, EnrollError> {
        self.ops.seal(&self.plan.agent, secret).await
    }

    async fn destroy(&self, accessor: &str) -> Result<(), EnrollError> {
        self.ops
            .destroy(&self.plan.mount, self.role, accessor)
            .await
    }

    fn orphaned(&self, accessor: String, cause: EnrollError, recorded: bool) -> EnrollError {
        EnrollError::AgentOrphanedAccessor {
            accessor,
            cause: cause.to_string(),
            recorded,
        }
    }
}

pub(crate) fn dedup<'a>(items: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        if !out.contains(i) {
            out.push(i.clone());
        }
    }
    out
}

pub(crate) fn io_error(path: &Path, e: IoError) -> EnrollError {
    EnrollError::Io {
        path: path.to_path_buf(),
        source: e.to_string(),
    }
}

/// A publish whose directory sync failed has still put the new bytes in place.
pub(crate) fn published(r: Result<maknae_io::Outcome<()>, IoError>) -> Result<(), IoError> {
    match r {
        Ok(_) | Err(IoError::PublishedNotDurable { .. }) => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn is_not_found(e: &IoError) -> bool {
    matches!(
        e,
        IoError::Io {
            kind: IoKind::NotFound,
            ..
        }
    )
}

fn root_file(mode_mask: u32, max_bytes: u64) -> TargetRequired {
    TargetRequired {
        owner: Some(0),
        mode_mask: Some(mode_mask),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(max_bytes),
    }
}

fn utf8(path: &Path, bytes: &[u8]) -> Result<String, EnrollError> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| EnrollError::State(format!("{} is not UTF-8", path.display())))
}

fn render(args: std::fmt::Arguments<'_>) -> Zeroizing<String> {
    struct Count(usize);
    impl std::fmt::Write for Count {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 += s.len();
            Ok(())
        }
    }
    let mut n = Count(0);
    let _ = std::fmt::write(&mut n, args);
    let mut out = Zeroizing::new(String::with_capacity(n.0));
    let _ = std::fmt::write(&mut *out, args);
    out
}

const WITHHELD: &str =
    "<redacted>: sealing the SecretID failed; the error text is withheld because the value filter cannot cover the SecretID";

pub(crate) fn secret_filter(secret: &MaknaeSecret) -> Result<ValueFilter, FilterError> {
    ValueFilter::builder().secret("secret_id", secret).build()
}

fn covering(filter: &Result<ValueFilter, FilterError>) -> Option<&ValueFilter> {
    filter
        .as_ref()
        .ok()
        .filter(|f| !f.is_empty() && f.skipped() == 0)
}

pub(crate) fn redact_error(
    e: EnrollError,
    filter: &Result<ValueFilter, FilterError>,
) -> EnrollError {
    let Some(filter) = covering(filter) else {
        return EnrollError::State(WITHHELD.to_string());
    };
    let r = |t: String| filter.redact_text(&Zeroizing::new(t));
    let e = match e {
        EnrollError::Command { program, detail } => EnrollError::Command {
            program: r(program),
            detail: r(detail),
        },
        EnrollError::Owner(m) => EnrollError::Owner(r(m)),
        EnrollError::State(m) => EnrollError::State(r(m)),
        EnrollError::Io { path, source } => EnrollError::Io {
            path,
            source: r(source),
        },
        EnrollError::HrotUnavailable { detail } => {
            EnrollError::HrotUnavailable { detail: r(detail) }
        }
        #[cfg(target_os = "macos")]
        EnrollError::Keychain { op, detail } => EnrollError::Keychain {
            op,
            detail: r(detail),
        },
        #[cfg(target_os = "macos")]
        EnrollError::NotDeveloperIdSigned { binary, reason } => EnrollError::NotDeveloperIdSigned {
            binary,
            reason: r(reason),
        },
        #[cfg(target_os = "macos")]
        EnrollError::NotRootInstalled { path, detail } => EnrollError::NotRootInstalled {
            path,
            detail: r(detail),
        },
        other => other,
    };
    if !filter.matches(render(format_args!("{e} {e:?}")).as_bytes()) {
        return e;
    }
    let collapsed = EnrollError::State(filter.redact_text(&render(format_args!("{e}"))));
    if filter.matches(render(format_args!("{collapsed} {collapsed:?}")).as_bytes()) {
        EnrollError::State(WITHHELD.to_string())
    } else {
        collapsed
    }
}

pub(crate) struct RealVault {
    pub(crate) client: maknae_vault::OperatorClient,
    pub(crate) private: maknae_io::Anchor,
}

pub(crate) trait HasVault {
    fn vault(&self) -> &RealVault;
}

impl HasVault for RealVault {
    fn vault(&self) -> &RealVault {
        self
    }
}

impl<T: HasVault> AgentVaultOps for T {
    async fn read_role_id(&self, mount: &str, role: &str) -> Result<String, EnrollError> {
        Ok(self.vault().client.read_role_id(mount, role).await?)
    }

    async fn find_role_id(&self, mount: &str, role: &str) -> Result<Option<String>, EnrollError> {
        Ok(self.vault().client.find_role_id(mount, role).await?)
    }

    async fn destroy(&self, mount: &str, role: &str, accessor: &str) -> Result<(), EnrollError> {
        Ok(self
            .vault()
            .client
            .destroy_accessor_if_present(mount, role, accessor)
            .await?)
    }

    async fn list_accessors(&self, mount: &str, role: &str) -> Result<Vec<String>, EnrollError> {
        Ok(self
            .vault()
            .client
            .list_secret_id_accessors(mount, role)
            .await?)
    }

    fn write_state(&self, agent: &AgentId, state: &AgentState) -> Result<(), EnrollError> {
        write_state_file(&self.vault().private, agent, state)
    }

    async fn entity(&self, name: &str) -> Result<Option<maknae_vault::EntityFacts>, EnrollError> {
        Ok(self.vault().client.entity(name).await?)
    }

    async fn set_entity_disabled(&self, name: &str, disabled: bool) -> Result<(), EnrollError> {
        Ok(self
            .vault()
            .client
            .set_entity_disabled(name, disabled)
            .await?)
    }
}

struct RealAgentOps {
    vault: RealVault,
    agents: maknae_io::Anchor,
    root: PathBuf,
    runner: Box<dyn agent_access::Run>,
    #[cfg(not(target_os = "macos"))]
    facts: Box<dyn agent_fence::HostFacts>,
    daemon_gid: u32,
    resolver: artifact_write::RealOwnerResolver,
    keys: crate::first_start::Layout<'static>,
    #[cfg(not(target_os = "macos"))]
    verbose: bool,
    #[cfg(target_os = "macos")]
    team: String,
}

impl HasVault for RealAgentOps {
    fn vault(&self) -> &RealVault {
        &self.vault
    }
}

impl RealAgentOps {
    fn identity_store(&self) -> crate::first_start::HostStore<'_> {
        crate::first_start::HostStore::new(
            &self.keys,
            #[cfg(target_os = "macos")]
            self.team.clone(),
        )
    }

    #[cfg(not(target_os = "macos"))]
    async fn seal_platform(
        &self,
        agent: &AgentId,
        secret: &str,
    ) -> Result<SecretSource, EnrollError> {
        let path = cred_path(agent);
        super::seal_linux(
            secret.as_bytes(),
            &path,
            maknae_vault::agent_enroll::AGENT_CREDENTIAL_NAME,
            self.verbose,
        )
        .await?;
        let row = Artifact {
            path,
            owner: Owner::RootRoot,
            mode: 0o600,
            content: ContentKind::SealedAgentSecret,
        };
        artifact_write::apply_ownership_and_mode(&row, &RootOnly)?;
        Ok(SecretSource::Tpm2)
    }

    #[cfg(target_os = "macos")]
    async fn seal_platform(
        &self,
        agent: &AgentId,
        secret: &str,
    ) -> Result<SecretSource, EnrollError> {
        super::keychain_write::seal_agent_secret_macos(secret, agent, &self.team).await?;
        Ok(SecretSource::Keychain)
    }
}

impl AgentOps for RealAgentOps {
    async fn mint(
        &self,
        mount: &str,
        role: &str,
        cidrs: &BindCidrs,
    ) -> Result<(MaknaeSecret, String), EnrollError> {
        Ok(self
            .vault
            .client
            .mint_bound_secret_id(mount, role, cidrs)
            .await?)
    }

    async fn seal(
        &self,
        agent: &AgentId,
        secret: &MaknaeSecret,
    ) -> Result<SecretSource, EnrollError> {
        self.seal_platform(agent, secret.expose())
            .await
            .map_err(|e| redact_error(e, &secret_filter(secret)))
    }

    fn write_record(&self, record: &AgentRecord) -> Result<(), EnrollError> {
        let agent = AgentId::parse(&record.agent_id)?;
        artifact_write::ensure_dir(
            &Artifact {
                path: Path::new(AGENTS_DIR).join(agent.as_str()),
                owner: Owner::RootMaknaeGroup,
                mode: 0o750,
                content: ContentKind::Dir,
            },
            &self.resolver,
        )?;
        self.agents
            .publish_owned(
                &Path::new(agent.as_str()).join(maknae_config::ENROLLMENT_FILE),
                None,
                record.to_yaml().as_bytes(),
                Mode(0o640),
                FileOwner {
                    uid: 0,
                    gid: self.daemon_gid,
                },
            )
            .map(|_| ())
            .map_err(|e| io_error(&record_path(&agent), e))
    }

    fn write_client(&self, client: &AgentClientConfig) -> Result<(), EnrollError> {
        let agent = &client.agent;
        let rel = Path::new(agent.as_str()).join(maknae_config::AGENT_CLIENT_FILE);
        self.agents
            .publish_owned(
                &rel,
                None,
                agent_client_yaml(client).as_bytes(),
                Mode(0o640),
                FileOwner {
                    uid: 0,
                    gid: self.daemon_gid,
                },
            )
            .map(|_| ())
            .map_err(|e| io_error(&Path::new(AGENTS_DIR).join(&rel), e))
    }

    fn write_policy_if_absent(&self, agent: &AgentId) -> Result<bool, EnrollError> {
        write_starter_policy(&self.agents, agent, self.daemon_gid)
    }

    fn grant_access(
        &self,
        agent: &AgentId,
        account: &agent_access::Account,
    ) -> Result<(), EnrollError> {
        refresh_access(
            &*self.runner,
            agent_access::Platform::HOST,
            &self.root,
            &self.agents,
            agent,
            account,
        )
    }

    async fn place_seal_key(&self, agent: &AgentId, rotate: bool) -> Result<(), EnrollError> {
        place_seal_key(
            &self.resolver,
            agent,
            rotate,
            #[cfg(not(target_os = "macos"))]
            self.verbose,
        )
        .await
    }

    async fn check_host(&self, agent: &AgentId, rotate_seal_key: bool) -> Result<(), EnrollError> {
        check_units()?;
        check_seal_key(&self.resolver, agent, rotate_seal_key)?;
        check_identity_keys(&self.identity_store(), &self.keys, agent).await
    }

    async fn place_identity(&self, agent: &AgentId) -> Result<(), EnrollError> {
        place_identity_keys(&self.identity_store(), &self.keys, agent).await
    }

    #[cfg(not(target_os = "macos"))]
    fn gather_fence(
        &self,
        agent: &AgentId,
        account: &str,
        uid: u32,
        vault_url: &str,
    ) -> Result<agent_fence::Fence, EnrollError> {
        agent_fence::gather(&*self.facts, agent, account, uid, vault_url)
    }

    #[cfg(target_os = "macos")]
    fn gather_fence(
        &self,
        _agent: &AgentId,
        _account: &str,
        _uid: u32,
        _vault_url: &str,
    ) -> Result<agent_fence::Fence, EnrollError> {
        Ok(agent_fence::Fence)
    }

    fn start_agent(
        &self,
        agent: &AgentId,
        account: &agent_unit::ServiceAccount,
        fence: &agent_fence::Fence,
    ) -> Result<(), EnrollError> {
        start_instance(&*self.runner, agent, account, fence)
    }

    #[cfg(not(target_os = "macos"))]
    fn retire_uid(&self, agent: &AgentId, old: &agent_access::Account) -> Result<(), EnrollError> {
        let others = other_agents(&self.agents, agent, old.uid)?;
        retire_uid_on_host(
            &*self.runner,
            &self.root,
            &self.agents,
            agent,
            old,
            &others,
            |uid| maknae_io::user_by_uid(uid).map(|u| u.map(|u| u.name)),
        )
    }

    #[cfg(target_os = "macos")]
    fn retire_uid(
        &self,
        _agent: &AgentId,
        _old: &agent_access::Account,
    ) -> Result<(), EnrollError> {
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UidHolder {
    Free,
    Agent(String),
    Account(String),
    Unknown(String),
}

#[cfg(not(target_os = "macos"))]
fn uid_holder(
    uid: u32,
    others: &[OtherAgent],
    account: Result<Option<String>, nix::errno::Errno>,
) -> UidHolder {
    if let Some((id, _)) = others.iter().find(|(_, u)| *u == uid) {
        return UidHolder::Agent(id.clone());
    }
    match account {
        Ok(Some(name)) => UidHolder::Account(name),
        Ok(None) => UidHolder::Free,
        Err(e) => UidHolder::Unknown(e.to_string()),
    }
}

#[cfg(not(target_os = "macos"))]
fn old_uid_left(agent: &AgentId, uid: u32, holder: UidHolder, e: EnrollError) -> EnrollError {
    let detail = match e {
        EnrollError::AgentFenceLeft { detail, .. } => detail,
        EnrollError::AgentAccess {
            path,
            entry,
            detail,
            ..
        } => format!("removing `{entry}` from {}: {detail}", path.display()),
        EnrollError::AgentOldUidLeft { detail, .. } => detail,
        e => e.to_string(),
    };
    EnrollError::AgentOldUidLeft {
        agent: agent.as_str().to_string(),
        uid,
        holder,
        detail,
    }
}

/// The agent's own directory and files are only ever its own, so `u:<old>` leaves them
/// whoever holds the uid now; the shared entries and the fence table are another enrolled
/// agent's when it holds the uid, and deleting the table stops every process of that uid.
#[cfg(not(target_os = "macos"))]
pub(crate) fn retire_uid_on_host(
    r: &dyn agent_access::Run,
    root: &Path,
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    old: &agent_access::Account,
    others: &[OtherAgent],
    lookup: impl FnOnce(u32) -> Result<Option<String>, nix::errno::Errno>,
) -> Result<(), EnrollError> {
    let holder = uid_holder(old.uid, others, lookup(old.uid));
    retire_old_uid(r, root, agents, agent, old, &holder)
        .map_err(|e| old_uid_left(agent, old.uid, holder, e))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn other_agents(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    uid: u32,
) -> Result<Vec<OtherAgent>, EnrollError> {
    read_records(agents, agent)
        .map(|(_, others)| others)
        .map_err(|e| old_uid_left(agent, uid, UidHolder::Unknown(e.to_string()), e))
}

#[cfg(not(target_os = "macos"))]
fn retire_old_uid(
    r: &dyn agent_access::Run,
    root: &Path,
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    old: &agent_access::Account,
    holder: &UidHolder,
) -> Result<(), EnrollError> {
    let present = present_own_files(agents, agent)?;
    let own = root.join(maknae_config::AGENTS_DIR).join(agent.as_str());
    let entries: Vec<agent_access::Entry> = agent_access::revoke_entries(root, agent, &present)
        .into_iter()
        .filter(|e| !matches!(holder, UidHolder::Agent(_)) || e.path.starts_with(&own))
        .collect();
    agent_access::revoke(r, agent_access::Platform::Linux, agent, old, true, &entries)?;
    let table = maknae_config::table_name(old.uid);
    match holder {
        UidHolder::Free => agent_fence::delete_table(r, agent, old.uid),
        UidHolder::Agent(id) => {
            errln!(
                "maknae: uid {} that agent {} ran as now belongs to agent {id}, so the read grants for u:{} outside {} and the fence table inet {table} are {id}'s and stay",
                old.uid,
                agent.as_str(),
                old.uid,
                own.display()
            );
            Ok(())
        }
        UidHolder::Account(name) => {
            errln!(
                "maknae: uid {} that agent {} ran as now belongs to account {name}, so the fence table inet {table} stays: deleting it means stopping every process of {name}. Once {name} need not be held to agent {}'s egress, run `nft delete table inet {table}`",
                old.uid,
                agent.as_str(),
                agent.as_str()
            );
            Ok(())
        }
        UidHolder::Unknown(why) => Err(EnrollError::State(format!(
            "cannot tell whether an account holds uid {} ({why}), so the fence table inet {table} was not deleted",
            old.uid
        ))),
    }
}

#[cfg(not(target_os = "macos"))]
fn check_seal_key(
    resolver: &artifact_write::RealOwnerResolver,
    agent: &AgentId,
    rotate: bool,
) -> Result<(), EnrollError> {
    use super::agent_seal;
    agent_seal::check(&agent_seal::host_pair(resolver)?, agent, rotate).map(drop)
}

#[cfg(target_os = "macos")]
fn check_seal_key(
    _resolver: &artifact_write::RealOwnerResolver,
    _agent: &AgentId,
    _rotate: bool,
) -> Result<(), EnrollError> {
    Ok(())
}

#[cfg(not(target_os = "macos"))]
async fn place_seal_key(
    resolver: &artifact_write::RealOwnerResolver,
    agent: &AgentId,
    rotate: bool,
    verbose: bool,
) -> Result<(), EnrollError> {
    use super::agent_seal;
    agent_seal::place(
        &agent_seal::host_pair(resolver)?,
        &agent_seal::SystemdCustody { verbose },
        agent,
        rotate,
    )
    .await
    .map(drop)
}

/// macOS custody of the agent seal key is not built (ADR-0038).
#[cfg(target_os = "macos")]
async fn place_seal_key(
    _resolver: &artifact_write::RealOwnerResolver,
    _agent: &AgentId,
    _rotate: bool,
) -> Result<(), EnrollError> {
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn start_instance(
    r: &dyn agent_access::Run,
    agent: &AgentId,
    account: &agent_unit::ServiceAccount,
    fence: &agent_fence::Fence,
) -> Result<(), EnrollError> {
    let inputs = unit_inputs()?;
    start_instance_in(
        r,
        agent,
        account,
        fence,
        UnitHost {
            units: &inputs.units,
            units_owner: 0,
            helper: inputs.helper,
            tunables: inputs.tunables.as_ref(),
            write: &mut |dir, file, text| {
                write_unit_drop_in(Path::new(agent_unit::UNIT_DIR), dir, file, text)
            },
        },
    )
}

#[cfg(not(target_os = "macos"))]
struct UnitInputs {
    tunables: Option<maknae_io::Anchor>,
    units: maknae_io::Anchor,
    helper: agent_unit::HelperUnit,
}

/// What starting an instance reads from the host, read again by [`check_units`] before Vault
/// changes.
#[cfg(not(target_os = "macos"))]
fn unit_inputs() -> Result<UnitInputs, EnrollError> {
    Ok(UnitInputs {
        tunables: agent_apparmor::open_tunables(Path::new(agent_apparmor::TUNABLES_DIR))?,
        units: open_dir(agent_unit::UNIT_DIR, 0o022)?,
        helper: agent_unit::helper_unit(
            agent_unit::launch_installed(maknae_io::presence(Path::new(
                agent_unit::LAUNCH_TEMPLATE,
            ))),
            super::read_runtime_mode(&crate::login::launch_path())?,
        ),
    })
}

#[cfg(not(target_os = "macos"))]
fn check_units() -> Result<(), EnrollError> {
    unit_inputs().map(drop)
}

#[cfg(target_os = "macos")]
fn check_units() -> Result<(), EnrollError> {
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub(crate) struct UnitHost<'a> {
    pub units: &'a maknae_io::Anchor,
    pub units_owner: u32,
    pub helper: agent_unit::HelperUnit,
    pub tunables: Option<&'a maknae_io::Anchor>,
    pub write: &'a mut dyn FnMut(&str, &str, &str) -> Result<(), EnrollError>,
}

#[cfg(not(target_os = "macos"))]
fn start_instance_in(
    r: &dyn agent_access::Run,
    agent: &AgentId,
    account: &agent_unit::ServiceAccount,
    fence: &agent_fence::Fence,
    host: UnitHost<'_>,
) -> Result<(), EnrollError> {
    let UnitHost {
        units,
        units_owner,
        helper,
        tunables,
        write,
    } = host;
    let started = (helper == agent_unit::HelperUnit::Rootless).then_some(account.uid);
    agent_unit::start(r, agent, fence, started, || {
        write(
            &agent_fence::drop_in_dir(agent),
            agent_fence::RULES_FILE,
            &maknae_config::unit_drop_in(fence),
        )?;
        write(
            &agent_fence::user_drop_in_dir(fence.uid),
            &agent_fence::user_drop_in_file(agent),
            &maknae_config::user_manager_drop_in(agent),
        )?;
        agent_fence::remove_user_drop_ins(units, agent, Some(fence.uid))?;
        write(
            &agent_unit::drop_in_dir(agent),
            agent_unit::DROP_IN_FILE,
            &agent_unit::drop_in(agent, account),
        )?;
        let stale = agent_unit::place_launch_drop_ins(
            units,
            units_owner,
            helper,
            agent,
            account.uid,
            &account.home,
            write,
        )?;
        agent_apparmor::place(
            r,
            tunables,
            agent,
            &account.name,
            &account.home,
            FileOwner { uid: 0, gid: 0 },
        )?;
        Ok(stale)
    })
}

#[cfg(target_os = "macos")]
fn start_instance(
    r: &dyn agent_access::Run,
    agent: &AgentId,
    account: &agent_unit::ServiceAccount,
    _fence: &agent_fence::Fence,
) -> Result<(), EnrollError> {
    let root = FileOwner { uid: 0, gid: 0 };
    agent_launchd::start(r, agent, &mut std::thread::sleep, || {
        agent_launchd::ensure_log_file(
            Path::new(agent_launchd::LOG_ROOT),
            agent,
            FileOwner {
                uid: account.uid,
                gid: account.gid,
            },
            root,
        )?;
        agent_launchd::write_plist(
            &open_dir(agent_launchd::DAEMON_DIR, 0o022)?,
            agent,
            &account.name,
            root,
        )
    })
}

#[cfg(not(target_os = "macos"))]
fn write_unit_drop_in(units: &Path, dir: &str, file: &str, text: &str) -> Result<(), EnrollError> {
    write_drop_in_as(
        units,
        dir,
        file,
        text,
        FileOwner { uid: 0, gid: 0 },
        &RootOnly,
    )
}

/// Writes `units/dir/file`, the directory and the file owned by `owner`, whom `resolver`
/// answers for `Owner::RootRoot`.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn write_drop_in_as(
    units: &Path,
    dir: &str,
    file: &str,
    text: &str,
    owner: FileOwner,
    resolver: &dyn OwnerResolver,
) -> Result<(), EnrollError> {
    let dir = units.join(dir);
    artifact_write::ensure_dir(
        &Artifact {
            path: dir.clone(),
            owner: Owner::RootRoot,
            mode: 0o755,
            content: ContentKind::Dir,
        },
        resolver,
    )?;
    maknae_io::open_anchor(
        &dir,
        AnchorRequired {
            owner: Some(owner.uid),
            mode_mask: Some(0o022),
        },
        StrategyPref::Auto,
    )
    .map_err(|e| io_error(&dir, e))?
    .publish_owned(Path::new(file), None, text.as_bytes(), Mode(0o644), owner)
    .map_err(|e| io_error(&dir.join(file), e))?;
    artifact_write::RELABEL.restorecon(&dir.join(file));
    Ok(())
}

pub(crate) fn write_starter_policy(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    daemon_gid: u32,
) -> Result<bool, EnrollError> {
    write_starter_policy_as(
        agents,
        agent,
        FileOwner {
            uid: 0,
            gid: daemon_gid,
        },
    )
}

fn write_starter_policy_as(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    owner: FileOwner,
) -> Result<bool, EnrollError> {
    let rel = Path::new(agent.as_str()).join(maknae_config::POLICY_FILE);
    agents
        .publish_owned_new(
            &rel,
            None,
            maknae_config::STARTER_POLICY.as_bytes(),
            Mode(0o640),
            owner,
        )
        .map(|o| o.value)
        .map_err(|e| io_error(&Path::new(AGENTS_DIR).join(&rel), e))
}

pub(crate) fn refresh_access(
    r: &dyn agent_access::Run,
    platform: agent_access::Platform,
    root: &Path,
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    account: &agent_access::Account,
) -> Result<(), EnrollError> {
    let persona = persona_present(agents, agent)?;
    agent_access::grant(
        r,
        platform,
        agent,
        account,
        &agent_access::grant_entries(root, agent, persona),
    )
}

/// A changed home reaches the instance's drop-in only through `start`.
pub(crate) fn refresh_and_restart(
    r: &dyn agent_access::Run,
    platform: agent_access::Platform,
    root: &Path,
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    account: &agent_access::Account,
    start: impl FnOnce() -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    refresh_access(r, platform, root, agents, agent, account)?;
    start()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn refresh_fence(
    facts: &dyn agent_fence::HostFacts,
    agent: &AgentId,
    account: &agent_access::Account,
    host: &HostEnrollment,
) -> Result<agent_fence::Fence, EnrollError> {
    agent_fence::gather(facts, agent, &account.name, account.uid, &host.vault_url)
}

#[cfg(target_os = "macos")]
pub(crate) fn refresh_fence(
    _facts: &dyn agent_fence::HostFacts,
    _agent: &AgentId,
    _account: &agent_access::Account,
    _host: &HostEnrollment,
) -> Result<agent_fence::Fence, EnrollError> {
    Ok(agent_fence::Fence)
}

pub(crate) fn keep_fence_uid(
    state: AgentState,
    uid: u32,
    write: impl FnOnce(&AgentState) -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    if state.uid.is_some() || state == AgentState::default() {
        return Ok(());
    }
    write(&AgentState {
        uid: Some(uid),
        ..state
    })
}

pub(crate) fn readmitted(
    agent: &AgentId,
    recorded: &agent_access::Account,
    admitted: Result<u32, EnrollError>,
) -> Result<agent_access::Account, EnrollError> {
    let current = admitted?;
    if current != recorded.uid {
        return Err(EnrollError::AgentIdentityChanged {
            agent: agent.as_str().to_string(),
            account: recorded.name.clone(),
            recorded: recorded.uid,
            current,
        });
    }
    Ok(recorded.clone())
}

pub(crate) fn enrolled_account(
    agent: &AgentId,
    record: Option<&AgentRecord>,
) -> Result<agent_access::Account, EnrollError> {
    record
        .map(|r| agent_access::Account {
            name: r.account.clone(),
            uid: r.uid,
        })
        .ok_or_else(|| {
            EnrollError::State(format!(
                "agent {} is not enrolled on this host; there is no access to refresh",
                agent.as_str()
            ))
        })
}

pub(crate) fn present_own_files(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<Vec<&'static str>, EnrollError> {
    let entries = agents
        .enumerate(Path::new(agent.as_str()), None)
        .map_err(|e| io_error(&Path::new(AGENTS_DIR).join(agent.as_str()), e))?
        .value;
    Ok(agent_access::own_files()
        .into_iter()
        .filter(|f| {
            entries
                .iter()
                .any(|e| e.name == *f && e.kind == maknae_io::Kind::File)
        })
        .collect())
}

/// A first enroll cut before `agent.yaml` was written is finished by enrolling again; a refresh
/// grants access to a file that is not there.
pub(crate) fn refreshable(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
    record: Option<&AgentRecord>,
) -> Result<(), EnrollError> {
    if present_own_files(agents, agent)?.contains(&maknae_config::AGENT_CLIENT_FILE) {
        return Ok(());
    }
    let id = agent.as_str();
    let (account, cidrs) = record
        .map(|r| (r.account.clone(), r.bind_cidrs.clone()))
        .unwrap_or_default();
    let cidrs: String = cidrs.iter().map(|c| format!(" --bind-cidr {c}")).collect();
    Err(EnrollError::State(format!(
        "agent {id} has no {AGENTS_DIR}/{id}/{}: its enrollment did not finish, and a refresh cannot finish it. Enroll it again: `sudo maknae enroll agent {id} --account {account}{cidrs} --rotate`, with the --provider, --model, --key-subpath, --key-field and --context-tokens it was enrolled with",
        maknae_config::AGENT_CLIENT_FILE
    )))
}

pub(crate) fn persona_present(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<bool, EnrollError> {
    Ok(present_own_files(agents, agent)?.contains(&maknae_config::PERSONA_FILE))
}

#[cfg(not(target_os = "macos"))]
struct RootOnly;

#[cfg(not(target_os = "macos"))]
impl OwnerResolver for RootOnly {
    fn resolve(
        &self,
        owner: Owner,
    ) -> Result<(Option<nix::unistd::Uid>, Option<nix::unistd::Gid>), EnrollError> {
        match owner {
            Owner::RootRoot => Ok((
                Some(nix::unistd::Uid::from_raw(0)),
                Some(nix::unistd::Gid::from_raw(0)),
            )),
            other => Err(EnrollError::Owner(format!(
                "agent enrollment does not write {other:?} files"
            ))),
        }
    }
}

type OtherAgent = (String, u32);

pub(crate) fn read_records(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<(Option<AgentRecord>, Vec<OtherAgent>), EnrollError> {
    let mut prior = None;
    let mut others = Vec::new();
    for record in records(agents)? {
        if record.agent_id == agent.as_str() {
            prior = Some(record);
        } else {
            others.push((record.agent_id, record.uid));
        }
    }
    Ok((prior, others))
}

/// The AppRole mount of every enrolled agent; none when the agents directory
/// does not exist yet.
pub(crate) fn recorded_agent_mounts() -> Result<Vec<String>, EnrollError> {
    match maknae_io::open_anchor(
        Path::new(AGENTS_DIR),
        AnchorRequired {
            owner: Some(0),
            mode_mask: Some(0o022),
        },
        StrategyPref::Auto,
    ) {
        Ok(agents) => agent_mounts(&agents),
        Err(e) if is_not_found(&e) => Ok(Vec::new()),
        Err(e) => Err(io_error(Path::new(AGENTS_DIR), e)),
    }
}

pub(crate) fn agent_mounts(agents: &maknae_io::Anchor) -> Result<Vec<String>, EnrollError> {
    Ok(records(agents)?
        .into_iter()
        .map(|r| r.approle_mount)
        .collect())
}

fn records(agents: &maknae_io::Anchor) -> Result<Vec<AgentRecord>, EnrollError> {
    let entries = agents
        .enumerate(Path::new(""), None)
        .map_err(|e| io_error(Path::new(AGENTS_DIR), e))?
        .value;
    let mut out = Vec::new();
    for entry in entries {
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        if entry.kind != maknae_io::Kind::Dir || AgentId::parse(name).is_err() {
            continue;
        }
        let rel = Path::new(name).join(maknae_config::ENROLLMENT_FILE);
        let path = Path::new(AGENTS_DIR).join(&rel);
        let bytes = match agents.read(&rel, None, root_file(0o027, SMALL_FILE)) {
            Ok(out) => out.value,
            Err(e) if is_not_found(&e) => continue,
            Err(e) => return Err(io_error(&path, e)),
        };
        let record = AgentRecord::parse(&utf8(&path, &bytes)?)
            .map_err(|e| EnrollError::State(format!("{}: {e}", path.display())))?;
        if record.agent_id != name {
            return Err(EnrollError::State(format!(
                "{}: records agent {}",
                path.display(),
                record.agent_id
            )));
        }
        out.push(record);
    }
    Ok(out)
}

pub(crate) fn write_state_file(
    private: &maknae_io::Anchor,
    agent: &AgentId,
    state: &AgentState,
) -> Result<(), EnrollError> {
    published(private.publish_owned(
        Path::new(&state_file(agent)),
        None,
        state.to_yaml().as_bytes(),
        Mode(0o600),
        FileOwner { uid: 0, gid: 0 },
    ))
    .map_err(|e| io_error(&state_path(agent), e))?;
    artifact_write::RELABEL.restorecon(&state_path(agent));
    Ok(())
}

pub(crate) fn read_state(
    private: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<AgentState, EnrollError> {
    let path = state_path(agent);
    match private.read(
        Path::new(&state_file(agent)),
        None,
        root_file(0o077, SMALL_FILE),
    ) {
        Ok(out) => AgentState::parse(&utf8(&path, &out.value)?)
            .map_err(|e| EnrollError::State(format!("{}: {e}", path.display()))),
        Err(e) if is_not_found(&e) => Ok(AgentState::default()),
        Err(e) => Err(io_error(&path, e)),
    }
}

fn owner_error(what: &str, e: impl std::fmt::Display) -> EnrollError {
    EnrollError::Owner(format!("{what}: {e}"))
}

fn named_account(
    requested: &str,
    acct: Option<maknae_io::HostAccount>,
) -> Result<Option<maknae_io::HostAccount>, EnrollError> {
    match acct {
        Some(a) if a.name != requested => Err(EnrollError::Owner(format!(
            "account {requested} shares uid {} with account {}; give the Agent Daemon an account with its own uid",
            a.uid, a.name
        ))),
        other => Ok(other),
    }
}

pub(crate) fn agent_group_command(account: &str) -> String {
    let account = if agent_access::account_name_ok(account) {
        account
    } else {
        "<account>"
    };
    let group = maknae_io::MAKNAE_AGENTS_GROUP;
    if cfg!(target_os = "macos") {
        format!("dseditgroup -o edit -a {account} -t user {group}")
    } else {
        format!("usermod -aG {group} {account}")
    }
}

pub(crate) fn agent_group_create_command() -> String {
    let group = maknae_io::MAKNAE_AGENTS_GROUP;
    if cfg!(target_os = "macos") {
        format!("dseditgroup -o create {group}")
    } else {
        format!("groupadd --system {group}")
    }
}

fn admit_account(
    requested: &str,
    agent: &AgentId,
    acct: Option<maknae_io::HostAccount>,
    host: &HostAccounts<'_>,
    agents_gid: Option<u32>,
    bindings: &maknae_config::Bindings,
    uid_of: &BTreeMap<String, u32>,
) -> Result<u32, EnrollError> {
    let acct = named_account(requested, acct)?;
    maknae_vault::agent_enroll::service_account_check(acct.as_ref(), requested, agent, host)?;
    let acct = acct.ok_or_else(|| EnrollError::Owner(format!("no such user: {requested}")))?;
    if let Some(role) =
        maknae_config::bindings_conflict(bindings, requested, acct.uid, |n| uid_of.get(n).copied())
    {
        return Err(EnrollError::AgentBound {
            agent: agent.as_str().to_string(),
            account: requested.to_string(),
            role,
        });
    }
    let Some(agents_gid) = agents_gid else {
        return Err(EnrollError::AgentGroupMissing {
            group: maknae_io::MAKNAE_AGENTS_GROUP,
        });
    };
    if !acct.named_groups.contains(&agents_gid) {
        return Err(EnrollError::AgentNotInAgentGroup {
            account: requested.to_string(),
            group: maknae_io::MAKNAE_AGENTS_GROUP,
        });
    }
    Ok(acct.uid)
}

fn check_account(
    account: &str,
    agent: &AgentId,
    host: &HostEnrollment,
    other_agents: &[(String, u32)],
) -> Result<agent_unit::ServiceAccount, EnrollError> {
    let acct = match maknae_io::user_by_name(account)
        .map_err(|e| owner_error(&format!("user {account}"), e))?
    {
        Some(u) => maknae_io::host_account(u.uid.as_raw())
            .map_err(|e| owner_error(&format!("user {account}"), e))?,
        None => None,
    };
    let maknae_gid = maknae_io::group_gid(maknae_io::MAKNAE_GROUP)
        .map_err(|e| owner_error("group maknae", e))?
        .ok_or_else(|| EnrollError::Owner("no maknae group".to_string()))?;
    let agents_gid = maknae_io::group_gid(maknae_io::MAKNAE_AGENTS_GROUP)
        .map_err(|e| owner_error("group maknae-agents", e))?;
    let daemons =
        maknae_io::daemon_facts().map_err(|e| owner_error("Maknae daemon accounts", e))?;
    let bindings =
        maknae_config::load_bindings(&Path::new(ETC_DIR).join(maknae_config::BINDINGS_FILE))
            .map_err(|e| EnrollError::Bindings(format!("bindings.yaml: {e}")))?;
    let unit = acct.as_ref().map(|a| (a.primary_gid, a.dir.clone()));
    let uid = admit_account(
        account,
        agent,
        acct,
        &HostAccounts {
            maknae_gid: Some(maknae_gid),
            principal_uid: host.principal_uid,
            daemons: &daemons,
            other_agents,
        },
        agents_gid,
        &bindings,
        &binding_uids(&bindings)?,
    )?;
    let Some((gid, dir)) = unit else {
        return Err(EnrollError::Owner(format!("no such user: {account}")));
    };
    let home = maknae_io::unit_safe_home(&dir).map_err(|why| {
        EnrollError::Owner(format!(
            "account {account}: its home {dir:?} {why}; the Agent Daemon's unit cannot name it"
        ))
    })?;
    #[cfg(not(target_os = "macos"))]
    {
        agent_unit::require_no_unenrolled_account(
            maknae_io::user_by_name(agent_unit::UNENROLLED_ACCOUNT)
                .map_err(|e| owner_error(&format!("user {}", agent_unit::UNENROLLED_ACCOUNT), e))?
                .is_some(),
        )?;
        if !agent_apparmor::home_ok(&home) {
            return Err(agent_apparmor::home_refusal(account, &home));
        }
        agent_unit::require_selinux_enforcing(
            maknae_io::presence(Path::new(agent_unit::SELINUX_POLICY_PACKAGE)).unwrap_or(true),
            agent_access::kernel_flag(agent_unit::SELINUX_ENFORCE).as_deref(),
        )?;
        if agent_unit::selinux_may_be_on(maknae_io::presence(Path::new(
            agent_unit::SELINUX_ENFORCE,
        ))) {
            agent_unit::selinux_home_check(&agent_access::Host, account, &home)?;
        }
        agent_apparmor::require_enabled(
            agent_apparmor::open_tunables(Path::new(agent_apparmor::TUNABLES_DIR))?.is_some(),
            agent_access::kernel_flag(agent_apparmor::ENABLED_PARAM).as_deref(),
        )?;
    }
    Ok(agent_unit::ServiceAccount {
        name: account.to_string(),
        uid,
        gid,
        home,
    })
}

fn binding_uids(bindings: &maknae_config::Bindings) -> Result<BTreeMap<String, u32>, EnrollError> {
    let mut out = BTreeMap::new();
    for entry in bindings.roles.iter().flatten().flat_map(|(_, e)| e) {
        let maknae_config::BindingEntry::Name(name) = entry else {
            continue;
        };
        if let Some(u) =
            maknae_io::user_by_name(name).map_err(|e| owner_error(&format!("user {name}"), e))?
        {
            out.insert(name.clone(), u.uid.as_raw());
        }
    }
    Ok(out)
}

pub(crate) fn read_host() -> Result<HostEnrollment, EnrollError> {
    let path = Path::new(HOST_CONFIG);
    let out = maknae_io::read_absolute(
        path,
        crate::enroll::config_file_required(0),
        StrategyPref::Auto,
    )
    .map_err(|e| {
        if is_not_found(&e) {
            EnrollError::HostNotEnrolled(format!("{HOST_CONFIG} does not exist"))
        } else {
            io_error(path, e)
        }
    })?;
    let bounds = maknae_config::load_egress_bounds(Path::new(EGRESS_BOUNDS))
        .map_err(|e| EnrollError::State(format!("{EGRESS_BOUNDS}: {e}")))?;
    parse_host_enrollment(
        &utf8(path, &out.value)?,
        &|name| crate::enroll::config_d(Path::new(ETC_DIR), 0, name),
        bounds.vault_url,
    )
}

pub(crate) fn check_mount(what: &str, mount: &str) -> Result<(), EnrollError> {
    maknae_config::mount_path_is_acceptable(mount)
        .map_err(|why| EnrollError::InvalidVaultMount(format!("{what} {why}")))?;
    if !maknae_config::vault_path_is_safe(mount) {
        return Err(EnrollError::InvalidVaultMount(format!(
            "{what} has a character outside [A-Za-z0-9._/-]"
        )));
    }
    Ok(())
}

fn agents_dir_check(kind: Option<maknae_io::Kind>) -> Result<(), EnrollError> {
    match kind {
        None | Some(maknae_io::Kind::Dir) => Ok(()),
        Some(_) => Err(EnrollError::State(format!(
            "{AGENTS_DIR} is not a directory; refusing to follow it"
        ))),
    }
}

fn agents_dir_kind() -> Result<Option<maknae_io::Kind>, EnrollError> {
    let etc = open_dir(ETC_DIR, 0o027)?;
    let entries = etc
        .enumerate(Path::new(""), None)
        .map_err(|e| io_error(Path::new(ETC_DIR), e))?
        .value;
    Ok(entries
        .into_iter()
        .find(|e| e.name == AGENTS_ENTRY)
        .map(|e| e.kind))
}

pub(crate) fn open_dir(path: &str, mode_mask: u32) -> Result<maknae_io::Anchor, EnrollError> {
    maknae_io::open_anchor(
        Path::new(path),
        AnchorRequired {
            owner: Some(0),
            mode_mask: Some(mode_mask),
        },
        StrategyPref::Auto,
    )
    .map_err(|e| io_error(Path::new(path), e))
}

#[cfg(target_os = "macos")]
async fn platform_gate() -> Result<String, EnrollError> {
    use super::keychain_write::{check_install_path, own_team, verify_release, AGENT_BINARY};
    let me = std::env::current_exe().map_err(|e| EnrollError::Command {
        program: "current_exe".to_string(),
        detail: e.to_string(),
    })?;
    check_install_path(&me)?;
    let team = own_team().await?;
    check_install_path(Path::new(AGENT_BINARY))?;
    verify_release(
        AGENT_BINARY,
        maknae_vault::agent_enroll::AGENT_SIGNING_IDENTIFIER,
        &team,
    )
    .await?;
    Ok(team)
}

#[cfg(not(target_os = "macos"))]
fn platform_gate(verbose: bool) -> Result<(), EnrollError> {
    if super::detect_hrot_capability(verbose) {
        Ok(())
    } else {
        Err(EnrollError::HrotUnavailable {
            detail: "agent credentials are sealed with systemd-creds --with-key=tpm2; this host has no usable TPM2".to_string(),
        })
    }
}

async fn admit_then_enroll<P, Fut>(
    admit: impl FnOnce() -> Result<agent_unit::ServiceAccount, EnrollError>,
    build: impl FnOnce() -> Fut,
    mut plan: AgentPlan,
    host: &HostEnrollment,
    prior_record: Option<&AgentRecord>,
    prior_state: AgentState,
) -> Result<AgentOutcome, EnrollError>
where
    P: std::ops::Deref,
    P::Target: AgentOps + Sized,
    Fut: std::future::Future<Output = Result<P, EnrollError>>,
{
    let service = admit()?;
    plan.uid = service.uid;
    plan.gid = service.gid;
    plan.home = service.home;
    let ops = build().await?;
    enroll_agent(&*ops, &plan, host, prior_record, prior_state).await
}

fn daemon_gid(resolver: &artifact_write::RealOwnerResolver) -> Result<u32, EnrollError> {
    match resolver.resolve(Owner::RootMaknaeGroup)? {
        (_, Some(gid)) => Ok(gid.as_raw()),
        (_, None) => Err(EnrollError::Owner("no _maknae group".to_string())),
    }
}

async fn run_refresh_access(
    agent: &AgentId,
    rotate_seal_key: bool,
    #[cfg(not(target_os = "macos"))] verbose: bool,
    locale: Locale,
) -> Result<String, EnrollError> {
    agents_dir_check(agents_dir_kind()?)?;
    let agents = open_dir(AGENTS_DIR, 0o022)?;
    let _lock = agents.try_lock_exclusive().map_err(|e| match e {
        IoError::Locked { .. } => {
            EnrollError::State("another maknae enroll agent is running".to_string())
        }
        e => io_error(Path::new(AGENTS_DIR), e),
    })?;
    let (record, others) = read_records(&agents, agent)?;
    let enrolled = enrolled_account(agent, record.as_ref())?;
    refreshable(&agents, agent, record.as_ref())?;
    let host = read_host()?;
    let (admitted, service) = match check_account(&enrolled.name, agent, &host, &others) {
        Ok(s) => (Ok(s.uid), Some(s)),
        Err(e) => (Err(e), None),
    };
    let account = readmitted(agent, &enrolled, admitted)?;
    let service =
        service.ok_or_else(|| EnrollError::State("the account was not admitted".into()))?;
    let fence = refresh_fence(&agent_fence::RealHostFacts, agent, &account, &host)?;
    let resolver = artifact_write::RealOwnerResolver {
        operator_uid: 0,
        operator_gid: 0,
    };
    let keys = host_keys()?;
    #[cfg(target_os = "macos")]
    let team = platform_gate().await?;
    let store = crate::first_start::HostStore::new(
        &keys,
        #[cfg(target_os = "macos")]
        team,
    );
    check_units()?;
    check_seal_key(&resolver, agent, rotate_seal_key)?;
    check_identity_keys(&store, &keys, agent).await?;
    let private = open_dir(PRIVATE_DIR, 0o027)?;
    keep_fence_uid(read_state(&private, agent)?, account.uid, |s| {
        write_state_file(&private, agent, s)
    })?;
    let daemon_gid = daemon_gid(&resolver)?;
    write_starter_policy(&agents, agent, daemon_gid)?;
    place_seal_key(
        &resolver,
        agent,
        rotate_seal_key,
        #[cfg(not(target_os = "macos"))]
        verbose,
    )
    .await?;
    place_identity_keys(&store, &keys, agent).await?;
    refresh_and_restart(
        &agent_access::Host,
        agent_access::Platform::HOST,
        Path::new(ETC_DIR),
        &agents,
        agent,
        &account,
        || start_instance(&agent_access::Host, agent, &service, &fence),
    )?;
    #[cfg(not(target_os = "macos"))]
    retire_recorded_uids(
        &mut read_state(&private, agent)?,
        Some(account.uid),
        |uid| {
            retire_uid_on_host(
                &agent_access::Host,
                Path::new(ETC_DIR),
                &agents,
                agent,
                &agent_access::Account {
                    name: account.name.clone(),
                    uid,
                },
                &others,
                |uid| maknae_io::user_by_uid(uid).map(|u| u.map(|u| u.name)),
            )
        },
        |s| write_state_file(&private, agent, s),
    )?;
    Ok(msg(locale, MsgId::EnrollAgentAccessRefreshed)
        .replace("{agent}", agent.as_str())
        .replace("{account}", &account.name))
}

pub(crate) async fn run_enroll_agent(
    args: &AgentArgs,
    locale: Locale,
) -> Result<String, EnrollError> {
    let euid = nix::unistd::geteuid().as_raw();
    let sudo_uid = super::env_u32("SUDO_UID");
    let sudo_user = std::env::var("SUDO_USER").ok();
    let operator = super::preflight_check(euid, sudo_uid, sudo_user.as_deref(), &super::RealPasswd)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;

    let agent = AgentId::parse(&args.id)?;
    #[cfg(target_os = "macos")]
    if args.rotate_seal_key {
        return Err(EnrollError::MintingOnMacos);
    }
    if args.refresh_access {
        return run_refresh_access(
            &agent,
            args.rotate_seal_key,
            #[cfg(not(target_os = "macos"))]
            args.verbose,
            locale,
        )
        .await;
    }
    let account = given(&args.account, "--account")?;
    let cidrs = BindCidrs::parse(&args.bind_cidr)?;
    if let Some(mount) = &args.approle_mount {
        check_mount("--approle-mount", mount)?;
    }

    let host = read_host()?;
    let bounds = maknae_config::load_egress_bounds(Path::new(EGRESS_BOUNDS))
        .map_err(|e| EnrollError::State(format!("{EGRESS_BOUNDS}: {e}")))?;

    let resolver = artifact_write::RealOwnerResolver {
        operator_uid: operator.uid,
        operator_gid: operator.gid,
    };
    agents_dir_check(agents_dir_kind()?)?;
    artifact_write::ensure_dir(
        &Artifact {
            path: PathBuf::from(AGENTS_DIR),
            owner: Owner::RootMaknaeGroup,
            mode: 0o750,
            content: ContentKind::Dir,
        },
        &resolver,
    )?;
    let daemon_gid = daemon_gid(&resolver)?;
    let agents = open_dir(AGENTS_DIR, 0o022)?;
    let _lock = agents.try_lock_exclusive().map_err(|e| match e {
        IoError::Locked { .. } => {
            EnrollError::State("another maknae enroll agent is running".to_string())
        }
        e => io_error(Path::new(AGENTS_DIR), e),
    })?;
    let private = open_dir(PRIVATE_DIR, 0o027)?;

    let (prior_record, other_agents) = read_records(&agents, &agent)?;
    let prior_state = read_state(&private, &agent)?;
    let prior_client = read_client(&agents, &agent, 0)?;
    let client = client_plan(&bounds, args, prior_client.as_ref())?;
    let plan = AgentPlan {
        agent: agent.clone(),
        account: account.clone(),
        uid: 0,
        gid: 0,
        home: String::new(),
        mount: plan_mount(args, prior_client.as_ref()),
        cidrs,
        role: AgentRole::User,
        rotate: args.rotate,
        rotate_seal_key: args.rotate_seal_key,
        client,
    };
    let outcome = admit_then_enroll(
        || check_account(&account, &agent, &host, &other_agents),
        || async {
            #[cfg(target_os = "macos")]
            let team = platform_gate().await?;
            #[cfg(not(target_os = "macos"))]
            platform_gate(args.verbose)?;

            let token = super::intake_token_from(args.token_file.as_deref(), locale)?;
            let client =
                maknae_vault::OperatorClient::new(&host.vault_url, Path::new(VAULT_CA), token)?;
            println!(
                "{}",
                msg(locale, MsgId::EnrollAgentStarted).replace("{agent}", agent.as_str())
            );
            Ok(Box::new(RealAgentOps {
                vault: RealVault { client, private },
                agents,
                root: PathBuf::from(ETC_DIR),
                runner: Box::new(agent_access::Host),
                #[cfg(not(target_os = "macos"))]
                facts: Box::new(agent_fence::RealHostFacts),
                daemon_gid,
                resolver,
                keys: host_keys()?,
                #[cfg(not(target_os = "macos"))]
                verbose: args.verbose,
                #[cfg(target_os = "macos")]
                team,
            }))
        },
        plan,
        &host,
        prior_record.as_ref(),
        prior_state,
    )
    .await?;
    let mut summary = msg(locale, MsgId::EnrollAgentEnrolled)
        .replace("{agent}", &outcome.record.agent_id)
        .replace("{role}", &outcome.record.role_name)
        .replace("{cidrs}", &outcome.record.bind_cidrs.join(", "));
    if outcome.retired > 0 {
        summary.push('\n');
        summary.push_str(
            &msg(locale, MsgId::EnrollAgentRetired)
                .replace("{count}", &outcome.retired.to_string()),
        );
    }
    summary.push('\n');
    summary.push_str(&msg(locale, MsgId::EnrollAgentReload).replace("{command}", RELOAD_COMMAND));
    Ok(summary)
}

#[cfg(test)]
mod named_account_tests {
    use super::*;

    fn acct(name: &str) -> maknae_io::HostAccount {
        maknae_io::HostAccount {
            uid: 990,
            name: name.into(),
            primary_gid: 990,
            shell: "/usr/sbin/nologin".into(),
            dir: "/var/empty".into(),
            named_groups: vec![990],
        }
    }

    #[test]
    fn the_requested_account_passes_through() {
        assert_eq!(
            named_account("hobi-svc", Some(acct("hobi-svc"))).unwrap(),
            Some(acct("hobi-svc"))
        );
        assert_eq!(named_account("hobi-svc", None).unwrap(), None);
    }

    #[test]
    fn a_uid_shared_with_another_name_is_refused() {
        let got = named_account("hobi-svc", Some(acct("toor"))).map_err(|e| e.to_string());
        assert_eq!(
            got,
            Err("account hobi-svc shares uid 990 with account toor; give the Agent Daemon an account with its own uid".into())
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashSet;

    const SENTINEL: &str = "5ec7e7aa-0000-4000-8000-5ec7e7aa0000";
    pub(crate) const ROLE_ID: &str = "role-uuid-1111-2222-3333-444455556666";

    #[test]
    fn a_publish_whose_directory_sync_failed_is_published() {
        let path = PathBuf::from("/etc/maknae/private/x");
        let kind = maknae_io::IoKind::Other { raw: 5 };
        assert!(published(Err(IoError::PublishedNotDurable {
            path: path.clone(),
            kind: kind.clone()
        }))
        .is_ok());
        assert!(published(Ok(maknae_io::Outcome {
            value: (),
            effective_strategy: maknae_io::Strategy::Portable,
        }))
        .is_ok());
        for refused in [
            IoError::Io {
                path: path.clone(),
                kind: kind.clone(),
            },
            IoError::RemovedNotDurable { path, kind },
        ] {
            assert!(published(Err(refused)).is_err());
        }
    }

    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) log: RefCell<Vec<String>>,
        pub(crate) fail: RefCell<HashSet<String>>,
        pub(crate) states: RefCell<Vec<AgentState>>,
        written: RefCell<Vec<u8>>,
        sealed: RefCell<Vec<String>>,
        state_calls: Cell<usize>,
        pub(crate) listed: RefCell<Vec<String>>,
        entity: RefCell<Option<Option<maknae_vault::EntityFacts>>>,
        pub(crate) scopes: RefCell<Vec<(String, String)>>,
        pub(crate) present: RefCell<Option<Vec<String>>>,
        pub(crate) clients: RefCell<Vec<maknae_config::AgentClientConfig>>,
        pub(crate) facts: super::agent_fence::tests::FakeFacts,
        pub(crate) fences: RefCell<Vec<maknae_config::FenceInputs>>,
    }

    impl Fake {
        pub(crate) fn failing(keys: &[&str]) -> Self {
            let f = Fake::default();
            f.fail
                .borrow_mut()
                .extend(keys.iter().map(|k| k.to_string()));
            f
        }

        pub(crate) fn check(&self, key: &str) -> Result<(), EnrollError> {
            if self.fail.borrow().contains(key) {
                Err(EnrollError::State(format!("{key} failed")))
            } else {
                Ok(())
            }
        }

        pub(crate) fn listing(self, accessors: &[&str]) -> Self {
            *self.listed.borrow_mut() = strings(accessors);
            self
        }

        pub(crate) fn with_entity(self, entity: Option<maknae_vault::EntityFacts>) -> Self {
            *self.entity.borrow_mut() = Some(entity);
            self
        }

        pub(crate) fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }

        pub(crate) fn states(&self) -> Vec<AgentState> {
            self.states.borrow().clone()
        }
    }

    impl AgentVaultOps for Fake {
        async fn read_role_id(&self, mount: &str, role: &str) -> Result<String, EnrollError> {
            self.scopes.borrow_mut().push((mount.into(), role.into()));
            self.log.borrow_mut().push("read_role_id".into());
            Ok(ROLE_ID.into())
        }

        async fn find_role_id(
            &self,
            mount: &str,
            role: &str,
        ) -> Result<Option<String>, EnrollError> {
            self.scopes.borrow_mut().push((mount.into(), role.into()));
            self.log.borrow_mut().push("read_role_id".into());
            self.check("find_role_id")?;
            Ok(if self.fail.borrow().contains("role_missing") {
                None
            } else {
                Some(ROLE_ID.into())
            })
        }

        async fn destroy(
            &self,
            mount: &str,
            role: &str,
            accessor: &str,
        ) -> Result<(), EnrollError> {
            self.scopes.borrow_mut().push((mount.into(), role.into()));
            let key = format!("destroy:{accessor}");
            self.log.borrow_mut().push(key.clone());
            self.check(&key)
        }

        async fn list_accessors(
            &self,
            mount: &str,
            role: &str,
        ) -> Result<Vec<String>, EnrollError> {
            self.scopes.borrow_mut().push((mount.into(), role.into()));
            self.log.borrow_mut().push("list".into());
            self.check("list")?;
            Ok(self.listed.borrow().clone())
        }

        fn write_state(&self, _agent: &AgentId, state: &AgentState) -> Result<(), EnrollError> {
            self.log.borrow_mut().push("state".into());
            let n = self.state_calls.get() + 1;
            self.state_calls.set(n);
            self.check(&format!("state#{n}"))?;
            self.states.borrow_mut().push(state.clone());
            self.written
                .borrow_mut()
                .extend_from_slice(state.to_yaml().as_bytes());
            Ok(())
        }

        async fn entity(
            &self,
            name: &str,
        ) -> Result<Option<maknae_vault::EntityFacts>, EnrollError> {
            self.log.borrow_mut().push(format!("entity {name}"));
            self.check("entity")?;
            Ok(match &*self.entity.borrow() {
                Some(configured) => configured.clone(),
                None => Some(healthy(false)),
            })
        }

        async fn set_entity_disabled(&self, name: &str, disabled: bool) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("set_entity_disabled {name} {disabled}"));
            self.check("set_entity_disabled")
        }
    }

    impl AgentOps for Fake {
        async fn mint(
            &self,
            mount: &str,
            role: &str,
            cidrs: &BindCidrs,
        ) -> Result<(MaknaeSecret, String), EnrollError> {
            self.log.borrow_mut().push(format!(
                "mint:{mount}:{role}:{}",
                cidrs.as_slice().join(",")
            ));
            self.check("mint")?;
            Ok((
                MaknaeSecret::new(Zeroizing::new(SENTINEL.into())).unwrap(),
                "acc-new".into(),
            ))
        }

        async fn seal(
            &self,
            _agent: &AgentId,
            secret: &MaknaeSecret,
        ) -> Result<SecretSource, EnrollError> {
            self.log.borrow_mut().push("seal".into());
            self.sealed.borrow_mut().push(secret.expose().to_string());
            self.check("seal")?;
            Ok(SecretSource::Tpm2)
        }

        fn write_record(&self, record: &AgentRecord) -> Result<(), EnrollError> {
            self.log.borrow_mut().push("record".into());
            self.check("record")?;
            self.written
                .borrow_mut()
                .extend_from_slice(record.to_yaml().as_bytes());
            Ok(())
        }

        fn write_client(
            &self,
            client: &maknae_config::AgentClientConfig,
        ) -> Result<(), EnrollError> {
            self.log.borrow_mut().push("client".into());
            self.check("client")?;
            self.clients.borrow_mut().push(client.clone());
            self.written
                .borrow_mut()
                .extend_from_slice(agent_client_yaml(client).as_bytes());
            Ok(())
        }

        fn write_policy_if_absent(&self, _agent: &AgentId) -> Result<bool, EnrollError> {
            self.log.borrow_mut().push("policy".into());
            self.check("policy")?;
            Ok(true)
        }

        fn grant_access(
            &self,
            agent: &AgentId,
            account: &agent_access::Account,
        ) -> Result<(), EnrollError> {
            self.log.borrow_mut().push(format!(
                "grant {} {}:{}",
                agent.as_str(),
                account.name,
                account.uid
            ));
            self.check("grant")
        }

        async fn place_seal_key(&self, agent: &AgentId, rotate: bool) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("seal_key {} {rotate}", agent.as_str()));
            self.check("seal_key")
        }

        async fn check_host(&self, agent: &AgentId, rotate: bool) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("check_host {} {rotate}", agent.as_str()));
            self.check("check_host")
        }

        async fn place_identity(&self, agent: &AgentId) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("identity {}", agent.as_str()));
            self.check("identity")
        }

        fn gather_fence(
            &self,
            agent: &AgentId,
            account: &str,
            uid: u32,
            vault_url: &str,
        ) -> Result<agent_fence::Fence, EnrollError> {
            self.log.borrow_mut().push("fence".into());
            let f = agent_fence::gather(&self.facts, agent, account, uid, vault_url)?;
            self.fences.borrow_mut().push(f.clone());
            #[cfg(not(target_os = "macos"))]
            return Ok(f);
            #[cfg(target_os = "macos")]
            Ok(agent_fence::Fence)
        }

        fn start_agent(
            &self,
            agent: &AgentId,
            account: &agent_unit::ServiceAccount,
            _fence: &agent_fence::Fence,
        ) -> Result<(), EnrollError> {
            self.log.borrow_mut().push(format!(
                "start {} {}:{} {}",
                agent.as_str(),
                account.uid,
                account.gid,
                account.home
            ));
            self.check("start")
        }

        fn retire_uid(
            &self,
            agent: &AgentId,
            old: &agent_access::Account,
        ) -> Result<(), EnrollError> {
            self.log.borrow_mut().push(format!(
                "retire_uid {} {}:{}",
                agent.as_str(),
                old.name,
                old.uid
            ));
            self.check("retire_uid")
        }
    }

    pub(crate) const MOUNT: &str = "maknae-agent-approle";
    pub(crate) const ENTITY_MOUNT: &str = "auth/maknae-agent-approle/";
    pub(crate) const ROLE: &str = "agent-hobi";

    pub(crate) fn entity_facts(
        disabled: bool,
        aliases: &[(&str, &str)],
    ) -> maknae_vault::EntityFacts {
        maknae_vault::EntityFacts {
            id: "entity-id-1".into(),
            disabled,
            aliases: aliases
                .iter()
                .map(|(mount_path, name)| maknae_vault::EntityAlias {
                    mount_path: (*mount_path).into(),
                    name: (*name).into(),
                })
                .collect(),
        }
    }

    pub(crate) fn healthy(disabled: bool) -> maknae_vault::EntityFacts {
        entity_facts(disabled, &[(ENTITY_MOUNT, ROLE_ID)])
    }

    fn provider() -> maknae_config::AgentProvider {
        maknae_config::AgentProvider {
            provider: "openai".into(),
            model: "gpt-5.6".into(),
            key_subpath: "openai/hobi".into(),
            key_field: "api_key".into(),
            context_tokens: 128_000,
            output_tokens: Some(16_000),
        }
    }

    fn client_plan_of() -> ClientPlan {
        ClientPlan {
            kv_mount: "maknae-kv".into(),
            agent_prefix: "maknae/agents".into(),
            provider: provider(),
            persona: maknae_config::PersonaMode::Admin,
        }
    }

    fn plan(rotate: bool) -> AgentPlan {
        AgentPlan {
            agent: AgentId::parse("hobi").unwrap(),
            account: "hobi-svc".into(),
            uid: 990,
            gid: 991,
            home: "/home/hobi-svc".into(),
            mount: MOUNT.into(),
            cidrs: BindCidrs::parse(&["10.0.0.5".to_string()]).unwrap(),
            role: AgentRole::User,
            rotate,
            rotate_seal_key: false,
            client: client_plan_of(),
        }
    }

    fn host() -> HostEnrollment {
        HostEnrollment {
            vault_url: "https://vault.example:8200".into(),
            principal_uid: 1000,
            trust_domain: "dev-01".into(),
            agent_socket_path: PathBuf::from("/run/maknae-agent/maknaed.sock"),
            prompt_max_bytes: 524_288,
        }
    }

    fn client_config() -> maknae_config::AgentClientConfig {
        maknae_config::AgentClientConfig {
            agent: AgentId::parse("hobi").unwrap(),
            vault_url: "https://vault.example:8200".into(),
            approle_mount: MOUNT.into(),
            role_id: ROLE_ID.into(),
            kv_mount: "maknae-kv".into(),
            agent_prefix: "maknae/agents".into(),
            trust_domain: "dev-01".into(),
            agent_socket_path: PathBuf::from("/run/maknae-agent/maknaed.sock"),
            prompt_max_bytes: 524_288,
            provider: provider(),
            persona: maknae_config::PersonaMode::Admin,
        }
    }

    pub(crate) fn strings(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    fn record() -> AgentRecord {
        AgentRecord {
            agent_id: "hobi".into(),
            account: "hobi-svc".into(),
            uid: 990,
            approle_mount: MOUNT.into(),
            role_name: ROLE.into(),
            role_id: "role-uuid-old".into(),
            bind_cidrs: strings(&["10.0.0.5/32"]),
            role: AgentRole::User,
            source: SecretSource::Tpm2,
        }
    }

    fn prior(live: &[&str], pending: &[&str], retiring: &[&str]) -> (AgentRecord, AgentState) {
        (
            record(),
            AgentState {
                approle_mount: MOUNT.into(),
                role: ROLE.into(),
                live: strings(live),
                pending: strings(pending),
                retiring: strings(retiring),
                uid: None,
                retired_uids: Vec::new(),
            },
        )
    }

    pub(crate) fn state(live: &[&str], pending: &[&str], retiring: &[&str]) -> AgentState {
        AgentState {
            approle_mount: MOUNT.into(),
            role: ROLE.into(),
            live: strings(live),
            pending: strings(pending),
            retiring: strings(retiring),
            uid: Some(990),
            retired_uids: Vec::new(),
        }
    }

    #[tokio::test]
    async fn every_state_enroll_writes_names_the_account_uid() {
        let fake = Fake::default();
        first(&fake).await.unwrap();
        let fake_rotated = Fake::default();
        rotate(&fake_rotated, &["a"], &[], &[]).await.unwrap();
        for f in [&fake, &fake_rotated] {
            assert!(!f.states().is_empty());
            for s in f.states() {
                assert_eq!(s.uid, Some(990), "{s:?}");
            }
        }
    }

    #[test]
    fn the_state_carries_the_owner_uid_when_it_has_one() {
        let with = state(&["a"], &[], &[]);
        assert!(
            with.to_yaml().contains("\nuid: 990\n"),
            "{}",
            with.to_yaml()
        );
        assert_eq!(AgentState::parse(&with.to_yaml()).unwrap(), with);
        let without = AgentState {
            uid: None,
            ..with.clone()
        };
        assert!(!without.to_yaml().contains("uid"));
        assert_eq!(AgentState::parse(&without.to_yaml()).unwrap(), without);
        for bad in ["uid: -1", "uid: x", "uid: 4294967296", "uid: []"] {
            let text = format!("{}{bad}\n", without.to_yaml());
            assert!(
                matches!(AgentState::parse(&text), Err(EnrollError::State(_))),
                "{bad}"
            );
        }
    }

    async fn first(fake: &Fake) -> Result<AgentOutcome, EnrollError> {
        enroll_agent(fake, &plan(false), &host(), None, AgentState::default()).await
    }

    async fn rotate(
        fake: &Fake,
        live: &[&str],
        pending: &[&str],
        retiring: &[&str],
    ) -> Result<AgentOutcome, EnrollError> {
        let (r, s) = prior(live, pending, retiring);
        enroll_agent(fake, &plan(true), &host(), Some(&r), s).await
    }

    #[tokio::test]
    async fn first_enrollment_order() {
        let fake = Fake::default();
        let out = first(&fake).await.unwrap();
        assert_eq!(
            fake.log(),
            strings(&[
                "read_role_id",
                "entity maknae-agent-hobi",
                "fence",
                "check_host hobi false",
                "mint:maknae-agent-approle:agent-hobi:10.0.0.5/32",
                "state",
                "seal",
                "list",
                "record",
                "client",
                "policy",
                "state",
                "state",
                "grant hobi hobi-svc:990",
                "seal_key hobi false",
                "identity hobi",
                "start hobi 990:991 /home/hobi-svc",
            ])
        );
        let fences = fake.fences.borrow();
        assert_eq!(fences.len(), 1);
        assert_eq!((fences[0].agent.as_str(), fences[0].uid), ("hobi", 990));
        assert_eq!(
            fences[0].vault,
            vec!["192.0.2.10:8200".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert_eq!(*fake.clients.borrow(), vec![client_config()]);
        assert_eq!(
            fake.states(),
            vec![
                state(&[], &["acc-new"], &[]),
                state(&["acc-new"], &[], &[]),
                state(&["acc-new"], &[], &[]),
            ]
        );
        assert_eq!(out.retired, 0);
        assert_eq!(
            out.record,
            AgentRecord {
                role_id: ROLE_ID.into(),
                ..record()
            }
        );
    }

    #[tokio::test]
    async fn re_enroll_without_rotate_is_refused_before_any_call() {
        let fake = Fake::default();
        let (r, s) = prior(&["a"], &[], &[]);
        let e = enroll_agent(&fake, &plan(false), &host(), Some(&r), s)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentAlreadyEnrolled(id) if id == "hobi"),
            "{e:?}"
        );
        assert!(fake.log().is_empty());
    }

    #[tokio::test]
    async fn rotate_with_a_different_account_is_refused_before_any_call() {
        let fake = Fake::default();
        let (mut r, s) = prior(&["a"], &[], &[]);
        r.account = "other-svc".into();
        let e = enroll_agent(&fake, &plan(true), &host(), Some(&r), s)
            .await
            .unwrap_err();
        match &e {
            EnrollError::AgentRekeyRefused {
                agent,
                field,
                recorded,
                given,
            } => {
                assert_eq!(agent, "hobi");
                assert_eq!(*field, "account");
                assert_eq!(recorded, "other-svc");
                assert_eq!(given, "hobi-svc");
            }
            other => panic!("{other:?}"),
        }
        assert!(fake.log().is_empty());
    }

    #[tokio::test]
    async fn rotate_with_a_different_mount_is_refused_before_any_call() {
        let fake = Fake::default();
        let (mut r, s) = prior(&["a"], &[], &[]);
        r.approle_mount = "old-mount".into();
        let e = enroll_agent(&fake, &plan(true), &host(), Some(&r), s)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentRekeyRefused { field, recorded, given, .. }
                if *field == "auth.mount" && recorded == "old-mount" && given == MOUNT),
            "{e:?}"
        );
        assert!(fake.log().is_empty());
    }

    #[tokio::test]
    async fn a_state_file_on_a_different_mount_is_refused_before_any_call() {
        let fake = Fake::default();
        let mut s = state(&["a"], &[], &[]);
        s.approle_mount = "old-mount".into();
        let e = enroll_agent(&fake, &plan(false), &host(), None, s)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentRekeyRefused { field, recorded, .. }
                if *field == "auth.mount" && recorded == "old-mount"),
            "{e:?}"
        );
        assert!(fake.log().is_empty());
    }

    #[tokio::test]
    async fn rotate_retires_everything_previously_recorded() {
        let fake = Fake::default();
        let out = rotate(&fake, &["a"], &["p"], &["r"]).await.unwrap();
        assert_eq!(
            fake.log(),
            strings(&[
                "read_role_id",
                "entity maknae-agent-hobi",
                "fence",
                "check_host hobi false",
                "mint:maknae-agent-approle:agent-hobi:10.0.0.5/32",
                "state",
                "seal",
                "list",
                "record",
                "client",
                "policy",
                "state",
                "destroy:a",
                "destroy:p",
                "destroy:r",
                "state",
                "grant hobi hobi-svc:990",
                "seal_key hobi false",
                "identity hobi",
                "start hobi 990:991 /home/hobi-svc",
            ])
        );
        assert_eq!(
            fake.states(),
            vec![
                state(&["a"], &["p", "acc-new"], &["r"]),
                state(&["acc-new"], &[], &["a", "p", "r"]),
                state(&["acc-new"], &[], &[]),
            ]
        );
        assert_eq!(out.retired, 3);
    }

    async fn rotate_from_uid(fake: &Fake, uid: u32) -> Result<AgentOutcome, EnrollError> {
        let (mut r, s) = prior(&["a"], &[], &[]);
        r.uid = uid;
        enroll_agent(fake, &plan(true), &host(), Some(&r), s).await
    }

    #[tokio::test]
    async fn rotate_under_a_new_uid_records_the_old_uid_then_retires_it_once_the_agent_has_started()
    {
        let fake = Fake::default();
        rotate_from_uid(&fake, 610).await.unwrap();
        let log = fake.log();
        let record = log.iter().position(|l| l == "record").unwrap();
        let first_state = log.iter().position(|l| l == "state").unwrap();
        assert!(first_state < record, "{log:?}");
        assert_eq!(fake.states()[0].retired_uids, vec![610]);
        assert_eq!(
            log[log.len() - 3..],
            strings(&[
                "start hobi 990:991 /home/hobi-svc",
                "retire_uid hobi hobi-svc:610",
                "state",
            ])
        );
        let last = fake.states().last().cloned().unwrap();
        assert!(last.retired_uids.is_empty(), "{last:?}");
        assert_eq!(last.uid, Some(990));
    }

    #[tokio::test]
    async fn a_failed_retire_keeps_the_old_uid_and_the_next_enroll_retries_it() {
        let failed = Fake::failing(&["retire_uid"]);
        let e = rotate_from_uid(&failed, 610).await.unwrap_err();
        assert!(e.to_string().contains("retire_uid failed"), "{e}");
        let kept = failed.states().last().cloned().unwrap();
        assert_eq!(kept.retired_uids, vec![610]);

        let fake = Fake::default();
        enroll_agent(&fake, &plan(true), &host(), Some(&record()), kept)
            .await
            .unwrap();
        assert!(fake
            .log()
            .contains(&"retire_uid hobi hobi-svc:610".to_string()));
        assert!(fake.states().last().unwrap().retired_uids.is_empty());
    }

    #[tokio::test]
    async fn a_state_uid_other_than_the_plans_is_retired_too() {
        let fake = Fake::default();
        let (r, mut s) = prior(&["a"], &[], &[]);
        s.uid = Some(611);
        enroll_agent(&fake, &plan(true), &host(), Some(&r), s)
            .await
            .unwrap();
        assert!(fake
            .log()
            .contains(&"retire_uid hobi hobi-svc:611".to_string()));
    }

    #[test]
    fn retire_recorded_uids_stops_at_the_first_failure_without_writing() {
        let mut state = AgentState {
            retired_uids: vec![610, 611],
            ..AgentState::default()
        };
        let mut writes = Vec::new();
        let e = retire_recorded_uids(
            &mut state,
            None,
            |uid| {
                if uid == 611 {
                    Err(EnrollError::State("no".into()))
                } else {
                    Ok(())
                }
            },
            |s| {
                writes.push(s.retired_uids.clone());
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(e, EnrollError::State(_)));
        assert_eq!(writes, vec![vec![611]]);
        assert_eq!(state.retired_uids, vec![611]);
    }

    #[test]
    fn the_uid_the_agent_runs_under_leaves_the_list_unretired() {
        let mut state = AgentState {
            retired_uids: vec![610, 611],
            ..AgentState::default()
        };
        let mut retired = Vec::new();
        let mut writes = Vec::new();
        retire_recorded_uids(
            &mut state,
            Some(610),
            |uid| {
                retired.push(uid);
                Ok(())
            },
            |s| {
                writes.push(s.retired_uids.clone());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(retired, vec![611]);
        assert_eq!(writes, vec![vec![611], vec![]]);
    }

    #[test]
    fn refresh_access_never_retires_the_admitted_uid() {
        let src = include_str!("agent.rs");
        let body = &src[src.find("async fn run_refresh_access(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let call = &body[body.find("retire_recorded_uids(").unwrap()..];
        assert!(call.contains("Some(account.uid),"), "{call}");
    }

    #[test]
    fn the_state_file_round_trips_its_retired_uids() {
        let mut s = state(&["a"], &[], &[]);
        assert!(!s.to_yaml().contains("retired_uids"));
        assert_eq!(AgentState::parse(&s.to_yaml()).unwrap(), s);
        s.retired_uids = vec![610, 614];
        assert_eq!(AgentState::parse(&s.to_yaml()).unwrap(), s);
        for bad in ["[-1]", "[\"610\"]", "610"] {
            let text = format!(
                "auth:\n  type: approle\n  mount: m\nrole: r\nlive: []\npending: []\nretiring: []\nretired_uids: {bad}\n"
            );
            let e = AgentState::parse(&text).unwrap_err();
            assert!(e.to_string().contains("retired_uids"), "{bad}: {e}");
        }
    }

    #[tokio::test]
    async fn retiring_deduplicates_the_prior_lists() {
        let fake = Fake::default();
        let out = rotate(&fake, &["a"], &["a", "p"], &["p", "r"])
            .await
            .unwrap();
        assert_eq!(fake.states()[1], state(&["acc-new"], &[], &["a", "p", "r"]));
        assert_eq!(out.retired, 3);
    }

    #[tokio::test]
    async fn a_rerun_after_a_partial_failure_completes() {
        let fake = Fake::default();
        let s = state(&[], &["acc-stale"], &["gone"]);
        let out = enroll_agent(&fake, &plan(false), &host(), None, s)
            .await
            .unwrap();
        assert_eq!(
            fake.log()[12..],
            strings(&[
                "destroy:acc-stale",
                "destroy:gone",
                "state",
                "grant hobi hobi-svc:990",
                "seal_key hobi false",
                "identity hobi",
                "start hobi 990:991 /home/hobi-svc",
            ])[..]
        );
        assert_eq!(fake.states().last(), Some(&state(&["acc-new"], &[], &[])));
        assert_eq!(out.retired, 2);
    }

    #[tokio::test]
    async fn a_failed_retire_stays_recorded_and_exits_non_zero() {
        let fake = Fake::failing(&["destroy:b"]);
        let e = rotate(&fake, &["a", "b"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentRetireFailed { agent, accessors, .. }
                if agent == "hobi" && *accessors == strings(&["b"])),
            "{e:?}"
        );
        assert_eq!(
            fake.log()[9..],
            strings(&[
                "client",
                "policy",
                "state",
                "destroy:a",
                "destroy:b",
                "state",
                "grant hobi hobi-svc:990"
            ])[..]
        );
        assert_eq!(
            fake.states().last(),
            Some(&state(&["acc-new"], &[], &["b"]))
        );
    }

    #[tokio::test]
    async fn pending_write_failure_destroys_the_new_accessor_and_never_seals() {
        let fake = Fake::failing(&["state#1"]);
        let e = first(&fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "state#1 failed"),
            "{e:?}"
        );
        assert_eq!(
            fake.log(),
            strings(&[
                "read_role_id",
                "entity maknae-agent-hobi",
                "fence",
                "check_host hobi false",
                "mint:maknae-agent-approle:agent-hobi:10.0.0.5/32",
                "state",
                "destroy:acc-new",
            ])
        );
        assert!(fake.sealed.borrow().is_empty());
        assert!(fake.states().is_empty());
    }

    #[tokio::test]
    async fn pending_write_failure_with_a_failed_destroy_names_the_orphan() {
        let fake = Fake::failing(&["state#1", "destroy:acc-new"]);
        let e = first(&fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentOrphanedAccessor { accessor, cause, recorded: false }
                if accessor == "acc-new" && cause == "state#1 failed"),
            "{e:?}"
        );
        let shown = e.to_string();
        assert!(
            shown.contains("is not recorded")
                && shown.contains("Vault's accessor list")
                && shown.contains("maknae enroll agent --rotate"),
            "{shown}"
        );
        assert!(!shown.contains("pending"), "{shown}");
        assert!(!shown.contains("destroy it in Vault"), "{shown}");
        assert!(!fake.log().contains(&"seal".to_string()));
    }

    #[tokio::test]
    async fn seal_failure_destroys_new_and_restores_prior() {
        let fake = Fake::failing(&["seal"]);
        let e = rotate(&fake, &["a"], &["p"], &["r"]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "seal failed"),
            "{e:?}"
        );
        assert_eq!(
            fake.log(),
            strings(&[
                "read_role_id",
                "entity maknae-agent-hobi",
                "fence",
                "check_host hobi false",
                "mint:maknae-agent-approle:agent-hobi:10.0.0.5/32",
                "state",
                "seal",
                "destroy:acc-new",
                "state",
            ])
        );
        assert_eq!(
            fake.states(),
            vec![
                state(&["a"], &["p", "acc-new"], &["r"]),
                state(&["a"], &["p"], &["r"]),
            ]
        );
    }

    #[tokio::test]
    async fn seal_failure_on_first_enrollment_restores_an_empty_state_with_mount_and_role() {
        let fake = Fake::failing(&["seal"]);
        first(&fake).await.unwrap_err();
        assert_eq!(fake.states().last(), Some(&state(&[], &[], &[])));
    }

    #[tokio::test]
    async fn seal_failure_with_a_failed_destroy_keeps_it_pending_and_names_it() {
        let fake = Fake::failing(&["seal", "destroy:acc-new"]);
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentOrphanedAccessor { accessor, cause, recorded: true }
                if accessor == "acc-new" && cause == "seal failed"),
            "{e:?}"
        );
        let shown = e.to_string();
        assert!(
            shown.contains("stays recorded under pending")
                && shown.contains("maknae enroll agent --rotate"),
            "{shown}"
        );
        assert!(!shown.contains("not recorded"), "{shown}");
        assert_eq!(
            fake.log().last().map(String::as_str),
            Some("destroy:acc-new")
        );
        let last = fake.states().last().cloned().unwrap();
        assert!(last.pending.contains(&"acc-new".to_string()));
        assert_eq!(last.live, strings(&["a"]));
    }

    #[tokio::test]
    async fn record_write_failure_keeps_the_new_accessor_recorded() {
        let fake = Fake::failing(&["record"]);
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "record failed"),
            "{e:?}"
        );
        assert!(!fake.log().iter().any(|l| l.starts_with("destroy:")));
        assert_eq!(fake.log().last().map(String::as_str), Some("record"));
        let last = fake.states().last().cloned().unwrap();
        assert!(last.pending.contains(&"acc-new".to_string()));
        assert_eq!(last.live, strings(&["a"]));
    }

    #[tokio::test]
    async fn client_write_failure_keeps_the_new_accessor_recorded() {
        let fake = Fake::failing(&["client"]);
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "client failed"),
            "{e:?}"
        );
        assert!(!fake.log().iter().any(|l| l.starts_with("destroy:")));
        assert_eq!(fake.log().last().map(String::as_str), Some("client"));
        let last = fake.states().last().cloned().unwrap();
        assert!(last.pending.contains(&"acc-new".to_string()));
        assert_eq!(last.live, strings(&["a"]));
    }

    #[tokio::test]
    async fn a_grant_failure_comes_after_a_complete_enrollment() {
        let fake = Fake::failing(&["grant"]);
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "grant failed"),
            "{e:?}"
        );
        assert_eq!(
            fake.log().last().map(String::as_str),
            Some("grant hobi hobi-svc:990")
        );
        assert!(fake.log().contains(&"destroy:a".to_string()));
        assert_eq!(fake.states().last(), Some(&state(&["acc-new"], &[], &[])));
    }

    #[tokio::test]
    async fn neither_a_grant_nor_a_retire_failure_starts_the_instance() {
        for failing in [&["grant"][..], &["destroy:a"][..]] {
            let fake = Fake::failing(failing);
            rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
            assert!(
                !fake.log().iter().any(|l| l.starts_with("start")),
                "{failing:?}: {:?}",
                fake.log()
            );
        }
    }

    #[tokio::test]
    async fn the_seal_key_is_placed_before_the_start_and_a_failure_stops_there() {
        let fake = Fake::default();
        let p = AgentPlan {
            rotate_seal_key: true,
            ..plan(false)
        };
        enroll_agent(&fake, &p, &host(), None, AgentState::default())
            .await
            .unwrap();
        assert_eq!(
            fake.log()[fake.log().len() - 3..],
            strings(&[
                "seal_key hobi true",
                "identity hobi",
                "start hobi 990:991 /home/hobi-svc"
            ])[..]
        );

        let fake = Fake::failing(&["seal_key"]);
        let e = first(&fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "seal_key failed"),
            "{e:?}"
        );
        assert_eq!(
            fake.log().last().map(String::as_str),
            Some("seal_key hobi false")
        );
        assert_eq!(fake.states().last(), Some(&state(&["acc-new"], &[], &[])));
    }

    #[tokio::test]
    async fn a_refused_host_check_changes_nothing_in_vault_or_on_disk() {
        for (rotate_seal_key, held) in [(false, &[][..]), (true, &["a"][..])] {
            let fake = Fake::failing(&["check_host"]);
            let p = AgentPlan {
                rotate_seal_key,
                ..plan(!held.is_empty())
            };
            let (record, state) = prior(held, &[], &[]);
            let record = (!held.is_empty()).then_some(record);
            let e = enroll_agent(&fake, &p, &host(), record.as_ref(), state)
                .await
                .unwrap_err();
            assert!(
                matches!(&e, EnrollError::State(m) if m == "check_host failed"),
                "{e:?}"
            );
            assert_eq!(
                fake.log(),
                strings(&[
                    "read_role_id",
                    "entity maknae-agent-hobi",
                    "fence",
                    &format!("check_host hobi {rotate_seal_key}"),
                ])
            );
            assert!(fake.states().is_empty());
            assert!(fake.written.borrow().is_empty());
        }
    }

    fn nothing_minted_or_written(fake: &Fake) {
        assert_eq!(
            fake.log(),
            strings(&["read_role_id", "entity maknae-agent-hobi", "fence"])
        );
        assert!(fake.states().is_empty());
        assert!(fake.written.borrow().is_empty());
    }

    #[tokio::test]
    async fn an_unresolvable_vault_name_refuses_before_minting() {
        let fake = Fake {
            facts: agent_fence::tests::FakeFacts {
                names: Vec::new(),
                ..Default::default()
            },
            ..Fake::default()
        };
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::FenceInput { what: "vault", .. }),
            "{e:?}"
        );
        nothing_minted_or_written(&fake);
    }

    #[tokio::test]
    async fn a_missing_proxy_file_refuses_before_minting() {
        let fake = Fake {
            facts: agent_fence::tests::FakeFacts {
                proxy: Err("/etc/maknae/proxy.yaml: not found"),
                ..Default::default()
            },
            ..Fake::default()
        };
        let e = first(&fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::FenceInput { what: "proxy", detail }
                if detail.contains("/etc/maknae/proxy.yaml")),
            "{e:?}"
        );
        nothing_minted_or_written(&fake);
    }

    #[tokio::test]
    async fn a_start_failure_comes_last_and_keeps_the_enrollment() {
        let fake = Fake::failing(&["start"]);
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "start failed"),
            "{e:?}"
        );
        assert_eq!(
            fake.log().last().map(String::as_str),
            Some("start hobi 990:991 /home/hobi-svc")
        );
        assert_eq!(fake.states().last(), Some(&state(&["acc-new"], &[], &[])));
    }

    #[tokio::test]
    async fn a_grant_failure_never_hides_a_retire_failure() {
        let fake = Fake::failing(&["destroy:b", "grant"]);
        let e = rotate(&fake, &["a", "b"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentRetireFailed { accessors, access: Some(inner), .. }
                if *accessors == strings(&["b"]) && matches!(&**inner, EnrollError::State(m) if m == "grant failed")),
            "{e:?}"
        );
        let text = e.to_string();
        assert!(
            text.contains("could not be destroyed: b") && text.contains("grant failed"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn the_client_config_carries_the_plans_prefix_and_persona() {
        let fake = Fake::default();
        let mut p = plan(false);
        p.client.agent_prefix = "corp/agents".into();
        p.client.kv_mount = "corp-kv".into();
        p.client.persona = maknae_config::PersonaMode::SelfAuthored;
        enroll_agent(&fake, &p, &host(), None, AgentState::default())
            .await
            .unwrap();
        let got = fake.clients.borrow()[0].clone();
        assert_eq!(
            (
                got.agent_prefix.as_str(),
                got.kv_mount.as_str(),
                got.persona
            ),
            (
                "corp/agents",
                "corp-kv",
                maknae_config::PersonaMode::SelfAuthored
            )
        );
    }

    #[tokio::test]
    async fn a_client_config_that_would_not_load_refuses_before_minting() {
        let fake = Fake::default();
        let mut p = plan(false);
        p.client.provider.model = "gpt 5".into();
        let e = enroll_agent(&fake, &p, &host(), None, AgentState::default())
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m.contains("agent.yaml") && m.contains("provider.model")),
            "{e:?}"
        );
        assert!(
            !fake.log().iter().any(|l| l.starts_with("mint")),
            "{:?}",
            fake.log()
        );
        let fake = Fake::default();
        let mut p = plan(false);
        p.client.provider.context_tokens = u64::MAX;
        let e = enroll_agent(&fake, &p, &host(), None, AgentState::default())
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m.ends_with("would not read back as written")),
            "{e:?}"
        );
        assert!(!fake.log().iter().any(|l| l.starts_with("mint")));
    }

    #[test]
    fn client_plan_copies_the_bounds_and_refuses_without_agent_prefix() {
        let mut bounds = maknae_config::EgressBounds {
            call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
            kv_mount: "corp-kv".into(),
            user_prefix: "corp/users".into(),
            agent_prefix: Some("corp/agents".into()),
            vault_url: "https://v.example:8200".into(),
        };
        let args = parse_args(&["--persona", "self", "--output-tokens", "16000"]).unwrap();
        assert_eq!(
            client_plan(&bounds, &args, None).unwrap(),
            ClientPlan {
                kv_mount: "corp-kv".into(),
                agent_prefix: "corp/agents".into(),
                provider: provider(),
                persona: maknae_config::PersonaMode::SelfAuthored,
            }
        );
        let plain = parse_args(&[]).unwrap();
        let got = client_plan(&bounds, &plain, None).unwrap();
        assert_eq!(got.persona, maknae_config::PersonaMode::Admin);
        assert_eq!(got.provider.output_tokens, None);
        bounds.agent_prefix = None;
        let e = client_plan(&bounds, &args, None).unwrap_err();
        assert!(matches!(e, EnrollError::AgentPrefixMissing), "{e:?}");
        assert!(e.to_string().contains("agent_prefix"), "{e}");
    }

    #[test]
    fn the_client_yaml_loads_through_the_daemons_parser() {
        let id = AgentId::parse("hobi").unwrap();
        for persona in [
            maknae_config::PersonaMode::Admin,
            maknae_config::PersonaMode::SelfAuthored,
        ] {
            for output_tokens in [None, Some(16_000)] {
                let mut c = client_config();
                c.persona = persona;
                c.provider.output_tokens = output_tokens;
                let yaml = agent_client_yaml(&c);
                assert_eq!(maknae_config::parse_agent_client(&id, &yaml), Ok(c));
                assert!(
                    yaml.contains(&format!("persona: {}", persona.key())),
                    "{yaml}"
                );
            }
        }
    }

    #[tokio::test]
    async fn live_write_failure_destroys_nothing() {
        let fake = Fake::failing(&["state#2"]);
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "state#2 failed"),
            "{e:?}"
        );
        assert!(!fake.log().iter().any(|l| l.starts_with("destroy:")));
        assert_eq!(fake.states(), vec![state(&["a"], &["acc-new"], &[])]);
    }

    #[tokio::test]
    async fn a_vault_accessor_missing_from_state_is_retired() {
        let fake = Fake::default().listing(&["stray", "acc-new"]);
        let out = first(&fake).await.unwrap();
        assert_eq!(
            fake.log()[7..],
            strings(&[
                "list",
                "record",
                "client",
                "policy",
                "state",
                "destroy:stray",
                "state",
                "grant hobi hobi-svc:990",
                "seal_key hobi false",
                "identity hobi",
                "start hobi 990:991 /home/hobi-svc",
            ])[..]
        );
        assert_eq!(
            fake.states(),
            vec![
                state(&[], &["acc-new"], &[]),
                state(&["acc-new"], &[], &["stray"]),
                state(&["acc-new"], &[], &[]),
            ]
        );
        assert_eq!(out.retired, 1);
    }

    #[tokio::test]
    async fn listed_accessors_follow_the_recorded_ones_without_repeats() {
        let fake = Fake::default().listing(&["x", "r", "acc-new", "a", "x"]);
        let out = rotate(&fake, &["a"], &["p"], &["r"]).await.unwrap();
        assert_eq!(
            fake.states()[1],
            state(&["acc-new"], &[], &["a", "p", "r", "x"])
        );
        assert_eq!(out.retired, 4);
    }

    #[tokio::test]
    async fn the_new_accessor_is_never_retired_even_if_listed() {
        let fake = Fake::default().listing(&["acc-new", "a"]);
        let out = rotate(&fake, &["a"], &[], &[]).await.unwrap();
        assert!(!fake.log().contains(&"destroy:acc-new".to_string()));
        assert_eq!(fake.states()[1], state(&["acc-new"], &[], &["a"]));
        assert_eq!(fake.states().last(), Some(&state(&["acc-new"], &[], &[])));
        assert_eq!(out.retired, 1);
    }

    #[tokio::test]
    async fn a_list_failure_after_seal_keeps_the_new_accessor_pending() {
        let fake = Fake::failing(&["list"]).listing(&["stray"]);
        let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "list failed"),
            "{e:?}"
        );
        assert!(!fake.log().iter().any(|l| l.starts_with("destroy:")));
        assert!(!fake.log().contains(&"record".to_string()));
        assert_eq!(fake.log().last().map(String::as_str), Some("list"));
        assert_eq!(fake.sealed.borrow().len(), 1);
        assert_eq!(fake.states(), vec![state(&["a"], &["acc-new"], &[])]);
    }

    #[test]
    fn a_percent_encoded_or_unsafe_mount_is_refused() {
        for bad in [
            "%6daknae-approle",
            "a?b",
            "a#b",
            "a b",
            "maknae%2dagent",
            "a;b",
        ] {
            assert!(
                matches!(
                    check_mount("--approle-mount", bad),
                    Err(EnrollError::InvalidVaultMount(ref m)) if m.starts_with("--approle-mount ")
                ),
                "{bad:?}"
            );
        }
        for ok in [DEFAULT_AGENT_APPROLE_MOUNT, "team/agents", "a.b_c-d"] {
            assert!(check_mount("--approle-mount", ok).is_ok(), "{ok:?}");
        }
        assert!(matches!(
            check_mount("--approle-mount", "/x"),
            Err(EnrollError::InvalidVaultMount(_))
        ));
    }

    #[test]
    fn only_an_absent_or_real_agents_directory_is_used() {
        use maknae_io::Kind;
        assert!(agents_dir_check(None).is_ok());
        assert!(agents_dir_check(Some(Kind::Dir)).is_ok());
        for k in [Kind::Symlink, Kind::File, Kind::Other] {
            let e = agents_dir_check(Some(k)).unwrap_err();
            assert!(
                matches!(&e, EnrollError::State(m)
                    if m == "/etc/maknae/agents is not a directory; refusing to follow it"),
                "{k:?}: {e:?}"
            );
        }
    }

    fn assert_no_leak(name: &str, fake: &Fake, result: &Result<AgentOutcome, EnrollError>) {
        let sealed = fake.sealed.borrow().clone();
        assert!(
            sealed.is_empty() || sealed == strings(&[SENTINEL]),
            "{name}: sealed {sealed:?}"
        );
        let written = String::from_utf8(fake.written.borrow().clone()).unwrap();
        assert!(!written.contains(SENTINEL), "{name}: written");
        match result {
            Ok(out) => {
                assert!(!format!("{:?}", out.record).contains(SENTINEL), "{name}");
                assert!(!out.record.to_yaml().contains(SENTINEL), "{name}");
            }
            Err(e) => {
                assert!(!format!("{e}").contains(SENTINEL), "{name}: Display");
                assert!(!format!("{e:?}").contains(SENTINEL), "{name}: Debug");
            }
        }
    }

    #[tokio::test]
    async fn the_secret_reaches_only_seal() {
        let mut sealed_once = 0;
        let fake = Fake::default();
        let r = first(&fake).await;
        assert_no_leak("first", &fake, &r);
        sealed_once += fake.sealed.borrow().len();

        let fake = Fake::default();
        let r = rotate(&fake, &["a"], &["p"], &["r"]).await;
        assert_no_leak("rotate", &fake, &r);
        sealed_once += fake.sealed.borrow().len();

        let fake = Fake::default().listing(&["stray", "acc-new"]);
        let r = rotate(&fake, &["a"], &[], &[]).await;
        assert_no_leak("reconcile", &fake, &r);
        sealed_once += fake.sealed.borrow().len();

        let cases: [(&str, &[&str], bool); 10] = [
            ("retire", &["destroy:a"], true),
            ("pending", &["state#1"], false),
            ("pending+destroy", &["state#1", "destroy:acc-new"], false),
            ("seal", &["seal"], true),
            ("seal+destroy", &["seal", "destroy:acc-new"], true),
            ("record", &["record"], true),
            ("live", &["state#2"], true),
            ("mint", &["mint"], false),
            ("list", &["list"], true),
            ("list+destroy", &["list", "destroy:acc-new"], true),
        ];
        for (name, keys, reaches_seal) in cases {
            let fake = Fake::failing(keys);
            let r = rotate(&fake, &["a"], &[], &[]).await;
            assert!(r.is_err(), "{name}");
            assert_no_leak(name, &fake, &r);
            assert_eq!(
                fake.sealed.borrow().len(),
                usize::from(reaches_seal),
                "{name}"
            );
        }
        assert_eq!(sealed_once, 3);
    }

    #[test]
    fn enroll_agent_prints_nothing() {
        let body_of = |src: &'static str, head: &str| -> Vec<&'static str> {
            let start = src
                .lines()
                .position(|l| l.starts_with(head))
                .expect("the function is defined at top level");
            src.lines().skip(start).take_while(|l| *l != "}").collect()
        };
        let agent = body_of(include_str!("agent.rs"), "pub(crate) async fn enroll_agent");
        let slot: Vec<&str> = include_str!("secret_slot.rs")
            .lines()
            .take_while(|l| *l != "#[cfg(test)]")
            .collect();
        assert!(agent.iter().any(|l| l.contains("mint_and_seal(")));
        assert!(slot.iter().any(|l| l.contains("slot.seal(")));
        let body: Vec<&str> = agent.into_iter().chain(slot).collect();
        for mac in [
            "println!",
            "eprintln!",
            "print!",
            "eprint!",
            "errln!",
            "stderr::",
            "dbg!",
            "format!",
        ] {
            assert!(
                !body.iter().any(|l| l.contains(mac)),
                "enroll_agent uses {mac}"
            );
        }
    }

    const OLD_STATE: &str = "approle_mount: m\nrole: r\nlive: []\npending: []\nretiring: []\n";
    const OLD_RECORD: &str = "agent_id: hobi\naccount: hobi-svc\nuid: 990\napprole_mount: m\nrole_name: agent-hobi\nrole_id: r-1\nbind_cidrs: []\nrole: user\nsource: tpm2\n";

    fn refused<T: std::fmt::Debug>(got: Result<T, EnrollError>) -> String {
        match got {
            Err(EnrollError::State(why)) => why,
            other => panic!("expected a State refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_record_or_state_written_with_approle_mount_is_refused() {
        assert_eq!(
            refused(AgentState::parse(OLD_STATE)),
            "agent enroll state: auth.type is missing"
        );
        assert_eq!(
            refused(AgentRecord::parse(OLD_RECORD)),
            "agent record: auth.type is missing"
        );
    }

    #[test]
    fn a_record_or_state_with_another_auth_type_is_refused() {
        let state = state(&["a"], &[], &[]).to_yaml();
        let record = record().to_yaml();
        for (text, what) in [(&state, "agent enroll state"), (&record, "agent record")] {
            let other = text.replace("type: approle", "type: userpass");
            assert_ne!(&other, text, "{text}");
            let want = format!("{what}: auth.type \"userpass\" is not \"approle\"");
            let got = match what {
                "agent record" => refused(AgentRecord::parse(&other)),
                _ => refused(AgentState::parse(&other)),
            };
            assert_eq!(got, want);
        }
    }

    #[test]
    fn state_and_record_yaml_round_trip() {
        let s = state(&["a", "b"], &["p"], &["r1", "r2"]);
        assert_eq!(AgentState::parse(&s.to_yaml()).unwrap(), s);
        let empty = state(&[], &[], &[]);
        assert_eq!(AgentState::parse(&empty.to_yaml()).unwrap(), empty);
        for source in [SecretSource::Tpm2, SecretSource::Keychain] {
            let r = AgentRecord {
                source,
                bind_cidrs: strings(&["10.0.0.5/32", "fd00::/64"]),
                ..record()
            };
            assert_eq!(AgentRecord::parse(&r.to_yaml()).unwrap(), r);
        }
        for bad in [
            "",
            "- a\n",
            "auth:\n  type: approle\n  mount: m\nrole: r\nlive: []\npending: []\n",
            "auth:\n  type: approle\n  mount: m\nrole: r\nlive: x\npending: []\nretiring: []\n",
            "auth:\n  type: approle\n  mount: m\nrole: r\nlive: [1]\npending: []\nretiring: []\n",
            "auth: [\n",
        ] {
            assert!(
                matches!(AgentState::parse(bad), Err(EnrollError::State(_))),
                "{bad:?}"
            );
        }
        let good = record().to_yaml();
        for bad in [
            good.replace("source: tpm2", "source: plaintext"),
            good.replace("uid: 990", "uid: -1"),
            good.replace("uid: 990", "uid: x"),
            good.replace("role_id:", "role_idx:"),
            String::new(),
        ] {
            assert_ne!(bad, good);
            assert!(
                matches!(AgentRecord::parse(&bad), Err(EnrollError::State(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn host_enrollment_parses_build_daemon_yaml_output_and_takes_vault_from_the_bounds() {
        let op = crate::enroll::Operator {
            uid: 1000,
            gid: 1000,
            name: "ops".into(),
            home: std::path::PathBuf::from("/home/ops"),
        };
        let text = crate::enroll::emit(
            &crate::enroll::build_daemon_yaml(
                None,
                "dev-01",
                "/var/log/maknae/audit.jsonl",
                false,
                true,
                None,
                &op,
            )
            .unwrap(),
        );
        let vault = || "https://v.example:8200".to_string();
        let none = |_: &str| Ok(None);
        assert_eq!(
            parse_host_enrollment(&text, &none, vault()).unwrap(),
            HostEnrollment {
                vault_url: "https://v.example:8200".into(),
                principal_uid: 1000,
                trust_domain: "dev-01".into(),
                agent_socket_path: PathBuf::from(if cfg!(target_os = "macos") {
                    "/usr/local/var/run/maknae-agent/maknaed.sock"
                } else {
                    "/run/maknae-agent/maknaed.sock"
                }),
                prompt_max_bytes: 1_048_576,
            }
        );
        let moved = format!(
            "{text}transport:\n  agent_socket_path: /run/agents/a.sock\n  prompt_max_bytes: 262144\n"
        );
        let got = parse_host_enrollment(&moved, &none, vault()).unwrap();
        assert_eq!(
            (got.agent_socket_path, got.prompt_max_bytes),
            (PathBuf::from("/run/agents/a.sock"), 262_144)
        );
        for bad in [
            text.replace("deployment_id: dev-01", "deployment_id: Dev 01"),
            format!("{text}transport:\n  agent_socket_path: relative.sock\n"),
        ] {
            assert!(
                parse_host_enrollment(&bad, &none, vault()).is_err(),
                "{bad}"
            );
        }
        let no_principal = text.split("principal:").next().unwrap().to_string();
        assert!(!no_principal.contains("uid"));
        for missing in [
            no_principal,
            text.replace("deployment_id:", "deployment_idx:"),
        ] {
            assert!(
                matches!(
                    parse_host_enrollment(&missing, &none, vault()),
                    Err(EnrollError::HostNotEnrolled(_))
                ),
                "{missing}"
            );
        }
    }

    #[test]
    fn an_agent_takes_the_hosts_transport_and_principal_as_maknaed_reads_them() {
        let base = "core:\n  deployment_id: dev-01\nprincipal:\n  name: ops\n  uid: 1000\n\
                    transport:\n  agent_socket_path: /run/base/a.sock\n  prompt_max_bytes: 262144\n";
        let load = |t: &str| maknae_config::load_str(t).unwrap();
        let config_d = |name: &str| -> Result<Option<Value>, EnrollError> {
            Ok(match name {
                "transport" => Some(load("agent_socket_path: /run/site/a.sock\n")),
                "principal" => Some(load("name: site\nuid: 2000\n")),
                _ => None,
            })
        };
        let got = parse_host_enrollment(base, &config_d, "https://v.example:8200".into()).unwrap();
        assert_eq!(got.agent_socket_path, PathBuf::from("/run/site/a.sock"));
        assert_eq!(
            got.prompt_max_bytes,
            maknae_config::TransportConfig::default().prompt_max_bytes
        );
        assert_eq!(got.principal_uid, 2000);
        let refused = |_: &str| -> Result<Option<Value>, EnrollError> {
            Err(EnrollError::State("config.d refused".into()))
        };
        let e = parse_host_enrollment(base, &refused, "https://v.example:8200".into())
            .unwrap_err()
            .to_string();
        assert!(e.contains("config.d refused"), "{e}");
    }

    #[test]
    fn a_kept_output_bound_the_new_window_cannot_hold_is_refused_naming_the_flag() {
        let bounds = maknae_config::EgressBounds {
            call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
            kv_mount: "maknae-kv".into(),
            user_prefix: "maknae/users".into(),
            agent_prefix: Some("maknae/agents".into()),
            vault_url: "https://vault.example:8200".into(),
        };
        let mut prior = client_config();
        prior.provider.output_tokens = Some(120_000);
        let mut args = parse_args(&[]).unwrap();
        args.context_tokens = Some(64_000);
        let e = client_plan(&bounds, &args, Some(&prior))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("--output-tokens") && e.contains("agent.yaml"),
            "{e}"
        );
        let args = parse_args(&["--output-tokens", "16000"]).unwrap();
        assert_eq!(
            client_plan(&bounds, &args, Some(&prior))
                .unwrap()
                .provider
                .output_tokens,
            Some(16_000)
        );
        let args = parse_args(&["--output-tokens", "125000"]).unwrap();
        let e = client_plan(&bounds, &args, None).unwrap_err().to_string();
        assert!(e.contains("--output-tokens"), "{e}");
        let mut tiny = parse_args(&[]).unwrap();
        tiny.context_tokens = Some(3_000);
        assert!(client_plan(&bounds, &tiny, None).is_err());
        prior.provider.output_tokens = Some(128_000 - 3_713);
        assert!(client_plan(&bounds, &parse_args(&[]).unwrap(), Some(&prior)).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_seal_names_the_agent_credential() {
        let id = AgentId::parse("hobi").unwrap();
        let p = cred_path(&id);
        let (bin, argv) = crate::enroll::seal_argv(
            maknae_vault::agent_enroll::AGENT_CREDENTIAL_NAME,
            p.to_str().unwrap(),
        );
        assert_eq!(bin, maknae_io::program::Program::SystemdCreds);
        assert_eq!(
            argv,
            [
                "encrypt",
                "--with-key=tpm2",
                "--name=maknae-agent-secret-id",
                "-",
                "/etc/maknae/private/agent-hobi-secret-id.cred"
            ]
        );
    }

    #[test]
    fn agent_paths_never_name_maknaeds_artifacts() {
        let id = AgentId::parse("hobi").unwrap();
        for p in [state_path(&id), record_path(&id)] {
            let s = p.to_string_lossy().into_owned();
            assert!(
                s.contains("hobi")
                    && !s.ends_with("/enroll-state.yaml")
                    && !s.ends_with("/maknae.yaml"),
                "{s}"
            );
        }
        assert_eq!(
            state_path(&id),
            std::path::Path::new("/etc/maknae/private/agent-hobi-enroll-state.yaml")
        );
    }

    #[test]
    fn the_record_lands_in_the_agents_own_directory() {
        let id = AgentId::parse("hobi").unwrap();
        assert_eq!(
            record_path(&id),
            std::path::Path::new("/etc/maknae/agents/hobi/enrollment.yaml")
        );
    }

    #[test]
    fn the_record_round_trips_its_role() {
        let id = AgentId::parse("hobi").unwrap();
        let role = AgentRole::User;
        let r = AgentRecord { role, ..record() };
        let yaml = r.to_yaml();
        assert!(yaml.contains(&format!("role: {}", role.key())), "{yaml}");
        assert_eq!(AgentRecord::parse(&yaml).unwrap(), r);
        let enrolled = maknae_config::parse_agent_enrollment(&id, &yaml).unwrap();
        assert_eq!((enrolled.role, enrolled.uid), (role, 990));
        let admin = record().to_yaml().replace("role: user", "role: admin");
        assert!(matches!(
            AgentRecord::parse(&admin),
            Err(EnrollError::State(_))
        ));
        let missing = record().to_yaml().replace("role: user\n", "");
        assert!(matches!(
            AgentRecord::parse(&missing),
            Err(EnrollError::State(_))
        ));
    }

    #[derive(clap::Parser, Debug)]
    struct Cli {
        #[command(flatten)]
        agent: AgentArgs,
    }

    fn parse_args(extra: &[&str]) -> Result<AgentArgs, clap::Error> {
        use clap::Parser;
        let base = [
            "maknae",
            "hobi",
            "--account",
            "hobi-svc",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000",
        ];
        Cli::try_parse_from(base.iter().chain(extra)).map(|c| c.agent)
    }

    #[test]
    fn role_is_not_an_enroll_flag() {
        for role in ["user", "admin", "guest"] {
            assert!(parse_args(&["--role", role]).is_err(), "{role}");
        }
    }

    #[test]
    fn the_provider_flags_are_required_and_persona_is_admin_or_self() {
        use clap::Parser;
        let full = [
            "maknae",
            "hobi",
            "--account",
            "hobi-svc",
            "--bind-cidr",
            "10.0.0.5",
            "--provider",
            "openai",
            "--model",
            "gpt-5.6",
            "--key-subpath",
            "openai/hobi",
            "--key-field",
            "api_key",
            "--context-tokens",
            "128000",
        ];
        assert!(Cli::try_parse_from(full).is_ok());
        for flag in [
            "--provider",
            "--model",
            "--key-subpath",
            "--key-field",
            "--context-tokens",
        ] {
            let at = full.iter().position(|a| *a == flag).unwrap();
            let without: Vec<&str> = full
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != at && *i != at + 1)
                .map(|(_, a)| *a)
                .collect();
            assert!(Cli::try_parse_from(without).is_err(), "{flag}");
        }
        assert!(parse_args(&["--persona", "root"]).is_err());
        assert!(parse_args(&["--context-tokens", "-1"]).is_err());
    }

    #[test]
    fn refresh_access_needs_only_the_id_and_takes_nothing_else() {
        use clap::Parser;
        let got = Cli::try_parse_from(["maknae", "hobi", "--refresh-access"]).unwrap();
        assert!(got.agent.refresh_access);
        assert_eq!(got.agent.account, None);
        assert!(got.agent.bind_cidr.is_empty());
        assert!(Cli::try_parse_from(["maknae", "--refresh-access"]).is_err());
        for extra in [
            &["--account", "hobi-svc"][..],
            &["--bind-cidr", "10.0.0.5"],
            &["--provider", "openai"],
            &["--model", "m"],
            &["--key-subpath", "k"],
            &["--key-field", "f"],
            &["--context-tokens", "1"],
            &["--output-tokens", "1"],
            &["--persona", "self"],
            &["--rotate"],
            &["--token-file", "/t"],
            &["--approle-mount", "m"],
        ] {
            let argv: Vec<&str> = ["maknae", "hobi", "--refresh-access"]
                .into_iter()
                .chain(extra.iter().copied())
                .collect();
            assert!(Cli::try_parse_from(argv).is_err(), "{extra:?}");
        }
        assert!(Cli::try_parse_from(["maknae", "hobi"]).is_err());
        assert!(parse_args(&["--refresh-access"]).is_err());
    }

    fn account(groups: &[u32]) -> maknae_io::HostAccount {
        maknae_io::HostAccount {
            uid: 990,
            name: "hobi-svc".into(),
            primary_gid: 990,
            shell: "/usr/sbin/nologin".into(),
            dir: "/var/empty".into(),
            named_groups: groups.to_vec(),
        }
    }

    const AGENTS_GID: u32 = 960;

    fn admit(
        acct: maknae_io::HostAccount,
        agents_gid: Option<u32>,
        bindings: &maknae_config::Bindings,
    ) -> Result<u32, EnrollError> {
        admit_aliased(acct, agents_gid, bindings, &BTreeMap::new())
    }

    fn admit_aliased(
        acct: maknae_io::HostAccount,
        agents_gid: Option<u32>,
        bindings: &maknae_config::Bindings,
        uid_of: &BTreeMap<String, u32>,
    ) -> Result<u32, EnrollError> {
        let daemons = maknae_io::DaemonFacts {
            uids: vec![970, 971],
            gids: vec![970, 971],
        };
        admit_account(
            "hobi-svc",
            &AgentId::parse("hobi").unwrap(),
            Some(acct),
            &HostAccounts {
                maknae_gid: Some(950),
                principal_uid: 1000,
                daemons: &daemons,
                other_agents: &[],
            },
            agents_gid,
            bindings,
            uid_of,
        )
    }

    fn recorded() -> agent_access::Account {
        agent_access::Account {
            name: "hobi-svc".into(),
            uid: 990,
        }
    }

    fn refresh_admit(acct: Option<maknae_io::HostAccount>) -> Result<u32, EnrollError> {
        let daemons = maknae_io::DaemonFacts {
            uids: vec![970, 971],
            gids: vec![970, 971],
        };
        admit_account(
            "hobi-svc",
            &hobi_id(),
            acct,
            &HostAccounts {
                maknae_gid: Some(950),
                principal_uid: 1000,
                daemons: &daemons,
                other_agents: &[("suga".to_string(), 995)],
            },
            Some(AGENTS_GID),
            &maknae_config::Bindings::absent(),
            &BTreeMap::new(),
        )
    }

    #[test]
    fn refresh_readmits_the_enrolled_identity() {
        let got = readmitted(
            &hobi_id(),
            &recorded(),
            refresh_admit(Some(account(&[990, AGENTS_GID]))),
        );
        assert_eq!(got.unwrap(), recorded());
    }

    #[test]
    fn refresh_refuses_an_account_that_is_gone() {
        let e = readmitted(&hobi_id(), &recorded(), refresh_admit(None)).unwrap_err();
        assert!(e.to_string().contains("no account named hobi-svc"), "{e}");
    }

    #[test]
    fn refresh_refuses_a_name_now_on_another_uid() {
        let mut moved = account(&[991, AGENTS_GID]);
        moved.uid = 991;
        let e = readmitted(&hobi_id(), &recorded(), refresh_admit(Some(moved))).unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentIdentityChanged { agent, account, recorded: 990, current: 991 }
                if agent == "hobi" && account == "hobi-svc"),
            "{e:?}"
        );
        assert_eq!(
            e.to_string(),
            "agent hobi was enrolled for account hobi-svc with uid 990, but hobi-svc now has uid 991; nothing was granted. Restore the account, or remove the agent and enroll it again"
        );
    }

    #[test]
    fn refresh_refuses_a_recorded_uid_now_under_another_name() {
        let mut other = account(&[990, AGENTS_GID]);
        other.name = "intruder".into();
        let e = readmitted(&hobi_id(), &recorded(), refresh_admit(Some(other))).unwrap_err();
        assert!(
            e.to_string()
                .contains("shares uid 990 with account intruder"),
            "{e}"
        );
    }

    #[test]
    fn refresh_refuses_an_account_that_left_the_agent_group() {
        let e = readmitted(
            &hobi_id(),
            &recorded(),
            refresh_admit(Some(account(&[990]))),
        )
        .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentNotInAgentGroup { .. }),
            "{e:?}"
        );
    }

    #[test]
    fn refresh_refuses_a_uid_another_agent_holds() {
        let mut taken = account(&[995, AGENTS_GID]);
        taken.uid = 995;
        let e = readmitted(&hobi_id(), &recorded(), refresh_admit(Some(taken))).unwrap_err();
        assert!(
            e.to_string().contains("already enrolled for agent suga"),
            "{e}"
        );
    }

    #[test]
    fn an_account_a_uid_alias_binds_to_admin_is_refused() {
        let b = maknae_config::parse_bindings(
            "schema_version: 1\nbindings:\n  admin: [\"hobi-alt\"]\n",
        )
        .unwrap();
        let alias = BTreeMap::from([("hobi-alt".to_string(), 990)]);
        let e =
            admit_aliased(account(&[990, AGENTS_GID]), Some(AGENTS_GID), &b, &alias).unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentBound { account, role, .. }
                if account == "hobi-svc" && *role == "admin"),
            "{e:?}"
        );
    }

    fn bound(role: &str) -> maknae_config::Bindings {
        maknae_config::parse_bindings(&format!(
            "schema_version: 1\nbindings:\n  {role}: [\"hobi-svc\"]\n"
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn an_account_bound_in_bindings_is_refused_before_vault() {
        for role in ["admin", "user", "guest"] {
            let fake = Fake::default();
            let built = Cell::new(false);
            let got = admit_then_enroll(
                || {
                    admit(account(&[990, AGENTS_GID]), Some(AGENTS_GID), &bound(role)).map(|uid| {
                        agent_unit::ServiceAccount {
                            name: "hobi-svc".into(),
                            uid,
                            gid: 990,
                            home: "/home/hobi-svc".into(),
                        }
                    })
                },
                || async {
                    built.set(true);
                    Ok(&fake)
                },
                plan(false),
                &host(),
                None,
                AgentState::default(),
            )
            .await;
            assert!(
                matches!(&got, Err(EnrollError::AgentBound { agent, account, role: r })
                    if agent == "hobi" && account == "hobi-svc" && *r == role),
                "{role}: {got:?}"
            );
            assert!(!built.get(), "{role}: the Vault client was built");
            assert!(fake.log().is_empty(), "{role}: {:?}", fake.log());
        }
    }

    #[test]
    fn an_account_outside_the_agent_group_is_refused_with_the_command() {
        let none = maknae_config::Bindings::absent();
        let command = if cfg!(target_os = "macos") {
            "dseditgroup -o edit -a hobi-svc -t user maknae-agents"
        } else {
            "usermod -aG maknae-agents hobi-svc"
        };
        for (groups, gid) in [
            (vec![990], Some(AGENTS_GID)),
            (vec![990, 5], Some(AGENTS_GID)),
        ] {
            let e = admit(account(&groups), gid, &none).unwrap_err();
            assert!(
                matches!(&e, EnrollError::AgentNotInAgentGroup { account, group }
                    if account == "hobi-svc" && *group == "maknae-agents"),
                "{e:?}"
            );
            assert!(e.to_string().contains(command), "{e}");
        }
        assert_eq!(
            admit(account(&[990, AGENTS_GID]), Some(AGENTS_GID), &none).unwrap(),
            990
        );
    }

    #[tokio::test]
    async fn re_enrollment_re_enables_a_disabled_entity() {
        let fake = Fake::default().with_entity(Some(healthy(true)));
        let (r, s) = prior(&["a"], &[], &[]);
        enroll_agent(&fake, &plan(true), &host(), Some(&r), s)
            .await
            .unwrap();
        assert_eq!(
            fake.log()[fake.log().len() - 5..],
            strings(&[
                "set_entity_disabled maknae-agent-hobi false",
                "grant hobi hobi-svc:990",
                "seal_key hobi false",
                "identity hobi",
                "start hobi 990:991 /home/hobi-svc",
            ])[..]
        );
    }

    #[tokio::test]
    async fn an_enabled_entity_is_left_alone() {
        let fake = Fake::default();
        first(&fake).await.unwrap();
        assert!(!fake.log().iter().any(|l| l.starts_with("set_entity")));
    }

    #[tokio::test]
    async fn a_missing_entity_refuses_before_minting_anything() {
        let other_role = entity_facts(false, &[(ENTITY_MOUNT, "another-role-id")]);
        let other_mount = entity_facts(false, &[("auth/other/", ROLE_ID)]);
        for entity in [
            None,
            Some(entity_facts(false, &[])),
            Some(other_mount),
            Some(other_role),
        ] {
            let fake = Fake::default().with_entity(entity);
            let e = rotate(&fake, &["a"], &[], &[]).await.unwrap_err();
            assert!(
                matches!(&e, EnrollError::AgentEntityMissing { agent, entity, mount, .. }
                    if agent == "hobi" && entity == "maknae-agent-hobi" && mount == MOUNT),
                "{e:?}"
            );
            assert!(e.to_string().contains("create the AppRole role"), "{e}");
            assert_eq!(
                fake.log(),
                strings(&["read_role_id", "entity maknae-agent-hobi"])
            );
        }
    }

    #[tokio::test]
    async fn an_entity_read_error_refuses_before_minting_anything() {
        let fake = Fake::failing(&["entity"]);
        assert!(first(&fake).await.is_err());
        assert_eq!(
            fake.log(),
            strings(&["read_role_id", "entity maknae-agent-hobi"])
        );
    }

    #[tokio::test]
    async fn a_disabled_entity_stays_disabled_while_old_secret_ids_survive() {
        let fake = Fake::failing(&["destroy:b"]).with_entity(Some(healthy(true)));
        let e = rotate(&fake, &["a", "b"], &[], &[]).await.unwrap_err();
        assert!(matches!(&e, EnrollError::AgentRetireFailed { .. }), "{e:?}");
        assert!(e.to_string().contains("stays disabled"), "{e}");
        assert!(!fake.log().iter().any(|l| l.starts_with("set_entity")));
    }

    #[tokio::test]
    async fn the_refusal_for_a_missing_group_names_the_group_not_usermod() {
        let none = maknae_config::Bindings::absent();
        let e = admit(account(&[990]), None, &none).unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentGroupMissing { group } if *group == "maknae-agents"),
            "{e:?}"
        );
        let text = e.to_string();
        assert!(
            text.contains("does not exist") && !text.contains("usermod"),
            "{text}"
        );
    }

    #[test]
    fn render_sizes_its_buffer_before_writing() {
        let out = render(format_args!("{} {:?}", "abc", "d"));
        assert_eq!(out.as_str(), "abc \"d\"");
        assert_eq!(out.capacity(), out.len());
    }

    #[test]
    fn a_seal_error_never_carries_the_secret() {
        let secret = MaknaeSecret::new(Zeroizing::new(SENTINEL.to_string())).unwrap();
        type Keeps = fn(&EnrollError) -> bool;
        #[allow(unused_mut)]
        let mut leaked: Vec<(EnrollError, Keeps)> = vec![
            (
                EnrollError::Command {
                    program: "systemd-creds encrypt".into(),
                    detail: format!("bad input: {SENTINEL} echoed"),
                },
                |e| matches!(e, EnrollError::Command { .. }),
            ),
            (
                EnrollError::Command {
                    program: format!("run {SENTINEL}"),
                    detail: "exit 1".into(),
                },
                |e| matches!(e, EnrollError::Command { .. }),
            ),
            (EnrollError::Owner(format!("x{SENTINEL}x")), |e| {
                matches!(e, EnrollError::Owner(_))
            }),
            (EnrollError::State(SENTINEL.into()), |e| {
                matches!(e, EnrollError::State(_))
            }),
            (
                EnrollError::Io {
                    path: std::path::PathBuf::from("/p"),
                    source: format!("{SENTINEL} {SENTINEL}"),
                },
                |e| matches!(e, EnrollError::Io { .. }),
            ),
            (
                EnrollError::HrotUnavailable {
                    detail: SENTINEL.into(),
                },
                |e| matches!(e, EnrollError::HrotUnavailable { .. }),
            ),
            (
                EnrollError::Vault(maknae_vault::VaultError::Operator(format!("op {SENTINEL}"))),
                |e| matches!(e, EnrollError::State(_)),
            ),
        ];
        #[cfg(target_os = "macos")]
        leaked.extend([
            (
                EnrollError::Keychain {
                    op: "add",
                    detail: SENTINEL.into(),
                },
                (|e| matches!(e, EnrollError::Keychain { .. })) as Keeps,
            ),
            (
                EnrollError::NotDeveloperIdSigned {
                    binary: "/b".into(),
                    reason: SENTINEL.into(),
                },
                |e| matches!(e, EnrollError::NotDeveloperIdSigned { .. }),
            ),
            (
                EnrollError::NotRootInstalled {
                    path: "/p".into(),
                    detail: SENTINEL.into(),
                },
                |e| matches!(e, EnrollError::NotRootInstalled { .. }),
            ),
        ]);
        let filter = secret_filter(&secret);
        for (e, keeps) in leaked {
            let scrubbed = redact_error(e, &filter);
            let shown = format!("{scrubbed} {scrubbed:?}");
            assert!(!shown.contains(SENTINEL), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
            assert!(keeps(&scrubbed), "{scrubbed:?}");
        }
        let clean = redact_error(
            EnrollError::Command {
                program: "security".into(),
                detail: "exit 1".into(),
            },
            &filter,
        );
        assert!(matches!(
            clean,
            EnrollError::Command { ref detail, .. } if detail == "exit 1"
        ));
    }

    #[test]
    fn a_filter_that_cannot_cover_the_secret_withholds_the_whole_error() {
        let mk = || EnrollError::Command {
            program: "security".into(),
            detail: format!("echoed {SENTINEL}"),
        };
        let withheld = |f: &Result<ValueFilter, FilterError>| matches!(redact_error(mk(), f), EnrollError::State(m) if m == WITHHELD);
        let secret = MaknaeSecret::new(Zeroizing::new(SENTINEL.to_string())).unwrap();
        assert!(!withheld(&secret_filter(&secret)));
        assert!(withheld(&Err(FilterError::TooManyValues)));
        assert!(withheld(&ValueFilter::builder().build()));
        let short = MaknaeSecret::new(Zeroizing::new("short".to_string())).unwrap();
        let skipped = ValueFilter::builder()
            .secret("a", &secret)
            .secret("b", &short)
            .build();
        assert!(skipped
            .as_ref()
            .is_ok_and(|f| !f.is_empty() && f.skipped() == 1));
        assert!(withheld(&skipped));
    }

    #[test]
    fn a_collapsed_error_whose_debug_rebuilds_the_secret_is_withheld() {
        let value = r#"xxxxxxxx\"yyyyyyyy"#;
        let secret = MaknaeSecret::new(Zeroizing::new(value.to_string())).unwrap();
        let filter = secret_filter(&secret);
        let e = redact_error(EnrollError::Owner("xxxxxxxx\"yyyyyyyy".into()), &filter);
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(value), "{shown}");
        assert!(matches!(e, EnrollError::State(m) if m == WITHHELD));
    }

    #[test]
    fn a_short_secret_id_withholds_the_error() {
        let short = MaknaeSecret::new(Zeroizing::new("tiny".to_string())).unwrap();
        let e = redact_error(EnrollError::Owner("tiny".into()), &secret_filter(&short));
        assert!(matches!(e, EnrollError::State(m) if m == WITHHELD));
    }

    pub(crate) struct Scratch(PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn scratch_anchor(tag: &str) -> (Scratch, maknae_io::Anchor) {
        let d = std::env::temp_dir().join(format!("maknae-agent-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let anchor = maknae_io::open_anchor(
            &d,
            AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            StrategyPref::Auto,
        )
        .unwrap();
        (Scratch(d), anchor)
    }

    pub(crate) fn unreachable_vault(tag: &str, private: maknae_io::Anchor) -> RealVault {
        RealVault {
            client: super::super::tests::operator_client_at(tag, "https://127.0.0.1:1"),
            private,
        }
    }

    fn hobi_id() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    fn running_as_root() -> bool {
        nix::unistd::geteuid().is_root()
    }

    fn real_ops(tag: &str) -> ([Scratch; 2], RealAgentOps) {
        let (scratch, ops, _) = real_ops_with(tag);
        (scratch, ops)
    }

    fn real_ops_with(
        tag: &str,
    ) -> (
        [Scratch; 2],
        RealAgentOps,
        std::rc::Rc<agent_access::tests::FakeHost>,
    ) {
        let (d, agents) = scratch_anchor(&format!("{tag}-agents"));
        let (p, private) = scratch_anchor(&format!("{tag}-private"));
        let host = std::rc::Rc::new(agent_access::tests::FakeHost::default());
        let ops = RealAgentOps {
            vault: unreachable_vault(tag, private),
            agents,
            root: d.to_path_buf(),
            runner: Box::new(host.clone()),
            #[cfg(not(target_os = "macos"))]
            facts: Box::new(agent_fence::tests::FakeFacts::default()),
            daemon_gid: nix::unistd::getegid().as_raw(),
            resolver: artifact_write::RealOwnerResolver {
                operator_uid: nix::unistd::geteuid().as_raw(),
                operator_gid: nix::unistd::getegid().as_raw(),
            },
            keys: crate::first_start::Layout {
                prefix: d.join("host"),
                home: maknae_vault::SealPubHome::RedHat,
                macos: false,
                owner: nix::unistd::geteuid().as_raw(),
                resolver: &crate::first_start::tests::Noop,
            },
            #[cfg(not(target_os = "macos"))]
            verbose: false,
            #[cfg(target_os = "macos")]
            team: String::new(),
        };
        ([d, p], ops, host)
    }

    #[tokio::test]
    async fn every_vault_call_reports_an_unreachable_vault() {
        let (_scratch, ops) = real_ops("vault-down");
        fn refused<T>(r: Result<T, EnrollError>) {
            let e = r.err();
            assert!(matches!(e, Some(EnrollError::Vault(_))), "{e:?}");
        }
        refused(ops.read_role_id(MOUNT, ROLE).await);
        refused(ops.find_role_id(MOUNT, ROLE).await);
        refused(ops.destroy(MOUNT, ROLE, "accessor-1").await);
        refused(ops.list_accessors(MOUNT, ROLE).await);
        refused(ops.entity("maknae-agent-hobi").await);
        refused(ops.set_entity_disabled("maknae-agent-hobi", true).await);
        let cidrs = BindCidrs::parse(&["10.0.0.5".to_string()]).unwrap();
        refused(ops.mint(MOUNT, ROLE, &cidrs).await);
    }

    #[test]
    fn write_state_publishes_a_root_owned_0600_file_or_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let (d, private) = scratch_anchor("write-state");
        let vault = unreachable_vault("write-state", private);
        let s = state(&["a"], &["p"], &[]);
        let got = vault.write_state(&hobi_id(), &s);
        let path = d.join(state_file(&hobi_id()));
        if running_as_root() {
            got.unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert_eq!(AgentState::parse(&text).unwrap(), s);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        } else {
            assert!(matches!(&got, Err(EnrollError::Io { .. })), "{got:?}");
            assert!(!path.exists());
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn off_root_the_host_start_is_refused_at_its_first_drop_in_and_runs_nothing() {
        if running_as_root() {
            return;
        }
        let r = super::super::agent_fence::tests::Nft::serving(String::new());
        let account = agent_unit::ServiceAccount {
            name: "hobi-svc".into(),
            uid: 990,
            gid: 991,
            home: "/home/hobi-svc".into(),
        };
        let e = start_instance(
            &r,
            &hobi_id(),
            &account,
            &super::super::agent_fence::tests::inputs(),
        )
        .unwrap_err();
        assert!(matches!(e, EnrollError::Io { .. }), "{e:?}");
        assert!(r.log.borrow().is_empty());
    }

    #[cfg(not(target_os = "macos"))]
    fn started_in(
        tag: &str,
        helper: agent_unit::HelperUnit,
        seed: impl FnOnce(&Path),
    ) -> (Scratch, Vec<String>) {
        use super::super::agent_fence::tests::{inputs, listing, Nft};
        let (dir, units) = scratch_anchor(tag);
        seed(&dir);
        let r = Nft::serving(listing(&inputs()));
        let account = agent_unit::ServiceAccount {
            name: "hobi-svc".into(),
            uid: 990,
            gid: 991,
            home: "/home/hobi-svc".into(),
        };
        let root = dir.to_path_buf();
        start_instance_in(
            &r,
            &hobi_id(),
            &account,
            &inputs(),
            UnitHost {
                units: &units,
                units_owner: nix::unistd::geteuid().as_raw(),
                helper,
                tunables: None,
                write: &mut |d, f, t| {
                    r.log.borrow_mut().push(format!("write {d}/{f}"));
                    std::fs::create_dir_all(root.join(d)).unwrap();
                    std::fs::write(root.join(d).join(f), t).unwrap();
                    Ok(())
                },
            },
        )
        .unwrap();
        let log = r.log.borrow().clone();
        (dir, log)
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn starting_an_instance_writes_every_drop_in_before_daemon_reload() {
        let stale = agent_fence::user_drop_in_dir(610);
        let (dir, log) = started_in("start-launch", agent_unit::HelperUnit::Rootless, |d| {
            std::fs::create_dir(d.join(&stale)).unwrap();
            std::fs::write(
                d.join(&stale)
                    .join(agent_fence::user_drop_in_file(&hobi_id())),
                "",
            )
            .unwrap();
        });
        assert!(!dir.join(&stale).exists());
        let fence = super::super::agent_fence::tests::inputs();
        let account = agent_unit::ServiceAccount {
            name: "hobi-svc".into(),
            uid: 990,
            gid: 991,
            home: "/home/hobi-svc".into(),
        };
        for (d, f, text) in [
            (
                agent_fence::drop_in_dir(&hobi_id()),
                agent_fence::RULES_FILE.to_string(),
                maknae_config::unit_drop_in(&fence),
            ),
            (
                agent_fence::user_drop_in_dir(990),
                agent_fence::user_drop_in_file(&hobi_id()),
                maknae_config::user_manager_drop_in(&hobi_id()),
            ),
            (
                agent_unit::drop_in_dir(&hobi_id()),
                agent_unit::DROP_IN_FILE.to_string(),
                agent_unit::drop_in(&hobi_id(), &account),
            ),
            (
                agent_unit::drop_in_dir(&hobi_id()),
                agent_unit::LAUNCH_DROP_IN_FILE.to_string(),
                agent_unit::agent_wants_launch(990),
            ),
            (
                agent_unit::launch_drop_in_dir(990),
                agent_unit::HELPER_DROP_IN_FILE.to_string(),
                agent_unit::launch_binds_agent(&hobi_id(), &account.home),
            ),
        ] {
            assert_eq!(
                std::fs::read_to_string(dir.join(&d).join(&f)).unwrap(),
                text,
                "{d}/{f}"
            );
        }
        let reload = log
            .iter()
            .position(|l| l == "/usr/bin/systemctl daemon-reload")
            .unwrap();
        assert_eq!(reload, 5, "{log:?}");
        assert!(log[..5].iter().all(|l| l.starts_with("write ")), "{log:?}");
        assert!(log.contains(
            &"/usr/bin/systemctl reset-failed maknae-agent@hobi.service maknae-launch@990.service"
                .to_string()
        ));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn starting_an_instance_under_a_new_uid_stops_the_old_helper() {
        let seed = |d: &Path| {
            let dir = d.join(agent_unit::launch_drop_in_dir(980));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join(agent_unit::HELPER_DROP_IN_FILE),
                agent_unit::launch_binds_agent(&hobi_id(), "/home/hobi"),
            )
            .unwrap();
        };
        let (dir, log) = started_in("start-stale", agent_unit::HelperUnit::Rootless, seed);
        assert!(!dir.join(agent_unit::launch_drop_in_dir(980)).exists());
        let stops: Vec<&String> = log.iter().filter(|l| l.contains(" stop ")).collect();
        assert_eq!(stops, ["/usr/bin/systemctl stop maknae-launch@980.service"]);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn starting_an_instance_without_the_launch_package_removes_both_launch_drop_ins() {
        let seed = |d: &Path| {
            for (dir, file, text) in [
                (
                    agent_unit::drop_in_dir(&hobi_id()),
                    agent_unit::LAUNCH_DROP_IN_FILE,
                    agent_unit::agent_wants_launch(990),
                ),
                (
                    agent_unit::launch_drop_in_dir(990),
                    agent_unit::HELPER_DROP_IN_FILE,
                    agent_unit::launch_binds_agent(&hobi_id(), "/home/hobi"),
                ),
            ] {
                std::fs::create_dir_all(d.join(&dir)).unwrap();
                std::fs::write(d.join(&dir).join(file), text).unwrap();
            }
        };
        let (dir, log) = started_in("start-nolaunch", agent_unit::HelperUnit::Absent, seed);
        let agent_dir = dir.join(agent_unit::drop_in_dir(&hobi_id()));
        assert!(!agent_dir.join(agent_unit::LAUNCH_DROP_IN_FILE).exists());
        assert!(agent_dir.join(agent_unit::DROP_IN_FILE).exists());
        assert!(!dir.join(agent_unit::launch_drop_in_dir(990)).exists());
        assert!(
            log.contains(&"/usr/bin/systemctl reset-failed maknae-agent@hobi.service".to_string())
        );
        assert!(!log.iter().any(|l| l.contains("maknae-launch@")), "{log:?}");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn starting_an_instance_on_a_rootful_host_starts_no_helper_and_stops_the_bound_one() {
        let seed = |d: &Path| {
            for (dir, file, text) in [
                (
                    agent_unit::drop_in_dir(&hobi_id()),
                    agent_unit::LAUNCH_DROP_IN_FILE,
                    agent_unit::agent_wants_launch(990),
                ),
                (
                    agent_unit::launch_drop_in_dir(990),
                    agent_unit::HELPER_DROP_IN_FILE,
                    agent_unit::launch_binds_agent(&hobi_id(), "/home/hobi"),
                ),
            ] {
                std::fs::create_dir_all(d.join(&dir)).unwrap();
                std::fs::write(d.join(&dir).join(file), text).unwrap();
            }
        };
        let (dir, log) = started_in("start-rootful", agent_unit::HelperUnit::Rootful, seed);
        let agent_dir = dir.join(agent_unit::drop_in_dir(&hobi_id()));
        assert!(!agent_dir.join(agent_unit::LAUNCH_DROP_IN_FILE).exists());
        assert!(agent_dir.join(agent_unit::DROP_IN_FILE).exists());
        assert!(!dir.join(agent_unit::launch_drop_in_dir(990)).exists());
        assert!(
            !log.iter().any(|l| l.contains("write maknae-launch@")),
            "{log:?}"
        );
        let stops: Vec<&String> = log.iter().filter(|l| l.contains(" stop ")).collect();
        assert_eq!(stops, ["/usr/bin/systemctl stop maknae-launch@990.service"]);
        assert!(
            log.contains(&"/usr/bin/systemctl reset-failed maknae-agent@hobi.service".to_string()),
            "{log:?}"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_unit_drop_in_is_written_with_its_text_root_owned_0644_or_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (d, _units) = scratch_anchor("unit-drop-in");
        let text = maknae_config::user_manager_drop_in(&hobi_id());
        let got = write_unit_drop_in(&d, "user@990.service.d", "maknae-fence-hobi.conf", &text);
        let path = d.join("user@990.service.d/maknae-fence-hobi.conf");
        if running_as_root() {
            got.unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o644);
            assert_eq!(std::os::unix::fs::MetadataExt::uid(&meta), 0);
        } else {
            assert!(got.is_err(), "{got:?}");
            assert!(!path.exists());
        }
    }

    #[test]
    fn write_record_off_root_is_refused_and_writes_nothing() {
        if running_as_root() {
            return;
        }
        let ([d, _], ops) = real_ops("write-record");
        let got = ops.write_record(&record());
        assert!(got.is_err(), "{got:?}");
        assert!(!d.join("hobi").exists());
    }

    fn current_owner() -> FileOwner {
        FileOwner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        }
    }

    #[test]
    fn refresh_access_writes_the_uid_into_a_state_without_one() {
        let mut uidless = state(&["a"], &[], &[]);
        uidless.uid = None;
        let mut wrote = Vec::new();
        keep_fence_uid(uidless.clone(), 990, |s| {
            wrote.push(s.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            wrote,
            [AgentState {
                uid: Some(990),
                ..uidless
            }]
        );
    }

    #[test]
    fn refresh_access_never_rewrites_a_recorded_uid_or_creates_a_state() {
        let mut other = state(&["a"], &[], &[]);
        other.uid = Some(5);
        for kept in [state(&["a"], &[], &[]), other, AgentState::default()] {
            keep_fence_uid(kept.clone(), 990, |s| panic!("wrote {s:?} over {kept:?}")).unwrap();
        }
    }

    #[test]
    fn a_failed_uid_write_fails_the_refresh() {
        let mut uidless = state(&["a"], &[], &[]);
        uidless.uid = None;
        let e = keep_fence_uid(uidless, 990, |_| Err(EnrollError::State("refused".into())))
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "refused"),
            "{e:?}"
        );
    }

    #[test]
    fn refresh_access_keeps_the_uid_before_it_starts_the_agent() {
        let src = include_str!("agent.rs");
        let body = &src[src.find("async fn run_refresh_access(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let gather = body.find("refresh_fence(").unwrap();
        let keep = body.find("keep_fence_uid(").unwrap();
        let start = body.find("refresh_and_restart(").unwrap();
        assert!(gather < keep && keep < start, "{gather} {keep} {start}");
        assert_eq!(body.matches("keep_fence_uid(").count(), 1);
    }

    #[test]
    fn refresh_access_gathers_the_fence_before_it_writes_anything() {
        let src = include_str!("agent.rs");
        let body = &src[src.find("async fn run_refresh_access(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let gather = body.find("refresh_fence(").unwrap();
        for later in [
            "check_units(",
            "check_seal_key(",
            "check_identity_keys(",
            "keep_fence_uid(",
            "write_starter_policy(",
            "place_seal_key(",
            "place_identity_keys(",
            "refresh_and_restart(",
        ] {
            assert!(gather < body.find(later).unwrap(), "{later}");
        }
        assert_eq!(body.matches("refresh_fence(").count(), 1);
    }

    #[test]
    fn the_real_host_check_reads_what_the_start_reads() {
        let src = include_str!("agent.rs");
        let ops = &src[src.find("impl AgentOps for RealAgentOps {").unwrap()..];
        let body = &ops[ops.find("async fn check_host(").unwrap()..];
        let body = &body[..body.find("\n    }\n").unwrap()];
        for check in ["check_units()?", "check_seal_key(", "check_identity_keys("] {
            assert_eq!(body.matches(check).count(), 1, "{check}: {body}");
        }
        let units = &src[src
            .find("fn check_units() -> Result<(), EnrollError> {")
            .unwrap()..];
        assert!(units.starts_with(
            "fn check_units() -> Result<(), EnrollError> {\n    unit_inputs().map(drop)\n}"
        ));
        let start = &src[src.find("fn start_instance(").unwrap()..];
        let start = &start[..start.find("\n}\n").unwrap()];
        assert_eq!(start.matches("unit_inputs()?").count(), 1, "{start}");
    }

    #[test]
    fn refresh_access_checks_every_key_before_it_writes_and_places_both_before_the_restart() {
        let src = include_str!("agent.rs");
        let body = &src[src.find("async fn run_refresh_access(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let at = |call: &str| {
            assert_eq!(body.matches(call).count(), 1, "{call}");
            body.find(call).unwrap()
        };
        for check in [
            "refreshable(",
            "check_units(",
            "check_seal_key(",
            "check_identity_keys(",
        ] {
            assert!(at(check) < at("keep_fence_uid("), "{check}");
        }
        assert!(at("place_seal_key(") < at("place_identity_keys("));
        assert!(at("place_identity_keys(") < at("refresh_and_restart("));
    }

    #[test]
    fn write_starter_policy_writes_only_when_absent() {
        use std::os::unix::fs::PermissionsExt;
        let (d, agents) = scratch_anchor("starter-policy");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let path = d.join("hobi").join(maknae_config::POLICY_FILE);
        assert!(write_starter_policy_as(&agents, &hobi_id(), current_owner()).unwrap());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            maknae_config::STARTER_POLICY
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        std::fs::write(&path, "schema_version: 1\nmodels:\n  allow: [\"x/y\"]\n").unwrap();
        let edited = std::fs::read(&path).unwrap();
        assert!(!write_starter_policy_as(&agents, &hobi_id(), current_owner()).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), edited);
    }

    #[test]
    fn write_starter_policy_settles_a_leftover_temp_link_the_loader_would_refuse() {
        use std::os::unix::fs::MetadataExt;
        let (d, agents) = scratch_anchor("starter-policy-leftover");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let path = d.join("hobi").join(maknae_config::POLICY_FILE);
        assert!(write_starter_policy_as(&agents, &hobi_id(), current_owner()).unwrap());
        std::fs::hard_link(&path, d.join("hobi").join(".policy.yaml.tmp.77.3")).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 2);
        assert!(!write_starter_policy_as(&agents, &hobi_id(), current_owner()).unwrap());
        assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 1);
    }

    #[test]
    fn write_starter_policy_as_the_daemon_group_is_root_only() {
        let (d, agents) = scratch_anchor("starter-policy-root");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let got = write_starter_policy(&agents, &hobi_id(), 0);
        if running_as_root() {
            assert!(got.unwrap());
        } else {
            assert!(matches!(&got, Err(EnrollError::Io { .. })), "{got:?}");
            assert!(!d.join("hobi").join(maknae_config::POLICY_FILE).exists());
        }
    }

    #[test]
    fn a_stale_guest_record_names_its_fix() {
        let (d, agents) = scratch_anchor("stale-guest");
        std::fs::create_dir(d.join("jin")).unwrap();
        let mut r = record();
        r.agent_id = "jin".into();
        r.uid = 991;
        write_0640(
            &d.join("jin").join(maknae_config::ENROLLMENT_FILE),
            &r.to_yaml().replace("role: user", "role: guest"),
        );
        let got = read_records(&agents, &hobi_id());
        if running_as_root() {
            let e = got.unwrap_err().to_string();
            assert!(e.contains("edit `role:` to `user`"), "{e}");
        } else {
            assert!(got.is_err());
        }
        let direct = AgentRecord::parse(&r.to_yaml().replace("role: user", "role: guest"))
            .unwrap_err()
            .to_string();
        assert!(direct.contains("edit `role:` to `user`"), "{direct}");
    }

    #[test]
    fn write_client_publishes_a_root_group_0640_file_or_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let ([d, _], ops, host) = real_ops_with("write-client");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let got = ops.write_client(&client_config());
        let path = d.join("hobi").join(maknae_config::AGENT_CLIENT_FILE);
        if running_as_root() {
            got.unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert_eq!(
                maknae_config::parse_agent_client(&hobi_id(), &text),
                Ok(client_config())
            );
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);
        } else {
            assert!(matches!(&got, Err(EnrollError::Io { .. })), "{got:?}");
            assert!(!path.exists());
        }
        assert!(host.calls().is_empty(), "writing the file grants nothing");
    }

    #[test]
    fn grant_access_runs_on_the_injected_runner_below_the_configured_root() {
        let ([d, _], ops, host) = real_ops_with("grant-access");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let account = agent_access::Account {
            name: "hobi-svc".into(),
            uid: 990,
        };
        ops.grant_access(&hobi_id(), &account).unwrap();
        let calls = host.calls();
        assert_eq!(calls.len(), 2 * 8, "{calls:?}");
        let root = d.display().to_string();
        for c in &calls {
            assert!(c.ends_with(&root) || c.contains(&format!("{root}/")), "{c}");
            assert!(!c.contains(" /etc/maknae"), "{c}");
        }
        assert!(!calls.iter().any(|c| c.contains("persona.md")));
        write_0640(
            &d.join("hobi").join(maknae_config::PERSONA_FILE),
            "You are hobi.",
        );
        ops.grant_access(&hobi_id(), &account).unwrap();
        assert_eq!(host.calls().len(), 2 * 8 + 2 * 9);
    }

    #[cfg(not(target_os = "macos"))]
    fn retired_on(
        tag: &str,
        others: &[OtherAgent],
        lookup: Result<Option<String>, nix::errno::Errno>,
        refuse: fn(&Path) -> Option<String>,
    ) -> (Scratch, Result<(), EnrollError>, Vec<String>) {
        let ([d, _], ops, host) = real_ops_with(tag);
        std::fs::create_dir(d.join("hobi")).unwrap();
        let old = agent_access::Account {
            name: "hobi-svc".into(),
            uid: 990,
        };
        ops.grant_access(&hobi_id(), &old).unwrap();
        let granted = host.calls().len();
        if let Some(call) = refuse(&d) {
            host.refuse(&call);
        }
        let got = retire_uid_on_host(&*host, &d, &ops.agents, &hobi_id(), &old, others, |uid| {
            assert_eq!(uid, 990);
            lookup
        });
        let calls = host.calls()[granted..].to_vec();
        (d, got, calls)
    }

    #[cfg(not(target_os = "macos"))]
    fn removals(calls: &[String]) -> Vec<String> {
        calls
            .iter()
            .filter(|c| c.contains(" -x | u:990 | "))
            .map(|c| c.rsplit(" | ").next().unwrap().to_string())
            .collect()
    }

    #[cfg(not(target_os = "macos"))]
    const FENCE_DELETE: [&str; 4] = [
        "/usr/bin/systemctl stop | user@990.service",
        "/usr/bin/pgrep -u | 990",
        "/usr/sbin/nft list | table | inet | maknae_agent_990",
        "/usr/sbin/nft delete | table | inet | maknae_agent_990",
    ];

    #[cfg(not(target_os = "macos"))]
    const NO_ACCOUNT_UID: u32 = 2_147_000_123;

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn uid_holder_names_the_agent_that_has_the_uid() {
        let others = vec![("jin".to_string(), 989), ("tae".to_string(), 990)];
        assert_eq!(
            uid_holder(990, &others, Ok(Some("alice".into()))),
            UidHolder::Agent("tae".into())
        );
        assert_eq!(uid_holder(991, &others, Ok(None)), UidHolder::Free);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn other_agents_reads_the_records_and_an_unreadable_one_keeps_the_uid_recorded() {
        let (d, agents) = scratch_anchor("other-agents");
        for (id, uid) in [("hobi", 990), ("jin", 991)] {
            std::fs::create_dir(d.join(id)).unwrap();
            let mut r = record();
            r.agent_id = id.into();
            r.uid = uid;
            write_0640(
                &d.join(id).join(maknae_config::ENROLLMENT_FILE),
                &r.to_yaml(),
            );
        }
        let got = other_agents(&agents, &hobi_id(), 610);
        if running_as_root() {
            assert_eq!(got.unwrap(), vec![("jin".to_string(), 991)]);
        } else {
            assert!(
                matches!(
                    &got,
                    Err(EnrollError::AgentOldUidLeft {
                        uid: 610,
                        holder: UidHolder::Unknown(_),
                        ..
                    })
                ),
                "{got:?}"
            );
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_real_retire_deletes_the_fence_table_of_a_uid_no_one_holds() {
        let ([d, _p], ops, host) = real_ops_with("real-retire");
        std::fs::create_dir(d.join("hobi")).unwrap();
        assert_eq!(maknae_io::user_by_uid(NO_ACCOUNT_UID).unwrap(), None);
        ops.retire_uid(
            &hobi_id(),
            &agent_access::Account {
                name: "hobi-svc".into(),
                uid: NO_ACCOUNT_UID,
            },
        )
        .unwrap();
        let stop = format!("/usr/bin/systemctl stop | user@{NO_ACCOUNT_UID}.service");
        assert!(host.calls().contains(&stop), "{:?}", host.calls());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_free_old_uid_loses_every_grant_and_its_fence_table() {
        let (d, got, calls) = retired_on("retire-free", &[], Ok(None), |_| None);
        got.unwrap();
        let entries = agent_access::revoke_entries(&d, &hobi_id(), &[]);
        let want: Vec<String> = entries
            .iter()
            .map(|e| e.path.display().to_string())
            .collect();
        assert_eq!(removals(&calls), want);
        assert_eq!(calls[calls.len() - 4..], strings(&FENCE_DELETE));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_old_uid_another_agent_holds_loses_only_the_agents_own_grants() {
        let others = vec![("jin".to_string(), 989), ("tae".to_string(), 990)];
        let (d, got, calls) = retired_on("retire-agent", &others, Ok(None), |_| None);
        got.unwrap();
        let own = d.join("agents").join("hobi").display().to_string();
        let removed = removals(&calls);
        assert!(!removed.is_empty());
        assert!(removed.iter().all(|p| p.starts_with(&own)), "{removed:?}");
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("nft") || c.contains("systemctl")),
            "{calls:?}"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_old_uid_a_live_account_holds_loses_every_grant_but_keeps_its_fence_table() {
        let (d, got, calls) = retired_on("retire-account", &[], Ok(Some("alice".into())), |_| None);
        got.unwrap();
        assert_eq!(
            removals(&calls).len(),
            agent_access::revoke_entries(&d, &hobi_id(), &[]).len()
        );
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("nft") || c.contains("systemctl")),
            "{calls:?}"
        );
    }

    #[cfg(not(target_os = "macos"))]
    fn refused_as_old_uid(e: &EnrollError) {
        let text = e.to_string();
        assert!(
            matches!(e, EnrollError::AgentOldUidLeft { uid: 990, .. }),
            "{e:?}"
        );
        for wrong in [
            "was removed",
            "nothing has been removed",
            "systemctl disable",
            "maknae-agent-fence@",
        ] {
            assert!(!text.contains(wrong), "{wrong}: {text}");
        }
        assert!(
            text.contains("nft delete table inet maknae_agent_990"),
            "{text}"
        );
        assert!(text.contains("--refresh-access"), "{text}");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_hand_removal_names_only_what_the_old_uid_held_for_this_agent() {
        let left = |holder| {
            EnrollError::AgentOldUidLeft {
                agent: "hobi".into(),
                uid: 990,
                holder,
                detail: "d".into(),
            }
            .to_string()
        };
        let agent = left(UidHolder::Agent("tae".into()));
        assert!(agent.contains("/etc/maknae/agents/hobi"), "{agent}");
        assert!(!agent.contains("nft delete"), "{agent}");
        assert!(!agent.contains("getfacl -R"), "{agent}");
        let account = left(UidHolder::Account("alice".into()));
        assert!(
            account.contains("only once alice need not be held"),
            "{account}"
        );
        let free = left(UidHolder::Free);
        assert!(free.contains("getfacl -R /etc/maknae"), "{free}");
        assert!(
            free.contains("nft delete table inet maknae_agent_990"),
            "{free}"
        );
        let unknown = left(UidHolder::Unknown("EIO".into()));
        assert!(unknown.contains("getent passwd 990"), "{unknown}");
        for text in [&agent, &account, &free, &unknown] {
            assert!(!text.contains("runs under"), "{text}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_old_uid_no_lookup_can_rule_out_keeps_its_table_and_stays_recorded() {
        let (_d, got, calls) =
            retired_on("retire-unknown", &[], Err(nix::errno::Errno::EIO), |_| None);
        refused_as_old_uid(&got.unwrap_err());
        assert!(!removals(&calls).is_empty());
        assert!(!calls.iter().any(|c| c.contains("nft")), "{calls:?}");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_retire_that_fails_says_the_agent_runs_and_never_points_at_removal() {
        let (_d, got, _) = retired_on("retire-fence-fails", &[], Ok(None), |_| {
            Some("/usr/sbin/nft list | table | inet | maknae_agent_990".into())
        });
        refused_as_old_uid(&got.unwrap_err());
        let (_d, got, _) = retired_on("retire-acl-fails", &[], Ok(None), |d| {
            Some(format!(
                "/usr/bin/setfacl -P | -n | -x | u:990 | {}",
                d.display()
            ))
        });
        let e = got.unwrap_err();
        refused_as_old_uid(&e);
        assert!(e.to_string().contains("removing `u:990`"), "{e}");
    }

    #[test]
    fn refresh_access_refuses_an_unenrolled_agent_and_otherwise_only_grants() {
        let e = enrolled_account(&hobi_id(), None).unwrap_err();
        assert!(
            e.to_string()
                .contains("agent hobi is not enrolled on this host"),
            "{e}"
        );
        let r = record();
        assert_eq!(
            enrolled_account(&hobi_id(), Some(&r)).unwrap(),
            agent_access::Account {
                name: "hobi-svc".into(),
                uid: 990
            }
        );
        let (d, agents) = scratch_anchor("refresh");
        std::fs::create_dir(d.join("hobi")).unwrap();
        write_0640(
            &d.join("hobi").join(maknae_config::ENROLLMENT_FILE),
            &r.to_yaml(),
        );
        let host = agent_access::tests::FakeHost::default();
        refresh_access(
            &host,
            agent_access::Platform::Linux,
            Path::new("/srv/cfg"),
            &agents,
            &hobi_id(),
            &enrolled_account(&hobi_id(), Some(&r)).unwrap(),
        )
        .unwrap();
        let mut want = Vec::new();
        for e in agent_access::grant_entries(Path::new("/srv/cfg"), &hobi_id(), false) {
            let p = e.path.display();
            let perms = if e.dir { "r-x" } else { "r--" };
            want.push(format!(
                "/usr/bin/setfacl -P | -n | -m | u:990:{perms} | {p}"
            ));
            want.push(format!("/usr/bin/getfacl -P | -p | -n | {p}"));
        }
        assert_eq!(host.calls(), want);
        let mut names: Vec<_> = std::fs::read_dir(d.join("hobi"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, [maknae_config::ENROLLMENT_FILE]);
    }

    #[test]
    fn a_refresh_of_an_enrollment_cut_before_agent_yaml_names_enroll_again_not_a_refresh() {
        let (d, agents) = scratch_anchor("refreshable");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let r = record();
        write_0640(
            &d.join("hobi").join(maknae_config::ENROLLMENT_FILE),
            &r.to_yaml(),
        );
        let e = refreshable(&agents, &hobi_id(), Some(&r))
            .unwrap_err()
            .to_string();
        for want in [
            "/etc/maknae/agents/hobi/agent.yaml",
            "`sudo maknae enroll agent hobi --account hobi-svc --bind-cidr 10.0.0.5/32 --rotate`",
        ] {
            assert!(e.contains(want), "{want}: {e}");
        }
        assert!(!e.contains("--refresh-access"), "{e}");
        write_0640(
            &d.join("hobi").join(maknae_config::AGENT_CLIENT_FILE),
            "agent_id: hobi\n",
        );
        refreshable(&agents, &hobi_id(), Some(&r)).unwrap();
    }

    #[test]
    fn refresh_regrants_then_restarts_and_a_refused_grant_starts_nothing() {
        let r = record();
        let (d, agents) = scratch_anchor("refresh-restart");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let account = enrolled_account(&hobi_id(), Some(&r)).unwrap();
        let root = Path::new("/srv/cfg");
        let host = agent_access::tests::FakeHost::default();
        let started_after = Cell::new(None);
        refresh_and_restart(
            &host,
            agent_access::Platform::Linux,
            root,
            &agents,
            &hobi_id(),
            &account,
            || {
                started_after.set(Some(host.calls().len()));
                Ok(())
            },
        )
        .unwrap();
        let grants = 2 * agent_access::grant_entries(root, &hobi_id(), false).len();
        assert_eq!(started_after.get(), Some(grants));

        let first = format!(
            "/usr/bin/setfacl -P | -n | -m | u:990:r-x | {}",
            root.display()
        );
        let host = agent_access::tests::FakeHost::default().refusing(&first);
        let started = Cell::new(false);
        refresh_and_restart(
            &host,
            agent_access::Platform::Linux,
            root,
            &agents,
            &hobi_id(),
            &account,
            || {
                started.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!started.get());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn refresh_access_rerenders_the_fence() {
        use agent_fence::tests::{listing, FakeFacts, Nft};
        let r = record();
        let (d, agents) = scratch_anchor("refresh-fence");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let account = enrolled_account(&hobi_id(), Some(&r)).unwrap();
        let enrolled = agent_fence::tests::inputs();
        let facts = FakeFacts {
            proxy: Ok(vec!["127.0.0.1:9898".parse().unwrap()]),
            ..FakeFacts::default()
        };
        let fence = refresh_fence(&facts, &hobi_id(), &account, &host()).unwrap();
        assert_eq!((fence.agent.as_str(), fence.uid), ("hobi", 990));
        assert!(maknae_config::unit_drop_in(&fence)
            .contains("ip daddr 127.0.0.1 tcp dport 9898 accept"));
        let refresh = |nft: &Nft| {
            refresh_and_restart(
                &agent_access::tests::FakeHost::default(),
                agent_access::Platform::Linux,
                Path::new("/srv/cfg"),
                &agents,
                &hobi_id(),
                &account,
                || agent_unit::start(nft, &hobi_id(), &fence, None, || Ok(vec![])),
            )
        };
        let stale = Nft::serving(listing(&enrolled));
        let e = refresh(&stale).unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m.contains("maknae_agent_990")),
            "{e:?}"
        );
        assert!(!stale
            .log
            .borrow()
            .iter()
            .any(|l| l.contains("maknae-agent@")));
        let fresh = Nft::serving(listing(&fence));
        refresh(&fresh).unwrap();
        assert!(fresh.log.borrow().contains(
            &"/usr/bin/systemctl reload-or-restart maknae-agent-fence@hobi.service".to_string()
        ));
        assert_eq!(
            fresh.log.borrow().last().map(String::as_str),
            Some("/usr/bin/systemctl restart maknae-agent@hobi.service")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_enroll_runs_no_nft() {
        let ([_d, _p], ops, runner) = real_ops_with("macos-fence");
        ops.gather_fence(&hobi_id(), "hobi-svc", 990, "not a vault address")
            .unwrap();
        let account = agent_access::Account {
            name: "hobi-svc".into(),
            uid: 990,
        };
        refresh_fence(&agent_fence::RealHostFacts, &hobi_id(), &account, &host()).unwrap();
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn the_group_hint_never_prints_an_unsafe_account_name() {
        assert!(agent_group_command("hobi-svc").contains("hobi-svc"));
        for bad in ["-rf", "hobi; rm -rf /", "a b", ""] {
            let hint = agent_group_command(bad);
            assert!(hint.contains("<account>"), "{bad:?}: {hint}");
            if !bad.is_empty() {
                assert!(!hint.contains(bad), "{bad:?}: {hint}");
            }
        }
    }

    #[test]
    fn persona_present_finds_only_a_regular_persona_file() {
        let (d, agents) = scratch_anchor("persona-present");
        std::fs::create_dir(d.join("hobi")).unwrap();
        assert!(!persona_present(&agents, &hobi_id()).unwrap());
        std::fs::create_dir(d.join("hobi").join(maknae_config::PERSONA_FILE)).unwrap();
        assert!(!persona_present(&agents, &hobi_id()).unwrap());
        std::fs::remove_dir(d.join("hobi").join(maknae_config::PERSONA_FILE)).unwrap();
        write_0640(
            &d.join("hobi").join(maknae_config::PERSONA_FILE),
            "You are hobi.",
        );
        assert!(persona_present(&agents, &hobi_id()).unwrap());
        assert!(persona_present(&agents, &AgentId::parse("suga").unwrap()).is_err());
    }

    fn write_0640(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    #[test]
    fn read_records_skips_what_is_not_an_agent_directory() {
        let (d, agents) = scratch_anchor("records-skip");
        std::fs::create_dir(d.join("hobi")).unwrap();
        std::fs::create_dir(d.join("Not An Id!")).unwrap();
        write_0640(
            &d.join("Not An Id!").join(maknae_config::ENROLLMENT_FILE),
            &record().to_yaml(),
        );
        write_0640(&d.join("jin"), &record().to_yaml());
        let (prior, others) = read_records(&agents, &hobi_id()).unwrap();
        assert_eq!((prior, others), (None, vec![]));
    }

    #[test]
    fn read_records_reads_root_owned_records_and_refuses_any_other() {
        let (d, agents) = scratch_anchor("records-read");
        for id in ["hobi", "jin"] {
            std::fs::create_dir(d.join(id)).unwrap();
            let mut r = record();
            r.agent_id = id.into();
            r.uid = if id == "hobi" { 990 } else { 991 };
            write_0640(
                &d.join(id).join(maknae_config::ENROLLMENT_FILE),
                &r.to_yaml(),
            );
        }
        let got = read_records(&agents, &hobi_id());
        if running_as_root() {
            let (prior, others) = got.unwrap();
            assert_eq!(prior, Some(record()));
            assert_eq!(others, vec![("jin".to_string(), 991)]);
        } else {
            assert!(
                matches!(&got, Err(EnrollError::Io { source, .. }) if source.contains("require 0")),
                "{got:?}"
            );
        }
    }

    #[test]
    fn agent_mounts_names_every_recorded_agent_s_mount() {
        let (d, agents) = scratch_anchor("records-mounts");
        for (id, mount) in [("hobi", "m-hobi"), ("jin", "m-jin")] {
            std::fs::create_dir(d.join(id)).unwrap();
            let mut r = record();
            r.agent_id = id.into();
            r.approle_mount = mount.into();
            write_0640(
                &d.join(id).join(maknae_config::ENROLLMENT_FILE),
                &r.to_yaml(),
            );
        }
        let got = agent_mounts(&agents);
        if running_as_root() {
            let mut got = got.unwrap();
            got.sort();
            assert_eq!(got, strings(&["m-hobi", "m-jin"]));
        } else {
            assert!(
                matches!(&got, Err(EnrollError::Io { source, .. }) if source.contains("require 0")),
                "{got:?}"
            );
        }
        let (_e, empty) = scratch_anchor("records-mounts-empty");
        assert_eq!(agent_mounts(&empty).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn read_records_refuses_a_record_others_can_write() {
        use std::os::unix::fs::PermissionsExt;
        let (d, agents) = scratch_anchor("records-mode");
        std::fs::create_dir(d.join("hobi")).unwrap();
        let path = d.join("hobi").join(maknae_config::ENROLLMENT_FILE);
        std::fs::write(&path, record().to_yaml()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let got = read_records(&agents, &hobi_id());
        assert!(matches!(&got, Err(EnrollError::Io { .. })), "{got:?}");
    }

    #[test]
    fn agent_group_create_command_names_the_agent_group() {
        let want = if cfg!(target_os = "macos") {
            "dseditgroup -o create maknae-agents"
        } else {
            "groupadd --system maknae-agents"
        };
        assert_eq!(agent_group_create_command(), want);
    }

    #[test]
    fn binding_uids_maps_only_the_names_passwd_knows() {
        let me = nix::unistd::User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .expect("the test account has a passwd entry");
        let b = maknae_config::parse_bindings(&format!(
            "schema_version: 1\nbindings:\n  admin: [\"root\", {{uid: 4242}}]\n  user: [\"{}\", \"maknae-no-such-user-609\"]\n",
            me.name
        ))
        .unwrap();
        let got = binding_uids(&b).unwrap();
        assert_eq!(
            got,
            BTreeMap::from([("root".to_string(), 0), (me.name.clone(), me.uid.as_raw())])
        );
    }

    #[test]
    fn check_account_refuses_an_account_the_host_does_not_have() {
        let got = check_account("maknae-no-such-user-609", &hobi_id(), &host(), &[]);
        assert!(got.is_err(), "{got:?}");
    }

    #[tokio::test]
    async fn run_enroll_agent_off_root_is_refused_before_anything_else() {
        if running_as_root() {
            return;
        }
        let args = parse_args(&[]).unwrap();
        let got = run_enroll_agent(&args, Locale::EnUs).await;
        assert!(matches!(got, Err(EnrollError::NotRoot)), "{got:?}");
    }

    mod identity {
        use super::super::super::artifact_table::{agent_identity_rows, Component, SealedKey};
        use super::*;
        use crate::first_start::tests::{layout, snapshot, Prefix, Recording};
        use crate::first_start::KeyWrite;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        fn hobi() -> AgentId {
            AgentId::parse("hobi").unwrap()
        }

        fn key(c: &Component) -> SealedKey {
            SealedKey::Identity(c.clone())
        }

        fn registry(l: &crate::first_start::Layout<'_>, name: &str) -> PathBuf {
            l.at(Path::new("/etc/maknae/identity"))
                .join(format!("{name}.pub"))
        }

        fn public_of(store: &Recording, c: &Component) -> String {
            maknae_vault::IdentityKey::from_pkcs8(&store.key(key(c)).unwrap())
                .unwrap()
                .public_hex()
        }

        #[tokio::test]
        async fn an_enrolled_agent_and_its_helper_each_have_a_sealed_key_and_a_registry_entry() {
            maknae_crypto::init().unwrap();
            let agent = Component::Agent(hobi());
            let helper = Component::Helper(hobi());
            for (macos, holders) in [
                (
                    false,
                    vec![
                        (&agent, "maknae-agent-hobi"),
                        (&helper, "maknae-helper-hobi"),
                    ],
                ),
                (true, vec![(&agent, "maknae-agent-hobi")]),
            ] {
                let p = Prefix::new("agent-identity");
                let l = layout(&p, macos);
                let store = if macos {
                    Recording::keychain()
                } else {
                    Recording::default()
                };
                place_identity_keys(&store, &l, &hobi()).await.unwrap();

                let made: Vec<SealedKey> = holders.iter().map(|(c, _)| key(c)).collect();
                assert_eq!(
                    store.writes(),
                    made.iter()
                        .map(|k| (k.clone(), KeyWrite::Add))
                        .collect::<Vec<_>>(),
                    "macos {macos}"
                );
                for (c, name) in &holders {
                    let file = registry(&l, name);
                    let text = std::fs::read_to_string(&file).unwrap();
                    assert_eq!(text, public_of(&store, c), "macos {macos} {name}");
                    maknae_vault::identity_public_from_hex(&text).unwrap();
                    let m = std::fs::symlink_metadata(&file).unwrap();
                    assert_eq!(m.mode() & 0o7777, 0o644, "{name}");
                }
                let names = std::fs::read_dir(l.at(Path::new("/etc/maknae/identity")))
                    .unwrap()
                    .count();
                assert_eq!(names, holders.len(), "macos {macos}");
            }

            let rows = agent_identity_rows(&hobi(), false);
            let sealed: Vec<_> = rows
                .iter()
                .filter_map(|r| match &r.content {
                    ContentKind::SealedKey(k) => {
                        Some((r.path.clone(), k.cred_name().into_owned(), r.owner, r.mode))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                sealed,
                [
                    (
                        PathBuf::from("/etc/maknae/private/agent-hobi-identity-key.cred"),
                        maknae_vault::AGENT_IDENTITY_KEY_CRED_NAME.to_string(),
                        Owner::RootRoot,
                        0o400
                    ),
                    (
                        PathBuf::from("/etc/maknae/private/helper-hobi-identity-key.cred"),
                        maknae_vault::HELPER_IDENTITY_KEY_CRED_NAME.to_string(),
                        Owner::RootRoot,
                        0o400
                    ),
                ]
            );
            assert!(agent_identity_rows(&hobi(), true)
                .iter()
                .all(|r| matches!(r.content, ContentKind::IdentityPublic(_))));

            let fake = Fake::default();
            first(&fake).await.unwrap();
            let log = fake.log();
            let at = |l: &str| log.iter().position(|x| x == l).unwrap();
            assert!(
                at("identity hobi") < at("start hobi 990:991 /home/hobi-svc"),
                "{log:?}"
            );
            let fake = Fake::failing(&["identity"]);
            first(&fake).await.unwrap_err();
            assert!(!fake.log().iter().any(|l| l.starts_with("start")));
        }

        #[tokio::test]
        async fn re_enrolling_an_agent_keeps_its_identity_keys() {
            maknae_crypto::init().unwrap();
            let p = Prefix::new("agent-identity-again");
            let l = layout(&p, false);
            let store = Recording::default();
            place_identity_keys(&store, &l, &hobi()).await.unwrap();
            let agent = Component::Agent(hobi());
            let helper = Component::Helper(hobi());
            let keys = [store.key(key(&agent)), store.key(key(&helper))];
            let before = snapshot(&p.0);
            store.clear_calls();

            place_identity_keys(&store, &l, &hobi()).await.unwrap();
            assert_eq!(store.stored(), []);
            assert_eq!(store.loaded(), []);
            assert_eq!(snapshot(&p.0), before);
            assert_eq!([store.key(key(&agent)), store.key(key(&helper))], keys);

            let file = registry(&l, "maknae-helper-hobi");
            std::fs::write(&file, b"not a key").unwrap();
            store.clear_calls();
            place_identity_keys(&store, &l, &hobi()).await.unwrap();
            assert_eq!(store.writes(), [(key(&helper), KeyWrite::Replace)]);
            assert_eq!(store.key(key(&agent)), keys[0]);
            assert_ne!(store.key(key(&helper)), keys[1]);
            assert_eq!(
                std::fs::read_to_string(&file).unwrap(),
                public_of(&store, &helper)
            );

            let file = registry(&l, "maknae-agent-hobi");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
            let before = snapshot(&p.0);
            store.clear_calls();
            let e = place_identity_keys(&store, &l, &hobi())
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains(&file.display().to_string()), "{e}");
            assert_eq!(store.stored(), []);
            assert_eq!(snapshot(&p.0), before);
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

            let creds = crate::first_start::HostStore::Creds(&l);
            let cred = l.at(&key(&agent).credential_path());
            std::fs::create_dir_all(cred.parent().unwrap()).unwrap();
            std::fs::write(&cred, b"ciphertext").unwrap();
            std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o644)).unwrap();
            let before = snapshot(&p.0);
            let e = place_identity_keys(&creds, &l, &hobi())
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains(&cred.display().to_string()), "{e}");
            assert!(
                e.contains("is present but unusable, and enroll does not replace it"),
                "{e}"
            );
            assert_eq!(snapshot(&p.0), before);
        }

        #[tokio::test]
        async fn the_real_ops_check_and_keep_held_identity_keys_and_refuse_a_loosened_one() {
            maknae_crypto::init().unwrap();
            let (_scratch, ops, _host) = real_ops_with("identity-real");
            let l = &ops.keys;
            for (c, name) in [
                (Component::Agent(hobi()), "maknae-agent-hobi"),
                (Component::Helper(hobi()), "maknae-helper-hobi"),
            ] {
                let cred = l.at(&key(&c).credential_path());
                std::fs::create_dir_all(cred.parent().unwrap()).unwrap();
                std::fs::write(&cred, b"ciphertext").unwrap();
                std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o400)).unwrap();
                let file = registry(l, name);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                let public = maknae_vault::IdentityKey::generate().unwrap().public_hex();
                std::fs::write(&file, public).unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let before = snapshot(&l.prefix);
            check_identity_keys(&ops.identity_store(), l, &hobi())
                .await
                .unwrap();
            ops.place_identity(&hobi()).await.unwrap();
            assert_eq!(snapshot(&l.prefix), before);

            let cred = l.at(&key(&Component::Helper(hobi())).credential_path());
            std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o440)).unwrap();
            let before = snapshot(&l.prefix);
            for e in [
                check_identity_keys(&ops.identity_store(), l, &hobi())
                    .await
                    .unwrap_err(),
                ops.place_identity(&hobi()).await.unwrap_err(),
            ] {
                let e = e.to_string();
                assert!(e.contains(&cred.display().to_string()), "{e}");
                assert!(e.contains("enroll does not replace it"), "{e}");
            }
            assert_eq!(snapshot(&l.prefix), before);
        }

        #[test]
        fn the_helpers_drop_in_loads_its_own_key_and_not_the_agents_secret_id() {
            let helper = agent_unit::launch_binds_agent(&hobi(), "/home/hobi-svc");
            let loads = |text: &str| -> Vec<String> {
                text.lines()
                    .filter_map(|l| l.strip_prefix("LoadCredentialEncrypted="))
                    .map(str::to_string)
                    .collect()
            };
            let sealed = |name: &str| {
                agent_identity_rows(&hobi(), false)
                    .into_iter()
                    .find_map(|r| match &r.content {
                        ContentKind::SealedKey(k) if k.cred_name() == name => {
                            Some(format!("{name}:{}", r.path.display()))
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            assert_eq!(
                loads(&helper),
                [sealed(maknae_vault::HELPER_IDENTITY_KEY_CRED_NAME)]
            );
            assert!(!helper.contains("secret-id"), "{helper}");
            assert!(!helper.contains(maknae_vault::agent_enroll::AGENT_CREDENTIAL_NAME));

            let agent = agent_unit::drop_in(
                &hobi(),
                &agent_unit::ServiceAccount {
                    name: "hobi-svc".into(),
                    uid: 990,
                    gid: 991,
                    home: "/home/hobi-svc".into(),
                },
            );
            assert!(loads(&agent).contains(&sealed(maknae_vault::AGENT_IDENTITY_KEY_CRED_NAME)));
        }
    }

    fn bounds_of_the_client() -> maknae_config::EgressBounds {
        maknae_config::EgressBounds {
            call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
            kv_mount: "maknae-kv".into(),
            user_prefix: "maknae/users".into(),
            agent_prefix: Some("maknae/agents".into()),
            vault_url: "https://vault.example:8200".into(),
        }
    }

    fn enrolled_as(
        f: impl FnOnce(&mut maknae_config::AgentClientConfig),
    ) -> maknae_config::AgentClientConfig {
        let mut c = client_config();
        f(&mut c);
        c
    }

    #[test]
    fn a_reenroll_without_persona_keeps_self() {
        let prior = enrolled_as(|c| c.persona = maknae_config::PersonaMode::SelfAuthored);
        let plan = client_plan(
            &bounds_of_the_client(),
            &parse_args(&[]).unwrap(),
            Some(&prior),
        );
        assert_eq!(
            plan.unwrap().persona,
            maknae_config::PersonaMode::SelfAuthored
        );
    }

    #[test]
    fn a_given_flag_wins_over_the_agents_file() {
        let prior = enrolled_as(|c| {
            c.persona = maknae_config::PersonaMode::SelfAuthored;
            c.provider.output_tokens = Some(32_000);
            c.provider.context_tokens = 64_000;
            c.provider.model = "gpt-old".into();
            c.approle_mount = "site-approle".into();
        });
        let args = parse_args(&[
            "--persona",
            "admin",
            "--output-tokens",
            "8000",
            "--approle-mount",
            "flag-approle",
        ])
        .unwrap();
        let plan = client_plan(&bounds_of_the_client(), &args, Some(&prior)).unwrap();
        assert_eq!(plan.persona, maknae_config::PersonaMode::Admin);
        assert_eq!(plan.provider.output_tokens, Some(8000));
        assert_eq!(plan.provider.context_tokens, 128_000);
        assert_eq!(plan.provider.model, "gpt-5.6");
        assert_eq!(plan_mount(&args, Some(&prior)), "flag-approle");
    }

    #[test]
    fn without_a_flag_the_agents_file_gives_output_tokens_and_the_mount() {
        let prior = enrolled_as(|c| {
            c.provider.output_tokens = Some(32_000);
            c.approle_mount = "site-approle".into();
        });
        let args = parse_args(&[]).unwrap();
        let plan = client_plan(&bounds_of_the_client(), &args, Some(&prior)).unwrap();
        assert_eq!(plan.provider.output_tokens, Some(32_000));
        assert_eq!(plan_mount(&args, Some(&prior)), "site-approle");
    }

    #[test]
    fn a_removed_agent_enrolled_again_starts_from_defaults() {
        let args = parse_args(&[]).unwrap();
        let plan = client_plan(&bounds_of_the_client(), &args, None).unwrap();
        assert_eq!(plan.persona, maknae_config::PersonaMode::Admin);
        assert_eq!(plan.provider.output_tokens, None);
        assert_eq!(plan_mount(&args, None), DEFAULT_AGENT_APPROLE_MOUNT);
    }

    #[test]
    fn the_flags_that_fall_back_to_the_file_are_not_given_unless_given() {
        let args = parse_args(&[]).unwrap();
        assert!(args.persona.is_none() && args.output_tokens.is_none());
        assert_eq!(args.approle_mount, None);
    }

    #[tokio::test]
    async fn a_mount_from_the_agents_file_is_still_checked_against_the_record() {
        let args = parse_args(&["--rotate"]).unwrap();
        let on = |mount: &str| enrolled_as(|c| c.approle_mount = mount.into());
        let fake = Fake::default();
        let (r, s) = prior(&["a"], &[], &[]);
        let mut p = plan(true);
        p.mount = plan_mount(&args, Some(&on("site-approle")));
        let e = enroll_agent(&fake, &p, &host(), Some(&r), s)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentRekeyRefused { field, recorded, given, .. }
                if *field == "auth.mount" && recorded == MOUNT && given == "site-approle"),
            "{e:?}"
        );
        assert!(fake.log().is_empty());

        let fake = Fake::default();
        let (mut r, mut s) = prior(&["a"], &[], &[]);
        r.approle_mount = "site-approle".into();
        s.approle_mount = "site-approle".into();
        p.mount = plan_mount(&args, Some(&on("site-approle")));
        let got = enroll_agent(&fake, &p, &host(), Some(&r), s).await;
        assert!(
            !matches!(got, Err(EnrollError::AgentRekeyRefused { .. })),
            "{got:?}"
        );
        assert_eq!(fake.scopes.borrow()[0].0, "site-approle");
    }

    #[tokio::test]
    async fn every_key_of_agent_yaml_enroll_does_not_derive_is_kept() {
        let kept = enrolled_as(|c| {
            c.persona = maknae_config::PersonaMode::SelfAuthored;
            c.provider.output_tokens = Some(32_000);
        });
        let args = parse_args(&["--rotate"]).unwrap();
        let fake = Fake::default();
        let (r, s) = prior(&["a"], &[], &[]);
        let mut p = plan(true);
        p.client = client_plan(&bounds_of_the_client(), &args, Some(&kept)).unwrap();
        p.mount = plan_mount(&args, Some(&kept));
        enroll_agent(&fake, &p, &host(), Some(&r), s).await.unwrap();
        assert_eq!(fake.clients.borrow().as_slice(), [kept]);
    }

    #[test]
    fn an_agent_yaml_that_does_not_parse_stops_enroll_by_name() {
        use std::os::unix::fs::PermissionsExt;
        let (d, anchor) = scratch_anchor("prior-client");
        let id = AgentId::parse("hobi").unwrap();
        let me = nix::unistd::geteuid().as_raw();
        assert_eq!(read_client(&anchor, &id, me).unwrap(), None);
        std::fs::create_dir(d.join("hobi")).unwrap();
        let file = d.join("hobi").join(maknae_config::AGENT_CLIENT_FILE);
        let put = |text: &str| {
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        };
        put(&agent_client_yaml(&client_config()));
        assert_eq!(
            read_client(&anchor, &id, me).unwrap(),
            Some(client_config())
        );
        let named = format!("{AGENTS_DIR}/hobi/{}", maknae_config::AGENT_CLIENT_FILE);
        for bad in [
            "agent_id: [unclosed\n".to_string(),
            agent_client_yaml(&client_config()).replace("persona: admin", "persona: root"),
            format!(
                "{}approle_mount: old\n",
                agent_client_yaml(&client_config())
            ),
        ] {
            put(&bad);
            let e = read_client(&anchor, &id, me).unwrap_err().to_string();
            assert!(e.contains(&named), "{bad}: {e}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), bad);
        }
        put(&agent_client_yaml(&client_config()));
        let e = read_client(&anchor, &id, me.wrapping_add(1))
            .unwrap_err()
            .to_string();
        assert!(e.contains(&named), "{e}");
    }
}
