use super::agent::{
    check_mount, dedup, has_alias_on, io_error, is_not_found, open_dir, read_host, read_records,
    read_state, AgentState, AgentVaultOps, HasVault, RealVault, AGENTS_DIR, PRIVATE_DIR,
    RELOAD_COMMAND, VAULT_CA,
};
use super::agent_access;
#[cfg(not(target_os = "macos"))]
use super::agent_apparmor;
#[cfg(not(target_os = "macos"))]
use super::agent_fence;
#[cfg(target_os = "macos")]
use super::agent_launchd;
#[cfg(not(target_os = "macos"))]
use super::agent_unit;
use super::artifact_table::{Artifact, ContentKind};
use super::EnrollError;
use crate::stderr::errln;
use clap::Args;
use maknae_io::IoError;
use maknae_msgs::{msg, Locale, MsgId};
use maknae_vault::agent_enroll::AgentId;
use std::path::{Path, PathBuf};

/// `maknae enroll remove-agent` — de-enroll one Agent Daemon on this host.
#[derive(Args, Debug, Clone)]
pub struct RemoveAgentArgs {
    /// The agent's id.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Read the Vault token from this file instead of an interactive prompt.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Print raw operation detail.
    #[arg(long)]
    pub verbose: bool,
}

pub(crate) trait RemoveOps: AgentVaultOps {
    fn stop_agent(&self, agent: &AgentId) -> Result<(), EnrollError>;
    fn revoke_access(&self, agent: &AgentId) -> Result<(), EnrollError>;
    fn retire_uid(&self, agent: &AgentId, uid: u32) -> Result<(), EnrollError>;
    async fn remove_identity(&self, agent: &AgentId) -> Result<(), EnrollError>;
    fn remove_enrollment(&self, agent: &AgentId) -> Result<(), EnrollError>;
    async fn remove_sealed_secret(&self, agent: &AgentId) -> Result<(), EnrollError>;
    fn remove_state(&self, agent: &AgentId) -> Result<(), EnrollError>;
    fn delete_fence(&self, agent: &AgentId, uid: Option<u32>) -> Result<(), EnrollError>;
    async fn leftovers(&self, agent: &AgentId) -> Result<Vec<String>, EnrollError>;
}

pub(crate) fn resolve_mount(
    agent: &AgentId,
    record_mount: Option<&str>,
    state_mount: &str,
) -> Result<String, EnrollError> {
    let mount = match (record_mount, state_mount.is_empty()) {
        (None, true) => {
            return Err(EnrollError::State(format!(
                "agent {} is not enrolled on this host",
                agent.as_str()
            )))
        }
        (Some(r), true) => r,
        (Some(r), false) if r != state_mount => {
            return Err(EnrollError::State(format!(
                "agent {}: enrollment.yaml names mount {r} but the state file names {state_mount}; resolve the difference by hand",
                agent.as_str()
            )))
        }
        (_, false) => state_mount,
    };
    Ok(mount.to_string())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RemoveOutcome {
    pub destroyed: usize,
    pub role_absent: bool,
}

pub(crate) fn fence_owner(record_uid: Option<u32>, state_uid: Option<u32>) -> Option<u32> {
    record_uid.or(state_uid)
}

pub(crate) async fn remove_with_record<O: RemoveOps>(
    ops: &O,
    agent: &AgentId,
    mut state: AgentState,
    record_uid: Option<u32>,
) -> Result<RemoveOutcome, EnrollError> {
    let uid = fence_owner(record_uid, state.uid);
    if uid != state.uid {
        state.uid = uid;
        ops.write_state(agent, &state)?;
    }
    remove_agent(ops, agent, state).await
}

pub(crate) async fn remove_agent<O: RemoveOps>(
    ops: &O,
    agent: &AgentId,
    mut state: AgentState,
) -> Result<RemoveOutcome, EnrollError> {
    let fence_uid = state.uid;
    ops.stop_agent(agent)?;
    ops.revoke_access(agent)?;
    super::agent::retire_recorded_uids(
        &mut state,
        None,
        |uid| ops.retire_uid(agent, uid),
        |s| ops.write_state(agent, s),
    )?;
    ops.remove_identity(agent).await?;
    ops.remove_enrollment(agent)?;

    let mount = state.approle_mount.clone();
    let mount = mount.as_str();
    let role = agent.role_name();
    let entity = agent.entity_name();
    let recorded = dedup(
        state
            .live
            .iter()
            .chain(&state.pending)
            .chain(&state.retiring),
    );
    let Some(role_id) = ops.find_role_id(mount, &role).await? else {
        if ops.entity(&entity).await?.is_some() {
            let mut remains = ops.leftovers(agent).await?;
            if !recorded.is_empty() {
                remains.push(format!("SecretID accessors {}", recorded.join(", ")));
            }
            return Err(EnrollError::AgentRoleMissing {
                agent: agent.as_str().to_string(),
                mount: mount.to_string(),
                entity,
                remains,
            });
        }
        ops.remove_sealed_secret(agent).await?;
        ops.remove_state(agent)?;
        ops.delete_fence(agent, fence_uid)?;
        return Ok(RemoveOutcome {
            destroyed: 0,
            role_absent: true,
        });
    };
    match ops.entity(&entity).await? {
        Some(facts) if has_alias_on(&facts, mount, &role_id) => {}
        _ => {
            let mut remains = ops.leftovers(agent).await?;
            if !recorded.is_empty() {
                remains.push(format!("SecretID accessors {}", recorded.join(", ")));
            }
            return Err(EnrollError::AgentEntityMissing {
                agent: agent.as_str().to_string(),
                entity,
                mount: mount.to_string(),
                remains,
            });
        }
    }
    ops.set_entity_disabled(&entity, true).await?;

    let listed = ops.list_accessors(mount, &role).await?;
    let all = dedup(recorded.iter().chain(&listed));
    let retiring = AgentState {
        live: Vec::new(),
        pending: Vec::new(),
        retiring: all.clone(),
        ..state
    };
    ops.write_state(agent, &retiring)?;

    let mut failures = Vec::new();
    for a in &all {
        if ops.destroy(mount, &role, a).await.is_err() {
            failures.push(a.clone());
        }
    }
    if !failures.is_empty() {
        ops.write_state(
            agent,
            &AgentState {
                retiring: failures.clone(),
                ..retiring
            },
        )?;
        return Err(EnrollError::AgentRemoveRetireFailed {
            agent: agent.as_str().to_string(),
            accessors: failures,
        });
    }
    ops.remove_sealed_secret(agent).await?;
    ops.remove_state(agent)?;
    ops.delete_fence(agent, fence_uid)?;
    Ok(RemoveOutcome {
        destroyed: all.len(),
        role_absent: false,
    })
}

fn summary(locale: Locale, agent: &AgentId, out: &RemoveOutcome) -> String {
    let mut text = if out.role_absent {
        msg(locale, MsgId::EnrollAgentRoleAbsent).replace("{agent}", agent.as_str())
    } else {
        msg(locale, MsgId::EnrollAgentRemoved)
            .replace("{agent}", agent.as_str())
            .replace("{count}", &out.destroyed.to_string())
    };
    text.push('\n');
    text.push_str(&msg(locale, MsgId::EnrollAgentReload).replace("{command}", RELOAD_COMMAND));
    text
}

fn unresolved_warning(root: &Path, account: &agent_access::Account) -> String {
    format!(
        "maknae enroll remove-agent: account {:?} (uid {}) no longer exists, so its ACL entries under {} cannot be named and are left in place; they grant nothing until an account of that name exists again. Remove them by hand with `chmod -h -a`",
        account.name,
        account.uid,
        root.display()
    )
}

pub(crate) fn remove_enrollment_file(
    agents: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<(), EnrollError> {
    for file in [
        maknae_config::AGENT_CLIENT_FILE,
        maknae_config::ENROLLMENT_FILE,
    ] {
        let rel = Path::new(agent.as_str()).join(file);
        match agents.remove(&rel, None) {
            Ok(_) => {}
            Err(e) if is_not_found(&e) => {}
            Err(e) => return Err(io_error(&Path::new(AGENTS_DIR).join(&rel), e)),
        }
    }
    Ok(())
}

struct IdentityFile<'a> {
    row: Artifact,
    leaf: PathBuf,
    anchor: &'a maknae_io::Anchor,
    what: &'static str,
}

/// The agent's identity files, registry files first, each under the anchor that holds it; the
/// registry's are skipped when it has no directory.
fn identity_files<'a>(
    private: &'a maknae_io::Anchor,
    registry: Option<&'a maknae_io::Anchor>,
    agent: &AgentId,
    macos: bool,
) -> Vec<IdentityFile<'a>> {
    let mut files: Vec<_> = super::artifact_table::agent_identity_rows(agent, macos)
        .into_iter()
        .filter_map(|row| {
            let (anchor, what) = match row.content {
                ContentKind::IdentityPublic(_) => (registry?, "the registry entry"),
                _ => (private, "the sealed identity key"),
            };
            let leaf = PathBuf::from(row.path.file_name().unwrap_or_default());
            Some(IdentityFile {
                row,
                leaf,
                anchor,
                what,
            })
        })
        .collect();
    files.sort_by_key(|f| !matches!(f.row.content, ContentKind::IdentityPublic(_)));
    files
}

fn registry_anchor(etc: &Path, owner: u32) -> Result<Option<maknae_io::Anchor>, EnrollError> {
    let dir = etc.join(maknae_vault::IDENTITY_REGISTRY_DIR);
    let required = maknae_io::AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
    };
    match maknae_io::open_anchor(&dir, required, maknae_io::StrategyPref::Auto) {
        Ok(a) => Ok(Some(a)),
        Err(e) if is_not_found(&e) => Ok(None),
        Err(e) => Err(io_error(&dir, e)),
    }
}

/// Removes an agent's registry files, then its sealed identity keys; an absent one is removed.
pub(crate) fn remove_identity_files(
    private: &maknae_io::Anchor,
    etc: &Path,
    owner: u32,
    agent: &AgentId,
    macos: bool,
) -> Result<(), EnrollError> {
    let registry = registry_anchor(etc, owner)?;
    for f in identity_files(private, registry.as_ref(), agent, macos) {
        f.anchor
            .remove(&f.leaf, None)
            .map_err(|e| io_error(&f.row.path, e))?;
    }
    Ok(())
}

/// The agent's identity files still on disk, by what each is.
pub(crate) fn identity_leftovers(
    private: &maknae_io::Anchor,
    etc: &Path,
    owner: u32,
    agent: &AgentId,
    macos: bool,
) -> Result<Vec<String>, EnrollError> {
    let registry = registry_anchor(etc, owner)?;
    let mut out = Vec::new();
    for f in identity_files(private, registry.as_ref(), agent, macos) {
        if f.anchor
            .entry_identity(f.leaf.as_os_str())
            .map_err(|e| io_error(&f.row.path, e))?
            .is_some()
        {
            out.push(format!("{} {}", f.what, f.row.path.display()));
        }
    }
    Ok(out)
}

#[cfg(not(target_os = "macos"))]
async fn sealed_secret_present(
    private: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<bool, EnrollError> {
    let path = super::agent::cred_path(agent);
    let leaf = path.file_name().map(PathBuf::from).unwrap_or_default();
    private
        .entry_identity(leaf.as_os_str())
        .map(|i| i.is_some())
        .map_err(|e| io_error(&path, e))
}

#[cfg(not(target_os = "macos"))]
fn remove_sealed_secret_file(
    private: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<(), EnrollError> {
    let name = super::agent::cred_path(agent);
    let leaf = name.file_name().map(PathBuf::from).unwrap_or_default();
    private
        .remove(&leaf, None)
        .map(|_| ())
        .map_err(|e: IoError| io_error(&name, e))
}

struct RealRemoveOps {
    vault: RealVault,
    agents: maknae_io::Anchor,
    root: PathBuf,
    runner: Box<dyn agent_access::Run>,
    owner: Option<agent_access::Account>,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    units: Box<dyn Fn() -> Result<maknae_io::Anchor, EnrollError>>,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    units_owner: u32,
    etc_owner: u32,
}

#[cfg(not(target_os = "macos"))]
fn unit_dir() -> Result<maknae_io::Anchor, EnrollError> {
    open_dir(agent_unit::UNIT_DIR, 0o022)
}

#[cfg(target_os = "macos")]
fn unit_dir() -> Result<maknae_io::Anchor, EnrollError> {
    Err(EnrollError::State(
        "macOS has no systemd unit directory".into(),
    ))
}

impl HasVault for RealRemoveOps {
    fn vault(&self) -> &RealVault {
        &self.vault
    }
}

impl RemoveOps for RealRemoveOps {
    #[cfg(not(target_os = "macos"))]
    fn retire_uid(&self, agent: &AgentId, uid: u32) -> Result<(), EnrollError> {
        let others = super::agent::other_agents(&self.agents, agent, uid)?;
        super::agent::retire_uid_on_host(
            &*self.runner,
            &self.root,
            &self.agents,
            agent,
            &agent_access::Account {
                name: self
                    .owner
                    .as_ref()
                    .map(|a| a.name.clone())
                    .unwrap_or_default(),
                uid,
            },
            &others,
            |uid| maknae_io::user_by_uid(uid).map(|u| u.map(|u| u.name)),
        )
    }

    #[cfg(target_os = "macos")]
    fn retire_uid(&self, _agent: &AgentId, _uid: u32) -> Result<(), EnrollError> {
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    fn stop_agent(&self, agent: &AgentId) -> Result<(), EnrollError> {
        agent_unit::remove_instance(
            &*self.runner,
            &(self.units)()?,
            self.units_owner,
            agent,
            self.owner.as_ref().map(|a| a.uid),
            agent_unit::launch_installed(maknae_io::presence(Path::new(
                agent_unit::LAUNCH_TEMPLATE,
            ))),
            || {
                agent_apparmor::withdraw(
                    &*self.runner,
                    agent_apparmor::open_tunables(Path::new(agent_apparmor::TUNABLES_DIR))?
                        .as_ref(),
                    agent,
                )
            },
        )
    }

    #[cfg(target_os = "macos")]
    fn stop_agent(&self, agent: &AgentId) -> Result<(), EnrollError> {
        agent_launchd::stop(&*self.runner, agent, &mut std::thread::sleep, || {
            agent_launchd::remove_plist(&open_dir(agent_launchd::DAEMON_DIR, 0o022)?, agent)?;
            let logs = Path::new(agent_launchd::LOG_ROOT);
            if let Err(e) = agent_launchd::remove_log_dir(logs, agent) {
                errln!(
                    "maknae: {e}; remove {} by hand",
                    logs.join(agent.as_str()).display()
                );
            }
            Ok(())
        })
    }

    fn revoke_access(&self, agent: &AgentId) -> Result<(), EnrollError> {
        let Some(account) = &self.owner else {
            return Ok(());
        };
        let present = super::agent::present_own_files(&self.agents, agent)?;
        let resolves = matches!(maknae_io::user_by_name(&account.name), Ok(Some(_)));
        let revoked = agent_access::revoke(
            &*self.runner,
            agent_access::Platform::HOST,
            agent,
            account,
            resolves,
            &agent_access::revoke_entries(&self.root, agent, &present),
        )?;
        if revoked == agent_access::Revoked::Unresolved {
            errln!("{}", unresolved_warning(&self.root, account));
        }
        Ok(())
    }

    async fn remove_identity(&self, agent: &AgentId) -> Result<(), EnrollError> {
        let macos = cfg!(target_os = "macos");
        remove_identity_files(
            &self.vault.private,
            &self.root,
            self.etc_owner,
            agent,
            macos,
        )?;
        #[cfg(target_os = "macos")]
        super::keychain_write::delete_agent_identity_macos(agent).await?;
        Ok(())
    }

    fn remove_enrollment(&self, agent: &AgentId) -> Result<(), EnrollError> {
        remove_enrollment_file(&self.agents, agent)?;
        #[cfg(not(target_os = "macos"))]
        super::agent_seal::remove(&super::agent_seal::removal_pair(&self.root, 0), agent)?;
        Ok(())
    }

    async fn remove_sealed_secret(&self, agent: &AgentId) -> Result<(), EnrollError> {
        #[cfg(target_os = "macos")]
        return super::keychain_write::delete_agent_secret_macos(agent).await;
        #[cfg(not(target_os = "macos"))]
        remove_sealed_secret_file(&self.vault.private, agent)
    }

    async fn leftovers(&self, agent: &AgentId) -> Result<Vec<String>, EnrollError> {
        let mut out = Vec::new();
        #[cfg(target_os = "macos")]
        let sealed = super::keychain_write::agent_secret_present_macos(agent).await?;
        #[cfg(not(target_os = "macos"))]
        let sealed = sealed_secret_present(&self.vault.private, agent).await?;
        if sealed {
            out.push("the sealed SecretID".to_string());
        }
        let state = super::agent::state_file(agent);
        let present = self
            .vault
            .private
            .entry_identity(std::ffi::OsStr::new(&state))
            .map_err(|e| io_error(&super::agent::state_path(agent), e))?;
        if present.is_some() {
            out.push("the enroll state file".to_string());
        }
        out.extend(identity_leftovers(
            &self.vault.private,
            &self.root,
            self.etc_owner,
            agent,
            cfg!(target_os = "macos"),
        )?);
        #[cfg(target_os = "macos")]
        if super::keychain_write::agent_identity_present_macos(agent).await? {
            out.push("the identity key in the System keychain".to_string());
        }
        Ok(out)
    }

    #[cfg(not(target_os = "macos"))]
    fn delete_fence(&self, agent: &AgentId, uid: Option<u32>) -> Result<(), EnrollError> {
        agent_fence::remove(&*self.runner, agent, uid, || {
            agent_fence::remove_drop_ins(&(self.units)()?, agent)
        })
    }

    #[cfg(target_os = "macos")]
    fn delete_fence(&self, _agent: &AgentId, _uid: Option<u32>) -> Result<(), EnrollError> {
        Ok(())
    }

    fn remove_state(&self, agent: &AgentId) -> Result<(), EnrollError> {
        let leaf = super::agent::state_file(agent);
        self.vault
            .private
            .remove(Path::new(&leaf), None)
            .map(|_| ())
            .map_err(|e| io_error(&super::agent::state_path(agent), e))
    }
}

pub(crate) async fn run_remove_agent(
    args: &RemoveAgentArgs,
    locale: Locale,
) -> Result<String, EnrollError> {
    let euid = nix::unistd::geteuid().as_raw();
    let sudo_uid = super::env_u32("SUDO_UID");
    let sudo_user = std::env::var("SUDO_USER").ok();
    super::preflight_check(euid, sudo_uid, sudo_user.as_deref(), &super::RealPasswd)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;

    let agent = AgentId::parse(&args.id)?;
    let host = read_host()?;

    let agents = open_dir(AGENTS_DIR, 0o022)?;
    let _lock = agents.try_lock_exclusive().map_err(|e| match e {
        IoError::Locked { .. } => {
            EnrollError::State("another maknae enroll command is running".to_string())
        }
        e => io_error(Path::new(AGENTS_DIR), e),
    })?;
    let private = open_dir(PRIVATE_DIR, 0o027)?;

    let (record, _) = read_records(&agents, &agent)?;
    let mut state = read_state(&private, &agent)?;
    let mount = resolve_mount(
        &agent,
        record.as_ref().map(|r| r.approle_mount.as_str()),
        &state.approle_mount,
    )?;
    check_mount("the agent's AppRole mount", &mount)?;
    state.approle_mount = mount;
    state.role = agent.role_name();
    let record_uid = record.as_ref().map(|r| r.uid);

    let token = super::intake_token_from(args.token_file.as_deref(), locale)?;
    let client = maknae_vault::OperatorClient::new(&host.vault_addr, Path::new(VAULT_CA), token)?;
    println!(
        "{}",
        msg(locale, MsgId::EnrollAgentRemoveStarted).replace("{agent}", agent.as_str())
    );
    let ops = RealRemoveOps {
        vault: RealVault { client, private },
        agents,
        root: PathBuf::from(super::agent::ETC_DIR),
        runner: Box::new(agent_access::Host),
        owner: record.map(|r| agent_access::Account {
            name: r.account,
            uid: r.uid,
        }),
        units: Box::new(unit_dir),
        units_owner: 0,
        etc_owner: 0,
    };
    let out = remove_with_record(&ops, &agent, state, record_uid).await?;
    Ok(summary(locale, &agent, &out))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::super::agent::tests::{
        entity_facts, strings, Fake, ENTITY_MOUNT, MOUNT, ROLE, ROLE_ID,
    };
    use super::*;
    use clap::Parser;

    impl RemoveOps for Fake {
        fn stop_agent(&self, agent: &AgentId) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("stop_agent {}", agent.as_str()));
            self.check("stop_agent")
        }

        fn revoke_access(&self, _agent: &AgentId) -> Result<(), EnrollError> {
            self.log.borrow_mut().push("revoke_access".into());
            self.check("revoke_access")
        }

        fn retire_uid(&self, agent: &AgentId, uid: u32) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("retire_uid {} {uid}", agent.as_str()));
            self.check("retire_uid")
        }

        async fn remove_identity(&self, agent: &AgentId) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("remove_identity {}", agent.as_str()));
            self.check("remove_identity")
        }

        fn remove_enrollment(&self, _agent: &AgentId) -> Result<(), EnrollError> {
            self.log.borrow_mut().push("remove_enrollment".into());
            self.check("remove_enrollment")
        }

        async fn remove_sealed_secret(&self, _agent: &AgentId) -> Result<(), EnrollError> {
            self.log.borrow_mut().push("remove_sealed_secret".into());
            self.check("remove_sealed_secret")
        }

        fn remove_state(&self, _agent: &AgentId) -> Result<(), EnrollError> {
            self.log.borrow_mut().push("remove_state".into());
            self.check("remove_state")
        }

        fn delete_fence(&self, agent: &AgentId, uid: Option<u32>) -> Result<(), EnrollError> {
            self.log
                .borrow_mut()
                .push(format!("delete_fence {} {uid:?}", agent.as_str()));
            self.check("delete_fence")
        }

        async fn leftovers(&self, _agent: &AgentId) -> Result<Vec<String>, EnrollError> {
            Ok(self
                .present
                .borrow()
                .clone()
                .unwrap_or_else(|| strings(&["the sealed SecretID", "the enroll state file"])))
        }
    }

    fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    fn state(live: &[&str], pending: &[&str], retiring: &[&str]) -> AgentState {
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
    async fn remove_runs_in_order() {
        let fake = Fake::default().listing(&["l", "a"]);
        let out = remove_agent(&fake, &hobi(), state(&["a"], &["p"], &["r"]))
            .await
            .unwrap();
        assert_eq!(
            fake.log(),
            strings(&[
                "stop_agent hobi",
                "revoke_access",
                "remove_identity hobi",
                "remove_enrollment",
                "read_role_id",
                "entity maknae-agent-hobi",
                "set_entity_disabled maknae-agent-hobi true",
                "list",
                "state",
                "destroy:a",
                "destroy:p",
                "destroy:r",
                "destroy:l",
                "remove_sealed_secret",
                "remove_state",
                "delete_fence hobi Some(990)",
            ])
        );
        assert_eq!(fake.states(), vec![state(&[], &[], &["a", "p", "r", "l"])]);
        assert_eq!(
            out,
            RemoveOutcome {
                destroyed: 4,
                role_absent: false
            }
        );
    }

    #[tokio::test]
    async fn remove_stops_the_fence_after_the_agent_and_deletes_the_table_last() {
        let fake = Fake::default().listing(&["a"]);
        remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap();
        let log = fake.log();
        assert_eq!(log.first().map(String::as_str), Some("stop_agent hobi"));
        assert_eq!(
            log.last().map(String::as_str),
            Some("delete_fence hobi Some(990)")
        );
        assert_eq!(
            log.iter().filter(|l| l.starts_with("delete_fence")).count(),
            1
        );
    }

    #[tokio::test]
    async fn remove_with_the_role_already_absent_still_deletes_the_table() {
        let fake = Fake::failing(&["role_missing"]).with_entity(None);
        let out = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap();
        assert!(out.role_absent);
        assert_eq!(
            fake.log()[fake.log().len() - 2..],
            strings(&["remove_state", "delete_fence hobi Some(990)"])[..]
        );
    }

    #[tokio::test]
    async fn a_failed_vault_step_in_remove_leaves_the_table() {
        for failing in [
            "find_role_id",
            "entity",
            "set_entity_disabled",
            "list",
            "destroy:a",
            "remove_sealed_secret",
            "remove_state",
        ] {
            let fake = Fake::failing(&[failing]).listing(&["a"]);
            remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
                .await
                .unwrap_err();
            assert!(
                !fake.log().iter().any(|l| l.starts_with("delete_fence")),
                "{failing}: {:?}",
                fake.log()
            );
        }
        let fake = Fake::failing(&["role_missing"]);
        remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(!fake.log().iter().any(|l| l.starts_with("delete_fence")));
    }

    #[tokio::test]
    async fn a_rerun_after_a_failed_vault_step_deletes_the_table_last() {
        let failed = Fake::failing(&["destroy:a"]).listing(&["a"]);
        remove_agent(&failed, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(!failed.log().iter().any(|l| l.starts_with("delete_fence")));
        let kept = failed.states().last().cloned().unwrap();
        assert_eq!(kept.uid, Some(990));

        let rerun = Fake::default().listing(&["a"]);
        remove_agent(&rerun, &hobi(), kept).await.unwrap();
        assert_eq!(
            rerun.log().last().map(String::as_str),
            Some("delete_fence hobi Some(990)")
        );
    }

    fn uidless(live: &[&str]) -> AgentState {
        AgentState {
            uid: None,
            ..state(live, &[], &[])
        }
    }

    #[tokio::test]
    async fn the_record_uid_is_kept_in_the_state_before_the_record_is_removed() {
        for failing in ["find_role_id", "entity", "set_entity_disabled", "list"] {
            let failed = Fake::failing(&[failing]).listing(&["a"]);
            remove_with_record(&failed, &hobi(), uidless(&["a"]), Some(990))
                .await
                .unwrap_err();
            let log = failed.log();
            assert_eq!(
                log.first().map(String::as_str),
                Some("state"),
                "{failing}: {log:?}"
            );
            assert!(
                log.contains(&"remove_enrollment".to_string()),
                "{failing}: {log:?}"
            );
            assert_eq!(failed.states()[0], state(&["a"], &[], &[]), "{failing}");
            let kept = failed.states().last().cloned().unwrap();
            assert_eq!(kept.uid, Some(990), "{failing}");

            let rerun = Fake::default().listing(&["a"]);
            remove_with_record(&rerun, &hobi(), kept, None)
                .await
                .unwrap();
            assert_eq!(
                rerun.log().last().map(String::as_str),
                Some("delete_fence hobi Some(990)"),
                "{failing}"
            );
        }
    }

    #[tokio::test]
    async fn a_state_that_already_holds_the_uid_is_not_rewritten() {
        for record in [None, Some(990)] {
            let fake = Fake::default().listing(&["a"]);
            remove_with_record(&fake, &hobi(), state(&["a"], &[], &[]), record)
                .await
                .unwrap();
            assert_eq!(
                fake.log().first().map(String::as_str),
                Some("stop_agent hobi")
            );
            assert_eq!(fake.states().len(), 1, "{record:?}");
        }
    }

    #[tokio::test]
    async fn a_failed_uid_write_removes_nothing() {
        let fake = Fake::failing(&["state#1"]);
        remove_with_record(&fake, &hobi(), uidless(&["a"]), Some(990))
            .await
            .unwrap_err();
        assert_eq!(fake.log(), strings(&["state"]));
    }

    #[tokio::test]
    async fn the_record_uid_wins_over_the_state_uid() {
        let fake = Fake::default().listing(&["a"]);
        let mut other = state(&["a"], &[], &[]);
        other.uid = Some(5);
        remove_with_record(&fake, &hobi(), other, Some(990))
            .await
            .unwrap();
        assert_eq!(fake.states()[0].uid, Some(990));
        assert_eq!(
            fake.log().last().map(String::as_str),
            Some("delete_fence hobi Some(990)")
        );
    }

    #[tokio::test]
    async fn a_failed_table_delete_fails_the_removal() {
        let fake = Fake::failing(&["delete_fence"]).listing(&["a"]);
        let e = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "delete_fence failed"),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_stop_removes_nothing() {
        let fake = Fake::failing(&["stop_agent"]);
        let e = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "stop_agent failed"),
            "{e:?}"
        );
        assert_eq!(fake.log(), strings(&["stop_agent hobi"]));
    }

    #[tokio::test]
    async fn a_failed_revoke_removes_nothing() {
        let fake = Fake::failing(&["revoke_access"]);
        let e = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "revoke_access failed"),
            "{e:?}"
        );
        assert_eq!(fake.log(), strings(&["stop_agent hobi", "revoke_access"]));
    }

    type Host = std::rc::Rc<agent_access::tests::FakeHost>;

    fn revoking_ops(
        tag: &str,
        owner: Option<agent_access::Account>,
    ) -> (
        super::super::agent::tests::Scratch,
        super::super::agent::tests::Scratch,
        RealRemoveOps,
        Host,
    ) {
        use super::super::agent::tests::{scratch_anchor, unreachable_vault};
        let (agents_dir, agents) = scratch_anchor(&format!("{tag}-agents"));
        let (private_dir, private) = scratch_anchor(&format!("{tag}-private"));
        std::fs::create_dir(agents_dir.join("hobi")).unwrap();
        let host = Host::default();
        let ops = RealRemoveOps {
            vault: unreachable_vault(tag, private),
            agents,
            root: agents_dir.to_path_buf(),
            runner: Box::new(host.clone()),
            owner,
            units: no_units(),
            units_owner: nix::unistd::geteuid().as_raw(),
            etc_owner: nix::unistd::geteuid().as_raw(),
        };
        (agents_dir, private_dir, ops, host)
    }

    fn me() -> agent_access::Account {
        let uid = nix::unistd::geteuid();
        agent_access::Account {
            name: nix::unistd::User::from_uid(uid).unwrap().unwrap().name,
            uid: uid.as_raw(),
        }
    }

    fn no_units() -> Box<dyn Fn() -> Result<maknae_io::Anchor, EnrollError>> {
        Box::new(|| Err(EnrollError::State("no unit directory in this test".into())))
    }

    fn fence_ops(
        tag: &str,
        runner: Box<dyn agent_access::Run>,
    ) -> (super::super::agent::tests::Scratch, RealRemoveOps) {
        use super::super::agent::tests::{scratch_anchor, unreachable_vault};
        let (_p, private) = scratch_anchor(&format!("{tag}-private"));
        let (_a, agents) = scratch_anchor(&format!("{tag}-agents"));
        let (units_dir, _) = scratch_anchor(&format!("{tag}-units"));
        let path = units_dir.to_path_buf();
        let ops = RealRemoveOps {
            vault: unreachable_vault(tag, private),
            agents,
            root: PathBuf::from("/srv/cfg"),
            runner,
            owner: None,
            units: Box::new(move || {
                maknae_io::open_anchor(
                    &path,
                    maknae_io::AnchorRequired {
                        owner: None,
                        mode_mask: None,
                    },
                    maknae_io::StrategyPref::Auto,
                )
                .map_err(|e| io_error(&path, e))
            }),
            units_owner: nix::unistd::geteuid().as_raw(),
            etc_owner: nix::unistd::geteuid().as_raw(),
        };
        (units_dir, ops)
    }

    #[test]
    fn the_fence_uid_comes_from_the_record_else_the_state() {
        assert_eq!(fence_owner(Some(990), Some(5)), Some(990));
        assert_eq!(fence_owner(None, Some(990)), Some(990));
        assert_eq!(fence_owner(Some(990), None), Some(990));
        assert_eq!(fence_owner(None, None), None);
    }

    #[cfg(not(target_os = "macos"))]
    fn fence_drop_ins(units: &Path) -> [PathBuf; 2] {
        let rules = units.join("maknae-agent-fence@hobi.service.d");
        let user = units.join("user@990.service.d");
        for d in [&rules, &user] {
            std::fs::create_dir(d).unwrap();
        }
        std::fs::write(rules.join("rules.conf"), "").unwrap();
        std::fs::write(user.join("maknae-fence-hobi.conf"), "").unwrap();
        [rules, user]
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn remove_tears_the_fence_down_drop_ins_before_the_table() {
        let host = Host::default();
        let (units, ops) = fence_ops("fence-owner", Box::new(host.clone()));
        let dirs = fence_drop_ins(&units);
        ops.delete_fence(&hobi(), Some(990)).unwrap();
        assert_eq!(
            host.calls(),
            [
                "/usr/bin/systemctl disable | --now | maknae-agent-fence@hobi.service",
                "/usr/bin/systemctl daemon-reload",
                "/usr/bin/systemctl stop | user@990.service",
                "/usr/bin/pgrep -u | 990",
                "/usr/sbin/nft list | table | inet | maknae_agent_990",
                "/usr/sbin/nft delete | table | inet | maknae_agent_990",
            ]
        );
        for d in dirs {
            assert!(std::fs::symlink_metadata(&d).is_err(), "{d:?}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn remove_with_no_uid_anywhere_removes_the_drop_ins_and_names_the_table_left() {
        let host = Host::default();
        let (units, ops) = fence_ops("fence-none", Box::new(host.clone()));
        let dirs = fence_drop_ins(&units);
        let e = ops.delete_fence(&hobi(), None).unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentFenceUidUnknown { agent } if agent == "hobi"),
            "{e:?}"
        );
        assert_eq!(
            host.calls(),
            [
                "/usr/bin/systemctl disable | --now | maknae-agent-fence@hobi.service",
                "/usr/bin/systemctl daemon-reload",
            ]
        );
        for d in dirs {
            assert!(std::fs::symlink_metadata(&d).is_err(), "{d:?}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn remove_with_the_table_already_gone_succeeds() {
        use super::super::agent_fence::tests::Nft;
        let nft = std::rc::Rc::new(Nft {
            refuse: Some("/usr/sbin/nft list"),
            why: "Error: No such file or directory",
            ..Nft::serving(String::new())
        });
        let (_units, ops) = fence_ops("fence-gone", Box::new(nft.clone()));
        ops.delete_fence(&hobi(), Some(990)).unwrap();
        assert_eq!(
            nft.log.borrow().last().map(String::as_str),
            Some("/usr/sbin/nft list table inet maknae_agent_990")
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_table_nft_cannot_list_is_named_not_skipped() {
        let host = Host::new(
            agent_access::tests::FakeHost::default()
                .refusing("/usr/sbin/nft list | table | inet | maknae_agent_990"),
        );
        let (_units, ops) = fence_ops("fence-eperm", Box::new(host.clone()));
        let e = ops.delete_fence(&hobi(), Some(990)).unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentFenceLeft { uid: Some(990), .. }),
            "{e:?}"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_unit_directory_that_cannot_open_leaves_the_fence_named() {
        let host = Host::default();
        let (_units, mut ops) = fence_ops("fence-nounits", Box::new(host.clone()));
        ops.units = no_units();
        let e = ops.delete_fence(&hobi(), Some(990)).unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentFenceLeft { uid: Some(990), detail, .. }
                if detail.contains("no unit directory")),
            "{e:?}"
        );
        assert!(!host.calls().iter().any(|c| c.contains("nft")));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn stopping_an_agent_whose_account_is_gone_finds_and_unbinds_its_helper() {
        let host = Host::default();
        let (units, ops) = fence_ops("stop-launch", Box::new(host.clone()));
        let agent_dir = units.join(agent_unit::drop_in_dir(&hobi()));
        let helper_dir = units.join(agent_unit::launch_drop_in_dir(990));
        for d in [&agent_dir, &helper_dir] {
            std::fs::create_dir(d).unwrap();
        }
        std::fs::write(
            agent_dir.join(agent_unit::LAUNCH_DROP_IN_FILE),
            agent_unit::agent_wants_launch(990),
        )
        .unwrap();
        std::fs::write(
            helper_dir.join(agent_unit::HELPER_DROP_IN_FILE),
            agent_unit::launch_binds_agent(&hobi(), "/home/hobi"),
        )
        .unwrap();
        ops.stop_agent(&hobi()).unwrap();
        assert!(host.calls()[0].starts_with("/usr/bin/systemctl stop | maknae-agent@hobi.service"));
        assert!(!agent_dir.join(agent_unit::LAUNCH_DROP_IN_FILE).exists());
        assert!(std::fs::symlink_metadata(&helper_dir).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_remove_runs_no_nft() {
        let host = Host::default();
        let (_units, ops) = fence_ops("fence-macos", Box::new(host.clone()));
        ops.delete_fence(&hobi(), Some(990)).unwrap();
        assert!(host.calls().is_empty());
    }

    #[test]
    fn revoke_without_a_record_has_no_account_to_revoke() {
        let (_a, _p, ops, host) = revoking_ops("rm-noowner", None);
        assert!(ops.revoke_access(&hobi()).is_ok());
        assert!(host.calls().is_empty());
    }

    #[test]
    fn revoke_reads_every_grant_entry_whose_file_is_present() {
        let (d, _p, ops, host) = revoking_ops("rm-present", Some(me()));
        std::fs::write(d.join("hobi").join(maknae_config::ENROLLMENT_FILE), "x").unwrap();
        std::fs::write(d.join("hobi").join(maknae_config::PERSONA_FILE), "x").unwrap();
        ops.revoke_access(&hobi()).unwrap();
        let calls = host.calls();
        assert_eq!(calls.len(), 8, "{calls:?}");
        assert!(calls.iter().any(|c| c.ends_with("/hobi/enrollment.yaml")));
        assert!(calls.iter().any(|c| c.ends_with("/hobi/persona.md")));
        assert!(!calls.iter().any(|c| c.ends_with("/hobi/agent.yaml")));
        let root = d.display().to_string();
        assert!(calls.iter().all(|c| c.contains(&root)), "{calls:?}");
    }

    #[test]
    fn an_account_that_no_longer_exists_is_skipped_on_macos_only() {
        let gone = agent_access::Account {
            name: "maknae-test-no-such-account".into(),
            uid: 990,
        };
        let (_a, _p, ops, host) = revoking_ops("rm-gone", Some(gone.clone()));
        ops.revoke_access(&hobi()).unwrap();
        assert_eq!(
            host.calls().is_empty(),
            cfg!(target_os = "macos"),
            "{:?}",
            host.calls()
        );
        let text = unresolved_warning(Path::new("/etc/maknae"), &gone);
        assert!(
            text.contains("\"maknae-test-no-such-account\" (uid 990) no longer exists")
                && text.contains("/etc/maknae")
                && text.contains("chmod -h -a"),
            "{text}"
        );
    }

    #[test]
    fn a_failed_removal_leaves_the_enrollment_for_the_rerun() {
        let d = scratch("partial");
        let own = d.join("hobi");
        std::fs::write(own.join(maknae_config::AGENT_CLIENT_FILE), "x").unwrap();
        std::fs::create_dir(own.join(maknae_config::ENROLLMENT_FILE)).unwrap();
        std::fs::write(own.join(maknae_config::ENROLLMENT_FILE).join("x"), "x").unwrap();
        let agents = maknae_io::open_anchor(
            &d,
            maknae_io::AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        assert!(remove_enrollment_file(&agents, &hobi()).is_err());
        assert!(!own.join(maknae_config::AGENT_CLIENT_FILE).exists());
        assert!(own.join(maknae_config::ENROLLMENT_FILE).exists());
        std::fs::remove_dir_all(own.join(maknae_config::ENROLLMENT_FILE)).unwrap();
        std::fs::write(own.join(maknae_config::ENROLLMENT_FILE), "x").unwrap();
        remove_enrollment_file(&agents, &hobi()).unwrap();
        assert!(!own.join(maknae_config::ENROLLMENT_FILE).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn remove_never_names_another_agent_or_the_daemons_mount() {
        let fake = Fake::default().listing(&["l"]);
        remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap();
        let scopes = fake.scopes.borrow().clone();
        assert!(!scopes.is_empty());
        for (mount, role) in &scopes {
            assert_eq!(mount, MOUNT);
            assert_eq!(role, ROLE);
        }
        for line in fake.log() {
            assert!(!line.contains("lease"), "{line}");
            if line.starts_with("entity ") || line.starts_with("set_entity_disabled ") {
                assert!(line.contains("maknae-agent-hobi"), "{line}");
            }
        }
    }

    #[tokio::test]
    async fn a_missing_entity_is_refused_and_names_what_remains() {
        let other_role = entity_facts(false, &[(ENTITY_MOUNT, "another-role-id")]);
        let other_mount = entity_facts(false, &[("auth/other/", ROLE_ID)]);
        for entity in [
            None,
            Some(entity_facts(false, &[])),
            Some(other_mount),
            Some(other_role),
        ] {
            let fake = Fake::default().with_entity(entity);
            let e = remove_agent(&fake, &hobi(), state(&["a"], &["p"], &[]))
                .await
                .unwrap_err();
            assert!(
                matches!(&e, EnrollError::AgentEntityMissing { agent, entity, mount, remains }
                    if agent == "hobi" && entity == "maknae-agent-hobi" && mount == MOUNT && !remains.is_empty()),
                "{e:?}"
            );
            let shown = e.to_string();
            assert!(
                shown.contains("sealed SecretID")
                    && shown.contains("state file")
                    && shown.contains("a, p"),
                "{shown}"
            );
            assert_eq!(
                fake.log(),
                strings(&[
                    "stop_agent hobi",
                    "revoke_access",
                    "remove_identity hobi",
                    "remove_enrollment",
                    "read_role_id",
                    "entity maknae-agent-hobi"
                ])
            );
        }
    }

    #[tokio::test]
    async fn a_failed_destroy_keeps_the_accessor_recorded() {
        let fake = Fake::failing(&["destroy:b"]);
        let e = remove_agent(&fake, &hobi(), state(&["a", "b"], &[], &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentRemoveRetireFailed { agent, accessors }
                if agent == "hobi" && *accessors == strings(&["b"])),
            "{e:?}"
        );
        assert_eq!(fake.states().last(), Some(&state(&[], &[], &["b"])));
        let log = fake.log();
        assert_eq!(log.last().map(String::as_str), Some("state"));
        assert!(!log.contains(&"remove_sealed_secret".to_string()));
        assert!(!log.contains(&"remove_state".to_string()));
    }

    #[tokio::test]
    async fn a_failed_entity_disable_destroys_nothing() {
        let fake = Fake::failing(&["set_entity_disabled"]);
        remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(!fake.log().iter().any(|l| l.starts_with("destroy:")));
        assert!(!fake.log().contains(&"remove_sealed_secret".to_string()));
    }

    #[tokio::test]
    async fn an_enrollment_removal_failure_touches_nothing_else() {
        let fake = Fake::failing(&["remove_enrollment"]);
        remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert_eq!(
            fake.log(),
            strings(&[
                "stop_agent hobi",
                "revoke_access",
                "remove_identity hobi",
                "remove_enrollment"
            ])
        );
    }

    #[test]
    fn remove_agent_tells_the_operator_to_reload() {
        let out = summary(
            Locale::EnUs,
            &hobi(),
            &RemoveOutcome {
                destroyed: 2,
                role_absent: false,
            },
        );
        assert!(out.contains(RELOAD_COMMAND), "{out}");
        assert!(out.contains("hobi") && out.contains('2'), "{out}");
        assert!(out.contains("policy.yaml"), "{out}");
    }

    #[tokio::test]
    async fn a_missing_role_completes_locally_and_skips_vault() {
        let fake = Fake::failing(&["role_missing"]).with_entity(None);
        let out = remove_agent(&fake, &hobi(), state(&["a"], &["p"], &[]))
            .await
            .unwrap();
        assert_eq!(
            fake.log(),
            strings(&[
                "stop_agent hobi",
                "revoke_access",
                "remove_identity hobi",
                "remove_enrollment",
                "read_role_id",
                "entity maknae-agent-hobi",
                "remove_sealed_secret",
                "remove_state",
                "delete_fence hobi Some(990)",
            ])
        );
        assert_eq!(
            out,
            RemoveOutcome {
                destroyed: 0,
                role_absent: true
            }
        );
    }

    #[tokio::test]
    async fn a_missing_role_with_a_live_entity_refuses_and_keeps_local_files() {
        let fake = Fake::failing(&["role_missing"]);
        let e = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentRoleMissing { mount, entity, remains, .. }
                if mount == MOUNT && entity == "maknae-agent-hobi" && !remains.is_empty()),
            "{e:?}"
        );
        let shown = e.to_string();
        assert!(
            shown.contains("role was not found") && shown.contains("still exists"),
            "{shown}"
        );
        let log = fake.log();
        assert!(!log.contains(&"remove_sealed_secret".to_string()));
        assert!(!log.contains(&"remove_state".to_string()));
        assert!(!log
            .iter()
            .any(|l| l.starts_with("destroy:") || l.starts_with("set_entity")));
    }

    #[tokio::test]
    async fn a_role_read_error_that_is_not_a_404_refuses() {
        let fake = Fake::failing(&["find_role_id"]);
        remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert_eq!(
            fake.log(),
            strings(&[
                "stop_agent hobi",
                "revoke_access",
                "remove_identity hobi",
                "remove_enrollment",
                "read_role_id"
            ])
        );
    }

    #[tokio::test]
    async fn a_present_role_with_a_missing_entity_still_refuses() {
        let fake = Fake::default().with_entity(None);
        let e = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(matches!(e, EnrollError::AgentEntityMissing { .. }), "{e:?}");
        assert!(!fake.log().contains(&"remove_sealed_secret".to_string()));
    }

    #[tokio::test]
    async fn remains_names_only_what_exists() {
        let fake = Fake::default().with_entity(None);
        *fake.present.borrow_mut() = Some(Vec::new());
        let e = remove_agent(&fake, &hobi(), state(&[], &[], &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentEntityMissing { remains, .. } if remains.is_empty()),
            "{e:?}"
        );
        let fake = Fake::default().with_entity(None);
        *fake.present.borrow_mut() = Some(strings(&["the enroll state file"]));
        let e = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentEntityMissing { remains, .. }
                if *remains == strings(&["the enroll state file", "SecretID accessors a"])),
            "{e:?}"
        );
    }

    #[test]
    fn an_absent_role_is_reported_in_the_summary() {
        let out = summary(
            Locale::EnUs,
            &hobi(),
            &RemoveOutcome {
                destroyed: 0,
                role_absent: true,
            },
        );
        assert!(
            out.contains("role and entity for agent hobi were already absent"),
            "{out}"
        );
        assert!(!out.contains("gone with"), "{out}");
        assert!(out.contains(RELOAD_COMMAND), "{out}");
    }

    #[test]
    fn resolve_mount_branches() {
        let a = hobi();
        let r = |rec, st| resolve_mount(&a, rec, st);
        assert_eq!(r(Some("m"), "").unwrap(), "m");
        assert_eq!(r(None, "m").unwrap(), "m");
        assert_eq!(r(Some("m"), "m").unwrap(), "m");
        let e = r(None, "").unwrap_err();
        assert!(e.to_string().contains("not enrolled"), "{e}");
        let e = r(Some("m1"), "m2").unwrap_err();
        assert!(
            e.to_string().contains("m1") && e.to_string().contains("m2"),
            "{e}"
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maknae-rm-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("hobi")).unwrap();
        d
    }

    #[test]
    fn remove_leaves_policy_yaml() {
        let d = scratch("policy");
        std::fs::write(d.join("hobi").join(maknae_config::ENROLLMENT_FILE), "x").unwrap();
        std::fs::write(d.join("hobi").join("policy.yaml"), "subjects: []").unwrap();
        std::fs::write(d.join("hobi").join(maknae_config::AGENT_CLIENT_FILE), "x").unwrap();
        std::fs::write(
            d.join("hobi").join(maknae_config::PERSONA_FILE),
            "You are hobi.",
        )
        .unwrap();
        let agents = maknae_io::open_anchor(
            &d,
            maknae_io::AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        remove_enrollment_file(&agents, &hobi()).unwrap();
        remove_enrollment_file(&agents, &hobi()).unwrap();
        assert!(!d.join("hobi").join(maknae_config::ENROLLMENT_FILE).exists());
        assert!(!d
            .join("hobi")
            .join(maknae_config::AGENT_CLIENT_FILE)
            .exists());
        assert!(d.join("hobi").join(maknae_config::PERSONA_FILE).exists());
        assert_eq!(
            std::fs::read_to_string(d.join("hobi").join("policy.yaml")).unwrap(),
            "subjects: []"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_removed_agent_directory_counts_as_removed() {
        let d = scratch("gone");
        let agents = maknae_io::open_anchor(
            &d,
            maknae_io::AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        std::fs::remove_dir_all(d.join("hobi")).unwrap();
        remove_enrollment_file(&agents, &hobi()).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_non_directory_at_the_agent_path_still_refuses() {
        let d = scratch("notdir");
        let agents = maknae_io::open_anchor(
            &d,
            maknae_io::AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        std::fs::remove_dir_all(d.join("hobi")).unwrap();
        std::os::unix::fs::symlink("/tmp", d.join("hobi")).unwrap();
        assert!(remove_enrollment_file(&agents, &hobi()).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[derive(Parser, Debug)]
    struct Cli {
        #[command(flatten)]
        args: RemoveAgentArgs,
    }

    #[test]
    fn the_token_comes_from_a_file_or_the_prompt_never_an_argument() {
        let ok = Cli::try_parse_from(["maknae", "hobi", "--token-file", "/t"]).unwrap();
        assert_eq!(ok.args.token_file, Some(PathBuf::from("/t")));
        assert!(Cli::try_parse_from(["maknae", "hobi", "--token", "s.x"]).is_err());
        assert!(Cli::try_parse_from(["maknae"]).is_err());
    }

    #[tokio::test]
    async fn a_missing_role_names_recorded_accessors_only_when_there_are_some() {
        let present = strings(&["the sealed SecretID", "the enroll state file"]);
        for (recorded, extra) in [
            (&[][..], None),
            (&["a", "p"][..], Some("SecretID accessors a, p")),
        ] {
            let fake = Fake::failing(&["role_missing"]);
            let e = remove_agent(&fake, &hobi(), state(recorded, &[], &[]))
                .await
                .unwrap_err();
            let mut want = present.clone();
            want.extend(extra.map(String::from));
            assert!(
                matches!(&e, EnrollError::AgentRoleMissing { remains, .. } if *remains == want),
                "{e:?}"
            );
        }
    }

    fn real_remove_ops(
        tag: &str,
    ) -> (
        super::super::agent::tests::Scratch,
        super::super::agent::tests::Scratch,
        RealRemoveOps,
    ) {
        use super::super::agent::tests::{scratch_anchor, unreachable_vault};
        let (agents_dir, agents) = scratch_anchor(&format!("{tag}-agents"));
        let (private_dir, private) = scratch_anchor(&format!("{tag}-private"));
        let ops = RealRemoveOps {
            vault: unreachable_vault(tag, private),
            agents,
            root: agents_dir.to_path_buf(),
            runner: Box::new(agent_access::tests::FakeHost::default()),
            owner: None,
            units: no_units(),
            units_owner: nix::unistd::geteuid().as_raw(),
            etc_owner: nix::unistd::geteuid().as_raw(),
        };
        (agents_dir, private_dir, ops)
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_real_removal_deletes_the_fence_table_of_a_retired_uid_no_one_holds() {
        use super::super::agent::tests::{scratch_anchor, unreachable_vault};
        let (agents_dir, agents) = scratch_anchor("rm-retire-agents");
        let (_private_dir, private) = scratch_anchor("rm-retire-private");
        let host = std::rc::Rc::new(agent_access::tests::FakeHost::default());
        let ops = RealRemoveOps {
            vault: unreachable_vault("rm-retire", private),
            agents,
            root: agents_dir.to_path_buf(),
            runner: Box::new(host.clone()),
            owner: None,
            units: no_units(),
            units_owner: nix::unistd::geteuid().as_raw(),
            etc_owner: nix::unistd::geteuid().as_raw(),
        };
        std::fs::create_dir(agents_dir.join("hobi")).unwrap();
        let uid = 2_147_000_123;
        assert_eq!(maknae_io::user_by_uid(uid).unwrap(), None);
        ops.retire_uid(&hobi(), uid).unwrap();
        let stop = format!("/usr/bin/systemctl stop | user@{uid}.service");
        assert!(host.calls().contains(&stop), "{:?}", host.calls());
    }

    #[cfg(not(target_os = "macos"))]
    fn sealed_leaf() -> PathBuf {
        PathBuf::from(super::super::agent::cred_path(&hobi()).file_name().unwrap())
    }

    #[test]
    fn real_remove_enrollment_unlinks_the_record() {
        let (agents_dir, _private_dir, ops) = real_remove_ops("rm-enrollment");
        let record = agents_dir.join("hobi").join(maknae_config::ENROLLMENT_FILE);
        std::fs::create_dir(agents_dir.join("hobi")).unwrap();
        std::fs::write(&record, "x").unwrap();
        ops.remove_enrollment(&hobi()).unwrap();
        assert!(!record.exists());
    }

    #[test]
    fn real_remove_state_unlinks_the_state_file() {
        let (_agents_dir, private_dir, ops) = real_remove_ops("rm-state");
        let path = private_dir.join(super::super::agent::state_file(&hobi()));
        std::fs::write(&path, "x").unwrap();
        ops.remove_state(&hobi()).unwrap();
        assert!(!path.exists());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn real_leftovers_name_what_is_on_disk_and_removal_clears_it() {
        let (_agents_dir, private_dir, ops) = real_remove_ops("rm-leftovers");
        assert_eq!(ops.leftovers(&hobi()).await.unwrap(), Vec::<String>::new());
        let sealed = private_dir.join(sealed_leaf());
        std::fs::write(&sealed, "x").unwrap();
        assert!(sealed_secret_present(&ops.vault.private, &hobi())
            .await
            .unwrap());
        assert_eq!(
            ops.leftovers(&hobi()).await.unwrap(),
            strings(&["the sealed SecretID"])
        );
        std::fs::write(
            private_dir.join(super::super::agent::state_file(&hobi())),
            "x",
        )
        .unwrap();
        assert_eq!(
            ops.leftovers(&hobi()).await.unwrap(),
            strings(&["the sealed SecretID", "the enroll state file"])
        );
        ops.remove_sealed_secret(&hobi()).await.unwrap();
        assert!(!sealed.exists());
        assert!(!sealed_secret_present(&ops.vault.private, &hobi())
            .await
            .unwrap());
        ops.remove_state(&hobi()).unwrap();
        assert_eq!(ops.leftovers(&hobi()).await.unwrap(), Vec::<String>::new());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn real_leftovers_on_macos_name_the_state_file_and_no_unsealed_secret() {
        let (_agents_dir, private_dir, ops) = real_remove_ops("rm-leftovers-macos");
        let id = AgentId::parse("neversealedprobe").unwrap();
        assert_eq!(ops.leftovers(&id).await.unwrap(), Vec::<String>::new());
        std::fs::write(private_dir.join(super::super::agent::state_file(&id)), "x").unwrap();
        assert_eq!(
            ops.leftovers(&id).await.unwrap(),
            strings(&["the enroll state file"])
        );
        ops.remove_state(&id).unwrap();
        assert_eq!(ops.leftovers(&id).await.unwrap(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn run_remove_agent_off_root_is_refused_before_anything_else() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let cli = Cli::try_parse_from(["maknae", "hobi"]).unwrap();
        let got = run_remove_agent(&cli.args, Locale::EnUs).await;
        assert!(matches!(got, Err(EnrollError::NotRoot)), "{got:?}");
    }

    #[tokio::test]
    async fn removal_retires_every_recorded_old_uid_before_the_enrollment_goes() {
        let fake = Fake::default();
        let mut s = state(&["a"], &[], &[]);
        s.retired_uids = vec![610];
        remove_agent(&fake, &hobi(), s).await.unwrap();
        let log = fake.log();
        let at = |l: &str| log.iter().position(|x| x == l).unwrap();
        assert!(at("revoke_access") < at("retire_uid hobi 610"), "{log:?}");
        assert!(
            at("retire_uid hobi 610") < at("remove_enrollment"),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn a_removal_whose_retire_fails_keeps_the_enrollment_and_the_old_uid() {
        let fake = Fake::failing(&["retire_uid"]);
        let mut s = state(&["a"], &[], &[]);
        s.retired_uids = vec![610];
        remove_agent(&fake, &hobi(), s).await.unwrap_err();
        assert!(!fake.log().contains(&"remove_enrollment".to_string()));
    }

    mod identity {
        use super::super::super::agent::tests::{scratch_anchor, Scratch};
        use super::super::super::artifact_table::{agent_identity_rows, ContentKind};
        use super::*;

        struct Etc {
            etc: Scratch,
            private: maknae_io::Anchor,
        }

        fn owner() -> u32 {
            nix::unistd::geteuid().as_raw()
        }

        fn etc(tag: &str) -> Etc {
            let (etc, _) = scratch_anchor(&format!("{tag}-etc"));
            std::fs::create_dir(etc.join("identity")).unwrap();
            std::fs::create_dir(etc.join("private")).unwrap();
            let private = maknae_io::open_anchor(
                &etc.join("private"),
                maknae_io::AnchorRequired {
                    owner: None,
                    mode_mask: None,
                },
                maknae_io::StrategyPref::Auto,
            )
            .unwrap();
            Etc { etc, private }
        }

        /// Each of `agent`'s identity files as it sits under the scratch root.
        fn files(e: &Etc, agent: &AgentId, macos: bool) -> Vec<PathBuf> {
            agent_identity_rows(agent, macos)
                .into_iter()
                .map(|r| e.etc.join(r.path.strip_prefix("/etc/maknae").unwrap()))
                .collect()
        }

        fn place(e: &Etc, agent: &AgentId, macos: bool) {
            for f in files(e, agent, macos) {
                std::fs::write(f, b"x").unwrap();
            }
        }

        #[tokio::test]
        async fn removal_takes_the_public_halves_out_of_the_registry_before_the_enrollment() {
            let fake = Fake::default().listing(&["a"]);
            remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
                .await
                .unwrap();
            let log = fake.log();
            let at = |l: &str| log.iter().position(|x| x == l).unwrap();
            assert!(
                at("stop_agent hobi") < at("remove_identity hobi"),
                "{log:?}"
            );
            assert!(
                at("remove_identity hobi") < at("remove_enrollment"),
                "{log:?}"
            );

            let jin = AgentId::parse("jin").unwrap();
            for macos in [false, true] {
                let e = etc(&format!("rm-identity-{macos}"));
                place(&e, &hobi(), macos);
                place(&e, &jin, macos);
                remove_identity_files(&e.private, &e.etc, owner(), &hobi(), macos).unwrap();
                for f in files(&e, &hobi(), macos) {
                    assert!(!f.exists(), "macos {macos}: {}", f.display());
                }
                for f in files(&e, &jin, macos) {
                    assert!(f.exists(), "macos {macos}: {}", f.display());
                }
                remove_identity_files(&e.private, &e.etc, owner(), &hobi(), macos).unwrap();
            }
            assert_eq!(
                files(&etc("rm-identity-paths"), &hobi(), false)
                    .iter()
                    .map(|f| f.file_name().unwrap().to_string_lossy().into_owned())
                    .collect::<Vec<_>>(),
                [
                    "agent-hobi-identity-key.cred",
                    "maknae-agent-hobi.pub",
                    "helper-hobi-identity-key.cred",
                    "maknae-helper-hobi.pub",
                ]
            );
        }

        #[tokio::test]
        async fn a_failed_registry_removal_leaves_the_enrollment_in_place() {
            let fake = Fake::failing(&["remove_identity"]).listing(&["a"]);
            let e = remove_agent(&fake, &hobi(), state(&["a"], &[], &[]))
                .await
                .unwrap_err();
            assert!(
                matches!(&e, EnrollError::State(m) if m == "remove_identity failed"),
                "{e:?}"
            );
            assert!(!fake.log().contains(&"remove_enrollment".to_string()));
            assert!(!fake.log().iter().any(|l| l.starts_with("delete_fence")));

            let e = etc("rm-identity-stuck");
            place(&e, &hobi(), false);
            let stuck = e.etc.join("identity/maknae-agent-hobi.pub");
            std::fs::remove_file(&stuck).unwrap();
            std::fs::create_dir(&stuck).unwrap();
            std::fs::write(stuck.join("held"), b"x").unwrap();
            let err = remove_identity_files(&e.private, &e.etc, owner(), &hobi(), false)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("/etc/maknae/identity/maknae-agent-hobi.pub"),
                "{err}"
            );
            for f in files(&e, &hobi(), false)
                .iter()
                .filter(|f| f.extension().is_some_and(|x| x == "cred"))
            {
                assert!(f.exists(), "{}", f.display());
            }
        }

        #[test]
        fn a_registry_directory_refused_for_its_mode_fails_the_removal_and_the_leftover_check() {
            use std::os::unix::fs::PermissionsExt;
            for macos in [false, true] {
                let e = etc(&format!("rm-identity-mode-{macos}"));
                place(&e, &hobi(), macos);
                std::fs::set_permissions(
                    e.etc.join("identity"),
                    std::fs::Permissions::from_mode(0o775),
                )
                .unwrap();
                let dir = e.etc.join("identity").display().to_string();
                let err = remove_identity_files(&e.private, &e.etc, owner(), &hobi(), macos)
                    .unwrap_err()
                    .to_string();
                assert!(err.contains(&dir), "macos {macos}: {err}");
                for f in files(&e, &hobi(), macos) {
                    assert!(f.exists(), "macos {macos}: {}", f.display());
                }
                let err = identity_leftovers(&e.private, &e.etc, owner(), &hobi(), macos)
                    .unwrap_err()
                    .to_string();
                assert!(err.contains(&dir), "macos {macos}: {err}");
            }
        }

        #[cfg(not(target_os = "macos"))]
        #[tokio::test]
        async fn the_real_removal_takes_all_four_identity_files_away_and_no_other_agents() {
            use std::os::unix::fs::PermissionsExt;
            let (root, private, ops, _host) = revoking_ops("identity-real", None);
            std::fs::create_dir(root.join("identity")).unwrap();
            std::fs::set_permissions(
                root.join("identity"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            let files = |id: &str| {
                [
                    private.join(format!("agent-{id}-identity-key.cred")),
                    private.join(format!("helper-{id}-identity-key.cred")),
                    root.join("identity").join(format!("maknae-agent-{id}.pub")),
                    root.join("identity")
                        .join(format!("maknae-helper-{id}.pub")),
                ]
            };
            for f in files("hobi").iter().chain(&files("jin")) {
                std::fs::write(f, b"x").unwrap();
            }
            assert!(ops
                .leftovers(&hobi())
                .await
                .unwrap()
                .iter()
                .any(|l| l.contains("identity")));

            ops.remove_identity(&hobi()).await.unwrap();
            for f in files("hobi") {
                assert!(!f.exists(), "{}", f.display());
            }
            for f in files("jin") {
                assert!(f.exists(), "{}", f.display());
            }
            let left = ops.leftovers(&hobi()).await.unwrap();
            assert!(!left.iter().any(|l| l.contains("identity")), "{left:?}");
        }

        #[tokio::test]
        async fn leftovers_name_an_identity_file_that_survived() {
            let id = AgentId::parse("neversealedprobe").unwrap();
            for macos in [false, true] {
                let e = etc(&format!("rm-identity-left-{macos}"));
                let left = || identity_leftovers(&e.private, &e.etc, owner(), &id, macos).unwrap();
                assert_eq!(left(), Vec::<String>::new(), "macos {macos}");
                let rows = agent_identity_rows(&id, macos);
                let mut want = Vec::new();
                for (row, f) in rows.iter().zip(files(&e, &id, macos)) {
                    std::fs::write(&f, b"x").unwrap();
                    let name = match &row.content {
                        ContentKind::SealedKey(k) => {
                            format!("the sealed identity key {}", k.credential_path().display())
                        }
                        ContentKind::IdentityPublic(c) => format!(
                            "the registry entry {}",
                            maknae_vault::identity_registry_file(
                                Path::new("/etc/maknae"),
                                &c.subject()
                            )
                            .display()
                        ),
                        other => panic!("{other:?}"),
                    };
                    assert_eq!(left(), std::slice::from_ref(&name), "macos {macos}");
                    std::fs::remove_file(&f).unwrap();
                    want.push(name);
                }
                assert_eq!(want.len(), if macos { 1 } else { 4 });
                place(&e, &id, macos);
                let mut all = left();
                all.sort();
                want.sort();
                assert_eq!(all, want, "macos {macos}");
                remove_identity_files(&e.private, &e.etc, owner(), &id, macos).unwrap();
                assert_eq!(left(), Vec::<String>::new(), "macos {macos}");
            }

            let (agents_dir, private_dir, ops) = real_remove_ops("rm-identity-real");
            std::fs::create_dir(agents_dir.join("identity")).unwrap();
            let registry = agents_dir.join("identity/maknae-agent-neversealedprobe.pub");
            std::fs::write(&registry, b"x").unwrap();
            assert_eq!(
                ops.leftovers(&id).await.unwrap(),
                ["the registry entry /etc/maknae/identity/maknae-agent-neversealedprobe.pub"]
            );
            std::fs::remove_file(&registry).unwrap();
            #[cfg(not(target_os = "macos"))]
            {
                std::fs::write(
                    private_dir.join("helper-neversealedprobe-identity-key.cred"),
                    b"x",
                )
                .unwrap();
                assert_eq!(
                    ops.leftovers(&id).await.unwrap(),
                    ["the sealed identity key /etc/maknae/private/helper-neversealedprobe-identity-key.cred"]
                );
            }
            let _ = private_dir;
        }
    }
}
