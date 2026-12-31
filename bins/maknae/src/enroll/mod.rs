//! `maknae enroll` — elevated provisioning of a host that first start has given its certificate
//! authority. Writes the configuration, places the graph key and, when `minting.yaml` asks for a
//! mint, the Egress Daemon's minting login; the individual mechanisms live in the sibling
//! modules:
//!
//! - [`artifact_table`] — the pure §4.6 row manifest.
//! - [`artifact_write`] — applies rows to disk (chown/chmod/restorecon/YAML).
//! - [`helper`] — the hidden operator-context re-exec target (`enroll-helper`).
//!
//! **Privilege descent (spec §4.1, no `unsafe`):** the steps that must run AS
//! the operator (the CLI configuration read and write) are re-exec'd via
//! `sudo -u $SUDO_USER` with `XDG_RUNTIME_DIR=/run/user/$SUDO_UID`
//! pinned ([`run_helper`]) — never an in-process uid drop (`unsafe` is forbidden
//! outside `maknae-sys`, ADR-0027, and `nix` cfg-gates the direct drop APIs off
//! Apple targets anyway).
//! Root performs every privileged mutation FIRST; its last act is spawning the
//! final operator-context child and reporting — monotonic descent by flow order.

mod agent;
mod agent_access;
mod agent_apparmor;
mod agent_fence;
#[cfg(any(target_os = "macos", test))]
mod agent_launchd;
#[cfg(not(target_os = "macos"))]
mod agent_seal;
mod agent_unit;
pub mod artifact_table;
pub mod artifact_write;
mod daemon_login;
mod egress_minting;
mod helper;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod keychain_write;
mod remove_agent;
mod secret_slot;

use crate::stderr::errln;
pub(crate) use agent_access::{Host, Platform, Ran, Run};
use clap::{Args, Subcommand};
use maknae_config::Value;
use maknae_io::program::{command, Program};
use maknae_io::MaknaeSecret;
use maknae_msgs::{detect_locale, msg, Locale, MsgId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use yaml_rust2::Yaml;
use zeroize::Zeroizing;

/// How an administrator reads `agent`'s process log on this host.
pub(crate) fn agent_process_log(agent: &maknae_config::AgentId) -> String {
    #[cfg(target_os = "macos")]
    return agent_launchd::stderr_path(Path::new(agent_launchd::LOG_ROOT), agent)
        .display()
        .to_string();
    #[cfg(not(target_os = "macos"))]
    format!("journalctl -u {}", agent_unit::unit_name(agent))
}

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug)]
pub enum EnrollError {
    Clock(String),
    /// Preflight: not running as root (euid != 0).
    NotRoot,
    /// Preflight: root but `$SUDO_UID`/`$SUDO_USER` absent — bare root refused
    /// (spec §4.1: "require euid 0 and `$SUDO_UID`/`$SUDO_USER`").
    MissingSudoContext,
    /// Preflight: `$SUDO_UID` names no passwd entry.
    UnknownOperator(u32),
    /// Preflight: `$SUDO_USER` disagrees with the passwd name for `$SUDO_UID`.
    SudoUserMismatch {
        sudo_user: String,
        passwd_name: String,
    },
    /// A file read/write failed.
    Io {
        path: PathBuf,
        source: String,
    },
    /// A passwd/group lookup or `chown` failed.
    Owner(String),
    /// A `maknae-vault` operation failed (Vault client build, RoleID read,
    /// SecretID mint/destroy, CA-chain fetch).
    Vault(maknae_vault::VaultError),
    /// An external command failed to spawn or exited non-zero.
    Command {
        program: String,
        detail: String,
    },
    /// The operator-context helper landed at the wrong euid/egid.
    HelperContextMismatch {
        expected_uid: u32,
        got_uid: u32,
        expected_gid: u32,
        got_gid: u32,
    },
    /// The helper still carries root's supplementary groups after the `sudo -u`
    /// switch — refuses itself (spec §4.1: "a helper still holding root's
    /// groups proves a capability the real CLI won't have").
    HelperStillPrivileged,
    /// The re-exec'd helper reported a verb-level failure.
    HelperFailed {
        verb: &'static str,
        detail: String,
    },
    /// The daemon-surface HRoT capability gate (spec §4.1 step 1) failed. On
    /// Linux this is a real root `systemd-creds encrypt --with-key=tpm2` ->
    /// `decrypt` round-trip (the same mechanism the step-5 daemon seal uses —
    /// version-agnostic, unlike the `systemd-analyze has-tpm2` verb which is
    /// absent on RHEL 9's systemd 252, #93).
    HrotUnavailable {
        detail: String,
    },
    /// No Vault token was supplied (`--token-file` absent/empty and the
    /// interactive prompt returned empty).
    MissingToken,
    /// `--vault-url` could not be parsed into a host:port to reachability-probe.
    InvalidVaultUrl,
    /// A Vault mount failed the mount shape check (#240b). Its own variant: the message names
    /// its source, never `--vault-url`.
    InvalidVaultMount(String),
    /// `--userpass-mount`, `--kv-mount` or `--user-prefix` failed its shape check.
    InvalidVaultLayout(String),
    /// os-release names neither a Red Hat nor a Debian family distribution.
    UnsupportedDistribution,
    /// os-release could not be read under its root-artifact requirement.
    OsRelease(String),
    /// Generating or encoding the Egress Daemon's sealing key failed.
    Seal(maknae_seal::SealError),
    /// Vault's port could not be labeled `maknae_vault_port_t` (#839).
    VaultPortLabel {
        port: u16,
        detail: String,
    },
    /// The reachability probe (spec §4.1 step 1) could not reach Vault.
    VaultUnreachable {
        url: String,
        detail: String,
    },
    /// State (enroll-state.yaml / the helper's job payload) failed to parse.
    State(String),
    #[cfg(any(target_os = "macos", test))]
    SecretIdShape,
    #[cfg(any(target_os = "macos", test))]
    SealKeyShape,
    #[cfg(any(target_os = "macos", test))]
    GraphKeyShape,
    /// A keychain operation (delete/add/verify) on a plane's System keychain
    /// item failed, or the add landed elsewhere.
    #[cfg(any(test, target_os = "macos"))]
    Keychain {
        op: &'static str,
        detail: String,
    },
    #[cfg(target_os = "macos")]
    NotDeveloperIdSigned {
        binary: String,
        reason: String,
    },
    #[cfg(target_os = "macos")]
    NotRootInstalled {
        path: String,
        detail: String,
    },
    #[cfg(target_os = "macos")]
    NotInstalled {
        path: String,
    },
    MintingOnMacos,
    /// `egress/minting.yaml` is present but unusable.
    MintingConfig {
        path: PathBuf,
        detail: String,
    },
    MemberOrphanedAccessor {
        member: String,
        accessor: String,
        cause: String,
        state: PathBuf,
        recorded: bool,
    },
    MemberRetireFailed {
        member: String,
        accessors: Vec<String>,
        state: PathBuf,
        cause: Option<String>,
    },
    /// The host's enrollment completed; the step enrolling the Egress Daemon's minting login did not.
    MintingFailed(Box<EnrollError>),
    /// The host's enrollment completed; taking back a minting login no longer configured did not.
    MintingWithdrawFailed(Box<EnrollError>),
    /// The host's enrollment completed; placing `maknaed`'s Vault login did not.
    DaemonLoginFailed(Box<EnrollError>),
    /// The host's enrollment completed; taking back `maknaed`'s Vault login, or removing a
    /// drop-in no record names, did not.
    DaemonLoginWithdrawFailed {
        record: Option<PathBuf>,
        cause: Box<EnrollError>,
    },
    /// `bindings.yaml` could not be read, planned or written.
    Bindings(String),
    Agent(maknae_vault::agent_enroll::AgentEnrollError),
    AgentAlreadyEnrolled(String),
    AgentRekeyRefused {
        agent: String,
        field: &'static str,
        recorded: String,
        given: String,
    },
    AgentRetireFailed {
        agent: String,
        accessors: Vec<String>,
        access: Option<Box<EnrollError>>,
    },
    AgentOrphanedAccessor {
        accessor: String,
        cause: String,
        recorded: bool,
    },
    HostNotEnrolled(String),
    AgentBound {
        agent: String,
        account: String,
        role: &'static str,
    },
    AgentNotInAgentGroup {
        account: String,
        group: &'static str,
    },
    AgentGroupMissing {
        group: &'static str,
    },
    AgentEntityMissing {
        agent: String,
        entity: String,
        mount: String,
        remains: Vec<String>,
    },
    AgentRoleMissing {
        agent: String,
        mount: String,
        entity: String,
        remains: Vec<String>,
    },
    AgentRemoveRetireFailed {
        agent: String,
        accessors: Vec<String>,
    },
    AgentPrefixMissing,
    AgentIdentityChanged {
        agent: String,
        account: String,
        recorded: u32,
        current: u32,
    },
    AgentAccess {
        agent: String,
        grant: bool,
        path: PathBuf,
        entry: String,
        detail: String,
    },
    FenceInput {
        what: &'static str,
        detail: String,
    },
    AgentFenceLeft {
        agent: String,
        uid: Option<u32>,
        detail: String,
    },
    AgentFenceUidUnknown {
        agent: String,
    },
    #[cfg(not(target_os = "macos"))]
    AgentOldUidLeft {
        agent: String,
        uid: u32,
        holder: agent::UidHolder,
        detail: String,
    },
}

impl std::fmt::Display for EnrollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrollError::NotRoot => write!(f, "must run as root (via sudo)"),
            EnrollError::MissingSudoContext => write!(
                f,
                "refusing bare root: $SUDO_UID/$SUDO_USER absent — run via `sudo maknae enroll`"
            ),
            EnrollError::UnknownOperator(uid) => write!(f, "no passwd entry for uid {uid}"),
            EnrollError::SudoUserMismatch {
                sudo_user,
                passwd_name,
            } => write!(
                f,
                "$SUDO_USER={sudo_user:?} does not match the passwd name {passwd_name:?} for $SUDO_UID"
            ),
            EnrollError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            EnrollError::Owner(msg) => write!(f, "{msg}"),
            EnrollError::Vault(e) => write!(f, "{e}"),
            EnrollError::Command { program, detail } => write!(f, "{program}: {detail}"),
            EnrollError::HelperContextMismatch {
                expected_uid,
                got_uid,
                expected_gid,
                got_gid,
            } => write!(
                f,
                "operator-context helper landed at uid={got_uid} gid={got_gid}, expected uid={expected_uid} gid={expected_gid}"
            ),
            EnrollError::HelperStillPrivileged => {
                write!(f, "operator-context helper still holds root's groups")
            }
            EnrollError::HelperFailed { verb, detail } => {
                write!(f, "enroll-helper {verb} failed: {detail}")
            }
            EnrollError::HrotUnavailable { detail } => {
                write!(f, "no hardware root of trust available: {detail}")
            }
            EnrollError::MissingToken => write!(f, "no Vault token supplied"),
            EnrollError::InvalidVaultUrl => write!(
                f,
                "--vault-url must be https://<host>:<port>, with no user name or password"
            ),
            EnrollError::InvalidVaultMount(msg) => write!(f, "invalid Vault mount: {msg}"),
            EnrollError::InvalidVaultLayout(msg) => write!(f, "invalid Vault setting: {msg}"),
            EnrollError::UnsupportedDistribution => write!(
                f,
                "cannot tell where to publish the Egress Daemon's public key: os-release names neither a Red Hat nor a Debian family distribution"
            ),
            EnrollError::OsRelease(msg) => write!(f, "cannot read os-release: {msg}"),
            EnrollError::Seal(e) => write!(f, "the Egress Daemon's sealing key: {e}"),
            EnrollError::VaultUnreachable { url, detail } => {
                write!(f, "cannot reach Vault at {url}: {detail}")
            }
            EnrollError::VaultPortLabel { port, detail } => write!(
                f,
                "cannot label Vault's port tcp/{port} maknae_vault_port_t: {detail}; nothing was minted or changed in Vault"
            ),
            EnrollError::State(msg) => write!(f, "{msg}"),
            EnrollError::Clock(msg) => write!(f, "{msg}"),
            #[cfg(any(target_os = "macos", test))]
            EnrollError::SecretIdShape => write!(
                f,
                "the minted SecretID is not a lowercase UUID — refusing to hand it to the keychain"
            ),
            #[cfg(any(target_os = "macos", test))]
            EnrollError::SealKeyShape => write!(
                f,
                "the sealing key's hex form is not lower-case hex of a bounded PKCS#8 key — refusing to hand it to the keychain"
            ),
            #[cfg(any(target_os = "macos", test))]
            EnrollError::GraphKeyShape => write!(
                f,
                "the kernel graph key's hex form is not 64 lower-case hex digits — refusing to hand it to the keychain"
            ),
            #[cfg(any(test, target_os = "macos"))]
            EnrollError::Keychain { op, detail } => write!(f, "keychain {op} failed: {detail}"),
            #[cfg(target_os = "macos")]
            EnrollError::NotDeveloperIdSigned { binary, reason } => write!(
                f,
                "{binary} is not a Developer ID release build of this team ({reason}); the keychain item would trust it (ADR-0018 decision 6)"
            ),
            #[cfg(target_os = "macos")]
            EnrollError::NotRootInstalled { path, detail } => write!(
                f,
                "{path} could be replaced by a non-root user ({detail}); the keychain item would trust whatever sits there"
            ),
            #[cfg(target_os = "macos")]
            EnrollError::NotInstalled { path } => write!(
                f,
                "{path} is not installed — install the Maknae package first"
            ),
            EnrollError::MintingOnMacos => write!(
                f,
                "credential minting is Linux-only: custody of agent-<id>-seal-key is not built on macOS (ADR-0038); remove github_apps from /etc/maknae/egress/minting.yaml and do not pass --rotate-seal-key"
            ),
            EnrollError::MintingConfig { path, detail } => write!(
                f,
                "{}: {detail}; it must be owned root:_maknae-egress with mode 0640 (no other bits) and hold a valid minting configuration, or be absent",
                path.display()
            ),
            EnrollError::MemberOrphanedAccessor {
                member,
                accessor,
                cause,
                recorded: false,
                ..
            } => write!(
                f,
                "{cause}; the SecretID just minted for {member} (accessor {accessor}) could not be destroyed and is not recorded; the next `maknae enroll` finds it in Vault's accessor list and retires it"
            ),
            EnrollError::MemberOrphanedAccessor {
                member,
                accessor,
                cause,
                state,
                recorded: true,
            } => write!(
                f,
                "{cause}; the SecretID just minted for {member} (accessor {accessor}) could not be destroyed; it stays recorded under pending in {}, and the next `maknae enroll` retires it",
                state.display()
            ),
            EnrollError::MemberRetireFailed {
                member,
                accessors,
                state,
                cause,
            } => write!(
                f,
                "these SecretID accessors of {member} could not be destroyed: {}{}; they stay recorded in {}, and the next `maknae enroll` retries them",
                accessors.join(", "),
                cause.as_deref().map(|c| format!(" ({c})")).unwrap_or_default(),
                state.display()
            ),
            EnrollError::MintingFailed(e) => write!(
                f,
                "the host is enrolled; enrolling the Egress Daemon's minting login failed: {e}"
            ),
            EnrollError::MintingWithdrawFailed(e) => write!(
                f,
                "the host is enrolled; minting.yaml configures no GitHub App, and taking back the Egress Daemon's minting login failed: {e}"
            ),
            EnrollError::DaemonLoginFailed(e) => write!(
                f,
                "the host is enrolled; placing maknaed's Vault login failed: {e}"
            ),
            EnrollError::DaemonLoginWithdrawFailed { record, cause } => {
                write!(
                    f,
                    "the host is enrolled; tls.internal.ca is not vault, and taking back maknaed's Vault login failed: {cause}"
                )?;
                match record {
                    Some(record) => write!(
                        f,
                        ". Its SecretIDs stay recorded in {}: enroll again to retry, or {}",
                        record.display(),
                        daemon_login::way_out(record)
                    ),
                    None => Ok(()),
                }
            }
            EnrollError::Bindings(m) => f.write_str(m),
            EnrollError::Agent(e) => write!(f, "{e}"),
            EnrollError::AgentAlreadyEnrolled(agent) => write!(
                f,
                "agent {agent} is already enrolled; pass --rotate to replace its SecretID"
            ),
            EnrollError::AgentRekeyRefused {
                agent,
                field,
                recorded,
                given,
            } => write!(
                f,
                "agent {agent} is enrolled with {field} {recorded}, not {given}; --rotate keeps the {field}, so de-enroll the agent before changing it"
            ),
            EnrollError::AgentRetireFailed {
                agent,
                accessors,
                access,
            } => {
                write!(
                    f,
                    "agent {agent} has its new SecretID, but these earlier SecretID accessors could not be destroyed: {}; they stay recorded, and the next --rotate retries them. A disabled Vault entity for this agent stays disabled until a --rotate retires them all",
                    accessors.join(", ")
                )?;
                match access {
                    Some(e) => write!(f, ". Also: {e}"),
                    None => Ok(()),
                }
            }
            EnrollError::AgentOrphanedAccessor {
                accessor,
                cause,
                recorded: false,
            } => write!(
                f,
                "{cause}; the SecretID just minted (accessor {accessor}) could not be destroyed and is not recorded; the next `maknae enroll agent --rotate` finds it in Vault's accessor list and retires it"
            ),
            EnrollError::AgentOrphanedAccessor {
                accessor,
                cause,
                recorded: true,
            } => write!(
                f,
                "{cause}; the SecretID just minted (accessor {accessor}) could not be destroyed; it stays recorded under pending in the agent's state file, and the next `maknae enroll agent --rotate` retires it"
            ),
            EnrollError::HostNotEnrolled(detail) => write!(
                f,
                "this host is not enrolled ({detail}); run `sudo maknae enroll` first"
            ),
            EnrollError::AgentBound {
                agent,
                account,
                role,
            } => write!(
                f,
                "account {account} is bound to {role} in bindings.yaml, so it is a person's account and cannot be agent {agent}; give the Agent Daemon its own service account"
            ),
            EnrollError::AgentNotInAgentGroup { account, group } => write!(
                f,
                "account {account} is not in the {group} group; add it with `{}`, then run enroll again",
                agent::agent_group_command(account)
            ),
            EnrollError::AgentGroupMissing { group } => write!(
                f,
                "the {group} group does not exist; the Maknae package creates it, so reinstall the package, or create it with `{}`, then run enroll again",
                agent::agent_group_create_command()
            ),
            EnrollError::AgentEntityMissing {
                agent,
                entity,
                mount,
                remains,
            } if remains.is_empty() => write!(
                f,
                "Vault has no entity {entity} with an alias on auth/{mount}/; create the AppRole role agent-{agent} on auth/{mount}/, the entity {entity} and the entity's alias on that mount named by the role's RoleID (deploy/vault-pki can create them), then run enroll again"
            ),
            EnrollError::AgentEntityMissing {
                agent,
                entity,
                mount,
                remains,
            } => write!(
                f,
                "agent {agent} is no longer loaded by maknaed after its next reload, but Vault has no entity {entity} with an alias on auth/{mount}/, so nothing in Vault was disabled or destroyed; still in place: {}. Restore the entity and its alias on that mount, named by the role's RoleID, and run remove-agent again, or clean Vault by hand",
                remains.join("; ")
            ),
            EnrollError::AgentRoleMissing {
                agent,
                mount,
                entity,
                remains,
            } => write!(
                f,
                "agent {agent}: the AppRole role was not found on mount {mount}, but the Vault entity {entity} still exists, so the mount may be wrong and nothing in Vault was disabled or destroyed; still in place: {}. Check the mount; if the agent's role and entity were deleted in Vault, run remove-agent again",
                remains.join("; ")
            ),
            EnrollError::AgentRemoveRetireFailed { agent, accessors } => write!(
                f,
                "agent {agent} is de-enrolled and its Vault entity is disabled, but these SecretID accessors could not be destroyed: {}; they stay recorded with the sealed SecretID, and running `maknae enroll remove-agent {agent}` again retries them",
                accessors.join(", ")
            ),
            EnrollError::AgentIdentityChanged {
                agent,
                account,
                recorded,
                current,
            } => write!(
                f,
                "agent {agent} was enrolled for account {account} with uid {recorded}, but {account} now has uid {current}; nothing was granted. Restore the account, or remove the agent and enroll it again"
            ),
            #[cfg(not(target_os = "macos"))]
            EnrollError::AgentOldUidLeft {
                agent,
                uid,
                holder,
                detail,
            } => {
                write!(
                    f,
                    "what agent {agent}'s old uid {uid} held is not all removed ({detail}). The state file keeps uid {uid}, and enroll retries it: `sudo maknae enroll agent {agent} --refresh-access`, or `maknae enroll remove-agent` again while removing the agent. To remove it by hand: "
                )?;
                let own = format!("`setfacl -x u:{uid}` on /etc/maknae/agents/{agent} and each file in it that `getfacl` shows with `user:{uid}`");
                let shared = format!("`setfacl -x u:{uid}` on each path under /etc/maknae that `getfacl -R /etc/maknae` shows with `user:{uid}`");
                let table = format!("`nft delete table inet maknae_agent_{uid}` once `pgrep -u {uid}` lists nothing");
                match holder {
                    agent::UidHolder::Agent(id) => write!(
                        f,
                        "{own}. Uid {uid} now belongs to agent {id}: its other grants and its fence table are {id}'s, so leave them"
                    ),
                    agent::UidHolder::Account(name) => write!(
                        f,
                        "{shared}. Uid {uid} now belongs to account {name}, so the fence table limits {name}'s egress: run {table} only once {name} need not be held to it"
                    ),
                    agent::UidHolder::Free => write!(f, "{shared}, and {table}"),
                    agent::UidHolder::Unknown(_) => write!(
                        f,
                        "first check with `getent passwd {uid}` and the other agents' enrollment.yaml that nothing else has uid {uid}, then {shared}, and {table}"
                    ),
                }
            }
            EnrollError::AgentFenceLeft { agent, uid, detail } => {
                write!(
                    f,
                    "agent {agent} was removed except for its network fence ({detail}); remove it by hand: `systemctl disable --now maknae-agent-fence@{agent}.service`, delete /etc/systemd/system/maknae-agent-fence@{agent}.service.d/rules.conf and "
                )?;
                match uid {
                    Some(uid) => write!(
                        f,
                        "/etc/systemd/system/user@{uid}.service.d/maknae-fence-{agent}.conf, run `systemctl daemon-reload` and `systemctl stop user@{uid}.service`, stop every process `pgrep -u {uid}` lists, then run `nft delete table inet maknae_agent_{uid}`"
                    ),
                    None => write!(
                        f,
                        "any /etc/systemd/system/user@*.service.d/maknae-fence-{agent}.conf, then run `systemctl daemon-reload`"
                    ),
                }
            }
            EnrollError::AgentFenceUidUnknown { agent } => write!(
                f,
                "agent {agent} was removed, but neither enrollment.yaml nor the state file recorded its account's uid, so its nftables table may remain: find the `inet maknae_agent_<uid>` table whose comment is \"maknae agent {agent}\" in `nft list ruleset` and delete it with `nft delete table inet maknae_agent_<uid>`"
            ),
            EnrollError::FenceInput { what, detail } => write!(
                f,
                "the agent's network fence cannot be rendered: {what}: {detail}; nothing was minted or changed in Vault"
            ),
            EnrollError::AgentPrefixMissing => write!(
                f,
                "/etc/maknae/egress-bounds.yaml has no agent_prefix, so agents have no model access; set it to the KV path under kv_mount where agent keys live (each agent's under <agent_prefix>/<id>/), then run enroll again"
            ),
            EnrollError::AgentAccess {
                agent,
                grant: true,
                path,
                entry,
                detail,
            } => write!(
                f,
                "could not grant `{entry}` on {} ({detail}); the agent is enrolled, but its daemon cannot read its configuration until it holds this. Fix the cause, then run `sudo maknae enroll agent {agent} --refresh-access`",
                path.display()
            ),
            EnrollError::AgentAccess {
                agent: _,
                grant: false,
                path,
                entry,
                detail,
            } => write!(
                f,
                "could not remove `{entry}` from {} ({detail}); nothing has been removed yet. Fix the cause and run `maknae enroll remove-agent` again",
                path.display()
            ),
        }
    }
}

impl std::error::Error for EnrollError {}

impl From<maknae_vault::VaultError> for EnrollError {
    fn from(e: maknae_vault::VaultError) -> Self {
        EnrollError::Vault(e)
    }
}

impl From<maknae_vault::agent_enroll::AgentEnrollError> for EnrollError {
    fn from(e: maknae_vault::agent_enroll::AgentEnrollError) -> Self {
        EnrollError::Agent(e)
    }
}

impl From<maknae_vault::agent_enroll::InvalidAgentId> for EnrollError {
    fn from(e: maknae_vault::agent_enroll::InvalidAgentId) -> Self {
        EnrollError::Agent(e.into())
    }
}

impl From<maknae_vault::agent_enroll::AccountRefusal> for EnrollError {
    fn from(e: maknae_vault::agent_enroll::AccountRefusal) -> Self {
        EnrollError::Agent(e.into())
    }
}

impl From<maknae_seal::SealError> for EnrollError {
    fn from(e: maknae_seal::SealError) -> Self {
        EnrollError::Seal(e)
    }
}

// ============================================================================
// Preflight (Step 2, pure + a small passwd seam)
// ============================================================================

/// The enrolling operator, resolved by [`preflight_check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operator {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: PathBuf,
}

/// A passwd lookup seam — real production code hits `nix::unistd::User`;
/// tests mock it. Returns `(name, home, primary_gid)`.
pub trait PasswdLookup {
    fn lookup(&self, uid: u32) -> Option<(String, PathBuf, u32)>;
}

/// The real passwd lookup, via `maknae_io::user_by_uid` (spec §4.1's path
/// rule: `getpwuid($SUDO_UID)`, never `$HOME`).
pub struct RealPasswd;

/// Resolve a passwd home directory to its canonical form (#216), falling back to
/// the value passwd gave when it cannot be resolved.
///
/// Enroll uses this for its own work: the `<home>/.maknae` CLI directory and
/// `revoke_legacy_home_access`.
///
/// An unresolvable home is not enroll's to refuse: it uses what passwd said.
fn canonical_home(dir: PathBuf) -> PathBuf {
    maknae_io::resolve_dir(&dir).unwrap_or(dir)
}

impl PasswdLookup for RealPasswd {
    fn lookup(&self, uid: u32) -> Option<(String, PathBuf, u32)> {
        let user = maknae_io::user_by_uid(uid).ok().flatten()?;
        Some((user.name, canonical_home(user.dir), user.gid.as_raw()))
    }
}

/// PURE decision: euid 0 required; `$SUDO_UID`/`$SUDO_USER` required (refuses
/// bare root); the uid must resolve in passwd, and the passwd name must match
/// `$SUDO_USER` (a forged/stale `$SUDO_USER` is refused rather than trusted
/// blindly). Real `nix`/env reads happen at the call site — this function only
/// decides, so it is exhaustively unit-testable without root or a real host.
pub fn preflight_check(
    euid: u32,
    sudo_uid: Option<u32>,
    sudo_user: Option<&str>,
    passwd: &dyn PasswdLookup,
) -> Result<Operator, EnrollError> {
    if euid != 0 {
        return Err(EnrollError::NotRoot);
    }
    let uid = sudo_uid.ok_or(EnrollError::MissingSudoContext)?;
    let user = sudo_user.ok_or(EnrollError::MissingSudoContext)?;
    let (name, home, gid) = passwd
        .lookup(uid)
        .ok_or(EnrollError::UnknownOperator(uid))?;
    if name != user {
        return Err(EnrollError::SudoUserMismatch {
            sudo_user: user.to_string(),
            passwd_name: name,
        });
    }
    Ok(Operator {
        uid,
        gid,
        name,
        home,
    })
}

// ============================================================================
// clap surface (Step 3)
// ============================================================================

/// `maknae enroll` — elevated provisioning of a host first start has prepared.
#[derive(Args, Debug, Clone)]
#[command(subcommand_negates_reqs = true, args_conflicts_with_subcommands = true)]
pub struct EnrollArgs {
    /// The Vault TLS trust anchor (a single PEM file): the Egress Daemon, the agents and each
    /// person's `maknae login` trust Vault through it.
    #[arg(long, required = true)]
    pub vault_ca: Option<PathBuf>,
    /// The Vault server address, e.g. `https://vault.example:8200`.
    #[arg(long, required = true)]
    pub vault_url: Option<String>,
    /// This deployment's identifier, the trust domain of every leaf (charset-guarded by
    /// `maknae-vault`).
    #[arg(long, required = true)]
    pub deployment_id: Option<String>,
    /// The userpass auth mount users log in through with `maknae login`. Without the flag,
    /// `vault.auth` in your `~/.maknae/maknae.yaml`, else `maknae-userpass`.
    #[arg(long)]
    pub userpass_mount: Option<String>,
    /// The KV v2 mount that holds each user's provider keys. Without the flag,
    /// `vault.kv_mount` in `/etc/maknae/egress-bounds.yaml`, else `maknae-kv`.
    #[arg(long)]
    pub kv_mount: Option<String>,
    /// The path under the KV mount that holds one folder per user. Without the flag,
    /// `vault.user_prefix` in `/etc/maknae/egress-bounds.yaml`, else `maknae/users`.
    #[arg(long)]
    pub user_prefix: Option<String>,
    /// Read the Vault token from this file instead of an interactive prompt; it is read only
    /// when the Egress Daemon's minting login, or `maknaed`'s login in `--vault-url`'s Vault, is
    /// to be placed or taken back, and is never sent to another Vault.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Override the CLI config directory (default: `<passwd-home>/.maknae`).
    #[arg(long)]
    pub cli_dir: Option<PathBuf>,
    /// Signals the operator's intent to enroll the host again; it changes no behavior.
    #[arg(long)]
    pub rotate: bool,
    /// Replace the Egress Daemon's sealing key pair even if one is already in place.
    #[arg(long)]
    pub rotate_seal_key: bool,
    /// Print raw operation detail (Vault calls, shelled-out commands) instead
    /// of the default plain-language transcript (spec §4.2).
    #[arg(long)]
    pub verbose: bool,
    #[command(subcommand)]
    pub sub: Option<EnrollSub>,
}

impl EnrollArgs {
    fn host_required(&self) -> Result<(&str, &str, &Path), EnrollError> {
        match (&self.vault_url, &self.deployment_id, &self.vault_ca) {
            (Some(url), Some(id), Some(ca)) => {
                maknae_vault::validate_deployment_id(id).map_err(EnrollError::Vault)?;
                maknae_vault::validate_vault_url(url).map_err(EnrollError::Vault)?;
                Ok((url, id, ca))
            }
            _ => Err(EnrollError::State(
                "host enrollment needs --vault-ca, --vault-url and --deployment-id".to_string(),
            )),
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
pub enum EnrollSub {
    /// Enroll an Agent Daemon: seal its own AppRole SecretID, bound to the given addresses.
    Agent(agent::AgentArgs),
    /// De-enroll an Agent Daemon: drop its enrollment, disable its entity, destroy its SecretIDs.
    RemoveAgent(remove_agent::RemoveAgentArgs),
}

/// Identity/verbosity args shared by every `enroll-helper` verb.
#[derive(Args, Debug, Clone)]
pub struct HelperIdentityArgs {
    /// The operator uid the helper must be running as (self-verification).
    #[arg(long)]
    pub euid: u32,
    /// The operator's primary gid the helper must be running as.
    #[arg(long)]
    pub egid: u32,
    #[arg(long)]
    pub verbose: bool,
}

/// The hidden `enroll-helper` subcommand's own verbs.
#[derive(Subcommand, Debug, Clone)]
pub enum HelperVerb {
    /// Write the CLI configuration set (job payload read from stdin, spec §4.1 step 7).
    Provision(HelperIdentityArgs),
    /// Read and merge the CLI configuration file without writing it (job payload on stdin).
    Check(HelperIdentityArgs),
}

/// `maknae enroll-helper` — hidden, operator-context-only. `mod.rs` is the
/// only caller (via `sudo -u`); never invoked directly by an operator.
#[derive(Args, Debug, Clone)]
pub struct HelperArgs {
    #[command(subcommand)]
    pub verb: HelperVerb,
}

// ============================================================================
// The operator-context handoff payload ("job"), sent over the helper's stdin
// pipe (spec §4.1 step 7).
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProvisionJob {
    pub cli_dir: PathBuf,
    pub macos: bool,
    pub deployment_id: String,
    pub vault_url: String,
    pub userpass_mount: Option<String>,
    pub kv_mount: String,
    pub user_prefix: String,
    pub socket_path: Option<String>,
    pub vault_ca_pem: String,
}

impl ProvisionJob {
    fn to_yaml(&self) -> String {
        let mut pairs = vec![
            (
                "cli_dir",
                Yaml::String(self.cli_dir.to_string_lossy().to_string()),
            ),
            ("macos", Yaml::Boolean(self.macos)),
            ("deployment_id", Yaml::String(self.deployment_id.clone())),
            ("vault_url", Yaml::String(self.vault_url.clone())),
            ("kv_mount", Yaml::String(self.kv_mount.clone())),
            ("user_prefix", Yaml::String(self.user_prefix.clone())),
            ("vault_ca_pem", Yaml::String(self.vault_ca_pem.clone())),
        ];
        for (key, value) in [
            ("userpass_mount", &self.userpass_mount),
            ("socket_path", &self.socket_path),
        ] {
            if let Some(v) = value {
                pairs.push((key, Yaml::String(v.clone())));
            }
        }
        artifact_write::emit_yaml(artifact_write::yaml_map(pairs))
    }

    pub(crate) fn from_yaml(text: &str) -> Result<Self, EnrollError> {
        let v = maknae_config::load_str(text)
            .map_err(|e| EnrollError::State(format!("provision job: {e:?}")))?;
        let map = match &v {
            maknae_config::Value::Map(entries) => entries,
            _ => return Err(EnrollError::State("provision job is not a map".into())),
        };
        let get_opt = |key: &str| -> Result<Option<String>, EnrollError> {
            match map.iter().find(|(k, _)| k == key) {
                None => Ok(None),
                Some((_, maknae_config::Value::Str(s))) => Ok(Some(s.clone())),
                Some(_) => Err(EnrollError::State(format!(
                    "provision job {key} is not a string"
                ))),
            }
        };
        let get_str = |key: &str| -> Result<String, EnrollError> {
            get_opt(key)?.ok_or_else(|| EnrollError::State(format!("provision job missing {key}")))
        };
        let get_bool = |key: &str| -> Result<bool, EnrollError> {
            map.iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| match v {
                    maknae_config::Value::Bool(b) => Some(*b),
                    _ => None,
                })
                .ok_or_else(|| EnrollError::State(format!("provision job missing {key}")))
        };
        Ok(ProvisionJob {
            cli_dir: PathBuf::from(get_str("cli_dir")?),
            macos: get_bool("macos")?,
            deployment_id: get_str("deployment_id")?,
            vault_url: get_str("vault_url")?,
            userpass_mount: get_opt("userpass_mount")?,
            kv_mount: get_str("kv_mount")?,
            user_prefix: get_str("user_prefix")?,
            socket_path: get_opt("socket_path")?,
            vault_ca_pem: get_str("vault_ca_pem")?,
        })
    }
}

// ============================================================================
// YAML content builders (daemon/CLI docs) — shared by mod.rs (daemon side)
// and helper.rs (CLI side, via `super::build_cli_yaml`).
// ============================================================================

const USERDBD_SOCKET_UNITS: [&str; 2] = [
    "/usr/lib/systemd/system/systemd-userdbd.socket",
    "/lib/systemd/system/systemd-userdbd.socket",
];

fn userdbd_socket_installed(
    presence: impl Fn(&Path) -> std::io::Result<bool>,
) -> Result<bool, EnrollError> {
    for unit in USERDBD_SOCKET_UNITS {
        let present = presence(Path::new(unit)).map_err(|e| EnrollError::Io {
            path: PathBuf::from(unit),
            source: e.to_string(),
        })?;
        if present {
            return Ok(true);
        }
    }
    Ok(false)
}

type Entries = Vec<(String, Value)>;

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn top_level(existing: Option<&Value>) -> Result<Entries, String> {
    match existing {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Map(entries)) => Ok(entries.clone()),
        Some(_) => Err("the document is not a mapping".to_string()),
    }
}

fn mapping<'a>(entries: &'a mut Entries, key: &str) -> Result<&'a mut Entries, String> {
    let at = match entries.iter().position(|(k, _)| k == key) {
        Some(at) => at,
        None => {
            entries.push((key.to_string(), Value::Map(Vec::new())));
            entries.len() - 1
        }
    };
    let section = &mut entries[at].1;
    if *section == Value::Null {
        *section = Value::Map(Vec::new());
    }
    match section {
        Value::Map(m) => Ok(m),
        _ => Err(format!("`{key}` is not a mapping")),
    }
}

fn set(entries: &mut Entries, key: &str, value: Value) {
    match entries.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => entries.push((key.to_string(), value)),
    }
}

fn fill(entries: &mut Entries, key: &str, value: Value) {
    if !entries.iter().any(|(k, _)| k == key) {
        entries.push((key.to_string(), value));
    }
}

fn given_or_fill(entries: &mut Entries, key: &str, given: Option<&str>, default: &str) {
    match given {
        Some(v) => set(entries, key, text(v)),
        None => fill(entries, key, text(default)),
    }
}

fn at_path<'a>(doc: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(doc, |v, key| match v {
        Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    })
}

fn str_at<'a>(doc: &'a Value, path: &[&str]) -> Option<&'a str> {
    match at_path(doc, path) {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

const LINUX_HOST: &str = "linux-host";

fn fill_deployment(deployment: &mut Entries, macos: bool, userdb_available: bool) {
    if macos {
        set(deployment, "mode", text("macos-host"));
        deployment.retain(|(k, v)| !(k == "account_source" && *v == text("userdb")));
        return;
    }
    fill(deployment, "mode", text(LINUX_HOST));
    if deployment
        .iter()
        .any(|(k, v)| k == "mode" && *v == text(LINUX_HOST))
    {
        fill(
            deployment,
            "account_source",
            text(if userdb_available { "userdb" } else { "none" }),
        );
    }
}

fn account_source_none(deployment: Option<&Value>) -> bool {
    deployment.is_some_and(|d| {
        str_at(d, &["mode"]) == Some(LINUX_HOST) && str_at(d, &["account_source"]) == Some("none")
    })
}

const PROXY_ADDRESS: &str = "127.0.0.1:9797";
const PROXY_MAX_IDENTITIES: i64 = 4096;
const PROXY_MAX_IDENTITIES_PER_SUBJECT: i64 = 256;
const DEFAULT_KV_MOUNT: &str = "maknae-kv";
const DEFAULT_USER_PREFIX: &str = "maknae/users";

fn emit(doc: &Value) -> String {
    artifact_write::emit_yaml(artifact_write::yaml_of(doc))
}

fn checked_emit(path: &Path, doc: &Value) -> Result<String, EnrollError> {
    let text = emit(doc);
    match maknae_config::load_str(&text) {
        Ok(read) if read == *doc => Ok(text),
        _ => Err(unusable(
            path,
            "a value in it would not read back as written",
        )),
    }
}

fn build_daemon_yaml(
    existing: Option<&Value>,
    deployment_id: &str,
    jsonl_path: &str,
    macos: bool,
    userdb_available: bool,
    socket_path: Option<&str>,
    principal: &Operator,
) -> Result<Value, String> {
    let mut doc = top_level(existing)?;
    set(
        mapping(&mut doc, "core")?,
        "deployment_id",
        text(deployment_id),
    );
    fill(mapping(&mut doc, "audit")?, "jsonl_path", text(jsonl_path));
    set(
        &mut doc,
        "principal",
        Value::Map(vec![
            ("name".to_string(), text(&principal.name)),
            ("uid".to_string(), Value::Int(i64::from(principal.uid))),
        ]),
    );
    fill_deployment(mapping(&mut doc, "deployment")?, macos, userdb_available);
    let proxy = mapping(&mut doc, "proxy")?;
    fill(proxy, "address", text(PROXY_ADDRESS));
    fill(proxy, "max_identities", Value::Int(PROXY_MAX_IDENTITIES));
    fill(
        proxy,
        "max_identities_per_subject",
        Value::Int(PROXY_MAX_IDENTITIES_PER_SUBJECT),
    );
    if macos {
        if let Some(sp) = socket_path {
            fill(mapping(&mut doc, "transport")?, "socket_path", text(sp));
        }
        fill(
            mapping(&mut doc, "egress")?,
            "socket_path",
            text(maknae_config::MACOS_EGRESS_SOCKET_PATH),
        );
    }
    Ok(Value::Map(doc))
}

fn build_cli_yaml(
    existing: Option<&Value>,
    deployment_id: &str,
    vault_url: &str,
    userpass_mount: Option<&str>,
    kv_mount: &str,
    user_prefix: &str,
    socket_path: Option<&str>,
) -> Result<Value, String> {
    let mut doc = top_level(existing)?;
    set(
        mapping(&mut doc, "core")?,
        "deployment_id",
        text(deployment_id),
    );
    let vault = mapping(&mut doc, "vault")?;
    set(vault, "url", text(vault_url));
    match userpass_mount {
        Some(mount) => set(vault, "auth", user_auth(mount)),
        None => fill(
            vault,
            "auth",
            user_auth(maknae_vault::DEFAULT_USERPASS_MOUNT),
        ),
    }
    set(vault, "kv_mount", text(kv_mount));
    set(vault, "user_prefix", text(user_prefix));
    if let Some(sp) = socket_path {
        set(mapping(&mut doc, "transport")?, "socket_path", text(sp));
    }
    Ok(Value::Map(doc))
}

fn user_auth(mount: &str) -> Value {
    Value::Map(vec![
        (
            "type".to_string(),
            text(maknae_vault::UserAuthMethod::Userpass.as_str()),
        ),
        ("mount".to_string(), text(mount)),
    ])
}

fn build_egress_bounds_yaml(
    existing: Option<&Value>,
    vault_url: &str,
    trust_domain: &str,
    kv_mount: Option<&str>,
    user_prefix: Option<&str>,
) -> Result<Value, String> {
    let mut doc = top_level(existing)?;
    let vault = mapping(&mut doc, "vault")?;
    set(vault, "url", text(vault_url));
    given_or_fill(vault, "kv_mount", kv_mount, DEFAULT_KV_MOUNT);
    given_or_fill(vault, "user_prefix", user_prefix, DEFAULT_USER_PREFIX);
    set(&mut doc, "deployment_id", text(trust_domain));
    Ok(Value::Map(doc))
}

/// The `section` a `config.d/` member of `etc` supplies, held to what `maknaed` requires
/// of it with `owner` for root; `None` when `config.d/` or the member is absent.
pub(crate) fn config_d(
    etc: &Path,
    owner: u32,
    section: &str,
) -> Result<Option<Value>, EnrollError> {
    let dir = etc.join("config.d");
    let present = maknae_io::presence(&dir).map_err(|e| EnrollError::Io {
        path: dir.clone(),
        source: e.to_string(),
    })?;
    if !present {
        return Ok(None);
    }
    let required = maknae_io::TargetRequired {
        owner: Some(owner),
        ..maknae_config::ROOT_ARTIFACT
    };
    maknae_config::config_d_section(etc, section, &required)
        .map_err(|e| unusable(&dir, &e.to_string()))
}

/// The `tls` section `maknaed` reads from `etc`, a `config.d/` member's in place of
/// `maknae.yaml`'s, refused as `maknaed` would refuse it.
fn host_tls(etc: &Path, owner: u32) -> Result<maknae_vault::TlsConfig, EnrollError> {
    let base = etc.join("maknae.yaml");
    let (section, from) = match config_d(etc, owner, maknae_config::TLS_SECTION)? {
        Some(section) => (Some(section), etc.join("config.d")),
        None => {
            let doc = read_config_file(&base, config_file_required(owner))?;
            let section = match doc {
                Some(Value::Map(entries)) => entries
                    .into_iter()
                    .find(|(k, _)| k == maknae_config::TLS_SECTION)
                    .map(|(_, v)| v),
                _ => None,
            };
            (section, base)
        }
    };
    maknae_vault::tls_from_section(section.as_ref(), etc).map_err(|why| unusable(&from, &why))
}

pub(crate) fn config_file_required(owner: u32) -> maknae_io::TargetRequired {
    maknae_io::TargetRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: Some(1 << 20),
    }
}

fn unusable(path: &Path, why: &str) -> EnrollError {
    EnrollError::State(format!(
        "{}: {why}; correct the file and enroll again",
        path.display()
    ))
}

fn read_config_file(
    path: &Path,
    required: maknae_io::TargetRequired,
) -> Result<Option<Value>, EnrollError> {
    let read = maknae_io::read_absolute(path, required, maknae_io::StrategyPref::Auto);
    let out = match read {
        Ok(out) => out,
        Err(e) if agent::is_not_found(&e) => return Ok(None),
        Err(e) => return Err(agent::io_error(path, e)),
    };
    let text = std::str::from_utf8(&out.value).map_err(|_| unusable(path, "not UTF-8"))?;
    maknae_config::load_str(text)
        .map(Some)
        .map_err(|e| unusable(path, &e.to_string()))
}

const AUDIT_JSONL_PATH: &str = "/var/log/maknae/audit.jsonl";

#[derive(Clone, Copy, Debug)]
struct HostInputs<'a> {
    deployment_id: &'a str,
    vault_url: &'a str,
    kv_mount: Option<&'a str>,
    user_prefix: Option<&'a str>,
    macos: bool,
    userdb_available: bool,
    principal: &'a Operator,
}

#[derive(Debug)]
struct HostFiles<'a> {
    inputs: HostInputs<'a>,
    daemon: String,
    egress_bounds: String,
    account_source_none: bool,
    kv_mount: String,
    user_prefix: String,
    socket_path: Option<String>,
}

fn host_files<'a>(
    etc: &Path,
    owner: u32,
    i: &HostInputs<'a>,
) -> Result<HostFiles<'a>, EnrollError> {
    let daemon_path = etc.join("maknae.yaml");
    let bounds_path = etc.join(maknae_config::EGRESS_BOUNDS_FILE);
    let daemon_existing = read_config_file(&daemon_path, config_file_required(owner))?;
    let bounds_existing = read_config_file(&bounds_path, config_file_required(owner))?;
    let config_d_transport = config_d(etc, owner, "transport")?;
    let config_d_deployment = config_d(etc, owner, "deployment")?;
    let daemon = build_daemon_yaml(
        daemon_existing.as_ref(),
        i.deployment_id,
        AUDIT_JSONL_PATH,
        i.macos,
        i.userdb_available,
        (i.macos && config_d_transport.is_none())
            .then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
        i.principal,
    )
    .map_err(|why| unusable(&daemon_path, &why))?;
    let transport = config_d_transport
        .as_ref()
        .or_else(|| at_path(&daemon, &["transport"]));
    let bounds = build_egress_bounds_yaml(
        bounds_existing.as_ref(),
        i.vault_url,
        i.deployment_id,
        i.kv_mount,
        i.user_prefix,
    )
    .map_err(|why| unusable(&bounds_path, &why))?;
    let read = maknae_config::bounds_from_document(&bounds)
        .map_err(|e| unusable(&bounds_path, &e.to_string()))?;
    Ok(HostFiles {
        inputs: *i,
        daemon: checked_emit(&daemon_path, &daemon)?,
        egress_bounds: checked_emit(&bounds_path, &bounds)?,
        account_source_none: account_source_none(
            config_d_deployment
                .as_ref()
                .or_else(|| at_path(&daemon, &["deployment"])),
        ),
        kv_mount: read.kv_mount,
        user_prefix: read.user_prefix,
        socket_path: transport
            .and_then(|t| str_at(t, &["socket_path"]))
            .map(str::to_string),
    })
}

struct HostWrites {
    contents: BTreeMap<PathBuf, Vec<u8>>,
    job: ProvisionJob,
    account_source_none: bool,
}

fn host_writes(
    checked: &HostFiles<'_>,
    job: &ProvisionJob,
    etc: &Path,
    owner: u32,
) -> Result<HostWrites, EnrollError> {
    let host = host_files(etc, owner, &checked.inputs)?;
    let contents = BTreeMap::from([
        (etc.join("maknae.yaml"), host.daemon.clone().into_bytes()),
        (
            etc.join(maknae_config::EGRESS_BOUNDS_FILE),
            host.egress_bounds.clone().into_bytes(),
        ),
    ]);
    Ok(HostWrites {
        contents,
        job: ProvisionJob {
            kv_mount: host.kv_mount.clone(),
            user_prefix: host.user_prefix.clone(),
            socket_path: host.socket_path.clone(),
            ..job.clone()
        },
        account_source_none: host.account_source_none,
    })
}

fn build_proxy_plane_yaml(trust_domain: &str) -> String {
    artifact_write::emit_yaml(artifact_write::yaml_map(vec![(
        "deployment_id",
        Yaml::String(trust_domain.to_string()),
    )]))
}

/// The proxy's directory and its plane file, with the file's bytes.
fn proxy_files(trust_domain: &str) -> (Vec<artifact_table::Artifact>, BTreeMap<PathBuf, Vec<u8>>) {
    let rows = artifact_table::proxy_rows();
    let contents = rows
        .iter()
        .filter(|r| r.content == artifact_table::ContentKind::ProxyPlane)
        .map(|r| {
            (
                r.path.clone(),
                build_proxy_plane_yaml(trust_domain).into_bytes(),
            )
        })
        .collect();
    (rows, contents)
}

// ============================================================================
// Reachability probe (spec §4.1 step 1) — std-only TCP connect, no TLS: a
// real "is something listening" signal without pulling rustls/reqwest into
// this crate's closed dependency enumeration.
// ============================================================================

/// PURE: parse `https://[user@]host:port[/...]` into `(host, port)`. HTTPS
/// only — an `http://` address is `None` here so enroll refuses it by name
/// before the reachability probe, rather than carrying the operator token and
/// the daemon SecretID over plaintext (self-review round 7; the daemon and deputy
/// clients already refused it, and `OperatorClient` now does too).
fn parse_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let hostport = rest.split(['/', '?', '#']).next()?;
    if hostport.contains('@') {
        return None;
    }
    let (host, port) = hostport.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    Some((host.to_string(), port))
}

fn maknae_policy_enforced(enforce: std::io::Result<bool>, policy: std::io::Result<bool>) -> bool {
    agent_unit::selinux_may_be_on(enforce) && policy.unwrap_or(true)
}

fn vault_port_label_command(port: u16) -> std::process::Command {
    let mut cmd = maknae_io::program::command_clean(
        Program::SelinuxPorts,
        &[("PATH", std::ffi::OsStr::new("/usr/sbin:/usr/bin"))],
    );
    cmd.args(["add", &port.to_string(), "vault"]);
    cmd
}

/// Maknae's domains reach Vault only on `maknae_vault_port_t`, so the port is labeled before any
/// Vault call.
fn label_vault_port(
    url: &str,
    selinux: bool,
    label: impl FnOnce(u16) -> std::io::Result<std::process::Output>,
) -> Result<(), EnrollError> {
    let (_, port) = parse_host_port(url).ok_or(EnrollError::InvalidVaultUrl)?;
    if !selinux {
        return Ok(());
    }
    label_port(port, label)
}

fn label_port(
    port: u16,
    label: impl FnOnce(u16) -> std::io::Result<std::process::Output>,
) -> Result<(), EnrollError> {
    let refused = |detail: String| EnrollError::VaultPortLabel { port, detail };
    let out = label(port).map_err(|e| refused(e.to_string()))?;
    if out.status.success() {
        return Ok(());
    }
    let mut detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.code() == Some(3) && port == 443 {
        detail.push_str(
            " Vault must listen on a port other than 443 (http_port_t), since Maknae's services may connect to Vault only on maknae_vault_port_t",
        );
    }
    Err(refused(detail))
}

/// Labels the port of `tls.internal.vault.url`, 443 when it names none, only where a label is
/// applied.
fn label_ca_vault_port(
    url: &str,
    selinux: bool,
    label: impl FnOnce(u16) -> std::io::Result<std::process::Output>,
) -> Result<(), EnrollError> {
    if !selinux {
        return Ok(());
    }
    let (_, port) = daemon_login::origin(url).ok_or_else(|| {
        EnrollError::State(format!(
            "tls.internal.vault.url {url} has no port enroll can label; nothing was changed"
        ))
    })?;
    label_port(port, label)
        .map_err(|e| EnrollError::State(format!("tls.internal.vault.url {url}: {e}")))
}

/// Labels the port first, so the probe runs on the port every later Vault call uses.
fn reach_vault(
    url: &str,
    selinux: bool,
    label: impl FnOnce(u16) -> std::io::Result<std::process::Output>,
    reach: impl FnOnce(&str) -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    label_vault_port(url, selinux, label)?;
    reach(url)
}

fn check_vault_reachable(url: &str) -> Result<(), EnrollError> {
    use std::net::ToSocketAddrs;
    let (host, port) = parse_host_port(url).ok_or(EnrollError::InvalidVaultUrl)?;
    let at = format!("{host}:{port}");
    let resolved =
        (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| EnrollError::VaultUnreachable {
                url: at.clone(),
                detail: e.to_string(),
            })?;
    let target = resolved
        .into_iter()
        .next()
        .ok_or_else(|| EnrollError::VaultUnreachable {
            url: at.clone(),
            detail: "no addresses resolved".to_string(),
        })?;
    std::net::TcpStream::connect_timeout(&target, std::time::Duration::from_secs(5)).map_err(
        |e| EnrollError::VaultUnreachable {
            url: at.clone(),
            detail: e.to_string(),
        },
    )?;
    Ok(())
}

/// The argv for the daemon TPM2-seal capability probe, writing ciphertext to
/// `out_path` (a temp file). Factored out so a unit test pins the mechanism
/// (regression guard for #93 — the `systemd-analyze has-tpm2` verb is v253+ and
/// absent on RHEL 9's systemd 252). Uses a temp FILE for the encrypt output,
/// exactly matching the command proven on Rocky 9 / systemd 252 (`… - <file>`);
/// the `- -` stdout variant is NOT relied upon (unverified framing on 252).
fn tpm2_probe_argv(out_path: &str) -> (Program, Vec<String>) {
    (
        Program::SystemdCreds,
        vec![
            "encrypt".into(),
            "--with-key=tpm2".into(),
            "--name=maknae-tpm-probe".into(),
            "-".into(),           // plaintext from stdin
            out_path.to_string(), // ciphertext to a temp file (proven form)
        ],
    )
}

/// Encrypt a probe token with the TPM2 key to a temp file, decrypt it back;
/// true iff the plaintext survives the round-trip. Version-agnostic across
/// systemd 252..257+. Runs as root during `enroll_inner` (pre privilege-drop).
///
/// Pipe-deadlock note: the probe payload is 16 bytes, far under the 64KiB pipe
/// buffer, so writing stdin then `wait()` cannot deadlock. stdout/stderr are sent
/// to /dev/null (encrypt output goes to the temp FILE, not stdout) so there is no
/// undrained pipe. DO NOT grow the probe payload — a >64KiB stdin would hang.
fn tpm2_seal_roundtrip(verbose: bool) -> bool {
    use std::io::Write;
    use std::process::Stdio;
    const PROBE: &[u8] = b"maknae-tpm-probe";
    let out_path = format!("/run/maknae-tpm-probe.{}.cred", std::process::id());
    // Unlink any stale same-name file first: `systemd-creds encrypt <file>` can
    // refuse a pre-existing output, which would yield a FALSE "no TPM2" from a
    // prior interrupted run. Runs as root; /run is not world-writable, so this is
    // not an untrusted-input path — the concern is robustness, not a symlink race.
    #[expect(
        clippy::disallowed_methods,
        reason = "unlinks the TPM2 probe's own temporary credential in /run, which systemd-creds writes by path"
    )]
    let _ = std::fs::remove_file(&out_path);
    let (bin, args) = tpm2_probe_argv(&out_path);
    let enc = command(bin)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let mut enc = match enc {
        Ok(c) => c,
        Err(e) => {
            if verbose {
                errln!("tpm2 probe spawn failed: {e}");
            }
            return false;
        }
    };
    if let Some(mut si) = enc.stdin.take() {
        let _ = si.write_all(PROBE);
    }
    let enc_ok = matches!(enc.wait(), Ok(s) if s.success());
    let result = if enc_ok {
        command(Program::SystemdCreds)
            .args(["decrypt", "--name=maknae-tpm-probe", &out_path, "-"])
            .output()
            .map(|o| o.status.success() && o.stdout == PROBE)
            .unwrap_or(false)
    } else {
        false
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "unlinks the TPM2 probe's own temporary credential in /run, which systemd-creds writes by path"
    )]
    let _ = std::fs::remove_file(&out_path); // best-effort cleanup
    result
}

/// Daemon-surface HRoT capability gate. On Linux: exercise the REAL daemon seal
/// mechanism — a root `systemd-creds encrypt --with-key=tpm2` -> `decrypt`
/// round-trip — rather than probing a version-specific presence verb. This is a
/// HARD daemon-capability gate (the caller aborts enrollment if it returns
/// false), and it proves the same TPM binding the step-5 daemon seal uses,
/// pre-mint (§4.1).
fn detect_hrot_capability(verbose: bool) -> bool {
    let ok = tpm2_seal_roundtrip(verbose);
    if verbose {
        errln!(
            "exec: {} encrypt/decrypt --with-key=tpm2 round-trip -> {ok}",
            Program::SystemdCreds
        );
    }
    ok
}

// ============================================================================
// Operator-context re-exec (spec §4.1's unified mechanism)
// ============================================================================

async fn run_helper(
    operator: &Operator,
    verb: &str,
    stdin_payload: Option<String>,
    verbose: bool,
) -> Result<(), EnrollError> {
    let exe = std::env::current_exe().map_err(|e| EnrollError::Io {
        path: PathBuf::from("<self>"),
        source: e.to_string(),
    })?;
    let mut cmd = tokio::process::Command::from(command(Program::Sudo));
    cmd.arg("-u").arg(&operator.name);
    cmd.arg(Program::Env.path())
        .arg(format!("XDG_RUNTIME_DIR=/run/user/{}", operator.uid));
    cmd.arg(&exe);
    cmd.arg("enroll-helper");
    cmd.arg(verb);
    cmd.arg("--euid").arg(operator.uid.to_string());
    cmd.arg("--egid").arg(operator.gid.to_string());
    if verbose {
        cmd.arg("--verbose");
    }
    cmd.stdin(if stdin_payload.is_some() {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    });
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    if verbose {
        errln!(
            "exec: sudo -u {} env XDG_RUNTIME_DIR=/run/user/{} {} enroll-helper {verb}",
            operator.name,
            operator.uid,
            exe.display()
        );
    }

    let mut child = cmd.spawn().map_err(|e| EnrollError::Command {
        program: Program::Sudo.to_string(),
        detail: e.to_string(),
    })?;

    if let Some(payload) = stdin_payload {
        use tokio::io::AsyncWriteExt;
        let mut stdin = child.stdin.take().expect("piped stdin requested above");
        stdin
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| EnrollError::Command {
                program: Program::Sudo.to_string(),
                detail: e.to_string(),
            })?;
        drop(stdin);
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| EnrollError::Command {
            program: Program::Sudo.to_string(),
            detail: e.to_string(),
        })?;

    if verbose && !output.stdout.is_empty() {
        crate::stderr::raw(&mut std::io::stderr(), &output.stdout);
    }

    if !output.status.success() {
        return Err(EnrollError::Command {
            program: format!("enroll-helper {verb}"),
            detail: String::from_utf8_lossy(&output.stderr).to_string(),
        });
    }
    Ok(())
}

// ============================================================================
// Token intake (spec §4.1 step 2)
// ============================================================================

/// The operator's token; the prompt names `first` when another Vault's token is asked for next.
fn intake_token(
    args: &EnrollArgs,
    locale: Locale,
    first: Option<&daemon_login::VaultAt>,
) -> Result<MaknaeSecret, EnrollError> {
    match args.token_file.as_deref() {
        None => prompt_token(&first_prompt(locale, first)),
        file => intake_token_from(file, locale),
    }
}

fn first_prompt(locale: Locale, first: Option<&daemon_login::VaultAt>) -> String {
    first.map_or_else(
        || msg(locale, MsgId::EnrollTokenPrompt).to_string(),
        |at| daemon_login::prompt(locale, at),
    )
}

fn read_token_bytes(r: &mut impl std::io::Read) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0u8; maknae_io::MAX_SECRET_BYTES + 1]);
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if n > maknae_io::MAX_SECRET_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("longer than {} bytes", maknae_io::MAX_SECRET_BYTES),
        ));
    }
    buf.truncate(n);
    Ok(buf)
}

fn intake_token_from(
    token_file: Option<&Path>,
    locale: Locale,
) -> Result<MaknaeSecret, EnrollError> {
    if let Some(path) = token_file {
        let io_err = |source: String| EnrollError::Io {
            path: path.to_path_buf(),
            source,
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "--token-file names an operator path that may be a pipe or a symlink, which maknae-io's anchored read refuses"
        )]
        let opened = std::fs::File::open(path);
        let raw = opened.and_then(|mut f| read_token_bytes(&mut f));
        let raw = raw.map_err(|e| io_err(e.to_string()))?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| io_err("stream did not contain valid UTF-8".to_owned()))?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(EnrollError::MissingToken);
        }
        return Ok(maknae_vault::operator_token(Zeroizing::new(
            trimmed.to_string(),
        ))?);
    }
    prompt_token(msg(locale, MsgId::EnrollTokenPrompt))
}

fn prompt_token(prompt: &str) -> Result<MaknaeSecret, EnrollError> {
    let raw = rpassword::prompt_password(prompt).map_err(|e| EnrollError::Io {
        path: PathBuf::from("<tty>"),
        source: e.to_string(),
    })?;
    if raw.trim().is_empty() {
        return Err(EnrollError::MissingToken);
    }
    Ok(maknae_vault::operator_token(Zeroizing::new(raw))?)
}

fn check_vault_layout(args: &EnrollArgs) -> Result<(), EnrollError> {
    if let Some(mount) = &args.userpass_mount {
        maknae_vault::UserAuth::new(maknae_vault::UserAuthMethod::Userpass, mount)
            .map_err(|e| EnrollError::InvalidVaultLayout(format!("--userpass-mount: {e}")))?;
    }
    for (flag, value) in [
        ("--kv-mount", &args.kv_mount),
        ("--user-prefix", &args.user_prefix),
    ] {
        let Some(value) = value else {
            continue;
        };
        if value.len() > maknae_config::MAX_KEY_PREFIX_BYTES {
            return Err(EnrollError::InvalidVaultLayout(format!(
                "{flag} exceeds {} bytes",
                maknae_config::MAX_KEY_PREFIX_BYTES
            )));
        }
        maknae_config::kv_fragment_is_acceptable(value)
            .map_err(|why| EnrollError::InvalidVaultLayout(format!("{flag} {why}")))?;
        if !maknae_config::vault_path_is_safe(value) {
            return Err(EnrollError::InvalidVaultLayout(format!(
                "{flag} must use only ASCII letters, digits, '.', '_', '/' and '-' (the Vault URL path alphabet)"
            )));
        }
    }
    Ok(())
}

const OS_RELEASE: &str = "/etc/os-release";
const VENDOR_OS_RELEASE: &str = "/usr/lib/os-release";
const MAX_OS_RELEASE_BYTES: u64 = 64 * 1024;

pub(crate) fn read_os_release() -> Result<String, EnrollError> {
    read_os_release_from(Path::new(OS_RELEASE), Path::new(VENDOR_OS_RELEASE), 0)
}

fn read_os_release_from(primary: &Path, vendor: &Path, owner: u32) -> Result<String, EnrollError> {
    let target = maknae_io::TargetRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: Some(MAX_OS_RELEASE_BYTES),
    };
    let read =
        |p: &Path| maknae_io::read_absolute(p, target.clone(), maknae_io::StrategyPref::Auto);
    let out = match read(primary) {
        Err(maknae_io::IoError::Symlink { .. })
        | Err(maknae_io::IoError::Io {
            kind: maknae_io::IoKind::NotFound,
            ..
        }) => match read(vendor) {
            Err(maknae_io::IoError::Symlink { .. }) => {
                return Err(EnrollError::OsRelease(format!(
                    "{p} is a symbolic link or absent, and {v} is a symbolic link too: enroll reads os-release only as a regular root-owned file, so replace {p} with a regular root:root 0644 copy of the file the links name, then re-run enroll",
                    p = primary.display(),
                    v = vendor.display()
                )))
            }
            other => other,
        },
        other => other,
    }
    .map_err(|e| EnrollError::OsRelease(e.to_string()))?;
    String::from_utf8(out.value.to_vec())
        .map_err(|_| EnrollError::OsRelease("it is not UTF-8".to_string()))
}

pub(crate) fn seal_pub_home(
    macos: bool,
    os_release: impl FnOnce() -> Result<String, EnrollError>,
) -> Result<maknae_vault::SealPubHome, EnrollError> {
    if macos {
        return Ok(maknae_vault::SealPubHome::MacOs);
    }
    maknae_vault::linux_home_from_os_release(&os_release()?)
        .ok_or(EnrollError::UnsupportedDistribution)
}

/// `Ok(false)` when nothing is at `path` or it holds no key; a file that fails its custody
/// check is refused.
pub(crate) fn seal_pub_present(path: &Path, owner: u32) -> Result<bool, EnrollError> {
    let target = maknae_io::TargetRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(maknae_vault::MAX_SEAL_PUB_BYTES as u64),
    };
    let out = match maknae_io::read_absolute(path, target, maknae_io::StrategyPref::Auto) {
        Ok(out) => out,
        Err(maknae_io::IoError::Io {
            kind: maknae_io::IoKind::NotFound,
            ..
        }) => return Ok(false),
        Err(e) => {
            return Err(EnrollError::Io {
                path: path.to_path_buf(),
                source: format!(
                    "{e}; the sealing key's public half fails its checks, and is not replaced"
                ),
            })
        }
    };
    Ok(maknae_seal::SealPublicKey::from_bytes(&out.value).is_ok())
}

pub(crate) const MAX_SEALED_CRED_BYTES: u64 = 64 * 1024;

fn retract_seal_pub(path: &Path, owner: u32) -> Result<(), EnrollError> {
    let io = |e: maknae_io::IoError| EnrollError::Io {
        path: path.to_path_buf(),
        source: e.to_string(),
    };
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(EnrollError::Io {
            path: path.to_path_buf(),
            source: "not a file path".to_string(),
        });
    };
    let required = maknae_io::AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
    };
    let anchor = match maknae_io::open_anchor(dir, required, maknae_io::StrategyPref::Auto) {
        Ok(a) => a,
        Err(maknae_io::IoError::Io {
            kind: maknae_io::IoKind::NotFound,
            ..
        }) => return Ok(()),
        Err(e) => return Err(io(e)),
    };
    anchor.remove(Path::new(name), None).map(drop).map_err(io)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GenerateStep {
    RetractPub,
    StoreCustody,
    PublishPub,
}

const GENERATE_STEPS: [GenerateStep; 3] = [
    GenerateStep::RetractPub,
    GenerateStep::StoreCustody,
    GenerateStep::PublishPub,
];

const ADD_STEPS: [GenerateStep; 2] = [GenerateStep::PublishPub, GenerateStep::StoreCustody];

fn egress_restart_command(home: maknae_vault::SealPubHome) -> &'static str {
    match home {
        maknae_vault::SealPubHome::MacOs => "launchctl kickstart -k system/io.maknae.maknae-egress",
        maknae_vault::SealPubHome::RedHat | maknae_vault::SealPubHome::Debian => {
            "systemctl try-restart maknae-egress.service"
        }
    }
}

fn seal_key_generated_line(locale: Locale, home: maknae_vault::SealPubHome) -> String {
    msg(locale, MsgId::EnrollSealKeyGenerated)
        .replace("{path}", maknae_vault::seal_pub_path(home))
        .replace("{restart}", egress_restart_command(home))
}

/// Enroll replaces the sealing key only when `rotate` asks; first start makes a missing one.
pub(crate) async fn seal_key_on_enroll(
    store: &impl crate::first_start::KeyStore,
    layout: &crate::first_start::Layout<'_>,
    rotate: bool,
    locale: Locale,
) -> Result<bool, EnrollError> {
    if !rotate {
        return Ok(false);
    }
    let _lock = crate::first_start::lock(
        layout,
        "the sealing key was not replaced; run enroll again once it has finished",
    )
    .map_err(|e| EnrollError::State(e.to_string()))?;
    place_seal_key(store, layout, crate::first_start::KeyWrite::Replace, locale).await?;
    Ok(true)
}

/// Makes a new sealing key for the Egress Daemon, and publishes its public half. An added key
/// is stored after its public half, as for every other pair; a replaced one is stored before,
/// so a running host never seals to a key that is not in custody.
pub(crate) async fn place_seal_key(
    store: &impl crate::first_start::KeyStore,
    layout: &crate::first_start::Layout<'_>,
    write: crate::first_start::KeyWrite,
    locale: Locale,
) -> Result<(), EnrollError> {
    let pub_path = layout.at(Path::new(maknae_vault::seal_pub_path(layout.home)));
    let key = maknae_seal::SealPrivateKey::generate()?;
    let private = key.to_bytes()?;
    let steps: &[GenerateStep] = match write {
        crate::first_start::KeyWrite::Add => &ADD_STEPS,
        crate::first_start::KeyWrite::Replace => &GENERATE_STEPS,
    };
    for &step in steps {
        match step {
            GenerateStep::RetractPub => retract_seal_pub(&pub_path, layout.owner)?,
            GenerateStep::StoreCustody => {
                store
                    .store(
                        artifact_table::SealedKey::EgressSeal,
                        private.expose(),
                        write,
                    )
                    .await?
            }
            GenerateStep::PublishPub => publish_seal_pub(layout, key.public_key().as_bytes())?,
        }
    }
    println!("{}", seal_key_generated_line(locale, layout.home));
    Ok(())
}

/// Writes the sealing key's public half, and the directories it lives in.
pub(crate) fn publish_seal_pub(
    layout: &crate::first_start::Layout<'_>,
    key: &[u8],
) -> Result<(), EnrollError> {
    let rows: Vec<_> = artifact_table::seal_pub_rows(layout.home)
        .iter()
        .map(|r| layout.rooted(r))
        .collect();
    let mut contents = BTreeMap::new();
    contents.insert(
        layout.at(Path::new(maknae_vault::seal_pub_path(layout.home))),
        key.to_vec(),
    );
    artifact_write::write_artifacts(&rows, &contents, layout.resolver)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GraphKeyAction {
    Create,
    Keep,
}

fn graph_key_action(present: bool) -> GraphKeyAction {
    if present {
        GraphKeyAction::Keep
    } else {
        GraphKeyAction::Create
    }
}

fn graph_store_warning(action: GraphKeyAction, store_present: bool) -> bool {
    action == GraphKeyAction::Create && store_present
}

/// Any outcome but NotFound, on the directory or the store, counts as present.
fn graph_store_present(state_dir: &Path, owner: u32) -> bool {
    let not_found = |e: &maknae_io::IoError| {
        matches!(
            e,
            maknae_io::IoError::Io {
                kind: maknae_io::IoKind::NotFound,
                ..
            }
        )
    };
    let required = maknae_io::AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(0o077),
    };
    let anchor = match maknae_io::open_anchor(state_dir, required, maknae_io::StrategyPref::Auto) {
        Ok(anchor) => anchor,
        Err(e) => return !not_found(&e),
    };
    let probe = maknae_io::TargetRequired {
        owner: Some(owner),
        mode_mask: Some(0o077),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(0),
    };
    match anchor.read(Path::new(maknae_config::state::STORE_FILE), None, probe) {
        Ok(_) => true,
        Err(e) => !not_found(&e),
    }
}

#[cfg(target_os = "macos")]
async fn graph_key_present(_custody: &Path) -> Result<bool, EnrollError> {
    keychain_write::item_presence(maknae_vault::KeychainPlane::Graph).await
}

#[cfg(not(target_os = "macos"))]
async fn graph_key_present(custody: &Path) -> Result<bool, EnrollError> {
    sealed_key_present(custody, 0, "the kernel graph key", "enroll", None)
}

/// What a refusal of a sealing key whose only fault is its mode tells the operator to run.
#[cfg(not(target_os = "macos"))]
pub(crate) const ROTATE_SEAL_KEY: &str = "rerun with --rotate-seal-key to replace the pair, then store again every credential sealed to the old key";

/// Absent only when nothing is at `path`: a credential that fails its custody check is `what`
/// present but unusable, which `who` refuses to replace. `remedy` is named when only its mode
/// is wrong.
pub(crate) fn sealed_key_present(
    path: &Path,
    owner: u32,
    what: &str,
    who: &str,
    remedy: Option<&str>,
) -> Result<bool, EnrollError> {
    let read = |mode_mask| {
        let target = maknae_io::TargetRequired {
            owner: Some(owner),
            mode_mask,
            nlink_exactly_one: true,
            regular_file: true,
            max_bytes: Some(MAX_SEALED_CRED_BYTES),
        };
        maknae_io::read_absolute(path, target, maknae_io::StrategyPref::Auto).map(drop)
    };
    Ok(read_custody(path, what, who, remedy, false, 0o077, read)?.is_some())
}

/// Reads `what` at `path` with `strict` as its mode mask, and `None` when absent. A file that
/// fails only its mode is read when `replace` is set, and is otherwise refused naming `remedy`;
/// any other failure is refused.
pub(crate) fn read_custody<T>(
    path: &Path,
    what: &str,
    who: &str,
    remedy: Option<&str>,
    replace: bool,
    strict: u32,
    read: impl Fn(Option<u32>) -> Result<T, maknae_io::IoError>,
) -> Result<Option<T>, EnrollError> {
    let e = match read(Some(strict)) {
        Ok(v) => return Ok(Some(v)),
        Err(maknae_io::IoError::Io {
            kind: maknae_io::IoKind::NotFound,
            ..
        }) => return Ok(None),
        Err(e) => e,
    };
    let refused = |remedy: Option<&str>| {
        EnrollError::Io {
        path: path.to_path_buf(),
        source: match remedy {
            Some(r) => format!(
                "{e}; {what} is present but unusable, and {who} does not replace it unless asked: {r}"
            ),
            None => format!("{e}; {what} is present but unusable, and {who} does not replace it"),
        },
    }
    };
    match read(None) {
        Ok(v) if replace => Ok(Some(v)),
        Ok(_) => Err(refused(remedy)),
        Err(_) => Err(refused(None)),
    }
}

/// Removes the credential a replacement takes the place of, so the new one is never written
/// into it; a link, or a file `owner` does not own, is refused whatever its mode.
pub(crate) fn clear_sealed(path: &Path, owner: u32, what: &str) -> Result<(), EnrollError> {
    let refused = |e: maknae_io::IoError| EnrollError::Io {
        path: path.to_path_buf(),
        source: format!("{e}; {what} is not replaced"),
    };
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(EnrollError::Io {
            path: path.to_path_buf(),
            source: "not a file path".to_string(),
        });
    };
    let required = maknae_io::AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
    };
    let not_found = |e: &maknae_io::IoError| {
        matches!(
            e,
            maknae_io::IoError::Io {
                kind: maknae_io::IoKind::NotFound,
                ..
            }
        )
    };
    let anchor = match maknae_io::open_anchor(dir, required, maknae_io::StrategyPref::Auto) {
        Ok(a) => a,
        Err(e) if not_found(&e) => return Ok(()),
        Err(e) => return Err(refused(e)),
    };
    let target = maknae_io::TargetRequired {
        owner: Some(owner),
        mode_mask: None,
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(MAX_SEALED_CRED_BYTES),
    };
    match anchor.read(Path::new(name), None, target) {
        Ok(_) => anchor
            .remove(Path::new(name), None)
            .map(drop)
            .map_err(refused),
        Err(e) if not_found(&e) => Ok(()),
        Err(e) => Err(refused(e)),
    }
}

#[cfg(target_os = "macos")]
async fn store_graph_key(
    key: maknae_io::MaknaeSecret<[u8; maknae_vault::GRAPH_KEY_BYTES]>,
    _custody: &artifact_table::Artifact,
    _verbose: bool,
    _resolver: &artifact_write::RealOwnerResolver,
    release_team: &str,
) -> Result<(), EnrollError> {
    keychain_write::add_secret_macos(
        maknae_vault::seal_key_to_hex(&key.into_zeroizing()[..])?.expose(),
        maknae_vault::KeychainPlane::Graph,
        keychain_write::DAEMON_BINARY,
        release_team,
    )
    .await
}

#[cfg(not(target_os = "macos"))]
async fn store_graph_key(
    key: maknae_io::MaknaeSecret<[u8; maknae_vault::GRAPH_KEY_BYTES]>,
    custody: &artifact_table::Artifact,
    verbose: bool,
    resolver: &artifact_write::RealOwnerResolver,
) -> Result<(), EnrollError> {
    seal_linux(
        &key.into_zeroizing()[..],
        &custody.path,
        maknae_vault::GRAPH_KEY_CRED_NAME,
        verbose,
    )
    .await?;
    artifact_write::apply_ownership_and_mode(custody, resolver)
}

async fn place_graph_key(
    args: &EnrollArgs,
    locale: Locale,
    table: &[artifact_table::Artifact],
    resolver: &artifact_write::RealOwnerResolver,
    #[cfg(target_os = "macos")] release_team: &str,
) -> Result<(), EnrollError> {
    let custody = table
        .iter()
        .find(|a| a.content == artifact_table::ContentKind::SealedGraphKey)
        .expect("artifact_table always emits exactly one SealedGraphKey row");
    let path = custody.path.display().to_string();
    let action = graph_key_action(graph_key_present(&custody.path).await?);
    let store_present = match crate::reseed::kernel_uid() {
        Ok(uid) => graph_store_present(Path::new(maknae_config::state::STATE_DIR), uid),
        Err(_) => false,
    };
    match action {
        GraphKeyAction::Create => {
            store_graph_key(
                maknae_vault::generate_graph_key()?,
                custody,
                args.verbose,
                resolver,
                #[cfg(target_os = "macos")]
                release_team,
            )
            .await?;
            println!(
                "{}",
                msg(locale, MsgId::EnrollGraphKeyCreated).replace("{path}", &path)
            );
            if graph_store_warning(action, store_present) {
                errln!("{}", msg(locale, MsgId::EnrollGraphStoreExists));
            }
        }
        GraphKeyAction::Keep => println!(
            "{}",
            msg(locale, MsgId::EnrollGraphKeyKept).replace("{path}", &path)
        ),
    }
    #[cfg(target_os = "macos")]
    artifact_write::write_file(
        custody,
        maknae_vault::pointer_document(maknae_vault::KeychainPlane::Graph).as_bytes(),
        resolver,
    )?;
    Ok(())
}

// ============================================================================
// Group membership (spec §4.1 step 6) — hand-rolled (no dep on the privileged
// `maknae-kernel` crate's `groupres.rs`; this crate stays strictly
// non-privileged per spec §3 P1, even for `enroll`).
// ============================================================================

fn is_already_maknae_group_member(name: &str, uid: u32) -> Result<bool, EnrollError> {
    let grp = maknae_io::group_by_name("maknae")
        .map_err(|e| EnrollError::Owner(format!("group maknae: {e}")))?
        .ok_or_else(|| EnrollError::Owner("no `maknae` group".to_string()))?;
    if grp.mem.iter().any(|m| m == name) {
        return Ok(true);
    }
    if let Some(user) =
        maknae_io::user_by_uid(uid).map_err(|e| EnrollError::Owner(e.to_string()))?
    {
        if user.gid == grp.gid {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn ensure_group_membership(operator: &Operator, verbose: bool) -> Result<bool, EnrollError> {
    if is_already_maknae_group_member(&operator.name, operator.uid)? {
        return Ok(false);
    }
    let (program, cmd_args): (Program, Vec<String>) = if cfg!(target_os = "macos") {
        (
            Program::Dseditgroup,
            vec![
                "-o".into(),
                "edit".into(),
                "-a".into(),
                operator.name.clone(),
                "-t".into(),
                "user".into(),
                "maknae".into(),
            ],
        )
    } else {
        (
            Program::Usermod,
            vec!["-aG".into(), "maknae".into(), operator.name.clone()],
        )
    };
    if verbose {
        errln!("exec: {} {}", program.path().display(), cmd_args.join(" "));
    }
    let status = tokio::process::Command::from(command(program))
        .args(&cmd_args)
        .status()
        .await
        .map_err(|e| EnrollError::Command {
            program: program.to_string(),
            detail: e.to_string(),
        })?;
    if !status.success() {
        return Err(EnrollError::Command {
            program: program.to_string(),
            detail: format!("exit status {status}"),
        });
    }
    Ok(true)
}

// ============================================================================
// Daemon credential sealing (spec §4.1 step 5)
// ============================================================================

/// The argv for sealing one credential under `cred_name` — the name its unit's
/// `LoadCredentialEncrypted=` pins. Factored so a unit test holds each sealed
/// name against the shipped unit: a mismatch is "Name in credential doesn't
/// match expectations" at unit start, found once already on live hardware.
fn seal_argv(cred_name: &str, out_str: &str) -> (Program, Vec<String>) {
    (
        Program::SystemdCreds,
        vec![
            "encrypt".into(),
            "--with-key=tpm2".into(),
            format!("--name={cred_name}"),
            "-".into(),
            out_str.to_string(),
        ],
    )
}

pub(crate) async fn seal_linux(
    plaintext: &[u8],
    out_path: &Path,
    cred_name: &str,
    verbose: bool,
) -> Result<(), EnrollError> {
    let out_str = out_path
        .to_str()
        .ok_or_else(|| EnrollError::Owner("non-UTF-8 seal output path".to_string()))?;
    let (bin, argv) = seal_argv(cred_name, out_str);
    if verbose {
        errln!("exec: {} {}", bin.path().display(), argv.join(" "));
    }
    let mut encrypt = command(bin);
    encrypt.args(&argv);
    seal_with(encrypt, plaintext).await?;
    artifact_write::RELABEL.restorecon(out_path);
    artifact_write::sync_to_disk(out_path)
}

/// Runs `program` with `plaintext` on its stdin and returns what it writes to its stdout.
#[cfg(not(target_os = "macos"))]
pub(crate) async fn encrypt_to_stdout(
    program: Program,
    argv: &[String],
    plaintext: &[u8],
    verbose: bool,
) -> Result<Vec<u8>, EnrollError> {
    if verbose {
        errln!("exec: {} {}", program.path().display(), argv.join(" "));
    }
    let mut encrypt = command(program);
    encrypt.args(argv);
    run_encrypt(encrypt, plaintext, std::process::Stdio::piped()).await
}

async fn seal_with(encrypt: std::process::Command, plaintext: &[u8]) -> Result<(), EnrollError> {
    run_encrypt(encrypt, plaintext, std::process::Stdio::null())
        .await
        .map(drop)
}

/// Runs `encrypt` with `plaintext` on its stdin, under umask 077 so the credential it creates
/// is never readable by group or others.
async fn run_encrypt(
    encrypt: std::process::Command,
    plaintext: &[u8],
    stdout: std::process::Stdio,
) -> Result<Vec<u8>, EnrollError> {
    use nix::sys::stat::{umask, Mode};
    use tokio::io::AsyncWriteExt;
    let mut encrypt = tokio::process::Command::from(encrypt);
    encrypt
        .stdin(std::process::Stdio::piped())
        .stdout(stdout)
        .stderr(std::process::Stdio::piped());
    let prior = umask(Mode::from_bits_truncate(0o077));
    let spawned = encrypt.spawn();
    umask(prior);
    let mut child = spawned.map_err(|e| EnrollError::Command {
        program: Program::SystemdCreds.to_string(),
        detail: e.to_string(),
    })?;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin
            .write_all(plaintext)
            .await
            .map_err(|e| EnrollError::Command {
                program: Program::SystemdCreds.to_string(),
                detail: e.to_string(),
            })?;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| EnrollError::Command {
            program: Program::SystemdCreds.to_string(),
            detail: e.to_string(),
        })?;
    if !output.status.success() {
        return Err(EnrollError::Command {
            program: "systemd-creds encrypt".to_string(),
            detail: String::from_utf8_lossy(&output.stderr).to_string(),
        });
    }
    Ok(output.stdout)
}

// ============================================================================
// Orchestration (spec §4.1 step order, exactly)
// ============================================================================

pub async fn run_enroll(args: EnrollArgs) -> ExitCode {
    run_enroll_with(args, Path::new(maknae_vault::HOST_EXTERNAL_PATH)).await
}

async fn run_enroll_with(args: EnrollArgs, external: &Path) -> ExitCode {
    let locale = detect_locale();
    // FIPS install FIRST, before any OperatorClient build (round-1 Q3).
    if let Err(e) = maknae_vault::init_crypto(external) {
        errln!("{}: {e}", msg(locale, MsgId::EnrollFailed));
        return ExitCode::FAILURE;
    }
    match &args.sub {
        Some(EnrollSub::Agent(a)) => {
            return report(agent::run_enroll_agent(a, locale).await, locale)
        }
        Some(EnrollSub::RemoveAgent(a)) => {
            return report(remove_agent::run_remove_agent(a, locale).await, locale)
        }
        None => {}
    }
    println!("{}", msg(locale, MsgId::EnrollStarted));
    report(enroll_inner(&args, locale).await, locale)
}

fn report(result: Result<String, EnrollError>, locale: Locale) -> ExitCode {
    match result {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!("{}: {e}", msg(locale, MsgId::EnrollFailed));
            ExitCode::FAILURE
        }
    }
}

/// D3 (#240b): the deputy reaches `/etc/maknae` by a USER ACL granting `rx`.
/// The directory is `root:_maknae 0750`, the deputy is in neither, and the
/// config loader refuses any world bit on that directory — so a mode change is
/// not available, and a group change would put the daemon's group on the
/// deputy or vice versa. `r` AND `x`: the anchored reader (`maknae-io`) opens the directory
/// `O_RDONLY|O_DIRECTORY`, so a search-only `--x` entry fails the open with
/// EACCES — corrected 2026-09-14 in self-review, where this constant was `x`
/// and would have left the deputy exactly as unable to open its bounds file as
/// before. Never `w`: a write-granting entry raises the group bits into the
/// loader's `0o022` mask and is refused, so the loader's check is not weakened.
const EGRESS_TRAVERSAL_ACL: &str = "u:_maknae-egress:rx";

/// The `getfacl` line [`EGRESS_TRAVERSAL_ACL`] must read back as — derived
/// from the constant, never a second copy of its permissions: `u:NAME:rx`
/// renders as `user:NAME:r-x`. Matched as a WHOLE trimmed line, so neither a
/// `default:user:…` entry (inheritance for new files, no access on the
/// directory itself) nor a mask-restricted rendering (`…\t#effective:r--`)
/// can satisfy it.
fn egress_traversal_acl_readback() -> String {
    let (who, perms) = EGRESS_TRAVERSAL_ACL
        .rsplit_once(':')
        .expect("the ACL constant is u:NAME:PERMS");
    let name = who.strip_prefix("u:").expect("a user entry");
    let bit = |c: char| if perms.contains(c) { c } else { '-' };
    format!("user:{name}:{}{}{}", bit('r'), bit('w'), bit('x'))
}

/// Apply [`EGRESS_TRAVERSAL_ACL`] to `/etc/maknae` (Linux, root context). Warn
/// on failure: enrollment establishes
/// identity; without the entry the deputy refuses to start, naming its bounds
/// file, until the operator grants it by hand. The package scriptlets set the
/// same entry at install; this re-asserts it on every enroll.
const EGRESS_GRANT_ARGS: [&str; 5] = ["-P", "-n", "-m", EGRESS_TRAVERSAL_ACL, "/etc/maknae"];
const EGRESS_READBACK_ARGS: [&str; 3] = ["-P", "-p", "/etc/maknae"];

fn grant_egress_traversal(verbose: bool) {
    let acl = command(Program::Setfacl).args(EGRESS_GRANT_ARGS).output();
    match acl {
        Ok(o) if o.status.success() => {
            if verbose {
                errln!("exec: setfacl -P -n -m {EGRESS_TRAVERSAL_ACL} /etc/maknae");
            }
            // `setfacl` exits 0 on a filesystem mounted without ACL support in
            // some configurations; read the entry back rather than trust the
            // exit status, since this entry is the only thing that makes the
            // deputy startable.
            let back = command(Program::Getfacl)
                .args(EGRESS_READBACK_ARGS)
                .output();
            let want = egress_traversal_acl_readback();
            let seen = back
                .as_ref()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .any(|l| l.trim() == want)
                })
                .unwrap_or(false);
            if !seen {
                errln!(
                    "maknae enroll: the ACL entry did not read back (getfacl shows no `{want}` on /etc/maknae); the egress deputy cannot start until it does"
                );
            }
        }
        Ok(o) => errln!(
            "maknae enroll: setfacl failed ({}); the egress deputy cannot open /etc/maknae/egress-bounds.yaml until /etc/maknae carries the ACL entry `{EGRESS_TRAVERSAL_ACL}` (r-x: the anchored reader opens the directory): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => errln!(
            "maknae enroll: setfacl unavailable ({e}); install the `acl` package or apply `setfacl -m {EGRESS_TRAVERSAL_ACL} /etc/maknae` by hand (r-x: the anchored reader opens the directory) — the egress deputy refuses to start until then"
        ),
    }
}

const EGRESS_TRAVERSAL_ACE: &str = "user:_maknae-egress allow list,search";
const EGRESS_GRANT_ARGS_MACOS: [&str; 4] = ["-h", "+a", EGRESS_TRAVERSAL_ACE, "/etc/maknae"];

fn grant_egress_traversal_macos(verbose: bool) {
    let set = command(Program::Chmod)
        .args(EGRESS_GRANT_ARGS_MACOS)
        .output();
    if verbose {
        errln!("exec: /bin/chmod -h +a {EGRESS_TRAVERSAL_ACE:?} /etc/maknae");
    }
    match command(Program::Ls)
        .args(["-led", "/etc/maknae"])
        .output()
    {
        Ok(o) if o.status.success() => {
            if !ace_present(&String::from_utf8_lossy(&o.stdout)) {
                let why = match set {
                    Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
                    Err(e) => e.to_string(),
                };
                errln!("maknae enroll: /etc/maknae does not carry `{EGRESS_TRAVERSAL_ACE}` ({why}); the egress deputy cannot open its bounds file until it does");
            }
        }
        Ok(o) => errln!("maknae enroll: could not read /etc/maknae's ACL back ({}); confirm it carries `{EGRESS_TRAVERSAL_ACE}` — the egress deputy cannot open its bounds file without it", o.status),
        Err(e) => errln!("maknae enroll: could not read /etc/maknae's ACL back ({e}); confirm it carries `{EGRESS_TRAVERSAL_ACE}` — the egress deputy cannot open its bounds file without it"),
    }
}

fn ace_present(ls_led: &str) -> bool {
    ls_led.lines().any(|l| {
        l.trim().split_once(": ").is_some_and(|(i, ace)| {
            i.chars().all(|c| c.is_ascii_digit()) && ace == EGRESS_TRAVERSAL_ACE
        })
    })
}

const LEGACY_HOME_ACL_USER: &str = "_maknae";
const LEGACY_INCLUDE: &str = "/etc/apparmor.d/local/usr.bin.maknaed";
const LEGACY_INCLUDE_SIGNATURE: &str =
    "# Written by `maknae enroll` (#77): narrow the daemon's home read to the";

/// Remove the home access an earlier enroll granted the daemon: the
/// `u:_maknae:rx` home ACL and enroll's AppArmor local include. The daemon
/// needs neither (#365). Linux, root context; warn-only, like every enroll grant.
fn revoke_legacy_home_access(home: &Path, verbose: bool) {
    if let Ok(Some(user)) = maknae_io::user_by_name(LEGACY_HOME_ACL_USER) {
        revoke_home_acl(home, user.uid.as_raw(), verbose);
    }
    if !Path::new("/etc/apparmor.d").is_dir() {
        return;
    }
    let inc = Path::new(LEGACY_INCLUDE);
    match remove_legacy_include(inc) {
        Ok(true) => {
            if verbose {
                errln!("exec: rm {LEGACY_INCLUDE}");
            }
            let reload = command(Program::ApparmorParser)
                .args(["-r", "/etc/apparmor.d/usr.bin.maknaed"])
                .output();
            match reload {
                Ok(o) if o.status.success() => {
                    if verbose {
                        errln!("exec: apparmor_parser -r usr.bin.maknaed");
                    }
                }
                Ok(o) => errln!(
                    "maknae enroll: apparmor_parser reload failed ({}); the loaded profile keeps the old home rules until it reloads",
                    o.status
                ),
                Err(e) => errln!(
                    "maknae enroll: apparmor_parser unavailable ({e}); the loaded profile keeps the old home rules until it reloads"
                ),
            }
        }
        Ok(false) if inc.exists() => errln!(
            "maknae enroll: {LEGACY_INCLUDE} was not written by enroll and is kept; the daemon needs no home rule in it"
        ),
        Ok(false) => {}
        Err(e) => errln!("maknae enroll: cannot remove {LEGACY_INCLUDE} ({e}); the daemon needs no home rule in it"),
    }
}

/// Whether `getfacl -n` output carries an access entry for `who`. Matched as a
/// whole entry, so `user:9910:` and `default:user:991:` never match `991`.
fn names_acl_entry(getfacl_output: &str, who: &str) -> bool {
    let entry = format!("user:{who}:");
    getfacl_output.lines().any(|l| l.starts_with(&entry))
}

const HOME_READ_FLAGS: [&str; 4] = ["-P", "-p", "-n", "--omit-header"];
const HOME_REVOKE_FLAGS: [&str; 3] = ["-P", "-n", "-x"];

fn revoke_home_acl(home: &Path, uid: u32, verbose: bool) {
    let who = uid.to_string();
    let present = || {
        command(Program::Getfacl)
            .args(HOME_READ_FLAGS)
            .arg(home)
            .output()
            .map(|o| names_acl_entry(&String::from_utf8_lossy(&o.stdout), &who))
    };
    if !matches!(present(), Ok(true)) {
        return;
    }
    let spec = format!("u:{uid}");
    match command(Program::Setfacl)
        .args(HOME_REVOKE_FLAGS)
        .arg(&spec)
        .arg(home)
        .output()
    {
        Ok(o) if o.status.success() => {
            if verbose {
                errln!("exec: setfacl -x {spec} {}", home.display());
            }
        }
        Ok(o) => {
            errln!(
                "maknae enroll: setfacl -x {spec} failed ({}); the daemon needs no ACL on {}, remove it by hand: {}",
                o.status,
                home.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return;
        }
        Err(e) => {
            errln!(
                "maknae enroll: setfacl unavailable ({e}); the daemon needs no ACL on {}, remove `u:{LEGACY_HOME_ACL_USER}` by hand",
                home.display()
            );
            return;
        }
    }
    match present() {
        Ok(false) => {}
        Ok(true) => errln!(
            "maknae enroll: the `{LEGACY_HOME_ACL_USER}` ACL entry is still on {}; remove it with `setfacl -x u:{LEGACY_HOME_ACL_USER}`",
            home.display()
        ),
        Err(e) => errln!(
            "maknae enroll: cannot confirm the `{LEGACY_HOME_ACL_USER}` ACL entry is gone from {} (getfacl: {e})",
            home.display()
        ),
    }
}

/// Remove `path` only if its first line is enroll's signature, so an operator's
/// own override file is kept. Returns whether it removed.
fn remove_legacy_include(path: &Path) -> std::io::Result<bool> {
    #[expect(
        clippy::disallowed_methods,
        reason = "#365: enroll reads and removes its own earlier AppArmor local include, a distro-owned path outside maknae's artifact trees"
    )]
    let read = std::fs::read_to_string(path);
    let text = match read {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if text.lines().next() != Some(LEGACY_INCLUDE_SIGNATURE) {
        return Ok(false);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "#365: enroll reads and removes its own earlier AppArmor local include, a distro-owned path outside maknae's artifact trees"
    )]
    std::fs::remove_file(path)?;
    Ok(true)
}

fn env_u32(name: &str) -> Option<u32> {
    std::env::var(name).ok().and_then(|s| s.parse().ok())
}

#[derive(Debug)]
pub(crate) enum BindingsStep {
    Write { bytes: String },
    AlreadyAdmin,
}

fn bindings_bytes(user: &str, s: &maknae_config::Section) -> String {
    format!(
        "# written by sudo maknae enroll: {} holds admin\n{}",
        crate::cli::terminal_safe(user),
        maknae_config::section_body(s)
    )
}

fn enroll_refusal(locale: Locale, user: &str, why: maknae_config::EnrollBindings) -> EnrollError {
    let user = crate::cli::terminal_safe(user);
    EnrollError::Bindings(match why {
        maknae_config::EnrollBindings::Lost => msg(locale, MsgId::EnrollBindingsLost).into(),
        maknae_config::EnrollBindings::OtherRole(r) => msg(locale, MsgId::EnrollBindingsOtherRole)
            .replace("{user}", &user)
            .replace("{role}", &crate::cli::terminal_safe(&r)),
        maknae_config::EnrollBindings::Contained => {
            msg(locale, MsgId::EnrollBindingsContained).replace("{user}", &user)
        }
    })
}

fn resolve_names(
    sections: &[&maknae_config::Section],
    locale: Locale,
    lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
) -> Result<BTreeMap<String, Option<u32>>, EnrollError> {
    let mut uids = BTreeMap::new();
    for e in sections.iter().flat_map(|s| s.entries()) {
        if let maknae_config::BindingEntry::Name(n) = e {
            if !uids.contains_key(n) {
                let uid = lookup(n).map_err(|err| {
                    EnrollError::Bindings(
                        msg(locale, MsgId::EnrollBindingsLookupFailed)
                            .replace("{name}", &crate::cli::terminal_safe(n))
                            .replace("{error}", &crate::cli::terminal_safe(&err)),
                    )
                })?;
                uids.insert(n.clone(), uid);
            }
        }
    }
    Ok(uids)
}

fn plan_at(
    etc: &Path,
    state_dir: &Path,
    owners: &crate::policy_sync::Owners,
    user: &str,
    uid: u32,
    locale: Locale,
    lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
) -> Result<(maknae_io::Anchor, BindingsStep), EnrollError> {
    let anchor = maknae_io::open_anchor_resolved(
        etc,
        maknae_io::AnchorRequired {
            owner: Some(owners.config_dir),
            mode_mask: Some(0o022),
        },
        maknae_io::StrategyPref::Auto,
    )
    .map_err(|e| EnrollError::Bindings(format!("cannot use {}: {e}", etc.display())))?;
    let file = maknae_config::Section::of(
        &crate::policy_sync::read_bindings(&anchor, etc, owners.bindings)
            .map_err(EnrollError::Bindings)?,
    );
    let mirror = crate::policy_sync::read_mirror(state_dir, owners.state_dir, owners.mirror)
        .map_err(EnrollError::Bindings)?;
    if let Some(m) = &mirror {
        if m.header.config_dir != crate::policy_sync::CONFIG_DIR {
            return Err(EnrollError::Bindings(crate::policy_sync::other_config_dir(
                &m.header.config_dir,
            )));
        }
    }
    let live = mirror.as_ref().map(|m| &m.section);
    let uids = resolve_names(
        &std::iter::once(&file).chain(live).collect::<Vec<_>>(),
        locale,
        lookup,
    )?;
    let resolve = |n: &str| uids.get(n).copied().flatten();
    if let Some(live) = live {
        if let Err(
            why @ (maknae_config::EnrollBindings::Contained
            | maknae_config::EnrollBindings::OtherRole(_)),
        ) = maknae_config::enroll_section(live, None, user, uid, resolve)
        {
            return Err(enroll_refusal(locale, user, why));
        }
    }
    let step = match maknae_config::enroll_section(&file, live, user, uid, resolve) {
        Ok(Some(section)) => BindingsStep::Write {
            bytes: bindings_bytes(user, &section),
        },
        Ok(None) => BindingsStep::AlreadyAdmin,
        Err(why) => return Err(enroll_refusal(locale, user, why)),
    };
    Ok((anchor, step))
}

/// Decides what enroll would do to `bindings.yaml` for `user`, writing nothing.
pub(crate) fn plan_bindings(
    etc: &Path,
    state_dir: &Path,
    owners: &crate::policy_sync::Owners,
    user: &str,
    uid: u32,
    locale: Locale,
    lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
) -> Result<BindingsStep, EnrollError> {
    plan_at(etc, state_dir, owners, user, uid, locale, lookup).map(|(_, step)| step)
}

/// Re-plans from a fresh read and installs the result.
pub(crate) fn write_bindings(
    etc: &Path,
    state_dir: &Path,
    owners: &crate::policy_sync::Owners,
    user: &str,
    uid: u32,
    locale: Locale,
    lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
) -> Result<BindingsStep, EnrollError> {
    let (anchor, step) = plan_at(etc, state_dir, owners, user, uid, locale, lookup)?;
    if let BindingsStep::Write { bytes } = &step {
        crate::policy_sync::install(&anchor, etc, bytes.as_bytes(), owners.file)
            .map_err(EnrollError::Bindings)?;
    }
    Ok(step)
}

fn bindings_summary(locale: Locale, step: &BindingsStep, user: &str, macos: bool) -> String {
    let user = crate::cli::terminal_safe(user);
    match step {
        BindingsStep::AlreadyAdmin => {
            msg(locale, MsgId::EnrollBindingsAlreadyAdmin).replace("{user}", &user)
        }
        BindingsStep::Write { .. } => format!(
            "{}\n{}",
            msg(locale, MsgId::EnrollBindingsWritten).replace("{user}", &user),
            msg(
                locale,
                if macos {
                    MsgId::EnrollBindingsReloadHintMacos
                } else {
                    MsgId::EnrollBindingsReloadHint
                }
            )
        ),
    }
}

fn bindings_owners() -> Result<crate::policy_sync::Owners, EnrollError> {
    Ok(crate::policy_sync::production_owners(
        crate::reseed::kernel_uid().map_err(EnrollError::Bindings)?,
        crate::policy_sync::kernel_gid().map_err(EnrollError::Bindings)?,
    ))
}

async fn enroll_inner(args: &EnrollArgs, locale: Locale) -> Result<String, EnrollError> {
    // ---- Step 1: preflight ------------------------------------------------
    let euid = nix::unistd::geteuid().as_raw();
    let sudo_uid = env_u32("SUDO_UID");
    let sudo_user = std::env::var("SUDO_USER").ok();
    let operator = preflight_check(euid, sudo_uid, sudo_user.as_deref(), &RealPasswd)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;
    let (vault_url, deployment_id, vault_ca_path) = args.host_required()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "enrollment input reads keep their caller-selected symlink and permission semantics; maknae-io has no follow-final-symlink read contract"
    )]
    let read = std::fs::read(vault_ca_path);
    let vault_ca_bytes = read.map_err(|e| EnrollError::Io {
        path: vault_ca_path.to_path_buf(),
        source: e.to_string(),
    })?;
    check_vault_ca(vault_ca_path, &vault_ca_bytes)?;
    check_vault_layout(args)?;
    let seal_home = seal_pub_home(cfg!(target_os = "macos"), read_os_release)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;
    check_first_start(&public_issuer_path(seal_home))?;
    let bindings_owners = bindings_owners()?;
    plan_bindings(
        Path::new(crate::policy_sync::CONFIG_DIR),
        Path::new(maknae_config::STATE_DIR),
        &bindings_owners,
        &operator.name,
        operator.uid,
        locale,
        &maknae_vault::account_uid,
    )?;

    let cli_dir = args
        .cli_dir
        .clone()
        .unwrap_or_else(|| operator.home.join(".maknae"));
    let cli_dir = std::path::absolute(&cli_dir).map_err(|e| EnrollError::Io {
        path: cli_dir.clone(),
        source: e.to_string(),
    })?;
    let macos = cfg!(target_os = "macos");
    let host = host_files(
        Path::new(agent::ETC_DIR),
        0,
        &HostInputs {
            deployment_id,
            vault_url,
            kv_mount: args.kv_mount.as_deref(),
            user_prefix: args.user_prefix.as_deref(),
            macos,
            userdb_available: !macos && userdbd_socket_installed(maknae_io::presence)?,
            principal: &operator,
        },
    )?;
    let job = ProvisionJob {
        cli_dir: cli_dir.clone(),
        macos,
        deployment_id: deployment_id.to_string(),
        vault_url: vault_url.to_string(),
        userpass_mount: args.userpass_mount.clone(),
        kv_mount: host.kv_mount.clone(),
        user_prefix: host.user_prefix.clone(),
        socket_path: host.socket_path.clone(),
        vault_ca_pem: String::from_utf8_lossy(&vault_ca_bytes).to_string(),
    };
    run_helper(&operator, "check", Some(job.to_yaml()), args.verbose)
        .await
        .map_err(|e| EnrollError::HelperFailed {
            verb: "check",
            detail: e.to_string(),
        })?;

    let daemon = daemon_login::plan(
        &host_tls(Path::new(agent::ETC_DIR), 0)?,
        daemon_login::DaemonFiles::host(macos),
    )
    .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;
    let selinux = maknae_policy_enforced(
        maknae_io::presence(Path::new(agent_unit::SELINUX_ENFORCE)),
        maknae_io::presence(Path::new(agent_unit::SELINUX_POLICY_PACKAGE)),
    );
    let target = match &daemon {
        Some(step) => daemon_login::prepare(
            step,
            &daemon_login::Reach {
                enroll_url: vault_url,
                vault_ca: daemon_login::VaultCaFlag {
                    path: vault_ca_path,
                    pem: &vault_ca_bytes,
                },
                terminal: crate::tty::stdin_is_terminal(),
                token_file: args.token_file.as_deref(),
                selinux,
            },
            daemon_login::read_ca,
        )
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?,
        None => daemon_login::Target::Nothing,
    };
    reach_vault(
        vault_url,
        selinux,
        |port| vault_port_label_command(port).output(),
        check_vault_reachable,
    )?;
    let minting = minting_plan(&operator, vault_url)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;

    // Graph-key gate: macOS's release checks; Linux's TPM2 round-trip.
    #[cfg(target_os = "macos")]
    let release_team = {
        let checked = async {
            let me = std::env::current_exe().map_err(|e| EnrollError::Command {
                program: "current_exe".to_string(),
                detail: e.to_string(),
            })?;
            keychain_write::check_install_path(&me)?;
            let team = keychain_write::own_team().await?;
            let mut items = vec![maknae_vault::KeychainPlane::Graph];
            if args.rotate_seal_key {
                items.push(maknae_vault::KeychainPlane::Egress);
            }
            if matches!(daemon, Some(daemon_login::DaemonStep::Place(..))) {
                items.push(maknae_vault::KeychainPlane::Daemon);
            }
            for item in items {
                let bin = keychain_write::trusted_binary(item);
                keychain_write::check_install_path(Path::new(bin))?;
                keychain_write::verify_release(
                    bin,
                    keychain_write::signing_identifier(item),
                    &team,
                )
                .await?;
            }
            Ok::<String, EnrollError>(team)
        }
        .await;
        match checked {
            Ok(team) => team,
            Err(e) => {
                errln!("{}", msg(locale, MsgId::EnrollPreflightFailed));
                return Err(e);
            }
        }
    };
    if !macos && !detect_hrot_capability(args.verbose) {
        errln!("{}", msg(locale, MsgId::EnrollPreflightFailed));
        return Err(EnrollError::HrotUnavailable {
            detail: "TPM2 seal round-trip failed (systemd-creds --with-key=tpm2) \
                     — no usable TPM2 for the graph key"
                .to_string(),
        });
    }

    // ---- Step 2: token intake, only to place or take back a login ---------
    let (daemon_vault, mut host_only) = match target {
        daemon_login::Target::Vault(at) => (Some(at), None),
        daemon_login::Target::HostOnly(why) => (None, Some(why)),
        daemon_login::Target::Nothing => (None, None),
    };
    let (minting_client, daemon_client) = daemon_login::open_vaults(
        &daemon_login::Intake {
            minting: minting.is_some(),
            enroll: daemon_login::VaultAt {
                url: vault_url.to_string(),
                namespace: None,
                ca: vault_ca_path.to_path_buf(),
                pem: vault_ca_bytes.clone(),
            },
            daemon: daemon_vault,
        },
        |first| intake_token(args, locale, first),
        |at| prompt_token(&daemon_login::prompt(locale, at)),
        |at, t| {
            Ok(maknae_vault::OperatorClient::trusting(
                &at.url,
                &at.ca,
                &at.pem,
                t,
                at.namespace.as_deref(),
            )?)
        },
    )?;
    let daemon_client = match (daemon_client, &daemon) {
        (Ok(client), _) => client,
        (Err(e), Some(step)) => {
            host_only = Some(daemon_login::host_only_after(step, e)?);
            None
        }
        (Err(e), None) => return Err(e),
    };
    let minting = minting.zip(minting_client);
    let daemon_ops = daemon_client
        .as_ref()
        .map(|client| daemon_login::RealDaemonOps { client });
    if let (Some(step), Some(ops)) = (&daemon, &daemon_ops) {
        daemon_login::check(step, ops, |url| {
            label_ca_vault_port(url, selinux, |port| vault_port_label_command(port).output())
        })
        .await?;
    }

    // ---- Steps 3-7: write, seal, group, provision, summarize -----------------
    let summary = finish_enrollment(
        args,
        locale,
        &operator,
        &job,
        &host,
        #[cfg(target_os = "macos")]
        &release_team,
        seal_home,
        &vault_ca_bytes,
        &bindings_owners,
    )
    .await?;
    if minting.is_some() || daemon_ops.is_some() {
        println!("{}", msg(locale, MsgId::EnrollVaultOpsStarted));
    }
    let (summary, daemon_failed) = match &daemon {
        Some(step) => {
            let custody = daemon_login::RealCustody {
                #[cfg(not(target_os = "macos"))]
                verbose: args.verbose,
                #[cfg(target_os = "macos")]
                team: &release_team,
            };
            daemon_login::apply(
                locale,
                step,
                &agent_access::Host,
                daemon_ops.as_ref(),
                &custody,
                host_only.as_deref(),
                summary,
            )
            .await
        }
        None => (summary, None),
    };
    let Some((step, client)) = minting else {
        return settle(daemon_failed, Ok(summary));
    };
    let ops = egress_minting::RealMintingOps {
        client: &client,
        verbose: args.verbose,
    };
    let minted = match step {
        egress_minting::MintingStep::Mint(files, mount) => {
            place_minting(locale, &files, &agent_access::Host, &ops, &mount, summary).await
        }
        egress_minting::MintingStep::Withdraw(files) => {
            withdraw_minting(locale, &files, &agent_access::Host, &ops, summary).await
        }
    };
    settle(daemon_failed, minted)
}

/// `maknaed`'s login step's failure, reported once the minting step after it has run; when both
/// fail, the first goes to stderr and the second is the result.
fn settle(
    daemon: Option<EnrollError>,
    minting: Result<String, EnrollError>,
) -> Result<String, EnrollError> {
    match (daemon, minting) {
        (None, minting) => minting,
        (Some(daemon), Ok(_)) => Err(daemon),
        (Some(daemon), Err(minting)) => {
            errln!("{daemon}");
            Err(minting)
        }
    }
}

/// `--vault-ca` is copied where every Vault client reads it, so a file with no certificate is
/// refused before any copy is made.
fn check_vault_ca(path: &Path, pem: &[u8]) -> Result<(), EnrollError> {
    maknae_vault::certificate_der_from_pem(pem)
        .map(drop)
        .map_err(|e| {
            EnrollError::State(format!(
                "--vault-ca {}: {e}; nothing was written",
                path.display()
            ))
        })
}

/// The public issuer file first start writes beside `seal.pub`.
fn public_issuer_path(home: maknae_vault::SealPubHome) -> PathBuf {
    maknae_vault::public_home_dir(home).join(maknae_vault::INT_CA_FILE)
}

/// Enroll writes into what first start made, so it refuses a host first start has not run on.
fn check_first_start(issuer: &Path) -> Result<(), EnrollError> {
    match maknae_io::presence(issuer) {
        Ok(true) => Ok(()),
        Ok(false) => Err(EnrollError::State(format!(
            "{} does not exist: first start has not made this host's certificate authority; run `sudo maknae first-start`, then enroll again",
            issuer.display()
        ))),
        Err(e) => Err(EnrollError::Io {
            path: issuer.to_path_buf(),
            source: e.to_string(),
        }),
    }
}

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn read_runtime_mode(path: &Path) -> Result<maknae_config::RuntimeMode, EnrollError> {
    crate::login::runtime_mode_at(path).map_err(EnrollError::State)
}

fn minting_plan(
    operator: &Operator,
    vault_url: &str,
) -> Result<Option<egress_minting::MintingStep>, EnrollError> {
    let config = egress_minting::load(&egress_minting::minting_path())?;
    let macos = cfg!(target_os = "macos");
    let resolver = artifact_write::RealOwnerResolver {
        operator_uid: operator.uid,
        operator_gid: operator.gid,
    };
    egress_minting::plan(
        config.as_ref(),
        &egress_minting::PlanInputs {
            macos,
            login: !macos && egress_minting::host_has_login()?,
            vault_url,
            recorded_vault: &|| {
                maknae_config::load_egress_bounds(Path::new(agent::EGRESS_BOUNDS))
                    .map(|b| b.vault_url)
                    .map_err(|e| e.to_string())
            },
            agent_mounts: &agent::recorded_agent_mounts,
            files: &|| egress_minting::MintingFiles::host(&resolver),
        },
    )
}

/// Runs once the host's enrollment is complete, so a failure here leaves it in place.
async fn place_minting<O: egress_minting::MintingOps>(
    locale: Locale,
    files: &egress_minting::MintingFiles,
    run: &dyn agent_access::Run,
    ops: &O,
    mount: &str,
    summary: String,
) -> Result<String, EnrollError> {
    let retired = egress_minting::enroll_egress(ops, files, run, mount)
        .await
        .map_err(|e| EnrollError::MintingFailed(Box::new(e)))?;
    let line = msg(locale, MsgId::EnrollMintingEnrolled)
        .replace("{member}", "the Egress Daemon")
        .replace("{mount}", mount)
        .replace("{count}", &retired.to_string());
    Ok(format!("{line}\n{summary}"))
}

/// Runs once the host's enrollment is complete, so a failure here leaves it in place.
async fn withdraw_minting<O: egress_minting::MintingOps>(
    locale: Locale,
    files: &egress_minting::MintingFiles,
    run: &dyn agent_access::Run,
    ops: &O,
    summary: String,
) -> Result<String, EnrollError> {
    let destroyed = egress_minting::withdraw_egress(ops, files, run)
        .await
        .map_err(|e| EnrollError::MintingWithdrawFailed(Box::new(e)))?;
    let line =
        msg(locale, MsgId::EnrollMintingWithdrawn).replace("{count}", &destroyed.to_string());
    Ok(format!("{line}\n{summary}"))
}

#[allow(clippy::too_many_arguments)]
async fn finish_enrollment(
    args: &EnrollArgs,
    locale: Locale,
    operator: &Operator,
    job: &ProvisionJob,
    host: &HostFiles<'_>,
    #[cfg(target_os = "macos")] release_team: &str,
    seal_home: maknae_vault::SealPubHome,
    vault_ca_pem: &[u8],
    bindings_owners: &crate::policy_sync::Owners,
) -> Result<String, EnrollError> {
    // ---- Step 3: write the daemon's config artifacts -----------------------
    let cli_dir = job.cli_dir.as_path();
    let macos = job.macos;
    println!("{}", msg(locale, MsgId::EnrollWritingDaemonConfig));

    let table = artifact_table::artifact_table(cli_dir, macos);
    let resolver = artifact_write::RealOwnerResolver {
        operator_uid: operator.uid,
        operator_gid: operator.gid,
    };

    let etc = Path::new(agent::ETC_DIR);
    let HostWrites {
        mut contents,
        job,
        account_source_none,
    } = host_writes(host, job, etc, 0)?;
    if account_source_none {
        errln!("{}", msg(locale, MsgId::EnrollAccountSourceNone));
    }
    contents.insert(etc.join("tls/vault-ca.crt"), vault_ca_pem.to_vec());
    contents.insert(
        etc.join("egress").join(maknae_vault::EGRESS_VAULT_CA_FILE),
        vault_ca_pem.to_vec(),
    );
    let (proxy_rows, proxy_contents) = proxy_files(&job.deployment_id);
    contents.extend(proxy_contents);

    // Only the rows `write_artifacts` can fill from `contents`: the CLI rows are the
    // operator-context helper's (step 6).
    let daemon_rows: Vec<_> = table
        .iter()
        .filter(|a| {
            a.content != artifact_table::ContentKind::SealedGraphKey && !a.path.starts_with(cli_dir)
        })
        .cloned()
        .chain(proxy_rows)
        .collect();
    artifact_write::write_artifacts(&daemon_rows, &contents, &resolver)?;

    // ---- Step 4: the keys enroll owns -------------------------------------
    let layout = crate::first_start::Layout::host(seal_home, &resolver);
    let store = crate::first_start::HostStore::new(
        &layout,
        #[cfg(target_os = "macos")]
        release_team.to_string(),
    );
    seal_key_on_enroll(&store, &layout, args.rotate_seal_key, locale).await?;

    place_graph_key(
        args,
        locale,
        &table,
        &resolver,
        #[cfg(target_os = "macos")]
        release_team,
    )
    .await?;

    // ---- Step 5: group membership -------------------------------------------
    let added = ensure_group_membership(operator, args.verbose).await?;
    if added {
        println!(
            "{}",
            msg(locale, MsgId::EnrollGroupAdded).replace("{user}", &operator.name)
        );
    } else {
        println!(
            "{}",
            msg(locale, MsgId::EnrollAlreadyMember).replace("{user}", &operator.name)
        );
    }

    // ---- Step 6: CLI provisioning (operator context, via re-exec) ----------
    println!("{}", msg(locale, MsgId::EnrollProvisioningCli));
    run_helper(operator, "provision", Some(job.to_yaml()), args.verbose)
        .await
        .map_err(|e| EnrollError::HelperFailed {
            verb: "provision",
            detail: e.to_string(),
        })?;

    let bindings = write_bindings(
        Path::new(crate::policy_sync::CONFIG_DIR),
        Path::new(maknae_config::STATE_DIR),
        bindings_owners,
        &operator.name,
        operator.uid,
        locale,
        &maknae_vault::account_uid,
    )?;

    // ---- Step 6b: root context — enroll IS root under sudo -------
    // Enroll grants the daemon nothing on the home; the deputy gets its
    // /etc/maknae traversal entry. Both are WARN-on-failure: enrollment
    // establishes identity and must not hinge on them.
    if !macos {
        revoke_legacy_home_access(&operator.home, args.verbose);
        grant_egress_traversal(args.verbose);
    } else {
        grant_egress_traversal_macos(args.verbose);
    }

    // ---- Step 7: posture summary -------------------------------------------
    let summary = msg(locale, MsgId::EnrollPostureSummary)
        .replace("{cli_dir}", &cli_dir.display().to_string());
    Ok(format!(
        "{summary}\n{}\n{}\n{}\n{}",
        bindings_summary(locale, &bindings, &operator.name, macos),
        msg(locale, MsgId::EnrollReloginNote),
        msg(
            locale,
            if macos {
                MsgId::EnrollEgressBoundsHintMacos
            } else {
                MsgId::EnrollEgressBoundsHint
            }
        ),
        msg(
            locale,
            if macos {
                MsgId::EnrollEnableDaemonHintMacos
            } else {
                MsgId::EnrollEnableDaemonHint
            }
        ),
    ))
}

// ============================================================================
// enroll-helper entrypoint
// ============================================================================

pub async fn run_enroll_helper(args: HelperArgs) -> ExitCode {
    match helper::dispatch(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            errln!("maknae enroll-helper: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    fn token_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maknae-token-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_token_file_is_trimmed_and_read_through_a_symlink_or_a_pipe() {
        let d = token_dir("read");
        let file = d.join("token");
        std::fs::write(&file, "  hvs.SENTINEL-752\n").unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        for p in [&file, &link] {
            let got = intake_token_from(Some(p), Locale::EnUs).unwrap();
            assert_eq!(got.expose(), "hvs.SENTINEL-752");
        }
        let fifo = d.join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let writer = {
            let fifo = fifo.clone();
            std::thread::spawn(move || std::fs::write(fifo, "hvs.piped\n").unwrap())
        };
        let got = intake_token_from(Some(&fifo), Locale::EnUs).unwrap();
        assert_eq!(got.expose(), "hvs.piped");
        writer.join().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_token_read_fills_one_buffer_that_never_grows() {
        struct Trickle<'a>(&'a [u8]);
        impl std::io::Read for Trickle<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let k = self.0.len().min(buf.len()).min(3);
                buf[..k].copy_from_slice(&self.0[..k]);
                self.0 = &self.0[k..];
                Ok(k)
            }
        }
        let want: Vec<u8> = (0..5000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let got = read_token_bytes(&mut Trickle(&want)).unwrap();
        assert_eq!(got.as_slice(), want.as_slice());
        assert_eq!(got.capacity(), maknae_io::MAX_SECRET_BYTES + 1);
        let full = vec![b'a'; maknae_io::MAX_SECRET_BYTES];
        assert_eq!(
            read_token_bytes(&mut Trickle(&full)).unwrap().len(),
            full.len()
        );
        let over = vec![b'a'; maknae_io::MAX_SECRET_BYTES + 1];
        assert!(read_token_bytes(&mut Trickle(&over)).is_err());
    }

    #[test]
    fn the_token_read_retries_an_interrupted_read() {
        struct Interrupted(Vec<std::io::Result<&'static [u8]>>);
        impl std::io::Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let step = self.0.remove(0)?;
                buf[..step.len()].copy_from_slice(step);
                Ok(step.len())
            }
        }
        let mut r = Interrupted(vec![
            Err(std::io::ErrorKind::Interrupted.into()),
            Ok(b"hvs."),
            Ok(b"tok"),
            Ok(b""),
        ]);
        let got = read_token_bytes(&mut r).unwrap();
        assert_eq!(got.as_slice(), b"hvs.tok");
        assert_eq!(got.capacity(), maknae_io::MAX_SECRET_BYTES + 1);
    }

    #[test]
    fn a_token_file_that_is_blank_not_utf8_or_over_the_cap_is_refused() {
        let d = token_dir("refuse");
        let file = d.join("token");
        std::fs::write(&file, " \n").unwrap();
        assert!(matches!(
            intake_token_from(Some(&file), Locale::EnUs),
            Err(EnrollError::MissingToken)
        ));
        std::fs::write(&file, b"hvs.\xff").unwrap();
        match intake_token_from(Some(&file), Locale::EnUs) {
            Err(EnrollError::Io { path, source }) => {
                assert_eq!(path, file);
                assert_eq!(source, "stream did not contain valid UTF-8");
            }
            other => panic!("got {other:?}"),
        }
        std::fs::write(&file, "a".repeat(maknae_io::MAX_SECRET_BYTES + 1)).unwrap();
        assert!(
            matches!(
                intake_token_from(Some(&file), Locale::EnUs),
                Err(EnrollError::Io { ref path, .. }) if path == &file
            ),
            "a token file over the cap is refused at the read"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- #93 daemon TPM-detection mechanism (regression guard) -------------
    // The `systemd-analyze has-tpm2` verb is v253+ and errors on RHEL 9's
    // systemd 252. This test pins the daemon probe to the version-agnostic
    // `systemd-creds encrypt --with-key=tpm2` round-trip so the regression
    // cannot silently return.
    #[test]
    fn tpm2_probe_uses_systemd_creds_with_key_tpm2_not_has_tpm2_verb() {
        let (bin, args) = tpm2_probe_argv("/run/probe.cred");
        assert_eq!(bin, Program::SystemdCreds);
        assert!(
            args.iter().any(|a| a == "encrypt"),
            "must encrypt: {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "--with-key=tpm2"),
            "must pin tpm2 key: {args:?}"
        );
        assert!(
            !args.iter().any(|a| a == "has-tpm2"),
            "has-tpm2 verb is v253+, absent on el9 (#93)"
        );
    }

    // ---- sealed credential names and the egress traversal ACL --------------

    #[test]
    fn seal_argv_pins_the_credential_name_for_both_sealed_credentials() {
        let (bin, args) = seal_argv(
            maknae_vault::EGRESS_SEAL_KEY_CRED_NAME,
            "/etc/maknae/private/maknae-egress-seal-key.cred",
        );
        assert_eq!(bin, Program::SystemdCreds);
        assert!(
            args.iter().any(|a| a == "--name=maknae-egress-seal-key"),
            "{args:?}"
        );
        let (_, args) = seal_argv(
            maknae_vault::GRAPH_KEY_CRED_NAME,
            "/etc/maknae/private/maknaed-graph-key.cred",
        );
        assert_eq!(
            args,
            vec![
                "encrypt",
                "--with-key=tpm2",
                "--name=maknaed-graph-key",
                "-",
                "/etc/maknae/private/maknaed-graph-key.cred"
            ]
        );
    }

    /// D3: the deputy reaches /etc/maknae by a USER ACL for its own account
    /// granting `r` AND `x` — `r` because the anchored reader opens the dir
    /// O_RDONLY|O_DIRECTORY (a search-only entry fails that open; this test
    /// was born pinning `x` alone, which self-review caught) — and never `w`
    /// (the loader refuses a group-class write bit), never a world entry.
    /// Parsed, not compared to itself, so the next edit cannot reintroduce
    /// `x`-only under a matching literal.
    #[test]
    fn the_deputys_traversal_acl_grants_r_and_x_and_never_w_to_its_own_account() {
        let (who, perms) = EGRESS_TRAVERSAL_ACL.rsplit_once(':').unwrap();
        assert_eq!(who, "u:_maknae-egress");
        assert!(
            perms.contains('r'),
            "the anchored reader opens the dir O_RDONLY: {perms}"
        );
        assert!(perms.contains('x'), "traversal: {perms}");
        assert!(
            !perms.contains('w'),
            "a write entry trips the loader's 0o022 mask: {perms}"
        );
        // The read-back line is DERIVED from the constant: `rx` -> `r-x`.
        assert_eq!(egress_traversal_acl_readback(), "user:_maknae-egress:r-x");
        // And the two x-only operator strings round 2 of self-review found
        // (after the constant had been corrected) cannot return under their
        // own wording. A rephrased one could — this pins the found instances,
        // not the class; the constant interpolated into both messages is what
        // covers the class.
        // (Composed at runtime: `include_str!` includes THIS test, so a
        // literal pattern here would match itself.)
        let src = include_str!("mod.rs");
        let x = 'x';
        for bad in [
            format!("grant _maknae-egress {x} "),
            format!("grants _maknae-egress {x}:"),
            format!("egress {x} on"),
        ] {
            assert!(
                !src.contains(&bad),
                "an operator message still says x-only: {bad:?}"
            );
        }
    }

    #[test]
    fn a_minting_failure_says_the_host_is_enrolled() {
        let e = EnrollError::MintingFailed(Box::new(EnrollError::State("boom".into())));
        assert_eq!(
            e.to_string(),
            "the host is enrolled; enrolling the Egress Daemon's minting login failed: boom"
        );
    }

    #[test]
    fn a_daemon_login_failure_says_the_host_is_enrolled() {
        let boom = || Box::new(EnrollError::State("boom".into()));
        assert_eq!(
            EnrollError::DaemonLoginFailed(boom()).to_string(),
            "the host is enrolled; placing maknaed's Vault login failed: boom"
        );
        assert_eq!(
            EnrollError::DaemonLoginWithdrawFailed {
                record: None,
                cause: boom()
            }
            .to_string(),
            "the host is enrolled; tls.internal.ca is not vault, and taking back maknaed's Vault login failed: boom"
        );
        let record = Path::new("/etc/maknae/private/maknaed-enroll-state.yaml");
        let e = EnrollError::DaemonLoginWithdrawFailed {
            record: Some(record.to_path_buf()),
            cause: boom(),
        }
        .to_string();
        assert!(
            e.starts_with("the host is enrolled; tls.internal.ca is not vault, and taking back maknaed's Vault login failed: boom. Its SecretIDs stay recorded in /etc/maknae/private/maknaed-enroll-state.yaml: enroll again to retry, or "),
            "{e}"
        );
        assert!(e.ends_with(&daemon_login::way_out(record)), "{e}");
    }

    #[test]
    fn the_seal_names_are_the_names_the_shipped_units_load() {
        fn loaded(unit: &str) -> Vec<(String, String)> {
            unit.lines()
                .filter_map(|l| l.trim().strip_prefix("LoadCredentialEncrypted="))
                .map(|rest| {
                    let (name, path) = rest
                        .split_once(':')
                        .expect("a LoadCredentialEncrypted= line is name:path");
                    (name.to_string(), path.to_string())
                })
                .collect()
        }
        let graph_key = artifact_table::artifact_table(Path::new("/home/op/.maknae"), false)
            .into_iter()
            .find(|a| a.content == artifact_table::ContentKind::SealedGraphKey)
            .expect("the row exists")
            .path
            .to_string_lossy()
            .into_owned();
        let sealed = |key: artifact_table::SealedKey| {
            let path = artifact_table::first_start_rows(maknae_vault::SealPubHome::RedHat, false)
                .into_iter()
                .find(|a| a.content == artifact_table::ContentKind::SealedKey(key.clone()))
                .expect("the row exists")
                .path
                .to_string_lossy()
                .into_owned();
            (key.cred_name().into_owned(), path)
        };
        use artifact_table::{Ca, Component, SealedKey};
        for (unit, want) in [
            (
                include_str!("../../../../packaging/common/maknaed.service"),
                vec![
                    sealed(SealedKey::Ca(Ca::Internal)),
                    (maknae_vault::GRAPH_KEY_CRED_NAME.to_string(), graph_key),
                ],
            ),
            (
                include_str!("../../../../packaging/common/maknae-egress.service"),
                vec![
                    sealed(SealedKey::EgressSeal),
                    sealed(SealedKey::Identity(Component::Egress)),
                ],
            ),
            (
                include_str!("../../../../packaging/common/maknae-proxy.service"),
                vec![sealed(SealedKey::Identity(Component::Proxy))],
            ),
            (
                include_str!("../../../../packaging/launch/maknae-tool-run.service"),
                vec![sealed(SealedKey::Identity(Component::Runner(
                    maknae_vault::Audience::People,
                )))],
            ),
            (
                include_str!("../../../../packaging/launch/maknae-tool-run-agent.service"),
                vec![sealed(SealedKey::Identity(Component::Runner(
                    maknae_vault::Audience::Agents,
                )))],
            ),
        ] {
            assert_eq!(loaded(unit), want, "{unit}");
        }
    }

    #[test]
    fn the_graph_key_is_created_only_when_absent() {
        assert_eq!(graph_key_action(false), GraphKeyAction::Create);
        assert_eq!(graph_key_action(true), GraphKeyAction::Keep);
    }

    #[test]
    fn enroll_warns_only_when_it_creates_a_key_beside_an_existing_store() {
        assert!(graph_store_warning(GraphKeyAction::Create, true));
        assert!(!graph_store_warning(GraphKeyAction::Create, false));
        assert!(!graph_store_warning(GraphKeyAction::Keep, true));
        assert!(!graph_store_warning(GraphKeyAction::Keep, false));
    }

    #[test]
    fn the_graph_store_is_present_unless_the_directory_or_the_store_is_not_found() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = std::env::temp_dir().join(format!("maknae-graph-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let state = base.join("state");
        let me = std::fs::metadata(&base).unwrap().uid();
        assert!(!graph_store_present(&state, me));
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!graph_store_present(&state, me));
        let store = state.join(maknae_config::state::STORE_FILE);
        std::fs::write(&store, b"sealed").unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(graph_store_present(&state, me));
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(graph_store_present(&state, me));
        assert!(graph_store_present(&state, me.wrapping_add(1)));
        std::fs::remove_file(&store).unwrap();
        assert!(!graph_store_present(&state, me));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_store_warning_names_reseed() {
        assert_eq!(
            msg(Locale::EnUs, MsgId::EnrollGraphStoreExists),
            "a kernel graph store already exists and cannot be opened with the new key; run sudo maknae reseed"
        );
    }

    #[test]
    fn the_graph_key_is_placed_before_any_step_that_could_start_maknaed() {
        let src = include_str!("mod.rs");
        let body = &src[src.find("async fn finish_enrollment(").unwrap()..];
        let graph = body.find("place_graph_key(").unwrap();
        for later in [
            "ensure_group_membership(",
            "run_helper(",
            "EnrollEnableDaemonHint",
        ] {
            assert!(graph < body.find(later).unwrap(), "{later}");
        }
    }

    #[test]
    fn a_mount_refusal_names_its_source_and_never_vault_url() {
        let e = egress_minting::check_mount("auth/maknae-egress-approle", &[]).unwrap_err();
        let m = e.to_string();
        assert!(
            m.starts_with("invalid Vault mount: minting.yaml vault.auth.mount starts with 'auth'"),
            "{m}"
        );
        assert!(!m.contains("vault-url") && !m.contains("host:port"), "{m}");
    }

    // ---- canonical_home (#216) ---------------------------------------------

    /// Enroll resolves the passwd home for its own work (the `<home>/.maknae`
    /// CLI dir and the legacy home-access revoke).
    #[test]
    fn canonical_home_resolves_a_symlinked_passwd_dir() {
        let base = std::env::temp_dir().join(format!("ch_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let got = canonical_home(link.clone());
        let want = canonical_home(real.clone());
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(got, want, "the link and the real dir must agree");
        assert_ne!(got, link, "the link's own form must not survive");
    }

    /// Enroll does not hard-fail on an unresolvable home: it uses what passwd
    /// said, which keeps a home that does not exist yet enrollable.
    #[test]
    fn canonical_home_falls_back_to_the_passwd_value_when_unresolvable() {
        let missing = std::env::temp_dir().join(format!("ch_missing_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&missing);
        assert_eq!(canonical_home(missing.clone()), missing);
    }

    #[test]
    fn names_acl_entry_matches_only_the_exact_principal() {
        let out = "user::rwx\nuser:991:r-x\t\t#effective:r-x\nuser:9910:r-x\ngroup::---\nmask::r-x\nother::---\n";
        assert!(names_acl_entry(out, "991"));
        let others = "user::rwx\nuser:9910:r-x\nuser:_maknae-egress:r-x\ngroup::---\n";
        assert!(!names_acl_entry(others, "991"));
        assert!(!names_acl_entry(others, "_maknae"));
        assert!(!names_acl_entry("default:user:991:r-x\n", "991"));
        assert!(!names_acl_entry(
            "user::rwx\ngroup::---\nother::---\n",
            "991"
        ));
    }

    #[test]
    fn remove_legacy_include_removes_only_enrolls_own_file() {
        let d = std::env::temp_dir().join(format!("legacy_inc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let inc = d.join("usr.bin.maknaed");
        let absent = remove_legacy_include(&inc).expect("absent is not an error");
        std::fs::write(&inc, "# operator override\n/srv/data/ r,\n").unwrap();
        let operator = remove_legacy_include(&inc).expect("an operator file is read");
        let operator_kept = inc.exists();
        std::fs::write(
            &inc,
            format!("{LEGACY_INCLUDE_SIGNATURE}\n/home/alex/ r,\n"),
        )
        .unwrap();
        let enrolls = remove_legacy_include(&inc).expect("enroll's file is removed");
        let enrolls_gone = !inc.exists();
        let _ = std::fs::remove_dir_all(&d);

        assert!(!absent);
        assert!(!operator && operator_kept, "an operator's override is kept");
        assert!(enrolls && enrolls_gone, "enroll's own include is removed");
    }

    #[test]
    fn host_acl_calls_never_follow_a_link_or_recalculate_the_mask() {
        assert_eq!(
            EGRESS_GRANT_ARGS,
            ["-P", "-n", "-m", "u:_maknae-egress:rx", "/etc/maknae"]
        );
        assert_eq!(EGRESS_READBACK_ARGS, ["-P", "-p", "/etc/maknae"]);
        assert_eq!(
            EGRESS_GRANT_ARGS_MACOS,
            [
                "-h",
                "+a",
                "user:_maknae-egress allow list,search",
                "/etc/maknae"
            ]
        );
        assert_eq!(HOME_REVOKE_FLAGS, ["-P", "-n", "-x"]);
        assert_eq!(HOME_READ_FLAGS, ["-P", "-p", "-n", "--omit-header"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn revoke_home_acl_removes_the_named_entry_and_keeps_others() {
        let d = std::env::temp_dir().join(format!("revoke_acl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let uid = nix::unistd::getuid().as_raw();
        let set = |spec: &str| {
            command(Program::Setfacl)
                .args(["-m", spec])
                .arg(&d)
                .status()
                .expect("setfacl is installed")
                .success()
        };
        assert!(set(&format!("u:{uid}:rx")));
        assert!(set("g:0:x"));
        revoke_home_acl(&d, uid, false);
        let out = command(Program::Getfacl)
            .args(["-p", "-n", "--omit-header"])
            .arg(&d)
            .output()
            .expect("getfacl is installed");
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        let _ = std::fs::remove_dir_all(&d);

        assert!(!names_acl_entry(&out, &uid.to_string()), "{out}");
        assert!(out.lines().any(|l| l.starts_with("group:0:")), "{out}");
    }

    /// Run as root with `MAKNAE_ROOT_HOST_TESTS=1` on a disposable test host only: it
    /// creates the `_maknae` account when the host lacks one, and removes what it created.
    #[cfg(target_os = "linux")]
    #[test]
    fn revoke_legacy_home_access_drops_the_daemons_home_acl() {
        if std::env::var_os("MAKNAE_ROOT_HOST_TESTS").is_none() || !nix::unistd::geteuid().is_root()
        {
            return;
        }
        struct Created(bool, PathBuf);
        impl Drop for Created {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.1);
                if self.0 {
                    let _ = std::process::Command::new("userdel")
                        .arg(LEGACY_HOME_ACL_USER)
                        .status();
                }
            }
        }
        let created = maknae_io::user_by_name(LEGACY_HOME_ACL_USER)
            .unwrap()
            .is_none();
        if created {
            assert!(std::process::Command::new("useradd")
                .args(["--system", "--no-create-home", "--shell", "/sbin/nologin"])
                .arg(LEGACY_HOME_ACL_USER)
                .status()
                .unwrap()
                .success());
        }
        let home = std::env::temp_dir().join(format!("revoke_legacy_{}", std::process::id()));
        let _guard = Created(created, home.clone());
        std::fs::create_dir_all(&home).unwrap();
        let uid = maknae_io::user_by_name(LEGACY_HOME_ACL_USER)
            .unwrap()
            .unwrap()
            .uid
            .as_raw();
        let acl = || {
            let out = command(Program::Getfacl)
                .args(["-p", "-n", "--omit-header"])
                .arg(&home)
                .output()
                .unwrap();
            names_acl_entry(&String::from_utf8_lossy(&out.stdout), &uid.to_string())
        };
        assert!(command(Program::Setfacl)
            .args(["-m", &format!("u:{uid}:rx")])
            .arg(&home)
            .status()
            .unwrap()
            .success());
        assert!(acl());
        revoke_legacy_home_access(&home, false);
        assert!(!acl(), "the daemon's home ACL is still there");
    }

    // ---- preflight_check (Step 2 TDD) --------------------------------------

    struct MockPasswd(Vec<(u32, String, PathBuf, u32)>);
    impl PasswdLookup for MockPasswd {
        fn lookup(&self, uid: u32) -> Option<(String, PathBuf, u32)> {
            self.0
                .iter()
                .find(|(u, ..)| *u == uid)
                .map(|(_, n, h, g)| (n.clone(), h.clone(), *g))
        }
    }

    fn ops_passwd() -> MockPasswd {
        MockPasswd(vec![(
            1000,
            "ops".to_string(),
            PathBuf::from("/home/ops"),
            1000,
        )])
    }

    #[test]
    fn non_root_is_refused() {
        let p = ops_passwd();
        assert!(matches!(
            preflight_check(1000, Some(1000), Some("ops"), &p),
            Err(EnrollError::NotRoot)
        ));
    }

    #[test]
    fn root_without_sudo_uid_is_refused() {
        let p = ops_passwd();
        assert!(matches!(
            preflight_check(0, None, Some("ops"), &p),
            Err(EnrollError::MissingSudoContext)
        ));
    }

    #[test]
    fn root_without_sudo_user_is_refused() {
        let p = ops_passwd();
        assert!(matches!(
            preflight_check(0, Some(1000), None, &p),
            Err(EnrollError::MissingSudoContext)
        ));
    }

    #[test]
    fn root_without_either_sudo_var_is_refused() {
        let p = ops_passwd();
        assert!(matches!(
            preflight_check(0, None, None, &p),
            Err(EnrollError::MissingSudoContext)
        ));
    }

    #[test]
    fn valid_context_resolves_operator() {
        let p = ops_passwd();
        let op = preflight_check(0, Some(1000), Some("ops"), &p).unwrap();
        assert_eq!(op.uid, 1000);
        assert_eq!(op.gid, 1000);
        assert_eq!(op.name, "ops");
        assert_eq!(op.home, PathBuf::from("/home/ops"));
    }

    #[test]
    fn unknown_sudo_uid_is_refused() {
        let p = ops_passwd();
        assert!(matches!(
            preflight_check(0, Some(9999), Some("ghost"), &p),
            Err(EnrollError::UnknownOperator(9999))
        ));
    }

    #[test]
    fn sudo_user_mismatch_is_refused() {
        let p = ops_passwd();
        assert!(matches!(
            preflight_check(0, Some(1000), Some("someone-else"), &p),
            Err(EnrollError::SudoUserMismatch { .. })
        ));
    }

    // ---- parse_host_port (reachability probe, pure) ------------------------

    #[test]
    fn a_vault_url_with_a_password_is_refused_without_echoing_it() {
        assert_eq!(
            parse_host_port("https://u:SENTINEL839@vault.example:8200"),
            None
        );
        let err = check_vault_reachable("https://u:SENTINEL839@127.0.0.1:1").unwrap_err();
        assert!(matches!(err, EnrollError::InvalidVaultUrl));
        assert!(!err.to_string().contains("SENTINEL839"), "{err}");
        let err = check_vault_reachable("https://127.0.0.1:1/SENTINEL839").unwrap_err();
        assert!(
            err.to_string()
                .starts_with("cannot reach Vault at 127.0.0.1:1: "),
            "{err}"
        );
        assert!(!err.to_string().contains("SENTINEL839"), "{err}");
    }

    #[test]
    fn parse_host_port_https_with_port() {
        assert_eq!(
            parse_host_port("https://vault.example:8200"),
            Some(("vault.example".to_string(), 8200))
        );
    }

    #[test]
    fn parse_host_port_ignores_the_path_and_refuses_userinfo() {
        assert_eq!(
            parse_host_port("https://vault.example:8200/v1/sys/health"),
            Some(("vault.example".to_string(), 8200))
        );
        assert_eq!(
            parse_host_port("https://user@vault.example:8200/v1/sys/health"),
            None
        );
    }

    #[test]
    fn parse_host_port_rejects_no_port() {
        assert_eq!(parse_host_port("https://vault.example"), None);
        // plaintext is not an address enroll will use (round 7)
        assert_eq!(parse_host_port("http://vault.example:8200"), None);
    }

    #[test]
    fn parse_host_port_rejects_non_http_scheme() {
        assert_eq!(parse_host_port("ftp://vault.example:21"), None);
    }

    #[test]
    fn parse_host_port_rejects_empty_host() {
        assert_eq!(parse_host_port("https://:8200"), None);
    }

    // ---- EnrollArgs ----------------------------------------------------------

    fn default_args() -> EnrollArgs {
        EnrollArgs {
            vault_ca: Some(PathBuf::from("/tmp/ca.crt")),
            vault_url: Some("https://v.example:8200".to_string()),
            deployment_id: Some("dev-01".to_string()),
            userpass_mount: Some("maknae-userpass".to_string()),
            kv_mount: Some("maknae-kv".to_string()),
            user_prefix: Some("maknae/users".to_string()),
            token_file: None,
            cli_dir: None,
            rotate: false,
            rotate_seal_key: false,
            verbose: false,
            sub: None,
        }
    }

    #[test]
    fn host_required_returns_the_vault_url_and_deployment() {
        assert_eq!(
            default_args().host_required().unwrap(),
            ("https://v.example:8200", "dev-01", Path::new("/tmp/ca.crt"))
        );
        for edit in [
            |a: &mut EnrollArgs| a.deployment_id = None,
            |a: &mut EnrollArgs| a.vault_url = None,
            |a: &mut EnrollArgs| a.vault_ca = None,
        ] {
            let mut a = default_args();
            edit(&mut a);
            assert!(matches!(a.host_required(), Err(EnrollError::State(_))));
        }
        let mut a = default_args();
        a.deployment_id = Some("Dev*".to_string());
        assert!(matches!(
            a.host_required(),
            Err(EnrollError::Vault(
                maknae_vault::VaultError::InvalidDeploymentId(_)
            ))
        ));
        for url in [
            "http://v.example:8200",
            "https://user:pw@v.example:8200",
            "v.example:8200",
        ] {
            let mut a = default_args();
            a.vault_url = Some(url.to_string());
            assert!(
                matches!(
                    a.host_required(),
                    Err(EnrollError::Vault(maknae_vault::VaultError::InvalidUrl(_)))
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn a_vault_ca_with_no_certificate_in_it_is_refused_naming_the_file() {
        let path = Path::new("/tmp/SENTINEL-ca.crt");
        check_vault_ca(path, FIXTURE_CA_PEM.as_bytes()).unwrap();
        let body = FIXTURE_CA_PEM
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>();
        for bad in [
            String::new(),
            "not a certificate\n".to_string(),
            FIXTURE_CA_PEM.replace("CERTIFICATE", "PRIVATE KEY"),
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                &body[..40]
            ),
        ] {
            let e = check_vault_ca(path, bad.as_bytes())
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("--vault-ca /tmp/SENTINEL-ca.crt") && e.contains("nothing was written"),
                "{bad:?}: {e}"
            );
        }
    }

    // ---- YAML content builders ---------------------------------------------

    #[test]
    fn the_clis_file_loads_with_the_two_keys_a_persons_helper_reads() {
        use std::os::unix::fs::PermissionsExt;
        let text = emit(
            &build_cli_yaml(
                None,
                "dev-01",
                "https://v.example:8200",
                Some("corp-userpass"),
                "corp-kv",
                "corp/users",
                None,
            )
            .unwrap(),
        );
        let d = std::env::temp_dir().join(format!("maknae-enroll-cli-yaml-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = d.join("maknae.yaml");
        std::fs::write(&f, &text).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = maknae_config::load_config(&d, &crate::cli::cli_config_specs())
            .map_err(|e| e.to_string())
            .and_then(|doc| {
                maknae_vault::vault_config_from_document(&doc).map_err(|e| e.to_string())
            });
        let _ = std::fs::remove_dir_all(&d);
        let vc = loaded.expect("the written CLI config loads");
        assert_eq!(vc.deployment_id, "dev-01");
        assert_eq!(vc.url, "https://v.example:8200");
        assert_eq!(vc.user_auth.resolve().unwrap().mount(), "corp-userpass");
        assert_eq!(vc.kv_mount.as_deref(), Some("corp-kv"));
        assert_eq!(vc.user_prefix.as_deref(), Some("corp/users"));
        let v = maknae_config::load_str(&text).unwrap();
        let Some(maknae_config::Value::Map(vault)) = section(&v, "vault") else {
            panic!("{text}")
        };
        assert_eq!(
            vault.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ["url", "auth", "kv_mount", "user_prefix"]
        );
    }

    #[test]
    fn the_egress_bounds_enroll_writes_parse_through_the_parser_both_daemons_use() {
        let text = emit(
            &build_egress_bounds_yaml(
                None,
                "https://v.example:8200",
                "td-sentinel",
                Some("corp-kv"),
                Some("corp/users"),
            )
            .unwrap(),
        );
        assert_eq!(
            maknae_config::plane_from_document(&maknae_config::load_str(&text).unwrap()).unwrap(),
            maknae_config::EgressPlane {
                trust_domain: "td-sentinel".into(),
            }
        );
        let bounds = maknae_config::bounds_from_document(&maknae_config::load_str(&text).unwrap())
            .expect("the kernel's and the Egress Daemon's parser accepts it");
        assert_eq!(
            bounds,
            maknae_config::EgressBounds {
                call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
                kv_mount: "corp-kv".to_string(),
                user_prefix: "corp/users".to_string(),
                agent_prefix: None,
                vault_url: "https://v.example:8200".to_string(),
            }
        );
    }

    #[test]
    fn the_proxy_plane_file_round_trips_through_its_parser() {
        let text = build_proxy_plane_yaml("td-sentinel");
        let doc = maknae_config::load_str(&text).unwrap();
        assert_eq!(
            maknae_config::proxy_plane_from_document(&doc).unwrap(),
            maknae_config::ProxyPlane {
                trust_domain: "td-sentinel".into(),
            }
        );
    }

    #[test]
    fn enroll_writes_the_proxys_rows_on_linux_and_macos() {
        let (rows, contents) = proxy_files("td-sentinel");
        let names: Vec<_> = rows.iter().map(|a| a.path.clone()).collect();
        assert_eq!(
            names,
            ["/etc/maknae/proxy", "/etc/maknae/proxy/plane.yaml",].map(PathBuf::from)
        );
        let mut files = names[1..].to_vec();
        files.sort();
        assert_eq!(contents.keys().cloned().collect::<Vec<_>>(), files);
        let (scratch, _) = agent::tests::scratch_anchor("proxy-files");
        let rebase = |p: &Path| scratch.join(p.strip_prefix("/etc/maknae").unwrap());
        let rows: Vec<_> = rows
            .into_iter()
            .map(|a| artifact_table::Artifact {
                path: rebase(&a.path),
                ..a
            })
            .collect();
        let contents: BTreeMap<_, _> = contents.into_iter().map(|(p, b)| (rebase(&p), b)).collect();
        struct Mine;
        impl artifact_write::OwnerResolver for Mine {
            fn resolve(
                &self,
                _: artifact_table::Owner,
            ) -> Result<(Option<nix::unistd::Uid>, Option<nix::unistd::Gid>), EnrollError>
            {
                Ok((None, None))
            }
        }
        artifact_write::write_artifacts(&rows, &contents, &Mine).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let dir = scratch.join("proxy");
        assert_eq!(mode(&dir), 0o750);
        let plane_file = dir.join(maknae_config::PROXY_PLANE_FILE);
        assert_eq!(
            std::fs::read_to_string(&plane_file).unwrap(),
            build_proxy_plane_yaml("td-sentinel")
        );
        assert_eq!(mode(&plane_file), 0o640);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        for macos in [false, true] {
            let table = artifact_table::artifact_table(Path::new("/home/op/.maknae"), macos);
            assert!(
                !table
                    .iter()
                    .any(|a| a.path.starts_with("/etc/maknae/proxy")),
                "macos={macos}: the proxy's rows are its own, written beside the table"
            );
        }
    }

    #[test]
    fn the_default_vault_layout_is_accepted() {
        assert!(check_vault_layout(&default_args()).is_ok());
    }

    #[test]
    fn each_vault_layout_refusal_names_its_flag() {
        let refused = |edit: fn(&mut EnrollArgs)| {
            let mut a = default_args();
            edit(&mut a);
            match check_vault_layout(&a) {
                Err(EnrollError::InvalidVaultLayout(m)) => m,
                other => panic!("expected a layout refusal, got {other:?}"),
            }
        };
        assert!(
            refused(|a| a.userpass_mount = Some("auth/maknae-userpass".into()))
                .starts_with("--userpass-mount")
        );
        assert!(
            refused(|a| a.userpass_mount = Some("maknae userpass".into()))
                .starts_with("--userpass-mount")
        );
        assert!(refused(|a| a.kv_mount = Some("maknae-kv/data".into())).starts_with("--kv-mount"));
        assert!(
            refused(|a| a.user_prefix = Some("/maknae/users".into())).starts_with("--user-prefix")
        );
        assert!(refused(|a| a.user_prefix = Some("maknae/../users".into()))
            .starts_with("--user-prefix"));
        assert!(refused(
            |a| a.user_prefix = Some("a".repeat(maknae_config::MAX_KEY_PREFIX_BYTES + 1))
        )
        .starts_with("--user-prefix"));
        assert_eq!(
            refused(|a| a.kv_mount = Some("maknae#kv".into())),
            "--kv-mount must use only ASCII letters, digits, '.', '_', '/' and '-' (the Vault URL path alphabet)"
        );
        assert!(refused(|a| a.kv_mount = Some("maknae?kv".into())).starts_with("--kv-mount"));
        assert!(refused(|a| a.kv_mount = Some("maknae%2Fkv".into())).starts_with("--kv-mount"));
        assert!(
            refused(|a| a.user_prefix = Some("maknae/us#ers".into())).starts_with("--user-prefix")
        );
        assert!(refused(|a| a.user_prefix = Some("maknae/users?x=1".into()))
            .starts_with("--user-prefix"));
        assert!(
            refused(|a| a.user_prefix = Some("maknae/%75sers".into())).starts_with("--user-prefix")
        );
        assert!(refused(|a| a.user_prefix = Some("maknae/my users".into()))
            .starts_with("--user-prefix"));
    }

    #[test]
    fn build_daemon_yaml_includes_transport_only_on_macos() {
        let op = Operator {
            uid: 1000,
            gid: 1000,
            name: "ops".to_string(),
            home: PathBuf::from("/home/ops"),
        };
        let linux = emit(
            &build_daemon_yaml(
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
        assert!(!linux.contains("transport"));

        let macos = emit(
            &build_daemon_yaml(
                None,
                "dev-01",
                "/var/log/maknae/audit.jsonl",
                true,
                false,
                Some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
                &op,
            )
            .unwrap(),
        );
        assert!(macos.contains("transport"));
        assert!(macos.contains("socket_path"));
        assert!(macos.contains(maknae_config::MACOS_EGRESS_SOCKET_PATH));
        assert!(!linux.contains("egress"));
    }

    fn enrolled_daemon_yaml(macos: bool) -> String {
        let op = Operator {
            uid: 1000,
            gid: 1000,
            name: "ops".to_string(),
            home: PathBuf::from("/home/ops"),
        };
        emit(
            &build_daemon_yaml(
                None,
                "dev-01",
                "/var/log/maknae/audit.jsonl",
                macos,
                !macos,
                macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
                &op,
            )
            .unwrap(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn the_daemons_file_names_no_vault_and_loads() {
        use std::os::unix::fs::PermissionsExt;
        for macos in [false, true] {
            let text = enrolled_daemon_yaml(macos);
            let dir = std::env::temp_dir().join(format!(
                "maknae-enroll-boots-{}-{macos}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let file = dir.join("maknae.yaml");
            std::fs::write(&file, &text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
            let specs: Vec<maknae_config::SectionSpec> = maknae_config::DAEMON_SECTIONS
                .iter()
                .map(|name| maknae_config::SectionSpec {
                    name: (*name).to_string(),
                    required: false,
                })
                .collect();
            let doc = maknae_config::load_config(&dir, &specs).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(!text.contains("vault"), "macos={macos}: {text}");
            assert!(doc.section(maknae_vault::VAULT_SECTION).is_none());
            let section = |name: &str| doc.section(name);
            let Some(maknae_config::Value::Map(core)) = section("core") else {
                panic!("macos={macos}: {text}")
            };
            assert_eq!(
                core.as_slice(),
                [(
                    "deployment_id".to_string(),
                    maknae_config::Value::Str("dev-01".into())
                )]
            );
            maknae_config::transport_from_section(section(maknae_config::TRANSPORT_SECTION))
                .unwrap();
            maknae_config::egress_from_section(section(maknae_config::EGRESS_SECTION)).unwrap();
            maknae_config::proxy_from_section(section(maknae_config::PROXY_SECTION))
                .unwrap_or_else(|e| panic!("macos={macos}: {e}"));
            maknae_config::audit_from_section(section(maknae_config::AUDIT_SECTION), &dir).unwrap();
            assert!(maknae_config::principal_from_section(section(
                maknae_config::PRINCIPAL_SECTION
            ))
            .unwrap()
            .is_some());
            maknae_config::deployment_from_section(section(maknae_config::DEPLOYMENT_SECTION))
                .unwrap();
        }
    }

    #[test]
    fn an_enrolled_config_carries_the_shipped_proxy_caps() {
        let caps = |text: &str| {
            let v = maknae_config::load_str(text).unwrap();
            let p = maknae_config::proxy_from_section(section(&v, "proxy")).unwrap();
            (p.address, p.max_identities, p.max_identities_per_subject)
        };
        let shipped = caps(include_str!("../../../../packaging/common/maknae.yaml"));
        for macos in [false, true] {
            assert_eq!(caps(&enrolled_daemon_yaml(macos)), shipped, "macos={macos}");
        }
    }

    fn deployment_of(text: &str) -> maknae_config::Deployment {
        let v = maknae_config::load_str(text).unwrap();
        maknae_config::deployment_from_section(section(&v, "deployment")).unwrap()
    }

    #[test]
    fn build_daemon_yaml_writes_the_deployment_the_host_declares() {
        use maknae_config::{AccountSource, Deployment, DeploymentMode};
        let op = Operator {
            uid: 1000,
            gid: 1000,
            name: "ops".to_string(),
            home: PathBuf::from("/home/ops"),
        };
        let yaml = |macos: bool, userdb: bool| {
            emit(
                &build_daemon_yaml(
                    None,
                    "dev-01",
                    "/var/log/maknae/audit.jsonl",
                    macos,
                    userdb,
                    macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
                    &op,
                )
                .unwrap(),
            )
        };
        let with_userdbd = yaml(false, true);
        assert!(
            with_userdbd.contains("mode: linux-host")
                && with_userdbd.contains("account_source: userdb"),
            "{with_userdbd}"
        );
        assert_eq!(
            deployment_of(&with_userdbd),
            Deployment {
                mode: DeploymentMode::LinuxHost,
                account_source: AccountSource::Userdb,
                directory_canary: None,
            }
        );
        let without = yaml(false, false);
        assert!(without.contains("account_source: none"), "{without}");
        assert_eq!(deployment_of(&without).account_source, AccountSource::None);
        for userdb in [false, true] {
            let macos = yaml(true, userdb);
            assert!(macos.contains("mode: macos-host"), "{macos}");
            assert!(!macos.contains("account_source"), "{macos}");
            assert_eq!(deployment_of(&macos).mode, DeploymentMode::MacosHost);
        }
    }

    #[test]
    fn the_userdbd_socket_is_found_in_either_unit_directory_and_a_failed_probe_refuses() {
        use std::io::{Error, ErrorKind};
        for found in USERDBD_SOCKET_UNITS {
            assert!(
                userdbd_socket_installed(|p| Ok(p == Path::new(found))).unwrap(),
                "{found}"
            );
        }
        assert!(!userdbd_socket_installed(|_| Ok(false)).unwrap());
        let refused = userdbd_socket_installed(|p| {
            if p == Path::new(USERDBD_SOCKET_UNITS[1]) {
                Err(Error::from(ErrorKind::PermissionDenied))
            } else {
                Ok(false)
            }
        });
        assert!(
            matches!(&refused, Err(EnrollError::Io { path, .. }) if path == Path::new(USERDBD_SOCKET_UNITS[1])),
            "{refused:?}"
        );
    }

    #[test]
    fn the_macos_cli_dials_the_socket_the_daemon_binds() {
        let op = Operator {
            uid: 501,
            gid: 20,
            name: "ops".to_string(),
            home: PathBuf::from("/Users/ops"),
        };
        let socket = |text: String| {
            let v = maknae_config::load_str(&text).unwrap();
            maknae_config::transport_from_section(section(&v, "transport"))
                .unwrap()
                .socket_path
        };
        let daemon = socket(emit(
            &build_daemon_yaml(
                None,
                "dev-01",
                "/var/log/maknae/audit.jsonl",
                true,
                false,
                Some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
                &op,
            )
            .unwrap(),
        ));
        let cli = |macos: bool| {
            socket(emit(
                &build_cli_yaml(
                    None,
                    "dev-01",
                    "https://v.example:8200",
                    None,
                    "maknae-kv",
                    "maknae/users",
                    macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
                )
                .unwrap(),
            ))
        };

        assert_eq!(
            cli(true),
            PathBuf::from(maknae_config::MACOS_DAEMON_SOCKET_PATH)
        );
        assert_eq!(cli(true), daemon);
        assert_eq!(
            cli(false),
            maknae_config::TransportConfig::default().socket_path
        );
    }

    #[test]
    fn the_egress_traversal_ace_is_read_back_exactly() {
        assert!(ace_present(" 0: user:_maknae-egress allow list,search"));
        assert!(ace_present(
            "drwxr-x---+ 3 root wheel 96 Oct  1 10:00 /etc/maknae\n 1: user:_maknae-egress allow list,search\n"
        ));
        for bad in [
            "user:_maknae-egress allow list,search",
            " 0: user:_maknae-egress allow list",
            " 0: user:_maknae-egress deny list,search",
            " 0: user:nobody allow list,search",
        ] {
            assert!(!ace_present(bad), "{bad:?}");
        }
    }

    fn section<'a>(v: &'a maknae_config::Value, name: &str) -> Option<&'a maknae_config::Value> {
        match v {
            maknae_config::Value::Map(entries) => {
                entries.iter().find(|(k, _)| k == name).map(|(_, v)| v)
            }
            _ => None,
        }
    }

    #[test]
    fn build_daemon_yaml_carries_principal_and_audit() {
        let op = Operator {
            uid: 1000,
            gid: 1000,
            name: "ops".to_string(),
            home: PathBuf::from("/home/ops"),
        };
        let text = emit(
            &build_daemon_yaml(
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
        let v = maknae_config::load_str(&text).unwrap();
        match section(&v, "principal") {
            Some(maknae_config::Value::Map(entries)) => {
                let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(keys, ["name", "uid"]);
            }
            other => panic!("principal must be a map: {other:?}"),
        }
        // Parses through the SAME section parsers the daemon boot path uses
        // (principal.rs/audit_cfg.rs), proving the emitted document is not
        // just well-formed YAML but a shape those loaders actually accept.
        let principal = maknae_config::principal_from_section(section(&v, "principal"))
            .unwrap()
            .expect("principal parses");
        assert_eq!(principal.name, "ops");
        assert_eq!(principal.uid, 1000);
        let audit =
            maknae_config::audit_from_section(section(&v, "audit"), Path::new("/nope")).unwrap();
        assert!(section(&v, "vault").is_none(), "{text}");
        assert_eq!(
            audit.jsonl_path,
            PathBuf::from("/var/log/maknae/audit.jsonl")
        );
    }

    fn exited(code: i32, stderr: &str) -> std::io::Result<std::process::Output> {
        use std::os::unix::process::ExitStatusExt;
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        })
    }

    #[test]
    fn enroll_labels_the_vault_port_on_selinux() {
        let mut asked = None;
        label_vault_port("https://vault.example:8201", true, |p| {
            asked = Some(p);
            exited(0, "")
        })
        .unwrap();
        assert_eq!(asked, Some(8201));
        let cmd = vault_port_label_command(8201);
        assert_eq!(
            cmd.get_program(),
            "/usr/libexec/maknae/maknae-selinux-ports.sh"
        );
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["add", "8201", "vault"]);
        assert_eq!(
            cmd.get_envs().collect::<Vec<_>>(),
            [(
                std::ffi::OsStr::new("PATH"),
                Some(std::ffi::OsStr::new("/usr/sbin:/usr/bin"))
            )]
        );
    }

    #[test]
    fn enroll_refuses_when_labeling_fails() {
        let e = label_vault_port("https://vault.example:8201", true, |_| {
            exited(3, "ERROR: tcp/8201 is already labeled 'foo_port_t'")
        })
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "cannot label Vault's port tcp/8201 maknae_vault_port_t: ERROR: tcp/8201 is already labeled 'foo_port_t'; nothing was minted or changed in Vault"
        );
        let e = label_vault_port("https://vault.example:8201", true, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        })
        .unwrap_err();
        assert!(matches!(e, EnrollError::VaultPortLabel { port: 8201, .. }));
    }

    #[test]
    fn enroll_names_port_443() {
        let e = label_vault_port("https://vault.example:443", true, |_| {
            exited(3, "ERROR: tcp/443 is already labeled 'http_port_t'")
        })
        .unwrap_err();
        assert!(
            e.to_string()
                .contains("Vault must listen on a port other than 443"),
            "{e}"
        );
    }

    #[test]
    fn enroll_skips_labeling_without_selinux() {
        label_vault_port("https://vault.example:8201", false, |_| {
            panic!("no SELinux, no label")
        })
        .unwrap();
        assert!(matches!(
            label_vault_port("https://vault.example", false, |_| panic!("invalid first")),
            Err(EnrollError::InvalidVaultUrl)
        ));
    }

    #[test]
    fn the_internal_cas_vault_url_is_labeled_on_its_port_or_443_and_only_under_selinux() {
        for (url, port) in [
            ("https://vault.example.com", 443),
            ("https://vault.example.com/", 443),
            ("https://vault.example.com:8300", 8300),
            ("https://[fd00::1]:8301", 8301),
        ] {
            let mut asked = None;
            label_ca_vault_port(url, true, |p| {
                asked = Some(p);
                exited(0, "")
            })
            .unwrap();
            assert_eq!(asked, Some(port), "{url}");
        }
        label_ca_vault_port("https://vault.example.com", false, |_| panic!("no SELinux")).unwrap();
        label_ca_vault_port("not a url", false, |_| panic!("no SELinux")).unwrap();
        let e = label_ca_vault_port("https://vault.example.com:8300", true, |_| {
            exited(3, "ERROR: tcp/8300 is already labeled 'foo_port_t'")
        })
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("tls.internal.vault.url https://vault.example.com:8300")
                && e.contains("tcp/8300")
                && !e.contains("--vault-url"),
            "{e}"
        );
        let e = label_ca_vault_port("https://vault.example.com", true, |p| {
            exited(
                3,
                &format!("ERROR: tcp/{p} is already labeled 'http_port_t'"),
            )
        })
        .unwrap_err()
        .to_string();
        assert!(
            e.starts_with("tls.internal.vault.url https://vault.example.com: cannot label Vault's port tcp/443")
                && e.contains("Vault must listen on a port other than 443"),
            "{e}"
        );
        let e = label_ca_vault_port("https://vault.example.com:port", true, |_| {
            panic!("no port")
        })
        .unwrap_err()
        .to_string();
        assert!(e.contains("tls.internal.vault.url"), "{e}");
    }

    #[test]
    fn the_first_token_prompt_names_its_vault_only_when_a_second_prompt_follows() {
        let at = daemon_login::VaultAt {
            url: "https://enroll.example:8200".into(),
            namespace: None,
            ca: PathBuf::from("/root/vault-ca.pem"),
            pem: Vec::new(),
        };
        assert_eq!(
            first_prompt(Locale::EnUs, Some(&at)),
            format!(
                "https://enroll.example:8200 {}",
                msg(Locale::EnUs, MsgId::EnrollTokenPrompt)
            )
        );
        assert_eq!(
            first_prompt(Locale::EnUs, None),
            msg(Locale::EnUs, MsgId::EnrollTokenPrompt)
        );
    }

    #[test]
    fn a_failed_login_step_is_reported_after_the_minting_step_has_run() {
        let boom = |m: &str| EnrollError::State(m.into());
        assert_eq!(settle(None, Ok("done".into())).unwrap(), "done");
        assert_eq!(
            settle(None, Err(boom("minting"))).unwrap_err().to_string(),
            "minting"
        );
        assert_eq!(
            settle(Some(boom("login")), Ok("done".into()))
                .unwrap_err()
                .to_string(),
            "login"
        );
        assert_eq!(
            settle(Some(boom("login")), Err(boom("minting")))
                .unwrap_err()
                .to_string(),
            "minting"
        );
    }

    #[test]
    fn only_a_host_with_the_maknae_policy_labels_the_port() {
        let err = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(maknae_policy_enforced(Ok(true), Ok(true)));
        assert!(!maknae_policy_enforced(Ok(true), Ok(false)));
        assert!(!maknae_policy_enforced(Ok(false), Ok(true)));
        assert!(maknae_policy_enforced(err(), err()));
    }

    #[test]
    fn the_macos_preflight_release_checks_each_binary_a_keychain_item_will_trust_before_any_write()
    {
        let src = include_str!("mod.rs");
        let body = &src[src.find("async fn enroll_inner(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("{what}"));
        let check = at("keychain_write::signing_identifier(item)");
        assert!(at("let mut items = vec![maknae_vault::KeychainPlane::Graph];") < check);
        assert!(at("items.push(maknae_vault::KeychainPlane::Egress);") < check);
        assert!(check < at("finish_enrollment("));
        assert_eq!(body.matches("verify_release(").count(), 1);
    }

    #[test]
    fn enroll_before_first_start_is_refused_and_writes_nothing() {
        let (d, _) = agent::tests::scratch_anchor("first-start-check");
        let issuer = d.join(maknae_vault::INT_CA_FILE);
        let e = check_first_start(&issuer).unwrap_err().to_string();
        for want in [
            issuer.display().to_string(),
            "first start has not made this host's certificate authority".to_string(),
            "`sudo maknae first-start`".to_string(),
        ] {
            assert!(e.contains(&want), "{want}: {e}");
        }
        assert_eq!(std::fs::read_dir(&*d).unwrap().count(), 0);
        std::fs::write(&issuer, "issuer").unwrap();
        check_first_start(&issuer).unwrap();
        for home in [
            maknae_vault::SealPubHome::RedHat,
            maknae_vault::SealPubHome::Debian,
            maknae_vault::SealPubHome::MacOs,
        ] {
            let written = artifact_table::ca_copy_rows(home)
                .into_iter()
                .find(|r| {
                    r.content
                        == artifact_table::ContentKind::PublicCaCertificate(
                            artifact_table::Ca::Internal,
                        )
                })
                .unwrap()
                .path;
            assert_eq!(public_issuer_path(home), written, "{home:?}");
        }

        let src = include_str!("mod.rs");
        let body = &src[src.find("async fn enroll_inner(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("{what}"));
        let check = at("check_first_start(&public_issuer_path(seal_home))?;");
        assert!(at("args.host_required()?") < check);
        let ca = at("check_vault_ca(vault_ca_path, &vault_ca_bytes)?;");
        assert!(ca < check);
        assert!(at("minting_plan(&operator, vault_url)") < at("open_vaults("));
        assert!(at("daemon_login::plan(") < at("daemon_login::prepare("));
        assert!(at("daemon_login::prepare(") < at("reach_vault("));
        assert!(at("reach_vault(") < at("open_vaults("));
        assert!(at("open_vaults(") < at("daemon_login::check("));
        assert!(at("daemon_login::check(") < at("finish_enrollment("));
        assert!(at("finish_enrollment(") < at("daemon_login::apply("));
        assert!(at("daemon_login::apply(") < at("place_minting("));
        assert!(at("withdraw_minting(") < at("settle(daemon_failed, minted)"));
        for later in [
            "plan_bindings(",
            "reach_vault(",
            "minting_plan(",
            "daemon_login::plan(",
            "open_vaults(",
            "finish_enrollment(",
            "place_minting(",
        ] {
            assert!(check < at(later), "{later}");
        }
    }

    #[test]
    fn the_vault_port_is_labeled_before_the_reach_probe() {
        let url = "https://vault.example:8201";
        let log = std::cell::RefCell::new(Vec::new());
        reach_vault(
            url,
            true,
            |p| {
                log.borrow_mut().push(format!("label {p}"));
                exited(0, "")
            },
            |a| {
                log.borrow_mut().push(format!("reach {a}"));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *log.borrow(),
            ["label 8201".to_string(), format!("reach {url}")]
        );

        let reached = std::cell::Cell::new(false);
        let e = reach_vault(
            url,
            true,
            |_| exited(1, "refused"),
            |_| {
                reached.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(e, EnrollError::VaultPortLabel { .. }), "{e:?}");
        assert!(!reached.get());
    }

    // A fixed, valid, throwaway self-signed CA (P-384, generated once via
    // `openssl req -x509 -newkey ec ...`, no secret material) — embedding it
    // lets this test avoid a new `rcgen` dev-dependency for a single fixture.
    const FIXTURE_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwzCCAUqgAwIBAgIUD2PQ7v3W12PH7C5ZDatOgant16QwCgYIKoZIzj0EAwIw\n\
GTEXMBUGA1UEAwwObWFrbmFlLXRlc3QtY2EwHhcNMjYwODEyMTkxMzAwWhcNMzYw\n\
ODA5MTkxMzAwWjAZMRcwFQYDVQQDDA5tYWtuYWUtdGVzdC1jYTB2MBAGByqGSM49\n\
AgEGBSuBBAAiA2IABElj0WbWS6Y4BjKnEMMxo1ZS58CLLfjlDjvrjucx9eQS9SAv\n\
JZ3bFLGPVXjSOhlD0TVTnxq6Gs1bA27177Kb7ZNbjekux1YyQPz3hWivvkcPwJXd\n\
jTEagk7s09/GEUUOxaNTMFEwHQYDVR0OBBYEFNacW0UIekDQ2gQjS+62oTzy0IMD\n\
MB8GA1UdIwQYMBaAFNacW0UIekDQ2gQjS+62oTzy0IMDMA8GA1UdEwEB/wQFMAMB\n\
Af8wCgYIKoZIzj0EAwIDZwAwZAIwC0JoylgM7l8gcIiSlyOkaj1mLQdddPXJgy5X\n\
lpE4Nfhw3jZWJyqzO7kL9ey3/dduAjAfjKftO7e9He2FqUUiExbwKFQ9VTZu30O7\n\
26pU6zb4+iAQy9t/45KRW6ugFuF0tfw=\n\
-----END CERTIFICATE-----\n";

    pub(super) fn operator_client_at(tag: &str, url: &str) -> maknae_vault::OperatorClient {
        let ca_path = std::env::temp_dir().join(format!(
            "maknae-enroll-rotate-fixture-ca-{}-{tag}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, FIXTURE_CA_PEM).unwrap();
        // `OperatorClient::new` only builds settings + reads/parses the CA
        // file; it makes no request (verified against vaultrs 0.8.0).
        // Since vaultrs 0.8.0 (reqwest 0.13 under `rustls-no-provider`) building
        // the client REQUIRES a process-level crypto provider and panics without
        // one; production installs it first (`cli.rs`), so the fixture does the
        // same. The panic is reqwest's, not a refusal of ours -- see the note on
        // the typed guard in the PR that took this bump.
        maknae_crypto::init().unwrap();
        let client = maknae_vault::OperatorClient::new(
            url,
            &ca_path,
            MaknaeSecret::new(Zeroizing::new("test-token".to_string())).unwrap(),
        )
        .expect("OperatorClient::new performs no network I/O — settings-only");
        let _ = std::fs::remove_file(&ca_path);
        client
    }

    #[tokio::test]
    async fn a_seal_to_a_non_utf8_path_is_refused_before_systemd_creds_runs() {
        use std::os::unix::ffi::OsStrExt;
        let out = Path::new(std::ffi::OsStr::from_bytes(b"/nonexistent/\xff"));
        let got = seal_linux(b"secret", out, "cred", false).await;
        assert!(
            matches!(&got, Err(EnrollError::Owner(m)) if m == "non-UTF-8 seal output path"),
            "{got:?}"
        );
    }

    // ---- ProvisionJob round trip --------------------------------------------

    #[test]
    fn provision_job_round_trips_through_yaml_and_carries_no_credential() {
        let job = ProvisionJob {
            cli_dir: PathBuf::from("/home/ops/.maknae"),
            macos: true,
            deployment_id: "dev-01".to_string(),
            vault_url: "https://v.example:8200".to_string(),
            userpass_mount: Some("corp-userpass".to_string()),
            kv_mount: "corp-kv".to_string(),
            user_prefix: "corp/users".to_string(),
            socket_path: Some(maknae_config::MACOS_DAEMON_SOCKET_PATH.to_string()),
            vault_ca_pem: "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n".to_string(),
        };
        let text = job.to_yaml();
        assert_eq!(ProvisionJob::from_yaml(&text).unwrap(), job);
        assert!(
            !text.contains("secret_id")
                && !text.contains("role_id")
                && !text.contains("approle")
                && !text.contains("root_ca")
                && !text.contains("int_ca"),
            "{text}"
        );
    }

    #[test]
    fn provision_job_from_yaml_rejects_missing_field() {
        assert!(ProvisionJob::from_yaml("cli_dir: /x\n").is_err());
    }

    #[test]
    fn the_seal_pub_home_is_macos_without_reading_os_release_and_otherwise_comes_from_it() {
        use maknae_vault::SealPubHome;
        let never = || -> Result<String, EnrollError> { panic!("macOS must not read os-release") };
        assert_eq!(seal_pub_home(true, never).unwrap(), SealPubHome::MacOs);
        let text = |t: &'static str| move || Ok::<String, EnrollError>(t.to_string());
        assert_eq!(
            seal_pub_home(
                false,
                text("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n")
            )
            .unwrap(),
            SealPubHome::RedHat
        );
        assert_eq!(
            seal_pub_home(false, text("ID=debian\n")).unwrap(),
            SealPubHome::Debian
        );
        assert!(matches!(
            seal_pub_home(false, text("ID=arch\n")),
            Err(EnrollError::UnsupportedDistribution)
        ));
        assert!(matches!(
            seal_pub_home(false, || Err(EnrollError::OsRelease("unreadable".into()))),
            Err(EnrollError::OsRelease(_))
        ));
    }

    #[test]
    fn os_release_falls_back_to_the_vendor_file_only_for_a_symlink_or_an_absent_file_and_refuses_two_symlinks_by_name(
    ) {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("maknae-os-release-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let primary = d.join("os-release");
        let vendor = d.join("vendor-os-release");
        let put = |p: &Path, text: &str, mode: u32| {
            std::fs::write(p, text).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        put(&vendor, "ID=rocky\n", 0o644);
        let absent = read_os_release_from(&primary, &vendor, owner);
        std::os::unix::fs::symlink(&vendor, &primary).unwrap();
        let linked = read_os_release_from(&primary, &vendor, owner);
        let variant = d.join("os-release-workstation");
        put(&variant, "ID=fedora\n", 0o644);
        std::fs::remove_file(&vendor).unwrap();
        std::os::unix::fs::symlink(&variant, &vendor).unwrap();
        let both_linked = read_os_release_from(&primary, &vendor, owner);
        std::fs::remove_file(&vendor).unwrap();
        put(&vendor, "ID=rocky\n", 0o644);
        std::fs::remove_file(&primary).unwrap();
        put(&primary, "ID=debian\n", 0o644);
        let own = read_os_release_from(&primary, &vendor, owner);
        std::fs::set_permissions(&primary, std::fs::Permissions::from_mode(0o664)).unwrap();
        let writable = read_os_release_from(&primary, &vendor, owner);
        let _ = std::fs::remove_dir_all(&d);

        assert_eq!(absent.unwrap(), "ID=rocky\n");
        assert_eq!(linked.unwrap(), "ID=rocky\n");
        match both_linked {
            Err(EnrollError::OsRelease(m)) => assert_eq!(
                m,
                format!(
                    "{p} is a symbolic link or absent, and {v} is a symbolic link too: enroll reads os-release only as a regular root-owned file, so replace {p} with a regular root:root 0644 copy of the file the links name, then re-run enroll",
                    p = primary.display(),
                    v = vendor.display()
                )
            ),
            other => panic!("two symlinked os-release files must be refused naming both, got {other:?}"),
        }
        assert_eq!(own.unwrap(), "ID=debian\n");
        assert!(
            matches!(writable, Err(EnrollError::OsRelease(_))),
            "a group-writable os-release is refused, never skipped"
        );
    }

    #[test]
    fn a_published_seal_pub_counts_only_as_a_canonical_single_link_root_artifact() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("maknae-seal-pub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let p = d.join("seal.pub");
        let mode =
            |m: u32| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
        let absent = seal_pub_present(&p, owner);
        let key = maknae_seal::SealPrivateKey::generate().unwrap();
        std::fs::write(&p, key.public_key().as_bytes()).unwrap();
        mode(0o644);
        let good = seal_pub_present(&p, owner);
        let foreign = seal_pub_present(&p, owner.wrapping_add(1));
        mode(0o664);
        let writable = seal_pub_present(&p, owner);
        mode(0o644);
        std::fs::hard_link(&p, d.join("second")).unwrap();
        let linked = seal_pub_present(&p, owner);
        std::fs::remove_file(d.join("second")).unwrap();
        std::fs::write(&p, "not a key\n").unwrap();
        let garbage = seal_pub_present(&p, owner);
        let _ = std::fs::remove_dir_all(&d);

        assert!(matches!(absent, Ok(false)), "absent: {absent:?}");
        assert!(
            matches!(good, Ok(true)),
            "a canonical root-artifact seal.pub: {good:?}"
        );
        assert!(
            matches!(garbage, Ok(false)),
            "not an ML-KEM-1024 encapsulation key: {garbage:?}"
        );
        for (why, got) in [
            ("another owner", foreign),
            ("group-writable", writable),
            ("hard-linked", linked),
        ] {
            let e = got.expect_err(why).to_string();
            assert!(e.starts_with(&p.display().to_string()), "{why}: {e}");
            assert!(
                e.contains("fails its checks, and is not replaced"),
                "{why}: {e}"
            );
        }
    }

    #[tokio::test]
    async fn the_sealed_bytes_come_back_from_standard_output_and_a_failure_names_its_stderr() {
        let mut sh = std::process::Command::new("/bin/sh");
        sh.args(["-c", "printf sealed-; cat"]);
        let got = run_encrypt(sh, b"plain", std::process::Stdio::piped())
            .await
            .unwrap();
        assert_eq!(got, b"sealed-plain");
        let mut sh = std::process::Command::new("/bin/sh");
        sh.args(["-c", "cat > /dev/null; echo no-tpm >&2; exit 1"]);
        let e = run_encrypt(sh, b"plain", std::process::Stdio::piped())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no-tpm") && !e.contains("plain"), "{e}");
    }

    const SEAL_UMASK_CHILD_ENV: &str = "MAKNAE_TEST_SEAL_UMASK_CHILD";

    #[tokio::test]
    async fn a_credential_is_sealed_under_umask_077_and_the_callers_umask_is_kept() {
        use nix::sys::stat::{umask, Mode};
        if let Some(out) = std::env::var_os(SEAL_UMASK_CHILD_ENV) {
            umask(Mode::from_bits_truncate(0o022));
            let mut sh = std::process::Command::new("/bin/sh");
            sh.args(["-c", "umask > \"$0\"; cat > /dev/null"]).arg(&out);
            seal_with(sh, b"secret").await.unwrap();
            assert_eq!(
                umask(Mode::from_bits_truncate(0o022)),
                Mode::from_bits_truncate(0o022),
                "the caller's umask is restored"
            );
            assert_eq!(std::fs::read_to_string(&out).unwrap().trim(), "0077");
            return;
        }
        let out = std::env::temp_dir().join(format!("maknae-seal-umask-{}", std::process::id()));
        let _ = std::fs::remove_file(&out);
        let name = concat!(
            module_path!(),
            "::a_credential_is_sealed_under_umask_077_and_the_callers_umask_is_kept"
        );
        let name = name.split_once("::").map_or(name, |(_, rest)| rest);
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1"])
            .env(SEAL_UMASK_CHILD_ENV, &out)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&out);
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "child failed: {stdout}");
        assert!(
            stdout.contains("1 passed"),
            "the child ran no test: {stdout}"
        );
    }

    #[test]
    fn a_generate_retracts_the_old_seal_pub_before_the_new_key_reaches_custody() {
        assert_eq!(
            GENERATE_STEPS,
            [
                GenerateStep::RetractPub,
                GenerateStep::StoreCustody,
                GenerateStep::PublishPub
            ]
        );
    }

    #[test]
    fn retracting_seal_pub_removes_only_that_file_and_an_absent_one_is_not_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("maknae-retract-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let p = d.join("seal.pub");
        std::fs::write(&p, b"old pem\n").unwrap();
        std::fs::write(d.join("other"), b"kept").unwrap();
        let present = retract_seal_pub(&p, owner);
        let gone = p.exists();
        let again = retract_seal_pub(&p, owner);
        let no_dir = retract_seal_pub(&d.join("absent/seal.pub"), owner);
        let kept = std::fs::read(d.join("other")).unwrap();
        let _ = std::fs::remove_dir_all(&d);

        assert!(present.is_ok(), "{present:?}");
        assert!(!gone, "seal.pub is removed");
        assert!(again.is_ok(), "{again:?}");
        assert!(no_dir.is_ok(), "{no_dir:?}");
        assert_eq!(kept, b"kept");
    }

    #[test]
    fn a_generated_seal_key_says_how_to_restart_the_egress_daemon_on_each_os() {
        use maknae_vault::SealPubHome;
        assert_eq!(
            seal_key_generated_line(Locale::EnUs, SealPubHome::RedHat),
            "Generated the Egress Daemon's sealing key and published its public key at /etc/pki/maknae/seal.pub. An Egress Daemon that is already running still holds the previous key: restart it with `sudo systemctl try-restart maknae-egress.service`"
        );
        assert_eq!(
            seal_key_generated_line(Locale::EnUs, SealPubHome::Debian),
            "Generated the Egress Daemon's sealing key and published its public key at /etc/ssl/maknae/seal.pub. An Egress Daemon that is already running still holds the previous key: restart it with `sudo systemctl try-restart maknae-egress.service`"
        );
        assert_eq!(
            seal_key_generated_line(Locale::EnUs, SealPubHome::MacOs),
            "Generated the Egress Daemon's sealing key and published its public key at /Library/Application Support/Maknae/pki/seal.pub. An Egress Daemon that is already running still holds the previous key: restart it with `sudo launchctl kickstart -k system/io.maknae.maknae-egress`"
        );
        assert!(seal_key_generated_line(Locale::KoKr, SealPubHome::MacOs)
            .contains("`sudo launchctl kickstart -k system/io.maknae.maknae-egress`"));
        assert!(
            include_str!("../../../../packaging/macos/io.maknae.maknae-egress.plist")
                .contains("<key>Label</key>\n  <string>io.maknae.maknae-egress</string>")
        );
        assert!(
            include_str!("../../../../packaging/common/maknae-egress.service")
                .contains("ExecStart=")
        );
    }

    mod bindings_tests {
        use super::*;
        use crate::policy_sync::Owners;
        use maknae_config::{BindingEntry, MirrorHeader, Section};
        use maknae_io::FileOwner;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        const ENROLLING: u32 = u32::MAX - 1;

        struct Fx(PathBuf);

        impl Fx {
            fn new(tag: &str) -> Self {
                let root = std::env::temp_dir()
                    .join(format!("maknae_cli_enroll_{tag}_{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&root);
                std::fs::create_dir_all(&root).unwrap();
                let fx = Fx(root);
                for (dir, mode) in [(fx.state(), 0o700), (fx.etc(), 0o750)] {
                    std::fs::create_dir(&dir).unwrap();
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
                }
                fx
            }

            fn etc(&self) -> PathBuf {
                self.0.join("etc")
            }

            fn state(&self) -> PathBuf {
                self.0.join("state")
            }

            fn owners(&self) -> Owners {
                let (uid, gid) = (
                    nix::unistd::geteuid().as_raw(),
                    nix::unistd::getegid().as_raw(),
                );
                Owners {
                    state_dir: uid,
                    mirror: uid,
                    config_dir: uid,
                    bindings: uid,
                    file: FileOwner { uid, gid },
                }
            }

            fn write(path: &Path, body: &str, mode: u32) {
                std::fs::write(path, body).unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            }

            fn write_bindings(&self, body: &str) {
                Self::write(&self.etc().join(maknae_config::BINDINGS_FILE), body, 0o640);
            }

            fn read_bindings(&self) -> String {
                std::fs::read_to_string(self.etc().join(maknae_config::BINDINGS_FILE)).unwrap()
            }

            fn mode_and_owner(&self) -> (u32, FileOwner) {
                let m = std::fs::metadata(self.etc().join(maknae_config::BINDINGS_FILE)).unwrap();
                (
                    m.mode() & 0o7777,
                    FileOwner {
                        uid: m.uid(),
                        gid: m.gid(),
                    },
                )
            }

            fn write_mirror_with_live(&self, live: &str) {
                self.write_mirror_in(crate::policy_sync::CONFIG_DIR, live);
            }

            fn write_mirror_in(&self, config_dir: &str, live: &str) {
                let section = Section::of(&maknae_config::parse_bindings(live).unwrap());
                let digest = maknae_crypto::sha384;
                let text = maknae_config::render_mirror(
                    &MirrorHeader {
                        revision: 3,
                        config_dir: config_dir.into(),
                        base: maknae_config::base_token(&section, digest),
                        conflicts: Default::default(),
                    },
                    &section,
                );
                Self::write(&self.state().join(maknae_config::MIRROR_FILE), &text, 0o600);
            }

            fn plan(&self, user: &str, uid: u32) -> Result<BindingsStep, EnrollError> {
                self.plan_looking_up(user, uid, &maknae_vault::account_uid)
            }

            fn plan_looking_up(
                &self,
                user: &str,
                uid: u32,
                lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
            ) -> Result<BindingsStep, EnrollError> {
                plan_bindings(
                    &self.etc(),
                    &self.state(),
                    &self.owners(),
                    user,
                    uid,
                    Locale::EnUs,
                    lookup,
                )
            }

            fn write_as(&self, user: &str, uid: u32) -> Result<BindingsStep, EnrollError> {
                self.write_looking_up(user, uid, &maknae_vault::account_uid)
            }

            fn write_looking_up(
                &self,
                user: &str,
                uid: u32,
                lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
            ) -> Result<BindingsStep, EnrollError> {
                write_bindings(
                    &self.etc(),
                    &self.state(),
                    &self.owners(),
                    user,
                    uid,
                    Locale::EnUs,
                    lookup,
                )
            }

            fn roles_of(&self, e: BindingEntry) -> Vec<String> {
                let s = Section::of(&maknae_config::parse_bindings(&self.read_bindings()).unwrap());
                s.roles_of(&e).into_iter().map(String::from).collect()
            }
        }

        impl Drop for Fx {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn name(n: &str) -> BindingEntry {
            BindingEntry::Name(n.into())
        }

        fn my_account() -> String {
            nix::unistd::User::from_uid(nix::unistd::geteuid())
                .unwrap()
                .expect("the test runs as an account with a passwd entry")
                .name
        }

        #[test]
        fn enroll_writes_the_enrolling_user_as_the_only_admin_over_the_shipped_file() {
            let fx = Fx::new("fresh");
            fx.write_bindings(include_str!("../../../../packaging/common/bindings.yaml"));
            assert!(matches!(
                fx.plan("alice", ENROLLING).unwrap(),
                BindingsStep::Write { .. }
            ));
            assert!(matches!(
                fx.write_as("alice", ENROLLING).unwrap(),
                BindingsStep::Write { .. }
            ));
            let text = fx.read_bindings();
            assert_eq!(
                text,
                "# written by sudo maknae enroll: alice holds admin\nschema_version: 1\nbindings:\n  admin:\n    - \"alice\"\n"
            );
            assert_eq!(fx.mode_and_owner(), (0o640, fx.owners().file));
            let parsed = maknae_config::parse_bindings(&text).unwrap();
            maknae_config::check_roles(&parsed).unwrap();
        }

        #[test]
        fn a_missing_file_is_written_like_the_shipped_one() {
            let fx = Fx::new("missing");
            fx.write_as("alice", ENROLLING).unwrap();
            assert_eq!(fx.roles_of(name("alice")), ["admin"]);
            assert_eq!(fx.mode_and_owner(), (0o640, fx.owners().file));
        }

        #[test]
        fn re_enroll_merges_and_never_removes_an_entry() {
            let fx = Fx::new("merge");
            fx.write_bindings("schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"bob\"]\n  adversary:\n    - uid: 4242\n");
            fx.plan("alice", ENROLLING).unwrap();
            fx.write_as("alice", ENROLLING).unwrap();
            assert_eq!(fx.roles_of(name("alice")), ["admin"]);
            assert_eq!(fx.roles_of(name("root")), ["admin"]);
            assert_eq!(fx.roles_of(name("bob")), ["user"]);
            assert_eq!(fx.roles_of(BindingEntry::Uid(4242)), ["adversary"]);
            assert!(matches!(
                fx.plan("alice", ENROLLING).unwrap(),
                BindingsStep::AlreadyAdmin
            ));
            let before = fx.read_bindings();
            assert!(matches!(
                fx.write_as("alice", ENROLLING).unwrap(),
                BindingsStep::AlreadyAdmin
            ));
            assert_eq!(
                fx.read_bindings(),
                before,
                "an admin already listed rewrites nothing"
            );
        }

        #[test]
        fn enroll_refuses_over_a_lost_file_the_daemon_enforces() {
            let fx = Fx::new("lost");
            fx.write_bindings("schema_version: 1\n");
            fx.write_mirror_with_live("schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary:\n    - uid: 4242\n");
            let err = fx.plan("alice", ENROLLING).unwrap_err().to_string();
            assert!(err.contains("sudo maknae policy sync"), "{err}");
            assert!(fx.write_as("alice", ENROLLING).is_err());
            assert_eq!(fx.read_bindings(), "schema_version: 1\n", "nothing written");
        }

        #[test]
        fn a_file_changed_between_plan_and_write_is_merged_again() {
            let fx = Fx::new("replan");
            fx.write_bindings("schema_version: 1\nbindings:\n  admin: [\"root\"]\n");
            fx.plan("alice", ENROLLING).unwrap();
            fx.write_bindings(
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"bob\"]\n",
            );
            fx.write_as("alice", ENROLLING).unwrap();
            assert_eq!(
                fx.roles_of(name("bob")),
                ["user"],
                "root's later edit survives"
            );
            assert_eq!(fx.roles_of(name("alice")), ["admin"]);
        }

        #[test]
        fn a_file_lost_between_plan_and_write_fails_and_writes_nothing() {
            let fx = Fx::new("lost-late");
            fx.write_bindings("schema_version: 1\nbindings:\n  admin: [\"root\"]\n");
            fx.plan("alice", ENROLLING).unwrap();
            fx.write_mirror_with_live("schema_version: 1\nbindings:\n  admin: [\"root\"]\n");
            fx.write_bindings("schema_version: 1\n");
            assert!(fx.write_as("alice", ENROLLING).is_err());
            assert_eq!(fx.read_bindings(), "schema_version: 1\n");
        }

        #[test]
        fn enroll_with_no_state_directory_treats_the_daemon_as_never_run() {
            let fx = Fx::new("nostate");
            std::fs::remove_dir_all(fx.state()).unwrap();
            assert!(matches!(
                fx.plan("alice", ENROLLING).unwrap(),
                BindingsStep::Write { .. }
            ));
        }

        #[test]
        fn enroll_refuses_a_user_contained_in_the_file_and_never_suggests_removing_the_entry() {
            for (tag, file) in [
                ("contained-name", "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"alice\"]\n".to_string()),
                ("contained-uid", format!("schema_version: 1\nbindings:\n  admin: [\"alice\"]\n  adversary:\n    - uid: {ENROLLING}\n")),
            ] {
                let fx = Fx::new(tag);
                fx.write_bindings(&file);
                let err = fx.plan("alice", ENROLLING).unwrap_err();
                assert!(matches!(err, EnrollError::Bindings(_)), "{tag}: {err:?}");
                assert_eq!(
                    err.to_string(),
                    "alice is contained; enroll does not change a containment. Release it first if that is intended",
                    "{tag}"
                );
                assert!(fx.write_as("alice", ENROLLING).is_err(), "{tag}");
                assert_eq!(fx.read_bindings(), file, "{tag}: nothing written");
            }
        }

        #[test]
        fn enroll_refuses_a_user_the_daemon_contains_live_before_the_file_has_it() {
            let fx = Fx::new("contained-live");
            let file = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
            fx.write_bindings(file);
            fx.write_mirror_with_live(&format!(
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary:\n    - uid: {ENROLLING}\n"
            ));
            let err = fx.plan("alice", ENROLLING).unwrap_err().to_string();
            assert_eq!(
                err,
                "alice is contained; enroll does not change a containment. Release it first if that is intended"
            );
            assert!(fx.write_as("alice", ENROLLING).is_err());
            assert_eq!(fx.read_bindings(), file);
        }

        #[test]
        fn a_live_containment_of_someone_else_does_not_refuse() {
            let fx = Fx::new("contained-other");
            fx.write_bindings("schema_version: 1\nbindings:\n  admin: [\"root\"]\n");
            fx.write_mirror_with_live(
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary:\n    - uid: 4242\n",
            );
            fx.write_as("alice", ENROLLING).unwrap();
            assert_eq!(fx.roles_of(name("alice")), ["admin"]);
        }

        #[test]
        fn enroll_refuses_a_user_listed_under_another_role_and_names_it() {
            let fx = Fx::new("other-role");
            let file = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"alice\"]\n";
            fx.write_bindings(file);
            let err = fx.plan("alice", ENROLLING).unwrap_err().to_string();
            assert!(err.contains("alice") && err.contains("user"), "{err}");
            assert!(fx.write_as("alice", ENROLLING).is_err());
            assert_eq!(fx.read_bindings(), file);
        }

        #[test]
        fn another_name_for_the_enrolling_uid_is_found_through_the_account_database() {
            let fx = Fx::new("alias");
            let me = nix::unistd::geteuid().as_raw();
            let file = format!(
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"{}\"]\n",
                my_account()
            );
            fx.write_bindings(&file);
            let err = fx
                .plan("not-an-account-maknae", me)
                .unwrap_err()
                .to_string();
            assert!(err.contains("user"), "{err}");
            assert_eq!(fx.read_bindings(), file);
        }

        #[test]
        fn a_file_or_mirror_that_cannot_be_read_refuses_and_is_never_absent() {
            let fx = Fx::new("unreadable");
            fx.write_bindings("schema_version: 1\n");
            std::fs::set_permissions(
                fx.etc().join(maknae_config::BINDINGS_FILE),
                std::fs::Permissions::from_mode(0o666),
            )
            .unwrap();
            assert!(matches!(
                fx.plan("alice", ENROLLING),
                Err(EnrollError::Bindings(_))
            ));

            let fx = Fx::new("invalid");
            fx.write_bindings("schema_version: 1\nbindings: [\n");
            assert!(matches!(
                fx.plan("alice", ENROLLING),
                Err(EnrollError::Bindings(_))
            ));

            let fx = Fx::new("bad-mirror");
            fx.write_bindings("schema_version: 1\n");
            Fx::write(
                &fx.state().join(maknae_config::MIRROR_FILE),
                "not a mirror\n",
                0o600,
            );
            assert!(matches!(
                fx.plan("alice", ENROLLING),
                Err(EnrollError::Bindings(_))
            ));
            assert!(fx.write_as("alice", ENROLLING).is_err());
            assert_eq!(fx.read_bindings(), "schema_version: 1\n");

            let fx = Fx::new("open-state");
            fx.write_bindings("schema_version: 1\n");
            std::fs::set_permissions(fx.state(), std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(matches!(
                fx.plan("alice", ENROLLING),
                Err(EnrollError::Bindings(_))
            ));

            let fx = Fx::new("open-etc");
            std::fs::set_permissions(fx.etc(), std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(matches!(
                fx.plan("alice", ENROLLING),
                Err(EnrollError::Bindings(_))
            ));
        }

        #[test]
        fn the_bindings_error_displays_its_message_as_given() {
            assert_eq!(
                EnrollError::Bindings("as given".into()).to_string(),
                "as given"
            );
        }

        #[test]
        fn the_enroll_bindings_messages_exist_in_both_locales_with_their_placeholders() {
            for l in [Locale::EnUs, Locale::KoKr] {
                let t = msg(l, MsgId::EnrollBindingsLookupFailed);
                assert!(t.contains("{name}") && t.contains("{error}"), "{l:?}");
                assert!(!msg(l, MsgId::EnrollBindingsContained).contains("bindings.yaml"));
                assert!(!msg(l, MsgId::EnrollBindingsOtherRole).contains("bindings.yaml"));
            }
            for id in [
                MsgId::EnrollBindingsWritten,
                MsgId::EnrollBindingsAlreadyAdmin,
                MsgId::EnrollBindingsContained,
            ] {
                for l in [Locale::EnUs, Locale::KoKr] {
                    assert!(msg(l, id).contains("{user}"), "{id:?} {l:?}");
                }
            }
            for l in [Locale::EnUs, Locale::KoKr] {
                let t = msg(l, MsgId::EnrollBindingsOtherRole);
                assert!(t.contains("{user}") && t.contains("{role}"));
                assert!(msg(l, MsgId::EnrollBindingsLost).contains("sudo maknae policy sync"));
                assert!(
                    msg(l, MsgId::EnrollBindingsReloadHint).contains("systemctl reload maknaed")
                );
                assert!(
                    msg(l, MsgId::EnrollBindingsReloadHintMacos).contains("launchctl kill SIGHUP")
                );
            }
        }

        #[test]
        fn the_bindings_summary_says_what_enroll_did_and_how_to_apply_a_write() {
            let written = bindings_summary(
                Locale::EnUs,
                &BindingsStep::Write {
                    bytes: String::new(),
                },
                "alice",
                false,
            );
            assert_eq!(
                written,
                "Wrote alice to bindings.yaml as admin\nIf maknaed is running, reload it to apply bindings.yaml: sudo systemctl reload maknaed"
            );
            assert!(bindings_summary(
                Locale::EnUs,
                &BindingsStep::Write {
                    bytes: String::new(),
                },
                "alice",
                true
            )
            .ends_with("sudo launchctl kill SIGHUP system/io.maknae.maknaed"));
            let kept = bindings_summary(Locale::EnUs, &BindingsStep::AlreadyAdmin, "alice", false);
            assert!(
                kept.starts_with("alice ") && !kept.contains("reload"),
                "{kept}"
            );
        }

        #[test]
        fn an_account_lookup_that_fails_refuses_naming_the_entry_and_writes_nothing() {
            fn broken(n: &str) -> Result<Option<u32>, String> {
                if n == "bob" {
                    Err("nss down".into())
                } else {
                    Ok(None)
                }
            }
            let fx = Fx::new("lookup-file");
            let file =
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"bob\"]\n";
            fx.write_bindings(file);
            let err = fx.plan_looking_up("alice", ENROLLING, &broken).unwrap_err();
            assert!(matches!(err, EnrollError::Bindings(_)), "{err:?}");
            assert_eq!(
                err.to_string(),
                "cannot look up the account bob named in the bindings: nss down; nothing was written"
            );
            assert!(fx.write_looking_up("alice", ENROLLING, &broken).is_err());
            assert_eq!(fx.read_bindings(), file);

            let fx = Fx::new("lookup-mirror");
            let file = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
            fx.write_bindings(file);
            fx.write_mirror_with_live(
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"bob\"]\n",
            );
            assert_eq!(
                fx.write_looking_up("alice", ENROLLING, &broken)
                    .unwrap_err()
                    .to_string(),
                "cannot look up the account bob named in the bindings: nss down; nothing was written"
            );
            assert_eq!(fx.read_bindings(), file);
        }

        #[test]
        fn a_resolved_alias_is_matched_through_the_lookup_it_was_given() {
            let fx = Fx::new("lookup-alias");
            let file =
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"bob\"]\n";
            fx.write_bindings(file);
            let alias = |n: &str| Ok((n == "bob").then_some(ENROLLING));
            let err = fx
                .plan_looking_up("alice", ENROLLING, &alias)
                .unwrap_err()
                .to_string();
            assert!(err.starts_with("alice is contained"), "{err}");
        }

        #[test]
        fn a_mirror_for_another_config_directory_is_refused() {
            let fx = Fx::new("other-config");
            let file = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
            fx.write_bindings(file);
            fx.write_mirror_in("/opt/maknae", file);
            let err = fx.plan("alice", ENROLLING).unwrap_err().to_string();
            assert_eq!(err, crate::policy_sync::other_config_dir("/opt/maknae"));
            assert!(fx.write_as("alice", ENROLLING).is_err());
            assert_eq!(fx.read_bindings(), file);
        }

        #[test]
        fn enroll_refuses_a_user_the_daemon_binds_live_to_another_role() {
            let fx = Fx::new("other-role-live");
            let file = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
            fx.write_bindings(file);
            fx.write_mirror_with_live(
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"alice\"]\n",
            );
            let err = fx.plan("alice", ENROLLING).unwrap_err().to_string();
            assert_eq!(
                err,
                "alice holds user; enroll adds admin only for a user who holds no other role. If alice should hold admin, change that binding first"
            );
            assert!(fx.write_as("alice", ENROLLING).is_err());
            assert_eq!(fx.read_bindings(), file);
        }

        #[test]
        fn bindings_are_written_only_after_every_step_that_can_still_fail() {
            let src = include_str!("mod.rs");
            let body = &src[src.find("async fn finish_enrollment(").unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            let write = body.find("write_bindings(").unwrap();
            for earlier in [
                "write_artifacts(",
                "seal_key_on_enroll(",
                "place_graph_key(",
                "ensure_group_membership(",
                "run_helper(",
            ] {
                assert!(body.find(earlier).unwrap() < write, "{earlier}");
            }
            assert!(write < body.find("revoke_legacy_home_access(").unwrap());
            assert_eq!(body.matches("write_bindings(").count(), 1);
        }

        #[test]
        fn enroll_writes_bindings_through_the_one_publish() {
            let src = include_str!("mod.rs");
            let prod = &src[..src.find("\n#[cfg(test)]").unwrap()];
            assert!(
                !prod.contains("bindings.yaml\""),
                "the file name comes from BINDINGS_FILE via policy_sync::install"
            );
            assert!(prod.contains("crate::policy_sync::install("));
        }
    }

    #[test]
    fn a_sealed_key_of_another_owner_is_refused_and_not_read_as_absent() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("maknae-sealed-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("k.cred");
        let owner = nix::unistd::geteuid().as_raw();
        let present = |owner| sealed_key_present(&p, owner, "the key", "enroll", None);
        let absent = present(owner).unwrap();
        std::fs::write(&p, b"ciphertext").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        let own = present(owner).unwrap();
        let foreign = present(owner.wrapping_add(1));
        let _ = std::fs::remove_dir_all(&d);

        assert!(!absent && own);
        assert!(foreign.is_err());
    }

    #[test]
    fn real_passwd_answers_with_the_accounts_own_entry() {
        let uid = nix::unistd::geteuid();
        let me = nix::unistd::User::from_uid(uid)
            .unwrap()
            .expect("the test account has a passwd entry");
        let (name, home, gid) = RealPasswd.lookup(uid.as_raw()).expect("found");
        assert_eq!(name, me.name);
        assert_eq!(gid, me.gid.as_raw());
        assert_eq!(home, me.dir.canonicalize().unwrap_or(me.dir));
        assert!(home.is_absolute(), "{}", home.display());
    }

    #[test]
    fn group_membership_reads_the_maknae_group() {
        let me = nix::unistd::User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .expect("the test account has a passwd entry");
        let got = is_already_maknae_group_member(&me.name, me.uid.as_raw());
        match nix::unistd::Group::from_name("maknae").unwrap() {
            None => assert!(
                matches!(&got, Err(EnrollError::Owner(m)) if m == "no `maknae` group"),
                "{got:?}"
            ),
            Some(g) => assert_eq!(got.unwrap(), g.mem.contains(&me.name) || me.gid == g.gid,),
        }
    }

    #[derive(clap::Parser, Debug)]
    struct EnrollCli {
        #[command(flatten)]
        args: EnrollArgs,
    }

    #[tokio::test]
    async fn run_enroll_off_root_exits_failure() {
        use clap::Parser;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let cli = EnrollCli::try_parse_from([
            "maknae",
            "agent",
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
        ])
        .unwrap();
        let none = std::env::temp_dir().join(format!("maknae-no-external-{}", std::process::id()));
        assert_eq!(run_enroll_with(cli.args, &none).await, ExitCode::FAILURE);
    }

    #[test]
    fn the_launch_file_is_the_one_the_launcher_reads_by_its_shared_constants() {
        let p = crate::login::launch_path();
        assert_eq!(p.parent(), Some(Path::new(maknae_config::LAUNCH_DIR)));
        assert_eq!(
            p.file_name().and_then(|n| n.to_str()),
            Some(maknae_config::LAUNCH_FILE)
        );
    }

    #[test]
    fn the_runtime_mode_comes_from_the_launch_file_and_defaults_to_rootless() {
        let rootful =
            maknae_config::parse_launch_file("schema_version: 1\nruntime:\n  mode: rootful\n")
                .unwrap();
        assert_eq!(
            crate::login::runtime_mode(Some(&rootful)),
            maknae_config::RuntimeMode::Rootful
        );
        assert_eq!(
            crate::login::runtime_mode(None),
            maknae_config::RuntimeMode::Rootless
        );
    }

    fn launch_file_in_private_dir(tag: &str, text: &str, mode: u32) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("maknae-launch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let p = dir.join("launch.yaml");
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        (dir, p)
    }

    #[test]
    fn a_launch_file_the_loader_refuses_is_an_error_naming_its_path() {
        let (dir, p) = launch_file_in_private_dir("refused", "schema_version: 1\n", 0o666);
        let e = read_runtime_mode(&p).unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(&e, EnrollError::State(m) if m.contains(&*p.display().to_string())),
            "{e:?}"
        );
        assert_eq!(
            read_runtime_mode(Path::new("/nonexistent-maknae/launch.yaml")).unwrap(),
            maknae_config::RuntimeMode::Rootless
        );
    }

    #[test]
    fn a_trusted_rootful_launch_file_reads_as_rootful_and_a_group_writable_one_is_refused() {
        if nix::unistd::geteuid().as_raw() != 0 {
            eprintln!("skipped: the loader trusts only root-owned files");
            return;
        }
        let (dir, p) = launch_file_in_private_dir(
            "rootful",
            "schema_version: 1\nruntime:\n  mode: rootful\n",
            0o644,
        );
        assert_eq!(
            read_runtime_mode(&p).unwrap(),
            maknae_config::RuntimeMode::Rootful
        );
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        let refused = read_runtime_mode(&p);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(refused, Err(EnrollError::State(_))), "{refused:?}");
    }
}

#[cfg(test)]
mod settings_tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TODAY_LINUX_USERDB: &str = "---\ncore:\n  deployment_id: dev-01\naudit:\n  jsonl_path: /var/log/maknae/audit.jsonl\nprincipal:\n  name: ops\n  uid: 1000\ndeployment:\n  mode: linux-host\n  account_source: userdb\nproxy:\n  address: \"127.0.0.1:9797\"\n  max_identities: 4096\n  max_identities_per_subject: 256\n";
    const TODAY_LINUX_NONE: &str = "---\ncore:\n  deployment_id: dev-01\naudit:\n  jsonl_path: /var/log/maknae/audit.jsonl\nprincipal:\n  name: ops\n  uid: 1000\ndeployment:\n  mode: linux-host\n  account_source: none\nproxy:\n  address: \"127.0.0.1:9797\"\n  max_identities: 4096\n  max_identities_per_subject: 256\n";
    const TODAY_MACOS: &str = "---\ncore:\n  deployment_id: dev-01\naudit:\n  jsonl_path: /var/log/maknae/audit.jsonl\nprincipal:\n  name: ops\n  uid: 1000\ndeployment:\n  mode: macos-host\nproxy:\n  address: \"127.0.0.1:9797\"\n  max_identities: 4096\n  max_identities_per_subject: 256\ntransport:\n  socket_path: /usr/local/var/run/maknae/maknaed.sock\negress:\n  socket_path: /usr/local/var/run/maknae-egress/egress.sock\n";
    const TODAY_CLI_LINUX: &str = "---\ncore:\n  deployment_id: dev-01\nvault:\n  url: \"https://v.example:8200\"\n  auth:\n    type: userpass\n    mount: maknae-userpass\n  kv_mount: maknae-kv\n  user_prefix: maknae/users\n";
    const TODAY_CLI_MACOS: &str = "---\ncore:\n  deployment_id: dev-01\nvault:\n  url: \"https://v.example:8200\"\n  auth:\n    type: userpass\n    mount: maknae-userpass\n  kv_mount: maknae-kv\n  user_prefix: maknae/users\ntransport:\n  socket_path: /usr/local/var/run/maknae/maknaed.sock\n";
    const TODAY_BOUNDS: &str = "---\nvault:\n  url: \"https://v.example:8200\"\n  kv_mount: maknae-kv\n  user_prefix: maknae/users\ndeployment_id: dev-01\n";

    const HANDLING: &str = "  handling:\n    policy: us\n    ceiling:\n      classification: SECRET\n      sci: true\n      releasable_to: [USA, FVEY]\n      cui_permitted: true\n      cui_categories_permitted: [SP-PRVCY]\n      dissemination_permitted: [NOFORN]\n    accreditation_ref: null\n";

    const TLS: &str = "tls:\n  internal:\n    profile: cnsa2\n    refuse_256_bit_curves: true\n    ca: vault\n    issuing_ca_file: /etc/maknae/tls/internal-issuing-ca.crt\n    vault:\n      url: https://vault.example:8200\n      ca_file: /etc/maknae/tls/vault-ca.crt\n      namespace: \"true\"\n      auth:\n        type: approle\n        mount: maknae-approle\n        role_id: \"12345\"\n      pki_mount: maknae-pki-int\n      pki_role: maknae-plane\n  external:\n    profile: preferred\n    refuse_256_bit_curves: false\n    ca: cert_manager\n    issuing_ca_file: /etc/maknae/tls/external-issuing-ca.crt\n    cert_manager:\n      url: https://kubernetes.default.svc\n      ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt\n      namespace: maknae\n      auth:\n        type: service_account\n        token_file: /var/run/secrets/kubernetes.io/serviceaccount/token\n      issuer:\n        name: site-issuer\n        kind: ClusterIssuer\n        group: cert-manager.io\n";

    fn op() -> Operator {
        Operator {
            uid: 1000,
            gid: 1000,
            name: "ops".to_string(),
            home: PathBuf::from("/home/ops"),
        }
    }

    fn load(text: &str) -> Value {
        maknae_config::load_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    fn daemon(existing: Option<&str>, macos: bool, userdb: bool) -> Value {
        let existing = existing.map(load);
        let merged = build_daemon_yaml(
            existing.as_ref(),
            "dev-01",
            AUDIT_JSONL_PATH,
            macos,
            userdb,
            macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
            &op(),
        )
        .unwrap();
        load(&emit(&merged))
    }

    fn bounds(existing: Option<&str>, kv: Option<&str>, prefix: Option<&str>) -> Value {
        let existing = existing.map(load);
        let merged = build_egress_bounds_yaml(
            existing.as_ref(),
            "https://v.example:8200",
            "dev-01",
            kv,
            prefix,
        )
        .unwrap();
        load(&emit(&merged))
    }

    fn cli(existing: Option<&str>, userpass: Option<&str>, socket: Option<&str>) -> Value {
        let existing = existing.map(load);
        let merged = build_cli_yaml(
            existing.as_ref(),
            "dev-01",
            "https://v.example:8200",
            userpass,
            "host-kv",
            "host/users",
            socket,
        )
        .unwrap();
        load(&emit(&merged))
    }

    fn at<'a>(doc: &'a Value, path: &[&str]) -> &'a Value {
        at_path(doc, path).unwrap_or_else(|| panic!("{path:?} is absent: {doc:?}"))
    }

    fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }

    #[test]
    fn enroll_keeps_the_classification_ceiling_and_policy() {
        let file = format!("core:\n  deployment_id: old-site\n{HANDLING}");
        let before = load(&file);
        let policy = &maknae_config::BasicPolicy;
        let core_before = at_path(&before, &["core"]);
        let ceiling = maknae_config::ceiling_from_core(core_before, policy).unwrap();
        assert_ne!(ceiling, maknae_config::Ceiling::baseline_for(policy));
        for macos in [false, true] {
            let after = daemon(Some(&file), macos, true);
            let core = at_path(&after, &["core"]);
            assert_eq!(
                maknae_config::policy_name_from_core(core).unwrap(),
                maknae_config::policy_name_from_core(core_before).unwrap()
            );
            assert_eq!(
                maknae_config::ceiling_from_core(core, policy).unwrap(),
                ceiling
            );
            assert_eq!(
                at(&after, &["core", "handling"]),
                at(&before, &["core", "handling"])
            );
            assert_eq!(at(&after, &["core", "deployment_id"]), &s("dev-01"));
        }
    }

    fn every_section(macos: bool) -> String {
        let deployment = if macos {
            "deployment:\n  mode: macos-host\n  account_source: none\n  directory_canary: svc-canary\n"
        } else {
            "deployment:\n  mode: linux-host\n  account_source: userdb\n  directory_canary: svc-canary\n"
        };
        format!(
            "core:\n  deployment_id: old-site\n{HANDLING}\
             lake:\n  path: /srv/lake\n  ratio: 0.25\n\
             transport:\n  socket_path: /run/site/maknaed.sock\n  prompt_max_bytes: 4194304\n\
             audit:\n  jsonl_path: /srv/audit/maknae.jsonl\n  au3_1: {{site: alpha}}\n\
             principal:\n  name: someone-else\n  uid: 4242\n\
             providers:\n  corp: {{url: \"https://llm.example\"}}\n\
             forges:\n  github: {{host: github.example}}\n\
             egress:\n  socket_path: /run/site/egress.sock\n  deadline_ms: 600000\n\
             {deployment}\
             board: {{enabled: true}}\n\
             proxy:\n  address: \"127.0.0.1:9898\"\n  max_identities: 100\n  max_identities_per_subject: 10\n\
             web:\n  proxy: \"127.0.0.1:9898\"\n  sites: [example.com]\n  max_bytes: 262144\n  timeout_ms: 15000\n\
             {TLS}\
             a_later_section:\n  key: value\n"
        )
    }

    #[test]
    fn enroll_keeps_every_section_it_does_not_own() {
        for macos in [false, true] {
            let file = every_section(macos);
            let before = load(&file);
            let after = daemon(Some(&file), macos, !macos);
            let Value::Map(sections) = &before else {
                panic!("{before:?}")
            };
            for (name, value) in sections {
                match name.as_str() {
                    "principal" => assert_eq!(
                        at(&after, &["principal"]),
                        &Value::Map(vec![
                            ("name".into(), s("ops")),
                            ("uid".into(), Value::Int(1000))
                        ])
                    ),
                    "core" => {
                        let Value::Map(kept) = value else { panic!() };
                        for (key, v) in kept.iter().filter(|(k, _)| k != "deployment_id") {
                            assert_eq!(at(&after, &["core", key]), v, "macos={macos} core.{key}");
                        }
                    }
                    _ => assert_eq!(at(&after, &[name]), value, "macos={macos} {name}"),
                }
            }
            for name in maknae_config::DAEMON_SECTIONS {
                assert!(at_path(&before, &[name]).is_some(), "{name}");
            }
            let Value::Map(written) = &after else {
                panic!()
            };
            assert_eq!(written.len(), sections.len(), "macos={macos}");
        }
    }

    #[test]
    fn a_string_that_reads_as_another_type_stays_a_string() {
        let after = daemon(Some(TLS), false, true);
        let vault = ["tls", "internal", "vault"];
        assert_eq!(
            at(&after, &[vault[0], vault[1], vault[2], "auth", "role_id"]),
            &s("12345")
        );
        assert_eq!(
            at(&after, &[vault[0], vault[1], vault[2], "namespace"]),
            &s("true")
        );
        let tls =
            maknae_vault::tls_from_section(at_path(&after, &["tls"]), Path::new("/etc/maknae"))
                .unwrap();
        let read = tls.internal.vault.unwrap();
        assert_eq!(read.namespace.as_deref(), Some("true"));
        assert_eq!(
            read.auth,
            maknae_vault::VaultCaAuth::AppRole {
                mount: "maknae-approle".into(),
                role_id: "12345".into()
            }
        );
    }

    #[test]
    fn every_value_round_trips_through_yaml_of() {
        let doc = load(
            "a: null\nb: true\nc: -7\nd: 0.25\ne: 1.0e300\nf: \"012\"\ng: \"null\"\nh: \"~\"\ni: \"1.5\"\nj: [1, \"two\", [3]]\nk: {}\nl: []\nm: \"line one\\nline two\"\nn: \"-\"\no: \"\"\n",
        );
        assert_eq!(load(&emit(&doc)), doc);
        assert_eq!(at(&doc, &["d"]), &Value::Float(0.25));
        assert_eq!(at(&doc, &["e"]), &Value::Float(1e300));
        let one = Value::Map(vec![("x".into(), Value::Float(1.0))]);
        assert_eq!(load(&emit(&one)), one);
    }

    #[test]
    fn enroll_keeps_a_configured_value_it_would_otherwise_fill() {
        let file = "audit:\n  jsonl_path: /srv/audit/maknae.jsonl\n\
                    deployment:\n  mode: linux-host\n  account_source: none\n\
                    proxy:\n  address: \"127.0.0.1:9898\"\n  max_identities: 100\n  max_identities_per_subject: 10\n";
        let after = daemon(Some(file), false, true);
        assert_eq!(
            at(&after, &["audit", "jsonl_path"]),
            &s("/srv/audit/maknae.jsonl")
        );
        assert_eq!(at(&after, &["deployment", "account_source"]), &s("none"));
        assert!(account_source_none(at_path(&after, &["deployment"])));
        assert_eq!(at(&after, &["proxy"]), at(&load(file), &["proxy"]));
        let macos = "transport:\n  socket_path: /usr/local/var/run/site/maknaed.sock\n\
                     egress:\n  socket_path: /usr/local/var/run/site/egress.sock\n";
        let after = daemon(Some(macos), true, false);
        assert_eq!(at(&after, &["transport"]), at(&load(macos), &["transport"]));
        assert_eq!(at(&after, &["egress"]), at(&load(macos), &["egress"]));
        assert!(!account_source_none(at_path(&after, &["deployment"])));
    }

    #[test]
    fn enroll_fills_only_what_is_missing() {
        let file = "audit:\n  au3_1: {site: alpha}\ndeployment: {}\nproxy:\n  address: \"127.0.0.1:9898\"\n";
        for userdb in [true, false] {
            let after = daemon(Some(file), false, userdb);
            assert_eq!(at(&after, &["audit", "jsonl_path"]), &s(AUDIT_JSONL_PATH));
            assert_eq!(
                at(&after, &["audit", "au3_1"]),
                at(&load(file), &["audit", "au3_1"])
            );
            assert_eq!(at(&after, &["deployment", "mode"]), &s("linux-host"));
            let source = if userdb { "userdb" } else { "none" };
            assert_eq!(at(&after, &["deployment", "account_source"]), &s(source));
            assert_eq!(
                account_source_none(at_path(&after, &["deployment"])),
                !userdb
            );
            assert_eq!(at(&after, &["proxy", "address"]), &s("127.0.0.1:9898"));
            assert_eq!(
                at(&after, &["proxy", "max_identities"]),
                &Value::Int(PROXY_MAX_IDENTITIES)
            );
            assert_eq!(
                at(&after, &["proxy", "max_identities_per_subject"]),
                &Value::Int(PROXY_MAX_IDENTITIES_PER_SUBJECT)
            );
            assert!(at_path(&after, &["transport"]).is_none());
            assert!(at_path(&after, &["egress"]).is_none());
        }
        let container = daemon(Some("deployment:\n  mode: container\n"), false, true);
        assert_eq!(
            at(&container, &["deployment"]),
            &Value::Map(vec![("mode".into(), s("container"))])
        );
        assert!(!account_source_none(at_path(&container, &["deployment"])));
        let macos = daemon(
            Some("transport:\n  prompt_max_bytes: 4194304\n"),
            true,
            false,
        );
        assert_eq!(
            at(&macos, &["transport"]),
            &Value::Map(vec![
                ("prompt_max_bytes".into(), Value::Int(4_194_304)),
                (
                    "socket_path".into(),
                    s(maknae_config::MACOS_DAEMON_SOCKET_PATH)
                )
            ])
        );
        assert_eq!(
            at(&macos, &["egress", "socket_path"]),
            &s(maknae_config::MACOS_EGRESS_SOCKET_PATH)
        );
    }

    #[test]
    fn macos_enroll_always_names_a_macos_host() {
        for existing in [
            None,
            Some("deployment:\n  mode: linux-host\n"),
            Some("deployment:\n  mode: container\n"),
            Some("deployment:\n  account_source: none\n"),
        ] {
            let after = daemon(existing, true, false);
            assert_eq!(
                at(&after, &["deployment", "mode"]),
                &s("macos-host"),
                "{existing:?}"
            );
            assert_eq!(
                maknae_config::deployment_from_section(at_path(&after, &["deployment"]))
                    .unwrap()
                    .mode,
                maknae_config::DeploymentMode::MacosHost
            );
        }
        let shipped = include_str!("../../../../packaging/common/maknae.yaml");
        assert_eq!(
            at(&daemon(Some(shipped), true, false), &["deployment", "mode"]),
            &s("macos-host")
        );
    }

    #[test]
    fn a_vault_path_comes_from_the_flag_then_the_file_then_the_default() {
        let file = "vault:\n  url: https://old.example:8200\n  kv_mount: site-kv\n  user_prefix: site/users\n";
        let read = |doc: &Value| {
            let b = maknae_config::bounds_from_document(doc).unwrap();
            (b.kv_mount, b.user_prefix)
        };
        assert_eq!(
            read(&bounds(Some(file), Some("flag-kv"), Some("flag/users"))),
            ("flag-kv".into(), "flag/users".into())
        );
        assert_eq!(
            read(&bounds(Some(file), None, None)),
            ("site-kv".into(), "site/users".into())
        );
        assert_eq!(
            read(&bounds(Some(file), Some("flag-kv"), None)),
            ("flag-kv".into(), "site/users".into())
        );
        assert_eq!(
            read(&bounds(None, None, None)),
            (DEFAULT_KV_MOUNT.into(), DEFAULT_USER_PREFIX.into())
        );
        let person = "vault:\n  auth:\n    type: userpass\n    mount: site-userpass\n";
        let mount = |doc: Value| at(&doc, &["vault", "auth", "mount"]).clone();
        assert_eq!(
            mount(cli(Some(person), Some("flag-userpass"), None)),
            s("flag-userpass")
        );
        assert_eq!(mount(cli(Some(person), None, None)), s("site-userpass"));
        assert_eq!(
            mount(cli(None, None, None)),
            s(maknae_vault::DEFAULT_USERPASS_MOUNT)
        );
    }

    #[test]
    fn enroll_keeps_the_call_timeout_and_agent_prefix() {
        let file = "vault:\n  url: https://old.example:8200\n  kv_mount: site-kv\n  user_prefix: site/users\n  agent_prefix: site/agents\ndeployment_id: old-site\ncall_timeout_ms: 300000\n";
        let after = bounds(Some(file), None, None);
        assert_eq!(
            maknae_config::bounds_from_document(&after).unwrap(),
            maknae_config::EgressBounds {
                call_timeout_ms: 300_000,
                kv_mount: "site-kv".into(),
                user_prefix: "site/users".into(),
                agent_prefix: Some("site/agents".into()),
                vault_url: "https://v.example:8200".into(),
            }
        );
        assert_eq!(at(&after, &["deployment_id"]), &s("dev-01"));
    }

    #[test]
    fn with_only_the_shipped_skeleton_enroll_writes_what_it_writes_today() {
        let shipped = include_str!("../../../../packaging/common/maknae.yaml");
        for (macos, userdb, today) in [
            (false, true, TODAY_LINUX_USERDB),
            (false, false, TODAY_LINUX_NONE),
            (true, false, TODAY_MACOS),
        ] {
            let fresh = build_daemon_yaml(
                None,
                "dev-01",
                AUDIT_JSONL_PATH,
                macos,
                userdb,
                macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
                &op(),
            )
            .unwrap();
            assert_eq!(emit(&fresh), today);
            assert_eq!(
                maknae_config::canonical_json(&daemon(Some(shipped), macos, userdb)),
                maknae_config::canonical_json(&load(today)),
                "macos={macos} userdb={userdb}"
            );
        }
        let cli_fresh = |socket: Option<&str>| {
            emit(
                &build_cli_yaml(
                    None,
                    "dev-01",
                    "https://v.example:8200",
                    None,
                    DEFAULT_KV_MOUNT,
                    DEFAULT_USER_PREFIX,
                    socket,
                )
                .unwrap(),
            )
        };
        assert_eq!(cli_fresh(None), TODAY_CLI_LINUX);
        assert_eq!(
            cli_fresh(Some(maknae_config::MACOS_DAEMON_SOCKET_PATH)),
            TODAY_CLI_MACOS
        );
        assert_eq!(
            emit(
                &build_egress_bounds_yaml(None, "https://v.example:8200", "dev-01", None, None)
                    .unwrap()
            ),
            TODAY_BOUNDS
        );
    }

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn write(path: &Path, text: &str, mode: u32) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn inputs(op: &Operator) -> HostInputs<'_> {
        HostInputs {
            deployment_id: "dev-01",
            vault_url: "https://v.example:8200",
            kv_mount: None,
            user_prefix: None,
            macos: false,
            userdb_available: true,
            principal: op,
        }
    }

    #[test]
    fn a_file_that_does_not_parse_stops_enroll_before_it_writes() {
        let (etc, _) = agent::tests::scratch_anchor("host-files-refused");
        let daemon_path = etc.join("maknae.yaml");
        let bounds_path = etc.join(maknae_config::EGRESS_BOUNDS_FILE);
        let op = op();
        for (file, text, names) in [
            (&daemon_path, "core: [unclosed\n", "parse error"),
            (&daemon_path, "core: 5\n", "`core` is not a mapping"),
            (&daemon_path, "- a list\n", "the document is not a mapping"),
            (
                &daemon_path,
                "deployment: [linux-host]\n",
                "`deployment` is not a mapping",
            ),
            (&bounds_path, "vault: {url: [\n", "parse error"),
            (&bounds_path, "vault: site\n", "`vault` is not a mapping"),
            (
                &bounds_path,
                "vault:\n  addr: https://old.example:8200\n",
                "unknown key 'addr'",
            ),
        ] {
            let _ = std::fs::remove_file(&daemon_path);
            let _ = std::fs::remove_file(&bounds_path);
            write(file, text, 0o640);
            let e = host_files(&etc, me(), &inputs(&op))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains(&file.display().to_string()) && e.contains(names),
                "{text:?}: {e}"
            );
            assert_eq!(std::fs::read_to_string(file).unwrap(), text);
        }
        let _ = std::fs::remove_file(&bounds_path);
        write(&daemon_path, "core: {}\n", 0o664);
        let e = host_files(&etc, me(), &inputs(&op))
            .unwrap_err()
            .to_string();
        assert!(e.contains(&daemon_path.display().to_string()), "{e}");
        write(&daemon_path, "core: {}\n", 0o640);
        let e = host_files(&etc, me().wrapping_add(1), &inputs(&op))
            .unwrap_err()
            .to_string();
        assert!(e.contains(&daemon_path.display().to_string()), "{e}");
    }

    #[test]
    fn enroll_reads_each_host_file_alone_and_hands_the_person_the_hosts_values() {
        let (etc, _) = agent::tests::scratch_anchor("host-files");
        let op = op();
        let fresh = host_files(&etc, me(), &inputs(&op)).unwrap();
        assert_eq!(fresh.daemon, TODAY_LINUX_USERDB);
        assert_eq!(fresh.egress_bounds, TODAY_BOUNDS);
        assert!(!fresh.account_source_none);
        assert_eq!(
            (fresh.kv_mount.as_str(), fresh.user_prefix.as_str()),
            (DEFAULT_KV_MOUNT, DEFAULT_USER_PREFIX)
        );
        assert_eq!(fresh.socket_path, None);
        write(
            &etc.join("maknae.yaml"),
            "transport:\n  socket_path: /run/site/maknaed.sock\ndeployment:\n  mode: linux-host\n  account_source: none\n",
            0o640,
        );
        write(
            &etc.join(maknae_config::EGRESS_BOUNDS_FILE),
            "vault:\n  url: https://old.example:8200\n  kv_mount: site-kv\n  user_prefix: site/users\ndeployment_id: old\n",
            0o644,
        );
        let kept = host_files(&etc, me(), &inputs(&op)).unwrap();
        assert!(kept.account_source_none);
        assert_eq!(kept.socket_path.as_deref(), Some("/run/site/maknaed.sock"));
        assert_eq!(
            (kept.kv_mount.as_str(), kept.user_prefix.as_str()),
            ("site-kv", "site/users")
        );
        let flagged = host_files(
            &etc,
            me(),
            &HostInputs {
                kv_mount: Some("flag-kv"),
                ..inputs(&op)
            },
        )
        .unwrap();
        assert_eq!(flagged.kv_mount, "flag-kv");
        let macos = host_files(
            &etc,
            me(),
            &HostInputs {
                macos: true,
                ..inputs(&op)
            },
        )
        .unwrap();
        assert_eq!(macos.socket_path.as_deref(), Some("/run/site/maknaed.sock"));
        std::fs::remove_file(etc.join("maknae.yaml")).unwrap();
        let macos = host_files(
            &etc,
            me(),
            &HostInputs {
                macos: true,
                ..inputs(&op)
            },
        )
        .unwrap();
        assert_eq!(
            macos.socket_path.as_deref(),
            Some(maknae_config::MACOS_DAEMON_SOCKET_PATH)
        );
    }

    #[test]
    fn an_absent_file_or_directory_is_an_empty_document() {
        let (d, _) = agent::tests::scratch_anchor("absent-config");
        assert_eq!(
            read_config_file(&d.join("maknae.yaml"), config_file_required(me())).unwrap(),
            None
        );
        assert_eq!(
            read_config_file(&d.join("missing/maknae.yaml"), config_file_required(me())).unwrap(),
            None
        );
        write(&d.join("empty.yaml"), "# only a comment\n", 0o600);
        assert_eq!(
            build_cli_yaml(
                read_config_file(&d.join("empty.yaml"), config_file_required(me()))
                    .unwrap()
                    .as_ref(),
                "dev-01",
                "https://v.example:8200",
                None,
                DEFAULT_KV_MOUNT,
                DEFAULT_USER_PREFIX,
                None
            )
            .map(|v| emit(&v))
            .unwrap(),
            TODAY_CLI_LINUX
        );
    }

    fn config_d_supplies(etc: &Path, text: &str) {
        std::fs::set_permissions(etc, std::fs::Permissions::from_mode(0o750)).unwrap();
        let cd = etc.join("config.d");
        let _ = std::fs::create_dir(&cd);
        std::fs::set_permissions(&cd, std::fs::Permissions::from_mode(0o750)).unwrap();
        write(&cd.join("10-site.yaml"), text, 0o640);
    }

    #[test]
    fn the_persons_socket_is_the_one_maknaed_reads_with_config_d() {
        let (etc, _) = agent::tests::scratch_anchor("config-d-transport");
        let op = op();
        let macos = HostInputs {
            macos: true,
            ..inputs(&op)
        };
        write(
            &etc.join("maknae.yaml"),
            "transport:\n  socket_path: /run/base.sock\n",
            0o640,
        );
        config_d_supplies(&etc, "transport:\n  socket_path: /run/elsewhere.sock\n");
        for i in [inputs(&op), macos] {
            let got = host_files(&etc, me(), &i).unwrap();
            assert_eq!(got.socket_path.as_deref(), Some("/run/elsewhere.sock"));
            assert_eq!(
                at(&load(&got.daemon), &["transport", "socket_path"]),
                &s("/run/base.sock")
            );
        }
        std::fs::remove_file(etc.join("maknae.yaml")).unwrap();
        config_d_supplies(&etc, "transport:\n  max_connections: 32\n");
        for i in [inputs(&op), macos] {
            let got = host_files(&etc, me(), &i).unwrap();
            assert_eq!(got.socket_path, None, "{i:?}");
            assert_eq!(at_path(&load(&got.daemon), &["transport"]), None, "{i:?}");
        }
        config_d_supplies(&etc, "proxy:\n  address: \"127.0.0.1:9797\"\n");
        let got = host_files(&etc, me(), &macos).unwrap();
        assert_eq!(
            got.socket_path.as_deref(),
            Some(maknae_config::MACOS_DAEMON_SOCKET_PATH)
        );
        write(&etc.join("config.d/20-more.yaml"), "transport: {}\n", 0o640);
        write(&etc.join("config.d/30-more.yaml"), "transport: {}\n", 0o640);
        let e = host_files(&etc, me(), &macos).unwrap_err().to_string();
        assert!(
            e.contains(&etc.join("config.d").display().to_string()) && e.contains("transport"),
            "{e}"
        );
    }

    #[test]
    fn the_account_source_notice_follows_the_deployment_maknaed_reads() {
        let (etc, _) = agent::tests::scratch_anchor("config-d-deployment");
        let op = op();
        let linux = inputs(&op);
        let userdb = || HostInputs {
            userdb_available: true,
            ..linux
        };
        assert!(
            !host_files(&etc, me(), &userdb())
                .unwrap()
                .account_source_none
        );
        config_d_supplies(
            &etc,
            "deployment:\n  mode: linux-host\n  account_source: none\n",
        );
        let got = host_files(&etc, me(), &userdb()).unwrap();
        assert!(got.account_source_none);
        assert_eq!(
            at(&load(&got.daemon), &["deployment", "account_source"]),
            &s("userdb")
        );
        write(
            &etc.join("maknae.yaml"),
            "deployment:\n  mode: linux-host\n  account_source: none\n",
            0o640,
        );
        config_d_supplies(&etc, "deployment:\n  mode: container\n");
        assert!(
            !host_files(&etc, me(), &userdb())
                .unwrap()
                .account_source_none
        );
    }

    const TLS_VAULT: &str = "tls:\n  internal:\n    ca: vault\n    issuing_ca_file: ETC/tls/internal-issuing-ca.crt\n    vault:\n      url: https://ca.example:8200\n      ca_file: ETC/tls/vault-ca.crt\n      auth:\n        type: approle\n        mount: maknae-approle\n        role_id: 0b7e6f2a-role\n      pki_mount: maknae-pki-int\n      pki_role: maknae-plane\n";

    #[test]
    fn the_tls_enroll_reads_is_the_one_maknaed_reads_and_a_refused_one_stops_it() {
        let (etc, _) = agent::tests::scratch_anchor("host-tls");
        assert_eq!(
            host_tls(&etc, me()).unwrap().internal.ca,
            maknae_vault::CaChoice::Maknae
        );
        write(
            &etc.join("maknae.yaml"),
            &TLS_VAULT.replace("ETC", &etc.display().to_string()),
            0o640,
        );
        let tls = host_tls(&etc, me()).unwrap();
        assert_eq!(tls.internal.ca, maknae_vault::CaChoice::Vault);
        assert_eq!(tls.internal.vault.unwrap().url, "https://ca.example:8200");
        config_d_supplies(&etc, "tls:\n  internal:\n    ca: maknae\n");
        assert_eq!(
            host_tls(&etc, me()).unwrap().internal.ca,
            maknae_vault::CaChoice::Maknae
        );
        config_d_supplies(&etc, "tls:\n  internal:\n    ca: vault\n");
        let e = host_tls(&etc, me()).unwrap_err().to_string();
        assert!(
            e.contains("config.d") && e.contains("correct the file"),
            "{e}"
        );
        std::fs::remove_file(etc.join("config.d/10-site.yaml")).unwrap();
        write(
            &etc.join("maknae.yaml"),
            "tls:\n  internal:\n    ca: vault\n",
            0o640,
        );
        let e = host_tls(&etc, me()).unwrap_err().to_string();
        assert!(
            e.contains(&etc.join("maknae.yaml").display().to_string()),
            "{e}"
        );
        assert!(host_tls(&etc, me().wrapping_add(1)).is_err());
    }

    #[test]
    fn config_d_is_held_to_what_maknaed_requires_of_it() {
        let (etc, _) = agent::tests::scratch_anchor("config-d-required");
        let op = op();
        config_d_supplies(&etc, "transport:\n  socket_path: /run/site.sock\n");
        assert!(host_files(&etc, me(), &inputs(&op)).is_ok());
        let member = etc.join("config.d/10-site.yaml");
        std::fs::set_permissions(&member, std::fs::Permissions::from_mode(0o660)).unwrap();
        let e = host_files(&etc, me(), &inputs(&op))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&etc.join("config.d").display().to_string()),
            "{e}"
        );
        std::fs::set_permissions(&member, std::fs::Permissions::from_mode(0o640)).unwrap();
        let e = host_files(&etc, me().wrapping_add(1), &inputs(&op))
            .unwrap_err()
            .to_string();
        assert!(e.contains("config.d") || e.contains("maknae.yaml"), "{e}");
        let e = config_d(&etc, me().wrapping_add(1), "transport")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&etc.join("config.d").display().to_string()),
            "{e}"
        );
        assert_eq!(
            config_d(&etc.join("absent"), me(), "transport").unwrap(),
            None
        );
    }

    #[test]
    fn the_host_files_are_merged_again_from_what_is_on_disk_when_they_are_written() {
        let (etc, _) = agent::tests::scratch_anchor("host-writes");
        let op = op();
        let daemon_path = etc.join("maknae.yaml");
        let bounds_path = etc.join(maknae_config::EGRESS_BOUNDS_FILE);
        write(&daemon_path, "core:\n  deployment_id: old\n", 0o640);
        write(&bounds_path, "vault:\n  kv_mount: early-kv\n", 0o644);
        let checked = host_files(&etc, me(), &inputs(&op)).unwrap();
        let job = ProvisionJob {
            cli_dir: etc.join("cli"),
            macos: false,
            deployment_id: "dev-01".into(),
            vault_url: "https://v.example:8200".into(),
            userpass_mount: Some("site-userpass".into()),
            kv_mount: checked.kv_mount.clone(),
            user_prefix: checked.user_prefix.clone(),
            socket_path: checked.socket_path.clone(),
            vault_ca_pem: "pem".into(),
        };
        write(
            &daemon_path,
            &format!("core:\n  deployment_id: old\n{HANDLING}transport:\n  socket_path: /run/later.sock\n  read_timeout_ms: 9000\n"),
            0o640,
        );
        write(
            &bounds_path,
            "vault:\n  kv_mount: later-kv\n  user_prefix: later/users\n",
            0o644,
        );
        let w = host_writes(&checked, &job, &etc, me()).unwrap();
        let text = |p: &Path| String::from_utf8(w.contents[p].clone()).unwrap();
        let daemon = load(&text(&daemon_path));
        assert_eq!(
            at(&daemon, &["core", "handling", "ceiling", "classification"]),
            &s("SECRET")
        );
        assert_eq!(
            at(&daemon, &["transport", "read_timeout_ms"]),
            &Value::Int(9000)
        );
        assert_eq!(at(&daemon, &["core", "deployment_id"]), &s("dev-01"));
        assert_eq!(
            at(&load(&text(&bounds_path)), &["vault", "kv_mount"]),
            &s("later-kv")
        );
        assert_eq!(
            w.job,
            ProvisionJob {
                cli_dir: etc.join("cli"),
                macos: false,
                deployment_id: "dev-01".into(),
                vault_url: "https://v.example:8200".into(),
                userpass_mount: Some("site-userpass".into()),
                kv_mount: "later-kv".into(),
                user_prefix: "later/users".into(),
                socket_path: Some("/run/later.sock".into()),
                vault_ca_pem: "pem".into(),
            }
        );
        assert!(!w.account_source_none);
        write(
            &daemon_path,
            "deployment:\n  mode: linux-host\n  account_source: none\n",
            0o640,
        );
        assert!(
            host_writes(&checked, &job, &etc, me())
                .unwrap()
                .account_source_none
        );
        write(&daemon_path, "core: [unclosed\n", 0o640);
        let e = host_writes(&checked, &job, &etc, me())
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains(&daemon_path.display().to_string()), "{e}");
    }

    #[test]
    fn a_value_that_would_not_read_back_as_written_stops_enroll_naming_the_file() {
        let (etc, _) = agent::tests::scratch_anchor("read-back");
        let op = op();
        let daemon_path = etc.join("maknae.yaml");
        let bounds_path = etc.join(maknae_config::EGRESS_BOUNDS_FILE);
        for (file, text) in [
            (&daemon_path, "core:\n  note: \"0o17\"\n"),
            (&daemon_path, "core:\n  note: \"+.inf\"\n"),
            (&bounds_path, "vault:\n  agent_prefix: \"0o17\"\n"),
        ] {
            let _ = std::fs::remove_file(&daemon_path);
            let _ = std::fs::remove_file(&bounds_path);
            write(file, text, 0o640);
            let e = host_files(&etc, me(), &inputs(&op))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains(&file.display().to_string()) && e.contains("read back"),
                "{text:?}: {e}"
            );
            assert_eq!(std::fs::read_to_string(file).unwrap(), text);
        }
        let _ = std::fs::remove_file(&bounds_path);
        write(&daemon_path, "core:\n  note: \"0o17x\"\n", 0o640);
        assert!(host_files(&etc, me(), &inputs(&op)).is_ok());
    }

    #[test]
    fn a_macos_host_drops_userdb_and_keeps_any_other_account_source() {
        let userdb = "deployment:\n  mode: linux-host\n  account_source: userdb\n";
        let none = "deployment:\n  mode: linux-host\n  account_source: none\n";
        assert_eq!(
            at_path(
                &daemon(Some(userdb), true, false),
                &["deployment", "account_source"]
            ),
            None
        );
        assert_eq!(
            at(
                &daemon(Some(none), true, false),
                &["deployment", "account_source"]
            ),
            &s("none")
        );
        assert_eq!(
            at(
                &daemon(Some(userdb), false, false),
                &["deployment", "account_source"]
            ),
            &s("userdb")
        );
    }

    #[test]
    fn a_section_with_nothing_under_it_is_an_empty_section() {
        let after = daemon(Some("proxy:\n# address: 127.0.0.1:9797\n"), false, true);
        assert_eq!(at(&after, &["proxy", "address"]), &s(PROXY_ADDRESS));
        let after = cli(Some("vault:\ntransport:\n"), None, Some("/run/x.sock"));
        assert_eq!(at(&after, &["vault", "kv_mount"]), &s("host-kv"));
        assert_eq!(at(&after, &["transport", "socket_path"]), &s("/run/x.sock"));
        let after = bounds(Some("vault:\n"), None, None);
        assert_eq!(at(&after, &["vault", "kv_mount"]), &s(DEFAULT_KV_MOUNT));
        for text in ["proxy: 3\n", "proxy: []\n", "proxy: text\n"] {
            let e = build_daemon_yaml(
                Some(&load(text)),
                "dev-01",
                AUDIT_JSONL_PATH,
                false,
                true,
                None,
                &op(),
            )
            .unwrap_err();
            assert_eq!(e, "`proxy` is not a mapping", "{text}");
        }
    }

    #[test]
    fn the_account_source_notice_follows_the_written_file() {
        for (text, none) in [
            (
                "deployment:\n  mode: linux-host\n  account_source: none\n",
                true,
            ),
            (
                "deployment:\n  mode: linux-host\n  account_source: userdb\n",
                false,
            ),
            (
                "deployment:\n  mode: macos-host\n  account_source: none\n",
                false,
            ),
            ("deployment:\n  mode: container\n", false),
            ("deployment:\n  account_source: none\n", false),
        ] {
            assert_eq!(
                account_source_none(at_path(&load(text), &["deployment"])),
                none,
                "{text}"
            );
        }
    }
}
