//! `maknae enroll` — one-time elevated provisioning (spec §4.1-§4.6, PR-J1
//! Task 8). Orchestrates the daemon credential mint/seal and the configuration
//! writes in the EXACT step order spec §4.1 lays out; the individual mechanisms
//! live in the sibling modules:
//!
//! - [`artifact_table`] — the pure §4.6 row manifest.
//! - [`artifact_write`] — applies rows to disk (chown/chmod/restorecon/YAML).
//! - [`vault_ops`] — thin calls over `maknae_vault::OperatorClient`.
//! - [`helper`] — the hidden operator-context re-exec target (`enroll-helper`).
//!
//! **Privilege descent (spec §4.1, no `unsafe`):** the one step that must run AS
//! the operator (the post-mint CLI configuration write) is re-exec'd via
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
mod egress_minting;
mod helper;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod keychain_write;
mod remove_agent;
mod secret_slot;
pub mod vault_ops;

use crate::stderr::errln;
pub(crate) use agent_access::{Host, Platform, Ran, Run};
use clap::{ArgGroup, Args, Subcommand};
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
    /// `--vault-addr` could not be parsed into a host:port to reachability-probe.
    InvalidVaultAddr,
    /// `--approle-mount` / `--pki-int-mount` failed the mount shape check
    /// (#240b). Its own variant: the message names the flag, never
    /// `--vault-addr`.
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
        addr: String,
        detail: String,
    },
    /// The fetched issuer chain was empty/malformed, or omitted the root with
    /// no `--ca-dir` root override available.
    InvalidCaChain(String),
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
    #[cfg(target_os = "macos")]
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
    PlaintextOptOutOnMacos,
    #[cfg(target_os = "macos")]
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
    /// maknaed's enrollment completed; the step enrolling the Egress Daemon and the runners did not.
    MintingFailed(Box<EnrollError>),
    /// Rotate's PRE-MINT cleanup (spec §4.1) could not destroy every
    /// previously-recorded accessor — FATAL: enroll aborts before minting
    /// anything new or overwriting `enroll-state.yaml`, so the still-live old
    /// accessors stay recorded there (not orphaned) and the operator can
    /// retry. Round-1 review Important #1: a swallowed destroy failure here
    /// followed by an unconditional state-file overwrite is exactly the
    /// orphaned-accessor leak class the brief calls out.
    RotateDestroyFailed {
        mount: String,
        detail: String,
    },
    /// `bindings.yaml` could not be read, planned or written.
    Bindings(String),
    Agent(maknae_vault::agent_enroll::AgentEnrollError),
    AgentMountIsDaemons(String),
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
            EnrollError::InvalidVaultAddr => write!(
                f,
                "--vault-addr must be https://<host>:<port>, with no user name or password"
            ),
            EnrollError::InvalidVaultMount(msg) => write!(f, "invalid Vault mount: {msg}"),
            EnrollError::InvalidVaultLayout(msg) => write!(f, "invalid Vault setting: {msg}"),
            EnrollError::UnsupportedDistribution => write!(
                f,
                "cannot tell where to publish the Egress Daemon's public key: os-release names neither a Red Hat nor a Debian family distribution"
            ),
            EnrollError::OsRelease(msg) => write!(f, "cannot read os-release: {msg}"),
            EnrollError::Seal(e) => write!(f, "the Egress Daemon's sealing key: {e}"),
            EnrollError::VaultUnreachable { addr, detail } => {
                write!(f, "cannot reach Vault at {addr}: {detail}")
            }
            EnrollError::VaultPortLabel { port, detail } => write!(
                f,
                "cannot label Vault's port tcp/{port} maknae_vault_port_t: {detail}; nothing was minted or changed in Vault"
            ),
            EnrollError::InvalidCaChain(msg) => write!(f, "{msg}"),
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
            #[cfg(target_os = "macos")]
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
            EnrollError::PlaintextOptOutOnMacos => write!(
                f,
                "--insecure-plaintext-secret does not apply on macOS: every supported Mac has the System keychain (ADR-0018 decision 6)"
            ),
            #[cfg(target_os = "macos")]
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
                "maknaed is enrolled; enrolling the Egress Daemon, the proxy and the tool runners failed: {e}"
            ),
            EnrollError::RotateDestroyFailed { mount, detail } => write!(
                f,
                "rotate: could not destroy every accessor from the previous enrollment on mount \
                 {mount:?} ({detail}); enroll-state.yaml was left unmodified — resolve the Vault \
                 error and re-run enroll"
            ),
            EnrollError::Bindings(m) => f.write_str(m),
            EnrollError::Agent(e) => write!(f, "{e}"),
            EnrollError::AgentMountIsDaemons(mount) => write!(
                f,
                "{mount} is the Maknae daemons' own AppRole mount; enroll Agent Daemons on their own mount (the default is {})",
                maknae_vault::agent_enroll::DEFAULT_AGENT_APPROLE_MOUNT
            ),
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

/// `maknae enroll` — one-time elevated provisioning (spec §4.1).
#[derive(Args, Debug, Clone)]
#[command(group(ArgGroup::new("ca_source").required(true).multiple(false).args(["vault_ca", "ca_dir"])))]
#[command(subcommand_negates_reqs = true, args_conflicts_with_subcommands = true)]
pub struct EnrollArgs {
    /// The Vault TLS trust anchor (a single PEM file). Mutually exclusive
    /// with `--ca-dir`; exactly one is required — the trust anchor cannot be
    /// fetched over the connection it anchors.
    #[arg(long)]
    pub vault_ca: Option<PathBuf>,
    /// A directory carrying `vault-ca.crt` (the trust anchor) and, when the
    /// fetched issuer chain omits the root, `maknae-root-ca.crt`.
    #[arg(long)]
    pub ca_dir: Option<PathBuf>,
    /// The Vault server address, e.g. `https://vault.example:8200`.
    #[arg(long, required = true)]
    pub vault_addr: Option<String>,
    /// This deployment's identifier (charset-guarded by `maknae-vault`).
    #[arg(long, required = true)]
    pub deployment_id: Option<String>,
    /// The AppRole auth mount `maknaed` logs in through (persisted into the daemon config).
    #[arg(long, default_value_t = maknae_vault::DEFAULT_APPROLE_MOUNT.to_string())]
    pub approle_mount: String,
    /// The AppRole auth mount the tool runners log in through (persisted into the daemon config).
    #[arg(long, default_value_t = maknae_vault::DEFAULT_RUNNER_APPROLE_MOUNT.to_string())]
    pub runner_approle_mount: String,
    /// The AppRole auth mount the proxy logs in through (persisted into `proxy/plane.yaml`).
    #[arg(long, default_value_t = egress_minting::DEFAULT_PROXY_MOUNT.to_string())]
    pub proxy_approle_mount: String,
    /// The intermediate PKI mount (always persisted).
    #[arg(long, default_value_t = maknae_vault::DEFAULT_PKI_INT_MOUNT.to_string())]
    pub pki_int_mount: String,
    /// The userpass auth mount users log in through with `maknae login`.
    #[arg(long, default_value = maknae_vault::DEFAULT_USERPASS_MOUNT)]
    pub userpass_mount: String,
    /// The KV v2 mount that holds each user's provider keys.
    #[arg(long, default_value = "maknae-kv")]
    pub kv_mount: String,
    /// The path under the KV mount that holds one folder per user.
    #[arg(long, default_value = "maknae/users")]
    pub user_prefix: String,
    /// The plane identity key algorithm (`vault.plane_key`): ml-dsa-87 only. Must
    /// equal the key type of the Vault PKI roles.
    #[arg(long, default_value = "ml-dsa-87")]
    pub plane_key: String,
    /// Read the Vault token from this file instead of an interactive prompt.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Override the CLI config directory (default: `<passwd-home>/.maknae`).
    #[arg(long)]
    pub cli_dir: Option<PathBuf>,
    /// Explicit alias for re-enroll's unconditional rotate semantics (spec
    /// §4.1: re-enroll always rotates — this flag only signals operator
    /// intent, it changes no behavior).
    #[arg(long)]
    pub rotate: bool,
    /// Replace the Egress Daemon's sealing key pair even if one is already in place.
    #[arg(long)]
    pub rotate_seal_key: bool,
    /// Opt into the degraded plaintext daemon-secret fallback (audited,
    /// never a silent default).
    #[arg(long)]
    pub insecure_plaintext_secret: bool,
    /// Print raw operation detail (Vault calls, shelled-out commands) instead
    /// of the default plain-language transcript (spec §4.2).
    #[arg(long)]
    pub verbose: bool,
    #[command(subcommand)]
    pub sub: Option<EnrollSub>,
}

impl EnrollArgs {
    fn host_required(&self) -> Result<(&str, &str), EnrollError> {
        match (&self.vault_addr, &self.deployment_id) {
            (Some(addr), Some(id)) => {
                maknae_vault::validate_deployment_id(id).map_err(EnrollError::Vault)?;
                Ok((addr, id))
            }
            _ => Err(EnrollError::State(
                "host enrollment needs --vault-addr and --deployment-id".to_string(),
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ProvisionJob {
    pub cli_dir: PathBuf,
    pub macos: bool,
    pub insecure_plaintext: bool,
    pub deployment_id: String,
    pub vault_addr: String,
    pub pki_int_mount: String,
    pub userpass_mount: String,
    pub kv_mount: String,
    pub user_prefix: String,
    pub plane_key: String,
    pub vault_ca_pem: String,
    pub root_ca_pem: String,
    pub int_ca_pem: String,
}

impl ProvisionJob {
    fn to_yaml(&self) -> String {
        artifact_write::emit_yaml(artifact_write::yaml_map(vec![
            (
                "cli_dir",
                Yaml::String(self.cli_dir.to_string_lossy().to_string()),
            ),
            ("macos", Yaml::Boolean(self.macos)),
            ("insecure_plaintext", Yaml::Boolean(self.insecure_plaintext)),
            ("deployment_id", Yaml::String(self.deployment_id.clone())),
            ("vault_addr", Yaml::String(self.vault_addr.clone())),
            ("pki_int_mount", Yaml::String(self.pki_int_mount.clone())),
            ("userpass_mount", Yaml::String(self.userpass_mount.clone())),
            ("kv_mount", Yaml::String(self.kv_mount.clone())),
            ("user_prefix", Yaml::String(self.user_prefix.clone())),
            ("plane_key", Yaml::String(self.plane_key.clone())),
            ("vault_ca_pem", Yaml::String(self.vault_ca_pem.clone())),
            ("root_ca_pem", Yaml::String(self.root_ca_pem.clone())),
            ("int_ca_pem", Yaml::String(self.int_ca_pem.clone())),
        ]))
    }

    pub(crate) fn from_yaml(text: &str) -> Result<Self, EnrollError> {
        let v = maknae_config::load_str(text)
            .map_err(|e| EnrollError::State(format!("provision job: {e:?}")))?;
        let map = match &v {
            maknae_config::Value::Map(entries) => entries,
            _ => return Err(EnrollError::State("provision job is not a map".into())),
        };
        let get_str = |key: &str| -> Result<String, EnrollError> {
            map.iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| match v {
                    maknae_config::Value::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .ok_or_else(|| EnrollError::State(format!("provision job missing {key}")))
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
            insecure_plaintext: get_bool("insecure_plaintext")?,
            deployment_id: get_str("deployment_id")?,
            vault_addr: get_str("vault_addr")?,
            pki_int_mount: get_str("pki_int_mount")?,
            userpass_mount: get_str("userpass_mount")?,
            kv_mount: get_str("kv_mount")?,
            user_prefix: get_str("user_prefix")?,
            plane_key: get_str("plane_key")?,
            vault_ca_pem: get_str("vault_ca_pem")?,
            root_ca_pem: get_str("root_ca_pem")?,
            int_ca_pem: get_str("int_ca_pem")?,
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

fn deployment_yaml(macos: bool, userdb_available: bool) -> Yaml {
    let pairs = match (macos, userdb_available) {
        (true, _) => vec![("mode", Yaml::String("macos-host".into()))],
        (false, available) => vec![
            ("mode", Yaml::String("linux-host".into())),
            (
                "account_source",
                Yaml::String(if available { "userdb" } else { "none" }.into()),
            ),
        ],
    };
    artifact_write::yaml_map(pairs)
}

const PROXY_ADDRESS: &str = "127.0.0.1:9797";
const PROXY_MAX_IDENTITIES: i64 = 4096;
const PROXY_MAX_IDENTITIES_PER_SUBJECT: i64 = 256;

#[allow(clippy::too_many_arguments)]
fn build_daemon_yaml(
    deployment_id: &str,
    vault_addr: &str,
    approle_mount: &str,
    runner_approle_mount: &str,
    pki_int_mount: &str,
    userpass_mount: &str,
    insecure_plaintext_path: Option<&Path>,
    jsonl_path: &str,
    macos: bool,
    userdb_available: bool,
    socket_path: Option<&str>,
    principal: &Operator,
    plane_key: &str,
) -> String {
    let mut vault_pairs = vec![
        ("addr", Yaml::String(vault_addr.to_string())),
        ("approle_mount", Yaml::String(approle_mount.to_string())),
        (
            "runner_approle_path",
            Yaml::String(runner_approle_mount.to_string()),
        ),
        ("pki_int_mount", Yaml::String(pki_int_mount.to_string())),
        ("user_auth", user_auth_yaml(userpass_mount)),
        ("plane_key", Yaml::String(plane_key.to_string())),
    ];
    if let Some(p) = insecure_plaintext_path {
        vault_pairs.push((
            "insecure_plaintext_secret_path",
            Yaml::String(p.to_string_lossy().to_string()),
        ));
    }
    let mut top = vec![
        (
            "core",
            artifact_write::yaml_map(vec![(
                "deployment_id",
                Yaml::String(deployment_id.to_string()),
            )]),
        ),
        ("vault", artifact_write::yaml_map(vault_pairs)),
        (
            "audit",
            artifact_write::yaml_map(vec![("jsonl_path", Yaml::String(jsonl_path.to_string()))]),
        ),
        (
            "principal",
            artifact_write::yaml_map(vec![
                ("name", Yaml::String(principal.name.clone())),
                ("uid", Yaml::Integer(i64::from(principal.uid))),
            ]),
        ),
        ("deployment", deployment_yaml(macos, userdb_available)),
        (
            "proxy",
            artifact_write::yaml_map(vec![
                ("address", Yaml::String(PROXY_ADDRESS.to_string())),
                ("max_identities", Yaml::Integer(PROXY_MAX_IDENTITIES)),
                (
                    "max_identities_per_subject",
                    Yaml::Integer(PROXY_MAX_IDENTITIES_PER_SUBJECT),
                ),
            ]),
        ),
    ];
    if macos {
        if let Some(sp) = socket_path {
            top.push((
                "transport",
                artifact_write::yaml_map(vec![("socket_path", Yaml::String(sp.to_string()))]),
            ));
        }
        top.push((
            "egress",
            artifact_write::yaml_map(vec![(
                "socket_path",
                Yaml::String(maknae_config::MACOS_EGRESS_SOCKET_PATH.to_string()),
            )]),
        ));
    }
    artifact_write::emit_yaml(artifact_write::yaml_map(top))
}

#[allow(clippy::too_many_arguments)]
fn build_cli_yaml(
    deployment_id: &str,
    vault_addr: &str,
    pki_int_mount: &str,
    userpass_mount: &str,
    kv_mount: &str,
    user_prefix: &str,
    plane_key: &str,
    macos: bool,
) -> String {
    let mut top = vec![
        (
            "core",
            artifact_write::yaml_map(vec![(
                "deployment_id",
                Yaml::String(deployment_id.to_string()),
            )]),
        ),
        (
            "vault",
            artifact_write::yaml_map(vec![
                ("addr", Yaml::String(vault_addr.to_string())),
                ("pki_int_mount", Yaml::String(pki_int_mount.to_string())),
                ("user_auth", user_auth_yaml(userpass_mount)),
                ("kv_mount", Yaml::String(kv_mount.to_string())),
                ("user_prefix", Yaml::String(user_prefix.to_string())),
                ("plane_key", Yaml::String(plane_key.to_string())),
            ]),
        ),
    ];
    if macos {
        top.push((
            "transport",
            artifact_write::yaml_map(vec![(
                "socket_path",
                Yaml::String(maknae_config::MACOS_DAEMON_SOCKET_PATH.to_string()),
            )]),
        ));
    }
    artifact_write::emit_yaml(artifact_write::yaml_map(top))
}

fn user_auth_yaml(mount: &str) -> Yaml {
    artifact_write::yaml_map(vec![
        (
            "type",
            Yaml::String(maknae_vault::UserAuthMethod::Userpass.as_str().to_string()),
        ),
        ("mount", Yaml::String(mount.to_string())),
    ])
}

/// A member's plane facts (the Egress Daemon's, the proxy's), copied from the root `maknae.yaml`
/// it may not read.
struct EgressPlaneFacts<'a> {
    trust_domain: &'a str,
    pki_int_mount: &'a str,
    plane_key: &'a str,
    approle_mount: &'a str,
}

fn build_egress_bounds_yaml(
    vault_addr: &str,
    plane: &EgressPlaneFacts<'_>,
    kv_mount: &str,
    user_prefix: &str,
) -> String {
    artifact_write::emit_yaml(artifact_write::yaml_map(vec![
        ("vault", plane_vault_section(vault_addr, plane)),
        ("kv_mount", Yaml::String(kv_mount.to_string())),
        ("user_prefix", Yaml::String(user_prefix.to_string())),
    ]))
}

fn plane_vault_section(vault_addr: &str, plane: &EgressPlaneFacts<'_>) -> Yaml {
    artifact_write::yaml_map(vec![
        ("addr", Yaml::String(vault_addr.to_string())),
        ("trust_domain", Yaml::String(plane.trust_domain.to_string())),
        (
            "pki_int_mount",
            Yaml::String(plane.pki_int_mount.to_string()),
        ),
        ("plane_key", Yaml::String(plane.plane_key.to_string())),
        (
            "approle_mount",
            Yaml::String(plane.approle_mount.to_string()),
        ),
    ])
}

fn build_proxy_plane_yaml(vault_addr: &str, plane: &EgressPlaneFacts<'_>) -> String {
    artifact_write::emit_yaml(artifact_write::yaml_map(vec![(
        "vault",
        plane_vault_section(vault_addr, plane),
    )]))
}

/// The proxy's directory and the files enroll writes into it, with their bytes; its role id and
/// SecretID are written once the proxy is enrolled as a member.
fn proxy_files(
    vault_addr: &str,
    plane: &EgressPlaneFacts<'_>,
    vault_ca_pem: &[u8],
    root_ca_pem: &str,
    int_ca_pem: &str,
) -> (Vec<artifact_table::Artifact>, BTreeMap<PathBuf, Vec<u8>>) {
    use artifact_table::ContentKind;
    let mut rows = Vec::new();
    let mut contents = BTreeMap::new();
    for row in artifact_table::proxy_rows() {
        let bytes = match row.content {
            ContentKind::Dir => None,
            ContentKind::ProxyPlane => Some(build_proxy_plane_yaml(vault_addr, plane).into_bytes()),
            ContentKind::ProxyVaultCaCopy => Some(vault_ca_pem.to_vec()),
            ContentKind::ProxyRootCaCopy => Some(root_ca_pem.as_bytes().to_vec()),
            ContentKind::ProxyIntCaCopy => Some(int_ca_pem.as_bytes().to_vec()),
            _ => continue,
        };
        if let Some(bytes) = bytes {
            contents.insert(row.path.clone(), bytes);
        }
        rows.push(row);
    }
    (rows, contents)
}

fn build_enroll_state_yaml(now: u64, mount: &str, records: &[(String, String)]) -> String {
    let accessors: Vec<Yaml> = records
        .iter()
        .map(|(role, accessor)| {
            artifact_write::yaml_map(vec![
                ("role", Yaml::String(role.clone())),
                ("accessor", Yaml::String(accessor.clone())),
            ])
        })
        .collect();
    artifact_write::emit_yaml(artifact_write::yaml_map(vec![
        ("approle_mount", Yaml::String(mount.to_string())),
        ("accessors", Yaml::Array(accessors)),
        ("enrolled_at_unix", Yaml::Integer(now as i64)),
    ]))
}

fn posture_mechanism(macos: bool) -> &'static str {
    if macos {
        maknae_config::MECHANISM_KEYCHAIN
    } else {
        maknae_config::MECHANISM_TPM2
    }
}

fn build_posture_yaml(now: u64, mechanism: &str, target: &str) -> String {
    maknae_config::PostureMarker {
        mechanism: mechanism.to_string(),
        target: target.to_string(),
        timestamp: now.to_string(),
    }
    .render()
}

/// The `approle_mount` recorded in `enroll-state.yaml` — the mount the
/// recorded accessors were ACTUALLY minted under. Round-1 review Important
/// #2: a rotate must destroy the previous enrollment's accessors against
/// THIS recorded mount, never whatever `--approle-mount` the CURRENT
/// invocation passed — an operator who changes `--approle-mount` between
/// enrollments must not have the rotate cleanup misdirected at the new
/// (wrong) mount, where every destroy call would 403/fail against accessors
/// that were never minted there.
fn parse_state_mount(text: &str) -> Result<String, EnrollError> {
    let v = maknae_config::load_str(text)
        .map_err(|e| EnrollError::State(format!("enroll-state.yaml: {e:?}")))?;
    match &v {
        maknae_config::Value::Map(entries) => entries
            .iter()
            .find(|(k, _)| k == "approle_mount")
            .and_then(|(_, v)| match v {
                maknae_config::Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                EnrollError::State("enroll-state.yaml missing approle_mount".to_string())
            }),
        _ => Err(EnrollError::State(
            "enroll-state.yaml is not a map".to_string(),
        )),
    }
}

fn parse_state_accessors(text: &str) -> Result<Vec<(String, String)>, EnrollError> {
    let v = maknae_config::load_str(text)
        .map_err(|e| EnrollError::State(format!("enroll-state.yaml: {e:?}")))?;
    let accessors = match &v {
        maknae_config::Value::Map(entries) => entries
            .iter()
            .find(|(k, _)| k == "accessors")
            .map(|(_, v)| v),
        _ => None,
    }
    .ok_or_else(|| EnrollError::State("enroll-state.yaml missing accessors".into()))?;
    let items = match accessors {
        maknae_config::Value::Seq(items) => items,
        _ => return Err(EnrollError::State("accessors is not a sequence".into())),
    };
    let mut out = Vec::new();
    for item in items {
        let fields = match item {
            maknae_config::Value::Map(fields) => fields,
            _ => return Err(EnrollError::State("accessor entry is not a map".into())),
        };
        let role = fields.iter().find(|(k, _)| k == "role").and_then(|(_, v)| {
            if let maknae_config::Value::Str(s) = v {
                Some(s.clone())
            } else {
                None
            }
        });
        let accessor = fields
            .iter()
            .find(|(k, _)| k == "accessor")
            .and_then(|(_, v)| {
                if let maknae_config::Value::Str(s) = v {
                    Some(s.clone())
                } else {
                    None
                }
            });
        match (role, accessor) {
            (Some(r), Some(a)) => out.push((r, a)),
            _ => return Err(EnrollError::State("malformed accessor entry".into())),
        }
    }
    Ok(out)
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
fn parse_host_port(addr: &str) -> Option<(String, u16)> {
    let rest = addr.strip_prefix("https://")?;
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

/// maknaed_t may connect only to `maknae_vault_port_t`, so the port is labeled before any Vault
/// call.
fn label_vault_port(
    addr: &str,
    selinux: bool,
    label: impl FnOnce(u16) -> std::io::Result<std::process::Output>,
) -> Result<(), EnrollError> {
    let (_, port) = parse_host_port(addr).ok_or(EnrollError::InvalidVaultAddr)?;
    if !selinux {
        return Ok(());
    }
    let refused = |detail: String| EnrollError::VaultPortLabel { port, detail };
    let out = label(port).map_err(|e| refused(e.to_string()))?;
    if out.status.success() {
        return Ok(());
    }
    let mut detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.code() == Some(3) && port == 443 {
        detail.push_str(
            " Vault must listen on a port other than 443 (http_port_t), since maknaed may connect only to maknae_vault_port_t",
        );
    }
    Err(refused(detail))
}

fn check_vault_reachable(addr: &str) -> Result<(), EnrollError> {
    use std::net::ToSocketAddrs;
    let (host, port) = parse_host_port(addr).ok_or(EnrollError::InvalidVaultAddr)?;
    let at = format!("{host}:{port}");
    let resolved =
        (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| EnrollError::VaultUnreachable {
                addr: at.clone(),
                detail: e.to_string(),
            })?;
    let target = resolved
        .into_iter()
        .next()
        .ok_or_else(|| EnrollError::VaultUnreachable {
            addr: at.clone(),
            detail: "no addresses resolved".to_string(),
        })?;
    std::net::TcpStream::connect_timeout(&target, std::time::Duration::from_secs(5)).map_err(
        |e| EnrollError::VaultUnreachable {
            addr: at.clone(),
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

fn intake_token(args: &EnrollArgs, locale: Locale) -> Result<MaknaeSecret, EnrollError> {
    intake_token_from(args.token_file.as_deref(), locale)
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
    let prompt = msg(locale, MsgId::EnrollTokenPrompt);
    let raw = rpassword::prompt_password(prompt).map_err(|e| EnrollError::Io {
        path: PathBuf::from("<tty>"),
        source: e.to_string(),
    })?;
    if raw.trim().is_empty() {
        return Err(EnrollError::MissingToken);
    }
    Ok(maknae_vault::operator_token(Zeroizing::new(raw))?)
}

// ============================================================================
// CA path resolution (spec §4.1 inputs + step 3's root-omission fallback)
// ============================================================================

fn resolve_vault_ca_path(args: &EnrollArgs) -> PathBuf {
    if let Some(p) = &args.vault_ca {
        return p.clone();
    }
    args.ca_dir
        .as_ref()
        .expect("clap group requires exactly one of --vault-ca/--ca-dir")
        .join("vault-ca.crt")
}

fn root_ca_override_path(args: &EnrollArgs) -> Option<PathBuf> {
    args.ca_dir.as_ref().map(|d| d.join("maknae-root-ca.crt"))
}

fn insecure_plaintext_path(args: &EnrollArgs) -> Option<PathBuf> {
    args.insecure_plaintext_secret
        .then(|| PathBuf::from("/etc/maknae/private/maknae-secret-id"))
}

fn check_vault_layout(args: &EnrollArgs) -> Result<(), EnrollError> {
    if maknae_crypto::plane_key::PlaneKey::parse(&args.plane_key).is_none() {
        return Err(EnrollError::InvalidVaultLayout(format!(
            "--plane-key `{}` is not one of {}",
            args.plane_key,
            maknae_crypto::plane_key::PlaneKey::ALL
                .map(maknae_crypto::plane_key::PlaneKey::as_str)
                .join(", ")
        )));
    }
    maknae_vault::UserAuth::new(maknae_vault::UserAuthMethod::Userpass, &args.userpass_mount)
        .map_err(|e| EnrollError::InvalidVaultLayout(format!("--userpass-mount: {e}")))?;
    for (flag, value) in [
        ("--kv-mount", &args.kv_mount),
        ("--user-prefix", &args.user_prefix),
    ] {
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
    Ok(std::str::from_utf8(&out.value)
        .is_ok_and(|pem| maknae_seal::SealPublicKey::from_pem(pem).is_ok()))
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
    let der = key.to_pkcs8_der()?;
    let steps: &[GenerateStep] = match write {
        crate::first_start::KeyWrite::Add => &ADD_STEPS,
        crate::first_start::KeyWrite::Replace => &GENERATE_STEPS,
    };
    for &step in steps {
        match step {
            GenerateStep::RetractPub => retract_seal_pub(&pub_path, layout.owner)?,
            GenerateStep::StoreCustody => {
                store
                    .store(artifact_table::SealedKey::EgressSeal, der.expose(), write)
                    .await?
            }
            GenerateStep::PublishPub => publish_seal_pub(layout, &key.public_key().to_pem())?,
        }
    }
    println!("{}", seal_key_generated_line(locale, layout.home));
    Ok(())
}

/// Writes the sealing key's public half, and the directories it lives in.
pub(crate) fn publish_seal_pub(
    layout: &crate::first_start::Layout<'_>,
    pem: &str,
) -> Result<(), EnrollError> {
    let rows: Vec<_> = artifact_table::seal_pub_rows(layout.home)
        .iter()
        .map(|r| layout.rooted(r))
        .collect();
    let mut contents = BTreeMap::new();
    contents.insert(
        layout.at(Path::new(maknae_vault::seal_pub_path(layout.home))),
        pem.as_bytes().to_vec(),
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

/// Runs `encrypt` with `plaintext` on its stdin, under umask 077 so the credential it creates
/// is never readable by group or others.
async fn seal_with(encrypt: std::process::Command, plaintext: &[u8]) -> Result<(), EnrollError> {
    use nix::sys::stat::{umask, Mode};
    use tokio::io::AsyncWriteExt;
    let mut encrypt = tokio::process::Command::from(encrypt);
    encrypt
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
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
    Ok(())
}

// ============================================================================
// Rollback / rotate (spec §4.1: "any failure after step 3 destroys the
// just-minted accessors"; "re-enroll destroys the accessors in the existing
// enroll-state.yaml before overwriting — unconditional rotate semantics")
//
// Two distinct fatality contracts (round-1 review Important #1):
//   - `destroy_and_report` (POST-mint failure ROLLBACK): best-effort/
//     non-fatal, as before. It runs only once enroll is ALREADY failing for
//     some other reason (a later step errored) and the operator's token is
//     still live for a manual cleanup; a rollback-destroy failure is reported
//     but does not change the outcome — there's no "un-failing" the enroll.
//   - `destroy_previous_accessors_or_abort` (rotate's PRE-mint cleanup):
//     FATAL. It runs BEFORE anything new is minted or `enroll-state.yaml` is
//     overwritten, so a destroy failure here — if swallowed — would leave the
//     OLD accessors still live on Vault and recorded nowhere but stderr the
//     moment the state file is overwritten with the NEW ones. Aborting here
//     keeps the old accessors recorded in the still-intact state file.
// ============================================================================

async fn destroy_and_report(
    client: &maknae_vault::OperatorClient,
    mount: &str,
    records: &[(String, String)],
    locale: Locale,
) {
    if records.is_empty() {
        return;
    }
    let failures = vault_ops::destroy_all(client, mount, records).await;
    if failures.is_empty() {
        errln!("{}", msg(locale, MsgId::EnrollRollbackDestroyed));
    } else {
        // FIX 2 (final-fix wave): this branch previously printed the SAME
        // "destroyed" success message as the branch above, then listed
        // failures underneath — a misleading audit line claiming success
        // right above the evidence it didn't happen. `destroy_and_report`
        // stays non-fatal (best-effort post-mint rollback, spec §4.1); only
        // the message's honesty changes.
        errln!("{}", msg(locale, MsgId::EnrollRollbackDestroyPartial));
        for (role, accessor, e) in &failures {
            errln!("  ! failed to destroy accessor for role {role} ({accessor}): {e}");
        }
    }
}

const ROTATE_CLEANUP_DONE: MsgId = MsgId::EnrollRotatePreviousDestroyed;

/// Rotate's PRE-MINT cleanup (spec §4.1). Destroys `records` (the PREVIOUS
/// enrollment's accessors, recorded in `enroll-state.yaml`) against `mount`
/// — the caller MUST pass the mount recorded alongside those accessors
/// (`parse_state_mount`), never the current invocation's `--approle-mount`
/// (round-1 review Important #2). `records.is_empty()` short-circuits to
/// `Ok(())` without any Vault call — a fresh enroll (or a state file that
/// somehow recorded zero accessors) has nothing to destroy and nothing to
/// abort over.
///
/// Unlike [`destroy_and_report`], ANY destroy failure here is FATAL
/// (`Err(EnrollError::RotateDestroyFailed)`, round-1 review Important #1):
/// the caller (`enroll_inner`) propagates it with `?` BEFORE minting
/// anything new or overwriting `enroll-state.yaml`, so the old accessors
/// stay recorded in the untouched state file rather than being silently
/// orphaned.
async fn destroy_previous_accessors_or_abort(
    client: &maknae_vault::OperatorClient,
    mount: &str,
    records: &[(String, String)],
    locale: Locale,
) -> Result<(), EnrollError> {
    let records = vault_ops::still_provisioned(records);
    if records.is_empty() {
        return Ok(());
    }
    let failures = vault_ops::destroy_all(client, mount, &records).await;
    if failures.is_empty() {
        errln!("{}", msg(locale, ROTATE_CLEANUP_DONE));
        return Ok(());
    }
    let detail = failures
        .iter()
        .map(|(role, accessor, e)| format!("role {role} ({accessor}): {e}"))
        .collect::<Vec<_>>()
        .join("; ");
    Err(EnrollError::RotateDestroyFailed {
        mount: mount.to_string(),
        detail,
    })
}

// ============================================================================
// Orchestration (spec §4.1 step order, exactly)
// ============================================================================

pub async fn run_enroll(args: EnrollArgs) -> ExitCode {
    let locale = detect_locale();
    // FIPS install FIRST, before any OperatorClient build (round-1 Q3).
    if let Err(e) = maknae_crypto::init() {
        errln!(
            "{}: {}",
            msg(locale, MsgId::EnrollFailed),
            maknae_vault::crypto_refusal_message(&e)
        );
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

fn enroll_clock(now: Result<u64, String>) -> Result<u64, EnrollError> {
    now.map_err(EnrollError::Clock)
}

async fn enroll_inner(args: &EnrollArgs, locale: Locale) -> Result<String, EnrollError> {
    // ---- Step 1: preflight ------------------------------------------------
    let euid = nix::unistd::geteuid().as_raw();
    let sudo_uid = env_u32("SUDO_UID");
    let sudo_user = std::env::var("SUDO_USER").ok();
    let operator = preflight_check(euid, sudo_uid, sudo_user.as_deref(), &RealPasswd)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;
    enroll_clock(maknae_io::now_unix())?;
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
    let macos = cfg!(target_os = "macos");

    let (vault_addr, _) = args.host_required()?;
    label_vault_port(
        vault_addr,
        maknae_policy_enforced(
            maknae_io::presence(Path::new(agent_unit::SELINUX_ENFORCE)),
            maknae_io::presence(Path::new(agent_unit::SELINUX_POLICY_PACKAGE)),
        ),
        |port| vault_port_label_command(port).output(),
    )?;
    check_vault_reachable(vault_addr)?;
    let seal_home = seal_pub_home(macos, read_os_release)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;
    let member_files = egress_minting::MintingFiles::host(&artifact_write::RealOwnerResolver {
        operator_uid: operator.uid,
        operator_gid: operator.gid,
    })
    .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;
    let (minting, runners) = member_plan(args, macos, &member_files)
        .inspect_err(|_| errln!("{}", msg(locale, MsgId::EnrollPreflightFailed)))?;

    // Daemon-surface gate, pre-mint: Linux's TPM2 round-trip; macOS's release checks.
    #[cfg(target_os = "macos")]
    let mut release_team = String::new();
    if macos {
        if args.insecure_plaintext_secret {
            errln!("{}", msg(locale, MsgId::EnrollPreflightFailed));
            return Err(EnrollError::PlaintextOptOutOnMacos);
        }
        #[cfg(target_os = "macos")]
        {
            let checked = async {
                let me = std::env::current_exe().map_err(|e| EnrollError::Command {
                    program: "current_exe".to_string(),
                    detail: e.to_string(),
                })?;
                keychain_write::check_install_path(&me)?;
                let team = keychain_write::own_team().await?;
                for (bin, identifier) in egress_minting::release_binaries(&runners) {
                    keychain_write::check_install_path(Path::new(bin))?;
                    keychain_write::verify_release(bin, identifier, &team).await?;
                }
                Ok::<String, EnrollError>(team)
            }
            .await;
            match checked {
                Ok(team) => release_team = team,
                Err(e) => {
                    errln!("{}", msg(locale, MsgId::EnrollPreflightFailed));
                    return Err(e);
                }
            }
        }
    } else if !detect_hrot_capability(args.verbose) {
        errln!("{}", msg(locale, MsgId::EnrollPreflightFailed));
        return Err(EnrollError::HrotUnavailable {
            detail: "daemon TPM2 seal round-trip failed (systemd-creds --with-key=tpm2) \
                     — no usable TPM2 for the daemon credential"
                .to_string(),
        });
    }

    // ---- Step 2: token intake ---------------------------------------------
    let token = intake_token(args, locale)?;

    // ---- Step 3: Vault operations ------------------------------------------
    // The mount names go into Vault paths and the written configs (`approle_mount`
    // only into the daemon config); an `auth/` prefix or a malformed path is
    // refused HERE by name, not as a 404 on the first RoleID read (#240b self-review).
    maknae_config::mount_path_is_acceptable(&args.approle_mount)
        .map_err(|why| EnrollError::InvalidVaultMount(format!("--approle-mount {why}")))?;
    maknae_config::mount_path_is_acceptable(&args.pki_int_mount)
        .map_err(|why| EnrollError::InvalidVaultMount(format!("--pki-int-mount {why}")))?;
    check_vault_layout(args)?;
    let vault_ca_path = resolve_vault_ca_path(args);
    #[expect(
        clippy::disallowed_methods,
        reason = "enrollment input reads keep their caller-selected symlink and permission semantics; maknae-io has no follow-final-symlink read contract"
    )]
    let read = std::fs::read(&vault_ca_path);
    let vault_ca_bytes = read.map_err(|e| EnrollError::Io {
        path: vault_ca_path.clone(),
        source: e.to_string(),
    })?;
    let client = maknae_vault::OperatorClient::new(vault_addr, &vault_ca_path, token)?;
    println!("{}", msg(locale, MsgId::EnrollVaultOpsStarted));

    // Unconditional rotate: a pre-existing enroll-state.yaml is destroyed
    // before anything new is minted, regardless of --rotate (spec §4.1).
    // The destroy targets the MOUNT RECORDED IN THAT FILE (`parse_state_mount`)
    // — never `args.approle_mount` — and a destroy failure is FATAL: `?`
    // propagates it before any new mint / before the state file is
    // overwritten (round-1 review Important #1 + #2).
    let state_path = PathBuf::from("/etc/maknae/private/enroll-state.yaml");
    if state_path.exists() {
        println!("{}", msg(locale, MsgId::EnrollRotating));
        #[expect(
            clippy::disallowed_methods,
            reason = "reads enroll's own state file at its fixed path /etc/maknae/private/enroll-state.yaml, as root"
        )]
        let read = std::fs::read_to_string(&state_path);
        let text = read.map_err(|e| EnrollError::Io {
            path: state_path.clone(),
            source: e.to_string(),
        })?;
        let existing_mount = parse_state_mount(&text)?;
        let existing_accessors = parse_state_accessors(&text)?;
        destroy_previous_accessors_or_abort(&client, &existing_mount, &existing_accessors, locale)
            .await?;
    }

    let daemon_role_id = vault_ops::read_daemon_role_id(&client, &args.approle_mount).await?;

    let daemon_secret =
        vault_ops::mint_secret(&client, &args.approle_mount, vault_ops::DAEMON_ROLE).await?;
    let minted: Vec<(String, String)> = vec![(
        daemon_secret.role.to_string(),
        daemon_secret.accessor.clone(),
    )];

    let (mut root_ca_pem, int_ca_pem) =
        match vault_ops::fetch_and_split_ca_chain(&client, &args.pki_int_mount).await {
            Ok(pair) => pair,
            Err(e) => {
                destroy_and_report(&client, &args.approle_mount, &minted, locale).await;
                return Err(e.into());
            }
        };
    if root_ca_pem.is_empty() {
        match root_ca_override_path(args) {
            Some(root_path) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "enrollment input reads keep their caller-selected symlink and permission semantics; maknae-io has no follow-final-symlink read contract"
                )]
                let read = std::fs::read_to_string(&root_path);
                match read {
                    Ok(s) => root_ca_pem = s,
                    Err(e) => {
                        destroy_and_report(&client, &args.approle_mount, &minted, locale).await;
                        return Err(EnrollError::Io {
                            path: root_path,
                            source: e.to_string(),
                        });
                    }
                }
            }
            None => {
                destroy_and_report(&client, &args.approle_mount, &minted, locale).await;
                return Err(EnrollError::InvalidCaChain(
                    "the issuer chain omitted the root CA and no --ca-dir root override was given"
                        .to_string(),
                ));
            }
        }
    }

    // ---- Steps 4-8: write, seal, group, provision, summarize --------------
    // Every failure from here rolls back the mint (spec §4.1).
    match finish_enrollment(
        args,
        locale,
        &operator,
        &cli_dir,
        macos,
        #[cfg(target_os = "macos")]
        &release_team,
        seal_home,
        &daemon_role_id,
        &daemon_secret.secret,
        &vault_ca_bytes,
        &root_ca_pem,
        &int_ca_pem,
        &minted,
        &bindings_owners,
        minting.mount(),
    )
    .await
    {
        Ok(summary) => {
            place_members(
                locale,
                &member_files,
                &agent_access::Host,
                |member| egress_minting::RealMintingOps {
                    client: &client,
                    verbose: args.verbose,
                    member,
                    #[cfg(target_os = "macos")]
                    release_team: &release_team,
                },
                &minting,
                &args.proxy_approle_mount,
                &runners,
                &args.runner_approle_mount,
                summary,
            )
            .await
        }
        Err(e) => {
            destroy_and_report(&client, &args.approle_mount, &minted, locale).await;
            Err(e)
        }
    }
}

/// The members this host enrolls beyond maknaed: the Egress Daemon always, a runner per audience
/// when `launch.yaml` sets `runtime.mode: rootful`.
fn runner_audiences(macos: bool, mode: maknae_config::RuntimeMode) -> Vec<maknae_vault::Audience> {
    match (macos, mode) {
        (false, maknae_config::RuntimeMode::Rootful) => vec![
            maknae_vault::Audience::People,
            maknae_vault::Audience::Agents,
        ],
        (true, _) | (false, maknae_config::RuntimeMode::Rootless) => Vec::new(),
    }
}

pub(crate) fn read_runtime_mode(path: &Path) -> Result<maknae_config::RuntimeMode, EnrollError> {
    crate::login::runtime_mode_at(path).map_err(EnrollError::State)
}

fn check_member_mounts(
    egress_mount: &str,
    args: &EnrollArgs,
    agent_mounts: &[String],
) -> Result<(), EnrollError> {
    egress_minting::check_mount(
        "minting.yaml vault.approle_mount",
        egress_mount,
        &[
            ("maknaed", &args.approle_mount),
            ("the tool runner", &args.runner_approle_mount),
            ("the proxy", &args.proxy_approle_mount),
        ],
        agent_mounts,
    )?;
    egress_minting::check_mount(
        "--runner-approle-mount",
        &args.runner_approle_mount,
        &[
            ("maknaed", &args.approle_mount),
            ("the Egress Daemon", egress_mount),
            ("the proxy", &args.proxy_approle_mount),
        ],
        agent_mounts,
    )?;
    egress_minting::check_mount(
        "--proxy-approle-mount",
        &args.proxy_approle_mount,
        &[
            ("maknaed", &args.approle_mount),
            ("the Egress Daemon", egress_mount),
            ("the tool runner", &args.runner_approle_mount),
        ],
        agent_mounts,
    )
}

fn member_plan(
    args: &EnrollArgs,
    macos: bool,
    files: &egress_minting::MintingFiles,
) -> Result<(egress_minting::MintingYaml, Vec<maknae_vault::Audience>), EnrollError> {
    let yaml = egress_minting::load(&egress_minting::minting_path())?;
    #[cfg(target_os = "macos")]
    if yaml.mints() {
        return Err(EnrollError::MintingOnMacos);
    }
    let agent_mounts = agent::recorded_agent_mounts()?;
    check_member_mounts(yaml.mount(), args, &agent_mounts)?;
    let runners = runner_audiences(macos, read_runtime_mode(&crate::login::launch_path())?);
    egress_minting::check_planned_mounts(
        files,
        yaml.mount(),
        &args.proxy_approle_mount,
        &runners,
        &args.runner_approle_mount,
    )?;
    Ok((yaml, runners))
}

/// Runs once maknaed's enrollment is complete, so a failure here leaves it in place.
#[allow(clippy::too_many_arguments)]
async fn place_members<O: egress_minting::MintingOps>(
    locale: Locale,
    files: &egress_minting::MintingFiles,
    run: &dyn agent_access::Run,
    ops: impl Fn(egress_minting::Member) -> O,
    yaml: &egress_minting::MintingYaml,
    proxy_mount: &str,
    runners: &[maknae_vault::Audience],
    runner_mount: &str,
    summary: String,
) -> Result<String, EnrollError> {
    let done =
        egress_minting::enroll_all(ops, files, run, yaml, proxy_mount, runners, runner_mount)
            .await
            .map_err(|e| EnrollError::MintingFailed(Box::new(e)))?;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut lines: Vec<String> = done
        .iter()
        .map(|e| {
            msg(locale, MsgId::EnrollMintingEnrolled)
                .replace("{member}", &e.member.label())
                .replace("{mount}", &e.mount)
                .replace("{count}", &e.retired.to_string())
        })
        .collect();
    #[cfg(target_os = "macos")]
    lines.extend(restart_lines(
        locale,
        egress_minting::loaded_jobs(run, &done),
    ));
    Ok(format!("{}\n{summary}", lines.join("\n")))
}

#[cfg(any(test, target_os = "macos"))]
fn restart_lines(
    locale: Locale,
    jobs: Vec<(egress_minting::Member, String)>,
) -> impl Iterator<Item = String> {
    jobs.into_iter().map(move |(member, restart)| {
        msg(locale, MsgId::EnrollMemberRestartMacos)
            .replace("{member}", &member.label())
            .replace("{restart}", &restart)
    })
}

#[allow(clippy::too_many_arguments)]
async fn finish_enrollment(
    args: &EnrollArgs,
    locale: Locale,
    operator: &Operator,
    cli_dir: &Path,
    macos: bool,
    #[cfg(target_os = "macos")] release_team: &str,
    seal_home: maknae_vault::SealPubHome,
    daemon_role_id: &str,
    daemon_secret: &MaknaeSecret,
    vault_ca_pem: &[u8],
    root_ca_pem: &str,
    int_ca_pem: &str,
    minted: &[(String, String)],
    bindings_owners: &crate::policy_sync::Owners,
    egress_approle_mount: &str,
) -> Result<String, EnrollError> {
    // ---- Step 4: write the daemon's config artifacts -----------------------
    let (vault_addr, deployment_id) = args.host_required()?;
    println!("{}", msg(locale, MsgId::EnrollWritingDaemonConfig));

    let table = artifact_table::artifact_table(cli_dir, macos, args.insecure_plaintext_secret);
    let resolver = artifact_write::RealOwnerResolver {
        operator_uid: operator.uid,
        operator_gid: operator.gid,
    };

    let jsonl_path = "/var/log/maknae/audit.jsonl";
    let socket_path = macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH);
    let userdb_available = !macos && userdbd_socket_installed(maknae_io::presence)?;
    if !macos && !userdb_available {
        errln!("{}", msg(locale, MsgId::EnrollAccountSourceNone));
    }

    let daemon_yaml = build_daemon_yaml(
        deployment_id,
        vault_addr,
        &args.approle_mount,
        &args.runner_approle_mount,
        &args.pki_int_mount,
        &args.userpass_mount,
        insecure_plaintext_path(args).as_deref(),
        jsonl_path,
        macos,
        userdb_available,
        socket_path,
        operator,
        &args.plane_key,
    );
    let now = enroll_clock(maknae_io::now_unix())?;
    let enroll_state_yaml = build_enroll_state_yaml(now, &args.approle_mount, minted);
    // `target` is the sealed daemon secret's own row path — the single source
    // of truth `artifact_table` already computes (reused again below at the
    // actual seal step), never a second hardcoded copy of
    // `maknaed-secret-id.cred` that could drift from it.
    let sealed_row = table
        .iter()
        .find(|a| a.content == artifact_table::ContentKind::SealedDaemonSecret)
        .expect("artifact_table always emits exactly one SealedDaemonSecret row");
    let posture_yaml = build_posture_yaml(
        now,
        posture_mechanism(macos),
        &sealed_row.path.to_string_lossy(),
    );

    let etc = Path::new("/etc/maknae");
    let mut contents: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    contents.insert(etc.join("maknae.yaml"), daemon_yaml.into_bytes());
    contents.insert(
        etc.join("maknaed-approle-id"),
        daemon_role_id.as_bytes().to_vec(),
    );
    contents.insert(etc.join("tls/vault-ca.crt"), vault_ca_pem.to_vec());
    contents.insert(
        etc.join("egress").join(maknae_vault::EGRESS_VAULT_CA_FILE),
        vault_ca_pem.to_vec(),
    );
    let plane = EgressPlaneFacts {
        trust_domain: deployment_id,
        pki_int_mount: &args.pki_int_mount,
        plane_key: &args.plane_key,
        approle_mount: egress_approle_mount,
    };
    contents.insert(
        etc.join(maknae_config::EGRESS_BOUNDS_FILE),
        build_egress_bounds_yaml(vault_addr, &plane, &args.kv_mount, &args.user_prefix)
            .into_bytes(),
    );
    let (proxy_rows, proxy_contents) = proxy_files(
        vault_addr,
        &EgressPlaneFacts {
            approle_mount: &args.proxy_approle_mount,
            ..plane
        },
        vault_ca_pem,
        root_ca_pem,
        int_ca_pem,
    );
    contents.extend(proxy_contents);
    contents.insert(
        etc.join("egress").join(maknae_vault::ROOT_CA_FILE),
        root_ca_pem.as_bytes().to_vec(),
    );
    contents.insert(
        etc.join("egress").join(maknae_vault::INT_CA_FILE),
        int_ca_pem.as_bytes().to_vec(),
    );
    contents.insert(
        etc.join("tls/maknae-root-ca.crt"),
        root_ca_pem.as_bytes().to_vec(),
    );
    contents.insert(
        etc.join("tls/maknae-int-ca.crt"),
        int_ca_pem.as_bytes().to_vec(),
    );
    contents.insert(
        etc.join(maknae_config::POSTURE_MARKER_FILE),
        posture_yaml.into_bytes(),
    );
    contents.insert(
        etc.join("private/enroll-state.yaml"),
        enroll_state_yaml.into_bytes(),
    );
    if args.insecure_plaintext_secret {
        contents.insert(
            etc.join("private/maknae-secret-id"),
            daemon_secret.expose().as_bytes().to_vec(),
        );
    }

    // Only the rows `write_artifacts` can fill from `contents` — CLI rows are
    // excluded (the operator-context helper's job, step 7).
    let daemon_rows: Vec<_> = table
        .iter()
        .filter(|a| {
            a.content != artifact_table::ContentKind::SealedDaemonSecret
                && a.content != artifact_table::ContentKind::SealedGraphKey
                && !a.path.starts_with(cli_dir)
        })
        .cloned()
        .chain(proxy_rows)
        .collect();
    artifact_write::write_artifacts(&daemon_rows, &contents, &resolver)?;

    // ---- Step 5: seal the daemon credential --------------------------------
    println!("{}", msg(locale, MsgId::EnrollSealingDaemonCredential));
    // `sealed_row` was already looked up above (posture-marker `target`) —
    // reused here rather than re-derived, so both consumers share one lookup.
    if macos {
        #[cfg(target_os = "macos")]
        {
            keychain_write::seal_secret_macos(
                daemon_secret.expose(),
                maknae_vault::KeychainPlane::Daemon,
                keychain_write::DAEMON_BINARY,
                release_team,
            )
            .await?;
            artifact_write::write_file(
                sealed_row,
                maknae_vault::pointer_document(maknae_vault::KeychainPlane::Daemon).as_bytes(),
                &resolver,
            )?;
        }
    } else {
        seal_linux(
            daemon_secret.expose().as_bytes(),
            &sealed_row.path,
            maknae_vault::DAEMON_CREDENTIALS_DIRECTORY_CRED_NAME,
            args.verbose,
        )
        .await?;
        artifact_write::apply_ownership_and_mode(sealed_row, &resolver)?;
    }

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

    // ---- Step 6: group membership -------------------------------------------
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

    // ---- Step 7: CLI provisioning (operator context, via re-exec) ----------
    println!("{}", msg(locale, MsgId::EnrollProvisioningCli));
    let job = ProvisionJob {
        cli_dir: cli_dir.to_path_buf(),
        macos,
        insecure_plaintext: args.insecure_plaintext_secret,
        deployment_id: deployment_id.to_string(),
        vault_addr: vault_addr.to_string(),
        pki_int_mount: args.pki_int_mount.clone(),
        userpass_mount: args.userpass_mount.clone(),
        kv_mount: args.kv_mount.clone(),
        user_prefix: args.user_prefix.clone(),
        plane_key: args.plane_key.clone(),
        vault_ca_pem: String::from_utf8_lossy(vault_ca_pem).to_string(),
        root_ca_pem: root_ca_pem.to_string(),
        int_ca_pem: int_ca_pem.to_string(),
    };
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

    // ---- Step 7b: root context — enroll IS root under sudo -------
    // Enroll grants the daemon nothing on the home; the deputy gets its
    // /etc/maknae traversal entry. Both are WARN-on-failure: enrollment
    // establishes identity and must not hinge on them.
    if !macos {
        revoke_legacy_home_access(&operator.home, args.verbose);
        grant_egress_traversal(args.verbose);
    } else {
        grant_egress_traversal_macos(args.verbose);
    }

    // ---- Step 8: posture summary -------------------------------------------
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
            maknae_vault::DAEMON_CREDENTIALS_DIRECTORY_CRED_NAME,
            "/etc/maknae/private/maknaed-secret-id.cred",
        );
        assert_eq!(bin, Program::SystemdCreds);
        assert_eq!(
            args,
            vec![
                "encrypt",
                "--with-key=tpm2",
                "--name=maknaed-secret-id",
                "-",
                "/etc/maknae/private/maknaed-secret-id.cred"
            ]
        );
        let (_, args) = seal_argv(
            maknae_vault::EGRESS_SEAL_KEY_CRED_NAME,
            "/etc/maknae/private/maknae-egress-seal-key.cred",
        );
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
    fn only_a_rootful_linux_host_enrolls_the_runners() {
        use maknae_config::RuntimeMode::{Rootful, Rootless};
        use maknae_vault::Audience::{Agents, People};
        assert_eq!(runner_audiences(false, Rootful), vec![People, Agents]);
        assert!(runner_audiences(false, Rootless).is_empty());
        assert!(runner_audiences(true, Rootful).is_empty());
        assert!(runner_audiences(true, Rootless).is_empty());
    }

    #[test]
    fn the_runner_mount_default_is_the_one_the_runner_reads() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: EnrollArgs,
        }
        let cli = Cli::parse_from([
            "t",
            "--vault-addr",
            "https://v:8200",
            "--deployment-id",
            "d",
            "--vault-ca",
            "/x",
        ]);
        assert_eq!(cli.args.runner_approle_mount, "maknae-runner-approle");
        assert_eq!(
            cli.args.runner_approle_mount,
            maknae_vault::DEFAULT_RUNNER_APPROLE_MOUNT
        );
        assert_eq!(cli.args.proxy_approle_mount, "maknae-proxy-approle");
    }

    #[test]
    fn the_member_mounts_must_all_differ() {
        let args = |runner: &str| EnrollArgs {
            runner_approle_mount: runner.to_string(),
            ..default_args()
        };
        assert!(
            check_member_mounts("maknae-egress-approle", &args("maknae-runner-approle"), &[])
                .is_ok()
        );
        for (egress, runner) in [
            ("maknae-egress-approle", "maknae-approle"),
            ("maknae-approle", "maknae-runner-approle"),
            ("same", "same"),
        ] {
            let e = check_member_mounts(egress, &args(runner), &[]).unwrap_err();
            assert!(
                matches!(e, EnrollError::InvalidVaultMount(_)),
                "{egress} {runner}: {e:?}"
            );
        }
        let agents = vec!["maknae-runner-approle".to_string()];
        assert!(check_member_mounts(
            "maknae-egress-approle",
            &args("maknae-runner-approle"),
            &agents
        )
        .is_err());
        assert!(check_member_mounts("maknae-egress-approle", &args("auth/runner"), &[]).is_err());
        let with_proxy = |proxy: &str| EnrollArgs {
            proxy_approle_mount: proxy.to_string(),
            ..default_args()
        };
        for (egress, proxy, clash) in [
            ("maknae-egress-approle", "maknae-approle", "maknaed's"),
            (
                "maknae-egress-approle",
                "maknae-runner-approle",
                "the proxy's",
            ),
            (
                "maknae-egress-approle",
                "maknae-egress-approle",
                "the proxy's",
            ),
            (
                "maknae-egress-approle",
                "/maknae-egress-approle/",
                "the proxy's",
            ),
        ] {
            let e = check_member_mounts(egress, &with_proxy(proxy), &[]).unwrap_err();
            assert!(
                matches!(&e, EnrollError::InvalidVaultMount(m) if m.contains(&format!("also {clash} AppRole mount"))),
                "{egress} {proxy}: {e:?}"
            );
        }
        let e = check_member_mounts(
            "maknae-egress-approle",
            &EnrollArgs {
                runner_approle_mount: "maknae-proxy-approle".to_string(),
                ..default_args()
            },
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(&e, EnrollError::InvalidVaultMount(m) if m.starts_with("--runner-approle-mount") && m.contains("also the proxy's AppRole mount")),
            "{e:?}"
        );
        let agents = vec!["maknae-proxy-approle".to_string()];
        let e = check_member_mounts("maknae-egress-approle", &default_args(), &agents).unwrap_err();
        assert!(
            matches!(&e, EnrollError::InvalidVaultMount(m) if m.starts_with("--proxy-approle-mount") && m.contains("also an agent's AppRole mount")),
            "{e:?}"
        );
        assert!(
            check_member_mounts("maknae-egress-approle", &with_proxy("auth/proxy"), &[]).is_err()
        );
    }

    #[test]
    fn a_member_failure_says_maknaed_is_enrolled() {
        let e = EnrollError::MintingFailed(Box::new(EnrollError::State("boom".into())));
        assert_eq!(
            e.to_string(),
            "maknaed is enrolled; enrolling the Egress Daemon, the proxy and the tool runners failed: boom"
        );
    }

    #[test]
    fn the_seal_names_are_the_names_the_shipped_units_load() {
        fn loaded(unit: &str) -> Vec<(String, String)> {
            load(unit, "LoadCredentialEncrypted=")
        }
        fn load(unit: &str, key: &str) -> Vec<(String, String)> {
            unit.lines()
                .filter_map(|l| l.trim().strip_prefix(key))
                .map(|rest| {
                    let (name, path) = rest
                        .split_once(':')
                        .expect("a LoadCredentialEncrypted= line is name:path");
                    (name.to_string(), path.to_string())
                })
                .collect()
        }
        let row = |kind| {
            artifact_table::artifact_table(Path::new("/home/op/.maknae"), false, false)
                .into_iter()
                .find(|a| a.content == kind)
                .expect("the row exists")
                .path
                .to_string_lossy()
                .into_owned()
        };
        let maknaed = loaded(include_str!("../../../../packaging/common/maknaed.service"));
        assert_eq!(
            maknaed,
            vec![
                (
                    maknae_vault::DAEMON_CREDENTIALS_DIRECTORY_CRED_NAME.to_string(),
                    row(artifact_table::ContentKind::SealedDaemonSecret)
                ),
                (
                    maknae_vault::GRAPH_KEY_CRED_NAME.to_string(),
                    row(artifact_table::ContentKind::SealedGraphKey)
                ),
            ]
        );
        let egress = loaded(include_str!(
            "../../../../packaging/common/maknae-egress.service"
        ));
        let path = |rows: Vec<artifact_table::Artifact>, kind| {
            rows.into_iter()
                .find(|a| a.content == kind)
                .expect("the row exists")
                .path
                .to_string_lossy()
                .into_owned()
        };
        assert_eq!(
            egress,
            vec![
                (
                    maknae_vault::EGRESS_SEAL_KEY_CRED_NAME.to_string(),
                    path(
                        artifact_table::first_start_rows(maknae_vault::SealPubHome::RedHat, false),
                        artifact_table::ContentKind::SealedKey(
                            artifact_table::SealedKey::EgressSeal
                        )
                    )
                ),
                (
                    maknae_vault::EGRESS_SECRET_ID_CRED_NAME.to_string(),
                    path(
                        artifact_table::minting_rows(),
                        artifact_table::ContentKind::SealedEgressSecretId
                    )
                ),
            ]
        );
        assert_eq!(
            loaded(include_str!(
                "../../../../packaging/common/maknae-proxy.service"
            )),
            vec![(
                maknae_vault::PROXY_SECRET_ID_CRED_NAME.to_string(),
                path(
                    artifact_table::proxy_rows(),
                    artifact_table::ContentKind::SealedProxySecretId
                )
            )]
        );
        for (audience, unit) in [
            (
                maknae_vault::Audience::People,
                include_str!("../../../../packaging/launch/maknae-tool-run.service"),
            ),
            (
                maknae_vault::Audience::Agents,
                include_str!("../../../../packaging/launch/maknae-tool-run-agent.service"),
            ),
        ] {
            let rows = || artifact_table::runner_rows(audience);
            assert_eq!(
                load(unit, "LoadCredential="),
                vec![(
                    maknae_vault::runner_role_id_credential(audience),
                    path(rows(), artifact_table::ContentKind::RunnerRoleId)
                )]
            );
            assert_eq!(
                loaded(unit),
                vec![(
                    maknae_vault::runner_secret_id_credential(audience),
                    path(rows(), artifact_table::ContentKind::SealedRunnerSecretId)
                )]
            );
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

    /// The mount refusal renders under its OWN identity, naming the flag —
    /// round 6 of self-review found it rendering as "cannot parse
    /// --vault-addr … as host:port" for an --approle-mount defect.
    #[test]
    fn a_mount_refusal_names_the_flag_and_never_vault_addr() {
        let why = maknae_config::mount_path_is_acceptable("auth/maknae-approle").unwrap_err();
        let m = EnrollError::InvalidVaultMount(format!("--approle-mount {why}")).to_string();
        assert!(
            m.starts_with("invalid Vault mount: --approle-mount starts with 'auth'"),
            "{m}"
        );
        assert!(!m.contains("vault-addr") && !m.contains("host:port"), "{m}");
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
    fn a_vault_addr_with_a_password_is_refused_without_echoing_it() {
        assert_eq!(
            parse_host_port("https://u:SENTINEL839@vault.example:8200"),
            None
        );
        let err = check_vault_reachable("https://u:SENTINEL839@127.0.0.1:1").unwrap_err();
        assert!(matches!(err, EnrollError::InvalidVaultAddr));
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

    // ---- insecure_plaintext_path / CA path resolution (pure) ---------------

    #[test]
    fn insecure_plaintext_path_absent_by_default() {
        let mut args = default_args();
        args.insecure_plaintext_secret = false;
        assert_eq!(insecure_plaintext_path(&args), None);
    }

    #[test]
    fn insecure_plaintext_path_present_when_opted_in() {
        let mut args = default_args();
        args.insecure_plaintext_secret = true;
        assert_eq!(
            insecure_plaintext_path(&args),
            Some(PathBuf::from("/etc/maknae/private/maknae-secret-id"))
        );
    }

    #[test]
    fn resolve_vault_ca_path_prefers_vault_ca() {
        let mut args = default_args();
        args.vault_ca = Some(PathBuf::from("/tmp/ca.crt"));
        args.ca_dir = None;
        assert_eq!(resolve_vault_ca_path(&args), PathBuf::from("/tmp/ca.crt"));
    }

    #[test]
    fn resolve_vault_ca_path_derives_from_ca_dir() {
        let mut args = default_args();
        args.vault_ca = None;
        args.ca_dir = Some(PathBuf::from("/tmp/cadir"));
        assert_eq!(
            resolve_vault_ca_path(&args),
            PathBuf::from("/tmp/cadir/vault-ca.crt")
        );
    }

    #[test]
    fn root_ca_override_path_only_set_with_ca_dir() {
        let mut args = default_args();
        args.vault_ca = Some(PathBuf::from("/tmp/ca.crt"));
        args.ca_dir = None;
        assert_eq!(root_ca_override_path(&args), None);

        args.vault_ca = None;
        args.ca_dir = Some(PathBuf::from("/tmp/cadir"));
        assert_eq!(
            root_ca_override_path(&args),
            Some(PathBuf::from("/tmp/cadir/maknae-root-ca.crt"))
        );
    }

    fn default_args() -> EnrollArgs {
        EnrollArgs {
            vault_ca: Some(PathBuf::from("/tmp/ca.crt")),
            ca_dir: None,
            vault_addr: Some("https://v.example:8200".to_string()),
            deployment_id: Some("dev-01".to_string()),
            approle_mount: maknae_vault::DEFAULT_APPROLE_MOUNT.to_string(),
            runner_approle_mount: maknae_vault::DEFAULT_RUNNER_APPROLE_MOUNT.to_string(),
            proxy_approle_mount: "maknae-proxy-approle".to_string(),
            pki_int_mount: maknae_vault::DEFAULT_PKI_INT_MOUNT.to_string(),
            userpass_mount: "maknae-userpass".to_string(),
            kv_mount: "maknae-kv".to_string(),
            user_prefix: "maknae/users".to_string(),
            plane_key: "ml-dsa-87".to_string(),
            token_file: None,
            cli_dir: None,
            rotate: false,
            rotate_seal_key: false,
            insecure_plaintext_secret: false,
            verbose: false,
            sub: None,
        }
    }

    #[test]
    fn host_required_returns_the_vault_address_and_deployment() {
        assert_eq!(
            default_args().host_required().unwrap(),
            ("https://v.example:8200", "dev-01")
        );
        let mut a = default_args();
        a.deployment_id = None;
        assert!(matches!(a.host_required(), Err(EnrollError::State(_))));
        let mut a = default_args();
        a.deployment_id = Some("Dev*".to_string());
        assert!(matches!(
            a.host_required(),
            Err(EnrollError::Vault(
                maknae_vault::VaultError::InvalidDeploymentId(_)
            ))
        ));
    }

    // ---- YAML content builders ---------------------------------------------

    #[test]
    fn the_cli_config_enroll_writes_loads_through_the_cli_loader_with_the_user_vault_layout() {
        use std::os::unix::fs::PermissionsExt;
        let text = build_cli_yaml(
            "dev-01",
            "https://v.example:8200",
            "pm",
            "corp-userpass",
            "corp-kv",
            "corp/users",
            "ml-dsa-87",
            false,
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
        assert_eq!(vc.user_auth.resolve().unwrap().mount(), "corp-userpass");
        assert_eq!(vc.kv_mount.as_deref(), Some("corp-kv"));
        assert_eq!(vc.user_prefix.as_deref(), Some("corp/users"));
        assert!(!text.contains("approle_mount"), "{text}");
    }

    #[test]
    fn the_egress_bounds_enroll_writes_parse_through_the_parser_both_daemons_use() {
        let plane = EgressPlaneFacts {
            trust_domain: "td-sentinel",
            pki_int_mount: "pki-sentinel",
            plane_key: "ml-dsa-87",
            approle_mount: "approle-sentinel",
        };
        let text =
            build_egress_bounds_yaml("https://v.example:8200", &plane, "corp-kv", "corp/users");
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
                vault_addr: "https://v.example:8200".to_string(),
            }
        );
    }

    fn proxy_plane() -> EgressPlaneFacts<'static> {
        EgressPlaneFacts {
            trust_domain: "td-sentinel",
            pki_int_mount: "pki-sentinel",
            plane_key: "ml-dsa-87",
            approle_mount: "proxy-approle-sentinel",
        }
    }

    #[test]
    fn the_proxy_plane_file_round_trips_through_its_parser() {
        let text = build_proxy_plane_yaml("https://v.example:8200", &proxy_plane());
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
        let (rows, contents) = proxy_files(
            "https://v.example:8200",
            &proxy_plane(),
            b"VAULT-CA-SENTINEL",
            "ROOT-CA-SENTINEL",
            "INT-CA-SENTINEL",
        );
        let names: Vec<_> = rows.iter().map(|a| a.path.clone()).collect();
        assert_eq!(
            names,
            [
                "/etc/maknae/proxy",
                "/etc/maknae/proxy/plane.yaml",
                "/etc/maknae/proxy/vault-ca.crt",
                "/etc/maknae/proxy/maknae-root-ca.crt",
                "/etc/maknae/proxy/maknae-int-ca.crt",
            ]
            .map(PathBuf::from)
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
        for (name, want) in [
            ("vault-ca.crt", "VAULT-CA-SENTINEL"),
            ("maknae-root-ca.crt", "ROOT-CA-SENTINEL"),
            ("maknae-int-ca.crt", "INT-CA-SENTINEL"),
        ] {
            assert_eq!(std::fs::read_to_string(dir.join(name)).unwrap(), want);
            assert_eq!(mode(&dir.join(name)), 0o640, "{name}");
        }
        let plane_file = dir.join(maknae_config::PROXY_PLANE_FILE);
        assert_eq!(
            std::fs::read_to_string(&plane_file).unwrap(),
            build_proxy_plane_yaml("https://v.example:8200", &proxy_plane())
        );
        assert_eq!(mode(&plane_file), 0o640);
        assert!(!dir.join("role-id").exists());
        for macos in [false, true] {
            let table = artifact_table::artifact_table(Path::new("/home/op/.maknae"), macos, false);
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
            refused(|a| a.userpass_mount = "auth/maknae-userpass".into())
                .starts_with("--userpass-mount")
        );
        assert!(refused(|a| a.userpass_mount = "maknae userpass".into())
            .starts_with("--userpass-mount"));
        assert!(refused(|a| a.kv_mount = "maknae-kv/data".into()).starts_with("--kv-mount"));
        assert!(refused(|a| a.plane_key = "p256".into()).starts_with("--plane-key `p256`"));
        assert!(refused(|a| a.plane_key = "p384".into()).starts_with("--plane-key `p384`"));
        assert_eq!(
            refused(|a| a.plane_key = "ecdsa-p384-sha384".into()),
            "--plane-key `ecdsa-p384-sha384` is not one of ml-dsa-87"
        );
        assert_eq!(
            refused(|a| a.plane_key = "ecdsa-p521-sha512".into()),
            "--plane-key `ecdsa-p521-sha512` is not one of ml-dsa-87"
        );
        assert!(refused(|a| a.user_prefix = "/maknae/users".into()).starts_with("--user-prefix"));
        assert!(refused(|a| a.user_prefix = "maknae/../users".into()).starts_with("--user-prefix"));
        assert!(
            refused(|a| a.user_prefix = "a".repeat(maknae_config::MAX_KEY_PREFIX_BYTES + 1))
                .starts_with("--user-prefix")
        );
        assert_eq!(
            refused(|a| a.kv_mount = "maknae#kv".into()),
            "--kv-mount must use only ASCII letters, digits, '.', '_', '/' and '-' (the Vault URL path alphabet)"
        );
        assert!(refused(|a| a.kv_mount = "maknae?kv".into()).starts_with("--kv-mount"));
        assert!(refused(|a| a.kv_mount = "maknae%2Fkv".into()).starts_with("--kv-mount"));
        assert!(refused(|a| a.user_prefix = "maknae/us#ers".into()).starts_with("--user-prefix"));
        assert!(refused(|a| a.user_prefix = "maknae/users?x=1".into()).starts_with("--user-prefix"));
        assert!(refused(|a| a.user_prefix = "maknae/%75sers".into()).starts_with("--user-prefix"));
        assert!(refused(|a| a.user_prefix = "maknae/my users".into()).starts_with("--user-prefix"));
    }

    #[test]
    fn build_daemon_yaml_includes_transport_only_on_macos() {
        let op = Operator {
            uid: 1000,
            gid: 1000,
            name: "ops".to_string(),
            home: PathBuf::from("/home/ops"),
        };
        let linux = build_daemon_yaml(
            "dev-01",
            "https://v.example:8200",
            "am",
            "rm",
            "pm",
            "corp-userpass",
            None,
            "/var/log/maknae/audit.jsonl",
            false,
            true,
            None,
            &op,
            "ml-dsa-87",
        );
        assert!(!linux.contains("transport"));
        assert!(linux.contains("plane_key: ml-dsa-87"), "{linux}");
        assert!(linux.contains("runner_approle_path: rm"), "{linux}");

        let macos = build_daemon_yaml(
            "dev-01",
            "https://v.example:8200",
            "am",
            "rm",
            "pm",
            "corp-userpass",
            None,
            "/var/log/maknae/audit.jsonl",
            true,
            false,
            Some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
            &op,
            "ml-dsa-87",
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
        build_daemon_yaml(
            "dev-01",
            "https://v.example:8200",
            "am",
            "rm",
            "pm",
            "corp-userpass",
            None,
            "/var/log/maknae/audit.jsonl",
            macos,
            !macos,
            macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
            &op,
            "ml-dsa-87",
        )
    }

    #[cfg(unix)]
    #[test]
    fn an_enrolled_daemon_config_loads_and_every_section_validates() {
        use std::os::unix::fs::PermissionsExt;
        for macos in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "maknae-enroll-boots-{}-{macos}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let file = dir.join("maknae.yaml");
            std::fs::write(&file, enrolled_daemon_yaml(macos)).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
            let specs: Vec<maknae_config::SectionSpec> = maknae_config::DAEMON_SECTIONS
                .iter()
                .map(|name| maknae_config::SectionSpec {
                    name: (*name).to_string(),
                    required: false,
                })
                .collect();
            let doc = maknae_config::load_config(&dir, &specs).unwrap();
            let section = |name: &str| doc.section(name);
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
            maknae_vault::vault_config_from_document(&doc).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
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
            build_daemon_yaml(
                "dev-01",
                "https://v.example:8200",
                "am",
                "rm",
                "pm",
                "corp-userpass",
                None,
                "/var/log/maknae/audit.jsonl",
                macos,
                userdb,
                macos.then_some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
                &op,
                "ml-dsa-87",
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
        let daemon = socket(build_daemon_yaml(
            "dev-01",
            "https://v.example:8200",
            "am",
            "rm",
            "pm",
            "corp-userpass",
            None,
            "/var/log/maknae/audit.jsonl",
            true,
            false,
            Some(maknae_config::MACOS_DAEMON_SOCKET_PATH),
            &op,
            "ml-dsa-87",
        ));
        let cli = |macos| {
            socket(build_cli_yaml(
                "dev-01",
                "https://v.example:8200",
                "pm",
                "maknae-userpass",
                "maknae-kv",
                "maknae/users",
                "ml-dsa-87",
                macos,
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
        let text = build_daemon_yaml(
            "dev-01",
            "https://v.example:8200",
            "am",
            "rm",
            "pm",
            "corp-userpass",
            None,
            "/var/log/maknae/audit.jsonl",
            false,
            true,
            None,
            &op,
            "ml-dsa-87",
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
        let vault = section(&v, "vault").expect("vault section present");
        let user_auth = maknae_vault::user_auth_from_value(section(vault, "user_auth")).unwrap();
        assert_eq!(user_auth.mount(), "corp-userpass");
        assert_eq!(
            audit.jsonl_path,
            PathBuf::from("/var/log/maknae/audit.jsonl")
        );
    }

    #[test]
    fn build_enroll_state_yaml_round_trips_accessors() {
        let text = build_enroll_state_yaml(
            1_700_000_000,
            "maknae-approle",
            &[
                ("maknaed".to_string(), "acc-1".to_string()),
                ("maknae".to_string(), "acc-2".to_string()),
                ("maknae-egress".to_string(), "acc-3".to_string()),
            ],
        );
        let parsed = parse_state_accessors(&text).unwrap();
        assert_eq!(
            parsed,
            vec![
                ("maknaed".to_string(), "acc-1".to_string()),
                ("maknae".to_string(), "acc-2".to_string()),
                ("maknae-egress".to_string(), "acc-3".to_string()),
            ]
        );
    }

    #[test]
    fn parse_state_accessors_rejects_missing_key() {
        assert!(parse_state_accessors("approle_mount: x\n").is_err());
    }

    #[test]
    fn parse_state_accessors_rejects_malformed_entry() {
        assert!(parse_state_accessors("accessors:\n  - role: maknaed\n").is_err());
    }

    #[test]
    fn macos_seals_to_the_keychain_and_linux_to_the_tpm() {
        assert_eq!(posture_mechanism(true), "keychain");
        assert_eq!(posture_mechanism(false), "tpm2");
    }

    #[test]
    fn the_posture_marker_carries_its_arguments_and_the_seal_time() {
        let text = build_posture_yaml(1_700_000_123, "keychain", "/etc/maknae/private/x.keychain");
        let marker =
            maknae_config::PostureMarker::from_value(&maknae_config::load_str(&text).unwrap())
                .expect("enroll writes a marker the daemon parses");
        assert_eq!(marker.mechanism, "keychain");
        assert_eq!(marker.target, "/etc/maknae/private/x.keychain");
        assert_eq!(marker.timestamp, "1700000123");
    }

    #[test]
    fn the_enroll_state_carries_the_enrollment_time() {
        let text = build_enroll_state_yaml(1_700_000_456, "maknae-approle", &[]);
        assert!(text.contains("enrolled_at_unix: 1700000456"), "{text}");
    }

    #[test]
    fn the_clock_is_read_before_any_vault_step() {
        let src = include_str!("mod.rs");
        let body = &src[src.find("async fn enroll_inner(").unwrap()..];
        let clock = body.find("enroll_clock(maknae_io::now_unix())?;").unwrap();
        for later in [
            "bindings_owners()",
            "check_vault_reachable(",
            "member_plan(args",
        ] {
            assert!(clock < body.find(later).unwrap(), "{later}");
        }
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
            Err(EnrollError::InvalidVaultAddr)
        ));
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
    fn the_recorded_member_mounts_are_checked_before_any_vault_step_on_the_files_enrolled() {
        let src = include_str!("mod.rs");
        let plan = &src[src.find("fn member_plan(").unwrap()..];
        let plan = &plan[..plan.find("\n}\n").unwrap()];
        assert!(plan.contains(
            "check_planned_mounts(\n        files,\n        yaml.mount(),\n        &args.proxy_approle_mount,\n        &runners,\n        &args.runner_approle_mount,"
        ));
        let body = &src[src.find("async fn enroll_inner(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let plan_at = body
            .find("member_plan(args, macos, &member_files)")
            .unwrap();
        assert!(plan_at < body.find("OperatorClient::new(").unwrap());
        assert!(body[plan_at..].contains("&member_files,\n                &agent_access::Host,"));
        assert_eq!(body.matches("MintingFiles::host(").count(), 1);
    }

    #[test]
    fn the_macos_preflight_release_checks_every_planned_binary_after_the_plan() {
        let src = include_str!("mod.rs");
        let body = &src[src.find("async fn enroll_inner(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let check = body
            .find("egress_minting::release_binaries(&runners)")
            .unwrap();
        assert!(
            body.find("member_plan(args, macos, &member_files)")
                .unwrap()
                < check
        );
        assert!(check < body.find("intake_token(").unwrap());
        assert_eq!(body.matches("verify_release(").count(), 1);
        assert!(body.contains("verify_release(bin, identifier, &team)"));
    }

    #[test]
    fn a_loaded_member_job_gets_a_line_naming_it_and_its_restart() {
        let jobs = vec![(
            egress_minting::Member::Proxy,
            "launchctl kickstart -k system/io.maknae.maknae-proxy".to_string(),
        )];
        for locale in [Locale::EnUs, Locale::KoKr] {
            let lines: Vec<String> = restart_lines(locale, jobs.clone()).collect();
            assert_eq!(lines.len(), 1);
            assert!(lines[0].contains("the proxy"), "{}", lines[0]);
            assert!(
                lines[0].contains("`sudo launchctl kickstart -k system/io.maknae.maknae-proxy`"),
                "{}",
                lines[0]
            );
        }
        assert_eq!(restart_lines(Locale::EnUs, Vec::new()).count(), 0);
    }

    #[test]
    fn the_vault_port_is_labeled_before_the_reach_probe() {
        let src = include_str!("mod.rs");
        let body = &src[src.find("async fn enroll_inner(").unwrap()..];
        let label = body.find("label_vault_port(").unwrap();
        assert!(label < body.find("check_vault_reachable(").unwrap());
        assert!(body[..label].find("vault_addr").is_some());
    }

    #[test]
    fn a_clock_before_the_epoch_refuses_enrollment() {
        let clock = "the system clock reads before 1970".to_string();
        assert!(
            matches!(enroll_clock(Err(clock.clone())), Err(EnrollError::Clock(m)) if m == clock)
        );
        assert!(matches!(enroll_clock(Ok(7)), Ok(7)));
    }

    // ---- round-1 review Important #2: rotate destroys against the RECORDED
    // mount, not whatever --approle-mount the current invocation passed ----

    #[test]
    fn parse_state_mount_round_trips() {
        let text = build_enroll_state_yaml(1_700_000_000, "maknae-approle", &[]);
        assert_eq!(parse_state_mount(&text).unwrap(), "maknae-approle");
    }

    #[test]
    fn parse_state_mount_returns_the_stored_mount_even_when_current_args_differ() {
        // Pins the actual bug: enroll-state.yaml was minted under "old-approle";
        // the CURRENT invocation's --approle-mount is "new-approle" (an operator
        // who changed the flag between enrollments). The rotate destroy must
        // target "old-approle" — what parse_state_mount returns — never
        // whatever `args.approle_mount` happens to be right now.
        let text = build_enroll_state_yaml(
            1_700_000_000,
            "old-approle",
            &[("maknaed".to_string(), "acc-1".to_string())],
        );
        let recorded_mount = parse_state_mount(&text).unwrap();
        let current_args_mount = "new-approle";
        assert_eq!(recorded_mount, "old-approle");
        assert_ne!(recorded_mount, current_args_mount);
    }

    #[test]
    fn parse_state_mount_rejects_missing_key() {
        assert!(parse_state_mount("accessors: []\n").is_err());
    }

    #[test]
    fn parse_state_mount_rejects_non_map_document() {
        assert!(parse_state_mount("- just\n- a\n- list\n").is_err());
    }

    #[test]
    fn parse_state_mount_rejects_wrong_type() {
        assert!(parse_state_mount("approle_mount: 1\naccessors: []\n").is_err());
    }

    // ---- round-1 review Important #1: rotate's pre-mint destroy is FATAL --
    //
    // The full flow (a live Vault destroy_accessor call actually failing mid-
    // rotate, then asserting enroll returns Err AND enroll-state.yaml still
    // holds the OLD accessors on disk) needs a live Vault — `OperatorClient`
    // wraps a real `vaultrs::VaultClient` with no injectable transport, and
    // this crate has no mock-Vault harness (T3, per the task brief: the live
    // enroll flow is exercised manually, not in CI). What IS provable without
    // a network call: `VaultClient::new` (verified against vaultrs 0.8.0's
    // vendored source) reads+parses the CA file but makes NO request, so a
    // real `OperatorClient` can be built here to exercise
    // `destroy_previous_accessors_or_abort`'s structure for real. The
    // `records.is_empty()` short-circuit is the one branch reachable without
    // ever calling into Vault — proven below. The failure branch's fatality
    // (`Err(RotateDestroyFailed)`, propagated by `?` in `enroll_inner` BEFORE
    // any mint/state-file overwrite — see the `?` on the call in
    // `enroll_inner`, and `destroy_and_report`'s doc comment contrasting the
    // two fatality contracts) is a live-run assertion, documented in the
    // task report's manual live-run procedure.
    //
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

    fn fixture_operator_client(tag: &str) -> maknae_vault::OperatorClient {
        operator_client_at(tag, "https://vault.invalid.example:8200")
    }

    pub(super) fn operator_client_at(tag: &str, addr: &str) -> maknae_vault::OperatorClient {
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
            addr,
            &ca_path,
            MaknaeSecret::new(Zeroizing::new("test-token".to_string())).unwrap(),
        )
        .expect("OperatorClient::new performs no network I/O — settings-only");
        let _ = std::fs::remove_file(&ca_path);
        client
    }

    #[test]
    fn rotate_cleanup_reports_the_previous_enrollment_not_a_failure() {
        for (locale, failed) in [
            (Locale::EnUs, "Enrollment failed"),
            (Locale::KoKr, "등록에 실패했어요"),
        ] {
            assert!(msg(locale, MsgId::EnrollRollbackDestroyed).contains(failed));
            let rotate = msg(locale, ROTATE_CLEANUP_DONE);
            assert!(!rotate.contains(failed), "{locale:?}: {rotate}");
        }
        let src = include_str!("mod.rs");
        let start = src
            .find("async fn destroy_previous_accessors_or_abort(")
            .expect("the rotate cleanup exists");
        let body = &src[start..start + src[start..].find("\n}\n").expect("its body ends")];
        assert!(body.contains("msg(locale, ROTATE_CLEANUP_DONE)"));
        assert!(!body.contains("EnrollRollbackDestroyed"));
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

    #[tokio::test]
    async fn rotate_destroy_is_a_noop_when_nothing_was_recorded() {
        // A fresh enroll (no prior enroll-state.yaml) or a state file that
        // somehow recorded zero accessors: nothing to destroy, so this must
        // resolve WITHOUT calling into Vault at all (there is no live Vault
        // in this test) and WITHOUT treating "nothing to do" as a failure.
        let client = fixture_operator_client("empty");
        let result =
            destroy_previous_accessors_or_abort(&client, "maknae-approle", &[], Locale::EnUs).await;
        assert!(result.is_ok());
    }

    #[test]
    fn an_old_enroll_state_keeps_only_the_maknaed_accessor_for_destruction() {
        let old = build_enroll_state_yaml(
            1_700_000_000,
            "maknae-approle",
            &[
                ("maknaed".to_string(), "acc-1".to_string()),
                ("maknae".to_string(), "acc-2".to_string()),
                ("maknae-egress".to_string(), "acc-3".to_string()),
            ],
        );
        assert_eq!(
            vault_ops::still_provisioned(&parse_state_accessors(&old).unwrap()),
            vec![("maknaed".to_string(), "acc-1".to_string())]
        );
    }

    #[tokio::test]
    async fn rotate_skips_a_previous_enrollments_removed_roles_without_calling_vault() {
        let client = fixture_operator_client("removed-roles");
        let previous = parse_state_accessors(&build_enroll_state_yaml(
            1_700_000_000,
            "maknae-approle",
            &[
                ("maknae".to_string(), "acc-2".to_string()),
                ("maknae-egress".to_string(), "acc-3".to_string()),
            ],
        ))
        .unwrap();
        let result =
            destroy_previous_accessors_or_abort(&client, "maknae-approle", &previous, Locale::EnUs)
                .await;
        assert!(result.is_ok(), "{result:?}");
    }

    // ---- ProvisionJob round trip --------------------------------------------

    #[test]
    fn provision_job_round_trips_through_yaml_and_carries_no_credential() {
        let job = ProvisionJob {
            cli_dir: PathBuf::from("/home/ops/.maknae"),
            macos: true,
            insecure_plaintext: false,
            deployment_id: "dev-01".to_string(),
            vault_addr: "https://v.example:8200".to_string(),
            pki_int_mount: "maknae-pki-int".to_string(),
            userpass_mount: "corp-userpass".to_string(),
            kv_mount: "corp-kv".to_string(),
            user_prefix: "corp/users".to_string(),
            plane_key: "ml-dsa-87".to_string(),
            vault_ca_pem: "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n".to_string(),
            root_ca_pem: "-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n".to_string(),
            int_ca_pem: "-----BEGIN CERTIFICATE-----\nC\n-----END CERTIFICATE-----\n".to_string(),
        };
        let text = job.to_yaml();
        assert_eq!(ProvisionJob::from_yaml(&text).unwrap(), job);
        assert!(
            !text.contains("secret_id") && !text.contains("role_id") && !text.contains("approle"),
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
        let pem = maknae_seal::SealPrivateKey::generate()
            .unwrap()
            .public_key()
            .to_pem();
        std::fs::write(&p, &pem).unwrap();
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
            "not a P-384 SPKI PEM: {garbage:?}"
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
                let digest = maknae_crypto::sha256;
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
        fn bindings_are_written_only_after_every_step_that_can_still_fail_and_roll_back() {
            let src = include_str!("mod.rs");
            let body = &src[src.find("async fn finish_enrollment(").unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            let write = body.find("write_bindings(").unwrap();
            for earlier in [
                "write_artifacts(",
                "seal_linux(",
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
        assert_eq!(run_enroll(cli.args).await, ExitCode::FAILURE);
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
