//! The control-plane members' AppRole logins (#168, #874, #875, ADR-0038). Enroll writes the
//! Egress Daemon's role id and `minting.yaml` vault section, the proxy's role id, and for each tool
//! runner of a rootful host its role id, and keeps a SecretID of each in custody. Linux seals it
//! for the unit's credentials; macOS keeps the Egress Daemon's and the proxy's in the System
//! keychain.
#![cfg_attr(target_os = "macos", allow(dead_code))]
use super::agent::{dedup, io_error, is_not_found, AgentState};
use super::agent_access::Run;
use super::artifact_table::{self, Artifact, ContentKind};
use super::artifact_write::{self, OwnerResolver};
use super::secret_slot::{self, SecretSlot};
use super::EnrollError;
use maknae_config::MintingConfig;
use maknae_io::program::Program;
use maknae_io::{AnchorRequired, FileOwner, MaknaeSecret, Mode, StrategyPref, TargetRequired};
use maknae_vault::Audience;
use std::path::{Path, PathBuf};

pub(crate) const ROLE: &str = "maknae-egress";
pub(crate) const UNIT: &str = "maknae-egress.service";
pub(crate) const DEFAULT_MOUNT: &str = "maknae-egress-approle";
pub(crate) const PROXY_ROLE: &str = "maknae-proxy";
pub(crate) const PROXY_UNIT: &str = "maknae-proxy.service";
pub(crate) const DEFAULT_PROXY_MOUNT: &str = "maknae-proxy-approle";
const SMALL_FILE: u64 = 64 * 1024;

pub(crate) trait MintingOps {
    async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError>;
    async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError>;
    async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError>;
    async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError>;
    /// `false` when Vault has no such mount or role.
    async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError>;
    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Member {
    Egress,
    Proxy,
    Runner(Audience),
}

impl Member {
    pub(crate) fn role(self) -> String {
        match self {
            Member::Egress => ROLE.to_string(),
            Member::Proxy => PROXY_ROLE.to_string(),
            Member::Runner(audience) => format!("maknae-tool-run-{}", audience.as_str()),
        }
    }

    pub(crate) fn label(self) -> String {
        match self {
            Member::Egress => "the Egress Daemon".to_string(),
            Member::Proxy => "the proxy".to_string(),
            Member::Runner(audience) => format!("the {} tool runner", audience.as_str()),
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Member::Egress => UNIT,
            Member::Proxy => PROXY_UNIT,
            Member::Runner(Audience::People) => "maknae-tool-run.service",
            Member::Runner(Audience::Agents) => "maknae-tool-run-agent.service",
        }
    }

    fn rows(self) -> Vec<Artifact> {
        match self {
            Member::Egress => artifact_table::minting_rows(),
            Member::Proxy => artifact_table::proxy_rows(),
            Member::Runner(audience) => artifact_table::runner_rows(audience),
        }
    }

    fn role_id_kind(self) -> ContentKind {
        match self {
            Member::Egress => ContentKind::MintRoleId,
            Member::Proxy => ContentKind::ProxyRoleId,
            Member::Runner(_) => ContentKind::RunnerRoleId,
        }
    }

    fn sealed_kind(self) -> ContentKind {
        match self {
            Member::Egress => ContentKind::SealedEgressSecretId,
            Member::Proxy => ContentKind::SealedProxySecretId,
            Member::Runner(_) => ContentKind::SealedRunnerSecretId,
        }
    }

    fn credential_name(self) -> String {
        match self {
            Member::Egress => maknae_vault::EGRESS_SECRET_ID_CRED_NAME.to_string(),
            Member::Proxy => maknae_vault::PROXY_SECRET_ID_CRED_NAME.to_string(),
            Member::Runner(audience) => maknae_vault::runner_secret_id_credential(audience),
        }
    }
}

fn row(member: Member, kind: ContentKind) -> Artifact {
    member
        .rows()
        .into_iter()
        .find(|a| a.content == kind)
        .expect("a member's rows carry one row of each kind")
}

fn leaf(a: &Artifact) -> PathBuf {
    PathBuf::from(a.path.file_name().expect("a row path has a file name"))
}

fn parent(member: Member, kind: ContentKind) -> PathBuf {
    row(member, kind)
        .path
        .parent()
        .expect("a row path has a parent")
        .to_path_buf()
}

pub(crate) fn minting_path() -> PathBuf {
    parent(Member::Egress, ContentKind::MintRoleId).join(maknae_config::MINTING_FILE)
}

/// What `egress/minting.yaml` holds. Enroll adds the `vault` section when it is missing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MintingYaml {
    Absent,
    NoVault,
    Vault(MintingConfig),
}

impl MintingYaml {
    pub(crate) fn mount(&self) -> &str {
        match self {
            MintingYaml::Vault(config) => &config.vault.approle_mount,
            MintingYaml::Absent | MintingYaml::NoVault => DEFAULT_MOUNT,
        }
    }

    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn mints(&self) -> bool {
        matches!(self, MintingYaml::Vault(c) if !c.github_apps.is_empty())
    }
}

pub(crate) fn load(path: &Path) -> Result<MintingYaml, EnrollError> {
    maknae_config::load_minting(path)
        .map(classify)
        .map_err(|e| EnrollError::MintingConfig {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })
}

fn classify(file: Option<maknae_config::MintingFile>) -> MintingYaml {
    match file {
        None => MintingYaml::Absent,
        Some(f) => match f.into_minting() {
            Some(config) => MintingYaml::Vault(config),
            None => MintingYaml::NoVault,
        },
    }
}

/// Every member logs in on a mount of its own: not maknaed's, not an agent's, not another member's.
pub(crate) fn check_mount(
    what: &str,
    mount: &str,
    others: &[(&str, &str)],
    agent_mounts: &[String],
) -> Result<(), EnrollError> {
    let same = |other: &str| mount.trim_matches('/') == other.trim_matches('/');
    if let Some((name, _)) = others.iter().find(|(_, m)| same(m)) {
        return Err(EnrollError::InvalidVaultMount(format!(
            "{what} {mount} is also {name}'s AppRole mount; each login class uses a mount of its own"
        )));
    }
    if agent_mounts.iter().any(|m| same(m)) {
        return Err(EnrollError::InvalidVaultMount(format!(
            "{what} {mount} is also an agent's AppRole mount; each login class uses a mount of its own"
        )));
    }
    super::agent::check_mount(what, mount)
}

/// Where this host keeps the members' artifacts; `root` owns every one, and the Egress Daemon's
/// and the proxy's role ids are readable by `egress_group` and `proxy_group`.
pub(crate) struct MintingFiles {
    pub egress: PathBuf,
    pub proxy: PathBuf,
    pub private: PathBuf,
    /// The systemd unit directory; `None` where no unit runs the Egress Daemon (macOS).
    pub units: Option<PathBuf>,
    pub egress_custody: ContentKind,
    pub proxy_custody: ContentKind,
    pub root: FileOwner,
    pub egress_group: u32,
    pub proxy_group: u32,
}

/// Where systemd keeps the Egress Daemon's unit (not on macOS), and what holds its SecretID:
/// the sealed credential on Linux, the keychain pointer on macOS.
fn host_layout(macos: bool) -> (Option<PathBuf>, ContentKind) {
    if macos {
        (None, ContentKind::EgressSecretIdPointer)
    } else {
        (
            Some(PathBuf::from(super::agent_unit::UNIT_DIR)),
            ContentKind::SealedEgressSecretId,
        )
    }
}

/// What holds the proxy's SecretID: the sealed credential on Linux, the keychain pointer on macOS.
fn proxy_custody(macos: bool) -> ContentKind {
    if macos {
        ContentKind::ProxySecretIdPointer
    } else {
        ContentKind::SealedProxySecretId
    }
}

impl MintingFiles {
    pub(crate) fn host(
        resolver: &artifact_write::RealOwnerResolver,
    ) -> Result<MintingFiles, EnrollError> {
        let group = |owner, name: &str| match resolver.resolve(owner)? {
            (_, Some(gid)) => Ok(gid.as_raw()),
            (_, None) => Err(EnrollError::Owner(format!("no {name} group"))),
        };
        let egress_group = group(
            artifact_table::Owner::RootMaknaeEgressGroup,
            "_maknae-egress",
        )?;
        let proxy_group = group(artifact_table::Owner::RootMaknaeProxyGroup, "_maknae-proxy")?;
        let macos = cfg!(target_os = "macos");
        let (units, egress_custody) = host_layout(macos);
        Ok(MintingFiles {
            egress: parent(Member::Egress, ContentKind::MintRoleId),
            proxy: parent(Member::Proxy, ContentKind::ProxyRoleId),
            private: parent(Member::Egress, ContentKind::SealedEgressSecretId),
            units,
            egress_custody,
            proxy_custody: proxy_custody(macos),
            root: FileOwner { uid: 0, gid: 0 },
            egress_group,
            proxy_group,
        })
    }

    pub(crate) fn custody_path(&self, member: Member) -> PathBuf {
        let kind = match member {
            Member::Egress => self.egress_custody.clone(),
            Member::Proxy => self.proxy_custody.clone(),
            Member::Runner(_) => ContentKind::SealedRunnerSecretId,
        };
        self.login_dir(member, &kind)
            .0
            .join(leaf(&row(member, kind)))
    }

    /// The directory a login file lives in, and the mode bits its anchor must not carry: the
    /// Egress Daemon's and the proxy's role id and keychain pointer sit in their own directory,
    /// everything else in `private/`.
    fn login_dir(&self, member: Member, kind: &ContentKind) -> (&PathBuf, u32) {
        match (member, kind) {
            (Member::Egress, ContentKind::MintRoleId | ContentKind::EgressSecretIdPointer) => {
                (&self.egress, 0o022)
            }
            (Member::Proxy, ContentKind::ProxyRoleId | ContentKind::ProxySecretIdPointer) => {
                (&self.proxy, 0o022)
            }
            _ => (&self.private, 0o027),
        }
    }

    /// Held from the state read through retirement, so two enrolls never each
    /// retire the SecretID the other just installed.
    fn lock_slot(&self) -> Result<Option<maknae_io::AnchorLock>, EnrollError> {
        let Some(private) = self.anchor(&self.private, 0o027)? else {
            return Ok(None);
        };
        private.try_lock_exclusive().map(Some).map_err(|e| match e {
            maknae_io::IoError::Locked { .. } => EnrollError::State(
                "another maknae enroll is running; the members' SecretIDs are left as they were"
                    .to_string(),
            ),
            e => io_error(&self.private, e),
        })
    }

    fn state_path(&self, member: Member) -> PathBuf {
        self.private
            .join(leaf(&row(member, ContentKind::EnrollState)))
    }

    fn anchor(&self, dir: &Path, mode_mask: u32) -> Result<Option<maknae_io::Anchor>, EnrollError> {
        let required = AnchorRequired {
            owner: Some(self.root.uid),
            mode_mask: Some(mode_mask),
        };
        match maknae_io::open_anchor(dir, required, StrategyPref::Auto) {
            Ok(a) => Ok(Some(a)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(io_error(dir, e)),
        }
    }

    fn remove_stale_drop_in(&self, units: &Path) -> Result<bool, EnrollError> {
        let Some(anchor) = self.anchor(units, 0o022)? else {
            return Ok(false);
        };
        let dir = format!("{UNIT}.d");
        let rel = Path::new(&dir).join(STALE_DROP_IN);
        let removed = match anchor.remove(&rel, None) {
            Ok(o) => o.value,
            Err(e) if is_not_found(&e) => false,
            Err(e) => return Err(io_error(&units.join(&rel), e)),
        };
        anchor
            .remove_empty_dir(std::ffi::OsStr::new(&dir))
            .map_err(|e| io_error(&units.join(&dir), e))?;
        Ok(removed)
    }

    fn existing(&self, dir: &Path, mode_mask: u32) -> Result<maknae_io::Anchor, EnrollError> {
        self.anchor(dir, mode_mask)?
            .ok_or_else(|| EnrollError::State(format!("{} does not exist", dir.display())))
    }

    fn read_state(&self, member: Member) -> Result<AgentState, EnrollError> {
        let Some(anchor) = self.anchor(&self.private, 0o027)? else {
            return Ok(AgentState::default());
        };
        let target = TargetRequired {
            owner: Some(self.root.uid),
            mode_mask: Some(0o077),
            nlink_exactly_one: true,
            regular_file: true,
            max_bytes: Some(SMALL_FILE),
        };
        let path = self.state_path(member);
        match anchor.read(&leaf(&row(member, ContentKind::EnrollState)), None, target) {
            Ok(out) => std::str::from_utf8(&out.value)
                .map_err(|_| EnrollError::State(format!("{} is not UTF-8", path.display())))
                .and_then(AgentState::parse)
                .map_err(|e| EnrollError::State(format!("{}: {e}", path.display()))),
            Err(e) if is_not_found(&e) => Ok(AgentState::default()),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// Whether the member's state file or any login file is on disk.
    fn has_footprint(&self, member: Member) -> Result<bool, EnrollError> {
        for kind in [
            ContentKind::EnrollState,
            member.sealed_kind(),
            member.role_id_kind(),
        ] {
            let (dir, mask) = self.login_dir(member, &kind);
            let Some(anchor) = self.anchor(dir, mask)? else {
                continue;
            };
            let name = leaf(&row(member, kind));
            match anchor.entry_identity(name.as_os_str()) {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(true),
                Err(e) => return Err(io_error(&dir.join(&name), e)),
            }
        }
        Ok(false)
    }

    /// `Ok(false)` when there was nothing to remove.
    fn remove_in(&self, dir: &Path, mode_mask: u32, file: &Path) -> Result<bool, EnrollError> {
        let Some(anchor) = self.anchor(dir, mode_mask)? else {
            return Ok(false);
        };
        match anchor.remove(file, None) {
            Ok(out) => Ok(out.value),
            Err(e) if is_not_found(&e) => Ok(false),
            Err(e) => Err(io_error(&dir.join(file), e)),
        }
    }

    fn remove_state(&self, member: Member) -> Result<(), EnrollError> {
        self.remove_in(
            &self.private,
            0o027,
            &leaf(&row(member, ContentKind::EnrollState)),
        )
        .map(drop)
    }

    /// Removes a runner's role id and credential; `true` when either existed.
    fn remove_login(&self, member: Member) -> Result<bool, EnrollError> {
        let mut removed = false;
        for kind in [member.sealed_kind(), member.role_id_kind()] {
            let (dir, mask) = self.login_dir(member, &kind);
            removed |= self.remove_in(dir, mask, &leaf(&row(member, kind)))?;
        }
        Ok(removed)
    }

    fn write_state(&self, member: Member, state: &AgentState) -> Result<(), EnrollError> {
        let r = row(member, ContentKind::EnrollState);
        self.existing(&self.private, 0o027)?
            .publish_owned(
                &leaf(&r),
                None,
                state.to_yaml().as_bytes(),
                Mode(r.mode),
                self.root,
            )
            .map(drop)
            .map_err(|e| io_error(&self.state_path(member), e))
    }

    fn write_role_id(&self, member: Member, role_id: &str) -> Result<(), EnrollError> {
        let kind = member.role_id_kind();
        let (dir, mask) = self.login_dir(member, &kind);
        let r = row(member, kind);
        let owner = match member {
            Member::Egress => FileOwner {
                uid: self.root.uid,
                gid: self.egress_group,
            },
            Member::Proxy => FileOwner {
                uid: self.root.uid,
                gid: self.proxy_group,
            },
            Member::Runner(_) => self.root,
        };
        let path = dir.join(leaf(&r));
        self.existing(dir, mask)?
            .publish_owned(&leaf(&r), None, role_id.as_bytes(), Mode(r.mode), owner)
            .map_err(|e| io_error(&path, e))?;
        artifact_write::RELABEL.restorecon(&path);
        Ok(())
    }

    /// Adds the `vault` section to `minting.yaml` when it has none; every other byte stays.
    pub(crate) fn write_vault_section(&self, yaml: &MintingYaml) -> Result<(), EnrollError> {
        let name = PathBuf::from(maknae_config::MINTING_FILE);
        let path = self.egress.join(&name);
        let section = format!("vault:\n  approle_mount: {DEFAULT_MOUNT}\n");
        let anchor = self.existing(&self.egress, 0o022)?;
        let text = match yaml {
            MintingYaml::Vault(_) => return Ok(()),
            MintingYaml::Absent => section,
            MintingYaml::NoVault => {
                let target = TargetRequired {
                    owner: Some(self.root.uid),
                    mode_mask: Some(0o137),
                    nlink_exactly_one: false,
                    regular_file: true,
                    max_bytes: Some(SMALL_FILE),
                };
                let out = anchor
                    .read(&name, None, target)
                    .map_err(|e| io_error(&path, e))?;
                let mut text = String::from_utf8(out.value.to_vec())
                    .map_err(|_| EnrollError::State(format!("{} is not UTF-8", path.display())))?;
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                text + &section
            }
        };
        anchor
            .publish_owned(
                &name,
                None,
                text.as_bytes(),
                Mode(0o640),
                FileOwner {
                    uid: self.root.uid,
                    gid: self.egress_group,
                },
            )
            .map_err(|e| io_error(&path, e))?;
        artifact_write::RELABEL.restorecon(&path);
        Ok(())
    }

    /// Restarts the member's unit, which loads the credential just placed.
    fn activate(&self, member: Member, run: &dyn Run) -> Result<(), EnrollError> {
        match (member, &self.units) {
            (Member::Egress, Some(units)) => {
                if self.remove_stale_drop_in(units)? {
                    super::agent_unit::systemctl(run, &["daemon-reload"])?;
                }
                try_restart(run, UNIT)
            }
            (Member::Egress | Member::Proxy, None) => Ok(()),
            (Member::Proxy, Some(_)) | (Member::Runner(_), _) => try_restart(run, member.unit()),
        }
    }
}

const STALE_DROP_IN: &str = "50-minting.conf";

const SYSTEMCTL_NO_SUCH_UNIT: i32 = 5;

/// "Restart if running": a unit that is not installed is not running, so exit 5 is success.
fn try_restart(run: &dyn Run, unit: &str) -> Result<(), EnrollError> {
    let args = vec!["try-restart".to_string(), unit.to_string()];
    match run.run(Program::Systemctl, &args) {
        Ok(out) if out.ok || out.code == Some(SYSTEMCTL_NO_SUCH_UNIT) => Ok(()),
        Ok(out) => Err(EnrollError::Command {
            program: format!("{} try-restart {unit}", Program::Systemctl),
            detail: out.stderr,
        }),
        Err(detail) => Err(EnrollError::Command {
            program: format!("{} try-restart {unit}", Program::Systemctl),
            detail,
        }),
    }
}

struct Slot<'a, O> {
    ops: &'a O,
    files: &'a MintingFiles,
    member: Member,
    mount: &'a str,
}

impl<O: MintingOps> SecretSlot for Slot<'_, O> {
    type Sealed = ();

    async fn mint(&self) -> Result<(MaknaeSecret, String), EnrollError> {
        self.ops.mint(self.mount).await
    }

    fn write_state(&self, state: &AgentState) -> Result<(), EnrollError> {
        self.files.write_state(self.member, state)
    }

    async fn seal(&self, secret: &MaknaeSecret) -> Result<(), EnrollError> {
        self.ops
            .seal(secret, &self.files.custody_path(self.member))
            .await
            .map_err(|e| super::agent::redact_error(e, &super::agent::secret_filter(secret)))
    }

    async fn destroy(&self, accessor: &str) -> Result<(), EnrollError> {
        self.ops.destroy(self.mount, accessor).await
    }

    fn orphaned(&self, accessor: String, cause: EnrollError, recorded: bool) -> EnrollError {
        EnrollError::MemberOrphanedAccessor {
            member: self.member.label(),
            accessor,
            cause: cause.to_string(),
            state: self.files.state_path(self.member),
            recorded,
        }
    }
}

/// Mints and seals a new SecretID for `member`, then retires the earlier ones; the count retired.
pub(crate) async fn enroll_member<O: MintingOps>(
    ops: &O,
    files: &MintingFiles,
    run: &dyn Run,
    member: Member,
    mount: &str,
) -> Result<usize, EnrollError> {
    let _slot = files.lock_slot()?;
    let prior = files.read_state(member)?;
    if !prior.approle_mount.is_empty() && prior.approle_mount != mount {
        return Err(EnrollError::State(format!(
            "{} records SecretIDs for {} on AppRole mount {}, but this enrollment names {mount}; destroy those SecretIDs in Vault, remove the file, and run maknae enroll again",
            files.state_path(member).display(),
            member.role(),
            prior.approle_mount
        )));
    }
    let role_id = ops.read_role_id(mount).await?;
    files.write_role_id(member, &role_id)?;
    let base = AgentState {
        approle_mount: mount.to_string(),
        role: member.role(),
        ..prior
    };
    let slot = Slot {
        ops,
        files,
        member,
        mount,
    };
    let (acc, ()) = secret_slot::mint_and_seal(&slot, &base).await?;
    let listed = ops.list_accessors(mount).await?;
    let retiring = secret_slot::retiring(&base, &listed, &acc);
    let live = AgentState {
        live: vec![acc],
        pending: Vec::new(),
        retiring: retiring.clone(),
        ..base
    };
    files.write_state(member, &live)?;
    files.activate(member, run)?;
    let (_, failures) = secret_slot::retire(&slot, live).await?;
    if !failures.is_empty() {
        return Err(EnrollError::MemberRetireFailed {
            member: member.label(),
            accessors: failures,
            state: files.state_path(member),
            cause: None,
        });
    }
    Ok(retiring.len())
}

/// Local revocation first, so it never waits on Vault: remove the login files, restart the unit,
/// then destroy the recorded SecretIDs, and delete the state file last. A failure at any step
/// leaves the state file and the next enroll redoes the sequence, every step idempotent. A
/// destroy that fails stays recorded under `retiring`, unless Vault no longer has the role or
/// mount: those SecretIDs are gone with it.
pub(crate) async fn withdraw_runner<O: MintingOps>(
    ops: &O,
    files: &MintingFiles,
    run: &dyn Run,
    audience: Audience,
) -> Result<usize, EnrollError> {
    let member = Member::Runner(audience);
    let _slot = files.lock_slot()?;
    let prior = files.read_state(member)?;
    files.remove_login(member)?;
    try_restart(run, member.unit())?;
    if prior.approle_mount.is_empty() {
        files.remove_state(member)?;
        return Ok(0);
    }
    let mount = prior.approle_mount.clone();
    let all = dedup(
        prior
            .live
            .iter()
            .chain(&prior.pending)
            .chain(&prior.retiring),
    );
    let retiring = AgentState {
        live: Vec::new(),
        pending: Vec::new(),
        retiring: all.clone(),
        ..prior
    };
    files.write_state(member, &retiring)?;
    let slot = Slot {
        ops,
        files,
        member,
        mount: &mount,
    };
    let (_, failures) = secret_slot::retire(&slot, retiring).await?;
    if !failures.is_empty() {
        let cause = match ops.role_exists(&mount).await {
            Ok(false) => None,
            Ok(true) => Some(None),
            Err(e) => Some(Some(e.to_string())),
        };
        if let Some(cause) = cause {
            return Err(EnrollError::MemberRetireFailed {
                member: member.label(),
                accessors: failures,
                state: files.state_path(member),
                cause,
            });
        }
    }
    files.remove_state(member)?;
    Ok(all.len())
}

#[derive(Debug)]
pub(crate) struct Enrolled {
    pub member: Member,
    pub mount: String,
    pub retired: usize,
}

fn members(runners: &[Audience]) -> impl Iterator<Item = Member> + '_ {
    [Member::Egress, Member::Proxy]
        .into_iter()
        .chain(runners.iter().map(|a| Member::Runner(*a)))
}

fn planned<'a>(
    egress_mount: &'a str,
    proxy_mount: &'a str,
    runners: &'a [Audience],
    runner_mount: &'a str,
) -> impl Iterator<Item = (Member, &'a str, &'static str)> + 'a {
    members(runners).map(move |member| match member {
        Member::Egress => (member, egress_mount, "minting.yaml vault.approle_mount"),
        Member::Proxy => (member, proxy_mount, "--proxy-approle-mount"),
        Member::Runner(_) => (member, runner_mount, "--runner-approle-mount"),
    })
}

/// maknaed's binary, then each binary a planned member's keychain item is trusted to, with the
/// signing identifier its release check pins.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn release_binaries(runners: &[Audience]) -> Vec<(&'static str, &'static str)> {
    use super::keychain_write::{signing_identifier, DAEMON_BINARY};
    let mut out = vec![(
        DAEMON_BINARY,
        signing_identifier(maknae_vault::KeychainPlane::Daemon),
    )];
    for (plane, binary) in members(runners).filter_map(keychain_item) {
        let entry = (binary, signing_identifier(plane));
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    out
}

/// Refuses a member whose state file records a mount other than the one this enrollment names,
/// before anything is minted or written.
pub(crate) fn check_planned_mounts(
    files: &MintingFiles,
    egress_mount: &str,
    proxy_mount: &str,
    runners: &[Audience],
    runner_mount: &str,
) -> Result<(), EnrollError> {
    for (member, mount, source) in planned(egress_mount, proxy_mount, runners, runner_mount) {
        let recorded = files.read_state(member)?.approle_mount;
        if !recorded.is_empty() && recorded != mount {
            return Err(EnrollError::State(format!(
                "{} records SecretIDs for {} on AppRole mount {recorded}, but {source} is {mount}; set {source} to {recorded} and run maknae enroll again, or destroy those SecretIDs in Vault and remove the file",
                files.state_path(member).display(),
                member.role(),
            )));
        }
    }
    Ok(())
}

/// The Egress Daemon first, then the proxy, then each runner; a failure stops the sequence where
/// it is. A runner audience left out of `runners` is withdrawn.
pub(crate) async fn enroll_all<O: MintingOps>(
    ops: impl Fn(Member) -> O,
    files: &MintingFiles,
    run: &dyn Run,
    yaml: &MintingYaml,
    proxy_mount: &str,
    runners: &[Audience],
    runner_mount: &str,
) -> Result<Vec<Enrolled>, EnrollError> {
    files.write_vault_section(yaml)?;
    let mut done = Vec::new();
    for (member, mount, _) in planned(yaml.mount(), proxy_mount, runners, runner_mount) {
        let retired = enroll_member(&ops(member), files, run, member, mount).await?;
        done.push(Enrolled {
            member,
            mount: mount.to_string(),
            retired,
        });
    }
    for audience in [Audience::People, Audience::Agents] {
        let member = Member::Runner(audience);
        if !runners.contains(&audience) && files.has_footprint(member)? {
            withdraw_runner(&ops(Member::Runner(audience)), files, run, audience).await?;
        }
    }
    Ok(done)
}

pub(crate) struct RealMintingOps<'a> {
    pub client: &'a maknae_vault::OperatorClient,
    pub verbose: bool,
    pub member: Member,
    #[cfg(target_os = "macos")]
    pub release_team: &'a str,
}

impl MintingOps for RealMintingOps<'_> {
    async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError> {
        Ok(self.client.read_role_id(mount, &self.member.role()).await?)
    }

    async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError> {
        Ok(self
            .client
            .mint_secret_id(mount, &self.member.role())
            .await?)
    }

    async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError> {
        Ok(self
            .client
            .list_secret_id_accessors(mount, &self.member.role())
            .await?)
    }

    async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError> {
        Ok(self
            .client
            .destroy_accessor_if_present(mount, &self.member.role(), accessor)
            .await?)
    }

    async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError> {
        Ok(self
            .client
            .find_role_id(mount, &self.member.role())
            .await?
            .is_some())
    }

    #[cfg(not(target_os = "macos"))]
    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
        super::seal_linux(
            secret.expose().as_bytes(),
            custody,
            &self.member.credential_name(),
            self.verbose,
        )
        .await?;
        own_sealed(
            self.member,
            custody,
            &artifact_write::RealOwnerResolver {
                operator_uid: 0,
                operator_gid: 0,
            },
        )
    }

    #[cfg(target_os = "macos")]
    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
        let _ = self.verbose;
        let Some((plane, binary)) = keychain_item(self.member) else {
            return Err(EnrollError::State(
                "the tool runners exist only on Linux".to_string(),
            ));
        };
        super::keychain_write::seal_secret_macos(secret.expose(), plane, binary, self.release_team)
            .await?;
        write_pointer(
            self.member,
            custody,
            &artifact_write::RealOwnerResolver {
                operator_uid: 0,
                operator_gid: 0,
            },
        )
    }
}

#[cfg(not(target_os = "macos"))]
fn own_sealed(
    member: Member,
    custody: &Path,
    resolver: &dyn OwnerResolver,
) -> Result<(), EnrollError> {
    artifact_write::apply_ownership_and_mode(
        &Artifact {
            path: custody.to_path_buf(),
            ..row(member, member.sealed_kind())
        },
        resolver,
    )
}

/// The System keychain item a member's SecretID is kept in on macOS, and the binary it is
/// trusted to; `None` for a member that does not run there.
#[cfg(any(test, target_os = "macos"))]
fn keychain_item(member: Member) -> Option<(maknae_vault::KeychainPlane, &'static str)> {
    match member {
        Member::Egress => Some((
            maknae_vault::KeychainPlane::EgressSecretId,
            super::keychain_write::EGRESS_BINARY,
        )),
        Member::Proxy => Some((
            maknae_vault::KeychainPlane::ProxySecretId,
            super::keychain_write::PROXY_BINARY,
        )),
        Member::Runner(_) => None,
    }
}

#[cfg(any(test, target_os = "macos"))]
fn launchd_label(member: Member) -> Option<&'static str> {
    match member {
        Member::Egress => Some("io.maknae.maknae-egress"),
        Member::Proxy => Some("io.maknae.maknae-proxy"),
        Member::Runner(_) => None,
    }
}

/// The restart for each enrolled member whose launchd job may still hold the SecretID enroll
/// replaced: one launchd holds, or one whose state `launchctl print` could not tell.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn loaded_jobs(run: &dyn Run, done: &[Enrolled]) -> Vec<(Member, String)> {
    done.iter()
        .filter_map(|e| launchd_label(e.member).map(|label| (e.member, format!("system/{label}"))))
        .filter(|(_, target)| super::agent_launchd::job_loaded(run, target).unwrap_or(true))
        .map(|(member, target)| (member, format!("launchctl kickstart -k {target}")))
        .collect()
}

#[cfg(target_os = "macos")]
fn write_pointer(
    member: Member,
    custody: &Path,
    resolver: &dyn OwnerResolver,
) -> Result<(), EnrollError> {
    let (plane, kind) = match member {
        Member::Egress => (
            maknae_vault::KeychainPlane::EgressSecretId,
            ContentKind::EgressSecretIdPointer,
        ),
        Member::Proxy => (
            maknae_vault::KeychainPlane::ProxySecretId,
            ContentKind::ProxySecretIdPointer,
        ),
        Member::Runner(_) => {
            return Err(EnrollError::State(
                "the tool runners exist only on Linux".to_string(),
            ))
        }
    };
    artifact_write::write_file(
        &Artifact {
            path: custody.to_path_buf(),
            ..row(member, kind)
        },
        maknae_vault::pointer_document(plane).as_bytes(),
        resolver,
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::super::agent::tests::{scratch_anchor, strings, Scratch};
    use super::super::agent_access::Ran;
    use super::*;
    use maknae_io::program::Program;
    use std::cell::{Cell, RefCell};
    use std::collections::HashSet;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use zeroize::Zeroizing;

    const SENTINEL: &str = "e9e55e11-0000-4000-8000-5ec7e7aa0000";
    const ROLE_ID: &str = "egress-role-uuid-1111";
    const MOUNT: &str = "maknae-egress-approle";
    const RUNNER_MOUNT: &str = "maknae-runner-approle";
    const DAEMON_MOUNT: &str = "maknae-approle";
    const PROXY_MOUNT: &str = "maknae-proxy-approle";
    const PEOPLE: Member = Member::Runner(Audience::People);
    const AGENTS: Member = Member::Runner(Audience::Agents);

    #[derive(Default)]
    struct Fake {
        log: RefCell<Vec<String>>,
        listed: Vec<String>,
        fail: HashSet<String>,
        minted: Cell<u32>,
        role_gone: bool,
        role_check_fails: bool,
        unit_missing: bool,
    }

    impl Fake {
        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }

        fn push(&self, line: String) -> Result<(), EnrollError> {
            let failed = self.fail.contains(&line);
            self.log.borrow_mut().push(line.clone());
            if failed {
                Err(EnrollError::State(format!("{line} failed")))
            } else {
                Ok(())
            }
        }
    }

    impl MintingOps for Fake {
        async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError> {
            self.push(format!("read_role_id {mount}"))?;
            Ok(ROLE_ID.into())
        }

        async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError> {
            self.push(format!("mint {mount}"))?;
            let n = self.minted.replace(self.minted.get() + 1);
            Ok((
                MaknaeSecret::new(Zeroizing::new(SENTINEL.into())).unwrap(),
                if n == 0 {
                    "acc-new".into()
                } else {
                    format!("acc-new-{n}")
                },
            ))
        }

        async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError> {
            self.push(format!("list {mount}"))?;
            Ok(self.listed.clone())
        }

        async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError> {
            self.push(format!("destroy {mount} {accessor}"))
        }

        async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError> {
            self.push(format!("role_exists {mount}"))?;
            if self.role_check_fails {
                return Err(EnrollError::State("vault unreachable".into()));
            }
            Ok(!self.role_gone)
        }

        async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
            self.push("seal".into())?;
            std::fs::write(custody, secret.expose().as_bytes()).unwrap();
            std::fs::set_permissions(custody, std::fs::Permissions::from_mode(0o600)).unwrap();
            Ok(())
        }
    }

    impl MintingOps for &Fake {
        async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError> {
            (**self).read_role_id(mount).await
        }
        async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError> {
            (**self).mint(mount).await
        }
        async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError> {
            (**self).list_accessors(mount).await
        }
        async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError> {
            (**self).destroy(mount, accessor).await
        }
        async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError> {
            (**self).role_exists(mount).await
        }
        async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
            (**self).seal(secret, custody).await
        }
    }

    impl Run for Fake {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            let line = format!("{program} {}", args.join(" "));
            let missing = self.unit_missing && line.contains("try-restart");
            let ok = !self.fail.contains(&line) && !missing;
            self.log.borrow_mut().push(line);
            Ok(Ran {
                ok,
                code: Some(if ok {
                    0
                } else if missing {
                    5
                } else {
                    1
                }),
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    struct Mine;
    impl OwnerResolver for Mine {
        fn resolve(
            &self,
            _owner: artifact_table::Owner,
        ) -> Result<(Option<nix::unistd::Uid>, Option<nix::unistd::Gid>), EnrollError> {
            Ok((None, None))
        }
    }

    struct Host {
        _dirs: [Scratch; 4],
        files: MintingFiles,
    }

    fn host(tag: &str) -> Host {
        let dir = |name: &str| {
            let (d, _) = scratch_anchor(&format!("minting-{tag}-{name}"));
            std::fs::set_permissions(&*d, std::fs::Permissions::from_mode(0o750)).unwrap();
            d
        };
        let (e, x, p, u) = (dir("egress"), dir("proxy"), dir("private"), dir("units"));
        let me = FileOwner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let other = ["everyone", "staff", "admin", "wheel", "adm", "users"]
            .into_iter()
            .filter(|name| maknae_io::in_group(me.uid, name).unwrap_or(false))
            .filter_map(|name| maknae_io::group_by_name(name).ok().flatten())
            .map(|g| g.gid.as_raw())
            .find(|g| *g != me.gid)
            .unwrap_or(me.gid);
        let files = MintingFiles {
            egress: e.to_path_buf(),
            proxy: x.to_path_buf(),
            private: p.to_path_buf(),
            units: Some(u.to_path_buf()),
            egress_custody: ContentKind::SealedEgressSecretId,
            proxy_custody: ContentKind::SealedProxySecretId,
            root: me,
            egress_group: me.gid,
            proxy_group: other,
        };
        Host {
            _dirs: [e, x, p, u],
            files,
        }
    }

    impl Host {
        fn role_id(&self) -> PathBuf {
            self.files.egress.join("role-id")
        }
        fn state(&self) -> PathBuf {
            self.files.private.join("maknae-egress-enroll-state.yaml")
        }
        fn read_state(&self, member: Member) -> AgentState {
            AgentState::parse(&std::fs::read_to_string(self.files.state_path(member)).unwrap())
                .unwrap()
        }
        fn write_state(&self, live: &[&str]) {
            self.files
                .write_state(
                    Member::Egress,
                    &AgentState {
                        approle_mount: MOUNT.into(),
                        role: ROLE.into(),
                        live: strings(live),
                        ..AgentState::default()
                    },
                )
                .unwrap();
        }
        fn yaml(&self) -> PathBuf {
            self.files.egress.join("minting.yaml")
        }
    }

    async fn egress(h: &Host, fake: &Fake) -> Result<usize, EnrollError> {
        enroll_member(fake, &h.files, fake, Member::Egress, MOUNT).await
    }

    async fn runner(h: &Host, fake: &Fake, member: Member) -> Result<usize, EnrollError> {
        enroll_member(fake, &h.files, fake, member, RUNNER_MOUNT).await
    }

    const RESTART: &str = "/usr/bin/systemctl try-restart maknae-egress.service";
    const RUNNER_RESTART: &str = "/usr/bin/systemctl try-restart maknae-tool-run.service";
    const RUNNER_AGENT_RESTART: &str =
        "/usr/bin/systemctl try-restart maknae-tool-run-agent.service";

    #[tokio::test]
    async fn enrolling_the_egress_daemon_removes_the_stale_minting_drop_in_and_reloads_first() {
        let h = host("stale-drop-in");
        let units = h.files.units.clone().unwrap();
        let dir = units.join("maknae-egress.service.d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("50-minting.conf"), "[Service]\n").unwrap();
        let fake = Fake::default();
        assert_eq!(egress(&h, &fake).await.unwrap(), 0);
        assert!(!dir.exists());
        let log = fake.log();
        assert_eq!(
            log[log.len() - 2..],
            strings(&["/usr/bin/systemctl daemon-reload", RESTART])
        );
    }

    #[tokio::test]
    async fn a_stale_minting_drop_in_beside_another_keeps_the_directory() {
        let h = host("stale-drop-in-kept");
        let dir = h
            .files
            .units
            .clone()
            .unwrap()
            .join("maknae-egress.service.d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("50-minting.conf"), "[Service]\n").unwrap();
        std::fs::write(dir.join("60-site.conf"), "[Service]\n").unwrap();
        egress(&h, &Fake::default()).await.unwrap();
        assert!(!dir.join("50-minting.conf").exists());
        assert!(dir.join("60-site.conf").exists());
    }

    #[tokio::test]
    async fn a_stale_drop_in_that_cannot_be_removed_fails_naming_it_and_restarts_nothing() {
        let h = host("stale-drop-in-stuck");
        let stuck = h
            .files
            .units
            .clone()
            .unwrap()
            .join("maknae-egress.service.d/50-minting.conf");
        std::fs::create_dir_all(stuck.join("inner")).unwrap();
        let fake = Fake::default();
        let e = egress(&h, &fake).await.unwrap_err().to_string();
        assert!(e.contains(&stuck.display().to_string()), "{e}");
        assert!(
            !fake.log().iter().any(|l| l.contains("systemctl")),
            "{:?}",
            fake.log()
        );
    }

    #[tokio::test]
    async fn enrolling_the_egress_daemon_writes_role_id_and_secret_id_and_restarts_it() {
        let h = host("writes");
        let fake = Fake::default();
        assert_eq!(egress(&h, &fake).await.unwrap(), 0);
        assert_eq!(std::fs::read_to_string(h.role_id()).unwrap(), ROLE_ID);
        let meta = std::fs::metadata(h.role_id()).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o640);
        assert_eq!(meta.gid(), h.files.egress_group);
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path(Member::Egress)).unwrap(),
            SENTINEL
        );
        assert_eq!(
            h.files.custody_path(Member::Egress),
            h.files.private.join("maknae-egress-secret-id.cred")
        );
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {MOUNT}"),
                &format!("mint {MOUNT}"),
                "seal",
                &format!("list {MOUNT}"),
                RESTART,
            ])
        );
        assert_eq!(
            h.read_state(Member::Egress),
            AgentState {
                approle_mount: MOUNT.into(),
                role: ROLE.into(),
                live: strings(&["acc-new"]),
                ..AgentState::default()
            }
        );
    }

    #[tokio::test]
    async fn a_runner_gets_a_root_only_role_id_and_sealed_secret_id_and_a_restart() {
        let h = host("runner");
        let fake = Fake::default();
        assert_eq!(runner(&h, &fake, PEOPLE).await.unwrap(), 0);
        let role_id = h.files.private.join("maknae-tool-run-people-approle-id");
        assert_eq!(std::fs::read_to_string(&role_id).unwrap(), ROLE_ID);
        let meta = std::fs::metadata(&role_id).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o400);
        assert_eq!(meta.gid(), h.files.root.gid);
        assert_eq!(
            h.files.custody_path(PEOPLE),
            h.files
                .private
                .join("maknae-tool-run-people-secret-id.cred")
        );
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path(PEOPLE)).unwrap(),
            SENTINEL
        );
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {RUNNER_MOUNT}"),
                &format!("mint {RUNNER_MOUNT}"),
                "seal",
                &format!("list {RUNNER_MOUNT}"),
                "/usr/bin/systemctl try-restart maknae-tool-run.service",
            ])
        );
        assert_eq!(
            h.read_state(PEOPLE),
            AgentState {
                approle_mount: RUNNER_MOUNT.into(),
                role: "maknae-tool-run-people".into(),
                live: strings(&["acc-new"]),
                ..AgentState::default()
            }
        );
        assert!(!h.role_id().exists());
        assert!(!h.state().exists());
    }

    #[tokio::test]
    async fn each_audience_has_its_own_files_state_and_unit() {
        let h = host("audiences");
        let fake = Fake::default();
        runner(&h, &fake, PEOPLE).await.unwrap();
        runner(&h, &fake, AGENTS).await.unwrap();
        assert_ne!(h.files.custody_path(PEOPLE), h.files.custody_path(AGENTS));
        assert_ne!(h.files.state_path(PEOPLE), h.files.state_path(AGENTS));
        assert_eq!(h.read_state(AGENTS).role, "maknae-tool-run-agents");
        assert_eq!(h.read_state(PEOPLE).role, "maknae-tool-run-people");
        assert!(h
            .files
            .private
            .join("maknae-tool-run-agents-approle-id")
            .exists());
        assert_eq!(
            fake.log().last().unwrap(),
            "/usr/bin/systemctl try-restart maknae-tool-run-agent.service"
        );
    }

    #[tokio::test]
    async fn enrolling_again_replaces_the_secret_id_and_keeps_one_live_accessor() {
        let h = host("again");
        let fake = Fake::default();
        egress(&h, &fake).await.unwrap();
        runner(&h, &fake, PEOPLE).await.unwrap();
        let role_id = std::fs::read(h.role_id()).unwrap();
        assert_eq!(egress(&h, &fake).await.unwrap(), 1);
        assert_eq!(runner(&h, &fake, PEOPLE).await.unwrap(), 1);
        assert_eq!(std::fs::read(h.role_id()).unwrap(), role_id);
        assert_eq!(h.read_state(Member::Egress).live, strings(&["acc-new-2"]));
        assert_eq!(h.read_state(PEOPLE).live, strings(&["acc-new-3"]));
        assert!(h.read_state(PEOPLE).retiring.is_empty());
        assert!(fake.log().contains(&format!("destroy {MOUNT} acc-new")));
        assert!(fake
            .log()
            .contains(&format!("destroy {RUNNER_MOUNT} acc-new-1")));
    }

    #[tokio::test]
    async fn on_macos_the_egress_secret_id_goes_to_the_pointer_and_no_unit_is_touched() {
        let mut h = host("darwin");
        h.files.units = None;
        h.files.egress_custody = ContentKind::EgressSecretIdPointer;
        let fake = Fake::default();
        assert_eq!(egress(&h, &fake).await.unwrap(), 0);
        let pointer = h
            .files
            .egress
            .join("maknae-egress-approle-secret-id.keychain");
        assert_eq!(h.files.custody_path(Member::Egress), pointer);
        assert_eq!(std::fs::read_to_string(&pointer).unwrap(), SENTINEL);
        assert!(!h
            .files
            .private
            .join("maknae-egress-secret-id.cred")
            .exists());
        assert_eq!(std::fs::read_to_string(h.role_id()).unwrap(), ROLE_ID);
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {MOUNT}"),
                &format!("mint {MOUNT}"),
                "seal",
                &format!("list {MOUNT}"),
            ])
        );
    }

    #[tokio::test]
    async fn rotate_replaces_the_egress_secret_id_new_first() {
        let h = host("rotate");
        h.write_state(&["old"]);
        let fake = Fake {
            listed: strings(&["old", "stray", "acc-new"]),
            ..Fake::default()
        };
        assert_eq!(egress(&h, &fake).await.unwrap(), 2);
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {MOUNT}"),
                &format!("mint {MOUNT}"),
                "seal",
                &format!("list {MOUNT}"),
                RESTART,
                &format!("destroy {MOUNT} old"),
                &format!("destroy {MOUNT} stray"),
            ])
        );
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path(Member::Egress)).unwrap(),
            SENTINEL
        );
        assert_eq!(
            h.read_state(Member::Egress),
            AgentState {
                approle_mount: MOUNT.into(),
                role: ROLE.into(),
                live: strings(&["acc-new"]),
                ..AgentState::default()
            }
        );

        let h = host("rotate-seal-fails");
        h.write_state(&["old"]);
        let fake = Fake {
            fail: ["seal".to_string()].into(),
            ..Fake::default()
        };
        egress(&h, &fake).await.unwrap_err();
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {MOUNT}"),
                &format!("mint {MOUNT}"),
                "seal",
                &format!("destroy {MOUNT} acc-new"),
            ])
        );
        assert_eq!(h.read_state(Member::Egress).live, strings(&["old"]));
    }

    #[tokio::test]
    async fn a_failed_retirement_stays_recorded_and_names_the_member_and_its_state_file() {
        let h = host("retire-fails");
        h.write_state(&["a1"]);
        let fake = Fake {
            fail: [format!("destroy {MOUNT} a1")].into(),
            ..Fake::default()
        };
        let e = egress(&h, &fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::MemberRetireFailed { accessors, .. } if accessors == &strings(&["a1"])),
            "{e:?}"
        );
        assert_eq!(h.read_state(Member::Egress).retiring, strings(&["a1"]));
        let shown = e.to_string();
        assert!(
            shown.contains("the Egress Daemon")
                && shown.contains("maknae-egress-enroll-state.yaml"),
            "{shown}"
        );

        let h = host("retire-fails-runner");
        let fake = Fake {
            fail: [format!("destroy {RUNNER_MOUNT} acc-new")].into(),
            ..Fake::default()
        };
        runner(&h, &fake, AGENTS).await.unwrap();
        let e = runner(&h, &fake, AGENTS).await.unwrap_err();
        let shown = e.to_string();
        assert!(
            shown.contains("the agents tool runner")
                && shown.contains("maknae-tool-run-agents-enroll-state.yaml"),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn a_moved_mount_is_refused_before_any_call() {
        let h = host("mounts");
        let fake = Fake::default();
        h.files
            .write_state(
                Member::Egress,
                &AgentState {
                    approle_mount: "elsewhere".into(),
                    ..AgentState::default()
                },
            )
            .unwrap();
        let e = egress(&h, &fake).await.unwrap_err();
        assert!(e.to_string().contains("elsewhere"), "{e}");
        assert!(fake.log().is_empty());
        assert!(!h.role_id().exists());
    }

    #[test]
    fn a_mount_another_login_class_uses_is_refused() {
        let others = [("maknaed", DAEMON_MOUNT), ("the tool runner", RUNNER_MOUNT)];
        let e = check_mount("m", DAEMON_MOUNT, &others, &[]).unwrap_err();
        assert!(
            matches!(&e, EnrollError::InvalidVaultMount(m) if m.contains("also maknaed's AppRole mount")),
            "{e:?}"
        );
        let e = check_mount("m", &format!("/{RUNNER_MOUNT}/"), &others, &[]).unwrap_err();
        assert!(
            matches!(&e, EnrollError::InvalidVaultMount(m) if m.contains("also the tool runner's AppRole mount")),
            "{e:?}"
        );
        for agents in [
            strings(&[MOUNT]),
            strings(&["maknae-agent-approle", &format!("/{MOUNT}/")]),
        ] {
            let e = check_mount("m", MOUNT, &others, &agents).unwrap_err();
            assert!(
                matches!(&e, EnrollError::InvalidVaultMount(m) if m.contains("also an agent's AppRole mount")),
                "{e:?}"
            );
        }
        assert!(check_mount("m", MOUNT, &others, &strings(&["maknae-agent-approle"])).is_ok());
        assert!(check_mount("m", "auth/x", &others, &[]).is_err());
    }

    #[tokio::test]
    async fn a_second_enroll_while_one_holds_the_slot_is_refused_before_any_call() {
        let h = host("locked");
        let fake = Fake::default();
        h.write_state(&["old"]);
        let held = maknae_io::open_anchor(
            &h.files.private,
            AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            StrategyPref::Auto,
        )
        .unwrap();
        let _lock = held.try_lock_exclusive().unwrap();
        for member in [Member::Egress, PEOPLE] {
            let e = enroll_member(&fake, &h.files, &fake, member, MOUNT)
                .await
                .unwrap_err();
            assert!(
                matches!(&e, EnrollError::State(m) if m.contains("another maknae enroll is running")),
                "{e:?}"
            );
        }
        assert!(fake.log().is_empty(), "{:?}", fake.log());
        assert_eq!(h.read_state(Member::Egress).live, strings(&["old"]));
        assert!(!h.role_id().exists());
    }

    fn parsed(h: &Host) -> MintingYaml {
        let text = std::fs::read_to_string(h.yaml()).unwrap();
        let doc = maknae_config::load_str(&text).unwrap();
        classify(Some(maknae_config::minting_from_document(&doc).unwrap()))
    }

    fn yaml_perms(h: &Host, text: &str) {
        std::fs::write(h.yaml(), text).unwrap();
        std::fs::set_permissions(h.yaml(), std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    #[tokio::test]
    async fn the_egress_daemon_then_the_proxy_then_each_runner_is_enrolled_on_its_own_mount() {
        let h = host("all");
        let fake = Fake::default();
        let done = enroll_all(
            |_| &fake,
            &h.files,
            &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[Audience::People, Audience::Agents],
            RUNNER_MOUNT,
        )
        .await
        .unwrap();
        let shown: Vec<_> = done
            .iter()
            .map(|e| (e.member, e.mount.as_str(), e.retired))
            .collect();
        assert_eq!(
            shown,
            vec![
                (Member::Egress, MOUNT, 0),
                (Member::Proxy, PROXY_MOUNT, 0),
                (PEOPLE, RUNNER_MOUNT, 0),
                (AGENTS, RUNNER_MOUNT, 0)
            ]
        );
        assert!(std::fs::read_to_string(h.yaml())
            .unwrap()
            .contains("approle_mount: maknae-egress-approle"));
        let minted: Vec<_> = fake
            .log()
            .into_iter()
            .filter(|l| l.starts_with("mint "))
            .collect();
        assert_eq!(
            minted,
            strings(&[
                &format!("mint {MOUNT}"),
                &format!("mint {PROXY_MOUNT}"),
                &format!("mint {RUNNER_MOUNT}"),
                &format!("mint {RUNNER_MOUNT}")
            ])
        );
    }

    #[tokio::test]
    async fn an_audience_dropped_from_the_plan_is_withdrawn() {
        let h = host("withdraw");
        let fake = Fake::default();
        let both = [Audience::People, Audience::Agents];
        enroll_all(
            |_| &fake,
            &h.files,
            &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &both,
            RUNNER_MOUNT,
        )
        .await
        .unwrap();
        let gone = [
            h.files.private.join("maknae-tool-run-agents-approle-id"),
            h.files.custody_path(AGENTS),
            h.files.state_path(AGENTS),
        ];
        assert!(gone.iter().all(|p| p.exists()));
        let before = fake.log().len();
        let done = enroll_all(
            |_| &fake,
            &h.files,
            &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[Audience::People],
            RUNNER_MOUNT,
        )
        .await
        .unwrap();
        assert_eq!(done.len(), 3);
        for p in &gone {
            assert!(!p.exists(), "{}", p.display());
        }
        assert!(fake.log()[before..].contains(&format!("destroy {RUNNER_MOUNT} acc-new-3")));
        assert!(h.files.custody_path(PEOPLE).exists());
        assert!(h.files.state_path(PEOPLE).exists());
    }

    #[tokio::test]
    async fn a_withdrawal_that_cannot_destroy_keeps_the_accessors_recorded() {
        let h = host("withdraw-fails");
        let fake = Fake {
            fail: [format!("destroy {RUNNER_MOUNT} acc-new")].into(),
            ..Fake::default()
        };
        runner(&h, &fake, AGENTS).await.unwrap();
        let e = withdraw_runner(&&fake, &h.files, &fake, Audience::Agents)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::MemberRetireFailed { accessors, .. } if accessors == &strings(&["acc-new"])),
            "{e:?}"
        );
        assert_eq!(h.read_state(AGENTS).retiring, strings(&["acc-new"]));
        assert!(!h.files.custody_path(AGENTS).exists());
        assert!(!h
            .files
            .private
            .join("maknae-tool-run-agents-approle-id")
            .exists());
        assert!(fake.log().contains(&RUNNER_AGENT_RESTART.to_string()));
        assert_eq!(
            withdraw_runner(
                &&Fake::default(),
                &h.files,
                &Fake::default(),
                Audience::Agents
            )
            .await
            .unwrap(),
            1
        );
        assert!(!h.files.state_path(AGENTS).exists());
    }

    #[tokio::test]
    async fn withdrawing_a_member_that_was_never_enrolled_changes_nothing() {
        let h = host("withdraw-none");
        let fake = Fake::default();
        assert_eq!(
            withdraw_runner(&&fake, &h.files, &fake, Audience::People)
                .await
                .unwrap(),
            0
        );
        assert_eq!(fake.log(), vec![RUNNER_RESTART.to_string()]);
    }

    #[tokio::test]
    async fn withdrawal_completes_once_vault_no_longer_has_the_role_or_mount() {
        let h = host("withdraw-gone");
        let fake = Fake {
            fail: [format!("destroy {RUNNER_MOUNT} acc-new")].into(),
            role_gone: true,
            ..Fake::default()
        };
        runner(&h, &fake, AGENTS).await.unwrap();
        assert_eq!(
            withdraw_runner(&&fake, &h.files, &fake, Audience::Agents)
                .await
                .unwrap(),
            1
        );
        assert!(!h.files.state_path(AGENTS).exists());
        assert!(fake.log().contains(&format!("role_exists {RUNNER_MOUNT}")));
        assert_eq!(
            withdraw_runner(&&fake, &h.files, &fake, Audience::Agents)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn a_withdrawn_runner_unit_is_restarted_and_a_missing_unit_is_not_an_error() {
        let h = host("withdraw-restart");
        let fake = Fake::default();
        runner(&h, &fake, PEOPLE).await.unwrap();
        let before = fake.log().len();
        withdraw_runner(&&fake, &h.files, &fake, Audience::People)
            .await
            .unwrap();
        let log = fake.log();
        let destroy = log[before..]
            .iter()
            .position(|l| l.starts_with("destroy"))
            .unwrap();
        let restart = log[before..]
            .iter()
            .position(|l| l == RUNNER_RESTART)
            .unwrap();
        assert!(restart < destroy, "{log:?}");

        let h = host("withdraw-no-unit");
        let fake = Fake {
            unit_missing: true,
            ..Fake::default()
        };
        runner(&h, &fake, PEOPLE).await.unwrap();
        egress(&h, &fake).await.unwrap();
        withdraw_runner(&&fake, &h.files, &fake, Audience::People)
            .await
            .unwrap();

        let h = host("restart-fails");
        let fake = Fake {
            fail: ["/usr/bin/systemctl try-restart maknae-tool-run.service".to_string()].into(),
            ..Fake::default()
        };
        let e = runner(&h, &fake, PEOPLE).await.unwrap_err();
        assert!(matches!(e, EnrollError::Command { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn a_restart_failure_during_withdrawal_keeps_the_state_and_the_next_enroll_retries_it() {
        let h = host("withdraw-restart-fails");
        let first = Fake::default();
        runner(&h, &first, PEOPLE).await.unwrap();
        let failing = Fake {
            fail: [RUNNER_RESTART.to_string()].into(),
            ..Fake::default()
        };
        let e = withdraw_runner(&&failing, &h.files, &failing, Audience::People)
            .await
            .unwrap_err();
        assert!(matches!(e, EnrollError::Command { .. }), "{e:?}");
        assert!(!failing.log().iter().any(|l| l.starts_with("destroy")));
        assert!(h.files.state_path(PEOPLE).exists());
        assert!(!h.files.custody_path(PEOPLE).exists());

        let retry = Fake::default();
        withdraw_runner(&&retry, &h.files, &retry, Audience::People)
            .await
            .unwrap();
        assert!(retry.log().contains(&RUNNER_RESTART.to_string()));
        assert!(retry
            .log()
            .contains(&format!("destroy {RUNNER_MOUNT} acc-new")));
        assert!(!h.files.state_path(PEOPLE).exists());
    }

    #[tokio::test]
    async fn an_unreachable_vault_still_removes_the_login_and_restarts_the_unit() {
        let h = host("withdraw-offline");
        let first = Fake::default();
        runner(&h, &first, PEOPLE).await.unwrap();
        let offline = Fake {
            fail: [format!("destroy {RUNNER_MOUNT} acc-new")].into(),
            role_check_fails: true,
            ..Fake::default()
        };
        withdraw_runner(&&offline, &h.files, &offline, Audience::People)
            .await
            .unwrap_err();
        assert!(!h.files.custody_path(PEOPLE).exists());
        assert!(!h
            .files
            .private
            .join("maknae-tool-run-people-approle-id")
            .exists());
        assert!(offline.log().contains(&RUNNER_RESTART.to_string()));
        assert_eq!(h.read_state(PEOPLE).retiring, strings(&["acc-new"]));
    }

    #[tokio::test]
    async fn the_empty_mount_branch_removes_the_login_and_restarts() {
        let h = host("withdraw-empty-mount");
        let fake = Fake::default();
        let stray = h.files.private.join("maknae-tool-run-people-approle-id");
        std::fs::write(&stray, "role").unwrap();
        withdraw_runner(&&fake, &h.files, &fake, Audience::People)
            .await
            .unwrap();
        assert!(!stray.exists());
        assert_eq!(fake.log(), vec![RUNNER_RESTART.to_string()]);

        let failing = Fake {
            fail: [RUNNER_RESTART.to_string()].into(),
            ..Fake::default()
        };
        std::fs::write(h.files.state_path(PEOPLE), "").unwrap();
        withdraw_runner(&&failing, &h.files, &failing, Audience::People)
            .await
            .unwrap_err();
        assert!(h.files.state_path(PEOPLE).exists());
    }

    #[tokio::test]
    async fn a_vault_error_while_checking_the_role_keeps_the_state_and_names_the_member() {
        let h = host("withdraw-role-check");
        let first = Fake::default();
        runner(&h, &first, AGENTS).await.unwrap();
        let broken = Fake {
            fail: [format!("destroy {RUNNER_MOUNT} acc-new")].into(),
            role_check_fails: true,
            ..Fake::default()
        };
        let e = withdraw_runner(&&broken, &h.files, &broken, Audience::Agents)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::MemberRetireFailed { member, accessors, .. }
                if member == "the agents tool runner" && accessors == &strings(&["acc-new"])),
            "{e:?}"
        );
        assert!(e.to_string().contains("vault unreachable"), "{e}");
        assert!(h.files.state_path(AGENTS).exists());
    }

    #[tokio::test]
    async fn a_never_enrolled_audience_runs_no_systemctl_and_cannot_fail_the_enroll() {
        let h = host("never-enrolled");
        let fake = Fake {
            fail: [RUNNER_RESTART.to_string(), RUNNER_AGENT_RESTART.to_string()].into(),
            ..Fake::default()
        };
        enroll_all(
            |_| &fake,
            &h.files,
            &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[],
            RUNNER_MOUNT,
        )
        .await
        .unwrap();
        assert!(
            !fake.log().iter().any(|l| l.contains("maknae-tool-run")),
            "{:?}",
            fake.log()
        );
    }

    #[tokio::test]
    async fn an_audience_with_only_a_stray_login_file_is_still_withdrawn() {
        let h = host("stray-login");
        let fake = Fake::default();
        let stray = h.files.private.join("maknae-tool-run-people-approle-id");
        std::fs::write(&stray, "role").unwrap();
        enroll_all(
            |_| &fake,
            &h.files,
            &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[],
            RUNNER_MOUNT,
        )
        .await
        .unwrap();
        assert!(!stray.exists());
        assert!(fake.log().contains(&RUNNER_RESTART.to_string()));
        assert!(!fake.log().contains(&RUNNER_AGENT_RESTART.to_string()));
    }

    #[tokio::test]
    async fn a_rootless_host_enrolls_the_egress_daemon_and_the_proxy_alone() {
        let h = host("rootless");
        let fake = Fake::default();
        let done = enroll_all(
            |_| &fake,
            &h.files,
            &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[],
            RUNNER_MOUNT,
        )
        .await
        .unwrap();
        assert_eq!(
            done.iter().map(|e| e.member).collect::<Vec<_>>(),
            [Member::Egress, Member::Proxy]
        );
        assert!(!h
            .files
            .private
            .join("maknae-tool-run-people-approle-id")
            .exists());
        assert!(h.role_id().exists());
        assert!(h.files.proxy.join("role-id").exists());
    }

    #[tokio::test]
    async fn a_failing_runner_leaves_the_egress_daemon_enrolled_and_stops() {
        let h = host("stops");
        let fake = Fake {
            fail: [format!("mint {RUNNER_MOUNT}")].into(),
            ..Fake::default()
        };
        let e = enroll_all(
            |_| &fake,
            &h.files,
            &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[Audience::People, Audience::Agents],
            RUNNER_MOUNT,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == &format!("mint {RUNNER_MOUNT} failed")),
            "{e:?}"
        );
        assert!(h.files.custody_path(Member::Egress).exists());
        assert!(h.files.custody_path(Member::Proxy).exists());
        assert!(!h.files.custody_path(AGENTS).exists());
        let minted = fake.log().iter().filter(|l| l.starts_with("mint ")).count();
        assert_eq!(minted, 3);
    }

    #[test]
    fn a_missing_minting_yaml_gets_the_vault_section_and_loads_as_one() {
        let h = host("yaml-absent");
        h.files.write_vault_section(&MintingYaml::Absent).unwrap();
        let text = std::fs::read_to_string(h.yaml()).unwrap();
        assert_eq!(text, "vault:\n  approle_mount: maknae-egress-approle\n");
        let meta = std::fs::metadata(h.yaml()).unwrap();
        assert_eq!(
            (meta.mode() & 0o7777, meta.gid()),
            (0o640, h.files.egress_group)
        );
        let loaded = parsed(&h);
        assert_eq!(loaded.mount(), MOUNT);
        assert!(matches!(loaded, MintingYaml::Vault(_)));
        assert!(!loaded.mints());
    }

    #[test]
    fn a_minting_yaml_with_only_apis_keeps_them_and_gains_the_vault_section() {
        let h = host("yaml-apis");
        let apis = "apis:\n  github.com:\n    provider: github\n    api: https://api.github.com";
        yaml_perms(&h, apis);
        let before = parsed(&h);
        assert_eq!(before, MintingYaml::NoVault);
        h.files.write_vault_section(&before).unwrap();
        let text = std::fs::read_to_string(h.yaml()).unwrap();
        assert_eq!(
            text,
            format!("{apis}\nvault:\n  approle_mount: maknae-egress-approle\n")
        );
        assert!(matches!(parsed(&h), MintingYaml::Vault(_)));
    }

    #[test]
    fn a_minting_yaml_that_names_a_vault_is_left_untouched() {
        let h = host("untouched");
        yaml_perms(&h, "vault:\n  approle_mount: my-egress\n");
        let before = std::fs::metadata(h.yaml()).unwrap();
        let bytes = std::fs::read(h.yaml()).unwrap();
        let loaded = parsed(&h);
        assert_eq!(loaded.mount(), "my-egress");
        for _ in 0..2 {
            h.files.write_vault_section(&loaded).unwrap();
        }
        let after = std::fs::metadata(h.yaml()).unwrap();
        assert_eq!(std::fs::read(h.yaml()).unwrap(), bytes);
        assert_eq!(
            (after.ino(), after.mode(), after.mtime(), after.mtime_nsec()),
            (
                before.ino(),
                before.mode(),
                before.mtime(),
                before.mtime_nsec()
            )
        );
    }

    #[test]
    fn only_github_apps_make_the_daemon_mint() {
        let h = host("mints");
        yaml_perms(
            &h,
            "vault:\n  approle_mount: m\ngithub_apps:\n  acme:\n    app_id: 1\n    installation_id: 2\n    host: github.com\n    api: https://api.github.com\n    transit_mount: t\n    transit_key: k\napis:\n  github.com:\n    provider: github\n    api: https://api.github.com\n",
        );
        assert!(parsed(&h).mints());
        assert!(!MintingYaml::Absent.mints());
        assert!(!MintingYaml::NoVault.mints());
    }

    #[test]
    fn a_minting_yaml_that_cannot_be_used_names_its_path_and_requirement() {
        let (d, _) = scratch_anchor("minting-load");
        let path = d.join("minting.yaml");
        assert_eq!(load(&path).unwrap(), MintingYaml::Absent);
        for (mode, text) in [
            (0o644, "vault:\n  approle_mount: m\n"),
            (0o640, "vault: [\n"),
        ] {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = load(&path).unwrap_err();
            let shown = e.to_string();
            assert!(
                shown.contains(&path.display().to_string())
                    && shown.contains("root:_maknae-egress")
                    && shown.contains("0640"),
                "{shown}"
            );
        }
    }

    #[test]
    fn the_minting_path_is_the_one_the_egress_daemon_reads() {
        assert_eq!(minting_path(), Path::new("/etc/maknae/egress/minting.yaml"));
        assert_eq!(ROLE, "maknae-egress");
    }

    #[test]
    fn the_default_mount_and_the_unit_names_are_what_the_deployment_ships() {
        assert_eq!(DEFAULT_MOUNT, "maknae-egress-approle");
        assert_eq!(PEOPLE.unit(), "maknae-tool-run.service");
        assert_eq!(AGENTS.unit(), "maknae-tool-run-agent.service");
        assert_eq!(PEOPLE.role(), "maknae-tool-run-people");
        assert_eq!(
            PEOPLE.credential_name(),
            maknae_vault::runner_secret_id_credential(Audience::People)
        );
        assert_eq!(
            Member::Egress.credential_name(),
            maknae_vault::EGRESS_SECRET_ID_CRED_NAME
        );
    }

    #[test]
    fn the_host_layout_has_the_unit_dir_and_a_sealed_credential_on_linux_and_a_pointer_on_macos() {
        assert_eq!(
            host_layout(true),
            (None, ContentKind::EgressSecretIdPointer)
        );
        assert_eq!(
            host_layout(false),
            (
                Some(PathBuf::from("/etc/systemd/system")),
                ContentKind::SealedEgressSecretId
            )
        );
    }

    fn wrote(h: &Host, member: Member) {
        let (dir, _) = h.files.login_dir(member, &member.sealed_kind());
        std::fs::write(dir.join(leaf(&row(member, member.sealed_kind()))), "x").unwrap();
    }

    #[test]
    fn removing_a_login_reports_whether_anything_was_there() {
        let h = host("remove-login");
        assert!(!h.files.remove_login(PEOPLE).unwrap());
        wrote(&h, PEOPLE);
        assert!(h.files.remove_login(PEOPLE).unwrap());
        assert!(!h.files.custody_path(PEOPLE).exists());
        let role = h.files.private.join("maknae-tool-run-agents-approle-id");
        std::fs::write(&role, "x").unwrap();
        assert!(h.files.remove_login(AGENTS).unwrap());
        assert!(!role.exists());
    }

    #[test]
    fn remove_in_tells_a_missing_name_from_one_it_cannot_remove() {
        let h = host("remove-in");
        let (private, mask) = (h.files.private.clone(), 0o027);
        assert!(!h
            .files
            .remove_in(&private, mask, Path::new("absent"))
            .unwrap());
        assert!(!h
            .files
            .remove_in(&private, mask, Path::new("no-such-dir/x"))
            .unwrap());
        let stuck = private.join("stuck");
        std::fs::create_dir(&stuck).unwrap();
        std::fs::write(stuck.join("inner"), "x").unwrap();
        let e = h
            .files
            .remove_in(&private, mask, Path::new("stuck"))
            .unwrap_err();
        assert!(matches!(e, EnrollError::Io { .. }), "{e:?}");
    }

    fn envelope(data: &str) -> String {
        format!(
            r#"{{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":{data},"wrap_info":null,"warnings":null,"auth":null}}"#
        )
    }

    struct Stub {
        vault: maknae_vault::stub_vault::StubVault,
        ca: PathBuf,
    }

    impl Drop for Stub {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.ca);
        }
    }

    static STUB_N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    fn stub(route: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static) -> Stub {
        let vault = maknae_vault::stub_vault::StubVault::start(route);
        let n = STUB_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ca =
            std::env::temp_dir().join(format!("maknae-stub-ca-{}-{n}.pem", std::process::id()));
        std::fs::write(&ca, &vault.ca_pem).unwrap();
        Stub { vault, ca }
    }

    fn operator(s: &Stub) -> maknae_vault::OperatorClient {
        maknae_vault::OperatorClient::new(
            &s.vault.addr,
            &s.ca,
            MaknaeSecret::new(Zeroizing::new("t".to_string())).unwrap(),
        )
        .unwrap()
    }

    fn real<'a>(client: &'a maknae_vault::OperatorClient, member: Member) -> RealMintingOps<'a> {
        RealMintingOps {
            client,
            verbose: false,
            member,
            #[cfg(target_os = "macos")]
            release_team: "TEAM",
        }
    }

    #[tokio::test]
    async fn the_real_adapters_speak_to_vault_for_their_own_role() {
        let s = stub(|method, path| {
            if path.ends_with("/role-id") {
                (200, envelope(r#"{"role_id":"rid-7"}"#))
            } else if path.contains("secret-id-accessor/destroy") {
                (204, String::new())
            } else if path.contains("/secret-id") && method != "POST" {
                (200, envelope(r#"{"keys":["a1","a2"]}"#))
            } else {
                (404, r#"{"errors":[]}"#.into())
            }
        });
        let client = operator(&s);
        let ops = real(&client, AGENTS);
        assert_eq!(ops.read_role_id("m1").await.unwrap(), "rid-7");
        assert_eq!(
            ops.list_accessors("m1").await.unwrap(),
            strings(&["a1", "a2"])
        );
        ops.destroy("m1", "acc-9").await.unwrap();
        assert!(ops.role_exists("m1").await.unwrap());
        let seen = s.vault.seen();
        let role = AGENTS.role();
        for want in [
            format!("/v1/auth/m1/role/{role}/role-id"),
            format!("/v1/auth/m1/role/{role}/secret-id"),
            format!("/v1/auth/m1/role/{role}/secret-id-accessor/destroy"),
        ] {
            assert!(
                seen.iter().any(|(_, p)| p.starts_with(&want)),
                "{want}: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_real_adapters_report_what_vault_refuses_or_does_not_have() {
        let gone = stub(|_, _| (404, r#"{"errors":[]}"#.into()));
        let client = operator(&gone);
        let ops = real(&client, PEOPLE);
        assert!(!ops.role_exists("m1").await.unwrap());

        let broken = stub(|_, _| (500, r#"{"errors":["boom"]}"#.into()));
        let client = operator(&broken);
        let ops = real(&client, PEOPLE);
        assert!(ops.role_exists("m1").await.is_err());
        assert!(ops.destroy("m1", "acc").await.is_err());
        assert!(ops.read_role_id("m1").await.is_err());
        assert!(ops.list_accessors("m1").await.is_err());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn a_seal_that_systemd_creds_cannot_write_is_a_systemd_creds_error() {
        if !Program::SystemdCreds.path().exists() {
            eprintln!(
                "skipped: {} is not installed",
                Program::SystemdCreds.path().display()
            );
            return;
        }
        let s = stub(|_, _| (404, String::new()));
        let client = operator(&s);
        let secret = MaknaeSecret::new(Zeroizing::new("sentinel".to_string())).unwrap();
        let out = real(&client, PEOPLE)
            .seal(&secret, Path::new("/nonexistent-maknae-dir/x.cred"))
            .await;
        assert!(
            matches!(&out, Err(EnrollError::Command { program, .. }) if program == "systemd-creds encrypt"),
            "{out:?}"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_sealed_credential_gets_the_rows_mode_at_the_path_it_was_sealed_to() {
        let h = host("own-sealed");
        let custody = h.files.custody_path(PEOPLE);
        std::fs::write(&custody, "sealed").unwrap();
        std::fs::set_permissions(&custody, std::fs::Permissions::from_mode(0o644)).unwrap();
        let before = std::fs::metadata(&custody).unwrap().mode() & 0o7777;
        assert_ne!(before, 0o400);
        own_sealed(PEOPLE, &custody, &Mine).unwrap();
        assert_eq!(std::fs::metadata(&custody).unwrap().mode() & 0o7777, 0o400);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_runner_cannot_be_sealed_on_macos() {
        let s = stub(|_, _| (404, String::new()));
        let client = operator(&s);
        let secret = MaknaeSecret::new(Zeroizing::new("sentinel".to_string())).unwrap();
        let e = real(&client, PEOPLE)
            .seal(&secret, Path::new("/nonexistent-maknae-dir/x"))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m == "the tool runners exist only on Linux"),
            "{e:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_keychain_pointer_is_written_where_the_seal_was_asked_to_put_it() {
        let h = host("pointer");
        let custody = h.files.egress.join("pointer-here");
        write_pointer(Member::Egress, &custody, &Mine).unwrap();
        assert_eq!(
            std::fs::read_to_string(&custody).unwrap(),
            maknae_vault::pointer_document(maknae_vault::KeychainPlane::EgressSecretId)
        );
        let custody = h.files.proxy.join("pointer-here");
        write_pointer(Member::Proxy, &custody, &Mine).unwrap();
        assert_eq!(
            std::fs::read_to_string(&custody).unwrap(),
            maknae_vault::pointer_document(maknae_vault::KeychainPlane::ProxySecretId)
        );
        assert!(write_pointer(PEOPLE, &custody, &Mine).is_err());
    }

    #[tokio::test]
    async fn place_members_reports_each_member_and_the_summary() {
        let h = host("place-members");
        let fake = Fake::default();
        let out = super::super::place_members(
            super::super::Locale::EnUs,
            &h.files,
            &fake,
            |_| &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[Audience::People],
            RUNNER_MOUNT,
            "SUMMARY-LINE".to_string(),
        )
        .await
        .unwrap();
        assert!(out.ends_with("\nSUMMARY-LINE"), "{out}");
        assert!(out.contains(MOUNT) && out.contains(RUNNER_MOUNT), "{out}");
        assert!(out.contains(&PEOPLE.label()), "{out}");
        assert!(
            out.contains(PROXY_MOUNT) && out.contains("the proxy"),
            "{out}"
        );
        let restarts: Vec<&str> = out.lines().filter(|l| l.contains("kickstart")).collect();
        if cfg!(target_os = "macos") {
            assert_eq!(
                restarts,
                [
                    "the Egress Daemon is loaded in launchd and keeps the SecretID it read at start, which enroll has replaced, so its next Vault login fails: restart it with `sudo launchctl kickstart -k system/io.maknae.maknae-egress`",
                    "the proxy is loaded in launchd and keeps the SecretID it read at start, which enroll has replaced, so its next Vault login fails: restart it with `sudo launchctl kickstart -k system/io.maknae.maknae-proxy`",
                ],
                "{out}"
            );
        } else {
            assert!(restarts.is_empty(), "{out}");
            assert!(!fake.log().iter().any(|l| l.contains("launchctl")), "{out}");
        }
        assert_eq!(out.lines().count(), 4 + restarts.len(), "{out}");
    }

    #[tokio::test]
    async fn place_members_wraps_a_member_failure_so_maknaed_stays_enrolled() {
        let h = host("place-members-fail");
        let fake = Fake {
            fail: ["mint maknae-egress-approle".to_string()].into(),
            ..Fake::default()
        };
        let e = super::super::place_members(
            super::super::Locale::EnUs,
            &h.files,
            &fake,
            |_| &fake,
            &MintingYaml::Absent,
            PROXY_MOUNT,
            &[],
            RUNNER_MOUNT,
            String::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, EnrollError::MintingFailed(_)), "{e:?}");
    }

    async fn proxy(h: &Host, fake: &Fake) -> Result<usize, EnrollError> {
        enroll_member(fake, &h.files, fake, Member::Proxy, PROXY_MOUNT).await
    }

    const PROXY_RESTART: &str = "/usr/bin/systemctl try-restart maknae-proxy.service";

    #[tokio::test]
    async fn enrolling_the_proxy_writes_its_role_id_and_sealed_secret_id_and_restarts_it() {
        let h = host("proxy");
        let fake = Fake::default();
        assert_eq!(proxy(&h, &fake).await.unwrap(), 0);
        let role_id = h.files.proxy.join("role-id");
        assert_eq!(std::fs::read_to_string(&role_id).unwrap(), ROLE_ID);
        let meta = std::fs::metadata(&role_id).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o640);
        assert_eq!(meta.gid(), h.files.proxy_group);
        assert_eq!(
            h.files.custody_path(Member::Proxy),
            h.files.private.join("maknae-proxy-secret-id.cred")
        );
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path(Member::Proxy)).unwrap(),
            SENTINEL
        );
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {PROXY_MOUNT}"),
                &format!("mint {PROXY_MOUNT}"),
                "seal",
                &format!("list {PROXY_MOUNT}"),
                PROXY_RESTART,
            ])
        );
        assert_eq!(
            h.files.state_path(Member::Proxy),
            h.files.private.join("maknae-proxy-enroll-state.yaml")
        );
        assert_eq!(
            h.read_state(Member::Proxy),
            AgentState {
                approle_mount: PROXY_MOUNT.into(),
                role: "maknae-proxy".into(),
                live: strings(&["acc-new"]),
                ..AgentState::default()
            }
        );
        assert!(!h.role_id().exists());
        assert!(!h.state().exists());
    }

    #[tokio::test]
    async fn on_macos_the_proxy_secret_id_goes_to_its_own_pointer_and_no_unit_is_touched() {
        let mut h = host("proxy-darwin");
        h.files.units = None;
        h.files.proxy_custody = ContentKind::ProxySecretIdPointer;
        let fake = Fake::default();
        assert_eq!(proxy(&h, &fake).await.unwrap(), 0);
        let pointer = h.files.proxy.join("maknae-proxy-secret-id.keychain");
        assert_eq!(h.files.custody_path(Member::Proxy), pointer);
        assert_eq!(std::fs::read_to_string(&pointer).unwrap(), SENTINEL);
        assert!(!h.files.private.join("maknae-proxy-secret-id.cred").exists());
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {PROXY_MOUNT}"),
                &format!("mint {PROXY_MOUNT}"),
                "seal",
                &format!("list {PROXY_MOUNT}"),
            ])
        );
    }

    struct Launchd(
        Vec<(&'static str, Result<i32, &'static str>)>,
        RefCell<Vec<String>>,
    );

    impl Run for Launchd {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            let line = format!("{program} {}", args.join(" "));
            self.1.borrow_mut().push(line.clone());
            let (_, answer) = self
                .0
                .iter()
                .find(|(label, _)| line == format!("/bin/launchctl print system/{label}"))
                .unwrap_or_else(|| panic!("unexpected {line}"));
            answer
                .map(|code| Ran {
                    ok: code == 0,
                    code: Some(code),
                    stdout: String::new(),
                    stderr: String::new(),
                })
                .map_err(str::to_string)
        }
    }

    #[test]
    fn each_loaded_member_job_is_named_with_its_restart_and_an_unreadable_one_too() {
        let enrolled = |member| Enrolled {
            member,
            mount: String::new(),
            retired: 1,
        };
        let done = [
            enrolled(Member::Egress),
            enrolled(Member::Proxy),
            enrolled(Member::Runner(Audience::People)),
        ];
        let egress = (
            Member::Egress,
            "launchctl kickstart -k system/io.maknae.maknae-egress".to_string(),
        );
        let proxy = (
            Member::Proxy,
            "launchctl kickstart -k system/io.maknae.maknae-proxy".to_string(),
        );
        for (e, p, want) in [
            (Ok(0), Ok(113), vec![egress.clone()]),
            (Ok(113), Ok(0), vec![proxy.clone()]),
            (Ok(113), Ok(113), vec![]),
            (
                Ok(1),
                Err("no launchctl"),
                vec![egress.clone(), proxy.clone()],
            ),
        ] {
            let run = Launchd(
                vec![
                    ("io.maknae.maknae-egress", e),
                    ("io.maknae.maknae-proxy", p),
                ],
                RefCell::default(),
            );
            assert_eq!(loaded_jobs(&run, &done), want, "{e:?} {p:?}");
            assert_eq!(run.1.borrow().len(), 2);
        }
    }

    #[test]
    fn every_binary_a_planned_keychain_item_trusts_is_release_checked_under_its_signing_identifier()
    {
        use super::super::keychain_write::{
            signing_identifier, DAEMON_BINARY, EGRESS_BINARY, PROXY_BINARY,
        };
        let want = vec![
            (DAEMON_BINARY, "io.maknae.maknaed"),
            (EGRESS_BINARY, "io.maknae.maknae-egress"),
            (PROXY_BINARY, "io.maknae.maknae-proxy"),
        ];
        for runners in [&[][..], &[Audience::People, Audience::Agents][..]] {
            let checked = release_binaries(runners);
            assert_eq!(checked, want);
            for member in [Member::Egress, Member::Proxy]
                .into_iter()
                .chain(runners.iter().map(|a| Member::Runner(*a)))
            {
                if let Some((plane, bin)) = keychain_item(member) {
                    assert!(
                        checked.contains(&(bin, signing_identifier(plane))),
                        "{member:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_mount_other_than_the_recorded_one_is_refused_before_anything_is_written_naming_its_source()
    {
        let both = [Audience::People, Audience::Agents];
        for (member, source) in [
            (Member::Egress, "minting.yaml vault.approle_mount"),
            (Member::Proxy, "--proxy-approle-mount"),
            (Member::Runner(Audience::People), "--runner-approle-mount"),
            (Member::Runner(Audience::Agents), "--runner-approle-mount"),
        ] {
            let h = host(&format!("recorded-{}", member.role()));
            check_planned_mounts(&h.files, MOUNT, PROXY_MOUNT, &both, RUNNER_MOUNT).unwrap();
            h.files
                .write_state(
                    member,
                    &AgentState {
                        approle_mount: "custom".into(),
                        role: member.role(),
                        live: strings(&["acc-old"]),
                        ..AgentState::default()
                    },
                )
                .unwrap();
            let before = std::fs::read_dir(&h.files.private).unwrap().count();
            let EnrollError::State(m) =
                check_planned_mounts(&h.files, MOUNT, PROXY_MOUNT, &both, RUNNER_MOUNT)
                    .unwrap_err()
            else {
                panic!("{member:?}: not a state refusal")
            };
            for part in [
                h.files.state_path(member).display().to_string(),
                format!("on AppRole mount custom, but {source} is "),
                format!("set {source} to custom"),
            ] {
                assert!(m.contains(&part), "{member:?}: {part} not in {m}");
            }
            assert_eq!(std::fs::read_dir(&h.files.private).unwrap().count(), before);
            assert!(!h.files.egress.join("role-id").exists());
            assert!(!h.files.proxy.join("role-id").exists());
        }
        let h = host("recorded-withdrawn");
        h.files
            .write_state(
                Member::Runner(Audience::Agents),
                &AgentState {
                    approle_mount: "custom".into(),
                    role: Member::Runner(Audience::Agents).role(),
                    ..AgentState::default()
                },
            )
            .unwrap();
        check_planned_mounts(
            &h.files,
            MOUNT,
            PROXY_MOUNT,
            &[Audience::People],
            RUNNER_MOUNT,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn re_enrolling_destroys_the_proxys_previous_secret_id() {
        let h = host("proxy-again");
        let fake = Fake::default();
        proxy(&h, &fake).await.unwrap();
        egress(&h, &fake).await.unwrap();
        let fake = Fake {
            listed: strings(&["acc-new", "stray"]),
            ..Fake::default()
        };
        fake.minted.set(2);
        assert_eq!(proxy(&h, &fake).await.unwrap(), 2);
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {PROXY_MOUNT}"),
                &format!("mint {PROXY_MOUNT}"),
                "seal",
                &format!("list {PROXY_MOUNT}"),
                PROXY_RESTART,
                &format!("destroy {PROXY_MOUNT} acc-new"),
                &format!("destroy {PROXY_MOUNT} stray"),
            ])
        );
        assert_eq!(h.read_state(Member::Proxy).live, strings(&["acc-new-2"]));
        assert!(h.read_state(Member::Proxy).retiring.is_empty());
        assert_eq!(h.read_state(Member::Egress).live, strings(&["acc-new-1"]));
    }

    #[test]
    fn the_proxys_names_are_what_the_deployment_ships() {
        assert_eq!(Member::Proxy.role(), "maknae-proxy");
        assert_eq!(Member::Proxy.unit(), "maknae-proxy.service");
        assert_eq!(DEFAULT_PROXY_MOUNT, "maknae-proxy-approle");
        assert_eq!(Member::Proxy.label(), "the proxy");
        assert_eq!(
            Member::Proxy.credential_name(),
            maknae_vault::PROXY_SECRET_ID_CRED_NAME
        );
        assert_eq!(proxy_custody(false), ContentKind::SealedProxySecretId);
        assert_eq!(proxy_custody(true), ContentKind::ProxySecretIdPointer);
    }

    #[test]
    fn each_macos_member_keeps_its_secret_id_in_its_own_keychain_item() {
        assert_eq!(
            keychain_item(Member::Egress),
            Some((
                maknae_vault::KeychainPlane::EgressSecretId,
                "/usr/local/bin/maknae-egress"
            ))
        );
        assert_eq!(
            keychain_item(Member::Proxy),
            Some((
                maknae_vault::KeychainPlane::ProxySecretId,
                "/usr/local/bin/maknae-proxy"
            ))
        );
        assert_eq!(keychain_item(PEOPLE), None);
        assert_eq!(keychain_item(AGENTS), None);
    }
}
