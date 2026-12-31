//! The Egress Daemon's AppRole login for minting (#168, ADR-0038). When `minting.yaml` configures
//! a GitHub App, enroll writes the daemon's role id and seals a SecretID for its unit's
//! credentials, and takes the login back once it no longer does. macOS does not mint.
#![cfg_attr(target_os = "macos", allow(dead_code))]
use super::agent::{io_error, is_not_found, published, AgentState};
use super::agent_access::Run;
use super::artifact_table::{self, Artifact, ContentKind};
use super::artifact_write::{self, OwnerResolver};
use super::secret_slot::{self, SecretSlot};
use super::EnrollError;
use maknae_config::MintingConfig;
use maknae_io::program::Program;
use maknae_io::{AnchorRequired, FileOwner, MaknaeSecret, Mode, StrategyPref, TargetRequired};
use std::path::{Path, PathBuf};

pub(crate) const ROLE: &str = "maknae-egress";
pub(crate) const UNIT: &str = "maknae-egress.service";
const LABEL: &str = "the Egress Daemon";
const SMALL_FILE: u64 = 64 * 1024;

pub(crate) trait MintingOps {
    async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError>;
    async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError>;
    async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError>;
    async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError>;
    async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError>;
    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError>;
}

fn row(kind: ContentKind) -> Artifact {
    artifact_table::minting_rows()
        .into_iter()
        .find(|a| a.content == kind)
        .expect("the minting rows carry one row of each kind")
}

fn leaf(a: &Artifact) -> PathBuf {
    PathBuf::from(a.path.file_name().expect("a row path has a file name"))
}

fn parent(kind: ContentKind) -> PathBuf {
    row(kind)
        .path
        .parent()
        .expect("a row path has a parent")
        .to_path_buf()
}

pub(crate) fn minting_path() -> PathBuf {
    parent(ContentKind::MintRoleId).join(maknae_config::MINTING_FILE)
}

/// The minting `minting.yaml` asks for, by the rule the Egress Daemon reads it with.
pub(crate) fn load(path: &Path) -> Result<Option<MintingConfig>, EnrollError> {
    maknae_config::load_minting(path)
        .map(|f| f.and_then(maknae_config::MintingFile::into_minting))
        .map_err(|e| EnrollError::MintingConfig {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })
}

/// What enroll does with the Egress Daemon's minting login.
#[derive(Debug)]
pub(crate) enum MintingStep {
    Mint(MintingFiles, String),
    Withdraw(MintingFiles),
}

/// What [`plan`] reads from the host, each read only when the plan needs it.
pub(crate) struct PlanInputs<'a> {
    pub macos: bool,
    pub login: bool,
    pub vault_url: &'a str,
    pub recorded_vault: &'a dyn Fn() -> Result<String, String>,
    pub agent_mounts: &'a dyn Fn() -> Result<Vec<String>, EnrollError>,
    pub files: &'a dyn Fn() -> Result<MintingFiles, EnrollError>,
}

/// A mint when `minting.yaml` asks for one, the withdrawal of a login an earlier enroll placed
/// when it does not, otherwise nothing; every refusal comes before anything is written.
pub(crate) fn plan(
    config: Option<&MintingConfig>,
    host: &PlanInputs<'_>,
) -> Result<Option<MintingStep>, EnrollError> {
    if host.macos {
        return match config {
            Some(_) => Err(EnrollError::MintingOnMacos),
            None => Ok(None),
        };
    }
    if host.login {
        check_login_vault(
            Path::new(super::agent::EGRESS_BOUNDS),
            (host.recorded_vault)(),
            host.vault_url,
        )?;
    }
    let Some(config) = config else {
        if !host.login {
            return Ok(None);
        }
        return Ok(Some(MintingStep::Withdraw((host.files)()?)));
    };
    let mount = config.vault.approle_mount.clone();
    check_mount(&mount, &(host.agent_mounts)()?)?;
    let files = (host.files)()?;
    check_recorded_mount(&files, &mount)?;
    Ok(Some(MintingStep::Mint(files, mount)))
}

/// The Egress Daemon logs in on a mount of its own, not an agent's.
pub(crate) fn check_mount(mount: &str, agent_mounts: &[String]) -> Result<(), EnrollError> {
    let what = "minting.yaml vault.auth.mount";
    let same = |other: &str| mount.trim_matches('/') == other.trim_matches('/');
    if agent_mounts.iter().any(|m| same(m)) {
        return Err(EnrollError::InvalidVaultMount(format!(
            "{what} {mount} is also an agent's AppRole mount; each login class uses a mount of its own"
        )));
    }
    super::agent::check_mount(what, mount)
}

/// Where this host keeps the Egress Daemon's login; `root` owns every file, and the role id is
/// readable by `egress_group`.
#[derive(Debug)]
pub(crate) struct MintingFiles {
    pub egress: PathBuf,
    pub private: PathBuf,
    pub units: PathBuf,
    pub root: FileOwner,
    pub egress_group: u32,
}

impl MintingFiles {
    pub(crate) fn host(
        resolver: &artifact_write::RealOwnerResolver,
    ) -> Result<MintingFiles, EnrollError> {
        let egress_group = match resolver.resolve(artifact_table::Owner::RootMaknaeEgressGroup)? {
            (_, Some(gid)) => gid.as_raw(),
            (_, None) => return Err(EnrollError::Owner("no _maknae-egress group".to_string())),
        };
        Ok(MintingFiles {
            egress: parent(ContentKind::MintRoleId),
            private: parent(ContentKind::SealedEgressSecretId),
            units: PathBuf::from(super::agent_unit::UNIT_DIR),
            root: FileOwner { uid: 0, gid: 0 },
            egress_group,
        })
    }

    pub(crate) fn custody_path(&self) -> PathBuf {
        self.private
            .join(leaf(&row(ContentKind::SealedEgressSecretId)))
    }

    /// Held from the state read through retirement, so two enrolls never each
    /// retire the SecretID the other just installed.
    fn lock_slot(&self) -> Result<Option<maknae_io::AnchorLock>, EnrollError> {
        let Some(private) = self.anchor(&self.private, 0o027)? else {
            return Ok(None);
        };
        private.try_lock_exclusive().map(Some).map_err(|e| match e {
            maknae_io::IoError::Locked { .. } => EnrollError::State(
                "another maknae enroll is running; the Egress Daemon's SecretIDs are left as they were"
                    .to_string(),
            ),
            e => io_error(&self.private, e),
        })
    }

    fn state_path(&self) -> PathBuf {
        self.private.join(leaf(&row(ContentKind::EnrollState)))
    }

    fn anchor(&self, dir: &Path, mode_mask: u32) -> Result<Option<maknae_io::Anchor>, EnrollError> {
        root_anchor(dir, self.root.uid, mode_mask)
    }

    /// `Ok(false)` when there was nothing to remove.
    fn remove_in(&self, dir: &Path, mode_mask: u32, file: &Path) -> Result<bool, EnrollError> {
        let Some(anchor) = self.anchor(dir, mode_mask)? else {
            return Ok(false);
        };
        anchor
            .remove(file, None)
            .map(|o| o.value)
            .map_err(|e| io_error(&dir.join(file), e))
    }

    fn remove_state(&self) -> Result<(), EnrollError> {
        self.remove_in(&self.private, 0o027, &leaf(&row(ContentKind::EnrollState)))
            .map(drop)
    }

    fn remove_login(&self) -> Result<(), EnrollError> {
        self.remove_in(
            &self.private,
            0o027,
            &leaf(&row(ContentKind::SealedEgressSecretId)),
        )?;
        self.remove_in(&self.egress, 0o022, &leaf(&row(ContentKind::MintRoleId)))
            .map(drop)
    }

    fn write_drop_in(&self) -> Result<(), EnrollError> {
        super::agent::write_drop_in_as(
            &self.units,
            &drop_in_dir(),
            DROP_IN,
            &drop_in_text(),
            self.root,
            &AsOwner(self.root),
        )
    }

    fn remove_drop_in(&self) -> Result<(), EnrollError> {
        let Some(anchor) = self.anchor(&self.units, 0o022)? else {
            return Ok(());
        };
        let dir = drop_in_dir();
        let rel = Path::new(&dir).join(DROP_IN);
        match anchor.remove(&rel, None) {
            Ok(_) => {}
            Err(e) if is_not_found(&e) => {}
            Err(e) => return Err(io_error(&self.units.join(&rel), e)),
        }
        anchor
            .remove_empty_dir(std::ffi::OsStr::new(&dir))
            .map(drop)
            .map_err(|e| io_error(&self.units.join(&dir), e))
    }

    fn existing(&self, dir: &Path, mode_mask: u32) -> Result<maknae_io::Anchor, EnrollError> {
        self.anchor(dir, mode_mask)?
            .ok_or_else(|| EnrollError::State(format!("{} does not exist", dir.display())))
    }

    fn read_state(&self) -> Result<AgentState, EnrollError> {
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
        let path = self.state_path();
        match anchor.read(&leaf(&row(ContentKind::EnrollState)), None, target) {
            Ok(out) => std::str::from_utf8(&out.value)
                .map_err(|_| EnrollError::State(format!("{} is not UTF-8", path.display())))
                .and_then(AgentState::parse)
                .map_err(|e| EnrollError::State(format!("{}: {e}", path.display()))),
            Err(e) if is_not_found(&e) => Ok(AgentState::default()),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    fn write_state(&self, state: &AgentState) -> Result<(), EnrollError> {
        let r = row(ContentKind::EnrollState);
        published(self.existing(&self.private, 0o027)?.publish_owned(
            &leaf(&r),
            None,
            state.to_yaml().as_bytes(),
            Mode(r.mode),
            self.root,
        ))
        .map_err(|e| io_error(&self.state_path(), e))?;
        artifact_write::RELABEL.restorecon(&self.state_path());
        Ok(())
    }

    fn write_role_id(&self, role_id: &str) -> Result<(), EnrollError> {
        let r = row(ContentKind::MintRoleId);
        let owner = FileOwner {
            uid: self.root.uid,
            gid: self.egress_group,
        };
        let path = self.egress.join(leaf(&r));
        self.existing(&self.egress, 0o022)?
            .publish_owned(&leaf(&r), None, role_id.as_bytes(), Mode(r.mode), owner)
            .map_err(|e| io_error(&path, e))?;
        artifact_write::RELABEL.restorecon(&path);
        Ok(())
    }

    /// Points the unit at the credential just sealed and restarts it.
    fn activate(&self, run: &dyn Run) -> Result<(), EnrollError> {
        self.write_drop_in()?;
        super::agent_unit::systemctl(run, &["daemon-reload"])?;
        try_restart(run, UNIT)
    }

    /// The unit stops loading the credential before the file goes, so no start meets a
    /// credential line whose file is missing.
    fn deactivate(&self, run: &dyn Run) -> Result<(), EnrollError> {
        self.remove_drop_in()?;
        super::agent_unit::systemctl(run, &["daemon-reload"])?;
        self.remove_login()?;
        try_restart(run, UNIT)
    }
}

pub(super) fn root_anchor(
    dir: &Path,
    owner: u32,
    mode_mask: u32,
) -> Result<Option<maknae_io::Anchor>, EnrollError> {
    let required = AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(mode_mask),
    };
    match maknae_io::open_anchor(dir, required, StrategyPref::Auto) {
        Ok(a) => Ok(Some(a)),
        Err(e) if is_not_found(&e) => Ok(None),
        Err(e) => Err(io_error(dir, e)),
    }
}

fn state_present(private: &Path, owner: u32) -> Result<bool, EnrollError> {
    let Some(anchor) = root_anchor(private, owner, 0o027)? else {
        return Ok(false);
    };
    let name = leaf(&row(ContentKind::EnrollState));
    anchor
        .entry_identity(name.as_os_str())
        .map(|e| e.is_some())
        .map_err(|e| io_error(&private.join(&name), e))
}

/// A recorded login is placed and taken back only at the Vault it was placed in, which
/// `bounds` names until this enroll rewrites it.
pub(crate) fn check_login_vault(
    bounds: &Path,
    recorded: Result<String, String>,
    url: &str,
) -> Result<(), EnrollError> {
    let state = row(ContentKind::EnrollState).path;
    let same = |a: &str| a.trim_end_matches('/') == url.trim_end_matches('/');
    match recorded {
        Ok(old) if same(&old) => Ok(()),
        Ok(old) => Err(EnrollError::State(format!(
            "{} records the Egress Daemon's minting login in the Vault at {old}, which {} names, but --vault-url is {url}; nothing was changed. Take the login back from {old} first: remove the GitHub Apps from minting.yaml and run maknae enroll with --vault-url {old}, then enroll with {url}",
            state.display(),
            bounds.display()
        ))),
        Err(e) => Err(EnrollError::State(format!(
            "{} records the Egress Daemon's minting login, but {} cannot say which Vault holds it: {e}; nothing was changed",
            state.display(),
            bounds.display()
        ))),
    }
}

/// Whether an earlier enroll left the Egress Daemon a login on this host.
pub(crate) fn host_has_login() -> Result<bool, EnrollError> {
    state_present(&parent(ContentKind::EnrollState), 0)
}

const DROP_IN: &str = "50-minting.conf";

fn drop_in_dir() -> String {
    format!("{UNIT}.d")
}

fn drop_in_text() -> String {
    format!(
        "[Service]\nLoadCredentialEncrypted={}:{}\n",
        maknae_vault::EGRESS_SECRET_ID_CRED_NAME,
        row(ContentKind::SealedEgressSecretId).path.display()
    )
}

pub(super) struct AsOwner(pub(super) FileOwner);

impl OwnerResolver for AsOwner {
    fn resolve(
        &self,
        owner: artifact_table::Owner,
    ) -> Result<(Option<nix::unistd::Uid>, Option<nix::unistd::Gid>), EnrollError> {
        match owner {
            artifact_table::Owner::RootRoot => Ok((
                Some(nix::unistd::Uid::from_raw(self.0.uid)),
                Some(nix::unistd::Gid::from_raw(self.0.gid)),
            )),
            other => Err(EnrollError::Owner(format!(
                "a unit's drop-in is not written as {other:?}"
            ))),
        }
    }
}

const SYSTEMCTL_NO_SUCH_UNIT: i32 = 5;

/// "Restart if running": a unit that is not installed is not running, so exit 5 is success.
pub(super) fn try_restart(run: &dyn Run, unit: &str) -> Result<(), EnrollError> {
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
    mount: &'a str,
}

impl<O: MintingOps> SecretSlot for Slot<'_, O> {
    type Sealed = ();

    async fn mint(&self) -> Result<(MaknaeSecret, String), EnrollError> {
        self.ops.mint(self.mount).await
    }

    fn write_state(&self, state: &AgentState) -> Result<(), EnrollError> {
        self.files.write_state(state)
    }

    async fn seal(&self, secret: &MaknaeSecret) -> Result<(), EnrollError> {
        self.ops
            .seal(secret, &self.files.custody_path())
            .await
            .map_err(|e| super::agent::redact_error(e, &super::agent::secret_filter(secret)))
    }

    async fn destroy(&self, accessor: &str) -> Result<(), EnrollError> {
        self.ops.destroy(self.mount, accessor).await
    }

    fn orphaned(&self, accessor: String, cause: EnrollError, recorded: bool) -> EnrollError {
        EnrollError::MemberOrphanedAccessor {
            member: LABEL.to_string(),
            accessor,
            cause: cause.to_string(),
            state: self.files.state_path(),
            recorded,
        }
    }
}

/// Refuses a mount other than the one the state file records, before anything is minted or
/// written.
pub(crate) fn check_recorded_mount(files: &MintingFiles, mount: &str) -> Result<(), EnrollError> {
    let source = "minting.yaml vault.auth.mount";
    let recorded = files.read_state()?.approle_mount;
    if !recorded.is_empty() && recorded != mount {
        return Err(EnrollError::State(format!(
            "{} records SecretIDs for {ROLE} on AppRole mount {recorded}, but {source} is {mount}; set {source} to {recorded} and run maknae enroll again, or destroy those SecretIDs in Vault and remove the file",
            files.state_path().display(),
        )));
    }
    Ok(())
}

/// Mints and seals a new SecretID for the Egress Daemon, then retires the earlier ones; the
/// count retired.
pub(crate) async fn enroll_egress<O: MintingOps>(
    ops: &O,
    files: &MintingFiles,
    run: &dyn Run,
    mount: &str,
) -> Result<usize, EnrollError> {
    let _slot = files.lock_slot()?;
    let prior = files.read_state()?;
    if !prior.approle_mount.is_empty() && prior.approle_mount != mount {
        return Err(EnrollError::State(format!(
            "{} records SecretIDs for {ROLE} on AppRole mount {}, but this enrollment names {mount}; destroy those SecretIDs in Vault, remove the file, and run maknae enroll again",
            files.state_path().display(),
            prior.approle_mount
        )));
    }
    let role_id = ops.read_role_id(mount).await?;
    files.write_role_id(&role_id)?;
    let base = AgentState {
        approle_mount: mount.to_string(),
        role: ROLE.to_string(),
        ..prior
    };
    let slot = Slot { ops, files, mount };
    let (acc, ()) = secret_slot::mint_and_seal(&slot, &base).await?;
    let listed = ops.list_accessors(mount).await?;
    let retiring = secret_slot::retiring(&base, &listed, &acc);
    let live = AgentState {
        live: vec![acc],
        pending: Vec::new(),
        retiring: retiring.clone(),
        ..base
    };
    files.write_state(&live)?;
    files.activate(run)?;
    let (_, failures) = secret_slot::retire(&slot, live).await?;
    if !failures.is_empty() {
        return Err(EnrollError::MemberRetireFailed {
            member: LABEL.to_string(),
            accessors: failures,
            state: files.state_path(),
            cause: None,
        });
    }
    Ok(retiring.len())
}

/// Takes back a login `minting.yaml` no longer asks for: the drop-in and the login files go and
/// the unit restarts before Vault is reached, then every SecretID recorded or listed for the role
/// is destroyed, and the state file goes last so a failure is retried by the next enroll. A
/// destroy that fails stays recorded under `retiring`, unless Vault no longer has the role or
/// mount.
pub(crate) async fn withdraw_egress<O: MintingOps>(
    ops: &O,
    files: &MintingFiles,
    run: &dyn Run,
) -> Result<usize, EnrollError> {
    let _slot = files.lock_slot()?;
    let prior = files.read_state()?;
    files.deactivate(run)?;
    let mount = prior.approle_mount.clone();
    let listed = if mount.is_empty() {
        Vec::new()
    } else {
        listed_at_vault(ops, &mount).await?
    };
    let all = super::agent::dedup(
        prior
            .live
            .iter()
            .chain(&prior.pending)
            .chain(&prior.retiring)
            .chain(&listed),
    );
    let retiring = AgentState {
        live: Vec::new(),
        pending: Vec::new(),
        retiring: all.clone(),
        ..prior
    };
    files.write_state(&retiring)?;
    let slot = Slot {
        ops,
        files,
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
                member: LABEL.to_string(),
                accessors: failures,
                state: files.state_path(),
                cause,
            });
        }
    }
    files.remove_state()?;
    Ok(all.len())
}

/// The role's SecretIDs at Vault, none when Vault no longer has the role or mount.
async fn listed_at_vault<O: MintingOps>(ops: &O, mount: &str) -> Result<Vec<String>, EnrollError> {
    match ops.list_accessors(mount).await {
        Ok(listed) => Ok(listed),
        Err(e) => match ops.role_exists(mount).await {
            Ok(false) => Ok(Vec::new()),
            Ok(true) | Err(_) => Err(e),
        },
    }
}

pub(crate) struct RealMintingOps<'a> {
    pub client: &'a maknae_vault::OperatorClient,
    pub verbose: bool,
}

impl MintingOps for RealMintingOps<'_> {
    async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError> {
        Ok(self.client.read_role_id(mount, ROLE).await?)
    }

    async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError> {
        Ok(self.client.mint_secret_id(mount, ROLE).await?)
    }

    async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError> {
        Ok(self.client.list_secret_id_accessors(mount, ROLE).await?)
    }

    async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError> {
        Ok(self
            .client
            .destroy_accessor_if_present(mount, ROLE, accessor)
            .await?)
    }

    async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError> {
        Ok(self.client.find_role_id(mount, ROLE).await?.is_some())
    }

    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
        super::seal_linux(
            secret.expose().as_bytes(),
            custody,
            maknae_vault::EGRESS_SECRET_ID_CRED_NAME,
            self.verbose,
        )
        .await?;
        own_sealed(
            custody,
            &artifact_write::RealOwnerResolver {
                operator_uid: 0,
                operator_gid: 0,
            },
        )
    }
}

fn own_sealed(custody: &Path, resolver: &dyn OwnerResolver) -> Result<(), EnrollError> {
    artifact_write::apply_ownership_and_mode(
        &Artifact {
            path: custody.to_path_buf(),
            ..row(ContentKind::SealedEgressSecretId)
        },
        resolver,
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::super::agent::tests::{scratch_anchor, strings, Scratch};
    use super::super::agent_access::Ran;
    use super::super::daemon_login;
    use super::*;
    use maknae_io::program::Program;
    use std::cell::{Cell, RefCell};
    use std::collections::HashSet;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use zeroize::Zeroizing;

    const SENTINEL: &str = "e9e55e11-0000-4000-8000-5ec7e7aa0000";
    const ROLE_ID: &str = "egress-role-uuid-1111";
    const MOUNT: &str = "maknae-egress-approle";

    #[derive(Default)]
    struct Fake {
        log: RefCell<Vec<String>>,
        listed: Vec<String>,
        fail: HashSet<String>,
        minted: Cell<u32>,
        role_gone: bool,
        state_at_destroy: Option<PathBuf>,
        seen: RefCell<Vec<AgentState>>,
        on_disk: Option<(PathBuf, PathBuf)>,
        at: RefCell<Vec<(String, bool, bool)>>,
    }

    impl Fake {
        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }

        fn probe(&self, what: &str) {
            if let Some((drop_in, custody)) = &self.on_disk {
                self.at
                    .borrow_mut()
                    .push((what.to_string(), drop_in.exists(), custody.exists()));
            }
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
            if let Some(state) = &self.state_at_destroy {
                let text = std::fs::read_to_string(state).unwrap();
                self.seen
                    .borrow_mut()
                    .push(AgentState::parse(&text).unwrap());
            }
            self.push(format!("destroy {mount} {accessor}"))
        }

        async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError> {
            self.push(format!("role_exists {mount}"))?;
            Ok(!self.role_gone)
        }

        async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
            self.probe("seal");
            self.push("seal".into())?;
            std::fs::write(custody, secret.expose().as_bytes()).unwrap();
            std::fs::set_permissions(custody, std::fs::Permissions::from_mode(0o600)).unwrap();
            Ok(())
        }
    }

    impl Run for Fake {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            let line = format!("{program} {}", args.join(" "));
            self.probe(&line);
            let ok = !self.fail.contains(&line);
            self.log.borrow_mut().push(line);
            Ok(Ran {
                ok,
                code: Some(if ok { 0 } else { 1 }),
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
        _dirs: [Scratch; 3],
        files: MintingFiles,
    }

    fn host(tag: &str) -> Host {
        let dir = |name: &str| {
            let (d, _) = scratch_anchor(&format!("minting-{tag}-{name}"));
            std::fs::set_permissions(&*d, std::fs::Permissions::from_mode(0o750)).unwrap();
            d
        };
        let (e, p, u) = (dir("egress"), dir("private"), dir("units"));
        let me = FileOwner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let files = MintingFiles {
            egress: e.to_path_buf(),
            private: p.to_path_buf(),
            units: u.to_path_buf(),
            root: me,
            egress_group: me.gid,
        };
        Host {
            _dirs: [e, p, u],
            files,
        }
    }

    impl Host {
        fn role_id(&self) -> PathBuf {
            self.files.egress.join("role-id")
        }
        fn read_state(&self) -> AgentState {
            AgentState::parse(&std::fs::read_to_string(self.files.state_path()).unwrap()).unwrap()
        }
        fn write_state(&self, live: &[&str]) {
            self.files
                .write_state(&AgentState {
                    approle_mount: MOUNT.into(),
                    role: ROLE.into(),
                    live: strings(live),
                    ..AgentState::default()
                })
                .unwrap();
        }
        fn yaml(&self) -> PathBuf {
            self.files.egress.join("minting.yaml")
        }
    }

    #[test]
    fn a_missing_private_directory_is_no_login_and_an_untrusted_one_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let (base, _) = scratch_anchor("minting-private-trust");
        let me = maknae_io::effective_uid();
        let private = base.join("private");
        assert!(!state_present(&private, me).unwrap());
        assert!(!state_present(&private.join("below"), me).unwrap());
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(!state_present(&private, me).unwrap());
        let state = private.join(leaf(&row(ContentKind::EnrollState)));
        std::fs::write(&state, "live: []\n").unwrap();
        assert!(state_present(&private, me).unwrap());
        let refused = |owner: u32| match state_present(&private, owner) {
            Err(e @ EnrollError::Io { .. }) => e,
            other => panic!("{other:?}"),
        };
        refused(me + 1);
        std::fs::remove_file(&state).unwrap();
        refused(me + 1);
        for mode in [0o770, 0o757] {
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(mode)).unwrap();
            refused(me);
        }
    }

    async fn egress(h: &Host, fake: &Fake) -> Result<usize, EnrollError> {
        enroll_egress(fake, &h.files, fake, MOUNT).await
    }

    const RESTART: &str = "/usr/bin/systemctl try-restart maknae-egress.service";
    const RELOAD: &str = "/usr/bin/systemctl daemon-reload";
    const DROP_IN_TEXT: &str = "[Service]\nLoadCredentialEncrypted=maknae-egress-secret-id:/etc/maknae/private/maknae-egress-secret-id.cred\n";

    impl Host {
        fn drop_in(&self) -> PathBuf {
            self.files
                .units
                .join("maknae-egress.service.d/50-minting.conf")
        }
        fn has_state(&self) -> bool {
            state_present(&self.files.private, self.files.root.uid).unwrap()
        }
        fn files_again(&self) -> MintingFiles {
            MintingFiles {
                egress: self.files.egress.clone(),
                private: self.files.private.clone(),
                units: self.files.units.clone(),
                root: self.files.root,
                egress_group: self.files.egress_group,
            }
        }
        fn probing(&self) -> Fake {
            Fake {
                on_disk: Some((self.drop_in(), self.files.custody_path())),
                ..Fake::default()
            }
        }
    }

    #[tokio::test]
    async fn the_drop_in_is_written_after_the_sealed_credential_then_the_unit_reloads_and_restarts()
    {
        let h = host("drop-in");
        let fake = h.probing();
        assert_eq!(egress(&h, &fake).await.unwrap(), 0);
        assert_eq!(std::fs::read_to_string(h.drop_in()).unwrap(), DROP_IN_TEXT);
        let meta = std::fs::metadata(h.drop_in()).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o644);
        assert_eq!(meta.uid(), h.files.root.uid);
        assert_eq!(
            *fake.at.borrow(),
            [
                ("seal".to_string(), false, false),
                (RELOAD.to_string(), true, true),
                (RESTART.to_string(), true, true),
            ]
        );
        let log = fake.log();
        assert_eq!(log[log.len() - 2..], strings(&[RELOAD, RESTART]));
    }

    #[tokio::test]
    async fn a_drop_in_that_cannot_be_written_fails_naming_it_restarts_nothing_and_runs_again() {
        let h = host("drop-in-stuck");
        let stuck = h.drop_in();
        std::fs::create_dir_all(stuck.join("inner")).unwrap();
        let fake = Fake::default();
        let e = egress(&h, &fake).await.unwrap_err().to_string();
        assert!(e.contains(&stuck.display().to_string()), "{e}");
        assert!(
            !fake.log().iter().any(|l| l.contains("systemctl")),
            "{:?}",
            fake.log()
        );
        assert_eq!(h.read_state().live, strings(&["acc-new"]));

        std::fs::remove_dir_all(&stuck).unwrap();
        let again = Fake {
            listed: strings(&["acc-new"]),
            minted: Cell::new(1),
            ..Fake::default()
        };
        assert_eq!(egress(&h, &again).await.unwrap(), 1);
        assert!(again.log().contains(&format!("destroy {MOUNT} acc-new")));
        assert_eq!(std::fs::read_to_string(h.drop_in()).unwrap(), DROP_IN_TEXT);
        assert_eq!(h.read_state().live, strings(&["acc-new-1"]));
    }

    #[tokio::test]
    async fn a_reload_that_fails_after_the_drop_in_is_written_runs_again() {
        let h = host("drop-in-reload");
        let fake = Fake {
            fail: [RELOAD.to_string()].into(),
            ..Fake::default()
        };
        assert!(egress(&h, &fake).await.is_err());
        assert!(!fake.log().contains(&RESTART.to_string()));
        assert!(h.drop_in().exists());
        let again = Fake {
            listed: strings(&["acc-new"]),
            minted: Cell::new(1),
            ..Fake::default()
        };
        assert_eq!(egress(&h, &again).await.unwrap(), 1);
        let log = again.log();
        assert!(log.contains(&RESTART.to_string()), "{log:?}");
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
            std::fs::read_to_string(h.files.custody_path()).unwrap(),
            SENTINEL
        );
        assert_eq!(
            h.files.custody_path(),
            h.files.private.join("maknae-egress-secret-id.cred")
        );
        assert_eq!(
            fake.log(),
            strings(&[
                &format!("read_role_id {MOUNT}"),
                &format!("mint {MOUNT}"),
                "seal",
                &format!("list {MOUNT}"),
                RELOAD,
                RESTART,
            ])
        );
        assert_eq!(
            h.read_state(),
            AgentState {
                approle_mount: MOUNT.into(),
                role: ROLE.into(),
                live: strings(&["acc-new"]),
                ..AgentState::default()
            }
        );
    }

    #[test]
    fn a_unit_that_is_not_installed_is_not_running_and_any_other_failure_is_refused() {
        for (code, ok) in [(5, true), (1, false)] {
            struct Exit(i32);
            impl Run for Exit {
                fn run(&self, _: Program, _: &[String]) -> Result<Ran, String> {
                    Ok(Ran {
                        ok: false,
                        code: Some(self.0),
                        stdout: String::new(),
                        stderr: "no".into(),
                    })
                }
            }
            assert_eq!(try_restart(&Exit(code), UNIT).is_ok(), ok, "{code}");
        }
    }

    #[tokio::test]
    async fn enrolling_again_replaces_the_secret_id_and_keeps_one_live_accessor() {
        let h = host("again");
        let fake = Fake::default();
        egress(&h, &fake).await.unwrap();
        let role_id = std::fs::read(h.role_id()).unwrap();
        assert_eq!(egress(&h, &fake).await.unwrap(), 1);
        assert_eq!(std::fs::read(h.role_id()).unwrap(), role_id);
        assert_eq!(h.read_state().live, strings(&["acc-new-1"]));
        assert!(h.read_state().retiring.is_empty());
        assert!(fake.log().contains(&format!("destroy {MOUNT} acc-new")));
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
                RELOAD,
                RESTART,
                &format!("destroy {MOUNT} old"),
                &format!("destroy {MOUNT} stray"),
            ])
        );
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path()).unwrap(),
            SENTINEL
        );
        assert_eq!(
            h.read_state(),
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
        assert_eq!(h.read_state().live, strings(&["old"]));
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
        assert_eq!(h.read_state().retiring, strings(&["a1"]));
        let shown = e.to_string();
        assert!(
            shown.contains("the Egress Daemon")
                && shown.contains("maknae-egress-enroll-state.yaml"),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn a_moved_mount_is_refused_before_any_call() {
        let h = host("mounts");
        let fake = Fake::default();
        h.files
            .write_state(&AgentState {
                approle_mount: "elsewhere".into(),
                ..AgentState::default()
            })
            .unwrap();
        let e = egress(&h, &fake).await.unwrap_err();
        assert!(e.to_string().contains("elsewhere"), "{e}");
        assert!(fake.log().is_empty());
        assert!(!h.role_id().exists());
    }

    #[test]
    fn an_agents_mount_is_refused_for_the_egress_daemon() {
        for agents in [
            strings(&[MOUNT]),
            strings(&["maknae-agent-approle", &format!("/{MOUNT}/")]),
        ] {
            let e = check_mount(MOUNT, &agents).unwrap_err();
            assert!(
                matches!(&e, EnrollError::InvalidVaultMount(m) if m.contains("minting.yaml vault.auth.mount maknae-egress-approle is also an agent's AppRole mount")),
                "{e:?}"
            );
        }
        assert!(check_mount(MOUNT, &strings(&["maknae-agent-approle"])).is_ok());
        assert!(check_mount("auth/x", &[]).is_err());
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
        let e = egress(&h, &fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m.contains("another maknae enroll is running")),
            "{e:?}"
        );
        assert!(fake.log().is_empty(), "{:?}", fake.log());
        assert_eq!(h.read_state().live, strings(&["old"]));
        assert!(!h.role_id().exists());
    }

    fn parsed(h: &Host) -> Option<MintingConfig> {
        let text = std::fs::read_to_string(h.yaml()).unwrap();
        config(&text)
    }

    fn config(text: &str) -> Option<MintingConfig> {
        let doc = maknae_config::load_str(text).unwrap();
        maknae_config::minting_from_document(&doc)
            .unwrap()
            .into_minting()
    }

    fn yaml_perms(h: &Host, text: &str) {
        std::fs::write(h.yaml(), text).unwrap();
        std::fs::set_permissions(h.yaml(), std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    const MINTS: &str = "vault:\n  auth:\n    type: approle\n    mount: m\ngithub_apps:\n  acme:\n    app_id: 1\n    installation_id: 2\n    host: github.com\n    api: https://api.github.com\n    transit_mount: t\n    transit_key: k\napis:\n  github.com:\n    provider: github\n    api: https://api.github.com\n";

    const VAULT_AT: &str = "https://vault.example:8200";

    #[derive(Default)]
    struct Asked {
        recorded_vault: Cell<u32>,
        agent_mounts: Cell<u32>,
        files: Cell<u32>,
    }

    impl Asked {
        fn counts(&self) -> (u32, u32, u32) {
            (
                self.recorded_vault.get(),
                self.agent_mounts.get(),
                self.files.get(),
            )
        }
    }

    fn planned(
        h: &Host,
        config: Option<&MintingConfig>,
        macos: bool,
        login: bool,
        recorded: &str,
        mounts: &[&str],
        asked: &Asked,
    ) -> Result<Option<MintingStep>, EnrollError> {
        let recorded = recorded.to_string();
        let mounts = strings(mounts);
        plan(
            config,
            &PlanInputs {
                macos,
                login,
                vault_url: VAULT_AT,
                recorded_vault: &|| {
                    asked.recorded_vault.set(asked.recorded_vault.get() + 1);
                    Ok(recorded.clone())
                },
                agent_mounts: &|| {
                    asked.agent_mounts.set(asked.agent_mounts.get() + 1);
                    Ok(mounts.clone())
                },
                files: &|| {
                    asked.files.set(asked.files.get() + 1);
                    Ok(h.files_again())
                },
            },
        )
    }

    fn open_minting(
        minting: bool,
        intake: impl FnOnce() -> Result<MaknaeSecret, EnrollError>,
    ) -> Result<Option<()>, EnrollError> {
        let enroll = daemon_login::VaultAt {
            url: VAULT_AT.into(),
            namespace: None,
            ca: PathBuf::from("/etc/maknae/tls/vault-ca.crt"),
            pem: Vec::new(),
        };
        let i = daemon_login::Intake {
            minting,
            enroll,
            daemon: None,
        };
        daemon_login::open_vaults(&i, |_| intake(), |_| panic!(), |_, _| Ok(())).map(|(m, _)| m)
    }

    fn token_asked(step: Option<MintingStep>) -> u32 {
        let calls = Cell::new(0);
        let token = open_minting(step.is_some(), || {
            calls.set(calls.get() + 1);
            Ok(MaknaeSecret::new(Zeroizing::new("t".to_string())).unwrap())
        })
        .unwrap();
        assert_eq!(token.is_some(), calls.get() == 1);
        calls.get()
    }

    #[test]
    fn a_host_with_no_minting_is_enrolled_without_a_vault_token() {
        let h = host("plan-nothing");
        let apis_only =
            "apis:\n  github.com:\n    provider: github\n    api: https://api.github.com\n";
        for text in [
            None,
            Some(apis_only),
            Some("vault:\n  auth:\n    type: approle\n    mount: m\n"),
        ] {
            let c = text.and_then(config);
            assert!(c.is_none(), "{text:?}");
            for macos in [false, true] {
                let asked = Asked::default();
                let step = planned(&h, c.as_ref(), macos, false, VAULT_AT, &[], &asked).unwrap();
                assert!(step.is_none());
                assert_eq!(asked.counts(), (0, 0, 0), "{text:?} macos {macos}");
                assert_eq!(token_asked(step), 0);
            }
        }
        assert!(std::fs::read_dir(&h.files.private)
            .unwrap()
            .next()
            .is_none());
        assert!(matches!(
            open_minting(true, || Err(EnrollError::MissingToken)),
            Err(EnrollError::MissingToken)
        ));
    }

    #[test]
    fn the_plan_mints_when_asked_and_takes_back_a_login_no_longer_asked_for() {
        let h = host("plan");
        let mints = config(MINTS);
        let asked = Asked::default();
        let step = planned(
            &h,
            mints.as_ref(),
            false,
            false,
            VAULT_AT,
            &["other"],
            &asked,
        );
        assert!(matches!(step, Ok(Some(MintingStep::Mint(_, ref m))) if m == "m"));
        assert_eq!(asked.counts(), (0, 1, 1));
        assert_eq!(token_asked(step.unwrap()), 1);

        let asked = Asked::default();
        let step = planned(&h, mints.as_ref(), false, true, VAULT_AT, &[], &asked);
        assert!(matches!(step, Ok(Some(MintingStep::Mint(..)))));
        assert_eq!(asked.counts(), (1, 1, 1));

        let asked = Asked::default();
        let step = planned(&h, None, false, true, &format!("{VAULT_AT}/"), &[], &asked);
        assert!(matches!(step, Ok(Some(MintingStep::Withdraw(_)))));
        assert_eq!(asked.counts(), (1, 0, 1));
        assert_eq!(token_asked(step.unwrap()), 1);

        let asked = Asked::default();
        let e = planned(&h, mints.as_ref(), true, false, VAULT_AT, &[], &asked).unwrap_err();
        assert!(matches!(e, EnrollError::MintingOnMacos), "{e:?}");
        assert_eq!(asked.counts(), (0, 0, 0));
    }

    #[test]
    fn the_mount_and_address_refusals_come_before_any_file_is_touched() {
        let h = host("plan-refused");
        let mints = config(MINTS);
        let asked = Asked::default();
        let e = planned(&h, mints.as_ref(), false, false, VAULT_AT, &["m/"], &asked).unwrap_err();
        assert!(matches!(e, EnrollError::InvalidVaultMount(_)), "{e:?}");
        assert_eq!(asked.counts(), (0, 1, 0));

        for config in [mints.as_ref(), None] {
            let asked = Asked::default();
            let e = planned(
                &h,
                config,
                false,
                true,
                "https://vault.old:8200",
                &[],
                &asked,
            )
            .unwrap_err()
            .to_string();
            assert!(
                e.contains("https://vault.old:8200") && e.contains(VAULT_AT),
                "{e}"
            );
            assert_eq!(asked.counts(), (1, 0, 0));
        }

        h.write_state(&["old"]);
        let before = h.read_state();
        let asked = Asked::default();
        let e = planned(&h, mints.as_ref(), false, true, VAULT_AT, &[], &asked)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(MOUNT) && e.contains("minting.yaml vault.auth.mount is m"),
            "{e}"
        );
        assert_eq!(asked.counts(), (1, 1, 1));
        assert_eq!(h.read_state(), before);
        assert!(!h.role_id().exists() && !h.files.custody_path().exists());
    }

    #[tokio::test]
    async fn a_withdrawal_also_destroys_the_secret_ids_vault_lists_for_the_role() {
        let h = host("withdraw-listed");
        egress(&h, &Fake::default()).await.unwrap();
        let fake = Fake {
            listed: strings(&["stray", "acc-new"]),
            state_at_destroy: Some(h.files.state_path()),
            ..Fake::default()
        };
        assert_eq!(withdraw_egress(&fake, &h.files, &fake).await.unwrap(), 2);
        let log = fake.log();
        assert_eq!(
            log,
            strings(&[
                RELOAD,
                RESTART,
                &format!("list {MOUNT}"),
                &format!("destroy {MOUNT} acc-new"),
                &format!("destroy {MOUNT} stray"),
            ])
        );
        for at_destroy in fake.seen.borrow().iter() {
            assert_eq!(at_destroy.retiring, strings(&["acc-new", "stray"]));
        }
        assert!(!h.files.state_path().exists());
    }

    #[tokio::test]
    async fn a_list_that_fails_is_tolerated_only_when_vault_no_longer_has_the_role() {
        let h = host("withdraw-list-fails");
        egress(&h, &Fake::default()).await.unwrap();
        let fake = Fake {
            fail: [format!("list {MOUNT}")].into(),
            ..Fake::default()
        };
        assert!(withdraw_egress(&fake, &h.files, &fake).await.is_err());
        assert!(!fake.log().iter().any(|l| l.starts_with("destroy")));
        assert_eq!(h.read_state().live, strings(&["acc-new"]));

        let fake = Fake {
            fail: [format!("list {MOUNT}")].into(),
            role_gone: true,
            ..Fake::default()
        };
        assert_eq!(withdraw_egress(&fake, &h.files, &fake).await.unwrap(), 1);
        assert!(fake.log().contains(&format!("destroy {MOUNT} acc-new")));
        assert!(!h.files.state_path().exists());
    }

    #[test]
    fn only_github_apps_make_the_daemon_mint() {
        let h = host("mints");
        yaml_perms(&h, MINTS);
        assert_eq!(
            parsed(&h).map(|c| c.vault.approle_mount),
            Some("m".to_string())
        );
        yaml_perms(&h, "vault:\n  auth:\n    type: approle\n    mount: m\n");
        assert!(parsed(&h).is_none());
    }

    #[test]
    fn a_minting_yaml_that_cannot_be_used_names_its_path_and_requirement() {
        let (d, _) = scratch_anchor("minting-load");
        let path = d.join("minting.yaml");
        assert_eq!(load(&path).unwrap(), None);
        for (mode, text) in [
            (0o644, "vault:\n  auth:\n    type: approle\n    mount: m\n"),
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
    fn the_minting_path_and_the_names_are_the_ones_the_egress_daemon_reads() {
        assert_eq!(minting_path(), Path::new("/etc/maknae/egress/minting.yaml"));
        assert_eq!(ROLE, "maknae-egress");
        assert_eq!(UNIT, "maknae-egress.service");
        let h = host("names");
        assert_eq!(
            h.files.custody_path().file_name().unwrap(),
            format!("{}.cred", maknae_vault::EGRESS_SECRET_ID_CRED_NAME).as_str()
        );
        assert_eq!(
            parent(ContentKind::EnrollState),
            Path::new("/etc/maknae/private")
        );
        assert_eq!(
            row(ContentKind::EnrollState).path,
            Path::new("/etc/maknae/private/maknae-egress-enroll-state.yaml")
        );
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
            &s.vault.url,
            &s.ca,
            MaknaeSecret::new(Zeroizing::new("t".to_string())).unwrap(),
        )
        .unwrap()
    }

    fn real(client: &maknae_vault::OperatorClient) -> RealMintingOps<'_> {
        RealMintingOps {
            client,
            verbose: false,
        }
    }

    #[tokio::test]
    async fn the_real_adapters_speak_to_vault_for_the_egress_role() {
        let s = stub(|method, path| {
            if path.starts_with("/v1/auth/gone/") {
                (404, r#"{"errors":[]}"#.into())
            } else if path.ends_with("/role-id") {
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
        let ops = real(&client);
        assert_eq!(ops.read_role_id("m1").await.unwrap(), "rid-7");
        assert_eq!(
            ops.list_accessors("m1").await.unwrap(),
            strings(&["a1", "a2"])
        );
        ops.destroy("m1", "acc-9").await.unwrap();
        assert!(ops.role_exists("m1").await.unwrap());
        assert!(!ops.role_exists("gone").await.unwrap());
        let seen = s.vault.seen();
        for want in [
            "/v1/auth/m1/role/maknae-egress/role-id",
            "/v1/auth/m1/role/maknae-egress/secret-id",
            "/v1/auth/m1/role/maknae-egress/secret-id-accessor/destroy",
        ] {
            assert!(
                seen.iter().any(|(_, p)| p.starts_with(want)),
                "{want}: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_real_adapters_report_what_vault_refuses() {
        let broken = stub(|_, _| (500, r#"{"errors":["boom"]}"#.into()));
        let client = operator(&broken);
        let ops = real(&client);
        assert!(ops.destroy("m1", "acc").await.is_err());
        assert!(ops.read_role_id("m1").await.is_err());
        assert!(ops.list_accessors("m1").await.is_err());
        assert!(ops.mint("m1").await.is_err());
        assert!(ops.role_exists("m1").await.is_err());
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
        let out = real(&client)
            .seal(&secret, Path::new("/nonexistent-maknae-dir/x.cred"))
            .await;
        assert!(
            matches!(&out, Err(EnrollError::Command { program, .. }) if program == "systemd-creds encrypt"),
            "{out:?}"
        );
    }

    #[test]
    fn a_sealed_credential_gets_the_rows_mode_at_the_path_it_was_sealed_to() {
        let h = host("own-sealed");
        let custody = h.files.custody_path();
        std::fs::write(&custody, "sealed").unwrap();
        std::fs::set_permissions(&custody, std::fs::Permissions::from_mode(0o644)).unwrap();
        own_sealed(&custody, &Mine).unwrap();
        assert_eq!(std::fs::metadata(&custody).unwrap().mode() & 0o7777, 0o400);
    }

    #[tokio::test]
    async fn a_login_minting_no_longer_asks_for_is_withdrawn_on_the_next_enroll() {
        let h = host("withdraw");
        let fake = Fake::default();
        assert!(!h.has_state());
        egress(&h, &fake).await.unwrap();
        assert!(h.has_state());
        let gone = [
            h.role_id(),
            h.files.custody_path(),
            h.files.state_path(),
            h.drop_in(),
        ];
        assert!(gone.iter().all(|p| p.exists()));

        let fake = h.probing();
        assert_eq!(withdraw_egress(&fake, &h.files, &fake).await.unwrap(), 1);
        for p in &gone {
            assert!(!p.exists(), "{}", p.display());
        }
        assert!(!h.files.units.join("maknae-egress.service.d").exists());
        assert!(!h.has_state());
        assert_eq!(
            fake.log(),
            strings(&[
                RELOAD,
                RESTART,
                &format!("list {MOUNT}"),
                &format!("destroy {MOUNT} acc-new")
            ])
        );
        assert_eq!(
            *fake.at.borrow(),
            [
                (RELOAD.to_string(), false, true),
                (RESTART.to_string(), false, false),
            ]
        );
    }

    #[tokio::test]
    async fn a_withdrawal_whose_destroy_fails_keeps_the_state_and_names_what_is_still_live() {
        let h = host("withdraw-fails");
        let fake = Fake {
            fail: [format!("destroy {MOUNT} acc-new")].into(),
            ..Fake::default()
        };
        egress(&h, &Fake::default()).await.unwrap();
        let e = withdraw_egress(&fake, &h.files, &fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::MemberRetireFailed { accessors, cause: None, .. } if accessors == &strings(&["acc-new"])),
            "{e:?}"
        );
        let shown = super::super::EnrollError::MintingWithdrawFailed(Box::new(e)).to_string();
        for want in [
            "acc-new",
            &h.files.state_path().display().to_string(),
            "the next `maknae enroll` retries them",
        ] {
            assert!(shown.contains(want), "{want}: {shown}");
        }
        assert_eq!(h.read_state().retiring, strings(&["acc-new"]));
        assert!(h.read_state().live.is_empty());
        assert!(!h.role_id().exists());
        assert!(!h.files.custody_path().exists());
        assert!(fake.log().contains(&RESTART.to_string()));

        let again = Fake::default();
        assert_eq!(withdraw_egress(&again, &h.files, &again).await.unwrap(), 1);
        assert!(again.log().contains(&format!("destroy {MOUNT} acc-new")));
        assert!(!h.files.state_path().exists());
    }

    #[tokio::test]
    async fn a_withdrawal_destroys_every_recorded_secret_id_live_pending_and_retiring() {
        let h = host("withdraw-all");
        h.files
            .write_state(&AgentState {
                approle_mount: MOUNT.into(),
                role: ROLE.into(),
                live: strings(&["acc-l"]),
                pending: strings(&["acc-p", "acc-l"]),
                retiring: strings(&["acc-r"]),
                ..AgentState::default()
            })
            .unwrap();
        let fake = Fake {
            state_at_destroy: Some(h.files.state_path()),
            ..Fake::default()
        };
        assert_eq!(withdraw_egress(&fake, &h.files, &fake).await.unwrap(), 3);
        for at_destroy in fake.seen.borrow().iter() {
            let mut recorded = at_destroy.retiring.clone();
            recorded.sort();
            assert_eq!(recorded, strings(&["acc-l", "acc-p", "acc-r"]));
            assert!(at_destroy.live.is_empty() && at_destroy.pending.is_empty());
        }
        assert_eq!(fake.seen.borrow().len(), 3);
        let mut destroyed: Vec<String> = fake
            .log()
            .into_iter()
            .filter(|l| l.starts_with("destroy "))
            .collect();
        destroyed.sort();
        assert_eq!(
            destroyed,
            strings(&[
                &format!("destroy {MOUNT} acc-l"),
                &format!("destroy {MOUNT} acc-p"),
                &format!("destroy {MOUNT} acc-r"),
            ])
        );
        assert!(!h.files.state_path().exists());
    }

    #[tokio::test]
    async fn a_withdrawal_completes_once_vault_no_longer_has_the_role_or_mount() {
        let h = host("withdraw-gone");
        egress(&h, &Fake::default()).await.unwrap();
        let fake = Fake {
            fail: [format!("destroy {MOUNT} acc-new")].into(),
            role_gone: true,
            ..Fake::default()
        };
        assert_eq!(withdraw_egress(&fake, &h.files, &fake).await.unwrap(), 1);
        assert!(fake.log().contains(&format!("role_exists {MOUNT}")));
        assert!(!h.files.state_path().exists());
    }

    #[tokio::test]
    async fn a_withdrawal_that_cannot_restart_reaches_no_vault_and_keeps_the_state() {
        let h = host("withdraw-restart");
        egress(&h, &Fake::default()).await.unwrap();
        let fake = Fake {
            fail: [RESTART.to_string()].into(),
            ..Fake::default()
        };
        assert!(withdraw_egress(&fake, &h.files, &fake).await.is_err());
        assert_eq!(fake.log(), strings(&[RELOAD, RESTART]));
        assert!(!h.files.custody_path().exists());
        assert_eq!(h.read_state().live, strings(&["acc-new"]));
    }

    #[tokio::test]
    async fn a_state_with_no_mount_is_removed_with_the_login_and_reaches_no_vault() {
        let h = host("withdraw-no-mount");
        h.files.write_state(&AgentState::default()).unwrap();
        std::fs::write(h.role_id(), ROLE_ID).unwrap();
        let fake = Fake::default();
        assert_eq!(withdraw_egress(&fake, &h.files, &fake).await.unwrap(), 0);
        assert_eq!(fake.log(), strings(&[RELOAD, RESTART]));
        assert!(!h.role_id().exists());
        assert!(!h.has_state());
    }

    #[tokio::test]
    async fn a_withdrawal_while_another_enroll_holds_the_slot_changes_nothing() {
        let h = host("withdraw-locked");
        egress(&h, &Fake::default()).await.unwrap();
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
        let fake = Fake::default();
        let e = withdraw_egress(&fake, &h.files, &fake).await.unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m.contains("another maknae enroll is running")),
            "{e:?}"
        );
        assert!(fake.log().is_empty(), "{:?}", fake.log());
        assert!(h.role_id().exists() && h.files.custody_path().exists());
        assert_eq!(h.read_state().live, strings(&["acc-new"]));
    }

    #[tokio::test]
    async fn a_withdrawal_cut_after_the_reload_keeps_the_login_files_and_runs_again() {
        let h = host("withdraw-reload");
        egress(&h, &Fake::default()).await.unwrap();
        let fake = Fake {
            fail: [RELOAD.to_string()].into(),
            ..Fake::default()
        };
        assert!(withdraw_egress(&fake, &h.files, &fake).await.is_err());
        assert_eq!(fake.log(), strings(&[RELOAD]));
        assert!(!h.drop_in().exists());
        assert!(h.files.custody_path().exists() && h.role_id().exists());
        assert_eq!(h.read_state().live, strings(&["acc-new"]));

        let again = Fake::default();
        assert_eq!(withdraw_egress(&again, &h.files, &again).await.unwrap(), 1);
        assert!(!h.files.custody_path().exists() && !h.files.state_path().exists());
    }

    #[tokio::test]
    async fn a_drop_in_that_cannot_be_removed_stops_the_withdrawal_before_anything_else() {
        let h = host("withdraw-drop-in-stuck");
        egress(&h, &Fake::default()).await.unwrap();
        std::fs::remove_file(h.drop_in()).unwrap();
        std::fs::create_dir_all(h.drop_in().join("inner")).unwrap();
        let fake = Fake::default();
        let e = withdraw_egress(&fake, &h.files, &fake)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains(&h.drop_in().display().to_string()), "{e}");
        assert!(fake.log().is_empty(), "{:?}", fake.log());
        assert!(h.files.custody_path().exists() && h.role_id().exists());
    }

    #[tokio::test]
    async fn withdrawing_keeps_another_drop_in_and_its_directory() {
        let h = host("withdraw-sibling");
        egress(&h, &Fake::default()).await.unwrap();
        let sibling = h.files.units.join("maknae-egress.service.d/60-site.conf");
        std::fs::write(&sibling, "[Service]\n").unwrap();
        let fake = Fake::default();
        withdraw_egress(&fake, &h.files, &fake).await.unwrap();
        assert!(!h.drop_in().exists());
        assert!(sibling.exists());
    }

    #[test]
    fn a_recorded_login_is_touched_only_at_the_vault_it_was_placed_in() {
        let bounds = Path::new("/etc/maknae/egress-bounds.yaml");
        let at = "https://vault.old:8200";
        for same in [at, "https://vault.old:8200/"] {
            check_login_vault(bounds, Ok(at.into()), same).unwrap();
        }
        let e = check_login_vault(bounds, Ok(at.into()), "https://vault.new:8200")
            .unwrap_err()
            .to_string();
        for want in [
            "/etc/maknae/private/maknae-egress-enroll-state.yaml",
            "the Vault at https://vault.old:8200",
            "/etc/maknae/egress-bounds.yaml",
            "--vault-url is https://vault.new:8200",
            "nothing was changed",
            "--vault-url https://vault.old:8200",
        ] {
            assert!(e.contains(want), "{want}: {e}");
        }
        let e = check_login_vault(bounds, Err("SENTINEL-UNREADABLE".into()), at)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("SENTINEL-UNREADABLE") && e.contains("nothing was changed"),
            "{e}"
        );
    }

    #[test]
    fn a_login_file_that_cannot_be_removed_is_refused_naming_it() {
        let h = host("withdraw-stuck");
        let stuck = h.files.custody_path();
        std::fs::create_dir(&stuck).unwrap();
        std::fs::write(stuck.join("inner"), "x").unwrap();
        let e = h.files.remove_login().unwrap_err().to_string();
        assert!(e.contains(&stuck.display().to_string()), "{e}");
        h.files.remove_login().unwrap_err();
        std::fs::remove_dir_all(&stuck).unwrap();
        h.files.remove_login().unwrap();
    }

    #[tokio::test]
    async fn a_withdrawal_reports_what_it_destroyed_or_says_the_host_is_enrolled() {
        let h = host("withdraw-minting");
        egress(&h, &Fake::default()).await.unwrap();
        let fake = Fake::default();
        let out = super::super::withdraw_minting(
            super::super::Locale::EnUs,
            &h.files,
            &fake,
            &fake,
            "SUMMARY-LINE".to_string(),
        )
        .await
        .unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        assert!(
            lines[0].contains("no GitHub App") && lines[0].contains(" 1 SecretID"),
            "{out}"
        );
        assert_eq!(lines[1], "SUMMARY-LINE");

        egress(&h, &Fake::default()).await.unwrap();
        let fake = Fake {
            fail: [RESTART.to_string()].into(),
            ..Fake::default()
        };
        let e = super::super::withdraw_minting(
            super::super::Locale::EnUs,
            &h.files,
            &fake,
            &fake,
            String::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, EnrollError::MintingWithdrawFailed(_)), "{e:?}");
        assert!(e.to_string().starts_with("the host is enrolled;"), "{e}");
    }

    #[tokio::test]
    async fn the_egress_secret_id_is_still_placed_when_minting_is_configured() {
        let h = host("place-minting");
        let fake = Fake::default();
        let out = super::super::place_minting(
            super::super::Locale::EnUs,
            &h.files,
            &fake,
            &fake,
            MOUNT,
            "SUMMARY-LINE".to_string(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read_to_string(h.role_id()).unwrap(), ROLE_ID);
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path()).unwrap(),
            SENTINEL
        );
        assert!(
            fake.log().contains(&RESTART.to_string()),
            "{:?}",
            fake.log()
        );
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        assert!(
            lines[0].contains("the Egress Daemon") && lines[0].contains(MOUNT),
            "{out}"
        );
        assert_eq!(lines[1], "SUMMARY-LINE");

        let h = host("place-minting-fails");
        let fake = Fake {
            fail: [format!("mint {MOUNT}")].into(),
            ..Fake::default()
        };
        let e = super::super::place_minting(
            super::super::Locale::EnUs,
            &h.files,
            &fake,
            &fake,
            MOUNT,
            String::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, EnrollError::MintingFailed(_)), "{e:?}");
        assert!(!h.files.custody_path().exists());
    }

    #[test]
    fn a_mount_other_than_the_recorded_one_is_refused_before_anything_is_written_naming_its_source()
    {
        let h = host("recorded");
        check_recorded_mount(&h.files, MOUNT).unwrap();
        h.files
            .write_state(&AgentState {
                approle_mount: "custom".into(),
                role: ROLE.into(),
                live: strings(&["acc-old"]),
                ..AgentState::default()
            })
            .unwrap();
        check_recorded_mount(&h.files, "custom").unwrap();
        let before = std::fs::read_dir(&h.files.private).unwrap().count();
        let EnrollError::State(m) = check_recorded_mount(&h.files, MOUNT).unwrap_err() else {
            panic!("not a state refusal")
        };
        for part in [
            h.files.state_path().display().to_string(),
            "on AppRole mount custom, but minting.yaml vault.auth.mount is ".to_string(),
            "set minting.yaml vault.auth.mount to custom".to_string(),
        ] {
            assert!(m.contains(&part), "{part} not in {m}");
        }
        assert_eq!(std::fs::read_dir(&h.files.private).unwrap().count(), before);
        assert!(!h.files.egress.join("role-id").exists());
    }
}
