//! `maknaed`'s AppRole login when Vault is the internal CA. Enroll seals a SecretID for it on the
//! role `maknaed`, and takes the login back once `tls.internal.ca` is no longer `vault`.
use super::agent::{dedup, io_error, is_not_found, AgentState};
use super::agent_access::Run;
use super::artifact_table::{self, Artifact, ContentKind};
use super::artifact_write;
use super::egress_minting::{root_anchor, try_restart, AsOwner};
use super::secret_slot::{self, SecretSlot};
use super::EnrollError;
use maknae_config::Value;
use maknae_io::{FileOwner, MaknaeSecret, Mode, TargetRequired};
use maknae_msgs::{msg, Locale, MsgId};
use maknae_vault::{CaChoice, TlsConfig, VaultCaAuth, VaultCaConfig};
use std::path::{Path, PathBuf};

pub(crate) const ROLE: &str = "maknaed";
pub(crate) const UNIT: &str = "maknaed.service";
const LABEL: &str = "maknaed";
const DROP_IN: &str = "50-vault-ca.conf";
const SMALL_FILE: u64 = 64 * 1024;
const VAULT_CA_COPY: &str = "/etc/maknae/tls/vault-ca.crt";

/// The Vault that holds `maknaed`'s login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoginVault {
    pub url: String,
    pub namespace: Option<String>,
    pub ca_file: PathBuf,
}

impl LoginVault {
    pub(crate) fn of(vault: &VaultCaConfig) -> Self {
        Self {
            url: vault.url.clone(),
            namespace: vault.namespace.clone(),
            ca_file: vault.ca_file.clone(),
        }
    }

    fn named(&self) -> String {
        named(&self.url, self.namespace.as_deref())
    }

    fn is(&self, other: &LoginVault) -> bool {
        self.url.trim_end_matches('/') == other.url.trim_end_matches('/')
            && self.namespace == other.namespace
    }

    /// The CA file enroll trusts this Vault with: `--vault-ca` when the file is the copy this
    /// enroll writes from it, otherwise the file itself.
    pub(crate) fn trusted_with(&self, vault_ca_flag: &Path) -> PathBuf {
        if self.ca_file == Path::new(VAULT_CA_COPY) {
            vault_ca_flag.to_path_buf()
        } else {
            self.ca_file.clone()
        }
    }
}

fn named(url: &str, namespace: Option<&str>) -> String {
    match namespace {
        Some(ns) => format!("{url} (namespace {ns})"),
        None => url.to_string(),
    }
}

/// The Vault of `--vault-url` is the CA's when the URLs match and the CA names no namespace.
pub(crate) fn same_vault(enroll_url: &str, ca_url: &str, ca_namespace: Option<&str>) -> bool {
    ca_namespace.is_none() && enroll_url.trim_end_matches('/') == ca_url.trim_end_matches('/')
}

/// The record of `maknaed`'s login: the accessors, and the Vault they are in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub state: AgentState,
    pub vault: LoginVault,
}

impl Record {
    fn to_yaml(&self) -> Result<String, EnrollError> {
        let mut doc = maknae_config::load_str(&self.state.to_yaml())
            .map_err(|e| EnrollError::State(format!("{WHAT}: {e}")))?;
        let s = |v: &str| Value::Str(v.to_string());
        let mut vault = vec![("url".to_string(), s(&self.vault.url))];
        if let Some(ns) = &self.vault.namespace {
            vault.push(("namespace".to_string(), s(ns)));
        }
        vault.push((
            "ca_file".to_string(),
            s(&self.vault.ca_file.to_string_lossy()),
        ));
        match &mut doc {
            Value::Map(entries) => entries.push(("vault".to_string(), Value::Map(vault))),
            _ => return Err(EnrollError::State(format!("{WHAT} is not a map"))),
        }
        Ok(artifact_write::emit_yaml(artifact_write::yaml_of(&doc)))
    }

    fn parse(text: &str) -> Result<Self, EnrollError> {
        let state = AgentState::parse(text)?;
        let doc = maknae_config::load_str(text)
            .map_err(|e| EnrollError::State(format!("{WHAT}: {e}")))?;
        let bad = |why: &str| EnrollError::State(format!("{WHAT}: vault.{why}"));
        let Some(Value::Map(vault)) = field(&doc, "vault") else {
            return Err(EnrollError::State(format!("{WHAT}: vault is missing")));
        };
        let text_at = |key: &str| match vault.iter().find(|(k, _)| k == key) {
            None => Ok(None),
            Some((_, Value::Str(s))) => Ok(Some(s.clone())),
            Some(_) => Err(bad(&format!("{key} is not a string"))),
        };
        let url = text_at("url")?.ok_or_else(|| bad("url is missing"))?;
        let ca_file = PathBuf::from(text_at("ca_file")?.ok_or_else(|| bad("ca_file is missing"))?);
        if !ca_file.is_absolute() {
            return Err(bad("ca_file is not an absolute path"));
        }
        Ok(Self {
            state,
            vault: LoginVault {
                url,
                namespace: text_at("namespace")?,
                ca_file,
            },
        })
    }
}

const WHAT: &str = "maknaed's login record";

fn field<'a>(doc: &'a Value, key: &str) -> Option<&'a Value> {
    match doc {
        Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

pub(crate) trait DaemonOps {
    async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError>;
    async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError>;
    async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError>;
    async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError>;
    async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError>;
    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError>;
    /// Removes what holds the SecretID outside its custody file: the keychain item on macOS.
    async fn forget(&self) -> Result<(), EnrollError>;
}

fn row(kind: ContentKind, macos: bool) -> Artifact {
    artifact_table::daemon_login_rows(macos)
        .into_iter()
        .find(|a| a.content == kind)
        .expect("the login rows carry one row of each kind")
}

fn leaf(a: &Artifact) -> PathBuf {
    PathBuf::from(a.path.file_name().expect("a row path has a file name"))
}

/// Where this host keeps `maknaed`'s login; `root` owns every file.
#[derive(Debug)]
pub(crate) struct DaemonFiles {
    pub private: PathBuf,
    pub units: PathBuf,
    pub root: FileOwner,
    pub macos: bool,
}

impl DaemonFiles {
    pub(crate) fn host(macos: bool) -> Self {
        Self {
            private: row(ContentKind::DaemonEnrollState, macos)
                .path
                .parent()
                .expect("a row path has a parent")
                .to_path_buf(),
            units: PathBuf::from(super::agent_unit::UNIT_DIR),
            root: FileOwner { uid: 0, gid: 0 },
            macos,
        }
    }

    fn custody_leaf(&self) -> PathBuf {
        leaf(&row(ContentKind::SealedDaemonSecretId, self.macos))
    }

    pub(crate) fn custody_path(&self) -> PathBuf {
        self.private.join(self.custody_leaf())
    }

    fn state_leaf(&self) -> PathBuf {
        leaf(&row(ContentKind::DaemonEnrollState, self.macos))
    }

    fn state_path(&self) -> PathBuf {
        self.private.join(self.state_leaf())
    }

    fn anchor(&self, dir: &Path, mode_mask: u32) -> Result<Option<maknae_io::Anchor>, EnrollError> {
        root_anchor(dir, self.root.uid, mode_mask)
    }

    fn lock_slot(&self) -> Result<Option<maknae_io::AnchorLock>, EnrollError> {
        let Some(private) = self.anchor(&self.private, 0o027)? else {
            return Ok(None);
        };
        private.try_lock_exclusive().map(Some).map_err(|e| match e {
            maknae_io::IoError::Locked { .. } => EnrollError::State(
                "another maknae enroll is running; maknaed's SecretIDs are left as they were"
                    .to_string(),
            ),
            e => io_error(&self.private, e),
        })
    }

    pub(crate) fn read_record(&self) -> Result<Option<Record>, EnrollError> {
        let Some(anchor) = self.anchor(&self.private, 0o027)? else {
            return Ok(None);
        };
        let target = TargetRequired {
            owner: Some(self.root.uid),
            mode_mask: Some(0o077),
            nlink_exactly_one: true,
            regular_file: true,
            max_bytes: Some(SMALL_FILE),
        };
        let path = self.state_path();
        match anchor.read(&self.state_leaf(), None, target) {
            Ok(out) => std::str::from_utf8(&out.value)
                .map_err(|_| EnrollError::State(format!("{} is not UTF-8", path.display())))
                .and_then(Record::parse)
                .map(Some)
                .map_err(|e| EnrollError::State(format!("{}: {e}", path.display()))),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    fn write_record(&self, record: &Record) -> Result<(), EnrollError> {
        let r = row(ContentKind::DaemonEnrollState, self.macos);
        let anchor = self.anchor(&self.private, 0o027)?.ok_or_else(|| {
            EnrollError::State(format!("{} does not exist", self.private.display()))
        })?;
        anchor
            .publish_owned(
                &leaf(&r),
                None,
                record.to_yaml()?.as_bytes(),
                Mode(r.mode),
                self.root,
            )
            .map(drop)
            .map_err(|e| io_error(&self.state_path(), e))
    }

    fn remove_in(&self, dir: &Path, mode_mask: u32, file: &Path) -> Result<(), EnrollError> {
        let Some(anchor) = self.anchor(dir, mode_mask)? else {
            return Ok(());
        };
        match anchor.remove(file, None) {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(io_error(&dir.join(file), e)),
        }
    }

    fn remove_record(&self) -> Result<(), EnrollError> {
        self.remove_in(&self.private, 0o027, &self.state_leaf())
    }

    fn drop_in_dir() -> String {
        format!("{UNIT}.d")
    }

    fn remove_drop_in(&self) -> Result<(), EnrollError> {
        let Some(anchor) = self.anchor(&self.units, 0o022)? else {
            return Ok(());
        };
        let dir = Self::drop_in_dir();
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

    /// Points the unit at the credential just sealed and restarts it if it runs; on macOS
    /// `maknaed` opens the pointer itself.
    fn activate(&self, run: &dyn Run) -> Result<(), EnrollError> {
        if self.macos {
            return Ok(());
        }
        super::agent::write_drop_in_as(
            &self.units,
            &Self::drop_in_dir(),
            DROP_IN,
            &drop_in_text(),
            self.root,
            &AsOwner(self.root),
        )?;
        super::agent_unit::systemctl(run, &["daemon-reload"])?;
        try_restart(run, UNIT)
    }

    /// The unit stops loading the credential before the file goes.
    async fn deactivate<O: DaemonOps>(&self, ops: &O, run: &dyn Run) -> Result<(), EnrollError> {
        if !self.macos {
            self.remove_drop_in()?;
            super::agent_unit::systemctl(run, &["daemon-reload"])?;
        }
        self.remove_in(&self.private, 0o027, &self.custody_leaf())?;
        ops.forget().await?;
        if self.macos {
            return Ok(());
        }
        try_restart(run, UNIT)
    }
}

pub(crate) fn drop_in_text() -> String {
    format!(
        "[Unit]\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nLoadCredentialEncrypted={}:{}\n",
        maknae_vault::DAEMON_SECRET_ID_CRED_NAME,
        row(ContentKind::SealedDaemonSecretId, false).path.display()
    )
}

/// What enroll does with `maknaed`'s login.
#[derive(Debug)]
pub(crate) enum DaemonStep {
    Place(DaemonFiles, VaultCaConfig),
    Withdraw(DaemonFiles, Record),
}

impl DaemonStep {
    /// The Vault the step reaches.
    pub(crate) fn vault(&self) -> LoginVault {
        match self {
            DaemonStep::Place(_, config) => LoginVault::of(config),
            DaemonStep::Withdraw(_, record) => record.vault.clone(),
        }
    }
}

fn approle(config: &VaultCaConfig) -> (&str, &str) {
    match &config.auth {
        VaultCaAuth::AppRole { mount, role_id } => (mount, role_id),
    }
}

/// A placement when `tls.internal.ca` is `vault`, the withdrawal of a login a record names when it
/// is not, otherwise nothing; every refusal comes before anything is written.
pub(crate) fn plan(tls: &TlsConfig, files: DaemonFiles) -> Result<Option<DaemonStep>, EnrollError> {
    let record = files.read_record()?;
    let vault = match tls.internal.ca {
        CaChoice::Vault => tls.internal.vault.as_ref(),
        CaChoice::Maknae | CaChoice::CertManager => None,
    };
    let Some(vault) = vault else {
        return Ok(record.map(|r| DaemonStep::Withdraw(files, r)));
    };
    if let Some(record) = &record {
        check_recorded(&files, record, vault)?;
    }
    Ok(Some(DaemonStep::Place(files, vault.clone())))
}

/// A login is placed only in the Vault and on the mount its record names.
fn check_recorded(
    files: &DaemonFiles,
    record: &Record,
    vault: &VaultCaConfig,
) -> Result<(), EnrollError> {
    let state = files.state_path();
    let at = LoginVault::of(vault);
    if !record.vault.is(&at) {
        return Err(EnrollError::State(format!(
            "{} records maknaed's login in the Vault at {}, but tls.internal.vault names {}; nothing was changed. Take the login back first: set tls.internal.ca to maknae and run maknae enroll, then set it to vault again and enroll",
            state.display(),
            record.vault.named(),
            at.named()
        )));
    }
    let (mount, _) = approle(vault);
    let recorded = &record.state.approle_mount;
    if !recorded.is_empty() && recorded != mount {
        return Err(EnrollError::State(format!(
            "{} records SecretIDs for {ROLE} on AppRole mount {recorded}, but tls.internal.vault.auth.mount is {mount}; set it to {recorded} and run maknae enroll again, or destroy those SecretIDs in Vault and remove the file",
            state.display()
        )));
    }
    Ok(())
}

/// Labels the port of the Vault the step reaches, then, for a placement, refuses a role whose
/// RoleID is not the configured one. Runs before anything is written.
pub(crate) async fn check<O: DaemonOps>(
    step: &DaemonStep,
    ops: &O,
    label: impl FnOnce(&str) -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    label(&step.vault().url)?;
    match step {
        DaemonStep::Place(_, config) => check_role_id(ops, config).await,
        DaemonStep::Withdraw(..) => Ok(()),
    }
}

async fn check_role_id<O: DaemonOps>(ops: &O, config: &VaultCaConfig) -> Result<(), EnrollError> {
    let (mount, role_id) = approle(config);
    if ops.read_role_id(mount).await? == role_id {
        return Ok(());
    }
    Err(EnrollError::State(format!(
        "the RoleID of the AppRole role {ROLE} on mount {mount} at {} is not tls.internal.vault.auth.role_id; set auth.role_id to that role's RoleID and enroll again; nothing was changed",
        LoginVault::of(config).named()
    )))
}

struct Slot<'a, O> {
    ops: &'a O,
    files: &'a DaemonFiles,
    mount: &'a str,
    vault: &'a LoginVault,
}

impl<O: DaemonOps> SecretSlot for Slot<'_, O> {
    type Sealed = ();

    async fn mint(&self) -> Result<(MaknaeSecret, String), EnrollError> {
        self.ops.mint(self.mount).await
    }

    fn write_state(&self, state: &AgentState) -> Result<(), EnrollError> {
        self.files.write_record(&Record {
            state: state.clone(),
            vault: self.vault.clone(),
        })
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

/// Mints and seals a new SecretID for `maknaed`, then retires the earlier ones; the count retired.
pub(crate) async fn enroll_daemon<O: DaemonOps>(
    ops: &O,
    files: &DaemonFiles,
    run: &dyn Run,
    vault: &VaultCaConfig,
) -> Result<usize, EnrollError> {
    let _slot = files.lock_slot()?;
    let prior = files.read_record()?;
    if let Some(record) = &prior {
        check_recorded(files, record, vault)?;
    }
    check_role_id(ops, vault).await?;
    let (mount, _) = approle(vault);
    let at = LoginVault::of(vault);
    let base = AgentState {
        approle_mount: mount.to_string(),
        role: ROLE.to_string(),
        ..prior.map(|r| r.state).unwrap_or_default()
    };
    let slot = Slot {
        ops,
        files,
        mount,
        vault: &at,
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
    slot.write_state(&live)?;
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

/// Takes back the login `record` names: the unit stops loading it and the custody goes before
/// Vault is reached, then every SecretID recorded or listed for the role is destroyed in the
/// Vault the record names, and the record goes last so a failure is retried by the next enroll.
pub(crate) async fn withdraw_daemon<O: DaemonOps>(
    ops: &O,
    files: &DaemonFiles,
    run: &dyn Run,
) -> Result<usize, EnrollError> {
    let _slot = files.lock_slot()?;
    let Some(prior) = files.read_record()? else {
        return Ok(0);
    };
    files.deactivate(ops, run).await?;
    let mount = prior.state.approle_mount.clone();
    let listed = if mount.is_empty() {
        Vec::new()
    } else {
        match ops.list_accessors(&mount).await {
            Ok(listed) => listed,
            Err(e) => match ops.role_exists(&mount).await {
                Ok(false) => Vec::new(),
                Ok(true) | Err(_) => return Err(e),
            },
        }
    };
    let state = &prior.state;
    let all = dedup(
        state
            .live
            .iter()
            .chain(&state.pending)
            .chain(&state.retiring)
            .chain(&listed),
    );
    let slot = Slot {
        ops,
        files,
        mount: &mount,
        vault: &prior.vault,
    };
    let retiring = AgentState {
        live: Vec::new(),
        pending: Vec::new(),
        retiring: all.clone(),
        ..prior.state.clone()
    };
    slot.write_state(&retiring)?;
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
    files.remove_record()?;
    Ok(all.len())
}

/// Where enroll reaches a Vault, and with which CA file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VaultAt {
    pub url: String,
    pub namespace: Option<String>,
    pub ca: PathBuf,
}

/// The Vault the step reaches and the CA file enroll trusts it with, refused when that file
/// does not exist.
pub(crate) fn vault_at(
    step: &DaemonStep,
    vault_ca_flag: &Path,
    present: impl Fn(&Path) -> std::io::Result<bool>,
) -> Result<VaultAt, EnrollError> {
    let vault = step.vault();
    let ca = vault.trusted_with(vault_ca_flag);
    let missing = |why: String| {
        EnrollError::State(format!(
            "tls.internal.vault.ca_file {}: {why}; nothing was changed",
            ca.display()
        ))
    };
    match present(&ca) {
        Ok(true) => {}
        Ok(false) => return Err(missing("does not exist".to_string())),
        Err(e) => return Err(missing(e.to_string())),
    }
    Ok(VaultAt {
        url: vault.url,
        namespace: vault.namespace,
        ca,
    })
}

/// What [`open_vaults`] decides from.
pub(crate) struct Intake<'a> {
    /// The Egress Daemon's minting login is to be placed or taken back, at `enroll`.
    pub minting: bool,
    pub enroll: VaultAt,
    /// The Vault `maknaed`'s login step reaches.
    pub daemon: Option<VaultAt>,
    pub terminal: bool,
    pub token_file: Option<&'a Path>,
}

/// The clients of the minting step and of `maknaed`'s login step. The operator's token, from
/// `--token-file` or the prompt, goes to `--vault-url`'s Vault and to the CA's when it is the
/// same Vault; another Vault gets a token asked at the terminal, never `--token-file`, and with
/// no terminal enroll refuses before any token is read.
pub(crate) fn open_vaults<C>(
    i: &Intake<'_>,
    intake: impl FnOnce() -> Result<MaknaeSecret, EnrollError>,
    prompt: impl FnOnce(&VaultAt) -> Result<MaknaeSecret, EnrollError>,
    connect: impl Fn(&VaultAt, &MaknaeSecret) -> Result<C, EnrollError>,
) -> Result<(Option<C>, Option<C>), EnrollError> {
    let shared = i
        .daemon
        .as_ref()
        .filter(|d| same_vault(&i.enroll.url, &d.url, d.namespace.as_deref()));
    let other = i.daemon.as_ref().filter(|_| shared.is_none());
    if let Some(other) = other {
        if !i.terminal {
            let named = named(&other.url, other.namespace.as_deref());
            let file = i
                .token_file
                .map(|_| "; --token-file is sent only to --vault-url")
                .unwrap_or_default();
            return Err(EnrollError::State(format!(
                "tls.internal.vault is another Vault than --vault-url, and enroll needs a token for the Vault at {named}{file}; run maknae enroll at a terminal to be asked for it; nothing was changed"
            )));
        }
    }
    let token = (i.minting || shared.is_some()).then(intake).transpose()?;
    let minting = match (&token, i.minting) {
        (Some(t), true) => Some(connect(&i.enroll, t)?),
        _ => None,
    };
    let daemon = match (shared, other, &token) {
        (Some(at), _, Some(t)) => Some(connect(at, t)?),
        (_, Some(at), _) => {
            let own = prompt(at)?;
            Some(connect(at, &own)?)
        }
        _ => None,
    };
    Ok((minting, daemon))
}

const MACOS_RESTART_MAKNAED: &str = "sudo launchctl kickstart -k system/io.maknae.maknaed";

/// Runs once the host's enrollment is complete, so a failure here leaves it in place.
pub(crate) async fn apply<O: DaemonOps>(
    locale: Locale,
    step: &DaemonStep,
    run: &dyn Run,
    ops: &O,
    summary: String,
) -> Result<String, EnrollError> {
    let (line, files) = match step {
        DaemonStep::Place(files, config) => {
            let retired = enroll_daemon(ops, files, run, config)
                .await
                .map_err(|e| EnrollError::DaemonLoginFailed(Box::new(e)))?;
            let (mount, _) = approle(config);
            let line = msg(locale, MsgId::EnrollMintingEnrolled)
                .replace("{member}", ROLE)
                .replace("{mount}", mount)
                .replace("{count}", &retired.to_string());
            (line, files)
        }
        DaemonStep::Withdraw(files, _) => {
            let destroyed = withdraw_daemon(ops, files, run)
                .await
                .map_err(|e| EnrollError::DaemonLoginWithdrawFailed(Box::new(e)))?;
            let line = msg(locale, MsgId::EnrollDaemonLoginWithdrawn)
                .replace("{count}", &destroyed.to_string());
            (line, files)
        }
    };
    if !files.macos {
        return Ok(format!("{line}\n{summary}"));
    }
    let restart = msg(locale, MsgId::EnrollDaemonLoginRestartMacos)
        .replace("{command}", MACOS_RESTART_MAKNAED);
    Ok(format!("{line}\n{restart}\n{summary}"))
}

/// The token prompt for a CA Vault that is not `--vault-url`'s, naming it.
pub(crate) fn prompt(locale: Locale, at: &VaultAt) -> String {
    format!(
        "{} {}",
        named(&at.url, at.namespace.as_deref()),
        msg(locale, MsgId::EnrollTokenPrompt)
    )
}

pub(crate) struct RealDaemonOps<'a> {
    pub client: &'a maknae_vault::OperatorClient,
    #[cfg(not(target_os = "macos"))]
    pub verbose: bool,
    #[cfg(target_os = "macos")]
    pub team: &'a str,
}

impl DaemonOps for RealDaemonOps<'_> {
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

    #[cfg(not(target_os = "macos"))]
    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
        super::seal_linux(
            secret.expose().as_bytes(),
            custody,
            maknae_vault::DAEMON_SECRET_ID_CRED_NAME,
            self.verbose,
        )
        .await?;
        own_custody(custody, false, &root_resolver())
    }

    #[cfg(target_os = "macos")]
    async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
        super::keychain_write::seal_secret_macos(
            secret.expose(),
            maknae_vault::KeychainPlane::Daemon,
            super::keychain_write::DAEMON_BINARY,
            self.team,
        )
        .await?;
        let r = Artifact {
            path: custody.to_path_buf(),
            ..row(ContentKind::SealedDaemonSecretId, true)
        };
        artifact_write::write_file(
            &r,
            maknae_vault::pointer_document(maknae_vault::KeychainPlane::Daemon).as_bytes(),
            &root_resolver(),
        )
    }

    #[cfg(not(target_os = "macos"))]
    async fn forget(&self) -> Result<(), EnrollError> {
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn forget(&self) -> Result<(), EnrollError> {
        super::keychain_write::delete_plane_items_macos(maknae_vault::KeychainPlane::Daemon).await
    }
}

fn root_resolver() -> artifact_write::RealOwnerResolver {
    artifact_write::RealOwnerResolver {
        operator_uid: 0,
        operator_gid: 0,
    }
}

#[cfg(not(target_os = "macos"))]
fn own_custody(
    custody: &Path,
    macos: bool,
    resolver: &dyn artifact_write::OwnerResolver,
) -> Result<(), EnrollError> {
    artifact_write::apply_ownership_and_mode(
        &Artifact {
            path: custody.to_path_buf(),
            ..row(ContentKind::SealedDaemonSecretId, macos)
        },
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

    const SENTINEL: &str = "d43e7c11-0000-4000-8000-5ec7e7aa0001";
    const ROLE_ID: &str = "maknaed-role-uuid-2222";
    const MOUNT: &str = "maknae-approle";
    const URL: &str = "https://vault-ca.example:8200";
    const RELOAD: &str = "/usr/bin/systemctl daemon-reload";
    const RESTART: &str = "/usr/bin/systemctl try-restart maknaed.service";
    const DROP_IN_TEXT: &str = "[Unit]\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nLoadCredentialEncrypted=maknaed-secret-id:/etc/maknae/private/maknaed-secret-id.cred\n";

    #[derive(Default)]
    struct Fake {
        log: RefCell<Vec<String>>,
        role_id: Option<&'static str>,
        listed: Vec<String>,
        fail: HashSet<String>,
        minted: Cell<u32>,
        role_gone: bool,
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

    impl DaemonOps for Fake {
        async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError> {
            self.push(format!("read_role_id {mount}"))?;
            Ok(self.role_id.unwrap_or(ROLE_ID).into())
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
            Ok(!self.role_gone)
        }

        async fn seal(&self, secret: &MaknaeSecret, custody: &Path) -> Result<(), EnrollError> {
            self.probe("seal");
            self.push("seal".into())?;
            std::fs::write(custody, secret.expose().as_bytes()).unwrap();
            std::fs::set_permissions(custody, std::fs::Permissions::from_mode(0o600)).unwrap();
            Ok(())
        }

        async fn forget(&self) -> Result<(), EnrollError> {
            self.push("forget".into())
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

    struct Host {
        _dirs: [Scratch; 2],
        files: DaemonFiles,
    }

    fn host(tag: &str) -> Host {
        let dir = |name: &str| {
            let (d, _) = scratch_anchor(&format!("daemon-login-{tag}-{name}"));
            std::fs::set_permissions(&*d, std::fs::Permissions::from_mode(0o750)).unwrap();
            d
        };
        let (p, u) = (dir("private"), dir("units"));
        let files = DaemonFiles {
            private: p.to_path_buf(),
            units: u.to_path_buf(),
            root: FileOwner {
                uid: nix::unistd::geteuid().as_raw(),
                gid: nix::unistd::getegid().as_raw(),
            },
            macos: false,
        };
        Host {
            _dirs: [p, u],
            files,
        }
    }

    impl Host {
        fn drop_in(&self) -> PathBuf {
            self.files.units.join("maknaed.service.d/50-vault-ca.conf")
        }
        fn record(&self) -> Option<Record> {
            self.files.read_record().unwrap()
        }
        fn write_record(&self, live: &[&str], vault: LoginVault) {
            self.files
                .write_record(&Record {
                    state: AgentState {
                        approle_mount: MOUNT.into(),
                        role: ROLE.into(),
                        live: strings(live),
                        ..AgentState::default()
                    },
                    vault,
                })
                .unwrap();
        }
        fn probing(&self) -> Fake {
            Fake {
                on_disk: Some((self.drop_in(), self.files.custody_path())),
                ..Fake::default()
            }
        }
        fn again(&self) -> DaemonFiles {
            DaemonFiles {
                private: self.files.private.clone(),
                units: self.files.units.clone(),
                root: self.files.root,
                macos: self.files.macos,
            }
        }
    }

    fn config(url: &str, namespace: Option<&str>) -> VaultCaConfig {
        VaultCaConfig {
            url: url.into(),
            ca_file: PathBuf::from("/etc/maknae/tls/ca-vault.crt"),
            namespace: namespace.map(str::to_string),
            auth: VaultCaAuth::AppRole {
                mount: MOUNT.into(),
                role_id: ROLE_ID.into(),
            },
            pki_mount: "maknae-pki-int".into(),
            pki_role: "maknae-plane".into(),
        }
    }

    fn tls_with(ca: CaChoice, vault: Option<VaultCaConfig>) -> TlsConfig {
        let mut tls = TlsConfig::default();
        tls.internal.ca = ca;
        tls.internal.vault = vault;
        tls
    }

    async fn place(h: &Host, fake: &Fake) -> Result<usize, EnrollError> {
        enroll_daemon(fake, &h.files, fake, &config(URL, None)).await
    }

    #[tokio::test]
    async fn enroll_seals_maknaeds_secret_id_and_retires_the_earlier_ones() {
        let h = host("seals");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let fake = Fake {
            listed: strings(&["acc-old", "acc-stray", "acc-new"]),
            ..Fake::default()
        };
        assert_eq!(place(&h, &fake).await.unwrap(), 2);
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path()).unwrap(),
            SENTINEL
        );
        assert_eq!(
            h.files.custody_path(),
            h.files.private.join("maknaed-secret-id.cred")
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
                &format!("destroy {MOUNT} acc-old"),
                &format!("destroy {MOUNT} acc-stray"),
            ])
        );
        let record = h.record().unwrap();
        assert_eq!(
            record.state,
            AgentState {
                approle_mount: MOUNT.into(),
                role: ROLE.into(),
                live: strings(&["acc-new"]),
                ..AgentState::default()
            }
        );
        assert_eq!(
            record.vault,
            LoginVault {
                url: URL.into(),
                namespace: None,
                ca_file: PathBuf::from("/etc/maknae/tls/ca-vault.crt"),
            }
        );
        let meta = std::fs::metadata(h.files.state_path()).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600);
        let text = std::fs::read_to_string(h.files.state_path()).unwrap();
        assert!(!text.contains(SENTINEL), "{text}");
    }

    #[tokio::test]
    async fn a_failed_retirement_is_recorded_and_retried_by_the_next_enroll() {
        let h = host("retire-fail");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let fake = Fake {
            fail: [format!("destroy {MOUNT} acc-old")].into(),
            ..Fake::default()
        };
        assert!(matches!(
            place(&h, &fake).await,
            Err(EnrollError::MemberRetireFailed { member, accessors, .. })
                if member == "maknaed" && accessors == ["acc-old"]
        ));
        assert_eq!(h.record().unwrap().state.retiring, strings(&["acc-old"]));
        let again = Fake {
            minted: Cell::new(1),
            ..Fake::default()
        };
        assert_eq!(place(&h, &again).await.unwrap(), 2);
        let log = again.log();
        for acc in ["acc-old", "acc-new"] {
            assert!(log.contains(&format!("destroy {MOUNT} {acc}")), "{log:?}");
        }
        assert_eq!(h.record().unwrap().state.live, strings(&["acc-new-1"]));
    }

    #[tokio::test]
    async fn a_seal_that_fails_destroys_the_new_secret_id_and_records_nothing_new() {
        let h = host("seal-fail");
        let fake = Fake {
            fail: ["seal".to_string()].into(),
            ..Fake::default()
        };
        assert!(place(&h, &fake).await.is_err());
        assert!(fake.log().contains(&format!("destroy {MOUNT} acc-new")));
        let record = h.record().unwrap();
        assert!(record.state.live.is_empty() && record.state.pending.is_empty());
        assert!(!h.drop_in().exists());
    }

    #[tokio::test]
    async fn a_seal_whose_new_secret_id_cannot_be_destroyed_names_its_accessor_and_keeps_it_recorded(
    ) {
        let h = host("seal-orphan");
        let fake = Fake {
            fail: ["seal".to_string(), format!("destroy {MOUNT} acc-new")].into(),
            ..Fake::default()
        };
        assert!(matches!(
            place(&h, &fake).await,
            Err(EnrollError::MemberOrphanedAccessor { accessor, recorded: true, .. }) if accessor == "acc-new"
        ));
        assert_eq!(h.record().unwrap().state.pending, strings(&["acc-new"]));
        let again = Fake {
            minted: Cell::new(1),
            ..Fake::default()
        };
        place(&h, &again).await.unwrap();
        assert!(again.log().contains(&format!("destroy {MOUNT} acc-new")));
    }

    #[tokio::test]
    async fn a_role_id_that_is_not_the_configured_one_stops_enroll_before_anything_is_minted() {
        let h = host("role-id");
        let fake = Fake {
            role_id: Some("another-role-id"),
            ..Fake::default()
        };
        let e = place(&h, &fake).await.unwrap_err().to_string();
        assert!(
            e.contains("tls.internal.vault.auth.role_id") && e.contains(URL),
            "{e}"
        );
        assert!(!e.contains("another-role-id"), "{e}");
        assert_eq!(fake.log(), strings(&[&format!("read_role_id {MOUNT}")]));
        assert!(h.record().is_none());
        let step = DaemonStep::Place(h.again(), config(URL, None));
        let before = Fake {
            role_id: Some("another-role-id"),
            ..Fake::default()
        };
        assert!(check(&step, &before, |_| Ok(())).await.is_err());
        assert_eq!(before.log(), strings(&[&format!("read_role_id {MOUNT}")]));
        let same = Fake::default();
        check(&step, &same, |_| Ok(())).await.unwrap();
    }

    #[tokio::test]
    async fn the_internal_cas_vault_port_is_labeled_before_vault_is_reached() {
        let h = host("label");
        let fake = Fake::default();
        let step = DaemonStep::Place(h.again(), config(URL, None));
        check(&step, &fake, |url| fake.push(format!("label {url}")))
            .await
            .unwrap();
        assert_eq!(
            fake.log(),
            strings(&[&format!("label {URL}"), &format!("read_role_id {MOUNT}")])
        );
        let refused = Fake::default();
        assert!(
            check(&step, &refused, |_| Err(EnrollError::InvalidVaultUrl))
                .await
                .is_err()
        );
        assert!(refused.log().is_empty());
        let other = LoginVault::of(&config("https://old.example:8200", None));
        h.write_record(&["acc-old"], other);
        let withdraw = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        let labeled = Fake::default();
        check(&withdraw, &labeled, |url| {
            labeled.push(format!("label {url}"))
        })
        .await
        .unwrap();
        assert_eq!(labeled.log(), strings(&["label https://old.example:8200"]));
    }

    #[tokio::test]
    async fn the_drop_in_loads_the_sealed_secret_id_and_waits_for_the_network() {
        let h = host("drop-in");
        let fake = h.probing();
        place(&h, &fake).await.unwrap();
        assert_eq!(std::fs::read_to_string(h.drop_in()).unwrap(), DROP_IN_TEXT);
        assert_eq!(drop_in_text(), DROP_IN_TEXT);
        assert!(DROP_IN_TEXT.contains(&format!(
            "LoadCredentialEncrypted={}:{}\n",
            maknae_vault::DAEMON_SECRET_ID_CRED_NAME,
            maknae_vault::daemon_sealed_credential(Path::new("/etc/maknae")).display()
        )));
        let meta = std::fs::metadata(h.drop_in()).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o644);
        assert_eq!(
            *fake.at.borrow(),
            [
                ("seal".to_string(), false, false),
                (RELOAD.to_string(), true, true),
                (RESTART.to_string(), true, true),
            ]
        );
    }

    #[tokio::test]
    async fn on_macos_the_pointer_is_the_custody_and_no_unit_is_touched() {
        let mut h = host("macos");
        h.files.macos = true;
        let fake = Fake::default();
        place(&h, &fake).await.unwrap();
        assert_eq!(
            h.files.custody_path(),
            h.files.private.join("maknaed-secret-id.keychain")
        );
        assert!(!fake.log().iter().any(|l| l.contains("systemctl")));
        assert!(!h.drop_in().exists());
        let withdrawn = Fake::default();
        withdraw_daemon(&withdrawn, &h.files, &withdrawn)
            .await
            .unwrap();
        assert!(!h.files.custody_path().exists());
        assert!(withdrawn.log().contains(&"forget".to_string()));
        assert!(!withdrawn.log().iter().any(|l| l.contains("systemctl")));
    }

    #[tokio::test]
    async fn enroll_withdraws_maknaeds_login_when_vault_is_no_longer_the_internal_ca() {
        let h = host("withdraw");
        place(&h, &Fake::default()).await.unwrap();
        assert!(h.drop_in().exists() && h.files.custody_path().exists());
        for ca in [CaChoice::Maknae, CaChoice::CertManager] {
            let step = plan(&tls_with(ca, Some(config(URL, None))), h.again()).unwrap();
            assert!(matches!(step, Some(DaemonStep::Withdraw(..))), "{ca:?}");
        }
        let fake = Fake {
            listed: strings(&["acc-new", "acc-stray"]),
            ..h.probing()
        };
        assert_eq!(withdraw_daemon(&fake, &h.files, &fake).await.unwrap(), 2);
        assert!(!h.drop_in().exists());
        assert!(!h.drop_in().parent().unwrap().exists());
        assert!(!h.files.custody_path().exists());
        assert!(h.record().is_none());
        assert_eq!(
            fake.log(),
            strings(&[
                RELOAD,
                "forget",
                RESTART,
                &format!("list {MOUNT}"),
                &format!("destroy {MOUNT} acc-new"),
                &format!("destroy {MOUNT} acc-stray"),
            ])
        );
        assert_eq!(
            *fake.at.borrow(),
            [
                (RELOAD.to_string(), false, true),
                (RESTART.to_string(), false, false),
            ]
        );
        assert!(plan(&TlsConfig::default(), h.again()).unwrap().is_none());
    }

    #[tokio::test]
    async fn a_withdrawal_whose_destroy_fails_keeps_the_record_unless_the_role_is_gone() {
        let h = host("withdraw-fail");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let fake = Fake {
            fail: [format!("destroy {MOUNT} acc-old")].into(),
            ..Fake::default()
        };
        assert!(matches!(
            withdraw_daemon(&fake, &h.files, &fake).await,
            Err(EnrollError::MemberRetireFailed { .. })
        ));
        assert_eq!(h.record().unwrap().state.retiring, strings(&["acc-old"]));
        let gone = Fake {
            role_gone: true,
            fail: [format!("destroy {MOUNT} acc-old"), format!("list {MOUNT}")].into(),
            ..Fake::default()
        };
        withdraw_daemon(&gone, &h.files, &gone).await.unwrap();
        assert!(h.record().is_none());
    }

    #[tokio::test]
    async fn a_withdrawal_goes_to_the_vault_the_record_names() {
        let h = host("withdraw-vault");
        let recorded = LoginVault {
            url: "https://old-ca.example:8200".into(),
            namespace: Some("team-a".into()),
            ca_file: PathBuf::from("/etc/maknae/tls/old-ca.crt"),
        };
        h.write_record(&["acc-old"], recorded.clone());
        let step = plan(
            &tls_with(CaChoice::Maknae, Some(config(URL, None))),
            h.again(),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(step, DaemonStep::Withdraw(..)));
        assert_eq!(step.vault(), recorded);
        let reached = RefCell::new(Vec::new());
        let (_, daemon) = open_vaults(
            &Intake {
                minting: false,
                enroll: at(URL, None, "/root/vault-ca.pem"),
                daemon: Some(VaultAt {
                    url: recorded.url.clone(),
                    namespace: recorded.namespace.clone(),
                    ca: recorded.trusted_with(Path::new("/root/vault-ca.pem")),
                }),
                terminal: true,
                token_file: None,
            },
            || panic!("--vault-url's token is not needed"),
            |_| Ok(token("tty")),
            |at, t| {
                reached.borrow_mut().push(seen(at, t));
                Ok(())
            },
        )
        .unwrap();
        assert!(daemon.is_some());
        assert_eq!(
            *reached.borrow(),
            [(
                "https://old-ca.example:8200".to_string(),
                Some("team-a".to_string()),
                PathBuf::from("/etc/maknae/tls/old-ca.crt"),
                "tty".to_string()
            )]
        );
    }

    #[tokio::test]
    async fn a_login_recorded_in_another_vault_or_on_another_mount_is_refused_before_anything_changes(
    ) {
        let h = host("recorded-elsewhere");
        h.write_record(
            &["acc-old"],
            LoginVault::of(&config("https://old.example:8200", None)),
        );
        let e = plan(
            &tls_with(CaChoice::Vault, Some(config(URL, None))),
            h.again(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("https://old.example:8200") && e.contains(URL),
            "{e}"
        );
        let fake = Fake::default();
        assert!(place(&h, &fake).await.is_err());
        assert!(fake.log().is_empty());
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, Some("team-a"))));
        assert!(plan(
            &tls_with(CaChoice::Vault, Some(config(URL, None))),
            h.again()
        )
        .is_err());
        h.write_record(
            &["acc-old"],
            LoginVault::of(&config(&format!("{URL}/"), None)),
        );
        assert!(plan(
            &tls_with(CaChoice::Vault, Some(config(URL, None))),
            h.again()
        )
        .is_ok());
        let mut other_mount = config(URL, None);
        other_mount.auth = VaultCaAuth::AppRole {
            mount: "other-approle".into(),
            role_id: ROLE_ID.into(),
        };
        let e = plan(&tls_with(CaChoice::Vault, Some(other_mount)), h.again())
            .unwrap_err()
            .to_string();
        assert!(e.contains("other-approle") && e.contains(MOUNT), "{e}");
    }

    #[test]
    fn the_record_reads_back_as_written_and_a_record_without_its_vault_is_refused() {
        let h = host("record");
        let vault = LoginVault {
            url: URL.into(),
            namespace: Some("team-a/maknae".into()),
            ca_file: PathBuf::from("/etc/maknae/tls/vault-ca.crt"),
        };
        h.write_record(&["acc-1"], vault.clone());
        assert_eq!(h.record().unwrap().vault, vault);
        let state = AgentState {
            approle_mount: MOUNT.into(),
            role: ROLE.into(),
            ..AgentState::default()
        }
        .to_yaml();
        assert!(Record::parse(&state)
            .unwrap_err()
            .to_string()
            .contains("vault is missing"));
        for vault in [
            "vault:\n  ca_file: /etc/maknae/tls/vault-ca.crt\n",
            "vault:\n  url: https://v:8200\n",
            "vault:\n  url: https://v:8200\n  ca_file: tls/vault-ca.crt\n",
            "vault:\n  url: 5\n  ca_file: /etc/maknae/tls/vault-ca.crt\n",
        ] {
            assert!(
                Record::parse(&format!("{state}{vault}")).is_err(),
                "{vault}"
            );
        }
    }

    #[test]
    fn with_no_tls_section_and_no_record_there_is_nothing_to_do() {
        let h = host("nothing");
        assert!(plan(&TlsConfig::default(), h.again()).unwrap().is_none());
        let step = plan(
            &tls_with(CaChoice::Vault, Some(config(URL, None))),
            h.again(),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(step, DaemonStep::Place(_, ref c) if c.url == URL));
    }

    #[test]
    fn the_ca_vault_is_reached_with_its_own_ca_file_which_must_exist_before_anything_changes() {
        let h = host("vault-at");
        let flag = Path::new("/root/vault-ca.pem");
        let mut copy = config(URL, Some("team-a"));
        copy.ca_file = PathBuf::from("/etc/maknae/tls/vault-ca.crt");
        let step = DaemonStep::Place(h.again(), copy);
        let checked = RefCell::new(Vec::new());
        let present = |p: &Path| {
            checked.borrow_mut().push(p.to_path_buf());
            Ok(true)
        };
        assert_eq!(
            vault_at(&step, flag, present).unwrap(),
            at(URL, Some("team-a"), "/root/vault-ca.pem")
        );
        let step = DaemonStep::Place(h.again(), config(URL, None));
        assert_eq!(
            vault_at(&step, flag, present).unwrap(),
            at(URL, None, CA_CA)
        );
        assert_eq!(
            *checked.borrow(),
            [PathBuf::from("/root/vault-ca.pem"), PathBuf::from(CA_CA)]
        );
        let e = vault_at(&step, flag, |_| Ok(false))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(CA_CA)
                && e.contains("tls.internal.vault.ca_file")
                && e.contains("nothing was changed"),
            "{e}"
        );
        assert!(
            vault_at(&step, flag, |_| Err(std::io::Error::other("denied")))
                .unwrap_err()
                .to_string()
                .contains(CA_CA)
        );
    }

    #[test]
    fn a_ca_file_that_is_the_vault_ca_copy_is_trusted_through_the_flag() {
        let flag = Path::new("/root/vault-ca.pem");
        let mut v = LoginVault::of(&config(URL, None));
        assert_eq!(
            v.trusted_with(flag),
            PathBuf::from("/etc/maknae/tls/ca-vault.crt")
        );
        v.ca_file = PathBuf::from("/etc/maknae/tls/vault-ca.crt");
        assert_eq!(v.trusted_with(flag), flag);
    }

    fn token(t: &str) -> MaknaeSecret {
        MaknaeSecret::new(Zeroizing::new(t.to_string())).unwrap()
    }

    fn at(url: &str, namespace: Option<&str>, ca: &str) -> VaultAt {
        VaultAt {
            url: url.into(),
            namespace: namespace.map(str::to_string),
            ca: PathBuf::from(ca),
        }
    }

    type Seen = (String, Option<String>, PathBuf, String);

    fn seen(at: &VaultAt, t: &MaknaeSecret) -> Seen {
        (
            at.url.clone(),
            at.namespace.clone(),
            at.ca.clone(),
            t.expose().to_string(),
        )
    }

    struct Run1 {
        intakes: Cell<u32>,
        prompts: RefCell<Vec<VaultAt>>,
        reached: RefCell<Vec<Seen>>,
    }

    fn run_open(i: &Intake<'_>) -> (Result<(bool, bool), EnrollError>, Run1) {
        let r = Run1 {
            intakes: Cell::new(0),
            prompts: RefCell::new(Vec::new()),
            reached: RefCell::new(Vec::new()),
        };
        let got = open_vaults(
            i,
            || {
                r.intakes.set(r.intakes.get() + 1);
                Ok(token("file"))
            },
            |at| {
                r.prompts.borrow_mut().push(at.clone());
                Ok(token("tty"))
            },
            |at, t| {
                r.reached.borrow_mut().push(seen(at, t));
                Ok(())
            },
        )
        .map(|(m, d)| (m.is_some(), d.is_some()));
        (got, r)
    }

    const FLAG_CA: &str = "/root/vault-ca.pem";
    const CA_CA: &str = "/etc/maknae/tls/ca-vault.crt";

    #[tokio::test]
    async fn applying_the_step_reports_maknaeds_mount_and_on_macos_how_to_restart_it() {
        let h = host("apply");
        let step = DaemonStep::Place(h.again(), config(URL, None));
        let fake = Fake {
            listed: strings(&["acc-old"]),
            ..Fake::default()
        };
        assert_eq!(
            apply(Locale::EnUs, &step, &fake, &fake, "summary".into())
                .await
                .unwrap(),
            format!("Sealed the SecretID of maknaed for AppRole mount {MOUNT} and destroyed 1 earlier one(s)\nsummary")
        );
        let mut on_mac = h.again();
        on_mac.macos = true;
        let withdraw = DaemonStep::Withdraw(on_mac, h.record().unwrap());
        let gone = Fake::default();
        assert_eq!(
            apply(Locale::EnUs, &withdraw, &gone, &gone, "summary".into())
                .await
                .unwrap(),
            "tls.internal.ca is not vault: removed maknaed's Vault login, and none of its 1 SecretID(s) remains in Vault\nmaknaed reads its Vault login when it starts; if it is running, restart it: sudo launchctl kickstart -k system/io.maknae.maknaed\nsummary"
        );
    }

    #[tokio::test]
    async fn a_failure_once_the_host_is_enrolled_says_so() {
        let h = host("apply-fail");
        let place = DaemonStep::Place(h.again(), config(URL, None));
        let fake = Fake {
            fail: [format!("mint {MOUNT}")].into(),
            ..Fake::default()
        };
        assert!(matches!(
            apply(Locale::EnUs, &place, &fake, &fake, String::new()).await,
            Err(EnrollError::DaemonLoginFailed(_))
        ));
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let withdraw = DaemonStep::Withdraw(h.again(), h.record().unwrap());
        let fake = Fake {
            fail: [RELOAD.to_string()].into(),
            ..Fake::default()
        };
        assert!(matches!(
            apply(Locale::EnUs, &withdraw, &fake, &fake, String::new()).await,
            Err(EnrollError::DaemonLoginWithdrawFailed(_))
        ));
    }

    #[test]
    fn the_prompt_for_another_vault_names_its_url_and_namespace() {
        assert_eq!(
            prompt(Locale::EnUs, &at(URL, Some("team-a"), CA_CA)),
            format!("{URL} (namespace team-a) Vault token: ")
        );
        assert_eq!(
            prompt(Locale::EnUs, &at(URL, None, CA_CA)),
            format!("{URL} Vault token: ")
        );
    }

    #[test]
    fn a_namespace_or_another_url_makes_the_ca_vault_another_vault() {
        assert!(same_vault(URL, URL, None));
        assert!(same_vault(URL, &format!("{URL}/"), None));
        assert!(same_vault(&format!("{URL}/"), URL, None));
        assert!(!same_vault(URL, URL, Some("team-a")));
        assert!(!same_vault(URL, "https://vault-ca.example:8201", None));
        assert!(!same_vault(URL, "https://other.example:8200", None));
    }

    #[test]
    fn one_token_serves_when_the_ca_vault_is_enrolls_vault() {
        for minting in [true, false] {
            let (got, r) = run_open(&Intake {
                minting,
                enroll: at(URL, None, FLAG_CA),
                daemon: Some(at(&format!("{URL}/"), None, CA_CA)),
                terminal: false,
                token_file: Some(Path::new("/root/token")),
            });
            assert_eq!(got.unwrap(), (minting, true));
            assert_eq!(r.intakes.get(), 1);
            assert!(r.prompts.borrow().is_empty());
            let mut want = Vec::new();
            if minting {
                want.push((URL.to_string(), None, PathBuf::from(FLAG_CA), "file".into()));
            }
            want.push((format!("{URL}/"), None, PathBuf::from(CA_CA), "file".into()));
            assert_eq!(*r.reached.borrow(), want, "{minting}");
        }
    }

    #[test]
    fn another_ca_vault_gets_its_own_token_and_never_the_token_file() {
        let other = at("https://vault-ca.example:8200", Some("team-a"), CA_CA);
        for (minting, enroll) in [
            (true, URL),
            (false, URL),
            (true, "https://vault-ca.example:8200"),
        ] {
            let (got, r) = run_open(&Intake {
                minting,
                enroll: at(enroll, None, FLAG_CA),
                daemon: Some(other.clone()),
                terminal: true,
                token_file: Some(Path::new("/root/token")),
            });
            assert_eq!(got.unwrap(), (minting, true));
            assert_eq!(r.intakes.get(), u32::from(minting));
            assert_eq!(*r.prompts.borrow(), std::slice::from_ref(&other));
            let reached = r.reached.borrow();
            let to_ca: Vec<_> = reached
                .iter()
                .filter(|s| s.1.as_deref() == Some("team-a"))
                .collect();
            assert_eq!(to_ca.len(), 1);
            assert_eq!(to_ca[0].3, "tty");
            assert!(reached
                .iter()
                .all(|s| (s.3 == "file") == (s.1.is_none() && s.2 == Path::new(FLAG_CA))));
            assert_eq!(reached.len(), 1 + usize::from(minting));
        }
    }

    #[test]
    fn with_no_terminal_another_ca_vault_stops_enroll_naming_its_url_before_anything_changes() {
        for (minting, file) in [(true, Some(Path::new("/root/token"))), (false, None)] {
            let (got, r) = run_open(&Intake {
                minting,
                enroll: at(URL, None, FLAG_CA),
                daemon: Some(at("https://vault-ca.example:8300", Some("team-a"), CA_CA)),
                terminal: false,
                token_file: file,
            });
            let e = got.unwrap_err().to_string();
            assert!(
                e.contains("https://vault-ca.example:8300") && e.contains("team-a"),
                "{e}"
            );
            assert!(e.contains("nothing was changed"), "{e}");
            assert_eq!(e.contains("--token-file"), file.is_some(), "{e}");
            assert_eq!(r.intakes.get(), 0);
            assert!(r.prompts.borrow().is_empty() && r.reached.borrow().is_empty());
        }
    }

    #[test]
    fn the_token_is_asked_for_when_only_maknaeds_login_is_placed() {
        let (got, r) = run_open(&Intake {
            minting: false,
            enroll: at(URL, None, FLAG_CA),
            daemon: Some(at(URL, None, CA_CA)),
            terminal: true,
            token_file: None,
        });
        assert_eq!(got.unwrap(), (false, true));
        assert_eq!(r.intakes.get(), 1);
        assert_eq!(
            *r.reached.borrow(),
            [(
                URL.to_string(),
                None,
                PathBuf::from(CA_CA),
                "file".to_string()
            )]
        );
        let (got, r) = run_open(&Intake {
            minting: false,
            enroll: at(URL, None, FLAG_CA),
            daemon: None,
            terminal: true,
            token_file: None,
        });
        assert_eq!(got.unwrap(), (false, false));
        assert_eq!(r.intakes.get(), 0);
        assert!(r.reached.borrow().is_empty());
        let (got, r) = run_open(&Intake {
            minting: true,
            enroll: at(URL, None, FLAG_CA),
            daemon: None,
            terminal: false,
            token_file: None,
        });
        assert_eq!(got.unwrap(), (true, false));
        assert_eq!(r.intakes.get(), 1);
    }
}
