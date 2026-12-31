//! `maknaed`'s AppRole login when Vault is the internal CA. Enroll seals a SecretID for it on the
//! role `maknaed`, and takes the login back once `tls.internal.ca` is no longer `vault`.
use super::agent::{dedup, io_error, is_not_found, published, AgentState};
use super::agent_access::Run;
use super::artifact_table::{self, Artifact, ContentKind};
use super::artifact_write::{self, OwnerResolver};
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
const HTTPS_PORT: u16 = 443;

/// The host and port of an `https` URL, the port 443 when the URL names none.
pub(crate) fn origin(url: &str) -> Option<(String, u16)> {
    let authority = url
        .strip_prefix("https://")?
        .split(['/', '?', '#'])
        .next()?;
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.strip_prefix('[').and_then(|a| a.find(']')) {
        Some(close) => {
            let (host, rest) = authority.split_at(close + 2);
            match rest {
                "" => (host, None),
                rest => (host, Some(rest.strip_prefix(':')?)),
            }
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        Some(port) => port.parse().ok()?,
        None => HTTPS_PORT,
    };
    Some((host.to_ascii_lowercase(), port))
}

/// A URL whose origin cannot be read is the same as no Vault.
fn same_url(a: &str, b: &str) -> bool {
    matches!((origin(a), origin(b)), (Some(a), Some(b)) if a == b)
}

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
        same_url(&self.url, &other.url) && self.namespace == other.namespace
    }

    /// The CA file enroll trusts this Vault with, and the rule it is read under: `--vault-ca`
    /// when the file is the copy this enroll writes from it, otherwise the file itself.
    pub(crate) fn trusted_with(&self, vault_ca_flag: &Path) -> (PathBuf, CaRule) {
        if self.ca_file == Path::new(VAULT_CA_COPY) {
            (vault_ca_flag.to_path_buf(), CaRule::Flag)
        } else {
            (self.ca_file.clone(), CaRule::Owned)
        }
    }
}

/// How enroll reads the CA file it trusts a Vault with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaRule {
    /// The file `maknaed` reads, under the owner rule `maknaed` holds it to.
    Owned,
    /// `--vault-ca`, which this enroll copies to the file `maknaed` reads.
    Flag,
}

/// The bytes of the CA file at `path`: under [`CaRule::Owned`], once it and every directory
/// above it are root's and writable by no one else, as `maknaed` checks it.
pub(crate) fn read_ca(path: &Path, rule: CaRule) -> Result<Vec<u8>, String> {
    match rule {
        CaRule::Owned => maknae_vault::load_owned_bundle(path, 0, Path::new("/")),
        CaRule::Flag => maknae_vault::read_vault_ca(path),
    }
    .map_err(|e| e.to_string())
}

fn named(url: &str, namespace: Option<&str>) -> String {
    match namespace {
        Some(ns) => format!("{url} (namespace {ns})"),
        None => url.to_string(),
    }
}

/// The Vault of `--vault-url` is the CA's when both name the same host and port and the CA names
/// no namespace.
pub(crate) fn same_vault(enroll_url: &str, ca_url: &str, ca_namespace: Option<&str>) -> bool {
    ca_namespace.is_none() && same_url(enroll_url, ca_url)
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

/// What enroll asks of the Vault that holds `maknaed`'s login.
pub(crate) trait DaemonOps {
    async fn read_role_id(&self, mount: &str) -> Result<String, EnrollError>;
    async fn mint(&self, mount: &str) -> Result<(MaknaeSecret, String), EnrollError>;
    async fn list_accessors(&self, mount: &str) -> Result<Vec<String>, EnrollError>;
    async fn destroy(&self, mount: &str, accessor: &str) -> Result<(), EnrollError>;
    async fn role_exists(&self, mount: &str) -> Result<bool, EnrollError>;
}

/// Where this host holds `maknaed`'s SecretID.
pub(crate) trait DaemonCustody {
    /// Replaces the custody whole, so a failure leaves the earlier one as it was.
    async fn seal(&self, secret: &MaknaeSecret, files: &DaemonFiles) -> Result<(), EnrollError>;
    /// Removes what holds the SecretID outside its custody file: the keychain items on macOS.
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

    fn custody_row(&self) -> Artifact {
        row(ContentKind::SealedDaemonSecretId, self.macos)
    }

    pub(crate) fn custody_path(&self) -> PathBuf {
        self.private.join(leaf(&self.custody_row()))
    }

    fn state_leaf(&self) -> PathBuf {
        leaf(&row(ContentKind::DaemonEnrollState, self.macos))
    }

    pub(crate) fn state_path(&self) -> PathBuf {
        self.private.join(self.state_leaf())
    }

    fn drop_in_path(&self) -> PathBuf {
        self.units.join(Self::drop_in_dir()).join(DROP_IN)
    }

    fn anchor(&self, dir: &Path, mode_mask: u32) -> Result<Option<maknae_io::Anchor>, EnrollError> {
        root_anchor(dir, self.root.uid, mode_mask)
    }

    fn private_anchor(&self) -> Result<maknae_io::Anchor, EnrollError> {
        self.anchor(&self.private, 0o027)?
            .ok_or_else(|| EnrollError::State(format!("{} does not exist", self.private.display())))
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

    fn read_private(&self, file: &Path, mode_mask: u32) -> Result<Option<Vec<u8>>, EnrollError> {
        let Some(anchor) = self.anchor(&self.private, 0o027)? else {
            return Ok(None);
        };
        let target = TargetRequired {
            owner: Some(self.root.uid),
            mode_mask: Some(mode_mask),
            nlink_exactly_one: true,
            regular_file: true,
            max_bytes: Some(SMALL_FILE),
        };
        match anchor.read(file, None, target) {
            Ok(out) => Ok(Some(out.value.to_vec())),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(io_error(&self.private.join(file), e)),
        }
    }

    pub(crate) fn read_record(&self) -> Result<Option<Record>, EnrollError> {
        let path = self.state_path();
        let Some(bytes) = self.read_private(&self.state_leaf(), 0o077)? else {
            return Ok(None);
        };
        std::str::from_utf8(&bytes)
            .map_err(|_| EnrollError::State(format!("{} is not UTF-8", path.display())))
            .and_then(Record::parse)
            .map(Some)
            .map_err(|e| EnrollError::State(format!("{}: {e}", path.display())))
    }

    /// A record with no accessor in it records nothing, so it is removed.
    fn write_record(&self, record: &Record) -> Result<(), EnrollError> {
        let s = &record.state;
        if s.live.is_empty() && s.pending.is_empty() && s.retiring.is_empty() {
            return self.remove_record();
        }
        let r = row(ContentKind::DaemonEnrollState, self.macos);
        published(self.private_anchor()?.publish_owned(
            &leaf(&r),
            None,
            record.to_yaml()?.as_bytes(),
            Mode(r.mode),
            self.root,
        ))
        .map_err(|e| io_error(&self.state_path(), e))?;
        artifact_write::RELABEL.restorecon(&self.state_path());
        Ok(())
    }

    /// Publishes the custody by rename, so the earlier one stays whole until the new one is.
    pub(crate) fn publish_custody(
        &self,
        bytes: &[u8],
        owner: FileOwner,
    ) -> Result<(), EnrollError> {
        let r = self.custody_row();
        let path = self.custody_path();
        published(self.private_anchor()?.publish_owned(
            &leaf(&r),
            None,
            bytes,
            Mode(r.mode),
            owner,
        ))
        .map_err(|e| io_error(&path, e))?;
        artifact_write::RELABEL.restorecon(&path);
        Ok(())
    }

    /// The keychain item the pointer names, when one does.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn pointer_account(&self) -> Option<&'static str> {
        let bytes = self
            .read_private(&leaf(&self.custody_row()), 0o027)
            .ok()??;
        let doc = maknae_config::load_str(std::str::from_utf8(&bytes).ok()?).ok()?;
        maknae_vault::parse_pointer(&doc, maknae_vault::KeychainPlane::Daemon)
            .ok()
            .map(|item| item.account)
    }

    fn remove_in(&self, dir: &Path, mode_mask: u32, file: &Path) -> Result<(), EnrollError> {
        let Some(anchor) = self.anchor(dir, mode_mask)? else {
            return Ok(());
        };
        anchor
            .remove(file, None)
            .map(drop)
            .map_err(|e| io_error(&dir.join(file), e))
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

    /// A drop-in or custody that outlived its record, as a package purge leaves the drop-in.
    fn leftover(&self) -> Result<bool, EnrollError> {
        for path in [self.drop_in_path(), self.custody_path()] {
            if maknae_io::presence(&path).map_err(|e| EnrollError::Io {
                path: path.clone(),
                source: e.to_string(),
            })? {
                return Ok(true);
            }
        }
        Ok(false)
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

    /// The unit stops loading the credential before the file goes, and the keychain item goes
    /// before its pointer. The reload and restart run each time: one that failed is run again.
    async fn deactivate<C: DaemonCustody>(
        &self,
        custody: &C,
        run: &dyn Run,
    ) -> Result<(), EnrollError> {
        if !self.macos {
            self.remove_drop_in()?;
            super::agent_unit::systemctl(run, &["daemon-reload"])?;
        }
        custody.forget().await?;
        self.remove_in(&self.private, 0o027, &leaf(&self.custody_row()))?;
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
    /// Removes a drop-in or custody no record names.
    Clean(DaemonFiles),
}

fn approle(config: &VaultCaConfig) -> (&str, &str) {
    match &config.auth {
        VaultCaAuth::AppRole { mount, role_id } => (mount, role_id),
    }
}

/// A placement when `tls.internal.ca` is `vault`; when it is `maknae`, the withdrawal of a
/// recorded login, or the removal of a drop-in or custody no record names. Refuses
/// `cert_manager` on either side, and everything else it refuses, before anything is written.
pub(crate) fn plan(tls: &TlsConfig, files: DaemonFiles) -> Result<Option<DaemonStep>, EnrollError> {
    maknae_vault::unsupported_ca(tls)
        .map_err(|e| EnrollError::State(format!("{e}; nothing was changed")))?;
    let record = files.read_record()?;
    let vault = match tls.internal.ca {
        CaChoice::Vault => tls.internal.vault.as_ref(),
        CaChoice::Maknae | CaChoice::CertManager => None,
    };
    let Some(vault) = vault else {
        return Ok(match record {
            Some(record) => Some(DaemonStep::Withdraw(files, record)),
            None if files.leftover()? => Some(DaemonStep::Clean(files)),
            None => None,
        });
    };
    if let Some(record) = &record {
        check_recorded(&files, record, vault)?;
    }
    Ok(Some(DaemonStep::Place(files, vault.clone())))
}

/// The way out of a record whose Vault cannot be reached.
pub(crate) fn way_out(record: &Path) -> String {
    format!(
        "destroy each SecretID it lists by its accessor in the Vault it names, then remove {}",
        record.display()
    )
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
            "{} records maknaed's login in the Vault at {}, but tls.internal.vault names {}; nothing was changed. Take the login back first: set tls.internal.ca to maknae and run maknae enroll, then set it to vault again and enroll; if that Vault is gone, {}",
            state.display(),
            record.vault.named(),
            at.named(),
            way_out(&state)
        )));
    }
    let (mount, _) = approle(vault);
    let recorded = &record.state.approle_mount;
    if !recorded.is_empty() && recorded != mount {
        return Err(EnrollError::State(format!(
            "{} records SecretIDs for {ROLE} on AppRole mount {recorded}, but tls.internal.vault.auth.mount is {mount}; nothing was changed. Set it to {recorded} and run maknae enroll again, or {}",
            state.display(),
            way_out(&state)
        )));
    }
    Ok(())
}

/// Where enroll reaches a Vault, and the CA file it trusts it with, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VaultAt {
    pub url: String,
    pub namespace: Option<String>,
    pub ca: PathBuf,
    pub pem: Vec<u8>,
}

/// The Vault `vault` names and the CA file enroll trusts it with, read through `read`; the error
/// says why that file cannot be used.
pub(crate) fn vault_at(
    vault: LoginVault,
    vault_ca_flag: &Path,
    read: impl Fn(&Path, CaRule) -> Result<Vec<u8>, String>,
) -> Result<VaultAt, String> {
    let (ca, rule) = vault.trusted_with(vault_ca_flag);
    let pem = read(&ca, rule).map_err(|e| format!("{}: {e}", ca.display()))?;
    Ok(VaultAt {
        url: vault.url,
        namespace: vault.namespace,
        ca,
        pem,
    })
}

/// What [`prepare`] decides from.
pub(crate) struct Reach<'a> {
    pub enroll_url: &'a str,
    pub vault_ca_flag: &'a Path,
    pub terminal: bool,
    pub token_file: Option<&'a Path>,
    /// Maknae's SELinux policy is enforced, so the CA Vault's port must be one enroll can label.
    pub selinux: bool,
}

/// Which Vault the step reaches.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Nothing,
    Vault(VaultAt),
    /// A withdrawal that cannot reach its Vault is done on the host alone, for this reason.
    HostOnly(String),
}

/// Decides, before anything is changed, which Vault the step reaches. A placement whose CA file
/// is missing, or whose Vault needs its own token with no terminal to ask for it, is refused; a
/// withdrawal in that state is done on the host alone.
pub(crate) fn prepare(
    step: &DaemonStep,
    r: &Reach<'_>,
    read: impl Fn(&Path, CaRule) -> Result<Vec<u8>, String>,
) -> Result<Target, EnrollError> {
    match step {
        DaemonStep::Clean(_) => Ok(Target::Nothing),
        DaemonStep::Place(_, config) => {
            if r.selinux && origin(&config.url).is_some_and(|(_, port)| port == HTTPS_PORT) {
                return Err(EnrollError::State(format!(
                    "tls.internal.vault.url {} is port 443, which is http_port_t and cannot be labeled for Vault on this host: Vault must listen on a port other than 443, since Maknae's services may connect to Vault only on maknae_vault_port_t; nothing was changed",
                    config.url
                )));
            }
            let at = vault_at(LoginVault::of(config), r.vault_ca_flag, &read).map_err(|why| {
                EnrollError::State(format!(
                    "tls.internal.vault.ca_file {why}; nothing was changed"
                ))
            })?;
            if !r.terminal && !same_vault(r.enroll_url, &at.url, at.namespace.as_deref()) {
                let file = r
                    .token_file
                    .map(|_| "; --token-file is sent only to --vault-url")
                    .unwrap_or_default();
                return Err(EnrollError::State(format!(
                    "tls.internal.vault is another Vault than --vault-url, and enroll needs a token for the Vault at {}{file}; run maknae enroll at a terminal to be asked for it; nothing was changed",
                    named(&at.url, at.namespace.as_deref())
                )));
            }
            Ok(Target::Vault(at))
        }
        DaemonStep::Withdraw(files, record) => {
            let state = files.state_path();
            let names = format!(
                "{} names the Vault at {}",
                state.display(),
                record.vault.named()
            );
            let at = match vault_at(record.vault.clone(), r.vault_ca_flag, &read) {
                Ok(at) => at,
                Err(why) => return Ok(Target::HostOnly(format!("{names}, whose CA file {why}"))),
            };
            if r.terminal {
                return Ok(Target::Vault(at));
            }
            if !same_vault(r.enroll_url, &at.url, at.namespace.as_deref()) {
                return Ok(Target::HostOnly(format!(
                    "{names}, and enroll asks for its token only at a terminal; --token-file is sent only to --vault-url"
                )));
            }
            match r.token_file {
                Some(_) => Ok(Target::Vault(at)),
                None => Ok(Target::HostOnly(format!(
                    "{names}, and enroll has no token for it: run it at a terminal, or pass --token-file"
                ))),
            }
        }
    }
}

/// Labels the port of the CA's Vault, then refuses a role whose RoleID is not the configured
/// one. Runs before anything but that label is changed; a withdrawal labels nothing.
pub(crate) async fn check<O: DaemonOps>(
    step: &DaemonStep,
    ops: &O,
    label: impl FnOnce(&str) -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    match step {
        DaemonStep::Place(_, config) => {
            label(&config.url)?;
            check_role_id(ops, config).await
        }
        DaemonStep::Withdraw(..) | DaemonStep::Clean(_) => Ok(()),
    }
}

async fn check_role_id<O: DaemonOps>(ops: &O, config: &VaultCaConfig) -> Result<(), EnrollError> {
    let (mount, role_id) = approle(config);
    if ops.read_role_id(mount).await? == role_id {
        return Ok(());
    }
    Err(EnrollError::State(format!(
        "the RoleID of the AppRole role {ROLE} on mount {mount} at {} is not tls.internal.vault.auth.role_id; set auth.role_id to that role's RoleID and enroll again; no file was written and no SecretID minted",
        LoginVault::of(config).named()
    )))
}

struct Slot<'a, O, C> {
    ops: &'a O,
    custody: &'a C,
    files: &'a DaemonFiles,
    mount: &'a str,
    vault: &'a LoginVault,
}

impl<O: DaemonOps, C: DaemonCustody> SecretSlot for Slot<'_, O, C> {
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
        self.custody
            .seal(secret, self.files)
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

/// What a placement did with the earlier SecretIDs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Placed {
    pub destroyed: usize,
    /// Left valid until the next enroll, for a `maknaed` that still holds one.
    pub kept: usize,
}

/// Mints and seals a new SecretID for `maknaed`, then retires the earlier ones. On macOS nothing
/// restarts `maknaed`, so only the ones an earlier enroll left retiring are destroyed.
pub(crate) async fn enroll_daemon<O: DaemonOps, C: DaemonCustody>(
    ops: &O,
    custody: &C,
    files: &DaemonFiles,
    run: &dyn Run,
    vault: &VaultCaConfig,
) -> Result<Placed, EnrollError> {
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
        custody,
        files,
        mount,
        vault: &at,
    };
    let (acc, ()) = secret_slot::mint_and_seal(&slot, &base).await?;
    let listed = ops.list_accessors(mount).await?;
    let earlier = secret_slot::retiring(&base, &listed, &acc);
    let (now, kept): (Vec<String>, Vec<String>) = if files.macos {
        earlier
            .iter()
            .cloned()
            .partition(|a| base.retiring.contains(a))
    } else {
        (earlier.clone(), Vec::new())
    };
    let live = AgentState {
        live: vec![acc],
        pending: Vec::new(),
        retiring: earlier,
        ..base
    };
    slot.write_state(&live)?;
    files.activate(run)?;
    let (done, failures) = secret_slot::retire(
        &slot,
        AgentState {
            retiring: now.clone(),
            ..live
        },
    )
    .await?;
    if !kept.is_empty() {
        slot.write_state(&AgentState {
            retiring: failures.iter().chain(&kept).cloned().collect(),
            ..done
        })?;
    }
    if !failures.is_empty() {
        return Err(EnrollError::MemberRetireFailed {
            member: LABEL.to_string(),
            accessors: failures,
            state: files.state_path(),
            cause: None,
        });
    }
    Ok(Placed {
        destroyed: now.len(),
        kept: kept.len(),
    })
}

/// Takes back the login the record names: the unit stops loading it and the custody goes before
/// Vault is reached, so `maknaed` starts without it whatever happens next. Then every SecretID
/// recorded or listed for the role is destroyed in the Vault the record names, and the record
/// goes last so a failure is retried by the next enroll. With no Vault to reach, `host_only`
/// says why, and the record stays.
pub(crate) async fn withdraw_daemon<O: DaemonOps, C: DaemonCustody>(
    ops: Option<&O>,
    custody: &C,
    files: &DaemonFiles,
    run: &dyn Run,
    host_only: Option<&str>,
) -> Result<usize, Unfinished> {
    let on_host = |cause| Unfinished {
        cause,
        off_host: false,
    };
    let _slot = files.lock_slot().map_err(on_host)?;
    let Some(prior) = files.read_record().map_err(on_host)? else {
        return Ok(0);
    };
    files.deactivate(custody, run).await.map_err(on_host)?;
    destroy_recorded(ops, custody, files, prior, host_only)
        .await
        .map_err(|cause| Unfinished {
            cause,
            off_host: true,
        })
}

/// A withdrawal that did not finish; `off_host` once the login was removed from the host.
pub(crate) struct Unfinished {
    pub cause: EnrollError,
    pub off_host: bool,
}

async fn destroy_recorded<O: DaemonOps, C: DaemonCustody>(
    ops: Option<&O>,
    custody: &C,
    files: &DaemonFiles,
    prior: Record,
    host_only: Option<&str>,
) -> Result<usize, EnrollError> {
    let Some(ops) = ops else {
        return Err(EnrollError::State(format!(
            "{}; maknaed's login is removed from this host, and its SecretIDs stay valid in that Vault",
            host_only.unwrap_or("enroll has no client for the Vault the record names")
        )));
    };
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
        custody,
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

/// What [`open_vaults`] decides from.
pub(crate) struct Intake {
    /// The Egress Daemon's minting login is to be placed or taken back, at `enroll`.
    pub minting: bool,
    pub enroll: VaultAt,
    /// The Vault `maknaed`'s login step reaches.
    pub daemon: Option<VaultAt>,
}

/// The clients of the minting step and of `maknaed`'s login step. The operator's token, from
/// `--token-file` or the prompt, goes to `--vault-url`'s Vault and to the CA's when it is the
/// same Vault; another Vault gets a token asked at the terminal, never `--token-file`. When that
/// second prompt follows, `intake` is given the Vault the first token is for. A token or client
/// only `maknaed`'s step needs fails that step alone.
pub(crate) type Clients<C> = (Option<C>, Result<Option<C>, EnrollError>);

pub(crate) fn open_vaults<C>(
    i: &Intake,
    intake: impl FnOnce(Option<&VaultAt>) -> Result<MaknaeSecret, EnrollError>,
    prompt: impl FnOnce(&VaultAt) -> Result<MaknaeSecret, EnrollError>,
    connect: impl Fn(&VaultAt, &MaknaeSecret) -> Result<C, EnrollError>,
) -> Result<Clients<C>, EnrollError> {
    let shared = i
        .daemon
        .as_ref()
        .filter(|d| same_vault(&i.enroll.url, &d.url, d.namespace.as_deref()));
    let other = i.daemon.as_ref().filter(|_| shared.is_none());
    let token = (i.minting || shared.is_some()).then(|| intake(other.map(|_| &i.enroll)));
    let token = match token {
        Some(Err(e)) if i.minting => return Err(e),
        Some(Err(e)) => return Ok((None, Err(e))),
        Some(Ok(t)) => Some(t),
        None => None,
    };
    let minting = match (&token, i.minting) {
        (Some(t), true) => Some(connect(&i.enroll, t)?),
        _ => None,
    };
    let daemon = match (shared, other, &token) {
        (Some(at), _, Some(t)) => connect(at, t).map(Some),
        (_, Some(at), _) => prompt(at).and_then(|own| connect(at, &own)).map(Some),
        _ => Ok(None),
    };
    Ok((minting, daemon))
}

/// A withdrawal whose Vault cannot be opened is done on the host alone, for the reason this
/// gives; any other step's failure stands.
pub(crate) fn host_only_after(step: &DaemonStep, e: EnrollError) -> Result<String, EnrollError> {
    match step {
        DaemonStep::Withdraw(files, record) => Ok(format!(
            "{} names the Vault at {}, which enroll could not open: {e}",
            files.state_path().display(),
            record.vault.named()
        )),
        DaemonStep::Place(..) | DaemonStep::Clean(_) => Err(e),
    }
}

const MACOS_RESTART_MAKNAED: &str = "sudo launchctl kickstart -k system/io.maknae.maknaed";

/// Runs once the host's enrollment is complete. Returns the summary, with this step's line when
/// it succeeded, and its failure, so a failure here does not stop the steps after it.
pub(crate) async fn apply<O: DaemonOps, C: DaemonCustody>(
    locale: Locale,
    step: &DaemonStep,
    run: &dyn Run,
    ops: Option<&O>,
    custody: &C,
    host_only: Option<&str>,
    summary: String,
) -> (String, Option<EnrollError>) {
    let withdraw_failed = |files: &DaemonFiles, e| EnrollError::DaemonLoginWithdrawFailed {
        record: Some(files.state_path()),
        cause: Box::new(e),
    };
    let (lines, files) = match step {
        DaemonStep::Place(files, config) => {
            let Some(ops) = ops else {
                let e = EnrollError::State(format!(
                    "enroll has no client for the Vault at {}",
                    LoginVault::of(config).named()
                ));
                return (summary, Some(EnrollError::DaemonLoginFailed(Box::new(e))));
            };
            let placed = match enroll_daemon(ops, custody, files, run, config).await {
                Ok(placed) => placed,
                Err(e) => return (summary, Some(EnrollError::DaemonLoginFailed(Box::new(e)))),
            };
            let (mount, _) = approle(config);
            let mut lines = vec![msg(locale, MsgId::EnrollMintingEnrolled)
                .replace("{member}", ROLE)
                .replace("{mount}", mount)
                .replace("{count}", &placed.destroyed.to_string())];
            if placed.kept > 0 {
                lines.push(
                    msg(locale, MsgId::EnrollDaemonLoginKeptMacos)
                        .replace("{count}", &placed.kept.to_string()),
                );
            }
            (lines, files)
        }
        DaemonStep::Withdraw(files, _) => {
            match withdraw_daemon(ops, custody, files, run, host_only).await {
                Ok(destroyed) => (
                    vec![msg(locale, MsgId::EnrollDaemonLoginWithdrawn)
                        .replace("{count}", &destroyed.to_string())],
                    files,
                ),
                Err(u) => {
                    let summary = if files.macos && u.off_host {
                        format!("{}\n{summary}", restart_macos(locale))
                    } else {
                        summary
                    };
                    return (summary, Some(withdraw_failed(files, u.cause)));
                }
            }
        }
        DaemonStep::Clean(files) => match clean(custody, files, run).await {
            Ok(()) => (
                vec![msg(locale, MsgId::EnrollDaemonLoginCleared).to_string()],
                files,
            ),
            Err(e) => {
                let e = EnrollError::DaemonLoginWithdrawFailed {
                    record: None,
                    cause: Box::new(e),
                };
                return (summary, Some(e));
            }
        },
    };
    let mut lines = lines;
    if files.macos {
        lines.push(restart_macos(locale));
    }
    lines.push(summary);
    (lines.join("\n"), None)
}

fn restart_macos(locale: Locale) -> String {
    msg(locale, MsgId::EnrollDaemonLoginRestartMacos).replace("{command}", MACOS_RESTART_MAKNAED)
}

/// Removes a drop-in or custody that no record names, so `maknaed` starts without a login.
async fn clean<C: DaemonCustody>(
    custody: &C,
    files: &DaemonFiles,
    run: &dyn Run,
) -> Result<(), EnrollError> {
    let _slot = files.lock_slot()?;
    if files.read_record()?.is_some() {
        return Ok(());
    }
    files.deactivate(custody, run).await
}

/// The token prompt naming the Vault the token is for.
pub(crate) fn prompt(locale: Locale, at: &VaultAt) -> String {
    format!(
        "{} {}",
        named(&at.url, at.namespace.as_deref()),
        msg(locale, MsgId::EnrollTokenPrompt)
    )
}

/// The `systemd-creds` call that seals `maknaed`'s SecretID to its standard output.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn credential_argv() -> (maknae_io::program::Program, Vec<String>) {
    super::seal_argv(maknae_vault::DAEMON_SECRET_ID_CRED_NAME, "-")
}

pub(crate) struct RealDaemonOps<'a> {
    pub client: &'a maknae_vault::OperatorClient,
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
}

#[cfg(not(target_os = "macos"))]
pub(crate) struct RealCustody {
    pub verbose: bool,
}

#[cfg(target_os = "macos")]
pub(crate) struct RealCustody<'a> {
    pub team: &'a str,
}

const ROOT_RESOLVER: artifact_write::RealOwnerResolver = artifact_write::RealOwnerResolver {
    operator_uid: 0,
    operator_gid: 0,
};

fn custody_owner(
    files: &DaemonFiles,
    resolver: &impl OwnerResolver,
) -> Result<FileOwner, EnrollError> {
    let (uid, gid) = resolver.resolve(files.custody_row().owner)?;
    Ok(FileOwner {
        uid: uid.map_or(files.root.uid, |u| u.as_raw()),
        gid: gid.map_or(files.root.gid, |g| g.as_raw()),
    })
}

#[cfg(not(target_os = "macos"))]
impl DaemonCustody for RealCustody {
    async fn seal(&self, secret: &MaknaeSecret, files: &DaemonFiles) -> Result<(), EnrollError> {
        let (program, argv) = credential_argv();
        let sealed =
            super::encrypt_to_stdout(program, &argv, secret.expose().as_bytes(), self.verbose)
                .await?;
        files.publish_custody(&sealed, custody_owner(files, &ROOT_RESOLVER)?)
    }

    async fn forget(&self) -> Result<(), EnrollError> {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl DaemonCustody for RealCustody<'_> {
    async fn seal(&self, secret: &MaknaeSecret, files: &DaemonFiles) -> Result<(), EnrollError> {
        let owner = custody_owner(files, &ROOT_RESOLVER)?;
        super::keychain_write::seal_daemon_secret_macos(
            secret.expose(),
            self.team,
            files.pointer_account(),
            |account| {
                let pointer = maknae_vault::pointer_document_for(
                    maknae_vault::KeychainPlane::Daemon,
                    account,
                );
                files.publish_custody(pointer.as_bytes(), owner)
            },
        )
        .await
    }

    async fn forget(&self) -> Result<(), EnrollError> {
        super::keychain_write::delete_plane_items_macos(maknae_vault::KeychainPlane::Daemon).await
    }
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
    const FLAG_CA: &str = "/root/vault-ca.pem";
    const CA_CA: &str = "/etc/maknae/tls/ca-vault.crt";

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

        fn failing(lines: &[&str]) -> Self {
            Fake {
                fail: lines.iter().map(|l| l.to_string()).collect(),
                ..Fake::default()
            }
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
    }

    impl DaemonCustody for Fake {
        async fn seal(
            &self,
            secret: &MaknaeSecret,
            files: &DaemonFiles,
        ) -> Result<(), EnrollError> {
            self.probe("seal");
            self.push("seal".into())?;
            files.publish_custody(secret.expose().as_bytes(), files.root)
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
        fn write_state(&self, state: AgentState, vault: LoginVault) {
            self.files.write_record(&Record { state, vault }).unwrap();
        }
        fn write_record(&self, live: &[&str], vault: LoginVault) {
            self.write_state(
                AgentState {
                    approle_mount: MOUNT.into(),
                    role: ROLE.into(),
                    live: strings(live),
                    ..AgentState::default()
                },
                vault,
            );
        }
        fn plant_drop_in(&self) {
            std::fs::create_dir_all(self.drop_in().parent().unwrap()).unwrap();
            std::fs::write(self.drop_in(), DROP_IN_TEXT).unwrap();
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
            ca_file: PathBuf::from(CA_CA),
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

    fn live_state(live: &[&str], retiring: &[&str]) -> AgentState {
        AgentState {
            approle_mount: MOUNT.into(),
            role: ROLE.into(),
            live: strings(live),
            retiring: strings(retiring),
            ..AgentState::default()
        }
    }

    async fn place(h: &Host, fake: &Fake) -> Result<usize, EnrollError> {
        enroll_daemon(fake, fake, &h.files, fake, &config(URL, None))
            .await
            .map(|p| p.destroyed)
    }

    async fn withdraw(files: &DaemonFiles, fake: &Fake) -> Result<usize, EnrollError> {
        withdraw_daemon(Some(fake), fake, files, fake, None)
            .await
            .map_err(|u| u.cause)
    }

    #[tokio::test]
    async fn enroll_seals_maknaeds_secret_id_and_retires_the_earlier_ones() {
        let h = host("seals");
        h.write_state(
            AgentState {
                pending: strings(&["acc-pending"]),
                ..live_state(&["acc-old"], &[])
            },
            LoginVault::of(&config(URL, None)),
        );
        let fake = Fake {
            listed: strings(&["acc-old", "acc-stray", "acc-new"]),
            ..Fake::default()
        };
        assert_eq!(place(&h, &fake).await.unwrap(), 3);
        assert_eq!(
            std::fs::read_to_string(h.files.custody_path()).unwrap(),
            SENTINEL
        );
        assert_eq!(
            h.files.custody_path(),
            h.files.private.join("maknaed-secret-id.cred")
        );
        let meta = std::fs::metadata(h.files.custody_path()).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o400);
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
                &format!("destroy {MOUNT} acc-pending"),
                &format!("destroy {MOUNT} acc-stray"),
            ])
        );
        let record = h.record().unwrap();
        assert_eq!(record.state, live_state(&["acc-new"], &[]));
        assert_eq!(
            record.vault,
            LoginVault {
                url: URL.into(),
                namespace: None,
                ca_file: PathBuf::from(CA_CA),
            }
        );
        let meta = std::fs::metadata(h.files.state_path()).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600);
        let text = std::fs::read_to_string(h.files.state_path()).unwrap();
        assert!(!text.contains(SENTINEL), "{text}");
    }

    #[tokio::test]
    async fn a_first_placement_records_maknaeds_role_and_its_one_live_secret_id() {
        let h = host("first");
        assert_eq!(place(&h, &Fake::default()).await.unwrap(), 0);
        assert_eq!(h.record().unwrap().state, live_state(&["acc-new"], &[]));
    }

    #[tokio::test]
    async fn a_failed_retirement_is_recorded_and_retried_by_the_next_enroll() {
        let h = host("retire-fail");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let fake = Fake::failing(&[&format!("destroy {MOUNT} acc-old")]);
        assert!(matches!(
            place(&h, &fake).await,
            Err(EnrollError::MemberRetireFailed { member, accessors, .. })
                if member == "maknaed" && accessors == ["acc-old"]
        ));
        assert_eq!(
            h.record().unwrap().state,
            live_state(&["acc-new"], &["acc-old"])
        );
        let again = Fake {
            minted: Cell::new(1),
            ..Fake::default()
        };
        assert_eq!(place(&h, &again).await.unwrap(), 2);
        let log = again.log();
        for acc in ["acc-old", "acc-new"] {
            assert!(log.contains(&format!("destroy {MOUNT} {acc}")), "{log:?}");
        }
        assert_eq!(h.record().unwrap().state, live_state(&["acc-new-1"], &[]));
    }

    #[tokio::test]
    async fn a_first_placement_whose_seal_fails_destroys_the_new_secret_id_and_leaves_no_record() {
        let h = host("seal-fail");
        let fake = Fake::failing(&["seal"]);
        assert!(place(&h, &fake).await.is_err());
        assert!(fake.log().contains(&format!("destroy {MOUNT} acc-new")));
        assert!(!h.files.state_path().exists());
        assert!(!h.drop_in().exists());
        assert!(plan(&TlsConfig::default(), h.again()).unwrap().is_none());
    }

    #[tokio::test]
    async fn a_seal_whose_new_secret_id_cannot_be_destroyed_names_its_accessor_and_keeps_it_recorded(
    ) {
        let h = host("seal-orphan");
        let fake = Fake::failing(&["seal", &format!("destroy {MOUNT} acc-new")]);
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

    #[test]
    fn the_pointer_names_the_keychain_item_maknaed_reads_now() {
        let mut h = host("pointer");
        h.files.macos = true;
        assert_eq!(h.files.pointer_account(), None);
        for account in [maknae_vault::DAEMON_ACCOUNT_ALTERNATE, "secret-id"] {
            let doc =
                maknae_vault::pointer_document_for(maknae_vault::KeychainPlane::Daemon, account);
            h.files
                .publish_custody(doc.as_bytes(), h.files.root)
                .unwrap();
            assert_eq!(h.files.pointer_account(), Some(account));
        }
        let doc = maknae_vault::pointer_document_for(maknae_vault::KeychainPlane::Daemon, "other");
        h.files
            .publish_custody(doc.as_bytes(), h.files.root)
            .unwrap();
        assert_eq!(h.files.pointer_account(), None);
    }

    #[tokio::test]
    async fn a_second_enroll_at_once_is_refused_before_vault_is_reached() {
        let h = host("locked");
        let _held = h.files.lock_slot().unwrap().unwrap();
        let fake = Fake::default();
        let e = place(&h, &fake).await.unwrap_err().to_string();
        assert!(e.contains("another maknae enroll is running"), "{e}");
        let e = withdraw(&h.files, &fake).await.unwrap_err().to_string();
        assert!(e.contains("another maknae enroll is running"), "{e}");
        assert!(fake.log().is_empty());
    }

    #[test]
    fn a_record_that_cannot_be_read_is_refused_not_taken_as_no_login() {
        let h = host("unreadable");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        std::fs::set_permissions(h.files.state_path(), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let e = plan(&TlsConfig::default(), h.again())
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&h.files.state_path().display().to_string()),
            "{e}"
        );
        assert!(h.files.read_record().is_err());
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
    }

    #[tokio::test]
    async fn a_withdrawal_labels_no_port_and_reads_no_role_id() {
        let h = host("withdraw-label");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let fake = Fake::default();
        for step in [
            plan(&TlsConfig::default(), h.again()).unwrap().unwrap(),
            DaemonStep::Clean(h.again()),
        ] {
            check(&step, &fake, |url| fake.push(format!("label {url}")))
                .await
                .unwrap();
        }
        assert!(fake.log().is_empty());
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

    struct AsCaller(RefCell<Vec<artifact_table::Owner>>);

    impl artifact_write::OwnerResolver for AsCaller {
        fn resolve(
            &self,
            owner: artifact_table::Owner,
        ) -> Result<(Option<nix::unistd::Uid>, Option<nix::unistd::Gid>), EnrollError> {
            self.0.borrow_mut().push(owner);
            Ok((Some(nix::unistd::geteuid()), Some(nix::unistd::getegid())))
        }
    }

    #[test]
    fn the_sealed_custody_gets_the_owner_and_mode_its_row_names() {
        for (macos, owner, mode) in [
            (false, artifact_table::Owner::RootRoot, 0o400),
            (true, artifact_table::Owner::RootMaknaeGroup, 0o640),
        ] {
            let mut h = host(&format!("own-{macos}"));
            h.files.macos = macos;
            let resolver = AsCaller(RefCell::new(Vec::new()));
            let got = custody_owner(&h.files, &resolver).unwrap();
            assert_eq!(*resolver.0.borrow(), [owner], "{macos}");
            assert_eq!(got, h.files.root, "{macos}");
            h.files.publish_custody(b"sealed", got).unwrap();
            let meta = std::fs::metadata(h.files.custody_path()).unwrap();
            assert_eq!(
                (meta.mode() & 0o7777, meta.uid(), meta.gid()),
                (mode, got.uid, got.gid),
                "{macos}"
            );
        }
    }

    #[test]
    fn the_credential_is_sealed_under_the_name_the_drop_in_loads_and_to_standard_output() {
        let (program, argv) = credential_argv();
        assert_eq!(program, Program::SystemdCreds);
        assert_eq!(
            argv,
            strings(&[
                "encrypt",
                "--with-key=tpm2",
                "--name=maknaed-secret-id",
                "-",
                "-"
            ])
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
        let meta = std::fs::metadata(h.files.custody_path()).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o640);
        assert!(!fake.log().iter().any(|l| l.contains("systemctl")));
        assert!(!h.drop_in().exists());
        let withdrawn = Fake::default();
        withdraw(&h.files, &withdrawn).await.unwrap();
        assert!(!h.files.custody_path().exists());
        assert!(withdrawn.log().contains(&"forget".to_string()));
        assert!(!withdrawn.log().iter().any(|l| l.contains("systemctl")));
    }

    #[tokio::test]
    async fn on_macos_the_earlier_secret_ids_stay_valid_until_the_next_enroll() {
        let mut h = host("macos-kept");
        h.files.macos = true;
        h.write_state(
            live_state(&["acc-old"], &["acc-retired"]),
            LoginVault::of(&config(URL, None)),
        );
        let fake = Fake {
            listed: strings(&["acc-old", "acc-retired", "acc-stray"]),
            ..Fake::default()
        };
        let placed = enroll_daemon(&fake, &fake, &h.files, &fake, &config(URL, None))
            .await
            .unwrap();
        assert_eq!(
            placed,
            Placed {
                destroyed: 1,
                kept: 2
            }
        );
        let destroyed: Vec<_> = fake
            .log()
            .into_iter()
            .filter(|l| l.starts_with("destroy"))
            .collect();
        assert_eq!(destroyed, [format!("destroy {MOUNT} acc-retired")]);
        assert_eq!(
            h.record().unwrap().state,
            live_state(&["acc-new"], &["acc-old", "acc-stray"])
        );
        let next = Fake {
            minted: Cell::new(1),
            listed: strings(&["acc-old", "acc-stray", "acc-new"]),
            ..Fake::default()
        };
        enroll_daemon(&next, &next, &h.files, &next, &config(URL, None))
            .await
            .unwrap();
        let destroyed: Vec<_> = next
            .log()
            .into_iter()
            .filter(|l| l.starts_with("destroy"))
            .collect();
        assert_eq!(
            destroyed,
            [
                format!("destroy {MOUNT} acc-old"),
                format!("destroy {MOUNT} acc-stray")
            ]
        );
        assert_eq!(
            h.record().unwrap().state,
            live_state(&["acc-new-1"], &["acc-new"])
        );
    }

    #[tokio::test]
    async fn enroll_withdraws_maknaeds_login_when_vault_is_no_longer_the_internal_ca() {
        let h = host("withdraw");
        place(&h, &Fake::default()).await.unwrap();
        assert!(h.drop_in().exists() && h.files.custody_path().exists());
        let step = plan(
            &tls_with(CaChoice::Maknae, Some(config(URL, None))),
            h.again(),
        )
        .unwrap();
        assert!(matches!(step, Some(DaemonStep::Withdraw(..))));
        let fake = Fake {
            listed: strings(&["acc-new", "acc-stray"]),
            ..h.probing()
        };
        assert_eq!(withdraw(&h.files, &fake).await.unwrap(), 2);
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
        h.write_state(
            AgentState {
                pending: strings(&["acc-pending"]),
                ..live_state(&["acc-old"], &[])
            },
            LoginVault::of(&config(URL, None)),
        );
        let fake = Fake::failing(&[&format!("destroy {MOUNT} acc-old")]);
        assert!(matches!(
            withdraw(&h.files, &fake).await,
            Err(EnrollError::MemberRetireFailed { .. })
        ));
        assert_eq!(h.record().unwrap().state, live_state(&[], &["acc-old"]));
        let gone = Fake {
            role_gone: true,
            ..Fake::failing(&[
                &format!("destroy {MOUNT} acc-old"),
                &format!("list {MOUNT}"),
            ])
        };
        withdraw(&h.files, &gone).await.unwrap();
        assert!(h.record().is_none());
    }

    #[tokio::test]
    async fn a_drop_in_or_custody_that_cannot_be_removed_fails_the_withdrawal_and_keeps_the_record()
    {
        for which in ["drop-in", "custody"] {
            let h = host(&format!("stuck-{which}"));
            place(&h, &Fake::default()).await.unwrap();
            let stuck = match which {
                "drop-in" => h.drop_in(),
                _ => h.files.custody_path(),
            };
            std::fs::remove_file(&stuck).unwrap();
            std::fs::create_dir_all(stuck.join("inner")).unwrap();
            let fake = Fake::default();
            let e = withdraw(&h.files, &fake).await.unwrap_err().to_string();
            assert!(e.contains(&stuck.display().to_string()), "{which}: {e}");
            assert!(
                !fake.log().iter().any(|l| l.starts_with("destroy")),
                "{which}"
            );
            assert!(h.record().is_some(), "{which}");
        }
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
        let target = prepare(&step, &reach(true, None), read_pem).unwrap();
        assert_eq!(
            target,
            Target::Vault(at(
                "https://old-ca.example:8200",
                Some("team-a"),
                "/etc/maknae/tls/old-ca.crt"
            ))
        );
    }

    #[tokio::test]
    async fn a_withdrawal_that_cannot_reach_its_vault_removes_the_login_from_the_host_and_keeps_the_record(
    ) {
        let h = host("host-only");
        let recorded = LoginVault {
            url: "https://old-ca.example:8200".into(),
            namespace: None,
            ca_file: PathBuf::from("/etc/maknae/tls/old-ca.crt"),
        };
        place(&h, &Fake::default()).await.unwrap();
        h.write_record(&["acc-new"], recorded);
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        let state = h.files.state_path().display().to_string();
        let no_ca = prepare(&step, &reach(true, None), absent).unwrap();
        let no_terminal =
            prepare(&step, &reach(false, Some(Path::new("/root/t"))), read_pem).unwrap();
        for target in [&no_ca, &no_terminal] {
            assert!(
                matches!(target, Target::HostOnly(why) if why.contains(&state) && why.contains("https://old-ca.example:8200")),
                "{target:?}"
            );
        }
        let Target::HostOnly(why) = no_terminal else {
            unreachable!()
        };
        assert!(
            why.contains("--token-file is sent only to --vault-url"),
            "{why}"
        );
        let fake = Fake::default();
        let (summary, failed) = apply(
            Locale::EnUs,
            &step,
            &fake,
            None::<&Fake>,
            &fake,
            Some(&why),
            "summary".into(),
        )
        .await;
        assert_eq!(summary, "summary");
        let e = failed.unwrap().to_string();
        assert!(
            e.contains(&why) && e.contains(&format!("remove {state}")),
            "{e}"
        );
        assert!(!h.drop_in().exists() && !h.files.custody_path().exists());
        assert_eq!(fake.log(), strings(&[RELOAD, "forget", RESTART]));
        assert_eq!(h.record().unwrap().state.live, strings(&["acc-new"]));
    }

    #[test]
    fn a_withdrawal_in_enrolls_own_vault_needs_a_token_from_a_terminal_or_the_token_file() {
        let h = host("withdraw-token");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        let shared = |terminal, file| prepare(&step, &reach_at(URL, terminal, file), read_pem);
        assert!(matches!(shared(true, None).unwrap(), Target::Vault(_)));
        assert!(matches!(
            shared(false, Some(Path::new("/root/t"))).unwrap(),
            Target::Vault(_)
        ));
        assert!(
            matches!(shared(false, None).unwrap(), Target::HostOnly(why) if why.contains("--token-file"))
        );
    }

    #[tokio::test]
    async fn a_drop_in_or_credential_no_record_names_is_removed_so_maknaed_starts() {
        for which in ["drop-in", "custody"] {
            let h = host(&format!("leftover-{which}"));
            match which {
                "drop-in" => h.plant_drop_in(),
                _ => {
                    h.files.publish_custody(b"x", h.files.root).unwrap();
                }
            }
            let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
            assert!(matches!(step, DaemonStep::Clean(_)), "{which}");
            assert_eq!(
                prepare(&step, &reach(false, None), read_pem).unwrap(),
                Target::Nothing
            );
            let fake = Fake::default();
            let (summary, failed) = apply(
                Locale::EnUs,
                &step,
                &fake,
                None::<&Fake>,
                &fake,
                None,
                "summary".into(),
            )
            .await;
            assert!(failed.is_none(), "{which}: {failed:?}");
            assert!(
                summary.starts_with("maknaed had a Vault drop-in"),
                "{summary}"
            );
            assert!(!h.drop_in().exists() && !h.files.custody_path().exists());
            assert_eq!(fake.log(), strings(&[RELOAD, "forget", RESTART]), "{which}");
            assert!(plan(&TlsConfig::default(), h.again()).unwrap().is_none());
        }
        let h = host("leftover-vault");
        h.plant_drop_in();
        let step = plan(
            &tls_with(CaChoice::Vault, Some(config(URL, None))),
            h.again(),
        )
        .unwrap();
        assert!(matches!(step, Some(DaemonStep::Place(..))));
    }

    #[tokio::test]
    async fn a_login_recorded_in_another_vault_or_on_another_mount_is_refused_before_anything_changes(
    ) {
        let h = host("recorded-elsewhere");
        h.write_record(
            &["acc-old"],
            LoginVault::of(&config("https://old.example:8200", None)),
        );
        let state = h.files.state_path().display().to_string();
        let e = plan(
            &tls_with(CaChoice::Vault, Some(config(URL, None))),
            h.again(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("https://old.example:8200")
                && e.contains(URL)
                && e.contains(&format!("remove {state}")),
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
        h.write_record(
            &["acc-old"],
            LoginVault::of(&config("https://VAULT.example", None)),
        );
        assert!(plan(
            &tls_with(
                CaChoice::Vault,
                Some(config("https://vault.example:443", None))
            ),
            h.again()
        )
        .is_ok());
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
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
        h.write_record(&[], vault);
        assert!(!h.files.state_path().exists());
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
    fn cert_manager_on_either_side_is_refused_before_anything_changes() {
        let h = host("cert-manager");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let internal = tls_with(CaChoice::CertManager, Some(config(URL, None)));
        let mut external = tls_with(CaChoice::Vault, Some(config(URL, None)));
        external.external.ca = CaChoice::CertManager;
        for (side, tls) in [("internal", internal), ("external", external)] {
            let e = plan(&tls, h.again()).unwrap_err().to_string();
            assert_eq!(
                e,
                format!("tls.{side}.ca: cert_manager is not supported yet; nothing was changed")
            );
        }
        assert_eq!(h.record().unwrap().state.live, strings(&["acc-old"]));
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
        let flag = Path::new(FLAG_CA);
        let mut copy = config(URL, Some("team-a"));
        copy.ca_file = PathBuf::from("/etc/maknae/tls/vault-ca.crt");
        let checked = RefCell::new(Vec::new());
        let read = |p: &Path, rule: CaRule| {
            checked.borrow_mut().push((p.to_path_buf(), rule));
            read_pem(p, rule)
        };
        assert_eq!(
            vault_at(LoginVault::of(&copy), flag, read).unwrap(),
            at(URL, Some("team-a"), FLAG_CA)
        );
        assert_eq!(
            vault_at(LoginVault::of(&config(URL, None)), flag, read).unwrap(),
            at(URL, None, CA_CA)
        );
        assert_eq!(
            *checked.borrow(),
            [
                (PathBuf::from(FLAG_CA), CaRule::Flag),
                (PathBuf::from(CA_CA), CaRule::Owned)
            ]
        );
        let step = DaemonStep::Place(h.again(), config(URL, None));
        let e = prepare(&step, &reach(true, None), absent)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(CA_CA)
                && e.contains("tls.internal.vault.ca_file")
                && e.contains("nothing was changed"),
            "{e}"
        );
        let e = prepare(&step, &reach(true, None), |_, _| Err("denied".to_string()))
            .unwrap_err()
            .to_string();
        assert!(e.contains(CA_CA) && e.contains("denied"), "{e}");
    }

    #[test]
    fn a_ca_file_that_is_the_vault_ca_copy_is_trusted_through_the_flag() {
        let flag = Path::new(FLAG_CA);
        let mut v = LoginVault::of(&config(URL, None));
        assert_eq!(v.trusted_with(flag), (PathBuf::from(CA_CA), CaRule::Owned));
        v.ca_file = PathBuf::from("/etc/maknae/tls/vault-ca.crt");
        assert_eq!(v.trusted_with(flag), (flag.to_path_buf(), CaRule::Flag));
    }

    #[test]
    fn the_file_maknaed_reads_is_refused_unless_root_owns_it_from_the_root_down() {
        let (dir, _) = scratch_anchor("daemon-login-read-ca");
        let file = dir.join("vault-ca.crt");
        std::fs::write(&file, "SENTINEL-BUNDLE").unwrap();
        let refused = read_ca(&file, CaRule::Owned).unwrap_err();
        assert!(
            refused.contains(&format!("the CA pin {} cannot be trusted", file.display())),
            "{refused}"
        );
        assert_eq!(read_ca(&file, CaRule::Flag).unwrap(), b"SENTINEL-BUNDLE");
    }

    fn pem_of(p: &Path) -> Vec<u8> {
        format!("pem of {}", p.display()).into_bytes()
    }

    fn read_pem(p: &Path, _: CaRule) -> Result<Vec<u8>, String> {
        Ok(pem_of(p))
    }

    fn absent(p: &Path, _: CaRule) -> Result<Vec<u8>, String> {
        Err(format!("{} does not exist", p.display()))
    }

    fn token(t: &str) -> MaknaeSecret {
        MaknaeSecret::new(Zeroizing::new(t.to_string())).unwrap()
    }

    fn at(url: &str, namespace: Option<&str>, ca: &str) -> VaultAt {
        VaultAt {
            url: url.into(),
            namespace: namespace.map(str::to_string),
            ca: PathBuf::from(ca),
            pem: pem_of(Path::new(ca)),
        }
    }

    fn reach_at<'a>(
        enroll_url: &'a str,
        terminal: bool,
        token_file: Option<&'a Path>,
    ) -> Reach<'a> {
        Reach {
            enroll_url,
            vault_ca_flag: Path::new(FLAG_CA),
            terminal,
            token_file,
            selinux: false,
        }
    }

    fn reach(terminal: bool, token_file: Option<&Path>) -> Reach<'_> {
        reach_at("https://enroll.example:8200", terminal, token_file)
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

    struct Opened {
        intakes: RefCell<Vec<Option<VaultAt>>>,
        prompts: RefCell<Vec<VaultAt>>,
        reached: RefCell<Vec<Seen>>,
    }

    fn run_open(i: &Intake) -> (Result<(bool, bool), EnrollError>, Opened) {
        let r = Opened {
            intakes: RefCell::new(Vec::new()),
            prompts: RefCell::new(Vec::new()),
            reached: RefCell::new(Vec::new()),
        };
        let got = open_vaults(
            i,
            |first| {
                r.intakes.borrow_mut().push(first.cloned());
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
        .and_then(|(m, d)| Ok((m.is_some(), d?.is_some())));
        (got, r)
    }

    const RESTART_MACOS: &str = "maknaed reads its Vault login when it starts; if it is running, restart it: sudo launchctl kickstart -k system/io.maknae.maknaed";

    fn other_vault() -> LoginVault {
        LoginVault {
            url: "https://old-ca.example:8200".into(),
            namespace: None,
            ca_file: PathBuf::from("/etc/maknae/tls/old-ca.crt"),
        }
    }

    async fn host_only(step: &DaemonStep, fake: &Fake) -> (String, Option<EnrollError>) {
        apply(
            Locale::EnUs,
            step,
            fake,
            None::<&Fake>,
            fake,
            Some("unreachable"),
            "summary".into(),
        )
        .await
    }

    #[tokio::test]
    async fn a_withdrawal_whose_reload_or_restart_failed_runs_both_again_at_the_next_enroll() {
        for failing in [RELOAD, RESTART] {
            let h = host("host-only-again");
            place(&h, &Fake::default()).await.unwrap();
            h.write_record(&["acc-new"], other_vault());
            let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
            let first = Fake::failing(&[failing]);
            assert!(host_only(&step, &first).await.1.is_some(), "{failing}");
            assert!(!h.drop_in().exists(), "{failing}");
            assert!(h.record().is_some(), "{failing}");
            let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
            let again = Fake::default();
            host_only(&step, &again).await;
            assert_eq!(
                again.log(),
                strings(&[RELOAD, "forget", RESTART]),
                "{failing}"
            );
        }
    }

    #[tokio::test]
    async fn on_macos_a_withdrawal_that_fails_once_the_login_is_off_the_host_still_says_to_restart_maknaed(
    ) {
        let mut h = host("macos-host-only");
        h.files.macos = true;
        place(&h, &Fake::default()).await.unwrap();
        h.write_record(&["acc-new"], other_vault());
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        let (summary, failed) = host_only(&step, &Fake::default()).await;
        assert!(failed.is_some());
        assert_eq!(summary, format!("{RESTART_MACOS}\nsummary"));
        assert!(!h.files.custody_path().exists());
        let vault_refused = Fake::failing(&[&format!("destroy {MOUNT} acc-new")]);
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        let (summary, failed) = apply(
            Locale::EnUs,
            &step,
            &vault_refused,
            Some(&vault_refused),
            &vault_refused,
            None,
            "summary".into(),
        )
        .await;
        assert!(failed.is_some());
        assert_eq!(summary, format!("{RESTART_MACOS}\nsummary"));
        std::fs::create_dir_all(h.files.custody_path().join("inner")).unwrap();
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        let (summary, failed) = host_only(&step, &Fake::default()).await;
        assert!(failed.is_some());
        assert_eq!(summary, "summary");
    }

    #[tokio::test]
    async fn on_macos_the_keychain_item_goes_before_its_pointer_so_a_failed_delete_is_seen_again() {
        let mut h = host("macos-clean");
        h.files.macos = true;
        let doc =
            maknae_vault::pointer_document_for(maknae_vault::KeychainPlane::Daemon, "secret-id");
        h.files
            .publish_custody(doc.as_bytes(), h.files.root)
            .unwrap();
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        assert!(matches!(step, DaemonStep::Clean(_)));
        let refused = Fake::failing(&["forget"]);
        let (_, failed) = apply(
            Locale::EnUs,
            &step,
            &refused,
            None::<&Fake>,
            &refused,
            None,
            String::new(),
        )
        .await;
        assert!(failed.is_some());
        assert!(h.files.custody_path().exists());
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        assert!(matches!(step, DaemonStep::Clean(_)));
        let fake = Fake::default();
        let (_, failed) = apply(
            Locale::EnUs,
            &step,
            &fake,
            None::<&Fake>,
            &fake,
            None,
            String::new(),
        )
        .await;
        assert!(failed.is_none(), "{failed:?}");
        assert!(!h.files.custody_path().exists());
    }

    #[test]
    fn under_selinux_a_ca_vault_on_443_is_refused_before_anything_is_asked_or_labeled() {
        let h = host("prepare-443");
        for url in [
            "https://vault.example.com",
            "https://vault.example.com:443/",
        ] {
            let step = DaemonStep::Place(h.again(), config(url, None));
            let selinux = Reach {
                selinux: true,
                ..reach_at(url, true, None)
            };
            let e = prepare(&step, &selinux, |_, _| panic!("refused first"))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains(&format!("tls.internal.vault.url {url}"))
                    && e.contains("port other than 443")
                    && e.ends_with("nothing was changed"),
                "{e}"
            );
            assert!(matches!(
                prepare(&step, &reach_at(url, true, None), read_pem).unwrap(),
                Target::Vault(_)
            ));
        }
        let step = DaemonStep::Place(h.again(), config(URL, None));
        let selinux = Reach {
            selinux: true,
            ..reach_at(URL, true, None)
        };
        assert!(matches!(
            prepare(&step, &selinux, read_pem).unwrap(),
            Target::Vault(_)
        ));
    }

    struct Faults {
        intake: bool,
        prompt: bool,
        connect: Option<&'static str>,
    }

    fn open_failing(
        i: &Intake,
        f: Faults,
    ) -> Result<(bool, Result<bool, EnrollError>), EnrollError> {
        open_vaults(
            i,
            |_| {
                if f.intake {
                    Err(EnrollError::MissingToken)
                } else {
                    Ok(token("file"))
                }
            },
            |_| {
                if f.prompt {
                    Err(EnrollError::MissingToken)
                } else {
                    Ok(token("tty"))
                }
            },
            |at, _| match f.connect {
                Some(ca) if at.ca == Path::new(ca) => {
                    Err(EnrollError::State(format!("{ca}: no certificate")))
                }
                _ => Ok(()),
            },
        )
        .map(|(m, d)| (m.is_some(), d.map(|d| d.is_some())))
    }

    #[test]
    fn a_ca_vault_token_or_client_that_cannot_be_had_fails_only_maknaeds_step() {
        let other = || Some(at("https://other.example:8200", None, CA_CA));
        let shared = || Some(at(URL, None, CA_CA));
        let intake = |minting, daemon| Intake {
            minting,
            enroll: at(URL, None, FLAG_CA),
            daemon,
        };
        let none = || Faults {
            intake: false,
            prompt: false,
            connect: None,
        };
        let (minting, daemon) = open_failing(
            &intake(true, other()),
            Faults {
                prompt: true,
                ..none()
            },
        )
        .unwrap();
        assert!(minting && matches!(daemon, Err(EnrollError::MissingToken)));
        for daemon in [other(), shared()] {
            let (minting, daemon) = open_failing(
                &intake(true, daemon),
                Faults {
                    connect: Some(CA_CA),
                    ..none()
                },
            )
            .unwrap();
            let e = daemon.unwrap_err().to_string();
            assert!(minting && e.contains(CA_CA), "{e}");
        }
        let (minting, daemon) = open_failing(
            &intake(false, shared()),
            Faults {
                intake: true,
                ..none()
            },
        )
        .unwrap();
        assert!(!minting && matches!(daemon, Err(EnrollError::MissingToken)));
        assert!(matches!(
            open_failing(
                &intake(true, shared()),
                Faults {
                    intake: true,
                    ..none()
                }
            ),
            Err(EnrollError::MissingToken)
        ));
        assert!(open_failing(
            &intake(true, other()),
            Faults {
                connect: Some(FLAG_CA),
                ..none()
            }
        )
        .is_err());
    }

    #[test]
    fn a_withdrawal_whose_vault_cannot_be_opened_is_done_on_the_host_naming_the_record() {
        let h = host("unopened");
        h.write_record(&["acc-old"], other_vault());
        let step = plan(&TlsConfig::default(), h.again()).unwrap().unwrap();
        let why = host_only_after(&step, EnrollError::MissingToken).unwrap();
        let state = h.files.state_path().display().to_string();
        assert!(
            why.contains(&state)
                && why.contains("https://old-ca.example:8200")
                && why.contains(&EnrollError::MissingToken.to_string()),
            "{why}"
        );
        let place = DaemonStep::Place(h.again(), config(URL, None));
        assert!(matches!(
            host_only_after(&place, EnrollError::MissingToken),
            Err(EnrollError::MissingToken)
        ));
    }

    #[tokio::test]
    async fn applying_the_step_reports_maknaeds_mount_and_on_macos_how_to_restart_it() {
        let h = host("apply");
        let step = DaemonStep::Place(h.again(), config(URL, None));
        let fake = Fake {
            listed: strings(&["acc-old"]),
            ..Fake::default()
        };
        let (summary, failed) = apply(
            Locale::EnUs,
            &step,
            &fake,
            Some(&fake),
            &fake,
            None,
            "summary".into(),
        )
        .await;
        assert!(failed.is_none(), "{failed:?}");
        assert_eq!(
            summary,
            format!("Sealed the SecretID of maknaed for AppRole mount {MOUNT} and destroyed 1 earlier one(s)\nsummary")
        );
        let mut on_mac = h.again();
        on_mac.macos = true;
        let again = DaemonStep::Place(on_mac, config(URL, None));
        let next = Fake {
            minted: Cell::new(1),
            ..Fake::default()
        };
        let (summary, failed) = apply(
            Locale::EnUs,
            &again,
            &next,
            Some(&next),
            &next,
            None,
            "summary".into(),
        )
        .await;
        assert!(failed.is_none());
        assert_eq!(
            summary,
            format!("Sealed the SecretID of maknaed for AppRole mount {MOUNT} and destroyed 0 earlier one(s)\n1 earlier SecretID(s) of maknaed stay valid until the next enroll, so a maknaed still running keeps working until you restart it\nmaknaed reads its Vault login when it starts; if it is running, restart it: sudo launchctl kickstart -k system/io.maknae.maknaed\nsummary")
        );
        let mut on_mac = h.again();
        on_mac.macos = true;
        let withdraw = DaemonStep::Withdraw(on_mac, h.record().unwrap());
        let gone = Fake::default();
        let (summary, failed) = apply(
            Locale::EnUs,
            &withdraw,
            &gone,
            Some(&gone),
            &gone,
            None,
            "summary".into(),
        )
        .await;
        assert!(failed.is_none(), "{failed:?}");
        assert_eq!(
            summary,
            "tls.internal.ca is not vault: removed maknaed's Vault login, and none of its 2 SecretID(s) remains in Vault\nmaknaed reads its Vault login when it starts; if it is running, restart it: sudo launchctl kickstart -k system/io.maknae.maknaed\nsummary"
        );
    }

    #[tokio::test]
    async fn a_failure_once_the_host_is_enrolled_is_returned_beside_the_summary() {
        let h = host("apply-fail");
        let place = DaemonStep::Place(h.again(), config(URL, None));
        let fake = Fake::failing(&[&format!("mint {MOUNT}")]);
        let (summary, failed) = apply(
            Locale::EnUs,
            &place,
            &fake,
            Some(&fake),
            &fake,
            None,
            "summary".into(),
        )
        .await;
        assert_eq!(summary, "summary");
        assert!(matches!(failed, Some(EnrollError::DaemonLoginFailed(_))));
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let withdraw = DaemonStep::Withdraw(h.again(), h.record().unwrap());
        let fake = Fake::failing(&[&format!("destroy {MOUNT} acc-old")]);
        let (summary, failed) = apply(
            Locale::EnUs,
            &withdraw,
            &fake,
            Some(&fake),
            &fake,
            None,
            "summary".into(),
        )
        .await;
        assert_eq!(summary, "summary");
        assert!(matches!(
            failed,
            Some(EnrollError::DaemonLoginWithdrawFailed { record: Some(ref r), .. }) if *r == h.files.state_path()
        ));
    }

    #[test]
    fn the_prompt_names_the_vault_and_its_namespace() {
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
    fn a_url_origin_cannot_read_is_no_vault_so_a_token_is_never_reused_for_it() {
        for url in [
            "https://vault.example:port",
            "http://vault.example:8200",
            "https://vault.example:port/",
        ] {
            assert!(!same_vault(url, url, None), "{url}");
            let (got, r) = run_open(&Intake {
                minting: true,
                enroll: at(url, None, FLAG_CA),
                daemon: Some(at(url, None, CA_CA)),
            });
            assert_eq!(got.unwrap(), (true, true), "{url}");
            assert_eq!(*r.prompts.borrow(), [at(url, None, CA_CA)], "{url}");
        }
    }

    #[tokio::test]
    async fn a_placement_stopped_before_the_retiring_keeps_the_earlier_secret_ids_recorded() {
        let h = host("activate-fails");
        h.write_record(&["acc-old"], LoginVault::of(&config(URL, None)));
        let fake = Fake {
            listed: strings(&["acc-old", "acc-stray", "acc-new"]),
            ..Fake::failing(&[RELOAD])
        };
        assert!(place(&h, &fake).await.is_err());
        assert_eq!(
            h.record().unwrap().state,
            live_state(&["acc-new"], &["acc-old", "acc-stray"])
        );
        assert!(!fake.log().iter().any(|l| l.starts_with("destroy")));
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
    fn a_url_with_no_port_is_the_same_vault_as_one_naming_443() {
        assert!(same_vault(
            "https://vault.example.com:443",
            "https://vault.example.com",
            None
        ));
        assert!(same_vault(
            "https://Vault.Example.com/",
            "https://vault.example.com:443",
            None
        ));
        assert!(!same_vault(
            "https://vault.example.com:8200",
            "https://vault.example.com",
            None
        ));
        assert_eq!(
            origin("https://vault.example.com"),
            Some(("vault.example.com".into(), 443))
        );
        assert_eq!(
            origin("https://[fd00::1]:8200/"),
            Some(("[fd00::1]".into(), 8200))
        );
        assert_eq!(origin("https://[fd00::1]"), Some(("[fd00::1]".into(), 443)));
        for refused in [
            "http://vault.example.com",
            "https://user@vault.example.com",
            "https://:8200",
            "https://vault.example.com:port",
            "https://[fd00::1]x",
        ] {
            assert_eq!(origin(refused), None, "{refused}");
        }
    }

    #[test]
    fn one_token_serves_when_the_ca_vault_is_enrolls_vault() {
        for minting in [true, false] {
            let (got, r) = run_open(&Intake {
                minting,
                enroll: at(URL, None, FLAG_CA),
                daemon: Some(at(&format!("{URL}/"), None, CA_CA)),
            });
            assert_eq!(got.unwrap(), (minting, true));
            assert_eq!(*r.intakes.borrow(), [None]);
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
            });
            assert_eq!(got.unwrap(), (minting, true));
            assert_eq!(r.intakes.borrow().len(), usize::from(minting));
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
    fn the_first_prompt_names_its_vault_when_a_second_follows() {
        let (_, r) = run_open(&Intake {
            minting: true,
            enroll: at(URL, None, FLAG_CA),
            daemon: Some(at("https://other.example:8200", None, CA_CA)),
        });
        assert_eq!(*r.intakes.borrow(), [Some(at(URL, None, FLAG_CA))]);
        let (_, r) = run_open(&Intake {
            minting: true,
            enroll: at(URL, None, FLAG_CA),
            daemon: None,
        });
        assert_eq!(*r.intakes.borrow(), [None]);
    }

    #[test]
    fn with_no_terminal_another_ca_vault_stops_enroll_naming_its_url_before_anything_changes() {
        let h = host("no-terminal");
        let step = DaemonStep::Place(
            h.again(),
            config("https://vault-ca.example:8300", Some("team-a")),
        );
        for file in [Some(Path::new("/root/token")), None] {
            let e = prepare(&step, &reach_at(URL, false, file), read_pem)
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("https://vault-ca.example:8300") && e.contains("team-a"),
                "{e}"
            );
            assert!(e.contains("nothing was changed"), "{e}");
            assert_eq!(e.contains("--token-file"), file.is_some(), "{e}");
        }
        assert!(matches!(
            prepare(&step, &reach_at(URL, true, None), read_pem).unwrap(),
            Target::Vault(_)
        ));
        let shared = DaemonStep::Place(h.again(), config(URL, None));
        assert!(matches!(
            prepare(&shared, &reach_at(URL, false, None), read_pem).unwrap(),
            Target::Vault(_)
        ));
    }

    #[test]
    fn the_token_is_asked_for_when_only_maknaeds_login_is_placed() {
        let (got, r) = run_open(&Intake {
            minting: false,
            enroll: at(URL, None, FLAG_CA),
            daemon: Some(at(URL, None, CA_CA)),
        });
        assert_eq!(got.unwrap(), (false, true));
        assert_eq!(r.intakes.borrow().len(), 1);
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
        });
        assert_eq!(got.unwrap(), (false, false));
        assert!(r.intakes.borrow().is_empty());
        assert!(r.reached.borrow().is_empty());
        let (got, r) = run_open(&Intake {
            minting: true,
            enroll: at(URL, None, FLAG_CA),
            daemon: None,
        });
        assert_eq!(got.unwrap(), (true, false));
        assert_eq!(r.intakes.borrow().len(), 1);
    }

    fn envelope(data: &str) -> String {
        format!(
            r#"{{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":{data},"wrap_info":null,"warnings":null,"auth":null}}"#
        )
    }

    #[tokio::test]
    async fn the_real_adapters_speak_to_vault_for_maknaeds_role_on_the_configured_mount() {
        let vault = maknae_vault::stub_vault::StubVault::start(|method, path| {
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
        let h = host("adapters");
        let ca = h.files.private.join("vault-ca.pem");
        std::fs::write(&ca, &vault.ca_pem).unwrap();
        let client = maknae_vault::OperatorClient::new(&vault.url, &ca, token("t")).unwrap();
        let ops = RealDaemonOps { client: &client };
        assert_eq!(ops.read_role_id("m1").await.unwrap(), "rid-7");
        assert_eq!(
            ops.list_accessors("m1").await.unwrap(),
            strings(&["a1", "a2"])
        );
        ops.destroy("m1", "acc-9").await.unwrap();
        assert!(ops.role_exists("m1").await.unwrap());
        assert!(!ops.role_exists("gone").await.unwrap());
        let paths: Vec<String> = vault.seen().into_iter().map(|(_, p)| p).collect();
        for want in [
            "/v1/auth/m1/role/maknaed/role-id",
            "/v1/auth/m1/role/maknaed/secret-id",
            "/v1/auth/m1/role/maknaed/secret-id-accessor/destroy",
            "/v1/auth/gone/role/maknaed/role-id",
        ] {
            assert!(
                paths.iter().any(|p| p.starts_with(want)),
                "{want}: {paths:?}"
            );
        }
        assert!(
            paths
                .iter()
                .all(|p| p.starts_with("/v1/auth/m1/role/maknaed/")
                    || p.starts_with("/v1/auth/gone/role/maknaed/")),
            "{paths:?}"
        );
    }
}
