//! `sudo maknae first-start` and `sudo maknae ca renew`: the host's CA, its public certificates,
//! the components' identity keys and the Egress Daemon's sealing key, made where missing, and
//! the copy of the `tls` settings and the internal side's issuing CA where every component reads
//! them.

use crate::enroll::artifact_table::{
    first_start_rows, Artifact, Ca, Component, ContentKind, SealedKey,
};
use crate::enroll::artifact_write::{self, OwnerResolver, RealOwnerResolver};
use crate::enroll::EnrollError;
use crate::stderr::errln;
use maknae_crypto::ca::{CaError, Created, Root, Validity};
use maknae_io::program::{command, Program};
use maknae_io::{IoError, IoKind, StrategyPref, TargetRequired};
use maknae_msgs::{detect_locale, Locale};
use maknae_vault::{CaChoice, SealPubHome, TlsConfig, TlsSide};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

pub(crate) const ROOT_LIFETIME: u64 = 315_360_000;
pub(crate) const ISSUER_LIFETIME: u64 = 157_680_000;
const MAX_KEY_BYTES: usize = maknae_vault::SEAL_KEY_BYTES;
const MAX_FILE_BYTES: u64 = maknae_vault::MAX_PUBLIC_ISSUER_BYTES as u64;
const CONFIG_DIR: &str = "/etc/maknae";
const NOTHING_WRITTEN: &str = "nothing was written";
/// `maknae-first-start.service` lists it in `SuccessExitStatus=`, so a boot goes on.
pub(crate) const SETTINGS_KEPT_EXIT: u8 = 10;

fn common_name(ca: Ca) -> &'static str {
    match ca {
        Ca::Root => "Maknae Root CA",
        Ca::Internal => "Maknae Internal Issuer",
        Ca::Client => "Maknae Client Issuer",
    }
}

/// Where the commands write: production paths under `prefix`, owned as `owner` requires.
pub(crate) struct Layout<'a> {
    pub prefix: PathBuf,
    pub home: SealPubHome,
    pub macos: bool,
    pub owner: u32,
    pub resolver: &'a dyn OwnerResolver,
}

impl<'a> Layout<'a> {
    pub(crate) fn host(home: SealPubHome, resolver: &'a dyn OwnerResolver) -> Self {
        Layout {
            prefix: PathBuf::from("/"),
            home,
            macos: cfg!(target_os = "macos"),
            owner: 0,
            resolver,
        }
    }

    pub(crate) fn at(&self, path: &Path) -> PathBuf {
        self.prefix.join(path.strip_prefix("/").unwrap_or(path))
    }

    pub(crate) fn rooted(&self, row: &Artifact) -> Artifact {
        Artifact {
            path: self.at(&row.path),
            ..row.clone()
        }
    }

    fn rows(&self) -> Vec<Artifact> {
        first_start_rows(self.home, self.macos)
            .iter()
            .map(|r| self.rooted(r))
            .collect()
    }

    fn row(&self, kind: &ContentKind) -> Option<Artifact> {
        self.rows().into_iter().find(|r| r.content == *kind)
    }

    fn certificate(&self, ca: Ca) -> PathBuf {
        self.at(&Path::new("/etc/maknae/tls").join(ca.own_file()))
    }

    fn registry_file(&self, c: &Component) -> PathBuf {
        self.at(&maknae_vault::identity_registry_file(
            Path::new("/etc/maknae"),
            &c.subject(),
        ))
    }

    fn custody(&self, internal: CaChoice) -> PathBuf {
        match (internal, self.macos) {
            (CaChoice::Vault, false) => {
                maknae_vault::daemon_sealed_credential(Path::new("/etc/maknae"))
            }
            (CaChoice::Vault, true) => {
                maknae_vault::daemon_keychain_pointer(Path::new("/etc/maknae"))
            }
            (CaChoice::Maknae | CaChoice::CertManager, false) => {
                SealedKey::Ca(Ca::Internal).credential_path()
            }
            (CaChoice::Maknae | CaChoice::CertManager, true) => {
                maknae_vault::issuer_keychain_pointer(Path::new("/etc/maknae"))
            }
        }
    }

    fn describe(&self, key: &SealedKey) -> String {
        match key.keychain_plane().filter(|_| self.macos) {
            Some(plane) => format!("the keychain item {}", plane.service()),
            None => format!(
                "the sealed key {}",
                self.at(&key.credential_path()).display()
            ),
        }
    }
}

/// `Add` refuses a key that is already held; `Replace` is for a key replaced on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyWrite {
    Add,
    Replace,
}

/// One sealed private key per [`SealedKey`]: `systemd-creds` on Linux, the System keychain on
/// macOS.
pub(crate) trait KeyStore {
    async fn holds(&self, key: SealedKey) -> Result<bool, EnrollError>;
    /// Whether this process may read `key` back; the keychain lets each component alone read
    /// its own.
    fn can_load(&self, key: SealedKey) -> bool;
    async fn store(&self, key: SealedKey, pkcs8: &[u8], write: KeyWrite)
        -> Result<(), EnrollError>;
    async fn load(&self, key: SealedKey) -> Result<Zeroizing<Vec<u8>>, EnrollError>;
}

impl<T: KeyStore> KeyStore for &T {
    async fn holds(&self, key: SealedKey) -> Result<bool, EnrollError> {
        (**self).holds(key).await
    }

    fn can_load(&self, key: SealedKey) -> bool {
        (**self).can_load(key)
    }

    async fn store(
        &self,
        key: SealedKey,
        pkcs8: &[u8],
        write: KeyWrite,
    ) -> Result<(), EnrollError> {
        (**self).store(key, pkcs8, write).await
    }

    async fn load(&self, key: SealedKey) -> Result<Zeroizing<Vec<u8>>, EnrollError> {
        (**self).load(key).await
    }
}

pub(crate) enum HostStore<'a> {
    Creds(&'a Layout<'a>),
    #[cfg(target_os = "macos")]
    Keychain {
        team: String,
    },
}

impl<'a> HostStore<'a> {
    pub(crate) fn new(layout: &'a Layout<'a>, #[cfg(target_os = "macos")] team: String) -> Self {
        #[cfg(target_os = "macos")]
        if layout.macos {
            return HostStore::Keychain { team };
        }
        HostStore::Creds(layout)
    }
}

fn unseal_argv(cred_name: &str, path: &Path) -> Vec<String> {
    vec![
        "decrypt".into(),
        format!("--name={cred_name}"),
        path.to_string_lossy().into_owned(),
        "-".into(),
    ]
}

fn creds_failure(detail: impl fmt::Display) -> EnrollError {
    EnrollError::Command {
        program: "systemd-creds decrypt".to_string(),
        detail: detail.to_string(),
    }
}

/// Reads `from` to its end into a zeroizing buffer of fixed size, refusing more than
/// `MAX_KEY_BYTES`.
async fn read_bounded(
    mut from: impl tokio::io::AsyncRead + Unpin,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, EnrollError> {
    use tokio::io::AsyncReadExt;
    let mut out = Zeroizing::new(vec![0u8; MAX_KEY_BYTES + 1]);
    let mut filled = 0;
    loop {
        let n = from.read(&mut out[filled..]).await.map_err(creds_failure)?;
        if n == 0 {
            break;
        }
        filled += n;
        if filled > MAX_KEY_BYTES {
            return Err(creds_failure(format!(
                "{} holds more than {MAX_KEY_BYTES} bytes",
                path.display()
            )));
        }
    }
    out.truncate(filled);
    Ok(out)
}

async fn unseal(path: &Path, cred_name: &str) -> Result<Zeroizing<Vec<u8>>, EnrollError> {
    let mut child = tokio::process::Command::from(command(Program::SystemdCreds))
        .args(unseal_argv(cred_name, path))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(creds_failure)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| creds_failure("no output pipe"))?;
    let out = read_bounded(stdout, path).await?;
    let status = child.wait().await.map_err(creds_failure)?;
    if !status.success() {
        return Err(creds_failure(format!("{} exited {status}", path.display())));
    }
    Ok(out)
}

/// The keychain items whose access list trusts this binary.
#[cfg(any(test, target_os = "macos"))]
fn keychain_loadable(key: &SealedKey) -> bool {
    use crate::enroll::keychain_write::{trusted_binary, MAKNAE_BINARY};
    key.keychain_plane()
        .is_some_and(|plane| trusted_binary(plane) == MAKNAE_BINARY)
}

const EGRESS_ROTATE_SEAL_KEY: &str = "run `sudo maknae enroll --rotate-seal-key` to replace the pair, then store again every credential sealed to the old key";

/// Who makes `key`, and so who would replace it: an agent's identity keys are enroll's.
fn maker(key: &SealedKey) -> &'static str {
    match key {
        SealedKey::Identity(Component::Agent(_) | Component::Helper(_)) => "enroll",
        SealedKey::Ca(_)
        | SealedKey::Identity(Component::Runner(_) | Component::Egress | Component::Proxy)
        | SealedKey::EgressSeal => "first start",
    }
}

#[cfg(target_os = "macos")]
fn plane_of(key: &SealedKey) -> Result<maknae_vault::KeychainPlane, EnrollError> {
    key.keychain_plane()
        .ok_or_else(|| EnrollError::State(format!("{key:?} has no keychain item on macOS")))
}

impl KeyStore for HostStore<'_> {
    #[cfg_attr(not(target_os = "macos"), expect(unused_variables))]
    fn can_load(&self, key: SealedKey) -> bool {
        match self {
            HostStore::Creds(_) => true,
            #[cfg(target_os = "macos")]
            HostStore::Keychain { .. } => keychain_loadable(&key),
        }
    }

    async fn holds(&self, key: SealedKey) -> Result<bool, EnrollError> {
        match self {
            HostStore::Creds(layout) => crate::enroll::sealed_key_present(
                &layout.at(&key.credential_path()),
                layout.owner,
                &key.cred_name(),
                maker(&key),
                (key == SealedKey::EgressSeal).then_some(EGRESS_ROTATE_SEAL_KEY),
            ),
            #[cfg(target_os = "macos")]
            HostStore::Keychain { .. } => match &key {
                SealedKey::Identity(Component::Agent(agent)) => {
                    crate::enroll::keychain_write::agent_identity_present_macos(agent).await
                }
                _ => crate::enroll::keychain_write::item_presence(plane_of(&key)?).await,
            },
        }
    }

    async fn store(
        &self,
        key: SealedKey,
        pkcs8: &[u8],
        write: KeyWrite,
    ) -> Result<(), EnrollError> {
        match self {
            HostStore::Creds(layout) => {
                let row = layout.rooted(&key.credential_row());
                if write == KeyWrite::Replace {
                    crate::enroll::clear_sealed(&row.path, layout.owner, &key.cred_name())?;
                }
                crate::enroll::seal_linux(pkcs8, &row.path, &key.cred_name(), false).await?;
                artifact_write::apply_ownership_and_mode(&row, layout.resolver)
            }
            #[cfg(target_os = "macos")]
            HostStore::Keychain { team } => {
                use crate::enroll::keychain_write::{
                    add_secret_macos, seal_agent_identity_macos, seal_secret_macos, trusted_binary,
                };
                let hex = maknae_vault::seal_key_to_hex(pkcs8)?;
                if let SealedKey::Identity(Component::Agent(agent)) = &key {
                    return seal_agent_identity_macos(hex.expose(), agent, team, write).await;
                }
                let plane = plane_of(&key)?;
                match write {
                    KeyWrite::Add => {
                        add_secret_macos(hex.expose(), plane, trusted_binary(plane), team).await
                    }
                    KeyWrite::Replace => {
                        seal_secret_macos(hex.expose(), plane, trusted_binary(plane), team).await
                    }
                }
            }
        }
    }

    async fn load(&self, key: SealedKey) -> Result<Zeroizing<Vec<u8>>, EnrollError> {
        match self {
            HostStore::Creds(layout) => {
                let path = layout.at(&key.credential_path());
                if !crate::enroll::sealed_key_present(
                    &path,
                    layout.owner,
                    &key.cred_name(),
                    "maknae",
                    None,
                )? {
                    return Err(EnrollError::Io {
                        path,
                        source: "the sealed key is missing".to_string(),
                    });
                }
                unseal(&path, &key.cred_name()).await
            }
            #[cfg(target_os = "macos")]
            HostStore::Keychain { .. } => {
                maknae_vault::read_plane_key(plane_of(&key)?).map_err(EnrollError::Vault)
            }
        }
    }
}

/// Whether a key and its public half (a certificate, or a registry file) are present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held {
    pub key: bool,
    pub public: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Present {
    pub cas: [(Ca, Held); 3],
    pub identities: Vec<(Component, Held)>,
    pub seal_key: Held,
    pub seal_key_readable: bool,
    pub posture: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    CreateRoot,
    CreateIssuer(Ca),
    CreateIdentityKey(Component),
    CreateSealKey,
    WriteSealPub,
    WritePostureMarker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    KeyWithoutCertificate(Ca),
    SealPubWithoutReadableKey,
}

/// What first start makes. With no root key the whole CA is made again; otherwise a missing
/// issuer is made under the existing root. A CA key whose certificate is missing is refused.
/// An identity key without its registry file is replaced with it. A sealing key without its
/// public half has it written again, where the store can read the key, and is refused where not.
pub(crate) fn missing(present: &Present) -> Result<Vec<Step>, Refused> {
    let mut steps = Vec::new();
    let root_gone = present
        .cas
        .iter()
        .any(|(ca, held)| *ca == Ca::Root && !held.key);
    if root_gone {
        steps.push(Step::CreateRoot);
    }
    for (ca, held) in present.cas {
        match (root_gone, held) {
            (
                false,
                Held {
                    key: true,
                    public: false,
                },
            ) => return Err(Refused::KeyWithoutCertificate(ca)),
            (true, _) | (false, Held { key: false, .. }) if ca != Ca::Root => {
                steps.push(Step::CreateIssuer(ca))
            }
            _ => {}
        }
    }
    for (c, held) in &present.identities {
        if identity_wanted(*held) {
            steps.push(Step::CreateIdentityKey(c.clone()));
        }
    }
    match present.seal_key {
        Held { key: false, .. } => steps.push(Step::CreateSealKey),
        Held {
            key: true,
            public: false,
        } if present.seal_key_readable => steps.push(Step::WriteSealPub),
        Held {
            key: true,
            public: false,
        } => return Err(Refused::SealPubWithoutReadableKey),
        Held {
            key: true,
            public: true,
        } => {}
    }
    if !present.posture {
        steps.push(Step::WritePostureMarker);
    }
    Ok(steps)
}

/// The three certificates in `/etc/maknae/tls`, as written there.
pub(crate) struct Certificates {
    pub root: Vec<u8>,
    pub internal: Vec<u8>,
    pub client: Vec<u8>,
}

impl Certificates {
    pub(crate) fn of(&self, ca: Ca) -> &[u8] {
        match ca {
            Ca::Root => &self.root,
            Ca::Internal => &self.internal,
            Ca::Client => &self.client,
        }
    }

    fn copied(self, anchor: Option<Vec<u8>>) -> Certificates {
        Certificates {
            internal: anchor.unwrap_or(self.internal),
            ..self
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Copy {
    pub row: Artifact,
    pub of: Ca,
}

/// Each public copy and what it holds now, if it exists.
pub(crate) struct Copies {
    pub found: Vec<(Copy, Option<Vec<u8>>)>,
}

pub(crate) fn copy_rows(home: SealPubHome) -> Vec<Copy> {
    crate::enroll::artifact_table::ca_copy_rows(home)
        .into_iter()
        .filter_map(|row| {
            let of = match row.content {
                ContentKind::PublicCaCertificate(ca) => ca,
                ContentKind::EgressIntCaCopy
                | ContentKind::ProxyIntCaCopy
                | ContentKind::IntCaCopy => Ca::Internal,
                _ => return None,
            };
            Some(Copy { row, of })
        })
        .collect()
}

/// The copies that are missing or differ from their certificate.
pub(crate) fn stale_copies(tls: &Certificates, copies: &Copies) -> Vec<Copy> {
    copies
        .found
        .iter()
        .filter(|(copy, now)| now.as_deref() != Some(tls.of(copy.of)))
        .map(|(copy, _)| copy.clone())
        .collect()
}

#[derive(Debug)]
pub(crate) enum Error {
    NotRoot(&'static str),
    Refused(String),
    Read {
        path: PathBuf,
        detail: String,
    },
    Ca(CaError),
    Enroll(EnrollError),
    /// Everything else was done; the configuration could not be read, so the settings copy
    /// and the internal side's anchor were left as they were.
    Kept {
        summary: String,
        cause: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotRoot(verb) => {
                write!(
                    f,
                    "maknae {verb} must run as root: run `sudo maknae {verb}`"
                )
            }
            Error::Refused(why) => f.write_str(why),
            Error::Read { path, detail } => write!(f, "cannot read {}: {detail}", path.display()),
            Error::Ca(e) => write!(f, "{e}"),
            Error::Enroll(e) => write!(f, "{e}"),
            Error::Kept { cause, .. } => write!(
                f,
                "{}; the TLS settings and the internal side's issuing CA last applied stay as they are; correct the file, then run `sudo maknae first-start`",
                unreadable(cause)
            ),
        }
    }
}

impl From<EnrollError> for Error {
    fn from(e: EnrollError) -> Self {
        Error::Enroll(e)
    }
}

impl From<CaError> for Error {
    fn from(e: CaError) -> Self {
        Error::Ca(e)
    }
}

const FIRST_START: &str = "first-start";
const CA_RENEW: &str = "ca renew";

fn preflight(euid: u32, verb: &'static str) -> Result<(), Error> {
    if euid == 0 {
        Ok(())
    } else {
        Err(Error::NotRoot(verb))
    }
}

/// Held while a command changes this host's keys, on a directory every installed host has.
/// `outcome` says what a refused caller left undone.
pub(crate) fn lock(layout: &Layout<'_>, outcome: &str) -> Result<maknae_io::AnchorLock, Error> {
    let dir = layout.at(Path::new("/etc/maknae"));
    let failed = |e: IoError| Error::Read {
        path: dir.clone(),
        detail: e.to_string(),
    };
    let required = maknae_io::AnchorRequired {
        owner: Some(layout.owner),
        mode_mask: Some(0o022),
    };
    let anchor = maknae_io::open_anchor(&dir, required, StrategyPref::Auto).map_err(failed)?;
    anchor.try_lock_exclusive().map_err(|e| match e {
        IoError::Locked { .. } => Error::Refused(format!(
            "another maknae first-start, maknae ca renew or maknae enroll --rotate-seal-key is running; {outcome}"
        )),
        e => failed(e),
    })
}

/// `None` when the file is absent. `owner` checks the owner and refuses a group- or
/// world-writable file; without it only the bytes are read.
fn read_file(path: &Path, owner: Option<u32>) -> Result<Option<Vec<u8>>, Error> {
    let target = TargetRequired {
        owner,
        mode_mask: owner.map(|_| 0o022),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(MAX_FILE_BYTES),
    };
    match maknae_io::read_absolute(path, target, StrategyPref::Auto) {
        Ok(out) => Ok(Some(out.value.to_vec())),
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => Ok(None),
        Err(e) => Err(Error::Read {
            path: path.to_path_buf(),
            detail: e.to_string(),
        }),
    }
}

fn posture_marker(
    layout: &Layout<'_>,
    internal: CaChoice,
    now: u64,
) -> maknae_config::PostureMarker {
    maknae_config::PostureMarker {
        mechanism: if layout.macos {
            maknae_config::MECHANISM_KEYCHAIN
        } else {
            maknae_config::MECHANISM_TPM2
        }
        .to_string(),
        target: layout.custody(internal).to_string_lossy().into_owned(),
        timestamp: now.to_string(),
    }
}

/// With no `internal` to check it against, a marker that is in place is current.
fn posture_current(layout: &Layout<'_>, internal: Option<CaChoice>) -> Result<bool, Error> {
    let path = layout.at(&Path::new("/etc/maknae").join(maknae_config::POSTURE_MARKER_FILE));
    let Some(bytes) = read_file(&path, Some(layout.owner))? else {
        return Ok(false);
    };
    let row = layout.row(&ContentKind::Posture).ok_or_else(|| {
        EnrollError::State("first start has no row for the posture marker".into())
    })?;
    if differs_from(layout, &row)? {
        return Ok(false);
    }
    let Some(internal) = internal else {
        return Ok(true);
    };
    let want = posture_marker(layout, internal, 0);
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| maknae_config::load_str(text).ok())
        .and_then(|v| maknae_config::PostureMarker::from_value(&v))
        .is_some_and(|m| m.mechanism == want.mechanism && m.target == want.target))
}

async fn survey(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    internal: Option<CaChoice>,
) -> Result<(Present, [Option<Vec<u8>>; 3]), Error> {
    let mut certificates = [None, None, None];
    let mut cas = Ca::ALL.map(|ca| {
        (
            ca,
            Held {
                key: false,
                public: false,
            },
        )
    });
    let root = store.holds(SealedKey::Ca(Ca::Root)).await?;
    for (i, ca) in Ca::ALL.into_iter().enumerate() {
        let key = match ca {
            Ca::Root => root,
            Ca::Internal | Ca::Client => store.holds(SealedKey::Ca(ca)).await?,
        };
        // With no root key all three certificates are made again, so none is read.
        if root && key {
            certificates[i] = read_certificate(layout, ca, internal)?;
        }
        cas[i].1 = Held {
            key,
            public: certificates[i].is_some(),
        };
    }
    let mut identities = Vec::new();
    for c in Component::on_host(layout.macos) {
        let held = identity_held(store, layout, &c).await?;
        identities.push((c, held));
    }
    let seal_pub = layout.at(Path::new(maknae_vault::seal_pub_path(layout.home)));
    let key = store.holds(SealedKey::EgressSeal).await?;
    let seal_key = Held {
        key,
        public: key && crate::enroll::seal_pub_present(&seal_pub, layout.owner)?,
    };
    let present = Present {
        cas,
        identities,
        seal_key,
        seal_key_readable: store.can_load(SealedKey::EgressSeal),
        posture: posture_current(layout, internal)?,
    };
    Ok((present, certificates))
}

fn not_a_certificate(
    layout: &Layout<'_>,
    ca: Ca,
    internal: Option<CaChoice>,
    detail: impl fmt::Display,
) -> Error {
    let refused = format!(
        "{} does not hold a certificate: {detail}; nothing was replaced",
        layout.certificate(ca).display()
    );
    if ca == Ca::Internal && internal != Some(CaChoice::Maknae) {
        return Error::Refused(refused);
    }
    let copies: Vec<String> = copy_rows(layout.home)
        .into_iter()
        .filter(|c| c.of == ca)
        .map(|c| layout.at(&c.row.path).display().to_string())
        .collect();
    Error::Refused(format!(
        "{refused}, and a good copy may still be at {}",
        copies.join(", ")
    ))
}

/// `None` when the certificate is absent; a file that does not parse is refused.
fn read_certificate(
    layout: &Layout<'_>,
    ca: Ca,
    internal: Option<CaChoice>,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(pem) = read_file(&layout.certificate(ca), Some(layout.owner))? else {
        return Ok(None);
    };
    maknae_vault::certificate_der_from_pem(&pem)
        .map_err(|e| not_a_certificate(layout, ca, internal, e))?;
    Ok(Some(pem))
}

/// `false` when the registry file is absent or holds no public key; a file that fails its
/// custody check is refused.
fn registry_present(layout: &Layout<'_>, c: &Component) -> Result<bool, Error> {
    let Some(text) = read_file(&layout.registry_file(c), Some(layout.owner))? else {
        return Ok(false);
    };
    Ok(std::str::from_utf8(&text).is_ok_and(|t| maknae_vault::identity_public_from_hex(t).is_ok()))
}

/// The registry file is read only when the key is held: the key decides.
async fn identity_held(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    c: &Component,
) -> Result<Held, Error> {
    let key = store.holds(SealedKey::Identity(c.clone())).await?;
    Ok(Held {
        key,
        public: key && registry_present(layout, c)?,
    })
}

/// An identity pair is made unless its key is held with a good registry file.
fn identity_wanted(held: Held) -> bool {
    !(held.key && held.public)
}

/// Writes `key`'s pair. A new key's registry file is written first; a held key is replaced
/// first, so its registry file stays unusable until the new key is in custody.
async fn write_identity(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    c: &Component,
    held: bool,
    key: &maknae_vault::IdentityKey,
) -> Result<(), Error> {
    let pkcs8 = key.to_pkcs8().map_err(EnrollError::Vault)?;
    let registry = layout.rooted(&crate::enroll::artifact_table::identity_public_row(c));
    let sealed = SealedKey::Identity(c.clone());
    if held {
        store.store(sealed, &pkcs8, KeyWrite::Replace).await?;
        artifact_write::write_file(&registry, key.public_hex().as_bytes(), layout.resolver)?;
    } else {
        artifact_write::write_file(&registry, key.public_hex().as_bytes(), layout.resolver)?;
        store.store(sealed, &pkcs8, KeyWrite::Add).await?;
    }
    Ok(())
}

/// The components whose pair [`identity_wanted`], each with whether its key is held. Reads
/// only, and refuses a key or registry file that fails its custody check.
pub(crate) async fn survey_identities<'c>(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    components: &'c [Component],
) -> Result<Vec<(&'c Component, bool)>, Error> {
    let mut wanted = Vec::new();
    for c in components {
        let held = identity_held(store, layout, c).await?;
        if identity_wanted(held) {
            wanted.push((c, held.key));
        }
    }
    Ok(wanted)
}

/// Makes each pair [`survey_identities`] wants, once every one has been surveyed, so a
/// refusal writes nothing.
pub(crate) async fn place_identities(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    components: &[Component],
) -> Result<(), Error> {
    let wanted = survey_identities(store, layout, components).await?;
    artifact_write::ensure_dir(
        &layout.rooted(&crate::enroll::artifact_table::identity_dir_row()),
        layout.resolver,
    )?;
    for (c, held) in wanted {
        let key = maknae_vault::IdentityKey::generate().map_err(EnrollError::Vault)?;
        write_identity(store, layout, c, held, &key).await?;
    }
    Ok(())
}

fn refusal(layout: &Layout<'_>, why: Refused) -> Error {
    match why {
        Refused::KeyWithoutCertificate(ca) => Error::Refused(format!(
            "{} is present but {} is missing; first start replaces neither, and wrote nothing",
            layout.describe(&SealedKey::Ca(ca)),
            layout.certificate(ca).display()
        )),
        Refused::SealPubWithoutReadableKey => Error::Refused(format!(
            "{} is missing or holds no key, and first start cannot read {} to write it again; \
             `sudo maknae enroll --rotate-seal-key` replaces the key, and every credential sealed \
             to the old one must be stored again",
            layout
                .at(Path::new(maknae_vault::seal_pub_path(layout.home)))
                .display(),
            layout.describe(&SealedKey::EgressSeal)
        )),
    }
}

async fn load_root(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    certificate: Option<&[u8]>,
) -> Result<Root, Error> {
    let unusable = |detail: String| {
        Error::Refused(format!(
            "{} cannot be used: {detail}; nothing was replaced",
            layout.describe(&SealedKey::Ca(Ca::Root))
        ))
    };
    let pem = certificate.ok_or_else(|| {
        Error::Refused(format!(
            "{} is missing; nothing was replaced",
            layout.certificate(Ca::Root).display()
        ))
    })?;
    let der = maknae_vault::certificate_der_from_pem(pem).map_err(|e| unusable(e.to_string()))?;
    let key = store
        .load(SealedKey::Ca(Ca::Root))
        .await
        .map_err(|e| unusable(e.to_string()))?;
    Root::load(&der, &key).map_err(|e| unusable(e.to_string()))
}

fn ensure_dirs(layout: &Layout<'_>) -> Result<(), Error> {
    for row in layout
        .rows()
        .iter()
        .filter(|r| r.content == ContentKind::Dir)
    {
        artifact_write::ensure_dir(row, layout.resolver)?;
    }
    Ok(())
}

fn write(layout: &Layout<'_>, kind: ContentKind, bytes: &[u8]) -> Result<(), Error> {
    let row = layout
        .row(&kind)
        .ok_or_else(|| EnrollError::State(format!("first start has no row for {kind:?}")))?;
    artifact_write::write_file(&row, bytes, layout.resolver)?;
    Ok(())
}

fn differs_from_row(
    mode: u32,
    uid: u32,
    gid: u32,
    row: &Artifact,
    (want_uid, want_gid): (Option<nix::unistd::Uid>, Option<nix::unistd::Gid>),
) -> bool {
    mode & 0o7777 != row.mode
        || want_uid.is_some_and(|want| want.as_raw() != uid)
        || want_gid.is_some_and(|want| want.as_raw() != gid)
}

fn differs_from(layout: &Layout<'_>, row: &Artifact) -> Result<bool, Error> {
    use std::os::unix::fs::MetadataExt;
    let ids = layout.resolver.resolve(row.owner)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "maknae-io's read returns no mode, owner or group to compare with the row"
    )]
    let found = std::fs::symlink_metadata(&row.path);
    let meta = found.map_err(|e| Error::Read {
        path: row.path.clone(),
        detail: e.to_string(),
    })?;
    Ok(differs_from_row(
        meta.mode(),
        meta.uid(),
        meta.gid(),
        row,
        ids,
    ))
}

/// What the file holds, if it exists. One whose mode, owner or group is not its row's holds
/// nothing; one that fails [`read_file`]'s check holds nothing when it is replaced by a rename,
/// and is refused when it is written in place.
fn current(
    layout: &Layout<'_>,
    row: &Artifact,
    owner: Option<u32>,
) -> Result<Option<Vec<u8>>, Error> {
    match read_file(&row.path, owner) {
        Err(_) if artifact_write::replaced_by_rename(&row.content) => Ok(None),
        Ok(Some(_)) if differs_from(layout, row)? => Ok(None),
        read => read,
    }
}

/// Writes `bytes`: by a rename when [`artifact_write::replaced_by_rename`], so a reader finds the
/// old file or the new one, and otherwise in place, keeping what is granted on the file.
fn put(layout: &Layout<'_>, row: &Artifact, bytes: &[u8]) -> Result<(), Error> {
    if artifact_write::replaced_by_rename(&row.content) {
        artifact_write::publish_file(row, bytes, layout.resolver)?;
    } else {
        artifact_write::write_file(row, bytes, layout.resolver)?;
    }
    Ok(())
}

fn write_if_differs(
    layout: &Layout<'_>,
    row: &Artifact,
    bytes: &[u8],
    owner: Option<u32>,
) -> Result<bool, Error> {
    if current(layout, row, owner)?.as_deref() == Some(bytes) {
        return Ok(false);
    }
    put(layout, row, bytes)?;
    Ok(true)
}

/// With no `internal` CA known, every copy of the internal side's issuing CA is left as it is.
fn rewrite_copies(
    layout: &Layout<'_>,
    tls: &Certificates,
    internal: Option<CaChoice>,
) -> Result<Vec<PathBuf>, Error> {
    for ca in Ca::ALL {
        maknae_vault::certificate_der_from_pem(tls.of(ca))
            .map_err(|e| not_a_certificate(layout, ca, internal, e))?;
    }
    let mut found = Vec::new();
    for copy in copy_rows(layout.home) {
        if internal.is_none() && copy.of == Ca::Internal {
            continue;
        }
        let copy = Copy {
            row: layout.rooted(&copy.row),
            ..copy
        };
        let now = current(layout, &copy.row, Some(layout.owner))?;
        found.push((copy, now));
    }
    let mut written = Vec::new();
    for copy in stale_copies(tls, &Copies { found }) {
        put(layout, &copy.row, tls.of(copy.of))?;
        written.push(copy.row.path);
    }
    Ok(written)
}

fn write_pointers(layout: &Layout<'_>) -> Result<(), Error> {
    if !layout.macos {
        return Ok(());
    }
    for row in layout.rows() {
        if let ContentKind::SealedKey(key) = &row.content {
            let plane = key.keychain_plane().ok_or_else(|| {
                EnrollError::State(format!("{key:?} has no keychain item on macOS"))
            })?;
            write_if_differs(
                layout,
                &row,
                maknae_vault::pointer_document(plane).as_bytes(),
                None,
            )?;
        }
    }
    Ok(())
}

fn certificates(known: [Option<Vec<u8>>; 3], layout: &Layout<'_>) -> Result<Certificates, Error> {
    let [root, internal, client] = known;
    let need = |pem: Option<Vec<u8>>, ca| {
        pem.ok_or_else(|| {
            Error::Refused(format!("{} is missing", layout.certificate(ca).display()))
        })
    };
    Ok(Certificates {
        root: need(root, Ca::Root)?,
        internal: need(internal, Ca::Internal)?,
        client: need(client, Ca::Client)?,
    })
}

pub(crate) fn daemon_specs() -> [maknae_config::SectionSpec; maknae_config::DAEMON_SECTIONS.len()] {
    maknae_config::DAEMON_SECTIONS.map(|name| maknae_config::SectionSpec {
        name: name.into(),
        required: false,
    })
}

pub(crate) enum TlsSource {
    Read(Box<TlsConfig>),
    Unreadable(String),
}

impl TlsSource {
    /// For a command that cannot run without the section.
    pub(crate) fn required(self) -> Result<TlsConfig, Error> {
        match self {
            TlsSource::Read(tls) => Ok(*tls),
            TlsSource::Unreadable(cause) => Err(Error::Refused(format!(
                "{}; {NOTHING_WRITTEN}",
                unreadable(&cause)
            ))),
        }
    }
}

/// How the configuration directory is read: [`maknae_config::load_config_root_owned`] on a host.
pub(crate) type ConfigReader<'a> =
    &'a dyn Fn(&Path) -> Result<maknae_config::Document, maknae_config::ConfigError>;

/// Reads `tls` and installs its external profile, the defaults' when there is no `tls` to read.
pub(crate) fn settings(config_dir: &Path, read: ConfigReader<'_>) -> Result<TlsSource, Error> {
    let source = configured_tls(read(config_dir))?;
    let external = match &source {
        TlsSource::Read(tls) => maknae_vault::settings_of(tls).external,
        TlsSource::Unreadable(_) => maknae_vault::settings_of(&TlsConfig::default()).external,
    };
    maknae_crypto::init_with(external)
        .map_err(|e| Error::Refused(maknae_vault::crypto_refusal_message(&e)))?;
    Ok(source)
}

fn unreadable(cause: &str) -> String {
    format!("{CONFIG_DIR}/maknae.yaml and its config.d cannot be read: {cause}")
}

pub(crate) fn configured_tls(
    configured: Result<maknae_config::Document, maknae_config::ConfigError>,
) -> Result<TlsSource, Error> {
    match configured {
        Ok(doc) => {
            let from = match doc.source_of(maknae_config::TLS_SECTION) {
                Some(maknae_config::Source::ConfigD(member)) => member.display().to_string(),
                Some(maknae_config::Source::Base) | None => format!("{CONFIG_DIR}/maknae.yaml"),
            };
            let tls = maknae_vault::tls_from_section(
                doc.section(maknae_config::TLS_SECTION),
                Path::new(CONFIG_DIR),
            )
            .map_err(|e| {
                Error::Refused(format!(
                    "the tls section of {from} was refused: {e}; {NOTHING_WRITTEN}"
                ))
            })?;
            maknae_vault::unsupported_ca(&tls)
                .map_err(|e| Error::Refused(format!("{e}; {NOTHING_WRITTEN}")))?;
            Ok(TlsSource::Read(Box::new(tls)))
        }
        Err(e) => Ok(TlsSource::Unreadable(e.to_string())),
    }
}

/// The issuing CAs that are a site's files, as DER, each read as `maknaed` reads it.
#[derive(Default)]
struct OutsideCas {
    internal: Option<Vec<u8>>,
    external: Option<Vec<u8>>,
}

impl OutsideCas {
    fn anchor(&self) -> Option<Vec<u8>> {
        self.internal
            .as_deref()
            .map(|der| maknae_vault::certificate_pem(der).into_bytes())
    }
}

fn outside_cas(layout: &Layout<'_>, tls: &TlsConfig) -> Result<OutsideCas, Error> {
    Ok(OutsideCas {
        internal: outside_ca(layout, &tls.internal, "internal")?,
        external: outside_ca(layout, &tls.external, "external")?,
    })
}

/// A side's `issuing_ca_file`, which may not be a file first start writes.
fn outside_ca<P: Clone>(
    layout: &Layout<'_>,
    side: &TlsSide<P>,
    name: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let file = side.issuing_ca_file.as_ref().map(|file| layout.at(file));
    if let (CaChoice::Vault | CaChoice::CertManager, Some(file)) = (side.ca, &file) {
        let config_dir = layout.at(Path::new(CONFIG_DIR));
        if let Some(resolved) = maknae_io::root_owned_target_from(
            &config_dir,
            file,
            layout.owner,
            maknae_io::Kind::File,
        )
        .ok()
        .and_then(|found| resolved_file(&found))
        {
            if written_by_first_start(layout)?.contains(&resolved) {
                return Err(Error::Refused(format!(
                    "tls.{name}.issuing_ca_file {}: {} is a file first start writes; {NOTHING_WRITTEN}",
                    file.display(),
                    resolved.display()
                )));
            }
        }
    }
    let side = TlsSide {
        issuing_ca_file: file,
        ..side.clone()
    };
    maknae_vault::outside_issuing_ca(&side, name, layout.owner, &layout.at(Path::new("/")))
        .map_err(|e| Error::Refused(format!("{e}; {NOTHING_WRITTEN}")))
}

/// Refuses two sides whose issuing CAs hold one key, where both are known: a site's file, or
/// Maknae's own issuer already held. An issuer first start makes has a key of its own.
fn sides_differ(outside: &OutsideCas, known: &[Option<Vec<u8>>; 3]) -> Result<(), Error> {
    let held = |ca: Ca| {
        Ca::ALL
            .into_iter()
            .zip(known)
            .find(|(c, _)| *c == ca)
            .and_then(|(_, pem)| pem.as_deref())
            .and_then(|pem| maknae_vault::certificate_der_from_pem(pem).ok())
    };
    let internal = outside.internal.clone().or_else(|| held(Ca::Internal));
    let external = outside.external.clone().or_else(|| held(Ca::Client));
    if let (Some(internal), Some(external)) = (internal, external) {
        maknae_vault::distinct_issuing_cas(&internal, &external)
            .map_err(|e| Error::Refused(format!("{e}; {NOTHING_WRITTEN}")))?;
    }
    Ok(())
}

/// The files of [`first_start_rows`], each with its directory's links followed; a file whose
/// directory does not exist yet is not listed.
fn written_by_first_start(layout: &Layout<'_>) -> Result<Vec<PathBuf>, Error> {
    Ok(first_start_rows(layout.home, layout.macos)
        .iter()
        .filter(|row| row.content != ContentKind::Dir)
        .filter_map(|row| resolved_file(&layout.at(&row.path)))
        .collect())
}

fn resolved_file(path: &Path) -> Option<PathBuf> {
    Some(
        maknae_io::resolve_dir(path.parent()?)
            .ok()?
            .join(path.file_name()?),
    )
}

fn write_settings(layout: &Layout<'_>, tls: &TlsConfig) -> Result<Option<PathBuf>, Error> {
    let row = layout
        .row(&ContentKind::TlsSettings)
        .ok_or_else(|| EnrollError::State("first start has no row for the settings copy".into()))?;
    let settings = maknae_vault::render_settings(tls);
    let written = write_if_differs(layout, &row, settings.as_bytes(), Some(layout.owner))?;
    Ok(written.then_some(row.path))
}

async fn first_start_on(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    source: &TlsSource,
    now: u64,
    locale: Locale,
) -> Result<String, Error> {
    let (tls, kept) = match source {
        TlsSource::Read(tls) => (Some(tls.as_ref()), None),
        TlsSource::Unreadable(cause) => match first_missing(layout)? {
            Some(path) => {
                return Err(Error::Refused(format!(
                    "{}; {} is missing, and first start writes it only from the tls section; {NOTHING_WRITTEN}",
                    unreadable(cause),
                    path.display()
                )))
            }
            None => (None, Some(cause)),
        },
    };
    let outside = match tls {
        Some(tls) => outside_cas(layout, tls)?,
        None => OutsideCas::default(),
    };
    let anchor = outside.anchor();
    let (present, mut known) = survey(store, layout, tls.map(|t| t.internal.ca)).await?;
    sides_differ(&outside, &known)?;
    let steps = missing(&present).map_err(|why| refusal(layout, why))?;
    if let Some(cause) = kept {
        if let Some(ca) = steps.iter().find_map(|step| match step {
            Step::CreateRoot => Some(Ca::Root),
            Step::CreateIssuer(Ca::Internal) => Some(Ca::Internal),
            _ => None,
        }) {
            return Err(Error::Refused(format!(
                "{} is missing, so first start would make a new {}; {}; it must be readable before a new one is made, because the copies of the internal side's issuing CA are kept; {NOTHING_WRITTEN}",
                layout.describe(&SealedKey::Ca(ca)),
                common_name(ca),
                unreadable(cause)
            )));
        }
    }

    let mut made: Vec<(Ca, Created)> = Vec::new();
    let mut root = None;
    for step in &steps {
        match *step {
            Step::CreateRoot => {
                let created = maknae_crypto::ca::create_root(
                    common_name(Ca::Root),
                    Validity::from_now(now, ROOT_LIFETIME),
                )?;
                root = Some(Root::load(&created.certificate_der, &created.key_pkcs8)?);
                made.push((Ca::Root, created));
            }
            Step::CreateIssuer(ca) => {
                if root.is_none() {
                    root = Some(load_root(store, layout, known[0].as_deref()).await?);
                }
                let signer = root.as_ref().expect("the root was just loaded");
                made.push((
                    ca,
                    signer
                        .create_issuer(common_name(ca), Validity::from_now(now, ISSUER_LIFETIME))?,
                ));
            }
            _ => {}
        }
    }
    let mut identities = Vec::new();
    let mut seal_pub = None;
    for step in &steps {
        match step {
            Step::CreateIdentityKey(c) => identities.push((
                c,
                maknae_vault::IdentityKey::generate().map_err(EnrollError::Vault)?,
            )),
            Step::WriteSealPub => {
                let key = store.load(SealedKey::EgressSeal).await?;
                let key =
                    maknae_seal::SealPrivateKey::from_bytes(&key).map_err(EnrollError::from)?;
                seal_pub = Some(key.public_key().as_bytes().to_vec());
            }
            _ => {}
        }
    }

    // Until the root's key is sealed, the next run makes the whole CA again.
    made.sort_by_key(|(ca, _)| *ca == Ca::Root);
    ensure_dirs(layout)?;
    let mut lines = Vec::new();
    for (ca, created) in &made {
        let pem = maknae_vault::certificate_pem(&created.certificate_der);
        write(layout, ContentKind::CaCertificate(*ca), pem.as_bytes())?;
        let held = present.cas.iter().any(|(c, h)| c == ca && h.key);
        let write_key = if held {
            KeyWrite::Replace
        } else {
            KeyWrite::Add
        };
        store
            .store(SealedKey::Ca(*ca), &created.key_pkcs8, write_key)
            .await?;
        let index = Ca::ALL
            .iter()
            .position(|c| c == ca)
            .expect("every CA is in ALL");
        known[index] = Some(pem.into_bytes());
        lines.push(format!("made {}", common_name(*ca)));
    }
    for (c, key) in &identities {
        let held = present
            .identities
            .iter()
            .any(|(h, held)| h == *c && held.key);
        write_identity(store, layout, c, held, key).await?;
        lines.push(format!(
            "made the identity key of {}",
            c.subject().identity_name()
        ));
    }
    if steps.contains(&Step::CreateSealKey) {
        crate::enroll::place_seal_key(store, layout, KeyWrite::Add, locale).await?;
    }
    if let Some(key) = &seal_pub {
        crate::enroll::publish_seal_pub(layout, key)?;
        lines.push(format!(
            "wrote {} from the sealing key",
            layout
                .at(Path::new(maknae_vault::seal_pub_path(layout.home)))
                .display()
        ));
    }
    if steps.contains(&Step::WritePostureMarker) {
        let tls = tls.ok_or_else(|| {
            EnrollError::State("the posture marker is written only from the tls section".into())
        })?;
        write(
            layout,
            ContentKind::Posture,
            posture_marker(layout, tls.internal.ca, now)
                .render()
                .as_bytes(),
        )?;
    }
    write_pointers(layout)?;
    let certificates = certificates(known, layout)?.copied(anchor);
    for path in rewrite_copies(layout, &certificates, tls.map(|t| t.internal.ca))? {
        lines.push(format!("wrote {}", path.display()));
    }
    if let Some(path) = tls
        .map(|tls| write_settings(layout, tls))
        .transpose()?
        .flatten()
    {
        lines.push(format!("wrote {}", path.display()));
    }
    if lines.is_empty() {
        lines.push("first start: everything is in place".to_string());
    }
    let summary = lines.join("\n");
    match kept {
        None => Ok(summary),
        Some(cause) => Err(Error::Kept {
            summary,
            cause: cause.clone(),
        }),
    }
}

/// The first of the files written only from `tls` that is missing; with none missing, a run
/// with no `tls` to read keeps them.
fn first_missing(layout: &Layout<'_>) -> Result<Option<PathBuf>, Error> {
    for path in [
        maknae_vault::HOST_EXTERNAL_PATH,
        "/etc/maknae/tls/maknae-int-ca.crt",
        "/etc/maknae/private/posture.yaml",
    ] {
        let path = layout.at(Path::new(path));
        if read_file(&path, None)?.is_none() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

async fn ca_renew_on(
    store: &impl KeyStore,
    layout: &Layout<'_>,
    tls: &TlsConfig,
    now: u64,
) -> Result<String, Error> {
    let anchor = outside_cas(layout, tls)?.anchor();
    let mut known = [None, None, None];
    for (i, ca) in Ca::ALL.into_iter().enumerate() {
        known[i] = read_certificate(layout, ca, Some(tls.internal.ca))?;
    }
    let held = certificates(known, layout)?;
    let root = load_root(store, layout, Some(&held.root)).await?;
    let validity = Validity::from_now(now, ISSUER_LIFETIME);
    let mut renewed = Vec::new();
    for ca in [Ca::Internal, Ca::Client] {
        let der = maknae_vault::certificate_der_from_pem(held.of(ca))
            .map_err(|e| not_a_certificate(layout, ca, Some(tls.internal.ca), e))?;
        renewed.push((
            ca,
            maknae_vault::certificate_pem(&root.renew_issuer(&der, validity)?),
        ));
    }
    ensure_dirs(layout)?;
    for (ca, pem) in &renewed {
        write(layout, ContentKind::CaCertificate(*ca), pem.as_bytes())?;
    }
    let [(_, internal), (_, client)] =
        <[(Ca, String); 2]>::try_from(renewed).expect("two issuers were renewed");
    rewrite_copies(
        layout,
        &Certificates {
            root: held.root,
            internal: internal.into_bytes(),
            client: client.into_bytes(),
        }
        .copied(anchor),
        Some(tls.internal.ca),
    )?;
    let restart = if layout.macos {
        "sudo launchctl kickstart -k system/io.maknae.maknaed"
    } else {
        "sudo systemctl restart maknaed.service"
    };
    Ok(format!(
        "renewed the internal and client issuers until {}; maknaed reads its issuer at start, so restart it: {restart}",
        maknae_proto::epoch_to_rfc3339(validity.not_after, 0)
    ))
}

/// `open` is called only once the caller is known to be root.
pub(crate) async fn run_first_start<S, F, Fut>(
    euid: u32,
    open: F,
    layout: &Layout<'_>,
    read: ConfigReader<'_>,
    now: u64,
) -> Result<String, Error>
where
    S: KeyStore,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S, EnrollError>>,
{
    preflight(euid, FIRST_START)?;
    let _lock = lock(layout, "first-start changed nothing")?;
    let source = settings(&layout.at(Path::new(CONFIG_DIR)), read)?;
    let store = open().await?;
    first_start_on(&store, layout, &source, now, detect_locale()).await
}

/// `open` is called only once the caller is known to be root.
pub(crate) async fn run_ca_renew<S, F, Fut>(
    euid: u32,
    open: F,
    layout: &Layout<'_>,
    read: ConfigReader<'_>,
    now: u64,
) -> Result<String, Error>
where
    S: KeyStore,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S, EnrollError>>,
{
    preflight(euid, CA_RENEW)?;
    let _lock = lock(layout, "ca renew changed nothing")?;
    let tls = settings(&layout.at(Path::new(CONFIG_DIR)), read)?.required()?;
    let store = open().await?;
    ca_renew_on(&store, layout, &tls, now).await
}

#[derive(Clone, Copy)]
enum Command {
    FirstStart,
    CaRenew,
}

async fn host_command(which: Command) -> Result<String, Error> {
    let euid = nix::unistd::geteuid().as_raw();
    preflight(
        euid,
        match which {
            Command::FirstStart => FIRST_START,
            Command::CaRenew => CA_RENEW,
        },
    )?;
    let now = maknae_io::now_unix().map_err(|e| EnrollError::Clock(e.to_string()))?;
    let macos = cfg!(target_os = "macos");
    let home = crate::enroll::seal_pub_home(macos, crate::enroll::read_os_release)?;
    let resolver = RealOwnerResolver {
        operator_uid: 0,
        operator_gid: 0,
    };
    let layout = Layout::host(home, &resolver);
    let open = || async {
        #[cfg(target_os = "macos")]
        let team = crate::enroll::keychain_write::own_team().await?;
        Ok(HostStore::new(
            &layout,
            #[cfg(target_os = "macos")]
            team,
        ))
    };
    let read = |dir: &Path| maknae_config::load_config_root_owned(dir, &daemon_specs());
    match which {
        Command::FirstStart => run_first_start(euid, open, &layout, &read, now).await,
        Command::CaRenew => run_ca_renew(euid, open, &layout, &read, now).await,
    }
}

fn exit(result: Result<String, Error>) -> ExitCode {
    match result {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(e @ Error::Kept { .. }) => {
            if let Error::Kept { summary, .. } = &e {
                println!("{summary}");
            }
            errln!("maknae: {e}");
            ExitCode::from(SETTINGS_KEPT_EXIT)
        }
        Err(e) => {
            errln!("maknae: {e}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) async fn run_first_start_command() -> ExitCode {
    exit(host_command(Command::FirstStart).await)
}

pub(crate) async fn run_ca_renew_command() -> ExitCode {
    exit(host_command(Command::CaRenew).await)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::enroll::artifact_table::{
        first_start_rows, Ca, Component, ContentKind, Owner, SealedKey,
    };
    use crate::enroll::artifact_write::OwnerResolver;
    use maknae_crypto::ca::{Issuer, Leaf, Root, Validity};
    use maknae_crypto::rustls;
    use maknae_crypto::rustls::client::danger::ServerCertVerifier;
    use maknae_crypto::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use maknae_crypto::rustls::RootCertStore;
    use maknae_crypto::{tls, SignatureAlgorithm};
    use maknae_vault::{Audience, SealPubHome};
    use nix::unistd::{Gid, Uid};
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const NOW: u64 = 1_798_000_000;
    const LEAF_URI: &str = "spiffe://first-start.test/plane/kernel";

    pub(crate) struct Prefix(pub(crate) PathBuf);

    impl Prefix {
        pub(crate) fn new(tag: &str) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "maknae-first-start-{}-{}-{tag}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Prefix(p)
        }
    }

    impl Drop for Prefix {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) struct Noop;

    impl OwnerResolver for Noop {
        fn resolve(&self, _: Owner) -> Result<(Option<Uid>, Option<Gid>), EnrollError> {
            Ok((None, None))
        }
    }

    pub(crate) fn layout<'a>(prefix: &Prefix, macos: bool) -> Layout<'a> {
        Layout {
            prefix: prefix.0.clone(),
            home: if macos {
                SealPubHome::MacOs
            } else {
                SealPubHome::RedHat
            },
            macos,
            owner: nix::unistd::geteuid().as_raw(),
            resolver: &Noop,
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Call {
        Holds(SealedKey),
        Store(SealedKey, KeyWrite),
        Load(SealedKey),
    }

    type Probe = Box<dyn Fn(SealedKey) -> bool>;
    type Cut = Box<dyn Fn(SealedKey)>;

    #[derive(Default)]
    pub(crate) struct Recording {
        keys: RefCell<Vec<(SealedKey, Vec<u8>)>>,
        calls: RefCell<Vec<Call>>,
        unreadable: RefCell<Option<SealedKey>>,
        probe: RefCell<Option<Probe>>,
        probed: RefCell<Vec<(SealedKey, bool)>>,
        fail_store: Cell<Option<usize>>,
        on_fail: RefCell<Option<Cut>>,
        stores: Cell<usize>,
        keychain: Cell<bool>,
    }

    impl Recording {
        /// A store that, like the macOS keychain, reads back only the items this binary may.
        pub(crate) fn keychain() -> Self {
            let store = Recording::default();
            store.keychain.set(true);
            store
        }

        pub(crate) fn key(&self, key: SealedKey) -> Option<Vec<u8>> {
            self.keys
                .borrow()
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.clone())
        }

        pub(crate) fn forget(&self, key: SealedKey) {
            self.keys.borrow_mut().retain(|(k, _)| *k != key);
        }

        pub(crate) fn stored(&self) -> Vec<SealedKey> {
            self.calls
                .borrow()
                .iter()
                .filter_map(|c| match c {
                    Call::Store(k, _) => Some(k.clone()),
                    _ => None,
                })
                .collect()
        }

        pub(crate) fn writes(&self) -> Vec<(SealedKey, KeyWrite)> {
            self.calls
                .borrow()
                .iter()
                .filter_map(|c| match c {
                    Call::Store(k, w) => Some((k.clone(), *w)),
                    _ => None,
                })
                .collect()
        }

        pub(crate) fn clear_calls(&self) {
            self.calls.borrow_mut().clear();
        }

        pub(crate) fn loaded(&self) -> Vec<SealedKey> {
            self.calls
                .borrow()
                .iter()
                .filter_map(|c| match c {
                    Call::Load(k) => Some(k.clone()),
                    _ => None,
                })
                .collect()
        }
    }

    impl KeyStore for Recording {
        fn can_load(&self, key: SealedKey) -> bool {
            !self.keychain.get() || keychain_loadable(&key)
        }

        async fn holds(&self, key: SealedKey) -> Result<bool, EnrollError> {
            self.calls.borrow_mut().push(Call::Holds(key.clone()));
            Ok(self.key(key).is_some())
        }

        async fn store(
            &self,
            key: SealedKey,
            pkcs8: &[u8],
            write: KeyWrite,
        ) -> Result<(), EnrollError> {
            self.calls
                .borrow_mut()
                .push(Call::Store(key.clone(), write));
            self.stores.set(self.stores.get() + 1);
            if self.fail_store.get() == Some(self.stores.get()) {
                if let Some(cut) = self.on_fail.borrow().as_ref() {
                    cut(key);
                }
                return Err(EnrollError::State("the test failed this store".into()));
            }
            if write == KeyWrite::Add && self.key(key.clone()).is_some() {
                return Err(EnrollError::State(format!("{key:?} is already held")));
            }
            if let Some(probe) = self.probe.borrow().as_ref() {
                self.probed
                    .borrow_mut()
                    .push((key.clone(), probe(key.clone())));
            }
            self.forget(key.clone());
            self.keys.borrow_mut().push((key, pkcs8.to_vec()));
            Ok(())
        }

        async fn load(&self, key: SealedKey) -> Result<Zeroizing<Vec<u8>>, EnrollError> {
            self.calls.borrow_mut().push(Call::Load(key.clone()));
            if !self.can_load(key.clone()) {
                return Err(EnrollError::State(format!(
                    "{key:?} cannot be read back here"
                )));
            }
            if self.unreadable.borrow().as_ref() == Some(&key) {
                return Err(EnrollError::State("the test made it unreadable".into()));
            }
            self.key(key)
                .map(Zeroizing::new)
                .ok_or_else(|| EnrollError::State("absent".into()))
        }
    }

    const ROOT: SealedKey = SealedKey::Ca(Ca::Root);
    const INTERNAL: SealedKey = SealedKey::Ca(Ca::Internal);
    const CLIENT: SealedKey = SealedKey::Ca(Ca::Client);

    fn linux_components() -> [Component; 4] {
        [
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents),
            Component::Egress,
            Component::Proxy,
        ]
    }

    fn at(l: &Layout<'_>, path: &str) -> PathBuf {
        l.at(Path::new(path))
    }

    fn read(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn der(path: &Path) -> Vec<u8> {
        maknae_vault::certificate_der_from_pem(&read(path)).unwrap()
    }

    fn tls_file(l: &Layout<'_>, ca: Ca) -> PathBuf {
        at(l, "/etc/maknae/tls").join(ca.own_file())
    }

    fn public_copies(l: &Layout<'_>, ca: Ca) -> Vec<PathBuf> {
        let mut out = vec![l.at(maknae_vault::public_home_dir(l.home)).join(ca.file())];
        if ca == Ca::Internal {
            out.push(at(l, "/etc/maknae/egress/maknae-int-ca.crt"));
            out.push(at(l, "/etc/maknae/proxy/maknae-int-ca.crt"));
            out.push(at(l, "/etc/maknae/tls/maknae-int-ca.crt"));
        }
        out
    }

    fn seal_pub_file(l: &Layout<'_>) -> PathBuf {
        l.at(Path::new(maknae_vault::seal_pub_path(l.home)))
    }

    fn public_half(l: &Layout<'_>, key: SealedKey) -> PathBuf {
        match key {
            SealedKey::Ca(ca) => tls_file(l, ca),
            SealedKey::Identity(c) => l.registry_file(&c),
            SealedKey::EgressSeal => seal_pub_file(l),
        }
    }

    /// Every public file first start writes, with the key it belongs to, if any.
    fn public_files(l: &Layout<'_>) -> Vec<(PathBuf, Option<SealedKey>)> {
        let mut files: Vec<_> = Ca::ALL
            .into_iter()
            .map(|ca| (tls_file(l, ca), Some(SealedKey::Ca(ca))))
            .chain(
                Ca::ALL
                    .into_iter()
                    .flat_map(|ca| public_copies(l, ca))
                    .map(|f| (f, None)),
            )
            .collect();
        for c in Component::on_host(l.macos) {
            files.push((l.registry_file(&c), Some(SealedKey::Identity(c))));
        }
        files.push((seal_pub_file(l), Some(SealedKey::EgressSeal)));
        files
    }

    /// Replaces a file with nothing, or with the first half of what it held.
    fn damage(path: &Path, truncated: bool) {
        let bytes =
            std::fs::read(path).unwrap_or_else(|_| b"-----BEGIN CERTIFICATE-----\n".to_vec());
        let keep = if truncated { bytes.len() / 2 } else { 0 };
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, &bytes[..keep]).unwrap();
    }

    /// The CA verifies end to end, and every public file holds its key's public half.
    fn assert_whole(store: &Recording, l: &Layout<'_>, now: u64, case: &str) {
        let root = Root::load(&der(&tls_file(l, Ca::Root)), &store.key(ROOT).unwrap())
            .unwrap_or_else(|e| panic!("{case}: root {e}"));
        for ca in Ca::ALL {
            for copy in public_copies(l, ca) {
                assert_eq!(
                    read(&copy),
                    read(&tls_file(l, ca)),
                    "{case}: {}",
                    copy.display()
                );
            }
            if ca == Ca::Root {
                continue;
            }
            let issuer = der(&tls_file(l, ca));
            Issuer::load(&issuer, &store.key(SealedKey::Ca(ca)).unwrap())
                .unwrap_or_else(|e| panic!("{case}: {ca:?} {e}"));
            root.renew_issuer(&issuer, Validity::from_now(now, 1))
                .unwrap_or_else(|e| panic!("{case}: {ca:?} {e}"));
        }
        let leaf = leaf_under(
            &der(&tls_file(l, Ca::Internal)),
            &store.key(INTERNAL).unwrap(),
            now,
        );
        for copy in public_copies(l, Ca::Internal) {
            assert!(
                verifies(&der(&copy), &leaf, now),
                "{case}: {}",
                copy.display()
            );
        }
        for c in Component::on_host(l.macos) {
            let key = maknae_vault::IdentityKey::from_pkcs8(
                &store.key(SealedKey::Identity(c.clone())).unwrap(),
            )
            .unwrap();
            assert_eq!(
                read(&l.registry_file(&c)),
                key.public_hex().into_bytes(),
                "{case}: {c:?}"
            );
        }
        let seal =
            maknae_seal::SealPrivateKey::from_bytes(&store.key(SealedKey::EgressSeal).unwrap())
                .unwrap();
        assert_eq!(
            read(&seal_pub_file(l)),
            seal.public_key().as_bytes(),
            "{case}"
        );
    }

    /// Every file under the prefix: its bytes, inode and modification time.
    fn sealed_file(l: &Layout<'_>, key: &SealedKey, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = l.at(&key.credential_path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"ciphertext").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[tokio::test]
    async fn only_the_egress_sealing_key_refused_for_its_mode_names_the_flag_that_replaces_it() {
        use std::os::unix::fs::PermissionsExt;
        let p = Prefix::new("seal-mode");
        let l = layout(&p, false);
        let store = HostStore::Creds(&l);
        let egress = sealed_file(&l, &SealedKey::EgressSeal, 0o640);
        let root = sealed_file(&l, &ROOT, 0o640);
        let e = store
            .holds(SealedKey::EgressSeal)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains(&egress.display().to_string()), "{e}");
        assert!(e.contains("first start does not replace it"), "{e}");
        assert!(e.contains("`sudo maknae enroll --rotate-seal-key`"), "{e}");
        assert!(
            e.contains("store again every credential sealed to the old key"),
            "{e}"
        );
        let e = store.holds(ROOT).await.unwrap_err().to_string();
        assert!(e.contains(&root.display().to_string()), "{e}");
        assert!(!e.contains("--rotate-seal-key"), "{e}");

        std::fs::set_permissions(&egress, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(store.holds(SealedKey::EgressSeal).await.unwrap());
        let link = egress.with_extension("link");
        std::fs::hard_link(&egress, &link).unwrap();
        let e = store
            .holds(SealedKey::EgressSeal)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("first start does not replace it"), "{e}");
        assert!(!e.contains("--rotate-seal-key"), "{e}");
    }

    #[test]
    fn a_replaced_credential_is_removed_first_and_a_link_is_refused_whatever_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let p = Prefix::new("clear-sealed");
        let l = layout(&p, false);
        let owner = l.owner;
        let path = sealed_file(&l, &SealedKey::EgressSeal, 0o640);
        crate::enroll::clear_sealed(&path, owner, "the key").unwrap();
        assert!(!path.exists());
        crate::enroll::clear_sealed(&path, owner, "the key").unwrap();

        let elsewhere = p.0.join("elsewhere");
        std::fs::write(&elsewhere, b"someone else's").unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
        for hard in [true, false] {
            if hard {
                std::fs::hard_link(&elsewhere, &path).unwrap();
            } else {
                std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
            }
            let e = crate::enroll::clear_sealed(&path, owner, "the key")
                .unwrap_err()
                .to_string();
            assert!(e.contains(&path.display().to_string()), "hard {hard}: {e}");
            assert!(e.contains("the key is not replaced"), "hard {hard}: {e}");
            assert!(std::fs::symlink_metadata(&path).is_ok(), "hard {hard}");
            assert_eq!(std::fs::read(&elsewhere).unwrap(), b"someone else's");
            std::fs::remove_file(&path).unwrap();
        }
        let e = crate::enroll::clear_sealed(&path, owner + 1, "the key").unwrap_err();
        assert!(e.to_string().contains("the key is not replaced"), "{e}");
    }

    #[tokio::test]
    async fn the_host_store_replaces_nothing_through_a_link() {
        let p = Prefix::new("replace-link");
        let l = layout(&p, false);
        let path = l.at(&SealedKey::EgressSeal.credential_path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let elsewhere = p.0.join("elsewhere");
        std::fs::write(&elsewhere, b"someone else's").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let e = HostStore::Creds(&l)
            .store(SealedKey::EgressSeal, b"new key", KeyWrite::Replace)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("is not replaced"), "{e}");
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"someone else's");
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    pub(crate) fn snapshot(root: &Path) -> BTreeMap<PathBuf, (Vec<u8>, u64, i64, i64)> {
        let mut out = BTreeMap::new();
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let m = std::fs::symlink_metadata(&path).unwrap();
                if m.is_dir() {
                    dirs.push(path);
                } else {
                    let bytes = if m.file_type().is_symlink() {
                        std::fs::read_link(&path)
                            .unwrap()
                            .into_os_string()
                            .into_encoded_bytes()
                    } else {
                        read(&path)
                    };
                    out.insert(path.clone(), (bytes, m.ino(), m.mtime(), m.mtime_nsec()));
                }
            }
        }
        out
    }

    const SHIPPED_CONFIGURATION: &str = include_str!("../../../packaging/common/maknae.yaml");

    /// The package's `/etc/maknae`, with its `maknae.yaml`, the first time it is called.
    fn installed(l: &Layout<'_>) {
        use std::os::unix::fs::PermissionsExt;
        let etc = at(l, "/etc/maknae");
        let fresh = !etc.exists();
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o750)).unwrap();
        if fresh {
            let file = etc.join("maknae.yaml");
            std::fs::write(&file, SHIPPED_CONFIGURATION).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
    }

    /// The reader `host_command` passes, held to this test's owner in place of root.
    fn read_in(
        owner: u32,
    ) -> impl Fn(&Path) -> Result<maknae_config::Document, maknae_config::ConfigError> {
        move |dir| {
            maknae_config::load_config_root_owned_with_requirement(
                dir,
                &daemon_specs(),
                maknae_io::TargetRequired {
                    owner: Some(owner),
                    ..maknae_config::ROOT_ARTIFACT
                },
            )
        }
    }

    fn configured(l: &Layout<'_>) -> Result<TlsSource, Error> {
        configured_tls(read_in(l.owner)(&at(l, "/etc/maknae")))
    }

    async fn first_start_raw(store: &Recording, l: &Layout<'_>, now: u64) -> Result<String, Error> {
        installed(l);
        run_first_start(0, || async { Ok(store) }, l, &read_in(l.owner), now).await
    }

    async fn first_start(store: &Recording, l: &Layout<'_>, now: u64) -> Result<(), String> {
        first_start_raw(store, l, now)
            .await
            .map(drop)
            .map_err(|e| e.to_string())
    }

    async fn renew(store: &Recording, l: &Layout<'_>, now: u64) -> Result<(), String> {
        installed(l);
        run_ca_renew(0, || async { Ok(store) }, l, &read_in(l.owner), now)
            .await
            .map(drop)
            .map_err(|e| e.to_string())
    }

    #[derive(Debug)]
    struct Uri;

    impl tls::PeerIdentity for Uri {
        fn check(&self, leaf: &tls::PeerLeaf<'_>) -> Result<(), rustls::Error> {
            match leaf.uri_names()?.as_slice() {
                [one] if *one == LEAF_URI => Ok(()),
                n => Err(rustls::Error::General(format!("names {n:?}"))),
            }
        }
    }

    fn verifies(anchor: &[u8], leaf: &[u8], at: u64) -> bool {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(anchor.to_vec())).unwrap();
        tls::server_cert_verifier_builder(
            Arc::new(roots),
            &maknae_crypto::control_policy().unwrap().tls,
        )
        .unwrap()
        .with_peer_identity(Arc::new(Uri))
        .build()
        .unwrap()
        .verify_server_cert(
            &CertificateDer::from(leaf.to_vec()),
            &[],
            &ServerName::try_from("maknae.invalid").unwrap(),
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(at)),
        )
        .is_ok()
    }

    fn leaf_under(issuer_der: &[u8], key: &[u8], now: u64) -> Vec<u8> {
        let component = tls::CertificateKey::generate(
            maknae_crypto::control_policy().unwrap(),
            SignatureAlgorithm::MlDsa87,
        )
        .unwrap();
        Issuer::load(issuer_der, key)
            .unwrap()
            .sign_leaf(&Leaf {
                public_key: component.public_key(),
                uri: LEAF_URI,
                validity: Validity::from_now(now, 3_600),
            })
            .unwrap()
            .certificate_der
    }

    fn not_after(der: &[u8]) -> u64 {
        maknae_vault::leaf_not_after(der)
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[tokio::test]
    async fn a_bare_host_gets_a_root_two_issuers_their_public_files_the_seal_key_and_four_identity_keys(
    ) {
        let p = Prefix::new("bare");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();

        let mut stored = store.stored();
        stored.sort_by_key(|k| format!("{k:?}"));
        let mut want = vec![ROOT, INTERNAL, CLIENT, SealedKey::EgressSeal];
        want.extend(linux_components().map(SealedKey::Identity));
        want.sort_by_key(|k| format!("{k:?}"));
        assert_eq!(stored, want);

        let root_der = der(&tls_file(&l, Ca::Root));
        let root = Root::load(&root_der, &store.key(ROOT).unwrap()).unwrap();
        assert_eq!(not_after(&root_der), NOW + ROOT_LIFETIME);
        for ca in [Ca::Internal, Ca::Client] {
            let issuer = der(&tls_file(&l, ca));
            Issuer::load(&issuer, &store.key(SealedKey::Ca(ca)).unwrap()).unwrap();
            assert_eq!(not_after(&issuer), NOW + ISSUER_LIFETIME);
            root.renew_issuer(&issuer, Validity::from_now(NOW, 1))
                .expect("the root signed the issuer");
            for copy in public_copies(&l, ca) {
                assert_eq!(read(&copy), read(&tls_file(&l, ca)), "{}", copy.display());
            }
        }
        assert_eq!(
            read(&public_copies(&l, Ca::Root)[0]),
            read(&tls_file(&l, Ca::Root))
        );
        assert_ne!(
            der(&tls_file(&l, Ca::Internal)),
            der(&tls_file(&l, Ca::Client))
        );
        let common_name = |name: &str| {
            let len = u8::try_from(name.len()).unwrap();
            [
                &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, len][..],
                name.as_bytes(),
            ]
            .concat()
        };
        for (ca, subject) in [
            (Ca::Root, "Maknae Root CA"),
            (Ca::Internal, "Maknae Internal Issuer"),
            (Ca::Client, "Maknae Client Issuer"),
        ] {
            let der = der(&tls_file(&l, ca));
            let count = |name: &str| {
                let cn = common_name(name);
                der.windows(cn.len()).filter(|w| *w == cn).count()
            };
            assert_eq!(count("Maknae Root CA"), if ca == Ca::Root { 2 } else { 1 });
            assert_eq!(count(subject), if ca == Ca::Root { 2 } else { 1 }, "{ca:?}");
        }

        let seal =
            maknae_seal::SealPrivateKey::from_bytes(&store.key(SealedKey::EgressSeal).unwrap())
                .unwrap();
        let seal_pub = l.at(Path::new(maknae_vault::seal_pub_path(l.home)));
        assert_eq!(read(&seal_pub), seal.public_key().as_bytes());

        let marker = maknae_config::PostureMarker::from_value(
            &maknae_config::load_str(
                &String::from_utf8(read(&at(&l, "/etc/maknae/private/posture.yaml"))).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(marker.mechanism, maknae_config::MECHANISM_TPM2);
        assert_eq!(
            marker.target,
            "/etc/maknae/private/maknae-internal-issuer-key.cred"
        );
        assert_eq!(marker.timestamp, NOW.to_string());
    }

    #[tokio::test]
    async fn each_public_half_is_on_disk_before_its_key_is_sealed() {
        let p = Prefix::new("order");
        let l = layout(&p, false);
        let store = Recording::default();
        let prefix = p.0.clone();
        *store.probe.borrow_mut() = Some(Box::new(move |key| {
            let at = |path: &Path| prefix.join(path.strip_prefix("/").unwrap());
            let public = match key {
                SealedKey::Ca(ca) => at(Path::new("/etc/maknae/tls")).join(ca.own_file()),
                SealedKey::Identity(c) => at(&maknae_vault::identity_registry_file(
                    Path::new("/etc/maknae"),
                    &c.subject(),
                )),
                SealedKey::EgressSeal => {
                    at(Path::new(maknae_vault::seal_pub_path(SealPubHome::RedHat)))
                }
            };
            public.exists()
        }));
        first_start(&store, &l, NOW).await.unwrap();
        let probed = store.probed.borrow();
        assert_eq!(probed.len(), 8);
        assert!(probed.iter().all(|(_, on_disk)| *on_disk), "{probed:?}");
    }

    #[tokio::test]
    async fn one_identity_missing_beside_held_ones_is_added_its_registry_file_first_and_the_others_kept(
    ) {
        let p = Prefix::new("one-identity");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let gone = Component::Egress;
        store.forget(SealedKey::Identity(gone.clone()));
        std::fs::remove_file(l.registry_file(&gone)).unwrap();
        let mut before = snapshot(&p.0);
        let keys = store.keys.borrow().clone();
        store.clear_calls();
        let file = l.registry_file(&gone);
        let probe_file = file.clone();
        *store.probe.borrow_mut() = Some(Box::new(move |_| probe_file.exists()));

        first_start(&store, &l, NOW + 60).await.unwrap();
        assert_eq!(
            store.writes(),
            [(SealedKey::Identity(gone.clone()), KeyWrite::Add)]
        );
        assert_eq!(
            *store.probed.borrow(),
            [(SealedKey::Identity(gone.clone()), true)]
        );
        let mut after = snapshot(&p.0);
        assert!(after.remove(&file).is_some());
        before.remove(&file);
        assert_eq!(after, before);
        for (k, v) in &keys {
            assert_eq!(store.key(k.clone()).as_ref(), Some(v), "{k:?}");
        }
    }

    #[test]
    fn a_refused_run_exits_failing_and_a_finished_one_succeeds() {
        assert_eq!(exit(Ok("made".into())), ExitCode::SUCCESS);
        for refused in [
            Error::Refused("refused".into()),
            Error::from(EnrollError::State("failed".into())),
        ] {
            assert_eq!(exit(Err(refused)), ExitCode::FAILURE);
        }
    }

    #[tokio::test]
    async fn a_posture_marker_naming_another_custody_or_mechanism_is_written_again() {
        let p = Prefix::new("posture");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let path = at(&l, "/etc/maknae/private/posture.yaml");
        let current = read(&path);
        for (mechanism, target) in [
            (
                maknae_config::MECHANISM_TPM2,
                "/etc/maknae/private/maknaed-secret-id.cred",
            ),
            (
                maknae_config::MECHANISM_KEYCHAIN,
                "/etc/maknae/private/maknae-internal-issuer-key.cred",
            ),
        ] {
            let stale = maknae_config::PostureMarker {
                mechanism: mechanism.into(),
                target: target.into(),
                timestamp: NOW.to_string(),
            };
            std::fs::write(&path, stale.render()).unwrap();
            first_start(&store, &l, NOW).await.unwrap();
            assert_eq!(read(&path), current, "{mechanism} {target}");
        }
    }

    #[tokio::test]
    async fn a_second_run_creates_and_replaces_nothing() {
        let p = Prefix::new("again");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let before = snapshot(&p.0);
        let keys = store.keys.borrow().clone();
        store.clear_calls();

        first_start(&store, &l, NOW + 60).await.unwrap();
        assert_eq!(store.stored(), []);
        assert!(!store
            .calls
            .borrow()
            .iter()
            .any(|c| matches!(c, Call::Load(_))));
        assert_eq!(*store.keys.borrow(), keys);
        assert_eq!(snapshot(&p.0), before);
    }

    #[tokio::test]
    async fn a_missing_issuer_is_signed_by_the_existing_root_the_other_is_kept_and_every_public_copy_of_it_is_rewritten(
    ) {
        use std::os::unix::fs::PermissionsExt;
        let p = Prefix::new("reissue");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let old_internal = der(&tls_file(&l, Ca::Internal));
        let old_leaf = leaf_under(&old_internal, &store.key(INTERNAL).unwrap(), NOW);
        let root_cert = read(&tls_file(&l, Ca::Root));
        let client_cert = read(&tls_file(&l, Ca::Client));
        let (root_key, client_key) = (store.key(ROOT), store.key(CLIENT));
        store.forget(INTERNAL);
        damage(&tls_file(&l, Ca::Internal), true);
        std::fs::set_permissions(
            tls_file(&l, Ca::Internal),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        store.clear_calls();

        first_start(&store, &l, NOW + 60).await.unwrap();
        assert_eq!(store.stored(), [INTERNAL]);
        assert!(store.calls.borrow().contains(&Call::Load(ROOT)));
        assert_eq!(read(&tls_file(&l, Ca::Root)), root_cert);
        assert_eq!(read(&tls_file(&l, Ca::Client)), client_cert);
        assert_eq!((store.key(ROOT), store.key(CLIENT)), (root_key, client_key));

        let internal = der(&tls_file(&l, Ca::Internal));
        assert_ne!(internal, old_internal);
        Root::load(&der(&tls_file(&l, Ca::Root)), &store.key(ROOT).unwrap())
            .unwrap()
            .renew_issuer(&internal, Validity::from_now(NOW, 1))
            .expect("the existing root signed the new issuer");
        let new_leaf = leaf_under(&internal, &store.key(INTERNAL).unwrap(), NOW + 60);
        let copies = public_copies(&l, Ca::Internal);
        assert_eq!(copies.len(), 4);
        for copy in copies {
            assert_eq!(der(&copy), internal, "{}", copy.display());
            assert!(
                !verifies(&der(&copy), &old_leaf, NOW + 60),
                "{}",
                copy.display()
            );
            assert!(
                verifies(&der(&copy), &new_leaf, NOW + 60),
                "{}",
                copy.display()
            );
        }
        assert!(verifies(&old_internal, &old_leaf, NOW + 60));
    }

    #[tokio::test]
    async fn a_public_copy_that_is_missing_or_differs_is_rewritten_and_a_current_one_is_not_touched(
    ) {
        let p = Prefix::new("copies");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let [public_int, egress_int, proxy_int, tls_int] =
            <[PathBuf; 4]>::try_from(public_copies(&l, Ca::Internal)).unwrap();
        let public_root = public_copies(&l, Ca::Root).remove(0);
        std::fs::remove_file(&public_root).unwrap();
        std::fs::write(&egress_int, b"stale").unwrap();
        std::fs::write(&tls_int, b"stale").unwrap();
        let before = snapshot(&p.0);

        first_start(&store, &l, NOW + 60).await.unwrap();
        let after = snapshot(&p.0);
        assert_eq!(read(&public_root), read(&tls_file(&l, Ca::Root)));
        for stale in [&egress_int, &tls_int] {
            assert_eq!(read(stale), read(&tls_file(&l, Ca::Internal)));
        }
        assert_ne!(
            after[&egress_int].1, before[&egress_int].1,
            "replaced by a rename"
        );
        assert_eq!(after[&tls_int].1, before[&tls_int].1, "rewritten in place");
        for current in [public_int, proxy_int] {
            assert_eq!(after[&current], before[&current], "{}", current.display());
        }
        let mut changed: Vec<_> = after
            .keys()
            .filter(|k| before.get(*k) != after.get(*k))
            .cloned()
            .collect();
        changed.sort();
        let mut want = vec![public_root, egress_int, tls_int];
        want.sort();
        assert_eq!(changed, want);
    }

    #[test]
    fn only_a_copy_that_is_missing_or_differs_is_stale() {
        let tls = Certificates {
            root: b"root".to_vec(),
            internal: b"int".to_vec(),
            client: b"client".to_vec(),
        };
        let rows = copy_rows(SealPubHome::Debian);
        let found: Vec<_> = rows
            .iter()
            .map(|c| {
                let bytes = match c.of {
                    Ca::Root => None,
                    Ca::Internal if c.row.path.starts_with("/etc/maknae/egress") => {
                        Some(b"old".to_vec())
                    }
                    ca => Some(tls.of(ca).to_vec()),
                };
                (c.clone(), bytes)
            })
            .collect();
        let stale: Vec<_> = stale_copies(&tls, &Copies { found })
            .into_iter()
            .map(|c| c.row.path)
            .collect();
        assert_eq!(
            stale,
            [
                PathBuf::from("/etc/ssl/maknae/maknae-root-ca.crt"),
                PathBuf::from("/etc/maknae/egress/maknae-int-ca.crt"),
            ]
        );
    }

    fn present(cas: [bool; 6], identity: [bool; 2]) -> Present {
        let held = |key, public| Held { key, public };
        Present {
            cas: [
                (Ca::Root, held(cas[0], cas[1])),
                (Ca::Internal, held(cas[2], cas[3])),
                (Ca::Client, held(cas[4], cas[5])),
            ],
            identities: vec![(Component::Egress, held(identity[0], identity[1]))],
            seal_key: held(true, true),
            seal_key_readable: true,
            posture: true,
        }
    }

    #[test]
    fn the_plan_makes_only_what_is_missing() {
        let all = [true; 6];
        assert_eq!(missing(&present(all, [true, true])), Ok(vec![]));
        assert_eq!(
            missing(&present([false; 6], [false, false])),
            Ok(vec![
                Step::CreateRoot,
                Step::CreateIssuer(Ca::Internal),
                Step::CreateIssuer(Ca::Client),
                Step::CreateIdentityKey(Component::Egress),
            ])
        );
        assert_eq!(
            missing(&present(
                [false, true, true, true, true, false],
                [true, true]
            )),
            Ok(vec![
                Step::CreateRoot,
                Step::CreateIssuer(Ca::Internal),
                Step::CreateIssuer(Ca::Client),
            ]),
            "no root key: the whole CA again, whatever the issuers hold"
        );
        assert_eq!(
            missing(&present(
                [true, true, true, true, false, true],
                [true, true]
            )),
            Ok(vec![Step::CreateIssuer(Ca::Client)])
        );
        assert_eq!(
            missing(&present(
                [true, true, false, false, true, true],
                [false, true]
            )),
            Ok(vec![
                Step::CreateIssuer(Ca::Internal),
                Step::CreateIdentityKey(Component::Egress),
            ])
        );
        for (i, ca) in Ca::ALL.into_iter().enumerate() {
            let mut cas = all;
            cas[2 * i + 1] = false;
            assert_eq!(
                missing(&present(cas, [true, true])),
                Err(Refused::KeyWithoutCertificate(ca))
            );
        }
        assert_eq!(
            missing(&present(all, [true, false])),
            Ok(vec![Step::CreateIdentityKey(Component::Egress)]),
            "a held identity key without its registry file is replaced"
        );
        let mut rest = present(all, [true, true]);
        rest.seal_key = Held {
            key: false,
            public: false,
        };
        rest.posture = false;
        assert_eq!(
            missing(&rest),
            Ok(vec![Step::CreateSealKey, Step::WritePostureMarker])
        );
        rest.seal_key = Held {
            key: true,
            public: false,
        };
        assert_eq!(
            missing(&rest),
            Ok(vec![Step::WriteSealPub, Step::WritePostureMarker])
        );
        rest.seal_key_readable = false;
        assert_eq!(missing(&rest), Err(Refused::SealPubWithoutReadableKey));
    }

    #[test]
    fn a_key_is_unsealed_under_the_name_it_was_sealed_with() {
        assert_eq!(
            unseal_argv(
                &SealedKey::Ca(Ca::Root).cred_name(),
                Path::new("/etc/maknae/private/maknae-root-ca-key.cred")
            ),
            [
                "decrypt",
                "--name=maknae-root-ca-key",
                "/etc/maknae/private/maknae-root-ca-key.cred",
                "-"
            ]
        );
    }

    #[tokio::test]
    async fn a_key_whose_certificate_is_missing_is_refused_and_nothing_is_written() {
        for ca in [Ca::Root, Ca::Internal, Ca::Client] {
            let p = Prefix::new("orphan");
            let l = layout(&p, false);
            let store = Recording::default();
            first_start(&store, &l, NOW).await.unwrap();
            std::fs::remove_file(tls_file(&l, ca)).unwrap();
            store.forget(SealedKey::Identity(Component::Egress));
            std::fs::remove_file(&public_copies(&l, Ca::Root)[0]).unwrap();
            let before = snapshot(&p.0);
            store.clear_calls();

            let e = first_start(&store, &l, NOW + 60).await.unwrap_err();
            assert!(e.contains(&tls_file(&l, ca).display().to_string()), "{e}");
            assert!(e.contains(SealedKey::Ca(ca).cred_name().as_ref()), "{e}");
            assert_eq!(store.stored(), [], "{ca:?}");
            assert_eq!(snapshot(&p.0), before, "{ca:?}");
        }
    }

    #[tokio::test]
    async fn a_root_key_that_cannot_be_read_refuses_a_new_issuer_and_replaces_nothing() {
        let p = Prefix::new("unreadable");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        store.forget(CLIENT);
        store.unreadable.replace(Some(ROOT));
        let before = snapshot(&p.0);
        store.clear_calls();

        let e = first_start(&store, &l, NOW + 60).await.unwrap_err();
        assert!(e.contains("maknae-root-ca-key"), "{e}");
        assert_eq!(store.stored(), []);
        assert_eq!(snapshot(&p.0), before);
    }

    #[tokio::test]
    async fn a_host_whose_root_key_is_gone_gets_a_whole_new_set_over_the_old_certificates() {
        let p = Prefix::new("reinstall");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let old: Vec<_> = [Ca::Root, Ca::Internal, Ca::Client]
            .map(|ca| read(&tls_file(&l, ca)))
            .into();
        let identity = store.key(SealedKey::Identity(Component::Proxy));
        store.forget(ROOT);
        store.clear_calls();

        first_start(&store, &l, NOW + 60).await.unwrap();
        assert_eq!(store.stored(), [INTERNAL, CLIENT, ROOT]);
        assert_eq!(store.key(SealedKey::Identity(Component::Proxy)), identity);
        let root = Root::load(&der(&tls_file(&l, Ca::Root)), &store.key(ROOT).unwrap()).unwrap();
        for (ca, old) in [Ca::Root, Ca::Internal, Ca::Client].into_iter().zip(old) {
            assert_ne!(read(&tls_file(&l, ca)), old, "{ca:?}");
            if ca != Ca::Root {
                root.renew_issuer(&der(&tls_file(&l, ca)), Validity::from_now(NOW, 1))
                    .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn a_root_key_present_but_unusable_is_refused_and_nothing_changes() {
        use std::os::unix::fs::PermissionsExt;
        for (why, mode, linked) in [
            ("a loosened mode", 0o644, false),
            ("a second link", 0o400, true),
        ] {
            let p = Prefix::new("unusable");
            let l = layout(&p, false);
            first_start(&Recording::default(), &l, NOW).await.unwrap();
            let cred = l.at(&ROOT.credential_path());
            std::fs::write(&cred, b"ciphertext").unwrap();
            std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(mode)).unwrap();
            if linked {
                std::fs::hard_link(&cred, cred.with_extension("link")).unwrap();
            }
            let before = snapshot(&p.0);

            let store = HostStore::Creds(&l);
            let e = run_first_start(0, || async { Ok(&store) }, &l, &read_in(l.owner), NOW + 60)
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains(&cred.display().to_string()), "{why}: {e}");
            assert!(
                e.contains("is present but unusable, and first start does not replace it"),
                "{why}: {e}"
            );
            assert_eq!(snapshot(&p.0), before, "{why}");
        }
    }

    #[tokio::test]
    async fn a_run_interrupted_at_any_public_write_or_key_is_made_whole_by_the_next_run() {
        for (macos, host, stores) in [
            (false, "bare", 8),
            (false, "root gone", 3),
            (false, "registry files gone", 4),
            (true, "bare", 6),
            (true, "root gone", 3),
            (true, "registry files gone", 2),
        ] {
            for fail_at in 1..=stores {
                for cut in [false, true] {
                    let case = format!("macos {macos}, {host}, store {fail_at}, cut short {cut}");
                    let p = Prefix::new("interrupted");
                    let l = layout(&p, macos);
                    let store = if macos {
                        Recording::keychain()
                    } else {
                        Recording::default()
                    };
                    if host != "bare" {
                        first_start(&store, &l, NOW).await.unwrap();
                    }
                    if host == "root gone" {
                        store.forget(ROOT);
                    }
                    if host == "registry files gone" {
                        for c in Component::on_host(macos) {
                            std::fs::remove_file(l.registry_file(&c)).unwrap();
                        }
                    }
                    store.stores.set(0);
                    store.fail_store.set(Some(fail_at));
                    if cut {
                        let prefix = p.0.clone();
                        *store.on_fail.borrow_mut() = Some(Box::new(move |key| {
                            let l = Layout {
                                prefix: prefix.clone(),
                                home: if macos {
                                    SealPubHome::MacOs
                                } else {
                                    SealPubHome::RedHat
                                },
                                macos,
                                owner: 0,
                                resolver: &Noop,
                            };
                            damage(&public_half(&l, key), true);
                        }));
                    }
                    first_start(&store, &l, NOW + 60).await.unwrap_err();
                    store.fail_store.set(None);
                    *store.on_fail.borrow_mut() = None;

                    first_start(&store, &l, NOW + 120)
                        .await
                        .unwrap_or_else(|e| panic!("{case}: {e}"));
                    assert_whole(&store, &l, NOW + 120, &case);
                }
            }
        }
    }

    #[tokio::test]
    async fn every_public_file_damaged_on_a_bare_or_root_gone_host_is_made_whole_in_one_run() {
        use std::os::unix::fs::PermissionsExt;
        for (macos, host) in [(false, "bare"), (false, "root gone"), (true, "bare")] {
            for truncated in [false, true] {
                let case = format!("macos {macos}, {host}, truncated {truncated}");
                let p = Prefix::new("damaged");
                let l = layout(&p, macos);
                let store = if macos {
                    Recording::keychain()
                } else {
                    Recording::default()
                };
                first_start(&store, &l, NOW).await.unwrap();
                if host == "bare" {
                    store.keys.borrow_mut().clear();
                } else {
                    store.forget(ROOT);
                }
                let kept = store.keys.borrow().clone();
                for (file, key) in public_files(&l) {
                    damage(&file, truncated);
                    let unread = match key {
                        Some(SealedKey::Ca(_)) => true,
                        Some(k) => store.key(k).is_none(),
                        None => false,
                    };
                    if unread {
                        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666))
                            .unwrap();
                    }
                }
                store.clear_calls();

                first_start(&store, &l, NOW + 60)
                    .await
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
                assert_whole(&store, &l, NOW + 60, &case);
                for (key, bytes) in kept {
                    if key == SealedKey::EgressSeal {
                        assert_eq!(store.key(key), Some(bytes), "{case}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn a_held_identity_key_whose_registry_file_is_missing_or_damaged_is_replaced_with_it() {
        for macos in [false, true] {
            for how in ["missing", "empty", "truncated"] {
                let case = format!("macos {macos} {how}");
                let p = Prefix::new("identity-pair");
                let l = layout(&p, macos);
                let store = if macos {
                    Recording::keychain()
                } else {
                    Recording::default()
                };
                first_start(&store, &l, NOW).await.unwrap();
                let key = SealedKey::Identity(Component::Proxy);
                let file = l.registry_file(&Component::Proxy);
                let old = store.key(key.clone()).unwrap();
                match how {
                    "missing" => std::fs::remove_file(&file).unwrap(),
                    "empty" => damage(&file, false),
                    _ => damage(&file, true),
                }
                store.clear_calls();

                first_start(&store, &l, NOW + 60)
                    .await
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
                let new = store.key(key.clone()).unwrap();
                assert_ne!(new, old, "{case}");
                assert_eq!(
                    read(&file),
                    maknae_vault::IdentityKey::from_pkcs8(&new)
                        .unwrap()
                        .public_hex()
                        .into_bytes(),
                    "{case}"
                );
                assert_eq!(store.writes(), [(key, KeyWrite::Replace)], "{case}");
                assert_eq!(store.loaded(), [], "{case}");
            }
        }
    }

    #[tokio::test]
    async fn a_held_sealing_key_without_its_public_half_has_it_written_from_the_key_or_is_refused()
    {
        for macos in [false, true] {
            for how in ["missing", "empty", "truncated"] {
                let case = format!("macos {macos} {how}");
                let p = Prefix::new("seal-pair");
                let l = layout(&p, macos);
                let store = if macos {
                    Recording::keychain()
                } else {
                    Recording::default()
                };
                first_start(&store, &l, NOW).await.unwrap();
                let file = seal_pub_file(&l);
                let want = read(&file);
                let held = store.key(SealedKey::EgressSeal);
                match how {
                    "missing" => std::fs::remove_file(&file).unwrap(),
                    "empty" => damage(&file, false),
                    _ => damage(&file, true),
                }
                store.forget(CLIENT);
                let before = snapshot(&p.0);
                store.clear_calls();

                let run = first_start(&store, &l, NOW + 60).await;
                assert_eq!(store.key(SealedKey::EgressSeal), held, "{case}");
                if macos {
                    let e = run.unwrap_err();
                    assert!(e.contains(&file.display().to_string()), "{case}: {e}");
                    assert!(
                        e.contains("`sudo maknae enroll --rotate-seal-key` replaces the key"),
                        "{case}: {e}"
                    );
                    assert!(e.contains("must be stored again"), "{case}: {e}");
                    assert_eq!(store.loaded(), [], "{case}");
                    assert_eq!(store.stored(), [], "{case}");
                    assert_eq!(snapshot(&p.0), before, "{case}");
                } else {
                    run.unwrap_or_else(|e| panic!("{case}: {e}"));
                    assert_eq!(read(&file), want, "{case}");
                    assert_eq!(
                        std::fs::metadata(&file).unwrap().mode() & 0o777,
                        0o644,
                        "{case}"
                    );
                    assert_eq!(store.loaded(), [ROOT, SealedKey::EgressSeal], "{case}");
                    assert_eq!(store.stored(), [CLIENT], "{case}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_public_file_that_fails_its_custody_check_with_its_key_held_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let keys = [
            SealedKey::Identity(Component::Proxy),
            SealedKey::EgressSeal,
            INTERNAL,
        ];
        for (macos, key) in [false, true]
            .into_iter()
            .flat_map(|macos| keys.clone().map(|key| (macos, key)))
        {
            for linked in [false, true] {
                let case = format!("macos {macos} {key:?} linked {linked}");
                let p = Prefix::new("custody");
                let l = layout(&p, macos);
                let store = if macos {
                    Recording::keychain()
                } else {
                    Recording::default()
                };
                first_start(&store, &l, NOW).await.unwrap();
                let file = public_half(&l, key.clone());
                if linked {
                    std::fs::hard_link(&file, file.with_extension("link")).unwrap();
                } else {
                    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664))
                        .unwrap();
                }
                store.forget(CLIENT);
                let before = snapshot(&p.0);
                store.clear_calls();

                let e = first_start(&store, &l, NOW + 60).await.unwrap_err();
                assert!(e.contains(&file.display().to_string()), "{case}: {e}");
                assert_eq!(store.stored(), [], "{case}");
                assert_eq!(store.loaded(), [], "{case}");
                assert_eq!(snapshot(&p.0), before, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn an_identity_keys_public_half_is_what_the_registry_file_holds() {
        let p = Prefix::new("registry");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        for c in linux_components() {
            let file = l.at(&maknae_vault::identity_registry_file(
                Path::new("/etc/maknae"),
                &c.subject(),
            ));
            let text = String::from_utf8(read(&file)).unwrap();
            let key = maknae_vault::IdentityKey::from_pkcs8(
                &store.key(SealedKey::Identity(c.clone())).unwrap(),
            )
            .unwrap();
            assert_eq!(text, key.public_hex(), "{c:?}");
            maknae_vault::identity_public_from_hex(&text).unwrap();
            assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o644);
        }
        let dir = at(&l, "/etc/maknae/identity");
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 4);
    }

    #[tokio::test]
    async fn a_caller_that_is_not_root_is_refused_before_any_key_store_is_touched() {
        let p = Prefix::new("not-root");
        let l = layout(&p, false);
        let store = Recording::default();
        let opened = Cell::new(false);
        for euid in [1, 501, u32::MAX] {
            let open = || async {
                opened.set(true);
                Ok(&store)
            };
            let e = run_first_start(euid, open, &l, &read_in(l.owner), NOW)
                .await
                .unwrap_err();
            assert_eq!(
                e.to_string(),
                "maknae first-start must run as root: run `sudo maknae first-start`"
            );
            let open = || async {
                opened.set(true);
                Ok(&store)
            };
            let e = run_ca_renew(euid, open, &l, &read_in(l.owner), NOW)
                .await
                .unwrap_err();
            assert_eq!(
                e.to_string(),
                "maknae ca renew must run as root: run `sudo maknae ca renew`"
            );
        }
        assert!(!opened.get());
        assert_eq!(*store.calls.borrow(), []);
        assert_eq!(std::fs::read_dir(&p.0).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn renewal_keeps_each_issuers_key_moves_its_end_and_rewrites_the_public_copies() {
        let p = Prefix::new("renew");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let later = NOW + 4 * 31_536_000;
        let old: Vec<_> = [Ca::Internal, Ca::Client]
            .map(|ca| der(&tls_file(&l, ca)))
            .into();
        let old_leaf = leaf_under(&old[0], &store.key(INTERNAL).unwrap(), NOW);
        let keys = store.keys.borrow().clone();
        let root_cert = read(&tls_file(&l, Ca::Root));
        store.clear_calls();

        renew(&store, &l, later).await.unwrap();
        assert_eq!(store.stored(), []);
        assert_eq!(*store.keys.borrow(), keys);
        assert_eq!(read(&tls_file(&l, Ca::Root)), root_cert);
        for (ca, old) in [Ca::Internal, Ca::Client].into_iter().zip(old) {
            let renewed = der(&tls_file(&l, ca));
            assert_ne!(renewed, old);
            Issuer::load(&renewed, &store.key(SealedKey::Ca(ca)).unwrap())
                .expect("the renewed certificate carries the same key");
            assert_eq!(not_after(&renewed), later + ISSUER_LIFETIME);
            for copy in public_copies(&l, ca) {
                assert_eq!(der(&copy), renewed, "{}", copy.display());
            }
        }
        let renewed = der(&tls_file(&l, Ca::Internal));
        assert!(verifies(&renewed, &old_leaf, NOW + 60));
        assert!(verifies(
            &renewed,
            &leaf_under(&renewed, &store.key(INTERNAL).unwrap(), later),
            later
        ));
    }

    #[tokio::test]
    async fn renewal_refuses_a_host_with_no_issuer_certificate_and_writes_nothing() {
        let p = Prefix::new("renew-missing");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        std::fs::remove_file(tls_file(&l, Ca::Client)).unwrap();
        let before = snapshot(&p.0);
        let e = renew(&store, &l, NOW + 60).await.unwrap_err();
        assert!(
            e.contains(&tls_file(&l, Ca::Client).display().to_string()),
            "{e}"
        );
        assert_eq!(snapshot(&p.0), before);
    }

    #[tokio::test]
    async fn a_certificate_in_the_tls_directory_is_written_in_place_and_every_other_copy_replaced_whole(
    ) {
        let p = Prefix::new("inode");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let in_place = [
            tls_file(&l, Ca::Internal),
            tls_file(&l, Ca::Client),
            at(&l, "/etc/maknae/tls/maknae-int-ca.crt"),
        ];
        let renamed: Vec<PathBuf> = public_copies(&l, Ca::Client)
            .into_iter()
            .chain(public_copies(&l, Ca::Internal))
            .filter(|f| !in_place.contains(f))
            .collect();
        assert_eq!(renamed.len(), 4);
        let inodes = |files: &[PathBuf]| -> Vec<u64> {
            files
                .iter()
                .map(|f| std::fs::metadata(f).unwrap().ino())
                .collect()
        };
        let fixed = inodes(&in_place);
        let before = inodes(&renamed);
        let bytes: Vec<_> = in_place.iter().map(|f| read(f)).collect();

        store.forget(INTERNAL);
        first_start(&store, &l, NOW + 60).await.unwrap();
        assert_ne!(read(&in_place[0]), bytes[0]);
        assert_ne!(read(&in_place[2]), bytes[2]);
        assert_eq!(inodes(&in_place), fixed, "replacing an issuer");
        let after = inodes(&renamed);
        for (i, file) in renamed.iter().enumerate() {
            let internal = public_copies(&l, Ca::Internal).contains(file);
            assert_eq!(after[i] != before[i], internal, "{}", file.display());
        }

        let before = inodes(&renamed);
        renew(&store, &l, NOW + 120).await.unwrap();
        assert_ne!(read(&in_place[1]), bytes[1]);
        assert_eq!(inodes(&in_place), fixed, "renewing");
        let after = inodes(&renamed);
        assert!(
            before.iter().zip(&after).all(|(a, b)| a != b),
            "renewing replaces every copy outside the tls directory"
        );
    }

    #[tokio::test]
    async fn a_copy_in_the_tls_directory_that_fails_its_check_is_refused_before_any_copy_is_written(
    ) {
        use std::os::unix::fs::PermissionsExt;
        for case in ["writable by the group", "a second link", "a link elsewhere"] {
            let p = Prefix::new("in-place-refused");
            let l = layout(&p, false);
            let store = Recording::default();
            first_start(&store, &l, NOW).await.unwrap();
            let copy = at(&l, "/etc/maknae/tls/maknae-int-ca.crt");
            let egress = at(&l, "/etc/maknae/egress/maknae-int-ca.crt");
            std::fs::write(&egress, b"stale").unwrap();
            let elsewhere = p.0.join("elsewhere");
            match case {
                "writable by the group" => {
                    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o660)).unwrap()
                }
                "a second link" => std::fs::hard_link(&copy, &elsewhere).unwrap(),
                _ => {
                    std::fs::rename(&copy, &elsewhere).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, &copy).unwrap();
                }
            }
            let before = snapshot(&p.0);

            let e = first_start(&store, &l, NOW + 60).await.unwrap_err();
            assert!(e.contains(&copy.display().to_string()), "{case}: {e}");
            assert_eq!(read(&egress), b"stale", "{case}");
            assert_eq!(snapshot(&p.0), before, "{case}");
        }
    }

    #[test]
    fn the_root_key_is_named_by_no_unit_credential() {
        let rows = first_start_rows(SealPubHome::RedHat, false);
        let sealed = |key: &SealedKey| {
            rows.iter()
                .find(|r| r.content == ContentKind::SealedKey(key.clone()))
                .unwrap_or_else(|| panic!("{key:?}"))
        };
        let loaded_by_a_unit = [
            maknae_vault::ISSUER_KEY_CRED_NAME,
            maknae_vault::GRAPH_KEY_CRED_NAME,
            maknae_vault::EGRESS_SEAL_KEY_CRED_NAME,
            maknae_vault::EGRESS_SECRET_ID_CRED_NAME,
            maknae_vault::EGRESS_IDENTITY_KEY_CRED_NAME,
            maknae_vault::PROXY_IDENTITY_KEY_CRED_NAME,
            maknae_vault::AGENT_IDENTITY_KEY_CRED_NAME,
            maknae_vault::HELPER_IDENTITY_KEY_CRED_NAME,
            &maknae_vault::runner_identity_key_credential(Audience::People),
            &maknae_vault::runner_identity_key_credential(Audience::Agents),
        ];
        for (ca, file) in [
            (Ca::Root, "maknae-root-ca-key.cred"),
            (Ca::Client, "maknae-client-issuer-key.cred"),
        ] {
            let row = sealed(&SealedKey::Ca(ca));
            assert_eq!(row.path, Path::new("/etc/maknae/private").join(file));
            let name = SealedKey::Ca(ca).cred_name();
            assert!(!loaded_by_a_unit.contains(&name.as_ref()), "{name}");
        }
        assert_eq!(
            sealed(&INTERNAL).path,
            Path::new("/etc/maknae/private/maknae-internal-issuer-key.cred")
        );
        for c in linux_components() {
            let key = SealedKey::Identity(c.clone());
            assert!(
                loaded_by_a_unit.contains(&key.cred_name().as_ref()),
                "{c:?}"
            );
            assert_eq!(
                sealed(&key).path,
                Path::new("/etc/maknae/private").join(format!("{}.cred", key.cred_name()))
            );
        }
        for row in rows
            .iter()
            .filter(|r| matches!(r.content, ContentKind::SealedKey(_)))
        {
            assert_eq!((row.owner, row.mode), (Owner::RootRoot, 0o400), "{row:?}");
        }
    }

    #[tokio::test]
    async fn on_macos_the_issuer_is_found_through_its_pointer_and_no_runner_has_a_key() {
        let p = Prefix::new("macos");
        let l = layout(&p, true);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        assert!(!store
            .stored()
            .iter()
            .any(|k| matches!(k, SealedKey::Identity(Component::Runner(_)))));
        assert!(store.key(SealedKey::Identity(Component::Egress)).is_some());
        assert!(store.key(SealedKey::Identity(Component::Proxy)).is_some());
        assert_eq!(
            read(&at(&l, "/etc/maknae/private/maknaed-issuer-key.keychain")),
            maknae_vault::pointer_document(maknae_vault::KeychainPlane::Issuer).into_bytes()
        );
        let marker = String::from_utf8(read(&at(&l, "/etc/maknae/private/posture.yaml"))).unwrap();
        assert!(
            marker.contains("/etc/maknae/private/maknaed-issuer-key.keychain"),
            "{marker}"
        );
        assert!(
            marker.contains(maknae_config::MECHANISM_KEYCHAIN),
            "{marker}"
        );
        assert_eq!(
            read(&at(
                &l,
                "/etc/maknae/egress/maknae-egress-secret-id.keychain"
            )),
            maknae_vault::pointer_document(maknae_vault::KeychainPlane::Egress).into_bytes()
        );
        let root_copy = l
            .at(Path::new("/Library/Application Support/Maknae/pki"))
            .join("maknae-root-ca.crt");
        assert_eq!(read(&root_copy), read(&tls_file(&l, Ca::Root)));

        std::fs::remove_file(tls_file(&l, Ca::Client)).unwrap();
        let e = first_start(&store, &l, NOW).await.unwrap_err();
        assert!(
            e.starts_with("the keychain item io.maknae.maknae.client-issuer-key is present but "),
            "{e}"
        );
    }

    #[tokio::test]
    async fn a_certificate_that_does_not_parse_is_refused_by_name_and_no_copy_changes() {
        for ca in Ca::ALL {
            for truncated in [false, true] {
                let p = Prefix::new("unparsed");
                let l = layout(&p, false);
                let store = Recording::default();
                first_start(&store, &l, NOW).await.unwrap();
                let cert = tls_file(&l, ca);
                let pem = read(&cert);
                let junk = if truncated {
                    &pem[..pem.len() / 2]
                } else {
                    &[][..]
                };
                std::fs::write(&cert, junk).unwrap();
                let before = snapshot(&p.0);
                store.clear_calls();

                for e in [
                    first_start(&store, &l, NOW + 60).await.unwrap_err(),
                    renew(&store, &l, NOW + 60).await.unwrap_err(),
                ] {
                    let case = format!("{ca:?} truncated={truncated}: {e}");
                    assert!(e.contains(&cert.display().to_string()), "{case}");
                    assert!(e.contains("does not hold a certificate"), "{case}");
                    for copy in public_copies(&l, ca) {
                        assert!(e.contains(&copy.display().to_string()), "{case}");
                    }
                }
                assert_eq!(store.stored(), [], "{ca:?}");
                assert_eq!(snapshot(&p.0), before, "{ca:?} truncated={truncated}");
            }
        }
    }

    #[test]
    fn a_public_copy_is_never_written_with_bytes_that_do_not_parse() {
        let p = Prefix::new("copy-guard");
        let l = layout(&p, false);
        ensure_dirs(&l).unwrap();
        let good = maknae_vault::certificate_pem(
            &maknae_crypto::ca::create_root("t", Validity::from_now(NOW, 60))
                .unwrap()
                .certificate_der,
        )
        .into_bytes();
        let e = rewrite_copies(
            &l,
            &Certificates {
                root: good.clone(),
                internal: good[..good.len() / 2].to_vec(),
                client: good,
            },
            Some(CaChoice::Maknae),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("does not hold a certificate"), "{e}");
        assert_eq!(snapshot(&p.0), BTreeMap::new());
    }

    #[tokio::test]
    async fn a_run_while_another_holds_the_lock_is_refused_and_touches_nothing() {
        let p = Prefix::new("locked");
        let l = layout(&p, false);
        installed(&l);
        let store = Recording::default();
        let opened = Cell::new(false);
        let anchor = maknae_io::open_anchor(
            &at(&l, "/etc/maknae"),
            maknae_io::AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            StrategyPref::Auto,
        )
        .unwrap();
        let held = anchor.try_lock_exclusive().unwrap();
        let before = snapshot(&p.0);
        let open = || async {
            opened.set(true);
            Ok(&store)
        };
        let e = run_first_start(0, open, &l, &read_in(l.owner), NOW)
            .await
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "another maknae first-start, maknae ca renew or maknae enroll --rotate-seal-key is running; first-start changed nothing"
        );
        let open = || async {
            opened.set(true);
            Ok(&store)
        };
        let e = run_ca_renew(0, open, &l, &read_in(l.owner), NOW)
            .await
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "another maknae first-start, maknae ca renew or maknae enroll --rotate-seal-key is running; ca renew changed nothing"
        );
        assert!(!opened.get());
        assert_eq!(snapshot(&p.0), before);

        drop(held);
        first_start(&store, &l, NOW).await.unwrap();
    }

    #[tokio::test]
    async fn the_renewal_names_the_new_end_as_a_date() {
        let p = Prefix::new("renew-date");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let summary = run_ca_renew(
            0,
            || async { Ok(&store) },
            &l,
            &read_in(l.owner),
            NOW + 4 * 31_536_000,
        )
        .await
        .unwrap();
        assert!(
            summary.starts_with(
                "renewed the internal and client issuers until 2035-12-21T04:26:40.000Z; "
            ),
            "{summary}"
        );
    }

    #[tokio::test]
    async fn a_root_key_absent_or_unusable_is_refused_before_it_is_unsealed() {
        use std::os::unix::fs::PermissionsExt;
        for loosened in [false, true] {
            let p = Prefix::new("renew-custody");
            let l = layout(&p, false);
            first_start(&Recording::default(), &l, NOW).await.unwrap();
            let cred = l.at(&ROOT.credential_path());
            if loosened {
                std::fs::write(&cred, b"ciphertext").unwrap();
                std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let before = snapshot(&p.0);

            let store = HostStore::Creds(&l);
            let e = run_ca_renew(0, || async { Ok(&store) }, &l, &read_in(l.owner), NOW + 60)
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains(&cred.display().to_string()), "{e}");
            let want = if loosened {
                "is present but unusable, and maknae does not replace it"
            } else {
                "is missing"
            };
            assert!(e.contains(want), "loosened={loosened}: {e}");
            assert!(!e.contains("systemd-creds"), "loosened={loosened}: {e}");
            assert_eq!(snapshot(&p.0), before, "loosened={loosened}");
        }
    }

    #[tokio::test]
    async fn a_key_is_added_where_none_was_and_replaced_only_on_purpose() {
        use KeyWrite::{Add, Replace};
        let p = Prefix::new("writes");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let writes = store.writes();
        assert_eq!(writes.len(), 8);
        assert!(writes.iter().all(|(_, w)| *w == Add), "{writes:?}");

        store.forget(ROOT);
        store.clear_calls();
        first_start(&store, &l, NOW + 60).await.unwrap();
        assert_eq!(
            store.writes(),
            [(INTERNAL, Replace), (CLIENT, Replace), (ROOT, Add)]
        );

        store.forget(CLIENT);
        store.clear_calls();
        first_start(&store, &l, NOW + 120).await.unwrap();
        assert_eq!(store.writes(), [(CLIENT, Add)]);

        std::fs::remove_file(l.registry_file(&Component::Proxy)).unwrap();
        store.clear_calls();
        first_start(&store, &l, NOW + 180).await.unwrap();
        assert_eq!(
            store.writes(),
            [(SealedKey::Identity(Component::Proxy), Replace)]
        );

        store.forget(SealedKey::EgressSeal);
        store.clear_calls();
        first_start(&store, &l, NOW + 240).await.unwrap();
        assert_eq!(store.writes(), [(SealedKey::EgressSeal, Add)]);
    }

    #[tokio::test]
    async fn a_rotation_replaces_the_seal_key_without_reading_either_half() {
        use std::os::unix::fs::PermissionsExt;
        let p = Prefix::new("rotate");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let seal_pub = l.at(Path::new(maknae_vault::seal_pub_path(l.home)));
        std::fs::write(&seal_pub, "not a key\n").unwrap();
        std::fs::set_permissions(&seal_pub, std::fs::Permissions::from_mode(0o664)).unwrap();
        let old = store.key(SealedKey::EgressSeal);
        store.clear_calls();
        let published = seal_pub.clone();
        *store.probe.borrow_mut() = Some(Box::new(move |_| published.exists()));

        let placed = crate::enroll::seal_key_on_enroll(&store, &l, true, Locale::EnUs)
            .await
            .unwrap();
        assert!(placed);
        assert_eq!(
            *store.probed.borrow(),
            [(SealedKey::EgressSeal, false)],
            "the old public half is retracted before the new key is stored"
        );
        assert_eq!(
            *store.calls.borrow(),
            [Call::Store(SealedKey::EgressSeal, KeyWrite::Replace)]
        );
        let new = store.key(SealedKey::EgressSeal).unwrap();
        assert_ne!(Some(&new), old.as_ref());
        assert_eq!(
            read(&seal_pub),
            maknae_seal::SealPrivateKey::from_bytes(&new)
                .unwrap()
                .public_key()
                .as_bytes()
        );
    }

    /// Panics on a read after the end of input was reported.
    struct EndsOnce<R> {
        inner: R,
        ended: bool,
    }

    impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for EndsOnce<R> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            assert!(!self.ended, "read again after the end of input");
            let before = buf.filled().len();
            let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(polled, std::task::Poll::Ready(Ok(()))) && buf.filled().len() == before {
                self.ended = true;
            }
            polled
        }
    }

    #[tokio::test]
    async fn an_unsealed_key_is_read_whole_across_reads_and_refused_past_its_bound() {
        use tokio::io::AsyncReadExt as _;
        let path = Path::new("/etc/maknae/private/k.cred");
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(2 * MAX_KEY_BYTES).collect();
        let split = |len: usize| {
            let b = &bytes[..len];
            let (a, rest) = b.split_at(len / 3);
            let (m, z) = rest.split_at(rest.len() / 2);
            EndsOnce {
                inner: a.chain(m).chain(z),
                ended: false,
            }
        };
        for len in [0, 1, MAX_KEY_BYTES - 1, MAX_KEY_BYTES] {
            let got = read_bounded(split(len), path).await.unwrap();
            assert_eq!(*got, bytes[..len], "{len}");
            assert_eq!(got.capacity(), MAX_KEY_BYTES + 1, "{len}");
        }
        for len in [MAX_KEY_BYTES + 1, 2 * MAX_KEY_BYTES] {
            let e = read_bounded(split(len), path)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("/etc/maknae/private/k.cred holds more than 3168 bytes"),
                "{len}: {e}"
            );
        }
    }

    #[tokio::test]
    async fn enroll_replaces_the_seal_key_only_when_asked_to_rotate_it() {
        let p = Prefix::new("enroll-seal");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let seal_pub = l.at(Path::new(maknae_vault::seal_pub_path(l.home)));
        std::fs::remove_file(&seal_pub).unwrap();
        store.forget(SealedKey::EgressSeal);
        store.clear_calls();

        let kept = crate::enroll::seal_key_on_enroll(&store, &l, false, Locale::EnUs).await;
        assert!(!kept.unwrap());
        assert_eq!(*store.calls.borrow(), []);
        assert!(!seal_pub.exists());

        let held = lock(&l, "").unwrap();
        let refused = crate::enroll::seal_key_on_enroll(&store, &l, true, Locale::EnUs).await;
        assert_eq!(
            refused.unwrap_err().to_string(),
            "another maknae first-start, maknae ca renew or maknae enroll --rotate-seal-key is running; the sealing key was not replaced; run enroll again once it has finished"
        );
        assert_eq!(*store.calls.borrow(), []);
        drop(held);

        let rotated = crate::enroll::seal_key_on_enroll(&store, &l, true, Locale::EnUs).await;
        assert!(rotated.unwrap());
        assert_eq!(
            *store.calls.borrow(),
            [Call::Store(SealedKey::EgressSeal, KeyWrite::Replace)]
        );
        assert!(seal_pub.exists());
    }

    #[tokio::test]
    async fn the_directory_of_the_public_copies_is_set_again_while_its_seal_key_is_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let p = Prefix::new("public-dir");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let dir = l.at(maknae_vault::public_home_dir(l.home));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        store.clear_calls();

        first_start(&store, &l, NOW + 60).await.unwrap();
        assert_eq!(store.stored(), []);
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755);
    }

    const SHIPPED_COPY: &str = include_str!("../../../packaging/common/external.yaml");
    const OUTSIDE_ANCHOR: &str = "/etc/maknae/tls/internal-issuing-ca.crt";
    const VAULT_INSIDE: &str = "tls:
  internal:
    ca: vault
    profile: fips1403
    refuse_256_bit_curves: false
    issuing_ca_file: /etc/maknae/tls/internal-issuing-ca.crt
    vault:
      url: https://vault.example:8200
      ca_file: /etc/maknae/tls/vault-ca.crt
      auth:
        type: approle
        mount: maknae-approle
        role_id: sentinel-role-912
      pki_mount: maknae-pki-int
      pki_role: maknae-plane
";

    fn configure(l: &Layout<'_>, yaml: &str) {
        use std::os::unix::fs::PermissionsExt;
        installed(l);
        let file = at(l, "/etc/maknae/maknae.yaml");
        std::fs::write(&file, yaml).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    fn tls_of(yaml: &str) -> TlsConfig {
        let doc = maknae_config::load_str(yaml).unwrap();
        let section = match &doc {
            maknae_config::Value::Map(m) => m.iter().find(|(k, _)| k == "tls").map(|(_, v)| v),
            _ => None,
        };
        maknae_vault::tls_from_section(section, Path::new("/etc/maknae")).unwrap()
    }

    fn place_outside_anchor(l: &Layout<'_>, contents: &[u8]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = at(l, OUTSIDE_ANCHOR);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        path
    }

    fn outside_ca() -> Vec<u8> {
        maknae_vault::certificate_pem(
            &maknae_crypto::ca::create_root("Site Issuing CA", Validity::from_now(NOW, 86_400))
                .unwrap()
                .certificate_der,
        )
        .into_bytes()
    }

    fn the_copy(l: &Layout<'_>) -> PathBuf {
        at(l, maknae_vault::HOST_EXTERNAL_PATH)
    }

    fn marker_of(l: &Layout<'_>) -> maknae_config::PostureMarker {
        let text = String::from_utf8(read(&at(l, "/etc/maknae/private/posture.yaml"))).unwrap();
        maknae_config::PostureMarker::from_value(&maknae_config::load_str(&text).unwrap()).unwrap()
    }

    const PROFILE_CHILD_ENV: &str = "MAKNAE_TEST_PROFILE_CHILD";

    /// Runs the test `name` in a process of its own: the installed profile is the process's.
    fn alone(name: &str) {
        let name = name.split_once("::").map_or(name, |(_, rest)| rest);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1"])
            .env(PROFILE_CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[tokio::test]
    async fn first_start_writes_the_copy_from_the_tls_section() {
        if std::env::var_os(PROFILE_CHILD_ENV).is_none() {
            let name = concat!(
                module_path!(),
                "::first_start_writes_the_copy_from_the_tls_section"
            );
            return alone(name);
        }
        let yaml = "tls:\n  internal:\n    profile: fips1403\n    refuse_256_bit_curves: false\n  external:\n    profile: fips1403\n    refuse_256_bit_curves: true\n";
        let p = Prefix::new("copy");
        let l = layout(&p, false);
        configure(&l, yaml);
        first_start(&Recording::default(), &l, NOW).await.unwrap();
        let written = String::from_utf8(read(&the_copy(&l))).unwrap();
        assert_eq!(written, maknae_vault::render_settings(&tls_of(yaml)));
        assert_eq!(
            maknae_vault::settings_from_document(&maknae_config::load_str(&written).unwrap()),
            Ok(maknae_vault::settings_of(&tls_of(yaml)))
        );
        assert_ne!(written, SHIPPED_COPY);
        assert_eq!(
            std::fs::metadata(the_copy(&l)).unwrap().mode() & 0o777,
            0o644
        );
    }

    #[tokio::test]
    async fn the_copy_of_a_vault_side_holds_no_role_id() {
        let p = Prefix::new("copy-vault");
        let l = layout(&p, false);
        configure(&l, VAULT_INSIDE);
        place_outside_anchor(&l, &outside_ca());
        first_start(&Recording::default(), &l, NOW).await.unwrap();
        assert_eq!(
            String::from_utf8(read(&the_copy(&l))).unwrap(),
            maknae_vault::render_settings(&tls_of(VAULT_INSIDE))
        );
        assert!(!String::from_utf8(read(&the_copy(&l)))
            .unwrap()
            .contains("sentinel-role-912"));
    }

    #[tokio::test]
    async fn with_no_tls_section_the_copy_is_the_shipped_default() {
        let p = Prefix::new("copy-default");
        let l = layout(&p, false);
        configure(&l, "core:\n  deployment_id: dev-01\n");
        first_start(&Recording::default(), &l, NOW).await.unwrap();
        assert_eq!(read(&the_copy(&l)), SHIPPED_COPY.as_bytes());
        let TlsSource::Read(tls) = configured(&l).unwrap() else {
            panic!("the configuration was not read")
        };
        assert_eq!(*tls, TlsConfig::default());
    }

    #[tokio::test]
    async fn a_hand_edited_copy_is_written_over() {
        use std::os::unix::fs::PermissionsExt;
        for how in [
            "does not parse",
            "old shape",
            "empty",
            "another profile",
            "writable by all",
            "a second link",
            "a link elsewhere",
        ] {
            let p = Prefix::new("copy-edited");
            let l = layout(&p, false);
            let store = Recording::default();
            first_start(&store, &l, NOW).await.unwrap();
            let copy = the_copy(&l);
            let elsewhere = p.0.join("elsewhere.yaml");
            std::fs::write(&elsewhere, "someone else's").unwrap();
            match how {
                "does not parse" => std::fs::write(&copy, "tls: [internal\n").unwrap(),
                "old shape" => std::fs::write(
                    &copy,
                    "external:\n  profile: preferred\n  refuse_256_bit_curves: false\n",
                )
                .unwrap(),
                "empty" => std::fs::write(&copy, "").unwrap(),
                "another profile" => std::fs::write(
                    &copy,
                    SHIPPED_COPY.replace("profile: cnsa2", "profile: preferred"),
                )
                .unwrap(),
                "writable by all" => {
                    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o666)).unwrap()
                }
                "a second link" => {
                    std::fs::remove_file(&elsewhere).unwrap();
                    std::fs::hard_link(&copy, &elsewhere).unwrap();
                    std::fs::write(&copy, "edited through a second name").unwrap();
                }
                _ => {
                    std::fs::remove_file(&copy).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, &copy).unwrap();
                }
            }
            let kept = read(&elsewhere);
            let inode = std::fs::symlink_metadata(&copy).unwrap().ino();

            first_start(&store, &l, NOW + 60)
                .await
                .unwrap_or_else(|e| panic!("{how}: {e}"));
            let m = std::fs::symlink_metadata(&copy).unwrap();
            assert!(m.file_type().is_file(), "{how}");
            assert_eq!(read(&copy), SHIPPED_COPY.as_bytes(), "{how}");
            assert_eq!((m.mode() & 0o777, m.nlink()), (0o644, 1), "{how}");
            assert_ne!(m.ino(), inode, "{how}: replaced by a rename");
            assert_eq!(read(&elsewhere), kept, "{how}");
        }
    }

    #[tokio::test]
    async fn the_anchor_copies_hold_the_configured_issuing_ca() {
        for macos in [false, true] {
            let p = Prefix::new("anchor");
            let l = layout(&p, macos);
            let store = if macos {
                Recording::keychain()
            } else {
                Recording::default()
            };
            configure(&l, VAULT_INSIDE);
            let outside = outside_ca();
            place_outside_anchor(&l, &outside);
            first_start(&store, &l, NOW).await.unwrap();

            let anchor = maknae_vault::certificate_der_from_pem(&outside).unwrap();
            let copies = public_copies(&l, Ca::Internal);
            assert_eq!(copies.len(), 4);
            for copy in &copies {
                assert_eq!(der(copy), anchor, "macos {macos}: {}", copy.display());
            }
            let issuer = der(&tls_file(&l, Ca::Internal));
            assert_ne!(issuer, anchor);
            Issuer::load(&issuer, &store.key(INTERNAL).unwrap())
                .expect("Maknae's own issuer is made whichever CA is chosen");
            for ca in [Ca::Root, Ca::Client] {
                for copy in public_copies(&l, ca) {
                    assert_eq!(read(&copy), read(&tls_file(&l, ca)), "{}", copy.display());
                }
            }
            let before = snapshot(&p.0);
            first_start(&store, &l, NOW + 60).await.unwrap();
            assert_eq!(snapshot(&p.0), before, "macos {macos}: a second run");
        }
    }

    #[tokio::test]
    async fn with_maknaes_own_ca_they_hold_the_internal_issuer() {
        let p = Prefix::new("anchor-own");
        let l = layout(&p, false);
        let store = Recording::default();
        configure(&l, VAULT_INSIDE);
        place_outside_anchor(&l, &outside_ca());
        first_start(&store, &l, NOW).await.unwrap();
        let tls_copy = at(&l, "/etc/maknae/tls/maknae-int-ca.crt");
        let inode = std::fs::metadata(&tls_copy).unwrap().ino();

        for yaml in [
            "tls:\n  internal:\n    ca: maknae\n    issuing_ca_file: /etc/maknae/tls/internal-issuing-ca.crt\n",
            "core:\n  deployment_id: dev-01\n",
        ] {
            configure(&l, yaml);
            first_start(&store, &l, NOW + 60).await.unwrap();
            let issuer = read(&tls_file(&l, Ca::Internal));
            for copy in public_copies(&l, Ca::Internal) {
                assert_eq!(read(&copy), issuer, "{yaml}: {}", copy.display());
            }
            assert_eq!(read(&the_copy(&l)), SHIPPED_COPY.as_bytes(), "{yaml}");
        }
        assert_eq!(std::fs::metadata(&tls_copy).unwrap().ino(), inode);
        let leaf = leaf_under(
            &der(&tls_file(&l, Ca::Internal)),
            &store.key(INTERNAL).unwrap(),
            NOW + 60,
        );
        assert!(verifies(&der(&tls_copy), &leaf, NOW + 60));
    }

    #[tokio::test]
    async fn a_configuration_that_is_refused_stops_first_start_before_it_writes() {
        for (case, yaml, names) in [
            (
                "an unknown key",
                "tls:\n  internal:\n    sentinel_key: 1\n",
                "tls.internal.sentinel_key",
            ),
            (
                "a missing anchor key",
                "tls:\n  internal:\n    ca: vault\n",
                "tls.internal.issuing_ca_file",
            ),
            (
                "an external cnsa2",
                "tls:\n  external:\n    profile: cnsa2\n",
                "tls.external.profile",
            ),
        ] {
            for bare in [true, false] {
                let case = format!("{case}, bare {bare}");
                let p = Prefix::new("refused");
                let l = layout(&p, false);
                let store = Recording::default();
                if !bare {
                    first_start(&store, &l, NOW).await.unwrap();
                    store.forget(CLIENT);
                    std::fs::write(the_copy(&l), "hand edited").unwrap();
                }
                configure(&l, yaml);
                let before = snapshot(&p.0);
                store.clear_calls();

                for e in [
                    first_start(&store, &l, NOW + 60).await.unwrap_err(),
                    renew(&store, &l, NOW + 60).await.unwrap_err(),
                ] {
                    assert!(e.contains(names), "{case}: {e}");
                    assert!(e.ends_with("; nothing was written"), "{case}: {e}");
                }
                assert_eq!(*store.calls.borrow(), [], "{case}");
                assert_eq!(snapshot(&p.0), before, "{case}");
            }
        }
    }

    const UNREADABLE: [(&str, &str); 2] = [
        ("a file that does not parse", "tls: [internal\n"),
        ("writable by its group", "core:\n  deployment_id: dev-01\n"),
    ];

    fn break_configuration(l: &Layout<'_>, case: &str, yaml: &str) {
        use std::os::unix::fs::PermissionsExt;
        configure(l, yaml);
        if case.starts_with("writable") {
            std::fs::set_permissions(
                at(l, "/etc/maknae/maknae.yaml"),
                std::fs::Permissions::from_mode(0o660),
            )
            .unwrap();
        }
    }

    #[tokio::test]
    async fn a_configuration_that_cannot_be_read_keeps_the_settings_last_applied() {
        for ((case, yaml), macos) in UNREADABLE
            .into_iter()
            .flat_map(|c| [false, true].map(|macos| (c, macos)))
        {
            let case = format!("{case}, macos {macos}");
            let p = Prefix::new("kept");
            let l = layout(&p, macos);
            let store = if macos {
                Recording::keychain()
            } else {
                Recording::default()
            };
            configure(&l, VAULT_INSIDE);
            place_outside_anchor(&l, &outside_ca());
            first_start(&store, &l, NOW).await.unwrap();
            let kept: Vec<PathBuf> = public_copies(&l, Ca::Internal)
                .into_iter()
                .chain([the_copy(&l), at(&l, "/etc/maknae/private/posture.yaml")])
                .collect();
            let files = |paths: &[PathBuf]| -> Vec<(Vec<u8>, u64)> {
                paths
                    .iter()
                    .map(|f| (read(f), std::fs::metadata(f).unwrap().ino()))
                    .collect()
            };
            let before = files(&kept);
            let client = read(&tls_file(&l, Ca::Client));
            store.forget(CLIENT);
            break_configuration(&l, &case, yaml);

            let e = first_start_raw(&store, &l, NOW + 60).await.unwrap_err();
            let Error::Kept { summary, .. } = &e else {
                panic!("{case}: {e}");
            };
            let message = e.to_string();
            assert!(
                message.starts_with("/etc/maknae/maknae.yaml and its config.d cannot be read: "),
                "{case}: {message}"
            );
            assert!(
                message.ends_with("; the TLS settings and the internal side's issuing CA last applied stay as they are; correct the file, then run `sudo maknae first-start`"),
                "{case}: {message}"
            );
            assert_eq!(files(&kept), before, "{case}");
            let made = read(&tls_file(&l, Ca::Client));
            assert_ne!(made, client, "{case}: the client issuer is made again");
            for copy in public_copies(&l, Ca::Client) {
                assert_eq!(read(&copy), made, "{case}: {}", copy.display());
                assert!(
                    summary.contains(&format!("wrote {}", copy.display())),
                    "{case}: {summary}"
                );
            }
            assert_eq!(
                exit(Err(e)),
                ExitCode::from(10),
                "{case}: the unit's SuccessExitStatus="
            );

            let before = snapshot(&p.0);
            store.clear_calls();
            let e = renew(&store, &l, NOW + 120).await.unwrap_err();
            assert!(
                e.starts_with("/etc/maknae/maknae.yaml and its config.d cannot be read: "),
                "{case}: {e}"
            );
            assert!(e.ends_with("; nothing was written"), "{case}: {e}");
            assert_eq!(*store.calls.borrow(), [], "{case}");
            assert_eq!(snapshot(&p.0), before, "{case}");
        }
    }

    #[tokio::test]
    async fn a_configuration_that_cannot_be_read_makes_no_new_root_or_internal_issuer() {
        for ((case, yaml), macos, gone) in UNREADABLE.into_iter().flat_map(|c| {
            [false, true]
                .into_iter()
                .flat_map(move |macos| [Ca::Root, Ca::Internal].map(|ca| (c, macos, ca)))
        }) {
            let case = format!("{case}, macos {macos}, {gone:?} key gone");
            let p = Prefix::new("kept-new-ca");
            let l = layout(&p, macos);
            let store = if macos {
                Recording::keychain()
            } else {
                Recording::default()
            };
            first_start(&store, &l, NOW).await.unwrap();
            store.forget(SealedKey::Ca(gone));
            break_configuration(&l, &case, yaml);
            let before = snapshot(&p.0);
            store.clear_calls();

            let e = first_start_raw(&store, &l, NOW + 60).await.unwrap_err();
            let message = e.to_string();
            assert!(
                message.starts_with(&format!(
                    "{} is missing, so first start would make a new {}; /etc/maknae/maknae.yaml and its config.d cannot be read: ",
                    l.describe(&SealedKey::Ca(gone)),
                    common_name(gone)
                )),
                "{case}: {message}"
            );
            assert!(
                message.ends_with("; it must be readable before a new one is made, because the copies of the internal side's issuing CA are kept; nothing was written"),
                "{case}: {message}"
            );
            assert_eq!(exit(Err(e)), ExitCode::FAILURE, "{case}");
            assert_eq!(store.stored(), [], "{case}");
            assert_eq!(store.loaded(), [], "{case}");
            assert_eq!(snapshot(&p.0), before, "{case}");
        }
    }

    struct Own(Uid, Gid);

    impl OwnerResolver for Own {
        fn resolve(&self, _: Owner) -> Result<(Option<Uid>, Option<Gid>), EnrollError> {
            Ok((Some(self.0), Some(self.1)))
        }
    }

    #[tokio::test]
    async fn a_file_with_the_right_bytes_and_the_wrong_mode_is_written_again() {
        use std::os::unix::fs::PermissionsExt;
        let (uid, gid) = (nix::unistd::geteuid(), nix::unistd::getegid());
        for case in ["mode"] {
            let p = Prefix::new("metadata");
            let own = Own(uid, gid);
            let l = Layout {
                resolver: &own,
                ..layout(&p, false)
            };
            let store = Recording::default();
            first_start(&store, &l, NOW).await.unwrap();
            let copies = [
                the_copy(&l),
                at(&l, "/etc/maknae/egress/maknae-int-ca.crt"),
                at(&l, "/etc/maknae/proxy/maknae-int-ca.crt"),
                at(&l, "/etc/maknae/tls/maknae-int-ca.crt"),
                at(&l, "/etc/pki/maknae/maknae-int-ca.crt"),
            ];
            let marker = at(&l, "/etc/maknae/private/posture.yaml");
            let mode = |f: &Path| std::fs::metadata(f).unwrap().mode() & 0o7777;
            let modes: Vec<u32> = copies.iter().chain([&marker]).map(|f| mode(f)).collect();
            for f in copies.iter().chain([&marker]) {
                std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
            }

            let summary = first_start_raw(&store, &l, NOW + 60).await.unwrap();
            for (f, want) in copies.iter().chain([&marker]).zip(&modes) {
                let m = std::fs::metadata(f).unwrap();
                assert_eq!(
                    (m.mode() & 0o7777, m.gid()),
                    (*want, gid.as_raw()),
                    "{case}: {}",
                    f.display()
                );
            }
            for f in &copies {
                assert!(
                    summary.contains(&format!("wrote {}", f.display())),
                    "{case}: {summary}"
                );
            }
        }
    }

    #[test]
    fn a_file_differs_from_its_row_by_its_mode_owner_or_group() {
        let row = Artifact {
            path: PathBuf::from("/etc/maknae/egress/maknae-int-ca.crt"),
            owner: Owner::RootMaknaeEgressGroup,
            mode: 0o640,
            content: ContentKind::EgressIntCaCopy,
        };
        let ids = (Some(Uid::from_raw(0)), Some(Gid::from_raw(70)));
        assert!(!differs_from_row(0o640, 0, 70, &row, ids));
        assert!(differs_from_row(0o600, 0, 70, &row, ids));
        assert!(differs_from_row(0o644, 0, 70, &row, ids));
        assert!(differs_from_row(0o4640, 0, 70, &row, ids));
        assert!(differs_from_row(0o640, 501, 70, &row, ids));
        assert!(differs_from_row(0o640, 0, 0, &row, ids));
        assert!(!differs_from_row(0o640, 501, 20, &row, (None, None)));
        assert!(differs_from_row(0o600, 501, 20, &row, (None, None)));
    }

    #[tokio::test]
    async fn a_missing_configuration_keeps_what_is_in_place_and_refuses_otherwise() {
        let p = Prefix::new("absent-kept");
        let l = layout(&p, false);
        let store = Recording::default();
        configure(&l, VAULT_INSIDE);
        place_outside_anchor(&l, &outside_ca());
        first_start(&store, &l, NOW).await.unwrap();
        let kept: Vec<PathBuf> = public_copies(&l, Ca::Internal)
            .into_iter()
            .chain([the_copy(&l), at(&l, "/etc/maknae/private/posture.yaml")])
            .collect();
        let before: Vec<Vec<u8>> = kept.iter().map(|f| read(f)).collect();
        let file = at(&l, "/etc/maknae/maknae.yaml");
        std::fs::remove_file(&file).unwrap();

        let e = first_start_raw(&store, &l, NOW + 60).await.unwrap_err();
        assert!(matches!(e, Error::Kept { .. }), "{e}");
        let message = e.to_string();
        assert!(
            message.starts_with("/etc/maknae/maknae.yaml and its config.d cannot be read: "),
            "{message}"
        );
        assert_eq!(kept.iter().map(|f| read(f)).collect::<Vec<_>>(), before);
        assert_eq!(exit(Err(e)), ExitCode::from(10));
        let e = renew(&store, &l, NOW + 120).await.unwrap_err();
        assert!(e.ends_with("; nothing was written"), "{e}");

        for gone in [
            maknae_vault::HOST_EXTERNAL_PATH,
            "/etc/maknae/tls/maknae-int-ca.crt",
            "/etc/maknae/private/posture.yaml",
        ] {
            let p = Prefix::new("absent-vault");
            let l = layout(&p, false);
            let store = Recording::default();
            configure(&l, VAULT_INSIDE);
            place_outside_anchor(&l, &outside_ca());
            first_start(&store, &l, NOW).await.unwrap();
            std::fs::remove_file(at(&l, "/etc/maknae/maknae.yaml")).unwrap();
            std::fs::remove_file(at(&l, gone)).unwrap();
            let before = snapshot(&p.0);
            store.clear_calls();
            let e = first_start_raw(&store, &l, NOW + 60).await.unwrap_err();
            assert!(matches!(e, Error::Refused(_)), "{gone}: {e}");
            assert_eq!(
                e.to_string(),
                format!(
                    "/etc/maknae/maknae.yaml and its config.d cannot be read: config file not found: {}; {} is missing, and first start writes it only from the tls section; nothing was written",
                    at(&l, "/etc/maknae/maknae.yaml").display(),
                    at(&l, gone).display()
                ),
                "{gone}"
            );
            assert_eq!(exit(Err(e)), ExitCode::FAILURE, "{gone}");
            assert_eq!(snapshot(&p.0), before, "{gone}");
            assert_eq!(store.stored(), [], "{gone}");
        }

        let p = Prefix::new("absent-new");
        let l = layout(&p, false);
        let store = Recording::default();
        installed(&l);
        std::fs::remove_file(at(&l, "/etc/maknae/maknae.yaml")).unwrap();
        let before = snapshot(&p.0);
        let e = first_start_raw(&store, &l, NOW).await.unwrap_err();
        assert!(matches!(e, Error::Refused(_)), "{e}");
        assert!(e.to_string().ends_with("; nothing was written"), "{e}");
        assert_eq!(snapshot(&p.0), before);
        assert_eq!(store.stored(), []);
    }

    const CERT_MANAGER: &str = "    ca: cert_manager\n    issuing_ca_file: /etc/maknae/tls/side-issuing-ca.crt\n    cert_manager:\n      url: https://kubernetes.default.svc\n      ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt\n      namespace: maknae\n      auth:\n        type: service_account\n        token_file: /var/run/secrets/kubernetes.io/serviceaccount/token\n      issuer:\n        name: site-issuer\n        kind: ClusterIssuer\n        group: cert-manager.io\n";

    #[tokio::test]
    async fn cert_manager_on_either_side_is_refused_before_anything_is_written() {
        for side in ["internal", "external"] {
            for bare in [true, false] {
                let case = format!("{side}, bare {bare}");
                let p = Prefix::new("cert-manager");
                let l = layout(&p, false);
                let store = Recording::default();
                if !bare {
                    first_start(&store, &l, NOW).await.unwrap();
                    store.forget(CLIENT);
                }
                configure(&l, &format!("tls:\n  {side}:\n{CERT_MANAGER}"));
                let before = snapshot(&p.0);
                store.clear_calls();
                for e in [
                    first_start(&store, &l, NOW + 60).await.unwrap_err(),
                    renew(&store, &l, NOW + 60).await.unwrap_err(),
                ] {
                    assert_eq!(
                        e,
                        format!(
                            "tls.{side}.ca: cert_manager is not supported yet; nothing was written"
                        ),
                        "{case}"
                    );
                }
                assert_eq!(*store.calls.borrow(), [], "{case}");
                assert_eq!(snapshot(&p.0), before, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn an_issuing_ca_file_that_first_start_writes_is_refused() {
        for named in [
            "/etc/maknae/tls/maknae-int-ca.crt",
            "/etc/maknae/tls/maknae-internal-issuer.crt",
            "/etc/maknae/egress/maknae-int-ca.crt",
            "/etc/maknae/site/maknae-int-ca.crt",
        ] {
            let p = Prefix::new("own-output");
            let l = layout(&p, false);
            let store = Recording::default();
            first_start(&store, &l, NOW).await.unwrap();
            std::os::unix::fs::symlink(at(&l, "/etc/maknae/tls"), at(&l, "/etc/maknae/site"))
                .unwrap();
            configure(&l, &VAULT_INSIDE.replace(OUTSIDE_ANCHOR, named));
            let before = snapshot(&p.0);
            store.clear_calls();
            for e in [
                first_start(&store, &l, NOW + 60).await.unwrap_err(),
                renew(&store, &l, NOW + 60).await.unwrap_err(),
            ] {
                assert!(
                    e.starts_with(&format!(
                        "tls.internal.issuing_ca_file {}: ",
                        at(&l, named).display()
                    )),
                    "{named}: {e}"
                );
                assert!(
                    e.ends_with(" is a file first start writes; nothing was written"),
                    "{named}: {e}"
                );
            }
            assert_eq!(*store.calls.borrow(), [], "{named}");
            assert_eq!(snapshot(&p.0), before, "{named}");
        }
    }

    #[tokio::test]
    async fn under_another_ca_a_damaged_internal_issuer_offers_no_copy_as_good() {
        for (outside, ca, offered) in [
            (true, Ca::Internal, false),
            (true, Ca::Client, true),
            (false, Ca::Internal, true),
        ] {
            let case = format!("outside {outside}, {ca:?}");
            let p = Prefix::new("damaged-outside");
            let l = layout(&p, false);
            let store = Recording::default();
            if outside {
                configure(&l, VAULT_INSIDE);
                place_outside_anchor(&l, &outside_ca());
            }
            first_start(&store, &l, NOW).await.unwrap();
            std::fs::write(tls_file(&l, ca), "not a certificate\n").unwrap();
            for e in [
                first_start(&store, &l, NOW + 60).await.unwrap_err(),
                renew(&store, &l, NOW + 60).await.unwrap_err(),
            ] {
                assert!(e.contains("does not hold a certificate"), "{case}: {e}");
                assert_eq!(
                    e.contains("a good copy may still be at"),
                    offered,
                    "{case}: {e}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_configuration_is_read_under_the_lock() {
        let p = Prefix::new("read-locked");
        let l = layout(&p, false);
        configure(&l, "tls: [internal\n");
        let anchor = maknae_io::open_anchor(
            &at(&l, "/etc/maknae"),
            maknae_io::AnchorRequired {
                owner: None,
                mode_mask: None,
            },
            StrategyPref::Auto,
        )
        .unwrap();
        let _held = anchor.try_lock_exclusive().unwrap();
        let store = Recording::default();
        let e = first_start_raw(&store, &l, NOW)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("another maknae first-start"), "{e}");
        let e = renew(&store, &l, NOW).await.unwrap_err();
        assert!(e.starts_with("another maknae first-start"), "{e}");
    }

    #[tokio::test]
    async fn a_tls_section_from_config_d_is_refused_by_the_file_it_came_from() {
        use std::os::unix::fs::PermissionsExt;
        let p = Prefix::new("config-d");
        let l = layout(&p, false);
        installed(&l);
        let dir = at(&l, "/etc/maknae/config.d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let member = dir.join("50-tls.yaml");
        std::fs::write(&member, "tls:\n  internal:\n    sentinel_key: 1\n").unwrap();
        std::fs::set_permissions(&member, std::fs::Permissions::from_mode(0o640)).unwrap();
        let e = first_start(&Recording::default(), &l, NOW)
            .await
            .unwrap_err();
        assert!(e.starts_with("the tls section of "), "{e}");
        assert!(
            e.contains("config.d/50-tls.yaml was refused: tls.internal.sentinel_key"),
            "{e}"
        );
    }

    #[test]
    fn the_settings_kept_exit_is_no_other_exit_of_first_start() {
        let code = ExitCode::from(SETTINGS_KEPT_EXIT);
        assert_ne!(code, ExitCode::SUCCESS);
        assert_ne!(code, ExitCode::FAILURE);
        assert_eq!(exit(Err(Error::Refused("x".into()))), ExitCode::FAILURE);
    }

    #[tokio::test]
    async fn a_configuration_that_cannot_be_read_with_nothing_to_keep_is_refused() {
        let wanted = [
            maknae_vault::HOST_EXTERNAL_PATH,
            "/etc/maknae/tls/maknae-int-ca.crt",
            "/etc/maknae/private/posture.yaml",
        ];
        for (case, yaml) in UNREADABLE {
            for gone in [None].into_iter().chain(wanted.map(Some)) {
                let case = format!("{case}, gone {gone:?}");
                let p = Prefix::new("nothing-kept");
                let l = layout(&p, false);
                let store = Recording::default();
                if let Some(gone) = gone {
                    first_start(&store, &l, NOW).await.unwrap();
                    std::fs::remove_file(at(&l, gone)).unwrap();
                    store.forget(CLIENT);
                }
                break_configuration(&l, &case, yaml);
                let before = snapshot(&p.0);
                store.clear_calls();

                let e = first_start(&store, &l, NOW + 60).await.unwrap_err();
                assert!(
                    e.starts_with("/etc/maknae/maknae.yaml and its config.d cannot be read: "),
                    "{case}: {e}"
                );
                let missing = at(&l, gone.unwrap_or(wanted[0]));
                assert!(
                    e.ends_with(&format!(
                        "; {} is missing, and first start writes it only from the tls section; nothing was written",
                        missing.display()
                    )),
                    "{case}: {e}"
                );
                assert_eq!(*store.calls.borrow(), [], "{case}");
                assert_eq!(snapshot(&p.0), before, "{case}");
            }
        }
    }

    const OUTSIDE_EXTERNAL: &str = "/etc/maknae/tls/external-issuing-ca.crt";

    fn vault_on_both_sides(external: &str) -> String {
        let vault = VAULT_INSIDE
            .split_once("    vault:\n")
            .map(|(_, block)| block)
            .unwrap();
        format!(
            "{VAULT_INSIDE}  external:\n    ca: vault\n    issuing_ca_file: {external}\n    vault:\n{vault}"
        )
    }

    fn place_at(l: &Layout<'_>, path: &str, contents: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        let path = at(l, path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    #[tokio::test]
    async fn the_external_issuing_ca_file_is_checked_before_anything_is_written() {
        use std::os::unix::fs::PermissionsExt;
        for case in ["missing", "not a certificate", "writable by its group"] {
            let p = Prefix::new("external-file");
            let l = layout(&p, false);
            let store = Recording::default();
            configure(&l, &vault_on_both_sides(OUTSIDE_EXTERNAL));
            place_outside_anchor(&l, &outside_ca());
            match case {
                "missing" => {}
                "not a certificate" => place_at(&l, OUTSIDE_EXTERNAL, b"not a pem\n"),
                _ => {
                    place_at(&l, OUTSIDE_EXTERNAL, &outside_ca());
                    std::fs::set_permissions(
                        at(&l, OUTSIDE_EXTERNAL),
                        std::fs::Permissions::from_mode(0o660),
                    )
                    .unwrap();
                }
            }
            let before = snapshot(&p.0);
            let e = first_start(&store, &l, NOW).await.unwrap_err();
            assert!(
                e.starts_with(&format!(
                    "tls.external.issuing_ca_file {}: ",
                    at(&l, OUTSIDE_EXTERNAL).display()
                )) && e.ends_with("; nothing was written"),
                "{case}: {e}"
            );
            assert_eq!(*store.calls.borrow(), [], "{case}");
            assert_eq!(snapshot(&p.0), before, "{case}");
        }
        let p = Prefix::new("external-file-good");
        let l = layout(&p, false);
        configure(&l, &vault_on_both_sides(OUTSIDE_EXTERNAL));
        place_outside_anchor(&l, &outside_ca());
        place_at(&l, OUTSIDE_EXTERNAL, &outside_ca());
        first_start(&Recording::default(), &l, NOW).await.unwrap();
    }

    #[tokio::test]
    async fn one_issuing_ca_on_both_sides_is_refused_before_anything_is_written() {
        let one = "tls.internal and tls.external have one issuing CA: their certificates hold the \
                   same public key; each side needs its own issuing CA; nothing was written";
        let p = Prefix::new("one-ca-outside");
        let l = layout(&p, false);
        let store = Recording::default();
        configure(&l, &vault_on_both_sides(OUTSIDE_ANCHOR));
        place_outside_anchor(&l, &outside_ca());
        let before = snapshot(&p.0);
        assert_eq!(first_start(&store, &l, NOW).await.unwrap_err(), one);
        assert_eq!(store.stored(), []);
        assert_eq!(snapshot(&p.0), before);

        let p = Prefix::new("one-ca-own");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        let own = read(&at(&l, "/etc/maknae/tls/maknae-internal-issuer.crt"));
        let external = OUTSIDE_EXTERNAL.replace("/etc/maknae/tls/", "/etc/maknae/site/");
        configure(
            &l,
            &format!(
                "tls:\n  external:\n{}",
                vault_on_both_sides(&external)
                    .split_once("  external:\n")
                    .unwrap()
                    .1
            ),
        );
        place_at(&l, &external, &own);
        let before = snapshot(&p.0);
        store.clear_calls();
        assert_eq!(first_start(&store, &l, NOW + 60).await.unwrap_err(), one);
        assert_eq!(store.stored(), []);
        assert_eq!(snapshot(&p.0), before);

        let p = Prefix::new("one-ca-client");
        let l = layout(&p, false);
        let store = Recording::default();
        first_start(&store, &l, NOW).await.unwrap();
        configure(&l, VAULT_INSIDE);
        place_outside_anchor(&l, &read(&at(&l, "/etc/maknae/tls/maknae-client-ca.crt")));
        let before = snapshot(&p.0);
        store.clear_calls();
        assert_eq!(first_start(&store, &l, NOW + 60).await.unwrap_err(), one);
        assert_eq!(store.stored(), []);
        assert_eq!(snapshot(&p.0), before);
    }

    #[tokio::test]
    async fn an_issuing_ca_file_is_owned_as_maknaed_requires_from_the_root_down() {
        use std::os::unix::fs::PermissionsExt;
        let p = Prefix::new("from-root");
        let l = layout(&p, false);
        let store = Recording::default();
        configure(&l, VAULT_INSIDE);
        place_outside_anchor(&l, &outside_ca());
        let etc = at(&l, "/etc");
        std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o775)).unwrap();
        let before = snapshot(&p.0);
        let e = first_start(&store, &l, NOW).await.unwrap_err();
        assert!(
            e.starts_with(&format!(
                "tls.internal.issuing_ca_file {}: ",
                at(&l, OUTSIDE_ANCHOR).display()
            )) && e.contains(&etc.display().to_string())
                && e.ends_with("; nothing was written"),
            "{e}"
        );
        assert_eq!(snapshot(&p.0), before);
    }

    #[tokio::test]
    async fn an_issuing_ca_file_that_is_not_one_certificate_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let outside = outside_ca();
        let two = [outside.clone(), outside_ca()].concat();
        for (case, contents) in [
            ("missing", None),
            ("empty", Some(Vec::new())),
            ("not a certificate", Some(b"not a pem\n".to_vec())),
            ("two certificates", Some(two)),
            ("cut short", Some(outside[..outside.len() / 2].to_vec())),
            ("writable by its group", Some(outside.clone())),
            ("a link", Some(outside.clone())),
            (
                "a link to a directory anyone can write",
                Some(outside.clone()),
            ),
        ] {
            for bare in [true, false] {
                let case = format!("{case}, bare {bare}");
                let p = Prefix::new("not-one");
                let l = layout(&p, false);
                let store = Recording::default();
                if !bare {
                    first_start(&store, &l, NOW).await.unwrap();
                    store.forget(CLIENT);
                }
                configure(&l, VAULT_INSIDE);
                let mut path = at(&l, OUTSIDE_ANCHOR);
                if let Some(contents) = &contents {
                    place_outside_anchor(&l, contents);
                }
                if case.starts_with("writable") {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))
                        .unwrap();
                }
                if case.starts_with("a link,") {
                    let target = at(&l, "/etc/maknae/tls/elsewhere.crt");
                    std::fs::rename(&path, &target).unwrap();
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                }
                let drop = at(&l, "/etc/maknae/drop");
                if case.starts_with("a link to") {
                    path = linked_through(&l, &path, &drop, 0o777);
                }
                let before = snapshot(&p.0);
                store.clear_calls();

                for e in [
                    first_start(&store, &l, NOW + 60).await.unwrap_err(),
                    renew(&store, &l, NOW + 60).await.unwrap_err(),
                ] {
                    assert!(
                        e.starts_with(&format!(
                            "tls.internal.issuing_ca_file {}: ",
                            path.display()
                        )),
                        "{case}: {e}"
                    );
                    assert!(e.ends_with("; nothing was written"), "{case}: {e}");
                    if case.starts_with("a link to") {
                        assert!(e.contains(&drop.display().to_string()), "{case}: {e}");
                    }
                }
                assert_eq!(*store.calls.borrow(), [], "{case}");
                assert_eq!(snapshot(&p.0), before, "{case}");
            }
        }
    }

    /// Moves the anchor at `path` into `dir`, made with `mode`, and configures it as
    /// `/etc/maknae/site/ca.crt`, where `site` is a link to `dir`.
    fn linked_through(l: &Layout<'_>, path: &Path, dir: &Path, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::rename(path, dir.join("ca.crt")).unwrap();
        std::os::unix::fs::symlink(dir, at(l, "/etc/maknae/site")).unwrap();
        configure(
            l,
            &VAULT_INSIDE.replace(OUTSIDE_ANCHOR, "/etc/maknae/site/ca.crt"),
        );
        at(l, "/etc/maknae/site/ca.crt")
    }

    #[tokio::test]
    async fn the_same_link_to_a_directory_only_root_writes_is_read() {
        let p = Prefix::new("link-kept");
        let l = layout(&p, false);
        configure(&l, VAULT_INSIDE);
        let outside = outside_ca();
        let path = place_outside_anchor(&l, &outside);
        linked_through(&l, &path, &at(&l, "/etc/maknae/kept"), 0o755);
        first_start(&Recording::default(), &l, NOW).await.unwrap();
        assert_eq!(
            der(&at(&l, "/etc/maknae/tls/maknae-int-ca.crt")),
            maknae_vault::certificate_der_from_pem(&outside).unwrap()
        );
    }

    #[tokio::test]
    async fn the_posture_marker_names_the_secret_id_when_vault_is_the_internal_ca() {
        for (macos, secret_id, issuer) in [
            (
                false,
                "/etc/maknae/private/maknaed-secret-id.cred",
                "/etc/maknae/private/maknae-internal-issuer-key.cred",
            ),
            (
                true,
                "/etc/maknae/private/maknaed-secret-id.keychain",
                "/etc/maknae/private/maknaed-issuer-key.keychain",
            ),
        ] {
            let p = Prefix::new("posture-vault");
            let l = layout(&p, macos);
            let store = if macos {
                Recording::keychain()
            } else {
                Recording::default()
            };
            configure(&l, VAULT_INSIDE);
            place_outside_anchor(&l, &outside_ca());
            first_start(&store, &l, NOW).await.unwrap();
            let mechanism = if macos {
                maknae_config::MECHANISM_KEYCHAIN
            } else {
                maknae_config::MECHANISM_TPM2
            };
            let marker = marker_of(&l);
            assert_eq!(
                (marker.mechanism.as_str(), marker.target.as_str()),
                (mechanism, secret_id),
                "macos {macos}"
            );
            let etc = Path::new("/etc/maknae");
            let read_by_maknaed = match macos {
                false => maknae_vault::daemon_sealed_credential(etc),
                true => maknae_vault::daemon_keychain_pointer(etc),
            };
            assert_eq!(Path::new(secret_id), read_by_maknaed, "macos {macos}");

            configure(&l, "core:\n  deployment_id: dev-01\n");
            first_start(&store, &l, NOW + 60).await.unwrap();
            let marker = marker_of(&l);
            assert_eq!(
                (marker.mechanism.as_str(), marker.target.as_str()),
                (mechanism, issuer),
                "macos {macos}"
            );
            assert_eq!(marker.timestamp, (NOW + 60).to_string());
        }
    }

    #[tokio::test]
    async fn ca_renew_renews_maknaes_own_issuer_and_leaves_an_outside_anchor_alone() {
        let p = Prefix::new("renew-outside");
        let l = layout(&p, false);
        let store = Recording::default();
        configure(&l, VAULT_INSIDE);
        let outside = outside_ca();
        place_outside_anchor(&l, &outside);
        first_start(&store, &l, NOW).await.unwrap();
        let later = NOW + 4 * 31_536_000;
        let old = der(&tls_file(&l, Ca::Internal));
        let anchored: BTreeMap<PathBuf, _> = public_copies(&l, Ca::Internal)
            .into_iter()
            .map(|copy| {
                let m = std::fs::metadata(&copy).unwrap();
                let at = (read(&copy), m.ino(), m.mtime(), m.mtime_nsec());
                (copy, at)
            })
            .collect();
        let settings = read(&the_copy(&l));

        renew(&store, &l, later).await.unwrap();
        let renewed = der(&tls_file(&l, Ca::Internal));
        assert_ne!(renewed, old);
        assert_eq!(not_after(&renewed), later + ISSUER_LIFETIME);
        Issuer::load(&renewed, &store.key(INTERNAL).unwrap()).unwrap();
        for (copy, was) in &anchored {
            let m = std::fs::metadata(copy).unwrap();
            assert_eq!(
                &(read(copy), m.ino(), m.mtime(), m.mtime_nsec()),
                was,
                "{}",
                copy.display()
            );
            assert_eq!(
                der(copy),
                maknae_vault::certificate_der_from_pem(&outside).unwrap()
            );
        }
        for copy in public_copies(&l, Ca::Client) {
            assert_eq!(read(&copy), read(&tls_file(&l, Ca::Client)));
        }
        assert_eq!(read(&the_copy(&l)), settings);
    }
}
