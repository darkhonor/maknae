//! `PlaneClient` — the Stage-1 orchestrator: config → AppRole auth (standing raw
//! SecretID, ADR-0018) or the user's stored `maknae login` token → CSR (`vault.plane_key`) → `pki/sign` →
//! memory-only leaf. The identity is Arc-backed
//! (cheap snapshot; key wiped on drop). The credential supervisor (`spawn_supervisor`,
//! `supervisor_run.rs`) runs on a shared handle so serving, token renewal, and leaf
//! rotation all proceed concurrently (ADR-0018 Decision 3).
use crate::agent_enroll::AgentId;
use crate::auth::{AppRoleAuth, LoginRefusal};
use crate::error::secret_error;
use crate::plane::PlaneTokenSource;
use crate::secret_io::read_daemon_secret;
use crate::secret_source::{
    resolve_daemon_secret_source, CredentialSourceKind, DaemonSecretSource,
};
use crate::{
    generate_plane_csr, load_ca_pin, peer_auth::SanRule, sign_refusal_detail,
    validate_deployment_id, validate_vault_addr, vault_config_from_document, vault_error_text,
    verify::verify_uri_san, Audience, LeafSource, Plane, PlaneSubject, VaultApi, VaultConfig,
    VaultError, WrappedSecret, VAULT_SECTION,
};
use arc_swap::ArcSwapOption;
use maknae_config::{load_config, Document, SectionSpec};
use maknae_crypto::assert_fips_provider;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rustls::sign::CertifiedKey;
use maknae_io::{MaknaeSecret, MaknaeSecretBytes};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;
use vaultrs::client::{Client, VaultClient, VaultClientSettings, VaultClientSettingsBuilder};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

struct IdentityInner {
    plane_key: PlaneKey,
    leaf_pem: String,
    key_der: MaknaeSecretBytes,
    chain_pem: Vec<String>,
}

/// A minted plane identity — cheaply cloneable (Arc), private key wiped on drop.
#[derive(Clone)]
pub struct PlaneIdentity(Arc<IdentityInner>);

impl PlaneIdentity {
    /// The signed leaf certificate (PEM).
    pub fn leaf_pem(&self) -> &str {
        &self.0.leaf_pem
    }
    /// The issuing CA chain (PEM), as returned by `pki/sign`.
    pub fn chain_pem(&self) -> &[String] {
        &self.0.chain_pem
    }
    /// The private key in DER (crate-internal only — used to build the rustls
    /// `CertifiedKey` in `tls.rs`; never handed to a caller).
    pub(crate) fn key_der(&self) -> &[u8] {
        self.0.key_der.expose()
    }
    pub(crate) fn plane_key(&self) -> PlaneKey {
        self.0.plane_key
    }
    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, VaultError> {
        let key = maknae_crypto::signature::KeyPair::from_pkcs8_der(
            maknae_crypto::admitted(),
            self.0.plane_key.into(),
            self.key_der(),
        )?;
        Ok(key.sign(msg)?)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_parts_for_test(
        plane_key: PlaneKey,
        leaf_pem: String,
        chain_pem: Vec<String>,
        key_der: MaknaeSecretBytes,
    ) -> Self {
        PlaneIdentity(Arc::new(IdentityInner {
            plane_key,
            leaf_pem,
            key_der,
            chain_pem,
        }))
    }
}

/// Detaches a listener's cert sink from its `PlaneClient` when the listener is dropped, so
/// the client can back a replacement listener afterward. Held by `PlaneListener`.
pub(crate) struct CertSinkGuard {
    cert_sink: Arc<RwLock<Option<Arc<ArcSwapOption<CertifiedKey>>>>>,
    slot: Arc<ArcSwapOption<CertifiedKey>>,
}

#[cfg(any(test, feature = "test-support"))]
impl CertSinkGuard {
    pub(crate) fn detached(slot: Arc<ArcSwapOption<CertifiedKey>>) -> Self {
        Self {
            cert_sink: Arc::new(RwLock::new(None)),
            slot,
        }
    }
}

impl Drop for CertSinkGuard {
    fn drop(&mut self) {
        let mut guard = self.cert_sink.write().expect("cert_sink lock poisoned");
        // Only detach if the registered slot is still OURS (defensive; a second active bind
        // is rejected, so it always is). Clear the slot (stop serving) then deregister so a
        // fresh bind can succeed.
        if guard
            .as_ref()
            .map(|s| Arc::ptr_eq(s, &self.slot))
            .unwrap_or(false)
        {
            self.slot.store(None);
            *guard = None;
        }
    }
}

/// Every Vault HTTP request the kernel plane makes is bounded by this — the
/// login, the renewals, the leaf signing, and the `revoke-self` at shutdown.
/// Named because the shutdown chain the shipped units wait for carries it
/// (`maknae-kernel`'s shutdown-chain test).
pub const PLANE_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The bound on [`PlaneClient::shutdown`]: the wait for the client lock (which
/// the credential supervisor may hold across one Vault request, and which is
/// bounded at `PLANE_HTTP_TIMEOUT` and then skipped) plus the `revoke-self`
/// itself under `PLANE_HTTP_TIMEOUT`. Named because the kernel's shutdown
/// chain carries it and the shipped units' stop timeouts are held to that
/// chain (#240, review round 4).
pub const PLANE_SHUTDOWN_BOUND: std::time::Duration = PLANE_HTTP_TIMEOUT.saturating_mul(2);

enum PlaneAuth {
    AppRole(Arc<AppRoleAuth>),
    AgentAppRole(Arc<AppRoleAuth>),
    UserToken(MaknaeSecret),
}

impl PlaneAuth {
    fn token_source(&self) -> PlaneTokenSource {
        match self {
            PlaneAuth::AppRole(_) | PlaneAuth::AgentAppRole(_) => PlaneTokenSource::AppRoleLogin,
            PlaneAuth::UserToken(_) => PlaneTokenSource::StoredUserLogin,
        }
    }
}

struct Signing {
    subject: PlaneSubject,
    deployment_id: String,
    pki_int_mount: String,
    plane_key: PlaneKey,
}

#[cfg(target_os = "macos")]
const AGENT_SECRET_SOURCE: CredentialSourceKind = CredentialSourceKind::Keychain;
#[cfg(not(target_os = "macos"))]
const AGENT_SECRET_SOURCE: CredentialSourceKind = CredentialSourceKind::CredentialsDirectory;

#[derive(Clone, Debug)]
pub struct AgentLogin {
    /// Holds `tls/maknae-root-ca.crt`, `tls/maknae-int-ca.crt` and `tls/vault-ca.crt`.
    pub config_dir: PathBuf,
    pub addr: String,
    pub trust_domain: String,
    pub pki_int_mount: String,
    pub plane_key: PlaneKey,
    pub approle_mount: String,
    pub role_id: String,
    pub agent: AgentId,
}

impl AgentLogin {
    /// The login an agent's enrolled client file names, with its CA pins in `config_dir`.
    pub fn from_client(
        config_dir: &Path,
        cfg: &maknae_config::AgentClientConfig,
    ) -> Result<AgentLogin, String> {
        let plane_key = PlaneKey::parse(&cfg.plane_key).ok_or_else(|| {
            format!(
                "agent.yaml: vault.plane_key {:?} is not a plane key algorithm",
                cfg.plane_key
            )
        })?;
        Ok(AgentLogin {
            config_dir: config_dir.to_path_buf(),
            addr: cfg.vault_addr.clone(),
            trust_domain: cfg.trust_domain.clone(),
            pki_int_mount: cfg.pki_int_mount.clone(),
            plane_key,
            approle_mount: cfg.approle_mount.clone(),
            role_id: cfg.role_id.clone(),
            agent: cfg.agent.clone(),
        })
    }
}

/// A control-plane member that reads `maknaed`'s configuration (#874); a helper names its agent's.
pub enum Member {
    Runner(Audience),
    Helper(AgentLogin),
}

/// The plane login of a member that reads its own files, the Egress Daemon (#874) or the proxy
/// (#875): `maknae.yaml` is denied to it. A `$CREDENTIALS_DIRECTORY` entry holds its SecretID; with
/// that unset, the System-keychain pointer.
#[derive(Clone, Debug)]
pub struct EgressLogin {
    pub addr: String,
    pub trust_domain: String,
    pub pki_int_mount: String,
    pub plane_key: PlaneKey,
    pub approle_mount: String,
    pub role_id: String,
    /// The credential's name under `$CREDENTIALS_DIRECTORY`.
    pub credential: String,
    /// Holds `maknae-root-ca.crt`, `maknae-int-ca.crt` and `vault-ca.crt`.
    pub ca_dir: PathBuf,
    /// The directory holding the keychain pointer file.
    pub keychain_dir: PathBuf,
}

/// A member that logs in from its own [`EgressLogin`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelfLogged {
    Egress,
    Proxy,
}

impl SelfLogged {
    /// Its plane, its keychain item, and the names its refusals use.
    fn names(self) -> (Plane, crate::KeychainPlane, &'static str, &'static str) {
        match self {
            SelfLogged::Egress => (
                Plane::Egress,
                crate::KeychainPlane::EgressSecretId,
                "egress",
                "egress SecretID",
            ),
            SelfLogged::Proxy => (
                Plane::Proxy,
                crate::KeychainPlane::ProxySecretId,
                "proxy",
                "proxy SecretID",
            ),
        }
    }
}

pub fn runner_role_id_credential(audience: Audience) -> String {
    format!("maknae-tool-run-{}-approle-id", audience.as_str())
}

pub fn runner_secret_id_credential(audience: Audience) -> String {
    format!("maknae-tool-run-{}-secret-id", audience.as_str())
}

/// The Stage-1 plane-cert client.
pub struct PlaneClient {
    subject: PlaneSubject,
    deployment_id: String,
    plane_key: PlaneKey,
    leaves: Leaves,
    identity: Arc<RwLock<Option<PlaneIdentity>>>,
    /// The last mint's token lease (seconds); drives the renewal interval so it tracks
    /// the actual token TTL rather than a hardcoded assumption. 0 until first mint.
    lease_secs: Arc<AtomicU64>,
    /// The server resolver's cert slot (set only when a PlaneListener is bound; None for
    /// the CLI). Stored/cleared IN THE SAME critical section as the identity write so the
    /// resolver never lags the identity.
    cert_sink: Arc<RwLock<Option<Arc<ArcSwapOption<CertifiedKey>>>>>,
    /// The current leaf's `NotBefore`, unix seconds (0 until first mint) — feeds the
    /// leaf-rotation loop's `leaf_age_secs` off the ACTUAL issued validity window
    /// (mirrors `lease_secs` for the token; avoids drifting from a hardcoded TTL
    /// constant if the Vault role's `leaf_ttl_seconds` changes).
    leaf_issued_at: Arc<AtomicU64>,
    /// The current leaf's TTL in seconds (`NotAfter - NotBefore`), 0 until first mint.
    leaf_ttl_secs: Arc<AtomicU64>,
}

/// Where a client's leaves come from: its own Vault login and `pki/sign`, or a [`LeafSource`].
enum Leaves {
    Vault(VaultLeaves),
    Source(Arc<dyn LeafSource>),
}

struct VaultLeaves {
    auth: PlaneAuth,
    /// Intermediate PKI mount for `pki/sign` (from config; Terraform `int_mount_path`).
    pki_int_mount: String,
    client: Arc<Mutex<VaultClient>>,
    /// The posture record for THIS client's SecretID credential source (Task 7's
    /// audit reads this via `secret_source()`). Set by `from_document`'s dispatch;
    /// `from_document_with_secret` alone (no resolution info available) defaults it
    /// to `PlaintextPath` — the most conservative/weakest posture — as a safe
    /// placeholder that `from_document` always overwrites with the real resolved
    /// kind right after construction (same module — private-field access is
    /// module-scoped, not impl-scoped, in Rust).
    secret_source_kind: CredentialSourceKind,
    vault_addr: String,
    vault_ca: PathBuf,
    token: TokenSlot,
    superseded: Superseded,
}

impl VaultLeaves {
    async fn revoke_minted_token(
        &self,
        client: &VaultClient,
    ) -> Option<Result<(), vaultrs::error::ClientError>> {
        if !self.auth.token_source().revoked_by_the_client() || !self.token.live() {
            return None;
        }
        let revoked = vaultrs::token::revoke_self(client).await;
        if revoked.is_ok() {
            self.token.revoked();
        }
        Some(revoked)
    }
}

/// The tokens a fresh login replaced whose revoke-self has not yet succeeded, and the
/// logins whose outcome is unknown, each of which may have issued a token nothing holds.
/// The count is never lowered by a later login.
#[derive(Clone, Default)]
struct Superseded {
    tokens: Arc<std::sync::Mutex<Vec<Held>>>,
    ambiguous: Arc<AtomicU64>,
}

/// A superseded token and its tracked expiry; `None` when it has none or a renewal was
/// awaiting its answer, so it is never presumed dead.
struct Held {
    token: MaknaeSecret,
    until: Option<std::time::Instant>,
}

impl Held {
    fn lapsed(&self) -> bool {
        self.until.is_some_and(|u| std::time::Instant::now() >= u)
    }
}

impl Superseded {
    fn tokens(&self) -> std::sync::MutexGuard<'_, Vec<Held>> {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Revokes each held token by its own value; only Vault's confirmation or the token's
    /// own tracked expiry releases it. Any refusal, a 403 included (a bound CIDR or a policy
    /// change answers 403 to a live token), keeps it. Returns the last failure, journalled.
    async fn revoke(&self, addr: &str, vault_ca: &Path) -> Result<(), String> {
        let held: Vec<MaknaeSecret> = {
            let mut tokens = self.tokens();
            tokens.retain(|h| !h.lapsed());
            tokens
                .iter()
                .filter_map(|h| {
                    MaknaeSecret::new(zeroize::Zeroizing::new(h.token.expose().to_owned())).ok()
                })
                .collect()
        };
        if held.is_empty() {
            return Ok(());
        }
        let mut failed = Ok(());
        let api = match VaultApi::new(addr, vault_ca) {
            Ok(api) => api,
            Err(e) => {
                eprintln!(
                    "maknae-vault: a superseded plane token was not revoked: {e}; it is retried"
                );
                return Err(e.to_string());
            }
        };
        for token in held {
            match api.revoke_self(&token).await {
                Ok(()) => {
                    self.tokens().retain(|h| h.token.expose() != token.expose());
                }
                Err(e) => {
                    eprintln!("maknae-vault: a superseded plane token was not revoked: {e}; it is retried");
                    failed = Err(e.to_string());
                }
            }
        }
        failed
    }

    fn unrevoked(&self) -> Option<RevokeFailure> {
        if self.tokens().iter().any(|h| !h.lapsed()) {
            return Some(RevokeFailure::Refused(
                "a superseded token is still unrevoked".into(),
            ));
        }
        let ambiguous = self.ambiguous.load(Ordering::SeqCst);
        (ambiguous > 0).then(|| {
            RevokeFailure::Refused(format!(
                "{ambiguous} login(s) ended without a recorded answer, so a token Vault issued may be unrevoked"
            ))
        })
    }
}

/// The one recording of an AppRole login, made with the client lock held: no await lies
/// between Vault's answer and the record, and an outcome that is not a definite answer
/// stays counted as ambiguous, as does an abort.
async fn log_in_recorded(
    auth: &AppRoleAuth,
    c: &mut VaultClient,
    slot: &TokenSlot,
    superseded: &Superseded,
    lease_secs: &AtomicU64,
) -> Result<crate::VaultToken, LoginRefusal> {
    superseded.ambiguous.fetch_add(1, Ordering::SeqCst);
    let answer = auth.log_in(c).await;
    match &answer {
        Ok(token) => {
            if slot.live() {
                match MaknaeSecret::new(zeroize::Zeroizing::new(c.settings.token.clone())) {
                    Ok(old) => superseded.tokens().push(Held {
                        token: old,
                        until: slot.until(),
                    }),
                    Err(_) => {
                        superseded.ambiguous.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            c.set_token(token.client_token.expose());
            slot.leased(token.lease_duration);
            lease_secs.store(token.lease_duration, Ordering::Relaxed);
        }
        Err(LoginRefusal::Unknown(_)) => return answer,
        Err(LoginRefusal::Denied(_) | LoginRefusal::Refused(_)) => {}
    }
    superseded.ambiguous.fetch_sub(1, Ordering::SeqCst);
    answer
}

/// Added to each lease so the client counts a token live past Vault's own expiry: Vault
/// truncates a capped lease to whole seconds, and the two clocks can drift.
const TOKEN_EXPIRY_MARGIN: std::time::Duration = std::time::Duration::from_secs(5);

/// The AppRole token a client logged in for and has not revoked. Only `until` passing, with
/// no renewal awaiting its answer, proves it dead.
#[derive(Clone, Default)]
struct TokenSlot(Arc<std::sync::Mutex<Option<HeldToken>>>);

struct HeldToken {
    /// `None`: no TTL, or one past what an `Instant` can hold.
    until: Option<std::time::Instant>,
    renewing: bool,
}

fn token_expiry(lease: u64) -> Option<std::time::Instant> {
    if lease == 0 {
        return None;
    }
    std::time::Duration::from_secs(lease)
        .checked_add(TOKEN_EXPIRY_MARGIN)
        .and_then(|d| std::time::Instant::now().checked_add(d))
}

impl TokenSlot {
    fn get(&self) -> std::sync::MutexGuard<'_, Option<HeldToken>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn leased(&self, lease: u64) {
        *self.get() = Some(HeldToken {
            until: token_expiry(lease),
            renewing: false,
        });
    }

    /// Set before renew-self is sent and cleared only by its answer, so a renewal
    /// aborted in flight leaves the token live.
    fn renewing(&self) {
        if let Some(held) = self.get().as_mut() {
            held.renewing = true;
        }
    }

    fn renewed(&self, lease: u64) {
        if let Some(held) = self.get().as_mut() {
            held.renewing = false;
            if lease > 0 {
                held.until = token_expiry(lease);
            }
        }
    }

    fn renewal_refused(&self) {
        if let Some(held) = self.get().as_mut() {
            held.renewing = false;
        }
    }

    /// The expiry a superseded copy may be presumed dead at; `None` while a renewal awaits
    /// its answer or the token has no TTL.
    fn until(&self) -> Option<std::time::Instant> {
        self.get()
            .as_ref()
            .filter(|held| !held.renewing)
            .and_then(|held| held.until)
    }

    fn live(&self) -> bool {
        match self.get().as_ref() {
            Some(held) => held.renewing || held.until.is_none_or(|u| std::time::Instant::now() < u),
            None => false,
        }
    }

    fn revoked(&self) {
        *self.get() = None;
    }
}

fn member_credentials_dir(credentials_dir_env: Option<&str>) -> Result<PathBuf, VaultError> {
    match credentials_dir_env {
        None => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is unset; a member's SecretID comes only from its unit's credentials"
                .to_string(),
        )),
        Some("") => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is exported but empty — refusing".to_string(),
        )),
        Some(dir) => Ok(PathBuf::from(dir)),
    }
}

fn read_member_secret(path: &Path, what: &'static str) -> Result<MaknaeSecret, VaultError> {
    let text = crate::secret_io::read_sealed_trimmed(path)?;
    MaknaeSecret::new(text).map_err(|e| secret_error(what, e))
}

#[cfg(any(test, not(target_os = "macos")))]
fn helper_secret(credentials_dir_env: Option<&str>) -> Result<MaknaeSecret, VaultError> {
    crate::secret_io::read_agent_secret_in(credentials_dir_env)
        .map_err(|e| VaultError::CredentialSource(e.to_string()))
}

#[cfg(not(any(test, not(target_os = "macos"))))]
fn helper_secret(_credentials_dir_env: Option<&str>) -> Result<MaknaeSecret, VaultError> {
    Err(VaultError::CredentialSource(
        "the agent helper runs on Linux only".to_string(),
    ))
}

pub(crate) fn read_trimmed(path: &Path) -> Result<String, VaultError> {
    let bytes = crate::read_storage(path)?;
    std::str::from_utf8(&bytes)
        .map(|s| s.trim().to_string())
        .map_err(|e| VaultError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::other(e.to_string()),
        })
}

/// Read a SENSITIVE credential file (the standing raw SecretID). Refuse a symlink or any
/// group/other access BEFORE reading — the SecretID must never be world-readable
/// (maknae-config gates `maknae.yaml` + the dir, but not files we read directly).
/// `pub(crate)`: `secret_io.rs`'s PLAINTEXT read branches route through this SAME
/// gate (the sealed `$CREDENTIALS_DIRECTORY` branch does not, since systemd
/// produces its own `0400` artifacts).
pub(crate) fn read_secret_credential(
    path: &Path,
) -> Result<zeroize::Zeroizing<String>, VaultError> {
    // Non-Unix has no owner-only permission model to check → refuse rather than read the
    // wrapped SecretID unchecked (fail closed; mirrors maknae-config). Not exercisable on
    // a unix CI runner, hence no mutation/coverage obligation on the non-unix arm.
    #[cfg(not(unix))]
    {
        Err(VaultError::PermissionsUnsupported)
    }
    #[cfg(unix)]
    {
        let target = maknae_io::TargetRequired {
            owner: None,
            mode_mask: Some(0o077),
            nlink_exactly_one: false,
            regular_file: true,
            max_bytes: None,
        };
        let bytes = maknae_io::read_absolute(path, target, maknae_io::StrategyPref::Auto)
            .map_err(|error| match error {
                maknae_io::IoError::Symlink { .. } => VaultError::InsecureCredential {
                    path: path.to_path_buf(),
                    detail: "is a symlink".into(),
                },
                maknae_io::IoError::InsecurePermissions { mode, .. } => {
                    VaultError::InsecureCredential {
                        path: path.to_path_buf(),
                        detail: format!(
                            "mode {:o} allows group/other access (require 0600 or stricter)",
                            mode & 0o777
                        ),
                    }
                }
                other => VaultError::Io {
                    path: path.to_path_buf(),
                    source: std::io::Error::other(other.to_string()),
                },
            })?
            .value;
        std::str::from_utf8(&bytes)
            .map(|s| zeroize::Zeroizing::new(s.trim().to_string()))
            .map_err(|e| VaultError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::other(e.to_string()),
            })
    }
}

fn cli_has_no_approle() -> VaultError {
    VaultError::CredentialSource(
        "the CLI plane has no AppRole credential: it mints with the user's Vault token \
         (PlaneClient::for_user)"
            .to_string(),
    )
}

/// Parse the first PEM cert block to DER (for the returned-leaf SAN self-check).
fn pem_to_der(pem: &str) -> Result<Vec<u8>, VaultError> {
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|_| VaultError::Pem("signed leaf: malformed PEM"))?;
    if parsed.label != "CERTIFICATE" {
        return Err(VaultError::Pem("signed leaf: not a CERTIFICATE PEM"));
    }
    Ok(parsed.contents)
}

fn pem_der(pem: &str, label: &str) -> Result<Vec<u8>, VaultError> {
    match x509_parser::pem::parse_x509_pem(pem.as_bytes()) {
        Ok((_, parsed)) if parsed.label == label => Ok(parsed.contents),
        _ => Err(VaultError::Pem("not the PEM block expected")),
    }
}

fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::with_capacity(body.len() + body.len() / 64 + 64);
    pem.push_str("-----BEGIN CERTIFICATE-----");
    for (i, c) in body.chars().enumerate() {
        if i % 64 == 0 {
            pem.push('\n');
        }
        pem.push(c);
    }
    pem.push_str("\n-----END CERTIFICATE-----\n");
    pem
}

fn leaf_public_key(der: &[u8]) -> Result<Vec<u8>, VaultError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|_| VaultError::Issue("the leaf is not a certificate".into()))?;
    Ok(cert
        .tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .to_vec())
}

/// Parse the leaf's actual issued validity window (unix seconds) — `(NotBefore,
/// NotAfter - NotBefore)`. Drives the rotation loop's `leaf_age_secs`/`leaf_ttl_secs`
/// off what Vault ACTUALLY issued rather than a hardcoded assumption (the Terraform
/// `leaf_ttl_seconds` var could change without a client rebuild).
fn leaf_validity_unix(pem: &str) -> Result<(u64, u64), VaultError> {
    leaf_validity_der(&pem_to_der(pem)?)
}

fn leaf_validity_der(der: &[u8]) -> Result<(u64, u64), VaultError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|_| VaultError::Pem("signed leaf: malformed certificate (validity)"))?;
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp();
    let not_after = validity.not_after.timestamp();
    if not_before < 0 || not_after <= not_before {
        return Err(VaultError::Pem("signed leaf: invalid validity window"));
    }
    Ok((not_before as u64, (not_after - not_before) as u64))
}

/// CSR → `pki/sign` → returned-leaf SAN self-check. A free fn (not `&self`) so it has
/// exactly ONE implementation shared by `PlaneClient::sign_leaf` (used by `mint`) and
/// `SupervisorCtx::rotate_leaf` (the leaf-rotation loop's mutator) — both need
/// identical CSR/sign/verify logic, just against a different already-authenticated
/// `VaultClient` handle.
async fn sign_leaf_for(
    subject: &PlaneSubject,
    deployment_id: &str,
    pki_int_mount: &str,
    plane_key: PlaneKey,
    client: &VaultClient,
) -> Result<(MaknaeSecretBytes, String, Vec<String>), VaultError> {
    let (key_der, csr_pem) = generate_plane_csr(subject, deployment_id, plane_key)?;
    let key_der = MaknaeSecretBytes::new(key_der).map_err(|e| secret_error("plane key", e))?;
    let resp = vaultrs::pki::cert::ca::sign(
        client,
        pki_int_mount,
        &subject.identity_name(),
        &csr_pem,
        "", // empty CN — the role sets require_cn=false / use_csr_common_name=false
        None,
    )
    .await
    .map_err(|e| VaultError::Sign(sign_refusal_detail(&vault_error_text(&e), plane_key)))?;
    // Defense-in-depth: the leaf Vault returned must carry exactly our plane SAN.
    let leaf_der = pem_to_der(&resp.certificate)?;
    verify_uri_san(&leaf_der, &SanRule::for_subject(subject, deployment_id))
        .map_err(|e| VaultError::Sign(format!("returned leaf failed SAN self-check: {e:?}")))?;
    Ok((key_der, resp.certificate, resp.ca_chain.unwrap_or_default()))
}

/// The daemon plane's Vault client settings. Extracted from
/// `from_document_with_secret` so the STATED-not-defaulted properties below are
/// unit-testable against a populated environment (#318) rather than only
/// reviewable by eye.
fn plane_settings(addr: &str, vault_ca: &Path) -> Result<VaultClientSettings, VaultError> {
    VaultClientSettingsBuilder::default()
        .address(addr)
        .ca_certs(vec![vault_ca.to_string_lossy().to_string()])
        // Stated, not defaulted (#240b self-review): vaultrs fills an unset
        // `verify` from VAULT_SKIP_VERIFY and turns verification OFF for
        // any value other than 0/f/false — the empty string included.
        //
        // The root-store, proxy and identity env defaults are NOT re-explained
        // here: `env.rs`'s module doc is the single statement of what each one
        // is worth and why, and this comment deliberately points at it instead
        // of restating it. (#318 round 3: three review rounds each found the
        // same claim corrected in some copies and not others, because the
        // mechanism was written out in six places. One statement, many
        // pointers, is the fix for that — not a sixth copy.)
        .verify(true)
        // #318: stated too, so this constructor is safe ON ITS OWN and not only
        // under `main`'s scrub — the same pair `egress.rs` already states, and
        // the asymmetry between them WAS the bug. `harden()` replaces the
        // reqwest client but KEEPS vaultrs's token middleware, so an inherited
        // token would ride on the AppRole login until `mint()` calls
        // `set_token`; login supplies the real one, so `""` is correct here.
        //
        // The two are NOT equally load-bearing, and the difference is stated
        // once each rather than here: the token's reachability is asserted by
        // `the_daemon_settings_refuse_an_inherited_token`, and why
        // `.identity(None)` is a statement rather than a live control is
        // recorded at `the_linked_vaultrs_cannot_build_a_client_identity_from_
        // the_environment` (in this file's test module) and in `Cargo.toml`'s
        // vaultrs feature note. Do not re-explain either here.
        .token("")
        .identity(None)
        // A HARD per-request HTTP timeout on every Vault operation this client ever
        // makes (login/mint/sign, renew_self, revoke_self). vaultrs defaults
        // `timeout` to None — an UNBOUNDED reqwest client — so a hung Vault connection
        // (network drop with no RST, a stalled LB) would otherwise wedge whatever
        // awaits it: the credential supervisor's renew/rotate (silently zombifying the
        // daemon — the supervisor never returns, so the run-loop's supervisor-exit
        // select never fires and the leaf just expires), boot-time `mint()`, and the
        // best-effort `revoke_self` on the shutdown path. 30s is far above any healthy
        // Vault round-trip and far below every credential validity window; a timeout
        // surfaces as an ordinary retryable error to the supervisor's
        // retry-within-window logic (ADR-0018). Moved here with the call it
        // explains when #318 extracted this function; it used to sit at the
        // call site.
        .timeout(Some(PLANE_HTTP_TIMEOUT))
        .build()
        .map_err(|e| VaultError::Auth(format!("vault client settings: {}", crate::error_chain(&e))))
}

impl PlaneClient {
    /// Build from a config dir, loading the config under a `vault`-only registry.
    /// Retained for back-compat (the gated live-smoke tests). A process that ALSO reads
    /// other sections (the daemon: `core`+`lake`+`vault`+`transport`+`audit`; the CLI:
    /// `core`+`vault`+`transport`) must instead load the config ONCE with every section
    /// registered and call [`PlaneClient::from_document`] on that shared document — a
    /// per-call `vault`-only reload here would reject those sections as `UnknownSection`
    /// (the P1-A/P1-B fix). File I/O only; the FIPS assertion is in `from_document`.
    pub fn from_config_dir(dir: &Path, plane: Plane) -> Result<Self, VaultError> {
        let doc = load_config(
            dir,
            &[SectionSpec {
                name: VAULT_SECTION.to_string(),
                required: true,
            }],
        )?;
        Self::from_document(&doc, dir, plane)
    }

    /// Build from an ALREADY-LOADED config [`Document`] plus the credential dir, resolving
    /// the kernel plane's SecretID credential SOURCE (spec §5.1) and reading it, then
    /// delegating to [`Self::from_document_with_secret`].
    ///
    /// - `Plane::Kernel` → [`resolve_daemon_secret_source`]: `$CREDENTIALS_DIRECTORY`
    ///   (if set) → the System-keychain pointer (macOS only) → `vault.insecure_plaintext_secret_path`
    ///   (from config) → fail closed.
    /// - `Plane::Cli` is refused before any credential is read: the CLI mints with the
    ///   user's Vault token ([`PlaneClient::for_user`]).
    ///
    /// `dir` still supplies the non-section credential files (AppRole id / the
    /// resolved SecretID source / CA pins / Vault CA), read from disk, not the
    /// document.
    pub fn from_document(doc: &Document, dir: &Path, plane: Plane) -> Result<Self, VaultError> {
        match plane {
            Plane::Kernel => {}
            Plane::Cli => return Err(cli_has_no_approle()),
            Plane::Runner(_) | Plane::Egress | Plane::Proxy => {
                return Err(VaultError::CredentialSource(
                    "a control-plane member logs in through PlaneClient::for_member".to_string(),
                ))
            }
        }
        let cfg = vault_config_from_document(doc)?;
        let creds = crate::secret_source::credentials_directory_env()?;
        let pointer = match creds {
            None => crate::keychain::observe_pointer(
                &crate::keychain_policy::daemon_keychain_dir(dir),
                crate::KeychainPlane::Daemon,
            )?,
            Some(_) => None,
        };
        let src = resolve_daemon_secret_source(
            creds.as_deref(),
            pointer.as_deref(),
            cfg.insecure_plaintext_secret_path.as_deref(),
        )?;
        let secret_id = read_daemon_secret(&src)?;
        let mut client = Self::from_document_with_secret(doc, dir, plane, secret_id)?;
        client.set_secret_source(CredentialSourceKind::from(&src));
        Ok(client)
    }

    /// Build from an ALREADY-LOADED config [`Document`], the credential dir, AND an
    /// already-read SecretID — the coherent-config entrypoint (P1-A/P1-B) plus the
    /// Task-4 credential-source seam: [`Self::from_document`] resolves + reads the
    /// SecretID per-plane (spec §5.1) and hands it here; this constructor no longer
    /// decides WHERE the SecretID comes from, only how to build the client once it
    /// has one. `dir` still supplies the non-secret credential files (AppRole id /
    /// CA pins / Vault CA), read from disk, not the document.
    ///
    /// **LOAD-BEARING ordering:** `assert_fips_provider()` runs first — before the Vault
    /// client is built — so reqwest reads the FIPS default (§6.1) and nothing else gets
    /// to choose. Fail-closed throughout.
    ///
    /// *Corrected 2026-09-19 (#320): this said "never falling back to `ring`". `ring` is
    /// no longer in the build graph on any target (`cargo tree -i ring --target all`
    /// prints no tree), so it is not what a missing install would fall back TO. **The
    /// ordering requirement is unchanged and still load-bearing** — an absent process
    /// default is fail-closed either way, and the point is that the FIPS install happens
    /// before anything can read a default. This file is
    /// what `design/references/2026-08-30-fips-supply-chain-visibility.md` cites as the
    /// ordering's evidence site, which is why the rationale here has to be true.*
    ///
    /// The returned client's `secret_source()` defaults to `PlaintextPath` (the most
    /// conservative placeholder) since this constructor has no resolution info of its
    /// own; `from_document` — its sole production caller — overwrites it with the
    /// real resolved kind immediately after construction.
    pub fn from_document_with_secret(
        doc: &Document,
        dir: &Path,
        plane: Plane,
        secret_id: MaknaeSecret,
    ) -> Result<Self, VaultError> {
        Self::build(doc, dir, plane, |cfg| {
            // RoleID is non-secret (an identifier), still read from disk here.
            let prefix = plane.config_prefix().ok_or_else(cli_has_no_approle)?;
            let role_id = read_trimmed(&dir.join(format!("{prefix}-approle-id")))?;
            Ok(PlaneAuth::AppRole(Arc::new(AppRoleAuth {
                role_id,
                secret_id,
                approle_mount: cfg.approle_mount.clone(),
            })))
        })
    }

    pub fn for_user(doc: &Document, dir: &Path, token: MaknaeSecret) -> Result<Self, VaultError> {
        Self::build(doc, dir, Plane::Cli, |_| Ok(PlaneAuth::UserToken(token)))
    }

    pub fn for_agent(login: &AgentLogin, secret_id: MaknaeSecret) -> Result<Self, VaultError> {
        Self::agent_client(login, secret_id, PlaneSubject::Agent(login.agent.clone()))
    }

    fn agent_client(
        login: &AgentLogin,
        secret_id: MaknaeSecret,
        subject: PlaneSubject,
    ) -> Result<Self, VaultError> {
        assert_fips_provider()?;
        validate_vault_addr(&login.addr)?;
        validate_deployment_id(&login.trust_domain)?;
        for (key, mount) in [
            ("approle_mount", &login.approle_mount),
            ("pki_int_mount", &login.pki_int_mount),
        ] {
            maknae_config::mount_path_is_acceptable(mount)
                .map_err(|why| VaultError::InvalidMount(format!("agent {key} {why}")))?;
        }
        if login.approle_mount == crate::DEFAULT_APPROLE_MOUNT {
            return Err(VaultError::InvalidMount(format!(
                "agent approle_mount {:?} is the kernel's mount",
                login.approle_mount
            )));
        }
        if login.role_id.trim().is_empty() {
            return Err(VaultError::ConfigShape {
                key: "role_id",
                want: "a non-empty AppRole RoleID",
            });
        }
        let _ca = load_ca_pin(&login.config_dir)?;
        let auth = PlaneAuth::AgentAppRole(Arc::new(AppRoleAuth {
            role_id: login.role_id.clone(),
            secret_id,
            approle_mount: login.approle_mount.clone(),
        }));
        Self::assemble(
            Signing {
                subject,
                deployment_id: login.trust_domain.clone(),
                pki_int_mount: login.pki_int_mount.clone(),
                plane_key: login.plane_key,
            },
            &login.addr,
            &login.config_dir.join("tls"),
            auth,
            AGENT_SECRET_SOURCE,
        )
    }

    /// A rootless agent's helper (#874): its agent's AppRole login, under the helper's own
    /// subject, with no `maknaed` configuration to read.
    pub fn for_helper(login: &AgentLogin) -> Result<Self, VaultError> {
        let creds = crate::secret_source::credentials_directory_env()?;
        Self::helper_in(login, creds.as_deref())
    }

    fn helper_in(
        login: &AgentLogin,
        credentials_dir_env: Option<&str>,
    ) -> Result<Self, VaultError> {
        let secret_id = helper_secret(credentials_dir_env)?;
        Self::agent_client(login, secret_id, PlaneSubject::Helper(login.agent.clone()))
    }

    /// A control-plane member's client (#874): AppRole login, then the member's leaf, with the
    /// leaf and token renewal supervisor (`spawn_supervisor`) every plane client runs. `dir` holds
    /// `tls/`, the CA pins and the Vault CA.
    pub fn for_member(doc: &Document, dir: &Path, member: Member) -> Result<Self, VaultError> {
        let creds = crate::secret_source::credentials_directory_env()?;
        Self::for_member_in(doc, dir, member, creds.as_deref())
    }

    fn for_member_in(
        doc: &Document,
        dir: &Path,
        member: Member,
        credentials_dir_env: Option<&str>,
    ) -> Result<Self, VaultError> {
        match member {
            Member::Runner(audience) => {
                let credentials = member_credentials_dir(credentials_dir_env)?;
                let mut client = Self::build(doc, dir, Plane::Runner(audience), |cfg| {
                    if cfg.runner_approle_path == cfg.approle_mount {
                        return Err(VaultError::InvalidMount(format!(
                            "vault.runner_approle_path {:?} is the kernel's mount",
                            cfg.runner_approle_path
                        )));
                    }
                    let role_id =
                        read_trimmed(&credentials.join(runner_role_id_credential(audience)))?;
                    let secret_id = read_member_secret(
                        &credentials.join(runner_secret_id_credential(audience)),
                        "runner SecretID",
                    )?;
                    Ok(PlaneAuth::AppRole(Arc::new(AppRoleAuth {
                        role_id,
                        secret_id,
                        approle_mount: cfg.runner_approle_path.clone(),
                    })))
                })?;
                client.set_secret_source(CredentialSourceKind::CredentialsDirectory);
                Ok(client)
            }
            Member::Helper(login) => Self::helper_in(&login, credentials_dir_env),
        }
    }

    /// The Egress Daemon's client (#874), from its own login alone; `credentials_dir_env` is
    /// `$CREDENTIALS_DIRECTORY` as the daemon read it.
    pub fn for_egress(
        login: &EgressLogin,
        credentials_dir_env: Option<&str>,
    ) -> Result<Self, VaultError> {
        Self::self_logged(login, credentials_dir_env, SelfLogged::Egress)
    }

    /// The proxy's client (#875), as [`Self::for_egress`] with the proxy's plane and keychain item.
    pub fn for_proxy(
        login: &EgressLogin,
        credentials_dir_env: Option<&str>,
    ) -> Result<Self, VaultError> {
        Self::self_logged(login, credentials_dir_env, SelfLogged::Proxy)
    }

    fn self_logged(
        login: &EgressLogin,
        credentials_dir_env: Option<&str>,
        member: SelfLogged,
    ) -> Result<Self, VaultError> {
        let (plane, keychain, who, what) = member.names();
        assert_fips_provider()?;
        validate_vault_addr(&login.addr)?;
        validate_deployment_id(&login.trust_domain)?;
        for (key, mount) in [
            ("approle_mount", &login.approle_mount),
            ("pki_int_mount", &login.pki_int_mount),
        ] {
            maknae_config::mount_path_is_acceptable(mount)
                .map_err(|why| VaultError::InvalidMount(format!("{who} {key} {why}")))?;
        }
        if login.role_id.trim().is_empty() {
            return Err(VaultError::ConfigShape {
                key: "role_id",
                want: "a non-empty AppRole RoleID",
            });
        }
        let _ca = crate::ca::load_ca_pin_in(&login.ca_dir)?;
        let pointer = match credentials_dir_env {
            None => crate::keychain::observe_pointer(&login.keychain_dir, keychain)?,
            Some(_) => None,
        };
        let src = crate::secret_source::resolve_member_login_source(
            who,
            credentials_dir_env,
            &login.credential,
            pointer.as_deref(),
        )?;
        let secret_id = match &src {
            DaemonSecretSource::CredentialsDirectory(path) => read_member_secret(path, what)?,
            DaemonSecretSource::Keychain(pointer) => {
                let text = crate::keychain::read_plane_secret(pointer, keychain)?;
                MaknaeSecret::new(text).map_err(|e| secret_error(what, e))?
            }
            DaemonSecretSource::PlaintextPath(_) => {
                return Err(VaultError::CredentialSource(format!(
                    "the {what} has no plaintext source"
                )))
            }
        };
        Self::assemble(
            Signing {
                subject: PlaneSubject::Fixed(plane),
                deployment_id: login.trust_domain.clone(),
                pki_int_mount: login.pki_int_mount.clone(),
                plane_key: login.plane_key,
            },
            &login.addr,
            &login.ca_dir,
            PlaneAuth::AppRole(Arc::new(AppRoleAuth {
                role_id: login.role_id.clone(),
                secret_id,
                approle_mount: login.approle_mount.clone(),
            })),
            CredentialSourceKind::from(&src),
        )
    }

    fn build(
        doc: &Document,
        dir: &Path,
        plane: Plane,
        auth: impl FnOnce(&VaultConfig) -> Result<PlaneAuth, VaultError>,
    ) -> Result<Self, VaultError> {
        assert_fips_provider()?;
        let cfg = vault_config_from_document(doc)?;
        // Loading the CA-pin validates it now (Stage 2 consumes the bundle).
        let _ca = load_ca_pin(dir)?;
        let auth = auth(&cfg)?;
        Self::assemble(
            Signing {
                subject: PlaneSubject::Fixed(plane),
                deployment_id: cfg.deployment_id,
                pki_int_mount: cfg.pki_int_mount,
                plane_key: cfg.plane_key,
            },
            &cfg.addr,
            &dir.join("tls"),
            auth,
            CredentialSourceKind::PlaintextPath,
        )
    }

    fn assemble(
        signing: Signing,
        addr: &str,
        tls: &Path,
        auth: PlaneAuth,
        secret_source_kind: CredentialSourceKind,
    ) -> Result<Self, VaultError> {
        let vault_ca = tls.join("vault-ca.crt");
        let settings = plane_settings(addr, &vault_ca)?;
        let mut client = VaultClient::new(settings).map_err(|e| {
            VaultError::Auth(format!("vault client: {}", crate::vault_error_text(&e)))
        })?;
        // #240b (codex review): the client vaultrs built follows redirects and
        // is not HTTPS-only — an HTTPS-to-HTTP 307/308 would resend the AppRole
        // login body in plaintext. `http.rs`'s client (no redirects, HTTPS
        // only, no proxy) is what actually sends.
        let address = client.settings.address.to_string();
        crate::http::harden(&mut client, &address, &vault_ca, PLANE_HTTP_TIMEOUT)?;
        let Signing {
            subject,
            deployment_id,
            pki_int_mount,
            plane_key,
        } = signing;
        Ok(Self::holding(
            subject,
            deployment_id,
            plane_key,
            Leaves::Vault(VaultLeaves {
                auth,
                pki_int_mount,
                client: Arc::new(Mutex::new(client)),
                secret_source_kind,
                vault_addr: addr.to_string(),
                vault_ca,
                token: TokenSlot::default(),
                superseded: Superseded::default(),
            }),
        ))
    }

    fn holding(
        subject: PlaneSubject,
        deployment_id: String,
        plane_key: PlaneKey,
        leaves: Leaves,
    ) -> Self {
        Self {
            subject,
            deployment_id,
            plane_key,
            leaves,
            identity: Arc::new(RwLock::new(None)),
            lease_secs: Arc::new(AtomicU64::new(0)),
            cert_sink: Arc::new(RwLock::new(None)),
            leaf_issued_at: Arc::new(AtomicU64::new(0)),
            leaf_ttl_secs: Arc::new(AtomicU64::new(0)),
        }
    }

    /// A client that asks `source` for each leaf, with no Vault login: it holds an empty
    /// chain, and its supervisor rotates the leaf and renews no token.
    pub fn with_source(
        subject: PlaneSubject,
        deployment_id: &str,
        source: Arc<dyn LeafSource>,
    ) -> Result<Self, VaultError> {
        assert_fips_provider()?;
        validate_deployment_id(deployment_id)?;
        Ok(Self::holding(
            subject,
            deployment_id.to_string(),
            PlaneKey::MlDsa87,
            Leaves::Source(source),
        ))
    }

    fn vault(&self) -> Result<&VaultLeaves, VaultError> {
        match &self.leaves {
            Leaves::Vault(vault) => Ok(vault),
            Leaves::Source(_) => Err(VaultError::CredentialSource(
                "this plane client holds no Vault login".to_string(),
            )),
        }
    }

    #[cfg(test)]
    fn vault_side(&self) -> &VaultLeaves {
        self.vault().expect("a client with a Vault login")
    }

    fn set_secret_source(&mut self, kind: CredentialSourceKind) {
        if let Leaves::Vault(vault) = &mut self.leaves {
            vault.secret_source_kind = kind;
        }
    }

    /// This client's resolved SecretID credential-source posture (Task 7's audit
    /// seam, round-1 C2). Reflects whichever source [`Self::from_document`] actually
    /// used — `CredentialsDirectory` is the sealed posture, `Keychain` is code-bound,
    /// `PlaintextPath` the weakest (also the default for a client built directly via
    /// [`Self::from_document_with_secret`], which has no resolution info to report).
    /// `None` for a client with no Vault login.
    pub fn secret_source(&self) -> Option<CredentialSourceKind> {
        self.vault().ok().map(|vault| vault.secret_source_kind)
    }

    /// Attach the server resolver's cert slot AND seed it from the current identity, both
    /// under the identity READ lock. Renewal-expiry takes the identity WRITE lock, so
    /// holding the read lock here excludes it: the seed cannot race an expiry that would
    /// otherwise clear the slot and leave this call restoring a retired cert. After this,
    /// `mint()`/expiry keep the slot in lock-step with the identity.
    pub(crate) fn attach_cert_sink(
        &self,
        slot: Arc<ArcSwapOption<CertifiedKey>>,
    ) -> Result<CertSinkGuard, VaultError> {
        let id_guard = self.identity.read().expect("identity lock poisoned");
        let mut sink_guard = self.cert_sink.write().expect("cert_sink lock poisoned");
        // ONE client backs at most ONE ACTIVE listener. Reject a second concurrent bind
        // rather than orphaning the first listener's sink — an orphan would keep serving a
        // stale cert that mint/expiry/shutdown no longer update (codex r5). The returned
        // CertSinkGuard deregisters this slot when the listener drops, so a *replacement*
        // listener can bind afterward (codex r6). Held across the is_some check + set so two
        // concurrent binds can't both win.
        if sink_guard.is_some() {
            return Err(VaultError::SocketBind(
                "this PlaneClient already backs a listener (one client backs one listener)".into(),
            ));
        }
        // Build + seed the new slot BEFORE registering it, so a build failure returns Err
        // without ever registering a half-initialized sink.
        if let Some(id) = id_guard.as_ref() {
            let ck = crate::tls::certified_key_from_identity(id)?;
            slot.store(Some(ck));
        }
        *sink_guard = Some(Arc::clone(&slot));
        Ok(CertSinkGuard {
            cert_sink: Arc::clone(&self.cert_sink),
            slot,
        })
    }

    /// The live mint: authenticate → CSR → `pki/sign` → hold memory-only. Stores a
    /// snapshot and returns a clone.
    pub async fn mint(&self) -> Result<PlaneIdentity, VaultError> {
        let vault = match &self.leaves {
            Leaves::Vault(vault) => vault,
            Leaves::Source(source) => return self.supervisor_ctx().issue(source.as_ref()).await,
        };
        let mut client = vault.client.lock().await;
        match &vault.auth {
            PlaneAuth::AppRole(auth) | PlaneAuth::AgentAppRole(auth) => {
                let token = log_in_recorded(
                    auth,
                    &mut client,
                    &vault.token,
                    &vault.superseded,
                    &self.lease_secs,
                )
                .await
                .map_err(LoginRefusal::into_error)?;
                if !token.renewable {
                    eprintln!(
                        "maknae-vault: WARNING — minted token is not renewable; background \
                         renewal will fail closed at its TTL (check the AppRole role config)"
                    );
                }
            }
            PlaneAuth::UserToken(token) => client.set_token(token.expose()),
        }

        // AppRole path only: a failure after the token is installed revokes the just-issued
        // token, or the dropped client leaks it until its TTL; a user token is never revoked here.
        let (key_der, leaf_pem, chain_pem) = match self.sign_leaf(vault, &client).await {
            Ok(v) => v,
            Err(e) => {
                let _ = vault.revoke_minted_token(&client).await;
                return Err(e);
            }
        };
        // Record the ACTUAL issued validity window so the leaf-rotation loop tracks
        // it rather than a hardcoded assumption (mirrors lease_secs.store above).
        let (leaf_issued_at, leaf_ttl_secs) = match leaf_validity_unix(&leaf_pem) {
            Ok(v) => v,
            Err(e) => {
                let _ = vault.revoke_minted_token(&client).await;
                return Err(e);
            }
        };
        self.leaf_issued_at.store(leaf_issued_at, Ordering::Relaxed);
        self.leaf_ttl_secs.store(leaf_ttl_secs, Ordering::Relaxed);

        let id = PlaneIdentity(Arc::new(IdentityInner {
            plane_key: self.plane_key,
            leaf_pem,
            key_der,
            chain_pem,
        }));
        // Commit under the identity WRITE lock, reading the sink + building the CertifiedKey
        // INSIDE it, so a racing attach_cert_sink (which registers/seeds under the identity
        // lock) is fully serialized — no window where mint installs a new identity while the
        // resolver keeps the old cert, and no window where attach seeds a retired cert. The
        // build is synchronous, so nothing is awaited while the std lock is held; the only
        // await (the AppRole token revoke on build failure) happens AFTER the guard is dropped, and the
        // identity is NOT committed on that failure path (fail closed).
        let build_result: Result<(), VaultError> = {
            let mut guard = self.identity.write().expect("identity lock poisoned");
            let sink = self
                .cert_sink
                .read()
                .expect("cert_sink lock poisoned")
                .clone();
            match sink {
                Some(slot) => match crate::tls::certified_key_from_identity(&id) {
                    Ok(ck) => {
                        *guard = Some(id.clone());
                        slot.store(Some(ck));
                        Ok(())
                    }
                    Err(e) => Err(e), // do NOT commit identity; revoke below (outside the lock)
                },
                None => {
                    *guard = Some(id.clone());
                    Ok(())
                }
            }
        };
        if let Err(e) = build_result {
            let _ = vault.revoke_minted_token(&client).await;
            return Err(e);
        }
        Ok(id)
    }

    /// CSR → `pki/sign` → returned-leaf SAN self-check. Split out so `mint` has a single
    /// post-auth cleanup point (revoke-on-failure). Delegates to the free `sign_leaf_for`
    /// (shared with `SupervisorCtx::rotate_leaf`).
    async fn sign_leaf(
        &self,
        vault: &VaultLeaves,
        client: &VaultClient,
    ) -> Result<(MaknaeSecretBytes, String, Vec<String>), VaultError> {
        sign_leaf_for(
            &self.subject,
            &self.deployment_id,
            &vault.pki_int_mount,
            self.plane_key,
            client,
        )
        .await
    }

    /// The deployment id: the trust domain every plane URI-SAN is minted under.
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }
    /// The key algorithm this plane mints its identity with (`vault.plane_key`).
    pub fn plane_key(&self) -> PlaneKey {
        self.plane_key
    }

    pub fn subject(&self) -> &PlaneSubject {
        &self.subject
    }

    /// A response-wrapped KV read as this client's own Vault login. The token is
    /// copied under the client lock, which is released before the read.
    pub async fn read_wrapped_as_self(
        &self,
        kv_mount: &str,
        secret_path: &str,
        wrap_ttl: std::time::Duration,
    ) -> Result<WrappedSecret, VaultError> {
        let vault = self.vault()?;
        let token = {
            let client = vault.client.lock().await;
            let held = client.settings.token.as_str();
            crate::user_token(crate::secret_source::exact_text(held))?
        };
        VaultApi::new(&vault.vault_addr, &vault.vault_ca)?
            .read_wrapped(&token, kv_mount, secret_path, wrap_ttl)
            .await
    }

    /// The intermediate mount's complete CRL, DER, through the pinned Vault client.
    pub async fn fetch_crl(&self) -> Result<Vec<u8>, VaultError> {
        let vault = self.vault()?;
        VaultApi::new(&vault.vault_addr, &vault.vault_ca)?
            .read_crl(&vault.pki_int_mount)
            .await
    }

    /// The current leaf's NotAfter in Unix seconds; `None` before the first mint.
    pub fn leaf_not_after_secs(&self) -> Option<u64> {
        let issued = self.leaf_issued_at.load(Ordering::Relaxed);
        let ttl = self.leaf_ttl_secs.load(Ordering::Relaxed);
        (ttl > 0).then(|| issued.saturating_add(ttl))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn install_identity_for_test(&self, identity: PlaneIdentity) {
        *self.identity.write().expect("identity lock poisoned") = Some(identity);
    }

    /// Non-blocking snapshot of the current identity (for the Stage-2 transport).
    pub fn current_identity(&self) -> Option<PlaneIdentity> {
        self.identity
            .read()
            .expect("identity lock poisoned")
            .clone()
    }

    /// Build a cheap, `'static`-safe handle to this client's shareable pieces — used
    /// by `spawn_supervisor`'s background task, which must outlive the `&self` borrow
    /// it's called with (mirrors the old `spawn_renewal`'s per-field `Arc::clone`
    /// pattern, generalized so `rotate_leaf`'s lock-discipline-critical code has
    /// exactly ONE implementation, shared by `PlaneClient::rotate_leaf` and the
    /// supervisor loop in `supervisor_run.rs`).
    /// `None` for a client with no Vault login.
    pub(crate) fn token_source(&self) -> Option<PlaneTokenSource> {
        self.vault().ok().map(|vault| vault.auth.token_source())
    }

    pub(crate) fn supervisor_ctx(&self) -> SupervisorCtx {
        SupervisorCtx {
            identity: Arc::clone(&self.identity),
            cert_sink: Arc::clone(&self.cert_sink),
            lease_secs: Arc::clone(&self.lease_secs),
            leaf_issued_at: Arc::clone(&self.leaf_issued_at),
            leaf_ttl_secs: Arc::clone(&self.leaf_ttl_secs),
            subject: self.subject.clone(),
            deployment_id: self.deployment_id.clone(),
            plane_key: self.plane_key,
            leaves: match &self.leaves {
                Leaves::Vault(vault) => CtxLeaves::Vault(VaultCtx {
                    client: Arc::clone(&vault.client),
                    pki_int_mount: vault.pki_int_mount.clone(),
                    token: vault.token.clone(),
                    superseded: vault.superseded.clone(),
                    vault_addr: vault.vault_addr.clone(),
                    vault_ca: vault.vault_ca.clone(),
                    login: match &vault.auth {
                        PlaneAuth::AppRole(auth) | PlaneAuth::AgentAppRole(auth) => {
                            Some(Arc::clone(auth))
                        }
                        PlaneAuth::UserToken(_) => None,
                    },
                }),
                Leaves::Source(source) => CtxLeaves::Source(Arc::clone(source)),
            },
        }
    }

    /// Re-mint the plane leaf on the CURRENT valid token (ADR-0018 Decision 3's
    /// rotation mutator) — thin delegating wrapper. See `SupervisorCtx::rotate_leaf`
    /// for the lock-discipline contract (shared with the supervisor loop so there is
    /// exactly one implementation of this security-critical path).
    pub async fn rotate_leaf(&self) -> Result<(), VaultError> {
        self.supervisor_ctx().rotate_leaf().await
    }

    /// Best-effort revoke of a token this client minted; a user's stored token is never revoked.
    #[must_use = "a failed revoke may leave the token valid until its TTL; report it"]
    pub async fn shutdown(&self) -> Result<(), RevokeFailure> {
        self.shutdown_within(PLANE_SHUTDOWN_BOUND).await
    }

    /// The current and superseded revokes run together under one `bound`.
    async fn shutdown_within(&self, bound: std::time::Duration) -> Result<(), RevokeFailure> {
        // Retire the transport credential FIRST — clear the resolver slot (a live listener
        // stops presenting a leaf) and the identity — so shutdown actually retires the cert
        // regardless of whether the token revoke below succeeds. Same lock-step order as
        // `expire` (slot before identity, under the identity write guard).
        {
            let mut guard = self.identity.write().expect("identity lock poisoned");
            if let Some(slot) = self
                .cert_sink
                .read()
                .expect("cert_sink lock poisoned")
                .as_ref()
            {
                slot.store(None);
            }
            *guard = None;
        }
        let Leaves::Vault(vault) = &self.leaves else {
            return Ok(());
        };
        let revokes = async {
            tokio::join!(
                Self::revoke_current(vault),
                vault.superseded.revoke(&vault.vault_addr, &vault.vault_ca)
            )
        };
        let Ok((current, _)) = tokio::time::timeout(bound, revokes).await else {
            return Err(RevokeFailure::Refused(format!(
                "the revokes did not finish within {}s",
                bound.as_secs()
            )));
        };
        current?;
        vault.superseded.unrevoked().map_or(Ok(()), Err)
    }

    async fn revoke_current(vault: &VaultLeaves) -> Result<(), RevokeFailure> {
        if !vault.auth.token_source().revoked_by_the_client() || !vault.token.live() {
            return Ok(());
        }
        // BOUNDED (#240, review round 4): the kernel aborts the credential
        // supervisor before this on every path, so the lock is free in
        // practice — an aborted task is dropped at its next poll, a moment.
        // If it is not, the wait is bounded by the same timeout as the revoke
        // itself, and a token whose revoke could not start may stay valid
        // until its TTL, logged; `PLANE_SHUTDOWN_BOUND` is the sum, and the unit files'
        // stop timeouts are derived from it.
        let client = match tokio::time::timeout(PLANE_HTTP_TIMEOUT, vault.client.lock()).await {
            Ok(c) => c,
            Err(_elapsed) => return Err(RevokeFailure::Busy),
        };
        match vault.revoke_minted_token(&client).await {
            Some(Err(e)) => Err(RevokeFailure::Refused(crate::vault_error_text(&e))),
            Some(Ok(())) | None => Ok(()),
        }
    }
}

/// Why shutdown could not revoke the minted token, which may stay valid until its TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokeFailure {
    Busy,
    Refused(String),
}

impl std::fmt::Display for RevokeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevokeFailure::Busy => write!(
                f,
                "token revoke-self on shutdown skipped: the client was busy for {}s (the token may stay valid until its TTL)",
                PLANE_HTTP_TIMEOUT.as_secs()
            ),
            RevokeFailure::Refused(e) => write!(
                f,
                "token revoke-self on shutdown failed: {e} (the token may stay valid until its TTL)"
            ),
        }
    }
}

/// A cheap, `'static`-safe handle to a `PlaneClient`'s shareable pieces (built by
/// `PlaneClient::supervisor_ctx`) — the credential supervisor's I/O surface
/// (`supervisor_run.rs`, T3). All fields are `Arc`-backed except two small owned
/// `String`s (cloned once at construction); every method here mirrors the lock
/// discipline reviewed in `PlaneClient::mint`/`expire`/`shutdown`.
pub(crate) struct SupervisorCtx {
    identity: Arc<RwLock<Option<PlaneIdentity>>>,
    cert_sink: Arc<RwLock<Option<Arc<ArcSwapOption<CertifiedKey>>>>>,
    lease_secs: Arc<AtomicU64>,
    leaf_issued_at: Arc<AtomicU64>,
    leaf_ttl_secs: Arc<AtomicU64>,
    subject: PlaneSubject,
    deployment_id: String,
    plane_key: PlaneKey,
    leaves: CtxLeaves,
}

enum CtxLeaves {
    Vault(VaultCtx),
    Source(Arc<dyn LeafSource>),
}

struct VaultCtx {
    client: Arc<Mutex<VaultClient>>,
    pki_int_mount: String,
    token: TokenSlot,
    superseded: Superseded,
    vault_addr: String,
    vault_ca: PathBuf,
    login: Option<Arc<AppRoleAuth>>,
}

fn no_token() -> VaultError {
    VaultError::Renew("this plane client holds no Vault token".into())
}

impl SupervisorCtx {
    /// Whether this client holds a Vault token for the supervisor to renew.
    pub(crate) fn renews_a_token(&self) -> bool {
        matches!(self.leaves, CtxLeaves::Vault(_))
    }

    fn vault(&self) -> Option<&VaultCtx> {
        match &self.leaves {
            CtxLeaves::Vault(vault) => Some(vault),
            CtxLeaves::Source(_) => None,
        }
    }

    /// The last-known token lease (seconds); 0 before the first mint.
    pub(crate) fn current_lease_secs(&self) -> u64 {
        self.lease_secs.load(Ordering::Relaxed)
    }

    /// `(leaf_age_secs, leaf_ttl_secs)` off the ACTUAL issued validity window —
    /// `rotate_now`'s two inputs.
    pub(crate) fn leaf_age_and_ttl_secs(&self) -> (u64, u64) {
        let issued = self.leaf_issued_at.load(Ordering::Relaxed);
        let ttl = self.leaf_ttl_secs.load(Ordering::Relaxed);
        let now = maknae_io::now_unix().unwrap_or(0);
        (now.saturating_sub(issued), ttl)
    }

    /// One token-renewal attempt against the CURRENT token (no re-auth — `mint()`
    /// must have run first). Updates `lease_secs` from THIS renewal's response on
    /// success (Vault may shorten the lease near `token_max_ttl`) and returns the
    /// fresh lease so the caller can compute the next cadence / retry budget.
    pub(crate) async fn renew_token_once(&self) -> Result<u64, VaultError> {
        let vault = self.vault().ok_or_else(no_token)?;
        let c = vault.client.lock().await;
        vault.token.renewing();
        let auth = vaultrs::token::renew_self(&*c, None).await.map_err(|e| {
            if matches!(e, vaultrs::error::ClientError::APIError { code, .. } if code < 500) {
                vault.token.renewal_refused();
            }
            VaultError::Renew(crate::vault_error_text(&e))
        })?;
        self.lease_secs
            .store(auth.lease_duration, Ordering::Relaxed);
        vault.token.renewed(auth.lease_duration);
        Ok(auth.lease_duration)
    }

    /// A fresh AppRole login with the standing SecretID, for a token at its max TTL or
    /// past renewing. The old token is revoked only once the new one is in hand.
    /// Between the login's answer and the new token's install there is no await, so an
    /// abort leaves every issued token either current or held for revocation.
    pub(crate) async fn log_in_again(&self) -> Result<u64, LoginRefusal> {
        let Some((vault, auth)) = self
            .vault()
            .and_then(|vault| vault.login.as_ref().map(|auth| (vault, auth)))
        else {
            return Err(LoginRefusal::Refused(VaultError::Auth(
                "no AppRole login to log in again with".into(),
            )));
        };
        let mut c = vault.client.lock().await;
        log_in_recorded(
            auth,
            &mut c,
            &vault.token,
            &vault.superseded,
            &self.lease_secs,
        )
        .await
        .map(|token| token.lease_duration)
    }

    /// True once no token a login replaced is left unrevoked.
    pub(crate) async fn revoke_superseded(&self) -> bool {
        match self.vault() {
            Some(vault) => vault
                .superseded
                .revoke(&vault.vault_addr, &vault.vault_ca)
                .await
                .is_ok(),
            None => true,
        }
    }

    /// Fail-closed retirement: clear the resolver slot (if bound) THEN the identity,
    /// under a single identity WRITE lock so a racing mint (which also takes
    /// `identity.write()`) cannot interleave into a torn state. Mirrors
    /// `PlaneClient::shutdown` / the old `spawn_renewal`'s `expire` closure. Used when
    /// the renewal retry budget is exhausted (`RetryAction::FailClosed`) and when
    /// leaf-rotation fails sustainedly.
    pub(crate) fn expire_now(&self) -> VaultError {
        let mut guard = self.identity.write().expect("identity lock poisoned");
        if let Some(slot) = self
            .cert_sink
            .read()
            .expect("cert_sink lock poisoned")
            .as_ref()
        {
            slot.store(None);
        }
        *guard = None;
        VaultError::RenewalExpired
    }

    /// Re-mint the plane leaf on the CURRENT valid token — the leaf-rotation loop's
    /// mutator (ADR-0018 Decision 3).
    ///
    /// **Lock discipline mirrors `PlaneClient::mint` exactly (client.rs `mint`,
    /// commit block at :272-273 in the original layout):** the async `pki/sign` call
    /// (`sign_leaf_for`) runs to completion with NO identity lock held. THEN a
    /// synchronous block takes `identity.write()` and installs the new leaf —
    /// `*guard = Some(new_identity); slot.store(Some(new_ck));`, identity-then-slot,
    /// mint's own order — with **NOTHING awaited inside that block**. Holding the std
    /// `RwLock` write guard across the sign `.await` is forbidden here: it would let
    /// one in-flight rotation block every OTHER thread that needs the identity lock
    /// (including the TLS resolver's hot-path reads and a concurrent `mint`/`expire`)
    /// for the full round-trip to Vault, and — because this is `#![forbid(unsafe_code)]`
    /// with no `unsafe` escape hatch and no compiler lint that catches "sync guard
    /// held across an await point" — the only enforcement is this comment plus code
    /// review; the structure below (sign happens entirely BEFORE the `.write()` call
    /// is even taken) makes the mistake syntactically impossible to reintroduce by
    /// accident, since the guard variable doesn't exist yet during the `.await`.
    ///
    /// On failure the CURRENT identity/token are left untouched (fail-safe, not
    /// fail-closed): the token here is REUSED, not newly issued like `mint()`'s, so
    /// unlike `mint()` there is nothing to revoke. The supervisor loop
    /// (`supervisor_run.rs`) retries rotation within the same retry-window discipline
    /// as token renewal and falls back to `expire_now()` only on SUSTAINED failure.
    pub(crate) async fn rotate_leaf(&self) -> Result<(), VaultError> {
        let vault = match &self.leaves {
            CtxLeaves::Vault(vault) => vault,
            CtxLeaves::Source(source) => return self.issue(source.as_ref()).await.map(drop),
        };
        let client = vault.client.lock().await;
        let (key_der, leaf_pem, chain_pem) = sign_leaf_for(
            &self.subject,
            &self.deployment_id,
            &vault.pki_int_mount,
            self.plane_key,
            &client,
        )
        .await?;
        let (issued_at, ttl_secs) = leaf_validity_unix(&leaf_pem)?;

        let id = PlaneIdentity(Arc::new(IdentityInner {
            plane_key: self.plane_key,
            leaf_pem,
            key_der,
            chain_pem,
        }));
        self.install(id, issued_at, ttl_secs)
    }

    fn install(&self, id: PlaneIdentity, issued_at: u64, ttl_secs: u64) -> Result<(), VaultError> {
        // Commit under the identity WRITE lock — synchronous only, NO `.await`
        // inside. identity-then-slot order (mint's own order).
        {
            let mut guard = self.identity.write().expect("identity lock poisoned");
            let sink = self
                .cert_sink
                .read()
                .expect("cert_sink lock poisoned")
                .clone();
            match sink {
                Some(slot) => {
                    // A build failure commits nothing: the old leaf stays live.
                    let ck = crate::tls::certified_key_from_identity(&id)?;
                    *guard = Some(id);
                    slot.store(Some(ck));
                }
                None => {
                    *guard = Some(id);
                }
            }
        }
        self.leaf_issued_at.store(issued_at, Ordering::Relaxed);
        self.leaf_ttl_secs.store(ttl_secs, Ordering::Relaxed);
        Ok(())
    }

    /// A new key and request, then a leaf from `source` checked against both.
    async fn issue(&self, source: &dyn LeafSource) -> Result<PlaneIdentity, VaultError> {
        let (key_der, csr_pem) =
            generate_plane_csr(&self.subject, &self.deployment_id, self.plane_key)?;
        let key_der = MaknaeSecretBytes::new(key_der).map_err(|e| secret_error("plane key", e))?;
        let csr_der = pem_der(&csr_pem, "CERTIFICATE REQUEST")?;
        let asked = maknae_crypto::ca::csr_public_key(&csr_der)
            .map_err(|e| VaultError::CsrGen(e.to_string()))?;
        let leaf = source.issue(&csr_der).await?;
        verify_uri_san(
            &leaf,
            &SanRule::for_subject(&self.subject, &self.deployment_id),
        )
        .map_err(|e| VaultError::Issue(format!("the leaf does not name this component: {e:?}")))?;
        if leaf_public_key(&leaf)? != asked {
            return Err(VaultError::Issue(
                "the leaf is not for the key this component made".into(),
            ));
        }
        let (issued_at, ttl_secs) = leaf_validity_der(&leaf)?;
        let id = PlaneIdentity(Arc::new(IdentityInner {
            plane_key: self.plane_key,
            leaf_pem: der_to_pem(&leaf),
            key_der,
            chain_pem: Vec::new(),
        }));
        self.install(id.clone(), issued_at, ttl_secs)?;
        Ok(id)
    }
}

// The credential-permission tests exercise the Unix-only mode check; gate the whole
// module to unix so the crate still compiles + tests on non-Unix targets.
#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::rcgen;
    use std::os::unix::fs::PermissionsExt;
    use zeroize::Zeroizing;

    fn tmpfile(name: &str, mode: u32) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mv-cred-{}-{}", std::process::id(), name));
        std::fs::write(&p, "secret-id-value-xyz").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn secret_credential_rejects_group_other_access() {
        let p = tmpfile("open", 0o644);
        assert!(matches!(
            read_secret_credential(&p),
            Err(VaultError::InsecureCredential { .. })
        ));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn read_secret_credential_returns_zeroizing_string_at_compile_time() {
        let _: fn(&std::path::Path) -> Result<Zeroizing<String>, VaultError> =
            read_secret_credential;
    }

    #[test]
    fn secret_credential_accepts_owner_only() {
        let p = tmpfile("secure", 0o600);
        assert_eq!(
            read_secret_credential(&p).unwrap().as_str(),
            "secret-id-value-xyz"
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn secret_credential_accepts_a_relative_path() {
        let name = format!("mv-relative-{}", std::process::id());
        let path = std::path::PathBuf::from(&name);
        std::fs::write(&path, "relative-secret").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let got = read_secret_credential(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got.unwrap().as_str(), "relative-secret");
    }

    // ---- from_document plane dispatch (Task 4) ---------------------------------
    //
    // `$CREDENTIALS_DIRECTORY` is process-wide; without this lock these tests can
    // interleave across cargo's multi-threaded test runner (env-lock pattern per
    // bins/maknae/src/cli.rs's ENV_LOCK / crates/maknae-msgs/src/lib.rs's ENV_LOCK).
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct DispatchFixture(std::path::PathBuf);
    impl DispatchFixture {
        fn self_signed_pem() -> String {
            let params = rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            params.self_signed(&key).unwrap().pem()
        }

        /// A complete config dir: `core`+`vault` document, CA-pin trio, and the
        /// kernel plane's AppRole id — everything `from_document` needs EXCEPT
        /// the SecretID files/dirs themselves, which each test wires up per
        /// scenario.
        fn new(tag: &str, extra_vault_yaml: &str) -> Self {
            Self::with_addr(tag, "https://v.example:8200", extra_vault_yaml)
        }

        fn with_addr(tag: &str, addr: &str, extra_vault_yaml: &str) -> Self {
            // `assert_fips_provider()` (inside `from_document_with_secret`) reads the
            // PROCESS-GLOBAL rustls default provider; install it here (idempotent —
            // a no-op if some other test already did) rather than relying on test
            // execution order, matching every other provider-touching test in this
            // crate (resolver.rs, transport_tests.rs, tls.rs all do this same call at
            // their own point of use).
            maknae_crypto::init().unwrap();
            let p =
                std::env::temp_dir().join(format!("mv-dispatch-{}-{}", std::process::id(), tag));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(p.join("tls")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            let yaml = format!(
                "core:\n  deployment_id: dev-01\nvault:\n  addr: {addr}\n{extra_vault_yaml}"
            );
            let cfg_path = p.join("maknae.yaml");
            std::fs::write(&cfg_path, yaml).unwrap();
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            for f in [
                "tls/maknae-root-ca.crt",
                "tls/maknae-int-ca.crt",
                "tls/vault-ca.crt",
            ] {
                std::fs::write(p.join(f), Self::self_signed_pem()).unwrap();
            }
            std::fs::write(p.join("maknaed-approle-id"), "maknaed-role-id\n").unwrap();
            DispatchFixture(p)
        }

        fn doc(&self) -> Document {
            load_config(
                &self.0,
                &[SectionSpec {
                    name: VAULT_SECTION.to_string(),
                    required: true,
                }],
            )
            .expect("fixture config loads")
        }
    }
    impl Drop for DispatchFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_daemon_refuses_to_build_its_vault_client_from_a_bad_user_auth() {
        let fx = DispatchFixture::new("bad-user-auth", "  user_auth:\n    type: ldap\n");
        let built = PlaneClient::from_document(&fx.doc(), &fx.0, Plane::Kernel);
        assert!(matches!(built, Err(VaultError::UnknownUserAuth(t)) if t == "ldap"));
    }

    /// #318: an inherited `VAULT_TOKEN` must NOT become the daemon's client
    /// token. It is a vaultrs 0.8.0 settings DEFAULT (`default_token`), and
    /// `harden()` replaces only the reqwest client — it keeps vaultrs's token
    /// middleware — so an unstated token reaches the wire on the AppRole login.
    /// There is no legitimate source for one: `AuthMethod` has a single
    /// variant, AppRole. OBSERVED FAILING before `.token("")` was stated, with
    /// this exact sentinel in the settings.
    ///
    /// The client IDENTITY is deliberately NOT asserted here, because an
    /// assertion on THIS function cannot go red: `default_identity` always runs
    /// and always reads VAULT_CLIENT_CERT/KEY, but only the `Identity`
    /// construction inside it is `#[cfg(feature = "rustls")]`, and this crate
    /// takes `rustls-no-provider` — so it returns None however good the pair
    /// is, with or without our `.identity(None)`. The identity question is
    /// answered by the TWO tests BELOW instead, which can:
    /// `the_linked_vaultrs_cannot_build_a_client_identity_from_the_environment`
    /// asks the compiled dependency, and
    /// `the_vaultrs_feature_posture_keeps_the_env_client_identity_compiled_out`
    /// reads the manifest that decides it.
    ///
    /// Held under `ENV_LOCK` (the pattern this crate already uses) because
    /// `set_var` races any concurrent read in this test binary.
    #[test]
    fn the_daemon_settings_refuse_an_inherited_token() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("VAULT_TOKEN", "inherited-operator-token-318");
        let built = plane_settings(
            "https://vault.example:8200",
            Path::new("/etc/maknae/tls/vault-ca.crt"),
        );
        std::env::remove_var("VAULT_TOKEN");
        let settings = built.expect("settings build");
        assert!(
            settings.token.is_empty(),
            "an inherited VAULT_TOKEN reached the daemon's client settings: {:?}",
            settings.token
        );
        // The property #240b stated, re-asserted here so one test covers all
        // three environment-sourced settings this constructor must refuse.
        assert!(settings.verify, "TLS verification must be stated on");
        // #318 round 3: the HARD timeout moved into this function with the
        // extraction, and `client.rs` is mutation-excluded as "network I/O", so
        // deleting `.timeout(..)` would be both unkillable and unasserted — the
        // unbounded-client failure this function's own comment documents at
        // length. Asserted here so the exclusion note's claim of compensating
        // controls is true of every property the function states, not three of
        // four.
        assert_eq!(settings.timeout, Some(PLANE_HTTP_TIMEOUT));
    }

    /// #318, round 2: the COMPILED behaviour behind the manifest test below.
    /// The manifest test reads text and so cannot see feature unification; this
    /// one asks the linked `vaultrs` directly, with both variables pointing at
    /// a REAL cert/key pair, whether it will build an identity from them —
    /// `.identity(..)` deliberately NOT stated, because stating it is what
    /// makes the question unanswerable. Under `rustls` this goes red; under
    /// `rustls-no-provider` the `Identity` construction is compiled out and the
    /// answer is None however good the pair is.
    ///
    /// This is the assertion an earlier round deleted as "vacuous". It was
    /// vacuous as a guard on OUR `.identity(None)` — which makes it None
    /// regardless — and load-bearing as a guard on the DEPENDENCY, which is the
    /// thing actually keeping the env path shut. Same bytes, different subject.
    #[test]
    fn the_linked_vaultrs_cannot_build_a_client_identity_from_the_environment() {
        let _g = ENV_LOCK.lock().unwrap();
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["inherited.identity.318".into()]).expect("params");
        let cert = params.self_signed(&kp).unwrap();
        let base = std::env::temp_dir().join(format!("mv-318-identity-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let (cert_path, key_path) = (base.join("client.crt"), base.join("client.key"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, kp.serialize_pem()).unwrap();

        std::env::set_var("VAULT_CLIENT_CERT", &cert_path);
        std::env::set_var("VAULT_CLIENT_KEY", &key_path);
        let built = VaultClientSettingsBuilder::default()
            .address("https://vault.example:8200")
            .ca_certs(vec![cert_path.to_string_lossy().to_string()])
            .verify(true)
            .token("")
            .build();
        std::env::remove_var("VAULT_CLIENT_CERT");
        std::env::remove_var("VAULT_CLIENT_KEY");
        let _ = std::fs::remove_dir_all(&base);

        assert!(
            built.expect("settings build").identity.is_none(),
            "the linked vaultrs built a client identity from the environment: the \
             `rustls` feature is reachable, and every plane's `.identity(None)` is \
             now the ONLY thing closing that path"
        );
    }

    /// #318: the reason `VAULT_CLIENT_CERT`/`VAULT_CLIENT_KEY` cannot reach any
    /// of the three Vault clients is a FEATURE posture, not a statement in our
    /// code — the `Identity` construction inside vaultrs's `default_identity`
    /// is `#[cfg(feature = "rustls")]` (the function itself always runs and
    /// always reads the two variables), and this crate takes
    /// `rustls-no-provider`, which is a DIFFERENT feature
    /// (vaultrs 0.8.0 `Cargo.toml`: `rustls = ["rustify/rustls"]`,
    /// `rustls-no-provider = ["rustify/rustls-no-provider"]`). Switching to
    /// `rustls` — or letting `default-features` back on, since the default IS
    /// `rustls` — silently re-opens an environment-supplied client identity on
    /// every plane.
    ///
    /// **That is a CONSEQUENCE of the feature choice, not its reason.** The
    /// manifest records the reason: from reqwest 0.13 the `rustls` feature
    /// installs the non-FIPS aws-lc-rs provider as the process default and
    /// races the FIPS provider `maknae_crypto` installs. This test guards BOTH
    /// properties with one assertion, because one line of manifest carries
    /// them both — and neither was checked by anything before #318.
    #[test]
    fn the_vaultrs_feature_posture_keeps_the_env_client_identity_compiled_out() {
        let manifest = include_str!("../Cargo.toml");
        let dep = manifest
            .lines()
            .find(|l| l.starts_with("vaultrs = "))
            .expect("a `vaultrs = ` dependency line");
        assert!(
            dep.contains("default-features = false"),
            "vaultrs's default feature is `rustls`, which compiles the \
             VAULT_CLIENT_CERT/KEY identity path back in: {dep}"
        );
        assert!(
            dep.contains("\"rustls-no-provider\"") && !dep.contains("\"rustls\""),
            "only `rustls-no-provider` keeps `default_identity` compiled out: {dep}"
        );
    }

    /// The regression guard (round-1 C1, mandatory per plan review): `Plane::Kernel`
    /// with a POPULATED `$CREDENTIALS_DIRECTORY` resolves THERE — never the CLI
    /// order — even though `dir` has no `maknaed-secret-id` file of its own (so a
    /// bug that fell through to `dir`-relative resolution would fail closed with
    /// `Io`, not silently pass).
    #[test]
    fn kernel_dispatch_prefers_credentials_directory_never_cli_order() {
        let _g = ENV_LOCK.lock().unwrap();
        let fx = DispatchFixture::new("kernel-cd", "");
        let creds_dir =
            std::env::temp_dir().join(format!("mv-dispatch-creds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&creds_dir);
        std::fs::create_dir_all(&creds_dir).unwrap();
        std::fs::write(creds_dir.join("maknaed-secret-id"), "kernel-secret-value").unwrap();

        std::env::set_var("CREDENTIALS_DIRECTORY", &creds_dir);
        let doc = fx.doc();
        let result = PlaneClient::from_document(&doc, &fx.0, Plane::Kernel);
        std::env::remove_var("CREDENTIALS_DIRECTORY");
        let _ = std::fs::remove_dir_all(&creds_dir);

        let client = result.expect("Kernel resolves via $CREDENTIALS_DIRECTORY");
        assert_eq!(
            client.secret_source(),
            Some(CredentialSourceKind::CredentialsDirectory)
        );
    }

    /// `$CREDENTIALS_DIRECTORY` UNSET → `Plane::Kernel` falls through to the next
    /// configured source (`vault.insecure_plaintext_secret_path`), proving the
    /// resolution order isn't hardcoded to always pick `CredentialsDirectory`.
    #[test]
    fn kernel_dispatch_falls_through_when_credentials_directory_unset() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("CREDENTIALS_DIRECTORY");
        let plain = std::env::temp_dir().join(format!("mv-dispatch-plain-{}", std::process::id()));
        std::fs::write(&plain, "plaintext-secret-value").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o600)).unwrap();

        let fx = DispatchFixture::new(
            "kernel-plain",
            &format!(
                "  insecure_plaintext_secret_path: {}\n",
                plain.to_string_lossy()
            ),
        );
        let doc = fx.doc();
        let client = PlaneClient::from_document(&doc, &fx.0, Plane::Kernel)
            .expect("Kernel falls through to the configured plaintext path");
        assert_eq!(
            client.secret_source(),
            Some(CredentialSourceKind::PlaintextPath)
        );
        let _ = std::fs::remove_file(&plain);
    }

    #[test]
    fn the_cli_plane_has_no_approle_path_and_reads_no_daemon_credential() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::new("cli-no-approle", "");
        let creds_dir =
            std::env::temp_dir().join(format!("mv-dispatch-cli-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&creds_dir);
        std::fs::create_dir_all(&creds_dir).unwrap();
        std::env::set_var("CREDENTIALS_DIRECTORY", &creds_dir);
        let doc = fx.doc();
        let built = PlaneClient::from_document(&doc, &fx.0, Plane::Cli);
        let direct = PlaneClient::from_document_with_secret(
            &doc,
            &fx.0,
            Plane::Cli,
            MaknaeSecret::new(Zeroizing::new("cli-secret-value".into())).unwrap(),
        );
        std::env::remove_var("CREDENTIALS_DIRECTORY");
        let _ = std::fs::remove_dir_all(&creds_dir);
        for (what, got) in [
            ("from_document", built),
            ("from_document_with_secret", direct),
        ] {
            match got {
                Err(VaultError::CredentialSource(m)) => {
                    assert!(m.contains("PlaneClient::for_user"), "{what}: {m}")
                }
                Err(e) => panic!("{what}: expected the no-AppRole refusal, got {e}"),
                Ok(_) => panic!("{what}: the CLI plane built an AppRole client"),
            }
        }
    }

    /// #76: the daemon's keychain pointer is found under private/ and wins over the plaintext arm.
    #[test]
    #[cfg(target_os = "macos")]
    fn kernel_dispatch_finds_the_pointer_under_private_and_prefers_it() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("CREDENTIALS_DIRECTORY");
        let plain = std::env::temp_dir().join(format!("mv-dispatch-kcpriv-{}", std::process::id()));
        std::fs::write(&plain, "plaintext-secret-value").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o600)).unwrap();

        let fx = DispatchFixture::new(
            "kernel-keychain-private",
            &format!(
                "  insecure_plaintext_secret_path: {}\n",
                plain.to_string_lossy()
            ),
        );
        std::fs::create_dir_all(fx.0.join("private")).unwrap();
        std::fs::write(
            fx.0.join("private")
                .join(crate::KeychainPlane::Daemon.pointer_file()),
            "",
        )
        .unwrap();

        let doc = fx.doc();
        let result = PlaneClient::from_document(&doc, &fx.0, Plane::Kernel);
        let _ = std::fs::remove_file(&plain);

        match result {
            Err(VaultError::WrongAccount {
                expected: "_maknae",
                ..
            }) => {}
            Err(e) => panic!(
                "expected WrongAccount(_maknae) proving the pointer was found under \
                 private/ and beat the plaintext arm, got a different error: {e}"
            ),
            Ok(_) => panic!(
                "expected WrongAccount(_maknae); got Ok — the pointer under private/ \
                 was not found (or lost to the plaintext arm)"
            ),
        }
    }

    /// #76: a broken keychain pointer refuses; it never downgrades to the plaintext arm.
    #[test]
    #[cfg(target_os = "macos")]
    fn kernel_dispatch_refuses_a_symlinked_pointer_over_plaintext() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("CREDENTIALS_DIRECTORY");
        let plain = std::env::temp_dir().join(format!("mv-dispatch-kclink-{}", std::process::id()));
        std::fs::write(&plain, "plaintext-secret-value").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o600)).unwrap();

        let fx = DispatchFixture::new(
            "kernel-keychain-symlink",
            &format!(
                "  insecure_plaintext_secret_path: {}\n",
                plain.to_string_lossy()
            ),
        );
        std::fs::create_dir_all(fx.0.join("private")).unwrap();
        std::os::unix::fs::symlink(
            fx.0.join("private").join("gone"),
            fx.0.join("private")
                .join(crate::KeychainPlane::Daemon.pointer_file()),
        )
        .unwrap();

        let doc = fx.doc();
        let result = PlaneClient::from_document(&doc, &fx.0, Plane::Kernel);
        let _ = std::fs::remove_file(&plain);

        match result {
            Err(VaultError::KeychainPointer(_)) => {}
            Err(e) => panic!("expected KeychainPointer, got {e}"),
            Ok(c) => panic!("downgraded to {:?}", c.secret_source()),
        }
    }

    #[cfg(target_os = "macos")]
    fn kernel_outcome_with_private(
        tag: &str,
        creds: Option<&str>,
        wire_private: impl FnOnce(&Path),
    ) -> Result<CredentialSourceKind, VaultError> {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let plain = std::env::temp_dir().join(format!("mv-dispatch-{tag}-{}", std::process::id()));
        std::fs::write(&plain, "plaintext-secret-value").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fx = DispatchFixture::new(
            tag,
            &format!(
                "  insecure_plaintext_secret_path: {}\n",
                plain.to_string_lossy()
            ),
        );
        wire_private(&fx.0);
        match creds {
            Some(c) => std::env::set_var("CREDENTIALS_DIRECTORY", c),
            None => std::env::remove_var("CREDENTIALS_DIRECTORY"),
        }
        let doc = fx.doc();
        let result = PlaneClient::from_document(&doc, &fx.0, Plane::Kernel);
        std::env::remove_var("CREDENTIALS_DIRECTORY");
        let _ = std::fs::remove_file(&plain);
        result.map(|c| c.secret_source().expect("a client with a Vault login"))
    }

    #[cfg(target_os = "macos")]
    fn valid_pointer_in(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(crate::KeychainPlane::Daemon.pointer_file()), "").unwrap();
    }

    /// #76: a dangling `private` symlink refuses; it never downgrades to plaintext.
    #[test]
    #[cfg(target_os = "macos")]
    fn kernel_dispatch_refuses_a_dangling_private_symlink() {
        let got = kernel_outcome_with_private("kc-private-dangling", None, |cfg| {
            std::os::unix::fs::symlink(cfg.join("gone"), cfg.join("private")).unwrap();
        });
        assert!(
            matches!(got, Err(VaultError::KeychainPointer(_))),
            "{got:?}"
        );
    }

    /// #76: a `private` symlink to a real directory is refused, not followed.
    #[test]
    #[cfg(target_os = "macos")]
    fn kernel_dispatch_refuses_a_private_symlink_to_a_real_dir() {
        let got = kernel_outcome_with_private("kc-private-linked", None, |cfg| {
            valid_pointer_in(&cfg.join("elsewhere"));
            std::os::unix::fs::symlink(cfg.join("elsewhere"), cfg.join("private")).unwrap();
        });
        assert!(
            matches!(got, Err(VaultError::KeychainPointer(_))),
            "{got:?}"
        );
    }

    /// #76: with `private/` absent the plaintext arm is reached.
    #[test]
    #[cfg(target_os = "macos")]
    fn kernel_dispatch_without_private_reaches_plaintext() {
        let got = kernel_outcome_with_private("kc-private-absent", None, |_| {});
        assert!(
            matches!(got, Ok(CredentialSourceKind::PlaintextPath)),
            "{got:?}"
        );
    }

    /// #76: a set `$CREDENTIALS_DIRECTORY` wins over a broken pointer.
    #[test]
    #[cfg(target_os = "macos")]
    fn kernel_dispatch_credentials_directory_wins_over_a_broken_pointer() {
        let creds =
            std::env::temp_dir().join(format!("mv-dispatch-kc-creds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&creds);
        std::fs::create_dir_all(&creds).unwrap();
        std::fs::write(creds.join("maknaed-secret-id"), "kernel-secret-value").unwrap();
        let got = kernel_outcome_with_private("kc-creds-wins", creds.to_str(), |cfg| {
            std::fs::create_dir_all(
                cfg.join("private")
                    .join(crate::KeychainPlane::Daemon.pointer_file()),
            )
            .unwrap();
        });
        let _ = std::fs::remove_dir_all(&creds);
        assert!(
            matches!(got, Ok(CredentialSourceKind::CredentialsDirectory)),
            "{got:?}"
        );
    }

    /// #76: an exported-but-empty `$CREDENTIALS_DIRECTORY` refuses even beside a valid pointer.
    #[test]
    #[cfg(target_os = "macos")]
    fn kernel_dispatch_empty_credentials_directory_still_refuses() {
        let got = kernel_outcome_with_private("kc-creds-empty", Some(""), |cfg| {
            valid_pointer_in(&cfg.join("private"));
        });
        assert!(
            matches!(got, Err(VaultError::CredentialSource(_))),
            "{got:?}"
        );
    }

    const DEAD_VAULT: &str = "https://127.0.0.1:1";

    fn user_token() -> MaknaeSecret {
        MaknaeSecret::vault_token(Zeroizing::new("hvs.user-token-sentinel".into())).unwrap()
    }

    fn current_thread(paused: bool) -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(paused)
            .build()
            .unwrap()
    }

    #[test]
    fn the_leaf_age_is_measured_against_the_wall_clock() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("leaf-age", DEAD_VAULT, "");
        let client = PlaneClient::for_user(&fx.doc(), &fx.0, user_token()).unwrap();
        let read = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        let issued = read() - 100;
        client.leaf_issued_at.store(issued, Ordering::Relaxed);
        client.leaf_ttl_secs.store(300, Ordering::Relaxed);
        let before = read();
        let (age, ttl) = client.supervisor_ctx().leaf_age_and_ttl_secs();
        let after = read();
        assert!((before - issued..=after - issued).contains(&age), "{age}");
        assert_eq!(ttl, 300);
    }

    #[test]
    fn the_leaf_expiry_is_unknown_before_a_mint_and_read_from_the_issued_window() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("leaf-not-after", DEAD_VAULT, "");
        let client = PlaneClient::for_user(&fx.doc(), &fx.0, user_token()).unwrap();
        assert_eq!(client.leaf_not_after_secs(), None);
        client.leaf_issued_at.store(1_000, Ordering::Relaxed);
        client.leaf_ttl_secs.store(300, Ordering::Relaxed);
        assert_eq!(client.leaf_not_after_secs(), Some(1_300));
    }

    #[test]
    fn a_user_token_client_is_the_cli_plane_and_reads_no_approle_file() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("user-plane", DEAD_VAULT, "");
        std::fs::remove_file(fx.0.join("maknaed-approle-id")).unwrap();
        let client = PlaneClient::for_user(&fx.doc(), &fx.0, user_token()).unwrap();
        assert_eq!(client.subject, PlaneSubject::Fixed(Plane::Cli));
        assert_eq!(
            client.vault_side().auth.token_source(),
            PlaneTokenSource::StoredUserLogin
        );
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(client.mint()),
            Err(VaultError::Sign(_))
        ));
        assert!(client.current_identity().is_none());
    }

    #[test]
    fn the_supervisor_refuses_a_user_token_client_before_any_renewal() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("user-supervisor", DEAD_VAULT, "");
        let client = PlaneClient::for_user(&fx.doc(), &fx.0, user_token()).unwrap();
        let rt = current_thread(false);
        let got = rt.block_on(async { client.spawn_supervisor().await.unwrap() });
        assert!(
            matches!(&got, VaultError::Renew(m) if m == "a stored user login is never renewed by the credential supervisor"),
            "{got:?}"
        );
    }

    #[test]
    fn only_an_approle_client_sends_revoke_self() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("revoke-gate", DEAD_VAULT, "");
        let doc = fx.doc();
        let user = PlaneClient::for_user(&doc, &fx.0, user_token()).unwrap();
        let approle = PlaneClient::from_document_with_secret(
            &doc,
            &fx.0,
            Plane::Kernel,
            MaknaeSecret::new(Zeroizing::new("secret-id-sentinel".into())).unwrap(),
        )
        .unwrap();
        assert_eq!(
            approle.vault_side().auth.token_source(),
            PlaneTokenSource::AppRoleLogin
        );
        let rt = current_thread(false);
        rt.block_on(async {
            let held = user.vault_side().client.lock().await;
            assert!(user.vault_side().revoke_minted_token(&held).await.is_none());
            let held = approle.vault_side().client.lock().await;
            assert!(approle
                .vault_side()
                .revoke_minted_token(&held)
                .await
                .is_none());
            approle.vault_side().token.leased(0);
            assert!(matches!(
                approle.vault_side().revoke_minted_token(&held).await,
                Some(Err(_))
            ));
        });
        assert!(matches!(
            rt.block_on(approle.mint()),
            Err(VaultError::Auth(_))
        ));
    }

    #[test]
    fn a_user_token_client_shuts_down_without_reaching_for_its_vault_client() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("user-shutdown", DEAD_VAULT, "");
        let doc = fx.doc();
        let user = PlaneClient::for_user(&doc, &fx.0, user_token()).unwrap();
        let approle = PlaneClient::from_document_with_secret(
            &doc,
            &fx.0,
            Plane::Kernel,
            MaknaeSecret::new(Zeroizing::new("secret-id-sentinel".into())).unwrap(),
        )
        .unwrap();
        approle.vault_side().token.leased(0);
        let rt = current_thread(true);
        rt.block_on(async {
            for (label, client, waits) in [("user", user, false), ("approle", approle, true)] {
                let vault = Arc::clone(&client.vault_side().client);
                let _busy = vault.lock().await;
                let done =
                    tokio::time::timeout(std::time::Duration::from_secs(1), client.shutdown())
                        .await;
                assert_eq!(done.is_err(), waits, "{label}");
            }
        });
    }

    fn agent_login(dir: &Path, addr: &str) -> AgentLogin {
        AgentLogin {
            config_dir: dir.to_path_buf(),
            addr: addr.to_string(),
            trust_domain: "dev-01".to_string(),
            pki_int_mount: crate::DEFAULT_PKI_INT_MOUNT.to_string(),
            plane_key: PlaneKey::ALL[0],
            approle_mount: "agents-approle-sentinel".to_string(),
            role_id: "agent-role-id-sentinel".to_string(),
            agent: crate::agent_enroll::AgentId::parse("hobi").unwrap(),
        }
    }

    #[test]
    fn agent_login_uses_the_agent_mount_and_role() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("agent-login", DEAD_VAULT, "");
        std::fs::remove_file(fx.0.join("maknaed-approle-id")).unwrap();
        let secret = MaknaeSecret::new(Zeroizing::new("agent-secret-sentinel".into())).unwrap();
        let client = PlaneClient::for_agent(&agent_login(&fx.0, DEAD_VAULT), secret).unwrap();
        match &client.vault_side().auth {
            PlaneAuth::AgentAppRole(auth) => {
                assert_eq!(auth.approle_mount, "agents-approle-sentinel");
                assert_eq!(auth.role_id, "agent-role-id-sentinel");
                assert_eq!(auth.secret_id.expose(), "agent-secret-sentinel");
            }
            PlaneAuth::AppRole(_) => panic!("an agent logged in on the kernel's AppRole"),
            PlaneAuth::UserToken(_) => panic!("an agent logged in with a user token"),
        }
        assert_eq!(
            client.subject,
            crate::PlaneSubject::Agent(crate::agent_enroll::AgentId::parse("hobi").unwrap())
        );
        assert_eq!(client.deployment_id(), "dev-01");
        assert_eq!(
            client.vault_side().auth.token_source(),
            PlaneTokenSource::AppRoleLogin
        );
        let sealed = if cfg!(target_os = "macos") {
            CredentialSourceKind::Keychain
        } else {
            CredentialSourceKind::CredentialsDirectory
        };
        assert_eq!(client.secret_source(), Some(sealed));
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(client.mint()),
            Err(VaultError::Auth(_))
        ));
    }

    #[test]
    fn a_wrapped_read_as_self_carries_the_clients_own_login_or_nothing() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("agent-wrapped-read", DEAD_VAULT, "");
        let secret = MaknaeSecret::new(Zeroizing::new("s".into())).unwrap();
        let client = PlaneClient::for_agent(&agent_login(&fx.0, DEAD_VAULT), secret).unwrap();
        assert_eq!(
            client.subject(),
            &crate::PlaneSubject::Agent(crate::agent_enroll::AgentId::parse("hobi").unwrap())
        );
        let rt = current_thread(false);
        let read = || {
            rt.block_on(client.read_wrapped_as_self(
                "maknae-kv",
                "maknae/agents/hobi/openai",
                crate::USER_KEY_WRAP_TTL,
            ))
        };
        let before = read();
        assert!(
            matches!(
                before,
                Err(VaultError::InvalidSecret {
                    what: "user token",
                    ..
                })
            ),
            "a read before any login must send nothing: {before:?}"
        );
        rt.block_on(async {
            client
                .vault_side()
                .client
                .lock()
                .await
                .set_token("hvs.sentinel-629")
        });
        let after = read();
        assert!(
            matches!(
                after,
                Err(VaultError::VaultTransport {
                    op: "wrapped KV read",
                    ..
                })
            ),
            "a read after login goes to the client's own Vault: {after:?}"
        );
    }

    #[test]
    fn a_wrapped_read_as_self_does_not_hold_the_client_lock_while_it_waits_on_vault() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let rt = current_thread(false);
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = format!("https://{}", listener.local_addr().unwrap());
        let fx = DispatchFixture::with_addr("agent-wrapped-unlocked", &addr, "");
        let secret = MaknaeSecret::new(Zeroizing::new("s".into())).unwrap();
        let client = Arc::new(PlaneClient::for_agent(&agent_login(&fx.0, &addr), secret).unwrap());
        rt.block_on(async {
            client
                .vault_side()
                .client
                .lock()
                .await
                .set_token("hvs.sentinel-629");
            let reader = Arc::clone(&client);
            let read = tokio::spawn(async move {
                reader
                    .read_wrapped_as_self(
                        "maknae-kv",
                        "maknae/agents/hobi/openai",
                        crate::USER_KEY_WRAP_TTL,
                    )
                    .await
            });
            let (_held_open, _) = listener.accept().await.unwrap();
            assert!(
                client.vault_side().client.try_lock().is_ok(),
                "the client lock is held across the Vault round trip"
            );
            read.abort();
        });
    }

    #[test]
    fn an_agent_login_refuses_a_plaintext_vault_or_a_bad_trust_domain() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = DispatchFixture::with_addr("agent-login-bad", DEAD_VAULT, "");
        let secret = || MaknaeSecret::new(Zeroizing::new("s".into())).unwrap();
        let plain = agent_login(&fx.0, "http://127.0.0.1:1");
        assert!(matches!(
            PlaneClient::for_agent(&plain, secret()),
            Err(VaultError::InvalidAddr(_))
        ));
        let mut bad_td = agent_login(&fx.0, DEAD_VAULT);
        bad_td.trust_domain = "Not A Domain".into();
        assert!(matches!(
            PlaneClient::for_agent(&bad_td, secret()),
            Err(VaultError::InvalidDeploymentId(_))
        ));
        let mut bad_mount = agent_login(&fx.0, DEAD_VAULT);
        bad_mount.approle_mount = "auth/maknae-agent-approle".into();
        assert!(matches!(
            PlaneClient::for_agent(&bad_mount, secret()),
            Err(VaultError::InvalidMount(m)) if m.starts_with("agent approle_mount")
        ));
        let mut kernel_mount = agent_login(&fx.0, DEAD_VAULT);
        kernel_mount.approle_mount = crate::DEFAULT_APPROLE_MOUNT.into();
        assert!(matches!(
            PlaneClient::for_agent(&kernel_mount, secret()),
            Err(VaultError::InvalidMount(m)) if m.contains("kernel")
        ));
        for role_id in ["", "  "] {
            let mut no_role = agent_login(&fx.0, DEAD_VAULT);
            no_role.role_id = role_id.into();
            assert!(matches!(
                PlaneClient::for_agent(&no_role, secret()),
                Err(VaultError::ConfigShape { key: "role_id", .. })
            ));
        }
    }

    fn credentials(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in files {
            std::fs::write(dir.path().join(name), body).unwrap();
        }
        dir
    }

    fn approle(client: &PlaneClient) -> &AppRoleAuth {
        match &client.vault_side().auth {
            PlaneAuth::AppRole(auth) | PlaneAuth::AgentAppRole(auth) => auth,
            PlaneAuth::UserToken(_) => panic!("a member logged in with a user token"),
        }
    }

    fn egress_login(dir: &Path) -> EgressLogin {
        EgressLogin {
            addr: DEAD_VAULT.into(),
            trust_domain: "egress-td-sentinel".into(),
            pki_int_mount: "egress-pki-sentinel".into(),
            plane_key: PlaneKey::MlDsa87,
            approle_mount: "egress-approle-sentinel".into(),
            role_id: "egress-role-sentinel".into(),
            credential: crate::EGRESS_SECRET_ID_CRED_NAME.into(),
            ca_dir: dir.join("tls"),
            keychain_dir: dir.to_path_buf(),
        }
    }

    #[test]
    fn for_member_reads_its_own_credential_names() {
        let fx = DispatchFixture::with_addr("member-creds", DEAD_VAULT, "");
        let creds = credentials(&[
            ("maknae-tool-run-people-approle-id", "people-role\n"),
            ("maknae-tool-run-people-secret-id", "people-secret\n"),
            ("maknae-tool-run-agents-approle-id", "agents-role\n"),
            ("maknae-tool-run-agents-secret-id", "agents-secret\n"),
        ]);
        let env = creds.path().to_str();
        for (audience, role, secret) in [
            (Audience::People, "people-role", "people-secret"),
            (Audience::Agents, "agents-role", "agents-secret"),
        ] {
            let client =
                PlaneClient::for_member_in(&fx.doc(), &fx.0, Member::Runner(audience), env)
                    .unwrap();
            let auth = approle(&client);
            assert_eq!(auth.role_id, role);
            assert_eq!(auth.secret_id.expose(), secret);
            assert_eq!(auth.approle_mount, crate::DEFAULT_RUNNER_APPROLE_MOUNT);
            assert_eq!(client.subject, PlaneSubject::Fixed(Plane::Runner(audience)));
            assert_eq!(client.deployment_id(), "dev-01");
            assert_eq!(
                client.vault_side().auth.token_source(),
                PlaneTokenSource::AppRoleLogin
            );
            assert_eq!(
                client.secret_source(),
                Some(CredentialSourceKind::CredentialsDirectory)
            );
        }

        let kernels = credentials(&[
            ("maknaed-secret-id", "kernel-secret\n"),
            ("maknaed-approle-id", "kernel-role\n"),
        ]);
        for audience in [Audience::People, Audience::Agents] {
            assert!(matches!(
                PlaneClient::for_member_in(
                    &fx.doc(),
                    &fx.0,
                    Member::Runner(audience),
                    kernels.path().to_str(),
                ),
                Err(VaultError::Io { .. })
            ));
        }
        let only_people = credentials(&[
            ("maknae-tool-run-people-approle-id", "r"),
            ("maknae-tool-run-people-secret-id", "s"),
        ]);
        assert!(matches!(
            PlaneClient::for_member_in(
                &fx.doc(),
                &fx.0,
                Member::Runner(Audience::Agents),
                only_people.path().to_str(),
            ),
            Err(VaultError::Io { path, .. })
                if path.ends_with("maknae-tool-run-agents-approle-id")
        ));
        for env in [None, Some("")] {
            assert!(matches!(
                PlaneClient::for_member_in(&fx.doc(), &fx.0, Member::Runner(Audience::People), env),
                Err(VaultError::CredentialSource(_))
            ));
        }
    }

    #[test]
    fn a_runner_never_logs_in_on_the_kernels_mount() {
        let fx = DispatchFixture::with_addr(
            "runner-kernel-mount",
            DEAD_VAULT,
            "  runner_approle_path: maknae-approle\n",
        );
        let creds = credentials(&[
            ("maknae-tool-run-people-approle-id", "r"),
            ("maknae-tool-run-people-secret-id", "s"),
        ]);
        assert!(matches!(
            PlaneClient::for_member_in(
                &fx.doc(),
                &fx.0,
                Member::Runner(Audience::People),
                creds.path().to_str(),
            ),
            Err(VaultError::InvalidMount(m)) if m.contains("kernel")
        ));
        let other = DispatchFixture::with_addr(
            "runner-own-mount",
            DEAD_VAULT,
            "  runner_approle_path: runners-sentinel\n",
        );
        let client = PlaneClient::for_member_in(
            &other.doc(),
            &other.0,
            Member::Runner(Audience::People),
            creds.path().to_str(),
        )
        .unwrap();
        assert_eq!(approle(&client).approle_mount, "runners-sentinel");
    }

    #[test]
    fn the_egress_client_is_built_from_its_own_login_alone() {
        let fx = DispatchFixture::with_addr("member-egress", DEAD_VAULT, "");
        let creds = credentials(&[(crate::EGRESS_SECRET_ID_CRED_NAME, "egress-secret\n")]);
        let env = creds.path().to_str();
        let login = egress_login(&fx.0);
        let client = PlaneClient::for_egress(&login, env).unwrap();
        let auth = approle(&client);
        assert_eq!(auth.role_id, "egress-role-sentinel");
        assert_eq!(auth.secret_id.expose(), "egress-secret");
        assert_eq!(auth.approle_mount, "egress-approle-sentinel");
        assert_eq!(client.subject, PlaneSubject::Fixed(Plane::Egress));
        assert_eq!(client.deployment_id(), "egress-td-sentinel");
        assert_eq!(client.vault_side().pki_int_mount, "egress-pki-sentinel");
        assert_eq!(client.vault_side().vault_addr, DEAD_VAULT);
        assert_eq!(client.vault_side().vault_ca, fx.0.join("tls/vault-ca.crt"));
        assert_eq!(
            client.secret_source(),
            Some(CredentialSourceKind::CredentialsDirectory)
        );
        let refused = |login: EgressLogin| PlaneClient::for_egress(&login, env).err();
        assert!(matches!(
            refused(EgressLogin {
                credential: "other-name".into(),
                ..login.clone()
            }),
            Some(VaultError::Io { path, .. }) if path.ends_with("other-name")
        ));
        assert!(matches!(
            refused(EgressLogin {
                role_id: " ".into(),
                ..login.clone()
            }),
            Some(VaultError::ConfigShape { key: "role_id", .. })
        ));
        assert!(matches!(
            refused(EgressLogin {
                approle_mount: "auth/x".into(),
                ..login.clone()
            }),
            Some(VaultError::InvalidMount(m)) if m.starts_with("egress approle_mount")
        ));
        assert!(matches!(
            refused(EgressLogin {
                pki_int_mount: "auth/x".into(),
                ..login.clone()
            }),
            Some(VaultError::InvalidMount(m)) if m.starts_with("egress pki_int_mount")
        ));
        assert!(matches!(
            refused(EgressLogin {
                addr: "http://127.0.0.1:1".into(),
                ..login.clone()
            }),
            Some(VaultError::InvalidAddr(_))
        ));
        assert!(matches!(
            refused(EgressLogin {
                trust_domain: "Not A Domain".into(),
                ..login.clone()
            }),
            Some(VaultError::InvalidDeploymentId(_))
        ));
        assert!(matches!(
            refused(EgressLogin {
                ca_dir: fx.0.clone(),
                ..login
            }),
            Some(VaultError::Io { path, .. }) if path.ends_with(crate::INT_CA_FILE)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_egress_client_resolves_the_keychain_pointer_on_darwin() {
        let fx = DispatchFixture::with_addr("member-egress-keychain", DEAD_VAULT, "");
        let none = PlaneClient::for_egress(&egress_login(&fx.0), None);
        assert!(matches!(none, Err(VaultError::CredentialSource(_))));
        std::fs::write(fx.0.join(crate::KeychainPlane::Egress.pointer_file()), "").unwrap();
        let seal_key_only = PlaneClient::for_egress(&egress_login(&fx.0), None);
        assert!(matches!(
            seal_key_only,
            Err(VaultError::CredentialSource(_))
        ));
        let pointer =
            fx.0.join(crate::KeychainPlane::EgressSecretId.pointer_file());
        std::fs::write(&pointer, "").unwrap();
        let reached = PlaneClient::for_egress(&egress_login(&fx.0), None);
        assert!(matches!(reached, Err(VaultError::WrongAccount { .. })));
    }

    fn proxy_login(dir: &Path) -> EgressLogin {
        EgressLogin {
            trust_domain: "proxy-td-sentinel".into(),
            pki_int_mount: "proxy-pki-sentinel".into(),
            approle_mount: "proxy-approle-sentinel".into(),
            role_id: "proxy-role-sentinel".into(),
            credential: crate::PROXY_SECRET_ID_CRED_NAME.into(),
            ..egress_login(dir)
        }
    }

    #[test]
    fn the_proxy_client_is_built_from_its_own_login_alone() {
        let fx = DispatchFixture::with_addr("member-proxy", DEAD_VAULT, "");
        let creds = credentials(&[
            (crate::PROXY_SECRET_ID_CRED_NAME, "proxy-secret\n"),
            (crate::EGRESS_SECRET_ID_CRED_NAME, "egress-secret\n"),
        ]);
        let env = creds.path().to_str();
        let login = proxy_login(&fx.0);
        let client = PlaneClient::for_proxy(&login, env).unwrap();
        let auth = approle(&client);
        assert_eq!(auth.role_id, "proxy-role-sentinel");
        assert_eq!(auth.secret_id.expose(), "proxy-secret");
        assert_eq!(auth.approle_mount, "proxy-approle-sentinel");
        assert_eq!(client.subject, PlaneSubject::Fixed(Plane::Proxy));
        assert_eq!(client.deployment_id(), "proxy-td-sentinel");
        assert_eq!(client.vault_side().pki_int_mount, "proxy-pki-sentinel");
        assert_eq!(
            client.secret_source(),
            Some(CredentialSourceKind::CredentialsDirectory)
        );
        let refused = |login: EgressLogin| PlaneClient::for_proxy(&login, env).err();
        assert!(matches!(
            refused(EgressLogin {
                approle_mount: "auth/x".into(),
                ..login.clone()
            }),
            Some(VaultError::InvalidMount(m)) if m.starts_with("proxy approle_mount")
        ));
        let empty = credentials(&[(crate::PROXY_SECRET_ID_CRED_NAME, "\n")]);
        assert!(matches!(
            PlaneClient::for_proxy(&login, empty.path().to_str()).err(),
            Some(VaultError::InvalidSecret {
                what: "proxy SecretID",
                ..
            })
        ));
    }

    #[test]
    fn the_proxy_never_logs_in_with_a_plaintext_secret() {
        let fx = DispatchFixture::with_addr("member-proxy-plaintext", DEAD_VAULT, "");
        let login = proxy_login(&fx.0);
        for dir in [&login.keychain_dir, &login.ca_dir] {
            std::fs::write(dir.join(crate::PROXY_SECRET_ID_CRED_NAME), "proxy-secret\n").unwrap();
        }
        assert!(matches!(
            PlaneClient::for_proxy(&login, None).err(),
            Some(VaultError::CredentialSource(m)) if m.starts_with("no proxy SecretID source")
        ));
        assert!(matches!(
            PlaneClient::for_proxy(&login, Some("")).err(),
            Some(VaultError::CredentialSource(m)) if m.contains("exported but empty")
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_proxy_client_reads_only_its_own_keychain_pointer_on_darwin() {
        let fx = DispatchFixture::with_addr("member-proxy-keychain", DEAD_VAULT, "");
        let egress_pointer =
            fx.0.join(crate::KeychainPlane::EgressSecretId.pointer_file());
        std::fs::write(&egress_pointer, "").unwrap();
        assert!(matches!(
            PlaneClient::for_proxy(&proxy_login(&fx.0), None),
            Err(VaultError::CredentialSource(_))
        ));
        let pointer =
            fx.0.join(crate::KeychainPlane::ProxySecretId.pointer_file());
        std::fs::write(&pointer, "").unwrap();
        assert!(matches!(
            PlaneClient::for_proxy(&proxy_login(&fx.0), None),
            Err(VaultError::WrongAccount {
                expected: "_maknae-proxy",
                ..
            })
        ));
    }

    #[test]
    fn a_helper_logs_in_as_its_agent_under_its_own_subject() {
        let fx = DispatchFixture::with_addr("member-helper", DEAD_VAULT, "");
        let creds = credentials(&[(
            crate::agent_enroll::AGENT_CREDENTIAL_NAME,
            "helper-secret\n",
        )]);
        let client = PlaneClient::for_member_in(
            &fx.doc(),
            &fx.0,
            Member::Helper(agent_login(&fx.0, DEAD_VAULT)),
            creds.path().to_str(),
        )
        .unwrap();
        match &client.vault_side().auth {
            PlaneAuth::AgentAppRole(auth) => {
                assert_eq!(auth.role_id, "agent-role-id-sentinel");
                assert_eq!(auth.secret_id.expose(), "helper-secret");
                assert_eq!(auth.approle_mount, "agents-approle-sentinel");
            }
            PlaneAuth::AppRole(_) | PlaneAuth::UserToken(_) => {
                panic!("a helper logged in on the wrong auth")
            }
        }
        assert_eq!(
            client.subject,
            PlaneSubject::Helper(crate::agent_enroll::AgentId::parse("hobi").unwrap())
        );
        assert!(matches!(
            PlaneClient::for_member_in(
                &fx.doc(),
                &fx.0,
                Member::Helper(agent_login(&fx.0, DEAD_VAULT)),
                None,
            ),
            Err(VaultError::CredentialSource(m)) if m.contains("CREDENTIALS_DIRECTORY")
        ));
    }

    #[test]
    fn the_control_planes_members_cannot_use_the_kernels_constructor() {
        let fx = DispatchFixture::with_addr("member-from-document", DEAD_VAULT, "");
        for plane in [
            Plane::Runner(Audience::People),
            Plane::Runner(Audience::Agents),
            Plane::Egress,
            Plane::Proxy,
        ] {
            assert!(
                matches!(
                    PlaneClient::from_document(&fx.doc(), &fx.0, plane),
                    Err(VaultError::CredentialSource(m)) if m.contains("for_member")
                ),
                "{plane:?}"
            );
        }
    }

    fn auth_reply(lease: u64) -> String {
        format!(
            r#"{{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{{"client_token":"hvs.sentinel-874","accessor":"a","policies":[],"token_policies":[],"metadata":null,"lease_duration":{lease},"renewable":true,"entity_id":"","token_type":"service","orphan":true}}}}"#
        )
    }

    /// An AppRole client against a stub Vault whose login answers `login`, whose
    /// revoke-self answers each of `revokes` in turn, then 500; `pki/sign` fails.
    fn stub_member(
        tag: &str,
        login: u16,
        revokes: &[u16],
    ) -> (crate::stub_vault::StubVault, DispatchFixture, PlaneClient) {
        stub_member_renewing(tag, login, 3600, revokes, (500, 0))
    }

    /// As [`stub_member`], with a token leased for `lease` seconds and renew-self
    /// answering `renew`: its status, and the lease it grants on 200.
    fn stub_member_renewing(
        tag: &str,
        login: u16,
        lease: u64,
        revokes: &[u16],
        renew: (u16, u64),
    ) -> (crate::stub_vault::StubVault, DispatchFixture, PlaneClient) {
        let queue = std::sync::Mutex::new(std::collections::VecDeque::from(revokes.to_vec()));
        let vault = crate::stub_vault::StubVault::start(move |_, path| {
            if path.ends_with("/login") && login == 200 {
                (200, auth_reply(lease))
            } else if path.ends_with("/login") {
                (login, r#"{"errors":["sentinel-874-login"]}"#.into())
            } else if path.ends_with("/renew-self") && renew.0 == 999 {
                std::thread::sleep(std::time::Duration::from_millis(800));
                (200, auth_reply(renew.1))
            } else if path.ends_with("/renew-self") && renew.0 == 200 {
                (200, auth_reply(renew.1))
            } else if path.ends_with("/renew-self") {
                (renew.0, r#"{"errors":["permission denied"]}"#.into())
            } else if path.ends_with("/revoke-self") {
                let status = queue.lock().unwrap().pop_front().unwrap_or(500);
                (status, r#"{"errors":["sentinel-874-revoke"]}"#.into())
            } else {
                (500, r#"{"errors":["sentinel-874-sign"]}"#.into())
            }
        });
        let fx = DispatchFixture::with_addr(tag, &vault.addr, "");
        std::fs::write(fx.0.join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
        let client = PlaneClient::from_document_with_secret(
            &fx.doc(),
            &fx.0,
            Plane::Kernel,
            MaknaeSecret::new(Zeroizing::new("secret-id-sentinel".into())).unwrap(),
        )
        .unwrap();
        (vault, fx, client)
    }

    #[test]
    fn fetch_crl_reads_the_intermediate_mounts_crl_and_a_refused_fetch_is_an_error() {
        let crl = crate::test_pki::TestCa::new(PlaneKey::MlDsa87).crl(&[&[0x80; 20]]);
        let served = crl.clone();
        let vault =
            crate::stub_vault::StubVault::start_bytes(move |method, path| match (method, path) {
                ("GET", "/v1/sentinel-pki-int/crl") => (200, served.clone()),
                ("GET", "/v1/refusing-pki-int/crl") => (403, b"sentinel-crl-refused".to_vec()),
                ("GET", "/v1/oversize-pki-int/crl") => (200, vec![0x30; crate::CRL_MAX_BYTES + 1]),
                _ => (500, Vec::new()),
            });
        let fetch = |mount: &str| {
            let fx = DispatchFixture::with_addr(
                &format!("fetch-crl-{mount}"),
                &vault.addr,
                &format!("  pki_int_mount: {mount}\n"),
            );
            std::fs::write(fx.0.join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
            let client = PlaneClient::from_document_with_secret(
                &fx.doc(),
                &fx.0,
                Plane::Kernel,
                MaknaeSecret::new(Zeroizing::new("secret-id-sentinel".into())).unwrap(),
            )
            .unwrap();
            current_thread(false).block_on(client.fetch_crl())
        };
        assert_eq!(fetch("sentinel-pki-int").unwrap(), crl);
        let refused = fetch("refusing-pki-int").unwrap_err();
        assert!(
            matches!(
                &refused,
                VaultError::VaultStatus {
                    op: "CRL read",
                    status: 403,
                    ..
                }
            ),
            "{refused:?}"
        );
        let oversize = fetch("oversize-pki-int").unwrap_err();
        assert!(
            matches!(&oversize, VaultError::VaultBody { op: "CRL read", why } if why == "body over 5242880 bytes"),
            "{oversize:?}"
        );
        assert!(vault.tokens_seen().is_empty(), "{:?}", vault.tokens_seen());
        assert_eq!(
            vault.seen(),
            ["sentinel-pki-int", "refusing-pki-int", "oversize-pki-int"]
                .map(|m| ("GET".to_string(), format!("/v1/{m}/crl")))
        );
    }

    fn revokes_sent(vault: &crate::stub_vault::StubVault) -> usize {
        vault
            .seen()
            .iter()
            .filter(|(_, path)| path.ends_with("/revoke-self"))
            .count()
    }

    /// Each login issues `hvs.sentinel-874-<n>` after `login_ms`; each revoke-self
    /// answers the next of `revokes` (then 500) after `revoke_ms`.
    fn stub_rotating(
        tag: &str,
        login_ms: u64,
        revokes: &[u16],
        revoke_ms: u64,
    ) -> (crate::stub_vault::StubVault, DispatchFixture, PlaneClient) {
        let queue = std::sync::Mutex::new(std::collections::VecDeque::from(revokes.to_vec()));
        let issued = std::sync::atomic::AtomicU32::new(0);
        let vault = crate::stub_vault::StubVault::start(move |_, path| {
            if path.ends_with("/login") {
                std::thread::sleep(std::time::Duration::from_millis(login_ms));
                let n = issued.fetch_add(1, Ordering::Relaxed) + 1;
                let reply =
                    auth_reply(777).replace("hvs.sentinel-874", &format!("hvs.sentinel-874-{n}"));
                (200, reply)
            } else if path.ends_with("/revoke-self") {
                std::thread::sleep(std::time::Duration::from_millis(revoke_ms));
                let status = queue.lock().unwrap().pop_front().unwrap_or(500);
                (status, r#"{"errors":["sentinel-874-revoke"]}"#.into())
            } else {
                (500, r#"{"errors":["sentinel-874-sign"]}"#.into())
            }
        });
        let fx = DispatchFixture::with_addr(tag, &vault.addr, "");
        std::fs::write(fx.0.join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
        let client = PlaneClient::from_document_with_secret(
            &fx.doc(),
            &fx.0,
            Plane::Kernel,
            MaknaeSecret::new(Zeroizing::new("secret-id-sentinel".into())).unwrap(),
        )
        .unwrap();
        (vault, fx, client)
    }

    fn revoked_tokens(vault: &crate::stub_vault::StubVault) -> Vec<String> {
        vault
            .tokens_seen()
            .into_iter()
            .filter(|(path, _)| path.ends_with("/revoke-self"))
            .map(|(_, token)| token)
            .collect()
    }

    #[test]
    fn logging_in_again_takes_a_fresh_token_and_only_then_revokes_the_old_one() {
        let (vault, _fx, client) = stub_rotating("874-relogin", 0, &[204], 0);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        assert_eq!(rt.block_on(ctx.log_in_again()).unwrap(), 777);
        assert!(client.vault_side().token.live());
        assert_eq!(client.lease_secs.load(Ordering::Relaxed), 777);
        assert_eq!(rt.block_on(ctx.log_in_again()).unwrap(), 777);
        assert!(rt.block_on(ctx.revoke_superseded()));
        let paths: Vec<_> = vault
            .seen()
            .into_iter()
            .map(|(_, path)| path.rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(paths, ["login", "login", "revoke-self"]);
        assert_eq!(revoked_tokens(&vault), ["hvs.sentinel-874-1"]);
    }

    #[test]
    fn a_login_aborted_after_vault_answers_leaves_no_token_unrecorded() {
        let (vault, _fx, client) = stub_rotating("874-relogin-abort", 0, &[204, 204], 800);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        let bound = std::time::Duration::from_millis(400);
        for _ in 0..2 {
            let _ = rt.block_on(async { tokio::time::timeout(bound, ctx.log_in_again()).await });
        }
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        let mut revoked = revoked_tokens(&vault);
        revoked.sort();
        assert_eq!(revoked, ["hvs.sentinel-874-1", "hvs.sentinel-874-2"]);
    }

    #[test]
    fn a_login_cut_off_before_vault_answers_is_reported_by_shutdown() {
        let (_vault, _fx, client) = stub_rotating("874-relogin-cut", 800, &[], 0);
        let rt = current_thread(false);
        let cut = rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                client.supervisor_ctx().log_in_again(),
            )
            .await
        });
        assert!(cut.is_err());
        match rt.block_on(client.shutdown()) {
            Err(RevokeFailure::Refused(why)) => {
                assert!(why.contains("without a recorded answer"), "{why}")
            }
            other => panic!("expected the cut-off login reported, got {other:?}"),
        }
    }

    #[test]
    fn a_superseded_token_whose_revoke_fails_is_retried_then_reported_by_shutdown() {
        let (vault, _fx, client) = stub_rotating("874-superseded", 0, &[500, 500, 500, 500], 0);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        rt.block_on(ctx.log_in_again()).unwrap();
        rt.block_on(ctx.log_in_again()).unwrap();
        assert!(!rt.block_on(ctx.revoke_superseded()));
        assert!(!rt.block_on(ctx.revoke_superseded()));
        assert!(matches!(
            rt.block_on(client.shutdown()),
            Err(RevokeFailure::Refused(_))
        ));
        assert_eq!(client.vault_side().superseded.tokens().len(), 1);
        assert_eq!(
            client.vault_side().superseded.unrevoked(),
            Some(RevokeFailure::Refused(
                "a superseded token is still unrevoked".into()
            ))
        );
        let mut revoked = revoked_tokens(&vault);
        revoked.sort();
        assert_eq!(
            revoked,
            [
                "hvs.sentinel-874-1",
                "hvs.sentinel-874-1",
                "hvs.sentinel-874-1",
                "hvs.sentinel-874-2"
            ]
        );
    }

    /// Logins answer `first` in turn, then a fresh numbered token; revokes answer 204.
    fn stub_logins(
        tag: &str,
        first: Vec<(u16, String)>,
    ) -> (crate::stub_vault::StubVault, DispatchFixture, PlaneClient) {
        let queue = std::sync::Mutex::new(std::collections::VecDeque::from(first));
        let issued = std::sync::atomic::AtomicU32::new(0);
        let vault = crate::stub_vault::StubVault::start(move |_, path| {
            if path.ends_with("/login") {
                if let Some(reply) = queue.lock().unwrap().pop_front() {
                    return reply;
                }
                let n = issued.fetch_add(1, Ordering::Relaxed) + 1;
                (
                    200,
                    auth_reply(777).replace("hvs.sentinel-874", &format!("hvs.sentinel-874-{n}")),
                )
            } else if path.ends_with("/revoke-self") {
                (204, String::new())
            } else {
                (500, r#"{"errors":["sentinel-874-sign"]}"#.into())
            }
        });
        let fx = DispatchFixture::with_addr(tag, &vault.addr, "");
        std::fs::write(fx.0.join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
        let client = PlaneClient::from_document_with_secret(
            &fx.doc(),
            &fx.0,
            Plane::Kernel,
            MaknaeSecret::new(Zeroizing::new("secret-id-sentinel".into())).unwrap(),
        )
        .unwrap();
        (vault, fx, client)
    }

    #[test]
    fn an_unreadable_login_answer_stays_reported_after_a_later_login_succeeds() {
        let (_vault, _fx, client) =
            stub_logins("874-login-unreadable", vec![(200, "{not json".into())]);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(ctx.log_in_again()),
            Err(LoginRefusal::Unknown(_))
        ));
        assert_eq!(rt.block_on(ctx.log_in_again()).unwrap(), 777);
        match rt.block_on(client.shutdown()) {
            Err(RevokeFailure::Refused(why)) => {
                assert!(
                    why.contains("1 login(s) ended without a recorded answer"),
                    "{why}"
                )
            }
            other => panic!("expected the unknown login reported, got {other:?}"),
        }
    }

    #[test]
    fn a_login_vault_could_not_reach_is_reported_by_shutdown() {
        let vault = crate::stub_vault::StubVault::start(|_, _| (500, String::new()));
        let fx = DispatchFixture::with_addr("874-login-unreachable", DEAD_VAULT, "");
        std::fs::write(fx.0.join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
        let client = PlaneClient::from_document_with_secret(
            &fx.doc(),
            &fx.0,
            Plane::Kernel,
            MaknaeSecret::new(Zeroizing::new("secret-id-sentinel".into())).unwrap(),
        )
        .unwrap();
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(client.supervisor_ctx().log_in_again()),
            Err(LoginRefusal::Unknown(_))
        ));
        assert!(rt.block_on(client.mint()).is_err());
        match rt.block_on(client.shutdown()) {
            Err(RevokeFailure::Refused(why)) => {
                assert!(
                    why.contains("2 login(s) ended without a recorded answer"),
                    "{why}"
                )
            }
            other => panic!("expected the unreachable logins reported, got {other:?}"),
        }
    }

    #[test]
    fn a_login_vault_answered_with_a_4xx_leaves_no_token_to_report() {
        let (_vault, _fx, client) = stub_logins(
            "874-login-4xx",
            vec![(404, r#"{"errors":["sentinel-874-login"]}"#.into())],
        );
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(client.supervisor_ctx().log_in_again()),
            Err(LoginRefusal::Refused(_))
        ));
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
    }

    #[test]
    fn a_403_to_either_revoke_leaves_a_live_token_held_and_reported() {
        let (_vault, _fx, client) = stub_rotating("874-revoke-403", 0, &[403, 403], 0);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        rt.block_on(ctx.log_in_again()).unwrap();
        rt.block_on(ctx.log_in_again()).unwrap();
        assert!(matches!(
            rt.block_on(client.shutdown()),
            Err(RevokeFailure::Refused(_))
        ));
        assert!(client.vault_side().token.live());
        assert_eq!(client.vault_side().superseded.tokens().len(), 1);
        assert!(client.vault_side().superseded.unrevoked().is_some());
    }

    #[test]
    fn a_token_awaiting_its_renewal_is_never_presumed_dead() {
        let slot = TokenSlot::default();
        slot.leased(3600);
        assert!(slot.until().is_some());
        slot.renewing();
        assert!(slot.until().is_none());
    }

    #[test]
    fn a_superseded_token_past_its_tracked_expiry_is_released_unasked() {
        let (vault, _fx, client) = stub_rotating("874-superseded-lapsed", 0, &[204], 0);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        rt.block_on(ctx.log_in_again()).unwrap();
        rt.block_on(ctx.log_in_again()).unwrap();
        client.vault_side().superseded.tokens()[0].until = Some(std::time::Instant::now());
        assert!(client.vault_side().superseded.unrevoked().is_none());
        assert!(rt.block_on(ctx.revoke_superseded()));
        assert!(client.vault_side().superseded.tokens().is_empty());
        assert!(revoked_tokens(&vault).is_empty());
    }

    #[test]
    fn a_5xx_login_answer_stays_counted_and_is_reported_by_shutdown() {
        let rt = current_thread(false);
        for status in [500, 502, 503, 504] {
            let (_vault, _fx, client) = stub_logins(
                &format!("874-login-{status}"),
                vec![(status, r#"{"errors":["sentinel-874-login"]}"#.into())],
            );
            let ctx = client.supervisor_ctx();
            assert!(
                matches!(
                    rt.block_on(ctx.log_in_again()),
                    Err(LoginRefusal::Unknown(_))
                ),
                "{status}"
            );
            assert_eq!(rt.block_on(ctx.log_in_again()).unwrap(), 777);
            match rt.block_on(client.shutdown()) {
                Err(RevokeFailure::Refused(why)) => assert!(
                    why.contains("1 login(s) ended without a recorded answer"),
                    "{status}: {why}"
                ),
                other => panic!("{status}: expected the 5xx login reported, got {other:?}"),
            }
        }
    }

    #[test]
    fn shutdown_bounds_the_current_and_superseded_revokes_together() {
        let (_vault, _fx, client) = stub_rotating("874-shutdown-bound", 0, &[], 800);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        for _ in 0..4 {
            rt.block_on(ctx.log_in_again()).unwrap();
        }
        let bound = std::time::Duration::from_millis(1000);
        let started = std::time::Instant::now();
        assert!(rt.block_on(client.shutdown_within(bound)).is_err());
        let took = started.elapsed();
        assert!(
            took < bound + std::time::Duration::from_millis(500),
            "{took:?}"
        );
    }

    #[test]
    fn a_client_held_past_the_bound_leaves_its_token_live_and_reported() {
        let (vault, _fx, client) = stub_rotating("874-shutdown-busy", 0, &[204], 0);
        let rt = current_thread(false);
        rt.block_on(client.supervisor_ctx().log_in_again()).unwrap();
        let held = rt.block_on(client.vault_side().client.lock());
        let ended = rt.block_on(client.shutdown_within(std::time::Duration::from_millis(300)));
        drop(held);
        assert!(matches!(ended, Err(RevokeFailure::Refused(_))), "{ended:?}");
        assert!(client.vault_side().token.live());
        assert_eq!(revokes_sent(&vault), 0);
    }

    #[test]
    fn a_superseded_token_revoked_on_retry_leaves_shutdown_clean() {
        let (_vault, _fx, client) = stub_rotating("874-superseded-ok", 0, &[500, 204, 204], 0);
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        rt.block_on(ctx.log_in_again()).unwrap();
        rt.block_on(ctx.log_in_again()).unwrap();
        assert!(!rt.block_on(ctx.revoke_superseded()));
        assert!(rt.block_on(ctx.revoke_superseded()));
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
    }

    #[test]
    fn a_refused_login_keeps_the_token_it_would_have_replaced() {
        let rt = current_thread(false);
        for (status, denied) in [(400, true), (403, true), (404, false), (500, false)] {
            let (vault, _fx, client) = stub_member(&format!("874-relogin-{status}"), status, &[]);
            client.vault_side().token.leased(3600);
            let refusal = rt.block_on(client.supervisor_ctx().log_in_again());
            assert_eq!(
                matches!(refusal, Err(LoginRefusal::Denied(VaultError::Auth(_)))),
                denied,
                "{status}: {refusal:?}"
            );
            assert!(refusal.is_err());
            assert!(client.vault_side().token.live());
            assert_eq!(revokes_sent(&vault), 0);
        }
    }

    #[test]
    fn a_login_that_failed_leaves_no_token_to_revoke() {
        let (vault, _fx, client) = stub_member("874-login-failed", 400, &[]);
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(client.mint()),
            Err(VaultError::Auth(_))
        ));
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 0);
    }

    #[test]
    fn a_mint_that_revoked_its_own_token_leaves_none_to_revoke() {
        let (vault, _fx, client) = stub_member("874-mint-failed", 200, &[204]);
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        assert_eq!(revokes_sent(&vault), 1);
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_live_token_is_revoked_at_shutdown() {
        let (vault, _fx, client) = stub_member("874-live-revoked", 200, &[500, 204]);
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 2);
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 2);
    }

    #[test]
    fn a_live_token_whose_revoke_fails_is_reported_live() {
        let (vault, _fx, client) = stub_member("874-live-refused", 200, &[500, 500]);
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        assert!(matches!(
            rt.block_on(client.shutdown()),
            Err(RevokeFailure::Refused(_))
        ));
        assert_eq!(revokes_sent(&vault), 2);
    }

    #[test]
    fn a_renewal_refused_with_403_leaves_the_token_to_be_revoked() {
        let (vault, _fx, client) =
            stub_member_renewing("874-renew-403", 200, 3600, &[500, 204], (403, 0));
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        assert!(rt
            .block_on(client.supervisor_ctx().renew_token_once())
            .is_err());
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 2);
    }

    fn age_out(client: &PlaneClient) {
        client.vault_side().token.get().as_mut().unwrap().until =
            std::time::Instant::now().checked_sub(std::time::Duration::from_millis(1));
    }

    #[test]
    fn a_token_past_its_ttl_by_the_clients_clock_is_not_revoked() {
        let (vault, _fx, client) = stub_member_renewing("874-expired", 200, 3600, &[500], (500, 0));
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        assert_eq!(revokes_sent(&vault), 1);
        age_out(&client);
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_token_inside_its_ttl_and_the_margin_is_revoked() {
        let (vault, _fx, client) =
            stub_member_renewing("874-margin", 200, 1, &[500, 204], (500, 0));
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 2);
    }

    #[test]
    fn a_renewed_token_is_revoked_past_its_first_ttl() {
        let (vault, _fx, client) =
            stub_member_renewing("874-renewed", 200, 1, &[500, 204], (200, 3600));
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        age_out(&client);
        assert_eq!(
            rt.block_on(client.supervisor_ctx().renew_token_once())
                .unwrap(),
            3600
        );
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 2);
    }

    #[test]
    fn a_renewal_aborted_in_flight_leaves_the_token_to_be_revoked() {
        let (vault, _fx, client) =
            stub_member_renewing("874-aborted", 200, 3600, &[500, 204], (999, 3600));
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        age_out(&client);
        let ctx = client.supervisor_ctx();
        let renewal = rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                ctx.renew_token_once(),
            )
            .await
        });
        assert!(renewal.is_err());
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 2);
    }

    #[test]
    fn a_renewal_answered_5xx_keeps_the_token_held_past_its_old_expiry() {
        let (_vault, _fx, client) = stub_member_renewing("874-renew-5xx", 200, 3600, &[], (500, 0));
        let ctx = client.supervisor_ctx();
        let rt = current_thread(false);
        rt.block_on(ctx.log_in_again()).unwrap();
        age_out(&client);
        assert!(rt.block_on(ctx.renew_token_once()).is_err());
        assert!(client.vault_side().token.live());
        rt.block_on(ctx.log_in_again()).unwrap();
        assert!(!rt.block_on(ctx.revoke_superseded()));
        assert_eq!(client.vault_side().superseded.tokens().len(), 1);
        assert!(client.vault_side().superseded.unrevoked().is_some());
        assert!(rt.block_on(client.shutdown()).is_err());
    }

    #[test]
    fn a_renewal_vault_refused_keeps_the_expiry_it_had() {
        let (vault, _fx, client) = stub_member_renewing("874-refused", 200, 3600, &[500], (403, 0));
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        age_out(&client);
        assert!(rt
            .block_on(client.supervisor_ctx().renew_token_once())
            .is_err());
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_lease_past_what_the_clock_can_hold_is_revoked() {
        for lease in [u64::MAX - 10, u64::MAX] {
            let (vault, _fx, client) =
                stub_member_renewing("874-overflow", 200, lease, &[500, 204], (500, 0));
            let rt = current_thread(false);
            assert!(rt.block_on(client.mint()).is_err());
            assert_eq!(rt.block_on(client.shutdown()), Ok(()));
            assert_eq!(revokes_sent(&vault), 2, "lease {lease}");
        }
    }

    #[test]
    fn a_token_with_no_ttl_stays_live_until_revoked() {
        let (vault, _fx, client) =
            stub_member_renewing("874-no-ttl", 200, 0, &[500, 204], (500, 0));
        let rt = current_thread(false);
        assert!(rt.block_on(client.mint()).is_err());
        assert_eq!(rt.block_on(client.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 2);
    }

    #[test]
    fn revoke_self_is_sent_from_one_place_behind_the_token_source_gate() {
        let source = include_str!("client.rs");
        let production = source
            .split("#[cfg(all(test, unix))]")
            .next()
            .expect("client.rs has a production part");
        let call = "vaultrs::token::revoke_self(";
        assert_eq!(production.matches(call).count(), 1);
        let gate = production
            .find("fn revoke_minted_token")
            .expect("the gated revoke exists");
        let at = production.find(call).unwrap();
        assert!(at > gate && production[gate..at].contains(".revoked_by_the_client()"));
    }
}
