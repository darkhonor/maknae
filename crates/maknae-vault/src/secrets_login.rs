//! An agent's own Vault login, for the secrets it reads as itself: the AppRole token, its
//! renewal and re-login, and its revoke. It holds no certificate; the agent's leaf is its
//! `PlaneClient`'s, so either can be lost without the other.
use crate::auth::{AppRoleAuth, LoginRefusal};
use crate::{validate_vault_url, VaultApi, VaultError, WrappedSecret};
use maknae_crypto::assert_fips_provider;
use maknae_io::MaknaeSecret;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;
use vaultrs::client::{Client, VaultClient, VaultClientSettings, VaultClientSettingsBuilder};

/// Every Vault HTTP request a [`SecretsLogin`] makes is bounded by this — the login, the
/// renewals and the `revoke-self` at shutdown. Named because the shutdown chains the
/// shipped units wait for carry it.
pub const PLANE_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The bound on [`SecretsLogin::shutdown`]: the wait for the client lock (which the
/// supervisor may hold across one Vault request, and which is bounded at
/// `PLANE_HTTP_TIMEOUT` and then skipped) plus the `revoke-self` itself under
/// `PLANE_HTTP_TIMEOUT`. Named because the shipped units' stop timeouts are held to the
/// chains that carry it (#240, review round 4).
pub const PLANE_SHUTDOWN_BOUND: std::time::Duration = PLANE_HTTP_TIMEOUT.saturating_mul(2);

/// The Vault login an agent's enrolled client file names.
#[derive(Clone, Debug)]
pub struct AgentLogin {
    /// Holds `tls/vault-ca.crt`.
    pub config_dir: PathBuf,
    pub url: String,
    pub approle_mount: String,
    pub role_id: String,
}

impl AgentLogin {
    pub fn from_client(config_dir: &Path, cfg: &maknae_config::AgentClientConfig) -> AgentLogin {
        AgentLogin {
            config_dir: config_dir.to_path_buf(),
            url: cfg.vault_url.clone(),
            approle_mount: cfg.approle_mount.clone(),
            role_id: cfg.role_id.clone(),
        }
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
    async fn revoke(&self, url: &str, vault_ca: &Path) -> Result<(), String> {
        let held: Vec<MaknaeSecret> = {
            let mut tokens = self.tokens();
            tokens.retain(|h| !h.lapsed());
            tokens
                .iter()
                .map(|h| MaknaeSecret::new(zeroize::Zeroizing::new(h.token.expose().to_owned())))
                .collect::<Result<_, _>>()
                .map_err(|e| format!("a superseded Vault token could not be copied: {}", e.why()))?
        };
        if held.is_empty() {
            return Ok(());
        }
        let mut failed = Ok(());
        let api = match VaultApi::new(url, vault_ca) {
            Ok(api) => api,
            Err(e) => {
                eprintln!(
                    "maknae-vault: a superseded Vault token was not revoked: {e}; it is retried"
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
                    eprintln!("maknae-vault: a superseded Vault token was not revoked: {e}; it is retried");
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

/// The AppRole token a login was issued and has not revoked. Only `until` passing, with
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

    fn usable(&self) -> bool {
        self.get()
            .as_ref()
            .is_some_and(|held| held.until.is_none_or(|u| std::time::Instant::now() < u))
    }

    fn revoked(&self) {
        *self.get() = None;
    }
}

fn login_settings(url: &str, vault_ca: &Path) -> Result<VaultClientSettings, VaultError> {
    VaultClientSettingsBuilder::default()
        .address(url)
        .ca_certs(vec![vault_ca.to_string_lossy().to_string()])
        // Stated, not defaulted: vaultrs fills an unset `verify` from VAULT_SKIP_VERIFY,
        // and `harden()` keeps vaultrs's token middleware. The env defaults are `env.rs`'s.
        .verify(true)
        .token("")
        .identity(None)
        // vaultrs defaults `timeout` to None, an unbounded client.
        .timeout(Some(PLANE_HTTP_TIMEOUT))
        .build()
        .map_err(|e| VaultError::Auth(format!("vault client settings: {}", crate::error_chain(&e))))
}

/// An agent's AppRole login to Vault, kept for reading its own secrets.
pub struct SecretsLogin {
    auth: AppRoleAuth,
    client: Mutex<VaultClient>,
    vault_url: String,
    vault_ca: PathBuf,
    token: TokenSlot,
    superseded: Superseded,
    /// The last login's or renewal's token lease (seconds); 0 until the first login.
    lease_secs: AtomicU64,
}

impl SecretsLogin {
    /// The agent's login on its own AppRole mount, trusting `tls/vault-ca.crt` alone.
    pub fn for_agent(login: &AgentLogin, secret_id: MaknaeSecret) -> Result<Self, VaultError> {
        assert_fips_provider()?;
        validate_vault_url(&login.url)?;
        maknae_config::mount_path_is_acceptable(&login.approle_mount)
            .map_err(|why| VaultError::InvalidMount(format!("agent vault.auth.mount {why}")))?;
        if login.role_id.trim().is_empty() {
            return Err(VaultError::ConfigShape {
                key: "vault.auth.role_id",
                want: "a non-empty AppRole RoleID",
            });
        }
        let vault_ca = login.config_dir.join("tls").join("vault-ca.crt");
        let settings = login_settings(&login.url, &vault_ca)?;
        let mut client = VaultClient::new(settings).map_err(|e| {
            VaultError::Auth(format!("vault client: {}", crate::vault_error_text(&e)))
        })?;
        // vaultrs's own client follows redirects and is not HTTPS-only.
        let address = client.settings.address.to_string();
        crate::http::harden(&mut client, &address, &vault_ca, PLANE_HTTP_TIMEOUT)?;
        Ok(SecretsLogin {
            auth: AppRoleAuth {
                role_id: login.role_id.clone(),
                secret_id,
                approle_mount: login.approle_mount.clone(),
            },
            client: Mutex::new(client),
            vault_url: login.url.clone(),
            vault_ca,
            token: TokenSlot::default(),
            superseded: Superseded::default(),
            lease_secs: AtomicU64::new(0),
        })
    }

    /// An AppRole login with the standing SecretID; a token it replaces is held for
    /// revocation.
    pub async fn log_in(&self) -> Result<(), VaultError> {
        let mut client = self.client.lock().await;
        let token = log_in_recorded(
            &self.auth,
            &mut client,
            &self.token,
            &self.superseded,
            &self.lease_secs,
        )
        .await
        .map_err(LoginRefusal::into_error)?;
        if !token.renewable {
            eprintln!(
                "maknae-vault: WARNING — the Vault token is not renewable; background \
                 renewal will fail closed at its TTL (check the AppRole role config)"
            );
        }
        Ok(())
    }

    /// Whether this login holds a token whose tracked expiry lies ahead. A renewal
    /// awaiting its answer, or one answered 5xx, does not extend it.
    pub fn live(&self) -> bool {
        self.token.usable()
    }

    /// A response-wrapped KV read as this login. The token is copied under the client
    /// lock, which is released before the read.
    pub async fn read_wrapped_as_self(
        &self,
        kv_mount: &str,
        secret_path: &str,
        wrap_ttl: std::time::Duration,
    ) -> Result<WrappedSecret, VaultError> {
        let token = {
            let client = self.client.lock().await;
            let held = client.settings.token.as_str();
            crate::user_token(crate::secret_source::exact_text(held))?
        };
        VaultApi::new(&self.vault_url, &self.vault_ca)?
            .read_wrapped(&token, kv_mount, secret_path, wrap_ttl)
            .await
    }

    /// Best-effort revoke of the token this login holds and of every token it replaced.
    #[must_use = "a failed revoke may leave the token valid until its TTL; report it"]
    pub async fn shutdown(&self) -> Result<(), RevokeFailure> {
        self.shutdown_within(PLANE_SHUTDOWN_BOUND).await
    }

    /// The current and superseded revokes run together under one `bound`.
    async fn shutdown_within(&self, bound: std::time::Duration) -> Result<(), RevokeFailure> {
        let revokes = async {
            tokio::join!(
                self.revoke_current(),
                self.superseded.revoke(&self.vault_url, &self.vault_ca)
            )
        };
        let Ok((current, _)) = tokio::time::timeout(bound, revokes).await else {
            return Err(RevokeFailure::Refused(format!(
                "the revokes did not finish within {}s",
                bound.as_secs()
            )));
        };
        current?;
        self.superseded.unrevoked().map_or(Ok(()), Err)
    }

    async fn revoke_current(&self) -> Result<(), RevokeFailure> {
        if !self.token.live() {
            return Ok(());
        }
        // The supervisor is aborted before this; `PLANE_SHUTDOWN_BOUND` is this wait plus
        // the revoke.
        let client = match tokio::time::timeout(PLANE_HTTP_TIMEOUT, self.client.lock()).await {
            Ok(c) => c,
            Err(_elapsed) => return Err(RevokeFailure::Busy),
        };
        match self.revoke_held_token(&client).await {
            Some(Err(e)) => Err(RevokeFailure::Refused(crate::vault_error_text(&e))),
            Some(Ok(())) | None => Ok(()),
        }
    }

    async fn revoke_held_token(
        &self,
        client: &VaultClient,
    ) -> Option<Result<(), vaultrs::error::ClientError>> {
        if !self.token.live() {
            return None;
        }
        let revoked = vaultrs::token::revoke_self(client).await;
        if revoked.is_ok() {
            self.token.revoked();
        }
        Some(revoked)
    }

    /// The last-known token lease (seconds); 0 before the first login.
    pub(crate) fn current_lease_secs(&self) -> u64 {
        self.lease_secs.load(Ordering::Relaxed)
    }

    /// One token-renewal attempt against the CURRENT token (no re-auth — `log_in()`
    /// must have run first). Updates `lease_secs` from THIS renewal's response on
    /// success (Vault may shorten the lease near `token_max_ttl`) and returns the
    /// fresh lease so the caller can compute the next cadence / retry budget.
    pub(crate) async fn renew_token_once(&self) -> Result<u64, VaultError> {
        let c = self.client.lock().await;
        self.token.renewing();
        let auth = vaultrs::token::renew_self(&*c, None).await.map_err(|e| {
            if matches!(e, vaultrs::error::ClientError::APIError { code, .. } if code < 500) {
                self.token.renewal_refused();
            }
            VaultError::Renew(crate::vault_error_text(&e))
        })?;
        self.lease_secs
            .store(auth.lease_duration, Ordering::Relaxed);
        self.token.renewed(auth.lease_duration);
        Ok(auth.lease_duration)
    }

    /// A fresh AppRole login with the standing SecretID, for a token at its max TTL or
    /// past renewing. The old token is revoked only once the new one is in hand.
    /// Between the login's answer and the new token's install there is no await, so an
    /// abort leaves every issued token either current or held for revocation.
    pub(crate) async fn log_in_again(&self) -> Result<u64, LoginRefusal> {
        let mut c = self.client.lock().await;
        log_in_recorded(
            &self.auth,
            &mut c,
            &self.token,
            &self.superseded,
            &self.lease_secs,
        )
        .await
        .map(|token| token.lease_duration)
    }

    /// True once no token a login replaced is left unrevoked.
    pub(crate) async fn revoke_superseded(&self) -> bool {
        self.superseded
            .revoke(&self.vault_url, &self.vault_ca)
            .await
            .is_ok()
    }
}

/// Why shutdown could not revoke a token, which may stay valid until its TTL.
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

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::rcgen;
    use zeroize::Zeroizing;

    // `VAULT_TOKEN`, `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY` are process-wide; the tests
    // that set them hold this lock.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    const DEAD_VAULT: &str = "https://127.0.0.1:1";

    fn self_signed_pem() -> String {
        let params = rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    /// A config dir holding `tls/vault-ca.crt` alone.
    fn config_dir(vault_ca_pem: &str) -> tempfile::TempDir {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("tls")).unwrap();
        std::fs::write(dir.path().join("tls/vault-ca.crt"), vault_ca_pem).unwrap();
        dir
    }

    fn agent_login(dir: &Path, url: &str) -> AgentLogin {
        AgentLogin {
            config_dir: dir.to_path_buf(),
            url: url.to_string(),
            approle_mount: "agents-approle-sentinel".to_string(),
            role_id: "agent-role-id-sentinel".to_string(),
        }
    }

    fn secret(text: &str) -> MaknaeSecret {
        MaknaeSecret::new(Zeroizing::new(text.into())).unwrap()
    }

    fn dead_login() -> (tempfile::TempDir, SecretsLogin) {
        let dir = config_dir(&self_signed_pem());
        let login =
            SecretsLogin::for_agent(&agent_login(dir.path(), DEAD_VAULT), secret("s")).unwrap();
        (dir, login)
    }

    fn current_thread(paused: bool) -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(paused)
            .build()
            .unwrap()
    }

    /// vaultrs defaults the token from `VAULT_TOKEN`, and `harden()` keeps its token
    /// middleware, so an unstated token would ride the AppRole login (#318).
    #[test]
    fn the_daemon_settings_refuse_an_inherited_token() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TOKEN", "inherited-operator-token-318");
        let built = login_settings(
            "https://vault.example:8200",
            Path::new("/etc/maknae/tls/vault-ca.crt"),
        );
        std::env::remove_var("VAULT_TOKEN");
        let settings = built.expect("settings build");
        assert!(
            settings.token.is_empty(),
            "an inherited VAULT_TOKEN reached the login's client settings: {:?}",
            settings.token
        );
        assert!(settings.verify, "TLS verification must be stated on");
        assert_eq!(settings.timeout, Some(PLANE_HTTP_TIMEOUT));
    }

    /// Asks the linked vaultrs, with `.identity(..)` unstated, whether it builds a client
    /// identity from a real `VAULT_CLIENT_CERT`/`KEY` pair; only `rustls-no-provider` keeps
    /// that path compiled out (#318).
    #[test]
    fn the_linked_vaultrs_cannot_build_a_client_identity_from_the_environment() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["inherited.identity.318".into()]).expect("params");
        let cert = params.self_signed(&kp).unwrap();
        let base = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (
            base.path().join("client.crt"),
            base.path().join("client.key"),
        );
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

        assert!(
            built.expect("settings build").identity.is_none(),
            "the linked vaultrs built a client identity from the environment: the \
             `rustls` feature is reachable, and every login's `.identity(None)` is \
             now the ONLY thing closing that path"
        );
    }

    /// The feature line that keeps the environment's client identity compiled out, and
    /// rustls's stock provider out of the process (`Cargo.toml`'s vaultrs note).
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

    #[test]
    fn a_token_is_revoked_only_once_a_login_leased_it() {
        let (_dir, login) = dead_login();
        let rt = current_thread(false);
        rt.block_on(async {
            let held = login.client.lock().await;
            assert!(login.revoke_held_token(&held).await.is_none());
            login.token.leased(0);
            assert!(matches!(login.revoke_held_token(&held).await, Some(Err(_))));
        });
        assert!(matches!(
            rt.block_on(login.log_in()),
            Err(VaultError::Auth(_))
        ));
    }

    #[test]
    fn a_login_is_live_while_it_holds_a_token_that_has_not_expired() {
        let (_dir, login) = dead_login();
        assert!(!login.live());
        login.token.leased(3600);
        assert!(login.live());
        login.token.revoked();
        assert!(!login.live());
    }

    #[test]
    fn a_shutdown_with_a_live_token_waits_for_the_vault_client() {
        let (_dir, login) = dead_login();
        login.token.leased(0);
        let rt = current_thread(true);
        rt.block_on(async {
            let _busy = login.client.lock().await;
            let done =
                tokio::time::timeout(std::time::Duration::from_secs(1), login.shutdown()).await;
            assert!(done.is_err());
        });
    }

    #[test]
    fn an_agent_login_is_its_client_files_vault_fields() {
        let text = "agent_id: hobi\nvault:\n  url: https://vault.example:8200\n  auth:\n    type: approle\n    mount: maknae-agent-approle\n    role_id: role-uuid-1\n  kv_mount: maknae-kv\n  agent_prefix: maknae/agents\ndeployment_id: maknae.example\nagent_socket_path: /run/maknae-agent/maknaed.sock\nprompt_max_bytes: 262144\nprovider:\n  provider: openai\n  model: gpt-5.6\n  key:\n    subpath: openai/hobi\n    field: api_key\n  context_tokens: 128000\n";
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let cfg = maknae_config::parse_agent_client(&hobi, text).unwrap();
        let login = AgentLogin::from_client(Path::new("/etc/maknae"), &cfg);
        assert_eq!(login.config_dir, Path::new("/etc/maknae"));
        assert_eq!(login.url, "https://vault.example:8200");
        assert_eq!(login.approle_mount, "maknae-agent-approle");
        assert_eq!(login.role_id, "role-uuid-1");
    }

    #[test]
    fn agent_login_uses_the_agent_mount_and_role() {
        let dir = config_dir(&self_signed_pem());
        let login = SecretsLogin::for_agent(
            &agent_login(dir.path(), DEAD_VAULT),
            secret("agent-secret-sentinel"),
        )
        .unwrap();
        assert_eq!(login.auth.approle_mount, "agents-approle-sentinel");
        assert_eq!(login.auth.role_id, "agent-role-id-sentinel");
        assert_eq!(login.auth.secret_id.expose(), "agent-secret-sentinel");
        assert_eq!(login.vault_url, DEAD_VAULT);
        assert_eq!(login.vault_ca, dir.path().join("tls/vault-ca.crt"));
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(login.log_in()),
            Err(VaultError::Auth(_))
        ));
    }

    #[test]
    fn a_wrapped_read_as_self_carries_the_clients_own_login_or_nothing() {
        let (_dir, login) = dead_login();
        let rt = current_thread(false);
        let read = || {
            rt.block_on(login.read_wrapped_as_self(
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
        rt.block_on(async { login.client.lock().await.set_token("hvs.sentinel-629") });
        let after = read();
        assert!(
            matches!(
                after,
                Err(VaultError::VaultTransport {
                    op: "wrapped KV read",
                    ..
                })
            ),
            "a read after login goes to the login's own Vault: {after:?}"
        );
    }

    #[test]
    fn a_wrapped_read_as_self_does_not_hold_the_client_lock_while_it_waits_on_vault() {
        let rt = current_thread(false);
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let dir = config_dir(&self_signed_pem());
        let login =
            Arc::new(SecretsLogin::for_agent(&agent_login(dir.path(), &url), secret("s")).unwrap());
        rt.block_on(async {
            login.client.lock().await.set_token("hvs.sentinel-629");
            let reader = Arc::clone(&login);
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
                login.client.try_lock().is_ok(),
                "the client lock is held across the Vault round trip"
            );
            read.abort();
        });
    }

    #[test]
    fn an_agent_login_refuses_a_plaintext_vault_a_bad_mount_or_no_role() {
        let dir = config_dir(&self_signed_pem());
        let refused = |login: AgentLogin| SecretsLogin::for_agent(&login, secret("s")).err();
        assert!(matches!(
            refused(agent_login(dir.path(), "http://127.0.0.1:1")),
            Some(VaultError::InvalidUrl(_))
        ));
        assert!(matches!(
            refused(AgentLogin {
                approle_mount: "auth/maknae-agent-approle".into(),
                ..agent_login(dir.path(), DEAD_VAULT)
            }),
            Some(VaultError::InvalidMount(m)) if m.starts_with("agent vault.auth.mount")
        ));
        for role_id in ["", "  "] {
            assert!(matches!(
                refused(AgentLogin {
                    role_id: role_id.into(),
                    ..agent_login(dir.path(), DEAD_VAULT)
                }),
                Some(VaultError::ConfigShape {
                    key: "vault.auth.role_id",
                    ..
                })
            ));
        }
    }

    #[test]
    fn the_agents_login_trusts_its_vault_ca_file_and_nothing_else() {
        let vault = crate::stub_vault::StubVault::start(|_, path| match path.ends_with("/login") {
            true => (200, auth_reply(3600)),
            false => (500, String::new()),
        });
        let rt = current_thread(false);
        let own = config_dir(&vault.ca_pem);
        let login =
            SecretsLogin::for_agent(&agent_login(own.path(), &vault.url), secret("s")).unwrap();
        rt.block_on(login.log_in()).unwrap();
        let other = config_dir(&self_signed_pem());
        let login =
            SecretsLogin::for_agent(&agent_login(other.path(), &vault.url), secret("s")).unwrap();
        assert!(matches!(
            rt.block_on(login.log_in()),
            Err(VaultError::Auth(_))
        ));
        assert_eq!(
            vault.seen(),
            [(
                "POST".to_string(),
                "/v1/auth/agents-approle-sentinel/login".to_string()
            )]
        );
    }

    #[test]
    fn a_p256_vault_certificate_is_accepted_by_default() {
        let vault = crate::stub_vault::StubVault::start_with_leaf(
            &maknae_crypto::rcgen::PKCS_ECDSA_P256_SHA256,
            |_, path| match path.ends_with("/login") {
                true => (200, auth_reply(3600)),
                false => (500, String::new()),
            },
        );
        let (vault, _dir, login) = stub_login(vault);
        current_thread(false).block_on(login.log_in()).unwrap();
        assert_eq!(vault.seen().len(), 1);
    }

    fn auth_reply(lease: u64) -> String {
        format!(
            r#"{{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{{"client_token":"hvs.sentinel-874","accessor":"a","policies":[],"token_policies":[],"metadata":null,"lease_duration":{lease},"renewable":true,"entity_id":"","token_type":"service","orphan":true}}}}"#
        )
    }

    fn stub_login(
        vault: crate::stub_vault::StubVault,
    ) -> (
        crate::stub_vault::StubVault,
        tempfile::TempDir,
        SecretsLogin,
    ) {
        let dir = config_dir(&vault.ca_pem);
        let login = SecretsLogin::for_agent(
            &agent_login(dir.path(), &vault.url),
            secret("secret-id-sentinel"),
        )
        .unwrap();
        (vault, dir, login)
    }

    /// A login against a stub Vault whose login answers `login`, whose revoke-self
    /// answers each of `revokes` in turn, then 500.
    fn stub_member(
        login: u16,
        revokes: &[u16],
    ) -> (
        crate::stub_vault::StubVault,
        tempfile::TempDir,
        SecretsLogin,
    ) {
        stub_member_renewing(login, 3600, revokes, (500, 0))
    }

    /// As [`stub_member`], with a token leased for `lease` seconds and renew-self
    /// answering `renew`: its status, and the lease it grants on 200.
    fn stub_member_renewing(
        login: u16,
        lease: u64,
        revokes: &[u16],
        renew: (u16, u64),
    ) -> (
        crate::stub_vault::StubVault,
        tempfile::TempDir,
        SecretsLogin,
    ) {
        let queue = std::sync::Mutex::new(std::collections::VecDeque::from(revokes.to_vec()));
        stub_login(crate::stub_vault::StubVault::start(move |_, path| {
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
                (500, r#"{"errors":["sentinel-874-other"]}"#.into())
            }
        }))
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
        login_ms: u64,
        revokes: &[u16],
        revoke_ms: u64,
    ) -> (
        crate::stub_vault::StubVault,
        tempfile::TempDir,
        SecretsLogin,
    ) {
        let queue = std::sync::Mutex::new(std::collections::VecDeque::from(revokes.to_vec()));
        let issued = std::sync::atomic::AtomicU32::new(0);
        stub_login(crate::stub_vault::StubVault::start(move |_, path| {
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
                (500, r#"{"errors":["sentinel-874-other"]}"#.into())
            }
        }))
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
        let (vault, _dir, login) = stub_rotating(0, &[204], 0);
        let rt = current_thread(false);
        assert_eq!(rt.block_on(login.log_in_again()).unwrap(), 777);
        assert!(login.token.live());
        assert_eq!(login.current_lease_secs(), 777);
        assert_eq!(rt.block_on(login.log_in_again()).unwrap(), 777);
        assert!(rt.block_on(login.revoke_superseded()));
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
        let (vault, _dir, login) = stub_rotating(0, &[204, 204], 800);
        let rt = current_thread(false);
        let bound = std::time::Duration::from_millis(400);
        for _ in 0..2 {
            let _ = rt.block_on(async { tokio::time::timeout(bound, login.log_in_again()).await });
        }
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        let mut revoked = revoked_tokens(&vault);
        revoked.sort();
        assert_eq!(revoked, ["hvs.sentinel-874-1", "hvs.sentinel-874-2"]);
    }

    #[test]
    fn a_login_cut_off_before_vault_answers_is_reported_by_shutdown() {
        let (_vault, _dir, login) = stub_rotating(800, &[], 0);
        let rt = current_thread(false);
        let cut = rt.block_on(async {
            tokio::time::timeout(std::time::Duration::from_millis(100), login.log_in_again()).await
        });
        assert!(cut.is_err());
        match rt.block_on(login.shutdown()) {
            Err(RevokeFailure::Refused(why)) => {
                assert!(why.contains("without a recorded answer"), "{why}")
            }
            other => panic!("expected the cut-off login reported, got {other:?}"),
        }
    }

    #[test]
    fn a_superseded_token_whose_revoke_fails_is_retried_then_reported_by_shutdown() {
        let (vault, _dir, login) = stub_rotating(0, &[500, 500, 500, 500], 0);
        let rt = current_thread(false);
        rt.block_on(login.log_in_again()).unwrap();
        rt.block_on(login.log_in_again()).unwrap();
        assert!(!rt.block_on(login.revoke_superseded()));
        assert!(!rt.block_on(login.revoke_superseded()));
        assert!(matches!(
            rt.block_on(login.shutdown()),
            Err(RevokeFailure::Refused(_))
        ));
        assert_eq!(login.superseded.tokens().len(), 1);
        assert_eq!(
            login.superseded.unrevoked(),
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
        first: Vec<(u16, String)>,
    ) -> (
        crate::stub_vault::StubVault,
        tempfile::TempDir,
        SecretsLogin,
    ) {
        let queue = std::sync::Mutex::new(std::collections::VecDeque::from(first));
        let issued = std::sync::atomic::AtomicU32::new(0);
        stub_login(crate::stub_vault::StubVault::start(move |_, path| {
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
                (500, r#"{"errors":["sentinel-874-other"]}"#.into())
            }
        }))
    }

    #[test]
    fn an_unreadable_login_answer_stays_reported_after_a_later_login_succeeds() {
        let (_vault, _dir, login) = stub_logins(vec![(200, "{not json".into())]);
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(login.log_in_again()),
            Err(LoginRefusal::Unknown(_))
        ));
        assert_eq!(rt.block_on(login.log_in_again()).unwrap(), 777);
        match rt.block_on(login.shutdown()) {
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
        let (_dir, login) = dead_login();
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(login.log_in_again()),
            Err(LoginRefusal::Unknown(_))
        ));
        assert!(rt.block_on(login.log_in()).is_err());
        match rt.block_on(login.shutdown()) {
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
        let (_vault, _dir, login) =
            stub_logins(vec![(404, r#"{"errors":["sentinel-874-login"]}"#.into())]);
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(login.log_in_again()),
            Err(LoginRefusal::Refused(_))
        ));
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
    }

    #[test]
    fn a_403_to_either_revoke_leaves_a_live_token_held_and_reported() {
        let (_vault, _dir, login) = stub_rotating(0, &[403, 403], 0);
        let rt = current_thread(false);
        rt.block_on(login.log_in_again()).unwrap();
        rt.block_on(login.log_in_again()).unwrap();
        assert!(matches!(
            rt.block_on(login.shutdown()),
            Err(RevokeFailure::Refused(_))
        ));
        assert!(login.token.live());
        assert_eq!(login.superseded.tokens().len(), 1);
        assert!(login.superseded.unrevoked().is_some());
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
        let (vault, _dir, login) = stub_rotating(0, &[204], 0);
        let rt = current_thread(false);
        rt.block_on(login.log_in_again()).unwrap();
        rt.block_on(login.log_in_again()).unwrap();
        login.superseded.tokens()[0].until = Some(std::time::Instant::now());
        assert!(login.superseded.unrevoked().is_none());
        assert!(rt.block_on(login.revoke_superseded()));
        assert!(login.superseded.tokens().is_empty());
        assert!(revoked_tokens(&vault).is_empty());
    }

    #[test]
    fn a_5xx_login_answer_stays_counted_and_is_reported_by_shutdown() {
        let rt = current_thread(false);
        for status in [500, 502, 503, 504] {
            let (_vault, _dir, login) = stub_logins(vec![(
                status,
                r#"{"errors":["sentinel-874-login"]}"#.into(),
            )]);
            assert!(
                matches!(
                    rt.block_on(login.log_in_again()),
                    Err(LoginRefusal::Unknown(_))
                ),
                "{status}"
            );
            assert_eq!(rt.block_on(login.log_in_again()).unwrap(), 777);
            match rt.block_on(login.shutdown()) {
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
        let (_vault, _dir, login) = stub_rotating(0, &[], 800);
        let rt = current_thread(false);
        for _ in 0..4 {
            rt.block_on(login.log_in_again()).unwrap();
        }
        let bound = std::time::Duration::from_millis(1000);
        let started = std::time::Instant::now();
        assert!(rt.block_on(login.shutdown_within(bound)).is_err());
        let took = started.elapsed();
        assert!(
            took < bound + std::time::Duration::from_millis(500),
            "{took:?}"
        );
    }

    #[test]
    fn a_client_held_past_the_bound_leaves_its_token_live_and_reported() {
        let (vault, _dir, login) = stub_rotating(0, &[204], 0);
        let rt = current_thread(false);
        rt.block_on(login.log_in_again()).unwrap();
        let held = rt.block_on(login.client.lock());
        let ended = rt.block_on(login.shutdown_within(std::time::Duration::from_millis(300)));
        drop(held);
        assert!(matches!(ended, Err(RevokeFailure::Refused(_))), "{ended:?}");
        assert!(login.token.live());
        assert_eq!(revokes_sent(&vault), 0);
    }

    #[test]
    fn a_superseded_token_revoked_on_retry_leaves_shutdown_clean() {
        let (_vault, _dir, login) = stub_rotating(0, &[500, 204, 204], 0);
        let rt = current_thread(false);
        rt.block_on(login.log_in_again()).unwrap();
        rt.block_on(login.log_in_again()).unwrap();
        assert!(!rt.block_on(login.revoke_superseded()));
        assert!(rt.block_on(login.revoke_superseded()));
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
    }

    #[test]
    fn a_refused_login_keeps_the_token_it_would_have_replaced() {
        let rt = current_thread(false);
        for (status, denied) in [(400, true), (403, true), (404, false), (500, false)] {
            let (vault, _dir, login) = stub_member(status, &[]);
            login.token.leased(3600);
            let refusal = rt.block_on(login.log_in_again());
            assert_eq!(
                matches!(refusal, Err(LoginRefusal::Denied(VaultError::Auth(_)))),
                denied,
                "{status}: {refusal:?}"
            );
            assert!(refusal.is_err());
            assert!(login.token.live());
            assert_eq!(revokes_sent(&vault), 0);
        }
    }

    #[test]
    fn a_login_that_failed_leaves_no_token_to_revoke() {
        let (vault, _dir, login) = stub_member(400, &[]);
        let rt = current_thread(false);
        assert!(matches!(
            rt.block_on(login.log_in()),
            Err(VaultError::Auth(_))
        ));
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 0);
    }

    #[test]
    fn a_live_token_is_revoked_at_shutdown() {
        let (vault, _dir, login) = stub_member(200, &[204]);
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_live_token_whose_revoke_fails_is_reported_live() {
        let (vault, _dir, login) = stub_member(200, &[500]);
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        assert!(matches!(
            rt.block_on(login.shutdown()),
            Err(RevokeFailure::Refused(_))
        ));
        assert!(login.token.live());
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_renewal_refused_with_403_leaves_the_token_to_be_revoked() {
        let (vault, _dir, login) = stub_member_renewing(200, 3600, &[204], (403, 0));
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        assert!(rt.block_on(login.renew_token_once()).is_err());
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    fn age_out(login: &SecretsLogin) {
        login.token.get().as_mut().unwrap().until =
            std::time::Instant::now().checked_sub(std::time::Duration::from_millis(1));
    }

    #[test]
    fn a_token_past_its_ttl_by_the_clients_clock_is_not_revoked() {
        let (vault, _dir, login) = stub_member_renewing(200, 3600, &[], (500, 0));
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        age_out(&login);
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 0);
    }

    #[test]
    fn a_token_inside_its_ttl_and_the_margin_is_revoked() {
        let (vault, _dir, login) = stub_member_renewing(200, 1, &[204], (500, 0));
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_renewed_token_is_revoked_past_its_first_ttl() {
        let (vault, _dir, login) = stub_member_renewing(200, 1, &[204], (200, 3600));
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        age_out(&login);
        assert_eq!(rt.block_on(login.renew_token_once()).unwrap(), 3600);
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_renewal_aborted_in_flight_leaves_the_token_to_be_revoked() {
        let (vault, _dir, login) = stub_member_renewing(200, 3600, &[204], (999, 3600));
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        age_out(&login);
        let renewal = rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                login.renew_token_once(),
            )
            .await
        });
        assert!(renewal.is_err());
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_renewal_answered_5xx_keeps_the_token_held_past_its_old_expiry() {
        let (_vault, _dir, login) = stub_member_renewing(200, 3600, &[], (500, 0));
        let rt = current_thread(false);
        rt.block_on(login.log_in_again()).unwrap();
        assert!(login.live());
        age_out(&login);
        assert!(rt.block_on(login.renew_token_once()).is_err());
        assert!(login.token.live());
        assert!(!login.live());
        rt.block_on(login.log_in_again()).unwrap();
        assert!(login.live());
        assert!(!rt.block_on(login.revoke_superseded()));
        assert_eq!(login.superseded.tokens().len(), 1);
        assert!(login.superseded.unrevoked().is_some());
        assert!(rt.block_on(login.shutdown()).is_err());
    }

    #[test]
    fn a_renewal_vault_refused_keeps_the_expiry_it_had() {
        let (vault, _dir, login) = stub_member_renewing(200, 3600, &[], (403, 0));
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        age_out(&login);
        assert!(rt.block_on(login.renew_token_once()).is_err());
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 0);
    }

    #[test]
    fn a_lease_past_what_the_clock_can_hold_is_revoked() {
        for lease in [u64::MAX - 10, u64::MAX] {
            let (vault, _dir, login) = stub_member_renewing(200, lease, &[204], (500, 0));
            let rt = current_thread(false);
            rt.block_on(login.log_in()).unwrap();
            assert_eq!(rt.block_on(login.shutdown()), Ok(()));
            assert_eq!(revokes_sent(&vault), 1, "lease {lease}");
        }
    }

    #[test]
    fn a_token_with_no_ttl_stays_live_until_revoked() {
        let (vault, _dir, login) = stub_member_renewing(200, 0, &[204], (500, 0));
        let rt = current_thread(false);
        rt.block_on(login.log_in()).unwrap();
        assert_eq!(rt.block_on(login.shutdown()), Ok(()));
        assert_eq!(revokes_sent(&vault), 1);
    }

    #[test]
    fn a_secrets_login_renews_its_own_token_and_asks_for_nothing_else() {
        let (renewed, renewals) = std::sync::mpsc::channel::<()>();
        let renewed = std::sync::Mutex::new(renewed);
        let (vault, _dir, login) =
            stub_login(crate::stub_vault::StubVault::start(move |_, path| {
                if path.ends_with("/login") {
                    (200, auth_reply(2))
                } else if path.ends_with("/renew-self") {
                    let _ = renewed.lock().unwrap().send(());
                    (200, auth_reply(2))
                } else {
                    (500, r#"{"errors":["sentinel-874-other"]}"#.into())
                }
            }));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let login = Arc::new(login);
        rt.block_on(login.log_in()).unwrap();
        let supervisor = {
            let _in = rt.enter();
            login.spawn_supervisor()
        };
        for _ in 0..2 {
            renewals
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the supervisor renews the token");
        }
        assert!(!supervisor.is_finished());
        supervisor.abort();
        let paths: Vec<_> = vault
            .seen()
            .into_iter()
            .map(|(_, path)| path.rsplit('/').next().unwrap().to_string())
            .collect();
        assert!(paths.len() >= 3, "{paths:?}");
        assert_eq!(paths[0], "login");
        assert!(paths[1..].iter().all(|p| p == "renew-self"), "{paths:?}");
    }

    #[test]
    fn a_secrets_login_supervised_before_it_logs_in_ends_at_once() {
        let (_dir, login) = dead_login();
        let rt = current_thread(true);
        let ended = rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                Arc::new(login).spawn_supervisor(),
            )
            .await
        });
        assert!(matches!(
            ended.expect("the supervisor ends").unwrap(),
            VaultError::RenewalExpired
        ));
    }

    #[test]
    fn revoke_self_is_sent_from_one_place_behind_the_live_token_gate() {
        let source = include_str!("secrets_login.rs");
        let production = source
            .split("#[cfg(all(test, unix))]")
            .next()
            .expect("secrets_login.rs has a production part");
        let call = "vaultrs::token::revoke_self(";
        assert_eq!(production.matches(call).count(), 1);
        let gate = production
            .find("fn revoke_held_token")
            .expect("the gated revoke exists");
        let at = production.find(call).unwrap();
        assert!(at > gate && production[gate..at].contains("self.token.live()"));
    }
}
