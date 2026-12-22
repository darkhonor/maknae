//! The `Authenticator` abstraction. Stage 1 impl: `AppRoleAuth` — logs in directly with
//! a **standing raw SecretID** (ADR-0018: the RoleID + SecretID pair is a local,
//! `_maknae`-/operator-owned bootstrap credential, not a delivery across an untrusted
//! channel, so the old single-use response-wrapping step adds nothing here and is
//! retired — spec §4.4). `auth/<mount>/login` is called directly against `role_id` +
//! `secret_id`. A future `KubernetesAuth` slots in behind this trait without touching
//! the mint core.
use crate::error::secret_error;
use crate::VaultError;
use maknae_io::MaknaeSecret;
use vaultrs::client::VaultClient;
use zeroize::Zeroizing;

/// Which auth method a client uses (forward-looking; Stage 1 is `AppRole`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    AppRole,
}

/// A renewable Vault token from a successful authentication.
pub struct VaultToken {
    pub client_token: MaknaeSecret,
    pub renewable: bool,
    pub lease_duration: u64,
}

/// Why an AppRole login issued no token the caller holds: Vault denied the credentials
/// (400 or 403), Vault answered with another 4xx, or the outcome is unknown (a 5xx,
/// which a proxy or a Vault failing after the token was made can return, transport,
/// timeout, an unreadable answer), so Vault may have issued one.
#[derive(Debug)]
pub(crate) enum LoginRefusal {
    Denied(VaultError),
    Refused(VaultError),
    Unknown(VaultError),
}

impl LoginRefusal {
    pub(crate) fn into_error(self) -> VaultError {
        match self {
            LoginRefusal::Denied(e) | LoginRefusal::Refused(e) | LoginRefusal::Unknown(e) => e,
        }
    }
}

/// AppRole auth over a standing raw SecretID (ADR-0018).
pub struct AppRoleAuth {
    pub role_id: String,
    /// The on-disk artifact: a standing, plaintext SecretID (owner-only file
    /// permissions enforced by the reader — see `client::read_secret_credential`).
    pub secret_id: MaknaeSecret,
    pub approle_mount: String,
}

impl AppRoleAuth {
    pub fn method(&self) -> AuthMethod {
        AuthMethod::AppRole
    }

    /// Direct AppRole login with the standing SecretID — no unwrap step.
    pub async fn authenticate(&self, client: &VaultClient) -> Result<VaultToken, VaultError> {
        self.log_in(client).await.map_err(LoginRefusal::into_error)
    }

    pub(crate) async fn log_in(&self, client: &VaultClient) -> Result<VaultToken, LoginRefusal> {
        let auth = vaultrs::auth::approle::login(
            client,
            &self.approle_mount,
            &self.role_id,
            self.secret_id.expose(),
        )
        .await
        .map_err(|e| {
            let answer = match e {
                vaultrs::error::ClientError::APIError {
                    code: 400 | 403, ..
                } => LoginRefusal::Denied,
                vaultrs::error::ClientError::APIError { code, .. } if code < 500 => {
                    LoginRefusal::Refused
                }
                _ => LoginRefusal::Unknown,
            };
            answer(VaultError::Auth(crate::vault_error_text(&e)))
        })?;
        let client_token = MaknaeSecret::new(Zeroizing::new(auth.client_token))
            .map_err(|e| LoginRefusal::Unknown(secret_error("client token", e)))?;
        Ok(VaultToken {
            client_token,
            renewable: auth.renewable,
            lease_duration: auth.lease_duration,
        })
    }
}
