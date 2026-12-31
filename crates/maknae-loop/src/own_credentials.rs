use maknae_io::MaknaeSecret;
use std::fmt;
use std::future::Future;

pub trait OwnCredentials: Send {
    fn forge_token(
        &mut self,
        server: &str,
    ) -> impl Future<Output = Result<MaknaeSecret, OwnCredentialError>> + Send;

    /// Whether the Vault login these credentials are read as holds a token whose tracked
    /// expiry lies ahead; a task is claimed only while it does.
    fn live(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnCredentialError {
    NoLogin { server: String, path: String },
    LoginRejected { server: String },
    Unavailable { server: String },
}

impl fmt::Display for OwnCredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLogin { server, path } => write!(
                f,
                "maknae: no forge login for {server}; store your token at {path} (field {})",
                maknae_vault::FORGE_TOKEN_FIELD
            ),
            Self::LoginRejected { server } => write!(
                f,
                "maknae: your Vault login was refused reading the forge login for {server}; \
                 run `maknae login`"
            ),
            Self::Unavailable { server } => {
                write!(f, "maknae: the forge login for {server} could not be read")
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoOwnCredentials;

impl OwnCredentials for NoOwnCredentials {
    async fn forge_token(&mut self, server: &str) -> Result<MaknaeSecret, OwnCredentialError> {
        Err(OwnCredentialError::Unavailable {
            server: server.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_error_is_one_line_naming_the_server() {
        let no_login = OwnCredentialError::NoLogin {
            server: "sentinel-768.forge".into(),
            path: "maknae-kv/maknae/users/alice/forges/sentinel-768.forge".into(),
        };
        assert_eq!(
            no_login.to_string(),
            "maknae: no forge login for sentinel-768.forge; store your token at \
             maknae-kv/maknae/users/alice/forges/sentinel-768.forge (field token)"
        );
        let rejected = OwnCredentialError::LoginRejected {
            server: "sentinel-768.forge".into(),
        };
        assert_eq!(
            rejected.to_string(),
            "maknae: your Vault login was refused reading the forge login for \
             sentinel-768.forge; run `maknae login`"
        );
        let unavailable = OwnCredentialError::Unavailable {
            server: "sentinel-768.forge".into(),
        };
        assert_eq!(
            unavailable.to_string(),
            "maknae: the forge login for sentinel-768.forge could not be read"
        );
    }

    #[tokio::test]
    async fn no_own_credentials_is_always_unavailable() {
        assert_eq!(
            NoOwnCredentials
                .forge_token("sentinel-768.forge")
                .await
                .unwrap_err(),
            OwnCredentialError::Unavailable {
                server: "sentinel-768.forge".into()
            }
        );
    }
}
