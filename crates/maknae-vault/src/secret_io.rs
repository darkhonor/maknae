//! Read the agent's standing SecretID from its one source (T3, I/O): on Linux the
//! systemd credentials directory, on macOS the System keychain item enroll wrote.
use crate::agent_enroll::AgentId;
#[cfg(any(test, not(target_os = "macos")))]
use crate::secret_source::agent_secret_from_trimmed;
use crate::secret_source::SecretSourceError;
#[cfg(any(test, not(target_os = "macos")))]
use crate::secret_source::{resolve_agent_secret_source, MAX_AGENT_SECRET_BYTES};
#[cfg(any(test, not(target_os = "macos")))]
use crate::VaultError;
use maknae_io::MaknaeSecret;

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn read_agent_secret_in(
    credentials_dir_env: Option<&str>,
) -> Result<MaknaeSecret, SecretSourceError> {
    let path = resolve_agent_secret_source(credentials_dir_env)?;
    let target = maknae_io::TargetRequired {
        owner: None,
        mode_mask: None,
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(MAX_AGENT_SECRET_BYTES),
    };
    let bytes = maknae_io::read_absolute(&path, target, maknae_io::StrategyPref::Auto)
        .map_err(|error| match error {
            maknae_io::IoError::TargetTooLarge { .. } => SecretSourceError::TooLarge {
                max: MAX_AGENT_SECRET_BYTES,
            },
            maknae_io::IoError::MultiplyLinked { nlink, .. } => {
                SecretSourceError::Read(VaultError::InsecureCredential {
                    path: path.clone(),
                    detail: format!("has {nlink} hard links"),
                })
            }
            other => SecretSourceError::Read(VaultError::Io {
                path: path.clone(),
                source: std::io::Error::other(other.to_string()),
            }),
        })?
        .value;
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        SecretSourceError::Read(VaultError::Io {
            path: path.clone(),
            source: std::io::Error::other(e.to_string()),
        })
    })?;
    agent_secret_from_trimmed(text)
}

/// The agent's standing SecretID. On Linux it is read only from
/// `$CREDENTIALS_DIRECTORY/maknae-agent-secret-id`; on macOS only from the System keychain
/// item enroll wrote, and only when this process runs as `enrolled_uid`.
#[cfg(not(target_os = "macos"))]
pub fn read_agent_secret(
    _id: &AgentId,
    _enrolled_uid: u32,
) -> Result<MaknaeSecret, SecretSourceError> {
    let env = crate::secret_source::credentials_directory_env().map_err(SecretSourceError::Read)?;
    read_agent_secret_in(env.as_deref())
}

#[cfg(target_os = "macos")]
pub fn read_agent_secret(
    id: &AgentId,
    enrolled_uid: u32,
) -> Result<MaknaeSecret, SecretSourceError> {
    crate::keychain::read_agent_secret(id, enrolled_uid)
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn linux_agent_secret_comes_only_from_the_credentials_directory() {
        let creds = tempfile::tempdir().unwrap();
        let dir = creds.path().to_str().unwrap();
        std::fs::write(creds.path().join("maknaed-secret-id"), "kernel-sid").unwrap();
        assert!(matches!(
            read_agent_secret_in(Some(dir)),
            Err(SecretSourceError::Read(VaultError::Io { .. }))
        ));
        std::fs::write(
            creds
                .path()
                .join(crate::agent_enroll::AGENT_CREDENTIAL_NAME),
            "  agent-sid\n",
        )
        .unwrap();
        assert_eq!(
            read_agent_secret_in(Some(dir)).unwrap().expose(),
            "agent-sid"
        );
        assert!(matches!(
            read_agent_secret_in(None),
            Err(SecretSourceError::CredentialsDirectoryUnset)
        ));
        assert!(matches!(
            read_agent_secret_in(Some("")),
            Err(SecretSourceError::CredentialsDirectoryEmpty)
        ));
        std::fs::write(
            creds
                .path()
                .join(crate::agent_enroll::AGENT_CREDENTIAL_NAME),
            " \n",
        )
        .unwrap();
        assert!(matches!(
            read_agent_secret_in(Some(dir)),
            Err(SecretSourceError::Empty)
        ));
        std::fs::write(
            creds
                .path()
                .join(crate::agent_enroll::AGENT_CREDENTIAL_NAME),
            vec![b'a'; 4096],
        )
        .unwrap();
        assert!(matches!(
            read_agent_secret_in(Some(dir)),
            Err(SecretSourceError::TooLarge { max: 1024 })
        ));
    }

    #[test]
    fn a_hard_linked_agent_credential_is_refused() {
        let creds = tempfile::tempdir().unwrap();
        let dir = creds.path().to_str().unwrap();
        let elsewhere = creds.path().join("elsewhere");
        std::fs::write(&elsewhere, "agent-sid").unwrap();
        std::fs::hard_link(
            &elsewhere,
            creds
                .path()
                .join(crate::agent_enroll::AGENT_CREDENTIAL_NAME),
        )
        .unwrap();
        assert!(matches!(
            read_agent_secret_in(Some(dir)),
            Err(SecretSourceError::Read(
                VaultError::InsecureCredential { .. }
            ))
        ));
        std::fs::remove_file(&elsewhere).unwrap();
        assert_eq!(
            read_agent_secret_in(Some(dir)).unwrap().expose(),
            "agent-sid"
        );
    }

    #[test]
    fn the_agent_secret_prints_nothing_of_the_secret() {
        let s = MaknaeSecret::new(Zeroizing::new("agent-sid-sentinel".to_string())).unwrap();
        assert!(!format!("{s:?}").contains("sentinel"));
    }
}
