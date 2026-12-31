use crate::keychain::{observe_pointer, read_plane_secret, read_seal_key_items};
use crate::secret_source::{
    resolve_egress_seal_key_source, seal_key_bytes, DaemonSecretSource, EgressSealKeySource,
};
use crate::{KeychainPlane, VaultError, SEAL_KEY_BYTES};
use maknae_io::{MaknaeSecret, MaknaeSecretBytes};
use std::path::Path;

pub fn read_egress_seal_key(
    credentials_dir: Option<&str>,
    egress_dir: &Path,
) -> Result<MaknaeSecretBytes, VaultError> {
    let pointer = match credentials_dir {
        None => observe_pointer(egress_dir, KeychainPlane::Egress)?,
        Some(_) => None,
    };
    match resolve_egress_seal_key_source(credentials_dir, pointer.as_deref())? {
        EgressSealKeySource::CredentialsDirectory(path) => {
            let key = crate::read_storage_within(&path, Some(SEAL_KEY_BYTES as u64))?;
            seal_key_bytes(key)
        }
        EgressSealKeySource::Keychain(pointer) => read_seal_key_items(&pointer),
    }
}

/// `maknaed`'s Vault SecretID from the source [`crate::resolve_daemon_secret_source`] chose.
pub fn read_daemon_secret_id(source: &DaemonSecretSource) -> Result<MaknaeSecret, VaultError> {
    read_daemon_secret_id_with(source, |pointer| {
        read_plane_secret(pointer, KeychainPlane::Daemon)
    })
}

/// A pointer or a keychain item that is not there: no login was placed on this host.
fn no_daemon_login(pointer: &Path, e: VaultError) -> VaultError {
    let missing = match e {
        VaultError::Config(maknae_config::ConfigError::NotFound { .. }) => {
            format!("{} does not exist", pointer.display())
        }
        VaultError::Keychain {
            status: crate::keychain_policy::ITEM_NOT_FOUND,
        } => format!(
            "the keychain item {} names does not exist",
            pointer.display()
        ),
        e => return e,
    };
    VaultError::CredentialSource(format!(
        "{missing}: maknaed has no Vault login; run sudo maknae enroll"
    ))
}

fn read_daemon_secret_id_with(
    source: &DaemonSecretSource,
    keychain: impl FnOnce(&Path) -> Result<zeroize::Zeroizing<String>, VaultError>,
) -> Result<MaknaeSecret, VaultError> {
    const WHAT: &str = "maknaed's SecretID";
    let text = match source {
        DaemonSecretSource::CredentialsDirectory(path) => {
            let bytes = match crate::read_storage_within(path, Some(crate::MAX_TOKEN_BYTES as u64))
            {
                Err(VaultError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Err(VaultError::CredentialSource(format!(
                        "{} does not exist: maknaed has no Vault login; run sudo maknae enroll",
                        path.display()
                    )))
                }
                read => read?,
            };
            let text = std::str::from_utf8(&bytes).map_err(|_| VaultError::InvalidSecret {
                what: WHAT,
                why: "not UTF-8",
            })?;
            crate::secret_source::exact_text(text.trim())
        }
        DaemonSecretSource::Keychain(pointer) => {
            let item = keychain(pointer).map_err(|e| no_daemon_login(pointer, e))?;
            crate::secret_source::exact_text(item.trim())
        }
    };
    crate::transit::approle_credential(WHAT, &text)?;
    MaknaeSecret::new(text).map_err(|e| crate::error::secret_error(WHAT, e))
}

#[cfg(target_os = "linux")]
pub fn read_egress_secret_id(credentials_dir: Option<&Path>) -> Result<MaknaeSecret, VaultError> {
    let path = crate::secret_source::resolve_egress_secret_id_source(credentials_dir)?;
    let bytes = crate::read_storage_within(&path, Some(crate::MAX_TOKEN_BYTES as u64))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| VaultError::InvalidSecret {
        what: "egress SecretID",
        why: "not UTF-8",
    })?;
    let text = text.trim();
    crate::transit::approle_credential("egress SecretID", text)?;
    MaknaeSecret::new(crate::secret_source::exact_text(text))
        .map_err(|e| crate::error::secret_error("egress SecretID", e))
}

#[cfg(not(target_os = "linux"))]
pub fn read_egress_secret_id(_credentials_dir: Option<&Path>) -> Result<MaknaeSecret, VaultError> {
    Err(VaultError::CredentialSource(format!(
        "the egress SecretID has no custody on {}: it is read only from $CREDENTIALS_DIRECTORY on Linux",
        std::env::consts::OS
    )))
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    fn key_bytes() -> maknae_io::MaknaeSecretBytes {
        maknae_seal::SealPrivateKey::generate()
            .unwrap()
            .to_bytes()
            .unwrap()
    }

    fn creds_with(bytes: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(crate::EGRESS_SEAL_KEY_CRED_NAME), bytes).unwrap();
        dir
    }

    const NO_EGRESS_DIR: &str = "/nonexistent/maknae-egress";

    fn creds_named(name: &str, bytes: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(name), bytes).unwrap();
        dir
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_secret_id_is_read_from_credentials_directory_only_under_its_name() {
        assert_eq!(crate::EGRESS_SECRET_ID_CRED_NAME, "maknae-egress-secret-id");
        let creds = creds_named(
            crate::EGRESS_SECRET_ID_CRED_NAME,
            b"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n",
        );
        let got = read_egress_secret_id(Some(creds.path())).unwrap();
        assert!(got.expose() == "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        for other in [
            crate::EGRESS_SEAL_KEY_CRED_NAME,
            "maknae-agent-secret-id",
            "secret-id",
        ] {
            let elsewhere = creds_named(other, b"0f1e2d3c");
            assert!(
                matches!(
                    read_egress_secret_id(Some(elsewhere.path())),
                    Err(VaultError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound
                ),
                "{other}"
            );
        }
        assert!(matches!(
            read_egress_secret_id(None),
            Err(VaultError::CredentialSource(m)) if m.contains("$CREDENTIALS_DIRECTORY is unset")
        ));
        assert!(matches!(
            read_egress_secret_id(Some(Path::new(""))),
            Err(VaultError::CredentialSource(m)) if m.contains("exported but empty")
        ));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_the_secret_id_is_refused_by_platform() {
        let creds = creds_named(crate::EGRESS_SECRET_ID_CRED_NAME, b"0f1e2d3c");
        assert!(matches!(
            read_egress_secret_id(Some(creds.path())),
            Err(VaultError::CredentialSource(m)) if m.contains(std::env::consts::OS)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_secret_id_that_is_empty_oversized_or_misshapen_is_refused() {
        for bad in [&b""[..], b"\n", b"a b", b"a\"b", b"\xff\xfe"] {
            let creds = creds_named(crate::EGRESS_SECRET_ID_CRED_NAME, bad);
            assert!(
                read_egress_secret_id(Some(creds.path())).is_err(),
                "{bad:?}"
            );
        }
        let creds = creds_named(
            crate::EGRESS_SECRET_ID_CRED_NAME,
            &vec![b'a'; crate::MAX_TOKEN_BYTES + 1],
        );
        assert!(matches!(
            read_egress_secret_id(Some(creds.path())),
            Err(VaultError::Io { source, .. }) if source.kind() == std::io::ErrorKind::FileTooLarge
        ));
        let creds = creds_named(
            crate::EGRESS_SECRET_ID_CRED_NAME,
            &vec![b'a'; crate::MAX_TOKEN_BYTES],
        );
        assert_eq!(
            read_egress_secret_id(Some(creds.path()))
                .unwrap()
                .expose()
                .len(),
            crate::MAX_TOKEN_BYTES
        );
        let creds = creds_named(crate::EGRESS_SECRET_ID_CRED_NAME, b"SENTINEL x");
        let e = read_egress_secret_id(Some(creds.path()))
            .unwrap_err()
            .to_string();
        assert!(!e.contains("SENTINEL"), "{e}");
    }

    fn daemon_creds(bytes: &[u8]) -> tempfile::TempDir {
        creds_named(crate::DAEMON_SECRET_ID_CRED_NAME, bytes)
    }

    fn daemon_read(dir: &Path) -> Result<MaknaeSecret, VaultError> {
        read_daemon_secret_id(&crate::DaemonSecretSource::CredentialsDirectory(
            dir.join(crate::DAEMON_SECRET_ID_CRED_NAME),
        ))
    }

    #[test]
    fn maknaeds_secret_id_is_its_credential_trimmed_and_nothing_else() {
        let creds = daemon_creds(b"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n");
        assert!(
            daemon_read(creds.path()).unwrap().expose() == "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
        );
        let at_bound = daemon_creds(&vec![b'a'; crate::MAX_TOKEN_BYTES]);
        assert_eq!(
            daemon_read(at_bound.path()).unwrap().expose().len(),
            crate::MAX_TOKEN_BYTES
        );
        let over = daemon_creds(&vec![b'a'; crate::MAX_TOKEN_BYTES + 1]);
        assert!(matches!(
            daemon_read(over.path()),
            Err(VaultError::Io { source, .. }) if source.kind() == std::io::ErrorKind::FileTooLarge
        ));
        for bad in [&b""[..], b"\n", b"a b", b"a\"b", b"\xff\xfe"] {
            assert!(daemon_read(daemon_creds(bad).path()).is_err(), "{bad:?}");
        }
        let e = daemon_read(daemon_creds(b"SENTINEL x").path())
            .unwrap_err()
            .to_string();
        assert!(!e.contains("SENTINEL"), "{e}");
    }

    #[test]
    fn a_missing_daemon_credential_names_enroll() {
        let none = tempfile::tempdir().unwrap();
        let other = creds_named(crate::EGRESS_SECRET_ID_CRED_NAME, b"0f1e2d3c");
        for dir in [none.path(), other.path()] {
            assert!(matches!(
                daemon_read(dir),
                Err(VaultError::CredentialSource(m)) if m.contains("sudo maknae enroll") && m.contains("maknaed-secret-id")
            ));
        }
    }

    #[test]
    fn a_missing_daemon_pointer_or_keychain_item_names_enroll() {
        let private = tempfile::tempdir().unwrap();
        let pointer = private
            .path()
            .join(crate::KeychainPlane::Daemon.pointer_file());
        let source = crate::DaemonSecretSource::Keychain(pointer.clone());
        let no_pointer = |at: &Path| {
            maknae_config::load_root_file(at)
                .map(|_| zeroize::Zeroizing::new(String::new()))
                .map_err(VaultError::from)
        };
        let no_item = |_: &Path| {
            Err(VaultError::Keychain {
                status: crate::keychain_policy::ITEM_NOT_FOUND,
            })
        };
        for (read, said) in [
            (
                read_daemon_secret_id_with(&source, no_pointer),
                format!("{} does not exist", pointer.display()),
            ),
            (
                read_daemon_secret_id_with(&source, no_item),
                format!(
                    "the keychain item {} names does not exist",
                    pointer.display()
                ),
            ),
        ] {
            assert!(
                matches!(&read, Err(VaultError::CredentialSource(m))
                    if *m == format!("{said}: maknaed has no Vault login; run sudo maknae enroll")),
                "{read:?}"
            );
        }
        let denied =
            read_daemon_secret_id_with(&source, |_| Err(VaultError::Keychain { status: -25293 }));
        assert!(
            matches!(denied, Err(VaultError::Keychain { status: -25293 })),
            "{denied:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_daemon_pointer_reaches_the_keychain_read_only_as_the_daemon_account() {
        let private = tempfile::tempdir().unwrap();
        let pointer = private
            .path()
            .join(crate::KeychainPlane::Daemon.pointer_file());
        std::fs::write(&pointer, "").unwrap();
        assert!(matches!(
            read_daemon_secret_id(&crate::DaemonSecretSource::Keychain(pointer)),
            Err(VaultError::WrongAccount {
                expected: "_maknae",
                ..
            })
        ));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn off_macos_a_daemon_pointer_is_refused() {
        assert!(matches!(
            read_daemon_secret_id(&crate::DaemonSecretSource::Keychain(
                std::path::PathBuf::from("/etc/maknae/private/maknaed-secret-id.keychain")
            )),
            Err(VaultError::CredentialSource(m)) if m.contains("only on macOS")
        ));
    }

    #[test]
    fn a_credential_holding_a_seal_key_is_read_whole() {
        let key = key_bytes();
        let creds = creds_with(key.expose());
        let got = read_egress_seal_key(creds.path().to_str(), Path::new(NO_EGRESS_DIR)).unwrap();
        assert!(got.expose() == key.expose());
        let reloaded = maknae_seal::SealPrivateKey::from_bytes(got.expose()).unwrap();
        let original = maknae_seal::SealPrivateKey::from_bytes(key.expose()).unwrap();
        assert_eq!(
            reloaded.public_key().as_bytes(),
            original.public_key().as_bytes()
        );
    }

    #[test]
    fn a_credential_of_any_length_but_the_key_length_is_refused() {
        for short in [0, crate::SEAL_KEY_BYTES - 1] {
            let creds = creds_with(&vec![0x30; short]);
            assert!(
                matches!(
                    read_egress_seal_key(creds.path().to_str(), Path::new(NO_EGRESS_DIR)),
                    Err(VaultError::SealKey(_))
                ),
                "{short}"
            );
        }
        let over = creds_with(&vec![0x30; crate::SEAL_KEY_BYTES + 1]);
        assert!(matches!(
            read_egress_seal_key(over.path().to_str(), Path::new(NO_EGRESS_DIR)),
            Err(VaultError::Io { source, .. }) if source.to_string().starts_with("too large (3169 bytes, limit 3168)")
        ));
        let creds = creds_with(&[0x30; crate::SEAL_KEY_BYTES]);
        assert_eq!(
            read_egress_seal_key(creds.path().to_str(), Path::new(NO_EGRESS_DIR))
                .unwrap()
                .expose()
                .len(),
            crate::SEAL_KEY_BYTES
        );
    }

    #[test]
    fn a_huge_credential_is_refused_by_its_size_before_any_read() {
        let creds = tempfile::tempdir().unwrap();
        std::fs::File::create(creds.path().join(crate::EGRESS_SEAL_KEY_CRED_NAME))
            .unwrap()
            .set_len(1 << 26)
            .unwrap();
        assert!(matches!(
            read_egress_seal_key(creds.path().to_str(), Path::new(NO_EGRESS_DIR)),
            Err(VaultError::Io { source, .. }) if source.to_string().starts_with("too large (67108864 bytes, limit 3168)")
        ));
    }

    #[test]
    fn a_missing_credential_or_an_empty_directory_variable_is_refused() {
        let empty = tempfile::tempdir().unwrap();
        assert!(matches!(
            read_egress_seal_key(empty.path().to_str(), Path::new(NO_EGRESS_DIR)),
            Err(VaultError::Io { .. })
        ));
        assert!(matches!(
            read_egress_seal_key(Some(""), Path::new(NO_EGRESS_DIR)),
            Err(VaultError::CredentialSource(_))
        ));
    }

    #[test]
    fn without_a_credential_or_a_pointer_nothing_is_read() {
        let egress = tempfile::tempdir().unwrap();
        assert!(matches!(
            read_egress_seal_key(None, egress.path()),
            Err(VaultError::CredentialSource(m)) if m.starts_with("no egress seal key source")
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_pointer_reaches_the_keychain_read_only_as_the_egress_account() {
        let egress = tempfile::tempdir().unwrap();
        std::fs::write(
            egress
                .path()
                .join(crate::KeychainPlane::Egress.pointer_file()),
            "",
        )
        .unwrap();
        assert!(matches!(
            read_egress_seal_key(None, egress.path()),
            Err(VaultError::WrongAccount {
                expected: "_maknae-egress",
                ..
            })
        ));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn off_macos_a_pointer_is_never_consulted() {
        let egress = tempfile::tempdir().unwrap();
        std::fs::write(
            egress
                .path()
                .join(crate::KeychainPlane::Egress.pointer_file()),
            "",
        )
        .unwrap();
        assert!(matches!(
            read_egress_seal_key(None, egress.path()),
            Err(VaultError::CredentialSource(_))
        ));
    }
}
