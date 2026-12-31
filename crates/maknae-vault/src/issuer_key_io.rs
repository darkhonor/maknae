use crate::keychain::read_plane_secret;
use crate::secret_source::{
    issuer_key_from_hex, IssuerKeySource, ISSUER_KEY_SHAPE, MAX_ISSUER_KEY_BYTES,
};
use crate::{KeychainPlane, VaultError};
use zeroize::Zeroizing;

/// The internal issuer's private key, PKCS#8 DER: the credential's bytes, or the keychain
/// item's hex.
pub fn read_issuer_key(source: &IssuerKeySource) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match source {
        IssuerKeySource::CredentialsDirectory(path) => {
            match crate::read_storage_within(path, Some(MAX_ISSUER_KEY_BYTES as u64)) {
                Ok(der) if der.is_empty() => Err(VaultError::IssuerKey(ISSUER_KEY_SHAPE)),
                Ok(der) => Ok(der),
                Err(VaultError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::FileTooLarge =>
                {
                    Err(VaultError::IssuerKey(ISSUER_KEY_SHAPE))
                }
                Err(e) => Err(e),
            }
        }
        IssuerKeySource::Keychain(pointer) => {
            issuer_key_from_hex(&read_plane_secret(pointer, KeychainPlane::Issuer)?)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::secret_source::{
        issuer_key_source_on, resolve_issuer_key_source, ISSUER_KEY_CRED_NAME,
    };
    use std::path::{Path, PathBuf};

    fn creds_with(bytes: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(ISSUER_KEY_CRED_NAME), bytes).unwrap();
        dir
    }

    fn read_from(dir: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        read_issuer_key(&resolve_issuer_key_source(Some(dir), Path::new("/nonexistent")).unwrap())
    }

    #[test]
    fn the_issuer_key_is_its_credentials_bytes_up_to_its_bound() {
        let at_bound = vec![0x5a; MAX_ISSUER_KEY_BYTES];
        let creds = creds_with(&at_bound);
        assert_eq!(*read_from(creds.path()).unwrap(), at_bound);
        for refused in [vec![], vec![0x5a; MAX_ISSUER_KEY_BYTES + 1]] {
            let creds = creds_with(&refused);
            assert!(
                matches!(read_from(creds.path()), Err(VaultError::IssuerKey(_))),
                "{} bytes",
                refused.len()
            );
        }
        let none = tempfile::tempdir().unwrap();
        assert!(matches!(
            read_from(none.path()),
            Err(VaultError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn the_issuer_key_comes_from_its_credential_or_the_kernels_keychain_pointer() {
        let etc = Path::new("/etc/maknae");
        assert_eq!(
            resolve_issuer_key_source(Some(Path::new("/run/credentials/maknaed.service")), etc)
                .unwrap(),
            IssuerKeySource::CredentialsDirectory(PathBuf::from(
                "/run/credentials/maknaed.service/maknae-internal-issuer-key"
            ))
        );
        assert_eq!(
            issuer_key_source_on(None, etc, true).unwrap(),
            IssuerKeySource::Keychain(PathBuf::from(
                "/etc/maknae/private/maknaed-issuer-key.keychain"
            ))
        );
        assert!(matches!(
            issuer_key_source_on(None, etc, false),
            Err(VaultError::CredentialSource(m)) if m.contains("$CREDENTIALS_DIRECTORY is unset")
        ));
        assert_eq!(
            resolve_issuer_key_source(None, etc).is_ok(),
            cfg!(target_os = "macos"),
            "only macOS keeps the issuer key in a keychain"
        );
        assert_eq!(
            issuer_key_source_on(Some(Path::new("/run/c")), etc, false).unwrap(),
            IssuerKeySource::CredentialsDirectory(PathBuf::from(
                "/run/c/maknae-internal-issuer-key"
            ))
        );
        assert!(matches!(
            resolve_issuer_key_source(Some(Path::new("")), etc),
            Err(VaultError::CredentialSource(m)) if m.contains("exported but empty")
        ));
        assert_eq!(
            crate::secret_source::issuer_sealed_credential(etc),
            PathBuf::from("/etc/maknae/private/maknae-internal-issuer-key.cred")
        );
    }

    #[test]
    fn a_keychain_items_hex_is_the_key_and_anything_else_is_refused() {
        assert_eq!(*issuer_key_from_hex("00ff7a").unwrap(), [0x00, 0xff, 0x7a]);
        let at_bound = "ab".repeat(MAX_ISSUER_KEY_BYTES);
        assert_eq!(
            issuer_key_from_hex(&at_bound).unwrap().len(),
            MAX_ISSUER_KEY_BYTES
        );
        for bad in [
            String::new(),
            "abc".into(),
            "00FF".into(),
            "zz".into(),
            "ab".repeat(MAX_ISSUER_KEY_BYTES + 1),
        ] {
            assert!(
                matches!(issuer_key_from_hex(&bad), Err(VaultError::IssuerKey(_))),
                "{bad:.8}"
            );
        }
    }
}
