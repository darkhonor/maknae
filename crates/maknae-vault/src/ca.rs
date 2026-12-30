//! CA-pin loader. The pinned trust anchor is the Maknae issuer (`maknae-int-ca.crt`), never
//! the root above it.
use crate::VaultError;
use std::path::Path;
use x509_parser::prelude::FromDer;

pub const ROOT_CA_FILE: &str = "maknae-root-ca.crt";
pub const INT_CA_FILE: &str = "maknae-int-ca.crt";

/// The pinned issuer certificate (DER), the one trust anchor.
pub struct CaBundle {
    pub int_der: Vec<u8>,
}

/// Parse the FIRST certificate from a PEM file into DER. Fail-closed on
/// missing/malformed/empty (via `x509-parser`; rustls-pemfile is unmaintained).
fn first_cert_der(path: &Path) -> Result<Vec<u8>, VaultError> {
    let bytes = crate::read_storage(path)?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&bytes)
        .map_err(|_| VaultError::Pem("malformed certificate PEM"))?;
    if pem.label != "CERTIFICATE" {
        return Err(VaultError::Pem("not a CERTIFICATE PEM"));
    }
    // Validate the DER actually parses as an X.509 certificate NOW — a valid PEM
    // envelope around garbage/truncated bytes must fail at load, not later in the
    // transport (fail-closed, as the CA-pin loader advertises).
    x509_parser::certificate::X509Certificate::from_der(&pem.contents)
        .map_err(|_| VaultError::Pem("CA certificate DER is not a valid X.509 certificate"))?;
    Ok(pem.contents)
}

/// Load `<dir>/tls/maknae-int-ca.crt`.
pub fn load_ca_pin(dir: &Path) -> Result<CaBundle, VaultError> {
    load_ca_pin_in(&dir.join("tls"))
}

/// Load `<tls>/maknae-int-ca.crt`.
pub fn load_ca_pin_in(tls: &Path) -> Result<CaBundle, VaultError> {
    Ok(CaBundle {
        int_der: first_cert_der(&tls.join(INT_CA_FILE))?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::rcgen;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "maknae-vault-ca-{}-{}",
                std::process::id(),
                tag
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(p.join("tls")).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn self_signed_pem() -> String {
        let params = rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn the_issuer_is_loaded_with_no_root_beside_it() {
        let d = TempDir::new("ok");
        let pem = self_signed_pem();
        std::fs::write(d.0.join("tls").join(INT_CA_FILE), &pem).unwrap();
        let b = load_ca_pin(&d.0).unwrap();
        let (_, want) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(b.int_der, want.contents);
    }

    #[test]
    fn a_missing_issuer_fails_closed_whatever_the_root() {
        let d = TempDir::new("noint");
        std::fs::write(d.0.join("tls").join(ROOT_CA_FILE), self_signed_pem()).unwrap();
        assert!(matches!(load_ca_pin(&d.0), Err(VaultError::Io { .. })));
    }

    #[test]
    fn a_malformed_or_garbage_issuer_fails_at_load() {
        for bad in [
            "not a pem",
            "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n",
            "-----BEGIN PRIVATE KEY-----\nAAAAAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            let d = TempDir::new("bad");
            std::fs::write(d.0.join("tls").join(INT_CA_FILE), bad).unwrap();
            assert!(
                matches!(load_ca_pin(&d.0), Err(VaultError::Pem(_))),
                "{bad}"
            );
        }
    }
}
