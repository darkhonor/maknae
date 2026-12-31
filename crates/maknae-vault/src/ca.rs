//! CA-pin loader. The pinned trust anchor is the Maknae issuer (`maknae-int-ca.crt`), never
//! the root above it.
use crate::VaultError;
use std::path::Path;

pub const ROOT_CA_FILE: &str = "maknae-root-ca.crt";
pub const INT_CA_FILE: &str = "maknae-int-ca.crt";
pub const CLIENT_CA_FILE: &str = "maknae-client-ca.crt";
pub const OWN_ISSUER_FILE: &str = "maknae-internal-issuer.crt";
const MAX_CERTIFICATE_BYTES: u64 = crate::MAX_PUBLIC_ISSUER_BYTES as u64;

/// The pinned issuer certificate (DER), the one trust anchor.
pub struct CaBundle {
    pub int_der: Vec<u8>,
}

/// Parse the FIRST certificate of a PEM file into DER. Fail-closed on
/// malformed/empty (via `x509-parser`; rustls-pemfile is unmaintained).
pub(crate) fn cert_der_from_pem(bytes: &[u8]) -> Result<Vec<u8>, VaultError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(bytes)
        .map_err(|_| VaultError::Pem("malformed certificate PEM"))?;
    if pem.label != "CERTIFICATE" {
        return Err(VaultError::Pem("not a CERTIFICATE PEM"));
    }
    // Validate the DER actually parses as an X.509 certificate NOW — a valid PEM
    // envelope around garbage/truncated bytes must fail at load, not later in the
    // transport (fail-closed, as the CA-pin loader advertises).
    crate::verify::whole_certificate(&pem.contents).ok_or(VaultError::Pem(
        "CA certificate DER is not a valid X.509 certificate",
    ))?;
    Ok(pem.contents)
}

/// The DER of the first certificate in a PEM file, refusing anything else.
pub fn certificate_der_from_pem(bytes: &[u8]) -> Result<Vec<u8>, VaultError> {
    cert_der_from_pem(bytes)
}

/// A certificate as PEM: 64-character base64 lines, a final newline.
pub fn certificate_pem(der: &[u8]) -> String {
    pem_block("CERTIFICATE", der)
}

pub(crate) fn pem_block(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::with_capacity(body.len() + body.len() / 64 + 2 * label.len() + 40);
    pem.push_str(&format!("-----BEGIN {label}-----"));
    for (i, c) in body.chars().enumerate() {
        if i % 64 == 0 {
            pem.push('\n');
        }
        pem.push(c);
    }
    pem.push_str(&format!("\n-----END {label}-----\n"));
    pem
}

/// The one certificate, as DER, in the file at `path`, once it and every directory and link
/// from `from` down to it belong to `owner` and none of them is writable by group or others.
pub fn load_owned_certificate(path: &Path, owner: u32, from: &Path) -> Result<Vec<u8>, VaultError> {
    maknae_io::root_owned_target_from(from, path, owner, maknae_io::Kind::File).map_err(|e| {
        VaultError::UntrustedCaPin {
            detail: e.to_string(),
            path: path.to_path_buf(),
        }
    })?;
    let bytes = crate::read_storage_within(path, Some(MAX_CERTIFICATE_BYTES))?;
    let (rest, _) = x509_parser::pem::parse_x509_pem(&bytes)
        .map_err(|_| VaultError::Pem("malformed certificate PEM"))?;
    if !rest.iter().all(u8::is_ascii_whitespace) {
        return Err(VaultError::Pem("the file holds more than one certificate"));
    }
    cert_der_from_pem(&bytes)
}

/// The bytes of the file at `path`, once it and every directory and link from `from` down to it
/// belong to `owner` and none of them is writable by group or others.
pub fn load_owned_bundle(path: &Path, owner: u32, from: &Path) -> Result<Vec<u8>, VaultError> {
    maknae_io::root_owned_target_from(from, path, owner, maknae_io::Kind::File).map_err(|e| {
        VaultError::UntrustedCaPin {
            detail: e.to_string(),
            path: path.to_path_buf(),
        }
    })?;
    Ok(crate::read_storage(path)?.to_vec())
}

/// The bytes of the Vault CA file at `path`, read as the Vault clients read it.
pub fn read_vault_ca(path: &Path) -> Result<Vec<u8>, VaultError> {
    Ok(crate::read_storage(path)?.to_vec())
}

/// The raw subject public key a DER certificate holds.
pub fn certificate_public_key(der: &[u8]) -> Result<Vec<u8>, VaultError> {
    crate::verify::whole_certificate(der)
        .map(|cert| cert.public_key().subject_public_key.data.to_vec())
        .ok_or(VaultError::Pem("not one X.509 certificate"))
}

/// `<tls>/maknae-int-ca.crt`, once the pin and every directory and link from `from` down to it
/// belong to `owner` and none of them is writable by group or others.
pub fn load_owned_ca_pin_in(tls: &Path, owner: u32, from: &Path) -> Result<CaBundle, VaultError> {
    let path = tls.join(INT_CA_FILE);
    maknae_io::root_owned_target_from(from, &path, owner, maknae_io::Kind::File).map_err(|e| {
        VaultError::UntrustedCaPin {
            detail: e.to_string(),
            path: path.clone(),
        }
    })?;
    Ok(CaBundle {
        int_der: cert_der_from_pem(&crate::read_storage(&path)?)?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::rcgen;
    use std::os::unix::fs::PermissionsExt;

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
            for dir in [p.clone(), p.join("tls")] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            TempDir(p)
        }

        fn write(&self, file: &str, contents: impl AsRef<[u8]>) {
            let path = self.0.join("tls").join(file);
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        fn load(&self) -> Result<CaBundle, VaultError> {
            load_owned_ca_pin_in(&self.0.join("tls"), maknae_io::effective_uid(), &self.0)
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
        d.write(INT_CA_FILE, &pem);
        let b = d.load().unwrap();
        let (_, want) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(b.int_der, want.contents);
    }

    #[test]
    fn a_certificate_written_as_pem_reads_back_as_the_same_der() {
        let pem = self_signed_pem();
        let der = cert_der_from_pem(pem.as_bytes()).unwrap();
        let written = certificate_pem(&der);
        assert_eq!(written, pem);
        assert_eq!(certificate_der_from_pem(written.as_bytes()).unwrap(), der);
        assert_eq!(CLIENT_CA_FILE, "maknae-client-ca.crt");
    }

    #[test]
    fn an_owned_certificate_is_one_certificate_under_the_pins_owner_rule() {
        let d = TempDir::new("one-certificate");
        let pem = self_signed_pem();
        let path = d.0.join("tls").join("issuing-ca.crt");
        let me = maknae_io::effective_uid();
        d.write("issuing-ca.crt", &pem);
        let (_, want) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(
            load_owned_certificate(&path, me, &d.0).unwrap(),
            want.contents
        );
        d.write("issuing-ca.crt", format!("{pem}\n\n"));
        assert_eq!(
            load_owned_certificate(&path, me, &d.0).unwrap(),
            want.contents
        );

        let key = "-----BEGIN PRIVATE KEY-----\nAAAAAAAA\n-----END PRIVATE KEY-----\n";
        for bad in [
            String::new(),
            "not a pem".to_string(),
            format!("{pem}{}", self_signed_pem()),
            format!("{pem}{key}"),
            format!("{pem}trailing text\n"),
            key.to_string(),
        ] {
            d.write("issuing-ca.crt", &bad);
            assert!(
                matches!(
                    load_owned_certificate(&path, me, &d.0),
                    Err(VaultError::Pem(_))
                ),
                "{bad}"
            );
        }

        d.write("issuing-ca.crt", &pem);
        let untrusted = |owner: u32| match load_owned_certificate(&path, owner, &d.0) {
            Err(e @ VaultError::UntrustedCaPin { .. }) => e.to_string(),
            other => panic!("{other:?}"),
        };
        assert!(untrusted(me + 1).contains(&path.display().to_string()));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(untrusted(me).contains(&path.display().to_string()));
        std::fs::remove_file(&path).unwrap();
        assert!(untrusted(me).contains(&path.display().to_string()));
        let padded = format!(
            "{pem}{}",
            "\n".repeat(MAX_CERTIFICATE_BYTES as usize - pem.len())
        );
        d.write("issuing-ca.crt", &padded);
        assert_eq!(
            load_owned_certificate(&path, me, &d.0).unwrap(),
            want.contents
        );
        d.write("issuing-ca.crt", format!("{padded}\n"));
        assert!(load_owned_certificate(&path, me, &d.0).is_err());
    }

    #[test]
    fn an_owned_bundle_is_its_bytes_under_the_pins_owner_rule() {
        let d = TempDir::new("owned-bundle");
        let bundle = format!("{}{}", self_signed_pem(), self_signed_pem());
        let path = d.0.join("tls").join("vault-ca.crt");
        let me = maknae_io::effective_uid();
        d.write("vault-ca.crt", &bundle);
        assert_eq!(
            load_owned_bundle(&path, me, &d.0).unwrap(),
            bundle.as_bytes()
        );
        let untrusted = |owner: u32| match load_owned_bundle(&path, owner, &d.0) {
            Err(e @ VaultError::UntrustedCaPin { .. }) => e.to_string(),
            other => panic!("{other:?}"),
        };
        assert!(untrusted(me + 1).contains(&path.display().to_string()));
        std::fs::set_permissions(d.0.join("tls"), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(untrusted(me).contains(&path.display().to_string()));
        std::fs::set_permissions(d.0.join("tls"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(untrusted(me).contains(&path.display().to_string()));
        std::fs::remove_file(&path).unwrap();
        assert!(untrusted(me).contains(&path.display().to_string()));
    }

    #[test]
    fn a_certificate_cut_short_reads_as_nothing_or_as_the_whole_certificate() {
        let pem = self_signed_pem();
        let whole = cert_der_from_pem(pem.as_bytes()).unwrap();
        let body_ends = pem.find("-----END").unwrap();
        for len in 0..pem.len() {
            if let Ok(der) = cert_der_from_pem(&pem.as_bytes()[..len]) {
                assert!(der == whole && len > body_ends, "{len}");
            }
        }
    }

    #[test]
    fn a_missing_issuer_fails_closed_whatever_the_root() {
        let d = TempDir::new("noint");
        d.write(ROOT_CA_FILE, self_signed_pem());
        assert!(matches!(d.load(), Err(VaultError::UntrustedCaPin { .. })));
    }

    #[test]
    fn a_malformed_or_garbage_issuer_fails_at_load() {
        for bad in [
            "not a pem",
            "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n",
            "-----BEGIN PRIVATE KEY-----\nAAAAAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            let d = TempDir::new("bad");
            d.write(INT_CA_FILE, bad);
            assert!(matches!(d.load(), Err(VaultError::Pem(_))), "{bad}");
        }
    }

    #[test]
    fn an_owned_pin_is_its_owners_all_the_way_down_and_a_refusal_names_it() {
        let d = TempDir::new("owned");
        let tls = d.0.join("tls");
        let pin = tls.join(INT_CA_FILE);
        let pem = self_signed_pem();
        d.write(INT_CA_FILE, &pem);
        let me = maknae_io::effective_uid();
        let (_, want) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(
            load_owned_ca_pin_in(&tls, me, &d.0).unwrap().int_der,
            want.contents
        );
        let refused = |owner: u32| match load_owned_ca_pin_in(&tls, owner, &d.0) {
            Err(e @ VaultError::UntrustedCaPin { .. }) => e.to_string(),
            other => panic!("{:?}", other.map(|_| ())),
        };
        let other = refused(me + 1);
        assert!(
            other.starts_with(&format!("the CA pin {} cannot be trusted: ", pin.display())),
            "{other}"
        );
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(refused(me).contains(&pin.display().to_string()));
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&tls, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(refused(me).contains(&pin.display().to_string()));
        std::fs::set_permissions(&tls, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&pin, b"not a pem").unwrap();
        assert!(matches!(
            load_owned_ca_pin_in(&tls, me, &d.0),
            Err(VaultError::Pem(_))
        ));
        std::fs::remove_file(&pin).unwrap();
        assert!(matches!(
            load_owned_ca_pin_in(&tls, me, &d.0),
            Err(VaultError::UntrustedCaPin { .. })
        ));
    }

    #[test]
    fn two_certificates_over_one_key_have_one_public_key_and_another_key_differs() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let certificate = |name: &str, key: &rcgen::KeyPair| {
            let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
            params.self_signed(key).unwrap().der().to_vec()
        };
        let (a, b) = (certificate("a.test", &key), certificate("b.test", &key));
        assert_ne!(a, b);
        assert_eq!(
            certificate_public_key(&a).unwrap(),
            key.public_key_raw().to_vec()
        );
        assert_eq!(
            certificate_public_key(&a).unwrap(),
            certificate_public_key(&b).unwrap()
        );
        assert_ne!(
            certificate_public_key(&a).unwrap(),
            certificate_public_key(&certificate("a.test", &other)).unwrap()
        );
        assert!(matches!(
            certificate_public_key(&a[..a.len() - 1]),
            Err(VaultError::Pem(_))
        ));
    }
}
