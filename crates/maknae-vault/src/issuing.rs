//! Each side's issuing CA, read as `maknaed` and first start both read it.

use crate::{CaChoice, TlsConfig, TlsSide};
use std::path::Path;

/// Each side's issuing CA certificate, as DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuingCas {
    pub internal: Vec<u8>,
    pub external: Vec<u8>,
}

/// The `issuing_ca_file` of the side `name`, as DER, once it and every directory and link from
/// `root` down to it belong to `owner` and none is writable by group or others; `None` under
/// Maknae's CA.
pub fn outside_issuing_ca<P>(
    side: &TlsSide<P>,
    name: &str,
    owner: u32,
    root: &Path,
) -> Result<Option<Vec<u8>>, String> {
    match side.ca {
        CaChoice::Maknae => Ok(None),
        CaChoice::Vault | CaChoice::CertManager => {
            let file = side
                .issuing_ca_file
                .as_ref()
                .ok_or_else(|| format!("tls.{name}.issuing_ca_file: missing"))?;
            crate::load_owned_certificate(file, owner, root)
                .map(Some)
                .map_err(|e| format!("tls.{name}.issuing_ca_file {}: {e}", file.display()))
        }
    }
}

/// Each side's issuing CA: Maknae's own issuer for the side under `config_dir/tls`, or the side's
/// `issuing_ca_file`, each checked from `root` down as [`outside_issuing_ca`] checks it.
pub fn issuing_cas(
    tls: &TlsConfig,
    config_dir: &Path,
    owner: u32,
    root: &Path,
) -> Result<IssuingCas, String> {
    let own = |own: &str, what: &str| {
        crate::load_owned_certificate(&config_dir.join("tls").join(own), owner, root)
            .map_err(|e| format!("{what}: {e}"))
    };
    Ok(IssuingCas {
        internal: match outside_issuing_ca(&tls.internal, "internal", owner, root)? {
            Some(der) => der,
            None => own(crate::OWN_ISSUER_FILE, "the internal issuer certificate")?,
        },
        external: match outside_issuing_ca(&tls.external, "external", owner, root)? {
            Some(der) => der,
            None => own(crate::CLIENT_CA_FILE, "the client issuer certificate")?,
        },
    })
}

/// Refuses two sides whose issuing CAs hold one public key, whatever their certificates say.
pub fn distinct_issuing_cas(internal: &[u8], external: &[u8]) -> Result<(), String> {
    let key = |side: &str, der: &[u8]| {
        crate::certificate_public_key(der).map_err(|e| format!("the {side} side's issuing CA: {e}"))
    };
    if key("internal", internal)? == key("external", external)? {
        return Err(
            "tls.internal and tls.external have one issuing CA: their certificates hold the same \
             public key; each side needs its own issuing CA"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_pki::TestCa;
    use maknae_crypto::rcgen;
    use std::path::PathBuf;

    struct Dir(tempfile::TempDir);

    impl Dir {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let d = tempfile::tempdir().unwrap();
            for sub in ["tls", "site"] {
                std::fs::create_dir(d.path().join(sub)).unwrap();
            }
            for dir in [
                d.path().to_path_buf(),
                d.path().join("tls"),
                d.path().join("site"),
            ] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            Self(d)
        }

        fn path(&self) -> &Path {
            self.0.path()
        }

        fn put(&self, at: &str, der: &[u8]) {
            use std::os::unix::fs::PermissionsExt;
            let path = self.path().join(at);
            std::fs::write(&path, crate::certificate_pem(der)).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        fn cas(&self, tls: &TlsConfig) -> Result<IssuingCas, String> {
            issuing_cas(tls, self.path(), maknae_io::effective_uid(), self.path())
        }
    }

    fn outside<P>(side: TlsSide<P>, ca: CaChoice, file: Option<PathBuf>) -> TlsSide<P> {
        TlsSide {
            ca,
            issuing_ca_file: file,
            ..side
        }
    }

    fn issuing_ca_under(root: &TestCa, name: &str) -> TestCa {
        root.intermediate(name, &rcgen::PKCS_ECDSA_P384_SHA384)
    }

    #[test]
    fn each_side_reads_maknaes_own_issuer_or_its_issuing_ca_file() {
        maknae_crypto::init().unwrap();
        let d = Dir::new();
        let root = TestCa::root_on(&rcgen::PKCS_ECDSA_P384_SHA384);
        let (own, client, site) = (
            issuing_ca_under(&root, "own"),
            issuing_ca_under(&root, "client"),
            issuing_ca_under(&root, "site"),
        );
        d.put("tls/maknae-internal-issuer.crt", own.der());
        d.put("tls/maknae-client-ca.crt", client.der());
        d.put("site/internal.crt", site.der());
        assert_eq!(
            d.cas(&TlsConfig::default()),
            Ok(IssuingCas {
                internal: own.der().to_vec(),
                external: client.der().to_vec(),
            })
        );
        let mut vault = TlsConfig::default();
        vault.internal = outside(
            vault.internal,
            CaChoice::Vault,
            Some(d.path().join("site").join("internal.crt")),
        );
        assert_eq!(
            d.cas(&vault),
            Ok(IssuingCas {
                internal: site.der().to_vec(),
                external: client.der().to_vec(),
            })
        );
        let mut both = vault.clone();
        both.external = outside(
            both.external,
            CaChoice::Vault,
            Some(d.path().join("site").join("internal.crt")),
        );
        assert_eq!(
            d.cas(&both),
            Ok(IssuingCas {
                internal: site.der().to_vec(),
                external: site.der().to_vec(),
            })
        );
        let absent = d.path().join("site").join("external.crt");
        both.external.issuing_ca_file = Some(absent.clone());
        let refused = d.cas(&both).unwrap_err();
        assert!(
            refused.starts_with(&format!(
                "tls.external.issuing_ca_file {}: ",
                absent.display()
            )),
            "{refused}"
        );
        std::fs::remove_file(d.path().join("tls/maknae-internal-issuer.crt")).unwrap();
        let refused = d.cas(&TlsConfig::default()).unwrap_err();
        assert!(
            refused.starts_with("the internal issuer certificate: "),
            "{refused}"
        );
        std::fs::remove_file(d.path().join("tls/maknae-client-ca.crt")).unwrap();
        let refused = d.cas(&vault).unwrap_err();
        assert!(
            refused.starts_with("the client issuer certificate: "),
            "{refused}"
        );
    }

    #[test]
    fn an_outside_side_is_read_from_its_file_and_owned_from_the_root_down() {
        use std::os::unix::fs::PermissionsExt;
        maknae_crypto::init().unwrap();
        let d = Dir::new();
        let root = TestCa::root_on(&rcgen::PKCS_ECDSA_P384_SHA384);
        let site = issuing_ca_under(&root, "site");
        d.put("site/ca.crt", site.der());
        let file = d.path().join("site").join("ca.crt");
        let owner = maknae_io::effective_uid();
        let tls = TlsConfig::default();
        let side = outside(
            tls.external.clone(),
            CaChoice::CertManager,
            Some(file.clone()),
        );
        assert_eq!(
            outside_issuing_ca(&tls.external, "external", owner, d.path()),
            Ok(None)
        );
        assert_eq!(
            outside_issuing_ca(&side, "external", owner, d.path()),
            Ok(Some(site.der().to_vec()))
        );
        assert_eq!(
            outside_issuing_ca(
                &outside(tls.internal.clone(), CaChoice::Vault, None),
                "internal",
                owner,
                d.path()
            ),
            Err("tls.internal.issuing_ca_file: missing".to_string())
        );
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        let refused = outside_issuing_ca(&side, "external", owner, d.path()).unwrap_err();
        assert!(
            refused.starts_with(&format!(
                "tls.external.issuing_ca_file {}: ",
                file.display()
            )) && refused.contains("insecure permissions 775"),
            "{refused}"
        );
        assert_eq!(
            outside_issuing_ca(&side, "external", owner, &d.path().join("site")),
            Ok(Some(site.der().to_vec())),
            "what is above the root is not checked"
        );
    }

    #[test]
    fn one_issuing_ca_on_both_sides_is_refused() {
        maknae_crypto::init().unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let certificate = |name: &str| {
            let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.self_signed(&key).unwrap().der().to_vec()
        };
        let (internal, external) = (certificate("internal"), certificate("external"));
        assert_ne!(internal, external);
        assert_eq!(
            distinct_issuing_cas(&internal, &external),
            Err(
                "tls.internal and tls.external have one issuing CA: their certificates hold the \
                 same public key; each side needs its own issuing CA"
                    .to_string()
            )
        );
    }

    #[test]
    fn two_issuing_cas_under_one_root_differ() {
        maknae_crypto::init().unwrap();
        let root = TestCa::root_on(&rcgen::PKCS_ECDSA_P384_SHA384);
        let internal = issuing_ca_under(&root, "internal").der().to_vec();
        let external = issuing_ca_under(&root, "external").der().to_vec();
        assert_eq!(distinct_issuing_cas(&internal, &external), Ok(()));
        let refused = distinct_issuing_cas(b"not a certificate", &external).unwrap_err();
        assert!(
            refused.starts_with("the internal side's issuing CA: "),
            "{refused}"
        );
        let refused = distinct_issuing_cas(&internal, b"not a certificate").unwrap_err();
        assert!(
            refused.starts_with("the external side's issuing CA: "),
            "{refused}"
        );
    }
}
