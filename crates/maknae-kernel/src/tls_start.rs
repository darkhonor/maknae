//! What `maknaed` checks of the `tls` section it runs before it reaches any CA: the settings copy
//! every account reads, its own anchor copy, and that the two sides' issuing CAs differ.

use maknae_crypto::InternalProfile;
use maknae_vault::{CaChoice, Settings, TlsConfig, TlsSide};
use std::path::{Path, PathBuf};

/// Each side's issuing CA certificate, as DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IssuingCas {
    pub internal: Vec<u8>,
    pub external: Vec<u8>,
}

/// `admin.status`'s lines for each side.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lines {
    pub internal: Vec<String>,
    pub external: Vec<String>,
}

/// A refusal of the `tls` section `maknaed` runs, and whether `first-start` repairs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    why: String,
    first_start_repairs: bool,
}

impl From<String> for Refusal {
    fn from(why: String) -> Self {
        Self {
            why,
            first_start_repairs: false,
        }
    }
}

impl Refusal {
    fn repaired_by_first_start(why: String) -> Self {
        Self {
            why,
            first_start_repairs: true,
        }
    }

    /// `fell_back` is the cause when the configuration was refused and the section is the
    /// accepted one, which `first-start` cannot repair.
    pub(crate) fn said(self, fell_back: Option<&str>) -> String {
        match (fell_back, self.first_start_repairs) {
            (Some(cause), _) => format!(
                "{}; maknaed runs the tls section last accepted, because maknae.yaml and its \
                 config.d were refused: {cause}; correct them, then start maknaed",
                self.why
            ),
            (None, true) => format!(
                "{}; {}, then start maknaed",
                self.why,
                maknae_vault::REWRITE_THE_COPY
            ),
            (None, false) => self.why,
        }
    }
}

/// Refuses a copy that does not hold the five values of `tls`.
pub(crate) fn copy_matches(tls: &TlsConfig, copy: &Settings, path: &Path) -> Result<(), Refusal> {
    let runs = maknae_vault::settings_of(tls);
    let ca = |own: bool| if own { "maknae" } else { "a CA outside Maknae" };
    let mut differ = Vec::new();
    if runs.internal.own_ca != copy.internal.own_ca {
        differ.push(("tls.internal.ca", ca(copy.internal.own_ca).to_string()));
    }
    if runs.internal.profile != copy.internal.profile {
        let held = copy.internal.profile.as_str().to_string();
        differ.push(("tls.internal.profile", held));
    }
    if runs.internal.refuse_256_bit_curves != copy.internal.refuse_256_bit_curves {
        let held = copy.internal.refuse_256_bit_curves.to_string();
        differ.push(("tls.internal.refuse_256_bit_curves", held));
    }
    if runs.external.profile != copy.external.profile {
        let held = copy.external.profile.as_str().to_string();
        differ.push(("tls.external.profile", held));
    }
    if runs.external.refuse_256_bit_curves != copy.external.refuse_256_bit_curves {
        let held = copy.external.refuse_256_bit_curves.to_string();
        differ.push(("tls.external.refuse_256_bit_curves", held));
    }
    if differ.is_empty() {
        return Ok(());
    }
    let named = differ
        .iter()
        .map(|(key, held)| format!("{key} is {held} there"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(Refusal::repaired_by_first_start(format!(
        "the settings copy {} does not hold the tls section maknaed runs: {named}",
        path.display()
    )))
}

/// Each side's issuing CA: Maknae's own issuer for the side, or the side's `issuing_ca_file`,
/// each `owner`'s from `from` down.
pub(crate) fn issuing_cas(
    tls: &TlsConfig,
    config_dir: &Path,
    owner: u32,
    from: &Path,
) -> Result<IssuingCas, String> {
    let read = |side: &str, ca: CaChoice, file: Option<&PathBuf>, own: &str, what: &str| {
        let (path, named) = match ca {
            CaChoice::Maknae => (config_dir.join("tls").join(own), what.to_string()),
            CaChoice::Vault | CaChoice::CertManager => (
                file.cloned()
                    .ok_or_else(|| format!("tls.{side}.issuing_ca_file: missing"))?,
                format!("tls.{side}.issuing_ca_file"),
            ),
        };
        maknae_vault::load_owned_certificate(&path, owner, from)
            .map_err(|e| format!("{named}: {e}"))
    };
    Ok(IssuingCas {
        internal: read(
            "internal",
            tls.internal.ca,
            tls.internal.issuing_ca_file.as_ref(),
            maknae_vault::OWN_ISSUER_FILE,
            "the internal issuer certificate",
        )?,
        external: read(
            "external",
            tls.external.ca,
            tls.external.issuing_ca_file.as_ref(),
            maknae_vault::CLIENT_CA_FILE,
            "the client issuer certificate",
        )?,
    })
}

/// Refuses two sides whose issuing CAs hold one public key, whatever their certificates say.
pub(crate) fn distinct(cas: &IssuingCas) -> Result<(), String> {
    let key = |side: &str, der: &[u8]| {
        maknae_vault::certificate_public_key(der)
            .map_err(|e| format!("the {side} side's issuing CA: {e}"))
    };
    if key("internal", &cas.internal)? == key("external", &cas.external)? {
        return Err(
            "tls.internal and tls.external have one issuing CA: their certificates hold the same \
             public key; each side needs its own issuing CA"
                .to_string(),
        );
    }
    Ok(())
}

/// Refuses an anchor copy at `config_dir/tls/maknae-int-ca.crt` that is not the internal side's
/// issuing CA.
pub(crate) fn anchor_copy_matches(
    cas: &IssuingCas,
    config_dir: &Path,
    owner: u32,
    from: &Path,
) -> Result<(), Refusal> {
    let path = config_dir.join("tls").join(maknae_vault::INT_CA_FILE);
    let held = maknae_vault::load_owned_certificate(&path, owner, from)
        .map_err(|e| format!("the anchor copy {}: {e}", path.display()))?;
    if held != cas.internal {
        return Err(Refusal::repaired_by_first_start(format!(
            "the anchor copy {} is not the internal side's issuing CA",
            path.display()
        )));
    }
    Ok(())
}

/// What `admin.status` and the journal say of an internal profile weaker than `cnsa2`.
pub(crate) fn warning(tls: &TlsConfig) -> Option<String> {
    let profile = tls.internal.profile;
    (profile != InternalProfile::Cnsa2).then(|| {
        format!(
            "the internal profile is {}, weaker than cnsa2",
            profile.as_str()
        )
    })
}

pub(crate) fn lines(tls: &TlsConfig) -> Lines {
    let side = |ca: CaChoice, profile: &str, refuse: bool| {
        maknae_vault::side_status(ca.as_str(), profile, refuse)
    };
    let TlsSide {
        ca,
        profile,
        refuse_256_bit_curves,
        ..
    } = &tls.internal;
    let mut internal = side(*ca, profile.as_str(), *refuse_256_bit_curves);
    internal.extend(warning(tls).map(|w| format!("warning={w}")));
    let external = &tls.external;
    Lines {
        internal,
        external: side(
            external.ca,
            external.profile.as_str(),
            external.refuse_256_bit_curves,
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::rcgen;
    use maknae_crypto::{External, ExternalProfile, Internal};
    use maknae_vault::test_pki::TestCa;

    fn tls_with(ca: CaChoice, dir: &Path) -> TlsConfig {
        let mut tls = TlsConfig::default();
        tls.internal.ca = ca;
        if ca != CaChoice::Maknae {
            tls.internal.issuing_ca_file = Some(dir.join("site").join("internal.crt"));
        }
        tls
    }

    fn copy_of(tls: &TlsConfig) -> Settings {
        maknae_vault::settings_of(tls)
    }

    fn copy_check(
        tls: &TlsConfig,
        copy: &Settings,
        path: &Path,
        fell_back: Option<&str>,
    ) -> Result<(), String> {
        copy_matches(tls, copy, path).map_err(|r| r.said(fell_back))
    }

    #[test]
    fn a_copy_that_holds_the_tls_section_passes() {
        let dir = Path::new("/etc/maknae");
        for ca in [CaChoice::Maknae, CaChoice::Vault] {
            let tls = tls_with(ca, dir);
            assert_eq!(
                copy_check(&tls, &copy_of(&tls), Path::new("/c"), None),
                Ok(())
            );
        }
    }

    #[test]
    fn a_copy_that_differs_from_tls_stops_the_start_and_names_first_start() {
        let path = Path::new("/etc/maknae-external/external.yaml");
        let tls = TlsConfig::default();
        let base = copy_of(&tls);
        let cases: [(&str, &str, Settings); 5] = [
            (
                "tls.internal.ca",
                "a CA outside Maknae",
                Settings {
                    internal: Internal {
                        own_ca: false,
                        ..base.internal
                    },
                    ..base
                },
            ),
            (
                "tls.internal.profile",
                "fips1403",
                Settings {
                    internal: Internal {
                        profile: InternalProfile::Fips1403,
                        ..base.internal
                    },
                    ..base
                },
            ),
            (
                "tls.internal.refuse_256_bit_curves",
                "false",
                Settings {
                    internal: Internal {
                        refuse_256_bit_curves: false,
                        ..base.internal
                    },
                    ..base
                },
            ),
            (
                "tls.external.profile",
                "fips1403",
                Settings {
                    external: External {
                        profile: ExternalProfile::Fips1403,
                        ..base.external
                    },
                    ..base
                },
            ),
            (
                "tls.external.refuse_256_bit_curves",
                "true",
                Settings {
                    external: External {
                        refuse_256_bit_curves: true,
                        ..base.external
                    },
                    ..base
                },
            ),
        ];
        for (key, held, copy) in cases {
            let refused = copy_check(&tls, &copy, path, None).unwrap_err();
            assert_eq!(
                refused,
                format!(
                    "the settings copy {} does not hold the tls section maknaed runs: {key} is \
                     {held} there; {}, then start maknaed",
                    path.display(),
                    maknae_vault::REWRITE_THE_COPY
                )
            );
            assert!(refused.contains("sudo maknae first-start"), "{refused}");
        }
        let mut vault = tls_with(CaChoice::Vault, Path::new("/etc/maknae"));
        vault.internal.profile = InternalProfile::Preferred;
        let refused = copy_check(&vault, &base, path, None).unwrap_err();
        assert!(
            refused
                .contains("tls.internal.ca is maknae there, tls.internal.profile is cnsa2 there;"),
            "{refused}"
        );
    }

    #[test]
    fn with_the_configuration_refused_a_copy_that_differs_names_the_cause_and_not_first_start() {
        let tls = TlsConfig::default();
        let copy = Settings {
            internal: Internal {
                profile: InternalProfile::Preferred,
                ..copy_of(&tls).internal
            },
            ..copy_of(&tls)
        };
        let refused = copy_check(
            &tls,
            &copy,
            Path::new("/c"),
            Some("providers[0].endpoint: not https"),
        )
        .unwrap_err();
        assert!(
            refused.ends_with(
                "maknaed runs the tls section last accepted, because maknae.yaml and its \
                 config.d were refused: providers[0].endpoint: not https; correct them, then \
                 start maknaed"
            ),
            "{refused}"
        );
        assert!(!refused.contains("first-start"), "{refused}");
        assert_eq!(
            copy_check(&tls, &copy_of(&tls), Path::new("/c"), Some("x")),
            Ok(())
        );
    }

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
            std::fs::write(&path, maknae_vault::certificate_pem(der)).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        fn cas(&self, tls: &TlsConfig) -> Result<IssuingCas, String> {
            issuing_cas(tls, self.path(), maknae_io::effective_uid(), self.path())
        }

        fn anchor(&self, cas: &IssuingCas) -> Result<(), String> {
            anchor_copy_matches(cas, self.path(), maknae_io::effective_uid(), self.path())
                .map_err(|r| r.said(None))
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
        let vault = tls_with(CaChoice::Vault, d.path());
        assert_eq!(
            d.cas(&vault),
            Ok(IssuingCas {
                internal: site.der().to_vec(),
                external: client.der().to_vec(),
            })
        );
        let mut outside = vault.clone();
        outside.external.ca = CaChoice::Vault;
        outside.external.issuing_ca_file = Some(d.path().join("site").join("external.crt"));
        let refused = d.cas(&outside).unwrap_err();
        assert!(
            refused.starts_with("tls.external.issuing_ca_file: "),
            "{refused}"
        );
        std::fs::remove_file(d.path().join("tls/maknae-internal-issuer.crt")).unwrap();
        let refused = d.cas(&TlsConfig::default()).unwrap_err();
        assert!(
            refused.starts_with("the internal issuer certificate: "),
            "{refused}"
        );
    }

    #[test]
    fn an_anchor_copy_that_differs_stops_the_start() {
        maknae_crypto::init().unwrap();
        let d = Dir::new();
        let root = TestCa::root_on(&rcgen::PKCS_ECDSA_P384_SHA384);
        let (site, other) = (
            issuing_ca_under(&root, "site"),
            issuing_ca_under(&root, "other"),
        );
        let cas = IssuingCas {
            internal: site.der().to_vec(),
            external: other.der().to_vec(),
        };
        d.put("tls/maknae-int-ca.crt", site.der());
        assert_eq!(d.anchor(&cas), Ok(()));
        d.put("tls/maknae-int-ca.crt", other.der());
        let path = d.path().join("tls/maknae-int-ca.crt");
        assert_eq!(
            d.anchor(&cas),
            Err(format!(
                "the anchor copy {} is not the internal side's issuing CA; {}, then start maknaed",
                path.display(),
                maknae_vault::REWRITE_THE_COPY
            ))
        );
        std::fs::remove_file(&path).unwrap();
        let refused = d.anchor(&cas).unwrap_err();
        assert!(
            refused.starts_with(&format!("the anchor copy {}: ", path.display())),
            "{refused}"
        );
    }

    #[test]
    fn one_issuing_ca_on_both_sides_stops_the_start() {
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
        let cas = IssuingCas {
            internal: certificate("internal"),
            external: certificate("external"),
        };
        assert_ne!(cas.internal, cas.external);
        assert_eq!(
            distinct(&cas),
            Err(
                "tls.internal and tls.external have one issuing CA: their certificates hold the \
                 same public key; each side needs its own issuing CA"
                    .to_string()
            )
        );
    }

    #[test]
    fn two_issuing_cas_under_one_root_start() {
        maknae_crypto::init().unwrap();
        let root = TestCa::root_on(&rcgen::PKCS_ECDSA_P384_SHA384);
        let cas = IssuingCas {
            internal: issuing_ca_under(&root, "internal").der().to_vec(),
            external: issuing_ca_under(&root, "external").der().to_vec(),
        };
        assert_eq!(distinct(&cas), Ok(()));
        let refused = distinct(&IssuingCas {
            internal: b"not a certificate".to_vec(),
            ..cas
        })
        .unwrap_err();
        assert!(
            refused.starts_with("the internal side's issuing CA: "),
            "{refused}"
        );
    }

    #[test]
    fn only_a_weaker_internal_profile_warns() {
        let mut tls = TlsConfig::default();
        assert_eq!(warning(&tls), None);
        assert_eq!(
            lines(&tls),
            Lines {
                internal: vec![
                    "ca=maknae".into(),
                    "profile=cnsa2".into(),
                    "refuse_256_bit_curves=true".into(),
                ],
                external: vec![
                    "ca=maknae".into(),
                    "profile=preferred".into(),
                    "refuse_256_bit_curves=false".into(),
                ],
            }
        );
        tls.external.profile = ExternalProfile::Fips1403;
        assert_eq!(warning(&tls), None);
        for profile in [InternalProfile::Preferred, InternalProfile::Fips1403] {
            tls.internal.profile = profile;
            let said = format!(
                "the internal profile is {}, weaker than cnsa2",
                profile.as_str()
            );
            assert_eq!(warning(&tls), Some(said.clone()));
            assert_eq!(
                lines(&tls).internal.last(),
                Some(&format!("warning={said}"))
            );
        }
    }

    #[test]
    fn status_names_each_sides_ca_profile_and_curve_setting() {
        let mut tls = tls_with(CaChoice::Vault, Path::new("/etc/maknae"));
        tls.internal.refuse_256_bit_curves = false;
        tls.external.ca = CaChoice::CertManager;
        tls.external.profile = ExternalProfile::Fips1403;
        tls.external.refuse_256_bit_curves = true;
        assert_eq!(
            lines(&tls),
            Lines {
                internal: vec![
                    "ca=vault".into(),
                    "profile=cnsa2".into(),
                    "refuse_256_bit_curves=false".into(),
                ],
                external: vec![
                    "ca=cert_manager".into(),
                    "profile=fips1403".into(),
                    "refuse_256_bit_curves=true".into(),
                ],
            }
        );
    }
}
