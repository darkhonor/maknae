//! Client work, to services outside Maknae, is on the admin's [`External`] setting, which is
//! also the process default. Service work between Maknae's own components is on the admin's
//! [`Internal`] setting, `cnsa2` unless chosen; outside TLS it is always `cnsa2`.
use crate::{
    digest, fips, tls, Admitted, CryptoError, HashAlgorithm, Options, Profile, Resolved, TlsError,
};
use crypto_profile_awslc4::rustls::crypto::CryptoProvider;
use std::sync::OnceLock;

const SHA384_ADMITTED: &str = "every profile admits SHA-384 (sha384_is_fips_180_4)";

/// The profiles an admin may choose for connections to services outside Maknae.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExternalProfile {
    /// `preferred`.
    #[default]
    Preferred,
    /// `fips1403`.
    Fips1403,
}

impl ExternalProfile {
    /// The profile `name` names exactly, or `None`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Preferred, Self::Fips1403]
            .into_iter()
            .find(|p| p.as_str() == name)
    }

    /// The name an admin writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preferred => "preferred",
            Self::Fips1403 => "fips1403",
        }
    }

    const fn profile(self) -> Profile {
        match self {
            Self::Preferred => Profile::Preferred,
            Self::Fips1403 => Profile::Fips1403,
        }
    }
}

/// The admin's setting for every connection to a service outside Maknae.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct External {
    /// The profile.
    pub profile: ExternalProfile,
    /// Refuse P-256, X25519 and Ed25519.
    pub refuse_256_bit_curves: bool,
}

/// `external` resolved against the linked module.
pub fn resolve_external(external: External) -> Result<Resolved, CryptoError> {
    let mut options = Options::default();
    options.refuse_256_bit_curves = external.refuse_256_bit_curves;
    crypto_profile_awslc4::resolve(external.profile.profile(), options)
}

/// The profiles an admin may choose for connections between Maknae's components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InternalProfile {
    /// `cnsa2`.
    #[default]
    Cnsa2,
    /// `preferred`.
    Preferred,
    /// `fips1403`.
    Fips1403,
}

impl InternalProfile {
    /// The profile `name` names exactly, or `None`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Cnsa2, Self::Preferred, Self::Fips1403]
            .into_iter()
            .find(|p| p.as_str() == name)
    }

    /// The name an admin writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cnsa2 => "cnsa2",
            Self::Preferred => "preferred",
            Self::Fips1403 => "fips1403",
        }
    }

    const fn profile(self) -> Profile {
        match self {
            Self::Cnsa2 => Profile::Cnsa2,
            Self::Preferred => Profile::Preferred,
            Self::Fips1403 => Profile::Fips1403,
        }
    }
}

/// The admin's setting for every connection between Maknae's components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Internal {
    /// The profile.
    pub profile: InternalProfile,
    /// Refuse P-256, X25519 and Ed25519.
    pub refuse_256_bit_curves: bool,
    /// The certificate authority is Maknae's own.
    pub own_ca: bool,
}

impl Default for Internal {
    fn default() -> Self {
        Self {
            profile: InternalProfile::default(),
            refuse_256_bit_curves: true,
            own_ca: true,
        }
    }
}

/// `internal` resolved against the linked module. Peer certificates must match the profile only
/// with Maknae's own CA and a profile other than `preferred` (crypto-profile#166).
pub fn resolve_internal(internal: Internal) -> Result<Resolved, CryptoError> {
    let mut options = Options::default();
    options.refuse_256_bit_curves = internal.refuse_256_bit_curves;
    options.peer_certificates_match_profile =
        internal.own_ca && internal.profile != InternalProfile::Preferred;
    crypto_profile_awslc4::resolve(internal.profile.profile(), options)
}

static HELD: OnceLock<External> = OnceLock::new();

fn held() -> External {
    *HELD.get_or_init(External::default)
}

/// Client work: the process's [`External`] setting, resolved against the linked module;
/// [`External::default`] when nothing set one.
pub fn policy() -> Result<&'static Resolved, CryptoError> {
    static POLICY: OnceLock<Result<Resolved, CryptoError>> = OnceLock::new();
    POLICY
        .get_or_init(|| resolve_external(held()))
        .as_ref()
        .map_err(|e| *e)
}

/// Service work under [`Internal::default`], resolved once: the `cnsa2` profile with strict
/// peer-certificate matching and the 256-bit curves refused (#772).
pub fn control_policy() -> Result<&'static Resolved, CryptoError> {
    static POLICY: OnceLock<Result<Resolved, CryptoError>> = OnceLock::new();
    POLICY
        .get_or_init(|| resolve_internal(Internal::default()))
        .as_ref()
        .map_err(|e| *e)
}

fn without_256_bit_curves() -> Options {
    let mut options = Options::default();
    options.refuse_256_bit_curves = true;
    options
}

/// Service work outside TLS: the `cnsa2` profile's families, admitted once.
pub fn admitted() -> &'static Admitted {
    static ADMITTED: OnceLock<Admitted> = OnceLock::new();
    ADMITTED.get_or_init(|| crypto_profile_awslc4::admit(Profile::Cnsa2, without_256_bit_curves()))
}

/// SHA-384 of `data` under [`admitted`]: the digest of everything Maknae names itself.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let d = digest::digest(admitted(), HashAlgorithm::Sha384, data).expect(SHA384_ADMITTED);
    let mut out = [0u8; 48];
    out.copy_from_slice(&d);
    out
}

/// A streaming SHA-384 under [`admitted`].
pub fn sha384_hasher() -> digest::Hasher {
    digest::Hasher::new(admitted(), HashAlgorithm::Sha384).expect(SHA384_ADMITTED)
}

/// [`init`] under `external`; `PolicyDrift` when the process already holds another setting.
pub fn init_with(external: External) -> Result<(), CryptoError> {
    if *HELD.get_or_init(|| external) != external {
        return Err(CryptoError::PolicyDrift);
    }
    init()
}

/// Asserts FIPS mode, installs [`policy`]'s provider as the process default if none is
/// installed, then refuses unless the installed default matches it. Safe to call again.
pub fn init() -> Result<(), CryptoError> {
    let p = &policy()?.tls;
    fips::assert_fips_module()?;
    match tls::install_default(p) {
        Ok(()) | Err(CryptoError::Tls(TlsError::DefaultProviderInstalled)) => {}
        Err(e) => return Err(e),
    }
    assert_fips_provider()
}

/// Refuses unless the module is in FIPS mode and the process default is a FIPS provider
/// carrying exactly [`policy`]'s lists; `PolicyDrift` when none is installed.
pub fn assert_fips_provider() -> Result<(), CryptoError> {
    fips::assert_fips_module()?;
    let installed = CryptoProvider::get_default().ok_or(CryptoError::PolicyDrift)?;
    if !installed.fips() {
        return Err(CryptoError::NotFips);
    }
    tls::assert_provider_matches(installed, &policy()?.tls)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AeadAlgorithm, Algorithm, KdfAlgorithm, KemAlgorithm, KeyAgreementAlgorithm,
        SignatureAlgorithm,
    };
    use crypto_profile_awslc4::PeerCertificateRuleId;

    #[test]
    fn sha384_is_fips_180_4() {
        let hex: String = sha384(b"abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn sha384_hasher_matches_sha384() {
        let mut h = sha384_hasher();
        h.update(b"sentinel-");
        h.update(b"565");
        assert_eq!(h.finish(), sha384(b"sentinel-565"));
    }

    #[test]
    fn cnsa2_admits_every_family_maknae_uses_inside() {
        let a = admitted();
        assert_eq!(a.admit_hash(HashAlgorithm::Sha384), Ok(()));
        assert_eq!(a.admit_aead(AeadAlgorithm::Aes256Gcm), Ok(()));
        assert_eq!(a.admit_kdf(KdfAlgorithm::HkdfSha384), Ok(()));
        assert_eq!(a.admit_kem(KemAlgorithm::MlKem1024), Ok(()));
        assert_eq!(a.admit_signature(SignatureAlgorithm::MlDsa87), Ok(()));
    }

    #[test]
    fn the_inside_admission_refuses_sha256_p384_ecdh_and_ecdsa() {
        let a = admitted();
        let refused = |algorithm| {
            Err(CryptoError::NotInProfile {
                profile: Profile::Cnsa2,
                algorithm,
            })
        };
        assert_eq!(
            [
                a.admit_hash(HashAlgorithm::Sha256),
                a.admit_key_agreement(KeyAgreementAlgorithm::EcdhP384),
                a.admit_signature(SignatureAlgorithm::EcdsaP384Sha384),
            ],
            [
                refused(Algorithm::Hash(HashAlgorithm::Sha256)),
                refused(Algorithm::KeyAgreement(KeyAgreementAlgorithm::EcdhP384)),
                refused(Algorithm::Signature(SignatureAlgorithm::EcdsaP384Sha384)),
            ]
        );
    }

    #[test]
    fn preferred_resolves_on_this_module() {
        let r = policy().unwrap();
        assert_eq!(r.profile, Profile::Preferred);
        assert_eq!(r.options, Options::default());
        assert!(r.excluded.is_empty(), "{:?}", r.excluded);
    }

    #[test]
    fn control_policy_is_cnsa2_with_the_chain_rule() {
        let r = control_policy().unwrap();
        assert_eq!(r.profile, Profile::Cnsa2);
        assert!(r.options.peer_certificates_match_profile);
        assert!(r.options.refuse_256_bit_curves && r.tls.refuse_256_bit_curves);
        assert!(r.tls.peer_certificate_rule.is_some());
        assert_eq!(r.tls.versions, vec![crate::TlsVersion::Tls13]);
        assert_eq!(
            r.tls.cipher_suites,
            vec![crate::CipherSuite::Tls13Aes256GcmSha384]
        );
        assert_eq!(r.tls.kx_groups, vec![crate::KxGroup::MlKem1024]);
        assert_eq!(
            r.tls.signature_schemes,
            vec![crate::TlsSignatureScheme::MlDsa87]
        );
    }

    #[test]
    fn control_policy_refuses_the_non_strict_builders() {
        let p = &control_policy().unwrap().tls;
        assert!(matches!(
            tls::client_builder(p),
            Err(CryptoError::Tls(TlsError::StrictBuilderRequired { .. }))
        ));
        assert!(matches!(
            tls::server_builder(p),
            Err(CryptoError::Tls(TlsError::StrictBuilderRequired { .. }))
        ));
    }

    #[test]
    fn the_process_default_is_still_preferred() {
        control_policy().unwrap();
        init().unwrap();
        assert_eq!(assert_fips_provider(), Ok(()));
        let installed = CryptoProvider::get_default().unwrap();
        assert_eq!(
            installed.cipher_suites.len(),
            policy().unwrap().tls.cipher_suites.len()
        );
    }

    #[test]
    fn fips1403_offers_tls12_which_preferred_does_not() {
        let tls12 = |profile| {
            resolve_external(External {
                profile,
                refuse_256_bit_curves: false,
            })
            .unwrap()
            .tls
            .versions
            .contains(&crate::TlsVersion::Tls12)
        };
        assert!(tls12(ExternalProfile::Fips1403));
        assert!(!tls12(ExternalProfile::Preferred));
    }

    #[test]
    fn refusing_the_256_bit_curves_removes_them_under_either_profile() {
        use crate::{KxGroup as K, TlsSignatureScheme as T};
        for profile in [ExternalProfile::Preferred, ExternalProfile::Fips1403] {
            let tls = |refuse_256_bit_curves| {
                resolve_external(External {
                    profile,
                    refuse_256_bit_curves,
                })
                .unwrap()
                .tls
            };
            let (kept, refused) = (tls(false), tls(true));
            assert!(kept.kx_groups.contains(&K::Secp256r1), "{profile:?}");
            assert!(kept.signature_schemes.contains(&T::EcdsaNistp256Sha256));
            assert!(!kept.refuse_256_bit_curves);
            assert!(refused.refuse_256_bit_curves, "{profile:?}");
            assert!(!refused.kx_groups.contains(&K::Secp256r1), "{profile:?}");
            assert!(!refused.kx_groups.contains(&K::X25519), "{profile:?}");
            assert!(!refused.signature_schemes.contains(&T::EcdsaNistp256Sha256));
            assert!(refused.kx_groups.contains(&K::Secp384r1), "{profile:?}");
        }
    }

    #[test]
    fn only_the_two_names_are_profiles() {
        for p in [ExternalProfile::Preferred, ExternalProfile::Fips1403] {
            assert_eq!(ExternalProfile::parse(p.as_str()), Some(p));
        }
        assert_eq!(
            [ExternalProfile::Preferred, ExternalProfile::Fips1403].map(ExternalProfile::as_str),
            ["preferred", "fips1403"]
        );
        for name in ["cnsa2", "Preferred", "", "fips1402", "preferred "] {
            assert_eq!(ExternalProfile::parse(name), None, "{name:?}");
        }
        assert_eq!(ExternalProfile::default(), ExternalProfile::Preferred);
        assert_eq!(
            External::default(),
            External {
                profile: ExternalProfile::Preferred,
                refuse_256_bit_curves: false,
            }
        );
    }

    #[test]
    fn the_default_setting_resolves_to_the_process_policy() {
        assert_eq!(
            &resolve_external(External::default()).unwrap(),
            policy().unwrap()
        );
    }

    const INTERNAL_PROFILES: [InternalProfile; 3] = [
        InternalProfile::Cnsa2,
        InternalProfile::Preferred,
        InternalProfile::Fips1403,
    ];

    fn internal(profile: InternalProfile, own_ca: bool) -> Resolved {
        resolve_internal(Internal {
            profile,
            own_ca,
            ..Internal::default()
        })
        .unwrap()
    }

    #[test]
    fn the_default_internal_setting_is_the_control_policy() {
        assert_eq!(
            &resolve_internal(Internal::default()).unwrap(),
            control_policy().unwrap()
        );
    }

    #[test]
    fn an_outside_ca_turns_the_chain_rule_off_and_nothing_else() {
        let default = control_policy().unwrap();
        let mut expected = default.tls.clone();
        expected.peer_certificate_rule = None;
        let outside = internal(InternalProfile::Cnsa2, false);
        assert_eq!(outside.profile, Profile::Cnsa2);
        assert_eq!(outside.tls, expected);
        assert_eq!(outside.keys, default.keys);
    }

    #[test]
    fn preferred_with_maknaes_own_ca_has_no_chain_rule() {
        let r = internal(InternalProfile::Preferred, true);
        assert_eq!(r.profile, Profile::Preferred);
        assert_eq!(r.tls.peer_certificate_rule, None);
    }

    #[test]
    fn fips1403_with_maknaes_own_ca_keeps_the_chain_rule() {
        let r = internal(InternalProfile::Fips1403, true);
        assert_eq!(r.profile, Profile::Fips1403);
        assert_eq!(
            r.tls.peer_certificate_rule,
            Some(PeerCertificateRuleId::Fips1403)
        );
        let outside = internal(InternalProfile::Fips1403, false);
        assert_eq!(outside.tls.peer_certificate_rule, None);
    }

    #[test]
    fn the_curve_refusal_follows_the_setting_under_each_profile() {
        use crate::rustls::pki_types::alg_id::ECDSA_P256;
        for profile in INTERNAL_PROFILES {
            for own_ca in [true, false] {
                let verifies_p256 = |refuse_256_bit_curves| {
                    let r = resolve_internal(Internal {
                        profile,
                        refuse_256_bit_curves,
                        own_ca,
                    })
                    .unwrap();
                    tls::crypto_provider(&r.tls)
                        .unwrap()
                        .signature_verification_algorithms
                        .all
                        .iter()
                        .any(|v| v.public_key_alg_id() == ECDSA_P256)
                };
                assert!(verifies_p256(false), "{profile:?} own_ca={own_ca}");
                assert!(!verifies_p256(true), "{profile:?} own_ca={own_ca}");
            }
        }
    }

    #[test]
    fn only_the_three_names_are_internal_profiles() {
        assert_eq!(
            INTERNAL_PROFILES.map(InternalProfile::as_str),
            ["cnsa2", "preferred", "fips1403"]
        );
        for p in INTERNAL_PROFILES {
            assert_eq!(InternalProfile::parse(p.as_str()), Some(p));
        }
        for name in [
            "cnsa1",
            "fips1402",
            "bsi",
            "unrestricted",
            "Cnsa2",
            "",
            "cnsa2 ",
        ] {
            assert_eq!(InternalProfile::parse(name), None, "{name:?}");
        }
        assert_eq!(InternalProfile::default(), InternalProfile::Cnsa2);
        assert_eq!(
            Internal::default(),
            Internal {
                profile: InternalProfile::Cnsa2,
                refuse_256_bit_curves: true,
                own_ca: true,
            }
        );
    }

    #[test]
    fn init_twice_is_ok() {
        init().unwrap();
        init().unwrap();
    }

    #[test]
    fn after_init_the_installed_default_matches_the_policy() {
        init().unwrap();
        assert_eq!(assert_fips_provider(), Ok(()));
    }
}
