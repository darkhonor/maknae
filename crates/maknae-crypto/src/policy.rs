//! Client work, to services outside Maknae, is on `preferred`, which is also the process default.
//! Service work, between Maknae's own components and outside TLS, is on `cnsa2`.
use crate::{
    digest, fips, tls, Admitted, CryptoError, HashAlgorithm, Options, Profile, Resolved, TlsError,
};
use crypto_profile_awslc4::rustls::crypto::CryptoProvider;
use std::sync::OnceLock;

const SHA384_ADMITTED: &str = "every profile admits SHA-384 (sha384_is_fips_180_4)";

/// Client work: the profile of every connection to a service outside Maknae, resolved against
/// the linked module. It keeps P-256, which most public certificates still use.
pub fn policy() -> Result<&'static Resolved, CryptoError> {
    static POLICY: OnceLock<Result<Resolved, CryptoError>> = OnceLock::new();
    POLICY
        .get_or_init(|| crypto_profile_awslc4::resolve(Profile::Preferred, Options::default()))
        .as_ref()
        .map_err(|e| *e)
}

/// Service work: the `cnsa2` profile with strict peer-certificate matching and the 256-bit
/// curves refused, for every connection between Maknae's components (#772).
pub fn control_policy() -> Result<&'static Resolved, CryptoError> {
    static POLICY: OnceLock<Result<Resolved, CryptoError>> = OnceLock::new();
    POLICY
        .get_or_init(|| {
            let mut options = without_256_bit_curves();
            options.peer_certificates_match_profile = true;
            crypto_profile_awslc4::resolve(Profile::Cnsa2, options)
        })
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
