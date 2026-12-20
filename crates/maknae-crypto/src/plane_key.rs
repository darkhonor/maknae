//! The plane identity's signature key algorithms: the subset of [`SignatureAlgorithm`] a plane
//! may hold, under their `vault.plane_key` names (#573, #589).
use crate::rustls::SignatureScheme;
use crate::signature::{self, SpkiParams};
use crate::{SignatureAlgorithm, TlsSignatureScheme};

/// A plane identity's signature key algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneKey {
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl PlaneKey {
    /// Every plane key algorithm.
    pub const ALL: [PlaneKey; 1] = [PlaneKey::MlDsa87];

    /// The algorithm's `vault.plane_key` name.
    pub fn as_str(self) -> &'static str {
        SignatureAlgorithm::from(self).as_str()
    }

    /// The plane key with this `vault.plane_key` name, if any.
    pub fn parse(s: &str) -> Option<Self> {
        PlaneKey::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The TLS signature scheme this key signs with.
    pub fn signature_scheme(self) -> SignatureScheme {
        let scheme = match self {
            PlaneKey::MlDsa87 => TlsSignatureScheme::MlDsa87,
        };
        SignatureScheme::from(scheme.iana())
    }

    /// True iff a parsed SubjectPublicKeyInfo is exactly this algorithm's key.
    pub fn matches_spki(
        self,
        alg: &str,
        params: &SpkiParams,
        key_len: usize,
        unused_bits: u8,
    ) -> bool {
        signature::matches_spki(self.into(), alg, params, key_len, unused_bits)
    }

    /// The rcgen algorithm that generates keys of this kind.
    #[cfg(feature = "test-support")]
    pub fn rcgen_algorithm(self) -> &'static crate::rcgen::SignatureAlgorithm {
        match self {
            PlaneKey::MlDsa87 => &crate::rcgen::PKCS_ML_DSA_87,
        }
    }
}

impl From<PlaneKey> for SignatureAlgorithm {
    fn from(k: PlaneKey) -> Self {
        match k {
            PlaneKey::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ml_dsa_87_parses() {
        assert_eq!(PlaneKey::ALL, [PlaneKey::MlDsa87]);
        assert_eq!(PlaneKey::parse("ml-dsa-87"), Some(PlaneKey::MlDsa87));
        assert_eq!(PlaneKey::MlDsa87.as_str(), "ml-dsa-87");
        for s in [
            "ecdsa-p384-sha384",
            "ecdsa-p521-sha512",
            "ecdsa-p256-sha256",
            "ed25519",
            "rsa3072-sha384",
            "ML-DSA-87",
            "p384",
            "",
        ] {
            assert_eq!(PlaneKey::parse(s), None, "{s}");
        }
    }

    #[test]
    fn the_plane_key_is_its_own_algorithm() {
        assert_eq!(
            SignatureAlgorithm::from(PlaneKey::MlDsa87),
            SignatureAlgorithm::MlDsa87
        );
    }

    #[test]
    fn the_plane_key_signs_with_its_own_scheme() {
        assert_eq!(
            PlaneKey::MlDsa87.signature_scheme(),
            SignatureScheme::ML_DSA_87
        );
    }

    #[test]
    fn matches_spki_is_the_backends_decision() {
        let p384 = SpkiParams::NamedCurve("1.3.132.0.34".to_string());
        assert!(!PlaneKey::MlDsa87.matches_spki("1.2.840.10045.2.1", &p384, 97, 0));
        assert!(PlaneKey::MlDsa87.matches_spki(
            "2.16.840.1.101.3.4.3.19",
            &SpkiParams::Absent,
            2592,
            0
        ));
        assert!(!PlaneKey::MlDsa87.matches_spki(
            "2.16.840.1.101.3.4.3.19",
            &SpkiParams::Absent,
            2592,
            1
        ));
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn the_test_support_accessor_returns_the_rcgen_algorithm() {
        assert_eq!(
            PlaneKey::MlDsa87.rcgen_algorithm(),
            &crate::rcgen::PKCS_ML_DSA_87
        );
    }
}
