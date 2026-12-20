//! Pure CSR-shape predicates (T1, 0-missed): assert an empty subject, exactly one
//! URI SAN, and the configured `PlaneKey` by algorithm identifier (#573).
//! `generate_plane_csr` (keygen via `maknae_crypto::csr::generate_csr`) lives in `csr_gen.rs` (T3) and
//! self-checks its output with these predicates.
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::signature::SpkiParams;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

fn parse_csr(pem: &str) -> Option<Vec<u8>> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    Some(pem.contents)
}

/// True iff the CSR's subject Distinguished Name is empty (no RDNs — no CN).
pub fn csr_has_empty_subject(pem: &str) -> bool {
    let Some(der) = parse_csr(pem) else {
        return false;
    };
    let Ok((_, csr)) = X509CertificationRequest::from_der(&der) else {
        return false;
    };
    csr.certification_request_info.subject.iter().count() == 0
}

/// True iff the CSR carries EXACTLY one SAN of ANY type, and that sole SAN is a URI
/// equal to `want`. A rogue DNS/IP/email SAN alongside the plane URI is rejected — the
/// same URI-SAN-ONLY shape the returned-leaf verifier enforces (defense in depth: do
/// NOT rely on the Vault role config to strip a second identity).
pub fn csr_single_uri_san(pem: &str, want: &str) -> bool {
    let Some(der) = parse_csr(pem) else {
        return false;
    };
    let Ok((_, csr)) = X509CertificationRequest::from_der(&der) else {
        return false;
    };
    let mut all_sans = 0usize;
    let mut uris: Vec<String> = Vec::new();
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for gn in &san.general_names {
                    all_sans += 1;
                    if let GeneralName::URI(u) = gn {
                        uris.push(u.to_string());
                    }
                }
            }
        }
    }
    all_sans == 1 && uris.len() == 1 && uris[0] == want
}

/// True iff the CSR's public key is exactly `key`'s algorithm (`PlaneKey::matches_spki`).
pub fn csr_key_is(pem: &str, key: PlaneKey) -> bool {
    let Some(der) = parse_csr(pem) else {
        return false;
    };
    let Ok((_, csr)) = X509CertificationRequest::from_der(&der) else {
        return false;
    };
    spki_is(&csr.certification_request_info.subject_pki, key)
}

fn spki_params(spki: &SubjectPublicKeyInfo<'_>) -> SpkiParams {
    match &spki.algorithm.parameters {
        None => SpkiParams::Absent,
        Some(p) => match p.as_oid() {
            Ok(oid) => SpkiParams::NamedCurve(oid.to_id_string()),
            Err(_) => SpkiParams::Other,
        },
    }
}

/// True iff `spki` is exactly `key`'s algorithm (`PlaneKey::matches_spki`).
pub(crate) fn spki_is(spki: &SubjectPublicKeyInfo<'_>, key: PlaneKey) -> bool {
    key.matches_spki(
        &spki.algorithm.algorithm.to_id_string(),
        &spki_params(spki),
        spki.subject_public_key.data.len(),
        spki.subject_public_key.unused_bits,
    )
}

/// The name of the first signature algorithm whose key `spki` is, else its algorithm OID.
pub(crate) fn spki_name(spki: &SubjectPublicKeyInfo<'_>) -> String {
    let oid = spki.algorithm.algorithm.to_id_string();
    let params = spki_params(spki);
    maknae_crypto::SignatureAlgorithm::ALL
        .iter()
        .find(|a| {
            maknae_crypto::signature::matches_spki(
                **a,
                &oid,
                &params,
                spki.subject_public_key.data.len(),
                spki.subject_public_key.unused_bits,
            )
        })
        .map(|a| a.as_str().to_string())
        .unwrap_or(oid)
}

/// True iff the CSR matches the required plane-cert shape: empty subject, EXACTLY one
/// URI SAN == `want_uri_san`, and `key`'s algorithm. This is the fail-closed self-check that
/// `csr_gen::generate_plane_csr` applies to its own output. The AND-decision lives
/// here (T1, mutation-covered — the negative tests prove it REJECTS a bad shape) so
/// that `csr_gen.rs` is left with only external-error plumbing (T3).
pub fn csr_matches_plane_shape(pem: &str, want_uri_san: &str, key: PlaneKey) -> bool {
    csr_has_empty_subject(pem) && csr_single_uri_san(pem, want_uri_san) && csr_key_is(pem, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_crypto::rcgen;

    /// Build a CSR with a configurable CN, URI SANs, and key algorithm.
    fn make_csr(
        cn: Option<&str>,
        uris: &[&str],
        alg: &'static rcgen::SignatureAlgorithm,
    ) -> String {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        if let Some(cn) = cn {
            dn.push(rcgen::DnType::CommonName, cn);
        }
        params.distinguished_name = dn;
        params.subject_alt_names = uris
            .iter()
            .map(|u| rcgen::SanType::URI((*u).try_into().unwrap()))
            .collect();
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        params.serialize_request(&key).unwrap().pem().unwrap()
    }

    #[test]
    fn empty_subject_true_and_false() {
        let empty = make_csr(
            None,
            &["spiffe://d/plane/kernel"],
            &rcgen::PKCS_ECDSA_P384_SHA384,
        );
        assert!(csr_has_empty_subject(&empty));
        let with_cn = make_csr(
            Some("someone"),
            &["spiffe://d/plane/kernel"],
            &rcgen::PKCS_ECDSA_P384_SHA384,
        );
        assert!(!csr_has_empty_subject(&with_cn));
    }

    #[test]
    fn single_uri_san_variants() {
        let one = make_csr(
            None,
            &["spiffe://d/plane/kernel"],
            &rcgen::PKCS_ECDSA_P384_SHA384,
        );
        assert!(csr_single_uri_san(&one, "spiffe://d/plane/kernel"));
        assert!(!csr_single_uri_san(&one, "spiffe://d/plane/cli")); // wrong value
        let none = make_csr(None, &[], &rcgen::PKCS_ECDSA_P384_SHA384);
        assert!(!csr_single_uri_san(&none, "spiffe://d/plane/kernel")); // zero SANs
        let two = make_csr(
            None,
            &["spiffe://d/plane/kernel", "spiffe://d/plane/cli"],
            &rcgen::PKCS_ECDSA_P384_SHA384,
        );
        assert!(!csr_single_uri_san(&two, "spiffe://d/plane/kernel")); // two SANs
    }

    /// Build a CSR with an empty subject and an arbitrary mix of SAN types (P-384).
    fn make_csr_sans(sans: Vec<rcgen::SanType>) -> String {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.subject_alt_names = sans;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        params.serialize_request(&key).unwrap().pem().unwrap()
    }

    #[test]
    fn rejects_plane_uri_plus_rogue_dns() {
        // The expected plane URI PLUS a rogue DNS SAN — must be rejected as URI-only,
        // exactly as the returned-leaf verifier does (codex r6 P2).
        let want = "spiffe://d/plane/kernel";
        let mixed = make_csr_sans(vec![
            rcgen::SanType::URI(want.try_into().unwrap()),
            rcgen::SanType::DnsName("evil.example".try_into().unwrap()),
        ]);
        assert!(!csr_single_uri_san(&mixed, want)); // second (DNS) SAN → reject
        assert!(!csr_matches_plane_shape(&mixed, want, PlaneKey::MlDsa87));
    }

    fn csr_with_key(key: &rcgen::KeyPair) -> String {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            "spiffe://d/plane/kernel".try_into().unwrap(),
        )];
        params.serialize_request(key).unwrap().pem().unwrap()
    }

    fn csr_for(alg: &'static rcgen::SignatureAlgorithm) -> String {
        csr_with_key(&rcgen::KeyPair::generate_for(alg).unwrap())
    }

    #[test]
    fn an_ml_dsa_87_csr_is_the_plane_key() {
        let cases = [(PlaneKey::MlDsa87, csr_for(&rcgen::PKCS_ML_DSA_87))];
        for (want, pem) in &cases {
            for k in PlaneKey::ALL {
                assert_eq!(csr_key_is(pem, k), k == *want, "{want:?} CSR against {k:?}");
            }
        }
    }

    #[test]
    fn every_other_algorithm_is_refused() {
        let rsa =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072)
                .unwrap();
        let others = [
            csr_for(&rcgen::PKCS_ML_DSA_44),
            csr_for(&rcgen::PKCS_ML_DSA_65),
            csr_for(&rcgen::PKCS_ECDSA_P256_SHA256),
            csr_for(&rcgen::PKCS_ECDSA_P384_SHA384),
            csr_for(&rcgen::PKCS_ECDSA_P521_SHA512),
            csr_for(&rcgen::PKCS_ED25519),
            csr_with_key(&rsa),
        ];
        for pem in &others {
            for k in PlaneKey::ALL {
                assert!(!csr_key_is(pem, k), "{k:?} accepted {pem}");
            }
        }
    }

    #[test]
    fn malformed_pem_all_false() {
        assert!(!csr_has_empty_subject("garbage"));
        assert!(!csr_single_uri_san("garbage", "x"));
        assert!(!csr_key_is("garbage", PlaneKey::MlDsa87));
    }

    #[test]
    fn valid_pem_envelope_garbage_der_all_false() {
        // A well-formed PEM envelope whose DER is NOT a valid CSR: parse_csr succeeds
        // (base64 decodes), then X509CertificationRequest::from_der fails — every
        // predicate must return false (covers the from_der Err arm in each).
        let g =
            "-----BEGIN CERTIFICATE REQUEST-----\nAQIDBA==\n-----END CERTIFICATE REQUEST-----\n";
        assert!(!csr_has_empty_subject(g));
        assert!(!csr_single_uri_san(g, "spiffe://d/plane/kernel"));
        assert!(!csr_key_is(g, PlaneKey::MlDsa87));
    }

    #[test]
    fn matches_plane_shape_accepts_and_rejects_each_failure() {
        let want = "spiffe://d/plane/kernel";
        // Good shape: empty subject, one URI-SAN == want, ML-DSA-87.
        let good = make_csr(None, &[want], &rcgen::PKCS_ML_DSA_87);
        assert!(csr_matches_plane_shape(&good, want, PlaneKey::MlDsa87));
        // Each SINGLE failing dimension must flip it to false (this also kills the
        // `&&`->`||` mutants — with only one predicate false, `||` would still be true).
        let cn = make_csr(Some("x"), &[want], &rcgen::PKCS_ML_DSA_87); // subject not empty
        assert!(!csr_matches_plane_shape(&cn, want, PlaneKey::MlDsa87));
        let wrong_san = make_csr(None, &["spiffe://d/plane/cli"], &rcgen::PKCS_ML_DSA_87);
        assert!(!csr_matches_plane_shape(
            &wrong_san,
            want,
            PlaneKey::MlDsa87
        ));
        let p384 = make_csr(None, &[want], &rcgen::PKCS_ECDSA_P384_SHA384);
        assert!(!csr_matches_plane_shape(&p384, want, PlaneKey::MlDsa87));
    }
}
