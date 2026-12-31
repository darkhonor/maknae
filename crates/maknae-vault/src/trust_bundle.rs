use crate::{CaBundle, Crl, VaultError};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rustls::pki_types::CertificateDer;
use maknae_crypto::rustls::RootCertStore;
use maknae_crypto::{Internal, Resolved};
use std::sync::Arc;

/// The one trust every listener, dial and signature check uses: the internal side's issuing CA
/// alone, never the root above it, and the internal setting every connection is built under.
#[derive(Debug)]
pub struct ControlTrust {
    roots: Arc<RootCertStore>,
    crl: Arc<Crl>,
    policy: Resolved,
}

fn control_roots(pin: &CaBundle, own_ca: bool) -> Result<RootCertStore, VaultError> {
    let int = crate::verify::whole_certificate(&pin.int_der).ok_or(VaultError::Pem(
        "the internal side's issuing CA is not a valid X.509 certificate",
    ))?;
    let spki = &int.tbs_certificate.subject_pki;
    if own_ca && !crate::csr::spki_is(spki, PlaneKey::MlDsa87) {
        return Err(VaultError::ControlAnchor(crate::csr::spki_name(spki)));
    }
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(pin.int_der.clone()))
        .map_err(|e| VaultError::Handshake(format!("the internal side's issuing CA: {e}")))?;
    Ok(roots)
}

impl ControlTrust {
    /// Every handshake it checks is checked against `crl` too. With Maknae's own CA the pinned
    /// issuer's key must be ML-DSA-87; an outside CA's may be any.
    pub fn from_pin(
        pin: &CaBundle,
        crl: Arc<Crl>,
        internal: Internal,
    ) -> Result<Arc<Self>, VaultError> {
        Ok(Arc::new(Self {
            roots: Arc::new(control_roots(pin, internal.own_ca)?),
            crl,
            policy: maknae_crypto::resolve_internal(internal)?,
        }))
    }

    pub(crate) fn policy(&self) -> &Resolved {
        &self.policy
    }

    pub(crate) fn roots(&self) -> Arc<RootCertStore> {
        Arc::clone(&self.roots)
    }

    pub fn crl(&self) -> Arc<Crl> {
        Arc::clone(&self.crl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::TestCa;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_crypto::rcgen;

    fn control_spkis(t: &ControlTrust) -> Vec<Vec<u8>> {
        t.roots()
            .roots
            .iter()
            .map(|a| a.subject_public_key_info.to_vec())
            .collect()
    }

    fn spki_of_der(der: &[u8]) -> Vec<Vec<u8>> {
        let mut s = RootCertStore::empty();
        s.add(der.to_vec().into()).unwrap();
        s.roots
            .iter()
            .map(|a| a.subject_public_key_info.to_vec())
            .collect()
    }

    #[test]
    fn a_classical_authority_is_refused_with_maknaes_own_ca() {
        use maknae_crypto::InternalProfile;
        let root = TestCa::new(PlaneKey::MlDsa87);
        let ecdsa = root.intermediate("ecdsa", &rcgen::PKCS_ECDSA_P384_SHA384);
        for profile in [
            InternalProfile::Cnsa2,
            InternalProfile::Preferred,
            InternalProfile::Fips1403,
        ] {
            let setting = |own_ca| Internal {
                profile,
                own_ca,
                ..Internal::default()
            };
            let e = ControlTrust::from_pin(&ecdsa.pin(), crate::Crl::none(), setting(true))
                .unwrap_err();
            assert!(
                matches!(&e, VaultError::ControlAnchor(k) if k == "ecdsa-p384-sha384"),
                "{profile:?}: {e:?}"
            );
            assert_eq!(
                e.to_string(),
                "the Maknae issuer's key is ecdsa-p384-sha384; Maknae's plane accepts only ml-dsa-87"
            );
            let outside = ControlTrust::from_pin(&ecdsa.pin(), crate::Crl::none(), setting(false))
                .unwrap_or_else(|e| panic!("{profile:?}: {e:?}"));
            assert_eq!(control_spkis(&outside), spki_of_der(ecdsa.der()));
        }
    }

    #[test]
    fn control_trust_anchors_the_intermediate_alone() {
        let root = TestCa::new(PlaneKey::MlDsa87);
        let int = root.intermediate("int", &rcgen::PKCS_ML_DSA_87);
        let t = ControlTrust::from_pin(
            &int.pin(),
            crate::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        assert_eq!(control_spkis(&t), spki_of_der(int.der()));
        assert_ne!(spki_of_der(int.der()), spki_of_der(root.der()));
    }

    #[test]
    fn control_trust_refuses_a_pin_that_is_not_a_certificate() {
        let garbage = CaBundle {
            int_der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        };
        assert!(matches!(
            ControlTrust::from_pin(
                &garbage,
                crate::Crl::none(),
                maknae_crypto::Internal::default()
            ),
            Err(VaultError::Pem(_))
        ));
    }

    #[test]
    fn a_pin_that_is_not_a_certificate_is_refused_with_an_outside_ca() {
        let garbage = CaBundle {
            int_der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        };
        let outside = maknae_crypto::Internal {
            own_ca: false,
            ..maknae_crypto::Internal::default()
        };
        assert!(matches!(
            ControlTrust::from_pin(&garbage, crate::Crl::none(), outside),
            Err(VaultError::Pem(
                "the internal side's issuing CA is not a valid X.509 certificate"
            ))
        ));
    }
}
