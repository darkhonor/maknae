use crate::{CaBundle, Crl, VaultError};
use arc_swap::ArcSwap;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rustls::pki_types::CertificateDer;
use maknae_crypto::rustls::RootCertStore;
use std::sync::Arc;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

/// The one trust every listener, dial and signature check uses: the Maknae issuer alone, never
/// the root above it.
#[derive(Debug)]
pub struct ControlTrust {
    roots: ArcSwap<RootCertStore>,
    crl: Arc<Crl>,
}

fn control_roots(pin: &CaBundle) -> Result<RootCertStore, VaultError> {
    let (_, int) = X509Certificate::from_der(&pin.int_der)
        .map_err(|_| VaultError::Pem("the Maknae intermediate is not a valid X.509 certificate"))?;
    let spki = &int.tbs_certificate.subject_pki;
    if !crate::csr::spki_is(spki, PlaneKey::MlDsa87) {
        return Err(VaultError::ControlAnchor(crate::csr::spki_name(spki)));
    }
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(pin.int_der.clone()))
        .map_err(|e| VaultError::Handshake(format!("pin intermediate anchor: {e}")))?;
    Ok(roots)
}

impl ControlTrust {
    /// Every handshake it checks is checked against `crl` too.
    pub fn from_pin(pin: &CaBundle, crl: Arc<Crl>) -> Result<Arc<Self>, VaultError> {
        Ok(Arc::new(Self {
            roots: ArcSwap::from_pointee(control_roots(pin)?),
            crl,
        }))
    }

    pub fn replace(&self, pin: &CaBundle) -> Result<(), VaultError> {
        self.roots.store(Arc::new(control_roots(pin)?));
        Ok(())
    }

    pub(crate) fn roots(&self) -> Arc<RootCertStore> {
        self.roots.load_full()
    }

    pub(crate) fn crl(&self) -> Arc<Crl> {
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
    fn control_trust_refuses_an_ecdsa_intermediate() {
        let root = TestCa::new(PlaneKey::MlDsa87);
        let ecdsa = root.intermediate("ecdsa", &rcgen::PKCS_ECDSA_P384_SHA384);
        let e = ControlTrust::from_pin(&ecdsa.pin(), crate::Crl::none()).unwrap_err();
        assert!(
            matches!(&e, VaultError::ControlAnchor(k) if k == "ecdsa-p384-sha384"),
            "{e:?}"
        );
        assert_eq!(
            e.to_string(),
            "the Maknae issuer's key is ecdsa-p384-sha384; Maknae's plane accepts only ml-dsa-87"
        );
    }

    #[test]
    fn control_trust_anchors_the_intermediate_alone() {
        let root = TestCa::new(PlaneKey::MlDsa87);
        let int = root.intermediate("int", &rcgen::PKCS_ML_DSA_87);
        let t = ControlTrust::from_pin(&int.pin(), crate::Crl::none()).unwrap();
        assert_eq!(control_spkis(&t), spki_of_der(int.der()));
        assert_ne!(spki_of_der(int.der()), spki_of_der(root.der()));
    }

    #[test]
    fn a_refused_control_replace_keeps_the_old_anchor() {
        let root = TestCa::new(PlaneKey::MlDsa87);
        let int = root.intermediate("int", &rcgen::PKCS_ML_DSA_87);
        let next = root.intermediate("next", &rcgen::PKCS_ML_DSA_87);
        let ecdsa = root.intermediate("ecdsa", &rcgen::PKCS_ECDSA_P384_SHA384);
        let garbage = CaBundle {
            int_der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        };
        let t = ControlTrust::from_pin(&int.pin(), crate::Crl::none()).unwrap();
        assert!(matches!(
            t.replace(&ecdsa.pin()),
            Err(VaultError::ControlAnchor(_))
        ));
        assert!(t.replace(&garbage).is_err());
        assert!(ControlTrust::from_pin(&garbage, crate::Crl::none()).is_err());
        assert_eq!(control_spkis(&t), spki_of_der(int.der()));
        t.replace(&next.pin()).unwrap();
        assert_eq!(control_spkis(&t), spki_of_der(next.der()));
    }
}
