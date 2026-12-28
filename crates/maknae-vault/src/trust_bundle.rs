use crate::{CaBundle, Crl, VaultError};
use arc_swap::ArcSwap;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rustls::pki_types::CertificateDer;
use maknae_crypto::rustls::RootCertStore;
use std::sync::Arc;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

fn roots_of(pins: &[&CaBundle]) -> Result<RootCertStore, VaultError> {
    if pins.is_empty() {
        return Err(VaultError::Handshake("trust bundle: no pinned root".into()));
    }
    let mut roots = RootCertStore::empty();
    for pin in pins {
        roots
            .add(CertificateDer::from(pin.root_der.clone()))
            .map_err(|e| VaultError::Handshake(format!("pin root anchor: {e}")))?;
    }
    Ok(roots)
}

#[derive(Debug)]
pub struct TrustBundle {
    roots: ArcSwap<RootCertStore>,
    crl: ArcSwap<Crl>,
}

impl TrustBundle {
    pub fn from_pins(pins: &[&CaBundle]) -> Result<Arc<Self>, VaultError> {
        Ok(Arc::new(Self {
            roots: ArcSwap::from_pointee(roots_of(pins)?),
            crl: ArcSwap::new(Crl::none()),
        }))
    }

    pub fn replace(&self, pins: &[&CaBundle]) -> Result<(), VaultError> {
        self.roots.store(Arc::new(roots_of(pins)?));
        Ok(())
    }

    /// Checks every later handshake and signature against `crl`.
    pub fn revoking(&self, crl: Arc<Crl>) {
        self.crl.store(crl);
    }

    pub(crate) fn roots(&self) -> Arc<RootCertStore> {
        self.roots.load_full()
    }

    pub(crate) fn crl(&self) -> Arc<Crl> {
        self.crl.load_full()
    }
}

/// The control plane's trust: the Maknae intermediate alone, never the root above it (#772).
/// A distinct type from [`TrustBundle`], so a data-plane anchor cannot reach a control listener.
#[derive(Debug)]
pub struct ControlTrust {
    roots: ArcSwap<RootCertStore>,
    crl: ArcSwap<Crl>,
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
    pub fn from_pin(pin: &CaBundle) -> Result<Arc<Self>, VaultError> {
        Ok(Arc::new(Self {
            roots: ArcSwap::from_pointee(control_roots(pin)?),
            crl: ArcSwap::new(Crl::none()),
        }))
    }

    pub fn replace(&self, pin: &CaBundle) -> Result<(), VaultError> {
        self.roots.store(Arc::new(control_roots(pin)?));
        Ok(())
    }

    /// Checks every later handshake against `crl`.
    pub fn revoking(&self, crl: Arc<Crl>) {
        self.crl.store(crl);
    }

    pub(crate) fn roots(&self) -> Arc<RootCertStore> {
        self.roots.load_full()
    }

    pub(crate) fn crl(&self) -> Arc<Crl> {
        self.crl.load_full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::TestCa;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_crypto::rcgen;

    fn ca() -> CaBundle {
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let der = p.self_signed(&kp).unwrap().der().to_vec();
        CaBundle {
            root_der: der.clone(),
            int_der: der,
        }
    }

    fn spkis(t: &TrustBundle) -> Vec<Vec<u8>> {
        t.roots()
            .roots
            .iter()
            .map(|a| a.subject_public_key_info.to_vec())
            .collect()
    }

    fn spki_of(ca: &CaBundle) -> Vec<Vec<u8>> {
        let mut s = RootCertStore::empty();
        s.add(ca.root_der.clone().into()).unwrap();
        s.roots
            .iter()
            .map(|a| a.subject_public_key_info.to_vec())
            .collect()
    }

    #[test]
    fn a_trust_bundle_needs_a_root_and_keeps_the_old_one_on_a_bad_replace() {
        let a = ca();
        let b = ca();
        let garbage = CaBundle {
            root_der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
            int_der: vec![],
        };
        assert!(TrustBundle::from_pins(&[]).is_err());
        assert!(TrustBundle::from_pins(&[&garbage]).is_err());
        let t = TrustBundle::from_pins(&[&a]).unwrap();
        assert_eq!(spkis(&t), spki_of(&a));
        assert!(t.replace(&[]).is_err());
        assert_eq!(spkis(&t), spki_of(&a));
        assert!(t.replace(&[&b, &garbage]).is_err());
        assert_eq!(spkis(&t), spki_of(&a));
        t.replace(&[&b]).unwrap();
        assert_eq!(spkis(&t), spki_of(&b));
        t.replace(&[&a, &b]).unwrap();
        assert_eq!(spkis(&t), [spki_of(&a), spki_of(&b)].concat());
    }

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
        let e = ControlTrust::from_pin(&root.pin_over(&ecdsa)).unwrap_err();
        assert!(
            matches!(&e, VaultError::ControlAnchor(k) if k == "ecdsa-p384-sha384"),
            "{e:?}"
        );
        assert_eq!(
            e.to_string(),
            "the control plane anchors the Maknae intermediate, whose key is ecdsa-p384-sha384, not ml-dsa-87"
        );
    }

    #[test]
    fn control_trust_anchors_the_intermediate_alone() {
        let root = TestCa::new(PlaneKey::MlDsa87);
        let int = root.intermediate("int", &rcgen::PKCS_ML_DSA_87);
        let t = ControlTrust::from_pin(&root.pin_over(&int)).unwrap();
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
            root_der: root.der().to_vec(),
            int_der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        };
        let t = ControlTrust::from_pin(&root.pin_over(&int)).unwrap();
        assert!(matches!(
            t.replace(&root.pin_over(&ecdsa)),
            Err(VaultError::ControlAnchor(_))
        ));
        assert!(t.replace(&garbage).is_err());
        assert!(ControlTrust::from_pin(&garbage).is_err());
        assert_eq!(control_spkis(&t), spki_of_der(int.der()));
        t.replace(&root.pin_over(&next)).unwrap();
        assert_eq!(control_spkis(&t), spki_of_der(next.der()));
    }
}
