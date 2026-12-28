//! A test CA and the plane identities it issues (#609).
use crate::agent_enroll::AgentId;
use crate::{agent_uri_san, CaBundle, Plane, PlaneIdentity, TrustBundle};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen;
use maknae_crypto::rustls::pki_types::pem::PemObject;
use maknae_crypto::rustls::pki_types::CertificateDer;
use std::sync::Arc;

pub const TRUST_DOMAIN: &str = "d";

#[derive(Clone)]
pub struct TestCa {
    pem: String,
    der: Vec<u8>,
    kp: Arc<rcgen::KeyPair>,
    params: rcgen::CertificateParams,
}

/// A leaf's validity as (not-before year, not-after year), each on 1 January.
pub type Years = (i32, i32);

impl TestCa {
    pub fn new(alg: PlaneKey) -> Self {
        Self::root_on(alg.rcgen_algorithm())
    }

    /// A self-signed root on any algorithm, plane key or not.
    pub fn root_on(alg: &'static rcgen::SignatureAlgorithm) -> Self {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let kp = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        TestCa {
            pem: cert.pem(),
            der: cert.der().to_vec(),
            kp: Arc::new(kp),
            params,
        }
    }

    /// A CA certificate with its own subject, issued by this one, for signing certificates
    /// and CRLs as Vault's intermediate is.
    pub fn intermediate(&self, cn: &str, alg: &'static rcgen::SignatureAlgorithm) -> Self {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let kp = rcgen::KeyPair::generate_for(alg).unwrap();
        self.issued(params, Arc::new(kp))
    }

    /// This intermediate's subject and key, reissued by `parent` for signing certificates only.
    pub fn reissued_without_crl_sign(&self, parent: &TestCa) -> Self {
        let mut params = self.params.clone();
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        parent.issued(params, Arc::clone(&self.kp))
    }

    fn issued(&self, params: rcgen::CertificateParams, kp: Arc<rcgen::KeyPair>) -> Self {
        let cert = params
            .signed_by(&*kp, &rcgen::Issuer::from_params(&self.params, &*self.kp))
            .unwrap();
        TestCa {
            pem: cert.pem(),
            der: cert.der().to_vec(),
            kp,
            params,
        }
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The pin a host holds when `self` is the root and `int` the Maknae intermediate.
    pub fn pin_over(&self, int: &TestCa) -> CaBundle {
        CaBundle {
            root_der: self.der.clone(),
            int_der: int.der.clone(),
        }
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    pub fn trust(&self) -> Arc<TrustBundle> {
        TrustBundle::from_pins(
            &[&CaBundle {
                root_der: self.der.clone(),
                int_der: self.der.clone(),
            }],
            crate::Crl::none(),
        )
        .unwrap()
    }

    pub fn leaf(&self, uri: &str, alg: PlaneKey, years: Option<Years>) -> PlaneIdentity {
        let (leaf_pem, kp) = self.issue(uri, alg.rcgen_algorithm(), years);
        PlaneIdentity::from_parts_for_test(
            alg,
            leaf_pem,
            vec![self.pem.clone()],
            maknae_io::MaknaeSecretBytes::new(kp.serialize_der().into()).unwrap(),
        )
    }

    /// A leaf for `uri` with an `alg` key: the chain `[leaf, self]` as DER, and its PKCS#8 key.
    pub fn leaf_der(
        &self,
        uri: &str,
        alg: &'static rcgen::SignatureAlgorithm,
    ) -> (
        Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
        Vec<u8>,
    ) {
        let (pem, kp) = self.issue(uri, alg, None);
        let leaf = maknae_crypto::rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap();
        (vec![leaf, self.der.clone().into()], kp.serialize_der())
    }

    pub fn kernel_leaf_der_with_key(&self, alg: &'static rcgen::SignatureAlgorithm) -> Vec<u8> {
        let uri = Plane::Kernel.uri_san(TRUST_DOMAIN);
        let (pem, _) = self.issue(&uri, alg, None);
        maknae_crypto::rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .to_vec()
    }

    fn issue(
        &self,
        uri: &str,
        alg: &'static rcgen::SignatureAlgorithm,
        years: Option<Years>,
    ) -> (String, rcgen::KeyPair) {
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().unwrap())];
        if let Some((from, to)) = years {
            p.not_before = rcgen::date_time_ymd(from, 1, 1);
            p.not_after = rcgen::date_time_ymd(to, 1, 1);
        }
        let kp = rcgen::KeyPair::generate_for(alg).unwrap();
        let issuer = rcgen::Issuer::from_params(&self.params, &*self.kp);
        (p.signed_by(&kp, &issuer).unwrap().pem(), kp)
    }

    /// A complete CRL this CA signs, listing `serials`, current from 2020 to 2100.
    pub fn crl(&self, serials: &[&[u8]]) -> Vec<u8> {
        self.sign_crl(&crl_params(serials, (2020, 2100)))
    }

    pub fn sign_crl(&self, params: &rcgen::CertificateRevocationListParams) -> Vec<u8> {
        params
            .signed_by(&rcgen::Issuer::from_params(&self.params, &*self.kp))
            .unwrap()
            .der()
            .to_vec()
    }

    pub fn kernel(&self, alg: PlaneKey, years: Option<Years>) -> PlaneIdentity {
        self.leaf(&Plane::Kernel.uri_san(TRUST_DOMAIN), alg, years)
    }

    pub fn cli(&self, alg: PlaneKey) -> PlaneIdentity {
        self.leaf(&Plane::Cli.uri_san(TRUST_DOMAIN), alg, None)
    }

    pub fn agent(&self, agent: &AgentId, alg: PlaneKey) -> PlaneIdentity {
        self.leaf(&agent_uri_san(TRUST_DOMAIN, agent), alg, None)
    }
}

/// A CRL's contents: `serials` revoked, updated in the first year and due in the second.
pub fn crl_params(serials: &[&[u8]], (from, to): Years) -> rcgen::CertificateRevocationListParams {
    rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(from, 1, 1),
        next_update: rcgen::date_time_ymd(to, 1, 1),
        crl_number: rcgen::SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: serials
            .iter()
            .map(|serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from_slice(serial),
                revocation_time: rcgen::date_time_ymd(from, 1, 1),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
}

/// The serial number of a certificate, as its DER encodes it.
pub fn serial(der: &[u8]) -> Vec<u8> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).unwrap();
    cert.tbs_certificate.raw_serial().to_vec()
}

/// The serial number of an identity's leaf.
pub fn identity_serial(identity: &PlaneIdentity) -> Vec<u8> {
    serial(&CertificateDer::from_pem_slice(identity.leaf_pem().as_bytes()).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_crypto::rustls::pki_types::pem::PemObject;
    use maknae_crypto::rustls::pki_types::CertificateDer;

    #[test]
    fn the_pem_is_the_ca_certificate() {
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let der = CertificateDer::from_pem_slice(ca.pem().as_bytes()).unwrap();
        assert_eq!(der.as_ref(), ca.der.as_slice());
    }
}
