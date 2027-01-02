//! A test CA and the plane identities it issues (#609).
use crate::agent_enroll::AgentId;
use crate::framed::{read_framed, write_framed};
use crate::{
    agent_uri_san, CaBundle, ControlTrust, Plane, PlaneIdentity, PlaneSubject, BINDING_LEN,
};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen;
use maknae_crypto::rustls::pki_types::pem::PemObject;
use maknae_crypto::rustls::pki_types::CertificateDer;
use maknae_proto::desired::GraphVersion;
use maknae_proto::issue::{IssueReply, IssueUp};
use std::path::Path;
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
        Self::self_signed(alg, root_params())
    }

    /// A self-signed RSA-4096 root that signs with SHA-256 and PKCS#1 v1.5.
    pub fn rsa_4096_sha256() -> Self {
        let kp =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_4096)
                .unwrap();
        Self::self_signed_by(kp, root_params())
    }

    /// A self-signed certificate `maknaed` accepts as its internal issuer.
    pub fn issuer() -> Self {
        let mut params = root_params();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        Self::self_signed(&rcgen::PKCS_ML_DSA_87, params)
    }

    fn self_signed(
        alg: &'static rcgen::SignatureAlgorithm,
        params: rcgen::CertificateParams,
    ) -> Self {
        Self::self_signed_by(rcgen::KeyPair::generate_for(alg).unwrap(), params)
    }

    fn self_signed_by(kp: rcgen::KeyPair, params: rcgen::CertificateParams) -> Self {
        let cert = params.self_signed(&kp).unwrap();
        TestCa {
            pem: cert.pem(),
            der: cert.der().to_vec(),
            kp: Arc::new(kp),
            params,
        }
    }

    /// A CA certificate with its own subject, issued by this one, for signing certificates.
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

    /// A root `root_on` made, from its certificate and `key_pem`'s PKCS#8 key.
    pub fn root_from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        let der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| e.to_string())?
            .to_vec();
        let kp = rcgen::KeyPair::from_pem(key_pem).map_err(|e| e.to_string())?;
        if public_key(&der) != kp.public_key_raw() {
            return Err("the key is not the certificate's".into());
        }
        Ok(TestCa {
            pem: cert_pem.to_owned(),
            der,
            kp: Arc::new(kp),
            params: root_params(),
        })
    }

    pub fn key_pem(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(self.kp.serialize_pem())
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The pin a host holds when `self` is the Maknae issuer.
    pub fn pin(&self) -> CaBundle {
        CaBundle {
            int_der: self.der.clone(),
        }
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// The trust that anchors `self` as the issuer, with no list installed.
    pub fn trust(&self) -> Arc<ControlTrust> {
        self.trust_under(maknae_crypto::Internal::default())
    }

    /// The trust that anchors `self` under `internal`, with no list installed.
    pub fn trust_under(&self, internal: maknae_crypto::Internal) -> Arc<ControlTrust> {
        ControlTrust::from_pin(&self.pin(), crate::Crl::none(), internal).unwrap()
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

    /// An ML-DSA-87 leaf for `uri` whose serial is `serial`, as rcgen encodes it: a first byte
    /// at or over `0x80` gains a leading zero byte in the certificate.
    pub fn leaf_with_serial(&self, uri: &str, serial: &[u8]) -> PlaneIdentity {
        let (leaf_pem, kp) = self.issue_with(uri, &rcgen::PKCS_ML_DSA_87, None, Some(serial));
        PlaneIdentity::from_parts_for_test(
            PlaneKey::MlDsa87,
            leaf_pem,
            vec![self.pem.clone()],
            maknae_io::MaknaeSecretBytes::new(kp.serialize_der().into()).unwrap(),
        )
    }

    /// [`TestCa::leaf_with_serial`]'s leaf as the chain `[leaf, self]`, DER, and its PKCS#8 key.
    pub fn leaf_der_with_serial(
        &self,
        uri: &str,
        serial: &[u8],
    ) -> (
        Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
        Vec<u8>,
    ) {
        let (pem, kp) = self.issue_with(uri, &rcgen::PKCS_ML_DSA_87, None, Some(serial));
        let leaf = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        (vec![leaf, self.der.clone().into()], kp.serialize_der())
    }

    fn issue(
        &self,
        uri: &str,
        alg: &'static rcgen::SignatureAlgorithm,
        years: Option<Years>,
    ) -> (String, rcgen::KeyPair) {
        self.issue_with(uri, alg, years, None)
    }

    fn issue_with(
        &self,
        uri: &str,
        alg: &'static rcgen::SignatureAlgorithm,
        years: Option<Years>,
        serial: Option<&[u8]>,
    ) -> (String, rcgen::KeyPair) {
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.serial_number = serial.map(rcgen::SerialNumber::from_slice);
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

    pub fn kernel(&self, alg: PlaneKey, years: Option<Years>) -> PlaneIdentity {
        self.leaf(&Plane::Kernel.uri_san(TRUST_DOMAIN), alg, years)
    }

    /// A graph for `component` on `host` whose policy digest is `policy` repeated, listing each
    /// `(name, endpoint)` of `providers`, whole as this CA's kernel signs and sends it, and its
    /// version.
    pub fn kernel_graph(
        &self,
        component: &str,
        host: &str,
        policy: u8,
        providers: &[(&str, &str)],
    ) -> (Vec<u8>, GraphVersion) {
        let graph = maknae_graph::component::ComponentGraph {
            component: component.into(),
            host: host.into(),
            policy: [policy; 48],
            providers: providers
                .iter()
                .map(|(name, endpoint)| maknae_graph::component::Provider {
                    name: (*name).into(),
                    endpoint: (*endpoint).into(),
                })
                .collect(),
            tools: Vec::new(),
        };
        let bytes = maknae_graph::component::encode(&graph).unwrap();
        let kernel = self.kernel(PlaneKey::MlDsa87, None);
        let signed = crate::graph_sig::sign_graph(&kernel, bytes).unwrap();
        let version = GraphVersion::from(signed.version());
        (signed.to_wire().unwrap().to_vec(), version)
    }

    pub fn agent(&self, agent: &AgentId, alg: PlaneKey) -> PlaneIdentity {
        self.leaf(&agent_uri_san(TRUST_DOMAIN, agent), alg, None)
    }

    /// A leaf for `uri` over the raw ML-DSA-87 public key `public_key`, as DER.
    pub fn leaf_for_key(&self, public_key: &[u8], uri: &str, years: Option<Years>) -> Vec<u8> {
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().unwrap())];
        if let Some((from, to)) = years {
            p.not_before = rcgen::date_time_ymd(from, 1, 1);
            p.not_after = rcgen::date_time_ymd(to, 1, 1);
        }
        let issuer = rcgen::Issuer::from_params(&self.params, &*self.kp);
        p.signed_by(&RawKey(public_key), &issuer)
            .unwrap()
            .der()
            .to_vec()
    }

    /// A leaf for `uri` over the raw ML-DSA-87 public key `public_key`, as the site's Vault role
    /// signs one: no subject, a digital signature key usage, both purposes, and the given
    /// validity in Unix seconds.
    pub fn vault_leaf_for_key(
        &self,
        public_key: &[u8],
        uri: &str,
        (not_before, not_after): (u64, u64),
    ) -> Vec<u8> {
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().unwrap())];
        p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.not_before = epoch + std::time::Duration::from_secs(not_before);
        p.not_after = epoch + std::time::Duration::from_secs(not_after);
        let issuer = rcgen::Issuer::from_params(&self.params, &*self.kp);
        p.signed_by(&RawKey(public_key), &issuer)
            .unwrap()
            .der()
            .to_vec()
    }

    /// The kernel's issue socket at `socket`, presenting `kernel` to dials anchored on this CA.
    /// It gives `answers` in order and then repeats the last; an issued leaf names the request's
    /// subject and key.
    pub fn serve_issue(
        &self,
        socket: &Path,
        kernel: PlaneIdentity,
        answers: Vec<IssueAnswer>,
    ) -> tokio::task::JoinHandle<()> {
        assert!(!answers.is_empty(), "serve_issue needs an answer to give");
        let ca = self.clone();
        let next = std::sync::atomic::AtomicUsize::new(0);
        self.serve_issue_with(socket, kernel, move |up, _| {
            let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let IssueUp::Request { name, csr, .. } = up;
            let subject = PlaneSubject::from_identity_name(name);
            let key = maknae_crypto::ca::csr_public_key(&csr.0).ok();
            match (&answers[at.min(answers.len() - 1)], subject, key) {
                (IssueAnswer::Issue, Some(subject), Some(key)) => IssueReply::Issued {
                    leaf: maknae_proto::Bytes::new(
                        ca.leaf_for_key(&key, &subject.san(TRUST_DOMAIN), None)
                            .into(),
                    ),
                },
                (IssueAnswer::Issue | IssueAnswer::Refuse, _, _) => IssueReply::Refused,
            }
        })
    }

    /// An issue socket whose every request is answered by `answer`, given the request and the
    /// connection's channel binding. One connection at a time.
    pub fn serve_issue_with(
        &self,
        socket: &Path,
        kernel: PlaneIdentity,
        answer: impl Fn(&IssueUp, &[u8; BINDING_LEN]) -> IssueReply + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        maknae_crypto::init().unwrap();
        let chain = crate::tls::pem_chain_to_der(&kernel).unwrap();
        let identity = crate::ServerIdentity::from_leaf_for_test(chain, kernel.key_der().to_vec());
        let listener = crate::PlaneListener::bind(
            socket,
            identity,
            self.trust(),
            &crate::PeerAuth::Certless,
            crate::SocketAccess::AnyLocalPeer,
        )
        .unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((raw, creds)) = listener.accept_raw().await else {
                    continue;
                };
                let Ok(mut stream) = listener
                    .finish_handshake(raw, creds, std::time::Duration::from_secs(60))
                    .await
                else {
                    continue;
                };
                let Ok(up) = read_framed::<IssueUp, _>(&mut stream).await else {
                    continue;
                };
                let binding = stream.channel_binding().unwrap();
                let _ = write_framed(&mut stream, &answer(&up, &binding)).await;
            }
        })
    }
}

/// What [`TestCa::serve_issue`] answers a request with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueAnswer {
    Issue,
    Refuse,
}

struct RawKey<'a>(&'a [u8]);

impl rcgen::PublicKeyData for RawKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

fn root_params() -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
}

/// `der` as a `CERTIFICATE` PEM block, as the files under `tls/` hold it.
pub fn certificate_pem(der: &[u8]) -> String {
    crate::ca::certificate_pem(der)
}

/// The serial number of a certificate, in [`maknae_proto::cert_serial`]'s form.
pub fn serial(der: &[u8]) -> Vec<u8> {
    crate::verify::leaf_serial(der).unwrap()
}

/// The raw public key a certificate certifies.
pub fn public_key(der: &[u8]) -> Vec<u8> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).unwrap();
    cert.tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .to_vec()
}

/// An identity's leaf, DER.
pub fn identity_leaf_der(identity: &PlaneIdentity) -> Vec<u8> {
    CertificateDer::from_pem_slice(identity.leaf_pem().as_bytes())
        .unwrap()
        .to_vec()
}

/// A certificate's URI subject alternative names.
pub fn uri_sans(der: &[u8]) -> Vec<String> {
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).unwrap();
    cert.subject_alternative_name()
        .unwrap()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::URI(uri) => Some(uri.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A certificate's validity, (not before, not after), in unix seconds.
pub fn validity(der: &[u8]) -> (u64, u64) {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).unwrap();
    let v = cert.validity();
    (
        v.not_before.timestamp() as u64,
        v.not_after.timestamp() as u64,
    )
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
