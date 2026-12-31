//! Maknae's certificate authority: a root, the issuers it signs, and the leaves and revocation
//! lists an issuer signs, all ML-DSA-87. Times are unix seconds.

use crate::rustls::pki_types::CertificateDer;
use crate::signature::{self, KeyPair, SpkiParams};
use crate::{admitted, digest, random, CryptoError, HashAlgorithm, SignatureAlgorithm};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyUsagePurpose, PublicKeyData,
    RevokedCertParams, SanType, SerialNumber,
};
use std::fmt;
use time::OffsetDateTime;
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::der_parser::asn1_rs::Tag;
use x509_parser::extensions::ParsedExtension;
use x509_parser::oid_registry::OID_X509_COMMON_NAME;
use x509_parser::prelude::FromDer;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};
use zeroize::Zeroizing;

/// How far before its signing time a certificate starts, for clocks a little behind.
pub const BACKDATE_SECS: u64 = 30;

const KEY: SignatureAlgorithm = SignatureAlgorithm::MlDsa87;
const KEY_ID_LEN: usize = 20;
const SERIAL_LEN: usize = 16;
const ROOT_PATH_LEN: u8 = 1;
const ISSUER_PATH_LEN: u8 = 0;
const ML_DSA_87_OID: &str = "2.16.840.1.101.3.4.3.19";
const KEY_USAGES: [KeyUsagePurpose; 9] = [
    KeyUsagePurpose::DigitalSignature,
    KeyUsagePurpose::ContentCommitment,
    KeyUsagePurpose::KeyEncipherment,
    KeyUsagePurpose::DataEncipherment,
    KeyUsagePurpose::KeyAgreement,
    KeyUsagePurpose::KeyCertSign,
    KeyUsagePurpose::CrlSign,
    KeyUsagePurpose::EncipherOnly,
    KeyUsagePurpose::DecipherOnly,
];

/// When a certificate starts and ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    /// The first second the certificate is valid.
    pub not_before: u64,
    /// The last second the certificate is valid.
    pub not_after: u64,
}

impl Validity {
    /// A certificate signed at `now` that lasts `lifetime`: from [`BACKDATE_SECS`] before `now`
    /// to `lifetime` after it.
    pub fn from_now(now: u64, lifetime: u64) -> Validity {
        Validity {
            not_before: now.saturating_sub(BACKDATE_SECS),
            not_after: now.saturating_add(lifetime),
        }
    }
}

/// A new CA certificate and its private key.
pub struct Created {
    /// The certificate, DER.
    pub certificate_der: Vec<u8>,
    /// The private key, PKCS#8 DER.
    pub key_pkcs8: Zeroizing<Vec<u8>>,
}

/// A signed leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The certificate, DER.
    pub certificate_der: Vec<u8>,
    /// The serial number's 16 bytes, as the certificate encodes them.
    pub serial: Vec<u8>,
}

/// What a leaf certifies.
#[derive(Debug, Clone, Copy)]
pub struct Leaf<'a> {
    /// The raw ML-DSA-87 public key.
    pub public_key: &'a [u8],
    /// The one URI subject alternative name.
    pub uri: &'a str,
    /// When the leaf starts and ends.
    pub validity: Validity,
}

/// A certificate revocation list's contents.
#[derive(Debug, Clone, Copy)]
pub struct RevocationList<'a> {
    /// When the list is signed; also its CRL number.
    pub this_update: u64,
    /// When the next list is due.
    pub next_update: u64,
    /// Each revoked serial and the time it was revoked.
    pub revoked: &'a [(&'a [u8], u64)],
}

/// Why the CA refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaError {
    /// A key could not be made or read, or is not the certificate's.
    Key,
    /// A certificate could not be read, or is not one this CA can use.
    Certificate,
    /// A certificate request is malformed, not ML-DSA-87, or its signature does not verify.
    Request,
    /// The leaf would end after its issuer's certificate.
    OutlivesIssuer,
    /// The certificate or list could not be made.
    Encode(String),
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaError::Key => {
                f.write_str("the CA key could not be made or read, or is not the certificate's")
            }
            CaError::Certificate => f.write_str("the CA certificate could not be read or used"),
            CaError::Request => f.write_str("the certificate request was refused"),
            CaError::OutlivesIssuer => {
                f.write_str("the leaf would outlive its issuer's certificate")
            }
            CaError::Encode(e) => write!(f, "the certificate could not be made: {e}"),
        }
    }
}

impl std::error::Error for CaError {}

/// A new self-signed root that may sign one level of CA below it.
pub fn create_root(common_name: &str, validity: Validity) -> Result<Created, CaError> {
    let key = generate()?;
    let params = ca_params(
        common_name_only(common_name),
        ROOT_PATH_LEN,
        key_id(key.public_key())?,
        validity,
    )?;
    let certificate = params.self_signed(&key).map_err(encode)?;
    created(certificate.der(), &key)
}

/// A root, ready to sign issuers.
#[derive(Debug)]
pub struct Root {
    subject: Vec<u8>,
    public_key: Vec<u8>,
    issuer: rcgen::Issuer<'static, KeyPair>,
}

impl Root {
    /// The root in `certificate_der` with its key. Refuses a key that is not the certificate's, and
    /// a certificate that is not an ML-DSA-87 CA with path length 1, `keyCertSign` and `cRLSign`.
    pub fn load(certificate_der: &[u8], key_pkcs8: &[u8]) -> Result<Root, CaError> {
        let (issuer, parsed) = held(certificate_der, key_pkcs8, ROOT_PATH_LEN)?;
        Ok(Root {
            subject: parsed.subject,
            public_key: parsed.public_key,
            issuer,
        })
    }

    /// A new issuer below this root that may sign no CA.
    pub fn create_issuer(&self, common_name: &str, validity: Validity) -> Result<Created, CaError> {
        let key = generate()?;
        let params = issuer_params(
            common_name_only(common_name),
            key_id(key.public_key())?,
            validity,
        )?;
        let certificate = params.signed_by(&key, &self.issuer).map_err(encode)?;
        created(certificate.der(), &key)
    }

    /// `issuer_certificate_der`'s key, subject and key identifier signed again for `validity`.
    /// Refuses a certificate this root did not sign, one that is not a CA with path length 0, one
    /// whose subject is not one UTF-8 common name, and one whose key is not ML-DSA-87.
    pub fn renew_issuer(
        &self,
        issuer_certificate_der: &[u8],
        validity: Validity,
    ) -> Result<Vec<u8>, CaError> {
        let old = certificate(issuer_certificate_der)?;
        let spki = old.public_key();
        if !self.signed(&old) || !is_ca(&old, ISSUER_PATH_LEN) || !is_ml_dsa_87(spki) {
            return Err(CaError::Certificate);
        }
        let name = sole_common_name(&old).ok_or(CaError::Certificate)?;
        let key_id = subject_key_id(&old).ok_or(CaError::Certificate)?;
        let params = issuer_params(common_name_only(name), key_id, validity)?;
        let certificate = params
            .signed_by(&RawKey(&spki.subject_public_key.data), &self.issuer)
            .map_err(encode)?;
        Ok(certificate.der().to_vec())
    }

    fn signed(&self, certificate: &X509Certificate<'_>) -> bool {
        is_ml_dsa_87_algorithm(&certificate.signature_algorithm)
            && certificate.issuer().as_raw() == self.subject.as_slice()
            && signature::verify(
                admitted(),
                KEY,
                &self.public_key,
                certificate.tbs_certificate.as_ref(),
                &certificate.signature_value.data,
            )
            .is_ok()
    }
}

/// An issuer, ready to sign leaves and revocation lists.
#[derive(Debug)]
pub struct Issuer {
    certificate_der: Vec<u8>,
    not_after: u64,
    key_id: Vec<u8>,
    issuer: rcgen::Issuer<'static, KeyPair>,
}

impl Issuer {
    /// The issuer in `certificate_der` with its key. Refuses a key that is not the certificate's, and
    /// a certificate that is not an ML-DSA-87 CA with path length 0, `keyCertSign` and `cRLSign`.
    pub fn load(certificate_der: &[u8], key_pkcs8: &[u8]) -> Result<Issuer, CaError> {
        let (issuer, parsed) = held(certificate_der, key_pkcs8, ISSUER_PATH_LEN)?;
        Ok(Issuer {
            certificate_der: certificate_der.to_vec(),
            not_after: parsed.not_after,
            key_id: parsed.key_id,
            issuer,
        })
    }

    /// The issuer's certificate, DER.
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// A leaf for `leaf`: an empty subject, its one URI, `digitalSignature`, client and server
    /// auth. Refuses a leaf that would end after this issuer's certificate.
    pub fn sign_leaf(&self, leaf: &Leaf<'_>) -> Result<Signed, CaError> {
        if leaf.validity.not_after > self.not_after {
            return Err(CaError::OutlivesIssuer);
        }
        let serial = serial()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.subject_alt_names = vec![SanType::URI(leaf.uri.try_into().map_err(encode)?)];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        set_validity(&mut params, leaf.validity)?;
        let certificate = params
            .signed_by(&RawKey(leaf.public_key), &self.issuer)
            .map_err(encode)?;
        Ok(Signed {
            certificate_der: certificate.der().to_vec(),
            serial: serial.to_vec(),
        })
    }

    /// A revocation list for `list`, numbered by its `this_update`.
    pub fn sign_crl(&self, list: &RevocationList<'_>) -> Result<Vec<u8>, CaError> {
        let revoked_certs = list
            .revoked
            .iter()
            .map(|(serial, at)| {
                Ok(RevokedCertParams {
                    serial_number: SerialNumber::from_slice(serial),
                    revocation_time: time(*at)?,
                    reason_code: None,
                    invalidity_date: None,
                })
            })
            .collect::<Result<Vec<_>, CaError>>()?;
        let params = CertificateRevocationListParams {
            this_update: time(list.this_update)?,
            next_update: time(list.next_update)?,
            crl_number: SerialNumber::from(list.this_update),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::PreSpecified(self.key_id.clone()),
        };
        let crl = params.signed_by(&self.issuer).map_err(encode)?;
        Ok(crl.der().to_vec())
    }
}

/// The raw ML-DSA-87 public key of `csr_der`, once the request's own signature verifies under it.
pub fn csr_public_key(csr_der: &[u8]) -> Result<Vec<u8>, CaError> {
    let (rest, request) =
        X509CertificationRequest::from_der(csr_der).map_err(|_| CaError::Request)?;
    if !rest.is_empty() {
        return Err(CaError::Request);
    }
    let info = &request.certification_request_info;
    if !is_ml_dsa_87_algorithm(&request.signature_algorithm) || !is_ml_dsa_87(&info.subject_pki) {
        return Err(CaError::Request);
    }
    let key = info.subject_pki.subject_public_key.data.to_vec();
    signature::verify(
        admitted(),
        KEY,
        &key,
        info.raw,
        &request.signature_value.data,
    )
    .map_err(|_| CaError::Request)?;
    Ok(key)
}

struct RawKey<'a>(&'a [u8]);

impl PublicKeyData for RawKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

struct Parsed {
    not_after: u64,
    key_id: Vec<u8>,
    subject: Vec<u8>,
    public_key: Vec<u8>,
}

fn held(
    certificate_der: &[u8],
    key_pkcs8: &[u8],
    path_len: u8,
) -> Result<(rcgen::Issuer<'static, KeyPair>, Parsed), CaError> {
    let parsed = certificate(certificate_der)?;
    let key = KeyPair::from_pkcs8_der(admitted(), KEY, key_pkcs8).map_err(|_| CaError::Key)?;
    let spki = parsed.public_key();
    if *spki.subject_public_key.data != *key.public_key() {
        return Err(CaError::Key);
    }
    if !is_ml_dsa_87(spki) || !is_ca(&parsed, path_len) {
        return Err(CaError::Certificate);
    }
    let key_usages = ca_key_usages(&parsed).ok_or(CaError::Certificate)?;
    let not_after =
        u64::try_from(parsed.validity().not_after.timestamp()).map_err(|_| CaError::Certificate)?;
    let name = sole_common_name(&parsed).ok_or(CaError::Certificate)?;
    let key_id = subject_key_id(&parsed).ok_or(CaError::Certificate)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name_only(name);
    params.key_identifier_method = KeyIdMethod::PreSpecified(key_id.clone());
    params.key_usages = key_usages;
    let parsed = Parsed {
        not_after,
        key_id,
        subject: parsed.subject().as_raw().to_vec(),
        public_key: spki.subject_public_key.data.to_vec(),
    };
    Ok((rcgen::Issuer::new(params, key), parsed))
}

fn is_ca(certificate: &X509Certificate<'_>, path_len: u8) -> bool {
    matches!(
        certificate.basic_constraints(),
        Ok(Some(c)) if c.value.ca && c.value.path_len_constraint == Some(u32::from(path_len))
    )
}

fn ca_key_usages(certificate: &X509Certificate<'_>) -> Option<Vec<KeyUsagePurpose>> {
    let usage = certificate.key_usage().ok()??.value;
    if !(usage.key_cert_sign() && usage.crl_sign()) {
        return None;
    }
    let carried = (0..KEY_USAGES.len()).filter(|bit| usage.flags >> bit & 1 == 1);
    Some(carried.map(|bit| KEY_USAGES[bit]).collect())
}

fn certificate(der: &[u8]) -> Result<X509Certificate<'_>, CaError> {
    match X509Certificate::from_der(der) {
        Ok(([], parsed)) => Ok(parsed),
        _ => Err(CaError::Certificate),
    }
}

fn subject_key_id(certificate: &X509Certificate<'_>) -> Option<Vec<u8>> {
    certificate
        .extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
            _ => None,
        })
}

fn sole_common_name<'a>(certificate: &'a X509Certificate<'_>) -> Option<&'a str> {
    let mut attributes = certificate.subject().iter_attributes();
    match (attributes.next(), attributes.next()) {
        (Some(only), None)
            if *only.attr_type() == OID_X509_COMMON_NAME
                && only.attr_value().header.tag() == Tag::Utf8String =>
        {
            only.as_str().ok()
        }
        _ => None,
    }
}

fn is_ml_dsa_87_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    algorithm.algorithm.to_id_string() == ML_DSA_87_OID && algorithm.parameters.is_none()
}

fn is_ml_dsa_87(spki: &SubjectPublicKeyInfo<'_>) -> bool {
    let params = match &spki.algorithm.parameters {
        None => SpkiParams::Absent,
        Some(_) => SpkiParams::Other,
    };
    signature::matches_spki(
        KEY,
        &spki.algorithm.algorithm.to_id_string(),
        &params,
        spki.subject_public_key.data.len(),
        spki.subject_public_key.unused_bits,
    )
}

fn generate() -> Result<KeyPair, CaError> {
    KeyPair::generate(admitted(), KEY).map_err(|_| CaError::Key)
}

fn created(certificate_der: &CertificateDer<'_>, key: &KeyPair) -> Result<Created, CaError> {
    Ok(Created {
        certificate_der: certificate_der.to_vec(),
        key_pkcs8: key.to_pkcs8_der().map_err(|_| CaError::Key)?,
    })
}

fn key_id(public_key: &[u8]) -> Result<Vec<u8>, CaError> {
    let mut id = digest::digest(admitted(), HashAlgorithm::Sha384, public_key).map_err(crypto)?;
    id.truncate(KEY_ID_LEN);
    Ok(id)
}

fn common_name_only(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

fn issuer_params(
    subject: DistinguishedName,
    key_id: Vec<u8>,
    validity: Validity,
) -> Result<CertificateParams, CaError> {
    let mut params = ca_params(subject, ISSUER_PATH_LEN, key_id, validity)?;
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

fn ca_params(
    subject: DistinguishedName,
    path_len: u8,
    key_id: Vec<u8>,
    validity: Validity,
) -> Result<CertificateParams, CaError> {
    let mut params = CertificateParams::default();
    params.distinguished_name = subject;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = KeyIdMethod::PreSpecified(key_id);
    params.serial_number = Some(SerialNumber::from_slice(&serial()?));
    set_validity(&mut params, validity)?;
    Ok(params)
}

fn set_validity(params: &mut CertificateParams, validity: Validity) -> Result<(), CaError> {
    params.not_before = time(validity.not_before)?;
    params.not_after = time(validity.not_after)?;
    Ok(())
}

fn time(secs: u64) -> Result<OffsetDateTime, CaError> {
    i64::try_from(secs)
        .ok()
        .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
        .ok_or_else(|| CaError::Encode(format!("{secs} is outside a certificate's time range")))
}

fn serial() -> Result<[u8; SERIAL_LEN], CaError> {
    serial_from(random::fill)
}

fn serial_from(
    mut fill: impl FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<[u8; SERIAL_LEN], CaError> {
    let mut serial = [0u8; SERIAL_LEN];
    fill(&mut serial).map_err(crypto)?;
    while !(0x01..=0x7f).contains(&serial[0]) {
        fill(&mut serial[..1]).map_err(crypto)?;
    }
    Ok(serial)
}

fn encode(e: rcgen::Error) -> CaError {
    CaError::Encode(e.to_string())
}

fn crypto(e: CryptoError) -> CaError {
    CaError::Encode(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustls::client::danger::ServerCertVerifier;
    use crate::rustls::pki_types::{CertificateRevocationListDer, ServerName, UnixTime};
    use crate::rustls::{self, CertificateError, RootCertStore};
    use crate::{control_policy, csr, tls};
    use std::sync::Arc;
    use std::time::Duration;
    use x509_parser::extensions::GeneralName;
    use x509_parser::revocation_list::CertificateRevocationList;

    const NOW: u64 = 1_800_000_000;
    const ROOT_LIFE: u64 = 315_360_000;
    const ISSUER_LIFE: u64 = 157_680_000;
    const LEAF_LIFE: u64 = 259_200;
    const KERNEL: &str = "spiffe://t/plane/kernel";

    struct Hierarchy {
        root: Root,
        root_der: Vec<u8>,
        internal: Issuer,
        root_key: Vec<u8>,
        internal_key: Vec<u8>,
        client: Issuer,
    }

    fn hierarchy() -> Hierarchy {
        let r = create_root("Maknae Root", Validity::from_now(NOW, ROOT_LIFE)).unwrap();
        let root = Root::load(&r.certificate_der, &r.key_pkcs8).unwrap();
        let i = root
            .create_issuer("Maknae Internal", Validity::from_now(NOW, ISSUER_LIFE))
            .unwrap();
        let c = root
            .create_issuer("Maknae Clients", Validity::from_now(NOW, ISSUER_LIFE))
            .unwrap();
        Hierarchy {
            internal: Issuer::load(&i.certificate_der, &i.key_pkcs8).unwrap(),
            internal_key: i.key_pkcs8.to_vec(),
            client: Issuer::load(&c.certificate_der, &c.key_pkcs8).unwrap(),
            root,
            root_key: r.key_pkcs8.to_vec(),
            root_der: r.certificate_der,
        }
    }

    fn component_key() -> tls::CertificateKey {
        tls::CertificateKey::generate(control_policy().unwrap(), SignatureAlgorithm::MlDsa87)
            .unwrap()
    }

    fn leaf_at(issuer: &Issuer, public_key: &[u8], validity: Validity) -> Result<Signed, CaError> {
        issuer.sign_leaf(&Leaf {
            public_key,
            uri: KERNEL,
            validity,
        })
    }

    fn leaf(issuer: &Issuer) -> Signed {
        leaf_at(
            issuer,
            component_key().public_key(),
            Validity::from_now(NOW, LEAF_LIFE),
        )
        .unwrap()
    }

    fn parse(der: &[u8]) -> X509Certificate<'_> {
        let (rest, c) = X509Certificate::from_der(der).unwrap();
        assert!(rest.is_empty());
        c
    }

    fn subject_key_id<'a>(c: &X509Certificate<'a>) -> &'a [u8] {
        c.extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0),
                _ => None,
            })
            .unwrap()
    }

    fn authority_key_id<'a>(c: &X509Certificate<'a>) -> &'a [u8] {
        c.extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(k) => {
                    k.key_identifier.as_ref().map(|k| k.0)
                }
                _ => None,
            })
            .unwrap()
    }

    fn sha384_20(data: &[u8]) -> Vec<u8> {
        digest::digest(crate::admitted(), HashAlgorithm::Sha384, data).unwrap()[..20].to_vec()
    }

    #[derive(Debug)]
    struct Uri(&'static str);

    impl tls::PeerIdentity for Uri {
        fn check(&self, leaf: &tls::PeerLeaf<'_>) -> Result<(), rustls::Error> {
            match leaf.uri_names()?.as_slice() {
                [one] if *one == self.0 => Ok(()),
                n => Err(rustls::Error::General(format!("names {n:?}"))),
            }
        }
    }

    fn verify(
        anchor: &[u8],
        leaf: &[u8],
        intermediates: &[&[u8]],
        crls: &[&[u8]],
        at: u64,
    ) -> Result<(), rustls::Error> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(anchor.to_vec())).unwrap();
        let mut b =
            tls::server_cert_verifier_builder(Arc::new(roots), &control_policy().unwrap().tls)
                .unwrap()
                .with_peer_identity(Arc::new(Uri(KERNEL)));
        if !crls.is_empty() {
            b = b
                .with_crls(
                    crls.iter()
                        .map(|c| CertificateRevocationListDer::from(c.to_vec())),
                )
                .only_check_end_entity_revocation();
        }
        let intermediates: Vec<CertificateDer<'static>> = intermediates
            .iter()
            .map(|c| CertificateDer::from(c.to_vec()))
            .collect();
        b.build()
            .unwrap()
            .verify_server_cert(
                &CertificateDer::from(leaf.to_vec()),
                &intermediates,
                &ServerName::try_from("maknae.invalid").unwrap(),
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(at)),
            )
            .map(|_| ())
    }

    fn request_der(key: &tls::CertificateKey) -> Vec<u8> {
        let mut q = csr::CsrParams::default();
        q.uris = vec![KERNEL.into()];
        let pem = csr::generate_csr(key, &q).unwrap();
        x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .unwrap()
            .1
            .contents
    }

    fn ml_dsa_key() -> signature::KeyPair {
        signature::KeyPair::generate(crate::admitted(), SignatureAlgorithm::MlDsa87).unwrap()
    }

    struct Shape {
        dn: rcgen::DistinguishedName,
        ca: rcgen::IsCa,
        usages: Vec<KeyUsagePurpose>,
        extensions: Vec<rcgen::CustomExtension>,
    }

    fn issuer_shape(dn: rcgen::DistinguishedName) -> Shape {
        Shape {
            dn,
            ca: IsCa::Ca(BasicConstraints::Constrained(0)),
            usages: vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign],
            extensions: Vec::new(),
        }
    }

    fn root_shape(dn: rcgen::DistinguishedName) -> Shape {
        Shape {
            ca: IsCa::Ca(BasicConstraints::Constrained(1)),
            ..issuer_shape(dn)
        }
    }

    fn ca_without_key_id(dn: rcgen::DistinguishedName) -> Shape {
        let mut constraints = rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 19],
            vec![0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00],
        );
        constraints.set_criticality(true);
        Shape {
            ca: IsCa::NoCa,
            extensions: vec![constraints],
            ..issuer_shape(dn)
        }
    }

    fn ca_flag_off(dn: rcgen::DistinguishedName) -> Shape {
        let mut constraints = rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 19],
            vec![0x30, 0x03, 0x02, 0x01, 0x00],
        );
        constraints.set_criticality(true);
        let mut key_id = vec![0x04, 0x14];
        key_id.extend([7; 20]);
        let key_id = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 14], key_id);
        Shape {
            ca: IsCa::NoCa,
            extensions: vec![constraints, key_id],
            ..issuer_shape(dn)
        }
    }

    fn params_of(shape: Shape) -> rcgen::CertificateParams {
        let mut p = rcgen::CertificateParams::default();
        p.distinguished_name = shape.dn;
        p.is_ca = shape.ca;
        p.key_usages = shape.usages;
        p.custom_extensions = shape.extensions;
        p.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(vec![7; 20]);
        p.use_authority_key_identifier_extension = true;
        p.not_before = time(NOW - 30).unwrap();
        p.not_after = time(NOW + ISSUER_LIFE).unwrap();
        p
    }

    fn self_signed(shape: Shape, key: &impl rcgen::SigningKey) -> Vec<u8> {
        params_of(shape).self_signed(key).unwrap().der().to_vec()
    }

    fn signed_by(
        shape: Shape,
        key: &impl PublicKeyData,
        by: &rcgen::Issuer<'_, impl rcgen::SigningKey>,
    ) -> Vec<u8> {
        params_of(shape).signed_by(key, by).unwrap().der().to_vec()
    }

    const ML_DSA_IDENTIFIER: [u8; 12] = [
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    ];
    const ML_DSA_87_LAST: u8 = 0x13;
    const ML_DSA_65_LAST: u8 = 0x12;

    fn outer_algorithm_at(der: &[u8], last: u8) -> usize {
        let mut identifier = ML_DSA_IDENTIFIER.to_vec();
        identifier.push(last);
        der.windows(identifier.len())
            .rposition(|w| w == identifier)
            .unwrap()
    }

    fn outer_algorithm_changed(der: &[u8], from: u8, to: u8) -> Vec<u8> {
        let mut out = der.to_vec();
        out[outer_algorithm_at(der, from) + ML_DSA_IDENTIFIER.len()] = to;
        out
    }

    fn outer_algorithm_relabelled(der: &[u8]) -> Vec<u8> {
        outer_algorithm_changed(der, ML_DSA_87_LAST, ML_DSA_65_LAST)
    }

    fn outer_algorithm_with_null_parameters(der: &[u8]) -> Vec<u8> {
        let at = outer_algorithm_at(der, ML_DSA_87_LAST);
        let end = at + ML_DSA_IDENTIFIER.len() + 1;
        assert_eq!(&der[..2], [0x30, 0x82]);
        let len = u16::from_be_bytes([der[2], der[3]]) + 2;
        let mut out = vec![0x30, 0x82];
        out.extend(len.to_be_bytes());
        out.extend(&der[4..at]);
        out.extend([0x30, 0x0d]);
        out.extend(&der[at + 2..end]);
        out.extend([0x05, 0x00]);
        out.extend(&der[end..]);
        out
    }

    fn cn(v: rcgen::DnValue) -> rcgen::DistinguishedName {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, v);
        dn
    }

    fn two_names() -> rcgen::DistinguishedName {
        let mut dn = cn("Maknae Internal".into());
        dn.push(rcgen::DnType::OrganizationName, "Maknae");
        dn
    }

    fn printable() -> rcgen::DistinguishedName {
        cn(rcgen::DnValue::PrintableString(
            "Maknae Internal".try_into().unwrap(),
        ))
    }

    fn organization() -> rcgen::DistinguishedName {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::OrganizationName, "Maknae Internal");
        dn
    }

    #[test]
    fn a_root_signs_two_issuers_and_an_issuer_signs_a_leaf_that_verifies_anchored_on_it() {
        let h = hierarchy();
        let internal = leaf(&h.internal);
        let client = leaf(&h.client);
        assert_eq!(
            verify(
                h.internal.certificate_der(),
                &internal.certificate_der,
                &[],
                &[],
                NOW
            ),
            Ok(())
        );
        assert_eq!(
            verify(
                h.client.certificate_der(),
                &client.certificate_der,
                &[],
                &[],
                NOW
            ),
            Ok(())
        );
        for (issuer, l) in [(&h.internal, &internal), (&h.client, &client)] {
            assert_eq!(
                verify(
                    &h.root_der,
                    &l.certificate_der,
                    &[issuer.certificate_der()],
                    &[],
                    NOW
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn a_leaf_from_the_client_issuer_is_refused_where_the_internal_issuer_is_the_anchor() {
        let h = hierarchy();
        let client = leaf(&h.client);
        assert_eq!(
            verify(
                h.internal.certificate_der(),
                &client.certificate_der,
                &[],
                &[],
                NOW
            ),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        );
    }

    #[test]
    fn the_root_allows_one_ca_below_it_and_an_issuer_none() {
        let h = hierarchy();
        let root = parse(&h.root_der);
        let root_key = root.public_key().subject_public_key.data.to_vec();
        for (der, path_len, cn) in [
            (h.root_der.as_slice(), 1, "Maknae Root"),
            (h.internal.certificate_der(), 0, "Maknae Internal"),
            (h.client.certificate_der(), 0, "Maknae Clients"),
        ] {
            let c = parse(der);
            let bc = c.basic_constraints().unwrap().unwrap();
            assert!(bc.critical);
            assert!(bc.value.ca);
            assert_eq!(bc.value.path_len_constraint, Some(path_len));
            let ku = c.key_usage().unwrap().unwrap().value;
            assert!(ku.key_cert_sign() && ku.crl_sign());
            assert_eq!(ku.flags, 0b110_0000);
            assert_eq!(
                c.subject()
                    .iter_common_name()
                    .next()
                    .unwrap()
                    .as_str()
                    .unwrap(),
                cn
            );
            assert_eq!(c.issuer().as_raw(), root.subject().as_raw());
            let key = c.public_key().subject_public_key.data.to_vec();
            assert_eq!(key.len(), 2592);
            assert_eq!(subject_key_id(&c), sha384_20(&key).as_slice());
            if path_len == 0 {
                assert_eq!(authority_key_id(&c), sha384_20(&root_key).as_slice());
            }
        }
    }

    #[test]
    fn a_leaf_carries_the_given_uri_and_no_other_name() {
        let h = hierarchy();
        let key = component_key();
        let l = leaf_at(
            &h.internal,
            key.public_key(),
            Validity::from_now(NOW, LEAF_LIFE),
        )
        .unwrap();
        let c = parse(&l.certificate_der);
        assert_eq!(c.subject().iter().count(), 0);
        let san = c.subject_alternative_name().unwrap().unwrap();
        assert!(san.critical);
        assert_eq!(san.value.general_names, vec![GeneralName::URI(KERNEL)]);
        assert_eq!(
            c.public_key().subject_public_key.data.as_ref(),
            key.public_key()
        );
    }

    #[test]
    fn a_leaf_signs_for_client_and_server_auth_and_names_its_issuers_key() {
        let h = hierarchy();
        let l = leaf(&h.internal);
        let c = parse(&l.certificate_der);
        assert_eq!(c.key_usage().unwrap().unwrap().value.flags, 1);
        let eku = c.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && eku.server_auth);
        assert!(!eku.any && !eku.code_signing && !eku.email_protection && eku.other.is_empty());
        assert!(c.basic_constraints().unwrap().is_none());
        let issuer = parse(h.internal.certificate_der());
        assert_eq!(authority_key_id(&c), subject_key_id(&issuer));
        assert_eq!(c.issuer().as_raw(), issuer.subject().as_raw());
    }

    #[test]
    fn a_certificate_starts_thirty_seconds_before_it_was_signed_and_ends_its_lifetime_after() {
        assert_eq!(BACKDATE_SECS, 30);
        assert_eq!(
            Validity::from_now(NOW, LEAF_LIFE),
            Validity {
                not_before: NOW - 30,
                not_after: NOW + LEAF_LIFE,
            }
        );
        assert_eq!(
            Validity::from_now(10, u64::MAX),
            Validity {
                not_before: 0,
                not_after: u64::MAX,
            }
        );
        let h = hierarchy();
        let l = leaf(&h.internal);
        for (der, life) in [
            (h.root_der.as_slice(), ROOT_LIFE),
            (h.internal.certificate_der(), ISSUER_LIFE),
            (l.certificate_der.as_slice(), LEAF_LIFE),
        ] {
            let c = parse(der);
            assert_eq!(c.validity().not_before.timestamp(), (NOW - 30) as i64);
            assert_eq!(c.validity().not_after.timestamp(), (NOW + life) as i64);
        }
    }

    #[test]
    fn a_time_no_certificate_can_carry_is_refused() {
        let h = hierarchy();
        for end in [u64::MAX, 253_402_300_800] {
            let far = Validity {
                not_before: NOW,
                not_after: end,
            };
            assert!(matches!(
                create_root("Maknae Root", far).err(),
                Some(CaError::Encode(_))
            ));
            assert!(matches!(
                h.root.create_issuer("Maknae Internal", far).err(),
                Some(CaError::Encode(_))
            ));
        }
        assert!(create_root(
            "Maknae Root",
            Validity {
                not_before: NOW,
                not_after: 253_402_300_799,
            }
        )
        .is_ok());
    }

    #[test]
    fn each_refusal_says_which_it_is() {
        let said: Vec<String> = [
            CaError::Key,
            CaError::Certificate,
            CaError::Request,
            CaError::OutlivesIssuer,
            CaError::Encode("the detail".into()),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the CA key could not be made or read, or is not the certificate's",
                "the CA certificate could not be read or used",
                "the certificate request was refused",
                "the leaf would outlive its issuer's certificate",
                "the certificate could not be made: the detail",
            ]
        );
    }

    #[test]
    fn a_leaf_that_would_outlive_its_issuer_is_refused() {
        let h = hierarchy();
        let key = component_key();
        let end = NOW + ISSUER_LIFE;
        let until = |not_after| Validity {
            not_before: NOW,
            not_after,
        };
        assert_eq!(
            leaf_at(&h.internal, key.public_key(), until(end + 1)).err(),
            Some(CaError::OutlivesIssuer)
        );
        for not_after in [end, end - 1] {
            let l = leaf_at(&h.internal, key.public_key(), until(not_after)).unwrap();
            assert_eq!(
                parse(&l.certificate_der).validity().not_after.timestamp(),
                not_after as i64
            );
        }
    }

    #[test]
    fn a_key_that_is_not_the_certificates_is_refused_at_load() {
        let r = create_root("Maknae Root", Validity::from_now(NOW, ROOT_LIFE)).unwrap();
        let root = Root::load(&r.certificate_der, &r.key_pkcs8).unwrap();
        let i = root
            .create_issuer("Maknae Internal", Validity::from_now(NOW, ISSUER_LIFE))
            .unwrap();
        assert_eq!(
            Root::load(&r.certificate_der, &i.key_pkcs8).err(),
            Some(CaError::Key)
        );
        assert_eq!(
            Issuer::load(&i.certificate_der, &r.key_pkcs8).err(),
            Some(CaError::Key)
        );
        assert_eq!(
            Issuer::load(&i.certificate_der, b"not a key").err(),
            Some(CaError::Key)
        );
        assert_eq!(
            Root::load(b"not a certificate", &r.key_pkcs8).err(),
            Some(CaError::Certificate)
        );
        let mut trailing = i.certificate_der.clone();
        trailing.push(0);
        assert_eq!(
            Issuer::load(&trailing, &i.key_pkcs8).err(),
            Some(CaError::Certificate)
        );
        let issuer = Issuer::load(&i.certificate_der, &i.key_pkcs8).unwrap();
        assert_eq!(issuer.certificate_der(), i.certificate_der.as_slice());
    }

    #[test]
    fn a_request_yields_its_own_key() {
        let key = component_key();
        assert_eq!(
            csr_public_key(&request_der(&key)),
            Ok(key.public_key().to_vec())
        );
    }

    #[test]
    fn a_request_with_a_flipped_bit_yields_no_key() {
        let key = component_key();
        let der = request_der(&key);
        for at in [40, der.len() / 2, der.len() - 9] {
            let mut bad = der.clone();
            bad[at] ^= 1;
            assert_eq!(csr_public_key(&bad), Err(CaError::Request), "bit at {at}");
        }
    }

    #[test]
    fn a_request_on_another_algorithm_yields_no_key() {
        let key = tls::CertificateKey::generate(
            crate::policy().unwrap(),
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
        assert_eq!(csr_public_key(&request_der(&key)), Err(CaError::Request));
    }

    struct Mislabelled(signature::KeyPair);

    impl rcgen::PublicKeyData for Mislabelled {
        fn der_bytes(&self) -> &[u8] {
            self.0.public_key()
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ML_DSA_65
        }
    }

    impl rcgen::SigningKey for Mislabelled {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            Ok(self.0.sign(msg).unwrap())
        }
    }

    #[test]
    fn an_ml_dsa_key_a_request_names_as_another_algorithm_yields_no_key() {
        let key = Mislabelled(
            signature::KeyPair::generate(crate::admitted(), SignatureAlgorithm::MlDsa87).unwrap(),
        );
        let der = rcgen::CertificateParams::default()
            .serialize_request(&key)
            .unwrap()
            .der()
            .to_vec();
        let der = outer_algorithm_changed(&der, ML_DSA_65_LAST, ML_DSA_87_LAST);
        let (_, parsed) = X509CertificationRequest::from_der(&der).unwrap();
        let info = &parsed.certification_request_info;
        assert_eq!(
            parsed.signature_algorithm.algorithm.to_id_string(),
            ML_DSA_87_OID
        );
        assert_eq!(
            info.subject_pki.algorithm.algorithm.to_id_string(),
            "2.16.840.1.101.3.4.3.18"
        );
        assert_eq!(info.subject_pki.subject_public_key.data.len(), 2592);
        assert_eq!(
            signature::verify(
                crate::admitted(),
                SignatureAlgorithm::MlDsa87,
                key.0.public_key(),
                info.raw,
                &parsed.signature_value.data,
            ),
            Ok(())
        );
        assert_eq!(csr_public_key(&der), Err(CaError::Request));
    }

    #[test]
    fn a_request_whose_signature_algorithm_is_not_ml_dsa_87_alone_yields_no_key() {
        let der = request_der(&component_key());
        let (_, good) = X509CertificationRequest::from_der(&der).unwrap();
        for bad in [
            outer_algorithm_relabelled(&der),
            outer_algorithm_with_null_parameters(&der),
        ] {
            let (rest, parsed) = X509CertificationRequest::from_der(&bad).unwrap();
            assert!(rest.is_empty());
            assert_eq!(
                parsed.certification_request_info.raw,
                good.certification_request_info.raw
            );
            assert_eq!(parsed.signature_value.data, good.signature_value.data);
            assert_ne!(parsed.signature_algorithm, good.signature_algorithm);
            assert_eq!(csr_public_key(&bad), Err(CaError::Request));
        }
    }

    #[test]
    fn bytes_after_the_request_are_refused() {
        let mut der = request_der(&component_key());
        der.push(0);
        assert_eq!(csr_public_key(&der), Err(CaError::Request));
        assert_eq!(csr_public_key(b""), Err(CaError::Request));
    }

    #[test]
    fn a_listed_serial_is_refused_and_an_unlisted_one_admitted() {
        let h = hierarchy();
        let (listed, unlisted) = (leaf(&h.internal), leaf(&h.internal));
        let crl = h
            .internal
            .sign_crl(&RevocationList {
                this_update: NOW,
                next_update: NOW + LEAF_LIFE,
                revoked: &[(&listed.serial, NOW)],
            })
            .unwrap();
        let anchor = h.internal.certificate_der();
        assert_eq!(
            verify(anchor, &listed.certificate_der, &[], &[&crl], NOW + 1),
            Err(rustls::Error::InvalidCertificate(CertificateError::Revoked))
        );
        assert_eq!(
            verify(anchor, &unlisted.certificate_der, &[], &[&crl], NOW + 1),
            Ok(())
        );
        let empty = h
            .internal
            .sign_crl(&RevocationList {
                this_update: NOW,
                next_update: NOW + LEAF_LIFE,
                revoked: &[],
            })
            .unwrap();
        assert_eq!(
            verify(anchor, &listed.certificate_der, &[], &[&empty], NOW + 1),
            Ok(())
        );
    }

    #[test]
    fn a_list_is_numbered_by_its_time_and_names_its_issuer() {
        let h = hierarchy();
        let l = leaf(&h.internal);
        let der = h
            .internal
            .sign_crl(&RevocationList {
                this_update: NOW,
                next_update: NOW + LEAF_LIFE,
                revoked: &[(&l.serial, NOW - 5)],
            })
            .unwrap();
        let (rest, crl) = CertificateRevocationList::from_der(&der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(crl.crl_number().unwrap().to_u64_digits(), vec![NOW]);
        assert_eq!(crl.last_update().timestamp(), NOW as i64);
        assert_eq!(
            crl.next_update().unwrap().timestamp(),
            (NOW + LEAF_LIFE) as i64
        );
        let issuer = parse(h.internal.certificate_der());
        assert_eq!(crl.issuer().as_raw(), issuer.subject().as_raw());
        let aki = crl
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(k) => {
                    k.key_identifier.as_ref().map(|k| k.0)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(aki, subject_key_id(&issuer));
        let revoked: Vec<_> = crl.iter_revoked_certificates().collect();
        assert_eq!(revoked.len(), 1);
        assert_eq!(revoked[0].revocation_date.timestamp(), (NOW - 5) as i64);
        assert!(matches!(
            h.internal
                .sign_crl(&RevocationList {
                    this_update: NOW,
                    next_update: NOW,
                    revoked: &[],
                })
                .err(),
            Some(CaError::Encode(_))
        ));
    }

    #[test]
    fn a_renewed_issuer_keeps_its_key_and_subject_and_its_leaves_still_verify() {
        let h = hierarchy();
        let before = leaf(&h.internal);
        let later = NOW + 1_000;
        let renewed_der = h
            .root
            .renew_issuer(
                h.internal.certificate_der(),
                Validity::from_now(later, ISSUER_LIFE),
            )
            .unwrap();
        let renewed = Issuer::load(&renewed_der, &h.internal_key).unwrap();
        let after = leaf(&renewed);
        assert_eq!(
            verify(&renewed_der, &before.certificate_der, &[], &[], NOW),
            Ok(())
        );
        assert_eq!(
            verify(
                h.internal.certificate_der(),
                &after.certificate_der,
                &[],
                &[],
                NOW
            ),
            Ok(())
        );
        assert_eq!(
            verify(
                &h.root_der,
                &after.certificate_der,
                &[&renewed_der],
                &[],
                later
            ),
            Ok(())
        );
        let (old, new) = (parse(h.internal.certificate_der()), parse(&renewed_der));
        assert_eq!(new.subject().as_raw(), old.subject().as_raw());
        assert_eq!(new.issuer().as_raw(), old.issuer().as_raw());
        assert_eq!(subject_key_id(&new), subject_key_id(&old));
        assert_eq!(authority_key_id(&new), authority_key_id(&old));
        assert_eq!(new.public_key().raw, old.public_key().raw);
        assert_ne!(new.raw_serial(), old.raw_serial());
        assert_eq!(
            new.basic_constraints()
                .unwrap()
                .unwrap()
                .value
                .path_len_constraint,
            Some(0)
        );
        assert_eq!(new.key_usage().unwrap().unwrap().value.flags, 0b110_0000);
        assert_eq!(new.validity().not_before.timestamp(), (later - 30) as i64);
        assert_eq!(
            new.validity().not_after.timestamp(),
            (later + ISSUER_LIFE) as i64
        );
        let key = component_key();
        let past_old_end = Validity {
            not_before: NOW,
            not_after: later + ISSUER_LIFE,
        };
        assert_eq!(
            leaf_at(&h.internal, key.public_key(), past_old_end).err(),
            Some(CaError::OutlivesIssuer)
        );
        assert!(leaf_at(&renewed, key.public_key(), past_old_end).is_ok());
    }

    #[test]
    fn only_an_issuer_certificate_this_root_signed_is_renewed() {
        let h = hierarchy();
        let v = Validity::from_now(NOW, ISSUER_LIFE);
        let ml = ml_dsa_key();
        let preferred =
            crypto_profile_awslc4::admit(crate::Profile::Preferred, crate::Options::default());
        let ec =
            signature::KeyPair::generate(&preferred, SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let other = create_root("Maknae Root", Validity::from_now(NOW, ROOT_LIFE)).unwrap();
        let other = Root::load(&other.certificate_der, &other.key_pkcs8).unwrap();
        let renamed = rcgen::Issuer::new(
            params_of(root_shape(cn("Another Root".into()))),
            KeyPair::from_pkcs8_der(crate::admitted(), KEY, &h.root_key).unwrap(),
        );
        let good = || issuer_shape(cn("Maknae Internal".into()));
        let by_root = |shape, key: &signature::KeyPair| signed_by(shape, key, &h.root.issuer);
        let mut trailing = h.internal.certificate_der().to_vec();
        trailing.push(0);
        for (what, der) in [
            ("junk", b"junk".to_vec()),
            ("trailing bytes", trailing),
            ("a leaf", leaf(&h.internal).certificate_der),
            ("two names", by_root(issuer_shape(two_names()), &ml)),
            ("printable", by_root(issuer_shape(printable()), &ml)),
            (
                "not a common name",
                by_root(issuer_shape(organization()), &ml),
            ),
            (
                "no key identifier",
                by_root(ca_without_key_id(cn("Maknae Internal".into())), &ml),
            ),
            ("an ecdsa key", signed_by(good(), &ec, &h.root.issuer)),
            (
                "path length one",
                by_root(root_shape(cn("Maknae Internal".into())), &ml),
            ),
            (
                "not a ca",
                by_root(
                    Shape {
                        ca: IsCa::ExplicitNoCa,
                        ..good()
                    },
                    &ml,
                ),
            ),
            (
                "ca flag off",
                by_root(ca_flag_off(cn("Maknae Internal".into())), &ml),
            ),
            ("another root's", signed_by(good(), &ml, &other.issuer)),
            ("another issuer name", signed_by(good(), &ml, &renamed)),
            ("self-signed", self_signed(good(), &ml)),
            (
                "another signature algorithm",
                outer_algorithm_relabelled(&by_root(good(), &ml)),
            ),
            (
                "signature algorithm parameters",
                outer_algorithm_with_null_parameters(&by_root(good(), &ml)),
            ),
        ] {
            assert_eq!(
                h.root.renew_issuer(&der, v),
                Err(CaError::Certificate),
                "{what}"
            );
        }
        let renewed = h.root.renew_issuer(&by_root(good(), &ml), v).unwrap();
        assert_eq!(
            parse(&renewed).subject().as_raw(),
            parse(&by_root(good(), &ml)).subject().as_raw()
        );
    }

    #[test]
    fn only_a_ca_named_by_one_common_name_with_a_key_identifier_is_loaded() {
        let ml = ml_dsa_key();
        let key = ml.to_pkcs8_der().unwrap();
        for (what, dn) in [
            ("two names", two_names()),
            ("printable", printable()),
            ("not a common name", organization()),
        ] {
            assert_eq!(
                Root::load(&self_signed(root_shape(dn.clone()), &ml), &key).err(),
                Some(CaError::Certificate),
                "{what}"
            );
            assert_eq!(
                Issuer::load(&self_signed(issuer_shape(dn), &ml), &key).err(),
                Some(CaError::Certificate),
                "{what}"
            );
        }
        let no_id = self_signed(ca_without_key_id(cn("Maknae Internal".into())), &ml);
        let parsed = parse(&no_id);
        assert_eq!(
            parsed
                .basic_constraints()
                .unwrap()
                .unwrap()
                .value
                .path_len_constraint,
            Some(0)
        );
        assert!(parsed.extensions().iter().all(|e| !matches!(
            e.parsed_extension(),
            ParsedExtension::SubjectKeyIdentifier(_)
        )));
        assert_eq!(Issuer::load(&no_id, &key).err(), Some(CaError::Certificate));
        let der = self_signed(issuer_shape(cn("Maknae Internal".into())), &ml);
        let issuer = Issuer::load(&der, &key).unwrap();
        let l = leaf(&issuer);
        assert_eq!(verify(&der, &l.certificate_der, &[], &[], NOW), Ok(()));
        assert!(Root::load(
            &self_signed(root_shape(cn("Maknae Root".into())), &ml),
            &key
        )
        .is_ok());
    }

    #[test]
    fn a_certificate_that_is_not_a_ca_of_its_own_rank_is_refused_at_load() {
        let h = hierarchy();
        assert_eq!(
            Root::load(h.internal.certificate_der(), &h.internal_key).err(),
            Some(CaError::Certificate)
        );
        assert_eq!(
            Issuer::load(&h.root_der, &h.root_key).err(),
            Some(CaError::Certificate)
        );
        let ml = ml_dsa_key();
        let key = ml.to_pkcs8_der().unwrap();
        let not_ca = self_signed(
            Shape {
                ca: IsCa::ExplicitNoCa,
                ..issuer_shape(cn("Maknae Internal".into()))
            },
            &ml,
        );
        let parsed = parse(&not_ca);
        assert_eq!(subject_key_id(&parsed).len(), 20);
        assert!(!parsed.basic_constraints().unwrap().unwrap().value.ca);
        assert_eq!(
            Issuer::load(&not_ca, &key).err(),
            Some(CaError::Certificate)
        );
        assert_eq!(Root::load(&not_ca, &key).err(), Some(CaError::Certificate));
        let flag_off = self_signed(ca_flag_off(cn("Maknae Internal".into())), &ml);
        let parsed = parse(&flag_off);
        let constraints = parsed.basic_constraints().unwrap().unwrap().value;
        assert!(!constraints.ca);
        assert_eq!(constraints.path_len_constraint, Some(0));
        assert_eq!(subject_key_id(&parsed), [7; 20]);
        assert_eq!(
            Issuer::load(&flag_off, &key).err(),
            Some(CaError::Certificate)
        );
        for (what, usages) in [
            ("no crl sign", vec![KeyUsagePurpose::KeyCertSign]),
            ("no cert sign", vec![KeyUsagePurpose::CrlSign]),
            ("no key usage", Vec::new()),
        ] {
            let der = self_signed(
                Shape {
                    usages,
                    ..issuer_shape(cn("Maknae Internal".into()))
                },
                &ml,
            );
            assert_eq!(
                Issuer::load(&der, &key).err(),
                Some(CaError::Certificate),
                "{what}"
            );
        }
        let held = ml_dsa_key();
        let held_key = held.to_pkcs8_der().unwrap();
        let mislabelled = self_signed(
            issuer_shape(cn("Maknae Internal".into())),
            &Mislabelled(held),
        );
        assert_eq!(
            Issuer::load(&mislabelled, &held_key).err(),
            Some(CaError::Certificate)
        );
    }

    #[test]
    fn a_loaded_ca_signs_with_the_key_usages_its_certificate_carries() {
        let h = hierarchy();
        let ca = [KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        assert_eq!(h.root.issuer.key_usages(), ca);
        assert_eq!(h.internal.issuer.key_usages(), ca);
        let every = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::ContentCommitment,
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DataEncipherment,
            KeyUsagePurpose::KeyAgreement,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::EncipherOnly,
            KeyUsagePurpose::DecipherOnly,
        ];
        let ml = ml_dsa_key();
        let der = self_signed(
            Shape {
                usages: every.clone(),
                ..issuer_shape(cn("Maknae Internal".into()))
            },
            &ml,
        );
        let key = ml.to_pkcs8_der().unwrap();
        assert_eq!(Issuer::load(&der, &key).unwrap().issuer.key_usages(), every);
        for extra in every.iter().filter(|u| !ca.contains(u)) {
            let der = self_signed(
                Shape {
                    usages: vec![*extra, ca[0], ca[1]],
                    ..issuer_shape(cn("Maknae Internal".into()))
                },
                &ml,
            );
            let held: Vec<_> = every
                .iter()
                .filter(|u| *u == extra || ca.contains(u))
                .copied()
                .collect();
            assert_eq!(
                Issuer::load(&der, &key).unwrap().issuer.key_usages(),
                held,
                "{extra:?}"
            );
        }
    }

    #[test]
    fn the_serial_returned_is_the_sixteen_bytes_the_certificate_and_the_list_carry() {
        let h = hierarchy();
        let key = component_key();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let l = leaf_at(
                &h.internal,
                key.public_key(),
                Validity::from_now(NOW, LEAF_LIFE),
            )
            .unwrap();
            assert_eq!(l.serial.len(), 16);
            assert!((0x01..=0x7f).contains(&l.serial[0]), "{:02x}", l.serial[0]);
            assert_eq!(parse(&l.certificate_der).raw_serial(), l.serial.as_slice());
            let crl = h
                .internal
                .sign_crl(&RevocationList {
                    this_update: NOW,
                    next_update: NOW + LEAF_LIFE,
                    revoked: &[(&l.serial, NOW)],
                })
                .unwrap();
            let (_, parsed) = CertificateRevocationList::from_der(&crl).unwrap();
            let listed: Vec<&[u8]> = parsed
                .iter_revoked_certificates()
                .map(|r| r.raw_serial())
                .collect();
            assert_eq!(listed, vec![l.serial.as_slice()]);
            assert!(seen.insert(l.serial));
        }
        for der in [h.root_der.as_slice(), h.internal.certificate_der()] {
            let s = parse(der).raw_serial().to_vec();
            assert_eq!(s.len(), 16);
            assert!((0x01..=0x7f).contains(&s[0]));
        }
    }

    #[test]
    fn a_serial_redraws_its_first_byte_until_it_is_between_one_and_seven_f() {
        let mut draws = vec![
            vec![0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            vec![0x80],
            vec![0xff],
            vec![0x7f],
        ]
        .into_iter();
        let s = serial_from(|out| {
            let d = draws.next().unwrap();
            assert_eq!(out.len(), d.len());
            out.copy_from_slice(&d);
            Ok(())
        })
        .unwrap();
        assert_eq!(s, [0x7f, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(draws.next(), None);
        let mut first = Some([0x01; 16]);
        assert_eq!(
            serial_from(|out| {
                out.copy_from_slice(&first.take().unwrap()[..out.len()]);
                Ok(())
            }),
            Ok([0x01; 16])
        );
        assert!(matches!(
            serial_from(|_| Err(CryptoError::Random)),
            Err(CaError::Encode(_))
        ));
    }
}
