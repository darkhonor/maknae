//! A component's certificate signed by a Vault PKI role, and the check of what Vault returns.
use crate::api_shape::{json_refusal, VaultOp};
use crate::csr::spki_is;
use crate::peer_auth::SanRule;
use crate::transit::service_mount;
use crate::verify::{verify_uri_san, whole_certificate};
use crate::{ControlTrust, VaultApi, VaultCaAuth, VaultCaConfig, VaultError, TOKEN_EXPIRY_MARGIN};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rustls::client::danger::ServerCertVerifier;
use maknae_crypto::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use maknae_crypto::rustls::server::danger::ClientCertVerifier;
use maknae_io::MaknaeSecret;
use serde::Deserialize;
use std::time::{Duration, Instant};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ExtendedKeyUsage;

/// How far past `now + lifetime` Vault's clock may put a leaf's end.
pub const VAULT_CLOCK_ALLOWANCE: Duration = Duration::from_secs(60);

const DIGITAL_SIGNATURE_ALONE: u16 = 1;

pub type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

/// The internal side's Vault, signing at `<pki_mount>/sign/<pki_role>` with `maknaed`'s AppRole
/// login.
pub struct VaultCa {
    api: VaultApi,
    url: String,
    auth_mount: String,
    role_id: String,
    secret_id: MaknaeSecret,
    pki_mount: String,
    pki_role: String,
    now: Clock,
    token: tokio::sync::Mutex<Option<Held>>,
}

struct Held {
    token: MaknaeSecret,
    until: Instant,
}

impl VaultCa {
    /// The client of the Vault `config` names, trusting `ca_pem`, the bytes read from its
    /// `ca_file`.
    pub fn new(
        config: &VaultCaConfig,
        ca_pem: &[u8],
        secret_id: MaknaeSecret,
        now: Clock,
    ) -> Result<Self, VaultError> {
        let VaultCaAuth::AppRole { mount, role_id } = &config.auth;
        Ok(Self {
            api: VaultApi::trusting(
                &config.url,
                &config.ca_file,
                ca_pem,
                config.namespace.as_deref(),
            )?,
            url: config.url.clone(),
            auth_mount: mount.clone(),
            role_id: role_id.clone(),
            secret_id,
            pki_mount: config.pki_mount.clone(),
            pki_role: config.pki_role.clone(),
            now,
            token: tokio::sync::Mutex::new(None),
        })
    }

    pub fn name(&self) -> String {
        format!(
            "vault {}/{}",
            self.url.trim_end_matches('/'),
            self.pki_mount
        )
    }

    pub async fn log_in(&self) -> Result<(), VaultError> {
        let held = self.login().await?;
        *self.token.lock().await = Some(held);
        Ok(())
    }

    async fn login(&self) -> Result<Held, VaultError> {
        let started = (self.now)();
        let login = self
            .api
            .approle_login(&self.auth_mount, &self.role_id, &self.secret_id)
            .await?;
        let until = started
            .checked_add(login.ttl)
            .ok_or_else(|| VaultError::VaultBody {
                op: VaultOp::AppRoleLogin.as_str(),
                why: "the token's lifetime is out of range".into(),
            })?;
        Ok(Held {
            token: login.token,
            until,
        })
    }

    /// `csr_der` signed for `san` alone, asked to last `lifetime`. What Vault returns is not
    /// checked here: that is [`check_returned`].
    pub async fn sign(
        &self,
        csr_der: &[u8],
        san: &str,
        lifetime: Duration,
    ) -> Result<Vec<u8>, VaultError> {
        crate::api_request::pki_ttl(lifetime)?;
        let csr_pem = crate::ca::pem_block("CERTIFICATE REQUEST", csr_der);
        let mut slot = self.token.lock().await;
        let held = match slot.take() {
            Some(held)
                if held.until.saturating_duration_since((self.now)()) > TOKEN_EXPIRY_MARGIN =>
            {
                held
            }
            _ => self.login().await?,
        };
        let held = slot.insert(held);
        match self.sign_with(&held.token, &csr_pem, san, lifetime).await {
            Err(VaultError::VaultStatus { status: 403, .. }) => {}
            signed => return signed,
        }
        let held = slot.insert(self.login().await?);
        self.sign_with(&held.token, &csr_pem, san, lifetime).await
    }

    async fn sign_with(
        &self,
        token: &MaknaeSecret,
        csr_pem: &str,
        san: &str,
        lifetime: Duration,
    ) -> Result<Vec<u8>, VaultError> {
        self.api
            .pki_sign(
                token,
                &self.pki_mount,
                &self.pki_role,
                csr_pem,
                san,
                lifetime,
            )
            .await
    }
}

pub(crate) fn pki_sign_path(mount: &str, role: &str) -> Result<String, VaultError> {
    service_mount("PKI mount", mount)?;
    service_mount("PKI role", role)?;
    if role.contains('/') {
        return Err(VaultError::InvalidMount(
            "PKI role must be a single path segment".into(),
        ));
    }
    Ok(format!("{mount}/sign/{role}"))
}

fn refused(why: impl Into<String>) -> VaultError {
    VaultError::VaultBody {
        op: VaultOp::PkiSign.as_str(),
        why: why.into(),
    }
}

#[derive(Deserialize)]
struct SignReply {
    data: Option<SignedData>,
}

#[derive(Deserialize)]
struct SignedData {
    certificate: String,
}

pub(crate) fn parse_pki_sign(body: &[u8]) -> Result<Vec<u8>, VaultError> {
    let reply: SignReply =
        serde_json::from_slice(body).map_err(|e| json_refusal(VaultOp::PkiSign, &e))?;
    let data = reply
        .data
        .ok_or_else(|| refused("the response carried no data block"))?;
    let one = || refused("data.certificate is not one PEM certificate");
    let (rest, pem) =
        x509_parser::pem::parse_x509_pem(data.certificate.as_bytes()).map_err(|_| one())?;
    if pem.label != "CERTIFICATE" || !rest.iter().all(u8::is_ascii_whitespace) {
        return Err(one());
    }
    Ok(pem.contents)
}

#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// The raw ML-DSA-87 public key of the request.
    pub public_key: &'a [u8],
    pub san: &'a str,
    /// The latest end, unix seconds, the leaf may carry.
    pub ends_by: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Returned {
    /// In `maknae_proto::cert_serial`'s form.
    pub serial: Vec<u8>,
    pub not_after: u64,
}

/// `leaf_der` when it is one certificate whose serial has `cert_serial`'s form, for `asked`'s key
/// and its name alone, not a CA, with key usage digitalSignature alone, ending by `ends_by`,
/// verifying under `trust` at `now` (unix time) as a server's and a client's certificate, and with
/// serverAuth and clientAuth as its only extended key usages.
pub fn check_returned(
    trust: &ControlTrust,
    asked: &Asked<'_>,
    leaf_der: &[u8],
    now: Duration,
) -> Result<Returned, VaultError> {
    let cert = whole_certificate(leaf_der)
        .ok_or_else(|| refused("the certificate is not one whole certificate"))?;
    let tbs = &cert.tbs_certificate;
    let serial = maknae_proto::cert_serial(tbs.raw_serial())
        .ok_or_else(|| refused("the certificate's serial number is zero or over 20 bytes"))?
        .to_vec();
    let spki = &tbs.subject_pki;
    if !spki_is(spki, PlaneKey::MlDsa87) || *spki.subject_public_key.data != *asked.public_key {
        return Err(refused("the certificate is not for the key asked for"));
    }
    let rule = || SanRule::Exact(asked.san.to_string());
    verify_uri_san(leaf_der, &rule())
        .map_err(|_| refused(format!("the certificate does not name {} alone", asked.san)))?;
    not_a_ca(&cert)?;
    key_usage(&cert)?;
    let not_after = u64::try_from(cert.validity().not_after.timestamp())
        .map_err(|_| refused("the certificate ends before 1970"))?;
    if not_after > asked.ends_by {
        return Err(refused(format!(
            "the certificate ends at {not_after}, after {}",
            asked.ends_by
        )));
    }
    let leaf = CertificateDer::from(leaf_der);
    let at = UnixTime::since_unix_epoch(now);
    let name = ServerName::try_from("maknae.invalid")
        .map_err(|_| refused("the placeholder server name is not a name"))?;
    crate::tls::control_server_verifier(trust, rule())?
        .verify_server_cert(&leaf, &[], &name, &[], at)
        .map_err(|e| {
            refused(format!(
                "the certificate does not verify as a server's: {e}"
            ))
        })?;
    crate::tls::control_client_verifier(trust, rule())?
        .verify_client_cert(&leaf, &[], at)
        .map_err(|e| {
            refused(format!(
                "the certificate does not verify as a client's: {e}"
            ))
        })?;
    extended_key_usage(&cert)?;
    Ok(Returned { serial, not_after })
}

fn not_a_ca(cert: &X509Certificate<'_>) -> Result<(), VaultError> {
    match cert.basic_constraints() {
        Ok(None) => Ok(()),
        Ok(Some(constraints)) if !constraints.value.ca => Ok(()),
        Ok(Some(_)) => Err(refused("the certificate is a CA certificate")),
        Err(_) => Err(refused(
            "the certificate has its basic constraints given twice",
        )),
    }
}

fn key_usage(cert: &X509Certificate<'_>) -> Result<(), VaultError> {
    let found = match cert.key_usage() {
        Ok(Some(usage)) if usage.value.flags == DIGITAL_SIGNATURE_ALONE => return Ok(()),
        Ok(Some(usage)) => format!("[{}]", usage.value),
        Ok(None) => "absent".to_string(),
        Err(_) => "given twice or unreadable".to_string(),
    };
    Err(refused(format!(
        r#"the certificate's key usage is {found}; the Vault role must set key_usage = ["DigitalSignature"]"#
    )))
}

fn is_server_and_client_alone(usage: &ExtendedKeyUsage<'_>) -> bool {
    usage.server_auth
        && usage.client_auth
        && !usage.any
        && !usage.code_signing
        && !usage.email_protection
        && !usage.time_stamping
        && !usage.ocsp_signing
        && usage.other.is_empty()
}

fn extended_key_usage(cert: &X509Certificate<'_>) -> Result<(), VaultError> {
    let found = match cert.extended_key_usage() {
        Ok(Some(usage)) if is_server_and_client_alone(usage.value) => return Ok(()),
        Ok(None) => "absent",
        _ => "not serverAuth and clientAuth alone",
    };
    Err(refused(format!(
        "the certificate's extended key usage is {found}; the Vault role must set server_flag and \
         client_flag and no other extended key usage"
    )))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::stub_vault::StubVault;
    use crate::{CaBundle, ControlTrust, Crl, VaultCaAuth, VaultCaConfig, VaultError};
    use maknae_crypto::rcgen::{
        self, BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
    };
    use maknae_io::MaknaeSecret;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const SAN: &str = "spiffe://d/plane/kernel";
    const NOW: Duration = Duration::from_secs(1_893_456_000);
    const END: u64 = 4_102_444_800;
    const TTL: u64 = 1200;
    const LOGIN_PATH: &str = "/v1/auth/approle/login";
    const SIGN_PATH: &str = "/v1/pki-int/sign/maknae";

    struct Issuer {
        params: CertificateParams,
        key: KeyPair,
        der: Vec<u8>,
    }

    impl Issuer {
        fn on(key: KeyPair) -> Self {
            let mut params = CertificateParams::new(vec![]).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params
                .distinguished_name
                .push(DnType::CommonName, "vault issuing ca");
            let der = params.self_signed(&key).unwrap().der().to_vec();
            Self { params, key, der }
        }

        fn p384() -> Self {
            Self::on(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap())
        }

        fn rsa_4096() -> Self {
            Self::on(
                KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_4096)
                    .unwrap(),
            )
        }

        fn trust(&self) -> Arc<ControlTrust> {
            let pin = CaBundle {
                int_der: self.der.clone(),
            };
            let outside = maknae_crypto::Internal {
                own_ca: false,
                ..maknae_crypto::Internal::default()
            };
            ControlTrust::from_pin(&pin, Crl::none(), outside).unwrap()
        }

        fn sign(&self, leaf: &CertificateParams, key: &impl rcgen::PublicKeyData) -> Vec<u8> {
            leaf.signed_by(key, &rcgen::Issuer::from_params(&self.params, &self.key))
                .unwrap()
                .der()
                .to_vec()
        }
    }

    /// The leaf a Vault 2.2.2 role in `deploy/vault-ca` returns: an empty subject, the one URI
    /// (so a critical SAN), key usage digitalSignature alone, both purposes, no basic constraints
    /// and a 20-byte serial whose DER needs a leading zero.
    fn vault_leaf() -> CertificateParams {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = DistinguishedName::new();
        p.subject_alt_names = vec![uri(SAN)];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.serial_number = Some(SerialNumber::from_slice(&[0xc3; 20]));
        p.not_before = rcgen::date_time_ymd(2020, 1, 1);
        p.not_after = rcgen::date_time_ymd(2100, 1, 1);
        p
    }

    fn uri(s: &str) -> SanType {
        SanType::URI(s.try_into().unwrap())
    }

    fn ml_dsa_87() -> KeyPair {
        KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap()
    }

    struct Fixture {
        issuer: Issuer,
        key: KeyPair,
    }

    impl Fixture {
        fn new() -> Self {
            maknae_crypto::init().unwrap();
            Self {
                issuer: Issuer::p384(),
                key: ml_dsa_87(),
            }
        }

        fn asked(&self, ends_by: u64) -> Asked<'_> {
            Asked {
                public_key: self.key.public_key_raw(),
                san: SAN,
                ends_by,
            }
        }

        fn leaf(&self, params: &CertificateParams) -> Vec<u8> {
            self.issuer.sign(params, &self.key)
        }

        fn check_der(&self, der: &[u8], ends_by: u64) -> Result<Returned, VaultError> {
            check_returned(&self.issuer.trust(), &self.asked(ends_by), der, NOW)
        }

        fn check(&self, params: &CertificateParams) -> Result<Returned, VaultError> {
            self.check_der(&self.leaf(params), END)
        }

        fn refusal_of_der(&self, der: &[u8], ends_by: u64) -> String {
            match self.check_der(der, ends_by) {
                Ok(returned) => panic!("accepted: {returned:?}"),
                Err(e) => {
                    assert!(
                        matches!(&e, VaultError::VaultBody { op: "PKI sign", .. }),
                        "{e:?}"
                    );
                    e.to_string()
                }
            }
        }

        fn refusal(&self, params: &CertificateParams) -> String {
            self.refusal_of_der(&self.leaf(params), END)
        }
    }

    fn edited(edit: impl FnOnce(&mut CertificateParams)) -> CertificateParams {
        let mut p = vault_leaf();
        edit(&mut p);
        p
    }

    fn assert_says(why: &str, want: &str) {
        assert!(why.contains(want), "{why:?} does not say {want:?}");
    }

    #[test]
    fn the_leaf_asked_for_is_accepted_with_its_serial_and_end() {
        let f = Fixture::new();
        let want = Returned {
            serial: vec![0xc3; 20],
            not_after: END,
        };
        assert_eq!(f.check(&vault_leaf()).unwrap(), want);
        let rsa = Fixture {
            issuer: Issuer::rsa_4096(),
            key: ml_dsa_87(),
        };
        assert_eq!(rsa.check(&vault_leaf()).unwrap(), want);
        let explicit_leaf = edited(|p| p.is_ca = IsCa::ExplicitNoCa);
        assert_eq!(f.check(&explicit_leaf).unwrap(), want);
    }

    #[test]
    fn a_return_that_is_not_one_whole_certificate_is_refused() {
        let f = Fixture::new();
        let mut trailing = f.leaf(&vault_leaf());
        trailing.push(0);
        for bad in [trailing, b"not a certificate".to_vec(), Vec::new()] {
            assert_says(&f.refusal_of_der(&bad, END), "not one whole certificate");
        }
    }

    #[test]
    fn a_returned_leaf_for_another_key_is_refused() {
        let f = Fixture::new();
        let other = ml_dsa_87();
        let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mislabelled = Mislabelled(f.key.public_key_raw());
        for leaf in [
            f.issuer.sign(&vault_leaf(), &other),
            f.issuer.sign(&vault_leaf(), &p384),
            f.issuer.sign(&vault_leaf(), &mislabelled),
        ] {
            assert_says(&f.refusal_of_der(&leaf, END), "not for the key asked for");
        }
    }

    struct Mislabelled<'a>(&'a [u8]);

    impl rcgen::PublicKeyData for Mislabelled<'_> {
        fn der_bytes(&self) -> &[u8] {
            self.0
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ML_DSA_65
        }
    }

    #[test]
    fn a_returned_leaf_with_another_name_or_a_second_name_is_refused() {
        let f = Fixture::new();
        for sans in [
            vec![uri("spiffe://d/plane/cli")],
            vec![uri("spiffe://other/plane/kernel")],
            vec![uri(SAN), uri("spiffe://d/plane/cli")],
            vec![
                uri(SAN),
                SanType::DnsName("kernel.example".try_into().unwrap()),
            ],
            vec![],
        ] {
            let why = f.refusal(&edited(|p| p.subject_alt_names = sans.clone()));
            assert_says(&why, &format!("does not name {SAN} alone"));
        }
    }

    #[test]
    fn a_returned_ca_certificate_is_refused() {
        let f = Fixture::new();
        for is_ca in [
            IsCa::Ca(BasicConstraints::Unconstrained),
            IsCa::Ca(BasicConstraints::Constrained(0)),
        ] {
            let why = f.refusal(&edited(|p| p.is_ca = is_ca));
            assert_says(&why, "a CA certificate");
        }
        let twice = edited(|p| {
            p.is_ca = IsCa::ExplicitNoCa;
            p.custom_extensions = vec![CustomExtension::from_oid_content(
                &[2, 5, 29, 19],
                vec![0x30, 0x00],
            )];
        });
        assert_says(&f.refusal(&twice), "basic constraints given twice");
    }

    #[test]
    fn a_returned_leaf_another_ca_signed_is_refused() {
        let f = Fixture::new();
        let stranger = Issuer::p384();
        let leaf = stranger.sign(&vault_leaf(), &f.key);
        assert_says(
            &f.refusal_of_der(&leaf, END),
            "does not verify as a server's",
        );
        let expired = edited(|p| {
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(2021, 1, 1);
        });
        assert_says(&f.refusal(&expired), "does not verify as a server's");
    }

    #[test]
    fn a_returned_leaf_with_no_extended_key_usage_is_refused() {
        let f = Fixture::new();
        let why = f.refusal(&edited(|p| p.extended_key_usages = vec![]));
        assert_says(&why, "extended key usage is absent");
        assert_says(&why, "server_flag and client_flag");
        let twice = edited(|p| {
            p.custom_extensions = vec![CustomExtension::from_oid_content(
                &[2, 5, 29, 37],
                vec![
                    0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06,
                    0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02,
                ],
            )];
        });
        assert_says(&f.refusal(&twice), "does not verify as a server's");
    }

    #[test]
    fn a_returned_leaf_with_only_one_of_the_two_purposes_is_refused() {
        let f = Fixture::new();
        let server_only = edited(|p| {
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        });
        assert_says(&f.refusal(&server_only), "does not verify as a client's");
        let client_only = edited(|p| {
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        });
        assert_says(&f.refusal(&client_only), "does not verify as a server's");
        for extra in [
            ExtendedKeyUsagePurpose::Any,
            ExtendedKeyUsagePurpose::CodeSigning,
            ExtendedKeyUsagePurpose::EmailProtection,
            ExtendedKeyUsagePurpose::TimeStamping,
            ExtendedKeyUsagePurpose::OcspSigning,
            ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 4, 1, 99999, 1]),
        ] {
            let beyond = edited(|p| p.extended_key_usages.push(extra.clone()));
            let why = f.refusal(&beyond);
            assert_says(&why, "not serverAuth and clientAuth alone");
        }
    }

    #[test]
    fn a_returned_leaf_with_no_key_usage_or_one_beyond_digital_signature_is_refused() {
        let f = Fixture::new();
        let role = r#"the Vault role must set key_usage = ["DigitalSignature"]"#;
        let why = f.refusal(&edited(|p| p.key_usages = vec![]));
        assert_says(&why, "key usage is absent");
        assert_says(&why, role);
        let vault_default = edited(|p| {
            p.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
                KeyUsagePurpose::KeyAgreement,
            ];
        });
        let why = f.refusal(&vault_default);
        assert_says(
            &why,
            "key usage is [Digital Signature, Key Encipherment, Key Agreement]",
        );
        assert_says(&why, role);
        for other in [
            KeyUsagePurpose::ContentCommitment,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DecipherOnly,
        ] {
            let beyond = edited(|p| p.key_usages.push(other));
            assert_says(&f.refusal(&beyond), role);
        }
        let without = edited(|p| p.key_usages = vec![KeyUsagePurpose::KeyEncipherment]);
        assert_says(&f.refusal(&without), "key usage is [Key Encipherment]");
        let twice = edited(|p| {
            p.custom_extensions = vec![CustomExtension::from_oid_content(
                &[2, 5, 29, 15],
                vec![0x03, 0x02, 0x07, 0x80],
            )];
        });
        assert_says(&f.refusal(&twice), "key usage is given twice");
    }

    #[test]
    fn a_returned_leafs_serial_is_held_without_its_leading_zero_byte() {
        let f = Fixture::new();
        let der = f.leaf(&vault_leaf());
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let raw = cert.tbs_certificate.raw_serial();
        assert_eq!((raw.len(), raw[0], raw[1]), (21, 0x00, 0xc3));
        assert_eq!(f.check_der(&der, END).unwrap().serial, vec![0xc3; 20]);
        let short = edited(|p| p.serial_number = Some(SerialNumber::from_slice(&[0x01])));
        assert_eq!(f.check(&short).unwrap().serial, vec![0x01]);
    }

    #[test]
    fn a_returned_leaf_whose_serial_is_over_twenty_bytes_is_refused() {
        let f = Fixture::new();
        for serial in [vec![0x01; 21], vec![0x00]] {
            let bad = edited(|p| p.serial_number = Some(SerialNumber::from_slice(&serial)));
            assert_says(&f.refusal(&bad), "serial number is zero or over 20 bytes");
        }
        let twenty = edited(|p| p.serial_number = Some(SerialNumber::from_slice(&[0x7f; 20])));
        assert_eq!(f.check(&twenty).unwrap().serial, vec![0x7f; 20]);
    }

    #[test]
    fn a_returned_leaf_must_have_started_by_now() {
        let f = Fixture::new();
        let after_now =
            |by: Duration| edited(|p| p.not_before = rcgen::date_time_ymd(2030, 1, 1) + by);
        assert!(f.check(&after_now(Duration::ZERO)).is_ok());
        assert_says(
            &f.refusal(&after_now(Duration::from_secs(1))),
            "does not verify as a server's",
        );
    }

    #[test]
    fn a_returned_leaf_may_end_at_ends_by_and_not_a_second_later() {
        let f = Fixture::new();
        let der = f.leaf(&vault_leaf());
        assert_eq!(f.check_der(&der, END).unwrap().not_after, END);
        let why = f.refusal_of_der(&der, END - 1);
        assert_says(&why, &format!("ends at {END}, after {}", END - 1));
        assert_eq!(VAULT_CLOCK_ALLOWANCE, Duration::from_secs(60));
    }

    fn login_json(token: &str, ttl: u64) -> String {
        format!(
            r#"{{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"auth":{{"client_token":"{token}","accessor":"a","policies":["maknaed"],"metadata":{{"role_name":"maknaed"}},"lease_duration":{ttl},"renewable":true,"entity_id":"e","token_type":"service","orphan":true}}}}"#
        )
    }

    /// The statuses Vault answers each login and each sign with, the last repeating.
    struct Script {
        login: Vec<u16>,
        sign: Vec<u16>,
        ttl: u64,
        logins: AtomicUsize,
        signs: AtomicUsize,
        leaf_pem: String,
    }

    fn nth(statuses: &[u16], n: usize) -> u16 {
        statuses[n.min(statuses.len() - 1)]
    }

    struct Rig {
        stub: StubVault,
        script: Arc<Script>,
        _dir: tempfile::TempDir,
        config: VaultCaConfig,
        hands: Arc<Mutex<Instant>>,
        leaf_der: Vec<u8>,
    }

    impl Rig {
        fn new(login: &[u16], sign: &[u16], namespace: Option<&str>) -> Self {
            Self::with_ttl(login, sign, namespace, TTL)
        }

        fn with_ttl(login: &[u16], sign: &[u16], namespace: Option<&str>, ttl: u64) -> Self {
            let f = Fixture::new();
            let leaf_der = f.leaf(&vault_leaf());
            let script = Arc::new(Script {
                login: login.to_vec(),
                sign: sign.to_vec(),
                ttl,
                logins: AtomicUsize::new(0),
                signs: AtomicUsize::new(0),
                leaf_pem: crate::ca::certificate_pem(&leaf_der),
            });
            let s = Arc::clone(&script);
            let stub = StubVault::start(move |_, path| match path {
                LOGIN_PATH => {
                    let n = s.logins.fetch_add(1, Ordering::SeqCst);
                    let status = nth(&s.login, n);
                    (status, login_json(&format!("hvs.t{n}"), s.ttl))
                }
                SIGN_PATH => {
                    let n = s.signs.fetch_add(1, Ordering::SeqCst);
                    let body = serde_json::json!({
                        "data": {
                            "certificate": s.leaf_pem,
                            "issuing_ca": "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
                            "serial_number": "c3:c3"
                        }
                    });
                    (nth(&s.sign, n), body.to_string())
                }
                _ => (404, "{}".into()),
            });
            let dir = tempfile::tempdir().unwrap();
            let ca_file = dir.path().join("vault-ca.crt");
            std::fs::write(&ca_file, &stub.ca_pem).unwrap();
            let config = VaultCaConfig {
                url: stub.url.clone(),
                ca_file,
                namespace: namespace.map(str::to_string),
                auth: VaultCaAuth::AppRole {
                    mount: "approle".into(),
                    role_id: "role-1".into(),
                },
                pki_mount: "pki-int".into(),
                pki_role: "maknae".into(),
            };
            Self {
                stub,
                script,
                _dir: dir,
                config,
                hands: Arc::new(Mutex::new(Instant::now())),
                leaf_der,
            }
        }

        fn ca(&self) -> VaultCa {
            let hands = Arc::clone(&self.hands);
            let secret_id =
                MaknaeSecret::new(Zeroizing::new("0f1e2d3c-SECRETID".to_string())).unwrap();
            VaultCa::new(
                &self.config,
                self.stub.ca_pem.as_bytes(),
                secret_id,
                Box::new(move || *hands.lock().unwrap()),
            )
            .unwrap()
        }

        fn advance(&self, by: Duration) {
            *self.hands.lock().unwrap() += by;
        }

        fn logins(&self) -> usize {
            self.script.logins.load(Ordering::SeqCst)
        }

        /// The token each sign request carried, in order.
        fn sign_tokens(&self) -> Vec<String> {
            self.stub
                .tokens_seen()
                .into_iter()
                .filter(|(path, _)| path == SIGN_PATH)
                .map(|(_, token)| token)
                .collect()
        }
    }

    fn csr() -> Vec<u8> {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = DistinguishedName::new();
        p.subject_alt_names = vec![uri(SAN)];
        p.serialize_request(&ml_dsa_87()).unwrap().der().to_vec()
    }

    const DAY3: Duration = Duration::from_secs(259_200);

    #[tokio::test]
    async fn the_client_trusts_the_bytes_it_is_given_and_does_not_read_the_file_again() {
        let rig = Rig::new(&[200], &[200], None);
        let secret = || MaknaeSecret::new(Zeroizing::new("s".to_string())).unwrap();
        let e = VaultCa::new(
            &rig.config,
            b"SENTINEL not a certificate",
            secret(),
            Box::new(Instant::now),
        )
        .err()
        .unwrap();
        assert!(
            matches!(&e, VaultError::Io { path, .. } if *path == rig.config.ca_file),
            "{e:?}"
        );
        std::fs::write(&rig.config.ca_file, "SENTINEL not a certificate").unwrap();
        let ca = VaultCa::new(
            &rig.config,
            rig.stub.ca_pem.as_bytes(),
            secret(),
            Box::new(Instant::now),
        )
        .unwrap();
        ca.log_in().await.unwrap();
        assert_eq!(rig.logins(), 1);
    }

    #[tokio::test]
    async fn the_request_carries_the_name_and_lifetime_asked_and_the_namespace_when_set() {
        let rig = Rig::new(&[200], &[200], Some("team/maknae"));
        let ca = rig.ca();
        let csr = csr();
        assert_eq!(ca.sign(&csr, SAN, DAY3).await.unwrap(), rig.leaf_der);
        let received = rig.stub.received();
        assert_eq!(
            received
                .iter()
                .map(|r| (r.method.as_str(), r.path.as_str(), r.namespace.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("POST", LOGIN_PATH, Some("team/maknae")),
                ("POST", SIGN_PATH, Some("team/maknae")),
            ]
        );
        let body: serde_json::Value = serde_json::from_slice(&received[1].body).unwrap();
        let sent_csr = body["csr"].as_str().unwrap();
        let (rest, pem) = x509_parser::pem::parse_x509_pem(sent_csr.as_bytes()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(
            (pem.label.as_str(), &pem.contents),
            ("CERTIFICATE REQUEST", &csr)
        );
        assert_eq!(
            body,
            serde_json::json!({
                "csr": sent_csr,
                "uri_sans": SAN,
                "ttl": "259200s",
                "format": "pem",
            })
        );
        assert_eq!(rig.sign_tokens(), ["hvs.t0"]);
        assert_eq!(ca.name(), format!("vault {}/pki-int", rig.stub.url));

        let bare = Rig::new(&[200], &[200], None);
        let ca = bare.ca();
        ca.sign(
            &csr,
            "spiffe://d/plane/agent/hobi",
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
        let received = bare.stub.received();
        assert!(
            received.iter().all(|r| r.namespace.is_none()),
            "{received:?}"
        );
        let body: serde_json::Value = serde_json::from_slice(&received[1].body).unwrap();
        assert_eq!(
            (&body["uri_sans"], &body["ttl"]),
            (
                &serde_json::json!("spiffe://d/plane/agent/hobi"),
                &serde_json::json!("3600s")
            )
        );
        let mut slashed = bare.config.clone();
        slashed.url.push('/');
        let ca = VaultCa::new(
            &slashed,
            bare.stub.ca_pem.as_bytes(),
            MaknaeSecret::new(Zeroizing::new("s".to_string())).unwrap(),
            Box::new(Instant::now),
        )
        .unwrap();
        assert_eq!(ca.name(), format!("vault {}/pki-int", bare.stub.url));
    }

    #[tokio::test]
    async fn a_token_is_used_until_its_margin_then_replaced_by_one_login() {
        let rig = Rig::new(&[200], &[200], None);
        let ca = rig.ca();
        ca.log_in().await.unwrap();
        assert_eq!(rig.logins(), 1);
        ca.sign(&csr(), SAN, DAY3).await.unwrap();
        let margin = crate::TOKEN_EXPIRY_MARGIN;
        rig.advance(Duration::from_secs(TTL) - margin - Duration::from_secs(1));
        ca.sign(&csr(), SAN, DAY3).await.unwrap();
        assert_eq!(rig.logins(), 1);
        rig.advance(Duration::from_secs(1));
        ca.sign(&csr(), SAN, DAY3).await.unwrap();
        ca.sign(&csr(), SAN, DAY3).await.unwrap();
        assert_eq!(rig.logins(), 2);
        assert_eq!(rig.sign_tokens(), ["hvs.t0", "hvs.t0", "hvs.t1", "hvs.t1"]);
        ca.log_in().await.unwrap();
        ca.sign(&csr(), SAN, DAY3).await.unwrap();
        assert_eq!(rig.sign_tokens().last().unwrap(), "hvs.t2");
    }

    #[tokio::test]
    async fn a_lifetime_under_one_second_is_refused_before_vault_is_asked() {
        let rig = Rig::new(&[200], &[200], None);
        let ca = rig.ca();
        assert!(matches!(
            ca.sign(&csr(), SAN, Duration::from_millis(999)).await,
            Err(VaultError::InvalidLifetime)
        ));
        assert!(rig.stub.received().is_empty());
    }

    #[tokio::test]
    async fn a_token_whose_lifetime_is_out_of_range_is_refused() {
        let rig = Rig::with_ttl(&[200], &[200], None, u64::MAX);
        let ca = rig.ca();
        let e = ca.log_in().await.unwrap_err();
        assert!(
            matches!(&e, VaultError::VaultBody { op: "AppRole login", why } if why.contains("lifetime")),
            "{e:?}"
        );
        assert!(ca.sign(&csr(), SAN, DAY3).await.is_err());
        assert!(rig.sign_tokens().is_empty());
    }

    #[tokio::test]
    async fn a_refused_token_is_replaced_once_and_a_second_refusal_is_the_error() {
        let rig = Rig::new(&[200], &[403, 200], None);
        let ca = rig.ca();
        assert_eq!(ca.sign(&csr(), SAN, DAY3).await.unwrap(), rig.leaf_der);
        assert_eq!(rig.sign_tokens(), ["hvs.t0", "hvs.t1"]);
        assert_eq!(rig.logins(), 2);
        ca.sign(&csr(), SAN, DAY3).await.unwrap();
        assert_eq!(rig.logins(), 2);

        let rig = Rig::new(&[200], &[403], None);
        let ca = rig.ca();
        let e = ca.sign(&csr(), SAN, DAY3).await.unwrap_err();
        assert!(
            matches!(
                &e,
                VaultError::VaultStatus {
                    op: "PKI sign",
                    status: 403,
                    ..
                }
            ),
            "{e:?}"
        );
        assert_eq!(rig.sign_tokens(), ["hvs.t0", "hvs.t1"]);
        assert_eq!(rig.logins(), 2);
        let text = e.to_string();
        assert!(
            !text.contains("hvs.") && !text.contains("SECRETID"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn vault_away_is_an_error_and_the_next_sign_asks_again() {
        let rig = Rig::new(&[503, 200], &[200], None);
        let ca = rig.ca();
        let e = ca.sign(&csr(), SAN, DAY3).await.unwrap_err();
        assert!(
            matches!(
                &e,
                VaultError::VaultStatus {
                    op: "AppRole login",
                    status: 503,
                    ..
                }
            ),
            "{e:?}"
        );
        assert_eq!(ca.sign(&csr(), SAN, DAY3).await.unwrap(), rig.leaf_der);
        assert_eq!(rig.logins(), 2);

        let rig = Rig::new(&[200], &[503, 200], None);
        let ca = rig.ca();
        let e = ca.sign(&csr(), SAN, DAY3).await.unwrap_err();
        assert!(
            matches!(
                &e,
                VaultError::VaultStatus {
                    op: "PKI sign",
                    status: 503,
                    ..
                }
            ),
            "{e:?}"
        );
        assert_eq!(ca.sign(&csr(), SAN, DAY3).await.unwrap(), rig.leaf_der);
        assert_eq!(rig.logins(), 1);
        assert_eq!(rig.sign_tokens(), ["hvs.t0", "hvs.t0"]);

        let mut gone = rig.config.clone();
        gone.url = "https://127.0.0.1:1".into();
        let ca = VaultCa::new(
            &gone,
            rig.stub.ca_pem.as_bytes(),
            MaknaeSecret::new(Zeroizing::new("s".to_string())).unwrap(),
            Box::new(Instant::now),
        )
        .unwrap();
        for _ in 0..2 {
            assert!(matches!(
                ca.sign(&csr(), SAN, DAY3).await,
                Err(VaultError::VaultTransport {
                    op: "AppRole login",
                    ..
                })
            ));
        }
    }

    #[test]
    fn the_certificate_is_the_one_pem_certificate_vault_returned() {
        let f = Fixture::new();
        let der = f.leaf(&vault_leaf());
        let pem = crate::ca::certificate_pem(&der);
        let reply = |certificate: &str| {
            serde_json::json!({ "data": { "certificate": certificate } })
                .to_string()
                .into_bytes()
        };
        assert_eq!(parse_pki_sign(&reply(&pem)).unwrap(), der);
        assert_eq!(parse_pki_sign(&reply(&format!("{pem}\n  "))).unwrap(), der);
        let two = format!("{pem}{pem}");
        let request = pem.replace("CERTIFICATE", "CERTIFICATE REQUEST");
        for bad in [two.as_str(), request.as_str(), "", "not pem"] {
            assert!(
                matches!(
                    parse_pki_sign(&reply(bad)),
                    Err(VaultError::VaultBody { op: "PKI sign", .. })
                ),
                "{bad:?}"
            );
        }
        for body in [
            br#"{"data":null}"#.as_slice(),
            br#"{"data":{}}"#,
            br#"{}"#,
            b"not json",
        ] {
            assert!(
                matches!(
                    parse_pki_sign(body),
                    Err(VaultError::VaultBody { op: "PKI sign", .. })
                ),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_malformed_pki_mount_or_role_is_refused_before_any_request() {
        assert_eq!(
            pki_sign_path("pki-int", "maknae").unwrap(),
            "pki-int/sign/maknae"
        );
        assert_eq!(
            pki_sign_path("a/pki", "maknae").unwrap(),
            "a/pki/sign/maknae"
        );
        for (mount, role) in [
            ("../x", "r"),
            ("pki", "a/b"),
            ("pki", ".."),
            ("pki", ""),
            ("", "r"),
        ] {
            assert!(
                matches!(pki_sign_path(mount, role), Err(VaultError::InvalidMount(_))),
                "{mount:?} {role:?}"
            );
        }
    }
}
