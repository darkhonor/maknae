//! A CA outside Maknae for tests: a classical issuer that signs as the site's Vault does.
#![cfg(test)]

use crate::issuer::{Clock, KernelIssuer, Leaves, OutsideCa};
use maknae_crypto::rcgen::{self, KeyPair};
use maknae_vault::standing::BoxFuture;
use maknae_vault::{ControlTrust, VaultError};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the CA does with the next request; once none is queued it signs.
pub(crate) enum Answer {
    Signs,
    /// Signs, with this serial.
    Serial(Vec<u8>),
    /// Signs another key.
    OtherKey,
    /// Signs for another name.
    OtherName,
    /// Signs a leaf that ends this many seconds after its lifetime.
    EndsLate(u64),
    /// The clock moves this many seconds while it signs.
    Takes(u64),
    /// Answers as an unreachable Vault does.
    Away,
    /// Says it has the request, then answers once released.
    Waits(Arc<Gate>),
}

pub(crate) struct TestCa {
    params: rcgen::CertificateParams,
    key: KeyPair,
    der: Vec<u8>,
    pub(crate) now: Arc<AtomicU64>,
    answers: Mutex<VecDeque<Answer>>,
    pub(crate) asked: AtomicUsize,
}

#[derive(Default)]
pub(crate) struct Gate {
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}

pub(crate) const NAME: &str = "vault https://vault.test:8200/pki-int";

struct Raw<'a>(&'a [u8]);

impl rcgen::PublicKeyData for Raw<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

impl TestCa {
    /// A CA whose clock reads `now`.
    pub(crate) fn at(now: u64) -> Arc<Self> {
        maknae_crypto::init().unwrap();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "vault issuing ca");
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2200, 1, 1);
        let der = params.self_signed(&key).unwrap().der().to_vec();
        Arc::new(Self {
            params,
            key,
            der,
            now: Arc::new(AtomicU64::new(now)),
            answers: Mutex::default(),
            asked: AtomicUsize::new(0),
        })
    }

    pub(crate) fn then(&self, answer: Answer) {
        self.answers.lock().unwrap().push_back(answer);
    }

    pub(crate) fn trust(&self) -> Arc<ControlTrust> {
        let outside = maknae_crypto::Internal {
            own_ca: false,
            ..maknae_crypto::Internal::default()
        };
        let pin = maknae_vault::CaBundle {
            int_der: self.der.clone(),
        };
        ControlTrust::from_pin(&pin, maknae_vault::Crl::none(), outside).unwrap()
    }

    pub(crate) fn clock(&self) -> Clock {
        let now = Arc::clone(&self.now);
        Box::new(move || now.load(Ordering::SeqCst))
    }

    /// The kernel's issuer, signing through `self` and reading `self`'s clock.
    pub(crate) fn issuer(self: &Arc<Self>, deployment_id: &str) -> Arc<KernelIssuer> {
        self.issuer_over(deployment_id, Arc::default())
    }

    pub(crate) fn issuer_over(
        self: &Arc<Self>,
        deployment_id: &str,
        held: Arc<Leaves>,
    ) -> Arc<KernelIssuer> {
        KernelIssuer::outside_at(
            Arc::clone(self) as Arc<dyn OutsideCa>,
            self.trust(),
            deployment_id,
            held,
            self.clock(),
        )
    }

    fn leaf(&self, csr_der: &[u8], san: &str, lifetime: Duration, answer: &Answer) -> Vec<u8> {
        let now = self.now.load(Ordering::SeqCst);
        let asked = maknae_crypto::ca::csr_public_key(csr_der).unwrap();
        let other = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let key = match answer {
            Answer::OtherKey => other.public_key_raw().to_vec(),
            _ => asked,
        };
        let name = match answer {
            Answer::OtherName => format!("{san}-other"),
            _ => san.to_string(),
        };
        let late = match answer {
            Answer::EndsLate(by) => *by,
            _ => 0,
        };
        let n = self.asked.load(Ordering::SeqCst);
        let serial = match answer {
            Answer::Serial(serial) => serial.clone(),
            _ => [&[0x3c; 12][..], &u64::try_from(n).unwrap().to_be_bytes()].concat(),
        };
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.subject_alt_names = vec![rcgen::SanType::URI(name.as_str().try_into().unwrap())];
        p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        p.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now - 60);
        p.not_after =
            rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now + lifetime.as_secs() + late);
        p.signed_by(
            &Raw(&key),
            &rcgen::Issuer::from_params(&self.params, &self.key),
        )
        .unwrap()
        .der()
        .to_vec()
    }
}

impl OutsideCa for TestCa {
    fn sign<'a>(
        &'a self,
        csr_der: &'a [u8],
        san: &'a str,
        lifetime: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, VaultError>> {
        Box::pin(async move {
            let answer = self.answers.lock().unwrap().pop_front();
            let answer = answer.unwrap_or(Answer::Signs);
            tokio::task::yield_now().await;
            match &answer {
                Answer::Away => {
                    self.asked.fetch_add(1, Ordering::SeqCst);
                    return Err(VaultError::VaultTransport {
                        op: "PKI sign",
                        detail: "connection refused".into(),
                    });
                }
                Answer::Waits(gate) => {
                    gate.entered.notify_one();
                    gate.release.notified().await;
                }
                Answer::Takes(secs) => {
                    self.now.fetch_add(*secs, Ordering::SeqCst);
                }
                _ => {}
            }
            let leaf = self.leaf(csr_der, san, lifetime, &answer);
            self.asked.fetch_add(1, Ordering::SeqCst);
            Ok(leaf)
        })
    }

    fn name(&self) -> String {
        NAME.to_string()
    }
}

/// A request for an ML-DSA-87 key: its CSR, and the key.
pub(crate) fn request() -> (Vec<u8>, Vec<u8>) {
    use maknae_crypto::rustls::pki_types::pem::PemObject;
    use maknae_crypto::rustls::pki_types::CertificateSigningRequestDer;
    maknae_crypto::init().unwrap();
    let (_, pem) = maknae_vault::generate_plane_csr(
        &maknae_vault::PlaneSubject::Fixed(maknae_vault::Plane::Egress),
        "elsewhere",
        maknae_crypto::plane_key::PlaneKey::MlDsa87,
    )
    .unwrap();
    let csr = CertificateSigningRequestDer::from_pem_slice(pem.as_bytes())
        .unwrap()
        .as_ref()
        .to_vec();
    let key = maknae_crypto::ca::csr_public_key(&csr).unwrap();
    (csr, key)
}
