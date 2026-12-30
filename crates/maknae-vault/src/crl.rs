//! The CA's certificate revocation list, one per process, shared by every trust it is attached to.
use crate::{CaBundle, PlaneIdentity, VaultError};
use arc_swap::ArcSwapOption;
use maknae_crypto::rustls::pki_types::{CertificateRevocationListDer, Der, TrustAnchor};
use maknae_crypto::rustls::RootCertStore;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::watch;
use x509_parser::prelude::FromDer;
use x509_parser::revocation_list::CertificateRevocationList;

pub const CRL_MAX_BYTES: usize = 5 * 1024 * 1024;

struct Listed {
    der: Arc<[u8]>,
    serials: BTreeSet<Box<[u8]>>,
}

pub struct Crl {
    list: ArcSwapOption<Listed>,
    changed: watch::Sender<u64>,
}

impl std::fmt::Debug for Crl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crl")
            .field("listed", &self.entries())
            .finish()
    }
}

fn refused(why: &str) -> VaultError {
    VaultError::Crypto(format!("the CRL was refused: {why}"))
}

fn serials_of(der: &[u8]) -> Result<BTreeSet<Box<[u8]>>, VaultError> {
    let (_, crl) = CertificateRevocationList::from_der(der).map_err(|_| refused("not a CRL"))?;
    Ok(crl
        .iter_revoked_certificates()
        .map(|revoked| revoked.raw_serial().into())
        .collect())
}

fn webpki_parses(der: &[u8]) -> Result<(), VaultError> {
    // webpki parses a CRL only while building a verifier; this anchor is never consulted.
    let unused = RootCertStore {
        roots: vec![TrustAnchor {
            subject: Der::from_slice(&[]),
            subject_public_key_info: Der::from_slice(&[]),
            name_constraints: None,
        }],
    };
    maknae_crypto::tls::client_cert_verifier_builder(
        Arc::new(unused),
        &maknae_crypto::policy()?.tls,
    )?
    .with_crls([CertificateRevocationListDer::from(der.to_vec())])
    .build()
    .map(drop)
    .map_err(|e| refused(&e.to_string()))
}

impl Crl {
    pub fn none() -> Arc<Self> {
        Arc::new(Self {
            list: ArcSwapOption::empty(),
            changed: watch::Sender::new(0),
        })
    }

    /// Replaces the list with `der`, a complete CRL. A refusal keeps the list as it was.
    /// Its signature is not checked here: the caller vouches for the list's issuer.
    pub fn install(&self, der: &[u8]) -> Result<(), VaultError> {
        if der.len() > CRL_MAX_BYTES {
            return Err(refused("over its size cap"));
        }
        let serials = serials_of(der)?;
        webpki_parses(der)?;
        if self.der().is_some_and(|held| *held == *der) {
            return Ok(());
        }
        self.list.store(Some(Arc::new(Listed {
            der: der.into(),
            serials,
        })));
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
        Ok(())
    }

    pub fn lists(&self, serial: &[u8]) -> bool {
        self.list
            .load()
            .as_ref()
            .is_some_and(|listed| listed.serials.contains(serial))
    }

    pub fn changed(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// How many leaves the list held names, if one is held.
    pub fn entries(&self) -> Option<usize> {
        self.list.load().as_ref().map(|listed| listed.serials.len())
    }

    pub fn der(&self) -> Option<Arc<[u8]>> {
        self.list
            .load()
            .as_ref()
            .map(|listed| Arc::clone(&listed.der))
    }
}

/// How a list [`vouch`] accepted stands to the kernel's own leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vouched {
    Clear,
    /// The only refusal was that the list names the kernel's leaf.
    KernelLeafListed,
}

/// Refuses `der` unless `pin`'s issuer may sign lists and the kernel's leaf `kernel` verifies
/// through it anchored on that issuer, or is refused only as revoked.
pub fn vouch(
    der: &[u8],
    pin: &CaBundle,
    kernel: &PlaneIdentity,
    trust_domain: &str,
) -> Result<Vouched, VaultError> {
    use maknae_crypto::rustls::client::danger::ServerCertVerifier;
    use maknae_crypto::rustls::pki_types::{ServerName, UnixTime};
    use maknae_crypto::rustls::{CertificateError, Error};
    if !may_sign_lists(&pin.int_der) {
        return Err(refused(
            "the issuer's key usage does not admit list signing",
        ));
    }
    let candidate = Crl::none();
    candidate.install(der)?;
    let rule = crate::SanRule::for_plane(crate::Plane::Kernel, trust_domain);
    let trust = crate::ControlTrust::from_pin(pin, candidate)?;
    let chain = crate::tls::pem_chain_to_der(kernel)?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or(VaultError::Pem("the kernel's identity has no leaf"))?;
    let name = ServerName::try_from("maknae.invalid").map_err(|e| refused(&e.to_string()))?;
    match crate::tls::control_server_verifier(&trust, rule)?.verify_server_cert(
        leaf,
        intermediates,
        &name,
        &[],
        UnixTime::now(),
    ) {
        Ok(_) => Ok(Vouched::Clear),
        Err(Error::InvalidCertificate(CertificateError::Revoked)) => Ok(Vouched::KernelLeafListed),
        Err(e) => Err(refused(&format!("the kernel's leaf does not verify: {e}"))),
    }
}

/// webpki checks a list issuer's key usage only on a certificate in the path, never on the
/// anchor, so it is checked here.
fn may_sign_lists(issuer_der: &[u8]) -> bool {
    use x509_parser::certificate::X509Certificate;
    let Ok((_, cert)) = X509Certificate::from_der(issuer_der) else {
        return false;
    };
    cert.key_usage()
        .is_ok_and(|usage| usage.is_none_or(|usage| usage.value.crl_sign()))
}

#[derive(Debug)]
struct Gathering {
    next: u32,
    bytes: Vec<u8>,
}

/// A list arriving in parts on one session.
#[derive(Debug, Default)]
pub struct CrlParts(Option<Gathering>);

impl CrlParts {
    /// Part 0 starts a list. A part out of order, or one that takes the list past
    /// [`CRL_MAX_BYTES`], drops what was gathered. The last part returns the whole list.
    pub fn push(&mut self, index: u32, last: bool, bytes: &[u8]) -> Option<Vec<u8>> {
        if index == 0 {
            self.0 = Some(Gathering {
                next: 0,
                bytes: Vec::new(),
            });
        }
        let mut gathering = self.0.take()?;
        if gathering.next != index || gathering.bytes.len() + bytes.len() > CRL_MAX_BYTES {
            return None;
        }
        gathering.bytes.extend_from_slice(bytes);
        if last {
            return Some(gathering.bytes);
        }
        gathering.next = index.wrapping_add(1);
        self.0 = Some(gathering);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::TestCa;
    use maknae_crypto::plane_key::PlaneKey;

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match body.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n <= 0xff => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(body);
        out
    }

    fn delta_crl() -> Vec<u8> {
        let ecdsa_sha384 = tlv(
            0x30,
            &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]),
        );
        let common_name = [tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"int")].concat();
        let issuer = tlv(0x30, &tlv(0x31, &tlv(0x30, &common_name)));
        let delta_indicator = [
            tlv(0x06, &[0x55, 0x1d, 0x1b]),
            tlv(0x01, &[0xff]),
            tlv(0x04, &tlv(0x02, &[0x01])),
        ]
        .concat();
        let extensions = tlv(0xa0, &tlv(0x30, &tlv(0x30, &delta_indicator)));
        let tbs = [
            tlv(0x02, &[0x01]),
            ecdsa_sha384.clone(),
            issuer,
            tlv(0x17, b"250101000000Z"),
            tlv(0x17, b"350101000000Z"),
            extensions,
        ]
        .concat();
        tlv(
            0x30,
            &[tlv(0x30, &tbs), ecdsa_sha384, tlv(0x03, &[0x00, 0x01])].concat(),
        )
    }

    fn installed(serial: &[u8]) -> (Arc<Crl>, Vec<u8>) {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let der = ca.crl(&[serial]);
        let crl = Crl::none();
        crl.install(&der).unwrap();
        (crl, der)
    }

    #[test]
    fn a_crl_that_does_not_parse_or_is_over_its_cap_or_is_a_delta_keeps_the_previous_list() {
        let listed = [0x11; 20];
        let (crl, der) = installed(&listed);
        let mut changed = crl.changed();
        assert!(crl.lists(&listed));
        assert!(!crl.lists(&[0x22; 20]));
        assert!(!crl.lists(&listed[..19]));
        assert_eq!(crl.der().as_deref(), Some(der.as_slice()));
        assert_eq!(format!("{crl:?}"), "Crl { listed: Some(1) }");

        let delta = delta_crl();
        assert!(
            CertificateRevocationList::from_der(&delta).is_ok(),
            "x509-parser reads the delta, so only webpki refuses it"
        );
        let refusals = [
            (vec![0x30, 0x03, 0x02, 0x01, 0x00], "not a CRL"),
            (vec![0; CRL_MAX_BYTES], "not a CRL"),
            (vec![0; CRL_MAX_BYTES + 1], "over its size cap"),
            (delta, "UnsupportedDeltaCrl"),
        ];
        for (bytes, why) in refusals {
            let e = crl.install(&bytes).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
            assert!(crl.lists(&listed));
            assert_eq!(crl.der().as_deref(), Some(der.as_slice()));
        }
        assert!(
            !changed.has_changed().unwrap(),
            "a refused list changes nothing"
        );
        crl.install(&der).unwrap();
        assert!(
            !changed.has_changed().unwrap(),
            "the same list again is no change"
        );

        let next = TestCa::new(PlaneKey::MlDsa87).crl(&[&[0x22; 20]]);
        crl.install(&next).unwrap();
        assert!(changed.has_changed().unwrap());
        assert_eq!(*changed.borrow_and_update(), 2);
        assert!(!crl.lists(&listed));
        assert!(crl.lists(&[0x22; 20]));
        assert_eq!(crl.der().as_deref(), Some(next.as_slice()));
    }

    #[test]
    fn with_none_installed_nothing_is_listed() {
        let crl = Crl::none();
        assert!(!crl.lists(&[]));
        assert!(!crl.lists(&[0x11; 20]));
        assert_eq!(crl.der(), None);
        assert_eq!(*crl.changed().borrow(), 0);
        assert_eq!(format!("{crl:?}"), "Crl { listed: None }");
    }

    #[test]
    fn parts_in_order_give_the_list_and_a_gap_a_restart_or_an_overrun_gives_none() {
        let mut parts = CrlParts::default();
        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(1, false, b"cd"), None);
        assert_eq!(parts.push(2, true, b"e"), Some(b"abcde".to_vec()));
        assert_eq!(
            parts.push(3, true, b"f"),
            None,
            "a finished list takes no more"
        );
        assert_eq!(parts.push(0, true, b"one"), Some(b"one".to_vec()));

        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(2, true, b"cd"), None, "a gap drops the list");
        assert_eq!(
            parts.push(1, true, b"cd"),
            None,
            "and nothing after it is taken"
        );

        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(1, false, b"ab"), None);
        assert_eq!(parts.push(1, true, b"cd"), None, "a repeated part is a gap");

        assert_eq!(parts.push(0, false, b"first"), None);
        assert_eq!(parts.push(0, false, b"sec"), None);
        assert_eq!(parts.push(1, true, b"ond"), Some(b"second".to_vec()));

        let half = vec![7; CRL_MAX_BYTES / 2];
        assert_eq!(parts.push(0, false, &half), None);
        assert_eq!(
            parts.push(1, true, &half),
            Some([half.clone(), half.clone()].concat()),
            "a list at the cap is whole"
        );
        assert_eq!(parts.push(0, false, &half), None);
        assert_eq!(parts.push(1, false, &half), None);
        assert_eq!(parts.push(2, true, &[7]), None, "one byte over drops it");
        assert_eq!(parts.push(3, true, &[]), None);
    }

    const K: PlaneKey = PlaneKey::MlDsa87;

    #[test]
    fn a_list_is_vouched_for_only_when_the_kernels_leaf_verifies_through_it() {
        maknae_crypto::init().unwrap();
        let root = TestCa::new(K);
        let int = root.intermediate("int", K.rcgen_algorithm());
        let pin = int.pin();
        let kernel = int.kernel(K, None);
        let own = crate::test_pki::identity_serial(&kernel);
        let check = |der: &[u8]| vouch(der, &pin, &kernel, crate::test_pki::TRUST_DOMAIN);
        check(&int.crl(&[])).unwrap();
        check(&int.crl(&[&[0x22; 20]])).unwrap();
        check(&int.crl(&[&own])).expect("a list naming the kernel's own leaf is the issuer's");
        let other = root.intermediate("other", K.rcgen_algorithm());
        let twin = root.intermediate("int", K.rcgen_algorithm());
        for (der, why) in [
            (
                other.crl(&[]),
                "another issuer's list leaves the leaf's status unknown",
            ),
            (
                twin.crl(&[]),
                "the issuer's name over another key is a bad signature",
            ),
            (
                twin.crl(&[&own]),
                "a bad signature, even naming the kernel's leaf",
            ),
            (root.crl(&[]), "the root's list is not its intermediate's"),
        ] {
            assert!(check(&der).is_err(), "{why}");
        }
    }

    #[test]
    fn a_list_that_names_the_kernels_own_leaf_is_vouched_for_as_naming_it() {
        maknae_crypto::init().unwrap();
        let root = TestCa::new(K);
        let int = root.intermediate("int", K.rcgen_algorithm());
        let pin = int.pin();
        let kernel = int.kernel(K, None);
        let own = crate::test_pki::identity_serial(&kernel);
        let check = |der: &[u8]| vouch(der, &pin, &kernel, crate::test_pki::TRUST_DOMAIN);
        for (listed, vouched) in [
            (vec![], Vouched::Clear),
            (vec![&[0x22u8; 20][..]], Vouched::Clear),
            (vec![&own[..]], Vouched::KernelLeafListed),
            (vec![&[0x22u8; 20][..], &own[..]], Vouched::KernelLeafListed),
        ] {
            assert_eq!(check(&int.crl(&listed)).unwrap(), vouched, "{listed:?}");
        }
    }

    #[test]
    fn a_list_from_an_intermediate_the_control_plane_does_not_anchor_is_refused() {
        maknae_crypto::init().unwrap();
        let root = TestCa::new(K);
        let pinned = root.intermediate("int", K.rcgen_algorithm());
        let rotated = root.intermediate("int", K.rcgen_algorithm());
        let kernel = rotated.kernel(K, None);
        let list = rotated.crl(&[]);
        let check = |pin: CaBundle| vouch(&list, &pin, &kernel, crate::test_pki::TRUST_DOMAIN);
        check(rotated.pin()).unwrap();
        assert!(check(pinned.pin()).is_err());
    }

    #[test]
    fn a_list_from_an_intermediate_without_crl_sign_is_refused() {
        maknae_crypto::init().unwrap();
        let root = TestCa::new(K);
        let int = root.intermediate("int", K.rcgen_algorithm());
        let unsigning = int.reissued_without_crl_sign(&root);
        let check = |issuer: &TestCa| {
            let kernel = issuer.kernel(K, None);
            vouch(
                &int.crl(&[]),
                &issuer.pin(),
                &kernel,
                crate::test_pki::TRUST_DOMAIN,
            )
        };
        check(&int).unwrap();
        assert!(check(&unsigning).is_err());
    }
}
