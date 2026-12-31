//! The CA's certificate revocation list, one per process, shared by every trust it is attached to.
use crate::VaultError;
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
        &maknae_crypto::control_policy()?.tls,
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
}
