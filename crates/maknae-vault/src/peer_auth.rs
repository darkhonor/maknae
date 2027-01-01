use crate::agent_enroll::AgentId;
use crate::plane::{Audience, Plane};
use crate::verify::{
    leaf_not_after, leaf_serial, verify_san, verify_uri_san, VerifiedSan, VerifyError,
};
use crate::Crl;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rustls::pki_types::CertificateDer;
use maknae_crypto::tls::{PeerIdentity, PeerLeaf};
use std::sync::Arc;
use std::time::SystemTime;

pub(crate) const PLANE_URI_SAN_PREFIX: &str = "plane URI-SAN";
pub(crate) const PLANE_LEAF_KEY_PREFIX: &str = "plane leaf key";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanRule {
    Exact(String),
    Agent { trust_domain: String },
}

impl SanRule {
    pub fn for_plane(plane: Plane, trust_domain: &str) -> Self {
        SanRule::Exact(plane.uri_san(trust_domain))
    }

    pub fn for_subject(subject: &crate::PlaneSubject, trust_domain: &str) -> Self {
        SanRule::Exact(subject.san(trust_domain))
    }
}

#[derive(Debug)]
pub(crate) struct SanIdentity {
    pub(crate) rule: SanRule,
    pub(crate) crl: Arc<Crl>,
}

impl PeerIdentity for SanIdentity {
    fn check(&self, leaf: &PeerLeaf<'_>) -> Result<(), maknae_crypto::rustls::Error> {
        leaf_key_holds(leaf.der())?;
        unlisted(&self.crl, leaf.der())?;
        identity_holds(&self.rule, leaf.der(), leaf.uri_names())
    }
}

fn unlisted(crl: &Crl, der: &[u8]) -> Result<(), maknae_crypto::rustls::Error> {
    use maknae_crypto::rustls::{CertificateError, Error};
    match leaf_serial(der) {
        Ok(serial) if crl.lists(&serial) => {
            Err(Error::InvalidCertificate(CertificateError::Revoked))
        }
        Ok(_) => Ok(()),
        Err(_) => Err(Error::InvalidCertificate(CertificateError::BadEncoding)),
    }
}

fn leaf_key_holds(der: &[u8]) -> Result<(), maknae_crypto::rustls::Error> {
    let refuse = |why: String| {
        maknae_crypto::rustls::Error::General(format!("{PLANE_LEAF_KEY_PREFIX}: {why}"))
    };
    let cert = crate::verify::whole_certificate(der)
        .ok_or_else(|| refuse("the leaf is not one X.509 certificate".into()))?;
    let spki = &cert.tbs_certificate.subject_pki;
    match crate::csr::spki_is(spki, PlaneKey::MlDsa87) {
        true => Ok(()),
        false => Err(refuse(format!(
            "the leaf's key is {}; Maknae's components accept only ml-dsa-87",
            crate::csr::spki_name(spki)
        ))),
    }
}

fn identity_holds(
    rule: &SanRule,
    der: &[u8],
    webpki_uris: Result<Vec<&str>, maknae_crypto::rustls::Error>,
) -> Result<(), maknae_crypto::rustls::Error> {
    let refuse = |why: String| {
        maknae_crypto::rustls::Error::General(format!("{PLANE_URI_SAN_PREFIX}: {why}"))
    };
    let accepted = verify_uri_san(der, rule).map_err(|e| refuse(format!("{e:?}")))?;
    let names = webpki_uris.map_err(|e| refuse(e.to_string()))?;
    match names.as_slice() {
        [one] if *one == accepted => Ok(()),
        _ => Err(refuse(format!(
            "parsers disagree: {accepted:?} against {names:?}"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAuth {
    Certless,
    PlaneLeaf { accept: SanRule },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelPeer {
    Certless,
    Certified {
        san: String,
        serial: Vec<u8>,
    },
    Agent {
        san: String,
        agent: AgentId,
        not_after: SystemTime,
        serial: Vec<u8>,
    },
}

/// What a plane leaf's SAN says its holder is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    Kernel,
    Agent(AgentId),
    Helper(AgentId),
    Runner(Audience),
    Egress,
    Proxy,
}

impl Role {
    pub fn of(peer: &ChannelPeer) -> Option<Role> {
        match peer {
            ChannelPeer::Certless => None,
            ChannelPeer::Agent { agent, .. } => Some(Role::Agent(agent.clone())),
            ChannelPeer::Certified { san, .. } => Role::from_san(san),
        }
    }

    fn from_san(san: &str) -> Option<Role> {
        let rest = san.strip_prefix("spiffe://")?;
        let (trust_domain, segment) = rest.split_once("/plane/")?;
        if trust_domain.is_empty() || trust_domain.contains('/') {
            return None;
        }
        match segment {
            "kernel" => Some(Role::Kernel),
            "egress" => Some(Role::Egress),
            "proxy" => Some(Role::Proxy),
            "runner/people" => Some(Role::Runner(Audience::People)),
            "runner/agents" => Some(Role::Runner(Audience::Agents)),
            other => {
                let (kind, id) = other.split_once('/')?;
                let agent = AgentId::parse(id).ok()?;
                match kind {
                    "agent" => Some(Role::Agent(agent)),
                    "helper" => Some(Role::Helper(agent)),
                    _ => None,
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PeerAuthRefusal {
    UnexpectedClientCert,
    NoClientCert,
    San(VerifyError),
}

pub(crate) fn decide(
    auth: &PeerAuth,
    peer_certs: Option<&[CertificateDer<'_>]>,
) -> Result<ChannelPeer, PeerAuthRefusal> {
    let leaf = peer_certs.and_then(<[_]>::first);
    match (auth, leaf) {
        (PeerAuth::Certless, None) => Ok(ChannelPeer::Certless),
        (PeerAuth::Certless, Some(_)) => Err(PeerAuthRefusal::UnexpectedClientCert),
        (PeerAuth::PlaneLeaf { .. }, None) => Err(PeerAuthRefusal::NoClientCert),
        (PeerAuth::PlaneLeaf { accept }, Some(leaf)) => {
            let verified = verify_san(leaf.as_ref(), accept).map_err(PeerAuthRefusal::San)?;
            let serial = leaf_serial(leaf.as_ref()).map_err(PeerAuthRefusal::San)?;
            match verified {
                VerifiedSan::Plane(san) => Ok(ChannelPeer::Certified { san, serial }),
                VerifiedSan::Agent { san, agent } => {
                    let not_after = leaf_not_after(leaf.as_ref()).map_err(PeerAuthRefusal::San)?;
                    Ok(ChannelPeer::Agent {
                        san,
                        agent,
                        not_after,
                        serial,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::serial;
    use maknae_crypto::rcgen;

    fn certified(san: &str, der: &[u8]) -> ChannelPeer {
        ChannelPeer::Certified {
            san: san.to_string(),
            serial: serial(der),
        }
    }

    fn leaf(sans: Vec<rcgen::SanType>) -> CertificateDer<'static> {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.subject_alt_names = sans;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        params.self_signed(&key).unwrap().der().clone()
    }

    fn uri(u: &str) -> rcgen::SanType {
        rcgen::SanType::URI(u.try_into().unwrap())
    }

    const EGRESS: &str = "spiffe://d/plane/egress";

    fn plane_leaf() -> PeerAuth {
        PeerAuth::PlaneLeaf {
            accept: SanRule::for_plane(Plane::Egress, "d"),
        }
    }

    #[test]
    fn the_identity_holds_only_when_both_parsers_name_the_accepted_san() {
        let good = leaf(vec![uri(EGRESS)]);
        let rule = SanRule::Exact(EGRESS.to_string());
        let bad_encoding = || Err(maknae_crypto::rustls::CertificateError::BadEncoding.into());

        assert_eq!(identity_holds(&rule, &good, Ok(vec![EGRESS])), Ok(()));
        let refusals = [
            identity_holds(
                &rule,
                &leaf(vec![uri("spiffe://d/plane/kernel")]),
                Ok(vec![EGRESS]),
            ),
            identity_holds(&rule, &good, bad_encoding()),
            identity_holds(&rule, &good, Ok(vec![])),
            identity_holds(&rule, &good, Ok(vec![EGRESS, EGRESS])),
            identity_holds(&rule, &good, Ok(vec!["spiffe://d/plane/kernel"])),
        ];
        for refusal in refusals {
            match refusal {
                Err(maknae_crypto::rustls::Error::General(msg)) => {
                    assert!(msg.starts_with(PLANE_URI_SAN_PREFIX), "{msg}");
                }
                other => panic!("expected a {PLANE_URI_SAN_PREFIX} refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_listed_leaf_or_one_with_no_serial_is_refused_and_another_passes() {
        use maknae_crypto::rustls::{CertificateError, Error};
        let serialled = |serial: &[u8]| {
            let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
            params.serial_number = Some(rcgen::SerialNumber::from_slice(serial));
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            params.self_signed(&key).unwrap().der().to_vec()
        };
        let crl = Crl::none();
        crl.install(&crate::encode_list([&[0xc3, 0x01][..]]))
            .unwrap();
        assert_eq!(
            unlisted(&crl, &serialled(&[0xc3, 0x01])),
            Err(Error::InvalidCertificate(CertificateError::Revoked))
        );
        assert_eq!(unlisted(&crl, &serialled(&[0x43, 0x01])), Ok(()));
        assert_eq!(
            unlisted(&crl, &serialled(&[0x00])),
            Err(Error::InvalidCertificate(CertificateError::BadEncoding))
        );
    }

    #[test]
    fn decide_follows_the_class() {
        let good = leaf(vec![uri(EGRESS)]);
        let wrong_scheme = leaf(vec![uri("maknae://d/plane/egress")]);
        let extra = leaf(vec![
            uri(EGRESS),
            rcgen::SanType::DnsName("evil.example".try_into().unwrap()),
        ]);

        assert_eq!(decide(&PeerAuth::Certless, None), Ok(ChannelPeer::Certless));
        assert_eq!(
            decide(&PeerAuth::Certless, Some(std::slice::from_ref(&good))),
            Err(PeerAuthRefusal::UnexpectedClientCert)
        );
        assert_eq!(
            decide(&plane_leaf(), None),
            Err(PeerAuthRefusal::NoClientCert)
        );
        assert_eq!(
            decide(&plane_leaf(), Some(std::slice::from_ref(&good))),
            Ok(certified(EGRESS, &good))
        );
        assert!(matches!(
            decide(&plane_leaf(), Some(&[wrong_scheme])),
            Err(PeerAuthRefusal::San(VerifyError::WrongSan { .. }))
        ));
        assert_eq!(
            decide(&plane_leaf(), Some(&[extra])),
            Err(PeerAuthRefusal::San(VerifyError::ExtraSans))
        );
    }

    #[test]
    fn decide_reads_only_the_first_certificate_and_an_empty_chain_is_no_cert() {
        let good = leaf(vec![uri(EGRESS)]);
        let kernel = leaf(vec![uri("spiffe://d/plane/kernel")]);

        assert_eq!(
            decide(&PeerAuth::Certless, Some(&[])),
            Ok(ChannelPeer::Certless)
        );
        assert_eq!(
            decide(&plane_leaf(), Some(&[])),
            Err(PeerAuthRefusal::NoClientCert)
        );
        assert_eq!(
            decide(&plane_leaf(), Some(&[good.clone(), kernel.clone()])),
            Ok(certified(EGRESS, &good))
        );
        assert!(matches!(
            decide(&plane_leaf(), Some(&[kernel, good])),
            Err(PeerAuthRefusal::San(VerifyError::WrongSan { .. }))
        ));
    }

    #[test]
    fn an_agent_leaf_decides_to_an_agent_peer() {
        let san = "spiffe://d/plane/agent/hobi";
        let rule = PeerAuth::PlaneLeaf {
            accept: SanRule::Agent {
                trust_domain: "d".to_string(),
            },
        };
        let der = leaf(vec![uri(san)]);
        let want = crate::leaf_not_after(&der).unwrap();
        assert_eq!(
            decide(&rule, Some(std::slice::from_ref(&der))),
            Ok(ChannelPeer::Agent {
                san: san.to_string(),
                agent: AgentId::parse("hobi").unwrap(),
                not_after: want,
                serial: serial(&der),
            })
        );
        assert!(matches!(
            decide(&rule, Some(&[leaf(vec![uri(EGRESS)])])),
            Err(PeerAuthRefusal::San(VerifyError::WrongSan { .. }))
        ));
    }

    #[test]
    fn a_plane_rule_names_that_plane_in_the_trust_domain() {
        assert_eq!(
            SanRule::for_plane(Plane::Egress, "d"),
            SanRule::Exact(EGRESS.to_string())
        );
        assert_eq!(
            SanRule::for_plane(Plane::Kernel, "example.org"),
            SanRule::Exact("spiffe://example.org/plane/kernel".to_string())
        );
    }

    fn agent_rule() -> PeerAuth {
        PeerAuth::PlaneLeaf {
            accept: SanRule::Agent {
                trust_domain: "d".to_string(),
            },
        }
    }

    #[test]
    fn an_agent_san_is_never_a_helper() {
        let agent = leaf(vec![uri("spiffe://d/plane/agent/hobi")]);
        let helper = leaf(vec![uri("spiffe://d/plane/helper/hobi")]);
        assert!(matches!(
            decide(&agent_rule(), Some(&[helper])),
            Err(PeerAuthRefusal::San(VerifyError::WrongSan { .. }))
        ));
        assert!(matches!(
            decide(&agent_rule(), Some(&[agent])),
            Ok(ChannelPeer::Agent { .. })
        ));
    }

    #[test]
    fn a_runner_san_for_people_never_matches_agents() {
        let people = Plane::Runner(crate::Audience::People);
        let agents = Plane::Runner(crate::Audience::Agents);
        let rule = |p| PeerAuth::PlaneLeaf {
            accept: SanRule::for_plane(p, "d"),
        };
        let people_leaf = leaf(vec![uri("spiffe://d/plane/runner/people")]);
        let agents_leaf = leaf(vec![uri("spiffe://d/plane/runner/agents")]);
        assert_eq!(
            decide(&rule(people), Some(std::slice::from_ref(&people_leaf))),
            Ok(certified("spiffe://d/plane/runner/people", &people_leaf))
        );
        assert!(decide(&rule(people), Some(std::slice::from_ref(&agents_leaf))).is_err());
        assert!(decide(&rule(agents), Some(std::slice::from_ref(&people_leaf))).is_err());
        assert!(decide(&rule(Plane::Egress), Some(&[people_leaf])).is_err());
    }

    #[test]
    fn a_proxy_san_is_never_egress() {
        let rule = |p| PeerAuth::PlaneLeaf {
            accept: SanRule::for_plane(p, "d"),
        };
        let proxy = leaf(vec![uri("spiffe://d/plane/proxy")]);
        let egress = leaf(vec![uri("spiffe://d/plane/egress")]);
        assert_eq!(
            decide(&rule(Plane::Proxy), Some(std::slice::from_ref(&proxy))),
            Ok(certified("spiffe://d/plane/proxy", &proxy))
        );
        assert!(decide(&rule(Plane::Egress), Some(std::slice::from_ref(&proxy))).is_err());
        assert!(decide(&rule(Plane::Proxy), Some(&[egress])).is_err());
        let as_role = |san: &str| {
            Role::of(&ChannelPeer::Certified {
                san: san.to_string(),
                serial: vec![],
            })
        };
        assert_eq!(as_role("spiffe://d/plane/proxy"), Some(Role::Proxy));
        assert_ne!(as_role("spiffe://d/plane/proxy"), Some(Role::Egress));
        assert_ne!(as_role("spiffe://d/plane/egress"), Some(Role::Proxy));
    }

    #[test]
    fn a_plane_cli_name_is_no_longer_a_role() {
        let peer = ChannelPeer::Certified {
            san: "spiffe://d/plane/cli".into(),
            serial: vec![],
        };
        assert_eq!(Role::of(&peer), None);
    }

    #[test]
    fn role_of_maps_every_channel_peer() {
        let hobi = AgentId::parse("hobi").unwrap();
        let at = SystemTime::UNIX_EPOCH;
        let certified = |s: &str| ChannelPeer::Certified {
            san: s.to_string(),
            serial: vec![],
        };
        for (peer, want) in [
            (ChannelPeer::Certless, None),
            (certified("spiffe://d/plane/kernel"), Some(Role::Kernel)),
            (certified("spiffe://d/plane/cli"), None),
            (certified("spiffe://d/plane/egress"), Some(Role::Egress)),
            (certified("spiffe://d/plane/proxy"), Some(Role::Proxy)),
            (certified("spiffe://d/plane/proxy/x"), None),
            (
                certified("spiffe://d/plane/runner/people"),
                Some(Role::Runner(crate::Audience::People)),
            ),
            (
                certified("spiffe://d/plane/runner/agents"),
                Some(Role::Runner(crate::Audience::Agents)),
            ),
            (
                certified("spiffe://d/plane/agent/hobi"),
                Some(Role::Agent(hobi.clone())),
            ),
            (
                certified("spiffe://d/plane/helper/hobi"),
                Some(Role::Helper(hobi.clone())),
            ),
            (certified("spiffe://d/plane/agent/Bad"), None),
            (certified("spiffe://d/plane/other/hobi"), None),
            (certified("spiffe://d/plane/runner"), None),
            (certified("spiffe://d/plane/runner/other"), None),
            (certified("spiffe://d/plane/kernel/x"), None),
            (certified("spiffe://d/plane/"), None),
            (certified("spiffe:///plane/kernel"), None),
            (certified("https://d/plane/kernel"), None),
            (certified("spiffe://d/other/kernel"), None),
            (
                ChannelPeer::Agent {
                    san: "spiffe://d/plane/agent/hobi".into(),
                    agent: hobi.clone(),
                    not_after: at,
                    serial: vec![],
                },
                Some(Role::Agent(hobi.clone())),
            ),
        ] {
            assert_eq!(Role::of(&peer), want, "{peer:?}");
        }
    }
}
