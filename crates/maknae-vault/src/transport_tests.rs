#![cfg(test)]

//! In-process negative suite (Stage 2, CI) for both channel classes: mutual TLS for machine
//! peers, server-authenticated TLS for the certless client. Unit-module so it can reach pub(crate)
//! config/verifier constructors. Uses tokio duplex (no socket/peer-creds — those are unit
//! tested in socket.rs and maknae-io's peercred.rs). rcgen mints a test CA + kernel/cli leaves. This is
//! ADR-0005's negative suite: happy path + each negative fails closed.
#![allow(clippy::disallowed_methods)]
use crate::test_pki::TestCa;
use crate::{CaBundle, ChannelPeer, ControlTrust, PeerAuth, Plane, SanRule, TrustBundle};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen;
use maknae_crypto::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;

fn certified(peer: &ChannelPeer) -> Option<&str> {
    match peer {
        ChannelPeer::Certified { san, .. } => Some(san),
        ChannelPeer::Certless | ChannelPeer::Agent { .. } => None,
    }
}

fn provider() {
    maknae_crypto::init().unwrap();
}

/// The CA keeps its `CertificateParams`, not its `Certificate`: rcgen 0.14 signs
/// against an `Issuer`, which is built from the issuing params + key.
/// (`Issuer::from_ca_cert_der` would recover one from DER, but it needs rcgen's
/// `x509-parser` feature, which this crate does not enable.)
struct Ca {
    der: Vec<u8>,
    kp: rcgen::KeyPair,
    params: rcgen::CertificateParams,
}
impl Ca {
    fn issuer(&self) -> rcgen::Issuer<'_, &rcgen::KeyPair> {
        rcgen::Issuer::from_params(&self.params, &self.kp)
    }
}
const MLDSA87: PlaneKey = PlaneKey::MlDsa87;

fn mk_ca() -> Ca {
    mk_ca_with(MLDSA87)
}
fn mk_ca_with(alg: PlaneKey) -> Ca {
    mk_ca_rcgen(alg.rcgen_algorithm())
}
fn mk_ca_rcgen(alg: &'static rcgen::SignatureAlgorithm) -> Ca {
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let kp = rcgen::KeyPair::generate_for(alg).unwrap();
    let cert = p.self_signed(&kp).unwrap();
    Ca {
        der: cert.der().to_vec(),
        kp,
        params: p,
    }
}

/// Returns (chain=[leaf, ca], leaf_key_der). `expired=true` → not_after in the past.
fn mk_leaf(ca: &Ca, uri: &str, expired: bool) -> (Vec<CertificateDer<'static>>, Vec<u8>) {
    mk_leaf_with(ca, uri, expired, MLDSA87)
}
fn mk_leaf_with(
    ca: &Ca,
    uri: &str,
    expired: bool,
    alg: PlaneKey,
) -> (Vec<CertificateDer<'static>>, Vec<u8>) {
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().unwrap())];
    if expired {
        p.not_before = rcgen::date_time_ymd(1999, 1, 1);
        p.not_after = rcgen::date_time_ymd(2000, 1, 1);
    }
    let kp = rcgen::KeyPair::generate_for(alg.rcgen_algorithm()).unwrap();
    let leaf = p.signed_by(&kp, &ca.issuer()).unwrap();
    (
        vec![
            CertificateDer::from(leaf.der().to_vec()),
            CertificateDer::from(ca.der.clone()),
        ],
        kp.serialize_der(),
    )
}

/// A leaf carrying the plane URI PLUS a rogue DNS SAN (defense-in-depth negative).
fn mk_leaf_extra_san(ca: &Ca, uri: &str) -> (Vec<CertificateDer<'static>>, Vec<u8>) {
    mk_leaf_extra_san_with(ca, uri, MLDSA87)
}
fn mk_leaf_extra_san_with(
    ca: &Ca,
    uri: &str,
    alg: PlaneKey,
) -> (Vec<CertificateDer<'static>>, Vec<u8>) {
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.subject_alt_names = vec![
        rcgen::SanType::URI(uri.try_into().unwrap()),
        rcgen::SanType::DnsName("evil.example".try_into().unwrap()),
    ];
    let kp = rcgen::KeyPair::generate_for(alg.rcgen_algorithm()).unwrap();
    let leaf = p.signed_by(&kp, &ca.issuer()).unwrap();
    (
        vec![
            CertificateDer::from(leaf.der().to_vec()),
            CertificateDer::from(ca.der.clone()),
        ],
        kp.serialize_der(),
    )
}

/// A real intermediate CA signed by `root` (for the root-only-anchor topology test).
fn mk_intermediate(root: &Ca) -> Ca {
    mk_intermediate_with(root, MLDSA87)
}
fn mk_intermediate_with(root: &Ca, alg: PlaneKey) -> Ca {
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let kp = rcgen::KeyPair::generate_for(alg.rcgen_algorithm()).unwrap();
    let cert = p.signed_by(&kp, &root.issuer()).unwrap();
    Ca {
        der: cert.der().to_vec(),
        kp,
        params: p,
    }
}

fn trust(ca: &CaBundle) -> Arc<TrustBundle> {
    TrustBundle::from_pins(&[ca], crate::Crl::none()).unwrap()
}

fn client_verifier(ca: &CaBundle, expect: Plane) -> Arc<maknae_crypto::tls::ClientVerifierHandle> {
    crate::tls::client_verifier(&trust(ca), SanRule::for_plane(expect, "d")).unwrap()
}

fn server_verifier(ca: &CaBundle, expect: Plane) -> Arc<maknae_crypto::tls::ServerVerifierHandle> {
    crate::tls::server_verifier(&trust(ca), SanRule::for_plane(expect, "d")).unwrap()
}

fn plane_leaf(expect: Plane) -> PeerAuth {
    PeerAuth::PlaneLeaf {
        accept: SanRule::for_plane(expect, "d"),
    }
}

fn resolver_for(
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
) -> Arc<crate::resolver::PlaneCertResolver> {
    let key = maknae_crypto::tls::load_private_key(
        &maknae_crypto::policy().unwrap().tls,
        PrivateKeyDer::Pkcs8(key.into()),
    )
    .unwrap();
    let resolver = Arc::new(crate::resolver::PlaneCertResolver::new_empty());
    resolver.slot().store(Some(Arc::new(
        maknae_crypto::rustls::sign::CertifiedKey::new(chain, key),
    )));
    resolver
}

fn server_cfg(
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    ca: &CaBundle,
    auth: &PeerAuth,
) -> Arc<maknae_crypto::rustls::ServerConfig> {
    crate::tls::server_config(&trust(ca), auth, resolver_for(chain, key)).unwrap()
}

fn client_cfg(
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    ca: &CaBundle,
    expect: Plane,
    with_cert: bool,
) -> Arc<maknae_crypto::rustls::ClientConfig> {
    let verifier = server_verifier(ca, expect);
    let auth = with_cert.then(|| (chain, PrivateKeyDer::Pkcs8(key.into())));
    Arc::new(crate::tls::plane_client_config(verifier, auth).unwrap())
}

const NO_CLIENT_CERT: &str = "peer sent no certificates";

async fn handshake(
    server: Arc<maknae_crypto::rustls::ServerConfig>,
    client: Arc<maknae_crypto::rustls::ClientConfig>,
) -> Result<(), String> {
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    let (c, s) = tokio::io::duplex(16 * 1024);
    let acceptor = TlsAcceptor::from(server);
    let connector = TlsConnector::from(client);
    let name = maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
    let srv = tokio::spawn(async move {
        acceptor
            .accept(s)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    // Hold the client stream alive until the server has finished the handshake — dropping
    // it the instant connect() returns would close the pipe before the server reads the
    // client's final (Finished + cert) flight, yielding a spurious "broken pipe".
    match connector.connect(name, c).await {
        Ok(stream) => {
            let srv_res = srv.await.unwrap();
            drop(stream);
            srv_res
        }
        Err(e) => {
            let _ = srv.await;
            Err(e.to_string())
        }
    }
}

fn cab(ca: &Ca) -> CaBundle {
    CaBundle {
        root_der: ca.der.clone(),
        int_der: ca.der.clone(),
    }
}

/// **THE SEAM.** Every other test in this file uses `tokio::io::duplex`, and the
/// descriptor adapters are unit-tested on a bare `socketpair` — so until this test
/// nothing exercised the assembled path: a real Unix socket, `FdSender` beneath the
/// TLS connector, `FdCollector` beneath the TLS acceptor, and rustls doing its
/// byte-stream work on top.
///
/// That gap is exactly where the failure this design exists to prevent would hide.
/// `SCM_RIGHTS` is ancillary data on the raw socket; rustls can neither see nor carry
/// it, and a plain `read(2)` DESTROYS it with no error whatsoever (measured: the frame
/// bytes arrive intact and the kernel closes the descriptor). Both halves passing in
/// isolation proves nothing about them meeting.
///
/// Arming happens AFTER the handshake, deliberately and necessarily: the handshake's
/// own writes would otherwise consume the descriptor before the request frame exists.
#[tokio::test]
async fn a_delegated_descriptor_survives_the_assembled_tls_path() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    let server = server_cfg(kchain, kkey, &cab(&ca), &PeerAuth::Certless);
    let client = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, true);

    // A REAL socket pair — a duplex pipe cannot carry ancillary data at all, which is
    // why every other test here is blind to this property.
    let (client_raw, server_raw) = tokio::net::UnixStream::pair().expect("socketpair");
    let sender = maknae_plane::FdSender::new(client_raw);
    let armer = sender.armer();
    let collector = maknae_plane::FdCollector::new(server_raw, 8, None);
    let delegated = collector.delegated();

    let acceptor = TlsAcceptor::from(server);
    let connector = TlsConnector::from(client);
    let srv = tokio::spawn(async move {
        let mut tls = acceptor.accept(collector).await.expect("server handshake");
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf)
            .await
            .expect("server reads the frame");
        buf
    });

    let name = maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
    let mut tls = connector
        .connect(name, sender)
        .await
        .expect("client handshake");

    let dir = tempfile::tempdir().expect("tempdir");
    let obj = dir.path().join("obj");
    std::fs::write(&obj, b"delegated").expect("write fixture");
    let f = std::fs::File::open(&obj).expect("an object to delegate");
    let want = f.metadata().expect("stat").ino();
    armer.arm(OwnedFd::from(f));
    tls.write_all(b"FRAME")
        .await
        .expect("client writes the frame");
    tls.flush().await.expect("flush");

    assert_eq!(
        &srv.await.expect("server task"),
        b"FRAME",
        "TLS carried the bytes"
    );
    let got = delegated
        .take()
        .expect("the descriptor must survive the assembled path, not only the bare socket");
    assert_eq!(
        std::fs::File::from(got).metadata().expect("stat").ino(),
        want,
        "and it names the same object the client opened"
    );
    drop(tls);
}

#[tokio::test]
async fn happy_path_mutual_auth() {
    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    let s = server_cfg(kchain, kkey, &cab(&ca), &plane_leaf(Plane::Cli)); // daemon=kernel expects cli
    let c = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, true); // cli expects kernel
    handshake(s, c).await.expect("mutual auth succeeds");
}

#[tokio::test]
async fn rejects_wrong_plane_client() {
    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    // CLI presents a KERNEL leaf (wrong plane) — server expects cli → reject.
    let (wrong, wkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    let s = server_cfg(kchain, kkey, &cab(&ca), &plane_leaf(Plane::Cli));
    let c = client_cfg(wrong, wkey, &cab(&ca), Plane::Kernel, true);
    let e = handshake(s, c).await.unwrap_err();
    assert!(e.contains(crate::peer_auth::PLANE_URI_SAN_PREFIX), "{e}");
}

#[tokio::test]
async fn rejects_wrong_plane_server() {
    provider();
    let ca = mk_ca();
    let (wrong, wkey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    let s = server_cfg(wrong, wkey, &cab(&ca), &plane_leaf(Plane::Cli));
    let c = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, true);
    let e = handshake(s, c).await.unwrap_err();
    assert!(e.contains(crate::peer_auth::PLANE_URI_SAN_PREFIX), "{e}");
}

#[tokio::test]
async fn rejects_absent_client_cert() {
    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    let s = server_cfg(kchain, kkey, &cab(&ca), &plane_leaf(Plane::Cli));
    let c = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, false); // no client cert
    assert_eq!(handshake(s, c).await, Err(NO_CLIENT_CERT.to_string()));
}

#[tokio::test]
async fn rejects_expired_server_leaf() {
    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", true); // expired
    let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    for auth in [PeerAuth::Certless, plane_leaf(Plane::Cli)] {
        let s = server_cfg(kchain.clone(), kkey.clone(), &cab(&ca), &auth);
        let c = client_cfg(cchain.clone(), ckey.clone(), &cab(&ca), Plane::Kernel, true);
        assert!(handshake(s, c).await.is_err(), "{auth:?}");
    }
}

#[tokio::test]
async fn rejects_foreign_ca() {
    provider();
    let ca = mk_ca();
    let foreign = mk_ca();
    let (kchain, kkey) = mk_leaf(&foreign, "spiffe://d/plane/kernel", false); // foreign-signed
    let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    for auth in [PeerAuth::Certless, plane_leaf(Plane::Cli)] {
        let s = server_cfg(kchain.clone(), kkey.clone(), &cab(&ca), &auth);
        let c = client_cfg(cchain.clone(), ckey.clone(), &cab(&ca), Plane::Kernel, true);
        assert!(handshake(s, c).await.is_err(), "{auth:?}");
    }
}

#[tokio::test]
async fn root_only_anchor_with_presented_intermediate() {
    // The load-bearing pin property: RootCertStore holds the ROOT only; the intermediate
    // must ride the peer-presented chain, never be trusted as an anchor. Real 3-level
    // topology root→int→leaf (unlike the other tests where root==int).
    provider();
    let root = mk_ca();
    let int = mk_intermediate(&root);
    let cab = CaBundle {
        root_der: root.der.clone(),
        int_der: int.der.clone(),
    };
    // leaves signed by the INTERMEDIATE; mk_leaf presents chain [leaf, int].
    let (kchain, kkey) = mk_leaf(&int, "spiffe://d/plane/kernel", false);
    let (cchain, ckey) = mk_leaf(&int, "spiffe://d/plane/cli", false);
    // Happy: present [leaf, int] → path-builds to the pinned root.
    let s = server_cfg(kchain.clone(), kkey.clone(), &cab, &plane_leaf(Plane::Cli));
    let c = client_cfg(cchain.clone(), ckey.clone(), &cab, Plane::Kernel, true);
    handshake(s, c)
        .await
        .expect("root-anchored, intermediate-presented mutual auth");

    // Withhold the intermediate: present [leaf] ONLY → cannot path-build to the root → fail.
    let (mut kleaf, mut cleaf) = (kchain, cchain);
    kleaf.truncate(1);
    cleaf.truncate(1);
    let s2 = server_cfg(kleaf, kkey, &cab, &plane_leaf(Plane::Cli));
    let c2 = client_cfg(cleaf, ckey, &cab, Plane::Kernel, true);
    assert!(
        handshake(s2, c2).await.is_err(),
        "withheld intermediate must fail (root is the only anchor)"
    );
}

#[tokio::test]
async fn rejects_extra_san_client() {
    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    // CLI leaf carries the correct plane URI PLUS a rogue DNS SAN → rejected (URI-SAN-only).
    let (cchain, ckey) = mk_leaf_extra_san(&ca, "spiffe://d/plane/cli");
    let s = server_cfg(kchain, kkey, &cab(&ca), &plane_leaf(Plane::Cli));
    let c = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, true);
    let e = handshake(s, c).await.unwrap_err();
    assert!(e.contains(crate::peer_auth::PLANE_URI_SAN_PREFIX), "{e}");
}

fn agent_leaf_auth() -> PeerAuth {
    PeerAuth::PlaneLeaf {
        accept: SanRule::Agent {
            trust_domain: "d".to_string(),
        },
    }
}

#[tokio::test]
async fn agent_class_accepts_an_enrolled_agent_leaf() {
    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    let (achain, akey) = mk_leaf(&ca, "spiffe://d/plane/agent/hobi", false);
    let s = server_cfg(kchain, kkey, &cab(&ca), &agent_leaf_auth());
    let c = client_cfg(achain, akey, &cab(&ca), Plane::Kernel, true);
    handshake(s, c).await.expect("agent leaf admitted");
}

#[tokio::test]
async fn agent_class_refuses_a_plane_cli_leaf() {
    provider();
    let ca = mk_ca();
    let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    let s = server_cfg(kchain, kkey, &cab(&ca), &agent_leaf_auth());
    let c = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, true);
    let e = handshake(s, c).await.unwrap_err();
    assert!(e.contains(crate::peer_auth::PLANE_URI_SAN_PREFIX), "{e}");
}

// ---- accept() rejection surfacing (Task 5): needs a REAL UnixStream socketpair, since the
// in-process `tokio::io::duplex` used above cannot carry `SO_PEERCRED` — peer-creds are the
// whole point of `AcceptRejection`. Unix-only, like `socket.rs` and `stream.rs`.
#[cfg(unix)]
mod accept_reject {
    use super::*;
    use crate::stream::accept_on;
    use crate::{AcceptRejection, RejectReason};
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    /// A private (0700) temp dir — `socket::bind_listener` refuses a group/other-writable
    /// parent (see `socket.rs`).
    fn tmp_sock_dir(tag: &str) -> std::path::PathBuf {
        let p = std::path::Path::new("/tmp")
            .join(format!("mv-accept-reject-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    /// Drive `accept_on` (the real socket-backed accept path `PlaneListener::accept`
    /// delegates to) against a client that presents a wrong-plane leaf. Expect a rejection
    /// that carries the captured `PeerCreds` (available since creds are captured BEFORE the
    /// handshake) tagged `WrongPlane` (our own SAN check).
    #[tokio::test]
    async fn accept_reject_wrong_plane_carries_peer_creds() {
        provider();
        let ca = mk_ca();
        let server = Server::new("wrong-plane", &ca);
        // Client presents a KERNEL leaf instead of the expected CLI leaf — wrong plane.
        let (wrong_chain, wrong_key) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
        let client_cfg = client_cfg(wrong_chain, wrong_key, &cab(&ca), Plane::Kernel, true);
        let trust = trust(&cab(&ca));
        let auth = plane_leaf(Plane::Cli);

        let client = async {
            let raw = crate::socket::connect(&server.sock)
                .await
                .expect("client connect");
            let name =
                maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
            // The client's own connect() may fail too (server sends a rejection alert) —
            // the assertion of record is on the SERVER's AcceptRejection below.
            tokio_rustls::TlsConnector::from(client_cfg)
                .connect(name, raw)
                .await
        };
        let accepted = accept_on(
            &server.listener,
            &server.resolver,
            &trust,
            &auth,
            Duration::from_secs(5),
        );
        let (_client, result) = tokio::join!(client, accepted);
        match result {
            Err(AcceptRejection {
                peer_creds: Some(_),
                reason,
            }) => assert_eq!(reason, RejectReason::WrongPlane),
            Err(other) => panic!(
                "expected Err(AcceptRejection {{ peer_creds: Some(_), reason: WrongPlane }}), got {other:?}"
            ),
            Ok(_) => panic!("expected accept_on to REJECT a wrong-plane leaf, but it succeeded"),
        }
    }

    struct Server {
        listener: tokio::net::UnixListener,
        sock: std::path::PathBuf,
        dir: std::path::PathBuf,
        resolver: Arc<crate::resolver::PlaneCertResolver>,
    }

    impl Server {
        fn new(tag: &str, ca: &Ca) -> Self {
            Self::serving(tag, mk_leaf(ca, "spiffe://d/plane/kernel", false))
        }

        fn serving(tag: &str, (kchain, kkey): (Vec<CertificateDer<'static>>, Vec<u8>)) -> Self {
            let dir = tmp_sock_dir(tag);
            let sock = dir.join("s.sock");
            let listener = crate::socket::bind_listener(&sock, None).expect("bind real UDS");
            Server {
                listener,
                sock,
                dir,
                resolver: resolver_for(kchain, kkey),
            }
        }

        async fn attempt(
            &self,
            trust: &Arc<TrustBundle>,
            auth: &PeerAuth,
            client_cfg: Arc<maknae_crypto::rustls::ClientConfig>,
        ) -> Result<ChannelPeer, RejectReason> {
            let anchor = crate::stream::Anchor::Data(Arc::clone(trust));
            self.attempt_on(&anchor, auth, client_cfg).await
        }

        async fn attempt_control(
            &self,
            trust: &Arc<ControlTrust>,
            client_cfg: Arc<maknae_crypto::rustls::ClientConfig>,
        ) -> Result<ChannelPeer, RejectReason> {
            let anchor = crate::stream::Anchor::Control {
                trust: Arc::clone(trust),
                accept: agent_rule(),
            };
            let auth = PeerAuth::PlaneLeaf {
                accept: agent_rule(),
            };
            self.attempt_on(&anchor, &auth, client_cfg).await
        }

        async fn attempt_on(
            &self,
            anchor: &crate::stream::Anchor,
            auth: &PeerAuth,
            client_cfg: Arc<maknae_crypto::rustls::ClientConfig>,
        ) -> Result<ChannelPeer, RejectReason> {
            let connector = tokio_rustls::TlsConnector::from(client_cfg);
            let name =
                maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
            let client = async {
                let raw = crate::socket::connect(&self.sock)
                    .await
                    .expect("client connect");
                connector.connect(name, raw).await
            };
            let server = crate::stream::accept_on_anchor(
                &self.listener,
                &self.resolver,
                anchor,
                auth,
                Duration::from_secs(5),
            );
            let (_client, server) = tokio::join!(client, server);
            server.map(|s| s.peer().clone()).map_err(|r| r.reason)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn san_identity_admits_only_its_san() {
        provider();
        let ca = mk_ca();
        let server = Server::new("san-identity", &ca);
        let trust = trust(&cab(&ca));
        let auth = plane_leaf(Plane::Cli);
        let client_with = |(chain, key)| client_cfg(chain, key, &cab(&ca), Plane::Kernel, true);
        let cli = client_with(mk_leaf(&ca, "spiffe://d/plane/cli", false));
        let kernel = client_with(mk_leaf(&ca, "spiffe://d/plane/kernel", false));
        let extra = client_with(mk_leaf_extra_san(&ca, "spiffe://d/plane/cli"));

        let admitted = server.attempt(&trust, &auth, cli).await;
        let wrong = server.attempt(&trust, &auth, Arc::clone(&kernel)).await;
        let extra_san = server.attempt(&trust, &auth, Arc::clone(&extra)).await;

        assert_eq!(
            admitted.as_ref().map(certified),
            Ok(Some("spiffe://d/plane/cli"))
        );
        assert_eq!(wrong, Err(RejectReason::WrongPlane));
        assert_eq!(extra_san, Err(RejectReason::WrongPlane));
        let (kchain, kkey) = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
        let in_handshake = server_cfg(kchain, kkey, &cab(&ca), &auth);
        for refused in [kernel, extra] {
            let e = handshake(Arc::clone(&in_handshake), refused)
                .await
                .unwrap_err();
            assert!(
                e.contains(crate::peer_auth::PLANE_URI_SAN_PREFIX),
                "refused in the handshake by the identity check, got {e}"
            );
        }
    }

    #[tokio::test]
    async fn client_class_completes_with_no_client_cert() {
        provider();
        let ca = mk_ca();
        let server = Server::new("certless-none", &ca);
        let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
        let client = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, false);
        assert_eq!(
            server
                .attempt(&trust(&cab(&ca)), &PeerAuth::Certless, client)
                .await,
            Ok(ChannelPeer::Certless)
        );
    }

    #[tokio::test]
    async fn machine_class_refuses_a_certless_client_in_the_handshake() {
        provider();
        let ca = mk_ca();
        let server = Server::new("plane-leaf-certless", &ca);
        let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
        let client = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, false);
        assert_eq!(
            server
                .attempt(&trust(&cab(&ca)), &plane_leaf(Plane::Cli), client)
                .await,
            Err(RejectReason::Handshake)
        );
    }

    #[tokio::test]
    async fn client_class_reports_certless_even_when_the_client_offers_a_leaf() {
        provider();
        let ca = mk_ca();
        let server = Server::new("certless-offered", &ca);
        let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
        let client = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, true);
        assert_eq!(
            server
                .attempt(&trust(&cab(&ca)), &PeerAuth::Certless, client)
                .await,
            Ok(ChannelPeer::Certless)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_listener_passes_credentials_to_accepted_sockets() {
        use nix::sys::socket::{getsockopt, sockopt::PassCred};
        provider();
        let server = Server::new("passcred", &mk_ca());
        let _client = crate::socket::connect(&server.sock)
            .await
            .expect("client connect");
        let (accepted, _) = server.listener.accept().await.expect("accept");
        assert!(getsockopt(&accepted, PassCred).expect("SO_PASSCRED"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bytes_written_before_accept_carry_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        provider();
        let server = Server::new("before-accept", &mk_ca());
        let mut client = crate::socket::connect(&server.sock)
            .await
            .expect("client connect");
        client
            .write_all(b"EARLY")
            .await
            .expect("write before accept");
        let (accepted, _) = server.listener.accept().await.expect("accept");
        let creds = maknae_io::peercred::capture(&accepted).expect("peer creds");
        let expected = maknae_plane::ExpectedSender {
            pid: i32::try_from(creds.pid.expect("pid")).expect("pid fits"),
            uid: creds.uid,
        };
        let mut collector = maknae_plane::FdCollector::new(accepted, 4, Some(expected));
        let verdict = collector.sender_verdict();
        let mut buf = [0u8; 5];
        collector
            .read_exact(&mut buf)
            .await
            .expect("the early bytes carry the sender's credentials");
        assert_eq!(&buf, b"EARLY");
        assert!(!verdict.mismatched());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_bound_sender_completes_a_handshake_with_passcred_on() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        provider();
        let ca = mk_ca();
        let server = Server::new("bound-sender", &ca);
        let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
        let client_cfg = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, false);
        let trust = trust(&cab(&ca));
        let client = async {
            let raw = crate::socket::connect(&server.sock)
                .await
                .expect("client connect");
            let name =
                maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(client_cfg)
                .connect(name, raw)
                .await
                .expect("client handshake");
            tls.write_all(b"FRAME").await.expect("write the frame");
            tls.flush().await.expect("flush");
            tls
        };
        let accepted = accept_on(
            &server.listener,
            &server.resolver,
            &trust,
            &PeerAuth::Certless,
            Duration::from_secs(5),
        );
        let (_client, accepted) = tokio::join!(client, accepted);
        let mut stream = accepted.expect("the bound sender is admitted");
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.expect("one frame");
        assert_eq!(&buf, b"FRAME");
        assert!(!stream.sender_verdict().mismatched());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_mismatched_sender_is_refused_during_the_handshake() {
        provider();
        let ca = mk_ca();
        let server = Server::new("mismatched-sender", &ca);
        let (cchain, ckey) = mk_leaf(&ca, "spiffe://d/plane/cli", false);
        let client_cfg = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, false);
        let trust = trust(&cab(&ca));
        let client = async {
            let raw = crate::socket::connect(&server.sock)
                .await
                .expect("client connect");
            let name =
                maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
            tokio_rustls::TlsConnector::from(client_cfg)
                .connect(name, raw)
                .await
        };
        let accepted = async {
            let (raw, creds) = crate::stream::accept_raw_on(&server.listener)
                .await
                .expect("raw accept");
            let foreign = crate::PeerCreds {
                uid: creds.uid + 1,
                ..creds
            };
            crate::stream::finish_handshake_on(
                &server.resolver,
                &crate::stream::Anchor::Data(Arc::clone(&trust)),
                &PeerAuth::Certless,
                raw,
                foreign,
                Duration::from_secs(5),
            )
            .await
        };
        let (_client, accepted) = tokio::join!(client, accepted);
        match accepted {
            Err(AcceptRejection { reason, .. }) => assert_eq!(reason, RejectReason::SenderMismatch),
            Ok(_) => panic!("a sender other than the connecting uid must be refused"),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_without_a_peer_pid_is_refused() {
        provider();
        let ca = mk_ca();
        let server = Server::new("no-peer-pid", &ca);
        let _client = crate::socket::connect(&server.sock)
            .await
            .expect("client connect");
        let (raw, creds) = crate::stream::accept_raw_on(&server.listener)
            .await
            .expect("raw accept");
        let got = crate::stream::finish_handshake_on(
            &server.resolver,
            &crate::stream::Anchor::Data(trust(&cab(&ca))),
            &PeerAuth::Certless,
            raw,
            crate::PeerCreds { pid: None, ..creds },
            Duration::from_secs(5),
        )
        .await;
        match got {
            Err(AcceptRejection { reason, .. }) => {
                assert_eq!(reason, RejectReason::PeerCredCapture)
            }
            Ok(_) => panic!("a connection with no peer pid cannot be bound to a sender"),
        }
    }

    #[tokio::test]
    async fn swapping_the_trust_bundle_changes_which_peer_verifies() {
        provider();
        let ca_a = mk_ca();
        let ca_b = mk_ca();
        let server = Server::new("trust-swap", &ca_a);
        let trust = trust(&cab(&ca_a));
        let auth = plane_leaf(Plane::Cli);
        let client_of = |ca: &Ca| {
            let (chain, key) = mk_leaf(ca, "spiffe://d/plane/cli", false);
            client_cfg(chain, key, &cab(&ca_a), Plane::Kernel, true)
        };
        let from_a = client_of(&ca_a);
        let from_b = client_of(&ca_b);
        let cli: Result<_, &RejectReason> = Ok(Some("spiffe://d/plane/cli"));

        assert_eq!(
            server
                .attempt(&trust, &auth, Arc::clone(&from_a))
                .await
                .as_ref()
                .map(certified),
            cli
        );
        trust.replace(&[&cab(&ca_b)]).unwrap();
        assert_eq!(
            server.attempt(&trust, &auth, from_a).await,
            Err(RejectReason::ChainOrCa)
        );
        assert_eq!(
            server
                .attempt(&trust, &auth, from_b)
                .await
                .as_ref()
                .map(certified),
            cli
        );
    }

    const AGENT: &str = "spiffe://d/plane/agent/hobi";

    #[tokio::test]
    async fn a_control_listener_admits_an_ml_dsa_87_agent_under_the_intermediate() {
        let p = control_pki();
        let server = Server::serving("control-admits", ml(&p.int, KERNEL));
        let client = control_client(&p, ml(&p.int, AGENT));
        let got = server.attempt_control(&p.trust, client).await;
        assert!(
            matches!(&got, Ok(ChannelPeer::Agent { san, .. }) if san == AGENT),
            "{got:?}"
        );
    }

    #[tokio::test]
    async fn a_control_listener_refuses_an_ecdsa_link_in_the_chain() {
        let p = control_pki();
        let server = Server::serving("control-ecdsa-link", ml(&p.int, KERNEL));
        let ecdsa = p.int.intermediate("ecdsa", &rcgen::PKCS_ECDSA_P384_SHA384);
        let client = control_client(&p, ml(&ecdsa, AGENT));
        assert_eq!(
            server.attempt_control(&p.trust, client).await,
            Err(RejectReason::PeerCertificate)
        );
    }

    #[tokio::test]
    async fn a_control_listener_refuses_an_ecdsa_leaf() {
        let p = control_pki();
        let server = Server::serving("control-ecdsa-leaf", ml(&p.int, KERNEL));
        let (chain, key) = p.int.leaf_der(AGENT, &rcgen::PKCS_ECDSA_P384_SHA384);
        let client = client_cfg(chain, key, &p.pin, Plane::Kernel, true);
        assert!(server.attempt_control(&p.trust, client).await.is_err());
    }

    #[tokio::test]
    async fn a_control_listener_does_not_trust_the_root() {
        let p = control_pki();
        let server = Server::serving("control-sibling", ml(&p.int, KERNEL));
        let sibling = p.root.intermediate("sibling", &rcgen::PKCS_ML_DSA_87);
        let client = control_client(&p, ml(&sibling, AGENT));
        assert_eq!(
            server.attempt_control(&p.trust, client).await,
            Err(RejectReason::ChainOrCa)
        );
    }

    #[tokio::test]
    async fn a_control_handshake_completes_under_a_p384_root_over_an_ml_dsa_87_intermediate() {
        let p = control_pki_under(TestCa::root_on(&rcgen::PKCS_ECDSA_P384_SHA384));
        let server = Server::serving("control-p384-root", ml(&p.int, KERNEL));
        let client = control_client(&p, ml(&p.int, AGENT));
        let got = server.attempt_control(&p.trust, client).await;
        assert!(
            matches!(&got, Ok(ChannelPeer::Agent { san, .. }) if san == AGENT),
            "{got:?}"
        );
    }

    #[tokio::test]
    async fn a_data_listener_still_accepts_a_preferred_client() {
        let p = control_pki();
        let server = Server::serving("data-preferred", ml(&p.int, KERNEL));
        let (chain, key) = ml(&p.int, AGENT);
        let client = client_cfg(chain, key, &p.pin, Plane::Kernel, true);
        let got = server
            .attempt(&trust(&p.pin), &agent_leaf_auth(), client)
            .await;
        assert!(
            matches!(&got, Ok(ChannelPeer::Agent { san, .. }) if san == AGENT),
            "{got:?}"
        );
    }
}

const KERNEL: &str = "spiffe://d/plane/kernel";

fn ml(ca: &TestCa, uri: &str) -> (Vec<CertificateDer<'static>>, Vec<u8>) {
    ca.leaf_der(uri, &rcgen::PKCS_ML_DSA_87)
}

struct ControlPki {
    root: TestCa,
    int: TestCa,
    pin: CaBundle,
    trust: Arc<ControlTrust>,
}

fn control_pki() -> ControlPki {
    control_pki_under(TestCa::new(MLDSA87))
}

fn control_pki_under(root: TestCa) -> ControlPki {
    provider();
    let int = root.intermediate("maknae-int", &rcgen::PKCS_ML_DSA_87);
    let pin = root.pin_over(&int);
    let trust = ControlTrust::from_pin(&pin, crate::Crl::none()).unwrap();
    ControlPki {
        root,
        int,
        pin,
        trust,
    }
}

fn agent_rule() -> SanRule {
    SanRule::Agent {
        trust_domain: "d".to_string(),
    }
}

fn control_client(
    p: &ControlPki,
    (chain, key): (Vec<CertificateDer<'static>>, Vec<u8>),
) -> Arc<maknae_crypto::rustls::ClientConfig> {
    crate::tls::control_client_config_with(
        &p.trust,
        SanRule::for_plane(Plane::Kernel, "d"),
        chain,
        PrivateKeyDer::Pkcs8(key.into()),
    )
    .unwrap()
}

fn control_server(
    p: &ControlPki,
    (chain, key): (Vec<CertificateDer<'static>>, Vec<u8>),
) -> Arc<maknae_crypto::rustls::ServerConfig> {
    crate::tls::control_server_config(&p.trust, agent_rule(), resolver_for(chain, key)).unwrap()
}

fn control_kernel(p: &ControlPki) -> Arc<maknae_crypto::rustls::ServerConfig> {
    control_server(p, ml(&p.int, "spiffe://d/plane/kernel"))
}

fn control_agent(p: &ControlPki) -> Arc<maknae_crypto::rustls::ClientConfig> {
    control_client(p, ml(&p.int, "spiffe://d/plane/agent/hobi"))
}

#[test]
fn both_client_builders_send_the_policys_key_shares() {
    for cfg in [maknae_client(&pki()), control_agent(&control_pki())] {
        assert_eq!(maknae_crypto::tls::assert_key_shares(&cfg), Ok(()));
    }
}

#[tokio::test]
async fn a_control_handshake_is_ml_kem_1024_and_aes_256() {
    use tokio_rustls::TlsAcceptor;
    let p = control_pki();
    let (c, s) = tokio::io::duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(control_kernel(&p));
    let srv = tokio::spawn(async move { acceptor.accept(s).await.map(|_| ()) });
    let tls = crate::stream::connect_tls(control_agent(&p), c)
        .await
        .unwrap();
    srv.await.unwrap().unwrap();
    let conn = tls.get_ref().1;
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        maknae_crypto::rustls::NamedGroup::MLKEM1024
    );
    assert_eq!(
        conn.negotiated_cipher_suite().unwrap().suite(),
        maknae_crypto::rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
}

#[tokio::test]
async fn a_control_connector_refuses_an_ecdsa_link_in_the_server_chain() {
    use tokio_rustls::TlsAcceptor;
    let p = control_pki();
    let ecdsa = p.int.intermediate("ecdsa", &rcgen::PKCS_ECDSA_P384_SHA384);
    let server = control_server(&p, ml(&ecdsa, "spiffe://d/plane/kernel"));
    let (c, s) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move { TlsAcceptor::from(server).accept(s).await.map(|_| ()) });
    let got = crate::stream::connect_tls(control_agent(&p), c).await;
    let _ = srv.await;
    match got {
        Err(crate::VaultError::PeerCertificate(m)) => {
            assert!(m.contains("cnsa2"), "{m}")
        }
        Err(other) => panic!("expected PeerCertificate, got {other:?}"),
        Ok(_) => panic!("an ECDSA link in the kernel's chain must be refused"),
    }
}

#[tokio::test]
async fn a_control_listener_refuses_a_client_without_ml_kem_1024() {
    let p = control_pki();
    let agent = ml(&p.int, "spiffe://d/plane/agent/hobi");
    let client = peer_client_over(&p.pin, &agent, &[maknae_crypto::KxGroup::X25519MlKem768]);
    let err = negotiate(control_kernel(&p), client).await.unwrap_err();
    assert!(err.contains("NoKxGroupsInCommon"), "{err}");
}

#[tokio::test]
async fn the_control_connector_reports_a_plain_handshake_failure_as_handshake() {
    use tokio_rustls::TlsAcceptor;
    let p = control_pki();
    let foreign = control_pki();
    let server = control_server(&foreign, ml(&foreign.int, "spiffe://d/plane/kernel"));
    let (c, s) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move { TlsAcceptor::from(server).accept(s).await.map(|_| ()) });
    let got = crate::stream::connect_tls(control_agent(&p), c).await;
    let _ = srv.await;
    assert!(
        matches!(&got, Err(crate::VaultError::Handshake(m)) if m.contains("invalid peer certificate")),
        "{:?}",
        got.err()
    );
}

#[tokio::test]
async fn neither_control_side_resumes_a_session() {
    use maknae_crypto::rustls::client::Resumption;
    use maknae_crypto::rustls::server::ServerSessionMemoryCache;
    use maknae_crypto::rustls::HandshakeKind;
    let p = control_pki();
    let server = control_kernel(&p);
    let client = control_agent(&p);
    let mut resuming_server = (*server).clone();
    resuming_server.send_tls13_tickets = 2;
    resuming_server.session_storage = ServerSessionMemoryCache::new(32);
    let resuming_server = Arc::new(resuming_server);
    let mut resuming_client = (*client).clone();
    resuming_client.resumption = Resumption::default();
    let resuming_client = Arc::new(resuming_client);

    assert_eq!(
        second_session_kind(Arc::clone(&resuming_server), Arc::clone(&resuming_client)).await,
        HandshakeKind::Resumed
    );
    assert_eq!(
        second_session_kind(server, resuming_client).await,
        HandshakeKind::Full
    );
    assert_eq!(
        second_session_kind(resuming_server, client).await,
        HandshakeKind::Full
    );
}

fn runner_client(p: &ControlPki) -> Arc<maknae_crypto::rustls::ClientConfig> {
    let (chain, key) = ml(&p.int, "spiffe://d/plane/kernel");
    crate::tls::control_client_config_with(
        &p.trust,
        SanRule::for_plane(Plane::Runner(crate::Audience::People), "d"),
        chain,
        PrivateKeyDer::Pkcs8(key.into()),
    )
    .unwrap()
}

fn member_identity(p: &ControlPki) -> Arc<crate::ServerIdentity> {
    let (chain, key) = ml(&p.int, "spiffe://d/plane/runner/people");
    crate::ServerIdentity::over_resolver_for_test(resolver_for(chain, key))
}

fn datagram_socket(dir: &tempfile::TempDir) -> std::os::fd::OwnedFd {
    use nix::sys::socket::{bind, socket, AddressFamily, SockFlag, SockType, UnixAddr};
    let fd = socket(
        AddressFamily::Unix,
        SockType::Datagram,
        SockFlag::empty(),
        None,
    )
    .unwrap();
    bind(
        std::os::fd::AsRawFd::as_raw_fd(&fd),
        &UnixAddr::new(&dir.path().join("dgram.sock")).unwrap(),
    )
    .unwrap();
    fd
}

fn socket_dir() -> tempfile::TempDir {
    tempfile::tempdir_in("/tmp").unwrap()
}

#[tokio::test]
async fn an_inherited_control_listener_completes_a_cnsa2_handshake() {
    let p = control_pki();
    let dir = socket_dir();
    let path = dir.path().join("order.sock");
    let fd = std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let listener = crate::PlaneListener::control_from_inherited(
        fd,
        member_identity(&p),
        Arc::clone(&p.trust),
        SanRule::for_plane(Plane::Kernel, "d"),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (raw, creds) = listener.accept_raw().await.unwrap();
        let stream = listener
            .finish_handshake(raw, creds, std::time::Duration::from_secs(10))
            .await
            .map_err(|r| r.reason)
            .unwrap();
        (listener, stream)
    });
    let sock = tokio::net::UnixStream::connect(&path).await.unwrap();
    let tls = crate::stream::connect_tls(runner_client(&p), sock)
        .await
        .unwrap();
    let (listener, stream) = server.await.unwrap();
    assert_eq!(certified(stream.peer()), Some("spiffe://d/plane/kernel"));
    assert_eq!(crate::Role::of(stream.peer()), Some(crate::Role::Kernel));
    assert_eq!(stream.peer_creds().uid, nix::unistd::getuid().as_raw());
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        maknae_crypto::rustls::NamedGroup::MLKEM1024
    );
    drop(listener);
    assert!(path.exists(), "systemd owns an inherited socket's path");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_inherited_control_listener_passes_credentials_to_accepted_sockets() {
    use nix::sys::socket::{getsockopt, sockopt::PassCred};
    let p = control_pki();
    let dir = socket_dir();
    let path = dir.path().join("order.sock");
    let fd = std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let listener = crate::PlaneListener::control_from_inherited(
        fd,
        member_identity(&p),
        Arc::clone(&p.trust),
        SanRule::for_plane(Plane::Kernel, "d"),
    )
    .unwrap();
    let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
    let (raw, _creds) = listener.accept_raw().await.unwrap();
    assert!(getsockopt(raw.stream(), PassCred).unwrap());
}

#[tokio::test]
async fn an_inherited_control_listener_refuses_a_wrong_leaf_and_a_non_listener() {
    let p = control_pki();
    let dir = socket_dir();
    let path = dir.path().join("order.sock");
    let fd = std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let listener = crate::PlaneListener::control_from_inherited(
        fd,
        member_identity(&p),
        Arc::clone(&p.trust),
        SanRule::for_plane(Plane::Kernel, "d"),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (raw, creds) = listener.accept_raw().await.unwrap();
        listener
            .finish_handshake(raw, creds, std::time::Duration::from_secs(10))
            .await
            .map(|_| ())
            .map_err(|r| r.reason)
    });
    let (chain, key) = ml(&p.int, "spiffe://d/plane/agent/hobi");
    let agent = crate::tls::control_client_config_with(
        &p.trust,
        SanRule::for_plane(Plane::Runner(crate::Audience::People), "d"),
        chain,
        PrivateKeyDer::Pkcs8(key.into()),
    )
    .unwrap();
    let sock = tokio::net::UnixStream::connect(&path).await.unwrap();
    let _ = crate::stream::connect_tls(agent, sock).await;
    assert_eq!(server.await.unwrap(), Err(crate::RejectReason::WrongPlane));

    let datagram = datagram_socket(&dir);
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    for not_a_listener in [
        datagram,
        std::os::fd::OwnedFd::from(a),
        std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").unwrap()),
        std::os::fd::OwnedFd::from(std::net::TcpListener::bind("127.0.0.1:0").unwrap()),
    ] {
        let got = crate::PlaneListener::control_from_inherited(
            not_a_listener,
            member_identity(&p),
            Arc::clone(&p.trust),
            SanRule::for_plane(Plane::Kernel, "d"),
        );
        assert!(matches!(got, Err(crate::VaultError::SocketBind(_))));
    }
}

#[tokio::test]
async fn peer_context_is_captured_at_accept() {
    const CONTEXT: &str = "sentinel_874_u:sentinel_r:maknaed_t:s0";
    let p = control_pki();
    let resolver = {
        let (chain, key) = ml(&p.int, "spiffe://d/plane/runner/people");
        resolver_for(chain, key)
    };
    let anchor = crate::stream::Anchor::Control {
        trust: Arc::clone(&p.trust),
        accept: SanRule::for_plane(Plane::Kernel, "d"),
    };
    let auth = PeerAuth::PlaneLeaf {
        accept: SanRule::for_plane(Plane::Kernel, "d"),
    };
    let dir = socket_dir();
    let path = dir.path().join("s.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    #[cfg(target_os = "linux")]
    nix::sys::socket::setsockopt(&listener, nix::sys::socket::sockopt::PassCred, &true).unwrap();

    for injected in [Some(CONTEXT.to_string()), None] {
        let client = tokio::spawn({
            let cfg = runner_client(&p);
            let path = path.clone();
            async move {
                let sock = tokio::net::UnixStream::connect(&path).await.unwrap();
                crate::stream::connect_tls(cfg, sock).await.map(|_| ())
            }
        });
        let seam = injected.clone();
        let (raw, creds) = crate::stream::accept_raw_with(&listener, move |_| Ok(seam))
            .await
            .unwrap();
        let stream = crate::stream::finish_handshake_on(
            &resolver,
            &anchor,
            &auth,
            raw,
            creds,
            std::time::Duration::from_secs(10),
        )
        .await
        .map_err(|r| r.reason)
        .unwrap();
        client.await.unwrap().unwrap();
        assert_eq!(stream.peer_context(), injected.as_deref());
    }

    let failing = tokio::spawn({
        let path = path.clone();
        async move { tokio::net::UnixStream::connect(&path).await }
    });
    let refused =
        crate::stream::accept_raw_with(&listener, |_| Err(std::io::Error::other("no context")))
            .await;
    let _ = failing.await;
    assert!(
        matches!(refused, Err(crate::RawAcceptError::PeerContext(m)) if m.contains("no context"))
    );
}

#[tokio::test]
async fn the_real_context_seam_is_the_kernels_answer() {
    let dir = socket_dir();
    let path = dir.path().join("s.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let client = std::os::unix::net::UnixStream::connect(&path).unwrap();
    let (raw, _creds) = crate::stream::accept_raw_on(&listener).await.unwrap();
    assert_eq!(
        raw.context(),
        maknae_io::peer_identity::peer_security_context(&client)
            .unwrap()
            .as_deref()
    );
}

struct Pki {
    ca: Ca,
    kernel: (Vec<CertificateDer<'static>>, Vec<u8>),
    cli: (Vec<CertificateDer<'static>>, Vec<u8>),
}

fn pki() -> Pki {
    provider();
    let ca = mk_ca();
    let kernel = mk_leaf(&ca, "spiffe://d/plane/kernel", false);
    let cli = mk_leaf(&ca, "spiffe://d/plane/cli", false);
    Pki { ca, kernel, cli }
}

fn offering(
    groups: &[maknae_crypto::KxGroup],
) -> Arc<maknae_crypto::rustls::crypto::CryptoProvider> {
    let mut p = maknae_crypto::policy().unwrap().tls.clone();
    p.kx_groups = groups.to_vec();
    Arc::new(maknae_crypto::tls::crypto_provider(&p).unwrap())
}

fn peer_client(
    p: &Pki,
    groups: &[maknae_crypto::KxGroup],
) -> Arc<maknae_crypto::rustls::ClientConfig> {
    peer_client_over(&cab(&p.ca), &p.cli, groups)
}

fn peer_client_over(
    pin: &CaBundle,
    cli: &(Vec<CertificateDer<'static>>, Vec<u8>),
    groups: &[maknae_crypto::KxGroup],
) -> Arc<maknae_crypto::rustls::ClientConfig> {
    let verifier = server_verifier(pin, Plane::Kernel);
    Arc::new(
        maknae_crypto::rustls::ClientConfig::builder_with_provider(offering(groups))
            .with_protocol_versions(&[&maknae_crypto::rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(cli.0.clone(), PrivateKeyDer::Pkcs8(cli.1.clone().into()))
            .unwrap(),
    )
}

fn peer_server(
    p: &Pki,
    groups: &[maknae_crypto::KxGroup],
) -> Arc<maknae_crypto::rustls::ServerConfig> {
    let verifier = client_verifier(&cab(&p.ca), Plane::Cli);
    Arc::new(
        maknae_crypto::rustls::ServerConfig::builder_with_provider(offering(groups))
            .with_protocol_versions(&[&maknae_crypto::rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                p.kernel.0.clone(),
                PrivateKeyDer::Pkcs8(p.kernel.1.clone().into()),
            )
            .unwrap(),
    )
}

type Outcome = Result<
    (
        maknae_crypto::rustls::NamedGroup,
        maknae_crypto::rustls::HandshakeKind,
    ),
    String,
>;

async fn negotiate(
    server: Arc<maknae_crypto::rustls::ServerConfig>,
    client: Arc<maknae_crypto::rustls::ClientConfig>,
) -> Outcome {
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    let (c, s) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        TlsAcceptor::from(server)
            .accept(s)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    let name = maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
    match TlsConnector::from(client).connect(name, c).await {
        Ok(stream) => {
            srv.await.unwrap()?;
            let conn = stream.get_ref().1;
            Ok((
                conn.negotiated_key_exchange_group().unwrap().name(),
                conn.handshake_kind().unwrap(),
            ))
        }
        Err(client_err) => Err(match srv.await.unwrap() {
            Err(server_err) => server_err,
            Ok(()) => client_err.to_string(),
        }),
    }
}

fn maknae_server(p: &Pki) -> Arc<maknae_crypto::rustls::ServerConfig> {
    server_cfg(
        p.kernel.0.clone(),
        p.kernel.1.clone(),
        &cab(&p.ca),
        &plane_leaf(Plane::Cli),
    )
}

fn maknae_client(p: &Pki) -> Arc<maknae_crypto::rustls::ClientConfig> {
    client_cfg(
        p.cli.0.clone(),
        p.cli.1.clone(),
        &cab(&p.ca),
        Plane::Kernel,
        true,
    )
}

async fn second_session_kind(
    server: Arc<maknae_crypto::rustls::ServerConfig>,
    client: Arc<maknae_crypto::rustls::ClientConfig>,
) -> maknae_crypto::rustls::HandshakeKind {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut kind = None;
    for _ in 0..2 {
        let (c, s) = tokio::io::duplex(16 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&server));
        let srv = tokio::spawn(async move {
            let mut tls = acceptor.accept(s).await.unwrap();
            tls.write_all(b"x").await.unwrap();
            tls.flush().await.unwrap();
            tls
        });
        let name =
            maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::clone(&client))
            .connect(name, c)
            .await
            .unwrap();
        let mut byte = [0u8; 1];
        tls.read_exact(&mut byte).await.unwrap();
        kind = tls.get_ref().1.handshake_kind();
        drop(srv.await.unwrap());
    }
    kind.unwrap()
}

#[tokio::test]
async fn neither_plane_side_resumes_a_session() {
    use maknae_crypto::rustls::client::Resumption;
    use maknae_crypto::rustls::server::ServerSessionMemoryCache;
    use maknae_crypto::rustls::HandshakeKind;
    let p = pki();
    let server = maknae_server(&p);
    let client = maknae_client(&p);
    let mut resuming_server = (*server).clone();
    resuming_server.send_tls13_tickets = 2;
    resuming_server.session_storage = ServerSessionMemoryCache::new(32);
    let resuming_server = Arc::new(resuming_server);
    let mut resuming_client = (*client).clone();
    resuming_client.resumption = Resumption::default();
    let resuming_client = Arc::new(resuming_client);

    assert_eq!(
        second_session_kind(Arc::clone(&resuming_server), Arc::clone(&resuming_client)).await,
        HandshakeKind::Resumed
    );
    assert_eq!(
        second_session_kind(server, Arc::clone(&resuming_client)).await,
        HandshakeKind::Full
    );
    let certless = server_cfg(
        p.kernel.0.clone(),
        p.kernel.1.clone(),
        &cab(&p.ca),
        &PeerAuth::Certless,
    );
    assert_eq!(
        second_session_kind(certless, resuming_client).await,
        HandshakeKind::Full
    );
    assert_eq!(
        second_session_kind(resuming_server, client).await,
        HandshakeKind::Full
    );
}

fn group_names(
    groups: &[&dyn maknae_crypto::rustls::crypto::SupportedKxGroup],
) -> Vec<maknae_crypto::rustls::NamedGroup> {
    groups.iter().map(|g| g.name()).collect()
}

#[test]
fn both_plane_builders_carry_maknaes_key_exchange_groups() {
    let p = pki();
    let want = maknae_crypto::policy()
        .unwrap()
        .tls
        .kx_groups
        .iter()
        .map(|g| maknae_crypto::rustls::NamedGroup::from(g.iana()))
        .collect::<Vec<_>>();
    assert_eq!(
        group_names(&maknae_server(&p).crypto_provider().kx_groups),
        want
    );
    assert_eq!(
        group_names(&maknae_client(&p).crypto_provider().kx_groups),
        want
    );
}

#[tokio::test]
async fn a_peer_offering_each_supported_group_alone_completes_on_it_with_no_retry() {
    let p = pki();
    for g in maknae_crypto::policy()
        .unwrap()
        .tls
        .kx_groups
        .iter()
        .copied()
    {
        let name = maknae_crypto::rustls::NamedGroup::from(g.iana());
        assert_eq!(
            negotiate(maknae_server(&p), peer_client(&p, &[g])).await,
            Ok((name, maknae_crypto::rustls::HandshakeKind::Full)),
            "{name:?}"
        );
    }
}

#[tokio::test]
async fn a_rhel_fips_shaped_client_gets_its_first_hybrid_with_no_retry() {
    use maknae_crypto::KxGroup;
    let p = pki();
    let client = peer_client(
        &p,
        &[
            KxGroup::Secp256r1MlKem768,
            KxGroup::X25519MlKem768,
            KxGroup::Secp256r1,
        ],
    );
    assert_eq!(
        negotiate(maknae_server(&p), client).await,
        Ok((
            maknae_crypto::rustls::NamedGroup::secp256r1MLKEM768,
            maknae_crypto::rustls::HandshakeKind::Full
        ))
    );
}

#[tokio::test]
async fn the_server_takes_ml_kem_1024_over_the_clients_order() {
    use maknae_crypto::KxGroup;
    let p = pki();
    let client = peer_client(&p, &[KxGroup::Secp384r1, KxGroup::MlKem1024]);
    assert_eq!(
        negotiate(maknae_server(&p), client).await,
        Ok((
            maknae_crypto::rustls::NamedGroup::MLKEM1024,
            maknae_crypto::rustls::HandshakeKind::Full
        ))
    );
}

#[tokio::test]
async fn a_peer_offering_only_x25519_is_refused_for_no_common_group() {
    let p = pki();
    let client = peer_client(&p, &[maknae_crypto::KxGroup::X25519]);
    let err = negotiate(maknae_server(&p), client).await.unwrap_err();
    assert!(err.contains("NoKxGroupsInCommon"), "{err}");
}

#[tokio::test]
async fn maknaes_client_retries_once_onto_a_hybrid_only_server() {
    use maknae_crypto::KxGroup;
    let p = pki();
    assert_eq!(
        negotiate(
            peer_server(&p, &[KxGroup::X25519MlKem768]),
            maknae_client(&p)
        )
        .await,
        Ok((
            maknae_crypto::rustls::NamedGroup::X25519MLKEM768,
            maknae_crypto::rustls::HandshakeKind::FullWithHelloRetryRequest
        ))
    );
}

#[tokio::test]
async fn maknaes_client_and_server_agree_on_ml_kem_1024() {
    let p = pki();
    assert_eq!(
        negotiate(maknae_server(&p), maknae_client(&p)).await,
        Ok((
            maknae_crypto::rustls::NamedGroup::MLKEM1024,
            maknae_crypto::rustls::HandshakeKind::Full
        ))
    );
}

mod plane_key_algorithms {
    use super::*;
    use maknae_crypto::rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use maknae_crypto::rustls::pki_types::{ServerName, UnixTime};
    use maknae_crypto::rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use maknae_crypto::rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
    use std::sync::Mutex;

    #[derive(Debug)]
    struct Recording<V> {
        inner: Arc<V>,
        seen: Arc<Mutex<Vec<SignatureScheme>>>,
    }

    impl ServerCertVerifier for Recording<maknae_crypto::tls::ServerVerifierHandle> {
        fn verify_server_cert(
            &self,
            e: &CertificateDer<'_>,
            i: &[CertificateDer<'_>],
            n: &ServerName<'_>,
            o: &[u8],
            t: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.inner.verify_server_cert(e, i, n, o, t)
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls12_signature(m, c, d)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.seen.lock().unwrap().push(d.scheme);
            self.inner.verify_tls13_signature(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    impl ClientCertVerifier for Recording<maknae_crypto::tls::ClientVerifierHandle> {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            self.inner.root_hint_subjects()
        }
        fn verify_client_cert(
            &self,
            e: &CertificateDer<'_>,
            i: &[CertificateDer<'_>],
            n: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            self.inner.verify_client_cert(e, i, n)
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls12_signature(m, c, d)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.seen.lock().unwrap().push(d.scheme);
            self.inner.verify_tls13_signature(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    struct Seen {
        by_server: Arc<Mutex<Vec<SignatureScheme>>>,
        by_client: Arc<Mutex<Vec<SignatureScheme>>>,
    }

    async fn mutual_tls(
        cab: &CaBundle,
        kernel: (Vec<CertificateDer<'static>>, Vec<u8>),
        cli: (Vec<CertificateDer<'static>>, Vec<u8>),
    ) -> Result<Seen, String> {
        let seen = Seen {
            by_server: Arc::default(),
            by_client: Arc::default(),
        };
        let key = maknae_crypto::tls::load_private_key(
            &maknae_crypto::policy().unwrap().tls,
            PrivateKeyDer::Pkcs8(kernel.1.into()),
        )
        .unwrap();
        let resolver = Arc::new(crate::resolver::PlaneCertResolver::new_empty());
        resolver.slot().store(Some(Arc::new(
            maknae_crypto::rustls::sign::CertifiedKey::new(kernel.0, key),
        )));
        let client_verifier = Arc::new(Recording {
            inner: client_verifier(cab, Plane::Cli),
            seen: Arc::clone(&seen.by_server),
        });
        let server_verifier = Arc::new(Recording {
            inner: server_verifier(cab, Plane::Kernel),
            seen: Arc::clone(&seen.by_client),
        });
        let server = Arc::new(crate::tls::plane_server_config(client_verifier, resolver).unwrap());
        let client = Arc::new(
            crate::tls::plane_client_config(
                server_verifier,
                Some((cli.0, PrivateKeyDer::Pkcs8(cli.1.into()))),
            )
            .unwrap(),
        );
        handshake(server, client).await.map(|()| seen)
    }

    #[tokio::test]
    async fn each_plane_key_completes_mutual_tls_and_both_sides_sign_with_it() {
        provider();
        for alg in PlaneKey::ALL {
            let ca = mk_ca_with(alg);
            let seen = mutual_tls(
                &cab(&ca),
                mk_leaf_with(&ca, "spiffe://d/plane/kernel", false, alg),
                mk_leaf_with(&ca, "spiffe://d/plane/cli", false, alg),
            )
            .await
            .unwrap_or_else(|e| panic!("{alg:?}: {e}"));
            let want = vec![alg.signature_scheme()];
            assert_eq!(
                *seen.by_client.lock().unwrap(),
                want,
                "kernel's CertificateVerify"
            );
            assert_eq!(
                *seen.by_server.lock().unwrap(),
                want,
                "cli's CertificateVerify"
            );
        }
    }

    #[tokio::test]
    async fn a_p384_root_over_an_ml_dsa_87_intermediate_and_leaves_completes() {
        provider();
        let root = mk_ca_rcgen(&rcgen::PKCS_ECDSA_P384_SHA384);
        let int = mk_intermediate_with(&root, MLDSA87);
        let cab = CaBundle {
            root_der: root.der.clone(),
            int_der: int.der.clone(),
        };
        let seen = mutual_tls(
            &cab,
            mk_leaf_with(&int, "spiffe://d/plane/kernel", false, MLDSA87),
            mk_leaf_with(&int, "spiffe://d/plane/cli", false, MLDSA87),
        )
        .await
        .expect("mixed chain");
        assert_eq!(
            *seen.by_client.lock().unwrap(),
            vec![SignatureScheme::ML_DSA_87]
        );
        assert_eq!(
            *seen.by_server.lock().unwrap(),
            vec![SignatureScheme::ML_DSA_87]
        );
    }

    #[tokio::test]
    async fn the_negative_suite_fails_closed_for_every_plane_key() {
        provider();
        for alg in PlaneKey::ALL {
            let ca = mk_ca_with(alg);
            let foreign = mk_ca_with(alg);
            let kernel = || mk_leaf_with(&ca, "spiffe://d/plane/kernel", false, alg);
            let cli = || mk_leaf_with(&ca, "spiffe://d/plane/cli", false, alg);
            let cases = [
                (
                    "wrong plane",
                    kernel(),
                    mk_leaf_with(&ca, "spiffe://d/plane/kernel", false, alg),
                ),
                (
                    "expired server leaf",
                    mk_leaf_with(&ca, "spiffe://d/plane/kernel", true, alg),
                    cli(),
                ),
                (
                    "foreign CA",
                    mk_leaf_with(&foreign, "spiffe://d/plane/kernel", false, alg),
                    cli(),
                ),
                (
                    "extra SAN",
                    kernel(),
                    mk_leaf_extra_san_with(&ca, "spiffe://d/plane/cli", alg),
                ),
            ];
            for (what, k, c) in cases {
                assert!(
                    mutual_tls(&cab(&ca), k, c).await.is_err(),
                    "{alg:?}: {what} must fail"
                );
            }
            let (kchain, kkey) = kernel();
            let (cchain, ckey) = cli();
            let s = server_cfg(kchain, kkey, &cab(&ca), &plane_leaf(Plane::Cli));
            let c = client_cfg(cchain, ckey, &cab(&ca), Plane::Kernel, false);
            assert_eq!(
                handshake(s, c).await,
                Err(NO_CLIENT_CERT.to_string()),
                "{alg:?}: absent client cert must fail"
            );
        }
    }
}

mod members {
    use super::*;
    use crate::{AuthenticatedStream, KernelOnly, MemberEnd, PlaneConnector, RejectReason, Role};
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CONTEXT: &str = "sentinel_874_u:sentinel_r:sentinel_t:s0";
    const PEOPLE: &str = "spiffe://d/plane/runner/people";
    const AGENTS: &str = "spiffe://d/plane/runner/agents";
    const HELPER: &str = "spiffe://d/plane/helper/hobi";

    fn me() -> u32 {
        nix::unistd::getuid().as_raw()
    }

    fn rule(plane: Plane) -> SanRule {
        SanRule::for_plane(plane, "d")
    }

    fn people() -> Plane {
        Plane::Runner(crate::Audience::People)
    }

    fn client_as(
        p: &ControlPki,
        san: &str,
        expect: SanRule,
    ) -> Arc<maknae_crypto::rustls::ClientConfig> {
        let (chain, key) = ml(&p.int, san);
        crate::tls::control_client_config_with(
            &p.trust,
            expect,
            chain,
            PrivateKeyDer::Pkcs8(key.into()),
        )
        .unwrap()
    }

    fn kernel_client(p: &ControlPki, expect: SanRule) -> Arc<maknae_crypto::rustls::ClientConfig> {
        client_as(p, KERNEL, expect)
    }

    type Served = tokio::task::JoinHandle<Result<AuthenticatedStream, RejectReason>>;

    fn serve(
        p: &ControlPki,
        san: &str,
        accept: SanRule,
        path: &Path,
        context: Option<&str>,
    ) -> Served {
        let (chain, key) = ml(&p.int, san);
        let identity = crate::ServerIdentity::over_resolver_for_test(resolver_for(chain, key));
        let fd = std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(path).unwrap());
        let listener = crate::PlaneListener::control_from_inherited(
            fd,
            identity,
            Arc::clone(&p.trust),
            accept,
        )
        .unwrap();
        let context = context.map(str::to_owned);
        tokio::spawn(async move {
            let (raw, creds) = listener.accept_raw().await.unwrap();
            let raw = raw.with_context_for_test(context);
            listener
                .finish_handshake(raw, creds, std::time::Duration::from_secs(10))
                .await
                .map_err(|r| r.reason)
        })
    }

    async fn kernel_dials(
        p: &ControlPki,
        path: &Path,
        expect: Plane,
    ) -> Result<AuthenticatedStream, crate::VaultError> {
        PlaneConnector::connect_over(
            path,
            kernel_client(p, rule(expect)),
            rule(expect),
            p.trust.crl(),
            |_| Ok(Some(CONTEXT.to_string())),
        )
        .await
    }

    #[tokio::test]
    async fn the_kernel_reaches_a_member_endpoint() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let stream = kernel_dials(&p, &path, people()).await.unwrap();
        assert_eq!(certified(stream.peer()), Some(PEOPLE));
        assert_eq!(
            Role::of(stream.peer()),
            Some(Role::Runner(crate::Audience::People))
        );
        assert_eq!(stream.peer_creds().uid, me());
        assert_eq!(stream.peer_context(), Some(CONTEXT));
        let member = served.await.unwrap().unwrap();
        assert_eq!(Role::of(member.peer()), Some(Role::Kernel));
    }

    #[tokio::test]
    async fn the_kernel_reaches_the_proxys_endpoint_under_its_role() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("control.sock");
        let proxy = "spiffe://d/plane/proxy";
        let served = serve(&p, proxy, rule(Plane::Kernel), &path, None);
        let stream = kernel_dials(&p, &path, Plane::Proxy).await.unwrap();
        assert_eq!(Role::of(stream.peer()), Some(Role::Proxy));
        let member = served.await.unwrap().unwrap();
        assert_eq!(Role::of(member.peer()), Some(Role::Kernel));
    }

    #[tokio::test]
    async fn a_kernel_dial_fails_closed_when_the_server_context_cannot_be_read() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let _served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let failed = PlaneConnector::connect_over(
            &path,
            kernel_client(&p, rule(people())),
            rule(people()),
            p.trust.crl(),
            |_| Err(std::io::Error::other("sentinel-874-seam")),
        )
        .await;
        assert!(
            matches!(failed, Err(crate::VaultError::PeerCred(m)) if m.contains("sentinel-874-seam"))
        );
    }

    #[tokio::test]
    async fn a_kernel_dial_without_selinux_records_no_context() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let _served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let stream = PlaneConnector::connect_over(
            &path,
            kernel_client(&p, rule(people())),
            rule(people()),
            p.trust.crl(),
            |_| Ok(None),
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_context(), None);
    }

    #[tokio::test]
    async fn a_kernel_dial_refuses_a_server_with_the_wrong_role() {
        for (served_as, expect) in [
            (AGENTS, people()),
            (PEOPLE, Plane::Runner(crate::Audience::Agents)),
            (PEOPLE, Plane::Egress),
            (PEOPLE, Plane::Proxy),
            ("spiffe://d/plane/egress", people()),
            ("spiffe://d/plane/proxy", Plane::Egress),
            ("spiffe://d/plane/egress", Plane::Proxy),
            (KERNEL, people()),
            (HELPER, people()),
        ] {
            let p = control_pki();
            let dir = socket_dir();
            let path = dir.path().join("order.sock");
            let _served = serve(&p, served_as, rule(Plane::Kernel), &path, None);
            let got = kernel_dials(&p, &path, expect).await;
            assert!(
                matches!(
                    got,
                    Err(crate::VaultError::Handshake(_)
                        | crate::VaultError::PeerIdentity(_)
                        | crate::VaultError::PeerCertificate(_))
                ),
                "{served_as} as {expect:?}: {:?}",
                got.err()
            );
        }
    }

    #[tokio::test]
    async fn a_descriptor_passes_kernel_to_member() {
        use std::os::unix::fs::MetadataExt;
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let mut kernel = kernel_dials(&p, &path, people()).await.unwrap();
        let mut member = served.await.unwrap().unwrap();

        let obj = dir.path().join("obj");
        std::fs::write(&obj, b"delegated").unwrap();
        let f = std::fs::File::open(&obj).unwrap();
        let want = f.metadata().unwrap().ino();
        kernel.armer().unwrap().arm(std::os::fd::OwnedFd::from(f));
        kernel.write_all(b"FRAME").await.unwrap();
        kernel.flush().await.unwrap();

        let mut buf = [0u8; 5];
        member.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"FRAME");
        let got = member.delegated().take().expect("the descriptor arrives");
        assert_eq!(std::fs::File::from(got).metadata().unwrap().ino(), want);
    }

    fn member_end(role: Role, uid: u32) -> MemberEnd {
        MemberEnd::new(role, uid).unwrap()
    }

    fn hobi() -> crate::agent_enroll::AgentId {
        crate::agent_enroll::AgentId::parse("hobi").unwrap()
    }

    /// A person's plane client under `p`'s trust domain, holding `identity` as its minted leaf.
    fn plane_client(
        p: &ControlPki,
        identity: Option<crate::PlaneIdentity>,
    ) -> (tempfile::TempDir, crate::PlaneClient) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir_all(d.join("tls")).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let yaml = d.join("maknae.yaml");
        std::fs::write(
            &yaml,
            "core:\n  deployment_id: d\nvault:\n  addr: https://127.0.0.1:1\n",
        )
        .unwrap();
        std::fs::set_permissions(&yaml, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(d.join("tls/maknae-root-ca.crt"), p.root.pem()).unwrap();
        std::fs::write(d.join("tls/maknae-int-ca.crt"), p.int.pem()).unwrap();
        std::fs::write(d.join("tls/vault-ca.crt"), p.root.pem()).unwrap();
        let doc = maknae_config::load_config(
            d,
            &[maknae_config::SectionSpec {
                name: "vault".to_string(),
                required: true,
            }],
        )
        .unwrap();
        let token = maknae_io::MaknaeSecret::vault_token(maknae_io::Zeroizing::new(
            "hvs.sentinel-874".into(),
        ))
        .unwrap();
        let client = crate::PlaneClient::for_user(&doc, d, token).unwrap();
        if let Some(identity) = identity {
            client.install_identity_for_test(identity);
        }
        (dir, client)
    }

    #[tokio::test]
    async fn member_end_connects_under_the_clients_minted_leaf() {
        let p = control_pki();
        let (_config, client) = plane_client(&p, Some(p.int.kernel(MLDSA87, None)));
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let end = member_end(Role::Runner(crate::Audience::People), me())
            .with_walk_for_test(dir.path(), me());
        let stream = end.connect(&path, &client, &p.trust).await.unwrap();
        assert_eq!(certified(stream.peer()), Some(PEOPLE));
        let member = served.await.unwrap().unwrap();
        assert_eq!(
            member.peer(),
            &ChannelPeer::Certified {
                san: Plane::Kernel.uri_san("d"),
                serial: crate::test_pki::identity_serial(&client.current_identity().unwrap()),
            }
        );
    }

    #[tokio::test]
    async fn member_end_without_a_minted_leaf_dials_nothing() {
        let p = control_pki();
        let (_config, client) = plane_client(&p, None);
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let end = member_end(Role::Runner(crate::Audience::People), me())
            .with_walk_for_test(dir.path(), me());
        let refused = end.connect(&path, &client, &p.trust).await;
        assert!(
            matches!(&refused, Err(crate::MemberDialError::Dial(e)) if e.to_string().contains("no minted identity")),
            "{:?}",
            refused.err()
        );
        let accepted = tokio::time::timeout(std::time::Duration::from_millis(200), served).await;
        assert!(accepted.is_err(), "no connection is made without a leaf");
    }

    #[tokio::test]
    async fn member_end_refuses_the_right_role_served_at_another_uid() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let _served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let end = member_end(Role::Runner(crate::Audience::People), me() + 1)
            .with_walk_for_test(dir.path(), me());
        let refused = end
            .connect_with(&path, kernel_client(&p, rule(people())), p.trust.crl(), "d")
            .await;
        assert!(
            matches!(
                &refused,
                Err(crate::MemberDialError::Refused {
                    reason: RejectReason::NotTheMember,
                    detail,
                }) if detail.contains(&format!("at uid {}", me())) && detail.contains("Runner(People)")
            ),
            "{:?}",
            refused.err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_that_never_answers_its_dial_is_given_up_on_in_bound() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let _silent = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let end = member_end(Role::Runner(crate::Audience::People), me())
            .with_walk_for_test(dir.path(), me());
        let start = tokio::time::Instant::now();
        let given_up = end
            .connect_with(&path, kernel_client(&p, rule(people())), p.trust.crl(), "d")
            .await;
        assert!(
            matches!(&given_up, Err(crate::MemberDialError::Dial(e))
                if e.to_string().contains("did not answer within 10s")),
            "{:?}",
            given_up.err()
        );
        assert_eq!(start.elapsed(), crate::admit::MEMBER_DIAL_WITHIN);
    }

    #[tokio::test]
    async fn member_end_relay_with_no_listener_is_a_dial_error() {
        let dir = socket_dir();
        let path = dir.path().join("relay.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let end = member_end(Role::Runner(crate::Audience::People), me())
            .with_walk_for_test(dir.path(), me());
        assert!(matches!(
            end.connect_relay(&path).await,
            Err(crate::MemberDialError::Dial(_))
        ));
    }

    #[tokio::test]
    async fn member_end_admits_the_role_it_dialed_at_the_right_uid() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let _served = serve(&p, PEOPLE, rule(Plane::Kernel), &path, None);
        let stream = kernel_dials(&p, &path, people()).await.unwrap();
        let people = Role::Runner(crate::Audience::People);
        assert_eq!(member_end(people.clone(), me()).admit(&stream), Ok(()));
        assert_eq!(
            member_end(people, me() + 1).admit(&stream),
            Err(RejectReason::NotTheMember)
        );
        assert_eq!(
            member_end(Role::Runner(crate::Audience::Agents), me()).admit(&stream),
            Err(RejectReason::NotTheMember)
        );
    }

    #[tokio::test]
    async fn member_end_refuses_a_correct_helper_leaf_from_a_socket_the_agent_owns() {
        let p = control_pki();
        let end = member_end(Role::Helper(hobi()), me());
        let dir = socket_dir();
        let path = dir.path().join("relay.sock");
        let served = serve(&p, HELPER, rule(Plane::Kernel), &path, None);

        let cfg = kernel_client(&p, SanRule::Exact(HELPER.to_string()));
        let refused = end
            .with_walk_for_test(dir.path(), 0)
            .connect_with(&path, cfg, p.trust.crl(), "d")
            .await;
        assert!(
            matches!(
                refused,
                Err(crate::MemberDialError::Refused {
                    reason: RejectReason::NotTheMember,
                    ..
                })
            ),
            "{:?}",
            refused.err()
        );
        let accepted = tokio::time::timeout(std::time::Duration::from_millis(200), served).await;
        assert!(accepted.is_err(), "a refused path must not be dialed");
    }

    #[tokio::test]
    async fn member_end_takes_a_root_owned_path_and_refuses_a_writable_directory() {
        use std::os::unix::fs::PermissionsExt;
        let p = control_pki();
        let dir = socket_dir();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("relay.sock");
        let served = serve(&p, HELPER, rule(Plane::Kernel), &path, None);
        let cfg = kernel_client(&p, SanRule::Exact(HELPER.to_string()));
        let end = member_end(Role::Helper(hobi()), me()).with_walk_for_test(dir.path(), me());
        let ok = end
            .connect_with(&path, cfg.clone(), p.trust.crl(), "d")
            .await;
        assert!(ok.is_ok(), "{:?}", ok.err());
        served.await.unwrap().unwrap();

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        let again = end.connect_with(&path, cfg, p.trust.crl(), "d").await;
        assert!(matches!(
            again,
            Err(crate::MemberDialError::Refused {
                reason: RejectReason::NotTheMember,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn member_end_dials_an_order_and_a_relay_socket_at_the_shipped_0660() {
        use std::os::unix::fs::PermissionsExt;
        let shipped = |path: &Path| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).unwrap()
        };
        let p = control_pki();
        let dir = socket_dir();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let order = dir.path().join("order.sock");
        let served = serve(&p, PEOPLE, rule(Plane::Kernel), &order, None);
        shipped(&order);
        let relay = dir.path().join("relay.sock");
        let relays = tokio::net::UnixListener::bind(&relay).unwrap();
        shipped(&relay);
        let end = member_end(Role::Runner(crate::Audience::People), me())
            .with_walk_for_test(dir.path(), me());
        let dialed = end
            .connect_with(
                &order,
                kernel_client(&p, rule(people())),
                p.trust.crl(),
                "d",
            )
            .await;
        assert!(dialed.is_ok(), "{:?}", dialed.err());
        served.await.unwrap().unwrap();
        let attached = end.connect_relay(&relay).await;
        assert!(attached.is_ok(), "{:?}", attached.err());
        relays.accept().await.unwrap();
    }

    #[tokio::test]
    async fn member_end_dialing_a_server_of_another_role_fails_in_the_handshake() {
        let p = control_pki();
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let _served = serve(&p, AGENTS, rule(Plane::Kernel), &path, None);
        let end = member_end(Role::Runner(crate::Audience::People), me())
            .with_walk_for_test(dir.path(), me());
        let cfg = kernel_client(&p, rule(people()));
        assert!(matches!(
            end.connect_with(&path, cfg, p.trust.crl(), "d").await,
            Err(crate::MemberDialError::Dial(_))
        ));
    }

    #[tokio::test]
    async fn member_end_relay_takes_its_path_rule_and_the_members_uid() {
        use std::os::unix::fs::PermissionsExt;
        let dir = socket_dir();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("relay.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (seen, mut first) = tokio::sync::mpsc::channel(4);
        let _accepting = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut byte = [0u8; 1];
                    if s.read_exact(&mut byte).await.is_ok() {
                        let _ = seen.send(byte[0]).await;
                    }
                });
            }
        });
        let people = Role::Runner(crate::Audience::People);
        let end = member_end(people.clone(), me()).with_walk_for_test(dir.path(), me());
        let mut relay = end.connect_relay(&path).await.unwrap();
        relay.write_all(&[0x74]).await.unwrap();
        assert_eq!(first.recv().await, Some(0x74));

        let other = member_end(people.clone(), me() + 1).with_walk_for_test(dir.path(), me());
        let refused = other.connect_relay(&path).await;
        assert!(
            matches!(
                &refused,
                Err(crate::MemberDialError::Refused {
                    reason: RejectReason::NotTheMember,
                    detail,
                }) if detail.contains("relay served at uid")
            ),
            "{:?}",
            refused.err()
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        let writable = end.connect_relay(&path).await;
        assert!(
            matches!(
                &writable,
                Err(crate::MemberDialError::Refused {
                    reason: RejectReason::NotTheMember,
                    detail,
                }) if !detail.contains("relay served at uid")
            ),
            "{:?}",
            writable.err()
        );
        let production = member_end(people, me());
        assert!(production.connect_relay(&path).await.is_err());
        let gone = end
            .with_walk_for_test(dir.path(), me())
            .connect_relay(&dir.path().join("absent.sock"))
            .await;
        assert!(gone.is_err());
    }

    #[test]
    fn only_a_member_role_is_a_member_end() {
        for role in [
            Role::Runner(crate::Audience::People),
            Role::Runner(crate::Audience::Agents),
            Role::Helper(hobi()),
            Role::Egress,
            Role::Proxy,
        ] {
            assert!(MemberEnd::new(role, 1).is_some());
        }
        for role in [Role::Kernel, Role::Cli, Role::Agent(hobi())] {
            assert!(MemberEnd::new(role, 1).is_none());
        }
    }

    async fn member_side(
        p: &ControlPki,
        client_san: &str,
        accept: SanRule,
        context: Option<&str>,
    ) -> AuthenticatedStream {
        let dir = socket_dir();
        let path = dir.path().join("order.sock");
        let served = serve(p, PEOPLE, accept, &path, context);
        let cfg = client_as(p, client_san, rule(people()));
        let sock = tokio::net::UnixStream::connect(&path).await.unwrap();
        let _ = crate::stream::connect_tls(cfg, sock).await;
        served.await.unwrap().unwrap()
    }

    const MAKNAED: &str = "system_u:system_r:maknaed_t:s0";

    #[tokio::test]
    async fn kernel_only_admits_the_kernel_at_its_uid_in_its_domain() {
        let p = control_pki();
        let s = member_side(&p, KERNEL, rule(Plane::Kernel), Some(MAKNAED)).await;
        assert_eq!(KernelOnly::new(me(), true).admit(&s), Ok(()));
        assert_eq!(KernelOnly::new(me(), false).admit(&s), Ok(()));
    }

    #[tokio::test]
    async fn kernel_only_refuses_an_agent_leaf() {
        let p = control_pki();
        let s = member_side(
            &p,
            "spiffe://d/plane/agent/hobi",
            agent_rule(),
            Some(MAKNAED),
        )
        .await;
        for selinux in [true, false] {
            assert_eq!(
                KernelOnly::new(me(), selinux).admit(&s),
                Err(RejectReason::NotTheKernel)
            );
        }
    }

    #[tokio::test]
    async fn kernel_only_refuses_a_kernel_leaf_at_another_uid() {
        let p = control_pki();
        let s = member_side(&p, KERNEL, rule(Plane::Kernel), Some(MAKNAED)).await;
        for uid in [me() + 1, me() + 2] {
            assert_eq!(
                KernelOnly::new(uid, true).admit(&s),
                Err(RejectReason::NotTheKernel)
            );
        }
    }

    #[tokio::test]
    async fn kernel_only_refuses_a_kernel_leaf_outside_maknaed_t() {
        let p = control_pki();
        for context in [
            Some("system_u:system_r:unconfined_t:s0"),
            Some("system_u:system_r:maknaed_t_x:s0"),
            Some("maknaed_t"),
            Some(""),
            None,
        ] {
            let s = member_side(&p, KERNEL, rule(Plane::Kernel), context).await;
            assert_eq!(
                KernelOnly::new(me(), true).admit(&s),
                Err(RejectReason::NotTheKernel),
                "{context:?}"
            );
            assert_eq!(
                KernelOnly::new(me(), false).admit(&s),
                Ok(()),
                "{context:?}"
            );
        }
    }
}

mod revocation {
    use super::*;
    use crate::test_pki::{crl_params, serial};
    use crate::{AuthenticatedStream, Crl, PlaneConnector, PlaneListener, RejectReason};
    use crate::{ServerIdentity, VaultError};
    use maknae_crypto::rcgen::{CrlDistributionPoint, CrlIssuingDistributionPoint};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const AGENT: &str = "spiffe://d/plane/agent/hobi";
    const WITHIN: Duration = Duration::from_secs(10);

    type Leaf = (Vec<CertificateDer<'static>>, Vec<u8>);

    fn serial_of((chain, _): &Leaf) -> Vec<u8> {
        serial(chain[0].as_ref())
    }

    fn listing(issuer: &TestCa, leaves: &[&Leaf]) -> Arc<Crl> {
        let serials: Vec<Vec<u8>> = leaves.iter().map(|l| serial_of(l)).collect();
        let refs: Vec<&[u8]> = serials.iter().map(Vec::as_slice).collect();
        let crl = Crl::none();
        crl.install(&issuer.crl(&refs)).unwrap();
        crl
    }

    fn control_trust(p: &ControlPki, crl: &Arc<Crl>) -> Arc<ControlTrust> {
        ControlTrust::from_pin(&p.pin, Arc::clone(crl)).unwrap()
    }

    fn data_trust(p: &ControlPki, crl: &Arc<Crl>) -> Arc<TrustBundle> {
        TrustBundle::from_pins(&[&p.pin], Arc::clone(crl)).unwrap()
    }

    struct Listening {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        listener: PlaneListener,
    }

    impl Listening {
        fn control((chain, key): Leaf, trust: &Arc<ControlTrust>) -> Self {
            let dir = socket_dir();
            let path = dir.path().join("c.sock");
            let identity = ServerIdentity::from_leaf_for_test(chain, key);
            let listener =
                PlaneListener::bind_control(&path, identity, Arc::clone(trust), agent_rule(), None)
                    .unwrap();
            Self {
                _dir: dir,
                path,
                listener,
            }
        }

        fn agent_socket((chain, key): Leaf, trust: &Arc<TrustBundle>) -> Self {
            let dir = socket_dir();
            let path = dir.path().join("a.sock");
            let identity = ServerIdentity::from_leaf_for_test(chain, key);
            let listener =
                PlaneListener::bind(&path, identity, Arc::clone(trust), &agent_leaf_auth(), None)
                    .unwrap();
            Self {
                _dir: dir,
                path,
                listener,
            }
        }

        async fn accept(&self) -> Result<AuthenticatedStream, RejectReason> {
            let (raw, creds) = self.listener.accept_raw().await.unwrap();
            self.listener
                .finish_handshake(raw, creds, WITHIN)
                .await
                .map_err(|r| r.reason)
        }

        async fn dial(
            &self,
            (chain, key): Leaf,
            trust: &Arc<ControlTrust>,
        ) -> (
            Result<AuthenticatedStream, RejectReason>,
            Result<AuthenticatedStream, VaultError>,
        ) {
            let expect = SanRule::for_plane(Plane::Kernel, "d");
            let client =
                PlaneConnector::connect_control_as_for_test(&self.path, chain, key, trust, expect);
            tokio::join!(self.accept(), client)
        }

        async fn admits(
            &self,
            leaf: Leaf,
            trust: &Arc<ControlTrust>,
        ) -> Result<ChannelPeer, RejectReason> {
            self.dial(leaf, trust).await.0.map(|s| s.peer().clone())
        }

        async fn admits_agent(
            &self,
            (chain, key): Leaf,
            pin: &CaBundle,
        ) -> Result<ChannelPeer, RejectReason> {
            let cfg = client_cfg(chain, key, pin, Plane::Kernel, true);
            let client = async {
                let sock = tokio::net::UnixStream::connect(&self.path).await.unwrap();
                crate::stream::connect_tls(cfg, sock).await
            };
            let (server, _client) = tokio::join!(self.accept(), client);
            server.map(|s| s.peer().clone())
        }
    }

    fn is_agent(got: &Result<ChannelPeer, RejectReason>) -> bool {
        matches!(got, Ok(ChannelPeer::Agent { san, .. }) if san == AGENT)
    }

    #[tokio::test]
    async fn a_listed_client_leaf_is_refused_at_the_control_listener_and_an_unlisted_one_is_admitted(
    ) {
        let p = control_pki();
        let (listed, unlisted) = (ml(&p.int, AGENT), ml(&p.int, AGENT));
        let crl = listing(&p.int, &[&listed]);
        let server = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &crl));
        assert_eq!(
            server.admits(listed, &p.trust).await,
            Err(RejectReason::ChainOrCa)
        );
        let got = server.admits(unlisted, &p.trust).await;
        assert!(is_agent(&got), "{got:?}");
    }

    #[tokio::test]
    async fn a_listed_server_leaf_is_refused_at_a_control_dial_and_an_unlisted_one_is_admitted() {
        let p = control_pki();
        let (listed, unlisted) = (ml(&p.int, KERNEL), ml(&p.int, KERNEL));
        let crl = listing(&p.int, &[&listed]);
        let dialer = control_trust(&p, &crl);
        let refused = Listening::control(listed, &p.trust);
        let (_, client) = refused.dial(ml(&p.int, AGENT), &dialer).await;
        assert!(
            matches!(&client, Err(VaultError::Handshake(m)) if m.contains("Revoked")),
            "{:?}",
            client.map(|s| s.peer().clone())
        );
        let unlisted_serial = serial_of(&unlisted);
        let admitted = Listening::control(unlisted, &p.trust);
        let (_kernel_end, client) = admitted.dial(ml(&p.int, AGENT), &dialer).await;
        let mut client = client.unwrap();
        assert_eq!(
            client.peer(),
            &ChannelPeer::Certified {
                san: KERNEL.to_string(),
                serial: unlisted_serial.clone(),
            }
        );
        crl.install(&p.int.crl(&[&unlisted_serial])).unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(
            client.read(&mut buf).await.map_err(|e| e.kind()),
            Err(std::io::ErrorKind::ConnectionAborted),
            "the dialer's open stream ends once the server's leaf is listed"
        );
    }

    #[tokio::test]
    async fn a_listed_agent_leaf_is_refused_at_the_root_anchored_agent_socket_and_its_intermediate_is_not_asked_for(
    ) {
        let p = control_pki();
        let (listed, unlisted) = (ml(&p.int, AGENT), ml(&p.int, AGENT));
        let crl = listing(&p.int, &[&listed]);
        let socket = Listening::agent_socket(ml(&p.int, KERNEL), &data_trust(&p, &crl));
        assert_eq!(
            socket.admits_agent(listed, &p.pin).await,
            Err(RejectReason::ChainOrCa)
        );
        let got = socket.admits_agent(unlisted, &p.pin).await;
        assert!(is_agent(&got), "{got:?}");
    }

    #[tokio::test]
    async fn with_no_crl_installed_every_handshake_is_as_before() {
        let p = control_pki();
        let none = Crl::none();
        let control = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &none));
        let got = control
            .admits(ml(&p.int, AGENT), &control_trust(&p, &none))
            .await;
        assert!(is_agent(&got), "{got:?}");
        let socket = Listening::agent_socket(ml(&p.int, KERNEL), &data_trust(&p, &none));
        let got = socket.admits_agent(ml(&p.int, AGENT), &p.pin).await;
        assert!(is_agent(&got), "{got:?}");
        let unattached = Listening::agent_socket(ml(&p.int, KERNEL), &trust(&p.pin));
        let got = unattached.admits_agent(ml(&p.int, AGENT), &p.pin).await;
        assert!(is_agent(&got), "{got:?}");
    }

    #[tokio::test]
    async fn one_install_reaches_the_trust_bundle_and_the_control_trust_it_is_attached_to() {
        let p = control_pki();
        let kernel = p.int.kernel(PlaneKey::MlDsa87, None);
        let crl = Crl::none();
        let bundle = data_trust(&p, &crl);
        let dialer = control_trust(&p, &crl);
        let resolver = Arc::new(crate::resolver::PlaneCertResolver::new_empty());
        resolver.slot().store(Some(
            crate::tls::certified_key_from_identity(&kernel).unwrap(),
        ));
        let dir = socket_dir();
        let path = dir.path().join("k.sock");
        let server = Listening {
            listener: PlaneListener::bind_control(
                &path,
                ServerIdentity::over_resolver_for_test(resolver),
                Arc::clone(&p.trust),
                agent_rule(),
                None,
            )
            .unwrap(),
            path,
            _dir: dir,
        };
        let obligation = maknae_proto::WireObligation {
            id: "tool.launch".into(),
            params: Default::default(),
            signature: None,
        };
        let signed = crate::launch_sig::sign_launch(&kernel, obligation).unwrap();
        let now = maknae_io::now_since_epoch().unwrap();
        let verify = || crate::launch_sig::verify_launch(&bundle, "d", &signed, now);

        assert_eq!(verify(), Ok(()));
        assert!(server.dial(ml(&p.int, AGENT), &dialer).await.1.is_ok());
        let kernel_serial = crate::test_pki::identity_serial(&kernel);
        crl.install(&p.int.crl(&[&kernel_serial])).unwrap();
        assert_eq!(
            verify(),
            Err(crate::launch_sig::LaunchSignatureError::NotKernel)
        );
        assert!(server.dial(ml(&p.int, AGENT), &dialer).await.1.is_err());
    }

    #[tokio::test]
    async fn an_expired_crl_still_refuses_what_it_lists_and_admits_the_rest() {
        let p = control_pki();
        let (listed, unlisted) = (ml(&p.int, AGENT), ml(&p.int, AGENT));
        let expired = p
            .int
            .sign_crl(&crl_params(&[&serial_of(&listed)], (2000, 2001)));
        let crl = Crl::none();
        crl.install(&expired).unwrap();
        let server = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &crl));
        assert_eq!(
            server.admits(listed, &p.trust).await,
            Err(RejectReason::ChainOrCa)
        );
        let got = server.admits(unlisted, &p.trust).await;
        assert!(is_agent(&got), "{got:?}");
    }

    #[tokio::test]
    async fn a_crl_from_another_issuer_refuses_the_handshake() {
        let p = control_pki();
        let foreign = listing(&p.root, &[]);
        let control = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &foreign));
        assert_eq!(
            control.admits(ml(&p.int, AGENT), &p.trust).await,
            Err(RejectReason::ChainOrCa)
        );
        let socket = Listening::agent_socket(ml(&p.int, KERNEL), &data_trust(&p, &foreign));
        assert_eq!(
            socket.admits_agent(ml(&p.int, AGENT), &p.pin).await,
            Err(RejectReason::ChainOrCa)
        );
    }

    #[tokio::test]
    async fn a_crl_with_an_issuing_distribution_point_covers_a_leaf_that_names_none() {
        let p = control_pki();
        let (listed, unlisted) = (ml(&p.int, AGENT), ml(&p.int, AGENT));
        let mut params = crl_params(&[&serial_of(&listed)], (2020, 2100));
        params.issuing_distribution_point = Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec!["https://vault.example:8200/v1/maknae-pki-int/crl".into()],
            },
            scope: None,
        });
        let crl = Crl::none();
        crl.install(&p.int.sign_crl(&params)).unwrap();
        let server = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &crl));
        assert_eq!(
            server.admits(listed, &p.trust).await,
            Err(RejectReason::ChainOrCa)
        );
        let got = server.admits(unlisted, &p.trust).await;
        assert!(is_agent(&got), "{got:?}");
    }

    #[tokio::test]
    async fn an_open_stream_ends_when_its_peer_is_listed_and_a_blocked_read_returns() {
        let p = control_pki();
        let (listed, unlisted) = (ml(&p.int, AGENT), ml(&p.int, AGENT));
        let crl = Crl::none();
        let server = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &crl));
        let listed_serial = serial_of(&listed);
        let (to_listed, listed_end) = server.dial(listed, &p.trust).await;
        let (mut to_listed, mut listed_end) = (to_listed.unwrap(), listed_end.unwrap());
        let mut buf = [0u8; 2];
        let (to_unlisted, unlisted_end) = server.dial(unlisted, &p.trust).await;
        let (mut to_unlisted, mut unlisted_end) = (to_unlisted.unwrap(), unlisted_end.unwrap());

        let (blocked, blocked_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut blocked = Some(blocked);
            let mut buf = [0u8; 2];
            let got = std::future::poll_fn(|cx| {
                let polled = tokio::io::AsyncRead::poll_read(
                    std::pin::Pin::new(&mut to_listed),
                    cx,
                    &mut tokio::io::ReadBuf::new(&mut buf),
                );
                if let (true, Some(blocked)) = (polled.is_pending(), blocked.take()) {
                    blocked.send(()).unwrap();
                }
                polled
            })
            .await;
            (to_listed, got)
        });
        blocked_rx.await.unwrap();
        crl.install(&p.int.crl(&[&listed_serial])).unwrap();
        let (mut to_listed, got) = tokio::time::timeout(WITHIN, reader)
            .await
            .expect("the blocked read is woken once its peer is listed")
            .unwrap();
        assert_eq!(
            got.map_err(|e| e.kind()),
            Err(std::io::ErrorKind::ConnectionAborted)
        );
        assert_eq!(
            to_listed.write_all(b"no").await.map_err(|e| e.kind()),
            Err(std::io::ErrorKind::ConnectionAborted)
        );

        listed_end.write_all(b"k1").await.unwrap();
        listed_end.flush().await.unwrap();
        unlisted_end.write_all(b"ok").await.unwrap();
        unlisted_end.flush().await.unwrap();
        tokio::time::timeout(WITHIN, to_unlisted.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ok");
        to_unlisted.write_all(b"up").await.unwrap();
        to_unlisted.flush().await.unwrap();
        tokio::time::timeout(WITHIN, unlisted_end.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"up");
    }

    #[tokio::test]
    async fn a_stream_refused_for_its_peer_stays_refused_when_a_later_list_omits_it() {
        let p = control_pki();
        let listed = ml(&p.int, AGENT);
        let listed_serial = serial_of(&listed);
        let crl = Crl::none();
        let server = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &crl));
        let (to_listed, _listed_end) = server.dial(listed, &p.trust).await;
        let mut to_listed = to_listed.unwrap();
        let mut buf = [0u8; 1];
        for list in [p.int.crl(&[&listed_serial]), p.int.crl(&[])] {
            crl.install(&list).unwrap();
            let read = tokio::time::timeout(WITHIN, to_listed.read(&mut buf)).await;
            assert_eq!(
                read.expect("the read is refused, not left waiting")
                    .map_err(|e| e.kind()),
                Err(std::io::ErrorKind::ConnectionAborted)
            );
            assert_eq!(
                to_listed.write_all(b"no").await.map_err(|e| e.kind()),
                Err(std::io::ErrorKind::ConnectionAborted)
            );
        }
    }

    /// Writes to `stream` until the peer's unread backlog blocks it, then waits on a write, or on
    /// a flush when `flush`. `blocked` is sent once the wait is pending.
    async fn stalled(
        mut stream: AuthenticatedStream,
        flush: bool,
        blocked: tokio::sync::oneshot::Sender<()>,
    ) -> std::io::Result<()> {
        use std::task::Poll;
        let chunk = vec![0u8; 64 * 1024];
        let (mut blocked, mut full) = (Some(blocked), false);
        std::future::poll_fn(|cx| {
            let mut s = std::pin::Pin::new(&mut stream);
            for _ in 0..4096 {
                let polled = match full && flush {
                    true => tokio::io::AsyncWrite::poll_flush(s.as_mut(), cx),
                    false => tokio::io::AsyncWrite::poll_write(s.as_mut(), cx, &chunk).map_ok(drop),
                };
                match polled {
                    Poll::Ready(Ok(())) if !full => continue,
                    Poll::Pending if !full && flush => full = true,
                    Poll::Pending => {
                        full = true;
                        if let Some(blocked) = blocked.take() {
                            blocked.send(()).unwrap();
                        }
                        return Poll::Pending;
                    }
                    done => return done,
                }
            }
            panic!("the peer's backlog never blocked the writer");
        })
        .await
    }

    #[tokio::test]
    async fn a_write_or_a_flush_blocked_on_backpressure_returns_once_the_peer_is_listed() {
        let p = control_pki();
        for flush in [false, true] {
            let listed = ml(&p.int, AGENT);
            let listed_serial = serial_of(&listed);
            let crl = Crl::none();
            let server = Listening::control(ml(&p.int, KERNEL), &control_trust(&p, &crl));
            let (to_listed, _unread) = server.dial(listed, &p.trust).await;
            let (blocked, blocked_rx) = tokio::sync::oneshot::channel();
            let writer = tokio::spawn(stalled(to_listed.unwrap(), flush, blocked));
            blocked_rx.await.unwrap();
            crl.install(&p.int.crl(&[&listed_serial])).unwrap();
            let got = tokio::time::timeout(WITHIN, writer)
                .await
                .unwrap_or_else(|_| panic!("flush {flush}: the blocked writer is woken"))
                .unwrap();
            assert_eq!(
                got.map_err(|e| e.kind()),
                Err(std::io::ErrorKind::ConnectionAborted),
                "flush {flush}"
            );
        }
    }
}
