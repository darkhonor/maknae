//! Test-only stand-ins shared by the module test suites: a fake `maknaed`, a captured journal and
//! a person's scope.

#![cfg(test)]
#![allow(clippy::disallowed_methods)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use maknae_proto::{decode_proxy_frame, encode_proxy_reply, ProxyFrame, ProxyReply};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use crate::audit::Journal;

pub(crate) type Answer = Arc<dyn Fn(&ProxyFrame) -> Option<ProxyReply> + Send + Sync>;

/// A `maknaed` stand-in: records every frame and answers it, after `delay`.
pub(crate) struct FakeKernel {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) frames: Arc<Mutex<Vec<ProxyFrame>>>,
}

impl FakeKernel {
    pub(crate) fn path(&self) -> PathBuf {
        self.dir.path().join("proxy.sock")
    }

    pub(crate) fn frames(&self) -> Vec<String> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .map(|f| format!("{f:?}"))
            .collect()
    }

    pub(crate) fn taken(&self) -> Vec<ProxyFrame> {
        std::mem::take(&mut *self.frames.lock().unwrap())
    }
}

pub(crate) fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

pub(crate) fn start(delay: Duration, answer: Answer) -> FakeKernel {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let listener = UnixListener::bind(dir.path().join("proxy.sock")).unwrap();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&frames);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
            tokio::spawn(async move {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                s.read_exact(&mut body).await.unwrap();
                let frame = decode_proxy_frame(&body).unwrap();
                let reply = answer(&frame);
                seen.lock().unwrap().push(frame);
                tokio::time::sleep(delay).await;
                if let Some(reply) = reply {
                    let out = encode_proxy_reply(&reply).unwrap();
                    let _ = s.write_all(&(out.len() as u32).to_be_bytes()).await;
                    let _ = s.write_all(&out).await;
                }
            });
        }
    });
    FakeKernel { dir, frames }
}

pub(crate) fn journal() -> (Journal, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lines);
    (Arc::new(move |l| seen.lock().unwrap().push(l)), lines)
}

/// A person's scope: no agent and no task.
pub(crate) fn a_person() -> maknae_proto::desired::WorkScope {
    maknae_proto::desired::WorkScope {
        uid: 1000,
        agent: None,
        task: None,
        since: 0,
    }
}

pub(crate) const DOMAIN: &str = "sentinel-875-proxy";

/// A leaf's chain and PKCS#8 key.
pub(crate) type Dialer = (
    Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
    Vec<u8>,
);

/// A test root and intermediate, and the proxy's and the kernel's leaves under them.
pub(crate) struct Pki {
    pub(crate) root: maknae_vault::test_pki::TestCa,
    pub(crate) int: maknae_vault::test_pki::TestCa,
}

impl Pki {
    pub(crate) fn new() -> Self {
        maknae_crypto::init().unwrap();
        let root = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let int = root.intermediate("maknae-int", &maknae_crypto::rcgen::PKCS_ML_DSA_87);
        Self { root, int }
    }

    pub(crate) fn as_plane(&self, plane: maknae_vault::Plane) -> Dialer {
        self.int.leaf_der(
            &plane.uri_san(DOMAIN),
            &maknae_crypto::rcgen::PKCS_ML_DSA_87,
        )
    }

    pub(crate) fn kernel(&self) -> Dialer {
        self.as_plane(maknae_vault::Plane::Kernel)
    }

    pub(crate) fn trust(&self) -> Arc<maknae_vault::ControlTrust> {
        self.trust_over(maknae_vault::Crl::none())
    }

    pub(crate) fn trust_over(
        &self,
        crl: Arc<maknae_vault::Crl>,
    ) -> Arc<maknae_vault::ControlTrust> {
        maknae_vault::ControlTrust::from_pin(&self.root.pin_over(&self.int), crl).unwrap()
    }

    /// The proxy's control listener on a socket bound at `path`, under a proxy leaf; on the runtime.
    pub(crate) fn listener(&self, path: &std::path::Path) -> maknae_vault::PlaneListener {
        self.listener_over(path, maknae_vault::Crl::none())
    }

    /// As `listener`, checking the kernel's leaf against `crl`.
    pub(crate) fn listener_over(
        &self,
        path: &std::path::Path,
        crl: Arc<maknae_vault::Crl>,
    ) -> maknae_vault::PlaneListener {
        let (chain, key) = self.as_plane(maknae_vault::Plane::Proxy);
        let fd = std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(path).unwrap());
        maknae_vault::PlaneListener::control_from_inherited(
            fd,
            maknae_vault::ServerIdentity::from_leaf_for_test(chain, key),
            self.trust_over(crl),
            maknae_vault::SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
        )
        .unwrap()
    }

    /// A standing session to the endpoint at `path`, presenting `dialer`'s leaf.
    pub(crate) async fn dial(
        &self,
        path: &std::path::Path,
        (chain, key): Dialer,
    ) -> Result<Session, maknae_vault::VaultError> {
        maknae_vault::PlaneConnector::connect_control_as_for_test(
            path,
            chain,
            key,
            &self.trust(),
            maknae_vault::SanRule::for_plane(maknae_vault::Plane::Proxy, DOMAIN),
        )
        .await
        .map(Session)
    }
}

/// The kernel's end of a standing session.
pub(crate) struct Session(pub(crate) maknae_vault::AuthenticatedStream);

impl Session {
    pub(crate) async fn send(&mut self, down: &maknae_proto::desired::StandingDown) {
        maknae_vault::framed::write_framed(&mut self.0, down)
            .await
            .unwrap();
    }

    /// The next answer, or `None` once the member has closed the session or 10 s have passed.
    pub(crate) async fn ack(&mut self) -> Option<maknae_proto::desired::Ack> {
        let read =
            maknae_vault::framed::read_framed::<maknae_proto::desired::StandingUp, _>(&mut self.0);
        match tokio::time::timeout(Duration::from_secs(10), read).await {
            Ok(Ok(maknae_proto::desired::StandingUp::Ack(ack))) => Some(ack),
            Ok(Err(_)) | Err(_) => None,
        }
    }

    /// Sends `state` and reads answers until one reports it applied; `None` once the session
    /// ends or 10 s have passed.
    pub(crate) async fn applied(
        &mut self,
        state: maknae_proto::desired::State<maknae_proto::desired::Resource>,
    ) -> Option<maknae_proto::desired::Ack> {
        let through = maknae_proto::desired::Applied::Through(state.generation);
        self.send(&maknae_proto::desired::StandingDown::State(state))
            .await;
        let answered = async {
            loop {
                let ack = self.ack().await?;
                if ack.applied == through {
                    return Some(ack);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), answered)
            .await
            .ok()
            .flatten()
    }
}

/// The state `stopped` at `generation` of epoch 7.
pub(crate) fn state(
    generation: u64,
    stopped: Vec<maknae_proto::desired::Resource>,
) -> maknae_proto::desired::State<maknae_proto::desired::Resource> {
    maknae_proto::desired::State {
        epoch: 7,
        generation,
        stopped,
    }
}

pub(crate) fn proxy_plane() -> maknae_config::ProxyPlane {
    maknae_config::ProxyPlane {
        vault_addr: "https://127.0.0.1:1".into(),
        plane: maknae_config::EgressPlane {
            trust_domain: DOMAIN.into(),
            pki_int_mount: "pki-int".into(),
            plane_key: "ml-dsa-87".into(),
            approle_mount: "maknae-proxy-approle".into(),
        },
    }
}

/// A proxy plane client over `pki`'s pins, with its SecretID in a credentials directory and a
/// Vault no one answers.
pub(crate) fn offline_client(
    pki: &Pki,
) -> (
    tempfile::TempDir,
    tempfile::TempDir,
    Arc<maknae_vault::PlaneClient>,
) {
    let (dir, creds, login) = offline_login(pki);
    let client = maknae_vault::PlaneClient::for_proxy(&login, creds.path().to_str()).unwrap();
    (dir, creds, Arc::new(client))
}

pub(crate) fn offline_login(
    pki: &Pki,
) -> (
    tempfile::TempDir,
    tempfile::TempDir,
    maknae_vault::EgressLogin,
) {
    let dir = tempfile::tempdir().unwrap();
    let creds = tempfile::tempdir().unwrap();
    std::fs::write(
        creds.path().join(maknae_vault::PROXY_SECRET_ID_CRED_NAME),
        "secret-sentinel\n",
    )
    .unwrap();
    for (name, pem) in [
        (maknae_vault::ROOT_CA_FILE, pki.root.pem()),
        (maknae_vault::INT_CA_FILE, pki.int.pem()),
        (maknae_vault::EGRESS_VAULT_CA_FILE, pki.root.pem()),
    ] {
        std::fs::write(dir.path().join(name), pem).unwrap();
    }
    let login =
        crate::control::login(dir.path(), &proxy_plane(), |_| Ok("role-sentinel".into())).unwrap();
    (dir, creds, login)
}
