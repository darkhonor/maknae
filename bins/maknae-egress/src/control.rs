//! The Egress Daemon's control-plane endpoint (#874): its plane leaf, and the kernel's orders,
//! one per connection, admitted from the kernel alone.

use crate::serve::MintFrames;
use maknae_deputy::mint::admit::admit_revoke;
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len, Framed};
use maknae_proto::{EgressOrder, EgressOrderReply, MintRefusal, RevokeReply, RevokeRequest};
use maknae_vault::{
    AuthenticatedStream, ControlTrust, EgressLogin, KernelOnly, PlaneClient, PlaneListener,
    RawAcceptError, SanRule, ServerIdentity,
};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub(crate) const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);
/// Each read and write of an order connection; the revoke between them is bounded by its own
/// forge call.
pub(crate) const ORDER_WITHIN: Duration = Duration::from_secs(10);
pub(crate) const CONNECTIONS: usize = 8;
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

pub(crate) type Say = Arc<dyn Fn(&str) + Send + Sync>;

/// The daemon's plane identity: its client, the leaf it serves and the kernel's trust.
pub(crate) struct Plane {
    pub(crate) client: Arc<PlaneClient>,
    pub(crate) identity: Arc<ServerIdentity>,
    pub(crate) trust: Arc<ControlTrust>,
    pub(crate) kernel: SanRule,
}

/// Logs in and mints the leaf the endpoint serves; any failure refuses the start.
pub(crate) async fn plane(
    login: &EgressLogin,
    credentials_dir: Option<&str>,
) -> Result<Plane, String> {
    let ca = maknae_vault::load_ca_pin_in(&login.ca_dir)
        .map_err(|e| format!("the plane CA pins: {e}"))?;
    let trust = ControlTrust::from_pin(&ca).map_err(|e| format!("the plane CA pins: {e}"))?;
    let client = PlaneClient::for_egress(login, credentials_dir)
        .map_err(|e| format!("the plane client: {e}"))?;
    client
        .mint()
        .await
        .map_err(|e| format!("the plane leaf: {e}"))?;
    let identity = ServerIdentity::attach(&client).map_err(|e| format!("the plane leaf: {e}"))?;
    let kernel = SanRule::for_plane(maknae_vault::Plane::Kernel, &login.trust_domain);
    Ok(Plane {
        client: Arc::new(client),
        identity,
        trust,
        kernel,
    })
}

/// Who the endpoint answers, and with what.
pub(crate) struct Control {
    pub(crate) kernel: KernelOnly,
    pub(crate) mint: Option<Arc<dyn MintFrames>>,
    pub(crate) say: Say,
}

/// Serves orders from `listener` until it is dropped; accept failures are journalled and retried.
pub(crate) async fn serve(listener: PlaneListener, control: Arc<Control>) {
    let listener = Arc::new(listener);
    let permits = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let (raw, creds) = match listener.accept_raw().await {
            Ok(got) => got,
            Err(e) => {
                (control.say)(&format!("control accept failed: {e}"));
                if let RawAcceptError::Accept(_) = e {
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            (control.say)("control connection closed unanswered: every slot is busy");
            continue;
        };
        let (listener, control) = (Arc::clone(&listener), Arc::clone(&control));
        tokio::spawn(async move {
            let _permit = permit;
            let uid = creds.uid;
            match listener
                .finish_handshake(raw, creds, HANDSHAKE_WITHIN)
                .await
            {
                Ok(stream) => control.order(stream).await,
                Err(why) => (control.say)(&format!(
                    "control connection refused: uid {uid}: {:?}",
                    why.reason
                )),
            }
        });
    }
}

impl Control {
    /// One order connection: refused before its first frame unless its peer is the kernel.
    pub(crate) async fn order(&self, mut stream: AuthenticatedStream) {
        if let Err(why) = self.kernel.admit(&stream) {
            let uid = stream.peer_creds().uid;
            (self.say)(&format!("control connection refused: uid {uid}: {why:?}"));
            return;
        }
        let order = match tokio::time::timeout(ORDER_WITHIN, read_framed(&mut stream)).await {
            Ok(Ok(order)) => order,
            Ok(Err(e)) => return (self.say)(&format!("control order unreadable: {e}")),
            Err(_) => return (self.say)("control order not read in time"),
        };
        let reply = match order {
            EgressOrder::Revoke(req) => {
                let mint = self.mint.clone();
                let revoked =
                    tokio::task::spawn_blocking(move || revoke(mint.as_deref(), &req)).await;
                match revoked {
                    Ok(reply) => EgressOrderReply::Revoke(reply),
                    Err(e) => return (self.say)(&format!("control revoke ended: {e}")),
                }
            }
        };
        match tokio::time::timeout(ORDER_WITHIN, write_framed(&mut stream, &reply)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => (self.say)(&format!("control reply not delivered: {e}")),
            Err(_) => (self.say)("control reply not delivered in time"),
        }
    }
}

/// A revoke, decided as the data socket decided it: absent minting refuses it `Request`,
/// unavailable minting `Signer`, an inadmissible request by its own refusal.
pub(crate) fn revoke(minting: Option<&dyn MintFrames>, req: &RevokeRequest) -> RevokeReply {
    let Some(m) = minting else {
        return RevokeReply::Refused(MintRefusal::Request);
    };
    match m.config() {
        Err(why) => {
            crate::serve::unavailable("revoke", &req.task, &req.agent, why);
            RevokeReply::Refused(MintRefusal::Signer)
        }
        Ok(config) => match admit_revoke(req, Some(config)) {
            Err(r) => RevokeReply::Refused(r),
            Ok((agent, _, app)) => m.revoke(req, &agent, app),
        },
    }
}

pub(crate) async fn read_framed<T: Framed, R: AsyncRead + Unpin>(r: &mut R) -> io::Result<T> {
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    r.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(io::Error::other)
}

pub(crate) async fn write_framed<T: Framed, W: AsyncWrite + Unpin>(
    w: &mut W,
    v: &T,
) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    w.write_all(&frame).await?;
    w.flush().await
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
pub(crate) mod tests {
    use super::*;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_crypto::rcgen::PKCS_ML_DSA_87;
    use maknae_crypto::rustls::pki_types::CertificateDer;
    use maknae_vault::test_pki::TestCa;
    use maknae_vault::{Audience, PlaneConnector};
    use std::os::fd::OwnedFd;
    use std::sync::Mutex;

    pub(crate) const DOMAIN: &str = "sentinel-874-egress";

    pub(crate) type Dialer = (Vec<CertificateDer<'static>>, Vec<u8>);

    pub(crate) struct Rig {
        root: TestCa,
        int: TestCa,
        pub(crate) kernel_uid: u32,
    }

    impl Rig {
        pub(crate) fn new() -> Self {
            maknae_crypto::init().unwrap();
            let root = TestCa::new(PlaneKey::MlDsa87);
            let int = root.intermediate("maknae-int", &PKCS_ML_DSA_87);
            Self {
                root,
                int,
                kernel_uid: maknae_io::effective_uid(),
            }
        }

        pub(crate) fn as_plane(&self, plane: maknae_vault::Plane) -> Dialer {
            self.int.leaf_der(&plane.uri_san(DOMAIN), &PKCS_ML_DSA_87)
        }

        pub(crate) fn kernel(&self) -> Dialer {
            self.as_plane(maknae_vault::Plane::Kernel)
        }

        /// Serves the endpoint, sends each order from its dialer on its own connection and
        /// returns each reply and what the endpoint journalled.
        pub(crate) fn ordered(
            &self,
            mint: Option<Arc<dyn MintFrames>>,
            orders: Vec<(Dialer, EgressOrder)>,
        ) -> (Vec<Option<EgressOrderReply>>, Vec<String>) {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let dir = tempfile::tempdir_in("/tmp").unwrap();
            let path = dir.path().join("control.sock");
            let said = Arc::new(Mutex::new(Vec::new()));
            let journal = Arc::clone(&said);
            let control = Arc::new(Control {
                kernel: KernelOnly::new(self.kernel_uid, false),
                mint,
                say: Arc::new(move |l: &str| journal.lock().unwrap().push(l.to_string())),
            });
            let trust = ControlTrust::from_pin(&self.root.pin_over(&self.int)).unwrap();
            let (chain, key) = self.as_plane(maknae_vault::Plane::Egress);
            let outcomes = rt.block_on(async {
                let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
                let listener = PlaneListener::control_from_inherited(
                    fd,
                    ServerIdentity::from_leaf_for_test(chain, key),
                    Arc::clone(&trust),
                    SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
                )
                .unwrap();
                let serving = tokio::spawn(serve(listener, control));
                let mut outcomes = Vec::new();
                for ((chain, key), order) in orders {
                    outcomes.push(
                        tokio::time::timeout(
                            Duration::from_secs(20),
                            dial(&path, chain, key, &trust, &order),
                        )
                        .await
                        .expect("an order connection ends"),
                    );
                }
                serving.abort();
                let _ = serving.await;
                outcomes
            });
            drop(rt);
            let said = said.lock().unwrap().clone();
            (outcomes, said)
        }
    }

    async fn dial(
        path: &std::path::Path,
        chain: Vec<CertificateDer<'static>>,
        key: Vec<u8>,
        trust: &Arc<ControlTrust>,
        order: &EgressOrder,
    ) -> Option<EgressOrderReply> {
        let mut stream = PlaneConnector::connect_control_as_for_test(
            path,
            chain,
            key,
            trust,
            SanRule::for_plane(maknae_vault::Plane::Egress, DOMAIN),
        )
        .await
        .ok()?;
        write_framed(&mut stream, order).await.ok()?;
        read_framed(&mut stream).await.ok()
    }

    pub(crate) fn order() -> EgressOrder {
        EgressOrder::Revoke(RevokeRequest {
            task: "task-1".into(),
            agent: "coder".into(),
            class: "git-write".into(),
            kind: "github-app-installation".into(),
            app: "deploy".into(),
            set: 0,
            for_revocation: maknae_proto::SealedCredentialBytes::new(vec![
                5;
                maknae_proto::SEALED_KEY_MIN_BYTES
            ])
            .unwrap(),
        })
    }

    #[test]
    fn the_control_endpoint_admits_only_the_kernel() {
        let rig = Rig::new();
        let refused = || {
            Some(EgressOrderReply::Revoke(RevokeReply::Refused(
                MintRefusal::Request,
            )))
        };
        let (outcomes, said) = rig.ordered(
            None,
            vec![
                (rig.kernel(), order()),
                (rig.as_plane(maknae_vault::Plane::Egress), order()),
                (
                    rig.as_plane(maknae_vault::Plane::Runner(Audience::People)),
                    order(),
                ),
                (rig.kernel(), order()),
            ],
        );
        assert_eq!(outcomes, [refused(), None, None, refused()], "{said:?}");

        let rig = Rig {
            kernel_uid: rig.kernel_uid + 1,
            ..rig
        };
        let (outcomes, said) = rig.ordered(None, vec![(rig.kernel(), order())]);
        assert_eq!(outcomes, [None]);
        assert!(
            said.iter()
                .any(|l| l.starts_with("control connection refused: uid ")),
            "{said:?}"
        );
    }

    #[test]
    fn egress_refuses_to_start_without_its_leaf() {
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let creds = tempfile::tempdir().unwrap();
        std::fs::write(
            creds.path().join(maknae_vault::EGRESS_SECRET_ID_CRED_NAME),
            "secret-sentinel\n",
        )
        .unwrap();
        let login = EgressLogin {
            addr: "https://127.0.0.1:1".into(),
            trust_domain: DOMAIN.into(),
            pki_int_mount: "pki-int".into(),
            plane_key: PlaneKey::MlDsa87,
            approle_mount: "maknae-egress-approle".into(),
            role_id: "role-sentinel".into(),
            credential: maknae_vault::EGRESS_SECRET_ID_CRED_NAME.into(),
            ca_dir: dir.path().to_path_buf(),
            keychain_dir: dir.path().to_path_buf(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let started = |login: &EgressLogin| {
            rt.block_on(plane(login, creds.path().to_str()))
                .err()
                .expect("no leaf, no start")
        };
        assert!(started(&login).starts_with("the plane CA pins: "));
        for (name, pem) in [
            (maknae_vault::ROOT_CA_FILE, rig.root.pem()),
            (maknae_vault::INT_CA_FILE, rig.int.pem()),
            (
                maknae_vault::EGRESS_VAULT_CA_FILE,
                crate::opener::tests::TEST_CA_PEM,
            ),
        ] {
            std::fs::write(dir.path().join(name), pem).unwrap();
        }
        let blank = EgressLogin {
            role_id: " ".into(),
            ..login.clone()
        };
        assert!(started(&blank).starts_with("the plane client: "));
        let why = started(&login);
        assert!(why.starts_with("the plane leaf: "), "{why}");
    }
}
