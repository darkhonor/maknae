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
    armed(client, trust, &login.trust_domain)
}

fn armed(
    client: PlaneClient,
    trust: Arc<ControlTrust>,
    trust_domain: &str,
) -> Result<Plane, String> {
    let identity = ServerIdentity::attach(&client).map_err(|e| format!("the plane leaf: {e}"))?;
    let kernel = SanRule::for_plane(maknae_vault::Plane::Kernel, trust_domain);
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
    pub(crate) within: Duration,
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
        let order = match tokio::time::timeout(self.within, read_framed(&mut stream)).await {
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
        match tokio::time::timeout(self.within, write_framed(&mut stream, &reply)).await {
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

async fn read_framed<T: Framed, R: AsyncRead + Unpin>(r: &mut R) -> io::Result<T> {
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    r.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(io::Error::other)
}

async fn write_framed<T: Framed, W: AsyncWrite + Unpin>(w: &mut W, v: &T) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    w.write_all(&frame).await?;
    w.flush().await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_frames::{order, Rig, DOMAIN};
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_vault::Audience;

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

        let client = PlaneClient::for_egress(&login, creds.path().to_str()).unwrap();
        let trust = ControlTrust::from_pin(&rig.root.pin_over(&rig.int)).unwrap();
        let armed = armed(client, Arc::clone(&trust), DOMAIN).unwrap();
        assert_eq!(
            armed.kernel,
            SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN)
        );
        assert!(Arc::ptr_eq(&armed.trust, &trust));
        let again = ServerIdentity::attach(&armed.client)
            .err()
            .map(|e| e.to_string());
        assert!(again.is_some_and(|e| e.contains("already backs a listener")));
    }

    struct Panicking(maknae_config::MintingConfig);

    impl MintFrames for Panicking {
        fn config(&self) -> Result<&maknae_config::MintingConfig, &'static str> {
            Ok(&self.0)
        }

        fn mint(
            &self,
            _: &maknae_deputy::mint::admit::AdmittedMint<'_>,
        ) -> (
            maknae_proto::MintReply,
            maknae_deputy::mint::minter::LiveTokens,
        ) {
            unreachable!()
        }

        fn revoke(
            &self,
            _: &RevokeRequest,
            _: &maknae_config::AgentId,
            _: &maknae_config::GithubAppConfig,
        ) -> RevokeReply {
            panic!("sentinel-874-revoke")
        }

        fn revoke_all(&self, _: maknae_deputy::mint::minter::LiveTokens) {}
    }

    fn deploy() -> maknae_config::MintingConfig {
        maknae_config::MintingConfig {
            vault: maknae_config::MintVault {
                approle_mount: "approle".into(),
            },
            github_apps: std::collections::BTreeMap::from([(
                "deploy".to_string(),
                maknae_config::GithubAppConfig {
                    app_id: 1,
                    installation_id: 2,
                    host: "github.example".into(),
                    api: maknae_config::ApiBase::parse("https://api.github.example").unwrap(),
                    transit_mount: "transit".into(),
                    transit_key: "deploy-app".into(),
                },
            )]),
        }
    }

    #[test]
    fn an_order_that_is_not_one_or_whose_revoke_panics_is_journalled_and_unanswered() {
        let rig = Rig::new();
        let junk = [0u8, 0, 0, 3, 0xff, 0xff, 0xff].to_vec();
        let oversize = ((maknae_proto::EGRESS_ORDER_MAX + 1) as u32)
            .to_be_bytes()
            .to_vec();
        let encoded = maknae_proto::launch_wire::encode_frame(&order())
            .unwrap()
            .to_vec();
        let mint: Arc<dyn MintFrames> = Arc::new(Panicking(deploy()));
        let (outcomes, said) = rig.exchanged(
            Some(Arc::clone(&mint)),
            0,
            vec![
                (rig.kernel(), junk),
                (rig.kernel(), oversize),
                (rig.kernel(), encoded),
            ],
        );
        assert_eq!(outcomes, [None, None, None]);
        let unreadable = said
            .iter()
            .filter(|l| l.starts_with("control order unreadable: "))
            .count();
        assert_eq!(unreadable, 2, "{said:?}");
        assert!(
            said.iter().any(|l| l.starts_with("control revoke ended: ")),
            "{said:?}"
        );
    }

    #[test]
    fn a_connection_past_every_slot_is_closed_unanswered() {
        let rig = Rig {
            within: Duration::from_secs(10),
            ..Rig::new()
        };
        let (outcomes, said) = rig.exchanged(
            None,
            CONNECTIONS,
            vec![(
                rig.kernel(),
                maknae_proto::launch_wire::encode_frame(&order())
                    .unwrap()
                    .to_vec(),
            )],
        );
        assert_eq!(outcomes, [None]);
        assert!(
            said.iter()
                .any(|l| l == "control connection closed unanswered: every slot is busy"),
            "{said:?}"
        );
    }

    #[test]
    fn an_order_not_sent_in_time_is_journalled_and_unanswered() {
        let rig = Rig::new();
        let (outcomes, said) = rig.exchanged(None, 0, vec![(rig.kernel(), Vec::new())]);
        assert_eq!(outcomes, [None]);
        assert!(
            said.iter().any(|l| l == "control order not read in time"),
            "{said:?}"
        );
    }
}
