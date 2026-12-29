//! Gated live loopback — runbook ch.2. Stands up BOTH planes in one process against the
//! operator's real Vault (the kernel dir with its seeded standing raw SecretID, the CLI
//! dir with a `maknae login` token), mints both leaves, and does a real round-trip over
//! the certless client channel (the CLI authenticates the kernel leaf, the kernel
//! captures peer-creds) over a real UDS. #[ignore]; operator-present only.
//!
//!   MAKNAE_KERNEL_CONFIG_DIR=/etc/maknae MAKNAE_CLI_CONFIG_DIR=~/.maknae \
//!     cargo test -p maknae-vault --test live_transport_smoke -- --ignored --nocapture
#![cfg(unix)]
#![allow(clippy::disallowed_methods)]
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
#[ignore = "needs live Vault + a kernel SecretID and a CLI maknae login token + a real UDS (operator-gated)"]
async fn plane_to_plane_roundtrip() {
    maknae_crypto::init().unwrap();
    let kdir = std::env::var("MAKNAE_KERNEL_CONFIG_DIR").expect("set MAKNAE_KERNEL_CONFIG_DIR");
    let cdir = std::env::var("MAKNAE_CLI_CONFIG_DIR").expect("set MAKNAE_CLI_CONFIG_DIR");
    // The socket's parent dir must be owner-only (PlaneListener::bind refuses a
    // group/other-writable dir like /tmp, mode 1777) — create a private 0700 subdir.
    let sockdir = std::env::temp_dir().join(format!("maknae-live-{}", std::process::id()));
    std::fs::create_dir_all(&sockdir).unwrap();
    std::fs::set_permissions(&sockdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = sockdir.join("maknae.sock");

    let kclient = maknae_vault::PlaneClient::from_config_dir(
        std::path::Path::new(&kdir),
        maknae_vault::Plane::Kernel,
    )
    .unwrap();
    kclient.mint().await.expect("kernel mint");
    let kca = maknae_vault::load_ca_pin(std::path::Path::new(&kdir)).unwrap();
    let listener = maknae_vault::PlaneListener::bind(
        &sock,
        maknae_vault::ServerIdentity::attach(&kclient).unwrap(),
        maknae_vault::TrustBundle::from_pins(&[&kca], maknae_vault::Crl::none()).unwrap(),
        &maknae_vault::PeerAuth::Certless,
        None,
    )
    .unwrap();

    let cdir = std::path::Path::new(&cdir);
    let cdoc = maknae_config::load_config(
        cdir,
        &[maknae_config::SectionSpec {
            name: maknae_vault::VAULT_SECTION.to_string(),
            required: true,
        }],
    )
    .unwrap();
    let vault = maknae_vault::vault_config_from_document(&cdoc).unwrap();
    let api =
        maknae_vault::VaultApi::new(&vault.addr, &cdir.join("tls").join("vault-ca.crt")).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = maknae_vault::load_user_token(cdir, api.vault_addr(), now)
        .expect("run `maknae login` with MAKNAE_CONFIG_DIR set to the CLI config dir first");
    let cclient = maknae_vault::PlaneClient::for_user(&cdoc, cdir, token).unwrap();
    cclient.mint().await.expect("cli mint");
    let ctrust = maknae_vault::TrustBundle::from_pins(
        &[&maknae_vault::load_ca_pin(cdir).unwrap()],
        maknae_vault::Crl::none(),
    )
    .unwrap();

    let srv = tokio::spawn(async move {
        // Prompt raw accept, then the bounded handshake — the same anti-DoS split the daemon
        // run-loop drives (accept_raw on the loop, finish_handshake under the semaphore).
        let (raw, creds) = listener.accept_raw().await.expect("accept_raw");
        let mut s = listener
            .finish_handshake(raw, creds, std::time::Duration::from_secs(10))
            .await
            .expect("finish_handshake");
        assert_eq!(s.peer(), &maknae_vault::ChannelPeer::Certless);
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(b"pong!").await.unwrap();
        s.flush().await.unwrap();
        buf
    });
    let mut c = maknae_vault::PlaneConnector::connect(&sock, &cclient, &ctrust)
        .await
        .expect("connect");
    // Deployment-agnostic: assert the plane suffix, not a hard-coded deployment_id.
    let maknae_vault::ChannelPeer::Certified { san: csan, .. } = c.peer() else {
        panic!("cli must see a certified kernel peer, got {:?}", c.peer());
    };
    assert!(
        csan.starts_with("spiffe://") && csan.ends_with("/plane/kernel"),
        "cli must see the kernel plane URI-SAN, got {csan}"
    );
    c.write_all(b"hello").await.unwrap();
    c.flush().await.unwrap();
    let mut resp = [0u8; 5];
    c.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong!");
    assert_eq!(&srv.await.unwrap(), b"hello");
    kclient.shutdown().await.expect("revoke-self on shutdown");
    cclient.shutdown().await.expect("revoke-self on shutdown");
    let _ = std::fs::remove_dir_all(&sockdir);
    println!(
        "LIVE TRANSPORT OK: kernel<->cli certless client channel + peer-creds round-trip over UDS"
    );
}
