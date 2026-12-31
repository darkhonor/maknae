//! Under `fips1403` a Vault that speaks only TLS 1.2 is reached (#574).
#![allow(clippy::disallowed_methods)]
use maknae_crypto::{External, ExternalProfile};
use maknae_io::MaknaeSecret;
use maknae_vault::stub_vault::StubVault;
use maknae_vault::{AgentLogin, SecretsLogin};
use zeroize::Zeroizing;

const LOGIN: &str = "/v1/auth/agents-approle-sentinel/login";
const AUTH_REPLY: &str = r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.sentinel-574","accessor":"a","policies":[],"token_policies":[],"metadata":null,"lease_duration":3600,"renewable":true,"entity_id":"","token_type":"service","orphan":true}}"#;

#[test]
fn a_tls12_only_vault_is_reached_under_fips1403() {
    maknae_crypto::init_with(External {
        profile: ExternalProfile::Fips1403,
        refuse_256_bit_curves: false,
    })
    .unwrap();
    let vault = StubVault::start_tls12(|_, path| match path == LOGIN {
        true => (200, AUTH_REPLY.to_string()),
        false => (500, String::new()),
    });
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("tls")).unwrap();
    std::fs::write(dir.path().join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
    let login = AgentLogin {
        config_dir: dir.path().to_path_buf(),
        addr: vault.addr.clone(),
        approle_mount: "agents-approle-sentinel".into(),
        role_id: "agent-role-id-sentinel".into(),
    };
    let secret = MaknaeSecret::new(Zeroizing::new("s".into())).unwrap();
    let login = SecretsLogin::for_agent(&login, secret).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(login.log_in())
        .unwrap();
    assert_eq!(vault.seen(), [("POST".to_string(), LOGIN.to_string())]);
}
