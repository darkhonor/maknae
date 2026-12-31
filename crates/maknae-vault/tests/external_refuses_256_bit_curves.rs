//! With the 256-bit curves refused, a Vault whose certificate key is P-256 is never sent a
//! request, and one on P-384 is (#574).
#![allow(clippy::disallowed_methods)]
use maknae_crypto::rcgen;
use maknae_crypto::{External, ExternalProfile};
use maknae_io::MaknaeSecret;
use maknae_vault::stub_vault::StubVault;
use maknae_vault::{AgentLogin, SecretsLogin};
use zeroize::Zeroizing;

const LOGIN: &str = "/v1/auth/agents-approle-sentinel/login";

fn stub(alg: &'static rcgen::SignatureAlgorithm) -> StubVault {
    StubVault::start_with_leaf(alg, |_, path| match path == LOGIN {
        true => (200, AUTH_REPLY.to_string()),
        false => (500, String::new()),
    })
}

fn log_in(vault: &StubVault) -> Result<(), maknae_vault::VaultError> {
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
    let login = SecretsLogin::for_agent(&login, secret)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(login.log_in())
}

#[test]
fn a_p256_vault_is_refused_before_any_request_and_a_p384_one_is_not() {
    maknae_crypto::init_with(External {
        profile: ExternalProfile::Preferred,
        refuse_256_bit_curves: true,
    })
    .unwrap();
    let p256 = stub(&rcgen::PKCS_ECDSA_P256_SHA256);
    assert!(log_in(&p256).is_err());
    assert_eq!(p256.seen(), []);
    let p384 = stub(&rcgen::PKCS_ECDSA_P384_SHA384);
    log_in(&p384).unwrap();
    assert_eq!(p384.seen(), [("POST".to_string(), LOGIN.to_string())]);
}

const AUTH_REPLY: &str = r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.sentinel-574","accessor":"a","policies":[],"token_policies":[],"metadata":null,"lease_duration":3600,"renewable":true,"entity_id":"","token_type":"service","orphan":true}}"#;
