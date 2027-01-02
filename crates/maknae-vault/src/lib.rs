//! maknae-vault — shared, NON-PRIVILEGED plane and Vault client (ADR-0005, amended by
//! ADR-0018): the plane leaf asked of the kernel's issue socket and held in memory only,
//! the agent's own AppRole login for its secrets, the CA-pin loader and URI-SAN verifier.
//! FIPS: the runtime `.fips()` assertion (`maknae_crypto::assert_fips_provider`) is
//! authoritative; the load-bearing install-before-first-Vault-client ordering keeps
//! vaultrs's reqwest on the FIPS provider (spec §6.1).
#![forbid(unsafe_code)]

#[cfg(unix)]
mod accounts;
#[cfg(unix)]
mod admit;
pub mod agent_enroll;
mod api_request;
mod api_shape;
mod auth;
mod ca;
mod client;
mod config;
mod crl;
mod csr;
mod csr_gen;
mod env;
mod error;
mod external;
pub mod framed;
pub mod graph_hold;
mod graph_key_io;
pub mod graph_sig;
mod http;
#[cfg(unix)]
mod issue;
mod issuer_key_io;
mod issuing;
mod keychain;
mod keychain_policy;
pub mod launch_sig;
mod operator;
mod password_line;
mod peer_auth;
mod pki_sign;
mod plane;
mod refusal;
mod resolver;
mod seal_key_io;
#[cfg(unix)]
mod seal_pub_io;
#[cfg(unix)]
mod seal_pub_store;
mod secret_io;
mod secret_source;
mod secrets_login;
#[cfg(unix)]
mod socket;
pub mod standing;
#[cfg(unix)]
mod stream;
#[cfg(any(test, feature = "test-support"))]
pub mod stub_vault;
mod supervisor;
mod supervisor_run;
pub mod task_sig;
#[cfg(any(test, feature = "test-support"))]
pub mod test_pki;
mod tls;
mod tls_config;
#[cfg(unix)]
mod token_record;
#[cfg(unix)]
mod token_store;
mod transit;
mod trust_bundle;
mod user_login;
mod vault_api;
mod verify;
mod wrap;
#[cfg(unix)]
pub use accounts::{account_uid, NssAccounts};
#[cfg(unix)]
pub use admit::{KernelOnly, MemberDialError, MemberEnd};
pub use api_request::{vault_host_port, VaultHost};
pub use api_shape::{WrapMismatch, MAX_TOKEN_BYTES, MAX_VAULT_BODY_BYTES};
pub use auth::{AppRoleAuth, AuthMethod, VaultToken};
pub use ca::{
    certificate_der_from_pem, certificate_pem, certificate_public_key, load_owned_bundle,
    load_owned_ca_pin_in, load_owned_certificate, CaBundle, CLIENT_CA_FILE, INT_CA_FILE,
    OWN_ISSUER_FILE, ROOT_CA_FILE,
};
pub use client::{PlaneClient, PlaneIdentity};
pub use config::{
    deployment_id_of, error_chain, user_auth_from_value, validate_deployment_id,
    validate_vault_url, vault_config_from_document, vault_error_text, UserAuth, UserAuthConfig,
    UserAuthMethod, VaultConfig, DEFAULT_USERPASS_MOUNT, EGRESS_VAULT_CA_FILE, VAULT_SECTION,
};
pub use crl::{encode_list, Crl, CrlParts, GraphParts, CRL_MAX_BYTES};
pub use csr_gen::generate_plane_csr;
pub use env::{scrub_with, NEVER_SCRUB_ENV, SCRUBBED_ENV};
pub use error::VaultError;
pub use external::{
    init_crypto, init_crypto_holding, init_holding, load_settings, render_settings,
    settings_from_document, settings_from_loaded, settings_of, side_status, ExternalError,
    Settings, HOST_EXTERNAL_PATH, REWRITE_THE_COPY,
};
pub use graph_key_io::read_graph_key;
#[cfg(unix)]
pub use issue::{
    identity_key_credential, identity_key_from_hex, identity_public_from_hex,
    identity_registry_file, next_leaf_wait, proof_bytes, read_agent_identity_key,
    read_identity_key, runner_identity_key_credential, verify_proof, IdentityKey, LeafSource,
    SocketIssuer, BINDING_LEN, IDENTITY_REGISTRY_DIR, ISSUE_WITHIN, LEAF_WAIT_FIRST, LEAF_WAIT_MAX,
};
pub use issuer_key_io::read_issuer_key;
pub use issuing::{distinct_issuing_cas, issuing_cas, outside_issuing_ca, IssuingCas};
#[cfg(target_os = "macos")]
pub use keychain::read_plane_key;
pub use keychain_policy::{
    agent_identity_keychain_item, agent_keychain_item, daemon_keychain_pointer, gate,
    graph_keychain_pointer, issuer_keychain_pointer, parse_pointer, pointer_document,
    pointer_document_for, read_agent_gated, read_agent_identity_gated, read_egress_seal_key_gated,
    read_gated, KeychainDelete, KeychainItem, KeychainPlane, AGENT_IDENTITY_KEYCHAIN_SERVICE,
    CLI_TOKEN_KEYCHAIN_ITEM, DAEMON_ACCOUNT_ALTERNATE, KEYCHAIN_ACCOUNT, KEYCHAIN_ACCOUNT_REST,
    SYSTEM_KEYCHAIN,
};
pub use maknae_io::peer_identity::{
    creds_match_listener_uid, creds_match_uid, listener_uid_is, peer_uid_is,
};
pub use maknae_io::peercred::PeerCreds;
#[cfg(unix)]
pub use maknae_plane::SenderVerdict;
pub use operator::{operator_token, EntityAlias, EntityFacts, OperatorClient};
pub use password_line::{PasswordFeed, PasswordLine};
pub use peer_auth::{ChannelPeer, PeerAuth, Role, SanRule};
pub use pki_sign::{check_returned, Asked, Clock, Returned, VaultCa, VAULT_CLOCK_ALLOWANCE};
pub use plane::{agent_uri_san, helper_uri_san, Audience, Plane, PlaneSubject, HELPER_ROLE_PREFIX};
pub use refusal::crypto_refusal_message;
pub use seal_key_io::{read_daemon_secret_id, read_egress_seal_key, read_egress_secret_id};
#[cfg(unix)]
pub use seal_pub_io::{read_public_issuer, read_seal_pub};
#[cfg(unix)]
pub use seal_pub_store::{
    linux_home_from_os_release, public_home_dir, seal_pub_path, SealPubHome,
    MAX_PUBLIC_ISSUER_BYTES, MAX_SEAL_PUB_BYTES,
};
pub use secret_io::read_agent_secret;
pub use secret_source::{
    credentials_directory_env, daemon_sealed_credential, generate_graph_key, graph_key_from_bytes,
    graph_key_from_hex, issuer_key_from_hex, issuer_sealed_credential, resolve_agent_secret_source,
    resolve_daemon_secret_source, resolve_egress_seal_key_source, resolve_graph_key_source,
    resolve_issuer_key_source, seal_key_from_hex, seal_key_to_hex, DaemonSecretSource,
    EgressSealKeySource, GraphKeySource, IssuerKeySource, SecretSourceError,
    AGENT_IDENTITY_KEY_CRED_NAME, CLIENT_ISSUER_KEY_CRED_NAME, DAEMON_SECRET_ID_CRED_NAME,
    EGRESS_IDENTITY_KEY_CRED_NAME, EGRESS_SEAL_KEY_CRED_NAME, EGRESS_SECRET_ID_CRED_NAME,
    GRAPH_KEY_BYTES, GRAPH_KEY_CRED_NAME, HELPER_IDENTITY_KEY_CRED_NAME, ISSUER_KEY_CRED_NAME,
    MAX_AGENT_SECRET_BYTES, MAX_ISSUER_KEY_BYTES, PROXY_IDENTITY_KEY_CRED_NAME,
    ROOT_CA_KEY_CRED_NAME, SEAL_KEY_BYTES,
};
pub use secrets_login::{
    AgentLogin, RevokeFailure, SecretsLogin, PLANE_HTTP_TIMEOUT, PLANE_SHUTDOWN_BOUND,
};
#[cfg(unix)]
pub use socket::bind_listener as bind_group_gated_uds;
#[cfg(unix)]
pub use socket::probe_bindable;
#[cfg(unix)]
pub use socket::SocketAccess;
#[cfg(unix)]
pub use stream::{
    AcceptRejection, AuthenticatedStream, PlaneConnector, PlaneListener, RawAcceptError,
    RawPlaneConn, RejectReason, ServerIdentity,
};
pub use tls_config::{
    tls_from_section, unsupported_ca, CaChoice, CertManagerAuth, CertManagerConfig, IssuerRef,
    TlsConfig, TlsSide, VaultCaAuth, VaultCaConfig,
};
#[cfg(unix)]
pub use token_record::{
    check_vault_url, custody_for_store, custody_label, StoredToken, SystemdCreds, TokenCustody,
    MAX_TOKEN_RECORD_BYTES, MAX_VAULT_URL_BYTES, TOKEN_CREDS_FILE, TOKEN_EXPIRY_MARGIN,
    TOKEN_RESIDUAL_FILE, USER_CREDS_MIN_SYSTEMD,
};
#[cfg(unix)]
pub use token_store::{erase_user_token, observe_systemd_creds, read_user_token, store_user_token};
pub use transit::{parse_transit_signature, ServiceLogin, TRANSIT_SIGN_INPUT_MAX_BYTES};
pub use trust_bundle::ControlTrust;
pub use user_login::{
    password, user_token, userpass_username_is_acceptable, UserLogin, MAX_PASSWORD_BYTES,
    MAX_USERNAME_BYTES,
};
pub use vault_api::{VaultApi, VAULT_API_TIMEOUT};
pub use verify::{leaf_not_after, leaf_serial, verify_uri_san, VerifyError};
pub use wrap::{
    aad_parts, forge_token_subpath, kv_data_path, kv_metadata_path, kv_secret, AadParts,
    ForgeTokenSubpath, KvDataPath, KvMetadataPath, WrapExpectation, WrapLookup, WrappedSecret,
    FORGE_TOKEN_FIELD, MAX_KV_DATA_PATH_BYTES, MAX_WRAP_TTL, USER_KEY_WRAP_TTL,
};

#[used]
pub static CRATE_MARKER: &[u8] = b"MAKNAE_VAULT";

/// Read a non-sensitive regular file (CA pins, sealed-source artifacts) through
/// `maknae-io`'s anchor-relative checked read — `regular_file: true`, no
/// owner/mode/nlink requirement of its own. The target shape is
/// fixed and built internally so no `maknae_io` type crosses this function's
/// signature — `#[cfg(unix)]` callers never need to name it, and the non-unix arm
/// below never needs it to exist.
///
/// Non-Unix has no `maknae-io` dependency (it is `cfg(unix)`-only in `Cargo.toml`;
/// the crate's unconditional `nix` dependency means no non-unix build exists today
/// regardless) and no portable equivalent of the anchor-relative, `O_NOFOLLOW`-checked
/// read it performs, so this refuses rather than falling back to an unchecked
/// `std::fs::read` (fail closed; mirrors `maknae-config::load_file`).
///
/// A relative `path` is absolutized by `read_absolute` itself (issue #137); the
/// `absolute_storage_path` helper that used to do it here — one of three hand-rolled
/// copies of the same plumbing — is gone, and with it this crate's only ambient
/// `current_dir` read.
fn read_storage(path: &std::path::Path) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultError> {
    read_storage_within(path, None)
}

fn read_storage_within(
    path: &std::path::Path,
    max_bytes: Option<u64>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultError> {
    #[cfg(not(unix))]
    {
        let _ = (path, max_bytes);
        Err(VaultError::PermissionsUnsupported)
    }
    #[cfg(unix)]
    {
        let target = maknae_io::TargetRequired::OS_DAC_REGULAR;
        let target = maknae_io::TargetRequired {
            max_bytes,
            ..target
        };
        maknae_io::read_absolute(path, target, maknae_io::StrategyPref::Auto)
            .map(|out| out.value)
            .map_err(|error| {
                let kind = match error {
                    maknae_io::IoError::Io {
                        kind: maknae_io::IoKind::NotFound,
                        ..
                    } => std::io::ErrorKind::NotFound,
                    maknae_io::IoError::TargetTooLarge { .. } => std::io::ErrorKind::FileTooLarge,
                    _ => std::io::ErrorKind::Other,
                };
                VaultError::Io {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(kind, error.to_string()),
                }
            })
    }
}

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod storage_tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    // Compiles/runs only with the real (unix) `maknae-io` lane wired through
    // `read_storage` — the regression this guards is #133:
    // a `#[cfg(not(unix))] mod maknae_io` shim that referenced `maknae_io::` types
    // unqualified from sibling modules, which cannot compile on non-unix (E0433,
    // a crate-root module is not in the extern prelude) and was unreachable anyway
    // since `nix` is an unconditional dependency.
    #[cfg(unix)]
    #[test]
    fn read_storage_reads_a_regular_file() {
        let path = std::env::temp_dir().join(format!(
            "maknae-vault-read-storage-ok-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"stage-1-storage-bytes").unwrap();
        let got = read_storage(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got.unwrap().as_slice(), b"stage-1-storage-bytes");
    }

    #[cfg(unix)]
    #[test]
    fn read_storage_missing_file_fails_closed() {
        let path = std::path::Path::new("/nonexistent/maknae-vault-read-storage-nope");
        assert!(matches!(read_storage(path), Err(VaultError::Io { .. })));
    }

    #[cfg(not(unix))]
    #[test]
    fn read_storage_refuses_without_unix_permissions() {
        let path = std::path::Path::new("storage.bin");
        assert!(matches!(
            read_storage(path),
            Err(VaultError::PermissionsUnsupported)
        ));
    }
}
