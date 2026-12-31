//! `maknae-vault` error type — hand-rolled, fail-closed, consistent with
//! `maknae-config`'s `ConfigError` pattern (no extra dep). Every fallible path in
//! the crate returns one of these; there is no partial-identity / non-FIPS / file
//! fallback anywhere.
use std::path::PathBuf;

#[derive(Debug)]
pub enum VaultError {
    /// The process is not running the aws-lc-rs FIPS provider.
    FipsUnavailable,
    /// The process default is not exactly the crypto policy's provider (#589).
    PolicyDrift,
    /// A config-load failure from `maknae-config`.
    Config(maknae_config::ConfigError),
    /// A required config key was absent.
    MissingKey(&'static str),
    /// A configured `key_vault_path` cannot be split unambiguously into the
    /// KV v2 `(mount, path)` pair (#240a). Refused rather than guessed at: a
    /// guess reads a different secret than the operator wrote and the boot
    /// gate validated.
    InvalidKeyVaultPath(String),
    /// `deployment_id` failed the charset guard (empty / glob / slash / space).
    InvalidDeploymentId(String),
    /// `vault.url` is not a valid `https://` URL (a non-TLS url would disclose
    /// credentials; the CA cert cannot protect a plaintext connection).
    InvalidUrl(String),
    /// A Vault mount name failed the shape check (#240b). Its own variant: the
    /// message names the key, never `vault.url`.
    InvalidMount(String),
    /// A file could not be read.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A sensitive credential file has unsafe permissions (group/other access) or is a
    /// symlink — refused before reading (fail-closed).
    InsecureCredential {
        path: PathBuf,
        detail: String,
    },
    /// `maknae-io`'s anchor-relative, symlink-checked read is unavailable on this
    /// (non-Unix) target — a sensitive credential file's owner-only permissions
    /// cannot be verified, AND a plain storage read (CA pins, sealed-source
    /// artifacts) cannot be safely resolved without it — refuse rather than read
    /// either unchecked (fail-closed; mirrors `maknae-config`'s non-Unix refusal).
    PermissionsUnsupported,
    /// A PEM artifact (CA cert) was malformed.
    Pem(&'static str),
    /// AppRole login failed.
    Auth(String),
    /// Local keypair / CSR generation failed.
    CsrGen(String),
    /// The renewable token hit `token_max_ttl` — the caller must re-authenticate.
    RenewalExpired,
    /// A single background `renew_self` attempt failed (transient or terminal — the
    /// credential supervisor's `retry_action` decides which; this variant only
    /// carries the underlying detail for logging).
    Renew(String),
    /// The UDS parent directory has unsafe ownership/permissions — refused before bind.
    InsecureSocketDir {
        path: PathBuf,
        detail: String,
    },
    /// Binding/listening on the UDS failed (incl. a live socket already present).
    SocketBind(String),
    /// Setting the bound UDS's group ownership failed (codex round-7 P1) — the 0660
    /// group-gate is meaningless if the socket ends up group-owned by whatever the
    /// daemon process's PRIMARY group happens to be rather than the resolved `maknae`
    /// group, so this fails the bind closed rather than serving un-group-owned.
    SocketGroupOwn(String),
    /// Peer-credential capture failed — a local connection whose kernel creds cannot be
    /// read cannot be policed by the daemon, so it is refused (fail closed).
    PeerCred(String),
    /// The TLS handshake failed (chain invalid/expired, foreign CA, and on a machine channel an absent client cert).
    Handshake(String),
    /// The peer leaf's plane URI-SAN was wrong/absent/extra (wraps the T1 verifier error).
    PeerIdentity(crate::VerifyError),
    /// A certificate in the peer's verified chain is outside the control plane's profile, or the
    /// peer's leaf key is not ML-DSA-87.
    PeerCertificate(String),
    /// The pinned issuer's key, named, is not ML-DSA-87 while the internal CA is Maknae's own.
    ControlAnchor(String),
    /// An `OperatorClient` operation (client build, RoleID read, SecretID
    /// mint/destroy, CA-chain fetch) failed against Vault.
    Operator(String),
    /// A per-plane SecretID credential SOURCE (spec §5.1) could not be resolved (no
    /// source configured — fail-closed default) or a resolved source could not be
    /// read (an external unseal helper — `systemd-creds`, Keychain — failed, or is
    /// not yet implemented on this platform/build).
    CredentialSource(String),
    WrongAccount {
        expected: &'static str,
        euid: u32,
    },
    KeychainPointer(String),
    Keychain {
        status: i32,
    },
    UnknownUserAuth(String),
    ConfigShape {
        key: &'static str,
        want: &'static str,
    },
    InvalidUsername(String),
    InvalidSecret {
        what: &'static str,
        why: &'static str,
    },
    CoreDumps(std::io::Error),
    InvalidWrapTtl(&'static str),
    UserpassLogin(&'static str),
    VaultStatus {
        op: &'static str,
        status: u16,
        hint: &'static str,
    },
    VaultTransport {
        op: &'static str,
        detail: String,
    },
    VaultBody {
        op: &'static str,
        why: String,
    },
    WrapMismatch(crate::WrapMismatch),
    KvField {
        field: String,
        why: &'static str,
    },
    HttpClient(String),
    TokenAbsent,
    TokenExpired,
    TokenRecord(&'static str),
    TokenUnreadable(String),
    TokenOtherVault(String),
    TokenStore(String),
    SealPubAbsent,
    SealPubAmbiguous {
        first: &'static str,
        second: &'static str,
    },
    SealPubRefused {
        path: PathBuf,
        detail: String,
    },
    SealPubMalformed {
        path: PathBuf,
        detail: String,
    },
    PublicIssuerAbsent,
    PublicIssuerAmbiguous {
        first: &'static str,
        second: &'static str,
    },
    PublicIssuerRefused {
        path: PathBuf,
        detail: String,
    },
    PublicIssuerMalformed {
        path: PathBuf,
        detail: String,
    },
    /// The issuer pin, or a directory or link on the way to it, is not its owner's alone.
    UntrustedCaPin {
        path: PathBuf,
        detail: String,
    },
    SealKey(&'static str),
    GraphKey(&'static str),
    GraphKeyAbsent(String),
    Random,
    Crypto(String),
    RevocationList(&'static str),
    /// The kernel refused a certificate request, or the leaf it issued is not the one asked for.
    Issue(String),
    /// An identity key, or the public half the registry holds, is malformed.
    IdentityKey(&'static str),
    /// The internal issuer's key, as its credential or keychain item holds it, is malformed.
    IssuerKey(&'static str),
    InvalidLifetime,
}

impl From<maknae_crypto::CryptoError> for VaultError {
    fn from(e: maknae_crypto::CryptoError) -> Self {
        use maknae_crypto::CryptoError as C;
        let detail = e.to_string();
        match e {
            C::NotFips => VaultError::FipsUnavailable,
            C::PolicyDrift => VaultError::PolicyDrift,
            C::Csr(_) => VaultError::CsrGen(detail),
            C::Random => VaultError::Random,
            _ => VaultError::Crypto(detail),
        }
    }
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::FipsUnavailable => write!(
                f,
                "FIPS provider not active: the process default is not the aws-lc-rs FIPS provider"
            ),
            VaultError::PolicyDrift => write!(
                f,
                "the process TLS provider does not match the crypto policy"
            ),
            VaultError::Config(e) => write!(f, "config error: {e}"),
            VaultError::InvalidKeyVaultPath(m) => write!(f, "invalid key_vault_path: {m}"),
            VaultError::MissingKey(k) => write!(f, "required config key absent: {k}"),
            VaultError::InvalidDeploymentId(id) => write!(
                f,
                "deployment_id {id:?} is invalid: it is the SPIFFE trust domain, at most 255 bytes \
                 of [a-z0-9._-] with at least one [a-z0-9]"
            ),
            VaultError::InvalidUrl(msg) => write!(f, "invalid vault.url: {msg}"),
            VaultError::InvalidMount(msg) => write!(f, "invalid Vault mount: {msg}"),
            VaultError::Io { path, source } => write!(f, "reading {}: {source}", path.display()),
            VaultError::InsecureCredential { path, detail } => {
                write!(f, "refusing credential file {}: {detail}", path.display())
            }
            VaultError::PermissionsUnsupported => write!(
                f,
                "cannot verify credential-file permissions on this (non-Unix) target — refusing to read (fail closed)"
            ),
            VaultError::Pem(what) => write!(f, "malformed PEM: {what}"),
            VaultError::Auth(msg) => write!(f, "AppRole login failed: {msg}"),
            VaultError::CsrGen(msg) => write!(f, "keypair/CSR generation failed: {msg}"),
            VaultError::RenewalExpired => write!(
                f,
                "token reached max_ttl — re-authentication with a fresh SecretID required"
            ),
            VaultError::Renew(msg) => write!(f, "renew_self failed: {msg}"),
            VaultError::InsecureSocketDir { path, detail } => {
                write!(f, "refusing UDS dir {}: {detail}", path.display())
            }
            VaultError::SocketBind(msg) => write!(f, "UDS bind failed: {msg}"),
            VaultError::SocketGroupOwn(msg) => write!(f, "UDS group-chown failed: {msg}"),
            VaultError::PeerCred(msg) => write!(f, "peer-credential capture failed: {msg}"),
            VaultError::Handshake(msg) => write!(f, "TLS handshake failed: {msg}"),
            VaultError::PeerIdentity(e) => write!(f, "peer plane identity rejected: {e:?}"),
            VaultError::PeerCertificate(m) => write!(f, "peer certificate refused: {m}"),
            VaultError::ControlAnchor(key) => write!(
                f,
                "the Maknae issuer's key is {key}; Maknae's plane accepts only ml-dsa-87"
            ),
            VaultError::Operator(msg) => write!(f, "operator Vault operation failed: {msg}"),
            VaultError::CredentialSource(msg) => write!(f, "credential source failed: {msg}"),
            VaultError::WrongAccount { expected, euid } => write!(
                f,
                "refusing the keychain read: running as uid {euid}, not as {expected}"
            ),
            VaultError::KeychainPointer(msg) => write!(f, "keychain pointer: {msg}"),
            VaultError::Keychain { status: -25293 } => write!(
                f,
                "keychain read refused (-25293): the keychain is locked, or this binary is not the \
                 Developer ID-signed one the item was enrolled for (an ad-hoc or re-signed build)"
            ),
            VaultError::Keychain { status: -25300 } => write!(
                f,
                "no keychain item (-25300): not enrolled; run `sudo maknae enroll`"
            ),
            VaultError::Keychain { status: -25308 } => write!(
                f,
                "keychain read needs user interaction, which is disabled (-25308): the calling \
                 program is not one the item trusts, in a context that cannot prompt (measured: a \
                 launchd daemon); run the Developer ID-signed build the item was enrolled for"
            ),
            VaultError::Keychain { status } => write!(f, "keychain read failed: status {status}"),
            VaultError::UnknownUserAuth(t) => write!(
                f,
                "vault.auth.type {t:?} is not supported: the only method is `userpass`"
            ),
            VaultError::ConfigShape { key, want } => write!(f, "config key {key} must be {want}"),
            VaultError::InvalidUsername(m) => write!(f, "invalid Vault username: {m}"),
            VaultError::InvalidSecret { what, why } => write!(f, "malformed {what}: {why}"),
            VaultError::CoreDumps(e) => write!(f, "core dumps could not be denied: {e}"),
            VaultError::InvalidWrapTtl(m) => write!(f, "invalid wrap TTL: {m}"),
            VaultError::UserpassLogin(m) => write!(f, "userpass login refused: {m}"),
            VaultError::VaultStatus {
                op,
                status,
                hint: "",
            } => {
                write!(f, "Vault {op} returned HTTP {status}")
            }
            VaultError::VaultStatus { op, status, hint } => {
                write!(f, "Vault {op} returned HTTP {status}: {hint}")
            }
            VaultError::VaultTransport { op, detail } => write!(f, "Vault {op} failed: {detail}"),
            VaultError::VaultBody { op, why } => write!(f, "Vault {op} response refused: {why}"),
            VaultError::WrapMismatch(m) => write!(f, "wrapping token refused: {m}"),
            VaultError::KvField { field, why } => write!(f, "KV field {field:?}: {why}"),
            VaultError::HttpClient(m) => write!(f, "Vault HTTP client could not be built: {m}"),
            VaultError::TokenAbsent => write!(f, "no Vault token is stored: run `maknae login`"),
            VaultError::TokenExpired => write!(
                f,
                "your Vault token has expired or expires within 60 s: run `maknae login`"
            ),
            VaultError::TokenRecord(why) => write!(
                f,
                "the stored Vault token is unreadable ({why}): run `maknae login`"
            ),
            VaultError::TokenUnreadable(m) => write!(
                f,
                "the stored Vault token could not be read ({m}): run `maknae login`"
            ),
            VaultError::TokenOtherVault(url) => write!(
                f,
                "the stored Vault token was issued by a different Vault ({url}): run `maknae login`"
            ),
            VaultError::TokenStore(m) => write!(f, "Vault token storage failed: {m}"),
            VaultError::SealPubAbsent => write!(
                f,
                "no Egress Daemon public key is published on this host: ask your administrator to run `sudo maknae enroll`"
            ),
            VaultError::SealPubAmbiguous { first, second } => write!(
                f,
                "Egress Daemon public keys are published at both {first} and {second}, and exactly one is expected: ask your administrator to remove the stale one"
            ),
            VaultError::SealPubRefused { path, detail } => write!(
                f,
                "the Egress Daemon public key at {} was refused ({detail}): it must be a regular file with one link, owned by root, not writable by group or others, in a directory only root can write; ask your administrator",
                path.display()
            ),
            VaultError::SealPubMalformed { path, detail } => write!(
                f,
                "the Egress Daemon public key at {} could not be used ({detail}): ask your administrator",
                path.display()
            ),
            VaultError::PublicIssuerAbsent => write!(
                f,
                "no Maknae issuer certificate is published on this host: ask your administrator to run `sudo maknae first-start`"
            ),
            VaultError::PublicIssuerAmbiguous { first, second } => write!(
                f,
                "Maknae issuer certificates are published at both {first} and {second}, and exactly one is expected: ask your administrator to remove the stale one"
            ),
            VaultError::PublicIssuerRefused { path, detail } => write!(
                f,
                "the Maknae issuer certificate at {} was refused ({detail}): it must be a regular file with one link, owned by root, not writable by group or others, in a directory only root can write; ask your administrator",
                path.display()
            ),
            VaultError::PublicIssuerMalformed { path, detail } => write!(
                f,
                "the Maknae issuer certificate at {} could not be used ({detail}): ask your administrator",
                path.display()
            ),
            VaultError::UntrustedCaPin { path, detail } => write!(
                f,
                "the CA pin {} cannot be trusted: {detail}",
                path.display()
            ),
            VaultError::SealKey(why) => write!(
                f,
                "the Egress Daemon seal key is malformed ({why}): run `sudo maknae enroll --rotate-seal-key`"
            ),
            VaultError::GraphKey(why) => write!(f, "the kernel graph key is malformed ({why})"),
            VaultError::Random => write!(f, "the FIPS random generator failed"),
            VaultError::Crypto(e) => write!(f, "a cryptographic operation failed: {e}"),
            VaultError::RevocationList(why) => write!(f, "the revocation list was refused: {why}"),
            VaultError::Issue(why) => write!(f, "the certificate request failed: {why}"),
            VaultError::IdentityKey(why) => write!(f, "the identity key is malformed ({why})"),
            VaultError::IssuerKey(why) => write!(f, "the issuer key is malformed ({why})"),
            VaultError::InvalidLifetime => write!(
                f,
                "a certificate lifetime under one second is not asked for: Vault reads 0s as the \
                 role's default"
            ),
            VaultError::GraphKeyAbsent(detail) => write!(
                f,
                "no kernel graph key ({detail}): run `sudo maknae enroll`"
            ),
        }
    }
}

impl std::error::Error for VaultError {}

pub(crate) fn secret_error(what: &'static str, e: maknae_io::SecretError) -> VaultError {
    match e {
        maknae_io::SecretError::CoreDumps(io) => VaultError::CoreDumps(io),
        other => VaultError::InvalidSecret {
            what,
            why: other.why(),
        },
    }
}

impl From<maknae_config::ConfigError> for VaultError {
    fn from(e: maknae_config::ConfigError) -> Self {
        VaultError::Config(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_io::SecretError;

    #[test]
    fn a_core_dump_failure_is_reported_as_its_own_vault_error() {
        let denied = SecretError::CoreDumps(std::io::Error::from_raw_os_error(1));
        assert!(matches!(
            secret_error("service token", denied),
            VaultError::CoreDumps(e) if e.raw_os_error() == Some(1)
        ));
        for (e, why) in [
            (SecretError::Empty, "is empty"),
            (SecretError::TooLong, "is longer than its limit"),
        ] {
            assert!(matches!(
                secret_error("service token", e),
                VaultError::InvalidSecret { what: "service token", why: w } if w == why
            ));
        }
    }

    #[test]
    fn each_crypto_refusal_keeps_its_name_and_message() {
        use super::VaultError as V;
        use maknae_crypto::CryptoError as C;
        use maknae_crypto::{CsrError, TlsError};
        type Is = fn(&V) -> bool;
        let table: [(C, Is, &str); 7] = [
            (
                C::NotFips,
                |v| matches!(v, V::FipsUnavailable),
                "FIPS provider not active: the process default is not the aws-lc-rs FIPS provider",
            ),
            (
                C::PolicyDrift,
                |v| matches!(v, V::PolicyDrift),
                "the process TLS provider does not match the crypto policy",
            ),
            (
                C::Csr(CsrError::Signing),
                |v| matches!(v, V::CsrGen(_)),
                "keypair/CSR generation failed: the certificate signing request failed: Signing",
            ),
            (
                C::Random,
                |v| matches!(v, V::Random),
                "the FIPS random generator failed",
            ),
            (
                C::AeadOpen,
                |v| matches!(v, V::Crypto(d) if d == "the AEAD ciphertext does not authenticate"),
                "a cryptographic operation failed: the AEAD ciphertext does not authenticate",
            ),
            (
                C::SealOpen,
                |v| matches!(v, V::Crypto(d) if d == "the sealed blob does not open under this key, domain and AAD"),
                "a cryptographic operation failed: the sealed blob does not open under this key, domain and AAD",
            ),
            (
                C::Tls(TlsError::PrivateKey),
                |v| matches!(v, V::Crypto(d) if d == "the TLS configuration was refused: PrivateKey"),
                "a cryptographic operation failed: the TLS configuration was refused: PrivateKey",
            ),
        ];
        for (e, is, want) in table {
            let v = V::from(e);
            assert!(is(&v), "{v:?}");
            assert_eq!(v.to_string(), want);
        }
    }
    #[test]
    fn transport_variants_display() {
        let cases: Vec<VaultError> = vec![
            VaultError::InsecureSocketDir {
                path: PathBuf::from("/run/maknae"),
                detail: "mode 0777".into(),
            },
            VaultError::SocketBind("addr in use".into()),
            VaultError::SocketGroupOwn("chown group 1000: EPERM".into()),
            VaultError::PeerCred("getsockopt failed".into()),
            VaultError::Handshake("bad cert".into()),
            VaultError::PeerIdentity(crate::VerifyError::NoUriSan),
            VaultError::PeerCertificate("chain signature".into()),
            VaultError::ControlAnchor("ecdsa-p384-sha384".into()),
            VaultError::Operator("issuer/default/json: connection refused".into()),
            VaultError::CredentialSource("no daemon SecretID source configured".into()),
            VaultError::WrongAccount {
                expected: "_maknae",
                euid: 501,
            },
            VaultError::KeychainPointer("names /tmp/x.keychain".into()),
            VaultError::Keychain { status: -25308 },
            VaultError::UnknownUserAuth("ldap".into()),
            VaultError::ConfigShape {
                key: "vault.auth",
                want: "a map",
            },
            VaultError::InvalidUsername("\"Alice\" has an upper-case letter".into()),
            VaultError::InvalidSecret {
                what: "password",
                why: "empty",
            },
            VaultError::InvalidWrapTtl("must be whole seconds"),
            VaultError::UserpassLogin("wrong username or password"),
            VaultError::VaultStatus {
                op: "unwrap",
                status: 500,
                hint: "",
            },
            VaultError::VaultStatus {
                op: "wrapped KV read",
                status: 404,
                hint: "no secret at this path",
            },
            VaultError::VaultTransport {
                op: "unwrap",
                detail: "connection refused".into(),
            },
            VaultError::VaultBody {
                op: "unwrap",
                why: "Syntax error at line 1 column 2".into(),
            },
            VaultError::WrapMismatch(crate::WrapMismatch::CreationPath),
            VaultError::KvField {
                field: "api_key".into(),
                why: "absent",
            },
            VaultError::HttpClient("no TLS backend".into()),
            VaultError::TokenAbsent,
            VaultError::TokenExpired,
            VaultError::TokenRecord("no expiry"),
            VaultError::TokenUnreadable("keychain status -25293".into()),
            VaultError::TokenOtherVault("https://old.example/v1/".into()),
            VaultError::TokenStore("keychain add: status -25308".into()),
            VaultError::SealPubAbsent,
            VaultError::SealPubAmbiguous {
                first: "/etc/pki/maknae/seal.pub",
                second: "/etc/ssl/maknae/seal.pub",
            },
            VaultError::SealPubRefused {
                path: PathBuf::from("/etc/pki/maknae/seal.pub"),
                detail: "mode 664".into(),
            },
            VaultError::SealPubMalformed {
                path: PathBuf::from("/etc/pki/maknae/seal.pub"),
                detail: "not UTF-8".into(),
            },
            VaultError::PublicIssuerAbsent,
            VaultError::PublicIssuerAmbiguous {
                first: "/etc/pki/maknae/maknae-int-ca.crt",
                second: "/etc/ssl/maknae/maknae-int-ca.crt",
            },
            VaultError::PublicIssuerRefused {
                path: PathBuf::from("/etc/pki/maknae/maknae-int-ca.crt"),
                detail: "mode 664".into(),
            },
            VaultError::PublicIssuerMalformed {
                path: PathBuf::from("/etc/pki/maknae/maknae-int-ca.crt"),
                detail: "not a CERTIFICATE PEM".into(),
            },
            VaultError::UntrustedCaPin {
                path: PathBuf::from("/etc/maknae/tls/maknae-int-ca.crt"),
                detail: "mode 664".into(),
            },
            VaultError::SealKey("not exactly 3168 bytes"),
            VaultError::GraphKey("not exactly 32 bytes"),
            VaultError::GraphKeyAbsent("no credential".into()),
            VaultError::Random,
            VaultError::Crypto("x".into()),
            VaultError::RevocationList("over its size cap"),
            VaultError::Issue("refused".into()),
            VaultError::IdentityKey("not hex"),
            VaultError::IssuerKey("not hex"),
        ];
        for e in cases {
            assert!(!format!("{e}").is_empty());
        }
    }

    #[test]
    fn the_acl_refusal_names_the_ad_hoc_case() {
        let m = format!("{}", VaultError::Keychain { status: -25293 });
        assert!(m.contains("ad-hoc") && m.contains("locked"), "{m}");
        let m = format!("{}", VaultError::Keychain { status: -25300 });
        assert!(m.contains("maknae enroll"), "{m}");
    }

    #[test]
    fn the_interaction_refusal_is_named() {
        let m = format!("{}", VaultError::Keychain { status: -25308 });
        assert!(
            m.contains("-25308")
                && m.contains("Developer ID")
                && !m.contains("console session")
                && !m.contains("locked"),
            "{m}"
        );
    }

    #[test]
    fn each_read_side_token_refusal_tells_the_user_to_log_in() {
        for e in [
            VaultError::TokenAbsent,
            VaultError::TokenExpired,
            VaultError::TokenRecord("no expiry"),
            VaultError::TokenUnreadable("keychain status -25293".into()),
            VaultError::TokenOtherVault("https://old.example/v1/".into()),
        ] {
            assert!(e.to_string().ends_with("run `maknae login`"), "{e}");
        }
        assert!(!VaultError::TokenStore("x".into())
            .to_string()
            .contains("maknae login"));
    }

    #[test]
    fn each_issuer_refusal_names_the_file_and_who_can_fix_it() {
        let path = PathBuf::from("/etc/ssl/maknae/maknae-int-ca.crt");
        assert_eq!(
            VaultError::PublicIssuerAbsent.to_string(),
            "no Maknae issuer certificate is published on this host: ask your administrator to run `sudo maknae first-start`"
        );
        for (refusal, says) in [
            (
                VaultError::PublicIssuerAmbiguous {
                    first: "/etc/pki/maknae/maknae-int-ca.crt",
                    second: "/etc/ssl/maknae/maknae-int-ca.crt",
                },
                [
                    "/etc/pki/maknae/maknae-int-ca.crt",
                    "/etc/ssl/maknae/maknae-int-ca.crt",
                ],
            ),
            (
                VaultError::PublicIssuerRefused {
                    path: path.clone(),
                    detail: "mode 664".into(),
                },
                ["/etc/ssl/maknae/maknae-int-ca.crt", "mode 664"],
            ),
            (
                VaultError::PublicIssuerMalformed {
                    path,
                    detail: "not a CERTIFICATE PEM".into(),
                },
                ["/etc/ssl/maknae/maknae-int-ca.crt", "not a CERTIFICATE PEM"],
            ),
        ] {
            let m = refusal.to_string();
            assert!(
                m.contains(says[0]) && m.contains(says[1]) && m.contains("administrator"),
                "{m}"
            );
        }
    }

    #[test]
    fn each_seal_refusal_names_who_can_fix_it() {
        assert_eq!(
            VaultError::SealPubAbsent.to_string(),
            "no Egress Daemon public key is published on this host: ask your administrator to run `sudo maknae enroll`"
        );
        let m = VaultError::SealPubAmbiguous {
            first: "/etc/pki/maknae/seal.pub",
            second: "/etc/ssl/maknae/seal.pub",
        }
        .to_string();
        assert!(
            m.contains("/etc/pki/maknae/seal.pub")
                && m.contains("/etc/ssl/maknae/seal.pub")
                && m.contains("administrator"),
            "{m}"
        );
        let m = VaultError::SealPubRefused {
            path: PathBuf::from("/etc/ssl/maknae/seal.pub"),
            detail: "mode 664".into(),
        }
        .to_string();
        assert!(
            m.contains("/etc/ssl/maknae/seal.pub") && m.contains("mode 664"),
            "{m}"
        );
        assert_eq!(
            VaultError::SealPubRefused {
                path: PathBuf::from("/etc/ssl/maknae/seal.pub"),
                detail: "mode 664".into(),
            }
            .to_string(),
            "the Egress Daemon public key at /etc/ssl/maknae/seal.pub was refused (mode 664): it must be a regular file with one link, owned by root, not writable by group or others, in a directory only root can write; ask your administrator"
        );
        assert_eq!(
            VaultError::SealPubMalformed {
                path: PathBuf::from("/etc/ssl/maknae/seal.pub"),
                detail: "permission denied".into(),
            }
            .to_string(),
            "the Egress Daemon public key at /etc/ssl/maknae/seal.pub could not be used (permission denied): ask your administrator"
        );
        assert!(VaultError::SealKey("not exactly 3168 bytes")
            .to_string()
            .ends_with("run `sudo maknae enroll --rotate-seal-key`"));
    }
}
