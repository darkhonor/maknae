//! Vault client configuration, loaded via `maknae-config`. `maknae_config::Value`
//! is a bare enum (no accessors), so we pattern-match. `deployment_id` is
//! charset-guarded to match the PKI role's own guard (a glob/slash would corrupt
//! the plane URI-SAN or be rejected by Vault). All pure/fixture-testable (T1).
use crate::VaultError;
use maknae_config::{
    load_config, Disclose, Document, Field, SectionSpec, Value, USER_AUTH_FIELDS, VAULT_FIELDS,
};
use maknae_crypto::plane_key::PlaneKey;
use std::path::{Path, PathBuf};

/// The config section this client reads (the Terraform `vault` block: addr + mounts).
/// Exposed so each process registers it in the SAME `load_config` call as every OTHER
/// section it uses — the daemon (`core`+`lake`+`vault`+`transport`+`audit`) and the CLI
/// (`core`+`vault`+`transport`) — instead of re-loading under a per-call registry that
/// would reject the other sections with `UnknownSection` (the P1-A/P1-B fix).
pub const VAULT_SECTION: &str = "vault";

/// Default Vault mount paths — MUST match the deploy module's `approle_path` /
/// `int_mount_path` variable defaults (deploy/vault-pki/variables.tf). Overridable via
/// the `vault.approle_mount` / `vault.pki_int_mount` config keys so a deployment that
/// overrides those Terraform vars stays compatible with the client.
pub const DEFAULT_APPROLE_MOUNT: &str = "maknae-approle";
pub const DEFAULT_PKI_INT_MOUNT: &str = "maknae-pki-int";
pub const DEFAULT_RUNNER_APPROLE_MOUNT: &str = "maknae-runner-approle";

pub const DEFAULT_USERPASS_MOUNT: &str = "maknae-userpass";

pub const EGRESS_VAULT_CA_FILE: &str = "vault-ca.crt";

pub(crate) const USER_AUTH_KEYS: [&str; 2] = ["type", "mount"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAuthMethod {
    Userpass,
}

impl UserAuthMethod {
    pub fn parse(s: &str) -> Result<Self, VaultError> {
        match s {
            "userpass" => Ok(UserAuthMethod::Userpass),
            other => Err(VaultError::UnknownUserAuth(other.to_string())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            UserAuthMethod::Userpass => "userpass",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuth {
    method: UserAuthMethod,
    mount: String,
}

fn mount_refusal(mount: &str) -> Option<String> {
    if let Err(why) = maknae_config::mount_path_is_acceptable(mount) {
        return Some(format!("vault.user_auth.mount {why}"));
    }
    if !crate::api_shape::url_path_is_safe(mount) {
        return Some("vault.user_auth.mount has a character outside [A-Za-z0-9._/-]".into());
    }
    None
}

impl UserAuth {
    pub fn new(method: UserAuthMethod, mount: &str) -> Result<Self, VaultError> {
        if let Some(why) = mount_refusal(mount) {
            return Err(VaultError::InvalidMount(why));
        }
        Ok(Self {
            method,
            mount: mount.to_string(),
        })
    }

    pub fn userpass_default() -> Self {
        Self {
            method: UserAuthMethod::Userpass,
            mount: DEFAULT_USERPASS_MOUNT.to_string(),
        }
    }

    pub fn method(&self) -> UserAuthMethod {
        self.method
    }

    pub fn mount(&self) -> &str {
        &self.mount
    }
}

fn str_entry<'a>(
    entries: &'a [(String, Value)],
    key: &str,
    name: &'static str,
) -> Result<Option<&'a str>, VaultError> {
    match entries.iter().find(|(k, _)| k == key).map(|(_, v)| v) {
        None => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(VaultError::ConfigShape {
            key: name,
            want: "a string",
        }),
    }
}

pub fn user_auth_from_value(user_auth: Option<&Value>) -> Result<UserAuth, VaultError> {
    let Some(value) = user_auth else {
        return Ok(UserAuth::userpass_default());
    };
    let Value::Map(entries) = value else {
        return Err(VaultError::ConfigShape {
            key: "vault.user_auth",
            want: "a map",
        });
    };
    maknae_config::reject_unknown_keys("vault.user_auth", entries, &USER_AUTH_KEYS)?;
    let method = str_entry(entries, "type", "vault.user_auth.type")?
        .ok_or(VaultError::MissingKey("vault.user_auth.type"))?;
    let mount =
        str_entry(entries, "mount", "vault.user_auth.mount")?.unwrap_or(DEFAULT_USERPASS_MOUNT);
    UserAuth::new(UserAuthMethod::parse(method)?, mount)
}

/// #210: the keys this section's parser reads — the closed vocabulary, held
/// EQUAL to `VaultConfig`'s fields by a test below.
pub(crate) const VAULT_KEYS: [&str; 10] = [
    "addr",
    "approle_mount",
    "pki_int_mount",
    "runner_approle_path",
    "deployment_id",
    "insecure_plaintext_secret_path",
    "user_auth",
    "kv_mount",
    "user_prefix",
    "plane_key",
];

/// Vault's own messages for a refused request. vaultrs's `Display` for `APIError` carries
/// only the status code, so the messages are read from the variant.
pub fn vault_error_text(e: &vaultrs::error::ClientError) -> String {
    match e {
        vaultrs::error::ClientError::APIError { code, errors } if !errors.is_empty() => {
            let text: String = errors
                .join("; ")
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            format!("Vault returned {code}: {text}")
        }
        other => error_chain(other),
    }
}

/// An error and its sources, joined by `": "`. The walk stops at a JSON error, whose text can
/// quote a value from a response, which may be a secret.
pub fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut text = chain_part(e);
    let mut next = e.source();
    while let Some(source) = next {
        if source.downcast_ref::<serde_json::Error>().is_some() {
            break;
        }
        let part = chain_part(source);
        if !text.ends_with(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        next = source.source();
    }
    text
}

/// One link's text, without a reqwest error's URL, which can carry userinfo.
fn chain_part(e: &(dyn std::error::Error + 'static)) -> String {
    let mut text = e.to_string();
    if let Some(url) = e
        .downcast_ref::<reqwest::Error>()
        .and_then(reqwest::Error::url)
    {
        text = text.replace(&format!(" for url ({url})"), "");
    }
    text.chars().filter(|c| !c.is_control()).collect()
}

/// A `pki/sign` refusal's message, with a hint when Vault's message concerns the key: the
/// PKI role issues a different algorithm than `vault.plane_key`, or the Vault predates the
/// algorithm.
pub fn sign_refusal_detail(vault_message: &str, plane_key: PlaneKey) -> String {
    if vault_message.to_ascii_lowercase().contains("key") {
        format!(
            "{vault_message} (check that vault.plane_key {} matches the key type of the Vault PKI \
             role (key_type/key_bits), and that Vault is 2.2.0 or later for ml-dsa-87)",
            plane_key.as_str()
        )
    } else {
        vault_message.to_string()
    }
}

/// The non-sensitive Vault settings.
pub struct VaultConfig {
    pub addr: String,
    pub deployment_id: String,
    /// AppRole auth mount (Terraform `approle_path`); defaults to `maknae-approle`.
    pub approle_mount: String,
    /// Intermediate PKI mount (Terraform `int_mount_path`); defaults to `maknae-pki-int`.
    pub pki_int_mount: String,
    /// The tool runners' AppRole auth mount (`vault.runner_approle_path`).
    pub runner_approle_path: String,
    /// Operator-opted-in plaintext SecretID path (spec §5.1's last-resort daemon
    /// source, `resolve_daemon_secret_source`'s third arm) — `None` unless the
    /// deployment explicitly sets `vault.insecure_plaintext_secret_path`. Absent by
    /// design: there is no default plaintext path, so a deployment that never opts
    /// in has no plaintext fallback at all (fail closed).
    pub insecure_plaintext_secret_path: Option<PathBuf>,
    pub user_auth: UserAuthConfig,
    pub kv_mount: Option<String>,
    pub user_prefix: Option<String>,
    pub plane_key: PlaneKey,
}

impl Disclose for VaultConfig {
    // The decisions are maknae_config::VAULT_FIELDS, beside the `core` rows.
    const FIELDS: &'static [Field] = {
        let _ = |Self {
                     addr,
                     deployment_id,
                     approle_mount,
                     pki_int_mount,
                     runner_approle_path,
                     insecure_plaintext_secret_path,
                     user_auth,
                     kv_mount,
                     user_prefix,
                     plane_key,
                 }: &Self| {
            let _: &&String = &addr;
            let _: &&String = &deployment_id;
            let _: &&String = &approle_mount;
            let _: &&String = &pki_int_mount;
            let _: &&String = &runner_approle_path;
            let _: &&Option<PathBuf> = &insecure_plaintext_secret_path;
            let _: &&UserAuthConfig = &user_auth;
            let _: &&Option<String> = &kv_mount;
            let _: &&Option<String> = &user_prefix;
            let _: &&PlaneKey = &plane_key;
        };
        VAULT_FIELDS
    };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuthConfig {
    pub r#type: String,
    pub mount: String,
}

impl Disclose for UserAuthConfig {
    // The decisions are maknae_config::USER_AUTH_FIELDS, nested in VAULT_FIELDS.
    const FIELDS: &'static [Field] = {
        let _ = |Self { r#type, mount }: &Self| {
            let _: &&String = &r#type;
            let _: &&String = &mount;
        };
        USER_AUTH_FIELDS
    };
}

impl UserAuthConfig {
    pub fn resolve(&self) -> Result<UserAuth, VaultError> {
        UserAuth::new(UserAuthMethod::parse(&self.r#type)?, &self.mount)
    }
}

impl From<&UserAuth> for UserAuthConfig {
    fn from(auth: &UserAuth) -> Self {
        Self {
            r#type: auth.method().as_str().to_string(),
            mount: auth.mount().to_string(),
        }
    }
}

fn get_value<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, val)| val),
        _ => None,
    }
}

fn kv_location(
    vault: &Value,
    key: &str,
    name: &'static str,
    refuse: fn(String) -> VaultError,
) -> Result<Option<String>, VaultError> {
    let value = match get_value(vault, key) {
        None => return Ok(None),
        Some(Value::Str(s)) => s,
        Some(_) => {
            return Err(VaultError::ConfigShape {
                key: name,
                want: "a string",
            })
        }
    };
    if value.len() > maknae_config::MAX_KEY_PREFIX_BYTES {
        return Err(refuse(format!(
            "{name} exceeds {} bytes",
            maknae_config::MAX_KEY_PREFIX_BYTES
        )));
    }
    maknae_config::kv_fragment_is_acceptable(value)
        .map_err(|why| refuse(format!("{name} {why}")))?;
    if !maknae_config::vault_path_is_safe(value) {
        return Err(refuse(format!(
            "{name} has a character outside [A-Za-z0-9._/-]"
        )));
    }
    Ok(Some(value.clone()))
}

/// Pull a string value out of a `Value::Map` by key. `Value` exposes no accessor.
pub(crate) fn get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    match v {
        Value::Map(entries) => {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, val)| match val {
                    Value::Str(s) => Some(s.as_str()),
                    _ => None,
                })
        }
        _ => None,
    }
}

/// `deployment_id` is the SPIFFE trust domain: at most 255 bytes of `[a-z0-9._-]`,
/// at least one `[a-z0-9]`.
pub fn validate_deployment_id(id: &str) -> Result<(), VaultError> {
    let mut alnum = false;
    let charset = id.bytes().all(|b| match b {
        b'a'..=b'z' | b'0'..=b'9' => {
            alnum = true;
            true
        }
        b'.' | b'_' | b'-' => true,
        _ => false,
    });
    if id.len() <= 255 && charset && alnum {
        Ok(())
    } else {
        Err(VaultError::InvalidDeploymentId(id.to_string()))
    }
}

/// `vault.addr` must be a well-formed `https://` URL. A plaintext `http://` addr
/// would send the SecretID / Vault token in the clear (the CA cert
/// cannot protect a non-TLS connection), and a malformed URL would panic vaultrs's
/// builder — both rejected fail-closed here.
pub fn validate_vault_addr(addr: &str) -> Result<(), VaultError> {
    // `url` requires a non-empty host for the special `https` scheme — verified
    // empirically: "https://", "https://:8200", and "https://user@:9" all fail to parse
    // with "empty host". So once parse succeeds AND the scheme is https, a host is
    // guaranteed; a separate empty-host branch would be unreachable (and untestable).
    let url = url::Url::parse(addr)
        .map_err(|e| VaultError::InvalidAddr(format!("the Vault address is not a URL: {e}")))?;
    if url.scheme() != "https" {
        return Err(VaultError::InvalidAddr(format!(
            "scheme must be https (got {:?}) — plaintext would disclose credentials",
            url.scheme()
        )));
    }
    if addr.contains('@') {
        return Err(VaultError::InvalidAddr(
            "the Vault address must not carry userinfo".into(),
        ));
    }
    Ok(())
}

/// Load `vault.addr` + `deployment_id` (from `core` first, else `vault`) from the
/// config dir; validate both. Fail-closed on any absent/invalid field. Kept for
/// back-compat (the live-smoke tests + `PlaneClient::from_config_dir`); processes that
/// also read other sections load the config ONCE and call
/// [`vault_config_from_document`] on the shared document instead.
pub fn load_vault_config(dir: &Path) -> Result<VaultConfig, VaultError> {
    let doc = load_config(
        dir,
        &[SectionSpec {
            name: VAULT_SECTION.to_string(),
            required: true,
        }],
    )?;
    vault_config_from_document(&doc)
}

/// Parse + validate the Vault settings out of an ALREADY-LOADED [`Document`]. This is
/// the coherent-config seam (P1-A/P1-B): the daemon and CLI load their config once with
/// EVERY section they use registered, then hand the parsed document here — so a
/// realistic combined config (`core`+`vault`+`transport`+`audit`) is never re-loaded
/// under a `vault`-only registry that would reject `transport`/`audit` as
/// `UnknownSection`. A `vault` section absent from the document is `MissingKey("vault")`
/// (fail-closed) — the registry's required/optional flag is the caller's concern.
pub fn vault_config_from_document(doc: &Document) -> Result<VaultConfig, VaultError> {
    let vault = doc
        .section(VAULT_SECTION)
        .ok_or(VaultError::MissingKey("vault"))?;
    // #210: closed vocabulary. `vault` is the one maknae.yaml section parsed
    // outside maknae-config, and it raises the SAME error as the rest —
    // `VaultError::Config` carries it through the existing `From<ConfigError>`.
    if let maknae_config::Value::Map(entries) = vault {
        maknae_config::reject_unknown_keys(VAULT_SECTION, entries, &VAULT_KEYS)?;
    }
    let addr = get_str(vault, "addr")
        .ok_or(VaultError::MissingKey("vault.addr"))?
        .to_string();
    validate_vault_addr(&addr)?;
    let deployment_id = doc
        .section("core")
        .and_then(|c| get_str(c, "deployment_id"))
        .or_else(|| get_str(vault, "deployment_id"))
        .ok_or(VaultError::MissingKey("deployment_id"))?
        .to_string();
    validate_deployment_id(&deployment_id)?;
    // Mount paths are OPTIONAL — absent keys fall back to the Terraform-default mounts.
    // Shape-checked like the deputy's (#240b self-review): `auth/maknae-approle`
    // — the spelling `vault write` needs — composes to /auth/auth/… and would
    // otherwise fail the daemon's login as an opaque 404 rather than here.
    let approle_mount = get_str(vault, "approle_mount")
        .unwrap_or(DEFAULT_APPROLE_MOUNT)
        .to_string();
    maknae_config::mount_path_is_acceptable(&approle_mount)
        .map_err(|why| VaultError::InvalidMount(format!("vault.approle_mount {why}")))?;
    let pki_int_mount = get_str(vault, "pki_int_mount")
        .unwrap_or(DEFAULT_PKI_INT_MOUNT)
        .to_string();
    maknae_config::mount_path_is_acceptable(&pki_int_mount)
        .map_err(|why| VaultError::InvalidMount(format!("vault.pki_int_mount {why}")))?;
    let runner_approle_path = get_str(vault, "runner_approle_path")
        .unwrap_or(DEFAULT_RUNNER_APPROLE_MOUNT)
        .to_string();
    maknae_config::mount_path_is_acceptable(&runner_approle_path)
        .map_err(|why| VaultError::InvalidMount(format!("vault.runner_approle_path {why}")))?;
    // Optional — absent (or non-string, since get_str only matches Value::Str) means
    // None, i.e. no plaintext fallback source at all (fail-closed default).
    let insecure_plaintext_secret_path =
        get_str(vault, "insecure_plaintext_secret_path").map(PathBuf::from);
    let user_auth = UserAuthConfig::from(&user_auth_from_value(get_value(vault, "user_auth"))?);
    let kv_mount = kv_location(
        vault,
        "kv_mount",
        "vault.kv_mount",
        VaultError::InvalidMount,
    )?;
    let user_prefix = kv_location(
        vault,
        "user_prefix",
        "vault.user_prefix",
        VaultError::InvalidKeyVaultPath,
    )?;
    let plane_key = match get_value(vault, "plane_key") {
        None => PlaneKey::MlDsa87,
        Some(Value::Str(s)) => {
            PlaneKey::parse(s).ok_or_else(|| VaultError::InvalidPlaneKey(s.clone()))?
        }
        Some(_) => {
            return Err(VaultError::ConfigShape {
                key: "vault.plane_key",
                want: "a string",
            })
        }
    };
    Ok(VaultConfig {
        addr,
        deployment_id,
        approle_mount,
        pki_int_mount,
        runner_approle_path,
        insecure_plaintext_secret_path,
        user_auth,
        kv_mount,
        user_prefix,
        plane_key,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    fn plane_key_of(extra: &str) -> Result<VaultConfig, VaultError> {
        let tag: String = extra.chars().filter(char::is_ascii_alphanumeric).collect();
        let d = TempDir::new(&format!("pk-{tag}"));
        d.write(
            "maknae.yaml",
            &format!("core:\n  deployment_id: d\nvault:\n  addr: https://v.example:8200\n{extra}"),
        );
        load_vault_config(&d.0)
    }

    #[test]
    fn plane_key_parses_each_value_and_defaults_to_ml_dsa_87() {
        assert_eq!(plane_key_of("").unwrap().plane_key, PlaneKey::MlDsa87);
        for k in PlaneKey::ALL {
            let cfg = plane_key_of(&format!("  plane_key: {}\n", k.as_str())).unwrap();
            assert_eq!(cfg.plane_key, k);
        }
    }

    #[test]
    fn vault_error_text_reads_the_messages_vaultrs_display_drops() {
        let e = vaultrs::error::ClientError::APIError {
            code: 400,
            errors: vec!["role requires keys of type ec".into(), "second".into()],
        };
        assert_eq!(
            vault_error_text(&e),
            "Vault returned 400: role requires keys of type ec; second"
        );
        let hostile = vaultrs::error::ClientError::APIError {
            code: 400,
            errors: vec!["bad\u{1b}[2Jkey\n".into()],
        };
        assert_eq!(vault_error_text(&hostile), "Vault returned 400: bad[2Jkey");
        let bare = vaultrs::error::ClientError::APIError {
            code: 503,
            errors: vec![],
        };
        assert_eq!(vault_error_text(&bare), bare.to_string());
        assert_eq!(
            vault_error_text(&vaultrs::error::ClientError::ResponseEmptyError),
            vaultrs::error::ClientError::ResponseEmptyError.to_string()
        );
    }

    #[test]
    fn error_chain_includes_every_source() {
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Permission denied");
        let e = vaultrs::error::ClientError::RestClientError {
            source: rustify::errors::ClientError::RequestError {
                source: anyhow::Error::from(io),
                url: "https://vault.example:8200/v1/auth/approle/login".into(),
                method: "POST".into(),
            },
        };
        assert_eq!(
            vault_error_text(&e),
            "An error occurred with the request: Error sending HTTP request: Permission denied"
        );
    }

    #[test]
    fn error_chain_never_includes_a_type_mismatched_value() {
        let sentinel = "s.SENTINEL-839-token";
        let json = serde_json::from_str::<u64>(&format!("\"{sentinel}\"")).unwrap_err();
        assert!(
            json.to_string().contains(sentinel),
            "the fixture quotes the value"
        );
        let e = vaultrs::error::ClientError::RestClientError {
            source: rustify::errors::ClientError::ResponseParseError {
                source: anyhow::Error::from(json),
                content: Some(sentinel.into()),
            },
        };
        let text = vault_error_text(&e);
        assert!(!text.contains(sentinel), "{text}");
        assert_eq!(
            text,
            "An error occurred with the request: Error parsing HTTP response"
        );
    }

    #[test]
    fn a_key_refusal_names_plane_key_and_others_pass_through() {
        for msg in [
            "Vault returned 400: role requires keys of type ec",
            "Vault returned 400: role requires a minimum of 521 Key bits",
            "Vault returned 400: unknown public key algorithm",
        ] {
            let m = sign_refusal_detail(msg, PlaneKey::MlDsa87);
            assert!(m.starts_with(&format!("{msg} (")), "{m}");
            assert!(
                m.contains("vault.plane_key ml-dsa-87") && m.contains("key_type"),
                "{m}"
            );
        }
        assert_eq!(
            sign_refusal_detail("Vault returned 403: permission denied", PlaneKey::MlDsa87),
            "Vault returned 403: permission denied"
        );
    }

    #[test]
    fn the_terraform_validation_list_is_signature_algorithm_all() {
        let tf = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/vault-pki/variables.tf"),
        )
        .unwrap();
        let want = PlaneKey::ALL
            .map(|a| format!("\"{}\"", a.as_str()))
            .join(", ");
        assert!(
            tf.contains(&format!("contains([{want}], var.plane_key_algorithm)")),
            "deploy/vault-pki/variables.tf must validate plane_key_algorithm against [{want}]"
        );
    }

    #[test]
    fn the_ecdsa_and_short_names_are_refused_naming_only_ml_dsa_87() {
        for old in ["p384", "p521", "ecdsa-p384-sha384", "ecdsa-p521-sha512"] {
            match plane_key_of(&format!("  plane_key: {old}\n")) {
                Err(e @ VaultError::InvalidPlaneKey(_)) => {
                    let m = e.to_string();
                    assert!(
                        m.ends_with("is not one of ml-dsa-87")
                            && !m.contains("is not one of ecdsa"),
                        "{m}"
                    );
                }
                other => panic!(
                    "{old} must be refused, got {:?}",
                    other.map(|c| c.plane_key)
                ),
            }
        }
    }

    #[test]
    fn plane_key_refuses_an_unknown_or_non_string_value() {
        match plane_key_of("  plane_key: p256\n") {
            Err(e @ VaultError::InvalidPlaneKey(_)) => {
                let m = e.to_string();
                assert!(
                    m.contains("p256") && m.ends_with("is not one of ml-dsa-87"),
                    "{m}"
                );
            }
            other => panic!("expected InvalidPlaneKey, got {:?}", other.err()),
        }
        assert!(matches!(
            plane_key_of("  plane_key: 7\n"),
            Err(VaultError::ConfigShape {
                key: "vault.plane_key",
                ..
            })
        ));
    }

    #[test]
    fn get_str_map_str_hit_and_misses() {
        let m = Value::Map(vec![
            ("a".into(), Value::Str("x".into())),
            ("n".into(), Value::Int(1)),
        ]);
        assert_eq!(get_str(&m, "a"), Some("x"));
        assert_eq!(get_str(&m, "n"), None); // non-Str
        assert_eq!(get_str(&m, "z"), None); // absent
        assert_eq!(get_str(&Value::Int(1), "a"), None); // non-Map
    }

    #[test]
    fn validate_vault_addr_guard() {
        assert!(validate_vault_addr("https://v.example:8200").is_ok());
        for bad in [
            "https://u:SENTINEL839@v.example:8200",
            "http://u:SENTINEL839@v.example:8200",
            "not a url SENTINEL839",
        ] {
            let err = validate_vault_addr(bad).unwrap_err().to_string();
            assert!(!err.contains("SENTINEL839"), "{err}");
        }
        // Plaintext http:// — would disclose the SecretID / Vault token.
        assert!(matches!(
            validate_vault_addr("http://v.example:8200"),
            Err(VaultError::InvalidAddr(_))
        ));
        // Any non-https scheme is refused.
        assert!(matches!(
            validate_vault_addr("ftp://v.example"),
            Err(VaultError::InvalidAddr(_))
        ));
        // Malformed URL fails closed (would otherwise panic vaultrs's builder).
        assert!(matches!(
            validate_vault_addr("not a url"),
            Err(VaultError::InvalidAddr(_))
        ));
        // Empty-host https fails at parse (url guarantees a host for the https scheme).
        assert!(matches!(
            validate_vault_addr("https://:8200"),
            Err(VaultError::InvalidAddr(_))
        ));
    }

    #[test]
    fn deployment_id_is_a_spiffe_trust_domain() {
        let accepted = ["dev-01", "maknae-dev-01", "a.b_c-9", &"a".repeat(255)];
        for id in accepted {
            assert!(
                validate_deployment_id(id).is_ok(),
                "{id:?} must be accepted"
            );
        }
        let refused = [
            "",
            "Dev-01",
            "dev 01",
            "dev/01",
            "dev*",
            "*",
            ".",
            "..",
            "-",
            "_",
            &"a".repeat(256),
        ];
        for id in refused {
            assert!(
                validate_deployment_id(id).is_err(),
                "{id:?} must be refused"
            );
        }
    }

    // ---- load_vault_config fixture tests (tempdir) --------------------------

    use std::os::unix::fs::PermissionsExt;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "maknae-vault-cfg-{}-{}",
                std::process::id(),
                tag
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            // maknae-config permission-gates the config dir (rejects group/other access).
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            TempDir(p)
        }
        fn write(&self, name: &str, body: &str) {
            let f = self.0.join(name);
            std::fs::write(&f, body).unwrap();
            // maknae-config rejects world/other-readable config files (must be 0o600).
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn loads_addr_and_deployment_id_from_core() {
        let d = TempDir::new("core");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\ncore:\n  deployment_id: dev-01\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.addr, "https://v.example:8200");
        assert_eq!(c.deployment_id, "dev-01");
        // Absent mount keys → Terraform-default mounts.
        assert_eq!(c.approle_mount, DEFAULT_APPROLE_MOUNT);
        assert_eq!(c.pki_int_mount, DEFAULT_PKI_INT_MOUNT);
    }

    /// #240b: the daemon's mounts get the same shape check as the deputy's,
    /// and the refusal names the KEY — round 6 of self-review found the
    /// first version rendering as "invalid vault.addr: …" for a mount.
    #[test]
    fn a_malformed_or_auth_prefixed_mount_is_refused_naming_its_own_key() {
        let d = TempDir::new("badmounts");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\n  approle_mount: auth/maknae-approle\ncore:\n  deployment_id: dev-01\n",
        );
        let e = match load_vault_config(&d.0) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("this mount must be refused"),
        };
        assert!(
            e.starts_with("invalid Vault mount: vault.approle_mount starts with 'auth'"),
            "{e}"
        );
        assert!(!e.contains("vault.addr"), "{e}");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\n  pki_int_mount: /x\ncore:\n  deployment_id: dev-01\n",
        );
        let e = match load_vault_config(&d.0) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("this mount must be refused"),
        };
        assert!(
            e.starts_with("invalid Vault mount: vault.pki_int_mount must not start with '/'"),
            "{e}"
        );
    }

    #[test]
    fn the_runner_approle_mount_defaults_overrides_and_is_shape_checked() {
        let d = TempDir::new("runner-mount");
        let yaml = |extra: &str| {
            format!(
                "vault:\n  addr: https://v.example:8200\n{extra}core:\n  deployment_id: dev-01\n"
            )
        };
        d.write("maknae.yaml", &yaml(""));
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.runner_approle_path, DEFAULT_RUNNER_APPROLE_MOUNT);
        assert_eq!(DEFAULT_RUNNER_APPROLE_MOUNT, "maknae-runner-approle");
        d.write("maknae.yaml", &yaml("  runner_approle_path: alt-runner\n"));
        assert_eq!(
            load_vault_config(&d.0).unwrap().runner_approle_path,
            "alt-runner"
        );
        d.write(
            "maknae.yaml",
            &yaml("  runner_approle_path: auth/alt-runner\n"),
        );
        let e = match load_vault_config(&d.0) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("this mount must be refused"),
        };
        assert!(e.contains("vault.runner_approle_path"), "{e}");
    }

    #[test]
    fn mount_paths_honor_overrides() {
        let d = TempDir::new("mounts");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\n  approle_mount: alt-approle\n  \
             pki_int_mount: alt-pki-int\ncore:\n  deployment_id: dev-01\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.approle_mount, "alt-approle");
        assert_eq!(c.pki_int_mount, "alt-pki-int");
    }

    #[test]
    fn insecure_plaintext_secret_path_absent_by_default() {
        let d = TempDir::new("noplain");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\ncore:\n  deployment_id: dev-01\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.insecure_plaintext_secret_path, None);
    }

    #[test]
    fn insecure_plaintext_secret_path_parses_when_present() {
        let d = TempDir::new("plainpresent");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\n  \
             insecure_plaintext_secret_path: /etc/maknaed/secret-id\n\
             core:\n  deployment_id: dev-01\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(
            c.insecure_plaintext_secret_path,
            Some(PathBuf::from("/etc/maknaed/secret-id"))
        );
    }

    #[test]
    fn insecure_plaintext_secret_path_wrong_type_is_none() {
        // get_str only matches Value::Str — a non-string value (e.g. a nested map)
        // is treated as absent rather than a parse error (mirrors get_str's other
        // callers: an int mount-path value falls back to the default, not an Err).
        let d = TempDir::new("plainwrongtype");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\n  \
             insecure_plaintext_secret_path:\n    nested: true\n\
             core:\n  deployment_id: dev-01\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.insecure_plaintext_secret_path, None);
    }

    #[test]
    fn deployment_id_falls_back_to_vault_section() {
        let d = TempDir::new("fallback");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\n  deployment_id: dev-02\n",
        );
        assert_eq!(load_vault_config(&d.0).unwrap().deployment_id, "dev-02");
    }

    #[test]
    fn missing_addr_fails_closed() {
        let d = TempDir::new("noaddr");
        d.write("maknae.yaml", "vault:\n  deployment_id: dev-01\n");
        assert!(matches!(
            load_vault_config(&d.0),
            Err(VaultError::MissingKey("vault.addr"))
        ));
    }

    #[test]
    fn missing_deployment_id_fails_closed() {
        let d = TempDir::new("noid");
        d.write("maknae.yaml", "vault:\n  addr: https://v.example:8200\n");
        assert!(matches!(
            load_vault_config(&d.0),
            Err(VaultError::MissingKey("deployment_id"))
        ));
    }

    #[test]
    fn glob_deployment_id_rejected() {
        let d = TempDir::new("glob");
        d.write(
            "maknae.yaml",
            "vault:\n  addr: https://v.example:8200\n  deployment_id: \"*\"\n",
        );
        assert!(matches!(
            load_vault_config(&d.0),
            Err(VaultError::InvalidDeploymentId(_))
        ));
    }

    // ---- shared-document coherence (P1-A/P1-B) ------------------------------

    #[test]
    fn vault_parses_from_a_combined_document() {
        // The gap the old tests missed: a REALISTIC combined config (core + vault +
        // transport + audit) loaded ONCE with every section registered, then parsed
        // by-section. Under the old per-call `vault`-only registry this document could
        // not exist (transport/audit would be UnknownSection); the shared-document seam
        // is exactly what lets the daemon/CLI accept it.
        let d = TempDir::new("combined");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\n\
             vault:\n  addr: https://v.example:8200\n\
             transport:\n  socket_path: /run/maknae/maknaed.sock\n\
             audit:\n  jsonl_path: /var/log/maknae/audit.jsonl\n",
        );
        let doc = load_config(
            &d.0,
            &[
                SectionSpec {
                    name: VAULT_SECTION.to_string(),
                    required: true,
                },
                SectionSpec {
                    name: "transport".to_string(),
                    required: false,
                },
                SectionSpec {
                    name: "audit".to_string(),
                    required: false,
                },
            ],
        )
        .expect("combined config loads with all sections registered");
        let c = vault_config_from_document(&doc).expect("vault parses from the shared document");
        assert_eq!(c.addr, "https://v.example:8200");
        assert_eq!(c.deployment_id, "dev-01");
    }

    /// #210 round-3 review: `vault`'s allow-list is the other hand-written one,
    /// outside `maknae-config`'s derived equality, so it gets the same guard.
    /// Mirrors `document.rs`'s test: the expected set is parsed out of this
    /// struct's own source at run time and compared for EQUALITY, so adding a
    /// field and forgetting the list refuses a valid `maknae.yaml` and goes red
    /// HERE. Loud, not lossy — an unparsed field-shaped line panics.
    #[test]
    fn the_vault_allow_list_equals_vault_configs_fields() {
        let src = include_str!("config.rs");
        let needle = concat!("pub struct ", "VaultConfig {");
        let at = src.find(needle).expect("VaultConfig in source");
        let body = &src[at..][..src[at..].find("\n}").expect("struct closes")];
        let mut from_struct: Vec<String> = body
            .lines()
            .skip(1)
            .filter_map(|l| {
                let l = l.trim();
                if l.is_empty() || l.starts_with("//") || l.starts_with("#[") {
                    return None;
                }
                let rest = l
                    .strip_prefix("pub(crate) ")
                    .or_else(|| l.strip_prefix("pub "))
                    .unwrap_or(l);
                let (ident, _) = rest.split_once(':').unwrap_or_else(|| {
                    panic!("cannot parse field-shaped line `{l}` — teach the extractor")
                });
                Some(ident.to_string())
            })
            .collect();
        let mut from_list: Vec<String> = VAULT_KEYS.iter().map(|k| k.to_string()).collect();
        from_struct.sort();
        from_list.sort();
        assert_eq!(
            from_struct, from_list,
            "VaultConfig's fields and its allow-list disagree — one was edited alone"
        );
    }

    /// #210: a key the vault parser does not read must refuse rather than leave
    /// its field at the default. `vault` is the one maknae.yaml section parsed
    /// OUTSIDE maknae-config, and it reaches the same standard because
    /// `VaultError::Config` and its `From<ConfigError>` already existed.
    #[test]
    fn an_unknown_vault_key_refuses() {
        let d = TempDir::new("vaultunknown");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n  approle_mnt: x\n",
        );
        let doc = load_config(
            &d.0,
            &[SectionSpec {
                name: VAULT_SECTION.to_string(),
                required: true,
            }],
        )
        .expect("loads");
        match vault_config_from_document(&doc) {
            Err(VaultError::Config(maknae_config::ConfigError::UnknownKey { section, key })) => {
                assert_eq!(section, VAULT_SECTION);
                assert_eq!(key, "approle_mnt");
            }
            Err(e) => panic!("expected Err(Config(UnknownKey)), got Err({e:?})"),
            Ok(_) => panic!("expected Err(Config(UnknownKey)), got Ok — the typo was IGNORED"),
        }
    }

    #[test]
    fn absent_vault_section_in_document_is_missing_key() {
        // An OPTIONAL vault registration with no vault block present (the daemon's boot
        // registry marks vault optional): the document loads, but parsing fails closed
        // with MissingKey("vault") rather than silently proceeding without Vault.
        let d = TempDir::new("novault");
        d.write("maknae.yaml", "core:\n  deployment_id: dev-01\n");
        let doc = load_config(
            &d.0,
            &[SectionSpec {
                name: VAULT_SECTION.to_string(),
                required: false,
            }],
        )
        .expect("loads without the optional vault section");
        assert!(matches!(
            vault_config_from_document(&doc),
            Err(VaultError::MissingKey("vault"))
        ));
    }

    fn ua_map(pairs: &[(&str, Value)]) -> Value {
        Value::Map(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), v.clone()))
                .collect(),
        )
    }

    fn ua_str(v: &str) -> Value {
        Value::Str(v.to_string())
    }

    #[test]
    fn user_auth_an_absent_block_is_userpass_on_the_default_mount() {
        let a = user_auth_from_value(None).unwrap();
        assert_eq!(
            (a.method(), a.mount()),
            (UserAuthMethod::Userpass, DEFAULT_USERPASS_MOUNT)
        );
        assert_eq!(a, UserAuth::userpass_default());
    }

    #[test]
    fn user_auth_the_type_is_required_and_the_mount_defaults() {
        let a = user_auth_from_value(Some(&ua_map(&[("type", ua_str("userpass"))]))).unwrap();
        assert_eq!(a.mount(), "maknae-userpass");
        let a = user_auth_from_value(Some(&ua_map(&[
            ("type", ua_str("userpass")),
            ("mount", ua_str("corp-userpass")),
        ])))
        .unwrap();
        assert_eq!(a.mount(), "corp-userpass");
        assert!(matches!(
            user_auth_from_value(Some(&ua_map(&[("mount", ua_str("userpass"))]))),
            Err(VaultError::MissingKey("vault.user_auth.type"))
        ));
    }

    #[test]
    fn user_auth_an_unknown_type_is_refused_by_name() {
        for t in ["ldap", "oidc", "Userpass", "approle", ""] {
            match user_auth_from_value(Some(&ua_map(&[("type", ua_str(t))]))) {
                Err(VaultError::UnknownUserAuth(got)) => assert_eq!(got, t),
                Err(e) => panic!("{t:?}: wrong refusal {e}"),
                Ok(_) => panic!("{t:?} must be refused"),
            }
        }
    }

    #[test]
    fn user_auth_an_unknown_key_is_refused() {
        assert!(matches!(
            user_auth_from_value(Some(&ua_map(&[
                ("type", ua_str("userpass")),
                ("mont", ua_str("userpass"))
            ]))),
            Err(VaultError::Config(_))
        ));
    }

    #[test]
    fn user_auth_a_non_string_or_non_map_shape_is_refused() {
        assert!(matches!(
            user_auth_from_value(Some(&ua_str("userpass"))),
            Err(VaultError::ConfigShape {
                key: "vault.user_auth",
                want: "a map"
            })
        ));
        assert!(matches!(
            user_auth_from_value(Some(&ua_map(&[("type", Value::Int(5))]))),
            Err(VaultError::ConfigShape {
                key: "vault.user_auth.type",
                ..
            })
        ));
        assert!(matches!(
            user_auth_from_value(Some(&ua_map(&[
                ("type", ua_str("userpass")),
                ("mount", Value::Int(5))
            ]))),
            Err(VaultError::ConfigShape {
                key: "vault.user_auth.mount",
                ..
            })
        ));
    }

    #[test]
    fn user_auth_the_mount_shape_is_validated_naming_its_key() {
        for bad in [
            "auth/userpass",
            "user pass",
            "a//b",
            "../x",
            "a?b",
            "a#b",
            "",
            "userpass/",
        ] {
            match user_auth_from_value(Some(&ua_map(&[
                ("type", ua_str("userpass")),
                ("mount", ua_str(bad)),
            ]))) {
                Err(VaultError::InvalidMount(m)) => {
                    assert!(m.starts_with("vault.user_auth.mount "), "{bad:?}: {m}")
                }
                Err(e) => panic!("{bad:?}: wrong refusal {e}"),
                Ok(_) => panic!("{bad:?} must be refused"),
            }
        }
    }

    #[test]
    fn mount_refusal_names_the_rule_each_mount_breaks() {
        let rows: [(&str, Option<&str>); 5] = [
            ("userpass", None),
            ("team/userpass", None),
            ("", Some("vault.user_auth.mount is empty")),
            (
                "a/../b",
                Some("vault.user_auth.mount has a '.' or '..' segment"),
            ),
            (
                "a#b",
                Some("vault.user_auth.mount has a character outside [A-Za-z0-9._/-]"),
            ),
        ];
        for (mount, want) in rows {
            assert_eq!(mount_refusal(mount).as_deref(), want, "{mount:?}");
        }
    }

    #[test]
    fn user_auth_new_validates_the_mount_directly() {
        assert!(UserAuth::new(UserAuthMethod::Userpass, "a#b").is_err());
        assert_eq!(
            UserAuth::new(UserAuthMethod::Userpass, "team/userpass")
                .unwrap()
                .mount(),
            "team/userpass"
        );
    }

    #[test]
    fn vault_user_auth_defaults_to_userpass_on_maknae_userpass() {
        let d = TempDir::new("ua-default");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(
            c.user_auth,
            UserAuthConfig {
                r#type: "userpass".into(),
                mount: "maknae-userpass".into()
            }
        );
        assert_eq!(c.user_auth.resolve().unwrap(), UserAuth::userpass_default());
    }

    #[test]
    fn vault_user_auth_is_read_beside_addr() {
        let d = TempDir::new("ua-read");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n  user_auth:\n    type: userpass\n    mount: corp-userpass\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.user_auth.mount, "corp-userpass");
        assert_eq!(c.user_auth.resolve().unwrap().mount(), "corp-userpass");
    }

    #[test]
    fn a_bad_vault_user_auth_refuses_the_whole_vault_config() {
        let cases: [(&str, &str); 3] = [
            ("ua-ldap", "  user_auth:\n    type: ldap\n"),
            (
                "ua-mount",
                "  user_auth:\n    type: userpass\n    mount: a#b\n",
            ),
            ("ua-scalar", "  user_auth: userpass\n"),
        ];
        let mut got = Vec::new();
        for (tag, block) in cases {
            let d = TempDir::new(tag);
            d.write(
                "maknae.yaml",
                &format!("core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n{block}"),
            );
            got.push(match load_vault_config(&d.0) {
                Err(VaultError::UnknownUserAuth(t)) => format!("unknown {t}"),
                Err(VaultError::InvalidMount(m)) => m,
                Err(VaultError::ConfigShape { key, want }) => format!("{key} {want}"),
                Err(e) => panic!("{tag}: wrong refusal {e}"),
                Ok(_) => panic!("{tag}: accepted"),
            });
        }
        assert_eq!(
            got,
            [
                "unknown ldap",
                "vault.user_auth.mount has a character outside [A-Za-z0-9._/-]",
                "vault.user_auth a map",
            ]
        );
    }

    #[test]
    fn a_user_auth_config_resolves_only_through_pr2_validation() {
        let ldap = UserAuthConfig {
            r#type: "ldap".into(),
            mount: "userpass".into(),
        };
        assert!(matches!(
            ldap.resolve(),
            Err(VaultError::UnknownUserAuth(_))
        ));
        let bad = UserAuthConfig {
            r#type: "userpass".into(),
            mount: "a#b".into(),
        };
        assert!(matches!(bad.resolve(), Err(VaultError::InvalidMount(_))));
        assert_eq!(UserAuthMethod::Userpass.as_str(), "userpass");
        let corp = UserAuth::new(UserAuthMethod::Userpass, "corp").unwrap();
        assert_eq!(
            UserAuthConfig::from(&corp),
            UserAuthConfig {
                r#type: "userpass".into(),
                mount: "corp".into()
            }
        );
    }

    #[test]
    fn the_user_key_location_is_optional_and_read_beside_addr() {
        let d = TempDir::new("kvloc-absent");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.kv_mount, None);
        assert_eq!(c.user_prefix, None);
        let d = TempDir::new("kvloc-present");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n  kv_mount: maknae-kv\n  user_prefix: maknae/users\n",
        );
        let c = load_vault_config(&d.0).unwrap();
        assert_eq!(c.kv_mount.as_deref(), Some("maknae-kv"));
        assert_eq!(c.user_prefix.as_deref(), Some("maknae/users"));
    }

    #[test]
    fn a_bad_user_key_location_refuses_the_whole_vault_config_naming_its_key() {
        let max = maknae_config::MAX_KEY_PREFIX_BYTES;
        let at = "p".repeat(max);
        let cases: Vec<(&str, String, String)> = vec![
            (
                "kv-lead",
                "  kv_mount: /maknae-kv\n".into(),
                "invalid Vault mount: vault.kv_mount must not start with '/'".into(),
            ),
            (
                "kv-char",
                "  kv_mount: 'kv#1'\n".into(),
                "invalid Vault mount: vault.kv_mount has a character outside [A-Za-z0-9._/-]"
                    .into(),
            ),
            (
                "kv-int",
                "  kv_mount: 3\n".into(),
                "config key vault.kv_mount must be a string".into(),
            ),
            (
                "up-data",
                "  user_prefix: maknae/data/users\n".into(),
                "invalid key_vault_path: vault.user_prefix contains a 'data' segment".into(),
            ),
            (
                "up-char",
                "  user_prefix: 'a#b'\n".into(),
                "invalid key_vault_path: vault.user_prefix has a character outside [A-Za-z0-9._/-]"
                    .into(),
            ),
            (
                "up-long",
                format!("  user_prefix: {at}p\n"),
                format!("invalid key_vault_path: vault.user_prefix exceeds {max} bytes"),
            ),
            (
                "up-int",
                "  user_prefix: 3\n".into(),
                "config key vault.user_prefix must be a string".into(),
            ),
        ];
        for (tag, block, want) in cases {
            let d = TempDir::new(tag);
            d.write(
                "maknae.yaml",
                &format!(
                    "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n{block}"
                ),
            );
            match load_vault_config(&d.0) {
                Err(e) => assert!(e.to_string().starts_with(&want), "{tag}: {e}"),
                Ok(_) => panic!("{tag}: accepted"),
            }
        }
        let d = TempDir::new("up-at");
        d.write(
            "maknae.yaml",
            &format!(
                "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n  user_prefix: {at}\n"
            ),
        );
        assert_eq!(
            load_vault_config(&d.0).unwrap().user_prefix.as_deref(),
            Some(at.as_str())
        );
    }
}
