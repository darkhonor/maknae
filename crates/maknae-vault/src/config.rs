//! The CLI's Vault configuration, loaded via `maknae-config`: the address, the
//! deployment id, the user authentication block and the user key layout.
//! `deployment_id` is charset-guarded because it is the trust domain a plane URI SAN
//! names. All pure and fixture-testable (T1).
use crate::VaultError;
use maknae_config::{Document, Value};

/// The CLI file's `vault` section. Exposed so each reader registers it in the same
/// `load_config` call as the other sections it reads (`core`, `transport`), since a
/// per-call registry would refuse those as `UnknownSection`.
pub const VAULT_SECTION: &str = "vault";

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
        return Some(format!("vault.auth.mount {why}"));
    }
    if !crate::api_shape::url_path_is_safe(mount) {
        return Some("vault.auth.mount has a character outside [A-Za-z0-9._/-]".into());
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
            key: "vault.auth",
            want: "a map",
        });
    };
    maknae_config::reject_unknown_keys("vault.auth", entries, &USER_AUTH_KEYS)?;
    let method = str_entry(entries, "type", "vault.auth.type")?
        .ok_or(VaultError::MissingKey("vault.auth.type"))?;
    let mount = str_entry(entries, "mount", "vault.auth.mount")?.unwrap_or(DEFAULT_USERPASS_MOUNT);
    UserAuth::new(UserAuthMethod::parse(method)?, mount)
}

/// #210: the keys this section's parser reads — the closed vocabulary, held
/// to `VaultConfig`'s fields by a test below.
pub(crate) const VAULT_KEYS: [&str; 4] = ["url", "auth", "kv_mount", "user_prefix"];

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

/// The non-sensitive Vault settings.
pub struct VaultConfig {
    pub url: String,
    pub deployment_id: String,
    pub user_auth: UserAuthConfig,
    pub kv_mount: Option<String>,
    pub user_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuthConfig {
    pub r#type: String,
    pub mount: String,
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

/// `vault.url` must be a well-formed `https://` URL. A plaintext `http://` url
/// would send the SecretID / Vault token in the clear (the CA cert
/// cannot protect a non-TLS connection), and a malformed URL would panic vaultrs's
/// builder — both rejected fail-closed here.
pub fn validate_vault_url(url: &str) -> Result<(), VaultError> {
    // `url` requires a non-empty host for the special `https` scheme — verified
    // empirically: "https://", "https://:8200", and "https://user@:9" all fail to parse
    // with "empty host". So once parse succeeds AND the scheme is https, a host is
    // guaranteed; a separate empty-host branch would be unreachable (and untestable).
    let parsed = url::Url::parse(url)
        .map_err(|e| VaultError::InvalidUrl(format!("the Vault address is not a URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(VaultError::InvalidUrl(format!(
            "scheme must be https (got {:?}) — plaintext would disclose credentials",
            parsed.scheme()
        )));
    }
    if url.contains('@') {
        return Err(VaultError::InvalidUrl(
            "the Vault address must not carry userinfo".into(),
        ));
    }
    Ok(())
}

/// `core.deployment_id`, the trust domain every plane name is issued under; no `vault` section
/// is needed.
pub fn deployment_id_of(doc: &Document) -> Result<String, VaultError> {
    let id = doc
        .section("core")
        .and_then(|c| get_str(c, "deployment_id"))
        .ok_or(VaultError::MissingKey("core.deployment_id"))?;
    validate_deployment_id(id)?;
    Ok(id.to_string())
}

/// Parse + validate the Vault settings out of an ALREADY-LOADED [`Document`]. This is
/// the coherent-config seam (P1-A/P1-B): the CLI loads its config once with
/// EVERY section it uses registered, then hands the parsed document here — so a
/// realistic combined config (`core`+`vault`+`transport`) is never re-loaded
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
    let url = get_str(vault, "url")
        .ok_or(VaultError::MissingKey("vault.url"))?
        .to_string();
    validate_vault_url(&url)?;
    let deployment_id = deployment_id_of(doc)?;
    let user_auth = UserAuthConfig::from(&user_auth_from_value(get_value(vault, "auth"))?);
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
    Ok(VaultConfig {
        url,
        deployment_id,
        user_auth,
        kv_mount,
        user_prefix,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_config::{load_config, SectionSpec};
    use std::path::Path;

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
    fn validate_vault_url_guard() {
        assert!(validate_vault_url("https://v.example:8200").is_ok());
        for bad in [
            "https://u:SENTINEL839@v.example:8200",
            "http://u:SENTINEL839@v.example:8200",
            "not a url SENTINEL839",
        ] {
            let err = validate_vault_url(bad).unwrap_err().to_string();
            assert!(!err.contains("SENTINEL839"), "{err}");
        }
        // Plaintext http:// — would disclose the SecretID / Vault token.
        assert!(matches!(
            validate_vault_url("http://v.example:8200"),
            Err(VaultError::InvalidUrl(_))
        ));
        // Any non-https scheme is refused.
        assert!(matches!(
            validate_vault_url("ftp://v.example"),
            Err(VaultError::InvalidUrl(_))
        ));
        // Malformed URL fails closed (would otherwise panic vaultrs's builder).
        assert!(matches!(
            validate_vault_url("not a url"),
            Err(VaultError::InvalidUrl(_))
        ));
        // Empty-host https fails at parse (url guarantees a host for the https scheme).
        assert!(matches!(
            validate_vault_url("https://:8200"),
            Err(VaultError::InvalidUrl(_))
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

    // ---- loaded-config fixture tests (tempdir) --------------------------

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

    fn load(dir: &Path) -> Result<VaultConfig, VaultError> {
        let doc = load_config(
            dir,
            &[SectionSpec {
                name: VAULT_SECTION.to_string(),
                required: true,
            }],
        )?;
        vault_config_from_document(&doc)
    }

    #[test]
    fn loads_url_and_deployment_id_from_core() {
        let d = TempDir::new("core");
        d.write(
            "maknae.yaml",
            "vault:\n  url: https://v.example:8200\ncore:\n  deployment_id: dev-01\n",
        );
        let c = load(&d.0).unwrap();
        assert_eq!(c.url, "https://v.example:8200");
        assert_eq!(c.deployment_id, "dev-01");
    }

    fn deployment_id_in(dir: &Path) -> Result<String, VaultError> {
        let optional = |name: &str| SectionSpec {
            name: name.to_string(),
            required: false,
        };
        deployment_id_of(&load_config(dir, &[optional(VAULT_SECTION)])?)
    }

    #[test]
    fn the_deployment_id_is_core_deployment_id_with_no_vault_section_needed() {
        let d = TempDir::new("deployment-id-only");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: sentinel-vaultless\n",
        );
        assert_eq!(deployment_id_in(&d.0).unwrap(), "sentinel-vaultless");

        d.write("maknae.yaml", "core:\n  schema_version: 1\n");
        assert!(matches!(
            deployment_id_in(&d.0),
            Err(VaultError::MissingKey("core.deployment_id"))
        ));
        d.write(
            "maknae.yaml",
            "vault:\n  url: https://v.example:8200\n  deployment_id: dev-02\n",
        );
        assert!(matches!(
            deployment_id_in(&d.0),
            Err(VaultError::MissingKey("core.deployment_id"))
        ));
        d.write("maknae.yaml", "core:\n  deployment_id: Sentinel/1\n");
        assert!(matches!(
            deployment_id_in(&d.0),
            Err(VaultError::InvalidDeploymentId(id)) if id == "Sentinel/1"
        ));
    }

    #[test]
    fn an_old_spelling_is_refused_as_an_unknown_key() {
        for (tag, block, old) in [
            (
                "old-user-auth",
                "  user_auth:\n    type: userpass\n",
                "user_auth",
            ),
            (
                "old-deployment-id",
                "  deployment_id: dev-02\n",
                "deployment_id",
            ),
        ] {
            let d = TempDir::new(tag);
            d.write(
                "maknae.yaml",
                &format!(
                    "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n{block}"
                ),
            );
            match load(&d.0) {
                Err(VaultError::Config(maknae_config::ConfigError::UnknownKey {
                    section,
                    key,
                })) => {
                    assert_eq!((section.as_str(), key.as_str()), (VAULT_SECTION, old));
                }
                Err(e) => panic!("{old}: expected Err(Config(UnknownKey)), got Err({e:?})"),
                Ok(_) => panic!("{old} was accepted"),
            }
        }
    }

    #[test]
    fn the_old_address_key_is_refused_as_unknown() {
        let d = TempDir::new("oldaddr");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  addr: https://v.example:8200\n",
        );
        match load(&d.0) {
            Err(VaultError::Config(maknae_config::ConfigError::UnknownKey { section, key })) => {
                assert_eq!((section.as_str(), key.as_str()), (VAULT_SECTION, "addr"));
            }
            Err(e) => panic!("expected Err(Config(UnknownKey)), got Err({e:?})"),
            Ok(_) => panic!("the old key `addr` was accepted"),
        }
    }

    #[test]
    fn missing_url_fails_closed() {
        let d = TempDir::new("noaddr");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  kv_mount: maknae-kv\n",
        );
        assert!(matches!(
            load(&d.0),
            Err(VaultError::MissingKey("vault.url"))
        ));
    }

    #[test]
    fn missing_deployment_id_fails_closed() {
        let d = TempDir::new("noid");
        d.write("maknae.yaml", "vault:\n  url: https://v.example:8200\n");
        assert!(matches!(
            load(&d.0),
            Err(VaultError::MissingKey("core.deployment_id"))
        ));
    }

    #[test]
    fn glob_deployment_id_rejected() {
        let d = TempDir::new("glob");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: \"*\"\nvault:\n  url: https://v.example:8200\n",
        );
        assert!(matches!(
            load(&d.0),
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
             vault:\n  url: https://v.example:8200\n\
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
        assert_eq!(c.url, "https://v.example:8200");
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
                match ident {
                    "deployment_id" => None,
                    "user_auth" => Some("auth".to_string()),
                    other => Some(other.to_string()),
                }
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
            "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n  approle_mnt: x\n",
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
    fn a_vault_section_naming_a_pki_mount_or_a_plane_key_is_refused_as_unknown() {
        for (key, value) in [
            ("pki_int_mount", "maknae-pki-int"),
            ("plane_key", "ml-dsa-87"),
            ("approle_mount", "maknae-approle"),
            ("runner_approle_path", "maknae-runner-approle"),
            ("insecure_plaintext_secret_path", "/etc/maknae/secret-id"),
        ] {
            let d = TempDir::new(&format!("removed-{key}"));
            d.write(
                "maknae.yaml",
                &format!(
                    "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n  {key}: {value}\n"
                ),
            );
            match load(&d.0) {
                Err(VaultError::Config(maknae_config::ConfigError::UnknownKey {
                    section,
                    key: refused,
                })) => {
                    assert_eq!(section, VAULT_SECTION);
                    assert_eq!(refused, key);
                }
                Err(e) => panic!("{key}: expected Err(Config(UnknownKey)), got Err({e:?})"),
                Ok(_) => panic!("{key}: expected Err(Config(UnknownKey)), got Ok"),
            }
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
            Err(VaultError::MissingKey("vault.auth.type"))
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
                key: "vault.auth",
                want: "a map"
            })
        ));
        assert!(matches!(
            user_auth_from_value(Some(&ua_map(&[("type", Value::Int(5))]))),
            Err(VaultError::ConfigShape {
                key: "vault.auth.type",
                ..
            })
        ));
        assert!(matches!(
            user_auth_from_value(Some(&ua_map(&[
                ("type", ua_str("userpass")),
                ("mount", Value::Int(5))
            ]))),
            Err(VaultError::ConfigShape {
                key: "vault.auth.mount",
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
                    assert!(m.starts_with("vault.auth.mount "), "{bad:?}: {m}")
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
            ("", Some("vault.auth.mount is empty")),
            ("a/../b", Some("vault.auth.mount has a '.' or '..' segment")),
            (
                "a#b",
                Some("vault.auth.mount has a character outside [A-Za-z0-9._/-]"),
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
    fn vault_auth_defaults_to_userpass_on_maknae_userpass() {
        let d = TempDir::new("ua-default");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n",
        );
        let c = load(&d.0).unwrap();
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
    fn vault_auth_is_read_beside_url() {
        let d = TempDir::new("ua-read");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n  auth:\n    type: userpass\n    mount: corp-userpass\n",
        );
        let c = load(&d.0).unwrap();
        assert_eq!(c.user_auth.mount, "corp-userpass");
        assert_eq!(c.user_auth.resolve().unwrap().mount(), "corp-userpass");
    }

    #[test]
    fn a_bad_vault_auth_refuses_the_whole_vault_config() {
        let cases: [(&str, &str); 3] = [
            ("ua-ldap", "  auth:\n    type: ldap\n"),
            ("ua-mount", "  auth:\n    type: userpass\n    mount: a#b\n"),
            ("ua-scalar", "  auth: userpass\n"),
        ];
        let mut got = Vec::new();
        for (tag, block) in cases {
            let d = TempDir::new(tag);
            d.write(
                "maknae.yaml",
                &format!("core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n{block}"),
            );
            got.push(match load(&d.0) {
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
                "vault.auth.mount has a character outside [A-Za-z0-9._/-]",
                "vault.auth a map",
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
    fn the_user_key_location_is_optional_and_read_beside_url() {
        let d = TempDir::new("kvloc-absent");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n",
        );
        let c = load(&d.0).unwrap();
        assert_eq!(c.kv_mount, None);
        assert_eq!(c.user_prefix, None);
        let d = TempDir::new("kvloc-present");
        d.write(
            "maknae.yaml",
            "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n  kv_mount: maknae-kv\n  user_prefix: maknae/users\n",
        );
        let c = load(&d.0).unwrap();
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
                    "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n{block}"
                ),
            );
            match load(&d.0) {
                Err(e) => assert!(e.to_string().starts_with(&want), "{tag}: {e}"),
                Ok(_) => panic!("{tag}: accepted"),
            }
        }
        let d = TempDir::new("up-at");
        d.write(
            "maknae.yaml",
            &format!(
                "core:\n  deployment_id: dev-01\nvault:\n  url: https://v.example:8200\n  user_prefix: {at}\n"
            ),
        );
        assert_eq!(
            load(&d.0).unwrap().user_prefix.as_deref(),
            Some(at.as_str())
        );
    }
}
