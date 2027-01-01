//! The `tls` section of `maknae.yaml`: each side's certificate authority, crypto profile and
//! refusal of 256-bit curves.

use crate::api_shape::{token_is_acceptable, url_path_is_safe, url_refusal};
use maknae_config::{mount_path_is_acceptable, Value, APPROLE_AUTH_TYPE, TLS_SECTION};
use maknae_crypto::{External, ExternalProfile, Internal, InternalProfile};
use std::fmt::Display;
use std::path::{Component, Path, PathBuf};

const SERVICE_ACCOUNT_AUTH_TYPE: &str = "service_account";

pub(crate) const TLS_KEYS: [&str; 2] = ["internal", "external"];
pub(crate) const INTERNAL_PROFILES: &str = "cnsa2, preferred or fips1403";
pub(crate) const EXTERNAL_PROFILES: &str = "preferred or fips1403";
const SIDE_KEYS: [&str; 6] = [
    "profile",
    "refuse_256_bit_curves",
    "ca",
    "issuing_ca_file",
    "vault",
    "cert_manager",
];
const VAULT_KEYS: [&str; 6] = [
    "url",
    "ca_file",
    "namespace",
    "auth",
    "pki_mount",
    "pki_role",
];
const VAULT_AUTH_KEYS: [&str; 3] = ["type", "mount", "role_id"];
const CERT_MANAGER_KEYS: [&str; 5] = ["url", "ca_file", "namespace", "auth", "issuer"];
const CERT_MANAGER_AUTH_KEYS: [&str; 2] = ["type", "token_file"];
const ISSUER_KEYS: [&str; 3] = ["name", "kind", "group"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaChoice {
    #[default]
    Maknae,
    Vault,
    CertManager,
}

impl CaChoice {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Maknae => "maknae",
            Self::Vault => "vault",
            Self::CertManager => "cert_manager",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [Self::Maknae, Self::Vault, Self::CertManager]
            .into_iter()
            .find(|ca| ca.as_str() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    pub internal: TlsSide<InternalProfile>,
    pub external: TlsSide<ExternalProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSide<P> {
    pub profile: P,
    pub refuse_256_bit_curves: bool,
    pub ca: CaChoice,
    pub issuing_ca_file: Option<PathBuf>,
    pub vault: Option<VaultCaConfig>,
    pub cert_manager: Option<CertManagerConfig>,
}

impl<P> TlsSide<P> {
    fn unset(profile: P, refuse_256_bit_curves: bool) -> Self {
        Self {
            profile,
            refuse_256_bit_curves,
            ca: CaChoice::default(),
            issuing_ca_file: None,
            vault: None,
            cert_manager: None,
        }
    }
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            internal: TlsSide::unset(
                InternalProfile::default(),
                Internal::default().refuse_256_bit_curves,
            ),
            external: TlsSide::unset(
                ExternalProfile::default(),
                External::default().refuse_256_bit_curves,
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCaConfig {
    pub url: String,
    pub ca_file: PathBuf,
    pub namespace: Option<String>,
    pub auth: VaultCaAuth,
    pub pki_mount: String,
    pub pki_role: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultCaAuth {
    AppRole { mount: String, role_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertManagerConfig {
    pub url: String,
    pub ca_file: PathBuf,
    pub namespace: String,
    pub auth: CertManagerAuth,
    pub issuer: IssuerRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertManagerAuth {
    ServiceAccount { token_file: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerRef {
    pub name: String,
    pub kind: String,
    pub group: String,
}

/// One mapping of the section, and the dotted path its refusals name.
pub(crate) struct Table<'a> {
    path: String,
    entries: &'a [(String, Value)],
}

impl<'a> Table<'a> {
    pub(crate) fn open(path: String, value: &'a Value, keys: &[&str]) -> Result<Self, String> {
        let Value::Map(entries) = value else {
            return Err(format!("{path}: not a map"));
        };
        let table = Self { path, entries };
        match entries.iter().find(|(k, _)| !keys.contains(&k.as_str())) {
            Some((key, _)) => Err(table.refuse(key, "unknown key")),
            None => Ok(table),
        }
    }

    fn at(&self, key: &str) -> String {
        format!("{}.{key}", self.path)
    }

    fn refuse(&self, key: &str, why: impl Display) -> String {
        format!("{}: {why}", self.at(key))
    }

    pub(crate) fn required<T>(&self, key: &str, found: Option<T>) -> Result<T, String> {
        found.ok_or_else(|| self.refuse(key, "missing"))
    }

    pub(crate) fn get(&self, key: &str) -> Option<&'a Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub(crate) fn table(&self, key: &str, keys: &[&str]) -> Result<Option<Table<'a>>, String> {
        self.get(key)
            .map(|value| Table::open(self.at(key), value, keys))
            .transpose()
    }

    fn text(&self, key: &str) -> Result<Option<&'a str>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Str(text)) => Ok(Some(text)),
            Some(_) => Err(self.refuse(key, "not a string")),
        }
    }

    fn required_text(&self, key: &str) -> Result<&'a str, String> {
        self.required(key, self.text(key)?)
    }

    fn file(&self, key: &str) -> Result<Option<PathBuf>, String> {
        let Some(path) = self.text(key)?.map(PathBuf::from) else {
            return Ok(None);
        };
        if !path.is_absolute() {
            return Err(self.refuse(key, "not an absolute path"));
        }
        Ok(Some(path))
    }

    /// A file `maknaed` reads, so one its confinement reaches.
    fn file_under(&self, key: &str, dir: &Path) -> Result<Option<PathBuf>, String> {
        let Some(path) = self.file(key)? else {
            return Ok(None);
        };
        let climbs = path.components().any(|c| c == Component::ParentDir);
        if climbs || path == dir || !path.starts_with(dir) {
            return Err(self.refuse(
                key,
                format!("must be a file under {} with no `..`", dir.display()),
            ));
        }
        Ok(Some(path))
    }

    fn vault_path(&self, key: &str, text: &str) -> Result<String, String> {
        mount_path_is_acceptable(text).map_err(|why| self.refuse(key, why))?;
        if !url_path_is_safe(text) {
            return Err(self.refuse(key, "has a character outside [A-Za-z0-9._/-]"));
        }
        Ok(text.to_string())
    }

    fn required_vault_path(&self, key: &str) -> Result<String, String> {
        self.vault_path(key, self.required_text(key)?)
    }

    fn segment(&self, key: &str) -> Result<String, String> {
        let text = self.required_vault_path(key)?;
        if text.contains('/') {
            return Err(self.refuse(key, "must be one path segment"));
        }
        Ok(text)
    }

    fn dns_name(&self, key: &str) -> Result<String, String> {
        let text = self.required_text(key)?;
        if !is_dns_name(text) {
            return Err(self.refuse(key, "not a DNS name in lowercase"));
        }
        Ok(text.to_string())
    }

    pub(crate) fn profile<P>(
        &self,
        unset: P,
        parse: fn(&str) -> Option<P>,
        names: &str,
    ) -> Result<P, String> {
        match self.text("profile")? {
            None => Ok(unset),
            Some(name) => {
                parse(name).ok_or_else(|| self.refuse("profile", format!("not one of {names}")))
            }
        }
    }

    pub(crate) fn refuse_256_bit_curves(&self, unset: bool) -> Result<bool, String> {
        match self.get("refuse_256_bit_curves") {
            None => Ok(unset),
            Some(Value::Bool(refuse)) => Ok(*refuse),
            Some(_) => Err(self.refuse("refuse_256_bit_curves", "must be true or false")),
        }
    }

    pub(crate) fn ca(&self, unset: CaChoice) -> Result<CaChoice, String> {
        match self.text("ca")? {
            None => Ok(unset),
            Some(name) => CaChoice::parse(name)
                .ok_or_else(|| self.refuse("ca", "not one of maknae, vault or cert_manager")),
        }
    }

    fn login_type(&self, want: &str) -> Result<(), String> {
        let found = self.required_text("type")?;
        if found != want {
            return Err(self.refuse("type", format!("not `{want}`")));
        }
        Ok(())
    }
}

/// RFC 1123, as Kubernetes holds its names to it.
fn is_dns_name(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn vault_ca(table: &Table<'_>, config_dir: &Path) -> Result<VaultCaConfig, String> {
    let url = table.required_text("url")?;
    vault_url(url).map_err(|why| table.refuse("url", why))?;
    let ca_file = table.required("ca_file", table.file_under("ca_file", config_dir)?)?;
    let namespace = table
        .text("namespace")?
        .map(|text| table.vault_path("namespace", text))
        .transpose()?;
    let auth = table.required("auth", table.table("auth", &VAULT_AUTH_KEYS)?)?;
    auth.login_type(APPROLE_AUTH_TYPE)?;
    let mount = auth.required_vault_path("mount")?;
    let role_id = auth.required_text("role_id")?;
    token_is_acceptable(role_id).map_err(|why| auth.refuse("role_id", why))?;
    Ok(VaultCaConfig {
        url: url.to_string(),
        ca_file,
        namespace,
        auth: VaultCaAuth::AppRole {
            mount,
            role_id: role_id.to_string(),
        },
        pki_mount: table.required_vault_path("pki_mount")?,
        pki_role: table.segment("pki_role")?,
    })
}

fn https_url(text: &str) -> Result<String, String> {
    let parsed = url::Url::parse(text).map_err(|e| format!("not a URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("the scheme must be https".to_string());
    }
    if text.contains('@') {
        return Err("must not carry userinfo".to_string());
    }
    no_query_or_fragment(text)?;
    Ok(text.to_string())
}

fn vault_url(text: &str) -> Result<(), String> {
    let parsed = url::Url::parse(text).map_err(|e| format!("not a URL: {e}"))?;
    match url_refusal(&parsed, text) {
        Some(part) => Err(format!("must not carry {part}")),
        None => Ok(()),
    }
}

fn no_query_or_fragment(text: &str) -> Result<(), String> {
    let parsed = url::Url::parse(text).map_err(|e| format!("not a URL: {e}"))?;
    if parsed.query().is_some() {
        return Err("must not carry a query".to_string());
    }
    if parsed.fragment().is_some() {
        return Err("must not carry a fragment".to_string());
    }
    Ok(())
}

fn cert_manager(table: &Table<'_>) -> Result<CertManagerConfig, String> {
    let url = https_url(table.required_text("url")?).map_err(|why| table.refuse("url", why))?;
    let ca_file = table.required("ca_file", table.file("ca_file")?)?;
    let namespace = table.dns_name("namespace")?;
    let auth = table.required("auth", table.table("auth", &CERT_MANAGER_AUTH_KEYS)?)?;
    auth.login_type(SERVICE_ACCOUNT_AUTH_TYPE)?;
    let token_file = auth.required("token_file", auth.file("token_file")?)?;
    let issuer = table.required("issuer", table.table("issuer", &ISSUER_KEYS)?)?;
    let name = issuer.dns_name("name")?;
    let kind = issuer.required_text("kind")?;
    if kind.is_empty() {
        return Err(issuer.refuse("kind", "is empty"));
    }
    Ok(CertManagerConfig {
        url,
        ca_file,
        namespace,
        auth: CertManagerAuth::ServiceAccount { token_file },
        issuer: IssuerRef {
            name,
            kind: kind.to_string(),
            group: issuer.dns_name("group")?,
        },
    })
}

fn side<P>(
    top: &Table<'_>,
    key: &str,
    config_dir: &Path,
    unset: TlsSide<P>,
    profile: fn(&str) -> Option<P>,
    profiles: &str,
) -> Result<TlsSide<P>, String> {
    let Some(table) = top.table(key, &SIDE_KEYS)? else {
        return Ok(unset);
    };
    let profile = table.profile(unset.profile, profile, profiles)?;
    let refuse_256_bit_curves = table.refuse_256_bit_curves(unset.refuse_256_bit_curves)?;
    let ca = table.ca(unset.ca)?;
    let side = TlsSide {
        profile,
        refuse_256_bit_curves,
        ca,
        issuing_ca_file: table.file_under("issuing_ca_file", config_dir)?,
        vault: table
            .table("vault", &VAULT_KEYS)?
            .map(|vault| vault_ca(&vault, config_dir))
            .transpose()?,
        cert_manager: table
            .table("cert_manager", &CERT_MANAGER_KEYS)?
            .map(|issuer| cert_manager(&issuer))
            .transpose()?,
    };
    match side.ca {
        CaChoice::Maknae => {}
        CaChoice::Vault => {
            table.required("issuing_ca_file", side.issuing_ca_file.as_ref())?;
            table.required("vault", side.vault.as_ref())?;
        }
        CaChoice::CertManager => {
            table.required("issuing_ca_file", side.issuing_ca_file.as_ref())?;
            table.required("cert_manager", side.cert_manager.as_ref())?;
        }
    }
    Ok(side)
}

/// `cert_manager` parses on either side, and nothing can use it yet.
pub fn unsupported_ca(tls: &TlsConfig) -> Result<(), String> {
    for (side, ca) in [("internal", tls.internal.ca), ("external", tls.external.ca)] {
        if ca == CaChoice::CertManager {
            return Err(format!("tls.{side}.ca: cert_manager is not supported yet"));
        }
    }
    Ok(())
}

/// The `tls` section of the files in `config_dir`. An absent section or side is the default.
pub fn tls_from_section(section: Option<&Value>, config_dir: &Path) -> Result<TlsConfig, String> {
    let defaults = TlsConfig::default();
    let Some(section) = section else {
        return Ok(defaults);
    };
    let top = Table::open(TLS_SECTION.to_string(), section, &TLS_KEYS)?;
    Ok(TlsConfig {
        internal: side(
            &top,
            "internal",
            config_dir,
            defaults.internal,
            InternalProfile::parse,
            INTERNAL_PROFILES,
        )?,
        external: side(
            &top,
            "external",
            config_dir,
            defaults.external,
            ExternalProfile::parse,
            EXTERNAL_PROFILES,
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_manager_on_either_side_is_not_supported_yet() {
        assert_eq!(unsupported_ca(&TlsConfig::default()), Ok(()));
        for choice in [CaChoice::Maknae, CaChoice::Vault] {
            let mut tls = TlsConfig::default();
            tls.internal.ca = choice;
            tls.external.ca = choice;
            assert_eq!(unsupported_ca(&tls), Ok(()), "{choice:?}");
        }
        let mut tls = TlsConfig::default();
        tls.internal.ca = CaChoice::CertManager;
        assert_eq!(
            unsupported_ca(&tls),
            Err("tls.internal.ca: cert_manager is not supported yet".to_string())
        );
        let mut tls = TlsConfig::default();
        tls.external.ca = CaChoice::CertManager;
        assert_eq!(
            unsupported_ca(&tls),
            Err("tls.external.ca: cert_manager is not supported yet".to_string())
        );
        tls.internal.ca = CaChoice::CertManager;
        assert_eq!(
            unsupported_ca(&tls),
            Err("tls.internal.ca: cert_manager is not supported yet".to_string())
        );
    }

    const DIR: &str = "/etc/maknae";
    const SIDES: [&str; 2] = ["internal", "external"];

    const BLOCKS: &str = r#"
ca: maknae
issuing_ca_file: /etc/maknae/tls/issuing-ca.crt
vault:
  url: https://vault.example:8200
  ca_file: /etc/maknae/tls/vault-ca.crt
  namespace: maknae
  auth:
    type: approle
    mount: maknae-approle
    role_id: 0b7e6f2a-role
  pki_mount: maknae-pki-int
  pki_role: maknae-plane
cert_manager:
  url: https://kubernetes.default.svc
  ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
  namespace: maknae
  auth:
    type: service_account
    token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
  issuer:
    name: site-issuer
    kind: ClusterIssuer
    group: cert-manager.io
"#;

    fn yaml(text: &str) -> Value {
        maknae_config::load_str(text).unwrap()
    }

    fn text(s: &str) -> Value {
        Value::Str(s.to_string())
    }

    /// Both sides carrying a complete `vault` and `cert_manager` block, unused.
    fn full() -> Value {
        Value::Map(SIDES.map(|side| (side.to_string(), yaml(BLOCKS))).into())
    }

    fn edit(at: &mut Value, path: &str, new: Option<Value>) {
        let Value::Map(entries) = at else {
            panic!("{path}: not a map");
        };
        match path.split_once('.') {
            Some((head, rest)) => {
                let (_, below) = entries.iter_mut().find(|(k, _)| k == head).unwrap();
                edit(below, rest, new);
            }
            None => {
                entries.retain(|(k, _)| k != path);
                entries.extend(new.map(|v| (path.to_string(), v)));
            }
        }
    }

    fn edited(edits: &[(&str, Option<Value>)]) -> Value {
        let mut section = full();
        for (path, new) in edits {
            edit(&mut section, path, new.clone());
        }
        section
    }

    fn parse(section: &Value) -> Result<TlsConfig, String> {
        tls_from_section(Some(section), Path::new(DIR))
    }

    fn refusal(section: &Value) -> String {
        match parse(section) {
            Ok(config) => panic!("accepted: {config:?}"),
            Err(why) => why,
        }
    }

    /// The refusal of `full()` with `side.key` set to `new` names that key and says `want`.
    fn refused(side: &str, key: &str, new: Value, want: &str) {
        let why = refusal(&edited(&[(&format!("{side}.{key}"), Some(new.clone()))]));
        assert!(
            why.starts_with(&format!("tls.{side}.{key}: ")) && why.contains(want),
            "{side}.{key} = {new:?}: {why}"
        );
    }

    fn accepted(side: &str, key: &str, new: Value) {
        let section = edited(&[(&format!("{side}.{key}"), Some(new.clone()))]);
        assert!(
            parse(&section).is_ok(),
            "{side}.{key} = {new:?}: {:?}",
            parse(&section)
        );
    }

    #[test]
    fn an_absent_section_or_side_is_the_defaults() {
        let internal = TlsSide {
            profile: InternalProfile::Cnsa2,
            refuse_256_bit_curves: true,
            ca: CaChoice::Maknae,
            issuing_ca_file: None,
            vault: None,
            cert_manager: None,
        };
        let external = TlsSide {
            profile: ExternalProfile::Preferred,
            refuse_256_bit_curves: false,
            ca: CaChoice::Maknae,
            issuing_ca_file: None,
            vault: None,
            cert_manager: None,
        };
        let defaults = TlsConfig {
            internal: internal.clone(),
            external: external.clone(),
        };
        assert_eq!(TlsConfig::default(), defaults);
        assert_eq!(tls_from_section(None, Path::new(DIR)).unwrap(), defaults);
        for empty in ["{}", "{internal: {}, external: {}}"] {
            assert_eq!(parse(&yaml(empty)).unwrap(), defaults, "{empty}");
        }
        let one = parse(&yaml("{external: {profile: fips1403}}")).unwrap();
        assert_eq!(one.internal, internal);
        assert_eq!(one.external.profile, ExternalProfile::Fips1403);
        assert!(!one.external.refuse_256_bit_curves);
        let other = parse(&yaml("{internal: {refuse_256_bit_curves: false}}")).unwrap();
        assert!(!other.internal.refuse_256_bit_curves);
        assert_eq!(other.internal.profile, InternalProfile::Cnsa2);
        assert_eq!(other.external, external);
        let curves = parse(&yaml("{external: {refuse_256_bit_curves: true}}")).unwrap();
        assert!(curves.external.refuse_256_bit_curves);
    }

    #[test]
    fn the_specs_example_parses() {
        let document = yaml(
            r#"
tls:
  internal:                         # maknaed and its components
    profile: cnsa2                  # default; also preferred, fips1403
    refuse_256_bit_curves: true     # default for this side
    ca: vault                       # maknae (default), vault or cert_manager
    issuing_ca_file: /etc/maknae/tls/internal-issuing-ca.crt
    vault:
      url: https://vault.example:8200
      ca_file: /etc/maknae/tls/vault-ca.crt
      namespace: maknae             # optional, Vault Enterprise only
      auth:
        type: approle
        mount: maknae-approle
        role_id: 0b7e6f2a-role
      pki_mount: maknae-pki-int
      pki_role: maknae-plane
  external:                         # clients
    profile: preferred              # default; also fips1403
    refuse_256_bit_curves: false    # default for this side
    ca: cert_manager                # refused at start until Kubernetes
    issuing_ca_file: /etc/maknae/tls/external-issuing-ca.crt
    cert_manager:
      url: https://kubernetes.default.svc
      ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
      namespace: maknae
      auth:
        type: service_account
        token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
      issuer:
        name: site-issuer
        kind: ClusterIssuer
        group: cert-manager.io
"#,
        );
        let Value::Map(top) = &document else {
            panic!("{document:?}");
        };
        let config = parse(&top[0].1).unwrap();
        assert_eq!(
            config.internal,
            TlsSide {
                profile: InternalProfile::Cnsa2,
                refuse_256_bit_curves: true,
                ca: CaChoice::Vault,
                issuing_ca_file: Some("/etc/maknae/tls/internal-issuing-ca.crt".into()),
                vault: Some(VaultCaConfig {
                    url: "https://vault.example:8200".into(),
                    ca_file: "/etc/maknae/tls/vault-ca.crt".into(),
                    namespace: Some("maknae".into()),
                    auth: VaultCaAuth::AppRole {
                        mount: "maknae-approle".into(),
                        role_id: "0b7e6f2a-role".into(),
                    },
                    pki_mount: "maknae-pki-int".into(),
                    pki_role: "maknae-plane".into(),
                }),
                cert_manager: None,
            }
        );
        assert_eq!(
            config.external,
            TlsSide {
                profile: ExternalProfile::Preferred,
                refuse_256_bit_curves: false,
                ca: CaChoice::CertManager,
                issuing_ca_file: Some("/etc/maknae/tls/external-issuing-ca.crt".into()),
                vault: None,
                cert_manager: Some(CertManagerConfig {
                    url: "https://kubernetes.default.svc".into(),
                    ca_file: "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".into(),
                    namespace: "maknae".into(),
                    auth: CertManagerAuth::ServiceAccount {
                        token_file: "/var/run/secrets/kubernetes.io/serviceaccount/token".into(),
                    },
                    issuer: IssuerRef {
                        name: "site-issuer".into(),
                        kind: "ClusterIssuer".into(),
                        group: "cert-manager.io".into(),
                    },
                }),
            }
        );
    }

    #[test]
    fn the_block_the_terraform_example_prints_parses() {
        let document = yaml(
            r#""tls":
  "external":
    "ca": "vault"
    "issuing_ca_file": "/etc/maknae/tls/external-issuing-ca.crt"
    "vault":
      "auth":
        "mount": "maknae-approle"
        "role_id": "2b0f7c4e-9d1a-4a55-b1de-7c1f0a2d9e11"
        "type": "approle"
      "ca_file": "/etc/maknae/tls/vault-ca.crt"
      "pki_mount": "maknae-pki-client"
      "pki_role": "maknae-client"
      "url": "https://vault.example:8200"
  "internal":
    "ca": "vault"
    "issuing_ca_file": "/etc/maknae/tls/internal-issuing-ca.crt"
    "vault":
      "auth":
        "mount": "maknae-approle"
        "role_id": "2b0f7c4e-9d1a-4a55-b1de-7c1f0a2d9e11"
        "type": "approle"
      "ca_file": "/etc/maknae/tls/vault-ca.crt"
      "pki_mount": "maknae-pki-int"
      "pki_role": "maknae-plane"
      "url": "https://vault.example:8200"
"#,
        );
        let Value::Map(top) = &document else {
            panic!("{document:?}");
        };
        let config = parse(&top[0].1).unwrap();
        assert_eq!(config.internal.ca, CaChoice::Vault);
        assert_eq!(config.internal.profile, InternalProfile::Cnsa2);
        assert!(config.internal.refuse_256_bit_curves);
        assert_eq!(config.external.ca, CaChoice::Vault);
        assert_eq!(config.external.profile, ExternalProfile::Preferred);
        assert!(!config.external.refuse_256_bit_curves);
        for (side_vault, mount, role) in [
            (config.internal.vault, "maknae-pki-int", "maknae-plane"),
            (config.external.vault, "maknae-pki-client", "maknae-client"),
        ] {
            let vault = side_vault.unwrap();
            assert_eq!(vault.pki_mount, mount);
            assert_eq!(vault.pki_role, role);
            assert_eq!(vault.namespace, None);
        }
    }

    #[test]
    fn a_missing_key_of_the_chosen_ca_is_named() {
        for side in SIDES {
            for (ca, keys) in [
                (
                    "vault",
                    &[
                        "issuing_ca_file",
                        "vault",
                        "vault.url",
                        "vault.ca_file",
                        "vault.auth",
                        "vault.auth.type",
                        "vault.auth.mount",
                        "vault.auth.role_id",
                        "vault.pki_mount",
                        "vault.pki_role",
                    ][..],
                ),
                (
                    "cert_manager",
                    &[
                        "issuing_ca_file",
                        "cert_manager",
                        "cert_manager.url",
                        "cert_manager.ca_file",
                        "cert_manager.namespace",
                        "cert_manager.auth",
                        "cert_manager.auth.type",
                        "cert_manager.auth.token_file",
                        "cert_manager.issuer",
                        "cert_manager.issuer.name",
                        "cert_manager.issuer.kind",
                        "cert_manager.issuer.group",
                    ][..],
                ),
            ] {
                let chosen = (format!("{side}.ca"), Some(text(ca)));
                parse(&edited(&[(&chosen.0, chosen.1.clone())])).unwrap();
                for key in keys {
                    let why = refusal(&edited(&[
                        (&chosen.0, chosen.1.clone()),
                        (&format!("{side}.{key}"), None),
                    ]));
                    assert_eq!(why, format!("tls.{side}.{key}: missing"), "{ca}");
                }
            }
        }
    }

    #[test]
    fn maknaes_own_ca_needs_no_file_and_no_block() {
        let bare = edited(&[
            ("internal.issuing_ca_file", None),
            ("internal.vault", None),
            ("internal.cert_manager", None),
            ("external.vault.namespace", None),
        ]);
        let config = parse(&bare).unwrap();
        assert_eq!(config.internal.issuing_ca_file, None);
        assert_eq!(config.internal.vault, None);
        assert_eq!(config.internal.cert_manager, None);
        assert_eq!(config.external.vault.unwrap().namespace, None);
    }

    #[test]
    fn an_unchosen_block_is_still_checked() {
        for side in SIDES {
            assert_eq!(parse(&full()).unwrap().internal.ca, CaChoice::Maknae);
            refused(side, "vault.url", text("http://vault.example"), "https");
            refused(side, "cert_manager.issuer.name", text("Site Issuer"), "DNS");
            refused(side, "issuing_ca_file", text("ca.crt"), "absolute");
            for key in ["vault.pki_role", "cert_manager.namespace"] {
                let why = refusal(&edited(&[(&format!("{side}.{key}"), None)]));
                assert_eq!(why, format!("tls.{side}.{key}: missing"));
            }
        }
    }

    #[test]
    fn an_unknown_key_is_refused_at_every_level() {
        for path in [
            "extra",
            "internal.extra",
            "internal.vault.extra",
            "internal.vault.addr",
            "internal.vault.auth.secret_id",
            "internal.cert_manager.extra",
            "internal.cert_manager.auth.extra",
            "internal.cert_manager.issuer.extra",
            "external.extra",
            "external.vault.extra",
            "external.vault.auth.extra",
            "external.cert_manager.extra",
            "external.cert_manager.auth.extra",
            "external.cert_manager.issuer.extra",
        ] {
            let why = refusal(&edited(&[(path, Some(text("x")))]));
            assert_eq!(why, format!("tls.{path}: unknown key"));
        }
    }

    #[test]
    fn only_maknae_vault_and_cert_manager_are_cas() {
        for side in SIDES {
            for (name, ca) in [
                ("maknae", CaChoice::Maknae),
                ("vault", CaChoice::Vault),
                ("cert_manager", CaChoice::CertManager),
            ] {
                assert_eq!(ca.as_str(), name);
                let config = parse(&edited(&[(&format!("{side}.ca"), Some(text(name)))])).unwrap();
                let got = if side == "internal" {
                    config.internal.ca
                } else {
                    config.external.ca
                };
                assert_eq!(got, ca, "{side}");
            }
            for bad in ["internal", "cert-manager", "Vault", " vault", ""] {
                refused(side, "ca", text(bad), "maknae, vault or cert_manager");
            }
        }
        assert_eq!(CaChoice::default(), CaChoice::Maknae);
    }

    #[test]
    fn the_external_side_refuses_cnsa2() {
        for bad in ["cnsa2", "Preferred", ""] {
            refused("external", "profile", text(bad), "preferred or fips1403");
        }
        for profile in [ExternalProfile::Preferred, ExternalProfile::Fips1403] {
            let section = edited(&[("external.profile", Some(text(profile.as_str())))]);
            assert_eq!(parse(&section).unwrap().external.profile, profile);
        }
    }

    #[test]
    fn the_internal_side_takes_the_three_profiles() {
        for profile in [
            InternalProfile::Cnsa2,
            InternalProfile::Preferred,
            InternalProfile::Fips1403,
        ] {
            let section = edited(&[("internal.profile", Some(text(profile.as_str())))]);
            assert_eq!(parse(&section).unwrap().internal.profile, profile);
        }
        for bad in ["CNSA2", "fips", ""] {
            refused(
                "internal",
                "profile",
                text(bad),
                "cnsa2, preferred or fips1403",
            );
        }
    }

    #[test]
    fn a_vault_url_that_is_not_https_is_refused() {
        for side in SIDES {
            for block in ["vault", "cert_manager"] {
                let key = format!("{block}.url");
                for (bad, want) in [
                    ("http://SENTINEL.example:8200", "https"),
                    ("ftp://SENTINEL.example", "https"),
                    ("SENTINEL", "URL"),
                    ("https://user:SENTINEL@v.example:8200", "userinfo"),
                    ("", "URL"),
                ] {
                    refused(side, &key, text(bad), want);
                    let why = refusal(&edited(&[(&format!("{side}.{key}"), Some(text(bad)))]));
                    assert!(!why.contains("SENTINEL"), "{why}");
                }
                accepted(side, &key, text("https://[2001:db8::1]:8200"));
            }
        }
    }

    #[test]
    fn a_vault_url_with_a_path_is_refused_by_name() {
        for side in SIDES {
            for bad in [
                "https://v.example:8200/SENTINEL",
                "https://v.example:8200/v1/",
                "https://v.example:8200/.",
                "https://v.example:8200/%2e%2e",
                "https://v.example:8200//",
            ] {
                refused(side, "vault.url", text(bad), "path");
                let why = refusal(&edited(&[(&format!("{side}.vault.url"), Some(text(bad)))]));
                assert!(!why.contains("SENTINEL"), "{why}");
            }
            for ok in ["https://v.example:8200", "https://v.example:8200/"] {
                accepted(side, "vault.url", text(ok));
            }
            accepted(
                side,
                "cert_manager.url",
                text("https://k8s.example/clusters/c-1"),
            );
        }
    }

    #[test]
    fn a_pki_role_of_more_than_one_path_segment_is_refused_by_name() {
        for side in SIDES {
            refused(
                side,
                "vault.pki_role",
                text("maknae/plane"),
                "one path segment",
            );
            accepted(side, "vault.pki_mount", text("site/maknae-pki-int"));
            accepted(side, "vault.auth.mount", text("site/approle"));
            accepted(side, "vault.namespace", text("team/maknae"));
        }
    }

    #[test]
    fn a_url_with_a_query_or_fragment_is_refused_by_name() {
        for side in SIDES {
            for block in ["vault", "cert_manager"] {
                let key = format!("{block}.url");
                for (bad, want) in [
                    ("https://v.example:8200/?SENTINEL=1", "query"),
                    ("https://v.example:8200?SENTINEL", "query"),
                    ("https://v.example:8200/?", "query"),
                    ("https://v.example:8200/#SENTINEL", "fragment"),
                    ("https://v.example:8200#", "fragment"),
                ] {
                    refused(side, &key, text(bad), want);
                    let why = refusal(&edited(&[(&format!("{side}.{key}"), Some(text(bad)))]));
                    assert!(!why.contains("SENTINEL"), "{why}");
                }
                accepted(side, &key, text("https://v.example:8200/"));
            }
        }
    }

    const FILES: [&str; 4] = [
        "issuing_ca_file",
        "vault.ca_file",
        "cert_manager.ca_file",
        "cert_manager.auth.token_file",
    ];

    #[test]
    fn a_relative_file_is_refused() {
        for side in SIDES {
            for key in FILES {
                for bad in ["", "ca.crt", "./ca.crt", "tls/ca.crt", "~/ca.crt"] {
                    refused(side, key, text(bad), "absolute");
                }
            }
        }
    }

    #[test]
    fn an_issuing_ca_file_or_vault_ca_file_outside_the_configuration_directory_is_refused_by_name()
    {
        for side in SIDES {
            for key in ["issuing_ca_file", "vault.ca_file"] {
                for bad in [
                    "/etc/ssl/ca.crt",
                    "/etc/maknae-external/ca.crt",
                    "/etc/maknae/../ssl/ca.crt",
                    "/etc/maknae/tls/../ca.crt",
                    "/etc/maknae",
                    "/etc/maknae/",
                    "/etc",
                ] {
                    refused(side, key, text(bad), DIR);
                }
                accepted(side, key, text("/etc/maknae/ca.crt"));
                accepted(side, key, text("/etc/maknae/a/b/c..d.crt"));
            }
            for key in ["cert_manager.ca_file", "cert_manager.auth.token_file"] {
                accepted(side, key, text("/etc/ssl/ca.crt"));
            }
        }
        let moved = tls_from_section(Some(&full()), Path::new("/opt/maknae")).unwrap_err();
        assert!(moved.contains("/opt/maknae"), "{moved}");
    }

    #[test]
    fn a_value_of_the_wrong_type_is_refused_by_name() {
        for side in SIDES {
            for key in [
                "ca",
                "profile",
                "issuing_ca_file",
                "vault.url",
                "vault.ca_file",
                "vault.namespace",
                "vault.auth.type",
                "vault.auth.mount",
                "vault.auth.role_id",
                "vault.pki_mount",
                "vault.pki_role",
                "cert_manager.url",
                "cert_manager.ca_file",
                "cert_manager.namespace",
                "cert_manager.auth.type",
                "cert_manager.auth.token_file",
                "cert_manager.issuer.name",
                "cert_manager.issuer.kind",
                "cert_manager.issuer.group",
            ] {
                for bad in [Value::Null, Value::Int(1), Value::Bool(true)] {
                    refused(side, key, bad, "not a string");
                }
            }
            for bad in [Value::Null, Value::Int(0), text("true")] {
                refused(side, "refuse_256_bit_curves", bad, "true or false");
            }
            for key in [
                "vault",
                "vault.auth",
                "cert_manager",
                "cert_manager.auth",
                "cert_manager.issuer",
            ] {
                for bad in [Value::Null, text("x"), Value::Seq(vec![])] {
                    refused(side, key, bad, "not a map");
                }
            }
        }
        for bad in [Value::Null, text("cnsa2"), Value::Seq(vec![])] {
            assert_eq!(refusal(&bad), "tls: not a map");
            for side in SIDES {
                let why = refusal(&edited(&[(side, Some(bad.clone()))]));
                assert_eq!(why, format!("tls.{side}: not a map"));
            }
        }
    }

    #[test]
    fn each_ca_takes_its_own_login_type_alone() {
        for side in SIDES {
            for bad in ["service_account", "token", "AppRole", ""] {
                refused(side, "vault.auth.type", text(bad), "approle");
            }
            for bad in ["approle", "token", ""] {
                refused(side, "cert_manager.auth.type", text(bad), "service_account");
            }
        }
    }

    #[test]
    fn a_mount_a_role_or_a_namespace_that_is_not_a_vault_path_is_refused() {
        for side in SIDES {
            for key in [
                "vault.auth.mount",
                "vault.pki_mount",
                "vault.pki_role",
                "vault.namespace",
            ] {
                for (bad, want) in [
                    ("", "empty"),
                    ("a b", "whitespace"),
                    ("/a", "start with '/'"),
                    ("a/", "end with '/'"),
                    ("a/../b", "'.' or '..'"),
                    ("auth/a", "auth"),
                    ("a?b", "[A-Za-z0-9._/-]"),
                    ("a%2eb", "[A-Za-z0-9._/-]"),
                ] {
                    refused(side, key, text(bad), want);
                }
                refused(side, key, text(&"a".repeat(257)), "256");
                let segments = if key == "vault.pki_role" {
                    "A_b-1.c"
                } else {
                    "team/A_b-1.c"
                };
                accepted(side, key, text(segments));
                accepted(side, key, text(&"a".repeat(256)));
            }
        }
    }

    #[test]
    fn no_refusal_shows_the_value_it_refused() {
        let cases = [
            ("profile", "SENTINEL-v"),
            ("ca", "SENTINEL-v"),
            ("vault.auth.type", "SENTINEL-v"),
            ("cert_manager.auth.type", "SENTINEL-v"),
            ("vault.url", "https://u:SENTINEL-v@vault.example:8200"),
            ("vault.url", "https://vault.example:8200/SENTINEL-v"),
            ("cert_manager.url", "https://k8s.example/?SENTINEL-v"),
            ("vault.auth.mount", "SENTINEL-v x"),
            ("vault.pki_mount", "SENTINEL-v/"),
            ("vault.pki_role", "SENTINEL-v/b"),
            ("vault.namespace", "SENTINEL-v;"),
            ("cert_manager.namespace", "SENTINEL-v"),
            ("cert_manager.issuer.name", "SENTINEL-v"),
            ("issuing_ca_file", "SENTINEL-v"),
            ("vault.ca_file", "/elsewhere/SENTINEL-v"),
        ];
        for side in SIDES {
            for (key, bad) in cases {
                let section = edited(&[(&format!("{side}.{key}"), Some(text(bad)))]);
                let why = refusal(&section);
                assert!(why.starts_with(&format!("tls.{side}.{key}: ")), "{why}");
                assert!(!why.contains("SENTINEL"), "{side}.{key}: {why}");
            }
        }
    }

    #[test]
    fn a_role_id_the_login_would_refuse_is_refused_without_being_shown() {
        for side in SIDES {
            for bad in ["", "SENTINEL a", "SENTINEL\u{1}", "SENTINEL/b"] {
                let section = edited(&[(&format!("{side}.vault.auth.role_id"), Some(text(bad)))]);
                let why = refusal(&section);
                assert!(
                    why.starts_with(&format!("tls.{side}.vault.auth.role_id: ")),
                    "{bad:?}: {why}"
                );
                assert!(!why.contains("SENTINEL"), "{why}");
            }
            refused(side, "vault.auth.role_id", text(&"a".repeat(1025)), "1024");
            accepted(side, "vault.auth.role_id", text(&"a".repeat(1024)));
        }
    }

    #[test]
    fn the_cert_manager_names_are_dns_names() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(longest.len(), 253);
        for side in SIDES {
            for key in [
                "cert_manager.namespace",
                "cert_manager.issuer.name",
                "cert_manager.issuer.group",
            ] {
                for bad in [
                    "", ".", "a.", ".a", "a..b", "-a", "a-", "a.-b", "a_b", "A", "a b", "a/b",
                    "\u{e9}",
                ] {
                    refused(side, key, text(bad), "DNS name");
                }
                refused(side, key, text(&format!("{label}a")), "DNS name");
                refused(side, key, text(&format!("{longest}a")), "DNS name");
                for good in ["a", "0", "a-b.c0", label.as_str(), longest.as_str()] {
                    accepted(side, key, text(good));
                }
            }
            refused(side, "cert_manager.issuer.kind", text(""), "empty");
            accepted(side, "cert_manager.issuer.kind", text("Issuer"));
        }
    }
}
