//! `registries` in `launch.yaml`: RKE2's registry mirrors, rewrites and TLS, resolved once for
//! every reader (#808).

use crate::launch_file::{boolean, err, find, path_fault};
use crate::{ConfigError, Value};
use regex::{Regex, RegexBuilder};
use std::collections::BTreeMap;
use std::path::PathBuf;
use url::Url;

const SECTION: &str = "launch.yaml/registries";
const REGISTRIES_KEYS: [&str; 3] = ["disable_default_endpoint", "mirrors", "configs"];
const MIRROR_KEYS: [&str; 2] = ["endpoint", "rewrite"];
const CONFIG_KEYS: [&str; 1] = ["tls"];
const TLS_KEYS: [&str; 4] = ["ca_file", "cert_file", "key_file", "insecure_skip_verify"];
const REWRITE_SIZE_LIMIT: usize = 64 * 1024;
const WILDCARD: &str = "*";
const DOCKER_IO: &str = "docker.io";

pub(crate) fn registry_ok(host: &str) -> bool {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    !name.is_empty()
        && !non_canonical(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn non_canonical(registry: &str) -> bool {
    let host = registry.split_once(':').map_or(registry, |(h, _)| h);
    host.ends_with('.') || host.bytes().any(|b| b.is_ascii_uppercase())
}

fn canonical_key(registry: &str) -> &str {
    registry.strip_suffix(":443").unwrap_or(registry)
}

pub(crate) fn https(text: &str) -> Option<Url> {
    let url = Url::parse(text).ok()?;
    let plain = url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    plain.then_some(url)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Https,
    Http,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistryTls {
    pub ca_file: Option<PathBuf>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub insecure_skip_verify: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub scheme: Scheme,
    pub host: String,
    pub port: Option<u16>,
    pub repository: String,
    pub tls: RegistryTls,
}

impl Endpoint {
    pub fn host_port(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        }
    }

    pub fn insecure(&self) -> bool {
        self.scheme == Scheme::Http || self.tls.insecure_skip_verify
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub registry: String,
    pub repository: String,
    pub mirrors: Vec<Endpoint>,
    pub default: Option<Endpoint>,
}

#[derive(Clone, Debug)]
struct Rewrite {
    pattern: String,
    replacement: String,
    regex: Regex,
}

impl PartialEq for Rewrite {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern && self.replacement == other.replacement
    }
}

impl Eq for Rewrite {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MirrorEndpoint {
    scheme: Scheme,
    host: String,
    port: Option<u16>,
}

impl MirrorEndpoint {
    fn host_port(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        }
    }

    fn is_default_of(&self, registry: &str) -> bool {
        let (host, port) = split_registry(registry);
        self.scheme == Scheme::Https
            && self.port == port
            && (self.host == host || (registry == DOCKER_IO && self.host == "index.docker.io"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mirror {
    endpoints: Vec<MirrorEndpoint>,
    rewrites: Vec<Rewrite>,
}

impl Mirror {
    /// `None` when the rewritten path is not a valid repository.
    fn rewrite(&self, repository: &str) -> Option<String> {
        let Some(r) = self.rewrites.iter().find(|r| r.regex.is_match(repository)) else {
            return Some(repository.to_string());
        };
        let out = r.regex.replace(repository, r.replacement.as_str());
        repository_ok(&out).then(|| out.into_owned())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registries {
    pub disable_default_endpoint: bool,
    mirrors: BTreeMap<String, Mirror>,
    configs: BTreeMap<String, RegistryTls>,
}

fn port_ok(registry: &str) -> bool {
    !registry.contains(':') || split_registry(registry).1.is_some_and(|p| p != 0)
}

fn split_registry(registry: &str) -> (&str, Option<u16>) {
    match registry.split_once(':') {
        Some((host, port)) => (host, port.parse().ok()),
        None => (registry, None),
    }
}

fn repository_ok(path: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !path.is_empty()
        && path.split('/').all(|c| {
            let b = c.as_bytes();
            !b.is_empty()
                && alnum(b[0])
                && alnum(b[b.len() - 1])
                && b.iter()
                    .all(|&x| alnum(x) || matches!(x, b'.' | b'_' | b'-'))
        })
}

struct ImageRef {
    registry: String,
    repository: String,
}

fn parse_ref(text: &str) -> Result<ImageRef, ConfigError> {
    let bad = |why: &str| err(format!("image reference '{text}' {why}"));
    let (name, digest) = text
        .split_once('@')
        .ok_or_else(|| bad("is not pinned by digest"))?;
    digest
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(|| bad("does not end in @sha256:<64 hex>"))?;
    let (registry, rest) = name
        .split_once('/')
        .filter(|(r, _)| r.contains(['.', ':']))
        .ok_or_else(|| bad("does not name its registry"))?;
    if non_canonical(registry) {
        return Err(bad(
            "names a registry that is not lowercase or ends in a dot",
        ));
    }
    if !registry_ok(registry) || !port_ok(registry) {
        return Err(bad("names an invalid registry"));
    }
    let registry = canonical_key(registry);
    if split_registry(registry).0 == "index.docker.io" {
        return Err(bad("names 'index.docker.io'; write 'docker.io'"));
    }
    let repository = match rest.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => {
            let tag_ok = !tag.is_empty()
                && tag.len() <= 128
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                && !tag.starts_with(['.', '-']);
            if !tag_ok {
                return Err(bad("has an invalid tag"));
            }
            repo
        }
        _ => rest,
    };
    if !repository_ok(repository) {
        return Err(bad("has an invalid repository"));
    }
    if registry == DOCKER_IO && !repository.contains('/') {
        return Err(bad("names no namespace under 'docker.io'"));
    }
    Ok(ImageRef {
        registry: registry.to_string(),
        repository: repository.to_string(),
    })
}

impl Registries {
    fn tls_for(&self, key: &str) -> RegistryTls {
        self.configs
            .get(canonical_key(key))
            .or_else(|| self.configs.get(WILDCARD))
            .cloned()
            .unwrap_or_default()
    }

    /// `image_ref` is `<registry>/<repository>[:tag]@sha256:<64 hex>`; only the repository is rewritten.
    pub fn resolve(&self, image_ref: &str) -> Result<Resolution, ConfigError> {
        let r = parse_ref(image_ref)?;
        let mirror = self
            .mirrors
            .get(&r.registry)
            .or_else(|| self.mirrors.get(WILDCARD));
        let mut mirrors = Vec::new();
        if let Some(m) = mirror {
            if let Some(repository) = m.rewrite(&r.repository) {
                for e in m.endpoints.iter().filter(|e| !e.is_default_of(&r.registry)) {
                    mirrors.push(Endpoint {
                        scheme: e.scheme,
                        host: e.host.clone(),
                        port: e.port,
                        repository: repository.clone(),
                        tls: self.tls_for(&e.host_port()),
                    });
                }
            }
        }
        let default = (mirror.is_none() || !self.disable_default_endpoint).then(|| {
            let (host, port) = split_registry(&r.registry);
            Endpoint {
                scheme: Scheme::Https,
                host: host.to_string(),
                port,
                repository: r.repository.clone(),
                tls: self.tls_for(&r.registry),
            }
        });
        if mirrors.is_empty() && default.is_none() {
            return Err(err(format!(
                "image reference '{image_ref}' has no endpoint to pull from: '{}' is mirrored with no usable endpoint and 'registries.disable_default_endpoint' is set",
                r.registry
            )));
        }
        Ok(Resolution {
            registry: r.registry,
            repository: r.repository,
            mirrors,
            default,
        })
    }

    /// For a human-facing warning only; `resolve` and `Endpoint::insecure` decide.
    pub fn insecure_entries(&self) -> Vec<String> {
        let mut entries: Vec<String> = self
            .mirrors
            .values()
            .flat_map(|m| &m.endpoints)
            .filter(|e| e.scheme == Scheme::Http)
            .map(|e| format!("http://{}", e.host_port()))
            .chain(
                self.configs
                    .iter()
                    .filter(|(_, t)| t.insecure_skip_verify)
                    .map(|(k, _)| k.clone()),
            )
            .collect();
        entries.sort();
        entries.dedup();
        entries
    }
}

fn registry_key(key: &str, what: &str) -> Result<String, ConfigError> {
    if key == WILDCARD {
        return Ok(key.to_string());
    }
    if non_canonical(key) {
        return Err(err(format!(
            "'{what}' registry '{key}' must be lowercase and must not end in a dot"
        )));
    }
    if !registry_ok(key) || !port_ok(key) {
        return Err(err(format!("'{what}' registry '{key}' is not a host")));
    }
    if split_registry(key).0 == "index.docker.io" {
        return Err(err(format!(
            "'{what}' registry '{key}' is read as 'docker.io'; write 'docker.io'"
        )));
    }
    Ok(canonical_key(key).to_string())
}

fn keyed<T>(
    items: &[(String, Value)],
    what: &str,
    one: impl Fn(&str, &Value) -> Result<(String, T), ConfigError>,
) -> Result<BTreeMap<String, T>, ConfigError> {
    let mut out = BTreeMap::new();
    for (k, v) in items {
        let (key, value) = one(k, v)?;
        if out.insert(key.clone(), value).is_some() {
            return Err(err(format!(
                "'{what}' names registry '{key}' twice (a ':443' port is the same registry)"
            )));
        }
    }
    Ok(out)
}

fn endpoint(text: &str, key: &str) -> Result<MirrorEndpoint, ConfigError> {
    let bad = || {
        err(format!(
            "'registries.mirrors' endpoint '{text}' for '{key}' must be http:// or https://, a host with an optional port, and a path of '' or '/v2'"
        ))
    };
    let (scheme, rest) = if let Some(r) = text.strip_prefix("https://") {
        (Scheme::Https, r)
    } else if let Some(r) = text.strip_prefix("http://") {
        (Scheme::Http, r)
    } else {
        return Err(bad());
    };
    if non_canonical(rest.split('/').next().unwrap_or(rest)) {
        return Err(err(format!(
            "'registries.mirrors' endpoint '{text}' for '{key}' must be lowercase and must not end in a dot"
        )));
    }
    if rest.contains(['@', '?', '#']) || rest.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if !matches!(path, "" | "/" | "/v2" | "/v2/") || !registry_ok(authority) {
        return Err(bad());
    }
    let (host, port) = split_registry(authority);
    if authority.contains(':') && port.is_none_or(|p| p == 0) {
        return Err(bad());
    }
    Ok(MirrorEndpoint {
        scheme,
        host: host.to_string(),
        port,
    })
}

fn replacement_ok(rep: &str, groups: usize) -> Result<(), String> {
    let b = rep.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' {
            i += 1;
            continue;
        }
        i += 1;
        let (name, next) = match b.get(i) {
            Some(b'$') => {
                i += 1;
                continue;
            }
            Some(b'{') => {
                let close = rep[i..].find('}').ok_or("has an unclosed '${'")?;
                (&rep[i + 1..i + close], i + close + 1)
            }
            _ => {
                let end = b[i..]
                    .iter()
                    .position(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                    .map_or(b.len(), |p| i + p);
                (&rep[i..end], end)
            }
        };
        let n: usize = name
            .parse()
            .ok()
            .filter(|_| name.bytes().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| format!("references '${name}', which is not a group number"))?;
        if n >= groups {
            return Err(format!("references group {n}, which the pattern lacks"));
        }
        i = next;
    }
    Ok(())
}

fn rewrites(v: Option<&Value>, key: &str) -> Result<Vec<Rewrite>, ConfigError> {
    let items = match v {
        None => return Ok(Vec::new()),
        Some(Value::Map(items)) => items,
        Some(_) => {
            return Err(err(format!(
                "'registries.mirrors' rewrite for '{key}' must be a mapping"
            )))
        }
    };
    items
        .iter()
        .map(|(pattern, rep)| {
            let Value::Str(replacement) = rep else {
                return Err(err(format!(
                    "'registries.mirrors' rewrite '{pattern}' for '{key}' must map to a string"
                )));
            };
            let regex = RegexBuilder::new(pattern)
                .size_limit(REWRITE_SIZE_LIMIT)
                .build()
                .map_err(|e| {
                    err(format!(
                        "'registries.mirrors' rewrite '{pattern}' for '{key}' does not compile: {e}"
                    ))
                })?;
            replacement_ok(replacement, regex.captures_len()).map_err(|why| {
                err(format!(
                    "'registries.mirrors' rewrite '{pattern}' for '{key}': replacement '{replacement}' {why}"
                ))
            })?;
            Ok(Rewrite {
                pattern: pattern.clone(),
                replacement: replacement.clone(),
                regex,
            })
        })
        .collect()
}

fn mirror(key: &str, v: &Value) -> Result<(String, Mirror), ConfigError> {
    let canonical = registry_key(key, "registries.mirrors")?;
    let Value::Map(m) = v else {
        return Err(err(format!(
            "'registries.mirrors' entry for '{key}' must be a mapping"
        )));
    };
    crate::reject_unknown_keys(&format!("{SECTION}/mirrors/{key}"), m, &MIRROR_KEYS)?;
    let endpoints = match find(m, "endpoint") {
        None => Vec::new(),
        Some(Value::Seq(items)) => items
            .iter()
            .map(|i| match i {
                Value::Str(s) => endpoint(s, key),
                _ => Err(err(format!(
                    "'registries.mirrors' endpoints for '{key}' must be strings"
                ))),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(err(format!(
                "'registries.mirrors' endpoint for '{key}' must be a list"
            )))
        }
    };
    Ok((
        canonical,
        Mirror {
            endpoints,
            rewrites: rewrites(find(m, "rewrite"), key)?,
        },
    ))
}

fn tls_path(m: &[(String, Value)], name: &str, key: &str) -> Result<Option<PathBuf>, ConfigError> {
    match find(m, name) {
        None => Ok(None),
        Some(Value::Str(p)) => match path_fault(p) {
            None => Ok(Some(PathBuf::from(p))),
            Some(fault) => Err(err(format!(
                "'registries.configs' tls {name} '{p}' for '{key}' {fault}"
            ))),
        },
        Some(_) => Err(err(format!(
            "'registries.configs' tls {name} for '{key}' must be a string"
        ))),
    }
}

fn config(key: &str, v: &Value) -> Result<(String, RegistryTls), ConfigError> {
    let canonical = registry_key(key, "registries.configs")?;
    config_tls(key, v).map(|t| (canonical, t))
}

fn config_tls(key: &str, v: &Value) -> Result<RegistryTls, ConfigError> {
    let m = match v {
        Value::Null => return Ok(RegistryTls::default()),
        Value::Map(m) => m,
        _ => {
            return Err(err(format!(
                "'registries.configs' entry for '{key}' must be a mapping"
            )))
        }
    };
    if find(m, "auth").is_some() {
        return Err(err(format!(
            "'registries.configs' entry for '{key}' sets 'auth'; registry credentials are not read from launch.yaml, use image.credential"
        )));
    }
    crate::reject_unknown_keys(&format!("{SECTION}/configs/{key}"), m, &CONFIG_KEYS)?;
    let tls = match find(m, "tls") {
        None | Some(Value::Null) => return Ok(RegistryTls::default()),
        Some(Value::Map(t)) => t,
        Some(_) => {
            return Err(err(format!(
                "'registries.configs' tls for '{key}' must be a mapping"
            )))
        }
    };
    crate::reject_unknown_keys(&format!("{SECTION}/configs/{key}/tls"), tls, &TLS_KEYS)?;
    let out = RegistryTls {
        ca_file: tls_path(tls, "ca_file", key)?,
        cert_file: tls_path(tls, "cert_file", key)?,
        key_file: tls_path(tls, "key_file", key)?,
        insecure_skip_verify: boolean(
            tls,
            "insecure_skip_verify",
            "registries.configs tls insecure_skip_verify",
            false,
        )?,
    };
    if out.cert_file.is_some() != out.key_file.is_some() {
        return Err(err(format!(
            "'registries.configs' tls for '{key}' needs cert_file and key_file together"
        )));
    }
    Ok(out)
}

pub fn registries_from_value(v: &Value) -> Result<Registries, ConfigError> {
    let Value::Map(m) = v else {
        return Err(err("'registries' must be a mapping"));
    };
    crate::reject_unknown_keys(SECTION, m, &REGISTRIES_KEYS)?;
    let section = |name: &str| match find(m, name) {
        None => Ok(&[][..]),
        Some(Value::Map(items)) => Ok(items.as_slice()),
        Some(_) => Err(err(format!("'registries.{name}' must be a mapping"))),
    };
    Ok(Registries {
        disable_default_endpoint: boolean(
            m,
            "disable_default_endpoint",
            "registries.disable_default_endpoint",
            false,
        )?,
        mirrors: keyed(section("mirrors")?, "registries.mirrors", mirror)?,
        configs: keyed(section("configs")?, "registries.configs", config)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SPEC: &str = r#"
disable_default_endpoint: false
mirrors:
  docker.io:
    endpoint:
      - "https://harbor.lab.example:5000"
    rewrite:
      "^library/(.*)": "dockerhub/library/$1"
  "*":
    endpoint:
      - "https://harbor.lab.example"
configs:
  "harbor.lab.example:5000":
    tls:
      ca_file: /etc/maknae/registries/harbor-ca.pem
      cert_file: /etc/maknae/registries/client.pem
      key_file: /etc/maknae/registries/client.key
      insecure_skip_verify: false
"#;

    fn reg(text: &str) -> Result<Registries, ConfigError> {
        registries_from_value(&crate::load_str(text)?)
    }

    fn ok(text: &str) -> Registries {
        reg(text).unwrap()
    }

    fn reason(r: Result<Registries, ConfigError>) -> String {
        match r {
            Err(ConfigError::InvalidLaunchFile(m)) => m,
            other => panic!("expected InvalidLaunchFile, got {other:?}"),
        }
    }

    fn pinned(name: &str) -> String {
        format!("{name}@sha256:{HEX}")
    }

    fn mirrored(rewrite: &str) -> Registries {
        ok(&format!(
            "mirrors:\n  docker.io:\n    endpoint: [\"https://m.example:5000\"]\n    rewrite:\n{rewrite}"
        ))
    }

    #[test]
    fn parses_the_rke2_shape() {
        let r = ok(SPEC);
        assert!(!r.disable_default_endpoint);
        let m = &r.mirrors["docker.io"];
        assert_eq!(
            m.endpoints,
            [MirrorEndpoint {
                scheme: Scheme::Https,
                host: "harbor.lab.example".into(),
                port: Some(5000)
            }]
        );
        assert_eq!(m.rewrites.len(), 1);
        assert_eq!(m.rewrites[0].pattern, "^library/(.*)");
        assert_eq!(r.mirrors["*"].endpoints[0].port, None);
        let tls = &r.configs["harbor.lab.example:5000"];
        assert_eq!(
            tls.ca_file,
            Some("/etc/maknae/registries/harbor-ca.pem".into())
        );
        assert_eq!(
            tls.key_file,
            Some("/etc/maknae/registries/client.key".into())
        );
        assert!(!tls.insecure_skip_verify);
        let doc = format!(
            "schema_version: 1\nregistries:\n{}",
            SPEC.replace('\n', "\n  ")
        );
        assert_eq!(crate::parse_launch_file(&doc).unwrap().registries, r);
        assert_eq!(Registries::default(), ok("{}"));
    }

    #[test]
    fn auth_is_refused_by_name() {
        let m = reason(reg("configs: {\"h\": {auth: {username: x}}}"));
        assert!(
            m.contains("image.credential") && m.contains("'auth'"),
            "{m}"
        );
        let m = reason(reg("configs: {\"h\": {auth: {username: x}, tls: {}}}"));
        assert!(m.contains("image.credential"), "{m}");
    }

    #[test]
    fn unknown_keys_are_refused() {
        for (text, section, key) in [
            ("zzz: 1", "launch.yaml/registries", "zzz"),
            (
                "mirrors: {h: {zzz: 1}}",
                "launch.yaml/registries/mirrors/h",
                "zzz",
            ),
            (
                "configs: {h: {zzz: 1}}",
                "launch.yaml/registries/configs/h",
                "zzz",
            ),
            (
                "configs: {h: {tls: {zzz: 1}}}",
                "launch.yaml/registries/configs/h/tls",
                "zzz",
            ),
        ] {
            assert_eq!(
                reg(text).unwrap_err(),
                ConfigError::UnknownKey {
                    section: section.into(),
                    key: key.into()
                },
                "{text}"
            );
        }
    }

    #[test]
    fn wrong_shapes_are_refused() {
        for text in [
            "mirrors: []",
            "configs: 3",
            "disable_default_endpoint: \"no\"",
            "mirrors: {h: 3}",
            "mirrors: {h: {endpoint: \"https://x\"}}",
            "mirrors: {h: {endpoint: [3]}}",
            "mirrors: {h: {rewrite: []}}",
            "mirrors: {h: {rewrite: {\"a\": 3}}}",
            "configs: {h: 3}",
            "configs: {h: {tls: 3}}",
            "configs: {h: {tls: {insecure_skip_verify: \"yes\"}}}",
            "configs: {h: {tls: {ca_file: 3}}}",
            "mirrors: {\"\": {}}",
            "mirrors: {\"a b\": {}}",
            "mirrors: {\"h:0\": {}}",
            "mirrors: {\"h:99999\": {}}",
        ] {
            assert!(
                matches!(reg(text), Err(ConfigError::InvalidLaunchFile(_))),
                "{text}"
            );
        }
        assert!(matches!(
            registries_from_value(&Value::Seq(vec![])),
            Err(ConfigError::InvalidLaunchFile(_))
        ));
        assert_eq!(
            reason(
                crate::parse_launch_file("schema_version: 1\nregistries: 3\n")
                    .map(|f| f.registries)
            ),
            "'registries' must be a mapping"
        );
    }

    #[test]
    fn a_null_config_entry_is_empty() {
        let r = ok("configs:\n  docker.io:\n  \"*\":\n    tls: {insecure_skip_verify: true}\n");
        assert_eq!(r.configs["docker.io"], RegistryTls::default());
        assert!(r.configs["*"].insecure_skip_verify);
    }

    #[test]
    fn endpoints_refuse_userinfo_query_fragment_and_other_schemes() {
        for url in [
            "ftp://h",
            "h",
            "https://u@h",
            "https://u:p@h",
            "https://h?x",
            "https://h#f",
            "https://h/other",
            "https://h/v2/x",
            "https://h:",
            "https://h:0",
            "https://h:70000",
            "https://",
            "https:// h",
            "https://[::1]",
        ] {
            let m = reason(reg(&format!("mirrors: {{h: {{endpoint: [\"{url}\"]}}}}")));
            assert!(m.contains("endpoint"), "{url}: {m}");
        }
        for url in [
            "https://h",
            "http://h:80",
            "https://h/v2",
            "https://h/",
            "https://h:5000/v2/",
        ] {
            ok(&format!("mirrors: {{h: {{endpoint: [\"{url}\"]}}}}"));
        }
    }

    #[test]
    fn relative_tls_paths_are_refused() {
        for name in ["ca_file", "cert_file", "key_file"] {
            for path in ["rel.pem", "./a.pem", "/etc/../a.pem", "/etc//a.pem", "/"] {
                let m = reason(reg(&format!(
                    "configs: {{h: {{tls: {{{name}: \"{path}\"}}}}}}"
                )));
                assert!(
                    m.contains(name) && m.contains("absolute"),
                    "{name} {path}: {m}"
                );
            }
        }
    }

    #[test]
    fn a_client_certificate_needs_its_key() {
        for tls in ["cert_file: /c.pem", "key_file: /k.pem"] {
            let m = reason(reg(&format!("configs: {{h: {{tls: {{{tls}}}}}}}")));
            assert!(m.contains("together"), "{m}");
        }
    }

    #[test]
    fn a_rewrite_that_does_not_compile_is_refused() {
        let m = reason(reg("mirrors: {h: {rewrite: {\"(\": \"x\"}}}"));
        assert!(m.contains("does not compile"), "{m}");
    }

    #[test]
    fn an_oversized_rewrite_is_refused() {
        let m = reason(reg(
            "mirrors: {h: {rewrite: {\"((a{100}){100}){100}\": \"x\"}}}",
        ));
        assert!(m.contains("does not compile"), "{m}");
        ok("mirrors: {h: {rewrite: {\"a{100}\": \"x\"}}}");
    }

    #[test]
    fn replacement_references_are_unambiguous_group_numbers() {
        for rep in [
            "$1x", "${1}x", "$name", "${name}", "${1", "$", "$2", "${9}", "a$",
        ] {
            let r = reg(&format!(
                "mirrors: {{h: {{rewrite: {{\"^(.*)\": \"{rep}\"}}}}}}"
            ));
            assert_eq!(r.is_ok(), rep == "${1}x", "{rep}: {r:?}");
        }
        for rep in ["$1", "${0}", "$$", "$1/x", "p/${1}-$1"] {
            ok(&format!(
                "mirrors: {{h: {{rewrite: {{\"^(.*)\": \"{rep}\"}}}}}}"
            ));
        }
    }

    #[test]
    fn index_docker_io_is_refused_as_a_registry_key() {
        for text in [
            "mirrors: {index.docker.io: {}}",
            "configs: {index.docker.io: {}}",
        ] {
            let m = reason(reg(text));
            assert_eq!(
                m,
                if text.starts_with('m') {
                    "'registries.mirrors' registry 'index.docker.io' is read as 'docker.io'; write 'docker.io'"
                } else {
                    "'registries.configs' registry 'index.docker.io' is read as 'docker.io'; write 'docker.io'"
                }
            );
        }
    }

    #[test]
    fn an_unmirrored_registry_resolves_to_its_default_only() {
        let r = Registries::default()
            .resolve(&pinned("harbor.lab:5000/t/x"))
            .unwrap();
        assert!(r.mirrors.is_empty());
        assert_eq!(r.registry, "harbor.lab:5000");
        assert_eq!(r.repository, "t/x");
        let d = r.default.unwrap();
        assert_eq!(d.host_port(), "harbor.lab:5000");
        assert_eq!((d.scheme, d.repository.as_str()), (Scheme::Https, "t/x"));
        assert!(!d.insecure());
    }

    #[test]
    fn a_mirror_rewrites_the_repository() {
        let r = ok(SPEC)
            .resolve(&pinned("docker.io/library/alpine"))
            .unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert_eq!(r.mirrors[0].repository, "dockerhub/library/alpine");
        assert_eq!(r.mirrors[0].host_port(), "harbor.lab.example:5000");
        assert_eq!(
            r.mirrors[0].tls.ca_file,
            Some("/etc/maknae/registries/harbor-ca.pem".into())
        );
        let d = r.default.unwrap();
        assert_eq!(d.repository, "library/alpine");
        assert_eq!(d.tls, RegistryTls::default());
    }

    #[test]
    fn a_rewrite_that_does_not_match_keeps_the_repository() {
        let r = ok(SPEC).resolve(&pinned("docker.io/rancher/x")).unwrap();
        assert_eq!(r.mirrors[0].repository, "rancher/x");
    }

    #[test]
    fn a_rewrite_to_an_empty_or_invalid_path_skips_the_endpoint() {
        for rep in [
            "\"\"",
            "\"/$1\"",
            "\"A/$1\"",
            "\"$1//x\"",
            "\"$1/\"",
            "\"-$1\"",
        ] {
            let r = mirrored(&format!("      \"^library/(.*)\": {rep}\n"))
                .resolve(&pinned("docker.io/library/alpine"))
                .unwrap();
            assert!(r.mirrors.is_empty(), "{rep}: {r:?}");
            assert!(r.default.is_some());
        }
        let r = mirrored("      \"^library/(.*)\": \"$1\"\n")
            .resolve(&pinned("docker.io/library/alpine"))
            .unwrap();
        assert_eq!(r.mirrors[0].repository, "alpine");
    }

    #[test]
    fn the_star_mirror_applies_only_without_a_specific_entry() {
        let r = ok(SPEC).resolve(&pinned("quay.io/a/b")).unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert_eq!(r.mirrors[0].host_port(), "harbor.lab.example");
        let r = ok(
            "mirrors:\n  \"*\": {endpoint: [\"https://star.example\"]}\n  quay.io: {endpoint: [\"https://q.example\"]}\n",
        )
        .resolve(&pinned("quay.io/a/b"))
        .unwrap();
        assert_eq!(
            r.mirrors
                .iter()
                .map(Endpoint::host_port)
                .collect::<Vec<_>>(),
            ["q.example"]
        );
        let r = ok("mirrors:\n  \"*\": {endpoint: [\"https://star.example\"]}\n  quay.io: {}\n")
            .resolve(&pinned("quay.io/a/b"))
            .unwrap();
        assert!(r.mirrors.is_empty());
    }

    #[test]
    fn disabling_the_default_endpoint_drops_it_only_for_mirrored_registries() {
        let r = ok("disable_default_endpoint: true\nmirrors:\n  quay.io: {endpoint: [\"https://q.example\"]}\n");
        let mirrored = r.resolve(&pinned("quay.io/a/b")).unwrap();
        assert_eq!(mirrored.mirrors.len(), 1);
        assert_eq!(mirrored.default, None);
        let other = r.resolve(&pinned("ghcr.io/a/b")).unwrap();
        assert!(other.mirrors.is_empty());
        assert_eq!(other.default.unwrap().host_port(), "ghcr.io");
        let star = ok("disable_default_endpoint: true\nmirrors:\n  \"*\": {endpoint: [\"https://s.example\"]}\n");
        assert_eq!(star.resolve(&pinned("ghcr.io/a/b")).unwrap().default, None);
    }

    #[test]
    fn docker_io_default_is_docker_io() {
        let d = Registries::default()
            .resolve(&pinned("docker.io/library/alpine"))
            .unwrap()
            .default
            .unwrap();
        assert_eq!((d.host.as_str(), d.port), ("docker.io", None));
        assert_eq!(d.host_port(), "docker.io");
    }

    #[test]
    fn the_first_matching_rewrite_in_file_order_wins_and_replaces_once() {
        let r = mirrored(
            "      \"^zzz/\": \"nomatch/\"\n      \"a\": \"b\"\n      \"^library/(.*)\": \"never/$1\"\n",
        )
        .resolve(&pinned("docker.io/library/alpine"))
        .unwrap();
        assert_eq!(r.mirrors[0].repository, "librbry/alpine");
        let r = mirrored("      \"^library/(.*)\": \"never/$1\"\n      \"a\": \"b\"\n")
            .resolve(&pinned("docker.io/library/alpine"))
            .unwrap();
        assert_eq!(r.mirrors[0].repository, "never/alpine");
        let r = mirrored("      \"a\": \"${0}${0}\"\n")
            .resolve(&pinned("docker.io/library/banana"))
            .unwrap();
        assert_eq!(r.mirrors[0].repository, "libraary/banana");
    }

    #[test]
    fn a_tag_and_digest_ref_rewrites_the_repository_only() {
        let r = ok(SPEC)
            .resolve(&pinned("docker.io/library/alpine:3.20"))
            .unwrap();
        assert_eq!(r.repository, "library/alpine");
        assert_eq!(r.mirrors[0].repository, "dockerhub/library/alpine");
        let r = Registries::default()
            .resolve(&pinned("harbor.lab:5000/t/x:v1"))
            .unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str()),
            ("harbor.lab:5000", "t/x")
        );
    }

    #[test]
    fn a_mirror_endpoint_equal_to_the_default_is_ignored() {
        let r = ok("mirrors:\n  quay.io:\n    endpoint: [\"https://quay.io\", \"https://quay.io/v2\"]\n    rewrite: {\"^a/(.*)\": \"z/$1\"}\n")
            .resolve(&pinned("quay.io/a/b"))
            .unwrap();
        assert!(r.mirrors.is_empty());
        assert_eq!(r.default.unwrap().repository, "a/b");
        let r = ok("mirrors:\n  quay.io:\n    endpoint: [\"https://quay.io:443\"]\n    rewrite: {\"^a/(.*)\": \"z/$1\"}\n")
            .resolve(&pinned("quay.io/a/b"))
            .unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert_eq!(r.mirrors[0].host_port(), "quay.io:443");
        assert_eq!(r.mirrors[0].repository, "z/b");
        let r = ok("mirrors:\n  quay.io: {endpoint: [\"http://quay.io\"]}\n")
            .resolve(&pinned("quay.io/a/b"))
            .unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert!(r.mirrors[0].insecure());
        let r = ok("mirrors:\n  docker.io: {endpoint: [\"https://index.docker.io\", \"https://docker.io\"]}\n")
            .resolve(&pinned("docker.io/library/x"))
            .unwrap();
        assert!(r.mirrors.is_empty());
    }

    #[test]
    fn tls_comes_from_the_host_port_entry_then_star() {
        let r = ok(
            "mirrors:\n  quay.io: {endpoint: [\"https://a.example:5000\", \"https://b.example\"]}\nconfigs:\n  \"a.example:5000\": {tls: {ca_file: /a.pem}}\n  \"*\": {tls: {insecure_skip_verify: true}}\n  quay.io: {tls: {ca_file: /q.pem}}\n",
        )
        .resolve(&pinned("quay.io/a/b"))
        .unwrap();
        assert_eq!(r.mirrors[0].tls.ca_file, Some("/a.pem".into()));
        assert!(!r.mirrors[0].tls.insecure_skip_verify);
        assert_eq!(r.mirrors[1].tls.ca_file, None);
        assert!(r.mirrors[1].tls.insecure_skip_verify && r.mirrors[1].insecure());
        let d = r.default.unwrap();
        assert_eq!(d.tls.ca_file, Some("/q.pem".into()));
        let r = Registries::default()
            .resolve(&pinned("ghcr.io/a/b"))
            .unwrap();
        assert_eq!(r.default.unwrap().tls, RegistryTls::default());
    }

    #[test]
    fn short_docker_names_and_index_docker_io_refs_are_refused() {
        let r = ok(SPEC);
        for text in [
            pinned("alpine"),
            pinned("library/alpine"),
            pinned("localhost/x"),
            pinned("docker.io/alpine"),
            pinned("index.docker.io/library/alpine"),
            pinned("index.docker.io:443/library/alpine"),
            pinned("harbor.lab:0/x"),
            pinned("harbor.lab:99999/x"),
            "docker.io/library/alpine".to_string(),
            "docker.io/library/alpine:3".to_string(),
            "docker.io/library/alpine@sha256:abc".to_string(),
            format!("docker.io/library/alpine@sha256:{}", HEX.to_uppercase()),
            format!("docker.io/library/alpine@sha512:{HEX}"),
            pinned("docker.io/Library/alpine"),
            pinned("docker.io/library//alpine"),
            pinned("docker.io/library/alpine:"),
            pinned("docker.io/library/alpine:-x"),
            pinned("harbor.lab/"),
            pinned(""),
        ] {
            assert!(
                matches!(r.resolve(&text), Err(ConfigError::InvalidLaunchFile(_))),
                "{text}"
            );
        }
        assert_eq!(
            reason(r.resolve(&pinned("index.docker.io/library/alpine")).map(|_| Registries::default())),
            format!(
                "image reference 'index.docker.io/library/alpine@sha256:{HEX}' names 'index.docker.io'; write 'docker.io'"
            )
        );
    }

    #[test]
    fn insecure_entries_name_configured_keys_and_http_endpoint_urls() {
        assert!(ok(SPEC).insecure_entries().is_empty());
        let r = ok(
            "mirrors:\n  a.io: {endpoint: [\"http://p.example:5000\", \"http://p.example:5000\", \"https://s.example\", \"http://q.example\"]}\nconfigs:\n  \"v.example\": {tls: {insecure_skip_verify: true}}\n  \"ok.example\": {tls: {insecure_skip_verify: false}}\n",
        );
        assert_eq!(
            r.insecure_entries(),
            ["http://p.example:5000", "http://q.example", "v.example"]
        );
        let star = ok("configs:\n  \"*\": {tls: {insecure_skip_verify: true}}\n");
        assert_eq!(star.insecure_entries(), ["*"]);
    }

    #[test]
    fn non_canonical_registry_names_are_refused_in_every_position() {
        let r = ok("disable_default_endpoint: true\nmirrors:\n  quay.io: {endpoint: [\"https://q.example\"]}\n");
        for name in [
            "INDEX.DOCKER.IO/library/alpine",
            "Index.docker.io/x/y",
            "Docker.io/alpine",
            "Docker.io/library/alpine",
            "QUAY.io/a/b",
            "quay.io./a/b",
            "docker.io./library/alpine",
            "quay.io.:443/a/b",
        ] {
            let m = reason(r.resolve(&pinned(name)).map(|_| Registries::default()));
            assert!(m.contains("lowercase") && m.contains("dot"), "{name}: {m}");
        }
        for key in ["QUAY.io", "quay.io.", "Index.docker.io"] {
            for (section, entry) in [("mirrors", "{}"), ("configs", "{}")] {
                let m = reason(reg(&format!("{section}: {{\"{key}\": {entry}}}")));
                assert!(
                    m.contains("lowercase") && m.contains("dot"),
                    "{section} {key}: {m}"
                );
            }
        }
        for url in [
            "https://QUAY.io",
            "https://quay.io.",
            "http://q.example.:5000/v2",
        ] {
            let m = reason(reg(&format!("mirrors: {{h: {{endpoint: [\"{url}\"]}}}}")));
            assert!(m.contains("lowercase") && m.contains("dot"), "{url}: {m}");
        }
    }

    #[test]
    fn an_explicit_443_on_a_ref_or_key_is_the_same_registry() {
        let r = ok("disable_default_endpoint: true\nmirrors:\n  \"quay.io:443\": {endpoint: [\"https://q.example\"]}\nconfigs:\n  \"quay.io:443\": {tls: {ca_file: /q.pem}}\n  \"q.example\": {tls: {ca_file: /m.pem}}\n");
        for name in ["quay.io/a/b", "quay.io:443/a/b"] {
            let res = r.resolve(&pinned(name)).unwrap();
            assert_eq!(res.registry, "quay.io", "{name}");
            assert_eq!(res.mirrors.len(), 1, "{name}");
            assert_eq!(res.default, None, "{name}");
        }
        let plain = ok("configs:\n  \"quay.io:443\": {tls: {ca_file: /q.pem}}\n");
        for name in ["quay.io/a/b", "quay.io:443/a/b"] {
            let d = plain.resolve(&pinned(name)).unwrap().default.unwrap();
            assert_eq!(d.tls.ca_file, Some("/q.pem".into()), "{name}");
            assert_eq!(d.port, None, "{name}");
        }
        let both = ok("mirrors:\n  quay.io: {endpoint: [\"https://quay.io:443\"]}\nconfigs:\n  quay.io: {tls: {ca_file: /q.pem}}\n");
        let res = both.resolve(&pinned("quay.io/a/b")).unwrap();
        assert_eq!(res.mirrors[0].host_port(), "quay.io:443");
        assert_eq!(res.mirrors[0].tls.ca_file, Some("/q.pem".into()));
        for text in [
            "mirrors: {\"quay.io\": {}, \"quay.io:443\": {}}",
            "configs: {\"quay.io\": {}, \"quay.io:443\": {}}",
        ] {
            let m = reason(reg(text));
            assert!(m.contains("twice"), "{text}: {m}");
        }
    }

    #[test]
    fn an_empty_resolution_is_refused() {
        for text in [
            "disable_default_endpoint: true\nmirrors:\n  quay.io: {}\n",
            "disable_default_endpoint: true\nmirrors:\n  quay.io: {endpoint: [\"https://quay.io\"]}\n",
            "disable_default_endpoint: true\nmirrors:\n  quay.io:\n    endpoint: [\"https://q.example\"]\n    rewrite: {\"^a/\": \"/\"}\n",
        ] {
            let m = reason(
                ok(text)
                    .resolve(&pinned("quay.io/a/b"))
                    .map(|_| Registries::default()),
            );
            assert!(m.contains("no endpoint to pull from"), "{text}: {m}");
        }
    }
}
