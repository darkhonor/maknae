//! `registries` in `launch.yaml`: RKE2's registry mirrors, rewrites and TLS, resolved once for
//! every reader (#808).

use crate::launch_file::{boolean, directly_under, err, find, path_fault, LAUNCH_TLS_DIR};
use crate::{ConfigError, Value};
use regex::{Regex, RegexBuilder};
use std::collections::BTreeMap;
use std::path::PathBuf;
use url::{Host, Url};

const SECTION: &str = "launch.yaml/registries";
const REGISTRIES_KEYS: [&str; 3] = ["disable_default_endpoint", "mirrors", "configs"];
const MIRROR_KEYS: [&str; 2] = ["endpoint", "rewrite"];
const CONFIG_KEYS: [&str; 1] = ["tls"];
const TLS_KEYS: [&str; 4] = ["ca_file", "cert_file", "key_file", "insecure_skip_verify"];
const REWRITE_SIZE_LIMIT: usize = 64 * 1024;
const WILDCARD: &str = "*";
const DOCKER_IO: &str = "docker.io";

const CASE_FAULT: &str = "must be lowercase and must not end in a dot";
const HOST_FAULT: &str = "is not a host";
const PORT_FAULT: &str = "has a port that is not 1-65535 written without leading zeros";
const LOOPBACK_FAULT: &str = "is loopback, which is not reached through maknae-proxy";
const NUMERIC_FAULT: &str =
    "is a numeric host that is not a dotted-quad IPv4 address without leading zeros";

fn dotted_quad(host: &str) -> bool {
    let octets: Vec<&str> = host.split('.').collect();
    octets.len() == 4
        && octets.iter().all(|o| {
            o.bytes().all(|b| b.is_ascii_digit())
                && (o.len() == 1 || !o.starts_with('0'))
                && o.parse::<u8>().is_ok()
        })
}

/// The one grammar of `host[:port]`: a lowercase DNS name or a canonical dotted-quad IPv4
/// address, and a port written 1-65535 without leading zeros.
pub(crate) fn parse_authority(text: &str) -> Result<(String, Option<u16>), &'static str> {
    let (host, port) = match text.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (text, None),
    };
    if host.ends_with('.') || host.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(CASE_FAULT);
    }
    let labels_ok = host
        .split('.')
        .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'));
    if !labels_ok
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return Err(HOST_FAULT);
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    if (last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x")) && !dotted_quad(host) {
        return Err(NUMERIC_FAULT);
    }
    if host == "localhost" || (dotted_quad(host) && host.starts_with("127.")) {
        return Err(LOOPBACK_FAULT);
    }
    let port = match port {
        None => None,
        Some(p) => Some(
            p.parse::<u16>()
                .ok()
                .filter(|n| *n != 0 && p.bytes().all(|b| b.is_ascii_digit()) && !p.starts_with('0'))
                .ok_or(PORT_FAULT)?,
        ),
    };
    Ok((host.to_string(), port))
}

/// `host[:port]` with a `:443` port dropped: the key a registry is looked up by.
pub(crate) fn canonical_registry(text: &str) -> Result<String, &'static str> {
    let (host, port) = parse_authority(text)?;
    Ok(match port {
        None | Some(443) => host,
        Some(p) => format!("{host}:{p}"),
    })
}

fn canonical_key(registry: &str) -> &str {
    registry.strip_suffix(":443").unwrap_or(registry)
}

/// The host of `url` when it is one Go's `ProxyFromEnvironment` reaches directly.
pub(crate) fn loopback_host(url: &Url) -> Option<&str> {
    let loopback = match url.host()? {
        Host::Domain(d) => d.trim_end_matches('.') == "localhost",
        Host::Ipv4(a) => a.is_loopback(),
        Host::Ipv6(a) => a.is_loopback() || a.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
    };
    loopback.then(|| url.host_str()).flatten()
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
    /// The first rewrite that changes the path, as k3s applies them; `None` when the rewritten
    /// path is not a valid repository.
    fn rewrite(&self, repository: &str) -> Option<String> {
        let changed = self.rewrites.iter().find_map(|r| {
            let out = r.regex.replace_all(repository, r.replacement.as_str());
            (out != repository).then(|| out.into_owned())
        });
        match changed {
            None => Some(repository.to_string()),
            Some(out) => repository_ok(&out).then_some(out),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registries {
    pub disable_default_endpoint: bool,
    mirrors: BTreeMap<String, Mirror>,
    configs: BTreeMap<String, RegistryTls>,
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

fn parse_ref(text: &str) -> Result<ImageRef, String> {
    let bad = |why: &str| format!("image reference '{text}' {why}");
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
    let raw = registry;
    let registry = canonical_registry(registry)
        .map_err(|fault| bad(&format!("names a registry that {fault}")))?;
    if registry != raw {
        return Err(bad(&format!(
            "spells its registry '{raw}', which containers/image does not match against '{registry}'; write '{registry}'"
        )));
    }
    let registry = registry.as_str();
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

/// The one grammar of an image reference, for every file that names one.
pub fn validate_image_ref(image_ref: &str) -> Result<(), String> {
    parse_ref(image_ref).map(|_| ())
}

pub fn image_registry(image_ref: &str) -> Result<String, ConfigError> {
    parse_ref(image_ref).map(|r| r.registry).map_err(err)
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
        let r = parse_ref(image_ref).map_err(err)?;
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

    /// An `https://` endpoint whose TLS `resolve` takes from the `configs` entry `key`.
    fn https_reached_by(&self, key: &str) -> Option<String> {
        let applies = |host_port: &str| {
            let k = canonical_key(host_port);
            k == key || (key == WILDCARD && !self.configs.contains_key(k))
        };
        let mirrored = self.mirrors.iter().flat_map(|(registry, m)| {
            m.endpoints
                .iter()
                .filter(move |e| !e.is_default_of(registry))
        });
        for e in mirrored {
            if e.scheme == Scheme::Https && applies(&e.host_port()) {
                return Some(format!("endpoint 'https://{}'", e.host_port()));
            }
        }
        let defaults_off = |registry: &str| {
            self.disable_default_endpoint
                && (self.mirrors.contains_key(registry) || self.mirrors.contains_key(WILDCARD))
        };
        if defaults_off(key) {
            return None;
        }
        Some(match key {
            WILDCARD => {
                "the default https endpoint of every registry without an entry of its own".into()
            }
            _ => format!("the default endpoint 'https://{key}'"),
        })
    }

    /// For a human-facing warning only; `resolve` decides.
    pub fn insecure_entries(&self) -> Vec<String> {
        let mut entries: Vec<String> = self
            .mirrors
            .values()
            .flat_map(|m| &m.endpoints)
            .filter(|e| e.scheme == Scheme::Http)
            .map(|e| format!("http://{}", e.host_port()))
            .collect();
        entries.sort();
        entries.dedup();
        entries
    }
}

pub(crate) fn registry_name(key: &str, what: &str) -> Result<String, ConfigError> {
    let canonical = canonical_registry(key)
        .map_err(|fault| err(format!("'{what}' registry '{key}' {fault}")))?;
    if split_registry(&canonical).0 == "index.docker.io" {
        return Err(err(format!(
            "'{what}' registry '{key}' is read as 'docker.io'; write 'docker.io'"
        )));
    }
    Ok(canonical)
}

fn registry_key(key: &str, what: &str) -> Result<String, ConfigError> {
    if key == WILDCARD {
        return Ok(key.to_string());
    }
    registry_name(key, what)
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
    if rest.contains(['@', '?', '#']) || rest.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if !matches!(path, "" | "/" | "/v2" | "/v2/") {
        return Err(bad());
    }
    let (host, port) = parse_authority(authority).map_err(|fault| {
        err(format!(
            "'registries.mirrors' endpoint '{text}' for '{key}' has a host that {fault}"
        ))
    })?;
    Ok(MirrorEndpoint { scheme, host, port })
}

fn replacement_ok(rep: &str, groups: usize) -> Result<(), String> {
    let mut rest = rep;
    while let Some((_, after)) = rest.split_once('$') {
        if let Some(after) = after.strip_prefix('$') {
            rest = after;
            continue;
        }
        let (name, after) = match after.strip_prefix('{') {
            Some(braced) => braced.split_once('}').ok_or("has an unclosed '${'")?,
            None => after.split_at(
                after
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after.len()),
            ),
        };
        let n: usize = name
            .parse()
            .ok()
            .filter(|_| name.bytes().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| format!("references '${name}', which is not a group number"))?;
        if n >= groups {
            return Err(format!("references group {n}, which the pattern lacks"));
        }
        rest = after;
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
            None if directly_under(LAUNCH_TLS_DIR, p) => Ok(Some(PathBuf::from(p))),
            None => Err(err(format!(
                "'registries.configs' tls {name} '{p}' for '{key}' is not a file directly under {LAUNCH_TLS_DIR}/"
            ))),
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
    let out = Registries {
        disable_default_endpoint: boolean(
            m,
            "disable_default_endpoint",
            "registries.disable_default_endpoint",
            false,
        )?,
        mirrors: keyed(section("mirrors")?, "registries.mirrors", mirror)?,
        configs: keyed(section("configs")?, "registries.configs", config)?,
    };
    for (key, _) in out.configs.iter().filter(|(_, t)| t.insecure_skip_verify) {
        if let Some(what) = out.https_reached_by(key) {
            return Err(err(format!(
                "'registries.configs' tls insecure_skip_verify for '{key}' reaches {what}, which Podman would then also pull from over plaintext HTTP; supply the registry's CA with tls.ca_file instead, or name the endpoint http:// (warned at every launch)"
            )));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SPEC: &str = concat!(
        "\n",
        "disable_default_endpoint: false\n",
        "mirrors:\n",
        "  docker.io:\n",
        "    endpoint:\n",
        "      - \"https://harbor.lab.example:5000\"\n",
        "    rewrite:\n",
        "      \"^library/(.*)\": \"dockerhub/library/$1\"\n",
        "  \"*\":\n",
        "    endpoint:\n",
        "      - \"https://harbor.lab.example\"\n",
        "configs:\n",
        "  \"harbor.lab.example:5000\":\n",
        "    tls:\n",
        "      ca_file: /etc/maknae-launch/tls/harbor-ca.pem\n",
        "      cert_file: /etc/maknae-launch/tls/client.pem\n",
        "      key_file: /etc/maknae-launch/tls/client.key\n",
        "      insecure_skip_verify: false\n",
    );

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
            Some("/etc/maknae-launch/tls/harbor-ca.pem".into())
        );
        assert_eq!(
            tls.key_file,
            Some("/etc/maknae-launch/tls/client.key".into())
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
        let r = ok("configs:\n  docker.io:\n  \"*\":\n    tls: {ca_file: /etc/maknae-launch/tls/star.pem}\n");
        assert_eq!(r.configs["docker.io"], RegistryTls::default());
        assert_eq!(
            r.configs["*"].ca_file,
            Some("/etc/maknae-launch/tls/star.pem".into())
        );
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
        for url in ["https://u@h", "https://h?x", "https://h#f"] {
            let m = reason(reg(&format!("mirrors: {{h: {{endpoint: [\"{url}\"]}}}}")));
            assert!(m.contains("must be http:// or https://"), "{url}: {m}");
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
    fn registry_tls_files_must_live_directly_under_the_launch_tls_dir() {
        for name in ["ca_file", "cert_file", "key_file"] {
            let pair = match name {
                "cert_file" => ", key_file: /etc/maknae-launch/tls/k.key",
                "key_file" => ", cert_file: /etc/maknae-launch/tls/c.pem",
                _ => "",
            };
            let r = ok(&format!(
                "configs: {{h: {{tls: {{{name}: /etc/maknae-launch/tls/harbor.key{pair}}}}}}}"
            ));
            let tls = &r.configs["h"];
            let got = match name {
                "ca_file" => &tls.ca_file,
                "cert_file" => &tls.cert_file,
                _ => &tls.key_file,
            };
            assert_eq!(
                got.as_deref(),
                Some(Path::new("/etc/maknae-launch/tls/harbor.key"))
            );
            for path in [
                "/etc/maknae/registries/x.key",
                "/etc/maknae-launch/tls/sub/x.key",
                "/etc/maknae-launch/x.key",
                "/etc/maknae-launch/keys/x.key",
            ] {
                assert_eq!(
                    reason(reg(&format!(
                        "configs: {{h: {{tls: {{{name}: \"{path}\"}}}}}}"
                    ))),
                    format!("'registries.configs' tls {name} '{path}' for 'h' is not a file directly under /etc/maknae-launch/tls/"),
                );
            }
            for path in [
                "/etc/maknae-launch/tls/../launch.yaml",
                "x.key",
                "tls/x.key",
            ] {
                let m = reason(reg(&format!(
                    "configs: {{h: {{tls: {{{name}: \"{path}\"}}}}}}"
                )));
                assert!(m.contains(name) && m.contains("absolute"), "{path}: {m}");
            }
        }
    }

    #[test]
    fn a_client_certificate_needs_its_key() {
        for tls in [
            "cert_file: /etc/maknae-launch/tls/c.pem",
            "key_file: /etc/maknae-launch/tls/k.pem",
        ] {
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
            "$1x", "${1}x", "$name", "${name}", "${1", "$", "$2", "${9}", "a$", "$1_",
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
            Some("/etc/maknae-launch/tls/harbor-ca.pem".into())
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
    fn the_first_matching_rewrite_in_file_order_wins_and_replaces_every_match() {
        let r = mirrored(
            "      \"^zzz/\": \"nomatch/\"\n      \"a\": \"b\"\n      \"^library/(.*)\": \"never/$1\"\n",
        )
        .resolve(&pinned("docker.io/library/alpine"))
        .unwrap();
        assert_eq!(r.mirrors[0].repository, "librbry/blpine");
        let r = mirrored("      \"^library/(.*)\": \"never/$1\"\n      \"a\": \"b\"\n")
            .resolve(&pinned("docker.io/library/alpine"))
            .unwrap();
        assert_eq!(r.mirrors[0].repository, "never/alpine");
        let r = mirrored("      \"a\": \"${0}${0}\"\n")
            .resolve(&pinned("docker.io/library/banana"))
            .unwrap();
        assert_eq!(r.mirrors[0].repository, "libraary/baanaanaa");
    }

    #[test]
    fn a_rewrite_that_leaves_the_path_unchanged_falls_through_to_the_next() {
        let r = mirrored("      \"library\": \"library\"\n      \"^library/(.*)\": \"x/$1\"\n")
            .resolve(&pinned("docker.io/library/alpine"))
            .unwrap();
        assert_eq!(r.mirrors[0].repository, "x/alpine");
        let r = mirrored("      \"library\": \"library\"\n")
            .resolve(&pinned("docker.io/library/alpine"))
            .unwrap();
        assert_eq!(r.mirrors[0].repository, "library/alpine");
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
        let r = ok("mirrors:\n  quay.io: {endpoint: [\"https://quay.io:5000\"]}\n")
            .resolve(&pinned("quay.io/a/b"))
            .unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert_eq!(r.mirrors[0].host_port(), "quay.io:5000");
        let r = ok("mirrors:\n  docker.io: {endpoint: [\"https://m.example\"]}\n")
            .resolve(&pinned("docker.io/library/x"))
            .unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert_eq!(r.mirrors[0].host_port(), "m.example");
        let r = ok("mirrors:\n  quay.io: {endpoint: [\"https://index.docker.io\"]}\n")
            .resolve(&pinned("quay.io/a/b"))
            .unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert_eq!(r.mirrors[0].host_port(), "index.docker.io");
        let r = ok("mirrors:\n  quay.io: {endpoint: [\"http://quay.io\"]}\n")
            .resolve(&pinned("quay.io/a/b"))
            .unwrap();
        assert_eq!(r.mirrors.len(), 1);
        assert_eq!(r.mirrors[0].scheme, Scheme::Http);
        let r = ok("mirrors:\n  docker.io: {endpoint: [\"https://index.docker.io\", \"https://docker.io\"]}\n")
            .resolve(&pinned("docker.io/library/x"))
            .unwrap();
        assert!(r.mirrors.is_empty());
    }

    #[test]
    fn tls_comes_from_the_host_port_entry_then_star() {
        let r = ok(
            "mirrors:\n  quay.io: {endpoint: [\"https://a.example:5000\", \"https://b.example\"]}\nconfigs:\n  \"a.example:5000\": {tls: {ca_file: /etc/maknae-launch/tls/a.pem}}\n  \"*\": {tls: {ca_file: /etc/maknae-launch/tls/star.pem}}\n  quay.io: {tls: {ca_file: /etc/maknae-launch/tls/q.pem}}\n",
        )
        .resolve(&pinned("quay.io/a/b"))
        .unwrap();
        assert_eq!(
            r.mirrors[0].tls.ca_file,
            Some("/etc/maknae-launch/tls/a.pem".into())
        );
        assert_eq!(
            r.mirrors[1].tls.ca_file,
            Some("/etc/maknae-launch/tls/star.pem".into())
        );
        let d = r.default.unwrap();
        assert_eq!(d.tls.ca_file, Some("/etc/maknae-launch/tls/q.pem".into()));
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
    fn insecure_entries_name_http_endpoint_urls() {
        assert!(ok(SPEC).insecure_entries().is_empty());
        let r = ok(
            "disable_default_endpoint: true\nmirrors:\n  a.io: {endpoint: [\"http://p.example:5000\", \"http://p.example:5000\", \"https://s.example\", \"http://q.example\"]}\n  q.example: {endpoint: [\"http://q.example\"]}\nconfigs:\n  \"q.example\": {tls: {insecure_skip_verify: true}}\n  \"ok.example\": {tls: {insecure_skip_verify: false}}\n",
        );
        assert_eq!(
            r.insecure_entries(),
            ["http://p.example:5000", "http://q.example"]
        );
    }

    #[test]
    fn insecure_skip_verify_is_refused_where_it_reaches_an_https_endpoint() {
        let refused = [
            ("configs: {\"*\": {tls: {insecure_skip_verify: true}}}\n", "*", "the default https endpoint of every registry without an entry of its own".to_string()),
            ("configs: {v.example: {tls: {insecure_skip_verify: true}}}\n", "v.example", "the default endpoint 'https://v.example'".to_string()),
            ("disable_default_endpoint: true\nmirrors:\n  quay.io: {endpoint: [\"https://m.example:443\"]}\n  m.example: {endpoint: [\"http://c.example\"]}\nconfigs: {m.example: {tls: {insecure_skip_verify: true}}}\n", "m.example", "endpoint 'https://m.example:443'".to_string()),
            ("disable_default_endpoint: true\nmirrors:\n  \"*\": {endpoint: [\"http://c.example\", \"https://s.example\"]}\nconfigs: {\"*\": {tls: {insecure_skip_verify: true}}}\n", "*", "endpoint 'https://s.example'".to_string()),
            ("mirrors:\n  c.example: {endpoint: [\"http://c.example\"]}\nconfigs: {c.example: {tls: {insecure_skip_verify: true}}}\n", "c.example", "the default endpoint 'https://c.example'".to_string()),
        ];
        for (text, key, what) in refused {
            assert_eq!(
                reason(reg(text)),
                format!(
                    "'registries.configs' tls insecure_skip_verify for '{key}' reaches {what}, which Podman would then also pull from over plaintext HTTP; supply the registry's CA with tls.ca_file instead, or name the endpoint http:// (warned at every launch)"
                ),
                "{text}"
            );
        }
        for text in [
            "disable_default_endpoint: true\nmirrors:\n  \"*\": {endpoint: [\"http://c.example:8080\"]}\nconfigs: {\"*\": {tls: {insecure_skip_verify: true}}}\n",
            "disable_default_endpoint: true\nmirrors:\n  c.example:8080: {endpoint: [\"http://c.example:8080\"]}\nconfigs: {\"c.example:8080\": {tls: {insecure_skip_verify: true}}}\n",
            "disable_default_endpoint: true\nmirrors:\n  \"*\": {endpoint: [\"http://c.example\", \"https://s.example\"]}\nconfigs:\n  s.example: {tls: {ca_file: /etc/maknae-launch/tls/s.pem}}\n  \"*\": {tls: {insecure_skip_verify: true}}\n",
            "configs: {v.example: {tls: {insecure_skip_verify: false}}}\n",
            "disable_default_endpoint: true\nmirrors:\n  v.example: {endpoint: [\"https://v.example\", \"http://c.example\"]}\nconfigs: {v.example: {tls: {insecure_skip_verify: true}}}\n",
        ] {
            assert!(reg(text).is_ok(), "{text}");
        }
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
    fn a_loopback_registry_is_refused_in_every_position() {
        for host in [
            "localhost:5000",
            "127.0.0.1",
            "127.0.0.1:5000",
            "127.255.255.254:443",
        ] {
            let m = reason(
                Registries::default()
                    .resolve(&pinned(&format!("{host}/a/b")))
                    .map(|_| Registries::default()),
            );
            assert!(
                m.contains(host) && m.contains("maknae-proxy"),
                "ref {host}: {m}"
            );
            let m = image_registry(&pinned(&format!("{host}/a/b")))
                .unwrap_err()
                .to_string();
            assert!(
                m.contains(host) && m.contains("maknae-proxy"),
                "image_registry {host}: {m}"
            );
            for section in ["mirrors", "configs"] {
                let m = reason(reg(&format!("{section}: {{\"{host}\": {{}}}}")));
                assert!(
                    m.contains(host) && m.contains("maknae-proxy"),
                    "{section} {host}: {m}"
                );
            }
            for scheme in ["https", "http"] {
                let m = reason(reg(&format!(
                    "mirrors: {{h.example: {{endpoint: [\"{scheme}://{host}\"]}}}}"
                )));
                assert!(
                    m.contains(host) && m.contains("maknae-proxy"),
                    "endpoint {host}: {m}"
                );
            }
        }
        let m = reason(reg("mirrors: {localhost: {}}"));
        assert!(
            m.contains("'localhost'") && m.contains("maknae-proxy"),
            "{m}"
        );
        for near in [
            "126.255.255.255:5000",
            "128.0.0.1",
            "localhost1.example",
            "a.localhost.example",
        ] {
            Registries::default()
                .resolve(&pinned(&format!("{near}/a/b")))
                .unwrap();
        }
    }

    #[test]
    fn an_explicit_443_on_a_key_is_the_same_registry() {
        let r = ok("disable_default_endpoint: true\nmirrors:\n  \"quay.io:443\": {endpoint: [\"https://q.example\"]}\nconfigs:\n  \"quay.io:443\": {tls: {ca_file: /etc/maknae-launch/tls/q.pem}}\n  \"q.example\": {tls: {ca_file: /etc/maknae-launch/tls/m.pem}}\n");
        let res = r.resolve(&pinned("quay.io/a/b")).unwrap();
        assert_eq!(res.registry, "quay.io");
        assert_eq!(res.mirrors.len(), 1);
        assert_eq!(res.default, None);
        let plain =
            ok("configs:\n  \"quay.io:443\": {tls: {ca_file: /etc/maknae-launch/tls/q.pem}}\n");
        let d = plain
            .resolve(&pinned("quay.io/a/b"))
            .unwrap()
            .default
            .unwrap();
        assert_eq!(d.tls.ca_file, Some("/etc/maknae-launch/tls/q.pem".into()));
        assert_eq!(d.port, None);
        let both = ok("mirrors:\n  quay.io: {endpoint: [\"https://quay.io:443\"]}\nconfigs:\n  quay.io: {tls: {ca_file: /etc/maknae-launch/tls/q.pem}}\n");
        let res = both.resolve(&pinned("quay.io/a/b")).unwrap();
        assert_eq!(res.mirrors[0].host_port(), "quay.io:443");
        assert_eq!(
            res.mirrors[0].tls.ca_file,
            Some("/etc/maknae-launch/tls/q.pem".into())
        );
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

    const REFUSED_SPELLINGS: [&str; 33] = [
        "QUAY.io",
        "quay.io.",
        "quay.io.:443",
        "quay.io:0443",
        "quay.io:00443",
        "quay.io:+443",
        "quay.io:-443",
        "quay.io:",
        "quay.io:443x",
        "quay.io:0",
        "quay.io:65536",
        "quay.io:1:2",
        "quay.io :443",
        " quay.io",
        "quay.io ",
        "quay.io\t",
        "quay%2eio",
        "quay..io",
        ".quay.io",
        "-quay.io",
        "quay-.io",
        "quay_io.example",
        "010.0.0.1",
        "0x7f.0.0.1",
        "127.1",
        "2130706433",
        "1.2.3",
        "1.2.3.4.5",
        "256.1.1.1",
        "[::1]",
        "q.example:05000",
        "127.0.0.1:05000",
        "quay.\u{ff49}o",
    ];

    #[test]
    fn registry_spellings_have_one_canonical_form() {
        for s in REFUSED_SPELLINGS {
            let in_ref = Registries::default().resolve(&pinned(&format!("{s}/a/b")));
            assert!(
                matches!(in_ref, Err(ConfigError::InvalidLaunchFile(_))),
                "ref {s:?}"
            );
            for section in ["mirrors", "configs"] {
                let r = reg(&format!("{section}: {{\"{s}\": {{}}}}"));
                assert!(
                    matches!(r, Err(ConfigError::InvalidLaunchFile(_))),
                    "{section} {s:?}"
                );
            }
            if s.contains(':') && s.ends_with(':') || s.contains(' ') || s.contains('\t') {
                continue;
            }
            let r = reg(&format!("mirrors: {{h: {{endpoint: [\"https://{s}\"]}}}}"));
            assert!(
                matches!(r, Err(ConfigError::InvalidLaunchFile(_))),
                "endpoint {s:?}"
            );
        }
        for s in ["quay.io:", "quay.io ", "quay.io\t"] {
            let r = reg(&format!("mirrors: {{h: {{endpoint: [\"https://{s}\"]}}}}"));
            assert!(r.is_err(), "endpoint {s:?}");
        }
        for s in [
            "10.0.0.1:5000",
            "10.0.0.1",
            "0.0.0.0",
            "xn--bcher-kva.example",
            "a-b.c1.io",
        ] {
            Registries::default()
                .resolve(&pinned(&format!("{s}/a/b")))
                .unwrap();
            ok(&format!(
                "mirrors: {{\"{s}\": {{}}}}\nconfigs: {{\"{s}\": {{}}}}"
            ));
        }
        let r = ok("mirrors: {\"quay.io:443\": {endpoint: [\"https://q.example\"]}}");
        assert!(r.mirrors.contains_key("quay.io"));
    }

    #[test]
    fn a_colon_inside_the_repository_path_is_not_a_tag() {
        assert_eq!(
            validate_image_ref(&pinned("quay.io/a:b/c")),
            Err(format!(
                "image reference '{}' has an invalid repository",
                pinned("quay.io/a:b/c")
            ))
        );
    }

    #[test]
    fn registries_differing_only_in_a_rewrite_are_unequal() {
        let base = mirrored("      \"^a/(.*)\": \"b/$1\"\n");
        assert_eq!(base, mirrored("      \"^a/(.*)\": \"b/$1\"\n"));
        assert_ne!(base, mirrored("      \"^z/(.*)\": \"b/$1\"\n"));
        assert_ne!(base, mirrored("      \"^a/(.*)\": \"c/$1\"\n"));
    }

    #[test]
    fn a_ref_must_spell_its_registry_canonically() {
        let r = ok("disable_default_endpoint: true\nmirrors:\n  quay.io: {endpoint: [\"https://q.example\"]}\n");
        for (name, write) in [
            ("quay.io:443/a/b", "quay.io"),
            ("h.example:443/a/b", "h.example"),
        ] {
            let m = reason(r.resolve(&pinned(name)).map(|_| Registries::default()));
            assert!(m.contains(&format!("write '{write}'")), "{name}: {m}");
            assert_eq!(validate_image_ref(&pinned(name)).unwrap_err(), m, "{name}");
            assert!(image_registry(&pinned(name)).is_err(), "{name}");
        }
        assert_eq!(validate_image_ref(&pinned("quay.io:5000/a/b")), Ok(()));
    }

    #[test]
    fn a_leading_zero_port_cannot_reach_a_default_or_miss_a_key() {
        let r = ok("disable_default_endpoint: true\nmirrors:\n  quay.io: {endpoint: [\"https://q.example\"]}\n");
        assert!(r.resolve(&pinned("quay.io:0443/a/b")).is_err());
        let r = ok("mirrors:\n  quay.io: {endpoint: [\"https://q.example:5000\"]}\nconfigs:\n  \"q.example:5000\": {tls: {ca_file: /etc/maknae-launch/tls/q.pem}}\n");
        let res = r.resolve(&pinned("quay.io/a/b")).unwrap();
        assert_eq!(
            res.mirrors[0].tls.ca_file,
            Some("/etc/maknae-launch/tls/q.pem".into())
        );
    }
}
