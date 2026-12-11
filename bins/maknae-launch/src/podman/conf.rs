//! Every Podman configuration file a launch generates, and the exact environment each runtime
//! spawn gets, so nothing of the subject's reaches Podman or cosign (#807).

use super::network::HOST_LOOPBACK_GUEST;
use maknae_config::{Endpoint, KeyFormat, Resolution, RuntimePaths, Scheme, SiteKey};
use maknae_io::Zeroizing;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use url::Url;

pub const SPAWN_PATH: &str = "/usr/bin:/usr/sbin";
pub const MAP_HOST_LOOPBACK: &str = "--map-host-loopback";

pub const CONTAINERS_CONF: &str = "containers/containers.conf";
pub const PULL_CONTAINERS_CONF: &str = "containers/pull.conf";
pub const STORAGE_CONF: &str = "containers/storage.conf";
pub const REGISTRIES_CONF: &str = "containers/registries.conf";
pub const REGISTRIES_D: &str = ".config/containers/registries.d/default.yaml";
pub const AUTH_FILE: &str = "auth.json";
pub const NO_AUTHS: &str = "{\"auths\":{}}\n";
pub const DOCKER_CONFIG: &str = "docker";
pub const COSIGN_AUTH_FILE: &str = "docker/config.json";
pub const CERTS_D: &str = ".config/containers/certs.d";
pub const CA_CERT: &str = "ca.crt";
pub const CLIENT_CERT: &str = "client.cert";
pub const CLIENT_KEY: &str = "client.key";
pub const PROXY_VARS: [&str; 4] = ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"];
pub const NO_PROXY_VARS: [&str; 2] = ["NO_PROXY", "no_proxy"];
const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_AUTH_KEY: &str = "https://index.docker.io/v1/";
pub const KEYS: &str = "keys";
pub const POLICY: &str = "policy.json";
pub const POLICY_COSIGN: &str = "policy-cosign.json";
pub const POLICY_GPG: &str = "policy-gpg.json";

pub const CONFIG_DIR: &str = "config";
pub const XDG_DIR: &str = "xdg";
pub const TMP_DIR: &str = "tmp";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnDirs {
    pub config: PathBuf,
    pub runtime: PathBuf,
    pub tmp: PathBuf,
}

impl SpawnDirs {
    pub fn within(dir: &Path) -> Self {
        Self {
            config: dir.join(CONFIG_DIR),
            runtime: dir.join(XDG_DIR),
            tmp: dir.join(TMP_DIR),
        }
    }
}

pub const ROOT: &str = "root";
pub const RUNROOT: &str = "runroot";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roots {
    pub root: PathBuf,
    pub runroot: PathBuf,
}

impl Roots {
    pub fn within(dir: &Path) -> Self {
        Self {
            root: dir.join(ROOT),
            runroot: dir.join(RUNROOT),
        }
    }

    pub fn args(&self) -> Vec<OsString> {
        [("--root=", &self.root), ("--runroot=", &self.runroot)]
            .into_iter()
            .map(|(flag, path)| {
                let mut arg = OsString::from(flag);
                arg.push(path);
                arg
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub file: &'static str,
    pub json: String,
}

/// `Copy` is a site TLS file read at launch; `secret` marks a client key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigEntry {
    Dir(PathBuf),
    File(PathBuf, String),
    Copy {
        rel: PathBuf,
        from: PathBuf,
        secret: bool,
    },
}

fn toml_str(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

fn path_str(p: &Path) -> String {
    toml_str(&p.to_string_lossy())
}

pub fn containers_conf(paths: &RuntimePaths) -> String {
    engine_conf(paths, "")
}

pub fn pull_containers_conf(paths: &RuntimePaths, pull_tmp: &Path) -> String {
    engine_conf(
        paths,
        &format!("image_copy_tmp_dir = {}\n", path_str(pull_tmp)),
    )
}

fn engine_conf(paths: &RuntimePaths, image_copy_tmp_dir: &str) -> String {
    format!(
        "[containers]\n\
         annotations = []\n\
         default_capabilities = []\n\
         default_sysctls = []\n\
         devices = []\n\
         env = []\n\
         mounts = []\n\
         volumes = []\n\
         \n\
         [engine]\n\
         cgroup_manager = \"cgroupfs\"\n\
         conmon_path = [{conmon}]\n\
         env = []\n\
         events_logger = \"none\"\n\
         helper_binaries_dir = [{helpers}]\n\
         hooks_dir = []\n\
         {image_copy_tmp_dir}\
         image_volume_mode = \"ignore\"\n\
         remote = false\n\
         runtime = {quoted}\n\
         \n\
         [engine.runtimes]\n\
         {name} = [{runtime}]\n\
         \n\
         [network]\n\
         pasta_options = [{map}, {guest}]\n",
        conmon = path_str(&paths.conmon),
        helpers = path_str(&paths.helper_binaries),
        name = paths.oci_runtime,
        quoted = toml_str(&paths.oci_runtime),
        runtime = path_str(&paths.oci_runtime_path),
        map = toml_str(MAP_HOST_LOOPBACK),
        guest = toml_str(&HOST_LOOPBACK_GUEST.to_string()),
    )
}

pub fn storage_conf(roots: &Roots) -> String {
    format!(
        "[storage]\ndriver = \"overlay\"\ngraphroot = {}\nrunroot = {}\n",
        path_str(&roots.root),
        path_str(&roots.runroot),
    )
}

pub fn registries_conf() -> String {
    "unqualified-search-registries = []\nshort-name-mode = \"enforcing\"\n".to_owned()
}

#[cfg(feature = "test-support")]
pub fn registries_conf_with_plain_http(authority: &str) -> String {
    format!(
        "{}\n[[registry]]\nlocation = {}\ninsecure = true\n",
        registries_conf(),
        toml_str(authority)
    )
}

fn location(e: &Endpoint) -> String {
    toml_str(&format!("{}/{}", e.host_port(), e.repository))
}

fn insecure(e: &Endpoint) -> &'static str {
    match e.scheme {
        Scheme::Http => "insecure = true\n",
        Scheme::Https => "",
    }
}

/// With the default endpoint disabled the registry's own entry is `blocked`, which
/// containers/image honours after its mirrors (probed live on Podman 5.8.2, #808).
pub fn registries_conf_for(res: &Resolution) -> String {
    let mut out = registries_conf();
    if res.mirrors.is_empty() {
        return out;
    }
    let upstream = match &res.default {
        Some(default) => format!("location = {}\n", location(default)),
        None => format!(
            "location = {}\nblocked = true\n",
            toml_str(&format!("{}/{}", res.registry, res.repository))
        ),
    };
    out.push_str(&format!(
        "\n[[registry]]\nprefix = {}\n{upstream}",
        toml_str(&format!("{}/{}", res.registry, res.repository)),
    ));
    for m in &res.mirrors {
        out.push_str(&format!(
            "\n[[registry.mirror]]\nlocation = {}\n{}",
            location(m),
            insecure(m)
        ));
    }
    out
}

pub fn certs_d(res: &Resolution) -> Vec<ConfigEntry> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for e in res.mirrors.iter().chain(&res.default) {
        let files = [
            (CA_CERT, &e.tls.ca_file, false),
            (CLIENT_CERT, &e.tls.cert_file, false),
            (CLIENT_KEY, &e.tls.key_file, true),
        ];
        if files.iter().all(|(_, from, _)| from.is_none()) || !seen.insert(e.host_port()) {
            continue;
        }
        if out.is_empty() {
            out.push(ConfigEntry::Dir(PathBuf::from(CERTS_D)));
        }
        let dir = Path::new(CERTS_D).join(e.host_port());
        out.push(ConfigEntry::Dir(dir.clone()));
        for (name, from, secret) in files {
            if let Some(from) = from {
                out.push(ConfigEntry::Copy {
                    rel: dir.join(name),
                    from: from.clone(),
                    secret,
                });
            }
        }
    }
    out
}

pub fn auth_json(registry: &str, value: &[u8]) -> Option<Zeroizing<String>> {
    use base64::Engine;
    const HEAD: &str = "{\"auths\":{\"";
    const MID: &str = "\":{\"auth\":\"";
    const TAIL: &str = "\"}}}\n";
    let encoded = base64::encoded_len(value.len(), true)?;
    let mut out = Zeroizing::new(String::with_capacity(
        HEAD.len() + registry.len() + MID.len() + encoded + TAIL.len(),
    ));
    out.push_str(HEAD);
    out.push_str(registry);
    out.push_str(MID);
    base64::engine::general_purpose::STANDARD.encode_string(value, &mut out);
    out.push_str(TAIL);
    Some(out)
}

/// cosign's registry client files Docker Hub's login under the legacy index URL.
pub fn cosign_auth_key(registry: &str) -> &str {
    match registry {
        DOCKER_HUB => DOCKER_HUB_AUTH_KEY,
        other => other,
    }
}

pub fn registries_d(lookaside: &BTreeMap<String, Url>) -> String {
    let mut doc = json!({ "default-docker": { "use-sigstore-attachments": true } });
    if !lookaside.is_empty() {
        let docker: serde_json::Map<String, Value> = lookaside
            .iter()
            .map(|(registry, url)| {
                (
                    registry.clone(),
                    json!({ "lookaside": url.as_str(), "use-sigstore-attachments": true }),
                )
            })
            .collect();
        doc["docker"] = Value::Object(docker);
    }
    format!("{doc}\n")
}

fn policy_doc(repo: &str, requirement: Value) -> String {
    let doc = json!({
        "default": [{ "type": "reject" }],
        "transports": { "docker": { repo: [requirement] } },
    });
    format!("{doc}\n")
}

fn key_paths(keys: &[SiteKey], format: KeyFormat) -> Vec<String> {
    keys.iter()
        .filter(|k| k.format == format)
        .map(|k| k.path.to_string_lossy().into_owned())
        .collect()
}

pub fn policy_json(repo: &str, signature_required: bool, keys: &[SiteKey]) -> Vec<Policy> {
    if !signature_required {
        return vec![Policy {
            file: POLICY,
            json: policy_doc(repo, json!({ "type": "insecureAcceptAnything" })),
        }];
    }
    let identity = json!({ "type": "matchRepository" });
    let mut out = Vec::new();
    let cosign = key_paths(keys, KeyFormat::Cosign);
    if !cosign.is_empty() {
        out.push(Policy {
            file: POLICY_COSIGN,
            json: policy_doc(
                repo,
                json!({ "type": "sigstoreSigned", "keyPaths": cosign, "signedIdentity": identity }),
            ),
        });
    }
    let gpg = key_paths(keys, KeyFormat::Gpg);
    if !gpg.is_empty() {
        out.push(Policy {
            file: POLICY_GPG,
            json: policy_doc(
                repo,
                json!({ "type": "signedBy", "keyType": "GPGKeys", "keyPaths": gpg, "signedIdentity": identity }),
            ),
        });
    }
    if out.is_empty() {
        out.push(Policy {
            file: POLICY,
            json: policy_doc(repo, json!({ "type": "reject" })),
        });
    }
    out
}

pub fn key_copies(dirs: &SpawnDirs, keys: &[SiteKey]) -> Vec<SiteKey> {
    keys.iter()
        .enumerate()
        .map(|(i, k)| SiteKey {
            path: dirs
                .config
                .join(KEYS)
                .join(format!("{i}.{}", k.format.as_str())),
            format: k.format,
        })
        .collect()
}

pub fn config_tree(
    runtime: &RuntimePaths,
    roots: &Roots,
    lookaside: &BTreeMap<String, Url>,
    resolution: Option<&Resolution>,
    policies: &[Policy],
) -> Vec<ConfigEntry> {
    let file = |rel: &str, body: String| ConfigEntry::File(PathBuf::from(rel), body);
    let mut tree = vec![
        ConfigEntry::Dir(PathBuf::from("containers")),
        ConfigEntry::Dir(PathBuf::from(".config")),
        ConfigEntry::Dir(PathBuf::from(".config/containers")),
        ConfigEntry::Dir(PathBuf::from(".config/containers/registries.d")),
        ConfigEntry::Dir(PathBuf::from(DOCKER_CONFIG)),
        ConfigEntry::Dir(PathBuf::from(KEYS)),
        file(CONTAINERS_CONF, containers_conf(runtime)),
        file(STORAGE_CONF, storage_conf(roots)),
        file(
            REGISTRIES_CONF,
            resolution.map_or_else(registries_conf, registries_conf_for),
        ),
        file(REGISTRIES_D, registries_d(lookaside)),
        file(AUTH_FILE, NO_AUTHS.to_owned()),
    ];
    tree.extend(policies.iter().map(|p| file(p.file, p.json.clone())));
    tree.extend(resolution.map(certs_d).unwrap_or_default());
    tree
}

pub fn pull_env(
    dirs: &SpawnDirs,
    pull_tmp: &Path,
    proxy: &Zeroizing<String>,
) -> Vec<(&'static str, OsString)> {
    let mut env = spawn_env(dirs);
    for (name, value) in env.iter_mut() {
        match *name {
            "TMPDIR" => *value = pull_tmp.as_os_str().to_owned(),
            "CONTAINERS_CONF" => *value = dirs.config.join(PULL_CONTAINERS_CONF).into_os_string(),
            _ => {}
        }
    }
    proxied(env, proxy)
}

pub fn cosign_env(dirs: &SpawnDirs, proxy: &Zeroizing<String>) -> Vec<(&'static str, OsString)> {
    proxied(spawn_env(dirs), proxy)
}

/// The `OsString` copies are ADR-0026 rows: `Command`'s env takes owned, non-zeroizing strings.
fn proxied(
    mut env: Vec<(&'static str, OsString)>,
    proxy: &Zeroizing<String>,
) -> Vec<(&'static str, OsString)> {
    env.extend(PROXY_VARS.map(|name| (name, OsString::from(proxy.as_str()))));
    env.extend(NO_PROXY_VARS.map(|name| (name, OsString::new())));
    env
}

pub fn spawn_env(dirs: &SpawnDirs) -> Vec<(&'static str, OsString)> {
    let config = |rel: &str| dirs.config.join(rel).into_os_string();
    vec![
        ("HOME", dirs.config.clone().into_os_string()),
        ("XDG_CONFIG_HOME", dirs.config.clone().into_os_string()),
        ("XDG_RUNTIME_DIR", dirs.runtime.clone().into_os_string()),
        ("TMPDIR", dirs.tmp.clone().into_os_string()),
        ("PATH", OsString::from(SPAWN_PATH)),
        ("CONTAINERS_CONF", config(CONTAINERS_CONF)),
        ("CONTAINERS_STORAGE_CONF", config(STORAGE_CONF)),
        ("CONTAINERS_REGISTRIES_CONF", config(REGISTRIES_CONF)),
        ("REGISTRY_AUTH_FILE", config(AUTH_FILE)),
        ("DOCKER_CONFIG", config(DOCKER_CONFIG)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn layout() -> Roots {
        Roots::within(Path::new("/run/maknae-launch/1000/l-1"))
    }

    fn dirs() -> SpawnDirs {
        SpawnDirs {
            config: "/run/maknae-launch/1000/l-1/config".into(),
            runtime: "/run/maknae-launch/1000/l-1/xdg".into(),
            tmp: "/run/maknae-launch/1000/l-1/tmp".into(),
        }
    }

    fn key(path: &str, format: KeyFormat) -> SiteKey {
        SiteKey {
            path: path.into(),
            format,
        }
    }

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn containers_conf_names_the_sites_runtime_and_paths() {
        let p = RuntimePaths {
            oci_runtime: "runc".into(),
            oci_runtime_path: "/usr/sbin/runc".into(),
            conmon: "/usr/bin/conmon".into(),
            helper_binaries: "/usr/lib/podman".into(),
        };
        let conf = containers_conf(&p);
        assert!(conf.contains("runtime = \"runc\""));
        assert!(conf.contains("runc = [\"/usr/sbin/runc\"]"));
        assert!(conf.contains("helper_binaries_dir = [\"/usr/lib/podman\"]"));
        assert!(!conf.contains("crun"));
        let site = RuntimePaths {
            conmon: "/opt/conmon".into(),
            ..p.clone()
        };
        assert!(containers_conf(&site).contains("conmon_path = [\"/opt/conmon\"]"));
        let tmp = Path::new("/var/lib/maknae-launch/1000/pull-tmp");
        let line = "image_copy_tmp_dir = \"/var/lib/maknae-launch/1000/pull-tmp\"\n";
        assert_eq!(
            pull_containers_conf(&p, tmp).replace(line, ""),
            containers_conf(&p)
        );
        let tree = config_tree(&p, &layout(), &BTreeMap::new(), None, &[]);
        assert!(tree.contains(&ConfigEntry::File(
            PathBuf::from(CONTAINERS_CONF),
            containers_conf(&p)
        )));
    }

    #[test]
    fn containers_conf_names_every_binary_and_no_defaults() {
        assert_eq!(
            containers_conf(&RuntimePaths::default()),
            "[containers]\n\
             annotations = []\n\
             default_capabilities = []\n\
             default_sysctls = []\n\
             devices = []\n\
             env = []\n\
             mounts = []\n\
             volumes = []\n\
             \n\
             [engine]\n\
             cgroup_manager = \"cgroupfs\"\n\
             conmon_path = [\"/usr/bin/conmon\"]\n\
             env = []\n\
             events_logger = \"none\"\n\
             helper_binaries_dir = [\"/usr/libexec/podman\"]\n\
             hooks_dir = []\n\
             image_volume_mode = \"ignore\"\n\
             remote = false\n\
             runtime = \"crun\"\n\
             \n\
             [engine.runtimes]\n\
             crun = [\"/usr/bin/crun\"]\n\
             \n\
             [network]\n\
             pasta_options = [\"--map-host-loopback\", \"169.254.1.3\"]\n"
        );
    }

    #[test]
    fn engine_conf_maps_169_254_1_3_to_host_loopback() {
        let mapping = "\n[network]\npasta_options = [\"--map-host-loopback\", \"169.254.1.3\"]\n";
        let runtime = RuntimePaths::default();
        for conf in [
            containers_conf(&runtime),
            pull_containers_conf(&runtime, Path::new("/var/lib/maknae-launch/1000/pull-tmp")),
        ] {
            assert!(conf.ends_with(mapping), "{conf}");
            assert_eq!(conf.matches("pasta_options").count(), 1);
            assert!(!conf.contains("169.254.1.2"), "{conf}");
        }
        assert_eq!(
            crate::podman::network::HOST_LOOPBACK_GUEST,
            std::net::Ipv4Addr::new(169, 254, 1, 3)
        );
    }

    #[test]
    fn storage_conf_names_the_launch_root_and_no_additional_store() {
        let text = storage_conf(&layout());
        assert_eq!(
            text,
            "[storage]\ndriver = \"overlay\"\n\
             graphroot = \"/run/maknae-launch/1000/l-1/root\"\n\
             runroot = \"/run/maknae-launch/1000/l-1/runroot\"\n"
        );
        assert!(!text.contains("additionalimagestore"));
        assert!(!text.contains("/var/lib/maknae-launch/1000/storage"));
        let mut odd = layout();
        odd.root = "/run/a\"b\\c".into();
        assert!(storage_conf(&odd).contains("graphroot = \"/run/a\\\"b\\\\c\"\n"));
    }

    #[test]
    fn registries_conf_searches_nothing_and_trusts_no_plain_registry() {
        let text = registries_conf();
        assert_eq!(
            text,
            "unqualified-search-registries = []\nshort-name-mode = \"enforcing\"\n"
        );
        assert!(!text.contains("insecure"));
        assert!(!text.contains("[[registry]]"));
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn the_test_registries_conf_allows_only_the_named_registry() {
        assert_eq!(
            registries_conf_with_plain_http("192.0.2.80:5123"),
            "unqualified-search-registries = []\nshort-name-mode = \"enforcing\"\n\
             \n[[registry]]\nlocation = \"192.0.2.80:5123\"\ninsecure = true\n"
        );
    }

    #[test]
    fn registries_d_enables_sigstore_attachments_and_each_lookaside() {
        assert_eq!(
            json(&registries_d(&BTreeMap::new())),
            serde_json::json!({ "default-docker": { "use-sigstore-attachments": true } })
        );
        let lookaside = BTreeMap::from([
            (
                "registry.access.redhat.com".to_string(),
                Url::parse("https://access.redhat.com/webassets/docker/content/sigstore").unwrap(),
            ),
            (
                "reg.example:5000".to_string(),
                Url::parse("https://sig.example/x").unwrap(),
            ),
        ]);
        let text = registries_d(&lookaside);
        assert!(text.ends_with('\n'));
        assert_eq!(
            json(&text),
            serde_json::json!({
                "default-docker": { "use-sigstore-attachments": true },
                "docker": {
                    "registry.access.redhat.com": {
                        "lookaside": "https://access.redhat.com/webassets/docker/content/sigstore",
                        "use-sigstore-attachments": true,
                    },
                    "reg.example:5000": {
                        "lookaside": "https://sig.example/x",
                        "use-sigstore-attachments": true,
                    },
                },
            })
        );
    }

    fn requirement(policy: &Policy, repo: &str) -> Value {
        let doc = json(&policy.json);
        assert_eq!(doc["default"], serde_json::json!([{ "type": "reject" }]));
        let docker = doc["transports"]["docker"].as_object().unwrap();
        assert_eq!(docker.len(), 1);
        let reqs = docker[repo].as_array().unwrap();
        assert_eq!(reqs.len(), 1, "one requirement: Podman requires every one");
        reqs[0].clone()
    }

    #[test]
    fn policy_rejects_by_default_and_requires_the_key_for_the_repository() {
        let repo = "ghcr.io/example/maknae-rust-build";
        let keys = [
            key("/c/keys/0.cosign", KeyFormat::Cosign),
            key("/c/keys/1.cosign", KeyFormat::Cosign),
        ];
        let got = policy_json(repo, true, &keys);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].file, "policy-cosign.json");
        assert!(got[0].json.ends_with('\n'));
        assert_eq!(
            requirement(&got[0], repo),
            serde_json::json!({
                "type": "sigstoreSigned",
                "keyPaths": ["/c/keys/0.cosign", "/c/keys/1.cosign"],
                "signedIdentity": { "type": "matchRepository" },
            })
        );
        let open = policy_json(repo, false, &keys);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].file, "policy.json");
        assert_eq!(
            requirement(&open[0], repo),
            serde_json::json!({ "type": "insecureAcceptAnything" })
        );
        let keyless = policy_json(repo, true, &[]);
        assert_eq!(keyless.len(), 1);
        assert_eq!(keyless[0].file, "policy.json");
        assert_eq!(
            requirement(&keyless[0], repo),
            serde_json::json!({ "type": "reject" })
        );
        let quoted = policy_json("reg.example/a\"b", false, &[]);
        assert!(json(&quoted[0].json)["transports"]["docker"]["reg.example/a\"b"].is_array());
    }

    #[test]
    fn a_gpg_only_site_renders_signed_by() {
        let repo = "registry.access.redhat.com/ubi9/ubi";
        let got = policy_json(repo, true, &[key("/c/keys/0.gpg", KeyFormat::Gpg)]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].file, "policy-gpg.json");
        assert_eq!(
            requirement(&got[0], repo),
            serde_json::json!({
                "type": "signedBy",
                "keyType": "GPGKeys",
                "keyPaths": ["/c/keys/0.gpg"],
                "signedIdentity": { "type": "matchRepository" },
            })
        );
    }

    #[test]
    fn policy_accepts_either_a_cosign_or_a_gpg_key_when_both_are_listed() {
        let repo = "reg.example/tools";
        let keys = [
            key("/c/keys/0.gpg", KeyFormat::Gpg),
            key("/c/keys/1.cosign", KeyFormat::Cosign),
            key("/c/keys/2.gpg", KeyFormat::Gpg),
        ];
        let got = policy_json(repo, true, &keys);
        assert_eq!(
            got.iter().map(|p| p.file).collect::<Vec<_>>(),
            ["policy-cosign.json", "policy-gpg.json"]
        );
        assert_eq!(requirement(&got[0], repo)["type"], "sigstoreSigned");
        assert_eq!(
            requirement(&got[0], repo)["keyPaths"],
            serde_json::json!(["/c/keys/1.cosign"])
        );
        assert_eq!(requirement(&got[1], repo)["type"], "signedBy");
        assert_eq!(
            requirement(&got[1], repo)["keyPaths"],
            serde_json::json!(["/c/keys/0.gpg", "/c/keys/2.gpg"])
        );
    }

    #[test]
    fn key_copies_live_in_the_launch_config() {
        let keys = [
            key("/etc/maknae/keys/site.pub", KeyFormat::Cosign),
            key("/etc/maknae/keys/rh.gpg", KeyFormat::Gpg),
        ];
        assert_eq!(
            key_copies(&dirs(), &keys),
            [
                key(
                    "/run/maknae-launch/1000/l-1/config/keys/0.cosign",
                    KeyFormat::Cosign
                ),
                key(
                    "/run/maknae-launch/1000/l-1/config/keys/1.gpg",
                    KeyFormat::Gpg
                ),
            ]
        );
    }

    #[test]
    fn the_per_user_registry_drop_ins_are_inside_the_generated_config_and_never_written() {
        let dirs = SpawnDirs {
            config: PathBuf::from("/run/maknae-launch/1001/l-1/config"),
            runtime: PathBuf::from("/run/maknae-launch/1001/l-1/xdg"),
            tmp: PathBuf::from("/run/maknae-launch/1001/l-1/tmp"),
        };
        let env: BTreeMap<_, _> = spawn_env(&dirs).into_iter().collect();
        assert_eq!(env["HOME"], dirs.config.as_os_str());
        let user = PathBuf::from(&env["HOME"]).join(".config/containers/registries.conf.d");
        assert!(user.starts_with(&dirs.config));
        let roots = Roots::within(Path::new("/run/maknae-launch/1001/l-1"));
        let keys = [SiteKey {
            path: "/etc/maknae/k.pub".into(),
            format: KeyFormat::Cosign,
        }];
        for policies in [vec![], policy_json("reg.example/x", true, &keys)] {
            for entry in config_tree(
                &RuntimePaths::default(),
                &roots,
                &BTreeMap::new(),
                None,
                &policies,
            ) {
                let (ConfigEntry::Dir(rel)
                | ConfigEntry::File(rel, _)
                | ConfigEntry::Copy { rel, .. }) = entry;
                for drop_ins in [
                    ".config/containers/registries.conf.d",
                    "containers/registries.conf.d",
                ] {
                    assert!(!rel.starts_with(drop_ins), "{}", rel.display());
                }
            }
        }
    }

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SITE: &str = concat!(
        "\n",
        "schema_version: 1\n",
        "registries:\n",
        "  mirrors:\n",
        "    docker.io:\n",
        "      endpoint:\n",
        "        - \"https://harbor.lab.example:5000\"\n",
        "        - \"http://cache.lab.example:8080\"\n",
        "      rewrite:\n",
        "        \"^library/(.*)\": \"dockerhub/library/$1\"\n",
        "  configs:\n",
        "    \"harbor.lab.example:5000\":\n",
        "      tls:\n",
        "        ca_file: /etc/maknae-launch/tls/harbor-ca.pem\n",
        "        cert_file: /etc/maknae-launch/tls/client.pem\n",
        "        key_file: /etc/maknae-launch/tls/client.key\n",
        "    \"reg.example\":\n",
        "      tls:\n",
        "        ca_file: /etc/maknae-launch/tls/reg-ca.pem\n",
    );

    fn resolved(site: &str, image: &str) -> Resolution {
        maknae_config::parse_launch_file(site)
            .unwrap()
            .registries
            .resolve(&format!("{image}@{DIGEST}"))
            .unwrap()
    }

    fn proxy() -> Zeroizing<String> {
        Zeroizing::new("http://maknae:sentinel-808-pull@127.0.0.1:9797".to_owned())
    }

    const FIXED: &str = "unqualified-search-registries = []\nshort-name-mode = \"enforcing\"\n";

    #[test]
    fn registries_conf_for_an_unmirrored_ref_has_no_mirror_tables() {
        let res = resolved(SITE, "ghcr.io/example/tool:1");
        assert_eq!(registries_conf_for(&res), FIXED);
        assert_eq!(registries_conf_for(&res), registries_conf());
    }

    #[test]
    fn registries_conf_for_a_mirrored_ref_lists_rewritten_mirrors_in_order() {
        let res = resolved(SITE, "docker.io/library/alpine:3");
        assert_eq!(
            registries_conf_for(&res),
            format!(
                "{FIXED}\n[[registry]]\n\
                 prefix = \"docker.io/library/alpine\"\n\
                 location = \"docker.io/library/alpine\"\n\
                 \n[[registry.mirror]]\n\
                 location = \"harbor.lab.example:5000/dockerhub/library/alpine\"\n\
                 \n[[registry.mirror]]\n\
                 location = \"cache.lab.example:8080/dockerhub/library/alpine\"\n\
                 insecure = true\n"
            )
        );
        let unrewritten = resolved(SITE, "docker.io/team/tool:3");
        assert!(registries_conf_for(&unrewritten)
            .contains("location = \"harbor.lab.example:5000/team/tool\"\n"));
    }

    #[test]
    fn only_an_http_endpoint_renders_insecure_true() {
        assert_eq!(
            registries_conf_for(&resolved(SITE, "reg.example/team/tool")),
            FIXED
        );
        let res = resolved(SITE, "docker.io/library/alpine");
        let conf = registries_conf_for(&res);
        assert_eq!(conf.matches("insecure = true").count(), 1, "{conf}");
        assert!(conf.ends_with(
            "location = \"cache.lab.example:8080/dockerhub/library/alpine\"\ninsecure = true\n"
        ));
    }

    #[test]
    fn the_disabled_default_endpoint_is_never_tried() {
        let site = SITE.replace(
            "registries:\n",
            "registries:\n  disable_default_endpoint: true\n",
        );
        let res = resolved(&site, "docker.io/library/alpine:3");
        assert_eq!(res.default, None);
        let conf = registries_conf_for(&res);
        assert_eq!(
            conf,
            format!(
                "{FIXED}\n[[registry]]\n\
                 prefix = \"docker.io/library/alpine\"\n\
                 location = \"docker.io/library/alpine\"\n\
                 blocked = true\n\
                 \n[[registry.mirror]]\n\
                 location = \"harbor.lab.example:5000/dockerhub/library/alpine\"\n\
                 \n[[registry.mirror]]\n\
                 location = \"cache.lab.example:8080/dockerhub/library/alpine\"\n\
                 insecure = true\n"
            )
        );
        let enabled = registries_conf_for(&resolved(SITE, "docker.io/library/alpine:3"));
        assert!(!enabled.contains("blocked"), "{enabled}");
    }

    #[test]
    fn certs_d_copies_ca_client_cert_and_key_per_host_port() {
        let dir = |p: &str| ConfigEntry::Dir(PathBuf::from(p));
        let copy = |rel: &str, from: &str, secret: bool| ConfigEntry::Copy {
            rel: rel.into(),
            from: from.into(),
            secret,
        };
        assert_eq!(
            certs_d(&resolved(SITE, "docker.io/library/alpine")),
            [
                dir(".config/containers/certs.d"),
                dir(".config/containers/certs.d/harbor.lab.example:5000"),
                copy(
                    ".config/containers/certs.d/harbor.lab.example:5000/ca.crt",
                    "/etc/maknae-launch/tls/harbor-ca.pem",
                    false
                ),
                copy(
                    ".config/containers/certs.d/harbor.lab.example:5000/client.cert",
                    "/etc/maknae-launch/tls/client.pem",
                    false
                ),
                copy(
                    ".config/containers/certs.d/harbor.lab.example:5000/client.key",
                    "/etc/maknae-launch/tls/client.key",
                    true
                ),
            ]
        );
        assert_eq!(
            certs_d(&resolved(SITE, "reg.example/team/tool")),
            [
                dir(".config/containers/certs.d"),
                dir(".config/containers/certs.d/reg.example"),
                copy(
                    ".config/containers/certs.d/reg.example/ca.crt",
                    "/etc/maknae-launch/tls/reg-ca.pem",
                    false
                ),
            ]
        );
        assert_eq!(certs_d(&resolved(SITE, "ghcr.io/example/tool")), []);
        let roots = layout();
        let res = resolved(SITE, "docker.io/library/alpine");
        let tree = config_tree(
            &RuntimePaths::default(),
            &roots,
            &BTreeMap::new(),
            Some(&res),
            &[],
        );
        assert!(tree.ends_with(&certs_d(&res)));
        assert!(tree.contains(&ConfigEntry::File(
            REGISTRIES_CONF.into(),
            registries_conf_for(&res)
        )));
        assert!(tree.contains(&ConfigEntry::File(AUTH_FILE.into(), NO_AUTHS.into())));
        assert_eq!(
            config_tree(
                &RuntimePaths::default(),
                &roots,
                &BTreeMap::new(),
                None,
                &[]
            ),
            tree[..tree.len() - certs_d(&res).len()]
                .iter()
                .map(|e| match e {
                    ConfigEntry::File(rel, _) if rel == Path::new(REGISTRIES_CONF) =>
                        ConfigEntry::File(rel.clone(), registries_conf()),
                    other => other.clone(),
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_pull_env_carries_the_proxy_and_an_empty_no_proxy() {
        let tmp = Path::new("/var/lib/maknae-launch/1000/pull-tmp");
        let pull = pull_env(&dirs(), tmp, &proxy());
        let cosign = cosign_env(&dirs(), &proxy());
        let url = OsString::from("http://maknae:sentinel-808-pull@127.0.0.1:9797");
        let tail: Vec<(&str, OsString)> = vec![
            ("HTTPS_PROXY", url.clone()),
            ("HTTP_PROXY", url.clone()),
            ("https_proxy", url.clone()),
            ("http_proxy", url),
            ("NO_PROXY", OsString::new()),
            ("no_proxy", OsString::new()),
        ];
        let spawn = spawn_env(&dirs());
        assert_eq!(pull[spawn.len()..], tail[..]);
        assert_eq!(cosign[..spawn.len()], spawn[..]);
        assert_eq!(cosign[spawn.len()..], tail[..]);
    }

    #[test]
    fn the_spawn_env_carries_no_proxy() {
        for (name, _) in spawn_env(&dirs()) {
            assert!(
                !PROXY_VARS.contains(&name) && !NO_PROXY_VARS.contains(&name),
                "{name}"
            );
            assert!(!name.to_ascii_lowercase().contains("proxy"), "{name}");
        }
    }

    #[test]
    fn an_auth_file_names_only_its_registry_and_never_grows() {
        let got = auth_json("harbor.lab.example:5000", b"robot:sentinel-808-secret").unwrap();
        assert_eq!(
            json(&got),
            serde_json::json!({ "auths": { "harbor.lab.example:5000": {
                "auth": "cm9ib3Q6c2VudGluZWwtODA4LXNlY3JldA==" } } })
        );
        assert!(got.ends_with('\n'));
        assert_eq!(got.capacity(), got.len());
        assert_eq!(cosign_auth_key("docker.io"), "https://index.docker.io/v1/");
        assert_eq!(cosign_auth_key("ghcr.io"), "ghcr.io");
        let empty = auth_json("ghcr.io", b"").unwrap();
        assert_eq!(&*empty, "{\"auths\":{\"ghcr.io\":{\"auth\":\"\"}}}\n");
        assert_eq!(json(NO_AUTHS), serde_json::json!({ "auths": {} }));
    }

    #[test]
    fn spawn_dirs_are_named_beneath_a_directory() {
        let at = Path::new("/run/maknae-launch/1000/launches/ab");
        assert_eq!(
            SpawnDirs::within(at),
            SpawnDirs {
                config: at.join("config"),
                runtime: at.join("xdg"),
                tmp: at.join("tmp"),
            }
        );
    }

    #[test]
    fn roots_are_named_beneath_a_directory_and_passed_as_flags() {
        let roots = Roots::within(Path::new("/run/maknae-launch/1000/launches/ab"));
        assert_eq!(
            roots,
            Roots {
                root: "/run/maknae-launch/1000/launches/ab/root".into(),
                runroot: "/run/maknae-launch/1000/launches/ab/runroot".into(),
            }
        );
        assert_eq!(
            roots.args(),
            [
                "--root=/run/maknae-launch/1000/launches/ab/root",
                "--runroot=/run/maknae-launch/1000/launches/ab/runroot",
            ]
        );
    }

    #[test]
    fn a_pull_alone_stages_its_layers_in_the_pull_directory() {
        let tmp = Path::new("/var/lib/maknae-launch/1000/pull-tmp");
        let runtime = RuntimePaths::default();
        let conf = pull_containers_conf(&runtime, tmp);
        let line = "image_copy_tmp_dir = \"/var/lib/maknae-launch/1000/pull-tmp\"\n";
        assert_eq!(conf.replace(line, ""), containers_conf(&runtime));
        assert!(conf.contains(&format!("hooks_dir = []\n{line}image_volume_mode")));
        let c = "/run/maknae-launch/1000/l-1/config";
        let pull: Vec<(&str, OsString)> = pull_env(&dirs(), tmp, &proxy());
        let mut want = spawn_env(&dirs());
        for (k, v) in want.iter_mut() {
            match *k {
                "TMPDIR" => *v = tmp.into(),
                "CONTAINERS_CONF" => *v = format!("{c}/containers/pull.conf").into(),
                _ => {}
            }
        }
        assert_eq!(pull[..want.len()], want[..]);
        assert_ne!(pull, spawn_env(&dirs()));
    }

    #[test]
    fn spawn_env_is_exactly_the_ruled_set() {
        let c = "/run/maknae-launch/1000/l-1/config";
        let got: Vec<(&str, String)> = spawn_env(&dirs())
            .into_iter()
            .map(|(k, v)| (k, v.into_string().unwrap()))
            .collect();
        let want: Vec<(&str, String)> = [
            ("HOME", c.to_string()),
            ("XDG_CONFIG_HOME", c.to_string()),
            (
                "XDG_RUNTIME_DIR",
                "/run/maknae-launch/1000/l-1/xdg".to_string(),
            ),
            ("TMPDIR", "/run/maknae-launch/1000/l-1/tmp".to_string()),
            ("PATH", "/usr/bin:/usr/sbin".to_string()),
            ("CONTAINERS_CONF", format!("{c}/containers/containers.conf")),
            (
                "CONTAINERS_STORAGE_CONF",
                format!("{c}/containers/storage.conf"),
            ),
            (
                "CONTAINERS_REGISTRIES_CONF",
                format!("{c}/containers/registries.conf"),
            ),
            ("REGISTRY_AUTH_FILE", format!("{c}/auth.json")),
            ("DOCKER_CONFIG", format!("{c}/docker")),
        ]
        .into();
        assert_eq!(got, want);
    }

    #[test]
    fn the_config_directory_layout_is_exact() {
        let lookaside = BTreeMap::from([(
            "reg.example".to_string(),
            Url::parse("https://sig.example/").unwrap(),
        )]);
        let policies = policy_json(
            "reg.example/a",
            true,
            &[
                key("/k/0.cosign", KeyFormat::Cosign),
                key("/k/1.gpg", KeyFormat::Gpg),
            ],
        );
        let tree = config_tree(
            &RuntimePaths::default(),
            &layout(),
            &lookaside,
            None,
            &policies,
        );
        let dir = |p: &str| ConfigEntry::Dir(PathBuf::from(p));
        let file = |p: &str, body: String| ConfigEntry::File(PathBuf::from(p), body);
        assert_eq!(
            tree,
            [
                dir("containers"),
                dir(".config"),
                dir(".config/containers"),
                dir(".config/containers/registries.d"),
                dir("docker"),
                dir("keys"),
                file(
                    "containers/containers.conf",
                    containers_conf(&RuntimePaths::default())
                ),
                file("containers/storage.conf", storage_conf(&layout())),
                file("containers/registries.conf", registries_conf()),
                file(
                    ".config/containers/registries.d/default.yaml",
                    registries_d(&lookaside)
                ),
                file("auth.json", "{\"auths\":{}}\n".to_string()),
                file("policy-cosign.json", policies[0].json.clone()),
                file("policy-gpg.json", policies[1].json.clone()),
            ]
        );
        let env: BTreeMap<&str, OsString> = spawn_env(&dirs()).into_iter().collect();
        let config = PathBuf::from(&env["HOME"]);
        for (var, rel) in [
            ("CONTAINERS_CONF", CONTAINERS_CONF),
            ("CONTAINERS_STORAGE_CONF", STORAGE_CONF),
            ("CONTAINERS_REGISTRIES_CONF", REGISTRIES_CONF),
            ("REGISTRY_AUTH_FILE", AUTH_FILE),
            ("DOCKER_CONFIG", DOCKER_CONFIG),
        ] {
            assert_eq!(PathBuf::from(&env[var]), config.join(rel));
            assert!(tree.iter().any(|e| match e {
                ConfigEntry::Dir(p)
                | ConfigEntry::File(p, _)
                | ConfigEntry::Copy { rel: p, .. } => p == Path::new(rel),
            }));
        }
        assert_eq!(
            config.join(REGISTRIES_D),
            config.join(".config/containers/registries.d/default.yaml")
        );
    }
}
