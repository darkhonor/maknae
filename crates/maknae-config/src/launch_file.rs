//! `launch.yaml`: the site settings of the per-uid launch helper (#806).

use crate::registries::{https, loopback_host, registries_from_value, registry_name, Registries};
use crate::{ConfigError, Value};
use maknae_proto::launch::confine::LandlockMode;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use url::Url;

pub const LAUNCH_FILE: &str = "launch.yaml";
pub const LAUNCH_DIR: &str = "/etc/maknae-launch";
pub const LAUNCH_KEYS_DIR: &str = "/etc/maknae-launch/keys";
pub const OLD_LAUNCH_FILE: &str = "/etc/maknae/launch.yaml";

const TOP_KEYS: [&str; 5] = ["schema_version", "swap", "images", "runtime", "registries"];
const SWAP_KEYS: [&str; 1] = ["allow_unencrypted"];
const IMAGES_KEYS: [&str; 4] = ["signature", "sbom", "keys", "lookaside"];
const KEY_KEYS: [&str; 2] = ["path", "format"];
const RUNTIME_KEYS: [&str; 6] = [
    "mode",
    "landlock",
    "oci_runtime",
    "oci_runtime_path",
    "conmon",
    "helper_binaries",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuntimeMode {
    #[default]
    Rootless,
    Rootful,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFormat {
    Cosign,
    Gpg,
}

impl KeyFormat {
    pub const ALL: [KeyFormat; 2] = [KeyFormat::Cosign, KeyFormat::Gpg];

    pub fn as_str(self) -> &'static str {
        match self {
            KeyFormat::Cosign => "cosign",
            KeyFormat::Gpg => "gpg",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteKey {
    pub path: PathBuf,
    pub format: KeyFormat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageChecks {
    pub signature: bool,
    pub sbom: bool,
    pub keys: Vec<SiteKey>,
    pub lookaside: BTreeMap<String, Url>,
}

impl Default for ImageChecks {
    fn default() -> Self {
        Self {
            signature: true,
            sbom: true,
            keys: Vec::new(),
            lookaside: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimePaths {
    pub oci_runtime: String,
    pub oci_runtime_path: PathBuf,
    pub conmon: PathBuf,
    pub helper_binaries: PathBuf,
}

impl Default for RuntimePaths {
    fn default() -> Self {
        Self {
            oci_runtime: "crun".into(),
            oci_runtime_path: "/usr/bin/crun".into(),
            conmon: "/usr/bin/conmon".into(),
            helper_binaries: "/usr/libexec/podman".into(),
        }
    }
}

/// `allow_unencrypted_swap` admits a host whose swap is not encrypted; the default refuses it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchFile {
    pub allow_unencrypted_swap: bool,
    pub images: ImageChecks,
    pub mode: RuntimeMode,
    pub landlock: LandlockMode,
    pub runtime: RuntimePaths,
    pub registries: Registries,
}

pub(crate) fn err(reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidLaunchFile(reason.into())
}

pub(crate) fn find<'a>(m: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    m.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn section<'a>(
    top: &'a [(String, Value)],
    name: &str,
    keys: &[&str],
) -> Result<&'a [(String, Value)], ConfigError> {
    match find(top, name) {
        None => Ok(&[]),
        Some(Value::Map(m)) => {
            crate::reject_unknown_keys(&format!("{LAUNCH_FILE}/{name}"), m, keys)?;
            Ok(m)
        }
        Some(_) => Err(err(format!("'{name}' must be a mapping"))),
    }
}

pub(crate) fn boolean(
    m: &[(String, Value)],
    key: &str,
    what: &str,
    default: bool,
) -> Result<bool, ConfigError> {
    match find(m, key) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(err(format!("'{what}' must be a boolean"))),
    }
}

pub(crate) fn path_fault(p: &str) -> Option<&'static str> {
    match p.strip_prefix('/') {
        None => Some("is not absolute"),
        Some(rest) if rest.split('/').any(|c| matches!(c, "" | "." | "..")) => {
            Some("is not a plain absolute path")
        }
        Some(_) => None,
    }
}

pub(crate) fn directly_under(dir: &str, p: &str) -> bool {
    p.strip_prefix(dir)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|name| !matches!(name, "" | "." | "..") && !name.contains('/'))
}

fn site_key(v: &Value) -> Result<SiteKey, ConfigError> {
    let Value::Map(m) = v else {
        return Err(err("each of 'images.keys' must be a mapping"));
    };
    crate::reject_unknown_keys(&format!("{LAUNCH_FILE}/images/keys"), m, &KEY_KEYS)?;
    let path = match find(m, "path") {
        None => return Err(err("'images.keys' path is required")),
        Some(Value::Str(p)) => match path_fault(p) {
            Some(fault) => return Err(err(format!("'images.keys' path '{p}' {fault}"))),
            None if !directly_under(LAUNCH_KEYS_DIR, p) => {
                return Err(err(format!(
                    "'images.keys' path '{p}' is not a file directly under {LAUNCH_KEYS_DIR}/"
                )))
            }
            None => PathBuf::from(p),
        },
        Some(_) => return Err(err("'images.keys' path must be a string")),
    };
    let format = match find(m, "format") {
        None => return Err(err("'images.keys' format is required")),
        Some(Value::Str(f)) => KeyFormat::ALL
            .into_iter()
            .find(|k| k.as_str() == f)
            .ok_or_else(|| err(format!("'images.keys' format '{f}' is not cosign or gpg")))?,
        Some(_) => return Err(err("'images.keys' format must be a string")),
    };
    Ok(SiteKey { path, format })
}

fn lookaside(v: Option<&Value>) -> Result<BTreeMap<String, Url>, ConfigError> {
    let items = match v {
        None => return Ok(BTreeMap::new()),
        Some(Value::Map(items)) => items,
        Some(_) => return Err(err("'images.lookaside' must be a mapping")),
    };
    let mut out = BTreeMap::new();
    for (host, url) in items {
        let key = registry_name(host, "images.lookaside")?;
        let url = match url {
            Value::Str(u) => https(u),
            _ => None,
        }
        .ok_or_else(|| {
            err(format!(
                "'images.lookaside' for '{host}' must be an https URL"
            ))
        })?;
        if let Some(at) = loopback_host(&url) {
            return Err(err(format!(
                "'images.lookaside' for '{host}' names '{at}', a loopback host that is not reached through maknae-proxy"
            )));
        }
        if out.insert(key.clone(), url).is_some() {
            return Err(err(format!(
                "'images.lookaside' names registry '{key}' twice (a ':443' port is the same registry)"
            )));
        }
    }
    Ok(out)
}

fn images(top: &[(String, Value)]) -> Result<ImageChecks, ConfigError> {
    let m = section(top, "images", &IMAGES_KEYS)?;
    let keys = match find(m, "keys") {
        None => Vec::new(),
        Some(Value::Seq(items)) => items.iter().map(site_key).collect::<Result<_, _>>()?,
        Some(_) => return Err(err("'images.keys' must be a list")),
    };
    Ok(ImageChecks {
        signature: boolean(m, "signature", "images.signature", true)?,
        sbom: boolean(m, "sbom", "images.sbom", true)?,
        keys,
        lookaside: lookaside(find(m, "lookaside"))?,
    })
}

fn runtime_path(
    m: &[(String, Value)],
    key: &str,
    default: PathBuf,
) -> Result<PathBuf, ConfigError> {
    match find(m, key) {
        None => Ok(default),
        Some(Value::Str(p)) => match path_fault(p) {
            None => Ok(PathBuf::from(p)),
            Some(fault) => Err(err(format!("'runtime.{key}' '{p}' {fault}"))),
        },
        Some(_) => Err(err(format!("'runtime.{key}' must be a string"))),
    }
}

fn runtime_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=32).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn runtime_paths(m: &[(String, Value)]) -> Result<RuntimePaths, ConfigError> {
    let d = RuntimePaths::default();
    let oci_runtime = match find(m, "oci_runtime") {
        None => d.oci_runtime,
        Some(Value::Str(n)) if runtime_name(n) => n.clone(),
        Some(Value::Str(n)) => {
            return Err(err(format!(
                "'runtime.oci_runtime' '{}' is not a runtime name (a-z, 0-9, '_' and '-', at most 32, starting with a lowercase letter or digit)",
                n.escape_debug()
            )))
        }
        Some(_) => return Err(err("'runtime.oci_runtime' must be a string")),
    };
    Ok(RuntimePaths {
        oci_runtime,
        oci_runtime_path: runtime_path(m, "oci_runtime_path", d.oci_runtime_path)?,
        conmon: runtime_path(m, "conmon", d.conmon)?,
        helper_binaries: runtime_path(m, "helper_binaries", d.helper_binaries)?,
    })
}

fn mode(m: &[(String, Value)]) -> Result<RuntimeMode, ConfigError> {
    match find(m, "mode") {
        None => Ok(RuntimeMode::Rootless),
        Some(Value::Str(v)) if v == "rootless" => Ok(RuntimeMode::Rootless),
        Some(Value::Str(v)) if v == "rootful" => Ok(RuntimeMode::Rootful),
        Some(_) => Err(err("'runtime.mode' must be rootless or rootful")),
    }
}

fn landlock(m: &[(String, Value)]) -> Result<LandlockMode, ConfigError> {
    match find(m, "landlock") {
        None => Ok(LandlockMode::Required),
        Some(Value::Str(v)) if v == "required" => Ok(LandlockMode::Required),
        Some(Value::Str(v)) if v == "recorded" => Ok(LandlockMode::Recorded),
        Some(_) => Err(err("'runtime.landlock' must be required or recorded")),
    }
}

fn from_document(v: &Value) -> Result<LaunchFile, ConfigError> {
    let Value::Map(top) = v else {
        return Err(err("expected a mapping at the top level"));
    };
    crate::reject_unknown_keys(LAUNCH_FILE, top, &TOP_KEYS)?;
    match find(top, "schema_version") {
        None => return Err(err("'schema_version' is required")),
        Some(Value::Int(1)) => {}
        Some(Value::Int(n)) => return Err(err(format!("'schema_version' {n} is not 1"))),
        Some(_) => return Err(err("'schema_version' must be an integer")),
    }
    let swap = section(top, "swap", &SWAP_KEYS)?;
    let runtime = section(top, "runtime", &RUNTIME_KEYS)?;
    Ok(LaunchFile {
        allow_unencrypted_swap: boolean(
            swap,
            "allow_unencrypted",
            "swap.allow_unencrypted",
            false,
        )?,
        images: images(top)?,
        mode: mode(runtime)?,
        landlock: landlock(runtime)?,
        runtime: runtime_paths(runtime)?,
        registries: match find(top, "registries") {
            None => Registries::default(),
            Some(v) => registries_from_value(v)?,
        },
    })
}

pub fn parse_launch_file(text: &str) -> Result<LaunchFile, ConfigError> {
    from_document(&crate::load_str(text)?)
}

/// Read `launch.yaml` through `maknae-io`: root-owned and not group- or other-writable.
/// A missing file is the default.
pub fn load_launch_file(path: &Path) -> Result<LaunchFile, ConfigError> {
    from_loaded(crate::load_root_file(path))
}

/// As [`load_launch_file`], with `None` for a missing file.
pub fn load_launch_file_if_present(path: &Path) -> Result<Option<LaunchFile>, ConfigError> {
    match crate::load_root_file(path) {
        Ok(doc) => from_document(&doc).map(Some),
        Err(ConfigError::NotFound { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

fn from_loaded(loaded: Result<Value, ConfigError>) -> Result<LaunchFile, ConfigError> {
    match loaded {
        Ok(doc) => from_document(&doc),
        Err(ConfigError::NotFound { .. }) => Ok(LaunchFile::default()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const SHIPPED: &str = include_str!("../../../packaging/launch/launch.yaml");
    const SHIPPED_DEB: &str = include_str!("../../../packaging/launch/deb/launch.yaml");

    #[test]
    fn a_missing_file_is_absent_and_a_present_one_is_read() {
        let gone = std::env::temp_dir().join(format!("maknae_launch_gone_{}", std::process::id()));
        let _ = std::fs::remove_file(&gone);
        assert_eq!(load_launch_file_if_present(&gone).unwrap(), None);
        let present = fixture("present", 0o644);
        assert_eq!(
            load_launch_file_if_present(&present).is_ok(),
            is_root(&present)
        );
        std::fs::remove_file(&present).unwrap();
    }

    fn reason(r: Result<LaunchFile, ConfigError>) -> String {
        match r {
            Err(ConfigError::InvalidLaunchFile(m)) => m,
            other => panic!("expected InvalidLaunchFile, got {other:?}"),
        }
    }

    fn fixture(tag: &str, mode: u32) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("maknae_launch_{tag}_{}", std::process::id()));
        std::fs::write(&p, "schema_version: 1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn is_root(p: &Path) -> bool {
        std::fs::metadata(p).unwrap().uid() == 0
    }

    #[test]
    fn the_default_refuses_unencrypted_swap() {
        assert!(!LaunchFile::default().allow_unencrypted_swap);
        let f = parse_launch_file("schema_version: 1\n").unwrap();
        assert!(!f.allow_unencrypted_swap);
        let f = parse_launch_file("schema_version: 1\nswap: {}\n").unwrap();
        assert!(!f.allow_unencrypted_swap);
    }

    #[test]
    fn the_override_is_read() {
        let on =
            parse_launch_file("schema_version: 1\nswap:\n  allow_unencrypted: true\n").unwrap();
        assert!(on.allow_unencrypted_swap);
        let off =
            parse_launch_file("schema_version: 1\nswap:\n  allow_unencrypted: false\n").unwrap();
        assert!(!off.allow_unencrypted_swap);
    }

    #[test]
    fn an_unknown_key_is_refused() {
        for (text, section, key) in [
            (
                "schema_version: 1\nswap: { allow: true }\n",
                "launch.yaml/swap",
                "allow",
            ),
            ("schema_version: 1\nzzz: 1\n", "launch.yaml", "zzz"),
        ] {
            assert_eq!(
                parse_launch_file(text).unwrap_err(),
                ConfigError::UnknownKey {
                    section: section.into(),
                    key: key.into()
                }
            );
        }
    }

    #[test]
    fn another_schema_version_is_refused() {
        assert_eq!(
            reason(parse_launch_file("schema_version: 2\n")),
            "'schema_version' 2 is not 1"
        );
        assert_eq!(
            reason(parse_launch_file("schema_version: \"1\"\n")),
            "'schema_version' must be an integer"
        );
        assert_eq!(
            reason(parse_launch_file("swap: {}\n")),
            "'schema_version' is required"
        );
    }

    #[test]
    fn a_malformed_document_is_refused() {
        assert_eq!(
            reason(parse_launch_file("[]\n")),
            "expected a mapping at the top level"
        );
        assert_eq!(
            reason(parse_launch_file("schema_version: 1\nswap: 3\n")),
            "'swap' must be a mapping"
        );
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nswap: { allow_unencrypted: \"yes\" }\n"
            )),
            "'swap.allow_unencrypted' must be a boolean"
        );
    }

    #[test]
    fn a_missing_file_is_the_default() {
        let p = std::env::temp_dir().join(format!("maknae_launch_absent_{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert_eq!(load_launch_file(&p).unwrap(), LaunchFile::default());
    }

    #[test]
    fn a_loaded_document_is_decided_and_only_absence_is_the_default() {
        let doc = crate::load_str("schema_version: 1\nswap: { allow_unencrypted: true }\n");
        assert!(from_loaded(doc).unwrap().allow_unencrypted_swap);
        let doc = crate::load_str("schema_version: 2\n");
        assert_eq!(reason(from_loaded(doc)), "'schema_version' 2 is not 1");
        let absent = Err(ConfigError::NotFound {
            path: "launch.yaml".into(),
        });
        assert_eq!(from_loaded(absent).unwrap(), LaunchFile::default());
        let refused = Err(ConfigError::Io("sentinel-launch-io".into()));
        assert_eq!(
            from_loaded(refused).unwrap_err(),
            ConfigError::Io("sentinel-launch-io".into())
        );
    }

    #[test]
    fn both_shipped_launch_files_parse_with_their_distros_helper_dir() {
        let shipped = parse_launch_file(SHIPPED).unwrap();
        assert_eq!(shipped, LaunchFile::default());
        assert!(SHIPPED.contains("images:"), "{SHIPPED}");
        assert!(SHIPPED.contains("helper_binaries:"), "{SHIPPED}");
        assert!(SHIPPED.contains("  mode: rootless\n"), "{SHIPPED}");
        let deb = parse_launch_file(SHIPPED_DEB).unwrap();
        assert_eq!(deb.runtime.helper_binaries, Path::new("/usr/lib/podman"));
        assert_eq!(
            LaunchFile {
                runtime: RuntimePaths {
                    helper_binaries: "/usr/libexec/podman".into(),
                    ..deb.runtime.clone()
                },
                ..deb
            },
            shipped
        );
        for text in [SHIPPED, SHIPPED_DEB] {
            let registries: String = text
                .lines()
                .skip_while(|l| !l.starts_with("# registries:"))
                .map(|l| l.strip_prefix("# ").unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n");
            let doc = format!("schema_version: 1\n{registries}\n");
            assert!(parse_launch_file(&doc).is_ok(), "{doc}");
            assert!(doc.contains("mirrors:") && !doc.contains("tls"), "{doc}");
        }
    }

    #[test]
    fn the_runtime_section_names_the_oci_runtime_and_host_paths() {
        let f = parse_launch_file("schema_version: 1\nruntime:\n  oci_runtime: runc\n  oci_runtime_path: /usr/sbin/runc\n  conmon: /usr/libexec/podman/conmon\n  helper_binaries: /usr/lib/podman\n").unwrap();
        assert_eq!(f.runtime.oci_runtime, "runc");
        assert_eq!(f.runtime.oci_runtime_path, Path::new("/usr/sbin/runc"));
        assert_eq!(f.runtime.conmon, Path::new("/usr/libexec/podman/conmon"));
        assert_eq!(f.runtime.helper_binaries, Path::new("/usr/lib/podman"));
        assert_eq!(
            parse_launch_file("schema_version: 1\n").unwrap().runtime,
            RuntimePaths::default()
        );
        assert_eq!(
            RuntimePaths::default(),
            RuntimePaths {
                oci_runtime: "crun".into(),
                oci_runtime_path: "/usr/bin/crun".into(),
                conmon: "/usr/bin/conmon".into(),
                helper_binaries: "/usr/libexec/podman".into(),
            }
        );
        let f = parse_launch_file("schema_version: 1\nruntime: { conmon: /opt/conmon }\n").unwrap();
        assert_eq!(
            f.runtime,
            RuntimePaths {
                conmon: "/opt/conmon".into(),
                ..RuntimePaths::default()
            }
        );
        for name in ["a", "0", "crun-1_x", "abcdefghijklmnopqrstuvwxyz012345"] {
            let doc = format!("schema_version: 1\nruntime: {{ oci_runtime: \"{name}\" }}\n");
            assert_eq!(parse_launch_file(&doc).unwrap().runtime.oci_runtime, name);
        }
    }

    #[test]
    fn a_relative_runtime_path_an_unsafe_runtime_name_or_catatonit_is_refused() {
        for bad in [
            "oci_runtime_path: crun",
            "conmon: ../conmon",
            "oci_runtime: \"c run\"",
            "oci_runtime: \"\"",
            "helper_binaries: /usr/lib/../lib/podman",
            "catatonit: /usr/bin/catatonit",
        ] {
            assert!(
                parse_launch_file(&format!("schema_version: 1\nruntime:\n  {bad}\n")).is_err(),
                "{bad}"
            );
        }
        for name in [
            "-crun",
            "_crun",
            "Crun",
            "cr.un",
            "cr/un",
            "crun\\n",
            "abcdefghijklmnopqrstuvwxyz0123456",
        ] {
            let doc = format!("schema_version: 1\nruntime: {{ oci_runtime: \"{name}\" }}\n");
            assert!(
                reason(parse_launch_file(&doc)).starts_with("'runtime.oci_runtime' '"),
                "{name}"
            );
        }
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nruntime: { oci_runtime: Crun }\n"
            )),
            "'runtime.oci_runtime' 'Crun' is not a runtime name (a-z, 0-9, '_' and '-', at most 32, starting with a lowercase letter or digit)"
        );
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nruntime: { oci_runtime: 7 }\n"
            )),
            "'runtime.oci_runtime' must be a string"
        );
        for key in ["oci_runtime_path", "conmon", "helper_binaries"] {
            assert_eq!(
                reason(parse_launch_file(&format!(
                    "schema_version: 1\nruntime: {{ {key}: rel }}\n"
                ))),
                format!("'runtime.{key}' 'rel' is not absolute")
            );
            assert_eq!(
                reason(parse_launch_file(&format!(
                    "schema_version: 1\nruntime: {{ {key}: /a/./b }}\n"
                ))),
                format!("'runtime.{key}' '/a/./b' is not a plain absolute path")
            );
            assert_eq!(
                reason(parse_launch_file(&format!(
                    "schema_version: 1\nruntime: {{ {key}: 7 }}\n"
                ))),
                format!("'runtime.{key}' must be a string")
            );
        }
    }

    #[test]
    fn a_site_key_must_live_directly_under_the_launch_keys_dir() {
        let ok = parse_launch_file(
            "schema_version: 1\nimages:\n  keys: [{ path: /etc/maknae-launch/keys/site.pub, format: cosign }]\n",
        )
        .unwrap();
        assert_eq!(
            ok.images.keys[0].path,
            Path::new("/etc/maknae-launch/keys/site.pub")
        );
        for path in [
            "/etc/maknae/keys/site.pub",
            "/etc/maknae-launch/keys/sub/site.pub",
            "/etc/maknae-launch/site.pub",
            "/etc/maknae-launch/keysx/site.pub",
            "/etc/maknae-launch/keys",
            "/etc/maknae-launch/tls/site.pub",
            "/x/etc/maknae-launch/keys/site.pub",
        ] {
            let doc = format!(
                "schema_version: 1\nimages:\n  keys: [{{ path: \"{path}\", format: cosign }}]\n"
            );
            assert_eq!(
                reason(parse_launch_file(&doc)),
                format!("'images.keys' path '{path}' is not a file directly under /etc/maknae-launch/keys/"),
            );
        }
    }

    #[test]
    fn a_path_is_directly_under_a_dir_only_as_one_plain_component() {
        for (p, want) in [
            ("/etc/maknae-launch/keys/a", true),
            ("/etc/maknae-launch/keys/a.b", true),
            ("/etc/maknae-launch/keys/", false),
            ("/etc/maknae-launch/keys", false),
            ("/etc/maknae-launch/keys/.", false),
            ("/etc/maknae-launch/keys/..", false),
            ("/etc/maknae-launch/keys/a/b", false),
            ("/etc/maknae-launch/keysa", false),
            ("/etc/maknae-launch/keysa/b", false),
        ] {
            assert_eq!(directly_under(LAUNCH_KEYS_DIR, p), want, "{p}");
        }
    }

    #[test]
    fn image_checks_default_on() {
        let d = LaunchFile::default();
        assert!(d.images.signature);
        assert!(d.images.sbom);
        assert!(d.images.keys.is_empty());
        assert!(d.images.lookaside.is_empty());
        for text in [
            "schema_version: 1\n",
            "schema_version: 1\nimages: {}\n",
            "schema_version: 1\nimages: { keys: [] }\n",
        ] {
            assert_eq!(parse_launch_file(text).unwrap().images, d.images, "{text}");
        }
    }

    #[test]
    fn turning_off_a_check_is_read() {
        let f = parse_launch_file(
            "schema_version: 1\nimages:\n  signature: false\n  keys:\n    - { path: /etc/maknae-launch/keys/a.pub, format: cosign }\n",
        )
        .unwrap();
        assert!(!f.images.signature);
        assert!(f.images.sbom);
        assert_eq!(
            f.images.keys,
            [SiteKey {
                path: "/etc/maknae-launch/keys/a.pub".into(),
                format: KeyFormat::Cosign
            }]
        );
        let f = parse_launch_file("schema_version: 1\nimages: { sbom: false }\n").unwrap();
        assert!(f.images.signature);
        assert!(!f.images.sbom);
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nimages: { sbom: \"no\" }\n"
            )),
            "'images.sbom' must be a boolean"
        );
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nimages: { signature: 0 }\n"
            )),
            "'images.signature' must be a boolean"
        );
    }

    #[test]
    fn a_gpg_key_is_read() {
        let f = parse_launch_file(
            "schema_version: 1\nimages:\n  keys:\n    - { path: /etc/maknae-launch/keys/rh.gpg, format: gpg }\n    - { path: /etc/maknae-launch/keys/site.pub, format: cosign }\n",
        )
        .unwrap();
        assert_eq!(
            f.images.keys,
            [
                SiteKey {
                    path: "/etc/maknae-launch/keys/rh.gpg".into(),
                    format: KeyFormat::Gpg
                },
                SiteKey {
                    path: "/etc/maknae-launch/keys/site.pub".into(),
                    format: KeyFormat::Cosign
                },
            ]
        );
        for (text, why) in [
            (
                "{ path: /etc/maknae-launch/keys/k, format: pgp }",
                "'images.keys' format 'pgp' is not cosign or gpg",
            ),
            (
                "{ path: /etc/maknae-launch/keys/k, format: 1 }",
                "'images.keys' format must be a string",
            ),
            (
                "{ path: /etc/maknae-launch/keys/k }",
                "'images.keys' format is required",
            ),
            ("{ format: gpg }", "'images.keys' path is required"),
            (
                "{ path: 7, format: gpg }",
                "'images.keys' path must be a string",
            ),
            ("/k", "each of 'images.keys' must be a mapping"),
        ] {
            let doc = format!("schema_version: 1\nimages:\n  keys: [{text}]\n");
            assert_eq!(reason(parse_launch_file(&doc)), why, "{text}");
        }
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nimages: { keys: /k }\n"
            )),
            "'images.keys' must be a list"
        );
    }

    #[test]
    fn a_relative_key_path_is_refused() {
        for path in ["keys/a.pub", "./a.pub", "a.pub"] {
            let doc = format!(
                "schema_version: 1\nimages:\n  keys: [{{ path: {path}, format: cosign }}]\n"
            );
            assert_eq!(
                reason(parse_launch_file(&doc)),
                format!("'images.keys' path '{path}' is not absolute")
            );
        }
    }

    #[test]
    fn a_key_path_with_a_dot_dot_component_is_refused() {
        for path in [
            "/etc/maknae/../a.pub",
            "/etc/maknae/./a.pub",
            "/etc//a.pub",
            "/etc/maknae/a.pub/",
            "/..",
            "/",
        ] {
            let doc = format!(
                "schema_version: 1\nimages:\n  keys: [{{ path: \"{path}\", format: cosign }}]\n"
            );
            assert_eq!(
                reason(parse_launch_file(&doc)),
                format!("'images.keys' path '{path}' is not a plain absolute path")
            );
        }
    }

    #[test]
    fn a_lookaside_is_read_per_registry() {
        let f = parse_launch_file(
            "schema_version: 1\nimages:\n  lookaside:\n    registry.access.redhat.com: https://access.redhat.com/webassets/docker/content/sigstore\n    reg.example:5000: https://sig.example/x\n",
        )
        .unwrap();
        assert_eq!(
            f.images.lookaside,
            BTreeMap::from([
                (
                    "reg.example:5000".to_string(),
                    Url::parse("https://sig.example/x").unwrap()
                ),
                (
                    "registry.access.redhat.com".to_string(),
                    Url::parse("https://access.redhat.com/webassets/docker/content/sigstore")
                        .unwrap()
                ),
            ])
        );
    }

    #[test]
    fn a_lookaside_that_is_not_https_is_refused() {
        for url in [
            "http://sig.example/x",
            "file:///etc/sigs",
            "https://",
            "\"https://u:p@sig.example/x\"",
            "\"https://sig.example/x?q=1\"",
            "\"https://sig.example/x#f\"",
            "\"https://user@sig.example/x\"",
            "sig.example",
            "7",
        ] {
            let doc = format!("schema_version: 1\nimages:\n  lookaside:\n    reg.example: {url}\n");
            assert_eq!(
                reason(parse_launch_file(&doc)),
                "'images.lookaside' for 'reg.example' must be an https URL",
                "{url}"
            );
        }
        for host in [
            "\"\"",
            "\"a b\"",
            "\"reg.example:\"",
            "\"reg.example:x\"",
            "\"a/b\"",
            "\"REG.example\"",
            "\"reg.example.\"",
        ] {
            let doc = format!(
                "schema_version: 1\nimages:\n  lookaside:\n    {host}: https://sig.example\n"
            );
            assert!(
                reason(parse_launch_file(&doc)).starts_with("'images.lookaside' registry '"),
                "{host}"
            );
        }
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nimages:\n  lookaside:\n    index.docker.io: https://sig.example\n"
            )),
            "'images.lookaside' registry 'index.docker.io' is read as 'docker.io'; write 'docker.io'"
        );
        assert_eq!(
            reason(parse_launch_file(
                "schema_version: 1\nimages: { lookaside: [] }\n"
            )),
            "'images.lookaside' must be a mapping"
        );
    }

    #[test]
    fn a_loopback_lookaside_is_refused() {
        for (url, host) in [
            ("https://localhost/s", "localhost"),
            ("https://LOCALHOST:8443/s", "localhost"),
            ("https://localhost./s", "localhost."),
            ("https://127.0.0.1/s", "127.0.0.1"),
            ("https://127.1/s", "127.0.0.1"),
            ("https://127.9.9.9:8443/s", "127.9.9.9"),
            ("https://[::1]/s", "[::1]"),
            ("https://[::ffff:127.0.0.1]/s", "[::ffff:7f00:1]"),
        ] {
            let doc =
                format!("schema_version: 1\nimages:\n  lookaside:\n    reg.example: \"{url}\"\n");
            assert_eq!(
                reason(parse_launch_file(&doc)),
                format!("'images.lookaside' for 'reg.example' names '{host}', a loopback host that is not reached through maknae-proxy"),
                "{url}"
            );
        }
        let doc = "schema_version: 1\nimages:\n  lookaside:\n    localhost: https://sig.example\n";
        assert!(reason(parse_launch_file(doc)).contains("maknae-proxy"));
    }

    #[test]
    fn a_lookaside_registry_has_one_spelling() {
        for host in [
            "REG.example",
            "reg.example.",
            "reg.example:0443",
            "reg.example:05000",
            "reg.example:+443",
            "reg.example:",
            "reg.example:0",
            "010.0.0.1",
            "127.1",
            "reg..example",
            "-reg.example",
            "\"*\"",
        ] {
            let host = if host.starts_with('"') {
                host.to_string()
            } else {
                format!("\"{host}\"")
            };
            let doc = format!(
                "schema_version: 1\nimages:\n  lookaside:\n    {host}: https://sig.example\n"
            );
            assert!(
                reason(parse_launch_file(&doc)).starts_with("'images.lookaside' registry '"),
                "{host}"
            );
        }
        let f = parse_launch_file(
            "schema_version: 1\nimages:\n  lookaside:\n    \"reg.example:443\": https://sig.example\n",
        )
        .unwrap();
        assert_eq!(
            f.images.lookaside.keys().collect::<Vec<_>>(),
            ["reg.example"]
        );
        let twice = parse_launch_file(
            "schema_version: 1\nimages:\n  lookaside:\n    reg.example: https://a.example\n    \"reg.example:443\": https://b.example\n",
        );
        assert!(reason(twice).contains("twice"));
    }

    #[test]
    fn landlock_defaults_to_required() {
        assert_eq!(LaunchFile::default().landlock, LandlockMode::Required);
        for text in ["schema_version: 1\n", "schema_version: 1\nruntime: {}\n"] {
            assert_eq!(
                parse_launch_file(text).unwrap().landlock,
                LandlockMode::Required
            );
        }
        for (value, want) in [
            ("required", LandlockMode::Required),
            ("recorded", LandlockMode::Recorded),
        ] {
            let text = format!("schema_version: 1\nruntime: {{ landlock: {value} }}\n");
            assert_eq!(parse_launch_file(&text).unwrap().landlock, want, "{value}");
        }
    }

    #[test]
    fn an_unknown_landlock_value_refuses() {
        for value in ["sentinel-811-off", "Required", "\"\"", "true", "[required]"] {
            let text = format!("schema_version: 1\nruntime: {{ landlock: {value} }}\n");
            let why = reason(parse_launch_file(&text));
            assert!(
                why.starts_with("'runtime.landlock' must be required or recorded"),
                "{value}: {why}"
            );
        }
    }

    #[test]
    fn the_mode_is_rootless_by_default_and_rootful_is_named() {
        assert_eq!(LaunchFile::default().mode, RuntimeMode::Rootless);
        for text in ["schema_version: 1\n", "schema_version: 1\nruntime: {}\n"] {
            assert_eq!(parse_launch_file(text).unwrap().mode, RuntimeMode::Rootless);
        }
        for (value, want) in [
            ("rootless", RuntimeMode::Rootless),
            ("rootful", RuntimeMode::Rootful),
        ] {
            let text = format!("schema_version: 1\nruntime: {{ mode: {value} }}\n");
            assert_eq!(parse_launch_file(&text).unwrap().mode, want, "{value}");
        }
        for value in ["sentinel-845-mode", "Rootful", "true", "\"\"", "[rootful]"] {
            let text = format!("schema_version: 1\nruntime: {{ mode: {value} }}\n");
            assert_eq!(
                reason(parse_launch_file(&text)),
                "'runtime.mode' must be rootless or rootful",
                "{value}"
            );
        }
        assert_eq!(
            reason(parse_launch_file("schema_version: 1\nruntime: 1\n")),
            "'runtime' must be a mapping"
        );
    }

    #[test]
    fn rootful_acknowledged_is_an_unknown_key() {
        for value in ["true", "false"] {
            let text = format!("schema_version: 1\nruntime: {{ rootful_acknowledged: {value} }}\n");
            assert_eq!(
                parse_launch_file(&text).unwrap_err(),
                ConfigError::UnknownKey {
                    section: "launch.yaml/runtime".into(),
                    key: "rootful_acknowledged".into()
                },
                "{value}"
            );
        }
    }

    #[test]
    fn an_unknown_images_key_is_refused() {
        for (text, section, key) in [
            (
                "schema_version: 1\nimages: { signatures: true }\n",
                "launch.yaml/images",
                "signatures",
            ),
            (
                "schema_version: 1\nimages: { keys: [{ path: /k, format: gpg, id: x }] }\n",
                "launch.yaml/images/keys",
                "id",
            ),
            (
                "schema_version: 1\nruntime: { rootful: true }\n",
                "launch.yaml/runtime",
                "rootful",
            ),
        ] {
            assert_eq!(
                parse_launch_file(text).unwrap_err(),
                ConfigError::UnknownKey {
                    section: section.into(),
                    key: key.into()
                },
                "{text}"
            );
        }
        assert_eq!(
            reason(parse_launch_file("schema_version: 1\nimages: 3\n")),
            "'images' must be a mapping"
        );
    }

    #[test]
    fn a_root_owned_file_is_read_and_a_group_writable_one_is_refused_for_its_mode() {
        let p = fixture("mode", 0o640);
        if !is_root(&p) {
            let _ = std::fs::remove_file(&p);
            return;
        }
        std::fs::write(&p, "schema_version: 1\nswap: { allow_unencrypted: true }\n").unwrap();
        assert!(load_launch_file(&p).unwrap().allow_unencrypted_swap);
        for mode in [0o660, 0o606, 0o666] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let refused = load_launch_file(&p);
            assert!(
                matches!(&refused, Err(ConfigError::InsecurePermissions { .. })),
                "{mode:o}: {refused:?}"
            );
        }
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_file_not_owned_by_root_is_refused_for_its_owner() {
        let p = fixture("owner", 0o640);
        crate::tests::test_owner::hand_to_nobody_when_root(&[&p]);
        let refused = load_launch_file(&p);
        let _ = std::fs::remove_file(&p);
        assert!(
            matches!(&refused, Err(ConfigError::Io(m)) if m.contains("require 0")),
            "{refused:?}"
        );
    }
}
