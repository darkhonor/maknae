//! The start-up rules over the host's container runtime and the site's image checks (#807).
use maknae_config::{KeyFormat, LaunchFile, SiteKey};
use maknae_io::{AnchorRequired, StrategyPref, TargetRequired};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub type Version = (u32, u32, u32);

pub const TESTED_FROM: Version = (5, 8, 0);
pub const TESTED_BELOW: Version = (5, 9, 0);
pub const COSIGN_MAJOR: u32 = 3;
pub const REGISTRY_DROP_INS: &str = "/etc/containers/registries.conf.d";
const MAX_KEY_BYTES: u64 = 1 << 20;
const PEM_PUBLIC: &[u8] = b"-----BEGIN PUBLIC KEY-----";
const PEM_BEGIN: &[u8] = b"-----BEGIN";
const PGP_PUBLIC: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----";
const PRIVATE: &[u8] = b"PRIVATE KEY";
const PGP_PUBLIC_KEY_TAG: u8 = 6;
const PGP_SECRET_KEY_TAG: u8 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeFacts {
    pub version: Version,
    pub rootless: bool,
    pub euid: u32,
    pub cgroup_v2: bool,
    pub cosign: Option<Version>,
    pub registry_drop_ins: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    UntestedRuntime(Version),
    Rootful,
    CheckOff(&'static str),
    SwapOverride,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeRefusal {
    NoRuntime,
    RuntimeTooOld(Version),
    Rootful,
    CgroupV1,
    RegistryDropIns(PathBuf),
    NoCosign(Option<Version>),
    KeyFile(PathBuf, String),
    Probe(String),
}

fn dotted((a, b, c): Version) -> String {
    format!("{a}.{b}.{c}")
}

impl std::fmt::Display for Warning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Warning::UntestedRuntime(v) => write!(
                f,
                "Podman {} is newer than the tested range ({} up to {}); launches run but are untested",
                dotted(*v),
                dotted(TESTED_FROM),
                dotted(TESTED_BELOW)
            ),
            Warning::Rootful => write!(
                f,
                "Podman runs rootful; launch.yaml runtime.rootful_acknowledged admits it"
            ),
            Warning::CheckOff(check) => write!(
                f,
                "the image {check} check is off in launch.yaml images.{check}; images run unchecked"
            ),
            Warning::SwapOverride => write!(
                f,
                "launch.yaml swap.allow_unencrypted is set; a placed credential may reach unencrypted swap"
            ),
        }
    }
}

impl std::fmt::Display for RuntimeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeRefusal::NoRuntime => write!(
                f,
                "/usr/bin/podman is not installed; install rootless Podman; Docker and containerd are not supported"
            ),
            RuntimeRefusal::RuntimeTooOld(v) => write!(
                f,
                "Podman {} is older than {}; install Podman {}",
                dotted(*v),
                dotted(TESTED_FROM),
                dotted(TESTED_FROM)
            ),
            RuntimeRefusal::Rootful => write!(
                f,
                "Podman runs rootful or the helper runs as root; run the helper as its own uid with rootless Podman, or set runtime.rootful_acknowledged in /etc/maknae/launch.yaml"
            ),
            RuntimeRefusal::CgroupV1 => write!(
                f,
                "the host uses cgroup v1; boot it with the unified cgroup v2 hierarchy"
            ),
            RuntimeRefusal::RegistryDropIns(dir) => write!(
                f,
                "{} holds registry drop-ins, which Podman reads beside the helper's own registries.conf and which can change where an image is pulled from; move every file out of it",
                dir.display()
            ),
            RuntimeRefusal::NoCosign(None) => write!(
                f,
                "the SBOM check is on but /usr/bin/cosign is not installed; install cosign {COSIGN_MAJOR}, or set images.sbom: false in /etc/maknae/launch.yaml"
            ),
            RuntimeRefusal::NoCosign(Some(v)) => write!(
                f,
                "the SBOM check needs cosign {COSIGN_MAJOR} but /usr/bin/cosign is {}; install cosign {COSIGN_MAJOR}, or set images.sbom: false in /etc/maknae/launch.yaml",
                dotted(*v)
            ),
            RuntimeRefusal::KeyFile(path, why) => write!(
                f,
                "the image key {} cannot be used ({why}); it must be a public key in a root-owned file and directory that no group or other user can write",
                path.display()
            ),
            RuntimeRefusal::Probe(why) => {
                write!(f, "the container runtime could not be probed: {why}")
            }
        }
    }
}

pub fn check(facts: &RuntimeFacts, site: &LaunchFile) -> Result<Vec<Warning>, RuntimeRefusal> {
    let mut warnings = Vec::new();
    if facts.version < TESTED_FROM {
        return Err(RuntimeRefusal::RuntimeTooOld(facts.version));
    }
    if facts.version >= TESTED_BELOW {
        warnings.push(Warning::UntestedRuntime(facts.version));
    }
    if !facts.rootless || facts.euid == 0 {
        if !site.rootful_acknowledged {
            return Err(RuntimeRefusal::Rootful);
        }
        warnings.push(Warning::Rootful);
    }
    if !facts.cgroup_v2 {
        return Err(RuntimeRefusal::CgroupV1);
    }
    if facts.registry_drop_ins {
        return Err(RuntimeRefusal::RegistryDropIns(PathBuf::from(
            REGISTRY_DROP_INS,
        )));
    }
    if site.images.sbom
        && facts
            .cosign
            .is_none_or(|(major, _, _)| major != COSIGN_MAJOR)
    {
        return Err(RuntimeRefusal::NoCosign(facts.cosign));
    }
    for (on, name) in [
        (site.images.signature, "signature"),
        (site.images.sbom, "sbom"),
    ] {
        if !on {
            warnings.push(Warning::CheckOff(name));
        }
    }
    if site.allow_unencrypted_swap {
        warnings.push(Warning::SwapOverride);
    }
    Ok(warnings)
}

pub fn parse_version(text: &str) -> Option<Version> {
    let text = text.trim();
    let text = text.strip_prefix('v').unwrap_or(text);
    let core = text.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| {
        p.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| p.parse().ok())
            .flatten()
    });
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

fn json(stdout: &[u8]) -> Option<Value> {
    serde_json::from_slice(stdout).ok()
}

/// `podman version --format json`.
pub fn podman_version(stdout: &[u8]) -> Option<Version> {
    parse_version(json(stdout)?.get("Client")?.get("Version")?.as_str()?)
}

/// `podman info --format json`: whether it runs rootless, and whether the host is cgroup v2.
pub fn podman_info(stdout: &[u8]) -> Option<(bool, bool)> {
    let doc = json(stdout)?;
    let host = doc.get("host")?;
    let rootless = host.get("security")?.get("rootless")?.as_bool()?;
    let cgroup_v2 = host.get("cgroupVersion")?.as_str()? == "v2";
    Some((rootless, cgroup_v2))
}

/// `cosign version --json`.
pub fn cosign_version(stdout: &[u8]) -> Option<Version> {
    parse_version(json(stdout)?.get("gitVersion")?.as_str()?)
}

/// Whether `dir` holds any entry; a directory that does not exist holds none.
pub fn has_drop_ins(dir: &Path) -> Result<bool, maknae_io::IoError> {
    let anchor = match maknae_io::open_anchor(dir, AnchorRequired::OS_DAC, StrategyPref::Auto) {
        Err(maknae_io::IoError::Io {
            kind: maknae_io::IoKind::NotFound,
            ..
        }) => return Ok(false),
        r => r?,
    };
    let entries = anchor.enumerate(Path::new(""), None)?.value;
    Ok(entries.iter().any(|e| e.name != "." && e.name != ".."))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A shallow check that `bytes` is the public key `format` names and holds no private key.
pub fn key_format(format: KeyFormat, bytes: &[u8]) -> Result<(), &'static str> {
    let text = bytes.trim_ascii_start();
    match format {
        KeyFormat::Cosign => {
            if contains(bytes, PRIVATE) {
                Err("it holds a private key")
            } else if text.starts_with(PEM_PUBLIC) {
                Ok(())
            } else {
                Err("a cosign key must be a PEM public key")
            }
        }
        KeyFormat::Gpg if text.starts_with(PEM_BEGIN) => {
            if contains(bytes, PRIVATE) {
                Err("it holds a private key")
            } else if text.starts_with(PGP_PUBLIC) {
                Ok(())
            } else {
                Err("a gpg key must be an armored or binary public keyring")
            }
        }
        KeyFormat::Gpg => match bytes.first().copied().map(packet_tag) {
            Some(Some(PGP_PUBLIC_KEY_TAG)) => Ok(()),
            Some(Some(PGP_SECRET_KEY_TAG)) => Err("it holds a private key"),
            _ => Err("a gpg key must be an armored or binary public keyring"),
        },
    }
}

fn packet_tag(first: u8) -> Option<u8> {
    match (first & 0x80 != 0, first & 0x40 != 0) {
        (false, _) => None,
        (true, true) => Some(first & 0x3f),
        (true, false) => Some((first >> 2) & 0x0f),
    }
}

/// Each site key must be a public key of its format, in a file and directory `owner` owns
/// that no group or other user can write.
pub fn site_keys(keys: &[SiteKey], owner: u32) -> Result<(), RuntimeRefusal> {
    for key in keys {
        key_file(key, owner).map_err(|why| RuntimeRefusal::KeyFile(key.path.clone(), why))?;
    }
    Ok(())
}

fn key_file(key: &SiteKey, owner: u32) -> Result<(), String> {
    let (Some(dir), Some(name)) = (key.path.parent(), key.path.file_name()) else {
        return Err("it is not a file path".into());
    };
    let writable_only_by_owner = AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
    };
    let anchor = maknae_io::open_anchor_resolved(dir, writable_only_by_owner, StrategyPref::Auto)
        .map_err(|e| e.to_string())?;
    let bytes = anchor
        .read(
            Path::new(name),
            None,
            TargetRequired {
                owner: Some(owner),
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: Some(MAX_KEY_BYTES),
            },
        )
        .map_err(|e| e.to_string())?
        .value;
    key_format(key.format, &bytes).map_err(str::to_owned)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_config::ImageChecks;
    use std::os::unix::fs::PermissionsExt;

    fn facts() -> RuntimeFacts {
        RuntimeFacts {
            version: (5, 8, 2),
            rootless: true,
            euid: 1001,
            cgroup_v2: true,
            cosign: Some((3, 1, 6)),
            registry_drop_ins: false,
        }
    }

    fn site() -> LaunchFile {
        LaunchFile {
            allow_unencrypted_swap: false,
            images: ImageChecks::default(),
            rootful_acknowledged: false,
        }
    }

    fn with(f: impl FnOnce(&mut RuntimeFacts)) -> RuntimeFacts {
        let mut out = facts();
        f(&mut out);
        out
    }

    #[test]
    fn the_tested_range_is_pinned() {
        assert_eq!(TESTED_FROM, (5, 8, 0));
        assert_eq!(TESTED_BELOW, (5, 9, 0));
        assert_eq!(COSIGN_MAJOR, 3);
        assert_eq!(REGISTRY_DROP_INS, "/etc/containers/registries.conf.d");
        assert_eq!(check(&facts(), &site()), Ok(vec![]));
        for v in [(5, 8, 0), (5, 8, 99)] {
            assert_eq!(
                check(&with(|f| f.version = v), &site()),
                Ok(vec![]),
                "{v:?}"
            );
        }
    }

    #[test]
    fn an_old_podman_is_refused() {
        for v in [(5, 7, 99), (4, 9, 4), (0, 0, 0)] {
            let got = check(&with(|f| f.version = v), &site());
            assert_eq!(got, Err(RuntimeRefusal::RuntimeTooOld(v)), "{v:?}");
        }
        let said = RuntimeRefusal::RuntimeTooOld((5, 7, 1)).to_string();
        assert_eq!(
            said,
            "Podman 5.7.1 is older than 5.8.0; install Podman 5.8.0"
        );
    }

    #[test]
    fn a_newer_podman_starts_with_a_warning() {
        for v in [(5, 9, 0), (6, 0, 0)] {
            let got = check(&with(|f| f.version = v), &site());
            assert_eq!(got, Ok(vec![Warning::UntestedRuntime(v)]), "{v:?}");
        }
        assert!(Warning::UntestedRuntime((5, 9, 1))
            .to_string()
            .starts_with("Podman 5.9.1 is newer than the tested range (5.8.0 up to 5.9.0)"));
    }

    #[test]
    fn rootful_is_refused_unless_acknowledged() {
        for rootful in [with(|f| f.rootless = false), with(|f| f.euid = 0)] {
            assert_eq!(check(&rootful, &site()), Err(RuntimeRefusal::Rootful));
        }
        assert!(RuntimeRefusal::Rootful
            .to_string()
            .contains("runtime.rootful_acknowledged"));
    }

    #[test]
    fn an_acknowledged_rootful_runtime_warns() {
        let acknowledged = LaunchFile {
            rootful_acknowledged: true,
            ..site()
        };
        for rootful in [with(|f| f.rootless = false), with(|f| f.euid = 0)] {
            assert_eq!(check(&rootful, &acknowledged), Ok(vec![Warning::Rootful]));
        }
        assert_eq!(check(&facts(), &acknowledged), Ok(vec![]));
        assert!(Warning::Rootful.to_string().contains("rootful"));
    }

    #[test]
    fn cgroup_v1_is_refused() {
        let got = check(&with(|f| f.cgroup_v2 = false), &site());
        assert_eq!(got, Err(RuntimeRefusal::CgroupV1));
        assert!(RuntimeRefusal::CgroupV1.to_string().contains("cgroup v2"));
    }

    #[test]
    fn a_registry_drop_in_is_refused() {
        let got = check(&with(|f| f.registry_drop_ins = true), &site());
        assert_eq!(
            got,
            Err(RuntimeRefusal::RegistryDropIns(REGISTRY_DROP_INS.into()))
        );
        let said = got.unwrap_err().to_string();
        assert!(said.starts_with("/etc/containers/registries.conf.d holds registry drop-ins"));
        assert!(said.contains("move every file out of it"), "{said}");

        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        assert!(!has_drop_ins(&dir.join("absent")).unwrap());
        assert!(!has_drop_ins(&dir).unwrap());
        std::fs::write(dir.join("000-shortnames.conf"), "[aliases]\n").unwrap();
        assert!(has_drop_ins(&dir).unwrap());
        std::fs::write(dir.join("plain"), "").unwrap();
        assert!(has_drop_ins(&dir.join("plain")).is_err());
    }

    #[test]
    fn the_sbom_check_without_cosign_is_refused() {
        for (cosign, refused) in [
            (None, true),
            (Some((2, 6, 0)), true),
            (Some((4, 0, 0)), true),
            (Some((3, 0, 0)), false),
        ] {
            let got = check(&with(|f| f.cosign = cosign), &site());
            let want = match refused {
                true => Err(RuntimeRefusal::NoCosign(cosign)),
                false => Ok(vec![]),
            };
            assert_eq!(got, want, "{cosign:?}");
        }
        let no_sbom = LaunchFile {
            images: ImageChecks {
                sbom: false,
                ..ImageChecks::default()
            },
            ..site()
        };
        let got = check(&with(|f| f.cosign = None), &no_sbom);
        assert_eq!(got, Ok(vec![Warning::CheckOff("sbom")]));
        assert!(RuntimeRefusal::NoCosign(None)
            .to_string()
            .contains("/usr/bin/cosign is not installed; install cosign 3"));
        assert!(RuntimeRefusal::NoCosign(Some((2, 1, 0)))
            .to_string()
            .contains("/usr/bin/cosign is 2.1.0"));
    }

    #[test]
    fn turning_off_a_check_warns_at_every_start() {
        let all_off = LaunchFile {
            allow_unencrypted_swap: true,
            images: ImageChecks {
                signature: false,
                sbom: false,
                ..ImageChecks::default()
            },
            rootful_acknowledged: false,
        };
        let want = vec![
            Warning::CheckOff("signature"),
            Warning::CheckOff("sbom"),
            Warning::SwapOverride,
        ];
        for _ in 0..2 {
            assert_eq!(check(&facts(), &all_off), Ok(want.clone()));
        }
        let signature_off = LaunchFile {
            images: ImageChecks {
                signature: false,
                ..ImageChecks::default()
            },
            ..site()
        };
        assert_eq!(
            check(&facts(), &signature_off),
            Ok(vec![Warning::CheckOff("signature")])
        );
        assert_eq!(
            Warning::CheckOff("sbom").to_string(),
            "the image sbom check is off in launch.yaml images.sbom; images run unchecked"
        );
        assert!(Warning::SwapOverride
            .to_string()
            .contains("swap.allow_unencrypted"));
    }

    #[test]
    fn each_refusal_names_its_fix() {
        assert_eq!(
            RuntimeRefusal::NoRuntime.to_string(),
            "/usr/bin/podman is not installed; install rootless Podman; Docker and containerd are not supported"
        );
        assert_eq!(
            RuntimeRefusal::Probe("sentinel-807".into()).to_string(),
            "the container runtime could not be probed: sentinel-807"
        );
    }

    #[test]
    fn versions_parse_strictly() {
        for (text, want) in [
            ("5.8.2", Some((5, 8, 2))),
            ("v3.1.6", Some((3, 1, 6))),
            (" 5.9.0-rc1\n", Some((5, 9, 0))),
            ("5.8.2+dev", Some((5, 8, 2))),
            ("5.8", None),
            ("5.8.2.1", None),
            ("5.x.2", None),
            ("5.+8.2", None),
            ("", None),
            ("vv5.8.2", None),
        ] {
            assert_eq!(parse_version(text), want, "{text:?}");
        }
    }

    #[test]
    fn the_runtime_reports_are_read_from_their_json() {
        let version = br#"{"Client":{"APIVersion":"5.8.2","Version":"5.8.2"}}"#;
        assert_eq!(podman_version(version), Some((5, 8, 2)));
        for bad in [&b"{}"[..], br#"{"Client":{"Version":7}}"#, b"not json"] {
            assert_eq!(podman_version(bad), None);
        }
        let info = |rootless: &str, cgroup: &str| {
            format!(
                r#"{{"host":{{"cgroupVersion":{cgroup},"security":{{"rootless":{rootless}}}}}}}"#
            )
        };
        assert_eq!(
            podman_info(info("true", "\"v2\"").as_bytes()),
            Some((true, true))
        );
        assert_eq!(
            podman_info(info("false", "\"v1\"").as_bytes()),
            Some((false, false))
        );
        for bad in [
            info("\"true\"", "\"v2\""),
            info("true", "2"),
            r#"{"host":{"cgroupVersion":"v2"}}"#.into(),
            r#"{"host":{"security":{"rootless":true}}}"#.into(),
            "{}".into(),
        ] {
            assert_eq!(podman_info(bad.as_bytes()), None, "{bad}");
        }
        let cosign = br#"{"gitVersion":"v3.1.6","gitCommit":"x"}"#;
        assert_eq!(cosign_version(cosign), Some((3, 1, 6)));
        assert_eq!(cosign_version(br#"{"gitVersion":"devel"}"#), None);
        assert_eq!(cosign_version(b"{}"), None);
    }

    const COSIGN_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n";
    const PGP_PUB: &str =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQIN\n-----END PGP PUBLIC KEY BLOCK-----\n";

    #[test]
    fn a_key_must_be_the_public_key_its_format_names() {
        let ok = [
            (KeyFormat::Cosign, COSIGN_PUB.as_bytes().to_vec()),
            (KeyFormat::Cosign, format!("\n {COSIGN_PUB}").into_bytes()),
            (KeyFormat::Gpg, PGP_PUB.as_bytes().to_vec()),
            (KeyFormat::Gpg, vec![0x99, 0x01, 0x0d]),
            (KeyFormat::Gpg, vec![0xc6, 0x01]),
        ];
        for (format, bytes) in ok {
            assert_eq!(key_format(format, &bytes), Ok(()), "{format:?} {bytes:?}");
        }
        let private = "it holds a private key";
        let not_cosign = "a cosign key must be a PEM public key";
        let not_gpg = "a gpg key must be an armored or binary public keyring";
        let refused: [(KeyFormat, Vec<u8>, &str); 11] = [
            (
                KeyFormat::Cosign,
                b"-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\n".to_vec(),
                private,
            ),
            (
                KeyFormat::Cosign,
                format!("{COSIGN_PUB}-----BEGIN EC PRIVATE KEY-----\n").into_bytes(),
                private,
            ),
            (KeyFormat::Cosign, PGP_PUB.as_bytes().to_vec(), not_cosign),
            (KeyFormat::Cosign, Vec::new(), not_cosign),
            (
                KeyFormat::Gpg,
                b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n".to_vec(),
                private,
            ),
            (KeyFormat::Gpg, COSIGN_PUB.as_bytes().to_vec(), not_gpg),
            (KeyFormat::Gpg, vec![0x95, 0x01], private),
            (KeyFormat::Gpg, vec![0xc5, 0x01], private),
            (KeyFormat::Gpg, vec![0x89, 0x01], not_gpg),
            (KeyFormat::Gpg, vec![0x19, 0x01], not_gpg),
            (KeyFormat::Gpg, Vec::new(), not_gpg),
        ];
        for (format, bytes, why) in refused {
            assert_eq!(key_format(format, &bytes), Err(why), "{format:?} {bytes:?}");
        }
    }

    fn key_in(dir: &Path, name: &str, body: &str, mode: u32) -> SiteKey {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        SiteKey {
            path,
            format: KeyFormat::Cosign,
        }
    }

    #[test]
    fn a_writable_site_key_is_refused() {
        let me = maknae_io::effective_uid();
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let good = key_in(&dir, "good.pub", COSIGN_PUB, 0o644);
        assert_eq!(site_keys(std::slice::from_ref(&good), me), Ok(()));
        assert_eq!(site_keys(&[], me), Ok(()));

        let refused =
            |key: &SiteKey, owner: u32| match site_keys(&[good.clone(), key.clone()], owner) {
                Err(RuntimeRefusal::KeyFile(path, why)) => {
                    assert_eq!(path, key.path);
                    why
                }
                other => panic!("{other:?}"),
            };
        for mode in [0o664, 0o646, 0o666] {
            let key = key_in(&dir, &format!("w{mode:o}.pub"), COSIGN_PUB, mode);
            let why = refused(&key, me);
            assert!(why.starts_with("insecure permissions"), "{why}");
        }
        assert!(site_keys(std::slice::from_ref(&good), me.wrapping_add(1)).is_err());
        let private = key_in(&dir, "private.key", "-----BEGIN PRIVATE KEY-----\n", 0o600);
        assert_eq!(refused(&private, me), "it holds a private key");
        let missing = SiteKey {
            path: dir.join("missing.pub"),
            format: KeyFormat::Cosign,
        };
        refused(&missing, me);
        let not_a_file = SiteKey {
            path: PathBuf::from("/"),
            format: KeyFormat::Cosign,
        };
        assert_eq!(refused(&not_a_file, me), "it is not a file path");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        refused(&good, me);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let said =
            RuntimeRefusal::KeyFile("/etc/maknae/k.pub".into(), "sentinel-807".into()).to_string();
        assert!(
            said.starts_with("the image key /etc/maknae/k.pub cannot be used (sentinel-807)"),
            "{said}"
        );
    }
}
