//! The start-up rules over the host's container runtime and the site's image checks (#807).
use maknae_config::{ImageChecks, KeyFormat, LaunchFile, RuntimePaths, SiteKey, ToolVerify};
use maknae_io::{AnchorRequired, IoError, IoKind, Kind, StrategyPref, TargetRequired, Zeroizing};
use maknae_proto::{WireAttr, WireObligation};
pub use maknae_security::tool_launch::{
    IMAGE_VERIFY_SBOM as VERIFY_SBOM, IMAGE_VERIFY_SIGNATURE as VERIFY_SIGNATURE,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub type Version = (u32, u32, u32);

pub const TESTED_FROM: Version = (5, 4, 0);
pub const COSIGN_FROM: Version = (2, 5, 0);
pub const COSIGN_MAJORS: [u32; 2] = [2, 3];
pub const SITE_FILE: &str = "/etc/maknae-launch/launch.yaml";
pub const REGISTRY_DROP_INS: &str = "/etc/containers/registries.conf.d";
pub const SITE_KEYS_FROM: &str = "/";
pub const USER_NAMESPACES: &str = "/proc/sys/user/max_user_namespaces";
const MAX_USER_NAMESPACES_BYTES: usize = 64;
const MAX_KEY_BYTES: u64 = 1 << 20;
const MAX_DROP_IN_BYTES: u64 = 1 << 20;
const DROP_IN_SUFFIX: &[u8] = b".conf";
const ALIASES: &str = "aliases";
const PEM_PUBLIC: &[u8] = b"-----BEGIN PUBLIC KEY-----";
const PEM_BEGIN: &[u8] = b"-----BEGIN";
const PGP_PUBLIC: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----";
const PGP_PUBLIC_END: &[u8] = b"-----END PGP PUBLIC KEY BLOCK-----";
const ARMOR_DASHES: &[u8] = b"-----";
const PRIVATE: &[u8] = b"PRIVATE KEY";
const PGP_PUBLIC_KEY_TAG: u8 = 6;
const PGP_SECRET_KEY_TAGS: [u8; 2] = [5, 7];
const PGP_KEYRING_TAGS: [u8; 6] = [6, 13, 2, 14, 17, 12];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeFacts {
    pub version: Version,
    pub prerelease: bool,
    pub rootless: bool,
    pub euid: u32,
    pub cgroup_v2: bool,
    pub subordinate_ids: bool,
    pub confinement: Confinement,
    pub cosign: CosignFound,
    pub registry_drop_in: Option<(PathBuf, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CosignFound {
    Absent,
    Unreadable,
    Version(Version),
}

/// What `podman info` says confines a container: an absent field reads as off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Confinement {
    /// Seccomp is enabled and its profile is not `unconfined`.
    pub seccomp: bool,
    pub selinux: bool,
    pub apparmor: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PodmanInfo {
    pub rootless: bool,
    pub cgroup_v2: bool,
    pub subordinate_ids: bool,
    pub confinement: Confinement,
}

#[derive(Clone, Copy, Debug)]
pub struct DropIns<'a> {
    pub dir: &'a Path,
    pub owner: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    Rootful,
    CheckOff(&'static str),
    SwapOverride,
    InsecureRegistry(String),
    CosignUnreadable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeRefusal {
    NoRuntime,
    RuntimeTooOld(Version, bool),
    HelperIsRoot,
    RunnerNotRoot,
    Unconfined,
    NoMac,
    NoUserNamespaces,
    RunnerSocket(PathBuf, String),
    NoSubordinateIds,
    NoCatatonit,
    CgroupV1,
    RegistryDropIns(PathBuf, String),
    NoCosign(Option<Version>),
    KeyFile(PathBuf, String),
    RuntimePath(PathBuf, String),
    Catatonit(PathBuf, String),
    Probe(String),
}

fn dotted((a, b, c): Version) -> String {
    format!("{a}.{b}.{c}")
}

fn named(v: Version, prerelease: bool) -> String {
    match prerelease {
        true => format!("{} (a pre-release)", dotted(v)),
        false => dotted(v),
    }
}

impl std::fmt::Display for Warning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Warning::Rootful => write!(
                f,
                "runtime.mode is rootful: tool containers are started by maknae-tool-run as root, each as the caller's uid"
            ),
            Warning::CheckOff(check) => write!(
                f,
                "the image {check} check is off in {SITE_FILE} images.{check}; images run unchecked"
            ),
            Warning::SwapOverride => write!(
                f,
                "{SITE_FILE} swap.allow_unencrypted is set; a placed credential may reach unencrypted swap"
            ),
            Warning::InsecureRegistry(entry) => write!(
                f,
                "{SITE_FILE} registries: {entry} is pulled from without TLS verification"
            ),
            Warning::CosignUnreadable => write!(
                f,
                "/usr/bin/cosign does not report a release version (a development build reports devel), so the SBOM check runs with a cosign of unknown version; install a released cosign {} or later",
                dotted(COSIGN_FROM)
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
            RuntimeRefusal::RuntimeTooOld(v, pre) => write!(
                f,
                "Podman {} is older than {}; install Podman {}",
                named(*v, *pre),
                dotted(TESTED_FROM),
                dotted(TESTED_FROM)
            ),
            RuntimeRefusal::HelperIsRoot => write!(
                f,
                "the helper runs as root or its Podman reports rootful; run the helper as its own uid, and to run tools under rootful Podman set runtime.mode: rootful in {SITE_FILE}"
            ),
            RuntimeRefusal::RunnerNotRoot => write!(
                f,
                "maknae-tool-run runs as root with rootful Podman; start it as maknae-tool-run.service or maknae-tool-run-agent.service"
            ),
            RuntimeRefusal::NoUserNamespaces => write!(
                f,
                "user.max_user_namespaces is 0 on this host, so rootless Podman cannot run; set runtime.mode: rootful in {SITE_FILE}"
            ),
            RuntimeRefusal::RunnerSocket(path, why) => write!(
                f,
                "runtime.mode is rootful in {SITE_FILE}, but the runner socket {} cannot be used ({why}); enable maknae-tool-run.socket for people and maknae-tool-run-agent.socket for agents",
                path.display()
            ),
            RuntimeRefusal::NoSubordinateIds => write!(
                f,
                "rootless Podman maps no subordinate ids for this uid; give it ranges in /etc/subuid and /etc/subgid, and install newuidmap and newgidmap"
            ),
            RuntimeRefusal::NoCatatonit => write!(
                f,
                "rootless Podman's pause process needs catatonit at /usr/libexec/podman/catatonit or /usr/bin/catatonit, and without it a launch's pause process cannot be ended; install catatonit"
            ),
            RuntimeRefusal::Unconfined => write!(
                f,
                "Podman runs containers without seccomp, or with its profile unconfined; enable seccomp and remove seccomp_profile=\"unconfined\" from containers.conf"
            ),
            RuntimeRefusal::NoMac => write!(
                f,
                "Podman reports neither SELinux nor AppArmor enabled; the rootful runner launches tools only under one of them"
            ),
            RuntimeRefusal::CgroupV1 => write!(
                f,
                "the host uses cgroup v1; boot it with the unified cgroup v2 hierarchy"
            ),
            RuntimeRefusal::RegistryDropIns(file, why) => write!(
                f,
                "the registry drop-in {} cannot be admitted ({why}); Podman reads it beside the helper's own registries.conf, so it may hold only an [aliases] table, in a root-owned file and directory no group or other user can write; move it out of {REGISTRY_DROP_INS} or reduce it to [aliases]",
                file.display()
            ),
            RuntimeRefusal::NoCosign(None) => write!(
                f,
                "the SBOM check is on but /usr/bin/cosign is not installed; install {}, or set images.sbom: false in {SITE_FILE}",
                cosign_wanted()
            ),
            RuntimeRefusal::NoCosign(Some(v)) => write!(
                f,
                "the SBOM check, which images.sbom or a cosign key in images.keys turns on, needs {} but /usr/bin/cosign is {}; install it, or set images.sbom: false and list no cosign key in images.keys in {SITE_FILE}",
                cosign_wanted(),
                dotted(*v)
            ),
            RuntimeRefusal::KeyFile(path, why) => write!(
                f,
                "the image key {} cannot be used ({why}); it must be a public key in a root-owned file and directory that no group or other user can write",
                path.display()
            ),
            RuntimeRefusal::RuntimePath(path, why) => write!(
                f,
                "the runtime path {} cannot be trusted ({why}); Podman runs the program, or searches the directory, at that path, so it, each link on the way to it and every directory above them must be root-owned and writable by no group or other user; fix its owner or mode, or name another in the runtime section of {SITE_FILE}",
                path.display()
            ),
            RuntimeRefusal::Catatonit(path, why) => write!(
                f,
                "the catatonit Podman runs, {}, cannot be trusted ({why}); it, each link on the way to it and every directory above them must be root-owned and writable by no group or other user; fix its owner or mode, or reinstall catatonit",
                path.display()
            ),
            RuntimeRefusal::Probe(why) => {
                write!(f, "the container runtime could not be probed: {why}")
            }
        }
    }
}

pub const CATATONIT: [&str; 2] = ["/usr/libexec/podman/catatonit", "/usr/bin/catatonit"];

fn cosign_wanted() -> String {
    format!(
        "cosign {} or later in major {} or {}",
        dotted(COSIGN_FROM),
        COSIGN_MAJORS[0],
        COSIGN_MAJORS[1]
    )
}

fn trusted(path: &Path, owner: u32, from: &Path, kind: Kind) -> Result<PathBuf, String> {
    maknae_io::root_owned_target_from(from, path, owner, kind).map_err(|e| e.to_string())
}

/// Podman execs the first of `CATATONIT` that exists; without one its pause process is named
/// `podman pause`, which `end_named` would never end.
pub fn pause_binary(
    rootless: bool,
    paths: &[PathBuf],
    owner: u32,
    from: &Path,
) -> Result<(), RuntimeRefusal> {
    if !rootless {
        return Ok(());
    }
    for path in paths {
        match maknae_io::presence(path) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(e) => return Err(RuntimeRefusal::Catatonit(path.clone(), e.to_string())),
        }
        let target = trusted(path, owner, from, Kind::File)
            .map_err(|why| RuntimeRefusal::Catatonit(path.clone(), why))?;
        return match maknae_io::program::executable(&target) {
            true => Ok(()),
            false => Err(RuntimeRefusal::NoCatatonit),
        };
    }
    Err(RuntimeRefusal::NoCatatonit)
}

pub fn runtime_paths(paths: &RuntimePaths, owner: u32, from: &Path) -> Result<(), RuntimeRefusal> {
    for (path, kind) in [
        (&paths.oci_runtime_path, Kind::File),
        (&paths.conmon, Kind::File),
        (&paths.helper_binaries, Kind::Dir),
    ] {
        trusted(path, owner, from, kind)
            .map_err(|why| RuntimeRefusal::RuntimePath(path.clone(), why))?;
    }
    Ok(())
}

/// A kernel built without user namespaces has no `max_user_namespaces`.
pub fn user_namespaces(path: &Path) -> Result<(), RuntimeRefusal> {
    let probe = |why: String| RuntimeRefusal::Probe(format!("{}: {why}", path.display()));
    let raw = match maknae_io::read_kernel_attribute(
        path,
        TargetRequired::OS_DAC_REGULAR,
        MAX_USER_NAMESPACES_BYTES,
    ) {
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => return Err(RuntimeRefusal::NoUserNamespaces),
        Err(e) => return Err(probe(e.to_string())),
        Ok(raw) => raw,
    };
    let limit = std::str::from_utf8(&raw)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .ok_or_else(|| probe("not a count".into()))?;
    match limit {
        0 => Err(RuntimeRefusal::NoUserNamespaces),
        _ => Ok(()),
    }
}

/// The entry itself must be a socket, in a directory `owner` owns and no group or other user
/// can write; a symlink to one is refused.
pub fn runner_socket(path: &Path, owner: u32) -> Result<(), RuntimeRefusal> {
    let refused = |why: String| RuntimeRefusal::RunnerSocket(path.to_path_buf(), why);
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refused("it is not a file path".into()));
    };
    let owned = AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
    };
    let anchor = maknae_io::open_anchor(dir, owned, StrategyPref::Auto)
        .map_err(|e| refused(e.to_string()))?;
    match anchor.entry_identity(name) {
        Ok(Some(entry)) if entry.socket => Ok(()),
        Ok(Some(_)) => Err(refused("it is not a socket".into())),
        Ok(None) => Err(refused("it does not exist".into())),
        Err(e) => Err(refused(e.to_string())),
    }
}

fn version_floor(facts: &RuntimeFacts) -> Result<(), RuntimeRefusal> {
    if facts.version < TESTED_FROM || (facts.prerelease && facts.version == TESTED_FROM) {
        return Err(RuntimeRefusal::RuntimeTooOld(
            facts.version,
            facts.prerelease,
        ));
    }
    Ok(())
}

pub fn check(facts: &RuntimeFacts, site: &LaunchFile) -> Result<Vec<Warning>, RuntimeRefusal> {
    version_floor(facts)?;
    if !facts.rootless || facts.euid == 0 {
        return Err(RuntimeRefusal::HelperIsRoot);
    }
    if !facts.subordinate_ids {
        return Err(RuntimeRefusal::NoSubordinateIds);
    }
    host_checks(facts, site)
}

/// The rootful runner's checks: the helper's, for a root process whose Podman is rootful.
pub fn check_rootful(
    facts: &RuntimeFacts,
    site: &LaunchFile,
) -> Result<Vec<Warning>, RuntimeRefusal> {
    version_floor(facts)?;
    if facts.rootless || facts.euid != 0 {
        return Err(RuntimeRefusal::RunnerNotRoot);
    }
    if !facts.confinement.seccomp {
        return Err(RuntimeRefusal::Unconfined);
    }
    if !(facts.confinement.selinux || facts.confinement.apparmor) {
        return Err(RuntimeRefusal::NoMac);
    }
    host_checks(facts, site)
}

fn host_checks(facts: &RuntimeFacts, site: &LaunchFile) -> Result<Vec<Warning>, RuntimeRefusal> {
    let mut warnings = Vec::new();
    if !facts.cgroup_v2 {
        return Err(RuntimeRefusal::CgroupV1);
    }
    if let Some((file, why)) = &facts.registry_drop_in {
        return Err(RuntimeRefusal::RegistryDropIns(file.clone(), why.clone()));
    }
    warnings.extend(cosign_check(&site.images, facts.cosign)?);
    warnings.extend(site_warnings(site));
    Ok(warnings)
}

/// The version and whether it is a pre-release (`-` after the core; `+` build metadata is not).
pub fn parse_version(text: &str) -> Option<(Version, bool)> {
    let text = text.trim();
    let text = text.strip_prefix('v').unwrap_or(text);
    let core = text.split(['-', '+']).next()?;
    let prerelease = match text[core.len()..].strip_prefix('-') {
        Some(rest) => rest
            .split('+')
            .next()
            .is_some_and(|p| !p.is_empty())
            .then_some(true)?,
        None => false,
    };
    let mut parts = core.split('.').map(|p| {
        p.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| p.parse().ok())
            .flatten()
    });
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some((version, prerelease))
}

fn json(stdout: &[u8]) -> Option<Value> {
    serde_json::from_slice(stdout).ok()
}

pub fn podman_version(stdout: &[u8]) -> Option<(Version, bool)> {
    parse_version(json(stdout)?.get("Client")?.get("Version")?.as_str()?)
}

pub fn cosign_gate(images: &ImageChecks, cosign: CosignFound) -> Result<(), RuntimeRefusal> {
    match cosign {
        CosignFound::Absent if images.sbom => Err(RuntimeRefusal::NoCosign(None)),
        CosignFound::Version(v)
            if cosign_probed(images) && (v < COSIGN_FROM || !COSIGN_MAJORS.contains(&v.0)) =>
        {
            Err(RuntimeRefusal::NoCosign(Some(v)))
        }
        _ => Ok(()),
    }
}

pub fn cosign_check(
    images: &ImageChecks,
    cosign: CosignFound,
) -> Result<Option<Warning>, RuntimeRefusal> {
    cosign_gate(images, cosign)?;
    Ok((cosign == CosignFound::Unreadable).then_some(Warning::CosignUnreadable))
}

/// The warnings `launch.yaml` alone gives, in either mode.
pub fn site_warnings(site: &LaunchFile) -> Vec<Warning> {
    let mut warnings: Vec<Warning> = [
        (site.images.signature, "signature"),
        (site.images.sbom, "sbom"),
    ]
    .into_iter()
    .filter(|(on, _)| !on)
    .map(|(_, name)| Warning::CheckOff(name))
    .collect();
    if site.allow_unencrypted_swap {
        warnings.push(Warning::SwapOverride);
    }
    warnings.extend(launch_warnings(site));
    warnings
}

pub fn launch_warnings(site: &LaunchFile) -> Vec<Warning> {
    site.registries
        .insecure_entries()
        .into_iter()
        .map(Warning::InsecureRegistry)
        .collect()
}

/// An entry's `image.verify.sbom: required` turns the SBOM check on for its launches, and it
/// passes only with a cosign key.
pub fn cosign_probed(images: &ImageChecks) -> bool {
    images.sbom || images.keys.iter().any(|k| k.format == KeyFormat::Cosign)
}

fn maps_more_than_one(map: Option<&Value>) -> bool {
    let sizes = map.and_then(Value::as_array).map(|entries| {
        entries
            .iter()
            .map(|e| e.get("size").and_then(Value::as_u64).unwrap_or(0))
            .fold(0u64, u64::saturating_add)
    });
    sizes.is_some_and(|ids| ids > 1)
}

pub fn podman_info(stdout: &[u8]) -> Option<PodmanInfo> {
    let doc = json(stdout)?;
    let host = doc.get("host")?;
    let mappings = host.get("idMappings");
    let security = host.get("security")?;
    let on = |key: &str| security.get(key).and_then(|v| v.as_bool()) == Some(true);
    let profile = security.get("seccompProfilePath").and_then(|v| v.as_str());
    Some(PodmanInfo {
        rootless: security.get("rootless")?.as_bool()?,
        confinement: Confinement {
            seccomp: on("seccompEnabled") && profile != Some("unconfined"),
            selinux: on("selinuxEnabled"),
            apparmor: on("apparmorEnabled"),
        },
        cgroup_v2: host.get("cgroupVersion")?.as_str()? == "v2",
        subordinate_ids: ["uidmap", "gidmap"]
            .iter()
            .all(|m| maps_more_than_one(mappings.and_then(|ids| ids.get(m)))),
    })
}

pub fn cosign_version(stdout: &[u8]) -> CosignFound {
    let version = || parse_version(json(stdout)?.get("gitVersion")?.as_str()?);
    match version() {
        Some((v, _)) => CosignFound::Version(v),
        None => CosignFound::Unreadable,
    }
}

/// The first registry drop-in Podman would read that is not an `[aliases]`-only file in a
/// directory and file `owner` owns and no group or other user can write, and why. An absent
/// directory holds none.
pub fn registry_drop_in(drop_ins: &DropIns) -> Option<(PathBuf, String)> {
    let owned = AnchorRequired {
        owner: Some(drop_ins.owner),
        mode_mask: Some(0o022),
    };
    let refused = |path: &Path, why: String| Some((path.to_path_buf(), why));
    let anchor = match maknae_io::open_anchor(drop_ins.dir, owned, StrategyPref::Auto) {
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => return None,
        Err(e) => return refused(drop_ins.dir, e.to_string()),
        Ok(anchor) => anchor,
    };
    let mut names: Vec<_> = match anchor.enumerate(Path::new(""), None) {
        Err(e) => return refused(drop_ins.dir, e.to_string()),
        Ok(listed) => listed
            .value
            .into_iter()
            .map(|e| e.name)
            .filter(|n| n.as_encoded_bytes().ends_with(DROP_IN_SUFFIX))
            .collect(),
    };
    names.sort();
    for name in names {
        let path = drop_ins.dir.join(&name);
        let read = anchor.read(
            Path::new(&name),
            None,
            TargetRequired {
                owner: Some(drop_ins.owner),
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: Some(MAX_DROP_IN_BYTES),
            },
        );
        let why = match read {
            Err(e) => e.to_string(),
            Ok(bytes) => match std::str::from_utf8(&bytes.value) {
                Err(_) => "it is not UTF-8".to_owned(),
                Ok(text) => match aliases_only(text) {
                    Ok(()) => continue,
                    Err(why) => why,
                },
            },
        };
        return refused(&path, why);
    }
    None
}

/// The subset of TOML an `[aliases]`-only drop-in is written in: comments, blank lines, the
/// `[aliases]` header and `"name" = "value"` pairs beneath it, with no control character but
/// tab, and CR only before LF. Anything else is refused.
pub fn aliases_only(text: &str) -> Result<(), String> {
    for (n, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!("line {} has a control character", n + 1));
        }
    }
    let mut in_aliases = false;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(array) = line.strip_prefix("[[") {
            let table = array.split("]]").next().unwrap_or_default().trim();
            return Err(format!("it has the table [[{table}]]"));
        }
        if let Some(header) = line.strip_prefix('[') {
            let (table, rest) = header
                .split_once(']')
                .ok_or_else(|| format!("line {} cannot be read", n + 1))?;
            let table = table.trim();
            if table != ALIASES || !trailing_comment(rest) {
                return Err(format!("it has the table [{table}]"));
            }
            in_aliases = true;
            continue;
        }
        let (key, rest) = toml_key(line).ok_or_else(|| format!("line {} cannot be read", n + 1))?;
        if !in_aliases {
            return Err(format!("it has the top-level key {key}"));
        }
        let value = rest
            .trim_start()
            .strip_prefix('=')
            .map(str::trim_start)
            .and_then(basic_string)
            .ok_or_else(|| format!("line {} cannot be read", n + 1))?;
        if !trailing_comment(value) {
            return Err(format!("line {} cannot be read", n + 1));
        }
    }
    Ok(())
}

fn trailing_comment(rest: &str) -> bool {
    let rest = rest.trim();
    rest.is_empty() || rest.starts_with('#')
}

fn toml_key(line: &str) -> Option<(&str, &str)> {
    if line.starts_with('"') {
        let rest = basic_string(line)?;
        return Some((&line[..line.len() - rest.len()], rest));
    }
    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(line.len());
    (end > 0).then(|| line.split_at(end))
}

/// The text after a `"…"` string with no escape, or `None`.
fn basic_string(text: &str) -> Option<&str> {
    let body = text.strip_prefix('"')?;
    let end = body.find('"')?;
    let inner = &body[..end];
    (!inner.contains('\\')).then(|| &body[end + 1..])
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn text_line(line: &[u8]) -> bool {
    line.iter()
        .all(|b| b.is_ascii_graphic() || *b == b' ' || *b == b'\t')
}

/// OpenPGP's CRC-24 (RFC 4880 §6.1).
fn crc24(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xB7_04CE;
    for byte in bytes {
        crc ^= u32::from(*byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x100_0000 != 0 {
                crc ^= 0x186_4CFB;
            }
        }
    }
    crc & 0xFF_FFFF
}

fn armor_crc(line: &[u8]) -> Option<u32> {
    use base64::Engine;
    let [b'=', encoded @ ..] = line else {
        return None;
    };
    let mut crc = [0; 3];
    let decoded = base64::engine::general_purpose::STANDARD
        .decode_slice(encoded, &mut crc)
        .ok()?;
    (decoded == 3).then(|| u32::from_be_bytes([0, crc[0], crc[1], crc[2]]))
}

/// The decoded body of each public key block, or `None` if anything but text precedes the
/// first block or anything but whitespace follows it.
fn armor_blocks(bytes: &[u8]) -> Option<Vec<Zeroizing<Vec<u8>>>> {
    use base64::Engine;
    let mut blocks = Vec::new();
    let mut lines = bytes.split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
    while let Some(line) = lines.next() {
        if line == PGP_PUBLIC {
            for header in lines.by_ref() {
                if header.is_empty() {
                    break;
                }
                if !text_line(header) || !contains(header, b": ") {
                    return None;
                }
            }
            let mut body = Zeroizing::new(Vec::with_capacity(bytes.len()));
            let mut crc = None;
            loop {
                let line = lines.next()?;
                if line == PGP_PUBLIC_END {
                    break;
                }
                if line.first() == Some(&b'=') {
                    crc = Some(armor_crc(line)?);
                    (lines.next()? == PGP_PUBLIC_END).then_some(())?;
                    break;
                }
                body.extend_from_slice(line);
            }
            let mut decoded = Zeroizing::new(vec![0; base64::decoded_len_estimate(body.len())]);
            let len = base64::engine::general_purpose::STANDARD
                .decode_slice(&*body, &mut decoded)
                .ok()?;
            decoded.truncate(len);
            if crc.is_some_and(|crc| crc != crc24(&decoded)) {
                return None;
            }
            blocks.push(decoded);
        } else if !line.is_empty()
            && (!blocks.is_empty() || line.starts_with(ARMOR_DASHES) || !text_line(line))
        {
            return None;
        }
    }
    (!blocks.is_empty()).then_some(blocks)
}

fn keyring(bytes: &[u8]) -> Result<(), &'static str> {
    match packet_tags(bytes) {
        Some(tags) if tags.iter().any(|t| PGP_SECRET_KEY_TAGS.contains(t)) => {
            Err("it holds a private key")
        }
        Some(tags) if tags.first() != Some(&PGP_PUBLIC_KEY_TAG) => {
            Err("a gpg key must be an armored or binary public keyring")
        }
        Some(tags) if tags.iter().all(|t| PGP_KEYRING_TAGS.contains(t)) => Ok(()),
        Some(_) => Err("it holds an OpenPGP packet a public keyring does not"),
        _ => Err("a gpg key must be an armored or binary public keyring"),
    }
}

fn armored(bytes: &[u8]) -> bool {
    bytes
        .windows(PEM_BEGIN.len())
        .position(|w| w == PEM_BEGIN)
        .is_some_and(|at| {
            bytes[..at]
                .iter()
                .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        })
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
        KeyFormat::Gpg if armored(bytes) => {
            if contains(bytes, PRIVATE) {
                return Err("it holds a private key");
            }
            armor_blocks(bytes)
                .ok_or("a gpg key must be an armored or binary public keyring")?
                .iter()
                .try_for_each(|block| keyring(block))
        }
        KeyFormat::Gpg => keyring(bytes),
    }
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(n)?;
    let got = bytes.get(*at..end)?;
    *at = end;
    Some(got)
}

fn be(octets: &[u8]) -> usize {
    octets.iter().fold(0, |n, &b| n * 256 + usize::from(b))
}

/// The tag of each OpenPGP packet (RFC 4880 §4.2), or `None` unless the packets fill `bytes`
/// exactly. A partial or indeterminate length is refused.
fn packet_tags(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut tags = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let first = take(bytes, &mut at, 1)?[0];
        if first & 0x80 == 0 {
            return None;
        }
        let (tag, len) = if first & 0x40 != 0 {
            let len = match take(bytes, &mut at, 1)?[0] {
                b0 @ 0..=191 => usize::from(b0),
                b0 @ 192..=223 => {
                    ((usize::from(b0) - 192) << 8) + usize::from(take(bytes, &mut at, 1)?[0]) + 192
                }
                255 => be(take(bytes, &mut at, 4)?),
                _ => return None,
            };
            (first & 0x3f, len)
        } else {
            let octets = match first & 0x03 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return None,
            };
            ((first >> 2) & 0x0f, be(take(bytes, &mut at, octets)?))
        };
        take(bytes, &mut at, len)?;
        tags.push(tag);
    }
    Some(tags)
}

pub fn site_keys(keys: &[SiteKey], owner: u32, from: &Path) -> Result<(), RuntimeRefusal> {
    for key in keys {
        site_key(key, owner, from)?;
    }
    Ok(())
}

/// The bytes of a public key of the key's format, in a file `owner` owns that no group or
/// other user can write, whose every directory from `from` down is the same; no directory on
/// the way is a link.
pub fn site_key(
    key: &SiteKey,
    owner: u32,
    from: &Path,
) -> Result<Zeroizing<Vec<u8>>, RuntimeRefusal> {
    key_file(key, owner, from).map_err(|why| RuntimeRefusal::KeyFile(key.path.clone(), why))
}

fn key_file(key: &SiteKey, owner: u32, from: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = owned_file(&key.path, owner, from)?;
    key_format(key.format, &bytes).map_err(str::to_owned)?;
    Ok(bytes)
}

fn owned_file(path: &Path, owner: u32, from: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err("it is not a file path".into());
    };
    let below = dir
        .strip_prefix(from)
        .map_err(|_| format!("it is not under {}", from.display()))?;
    let owned = AnchorRequired {
        owner: Some(owner),
        mode_mask: Some(0o022),
    };
    let mut at = from.to_path_buf();
    let mut anchor = maknae_io::open_anchor_resolved(&at, owned.clone(), StrategyPref::Auto)
        .map_err(|e| e.to_string())?;
    for part in below.components() {
        let std::path::Component::Normal(part) = part else {
            return Err("it is not a plain path".into());
        };
        at.push(part);
        anchor = maknae_io::open_anchor(&at, owned.clone(), StrategyPref::Auto)
            .map_err(|e| e.to_string())?;
    }
    Ok(anchor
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
        .value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checks {
    pub signature: bool,
    pub sbom: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageRefusal {
    NoKeys,
    Signature,
    Sbom,
    Pull,
}

fn tightened(site: bool, signed: &WireObligation, key: &str) -> bool {
    site || match signed.params.get(key) {
        None => false,
        Some(WireAttr::Str(v)) => v != ToolVerify::Optional.as_str(),
        Some(_) => true,
    }
}

pub fn required(site: &ImageChecks, signed: &WireObligation) -> Checks {
    Checks {
        signature: tightened(site.signature, signed, VERIFY_SIGNATURE),
        sbom: tightened(site.sbom, signed, VERIFY_SBOM),
    }
}

pub fn keys_for(checks: Checks, keys: &[SiteKey]) -> Result<(), ImageRefusal> {
    let cosign = keys.iter().any(|k| k.format == KeyFormat::Cosign);
    if (checks.signature && keys.is_empty()) || (checks.sbom && !cosign) {
        return Err(ImageRefusal::NoKeys);
    }
    Ok(())
}

pub fn repository(image_ref: &str) -> &str {
    let name = image_ref
        .split_once('@')
        .map_or(image_ref, |(name, _)| name);
    match name.rsplit_once(':') {
        Some((repository, tag)) if !tag.contains('/') => repository,
        _ => name,
    }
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
            prerelease: false,
            rootless: true,
            euid: 1001,
            cgroup_v2: true,
            subordinate_ids: true,
            confinement: Confinement::default(),
            cosign: CosignFound::Version((3, 1, 6)),
            registry_drop_in: None,
        }
    }

    fn site() -> LaunchFile {
        LaunchFile {
            allow_unencrypted_swap: false,
            images: ImageChecks::default(),
            ..LaunchFile::default()
        }
    }

    fn with(f: impl FnOnce(&mut RuntimeFacts)) -> RuntimeFacts {
        let mut out = facts();
        f(&mut out);
        out
    }

    #[test]
    fn the_tested_range_is_pinned() {
        assert_eq!(TESTED_FROM, (5, 4, 0));
        assert_eq!(COSIGN_FROM, (2, 5, 0));
        assert_eq!(COSIGN_MAJORS, [2, 3]);
        assert_eq!(REGISTRY_DROP_INS, "/etc/containers/registries.conf.d");
        assert_eq!(
            Path::new(SITE_FILE),
            Path::new(maknae_config::LAUNCH_DIR).join(maknae_config::LAUNCH_FILE)
        );
        assert_eq!(check(&facts(), &site()), Ok(vec![]));
    }

    #[test]
    fn podman_5_4_0_is_the_floor_and_there_is_no_ceiling() {
        for v in [(5, 3, 9), (4, 9, 4), (0, 0, 0)] {
            let got = check(&with(|f| f.version = v), &site());
            assert_eq!(got, Err(RuntimeRefusal::RuntimeTooOld(v, false)), "{v:?}");
        }
        assert_eq!(
            RuntimeRefusal::RuntimeTooOld((5, 3, 9), false).to_string(),
            "Podman 5.3.9 is older than 5.4.0; install Podman 5.4.0"
        );
        for v in [(5, 4, 0), (5, 8, 2), (5, 9, 0), (6, 0, 0)] {
            assert_eq!(
                check(&with(|f| f.version = v), &site()),
                Ok(vec![]),
                "{v:?}"
            );
        }
        let pre = |v| {
            with(|f| {
                f.version = v;
                f.prerelease = true;
            })
        };
        for v in [(5, 4, 0), (5, 3, 9)] {
            assert_eq!(
                check(&pre(v), &site()),
                Err(RuntimeRefusal::RuntimeTooOld(v, true)),
                "{v:?}"
            );
        }
        for v in [(5, 4, 1), (6, 0, 0)] {
            assert_eq!(check(&pre(v), &site()), Ok(vec![]), "{v:?}");
        }
        assert_eq!(
            RuntimeRefusal::RuntimeTooOld((5, 4, 0), true).to_string(),
            "Podman 5.4.0 (a pre-release) is older than 5.4.0; install Podman 5.4.0"
        );
    }

    #[test]
    fn a_root_euid_or_a_rootful_podman_is_refused_by_the_rootless_check() {
        for rootful in [with(|f| f.rootless = false), with(|f| f.euid = 0)] {
            assert_eq!(check(&rootful, &site()), Err(RuntimeRefusal::HelperIsRoot));
        }
        assert_eq!(
            RuntimeRefusal::HelperIsRoot.to_string(),
            "the helper runs as root or its Podman reports rootful; run the helper as its own uid, and to run tools under rootful Podman set runtime.mode: rootful in /etc/maknae-launch/launch.yaml"
        );
        assert_eq!(
            Warning::Rootful.to_string(),
            "runtime.mode is rootful: tool containers are started by maknae-tool-run as root, each as the caller's uid"
        );
    }

    #[test]
    fn the_runner_check_wants_root_and_rootful_podman_and_the_helpers_other_checks() {
        let root = |f: &mut RuntimeFacts| {
            f.rootless = false;
            f.euid = 0;
            f.subordinate_ids = false;
            f.confinement = Confinement {
                seccomp: true,
                selinux: true,
                apparmor: false,
            };
        };
        assert_eq!(check_rootful(&with(root), &site()), Ok(vec![]));
        for not_root in [with(|f| f.euid = 0), with(|f| f.rootless = false), facts()] {
            assert_eq!(
                check_rootful(&not_root, &site()),
                Err(RuntimeRefusal::RunnerNotRoot)
            );
        }
        let old = with(|f| {
            root(f);
            f.version = (5, 3, 9);
        });
        assert_eq!(
            check_rootful(&old, &site()),
            Err(RuntimeRefusal::RuntimeTooOld((5, 3, 9), false))
        );
        let v1 = with(|f| {
            root(f);
            f.cgroup_v2 = false;
        });
        assert_eq!(check_rootful(&v1, &site()), Err(RuntimeRefusal::CgroupV1));
        assert_eq!(
            RuntimeRefusal::RunnerNotRoot.to_string(),
            "maknae-tool-run runs as root with rootful Podman; start it as maknae-tool-run.service or maknae-tool-run-agent.service"
        );
    }

    #[test]
    fn a_host_with_seccomp_unconfined_refuses_every_order() {
        let unconfined = |selinux, apparmor| {
            with(|f| {
                f.rootless = false;
                f.euid = 0;
                f.confinement = Confinement {
                    seccomp: false,
                    selinux,
                    apparmor,
                };
            })
        };
        for (selinux, apparmor) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                check_rootful(&unconfined(selinux, apparmor), &site()),
                Err(RuntimeRefusal::Unconfined)
            );
        }
        let info = |security: &str| {
            podman_info(
                format!(r#"{{"host":{{"cgroupVersion":"v2","security":{{"rootless":false{security}}}}}}}"#)
                    .as_bytes(),
            )
            .unwrap()
            .confinement
            .seccomp
        };
        assert!(info(
            r#","seccompEnabled":true,"seccompProfilePath":"/usr/share/containers/seccomp.json""#
        ));
        assert!(info(r#","seccompEnabled":true"#));
        assert!(!info(
            r#","seccompEnabled":true,"seccompProfilePath":"unconfined""#
        ));
        assert!(!info(
            r#","seccompEnabled":false,"seccompProfilePath":"/usr/share/containers/seccomp.json""#
        ));
        assert!(!info(r#","seccompEnabled":"true""#));
        assert!(!info(""));
        assert!(RuntimeRefusal::Unconfined.to_string().contains("seccomp"));
        assert_eq!(facts().confinement, Confinement::default());
        assert_eq!(
            check(&facts(), &site()),
            Ok(vec![]),
            "people's path unchanged"
        );
    }

    /// `host.security` of `podman info --format json` (Podman 6.1.4, Rocky 9), without and with a
    /// containers.conf drop-in setting `seccomp_profile="unconfined"`.
    const SECURITY_DEFAULT: &str = r#"{"apparmorEnabled":false,"capabilities":"CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_FOWNER,CAP_FSETID,CAP_KILL,CAP_NET_BIND_SERVICE,CAP_SETFCAP,CAP_SETGID,CAP_SETPCAP,CAP_SETUID,CAP_SYS_CHROOT","rootless":true,"seccompEnabled":true,"seccompProfilePath":"/usr/share/containers/seccomp.json","selinuxEnabled":true}"#;
    const SECURITY_UNCONFINED: &str = r#"{"apparmorEnabled":false,"capabilities":"CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_FOWNER,CAP_FSETID,CAP_KILL,CAP_NET_BIND_SERVICE,CAP_SETFCAP,CAP_SETGID,CAP_SETPCAP,CAP_SETUID,CAP_SYS_CHROOT","rootless":true,"seccompEnabled":true,"seccompProfilePath":"unconfined","selinuxEnabled":true}"#;

    #[test]
    fn a_seccomp_profile_podman_reports_as_unconfined_is_no_seccomp() {
        let read = |security: &str| {
            podman_info(
                format!(r#"{{"host":{{"cgroupVersion":"v2","security":{security}}}}}"#).as_bytes(),
            )
            .unwrap()
            .confinement
        };
        assert_eq!(
            read(SECURITY_DEFAULT),
            Confinement {
                seccomp: true,
                selinux: true,
                apparmor: false
            }
        );
        assert_eq!(
            read(SECURITY_UNCONFINED),
            Confinement {
                seccomp: false,
                selinux: true,
                apparmor: false
            }
        );
    }

    #[test]
    fn a_host_with_no_mac_refuses_every_order() {
        let bare = with(|f| {
            f.rootless = false;
            f.euid = 0;
            f.confinement = Confinement {
                seccomp: true,
                selinux: false,
                apparmor: false,
            };
        });
        assert_eq!(check_rootful(&bare, &site()), Err(RuntimeRefusal::NoMac));
        let armored = with(|f| {
            f.rootless = false;
            f.euid = 0;
            f.confinement = Confinement {
                seccomp: true,
                selinux: false,
                apparmor: true,
            };
        });
        assert_eq!(check_rootful(&armored, &site()), Ok(vec![]));
        let read = |security: &str| {
            podman_info(
                format!(r#"{{"host":{{"cgroupVersion":"v2","security":{{"rootless":false{security}}}}}}}"#)
                    .as_bytes(),
            )
            .unwrap()
            .confinement
        };
        assert_eq!(
            read(r#","selinuxEnabled":true,"apparmorEnabled":false"#),
            Confinement {
                seccomp: false,
                selinux: true,
                apparmor: false
            }
        );
        assert_eq!(
            read(r#","selinuxEnabled":false,"apparmorEnabled":true"#),
            Confinement {
                seccomp: false,
                selinux: false,
                apparmor: true
            }
        );
        assert_eq!(read(""), Confinement::default());
        assert!(RuntimeRefusal::NoMac
            .to_string()
            .contains("SELinux nor AppArmor"));
    }

    fn userns_file(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("max_user_namespaces");
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn rootless_podman_needs_user_namespaces() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        for body in ["0\n", "0", " 0 \n"] {
            assert_eq!(
                user_namespaces(&userns_file(&dir, body)),
                Err(RuntimeRefusal::NoUserNamespaces),
                "{body:?}"
            );
        }
        for body in ["1\n", "63229\n", "4294967296\n"] {
            assert_eq!(
                user_namespaces(&userns_file(&dir, body)),
                Ok(()),
                "{body:?}"
            );
        }
        assert_eq!(
            user_namespaces(&dir.join("sentinel-845-absent")),
            Err(RuntimeRefusal::NoUserNamespaces)
        );
        for body in ["", "sentinel-845-userns\n", "-1\n", "1 2\n"] {
            let path = userns_file(&dir, body);
            match user_namespaces(&path) {
                Err(RuntimeRefusal::Probe(why)) => {
                    assert!(why.contains(&path.display().to_string()), "{why}")
                }
                other => panic!("{body:?}: {other:?}"),
            }
        }
        assert_eq!(USER_NAMESPACES, "/proc/sys/user/max_user_namespaces");
        assert_eq!(
            RuntimeRefusal::NoUserNamespaces.to_string(),
            "user.max_user_namespaces is 0 on this host, so rootless Podman cannot run; set runtime.mode: rootful in /etc/maknae-launch/launch.yaml"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_hosts_user_namespace_limit_is_readable() {
        assert!(
            !matches!(
                user_namespaces(Path::new(USER_NAMESPACES)),
                Err(RuntimeRefusal::Probe(_))
            ),
            "{USER_NAMESPACES}"
        );
    }

    fn refused_by(got: Result<(), RuntimeRefusal>, at: &Path) -> bool {
        matches!(got, Err(RuntimeRefusal::RunnerSocket(path, why)) if path == at && why != "it does not exist")
    }

    #[test]
    fn the_runner_socket_must_exist_and_be_a_socket() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("run.sock");
        let me = maknae_io::effective_uid();
        let refused = |path: &Path| match runner_socket(path, me) {
            Err(RuntimeRefusal::RunnerSocket(at, why)) => {
                assert_eq!(at, path);
                why
            }
            other => panic!("{}: {other:?}", path.display()),
        };
        assert_eq!(refused(&sock), "it does not exist");
        assert!(!refused(&dir.join("sentinel-845-gone/run.sock")).is_empty());
        std::fs::write(&sock, b"sentinel-845-file").unwrap();
        assert_eq!(refused(&sock), "it is not a socket");
        std::fs::remove_file(&sock).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert_eq!(runner_socket(&sock, me), Ok(()));
        assert!(refused_by(runner_socket(&sock, me.wrapping_add(1)), &sock));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(refused_by(runner_socket(&sock, me), &sock));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&sock, &link).unwrap();
        assert_eq!(refused(&link), "it is not a socket");
        assert_eq!(
            RuntimeRefusal::RunnerSocket("/run/maknae-tool/run.sock".into(), "it does not exist".into()).to_string(),
            "runtime.mode is rootful in /etc/maknae-launch/launch.yaml, but the runner socket /run/maknae-tool/run.sock cannot be used (it does not exist); enable maknae-tool-run.socket for people and maknae-tool-run-agent.socket for agents"
        );
    }

    #[test]
    fn cgroup_v1_is_refused() {
        let got = check(&with(|f| f.cgroup_v2 = false), &site());
        assert_eq!(got, Err(RuntimeRefusal::CgroupV1));
        assert!(RuntimeRefusal::CgroupV1.to_string().contains("cgroup v2"));
    }

    const SHORTNAMES: &str = "[aliases]\n  # almalinux\n  \"almalinux\" = \"docker.io/library/almalinux\"\n  \"alpine\" = \"docker.io/library/alpine\" # docker\n";

    fn drop_ins(dir: &Path) -> Option<(PathBuf, String)> {
        registry_drop_in(&DropIns {
            dir,
            owner: maknae_io::effective_uid(),
        })
    }

    fn drop_in_dir() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap().join("registries.conf.d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        (t, dir)
    }

    #[test]
    fn a_registry_drop_in_is_refused() {
        let refused = (
            "/etc/containers/registries.conf.d/50-mirror.conf".into(),
            "it has the table [[registry]]".to_owned(),
        );
        let got = check(
            &with(|f| f.registry_drop_in = Some(refused.clone())),
            &site(),
        );
        assert_eq!(
            got,
            Err(RuntimeRefusal::RegistryDropIns(refused.0, refused.1))
        );
        let said = got.unwrap_err().to_string();
        assert!(
            said.starts_with("the registry drop-in /etc/containers/registries.conf.d/50-mirror.conf cannot be admitted (it has the table [[registry]])"),
            "{said}"
        );
        assert!(said.contains("may hold only an [aliases] table"), "{said}");
        assert!(
            said.contains(
                "move it out of /etc/containers/registries.conf.d or reduce it to [aliases]"
            ),
            "{said}"
        );

        let (_t, dir) = drop_in_dir();
        crate::fixture::file(dir.join("000-shortnames.conf"), SHORTNAMES);
        let mirror = "[[registry]]\nprefix = \"docker.io\"\nlocation = \"mirror.example\"\n";
        crate::fixture::file(dir.join("50-mirror.conf"), mirror);
        assert_eq!(
            drop_ins(&dir),
            Some((
                dir.join("50-mirror.conf"),
                "it has the table [[registry]]".into()
            ))
        );
    }

    #[test]
    fn an_aliases_only_drop_in_is_admitted() {
        let (_t, dir) = drop_in_dir();
        assert_eq!(drop_ins(&dir.join("absent")), None);
        assert_eq!(drop_ins(&dir), None);
        crate::fixture::file(dir.join("000-shortnames.conf"), SHORTNAMES);
        crate::fixture::file(dir.join("README"), "[[registry]]\n");
        crate::fixture::file(dir.join("01-empty.conf"), "# nothing\n\n");
        assert_eq!(drop_ins(&dir), None);
        assert_eq!(aliases_only(SHORTNAMES), Ok(()));
        assert_eq!(aliases_only(&SHORTNAMES.replace('\n', "\r\n")), Ok(()));
        assert_eq!(aliases_only("[aliases]\n\t\"a\"\t=\t\"b\"\t# x\n"), Ok(()));
        assert_eq!(
            aliases_only("[ aliases ] # x\nbare-key_1 = \"v\"\n"),
            Ok(())
        );
    }

    #[test]
    fn a_drop_in_that_cannot_be_read_or_parsed_refuses() {
        let unreadable = [
            ("[aliases]\n\"x\" = \"a\\\"b\"\n", "line 2 cannot be read"),
            ("[aliases]\n\"x\" = [\"a\"]\n", "line 2 cannot be read"),
            ("[aliases]\n\"x\" = \"a\" junk\n", "line 2 cannot be read"),
            ("[aliases]\n\"x\" \"a\"\n", "line 2 cannot be read"),
            ("[aliases]\n\"x = \"a\"\n", "line 2 cannot be read"),
            ("[aliases\n", "line 1 cannot be read"),
            ("[aliases]\n= \"a\"\n", "line 2 cannot be read"),
            (
                "[aliases]\n\"x\" = \"a\u{1}\"\n",
                "line 2 has a control character",
            ),
            ("# x\r[[registry]]\n", "line 1 has a control character"),
            (
                "[aliases]\n\"a\" = \"b\" # x\r[[registry]]\n",
                "line 2 has a control character",
            ),
            ("[aliases]\r\r\n", "line 1 has a control character"),
            ("[aliases]\n# \u{7}\n", "line 2 has a control character"),
            ("[aliases]\n\u{0}\n", "line 2 has a control character"),
            ("[aliases]\n# \u{1b}[2J\n", "line 2 has a control character"),
            ("[aliases]\n# \u{7f}\n", "line 2 has a control character"),
            ("[aliases]\n# \u{85}\n", "line 2 has a control character"),
            ("[aliases.extra]\n", "it has the table [aliases.extra]"),
            ("[aliases] x\n", "it has the table [aliases]"),
            ("[[registry]]\n", "it has the table [[registry]]"),
            ("[[ registry ]] # x\n", "it has the table [[registry]]"),
            (
                "short-name-mode = \"permissive\"\n[aliases]\n",
                "it has the top-level key short-name-mode",
            ),
            (
                "\"unqualified-search-registries\" = \"x\"\n",
                "it has the top-level key \"unqualified-search-registries\"",
            ),
        ];
        for (text, why) in unreadable {
            assert_eq!(aliases_only(text), Err(why.to_owned()), "{text:?}");
        }

        let (_t, dir) = drop_in_dir();
        let bad = dir.join("10-bad.conf");
        crate::fixture::file(&bad, b"[aliases]\n\xff\n");
        assert_eq!(
            drop_ins(&dir),
            Some((bad.clone(), "it is not UTF-8".into()))
        );
        std::fs::write(&bad, SHORTNAMES).unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o664)).unwrap();
        let (path, why) = drop_ins(&dir).unwrap();
        assert_eq!(path, bad);
        assert!(why.starts_with("insecure permissions"), "{why}");
        std::fs::remove_file(&bad).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &bad).unwrap();
        assert_eq!(drop_ins(&dir).map(|(p, _)| p), Some(bad.clone()));
        std::fs::remove_file(&bad).unwrap();
        crate::fixture::file(
            dir.join("big.conf"),
            vec![b'#'; (MAX_DROP_IN_BYTES + 1) as usize],
        );
        assert_eq!(drop_ins(&dir).map(|(p, _)| p), Some(dir.join("big.conf")));
        std::fs::remove_file(dir.join("big.conf")).unwrap();
        assert_eq!(drop_ins(&dir), None);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let (path, why) = drop_ins(&dir).unwrap();
        assert_eq!(path, dir);
        assert!(why.starts_with("insecure permissions"), "{why}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let other = registry_drop_in(&DropIns {
            dir: &dir,
            owner: maknae_io::effective_uid().wrapping_add(1),
        });
        assert_eq!(other.map(|(p, _)| p), Some(dir.clone()));
        let plain = dir.join("plain");
        crate::fixture::file(&plain, "");
        assert_eq!(drop_ins(&plain).map(|(p, _)| p), Some(plain));
    }

    #[test]
    fn cosign_2_5_and_3_pass_and_devel_warns() {
        assert_eq!(
            cosign_version(br#"{"gitVersion":"devel"}"#),
            CosignFound::Unreadable
        );
        assert_eq!(
            cosign_version(br#"{"gitVersion":"v2.5.0"}"#),
            CosignFound::Version((2, 5, 0))
        );
        let sbom = ImageChecks::default();
        for (cosign, ok) in [
            (CosignFound::Version((2, 5, 0)), true),
            (CosignFound::Version((2, 6, 1)), true),
            (CosignFound::Version((3, 0, 0)), true),
            (CosignFound::Version((3, 1, 6)), true),
            (CosignFound::Unreadable, true),
            (CosignFound::Version((2, 4, 9)), false),
            (CosignFound::Version((1, 13, 0)), false),
            (CosignFound::Version((4, 0, 0)), false),
            (CosignFound::Absent, false),
        ] {
            let want = match (ok, cosign) {
                (true, _) => Ok(()),
                (false, CosignFound::Version(v)) => Err(RuntimeRefusal::NoCosign(Some(v))),
                (false, _) => Err(RuntimeRefusal::NoCosign(None)),
            };
            assert_eq!(cosign_gate(&sbom, cosign), want, "{cosign:?}");
        }
        assert_eq!(
            check(&with(|f| f.cosign = CosignFound::Unreadable), &site()),
            Ok(vec![Warning::CosignUnreadable])
        );
        assert_eq!(
            check(
                &with(|f| f.cosign = CosignFound::Version((2, 4, 9))),
                &site()
            ),
            Err(RuntimeRefusal::NoCosign(Some((2, 4, 9))))
        );
        assert_eq!(
            check(&with(|f| f.cosign = CosignFound::Absent), &site()),
            Err(RuntimeRefusal::NoCosign(None))
        );
        assert!(Warning::CosignUnreadable
            .to_string()
            .starts_with("/usr/bin/cosign does not report a release version"));
    }

    #[test]
    fn the_sbom_check_without_cosign_is_refused() {
        let no_sbom = LaunchFile {
            images: ImageChecks {
                sbom: false,
                ..ImageChecks::default()
            },
            ..site()
        };
        let got = check(&with(|f| f.cosign = CosignFound::Absent), &no_sbom);
        assert_eq!(got, Ok(vec![Warning::CheckOff("sbom")]));
        let cosign_key = SiteKey {
            path: "/etc/maknae-launch/keys/site.pub".into(),
            format: KeyFormat::Cosign,
        };
        let keyed = |keys: Vec<SiteKey>| LaunchFile {
            images: ImageChecks {
                sbom: false,
                keys,
                ..ImageChecks::default()
            },
            ..site()
        };
        for (keys, cosign, refused) in [
            (vec![cosign_key.clone()], (2, 4, 0), true),
            (vec![cosign_key.clone()], (4, 1, 0), true),
            (vec![cosign_key.clone()], (2, 5, 0), false),
            (vec![], (2, 4, 0), false),
        ] {
            let got = check(
                &with(|f| f.cosign = CosignFound::Version(cosign)),
                &keyed(keys.clone()),
            );
            let want = match refused {
                true => Err(RuntimeRefusal::NoCosign(Some(cosign))),
                false => Ok(vec![Warning::CheckOff("sbom")]),
            };
            assert_eq!(got, want, "{keys:?} {cosign:?}");
        }
        assert_eq!(
            check(
                &with(|f| f.cosign = CosignFound::Absent),
                &keyed(vec![cosign_key.clone()])
            ),
            Ok(vec![Warning::CheckOff("sbom")])
        );
        assert!(cosign_probed(&keyed(vec![cosign_key.clone()]).images));
        assert!(!cosign_probed(&keyed(vec![]).images));
        assert!(!cosign_probed(
            &keyed(vec![SiteKey {
                format: KeyFormat::Gpg,
                ..cosign_key
            }])
            .images
        ));
        assert!(cosign_probed(&site().images));
        assert!(RuntimeRefusal::NoCosign(None).to_string().contains(
            "/usr/bin/cosign is not installed; install cosign 2.5.0 or later in major 2 or 3"
        ));
        assert!(RuntimeRefusal::NoCosign(Some((2, 1, 0)))
            .to_string()
            .contains("/usr/bin/cosign is 2.1.0"));
    }

    #[test]
    fn refusals_name_the_new_launch_yaml_path() {
        let refusals = [
            RuntimeRefusal::NoRuntime,
            RuntimeRefusal::RuntimeTooOld((5, 0, 0), false),
            RuntimeRefusal::HelperIsRoot,
            RuntimeRefusal::NoUserNamespaces,
            RuntimeRefusal::RunnerSocket("/x".into(), "y".into()),
            RuntimeRefusal::NoSubordinateIds,
            RuntimeRefusal::NoCatatonit,
            RuntimeRefusal::CgroupV1,
            RuntimeRefusal::RegistryDropIns("/x".into(), "y".into()),
            RuntimeRefusal::NoCosign(None),
            RuntimeRefusal::NoCosign(Some((1, 0, 0))),
            RuntimeRefusal::KeyFile("/x".into(), "y".into()),
            RuntimeRefusal::RuntimePath("/x".into(), "y".into()),
            RuntimeRefusal::Catatonit("/x".into(), "y".into()),
            RuntimeRefusal::Probe("y".into()),
        ]
        .map(|r| r.to_string());
        let warnings = [
            Warning::Rootful,
            Warning::CheckOff("sbom"),
            Warning::SwapOverride,
            Warning::InsecureRegistry("r".into()),
            Warning::CosignUnreadable,
        ]
        .map(|w| w.to_string());
        let named: Vec<&String> = refusals
            .iter()
            .chain(&warnings)
            .filter(|m| m.contains("launch.yaml"))
            .collect();
        assert_eq!(named.len(), 9, "{named:?}");
        for message in named {
            assert!(
                message.contains("/etc/maknae-launch/launch.yaml"),
                "{message}"
            );
            assert!(!message.contains("/etc/maknae/launch.yaml"), "{message}");
            assert_eq!(
                message.matches("launch.yaml").count(),
                message.matches("/etc/maknae-launch/launch.yaml").count(),
                "{message}"
            );
        }
    }

    #[test]
    fn a_runtime_path_must_be_root_owned_all_the_way_down() {
        let t = tempfile::tempdir().unwrap();
        let from = t.path().canonicalize().unwrap();
        std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = maknae_io::effective_uid();
        let bin = from.join("bin");
        crate::fixture::dir(&bin);
        let exe = |name: &str| {
            let path = bin.join(name);
            std::fs::write(&path, b"#!/bin/true\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let helpers = from.join("podman");
        crate::fixture::dir(&helpers);
        let paths = RuntimePaths {
            oci_runtime: "runc".into(),
            oci_runtime_path: exe("runc"),
            conmon: exe("conmon"),
            helper_binaries: helpers.clone(),
        };
        let link = from.join("runc");
        std::os::unix::fs::symlink(&paths.oci_runtime_path, &link).unwrap();
        let linked = RuntimePaths {
            oci_runtime_path: link.clone(),
            ..paths.clone()
        };
        assert_eq!(runtime_paths(&paths, me, &from), Ok(()));
        assert_eq!(runtime_paths(&linked, me, &from), Ok(()));
        let named = |p: RuntimePaths, at: &Path| match runtime_paths(&p, me, &from) {
            Err(RuntimeRefusal::RuntimePath(path, _)) => assert_eq!(path, at),
            other => panic!("{other:?}"),
        };
        named(
            RuntimePaths {
                oci_runtime_path: from.join("absent"),
                ..paths.clone()
            },
            &from.join("absent"),
        );
        named(
            RuntimePaths {
                conmon: helpers.clone(),
                ..paths.clone()
            },
            &helpers,
        );
        named(
            RuntimePaths {
                helper_binaries: paths.conmon.clone(),
                ..paths.clone()
            },
            &paths.conmon,
        );
        std::fs::set_permissions(
            &paths.oci_runtime_path,
            std::fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        named(linked, &link);
        let said = RuntimeRefusal::RuntimePath(link.clone(), "sentinel-809".into()).to_string();
        assert!(
            said.starts_with(&format!(
                "the runtime path {} cannot be trusted (sentinel-809)",
                link.display()
            )),
            "{said}"
        );
        assert!(said.contains(SITE_FILE), "{said}");
        assert!(
            said.contains("Podman runs the program, or searches the directory, at that path"),
            "{said}"
        );
    }

    #[test]
    fn only_an_unreadable_cosign_warns_at_a_launch() {
        let sbom = ImageChecks::default();
        assert_eq!(
            cosign_check(&sbom, CosignFound::Unreadable),
            Ok(Some(Warning::CosignUnreadable))
        );
        assert_eq!(
            cosign_check(&sbom, CosignFound::Version((2, 5, 0))),
            Ok(None)
        );
        assert_eq!(
            cosign_check(&sbom, CosignFound::Version((2, 4, 9))),
            Err(RuntimeRefusal::NoCosign(Some((2, 4, 9))))
        );
        assert_eq!(
            cosign_check(&sbom, CosignFound::Absent),
            Err(RuntimeRefusal::NoCosign(None))
        );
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
            ..LaunchFile::default()
        };
        let want = vec![
            Warning::CheckOff("signature"),
            Warning::CheckOff("sbom"),
            Warning::SwapOverride,
        ];
        for _ in 0..2 {
            assert_eq!(check(&facts(), &all_off), Ok(want.clone()));
            assert_eq!(site_warnings(&all_off), want);
        }
        assert_eq!(site_warnings(&site()), vec![]);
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
            "the image sbom check is off in /etc/maknae-launch/launch.yaml images.sbom; images run unchecked"
        );
        assert!(Warning::SwapOverride
            .to_string()
            .contains("swap.allow_unencrypted"));
    }

    #[test]
    fn rootless_podman_needs_subordinate_ids() {
        assert_eq!(
            check(&with(|f| f.subordinate_ids = false), &site()),
            Err(RuntimeRefusal::NoSubordinateIds)
        );
        assert_eq!(
            check(
                &with(|f| {
                    f.subordinate_ids = false;
                    f.cgroup_v2 = false;
                }),
                &site()
            ),
            Err(RuntimeRefusal::NoSubordinateIds)
        );
        let text = RuntimeRefusal::NoSubordinateIds.to_string();
        for fix in ["/etc/subuid", "/etc/subgid", "newuidmap", "newgidmap"] {
            assert!(text.contains(fix), "{text}");
        }
    }

    #[test]
    fn rootless_podman_needs_catatonit_to_end_its_pause_process() {
        let t = tempfile::tempdir().unwrap();
        let from = t.path().canonicalize().unwrap();
        std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = maknae_io::effective_uid();
        let at = |name: &str, mode: u32| {
            let path = from.join(name);
            std::fs::write(&path, b"#!/bin/true\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        };
        let exec = at("catatonit", 0o755);
        let plain = at("plain", 0o644);
        let others = at("others", 0o001);
        let loose = at("loose", 0o775);
        let link = from.join("link");
        std::os::unix::fs::symlink(&exec, &link).unwrap();
        let absent = from.join("absent");
        let dir = from.join("dir");
        std::fs::create_dir(&dir).unwrap();
        let pause = |paths: &[PathBuf]| pause_binary(true, paths, me, &from);
        for paths in [
            vec![exec.clone()],
            vec![absent.clone(), exec.clone()],
            vec![link.clone()],
            vec![exec.clone(), loose.clone()],
        ] {
            assert_eq!(pause(&paths), Ok(()), "{paths:?}");
        }
        for paths in [
            vec![],
            vec![absent.clone()],
            vec![plain.clone()],
            vec![others],
            vec![plain, exec.clone()],
        ] {
            assert_eq!(pause(&paths), Err(RuntimeRefusal::NoCatatonit), "{paths:?}");
        }
        for (paths, named) in [
            (vec![loose.clone(), exec.clone()], &loose),
            (vec![absent.clone(), dir.clone()], &dir),
        ] {
            match pause(&paths) {
                Err(RuntimeRefusal::Catatonit(path, _)) => assert_eq!(&path, named),
                other => panic!("{paths:?}: {other:?}"),
            }
        }
        assert_eq!(
            pause_binary(true, &[exec], me.wrapping_add(1), &from)
                .map_err(|e| matches!(e, RuntimeRefusal::Catatonit(..))),
            Err(true)
        );
        assert_eq!(
            pause_binary(false, &[absent], me, &from),
            Ok(()),
            "rootful has no pause process"
        );
        assert_eq!(
            CATATONIT,
            ["/usr/libexec/podman/catatonit", "/usr/bin/catatonit"]
        );
        assert!(RuntimeRefusal::NoCatatonit
            .to_string()
            .contains("install catatonit"));
        let said = RuntimeRefusal::Catatonit("/usr/bin/catatonit".into(), "sentinel-809".into())
            .to_string();
        assert_eq!(
            said,
            "the catatonit Podman runs, /usr/bin/catatonit, cannot be trusted (sentinel-809); it, each link on the way to it and every directory above them must be root-owned and writable by no group or other user; fix its owner or mode, or reinstall catatonit"
        );
        assert!(!said.contains("launch.yaml") && !said.contains("runtime section"));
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
            ("5.8.2", Some(((5, 8, 2), false))),
            ("v3.1.6", Some(((3, 1, 6), false))),
            (" 5.9.0-rc1\n", Some(((5, 9, 0), true))),
            ("5.8.0-dev+abc", Some(((5, 8, 0), true))),
            ("5.8.2+dev", Some(((5, 8, 2), false))),
            ("5.8.2+dev-1", Some(((5, 8, 2), false))),
            ("5.8.2-", None),
            ("5.8.2-+x", None),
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
        assert_eq!(podman_version(version), Some(((5, 8, 2), false)));
        let pre = br#"{"Client":{"Version":"5.8.0-rc2"}}"#;
        assert_eq!(podman_version(pre), Some(((5, 8, 0), true)));
        for bad in [&b"{}"[..], br#"{"Client":{"Version":7}}"#, b"not json"] {
            assert_eq!(podman_version(bad), None);
        }
        let info = |rootless: &str, cgroup: &str| {
            format!(
                r#"{{"host":{{"cgroupVersion":{cgroup},"security":{{"rootless":{rootless}}}}}}}"#
            )
        };
        let read = |rootless, cgroup_v2, subordinate_ids| {
            Some(PodmanInfo {
                rootless,
                cgroup_v2,
                subordinate_ids,
                confinement: Confinement::default(),
            })
        };
        assert_eq!(
            podman_info(info("true", "\"v2\"").as_bytes()),
            read(true, true, false)
        );
        assert_eq!(
            podman_info(info("false", "\"v1\"").as_bytes()),
            read(false, false, false)
        );
        let mapped = |uids: &str, gids: &str| {
            format!(
                r#"{{"host":{{"cgroupVersion":"v2","security":{{"rootless":true}},"idMappings":{{"uidmap":{uids},"gidmap":{gids}}}}}}}"#
            )
        };
        let own = r#"[{"container_id":0,"host_id":1001,"size":1}]"#;
        let sub = r#"[{"container_id":0,"host_id":1001,"size":1},{"container_id":1,"host_id":165536,"size":65536}]"#;
        let two = r#"[{"container_id":0,"host_id":1001,"size":2}]"#;
        for (uids, gids, want) in [
            (sub, sub, true),
            (two, two, true),
            (own, own, false),
            (sub, own, false),
            (own, sub, false),
            ("[]", "[]", false),
            ("null", "null", false),
            (r#"[{"size":"many"}]"#, sub, false),
            (r#"[{"size":18446744073709551615},{"size":1}]"#, sub, true),
        ] {
            assert_eq!(
                podman_info(mapped(uids, gids).as_bytes()),
                read(true, true, want),
                "{uids} {gids}"
            );
        }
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
        assert_eq!(cosign_version(cosign), CosignFound::Version((3, 1, 6)));
        assert_eq!(
            cosign_version(br#"{"gitVersion":"v3.0.0-rc1"}"#),
            CosignFound::Version((3, 0, 0))
        );
        for unreadable in [
            &br#"{"gitVersion":"devel"}"#[..],
            b"{}",
            b"not json",
            br#"{"gitVersion":3}"#,
        ] {
            assert_eq!(cosign_version(unreadable), CosignFound::Unreadable);
        }
    }

    const COSIGN_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n";
    const PGP_PUB: &str =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQACAQI=\n-----END PGP PUBLIC KEY BLOCK-----\n";

    fn armor(headers: &str, body: &str) -> String {
        format!("-----BEGIN PGP PUBLIC KEY BLOCK-----\n{headers}\n{body}\n-----END PGP PUBLIC KEY BLOCK-----\n")
    }

    #[test]
    fn a_key_must_be_the_public_key_its_format_names() {
        let ok = [
            (KeyFormat::Cosign, COSIGN_PUB.as_bytes().to_vec()),
            (KeyFormat::Cosign, format!("\n {COSIGN_PUB}").into_bytes()),
            (KeyFormat::Gpg, PGP_PUB.as_bytes().to_vec()),
            (
                KeyFormat::Gpg,
                format!("The following public key can be used.\n\n{PGP_PUB}\n{PGP_PUB}")
                    .into_bytes(),
            ),
            (
                KeyFormat::Gpg,
                armor(
                    "Version: resf.keykeeper.v1\nComment: x\n",
                    "mQAC\nAQI=\n=Mxfq",
                )
                .into_bytes(),
            ),
            (KeyFormat::Gpg, format!("{PGP_PUB}\r\n \n\t\n").into_bytes()),
            (
                KeyFormat::Gpg,
                format!(
                    "pub\t4096R/FD431D51 key\n{}",
                    armor("Comment: \tx\n", "mQACAQI=")
                )
                .into_bytes(),
            ),
            (KeyFormat::Gpg, [&[0x99, 0x00, 0x02][..], &[1, 2]].concat()),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 9]),
            (
                KeyFormat::Gpg,
                [&[0x98, 0x01, 7][..], &[0xb4, 0x00]].concat(),
            ),
            (
                KeyFormat::Gpg,
                [&[0xc6, 0xc0, 0x00][..], &[0; 192]].concat(),
            ),
            (
                KeyFormat::Gpg,
                [&[0xc6, 0xff, 0, 0, 0, 2][..], &[1, 2], &[0xcd, 0]].concat(),
            ),
            (
                KeyFormat::Gpg,
                vec![
                    0xc6, 0, 0xcd, 0, 0xc2, 0, 0xce, 0, 0xc2, 0, 0xd1, 0, 0xcc, 0, 0xc6, 0,
                ],
            ),
            (KeyFormat::Gpg, [&[0x9a, 0, 0, 0, 1][..], &[1]].concat()),
            (
                KeyFormat::Gpg,
                [&[0x99, 0x01, 0x00][..], &[0; 256]].concat(),
            ),
            (
                KeyFormat::Gpg,
                [&[0x9a, 0, 0, 0x01, 0x02][..], &[0; 258]].concat(),
            ),
            (
                KeyFormat::Gpg,
                [&[0xc6, 0xc1, 0x05][..], &[0; 453]].concat(),
            ),
        ];
        for (format, bytes) in ok {
            assert_eq!(key_format(format, &bytes), Ok(()), "{format:?} {bytes:?}");
        }
        let private = "it holds a private key";
        let not_cosign = "a cosign key must be a PEM public key";
        let not_gpg = "a gpg key must be an armored or binary public keyring";
        let foreign = "it holds an OpenPGP packet a public keyring does not";
        let refused: [(KeyFormat, Vec<u8>, &str); 51] = [
            (KeyFormat::Gpg, armor("", "mQACAQI=\n=Mxfr").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("", "mQACAQI=\n=Mxfq =").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("", "mQACAQI=\n=Mxf").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("", "mQACAQI=\n=Mx==").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("", "mQACAQI=\n=Mxfqxxxx").into_bytes(), not_gpg),
            (
                KeyFormat::Gpg,
                [&b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQACAQI=\n="[..], &[0x95, 0, 2, 1, 2], b"\n-----END PGP PUBLIC KEY BLOCK-----\n"].concat(),
                not_gpg,
            ),
            (KeyFormat::Gpg, format!("pre\x0camble\n{PGP_PUB}").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("Comment: \x01\n", "mQACAQI=").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("not a header\n", "mQACAQI=").into_bytes(), not_gpg),
            (
                KeyFormat::Gpg,
                format!("-----BEGIN PGP SIGNED MESSAGE-----\n{PGP_PUB}").into_bytes(),
                not_gpg,
            ),
            (KeyFormat::Gpg, armor("", "lQACAQI=").into_bytes(), private),
            (KeyFormat::Gpg, armor("", "mQACAQLIAQE=").into_bytes(), foreign),
            (KeyFormat::Gpg, armor("", "iAAA").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("", "mQIN").into_bytes(), not_gpg),
            (KeyFormat::Gpg, armor("", "mQ*CAQI=").into_bytes(), not_gpg),
            (
                KeyFormat::Gpg,
                format!("{PGP_PUB}{}", armor("", "lQACAQI=")).into_bytes(),
                private,
            ),
            (
                KeyFormat::Gpg,
                [PGP_PUB.as_bytes(), &[0x95, 0, 2, 1, 2]].concat(),
                not_gpg,
            ),
            (KeyFormat::Gpg, format!("{PGP_PUB}trailing text\n").into_bytes(), not_gpg),
            (
                KeyFormat::Gpg,
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQACAQI=\n-----END PGP PUBLIC KEY BLOCK-----\n"
                    .into(),
                not_gpg,
            ),
            (
                KeyFormat::Gpg,
                armor("", "mQACAQI=\n=Mxfq\nmQACAQI=").into_bytes(),
                not_gpg,
            ),
            (
                KeyFormat::Gpg,
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQACAQI=\n".into(),
                not_gpg,
            ),
            (
                KeyFormat::Gpg,
                format!("preamble\n{PGP_PUB}-----BEGIN PGP PRIVATE KEY BLOCK-----\n").into_bytes(),
                private,
            ),
            (
                KeyFormat::Gpg,
                format!("preamble\n{PGP_PUB}\n{COSIGN_PUB}").into_bytes(),
                not_gpg,
            ),
            (
                KeyFormat::Gpg,
                format!("preamble\n{COSIGN_PUB}").into_bytes(),
                not_gpg,
            ),
            (
                KeyFormat::Gpg,
                [&[0xc6, 0x01, 0][..], PGP_PUB.as_bytes()].concat(),
                not_gpg,
            ),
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
            (KeyFormat::Gpg, vec![0x95, 0x00, 0x00], private),
            (KeyFormat::Gpg, vec![0xc5, 0x01, 0], private),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 0, 0xc5, 0x00], private),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 0, 0x9c, 0x00], private),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 0, 0xc7, 0x00], private),
            (KeyFormat::Gpg, vec![0x89, 0x01, 0], not_gpg),
            (KeyFormat::Gpg, vec![0x19, 0x01], not_gpg),
            (KeyFormat::Gpg, vec![0x18, 0x00], not_gpg),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 0, 0xc8, 0x01, 1], foreign),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 0, 0xcb, 0x01, 1], foreign),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 0, 0xc1, 0x00], foreign),
            (
                KeyFormat::Gpg,
                vec![0xc6, 0x01, 0, 0xcd, 0, 0xd2, 0x00],
                foreign,
            ),
            (KeyFormat::Gpg, vec![0xcd, 0x00, 0xc6, 0x00], not_gpg),
            (
                KeyFormat::Gpg,
                [&[0xc6, 0xc1, 0x05][..], &[0; 452]].concat(),
                not_gpg,
            ),
            (
                KeyFormat::Gpg,
                [&[0x99, 0x01, 0x00][..], &[0; 255]].concat(),
                not_gpg,
            ),
            (KeyFormat::Gpg, vec![0xc6, 0x05, 0], not_gpg),
            (KeyFormat::Gpg, vec![0xc6, 0xe1, 0, 0], not_gpg),
            (KeyFormat::Gpg, vec![0x9b, 0], not_gpg),
            (KeyFormat::Gpg, vec![0xc6, 0x01, 0, 0x00], not_gpg),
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
    fn a_site_keys_every_directory_from_the_root_down_is_checked() {
        let me = maknae_io::effective_uid();
        let t = tempfile::tempdir().unwrap();
        let top = t.path().canonicalize().unwrap();
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o755)).unwrap();
        let keys = top.join("etc/maknae/keys");
        std::fs::create_dir_all(&keys).unwrap();
        for d in ["etc", "etc/maknae", "etc/maknae/keys"] {
            std::fs::set_permissions(top.join(d), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let key = key_in(&keys, "k.pub", COSIGN_PUB, 0o644);
        assert_eq!(site_keys(std::slice::from_ref(&key), me, &top), Ok(()));
        for d in ["", "etc", "etc/maknae"] {
            let at = top.join(d);
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o757)).unwrap();
            let got = site_key(&key, me, &top);
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                matches!(&got, Err(RuntimeRefusal::KeyFile(p, why)) if *p == key.path && why.starts_with("insecure permissions")),
                "{d}: {got:?}"
            );
        }
        std::fs::rename(top.join("etc/maknae"), top.join("real")).unwrap();
        std::os::unix::fs::symlink(top.join("real"), top.join("etc/maknae")).unwrap();
        assert!(site_key(&key, me, &top).is_err());
        let dotted = SiteKey {
            path: top.join("etc/../real/keys/k.pub"),
            format: KeyFormat::Cosign,
        };
        assert_eq!(
            site_key(&dotted, me, &top),
            Err(RuntimeRefusal::KeyFile(
                dotted.path.clone(),
                "it is not a plain path".into()
            ))
        );
    }

    #[test]
    fn boot_warns_once_per_insecure_registry() {
        let insecure = maknae_config::parse_launch_file(concat!(
            "\n",
            "schema_version: 1\n",
            "registries:\n",
            "  mirrors:\n",
            "    docker.io:\n",
            "      endpoint: [\"http://cache.lab.example:8080\", \"https://harbor.lab.example\"]\n",
            "    ghcr.io:\n",
            "      endpoint: [\"http://cache.lab.example:8080\", \"http://plain.lab.example\"]\n",
            "  configs:\n",
            "    \"quay.io\":\n",
            "      tls:\n",
            "        insecure_skip_verify: false\n",
        ))
        .unwrap();
        let want = vec![
            Warning::InsecureRegistry("http://cache.lab.example:8080".into()),
            Warning::InsecureRegistry("http://plain.lab.example".into()),
        ];
        assert_eq!(check(&facts(), &insecure), Ok(want.clone()));
        assert_eq!(site_warnings(&insecure), want);
        assert_eq!(check(&facts(), &site()), Ok(vec![]));
        assert_eq!(
            Warning::InsecureRegistry("http://cache.lab.example:8080".into()).to_string(),
            "/etc/maknae-launch/launch.yaml registries: http://cache.lab.example:8080 is pulled from without TLS verification"
        );
    }

    #[test]
    fn a_writable_site_key_is_refused() {
        let me = maknae_io::effective_uid();
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let from = dir.parent().unwrap();
        let good = key_in(&dir, "good.pub", COSIGN_PUB, 0o644);
        assert_eq!(site_keys(std::slice::from_ref(&good), me, &dir), Ok(()));
        assert_eq!(site_keys(&[], me, &dir), Ok(()));
        assert_eq!(
            site_key(&good, me, &dir).unwrap().as_slice(),
            COSIGN_PUB.as_bytes()
        );

        let refused = |key: &SiteKey, owner: u32| match site_keys(
            &[good.clone(), key.clone()],
            owner,
            &dir,
        ) {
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
        assert!(site_keys(std::slice::from_ref(&good), me.wrapping_add(1), &dir).is_err());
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
        assert_eq!(
            refused(
                &SiteKey {
                    path: from.join("k.pub"),
                    format: KeyFormat::Cosign
                },
                me
            ),
            format!("it is not under {}", dir.display())
        );

        let said =
            RuntimeRefusal::KeyFile("/etc/maknae/k.pub".into(), "sentinel-807".into()).to_string();
        assert!(
            said.starts_with("the image key /etc/maknae/k.pub cannot be used (sentinel-807)"),
            "{said}"
        );
    }

    fn obligation(entries: &[(&str, WireAttr)]) -> WireObligation {
        let mut ob = WireObligation {
            id: "sentinel-807".into(),
            params: Default::default(),
            signature: None,
        };
        for (k, v) in entries {
            ob.params.insert((*k).into(), v.clone());
        }
        ob
    }

    fn site_checks(signature: bool, sbom: bool) -> ImageChecks {
        ImageChecks {
            signature,
            sbom,
            ..ImageChecks::default()
        }
    }

    fn verify(v: &str) -> WireAttr {
        WireAttr::Str(v.into())
    }

    #[test]
    fn a_site_check_cannot_be_loosened_by_an_entry() {
        let on = site_checks(true, true);
        for entry in [
            vec![],
            vec![
                (VERIFY_SIGNATURE, verify("optional")),
                (VERIFY_SBOM, verify("optional")),
            ],
            vec![
                (VERIFY_SIGNATURE, verify("required")),
                (VERIFY_SBOM, verify("required")),
            ],
        ] {
            assert_eq!(
                required(&on, &obligation(&entry)),
                Checks {
                    signature: true,
                    sbom: true
                },
                "{entry:?}"
            );
        }
        assert_eq!(
            required(
                &site_checks(true, false),
                &obligation(&[(VERIFY_SIGNATURE, verify("optional"))])
            ),
            Checks {
                signature: true,
                sbom: false
            }
        );
        assert_eq!(
            required(
                &site_checks(false, true),
                &obligation(&[(VERIFY_SBOM, verify("optional"))])
            ),
            Checks {
                signature: false,
                sbom: true
            }
        );
    }

    #[test]
    fn an_entry_can_tighten_a_check_the_site_turned_off() {
        let off = site_checks(false, false);
        let none = Checks {
            signature: false,
            sbom: false,
        };
        assert_eq!(required(&off, &obligation(&[])), none);
        assert_eq!(
            required(
                &off,
                &obligation(&[
                    (VERIFY_SIGNATURE, verify("optional")),
                    (VERIFY_SBOM, verify("optional"))
                ])
            ),
            none
        );
        for (key, want) in [
            (
                VERIFY_SIGNATURE,
                Checks {
                    signature: true,
                    sbom: false,
                },
            ),
            (
                VERIFY_SBOM,
                Checks {
                    signature: false,
                    sbom: true,
                },
            ),
        ] {
            for value in [
                verify("required"),
                verify("sentinel-807"),
                WireAttr::Int(0),
                WireAttr::List(vec!["optional".into()]),
            ] {
                assert_eq!(
                    required(&off, &obligation(&[(key, value.clone())])),
                    want,
                    "{key} {value:?}"
                );
            }
        }
    }

    #[test]
    fn a_check_without_its_key_format_has_no_keys() {
        let key = |format| SiteKey {
            path: "/etc/maknae/k".into(),
            format,
        };
        let cosign = [key(KeyFormat::Cosign)];
        let gpg = [key(KeyFormat::Gpg)];
        let checks = |signature, sbom| Checks { signature, sbom };
        for (c, keys, want) in [
            (checks(false, false), &[][..], Ok(())),
            (checks(true, false), &[][..], Err(ImageRefusal::NoKeys)),
            (checks(false, true), &[][..], Err(ImageRefusal::NoKeys)),
            (checks(true, false), &gpg[..], Ok(())),
            (checks(true, false), &cosign[..], Ok(())),
            (checks(false, true), &gpg[..], Err(ImageRefusal::NoKeys)),
            (checks(true, true), &gpg[..], Err(ImageRefusal::NoKeys)),
            (checks(false, true), &cosign[..], Ok(())),
            (checks(true, true), &cosign[..], Ok(())),
        ] {
            assert_eq!(keys_for(c, keys), want, "{c:?} {keys:?}");
        }
    }

    #[test]
    fn a_policy_scope_is_the_repository_alone() {
        let digest = format!("@sha256:{}", "a".repeat(64));
        for (image, want) in [
            ("reg.example/team/tool", "reg.example/team/tool"),
            ("reg.example/team/tool:1.2", "reg.example/team/tool"),
            ("127.0.0.1:5000/tool", "127.0.0.1:5000/tool"),
            ("127.0.0.1:5000/t/tool:v1", "127.0.0.1:5000/t/tool"),
            ("localhost/tool:1", "localhost/tool"),
        ] {
            assert_eq!(repository(&format!("{image}{digest}")), want, "{image}");
            assert_eq!(repository(image), want, "{image}");
        }
    }
}
