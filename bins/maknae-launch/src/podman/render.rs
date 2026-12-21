//! A signed `tool.launch` obligation, the compiled sandbox baseline, the mask set and the
//! placement, rendered as the argv of one `podman create` (#807).

use super::network::is_network_name;
use maknae_config::{
    ToolIsolation, ToolVolumeAccess, ToolVolumeScope, ToolWorkspaceAccess, SLOT_FILE_DIR,
};
use maknae_io::mask_walk::MaskSet;
use maknae_io::placement::PlacementView;
use maknae_proto::launch::confine::{CONFINE_PATH, PROXY_SOCKET, RULESET_PATH, STATUS_PATH};
use maknae_proto::launch::{VIA_NONE, VIA_PROXY};
use maknae_proto::{WireAttr, WireObligation};
use maknae_security::tool_launch;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

pub const TMP_SIZE: &str = "256m";
pub const PIDS_LIMIT: u32 = 1024;
pub const CONTAINER_HOME: &str = maknae_proto::launch::CONTAINER_HOME;
pub const CONTAINER_CREDENTIALS: &str = "/run/maknae/credentials";
pub const CONTAINER_NETRC: &str = "/home/maknae/.netrc";
pub const CONFINE_BINARY: &str = "/usr/libexec/maknae/maknae-confine";
pub const RULESET_FILE: &str = "confine";
pub const STATUS_FILE: &str = "status";
pub const PROXY_SOCKET_FILE: &str = "proxy.sock";
pub const TOOL_RUN_LABEL: &str = "maknae.tool-run";
const NO_NETWORK: &str = "none";

pub const RESERVED: [&str; 8] = maknae_proto::launch::RESERVED_CONTAINER_PATHS;

pub const RENDERED: [&str; 22] = [
    tool_launch::IMAGE_REF,
    tool_launch::ISOLATION,
    tool_launch::NETWORK_VIA,
    tool_launch::WORKSPACE_MODE,
    tool_launch::WORKSPACE_ROOT,
    tool_launch::WORKSPACE_MASK,
    tool_launch::EXECUTES_WORKSPACE,
    tool_launch::RESOURCES_CPUS,
    tool_launch::RESOURCES_MEMORY,
    tool_launch::PROGRAM,
    tool_launch::ARGV,
    tool_launch::STDIN_SHA256,
    tool_launch::FILES_PATH,
    tool_launch::FILES_SHA256,
    tool_launch::VOLUMES_NAME,
    tool_launch::VOLUMES_ACCESS,
    tool_launch::VOLUMES_SCOPE,
    tool_launch::VOLUMES_PATH,
    tool_launch::EPHEMERAL_PATH,
    tool_launch::TASK_PARTITION,
    tool_launch::TASK,
    tool_launch::CONVERSATION,
];

pub const CHECKED: [&str; 14] = [
    tool_launch::INVOCATION_ID,
    tool_launch::DEADLINE,
    tool_launch::ISSUED,
    tool_launch::SUBJECT_UID,
    tool_launch::SUBJECT_CONTEXT,
    tool_launch::WORKSPACE_DEV,
    tool_launch::WORKSPACE_INO,
    tool_launch::IMAGE_VERIFY_SIGNATURE,
    tool_launch::IMAGE_VERIFY_SBOM,
    tool_launch::CREDENTIAL,
    tool_launch::CREDENTIAL_SOURCE,
    tool_launch::CREDENTIAL_SERVER,
    tool_launch::CREDENTIAL_DELIVERY,
    tool_launch::PROXY_ADDRESS,
];

pub const NOT_RENDERED: [&str; 16] = [
    tool_launch::ENTRY,
    tool_launch::MODE,
    tool_launch::SHAPE,
    tool_launch::GRAMMAR_SHA256,
    tool_launch::SHAPE_SHA256,
    tool_launch::FORGE_BASE,
    tool_launch::FORGE_HEAD,
    tool_launch::LIFETIME_MAX,
    tool_launch::TIMEOUT,
    tool_launch::OUTPUT,
    tool_launch::OUTPUT_TO_MODEL,
    tool_launch::NETWORK_SITES,
    tool_launch::IMAGE_CREDENTIAL,
    tool_launch::IMAGE_CREDENTIAL_SOURCE,
    tool_launch::IMAGE_CREDENTIAL_SERVER,
    tool_launch::IMAGE_CREDENTIAL_DELIVERY,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Baseline {
    pub uid: u32,
    pub gid: u32,
    pub tmp_size: &'static str,
    pub pids_limit: u32,
    pub label: Vec<String>,
}

impl Baseline {
    pub fn new(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            tmp_size: TMP_SIZE,
            pids_limit: PIDS_LIMIT,
            label: Vec::new(),
        }
    }

    pub fn for_helper(uid: u32, gid: u32, label: Vec<String>) -> Self {
        Self {
            label,
            ..Self::new(uid, gid)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rootful {
    pub audience: String,
    pub tmpdir: PathBuf,
    pub proxy_socket: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub root: PathBuf,
    pub runroot: PathBuf,
    pub image_store: PathBuf,
    pub cgroup_parent: String,
    pub volumes: PathBuf,
    pub empty_file: PathBuf,
    pub empty_dir: PathBuf,
    pub conmon_pid: PathBuf,
    pub host_dirs: Vec<PathBuf>,
    pub confine: PathBuf,
    pub status: bool,
    pub rootful: Option<Rootful>,
}

impl Layout {
    pub fn roots(&self) -> super::conf::Roots {
        super::conf::Roots {
            root: self.root.clone(),
            runroot: self.runroot.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderRefusal {
    Vm,
    NoDigest,
    Unqualified,
    UnknownKey(String),
    Workspace,
    WorkspaceOverlapsHelper,
    Volume,
    NoVolumeKey,
    ReservedPath(String),
    Separator(String),
    Stdin,
    Malformed(&'static str),
}

pub fn is_classified(key: &str) -> bool {
    RENDERED.contains(&key) || CHECKED.contains(&key) || NOT_RENDERED.contains(&key)
}

pub(super) struct Params<'a>(pub(super) &'a BTreeMap<String, WireAttr>);

impl<'a> Params<'a> {
    fn str(&self, key: &'static str) -> Result<Option<&'a str>, RenderRefusal> {
        match self.0.get(key) {
            None => Ok(None),
            Some(WireAttr::Str(s)) => Ok(Some(s)),
            Some(_) => Err(RenderRefusal::Malformed(key)),
        }
    }

    fn need(&self, key: &'static str) -> Result<&'a str, RenderRefusal> {
        self.str(key)?.ok_or(RenderRefusal::Malformed(key))
    }

    pub(super) fn list(&self, key: &'static str) -> Result<&'a [String], RenderRefusal> {
        match self.0.get(key) {
            None => Ok(&[]),
            Some(WireAttr::List(items)) => Ok(items),
            Some(_) => Err(RenderRefusal::Malformed(key)),
        }
    }

    fn flag(&self, key: &'static str) -> Result<bool, RenderRefusal> {
        match self.0.get(key) {
            None => Ok(false),
            Some(WireAttr::Bool(b)) => Ok(*b),
            Some(_) => Err(RenderRefusal::Malformed(key)),
        }
    }
}

fn arg(parts: &[&OsStr]) -> OsString {
    let mut out = OsString::new();
    for part in parts {
        out.push(part);
    }
    out
}

fn text(s: &str) -> &OsStr {
    OsStr::new(s)
}

fn separator_free(path: &OsStr) -> Result<(), RenderRefusal> {
    if path.as_bytes().iter().any(|b| matches!(b, b':' | b',')) {
        return Err(RenderRefusal::Separator(
            path.to_string_lossy().into_owned(),
        ));
    }
    Ok(())
}

fn bind(src: &Path, dst: &Path, opts: &str) -> Result<OsString, RenderRefusal> {
    separator_free(src.as_os_str())?;
    separator_free(dst.as_os_str())?;
    Ok(arg(&[
        text("--volume="),
        src.as_os_str(),
        text(":"),
        dst.as_os_str(),
        text(":"),
        text(opts),
    ]))
}

fn plain_absolute(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|rest| {
        !rest.is_empty() && rest.split('/').all(|c| !matches!(c, "" | "." | ".."))
    })
}

fn within(inner: &str, outer: &str) -> bool {
    inner
        .strip_prefix(outer)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn overlaps(a: &str, b: &str) -> bool {
    within(a, b) || within(b, a)
}

fn mount_path<'a>(path: &'a str, workspace: Option<&str>) -> Result<&'a str, RenderRefusal> {
    if !plain_absolute(path) {
        return Err(RenderRefusal::Volume);
    }
    if RESERVED
        .iter()
        .copied()
        .chain(workspace)
        .any(|r| overlaps(path, r))
    {
        return Err(RenderRefusal::ReservedPath(path.to_string()));
    }
    Ok(path)
}

fn key_part(s: &str) -> Result<&str, RenderRefusal> {
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(RenderRefusal::NoVolumeKey);
    }
    Ok(s)
}

fn tasker_key(partition: Option<&str>) -> Result<String, RenderRefusal> {
    let (kind, id) = partition
        .and_then(|p| p.split_once('/'))
        .ok_or(RenderRefusal::NoVolumeKey)?;
    match kind {
        "users" | "agents" => Ok(format!("tasker-{kind}-{}", key_part(id)?)),
        _ => Err(RenderRefusal::NoVolumeKey),
    }
}

fn task_key(task: Option<&str>, conversation: Option<&str>) -> Result<String, RenderRefusal> {
    match (task, conversation) {
        (Some(task), _) => Ok(format!("task-{}", key_part(task)?)),
        (None, Some(conversation)) => Ok(format!("session-{}", key_part(conversation)?)),
        (None, None) => Err(RenderRefusal::NoVolumeKey),
    }
}

fn volume_name(name: &str) -> Result<&str, RenderRefusal> {
    if matches!(name, "" | "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RenderRefusal::Volume);
    }
    Ok(name)
}

fn memory_bytes(value: &str) -> Result<u64, RenderRefusal> {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let (n, unit) = value.split_at(digits);
    let (base, power): (u64, u32) = match unit {
        "B" => (1, 0),
        "K" | "KB" => (1000, 1),
        "M" | "MB" => (1000, 2),
        "G" | "GB" => (1000, 3),
        "T" | "TB" => (1000, 4),
        "Ki" | "KiB" => (1024, 1),
        "Mi" | "MiB" => (1024, 2),
        "Gi" | "GiB" => (1024, 3),
        "Ti" | "TiB" => (1024, 4),
        _ => return Err(RenderRefusal::Malformed(tool_launch::RESOURCES_MEMORY)),
    };
    n.parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| n.checked_mul(base.pow(power)))
        .ok_or(RenderRefusal::Malformed(tool_launch::RESOURCES_MEMORY))
}

fn cpus(value: &str) -> Result<&str, RenderRefusal> {
    let mut parts = value.split('.');
    let whole = parts.next().unwrap_or_default();
    let frac = parts.next();
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let nonzero = value.bytes().any(|b| matches!(b, b'1'..=b'9'));
    if digits(whole) && frac.is_none_or(digits) && parts.next().is_none() && nonzero {
        return Ok(value);
    }
    Err(RenderRefusal::Malformed(tool_launch::RESOURCES_CPUS))
}

pub fn image_by_digest(image: &str) -> Result<&str, RenderRefusal> {
    let digest = image
        .rsplit_once("@sha256:")
        .map(|(_, d)| d)
        .ok_or(RenderRefusal::NoDigest)?;
    if image.starts_with('-')
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RenderRefusal::NoDigest);
    }
    if maknae_config::validate_image_ref(image).is_err() {
        return Err(RenderRefusal::Unqualified);
    }
    Ok(image)
}

fn relative(rel: &Path) -> Result<&Path, RenderRefusal> {
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(RenderRefusal::Workspace);
    }
    Ok(rel)
}

pub(super) fn workspace_parts<'a>(
    p: &Params<'a>,
) -> Result<Option<(&'a str, &'static str)>, RenderRefusal> {
    let (root, access) = match (
        ToolWorkspaceAccess::parse(p.need(tool_launch::WORKSPACE_MODE)?),
        p.str(tool_launch::WORKSPACE_ROOT)?,
    ) {
        (Some(ToolWorkspaceAccess::None), None) => return Ok(None),
        (Some(mode @ (ToolWorkspaceAccess::Ro | ToolWorkspaceAccess::Rw)), Some(root)) => {
            (root, mode.as_str())
        }
        _ => return Err(RenderRefusal::Workspace),
    };
    let above_or_in = |r: &str| within(r, root) || (r != "/tmp" && within(root, r));
    if !plain_absolute(root) || RESERVED.iter().any(|r| above_or_in(r)) {
        return Err(RenderRefusal::Workspace);
    }
    Ok(Some((root, access)))
}

fn workspace_root<'a>(
    p: &Params<'a>,
    layout: &Layout,
) -> Result<Option<(&'a str, &'static str)>, RenderRefusal> {
    let Some((root, access)) = workspace_parts(p)? else {
        return Ok(None);
    };
    let at = Path::new(root);
    if layout
        .host_dirs
        .iter()
        .any(|d| at.starts_with(d) || d.starts_with(at))
    {
        return Err(RenderRefusal::WorkspaceOverlapsHelper);
    }
    Ok(Some((root, access)))
}

fn workspace_args(
    p: &Params,
    layout: &Layout,
    masks: &MaskSet,
    args: &mut Vec<OsString>,
) -> Result<Option<String>, RenderRefusal> {
    let Some((root, access)) = workspace_root(p, layout)? else {
        if masks.dirs.is_empty() && masks.files.is_empty() && masks.specials.is_empty() {
            return Ok(None);
        }
        return Err(RenderRefusal::Workspace);
    };
    let exec = if p.flag("executes_workspace")? {
        ""
    } else {
        "noexec,"
    };
    let opts = format!("{access},{exec}nosuid,nodev");
    let root_path = Path::new(root);
    args.push(bind(root_path, root_path, &opts)?);
    for dir in &masks.dirs {
        args.push(bind(
            &layout.empty_dir,
            &root_path.join(relative(dir)?),
            "ro",
        )?);
    }
    for file in masks.files.iter().chain(&masks.specials) {
        args.push(bind(
            &layout.empty_file,
            &root_path.join(relative(file)?),
            "ro",
        )?);
    }
    Ok(Some(root.to_string()))
}

const READ_ONLY: &str = "ro,noexec,nosuid,nodev";

fn input_path<'a>(
    path: &'a str,
    workspace: Option<&str>,
    taken: &[&str],
) -> Result<&'a str, RenderRefusal> {
    if !plain_absolute(path) {
        return Err(RenderRefusal::Malformed(tool_launch::FILES_PATH));
    }
    let slot = path != SLOT_FILE_DIR && within(path, SLOT_FILE_DIR);
    let reserved = !slot && RESERVED.iter().any(|r| overlaps(path, r));
    let placed = [CONTAINER_CREDENTIALS, CONTAINER_NETRC]
        .into_iter()
        .chain(workspace)
        .any(|r| overlaps(path, r));
    if reserved || placed {
        return Err(RenderRefusal::ReservedPath(path.to_string()));
    }
    if taken.iter().any(|t| overlaps(t, path)) {
        return Err(RenderRefusal::Volume);
    }
    Ok(path)
}

fn input_args<'a>(
    p: &Params<'a>,
    placement: &PlacementView,
    workspace: Option<&str>,
    mut taken: Vec<&'a str>,
    args: &mut Vec<OsString>,
) -> Result<(), RenderRefusal> {
    let paths = p.list(tool_launch::FILES_PATH)?;
    let hashes = p.list(tool_launch::FILES_SHA256)?;
    if paths.len() != hashes.len() {
        return Err(RenderRefusal::Malformed(tool_launch::FILES_SHA256));
    }
    for (path, hash) in paths.iter().zip(hashes) {
        let path = input_path(path, workspace, &taken)?;
        taken.push(path);
        let (_, placed) = placement
            .inputs
            .iter()
            .find(|(digest, _)| digest == hash)
            .ok_or(RenderRefusal::Malformed(tool_launch::FILES_SHA256))?;
        args.push(bind(placed, Path::new(path), READ_ONLY)?);
    }
    if let Some(dir) = &placement.credentials {
        args.push(bind(dir, Path::new(CONTAINER_CREDENTIALS), READ_ONLY)?);
    }
    if let Some(netrc) = &placement.netrc {
        args.push(bind(netrc, Path::new(CONTAINER_NETRC), READ_ONLY)?);
    }
    if let Some(env) = &placement.env {
        args.push(arg(&[text("--env-file="), env.as_os_str()]));
    }
    Ok(())
}

pub(super) fn mount_targets<'a>(
    p: &Params<'a>,
    workspace: Option<&str>,
) -> Result<Vec<&'a str>, RenderRefusal> {
    let names = p.list(tool_launch::VOLUMES_NAME)?;
    let paths = p.list(tool_launch::VOLUMES_PATH)?;
    if [
        p.list(tool_launch::VOLUMES_ACCESS)?.len(),
        p.list(tool_launch::VOLUMES_SCOPE)?.len(),
        paths.len(),
    ] != [names.len(); 3]
    {
        return Err(RenderRefusal::Volume);
    }
    let mut taken: Vec<&str> = Vec::new();
    for path in p.list(tool_launch::EPHEMERAL_PATH)?.iter().chain(paths) {
        let path = mount_path(path, workspace)?;
        if taken.iter().any(|t| overlaps(t, path)) {
            return Err(RenderRefusal::Volume);
        }
        taken.push(path);
    }
    Ok(taken)
}

pub(super) struct Volume<'a> {
    dir: PathBuf,
    pub(super) access: &'a str,
    pub(super) path: &'a str,
}

pub(super) fn volumes<'a>(p: &Params<'a>) -> Result<Vec<Volume<'a>>, RenderRefusal> {
    let names = p.list(tool_launch::VOLUMES_NAME)?;
    let access = p.list(tool_launch::VOLUMES_ACCESS)?;
    let scopes = p.list(tool_launch::VOLUMES_SCOPE)?;
    let paths = p.list(tool_launch::VOLUMES_PATH)?;
    let mut out = Vec::new();
    for (((name, access), scope), path) in names.iter().zip(access).zip(scopes).zip(paths) {
        let access = ToolVolumeAccess::parse(access)
            .ok_or(RenderRefusal::Volume)?
            .as_str();
        let key = match ToolVolumeScope::parse(scope).ok_or(RenderRefusal::Volume)? {
            ToolVolumeScope::Tasker => tasker_key(p.str(tool_launch::TASK_PARTITION)?)?,
            ToolVolumeScope::Task => {
                task_key(p.str(tool_launch::TASK)?, p.str(tool_launch::CONVERSATION)?)?
            }
        };
        out.push(Volume {
            dir: Path::new(&key).join(volume_name(name)?),
            access,
            path,
        });
    }
    Ok(out)
}

pub fn volume_dirs(signed: &WireObligation) -> Result<Vec<PathBuf>, RenderRefusal> {
    Ok(volumes(&Params(&signed.params))?
        .into_iter()
        .map(|v| v.dir)
        .collect())
}

fn mount_args(p: &Params, layout: &Layout, args: &mut Vec<OsString>) -> Result<(), RenderRefusal> {
    for path in p.list(tool_launch::EPHEMERAL_PATH)? {
        separator_free(OsStr::new(path))?;
        args.push(arg(&[
            text("--tmpfs="),
            text(path),
            text(":rw,noexec,nosuid,nodev,mode=0700,U"),
        ]));
    }
    for volume in volumes(p)? {
        args.push(bind(
            &layout.volumes.join(&volume.dir),
            Path::new(volume.path),
            &format!("{},noexec,nosuid,nodev", volume.access),
        )?);
    }
    Ok(())
}

pub fn global_args(layout: &Layout) -> Result<Vec<OsString>, RenderRefusal> {
    separator_free(layout.image_store.as_os_str())?;
    let mut args = vec![
        arg(&[text("--root="), layout.root.as_os_str()]),
        arg(&[text("--runroot="), layout.runroot.as_os_str()]),
    ];
    if let Some(rootful) = &layout.rootful {
        args.push(arg(&[text("--tmpdir="), rootful.tmpdir.as_os_str()]));
    }
    args.extend([
        arg(&[
            text("--storage-opt=additionalimagestore="),
            layout.image_store.as_os_str(),
        ]),
        "--cgroup-manager=cgroupfs".into(),
        "--events-backend=none".into(),
        "--default-mounts-file=/dev/null".into(),
    ]);
    Ok(args)
}

pub const TOOL_LABEL: &str = "--security-opt=label=type:maknae_tool_t";

/// The container label for a helper whose own SELinux context is `context`: an agent's helper
/// (`system_u`) labels by type alone; a person's keeps their SELinux user and role. A rootless
/// tool runs at the range's low level unless at least two categories lie between it and the high
/// level, in which case Podman picks the container's pair. An agent's helper runs in
/// `maknae_launch_t`, a person's in `maknae_launch_user_t` (#833).
pub fn tool_label(context: &str, agent: bool) -> Result<Vec<String>, String> {
    labelled(context, agent, None)
}

/// [`tool_label`] for one rootful launch: the tool runs at the range's low level plus a pair of
/// the categories above it chosen by `seed`, or at the low level alone where fewer than two lie
/// above it.
pub fn launch_label(context: &str, agent: bool, seed: [u8; 16]) -> Result<Vec<String>, String> {
    labelled(context, agent, Some(seed))
}

fn labelled(context: &str, agent: bool, seed: Option<[u8; 16]>) -> Result<Vec<String>, String> {
    let domain = if agent {
        "maknae_launch_t"
    } else {
        "maknae_launch_user_t"
    };
    label_from(context, Some(domain), seed)
}

/// The tool's label for a launch the kernel ordered (#874): an agent's tool is `maknae_tool_t`
/// whatever the context; a person's runs under the signed caller context's user and role, at a
/// level within its range, and is refused without one.
pub fn launch_label_for(
    audience: maknae_vault::Audience,
    context: Option<&str>,
    seed: [u8; 16],
) -> Result<Vec<String>, String> {
    match audience {
        maknae_vault::Audience::Agents => Ok(vec![TOOL_LABEL.into()]),
        maknae_vault::Audience::People => {
            let context = context.ok_or("the launch carries no signed caller context")?;
            label_from(context, None, Some(seed))
        }
    }
}

/// `domain`, when given, is the type the context must carry.
fn label_from(
    context: &str,
    domain: Option<&str>,
    seed: Option<[u8; 16]>,
) -> Result<Vec<String>, String> {
    let bad = || match domain {
        Some(domain) => format!(
            "the helper's SELinux context {context:?} is not <user>:<role>:{domain}:<range>"
        ),
        None => {
            format!("the caller's SELinux context {context:?} is not <user>:<role>:<type>:<range>")
        }
    };
    let ctx = context.trim_end_matches(['\0', '\n']);
    let mut parts = ctx.splitn(4, ':');
    let (Some(user), Some(role), Some(kind), Some(range)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let name = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let typed = match domain {
        Some(domain) => kind == domain,
        None => name(kind),
    };
    if !(name(user) && name(role)) || !typed || !mls_range(range) {
        return Err(bad());
    }
    if user == "system_u" {
        return Ok(vec![TOOL_LABEL.into()]);
    }
    let (low, high) = range.split_once('-').unwrap_or((range, range));
    let (sens, low_cats) = categories(low).ok_or_else(bad)?;
    let (_, high_cats) = categories(high).ok_or_else(bad)?;
    let above: Vec<u16> = high_cats.difference(&low_cats).copied().collect();
    let mut label = vec![
        format!("--security-opt=label=user:{user}"),
        format!("--security-opt=label=role:{role}"),
        TOOL_LABEL.into(),
    ];
    let level = match (seed, above.len()) {
        (None, 2..) => None,
        (Some(seed), 2..) => {
            let mut cats = low_cats;
            cats.extend(pair(&above, seed));
            Some(level_of(sens, &cats))
        }
        _ => Some(low.to_owned()),
    };
    label.extend(level.map(|l| format!("--security-opt=label=level:{l}")));
    Ok(label)
}

const REQUIRED: [&str; 3] = [
    "--read-only",
    "--cap-drop=all",
    "--security-opt=no-new-privileges",
];
/// Options whose value may follow as the next argument.
const VALUED: [&str; 11] = [
    "--security-opt",
    "--user",
    "-u",
    "--cap-add",
    "--userns",
    "--pid",
    "--network",
    "--net",
    "--ipc",
    "--uts",
    "--cgroupns",
];
/// The options the render emits with no value; any other must be joined to its value.
const BARE: [&str; 4] = [
    "--read-only",
    "--no-healthcheck",
    "--no-hosts",
    "--interactive",
];

/// A namespace option's allowed value: no network. The rootful render joins no other namespace.
fn allowed_namespace(name: &str, value: Option<&str>) -> Option<bool> {
    let allowed = match name {
        "--network" | "--net" => value == Some("none"),
        "--userns" | "--pid" | "--ipc" | "--uts" | "--cgroupns" => false,
        _ => return None,
    };
    Some(allowed)
}

/// The `--security-opt` values a rootful launch may carry: no new privileges, and the tool
/// type with the person's user, role and level.
fn allowed_security_opt(value: &str) -> bool {
    value == "no-new-privileges"
        || Some(value) == TOOL_LABEL.strip_prefix("--security-opt=")
        || ["label=user:", "label=role:", "label=level:"]
            .iter()
            .any(|p| value.strip_prefix(p).is_some_and(|v| !v.is_empty()))
}

/// The options before the tool's `--`, each with its value whether joined by `=` or given as
/// the next argument.
fn options(args: &[OsString]) -> Vec<(String, Option<String>)> {
    let mut flags = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .take_while(|a| a != "--");
    let mut out = Vec::new();
    while let Some(flag) = flags.next() {
        if let Some(user) = flag.strip_prefix("-u").filter(|_| !flag.starts_with("--")) {
            if !user.is_empty() {
                out.push(("-u".to_owned(), Some(user.to_owned())));
                continue;
            }
        }
        match flag.split_once('=') {
            Some((name, value)) => out.push((name.to_owned(), Some(value.to_owned()))),
            _ if VALUED.contains(&flag.as_str()) => {
                let value = flags.next();
                out.push((flag, value));
            }
            _ => out.push((flag, None)),
        }
    }
    out
}

/// A `podman create` argv a rootful launch may run (#874): read up to the `--` before the
/// tool's own argv, it runs as one non-root user, read-only, with every capability dropped and
/// none added, no privilege gained, no namespace but its own, only the allowed `--security-opt`s,
/// and every other option joined to its value.
pub fn hardened(args: &[OsString]) -> Result<(), String> {
    let opts = options(args);
    let has = |name: &str, value: Option<&str>| {
        opts.iter().any(|(n, v)| n == name && v.as_deref() == value)
    };
    let shown = |name: &str, value: &Option<String>| match value {
        Some(v) => format!("{name}={v}"),
        None => name.to_owned(),
    };
    for (name, value) in &opts {
        let refused = match name.as_str() {
            "--security-opt" => !value.as_deref().is_some_and(allowed_security_opt),
            "--privileged" => value.as_deref() != Some("false"),
            "--read-only" => !matches!(value.as_deref(), None | Some("true")),
            "--cap-add" => true,
            n => match allowed_namespace(n, value.as_deref()) {
                Some(allowed) => !allowed,
                None => n.starts_with('-') && value.is_none() && !BARE.contains(&n),
            },
        };
        if refused {
            return Err(format!("{} is rendered", shown(name, value)));
        }
    }
    let required = [
        ("--read-only", None),
        ("--cap-drop", Some("all")),
        ("--security-opt", Some("no-new-privileges")),
    ];
    for (flag, (name, value)) in REQUIRED.iter().zip(required) {
        if !has(name, value) && !(name == "--read-only" && has(name, Some("true"))) {
            return Err(format!("{flag} is not rendered"));
        }
    }
    let users: Vec<&str> = opts
        .iter()
        .filter(|(n, _)| n == "--user" || n == "-u")
        .map(|(_, v)| v.as_deref().unwrap_or(""))
        .collect();
    let ids = |user: &str| {
        let (uid, gid) = user.split_once(':')?;
        Some((uid.parse::<u32>().ok()?, gid.parse::<u32>().ok()?))
    };
    match users.as_slice() {
        [user] => match ids(user) {
            Some((uid, _)) if uid != 0 => Ok(()),
            Some(_) => Err("the tool would run as uid 0".into()),
            None => Err(format!("--user={user} is not <uid>:<gid>")),
        },
        _ => Err(format!(
            "{} --user flags are rendered, not one",
            users.len()
        )),
    }
}

const MAX_CATEGORY: u16 = 1023;

/// A level's sensitivity and its categories, at most `c0` to `c1023`.
fn categories(level: &str) -> Option<(&str, std::collections::BTreeSet<u16>)> {
    let (sens, cats) = level.split_once(':').unwrap_or((level, ""));
    let number = |c: &str| {
        c.strip_prefix('c')?
            .parse::<u16>()
            .ok()
            .filter(|n| *n <= MAX_CATEGORY)
    };
    let mut set = std::collections::BTreeSet::new();
    for run in cats.split(',').filter(|r| !r.is_empty()) {
        match run.split_once('.') {
            Some((a, b)) => set.extend(number(a)?..=number(b)?),
            None => {
                set.insert(number(run)?);
            }
        }
    }
    Some((sens, set))
}

fn pair(above: &[u16], seed: [u8; 16]) -> [u16; 2] {
    let draw = |bytes: &[u8]| {
        let mut word = [0u8; 8];
        word.copy_from_slice(bytes);
        u64::from_le_bytes(word)
    };
    let n = above.len() as u64;
    let first = draw(&seed[..8]) % n;
    let mut second = draw(&seed[8..]) % (n - 1);
    if second >= first {
        second += 1;
    }
    [above[first as usize], above[second as usize]]
}

fn level_of(sens: &str, cats: &std::collections::BTreeSet<u16>) -> String {
    let list: Vec<String> = cats.iter().map(|c| format!("c{c}")).collect();
    format!("{sens}:{}", list.join(","))
}

fn mls_range(range: &str) -> bool {
    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    let category = |c: &str| c.strip_prefix('c').is_some_and(number);
    let level = |l: &str| {
        let (sens, cats) = l.split_once(':').unwrap_or((l, ""));
        sens.strip_prefix('s').is_some_and(number)
            && (cats.is_empty()
                || cats.split(',').all(|run| match run.split_once('.') {
                    Some((a, b)) => category(a) && category(b),
                    None => category(run),
                }))
    };
    let mut levels = range.split('-');
    levels.clone().count() <= 2 && levels.all(level)
}

fn baseline_args(base: &Baseline, layout: &Layout, name: &str, network: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "create".into(),
        format!("--name={name}").into(),
        "--pull=never".into(),
        format!("--network={network}").into(),
    ];
    if layout.rootful.is_none() {
        args.push("--userns=keep-id".into());
    }
    args.extend(
        [
            format!("--user={}:{}", base.uid, base.gid),
            "--read-only".into(),
            "--read-only-tmpfs=false".into(),
            "--cap-drop=all".into(),
            "--security-opt=no-new-privileges".into(),
            format!("--pids-limit={}", base.pids_limit),
            format!("--cgroup-parent={}", layout.cgroup_parent),
            "--log-driver=none".into(),
            format!("--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={}", base.tmp_size),
            format!("--tmpfs={CONTAINER_HOME}:rw,noexec,nosuid,nodev,mode=0700,U"),
            format!("--env=HOME={CONTAINER_HOME}"),
            format!("--entrypoint={CONFINE_PATH}"),
            "--image-volume=ignore".into(),
            "--no-healthcheck".into(),
            "--systemd=false".into(),
            "--no-hosts".into(),
            "--http-proxy=false".into(),
        ]
        .map(OsString::from),
    );
    args.push(arg(&[
        text("--conmon-pidfile="),
        layout.conmon_pid.as_os_str(),
    ]));
    args.extend(base.label.iter().map(OsString::from));
    if let Some(rootful) = &layout.rootful {
        args.push(format!("--label={TOOL_RUN_LABEL}={}", rootful.audience).into());
    }
    args
}

/// `maknae-confine` and the launch's placed ruleset, each bound read-only under `/.maknae`, and
/// when [`Layout::status`] is set the status file confine reports a refusal in.
fn confine_args(
    layout: &Layout,
    placement: &PlacementView,
) -> Result<Vec<OsString>, RenderRefusal> {
    let absolute = |p: &Path| p.to_str().is_some_and(plain_absolute);
    if !absolute(&layout.confine) || !absolute(&placement.dir) {
        return Err(RenderRefusal::Malformed("confine"));
    }
    let mut args = vec![
        bind(&layout.confine, Path::new(CONFINE_PATH), "ro")?,
        bind(
            &placement.dir.join(RULESET_FILE),
            Path::new(RULESET_PATH),
            "ro",
        )?,
    ];
    if layout.status {
        args.push(bind(
            &placement.dir.join(STATUS_FILE),
            Path::new(STATUS_PATH),
            "rw,noexec,nosuid,nodev",
        )?);
    }
    Ok(args)
}

/// The `--network` value, and for a proxied rootful tool the bind of its proxy socket.
fn sandbox<'a>(
    p: &Params,
    network: Option<&'a str>,
    rootful: Option<&Rootful>,
) -> Result<(&'a str, Option<OsString>), RenderRefusal> {
    match ToolIsolation::parse(p.need(tool_launch::ISOLATION)?) {
        Some(ToolIsolation::Container) => {}
        Some(ToolIsolation::Vm) => return Err(RenderRefusal::Vm),
        None => return Err(RenderRefusal::Malformed(tool_launch::ISOLATION)),
    }
    match (p.need(tool_launch::NETWORK_VIA)?, network, rootful) {
        (VIA_NONE, None, _) => Ok((NO_NETWORK, None)),
        (VIA_PROXY, Some(name), None) if is_network_name(name) => Ok((name, None)),
        (VIA_PROXY, None, Some(rootful)) => Ok((
            NO_NETWORK,
            Some(bind(
                &rootful.proxy_socket,
                Path::new(PROXY_SOCKET),
                "rw,noexec,nosuid,nodev",
            )?),
        )),
        _ => Err(RenderRefusal::Malformed(tool_launch::NETWORK_VIA)),
    }
}

pub fn render(
    signed: &WireObligation,
    base: &Baseline,
    layout: &Layout,
    placement: &PlacementView,
    masks: &MaskSet,
    name: &str,
    network: Option<&str>,
) -> Result<Vec<OsString>, RenderRefusal> {
    if signed.id != tool_launch::ID {
        return Err(RenderRefusal::Malformed("id"));
    }
    if let Some(key) = signed.params.keys().find(|k| !is_classified(k)) {
        return Err(RenderRefusal::UnknownKey(key.clone()));
    }
    if !plain_absolute(&layout.cgroup_parent) || within(&layout.cgroup_parent, "/sys") {
        return Err(RenderRefusal::Malformed("cgroup_parent"));
    }
    let p = Params(&signed.params);
    let (network, proxy_socket) = sandbox(&p, network, layout.rootful.as_ref())?;
    let image = image_by_digest(p.need(tool_launch::IMAGE_REF)?)?;
    let program = p.need(tool_launch::PROGRAM)?;
    let argv = p.list(tool_launch::ARGV)?;
    let mut args = global_args(layout)?;
    args.extend(baseline_args(base, layout, name, network));
    args.extend(confine_args(layout, placement)?);
    args.extend(proxy_socket);
    match (p.str(tool_launch::STDIN_SHA256)?, &placement.stdin) {
        (Some(_), Some(_)) => args.push("--interactive".into()),
        (None, None) => {}
        _ => return Err(RenderRefusal::Stdin),
    }
    let workspace = workspace_args(&p, layout, masks, &mut args)?;
    let taken = mount_targets(&p, workspace.as_deref())?;
    input_args(&p, placement, workspace.as_deref(), taken, &mut args)?;
    mount_args(&p, layout, &mut args)?;
    args.push(arg(&[
        text("--workdir="),
        text(workspace.as_deref().unwrap_or(CONTAINER_HOME)),
    ]));
    if let Some(value) = p.str(tool_launch::RESOURCES_CPUS)? {
        args.push(format!("--cpus={}", cpus(value)?).into());
    }
    if let Some(value) = p.str(tool_launch::RESOURCES_MEMORY)? {
        args.push(format!("--memory={}", memory_bytes(value)?).into());
    }
    args.push(image.into());
    args.push("--".into());
    args.push(program.into());
    args.extend(argv.iter().map(OsString::from));
    Ok(args)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_io::anchor::{open_anchor, StrategyPref};
    use maknae_io::checks::AnchorRequired;
    use maknae_io::credential::{CredentialSlot, LaunchCredentials};
    use maknae_io::{MaknaeSecretBytes, RamLocks, Zeroizing};

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const WS: &str = "/home/alice/ws";

    fn image() -> String {
        format!("reg.example/rust@sha256:{DIGEST}")
    }

    fn s(v: &str) -> WireAttr {
        WireAttr::Str(v.to_string())
    }

    fn l(v: &[&str]) -> WireAttr {
        WireAttr::List(v.iter().map(|t| (*t).to_string()).collect())
    }

    fn launch(pairs: &[(&str, WireAttr)]) -> WireObligation {
        let mut params: BTreeMap<String, WireAttr> = [
            ("image.ref", s(&image())),
            ("isolation", s("container")),
            ("network.via", s("none")),
            ("network.sites", WireAttr::Set(Vec::new())),
            ("workspace.mode", s("rw")),
            ("workspace.root", s(WS)),
            ("workspace.mask", l(&[])),
            ("workspace.dev", WireAttr::Int(7)),
            ("workspace.ino", WireAttr::Int(11)),
            ("executes_workspace", WireAttr::Bool(false)),
            ("program", s("cargo")),
            ("argv", l(&["build", "--release"])),
            ("volumes.name", l(&[])),
            ("volumes.access", l(&[])),
            ("volumes.scope", l(&[])),
            ("volumes.path", l(&[])),
            ("subject.uid", WireAttr::Int(1000)),
            ("invocation.id", s("00112233445566778899aabbccddeeff")),
            ("deadline", WireAttr::Int(10)),
            ("issued", WireAttr::Int(1)),
            ("entry", s("rust-build")),
            ("mode", s("open")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        for (k, v) in pairs {
            params.insert((*k).to_string(), v.clone());
        }
        WireObligation {
            id: "tool.launch".into(),
            params,
            signature: None,
        }
    }

    fn without(mut ob: WireObligation, keys: &[&str]) -> WireObligation {
        for k in keys {
            ob.params.remove(*k);
        }
        ob
    }

    fn layout() -> Layout {
        Layout {
            root: "/run/maknae-launch/1000/l-1/root".into(),
            runroot: "/run/maknae-launch/1000/l-1/runroot".into(),
            image_store: "/var/lib/maknae-launch/1000/storage".into(),
            cgroup_parent: "/user.slice/maknae-launch@1000.service/launch-1".into(),
            volumes: "/var/lib/maknae-launch/1000/volumes".into(),
            empty_file: "/run/maknae-launch/1000/empty".into(),
            empty_dir: "/run/maknae-launch/1000/empty.d".into(),
            conmon_pid: "/run/maknae-launch/1000/l-1/conmon.pid".into(),
            host_dirs: HOST_DIRS.iter().map(PathBuf::from).collect(),
            confine: CONFINE_BINARY.into(),
            status: true,
            rootful: None,
        }
    }

    const RUN: &str = "/run/maknae-tool-run/people/1000";
    const STATE: &str = "/var/lib/maknae-tool-run/people/1000";

    fn rootful_layout() -> Layout {
        let run = |rel: &str| PathBuf::from(format!("{RUN}/l-1/{rel}"));
        Layout {
            root: format!("{STATE}/launches/l-1/root").into(),
            runroot: run("runroot"),
            image_store: format!("{STATE}/images").into(),
            cgroup_parent: "/system.slice/maknae-tool-run.service/launches/l-1".into(),
            volumes: format!("{STATE}/volumes").into(),
            empty_file: run("empty"),
            empty_dir: run("empty.d"),
            conmon_pid: run("conmon.pid"),
            host_dirs: vec![RUN.into(), STATE.into()],
            confine: CONFINE_BINARY.into(),
            status: true,
            rootful: Some(Rootful {
                audience: "people".into(),
                tmpdir: run("tmp"),
                proxy_socket: run("proxy.sock"),
            }),
        }
    }

    const PLACED: &str = "/run/maknae-launch/1000/l-1/placed";

    fn bare() -> PlacementView {
        PlacementView {
            dir: PLACED.into(),
            ..PlacementView::default()
        }
    }

    const HOST_DIRS: [&str; 8] = [
        "/run/maknae-launch/1000",
        "/run/maknae-launch/1000/launches",
        "/run/maknae-launch/1000/store-runroot",
        "/run/maknae-launch/1000/store-tmp",
        "/var/lib/maknae-launch/1000",
        "/var/lib/maknae-launch/1000/storage",
        "/var/lib/maknae-launch/1000/pull-tmp",
        "/var/lib/maknae-launch/1000/volumes",
    ];

    #[test]
    fn a_workspace_overlapping_the_helpers_own_directories_is_refused() {
        for dir in HOST_DIRS {
            for root in [dir.to_owned(), format!("{dir}/ws")] {
                assert_eq!(
                    go(&launch(&[("workspace.root", s(&root))])),
                    Err(RenderRefusal::WorkspaceOverlapsHelper),
                    "{root}"
                );
            }
        }
        for root in ["/var/lib/maknae-launch", "/var/lib"] {
            assert_eq!(
                go(&launch(&[("workspace.root", s(root))])),
                Err(RenderRefusal::WorkspaceOverlapsHelper),
                "{root}"
            );
        }
        for root in [
            "/var/lib/maknae-launch/100",
            "/var/lib/maknae-launch/1000x",
            "/var/lib/maknae-launch/1000-ws",
            "/var/lib/maknae-launch-ws",
            "/srv/ws",
        ] {
            assert!(
                go(&launch(&[("workspace.root", s(root))])).is_ok(),
                "{root}"
            );
        }
    }

    fn base() -> Baseline {
        Baseline::new(1000, 1001)
    }

    #[test]
    fn a_helpers_baseline_is_its_uid_gid_and_label_whatever_the_uid() {
        assert_eq!(
            Baseline::for_helper(1000, 1001, Vec::new()),
            Baseline::new(1000, 1001)
        );
        assert_eq!(Baseline::for_helper(0, 0, Vec::new()), Baseline::new(0, 0));
        assert_eq!(
            Baseline::for_helper(1000, 1001, vec![TOOL_LABEL.into()]),
            Baseline {
                label: vec![TOOL_LABEL.into()],
                ..Baseline::new(1000, 1001)
            }
        );
        assert!(Baseline::new(1000, 1001).label.is_empty());
        let root = go_with(
            &launch(&[]),
            &Baseline::for_helper(0, 0, Vec::new()),
            &layout(),
            &bare(),
            &MaskSet::default(),
        )
        .unwrap();
        assert!(
            has(&root, "--userns=keep-id"),
            "only a rootful layout drops it"
        );
    }

    #[test]
    fn a_layouts_roots_are_its_root_and_runroot() {
        assert_eq!(
            layout().roots(),
            crate::podman::conf::Roots::within(Path::new("/run/maknae-launch/1000/l-1"))
        );
    }

    fn go(ob: &WireObligation) -> Result<Vec<String>, RenderRefusal> {
        go_with(ob, &base(), &layout(), &bare(), &MaskSet::default())
    }

    fn go_with(
        ob: &WireObligation,
        base: &Baseline,
        layout: &Layout,
        placement: &PlacementView,
        masks: &MaskSet,
    ) -> Result<Vec<String>, RenderRefusal> {
        render(ob, base, layout, placement, masks, "maknae-l-1", None)
            .map(|args| args.into_iter().map(|a| a.into_string().unwrap()).collect())
    }

    fn has(args: &[String], want: &str) -> bool {
        args.iter().any(|a| a == want)
    }

    fn all_volumes(args: &[String]) -> Vec<&str> {
        args.iter()
            .filter_map(|a| a.strip_prefix("--volume="))
            .collect()
    }

    /// The binds of the launch itself, without the three under `/.maknae` every render carries.
    fn volumes(args: &[String]) -> Vec<&str> {
        all_volumes(args)
            .into_iter()
            .filter(|v| !v.contains(":/.maknae/"))
            .collect()
    }

    fn masks() -> MaskSet {
        MaskSet {
            dirs: vec!["secrets".into(), "a/b".into()],
            files: vec![".env".into(), "app/.env".into()],
            specials: vec!["run/sock".into()],
            ancestors: Vec::new(),
        }
    }

    fn placed() -> PlacementView {
        PlacementView {
            dir: PLACED.into(),
            env: Some("/run/maknae-launch/1000/l-1/placed/env".into()),
            credentials: Some("/run/maknae-launch/1000/l-1/placed/credentials".into()),
            netrc: Some("/run/maknae-launch/1000/l-1/placed/netrc".into()),
            stdin: None,
            inputs: vec![(
                DIGEST.to_string(),
                format!("/run/maknae-launch/1000/l-1/placed/inputs/{DIGEST}").into(),
            )],
        }
    }

    fn fed() -> PlacementView {
        PlacementView {
            stdin: Some("/run/maknae-launch/1000/l-1/placed/stdin".into()),
            ..placed()
        }
    }

    fn rust_build() -> WireObligation {
        launch(&[
            ("volumes.name", l(&["cargo_registry", "cargo_target"])),
            ("volumes.access", l(&["rw", "rw"])),
            ("volumes.scope", l(&["tasker", "task"])),
            (
                "volumes.path",
                l(&["/usr/local/cargo/registry", "/var/cache/cargo-target"]),
            ),
            ("ephemeral.path", l(&["/root", "/var/lib/gh"])),
            ("task.partition", s("users/1000")),
            ("conversation", s("c0ffee-01")),
            ("resources.cpus", s("2.5")),
            ("resources.memory", s("1Gi")),
        ])
    }

    fn fixtures() -> Vec<(WireObligation, Baseline, Layout, PlacementView, MaskSet)> {
        let shaped = launch(&[
            ("stdin.sha256", s(DIGEST)),
            ("files.path", l(&["/run/maknae/slots/body"])),
            ("files.sha256", l(&[DIGEST])),
            ("workspace.mode", s("ro")),
            ("executes_workspace", WireAttr::Bool(true)),
        ]);
        let none = without(
            launch(&[("workspace.mode", s("none"))]),
            &["workspace.root", "workspace.dev", "workspace.ino"],
        );
        vec![
            (launch(&[]), base(), layout(), bare(), MaskSet::default()),
            (launch(&[]), base(), rootful_layout(), placed(), masks()),
            (shaped.clone(), base(), layout(), fed(), masks()),
            (shaped, base(), rootful_layout(), fed(), MaskSet::default()),
            (rust_build(), base(), layout(), placed(), masks()),
            (rust_build(), base(), rootful_layout(), placed(), masks()),
            (none, base(), layout(), bare(), MaskSet::default()),
        ]
    }

    fn baseline_args(rootful: bool) -> Vec<String> {
        let mut want = match rootful {
            false => vec![
                "--root=/run/maknae-launch/1000/l-1/root",
                "--runroot=/run/maknae-launch/1000/l-1/runroot",
                "--storage-opt=additionalimagestore=/var/lib/maknae-launch/1000/storage",
            ],
            true => vec![
                "--root=/var/lib/maknae-tool-run/people/1000/launches/l-1/root",
                "--runroot=/run/maknae-tool-run/people/1000/l-1/runroot",
                "--tmpdir=/run/maknae-tool-run/people/1000/l-1/tmp",
                "--storage-opt=additionalimagestore=/var/lib/maknae-tool-run/people/1000/images",
            ],
        };
        want.extend([
            "--cgroup-manager=cgroupfs",
            "--events-backend=none",
            "--default-mounts-file=/dev/null",
            "create",
            "--name=maknae-l-1",
            "--pull=never",
            "--network=none",
        ]);
        if !rootful {
            want.push("--userns=keep-id");
        }
        let (parent, conmon) = match rootful {
            false => (
                "--cgroup-parent=/user.slice/maknae-launch@1000.service/launch-1",
                "--conmon-pidfile=/run/maknae-launch/1000/l-1/conmon.pid",
            ),
            true => (
                "--cgroup-parent=/system.slice/maknae-tool-run.service/launches/l-1",
                "--conmon-pidfile=/run/maknae-tool-run/people/1000/l-1/conmon.pid",
            ),
        };
        want.extend([
            "--user=1000:1001",
            "--read-only",
            "--read-only-tmpfs=false",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
            "--pids-limit=1024",
            parent,
            "--log-driver=none",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m",
            "--tmpfs=/home/maknae:rw,noexec,nosuid,nodev,mode=0700,U",
            "--env=HOME=/home/maknae",
            "--entrypoint=/.maknae/maknae-confine",
            "--image-volume=ignore",
            "--no-healthcheck",
            "--systemd=false",
            "--no-hosts",
            "--http-proxy=false",
            conmon,
        ]);
        if rootful {
            want.push("--label=maknae.tool-run=people");
        }
        want.into_iter().map(String::from).collect()
    }

    #[test]
    fn the_baseline_is_always_rendered() {
        let mut want = baseline_args(false);
        want.extend(
            [
                "--volume=/usr/libexec/maknae/maknae-confine:/.maknae/maknae-confine:ro",
                "--volume=/run/maknae-launch/1000/l-1/placed/confine:/.maknae/confine:ro",
                "--volume=/run/maknae-launch/1000/l-1/placed/status:/.maknae/status:rw,noexec,nosuid,nodev",
                "--volume=/home/alice/ws:/home/alice/ws:rw,noexec,nosuid,nodev",
                "--workdir=/home/alice/ws",
                &image(),
                "--",
                "cargo",
                "build",
                "--release",
            ]
            .map(String::from),
        );
        assert_eq!(go(&launch(&[])).unwrap(), want);
        for (ob, base, layout, placement, masks) in fixtures() {
            let got = go_with(&ob, &base, &layout, &placement, &masks).unwrap();
            let want = baseline_args(layout.rootful.is_some());
            assert_eq!(got[..want.len()], want[..]);
            let workdir = match ob.params.get("workspace.root") {
                Some(WireAttr::Str(root)) => format!("--workdir={root}"),
                _ => "--workdir=/home/maknae".to_string(),
            };
            let at = got.iter().position(|a| a.starts_with("--workdir")).unwrap();
            assert_eq!(got[at], workdir);
            assert!(!got[at + 1..].iter().any(|a| a.starts_with("--workdir")));
            assert_eq!(
                got.iter().filter(|a| a.starts_with("--entrypoint")).count(),
                1
            );
            assert_eq!(base.tmp_size, "256m");
            assert_eq!(base.pids_limit, 1024);
        }
    }

    #[test]
    fn the_whole_launch_renders_in_order() {
        let ob = launch(&[
            ("stdin.sha256", s(DIGEST)),
            ("files.path", l(&["/run/maknae/slots/body"])),
            ("files.sha256", l(&[DIGEST])),
            ("volumes.name", l(&["cargo_registry", "cargo_target"])),
            ("volumes.access", l(&["ro", "rw"])),
            ("volumes.scope", l(&["tasker", "task"])),
            (
                "volumes.path",
                l(&["/usr/local/cargo/registry", "/var/cache/cargo-target"]),
            ),
            ("ephemeral.path", l(&["/root"])),
            ("task.partition", s("agents/hobi")),
            ("task", s("0a1b")),
            ("resources.cpus", s("2")),
            ("resources.memory", s("512Mi")),
        ]);
        let got = go_with(&ob, &base(), &layout(), &fed(), &masks()).unwrap();
        let mut want = baseline_args(false);
        want.extend(
            [
                "--volume=/usr/libexec/maknae/maknae-confine:/.maknae/maknae-confine:ro",
                "--volume=/run/maknae-launch/1000/l-1/placed/confine:/.maknae/confine:ro",
                "--volume=/run/maknae-launch/1000/l-1/placed/status:/.maknae/status:rw,noexec,nosuid,nodev",
                "--interactive",
                "--volume=/home/alice/ws:/home/alice/ws:rw,noexec,nosuid,nodev",
                "--volume=/run/maknae-launch/1000/empty.d:/home/alice/ws/secrets:ro",
                "--volume=/run/maknae-launch/1000/empty.d:/home/alice/ws/a/b:ro",
                "--volume=/run/maknae-launch/1000/empty:/home/alice/ws/.env:ro",
                "--volume=/run/maknae-launch/1000/empty:/home/alice/ws/app/.env:ro",
                "--volume=/run/maknae-launch/1000/empty:/home/alice/ws/run/sock:ro",
                &format!("--volume=/run/maknae-launch/1000/l-1/placed/inputs/{DIGEST}:/run/maknae/slots/body:ro,noexec,nosuid,nodev"),
                "--volume=/run/maknae-launch/1000/l-1/placed/credentials:/run/maknae/credentials:ro,noexec,nosuid,nodev",
                "--volume=/run/maknae-launch/1000/l-1/placed/netrc:/home/maknae/.netrc:ro,noexec,nosuid,nodev",
                "--env-file=/run/maknae-launch/1000/l-1/placed/env",
                "--tmpfs=/root:rw,noexec,nosuid,nodev,mode=0700,U",
                "--volume=/var/lib/maknae-launch/1000/volumes/tasker-agents-hobi/cargo_registry:/usr/local/cargo/registry:ro,noexec,nosuid,nodev",
                "--volume=/var/lib/maknae-launch/1000/volumes/task-0a1b/cargo_target:/var/cache/cargo-target:rw,noexec,nosuid,nodev",
                "--workdir=/home/alice/ws",
                "--cpus=2",
                "--memory=536870912",
                &image(),
                "--",
                "cargo",
                "build",
                "--release",
            ]
            .map(String::from),
        );
        assert_eq!(got, want);
    }

    #[test]
    fn every_render_runs_the_tool_through_confine() {
        for (ob, base, layout, placement, masks) in fixtures() {
            let got = go_with(&ob, &base, &layout, &placement, &masks).unwrap();
            let entry: Vec<&String> = got
                .iter()
                .filter(|a| a.starts_with("--entrypoint"))
                .collect();
            assert_eq!(entry, ["--entrypoint=/.maknae/maknae-confine"]);
            let binary = "/usr/libexec/maknae/maknae-confine:/.maknae/maknae-confine:ro";
            let ruleset = format!("{}/confine:/.maknae/confine:ro", placement.dir.display());
            let status = format!(
                "{}/status:/.maknae/status:rw,noexec,nosuid,nodev",
                placement.dir.display()
            );
            let mounted = all_volumes(&got);
            assert_eq!(
                mounted
                    .iter()
                    .filter(|v| v.contains(":/.maknae"))
                    .collect::<Vec<_>>(),
                [&binary, &ruleset.as_str(), &status.as_str()]
            );
            let at = got.iter().position(|a| *a == image()).unwrap();
            let mut tool = vec!["--".to_string()];
            tool.push(match ob.params.get("program") {
                Some(WireAttr::Str(p)) => p.clone(),
                other => panic!("{other:?}"),
            });
            match ob.params.get("argv") {
                Some(WireAttr::List(argv)) => tool.extend(argv.iter().cloned()),
                other => panic!("{other:?}"),
            }
            assert_eq!(got[at + 1..], tool[..]);
        }
        let moved = Layout {
            confine: "/sentinel-811/maknae-confine".into(),
            ..layout()
        };
        let got = go_with(&launch(&[]), &base(), &moved, &bare(), &MaskSet::default()).unwrap();
        assert!(has(
            &got,
            "--volume=/sentinel-811/maknae-confine:/.maknae/maknae-confine:ro"
        ));
        for dir in ["", "relative/placed", "/run/../placed", "/run//placed"] {
            let placement = PlacementView {
                dir: dir.into(),
                ..placed()
            };
            assert_eq!(
                go_with(
                    &launch(&[]),
                    &base(),
                    &layout(),
                    &placement,
                    &MaskSet::default()
                ),
                Err(RenderRefusal::Malformed("confine")),
                "{dir:?}"
            );
            let layout = Layout {
                confine: dir.into(),
                ..layout()
            };
            assert_eq!(
                go_with(&launch(&[]), &base(), &layout, &bare(), &MaskSet::default()),
                Err(RenderRefusal::Malformed("confine")),
                "{dir:?}"
            );
        }
        let colon = PlacementView {
            dir: "/run/sentinel-811:placed".into(),
            ..placed()
        };
        assert_eq!(
            go_with(
                &launch(&[]),
                &base(),
                &layout(),
                &colon,
                &MaskSet::default()
            ),
            Err(RenderRefusal::Separator(
                "/run/sentinel-811:placed/confine".into()
            ))
        );
    }

    #[test]
    fn no_forbidden_flag_is_ever_rendered() {
        let forbidden = [
            "--privileged",
            "seccomp=",
            "--cap-add",
            "--device",
            "--network=host",
            "--pid=host",
            "--ipc=host",
            "--userns=host",
            "label=disable",
            ":z",
            ":Z",
            "--systemd=true",
            "--systemd=always",
            "--health-",
            "--image-volume=bind",
            "--image-volume=tmpfs",
            "--http-proxy=true",
            "--dns",
        ];
        for (ob, base, layout, placement, masks) in fixtures() {
            let got = go_with(&ob, &base, &layout, &placement, &masks).unwrap();
            for arg in &got {
                for bad in forbidden {
                    assert!(!arg.contains(bad), "{arg} carries {bad}");
                }
            }
            assert_eq!(got.iter().filter(|a| a.starts_with("--network")).count(), 1);
            assert!(has(&got, "--network=none"));
        }
    }

    #[test]
    fn an_selinux_host_labels_every_container_maknae_tool_t() {
        const LABEL: &str = "--security-opt=label=type:maknae_tool_t";
        for (ob, base, layout, placement, masks) in fixtures() {
            for label in [
                vec![LABEL.to_string()],
                tool_label("user_u:user_r:maknae_launch_user_t:s0", false).unwrap(),
                Vec::new(),
            ] {
                let base = Baseline {
                    label: label.clone(),
                    ..base.clone()
                };
                let got = go_with(&ob, &base, &layout, &placement, &masks).unwrap();
                assert_eq!(
                    got.iter()
                        .filter(|a| a.starts_with("--security-opt=label="))
                        .cloned()
                        .collect::<Vec<_>>(),
                    label,
                    "{got:?}"
                );
                assert!(!got.iter().any(|a| a.contains("label=disable")));
            }
        }
        let labelled = Baseline {
            label: vec![LABEL.into()],
            ..base()
        };
        for key in ["label", "security_opt", "security.label", "selinux.type"] {
            assert_eq!(
                go_with(
                    &launch(&[(key, s("type:spc_t"))]),
                    &labelled,
                    &layout(),
                    &bare(),
                    &MaskSet::default(),
                ),
                Err(RenderRefusal::UnknownKey(key.into())),
                "{key}"
            );
        }
    }

    #[test]
    fn the_label_follows_the_audience_and_the_signed_context() {
        use maknae_vault::Audience;
        let staff = "staff_u:staff_r:staff_t:s0-s0:c0.c1023";
        for context in [Some(staff), None, Some("garbage")] {
            assert_eq!(
                launch_label_for(Audience::Agents, context, [3; 16]),
                Ok(vec![TOOL_LABEL.to_owned()]),
                "{context:?}"
            );
        }
        let person = launch_label_for(Audience::People, Some(staff), [3; 16]).unwrap();
        assert_eq!(
            person[..3],
            [
                "--security-opt=label=user:staff_u".to_owned(),
                "--security-opt=label=role:staff_r".to_owned(),
                TOOL_LABEL.to_owned(),
            ]
        );
        assert_eq!(
            person[3..],
            launch_label(
                "staff_u:staff_r:maknae_launch_user_t:s0-s0:c0.c1023",
                false,
                [3; 16]
            )
            .unwrap()[3..]
        );
        let low = launch_label_for(
            Audience::People,
            Some("user_u:user_r:user_t:s1-s2"),
            [0; 16],
        );
        assert_eq!(
            low.unwrap().last().map(String::as_str),
            Some("--security-opt=label=level:s1")
        );
        assert!(launch_label_for(Audience::People, None, [3; 16]).is_err());
        for bad in [
            "staff_u:staff_r:staff_t",
            "staff_u:staff_r::s0",
            "staff_u:staff_r:sta-ff_t:s0",
            "staff_u:staff_r:staff_t:s0-s0:c0.c2000",
            "",
        ] {
            assert!(
                launch_label_for(Audience::People, Some(bad), [3; 16]).is_err(),
                "{bad:?}"
            );
        }
        assert!(launch_label("staff_u:staff_r:staff_t:s0", false, [0; 16]).is_err());
    }

    const REFUSED: [&str; 34] = [
        "--security-opt=seccomp=unconfined",
        "--security-opt=seccomp=/etc/other.json",
        "--security-opt=label=disable",
        "--security-opt=label=type:spc_t",
        "--security-opt=apparmor=unconfined",
        "--security-opt=unmask=ALL",
        "--security-opt=no-new-privileges=false",
        "--privileged",
        "--privileged=true",
        "--read-only=false",
        "--cap-add=SYS_ADMIN",
        "--cap-add=all",
        "--userns=host",
        "--pid=host",
        "--network=host",
        "--net=host",
        "--ipc=host",
        "--uts=host",
        "-u0",
        "-u0:0",
        "--cgroupns=host",
        "--cgroupns=private",
        "--network=ns:/proc/1/ns/net",
        "--network=container:c0ffee",
        "--network=bridge",
        "--net=pasta",
        "--pid=ns:/proc/1/ns/pid",
        "--pid=private",
        "--ipc=container:c0ffee",
        "--uts=ns:/proc/1/ns/uts",
        "--userns=ns:/proc/1/ns/user",
        "--userns=auto",
        "--label",
        "--env",
    ];
    const SPLIT_REFUSED: [[&str; 2]; 16] = [
        ["--cgroupns", "host"],
        ["--network", "container:c0ffee"],
        ["--pid", "ns:/proc/1/ns/pid"],
        ["--label", "--read-only"],
        ["--env", "--cap-drop=all"],
        ["--uts", "host"],
        ["--security-opt", "seccomp=unconfined"],
        ["--security-opt", "label=disable"],
        ["--security-opt", "apparmor=unconfined"],
        ["-u", "0"],
        ["-u", "0:0"],
        ["--cap-add", "SYS_ADMIN"],
        ["--userns", "host"],
        ["--pid", "host"],
        ["--network", "host"],
        ["--ipc", "host"],
    ];

    #[test]
    fn an_unhardened_render_is_refused_and_reported() {
        for (ob, base, layout, placement, masks) in fixtures() {
            let rendered: Vec<OsString> = go_with(&ob, &base, &layout, &placement, &masks)
                .unwrap()
                .into_iter()
                .map(OsString::from)
                .collect();
            if base.uid == 0 {
                assert!(hardened(&rendered).is_err());
                continue;
            }
            if layout.rootful.is_none() {
                assert_eq!(
                    hardened(&rendered),
                    Err("--userns=keep-id is rendered".to_owned()),
                    "hardened() judges rootful renders only"
                );
                continue;
            }
            assert_eq!(hardened(&rendered), Ok(()), "{rendered:?}");
            let user = rendered
                .iter()
                .find(|a| a.to_string_lossy().starts_with("--user="))
                .unwrap()
                .clone();
            for gone in REQUIRED.iter().copied().chain([user.to_str().unwrap()]) {
                let without: Vec<OsString> =
                    rendered.iter().filter(|a| *a != gone).cloned().collect();
                let why = hardened(&without).unwrap_err();
                assert!(
                    why.contains(gone) || why.contains("--user"),
                    "{gone}: {why}"
                );
            }
            let dashes = rendered.iter().position(|a| a == "--").unwrap();
            for added in REFUSED.iter().copied().chain([
                "--user=0:0",
                "--user=0:1000",
                "--user=root:root",
                "--user=1000",
            ]) {
                let mut with = rendered.clone();
                with.insert(dashes - 1, added.into());
                assert!(hardened(&with).is_err(), "{added}");
                let mut tail = rendered.clone();
                tail.push(added.into());
                if !added.starts_with("--user") {
                    assert_eq!(hardened(&tail), Ok(()), "{added} is the tool's own argv");
                }
            }
            for split in SPLIT_REFUSED {
                let mut with = rendered.clone();
                for (k, arg) in split.iter().enumerate() {
                    with.insert(dashes - 1 + k, (*arg).into());
                }
                assert!(hardened(&with).is_err(), "{split:?}");
            }
            let mut spoofed: Vec<OsString> = rendered
                .iter()
                .filter(|a| **a != "--read-only")
                .cloned()
                .collect();
            spoofed.push("--read-only".into());
            assert!(hardened(&spoofed).is_err(), "a flag after -- is the tool's");
        }
        assert_eq!(
            hardened(&[
                "--user=0:0".into(),
                "--read-only".into(),
                "--cap-drop=all".into(),
                "--security-opt=no-new-privileges".into(),
            ]),
            Err("the tool would run as uid 0".to_owned())
        );
        let hardened_but = |user: &[&str]| {
            let mut args: Vec<OsString> = user.iter().map(OsString::from).collect();
            args.extend(
                [
                    "--read-only",
                    "--cap-drop=all",
                    "--security-opt",
                    "no-new-privileges",
                ]
                .map(OsString::from),
            );
            hardened(&args)
        };
        for user in [&["-u", "0:0"][..], &["-u0:0"], &["--user", "0:0"]] {
            assert_eq!(
                hardened_but(user),
                Err("the tool would run as uid 0".to_owned()),
                "{user:?}"
            );
        }
        assert_eq!(hardened_but(&["-u", "1000:1000"]), Ok(()));
        let labelled = |labels: &[&str]| {
            let mut user = vec!["--user=1000:1000"];
            user.extend(labels);
            hardened_but(&user)
        };
        assert_eq!(labelled(&[TOOL_LABEL]), Ok(()));
        assert_eq!(
            labelled(&[
                TOOL_LABEL,
                "--security-opt=label=user:staff_u",
                "--security-opt",
                "label=role:staff_r",
                "--security-opt=label=level:s0:c1,c2",
            ]),
            Ok(())
        );
        let joined = [
            "--user=1000:1000",
            "--read-only=true",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
        ]
        .map(OsString::from);
        assert_eq!(hardened(&joined), Ok(()));
        let split_value_read_as_a_flag = [
            "--user=1000:1000",
            "--label",
            "--read-only",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
        ]
        .map(OsString::from);
        assert_eq!(
            hardened(&split_value_read_as_a_flag),
            Err("--label is rendered".to_owned())
        );
        assert_eq!(
            hardened_but(&["--user=1000:1000", "--network", "none"]),
            Ok(())
        );
        for keep_id in [&["--userns", "keep-id"][..], &["--userns=keep-id"]] {
            let mut user = vec!["--user=1000:1000"];
            user.extend(keep_id);
            assert_eq!(
                hardened_but(&user),
                Err("--userns=keep-id is rendered".to_owned()),
                "a rootful launch keeps no id"
            );
        }
        assert_eq!(
            hardened_but(&["--user=1000:1000", "--hostname=host"]),
            Ok(()),
            "only a namespace option is refused for host"
        );
        assert_eq!(
            hardened(&joined[..1]),
            Err("--read-only is not rendered".to_owned())
        );
        for bare in ["label=user:", "label=role:", "label=level:", "label=type:"] {
            assert!(labelled(&["--security-opt", bare]).is_err(), "{bare}");
        }
        assert_eq!(
            hardened_but(&["--user=1000:1000", "--privileged=false"]),
            Ok(())
        );
    }

    #[test]
    fn a_rootful_launch_takes_a_category_pair_from_within_the_persons_range() {
        let level = |context: &str, seed: [u8; 16]| {
            launch_label(context, false, seed)
                .unwrap()
                .into_iter()
                .find_map(|a| {
                    a.strip_prefix("--security-opt=label=level:")
                        .map(str::to_owned)
                })
        };
        let staff = "staff_u:staff_r:maknae_launch_user_t:s0-s0:c0.c1023";
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..64u8 {
            let mut seed = [0u8; 16];
            seed[0] = i;
            seed[8] = i.wrapping_mul(37);
            let got = level(staff, seed).expect("a level");
            let (sens, cats) = got.split_once(':').unwrap();
            assert_eq!(sens, "s0", "{got}");
            let cats: Vec<u32> = cats
                .split(',')
                .map(|c| c.strip_prefix('c').unwrap().parse().unwrap())
                .collect();
            assert_eq!(cats.len(), 2, "{got}");
            assert!(cats[0] < cats[1] && cats[1] <= 1023, "{got}");
            seen.insert(got);
        }
        assert!(seen.len() > 32, "the pair follows the seed: {seen:?}");
        let narrow = "staff_u:staff_r:maknae_launch_user_t:s0-s0:c5,c7.c9";
        for i in 0..32u8 {
            let got = level(narrow, [i; 16]).unwrap();
            let cats: Vec<&str> = got.strip_prefix("s0:").unwrap().split(',').collect();
            assert_eq!(cats.len(), 2, "{got}");
            for c in cats {
                assert!(
                    ["c5", "c7", "c8", "c9"].contains(&c),
                    "{got} is outside the range"
                );
            }
        }
        assert_eq!(
            level(
                "staff_u:staff_r:maknae_launch_user_t:s0:c1-s0:c1,c2,c3",
                [0; 16]
            )
            .unwrap(),
            "s0:c1,c2,c3"
        );
        for (range, want) in [
            ("s0", "s0"),
            ("s1-s2", "s1"),
            ("s0:c1-s1:c1", "s0:c1"),
            ("s0-s0:c4", "s0"),
        ] {
            let context = format!("user_u:user_r:maknae_launch_user_t:{range}");
            assert_eq!(level(&context, [9; 16]).as_deref(), Some(want), "{range}");
        }
        assert_eq!(
            launch_label("system_u:system_r:maknae_launch_t:s0", true, [1; 16]),
            Ok(vec![TOOL_LABEL.to_owned()])
        );
        assert!(launch_label(
            "staff_u:staff_r:maknae_launch_user_t:s0-s0:c0.c2000",
            false,
            [0; 16]
        )
        .is_err());
    }

    #[test]
    fn a_rootless_tool_runs_at_the_low_level_unless_podman_can_pick_a_pair_above_it() {
        assert_eq!(
            tool_label("user_u:user_r:maknae_launch_user_t:s0:c1-s1:c1", false)
                .unwrap()
                .last(),
            Some(&"--security-opt=label=level:s0:c1".to_owned())
        );
    }

    #[test]
    fn a_persons_tool_label_keeps_their_selinux_user_and_role() {
        let t = |s: &str| s.to_string();
        assert_eq!(
            tool_label("system_u:system_r:maknae_launch_t:s0\0", true),
            Ok(vec![t(TOOL_LABEL)])
        );
        assert_eq!(
            tool_label(
                "staff_u:staff_r:maknae_launch_user_t:s0-s0:c0.c1023\0",
                false
            ),
            Ok(vec![
                t("--security-opt=label=user:staff_u"),
                t("--security-opt=label=role:staff_r"),
                t(TOOL_LABEL),
            ])
        );
        assert_eq!(
            tool_label(
                "unconfined_u:unconfined_r:maknae_launch_user_t:s0-s0:c0.c1023\n",
                false
            ),
            Ok(vec![
                t("--security-opt=label=user:unconfined_u"),
                t("--security-opt=label=role:unconfined_r"),
                t(TOOL_LABEL),
            ])
        );
        assert_eq!(
            tool_label("user_u:user_r:maknae_launch_user_t:s0", false),
            Ok(vec![
                t("--security-opt=label=user:user_u"),
                t("--security-opt=label=role:user_r"),
                t(TOOL_LABEL),
                t("--security-opt=label=level:s0"),
            ])
        );
        assert_eq!(
            tool_label("user_u:user_r:maknae_launch_user_t:s1-s2", false)
                .unwrap()
                .last(),
            Some(&t("--security-opt=label=level:s1"))
        );
        for bad in [
            "",
            "unconfined",
            "staff_u:staff_r:maknae_launch_t",
            "staff_u:staff_r:maknae_launch_user_t",
            "staff_u:staff_r:staff_t:s0",
            "a,b:staff_r:maknae_launch_t:s0",
            "staff_u:sta ff_r:maknae_launch_t:s0",
            "staff_u::maknae_launch_t:s0",
            "staff_u:staff_r:maknae_launch_t:s0,c1",
            "staff_u:staff_r:maknae_launch_t:s0:c0.x",
            "staff_u:staff_r:maknae_launch_t:s0:x.c1",
        ] {
            for agent in [true, false] {
                assert!(tool_label(bad, agent).is_err(), "{bad:?}");
            }
        }
    }

    #[test]
    fn each_helper_runs_only_in_its_own_domain() {
        assert!(tool_label("system_u:system_r:maknae_launch_user_t:s0", true).is_err());
        assert!(tool_label("staff_u:staff_r:maknae_launch_t:s0-s0:c0.c1023", false).is_err());
        assert!(tool_label("unconfined_u:unconfined_r:maknae_launch_t:s0", false).is_err());
        assert!(tool_label("staff_u:staff_r:maknae_launch_user_t:s0", true).is_err());
        assert!(tool_label("system_u:system_r:maknae_launch_t:s0", true).is_ok());
        assert!(tool_label("staff_u:staff_r:maknae_launch_user_t:s0", false).is_ok());
    }

    #[test]
    fn rootful_render_has_no_network_and_no_userns() {
        let people = Baseline::new(4242, 4343);
        for via in [VIA_NONE, VIA_PROXY] {
            let got = go_with(
                &launch(&[("network.via", s(via))]),
                &people,
                &rootful_layout(),
                &bare(),
                &MaskSet::default(),
            )
            .unwrap();
            assert!(has(&got, "--user=4242:4343"), "{via}");
            assert!(!got.iter().any(|a| a.starts_with("--userns")), "{via}");
            let networks: Vec<&String> =
                got.iter().filter(|a| a.starts_with("--network")).collect();
            assert_eq!(networks, ["--network=none"], "{via}");
            assert!(has(&got, "--label=maknae.tool-run=people"), "{via}");
            assert!(has(&got, "--cap-drop=all") && has(&got, "--security-opt=no-new-privileges"));
            assert!(has(
                &got,
                "--cgroup-parent=/system.slice/maknae-tool-run.service/launches/l-1"
            ));
        }
        let rootless = go(&launch(&[])).unwrap();
        assert!(has(&rootless, "--userns=keep-id"));
        assert!(has(&rootless, "--user=1000:1001"));
        assert!(!rootless.iter().any(|a| a.contains(TOOL_RUN_LABEL)));
        for network in ["maknae-00112233445566778899aabbccddeeff", "host", "pasta"] {
            for via in [VIA_NONE, VIA_PROXY] {
                assert_eq!(
                    render(
                        &launch(&[("network.via", s(via))]),
                        &people,
                        &rootful_layout(),
                        &bare(),
                        &MaskSet::default(),
                        "maknae-l-1",
                        Some(network),
                    ),
                    Err(RenderRefusal::Malformed("network.via")),
                    "{via} {network}"
                );
            }
        }
    }

    #[test]
    fn a_proxied_rootful_tool_reaches_its_launchs_socket_and_nothing_else() {
        let got = go_with(
            &launch(&[("network.via", s(VIA_PROXY))]),
            &base(),
            &rootful_layout(),
            &bare(),
            &MaskSet::default(),
        )
        .unwrap();
        let socket = "--volume=/run/maknae-tool-run/people/1000/l-1/proxy.sock:/.maknae/proxy.sock:rw,noexec,nosuid,nodev";
        assert_eq!(got.iter().filter(|a| *a == socket).count(), 1);
        let none = go_with(
            &launch(&[]),
            &base(),
            &rootful_layout(),
            &bare(),
            &MaskSet::default(),
        )
        .unwrap();
        assert!(!none.iter().any(|a| a.contains("proxy.sock")));
        let mut expected = none.clone();
        let at = expected
            .iter()
            .position(|a| a.contains(":/.maknae/status:"))
            .unwrap();
        expected.insert(at + 1, socket.into());
        assert_eq!(got, expected, "only the socket differs");
        let bad = Layout {
            rootful: Some(Rootful {
                proxy_socket: "/run/a:b/proxy.sock".into(),
                ..rootful_layout().rootful.unwrap()
            }),
            ..rootful_layout()
        };
        assert!(matches!(
            go_with(
                &launch(&[("network.via", s(VIA_PROXY))]),
                &base(),
                &bad,
                &bare(),
                &MaskSet::default()
            ),
            Err(RenderRefusal::Separator(_))
        ));
        assert_eq!(
            go(&launch(&[("network.via", s(VIA_PROXY))])),
            Err(RenderRefusal::Malformed("network.via")),
            "a rootless proxied tool needs its network"
        );
    }

    #[test]
    fn rootful_render_never_relabels_the_workspace() {
        for mode in ["rw", "ro"] {
            let got = go_with(
                &launch(&[("workspace.mode", s(mode))]),
                &base(),
                &rootful_layout(),
                &bare(),
                &masks(),
            )
            .unwrap();
            let ws: Vec<&str> = all_volumes(&got)
                .into_iter()
                .filter(|v| v.starts_with(WS))
                .collect();
            assert_eq!(ws, [format!("{WS}:{WS}:{mode},noexec,nosuid,nodev")]);
            for v in all_volumes(&got) {
                let opts = v.rsplit(':').next().unwrap();
                for opt in opts.split(',') {
                    assert!(!matches!(opt, "z" | "Z" | "relabel" | "shared"), "{v}");
                }
            }
            assert!(!got.iter().any(|a| a.contains("label=disable")));
        }
    }

    #[test]
    fn rootful_render_keeps_the_proxy_url_out_of_argv() {
        const URL: &str = "http://maknae:sentinel-845-identity@127.0.0.1:9798";
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let anchor = open_anchor(
            &t.path().canonicalize().unwrap(),
            AnchorRequired::OS_DAC,
            StrategyPref::Auto,
        )
        .unwrap();
        let locked = LaunchCredentials::new([9; 16])
            .lock_in_ram(&RamLocks::traced(None).0)
            .unwrap();
        let owner = maknae_io::placement::Owner {
            uid: maknae_io::effective_uid(),
            gid: 0,
        };
        let mut placement = maknae_io::placement::create_for(&anchor, "l-1", owner).unwrap();
        placement
            .fill(
                &locked,
                None,
                None,
                &[],
                Some(&Zeroizing::new(URL.to_owned())),
            )
            .unwrap();
        let view = placement.view();
        let got = go_with(
            &launch(&[("network.via", s(VIA_PROXY))]),
            &base(),
            &rootful_layout(),
            &view,
            &MaskSet::default(),
        )
        .unwrap();
        for arg in &got {
            assert!(!arg.contains("HTTPS_PROXY"), "{arg}");
            assert!(!arg.contains("sentinel-845-identity"), "{arg}");
        }
        let env = view.env.clone().unwrap();
        let env_args: Vec<&String> = got
            .iter()
            .filter(|a| a.starts_with("--env") || *a == "-e")
            .collect();
        assert_eq!(
            env_args,
            [
                &format!("--env=HOME={CONTAINER_HOME}"),
                &format!("--env-file={}", env.display())
            ]
        );
        placement.wipe();
    }

    #[test]
    fn rootful_global_args_name_the_launchs_own_root_runroot_and_tmpdir() {
        let got: Vec<String> = global_args(&rootful_layout())
            .unwrap()
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect();
        assert_eq!(
            got,
            [
                "--root=/var/lib/maknae-tool-run/people/1000/launches/l-1/root",
                "--runroot=/run/maknae-tool-run/people/1000/l-1/runroot",
                "--tmpdir=/run/maknae-tool-run/people/1000/l-1/tmp",
                "--storage-opt=additionalimagestore=/var/lib/maknae-tool-run/people/1000/images",
                "--cgroup-manager=cgroupfs",
                "--events-backend=none",
                "--default-mounts-file=/dev/null",
            ]
        );
        assert!(!global_args(&layout())
            .unwrap()
            .iter()
            .any(|a| a.to_string_lossy().starts_with("--tmpdir")));
    }

    #[test]
    fn the_workspace_is_noexec_unless_the_entry_executes_it() {
        let bind = |mode: &str, exec: bool| {
            let got = go(&launch(&[
                ("workspace.mode", s(mode)),
                ("executes_workspace", WireAttr::Bool(exec)),
            ]))
            .unwrap();
            volumes(&got)[0].to_string()
        };
        assert_eq!(
            bind("ro", false),
            format!("{WS}:{WS}:ro,noexec,nosuid,nodev")
        );
        assert_eq!(
            bind("rw", false),
            format!("{WS}:{WS}:rw,noexec,nosuid,nodev")
        );
        assert_eq!(bind("ro", true), format!("{WS}:{WS}:ro,nosuid,nodev"));
        assert_eq!(bind("rw", true), format!("{WS}:{WS}:rw,nosuid,nodev"));
        let absent = go(&without(launch(&[]), &["executes_workspace"])).unwrap();
        assert_eq!(
            volumes(&absent)[0],
            format!("{WS}:{WS}:rw,noexec,nosuid,nodev")
        );
        assert_eq!(
            go(&launch(&[("executes_workspace", s("true"))])),
            Err(RenderRefusal::Malformed("executes_workspace"))
        );
    }

    #[test]
    fn a_workspace_that_cannot_be_mounted_is_refused() {
        let none = |root: Option<&str>| {
            let ob = without(
                launch(&[("workspace.mode", s("none"))]),
                &["workspace.root"],
            );
            match root {
                Some(r) => launch(&[("workspace.mode", s("none")), ("workspace.root", s(r))]),
                None => ob,
            }
        };
        let got = go(&none(None)).unwrap();
        assert!(volumes(&got).is_empty());
        assert_eq!(go(&none(Some(WS))), Err(RenderRefusal::Workspace));
        let full = masks();
        for one in [
            MaskSet {
                dirs: full.dirs.clone(),
                ..MaskSet::default()
            },
            MaskSet {
                files: full.files.clone(),
                ..MaskSet::default()
            },
            MaskSet {
                specials: full.specials.clone(),
                ..MaskSet::default()
            },
            full,
        ] {
            assert_eq!(
                go_with(&none(None), &base(), &layout(), &bare(), &one),
                Err(RenderRefusal::Workspace),
                "{one:?}"
            );
        }
        for ob in [
            without(launch(&[]), &["workspace.root"]),
            launch(&[("workspace.mode", s("exec"))]),
            without(launch(&[]), &["workspace.mode"]),
        ] {
            assert!(matches!(
                go(&ob),
                Err(RenderRefusal::Workspace | RenderRefusal::Malformed("workspace.mode"))
            ));
        }
        assert_eq!(
            go(&without(launch(&[]), &["workspace.mode"])),
            Err(RenderRefusal::Malformed("workspace.mode"))
        );
        for root in [
            "/",
            "w",
            "/home/alice/../ws",
            "/home//ws",
            "/home/ws/",
            "/home",
            "/home/maknae",
            "/home/maknae/ws",
            "/run",
            "/run/maknae/x",
            "/proc/1",
            "/sys",
            "/dev/shm",
            "/tmp",
            "/var",
            "/var/run/ws",
        ] {
            assert_eq!(
                go(&launch(&[("workspace.root", s(root))])),
                Err(RenderRefusal::Workspace),
                "{root}"
            );
        }
        for root in ["/tmp/ws", "/home/maknaex/ws", "/var/lib/ws", "/srv"] {
            let got = go(&launch(&[("workspace.root", s(root))])).unwrap();
            assert_eq!(
                volumes(&got)[0],
                format!("{root}:{root}:rw,noexec,nosuid,nodev")
            );
        }
        let bad_mask = MaskSet {
            dirs: vec!["../up".into()],
            ..MaskSet::default()
        };
        for masks in [
            bad_mask,
            MaskSet {
                files: vec!["/abs".into()],
                ..MaskSet::default()
            },
            MaskSet {
                specials: vec!["".into()],
                ..MaskSet::default()
            },
            MaskSet {
                files: vec!["./x".into()],
                ..MaskSet::default()
            },
        ] {
            assert_eq!(
                go_with(&launch(&[]), &base(), &layout(), &bare(), &masks),
                Err(RenderRefusal::Workspace),
                "{masks:?}"
            );
        }
    }

    #[test]
    fn vm_isolation_is_refused() {
        assert_eq!(
            go(&launch(&[("isolation", s("vm"))])),
            Err(RenderRefusal::Vm)
        );
        assert_eq!(
            go(&launch(&[("isolation", s("chroot"))])),
            Err(RenderRefusal::Malformed("isolation"))
        );
        assert_eq!(
            go(&without(launch(&[]), &["isolation"])),
            Err(RenderRefusal::Malformed("isolation"))
        );
    }

    fn proxied(network: Option<&str>) -> Result<Vec<String>, RenderRefusal> {
        render(
            &launch(&[("network.via", s("maknae-proxy"))]),
            &base(),
            &layout(),
            &bare(),
            &MaskSet::default(),
            "maknae-l-1",
            network,
        )
        .map(|args| args.into_iter().map(|a| a.into_string().unwrap()).collect())
    }

    #[test]
    fn a_proxied_launch_joins_its_network() {
        let got = proxied(Some("maknae-00112233445566778899aabbccddeeff")).unwrap();
        let networks: Vec<&String> = got.iter().filter(|a| a.starts_with("--network")).collect();
        assert_eq!(
            networks,
            ["--network=maknae-00112233445566778899aabbccddeeff"]
        );
        assert!(has(&got, "--http-proxy=false"));
        assert_eq!(got.iter().filter(|a| *a == "--http-proxy=false").count(), 1);
        let none = go(&launch(&[])).unwrap();
        let mut expected = none.clone();
        let at = expected.iter().position(|a| a == "--network=none").unwrap();
        expected[at] = "--network=maknae-00112233445566778899aabbccddeeff".into();
        assert_eq!(got, expected, "only the network differs");
        for bad in [
            None,
            Some(""),
            Some("maknae-"),
            Some("maknae-l-1,other"),
            Some("maknae:l"),
            Some("host"),
            Some("none"),
            Some("pasta"),
            Some("container:maknae-01"),
            Some("maknae-01/other"),
        ] {
            assert_eq!(
                proxied(bad),
                Err(RenderRefusal::Malformed("network.via")),
                "{bad:?}"
            );
        }
        assert_eq!(
            go(&launch(&[("network.via", s("host"))])),
            Err(RenderRefusal::Malformed("network.via"))
        );
        assert_eq!(
            go(&launch(&[
                ("isolation", s("vm")),
                ("network.via", s("maknae-proxy"))
            ])),
            Err(RenderRefusal::Vm)
        );
    }

    #[test]
    fn a_none_launch_is_unchanged() {
        let got = go(&launch(&[])).unwrap();
        let networks: Vec<&String> = got.iter().filter(|a| a.starts_with("--network")).collect();
        assert_eq!(networks, ["--network=none"]);
        assert!(has(&got, "--http-proxy=false"));
        assert_eq!(
            render(
                &launch(&[]),
                &base(),
                &layout(),
                &bare(),
                &MaskSet::default(),
                "maknae-l-1",
                Some("maknae-00112233445566778899aabbccddeeff"),
            ),
            Err(RenderRefusal::Malformed("network.via")),
            "a network for a launch with none"
        );
    }

    #[test]
    fn the_identity_is_only_in_the_env_file_never_in_argv() {
        const IDENTITY: &str = "5e7e1e1808abcd0808abcd0808abcd0808abcd0808abcd0808abcd0808abcd08";
        let t = tempfile::tempdir().unwrap();
        let anchor = open_anchor(
            &t.path().canonicalize().unwrap(),
            AnchorRequired::OS_DAC,
            StrategyPref::Auto,
        )
        .unwrap();
        let mut lc = LaunchCredentials::new([9; 16]);
        MaknaeSecretBytes::new(Zeroizing::new(IDENTITY.as_bytes().to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_as_proxy_identity(&mut lc);
        let locked = lc.lock_in_ram(&RamLocks::traced(None).0).unwrap();
        let identity = locked.credentials().proxy_identity().unwrap();
        let url =
            crate::podman::proxy::proxy_url("10.89.0.1:9798".parse().unwrap(), identity).unwrap();
        let mut placement = maknae_io::placement::create(&anchor, "l-1").unwrap();
        placement
            .fill(&locked, None, None, &[], Some(&url))
            .unwrap();
        let view = placement.view();
        let ob = launch(&[("network.via", s("maknae-proxy"))]);
        let got = render(
            &ob,
            &base(),
            &layout(),
            &view,
            &MaskSet::default(),
            "maknae-l-1",
            Some("maknae-00112233445566778899aabbccddeeff"),
        )
        .unwrap();
        for arg in &got {
            let arg = arg.to_string_lossy();
            assert!(!arg.contains(IDENTITY), "{arg}");
            assert!(!arg.contains("HTTPS_PROXY"), "{arg}");
        }
        let env = view.env.clone().unwrap();
        let flag = format!("--env-file={}", env.display());
        assert!(got.contains(&flag.into()));
        let placed = std::fs::read_to_string(&env).unwrap();
        assert_eq!(
            placed,
            format!(
                "HTTPS_PROXY=http://maknae:{IDENTITY}@10.89.0.1:9798\n\
                 https_proxy=http://maknae:{IDENTITY}@10.89.0.1:9798\n"
            )
        );
        placement.wipe();
    }

    #[test]
    fn an_image_without_a_digest_is_refused() {
        for image in [
            "reg.example/rust:latest".to_string(),
            "reg.example/rust".to_string(),
            format!("reg.example/rust@sha256:{}", &DIGEST[1..]),
            format!("reg.example/rust@sha256:{DIGEST}0"),
            format!("reg.example/rust@sha256:{}", DIGEST.to_uppercase()),
            format!("reg.example/rust@sha256:{}g", &DIGEST[1..]),
            format!("reg.example/rust@sha512:{DIGEST}"),
            format!("-reg.example/rust@sha256:{DIGEST}"),
        ] {
            assert_eq!(
                go(&launch(&[("image.ref", s(&image))])),
                Err(RenderRefusal::NoDigest),
                "{image}"
            );
        }
        assert_eq!(
            go(&without(launch(&[]), &["image.ref"])),
            Err(RenderRefusal::Malformed("image.ref"))
        );
        let got = go(&launch(&[(
            "image.ref",
            s(&format!("reg.example:5000/a/b@sha256:{DIGEST}")),
        )]))
        .unwrap();
        assert!(has(&got, &format!("reg.example:5000/a/b@sha256:{DIGEST}")));
    }

    #[test]
    fn an_image_not_named_by_its_registry_is_refused() {
        for image in [
            format!("rust@sha256:{DIGEST}"),
            format!("library/rust@sha256:{DIGEST}"),
            format!("reg.example@sha256:{DIGEST}"),
            format!("/rust@sha256:{DIGEST}"),
            format!("localhost/rust@sha256:{DIGEST}"),
            format!("reg.example:443/a/b@sha256:{DIGEST}"),
        ] {
            assert_eq!(
                go(&launch(&[("image.ref", s(&image))])),
                Err(RenderRefusal::Unqualified),
                "{image}"
            );
        }
        let image = format!("reg.example:5000/a/b@sha256:{DIGEST}");
        let got = go(&launch(&[("image.ref", s(&image))])).unwrap();
        assert!(has(&got, &image), "{image}");
    }

    #[test]
    fn an_unknown_key_refuses_the_render() {
        assert_eq!(
            go(&launch(&[("sentinel-807-key", s("x"))])),
            Err(RenderRefusal::UnknownKey("sentinel-807-key".into()))
        );
        let mut other = launch(&[]);
        other.id = "workspace.mask".into();
        assert_eq!(go(&other), Err(RenderRefusal::Malformed("id")));
    }

    #[test]
    fn every_key_class_is_disjoint_and_complete() {
        let all: Vec<&str> = RENDERED
            .iter()
            .chain(&CHECKED)
            .chain(&NOT_RENDERED)
            .copied()
            .collect();
        let mut unique = all.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), all.len());
        for key in [
            maknae_proto::launch::CREDENTIAL_SOURCE,
            maknae_proto::launch::CREDENTIAL_SERVER,
            maknae_proto::launch::CREDENTIAL_DELIVERY,
            maknae_proto::launch::NETWORK_VIA,
        ] {
            assert!(is_classified(key), "{key}");
        }
        for key in all {
            assert!(is_classified(key));
        }
        assert!(!is_classified("sentinel-807-key"));
        for key in ["task", "conversation"] {
            assert!(RENDERED.contains(&key), "{key}");
        }
        assert!(NOT_RENDERED.contains(&"network.sites"));
        for key in fixtures()
            .iter()
            .flat_map(|f| f.0.params.keys().cloned().collect::<Vec<_>>())
        {
            assert!(is_classified(&key), "{key}");
        }
    }

    #[test]
    fn masks_render_as_empty_read_only_binds() {
        let got = go_with(&launch(&[]), &base(), &layout(), &bare(), &masks()).unwrap();
        assert_eq!(
            volumes(&got),
            [
                "/home/alice/ws:/home/alice/ws:rw,noexec,nosuid,nodev",
                "/run/maknae-launch/1000/empty.d:/home/alice/ws/secrets:ro",
                "/run/maknae-launch/1000/empty.d:/home/alice/ws/a/b:ro",
                "/run/maknae-launch/1000/empty:/home/alice/ws/.env:ro",
                "/run/maknae-launch/1000/empty:/home/alice/ws/app/.env:ro",
                "/run/maknae-launch/1000/empty:/home/alice/ws/run/sock:ro",
            ]
        );
    }

    fn one_volume(scope: &str, extra: &[(&str, WireAttr)]) -> WireObligation {
        let mut pairs = vec![
            ("volumes.name", l(&["v"])),
            ("volumes.access", l(&["rw"])),
            ("volumes.scope", l(&[scope])),
            ("volumes.path", l(&["/opt/v"])),
        ];
        pairs.extend(extra.iter().cloned());
        launch(&pairs)
    }

    fn volume_src(ob: &WireObligation) -> Result<String, RenderRefusal> {
        let got = go(ob)?;
        let v = volumes(&got);
        let last = v.last().unwrap();
        Ok(last.split(':').next().unwrap().to_string())
    }

    #[test]
    fn a_tasker_volume_is_keyed_by_the_signed_partition() {
        for (partition, key) in [
            ("users/1000", "tasker-users-1000"),
            ("agents/hobi", "tasker-agents-hobi"),
            ("agents/A_b-9", "tasker-agents-A_b-9"),
        ] {
            let ob = one_volume(
                "tasker",
                &[
                    ("task.partition", s(partition)),
                    ("task", s("sentinel-807-task")),
                    ("conversation", s("sentinel-807-conv")),
                ],
            );
            assert_eq!(
                volume_src(&ob).unwrap(),
                format!("/var/lib/maknae-launch/1000/volumes/{key}/v")
            );
        }
    }

    #[test]
    fn an_operators_rust_build_renders_both_volume_scopes() {
        let got = go(&rust_build()).unwrap();
        let v = volumes(&got);
        assert_eq!(
            v[v.len() - 2..],
            [
                "/var/lib/maknae-launch/1000/volumes/tasker-users-1000/cargo_registry:/usr/local/cargo/registry:rw,noexec,nosuid,nodev",
                "/var/lib/maknae-launch/1000/volumes/session-c0ffee-01/cargo_target:/var/cache/cargo-target:rw,noexec,nosuid,nodev",
            ]
        );
        let tmpfs: Vec<&String> = got.iter().filter(|a| a.starts_with("--tmpfs=")).collect();
        assert_eq!(
            tmpfs[2..],
            [
                "--tmpfs=/root:rw,noexec,nosuid,nodev,mode=0700,U",
                "--tmpfs=/var/lib/gh:rw,noexec,nosuid,nodev,mode=0700,U",
            ]
        );
        assert!(has(&got, "--cpus=2.5"));
        assert!(has(&got, "--memory=1073741824"));
        let tasked = one_volume(
            "task",
            &[("task", s("0a1b")), ("conversation", s("c0ffee"))],
        );
        assert_eq!(
            volume_src(&tasked).unwrap(),
            "/var/lib/maknae-launch/1000/volumes/task-0a1b/v"
        );
    }

    #[test]
    fn the_volume_dirs_are_the_ones_render_binds() {
        let rel = |p: &str| PathBuf::from(p);
        assert_eq!(
            volume_dirs(&rust_build()).unwrap(),
            [
                rel("tasker-users-1000/cargo_registry"),
                rel("session-c0ffee-01/cargo_target")
            ]
        );
        assert_eq!(volume_dirs(&launch(&[])).unwrap(), Vec::<PathBuf>::new());
        let keyless = one_volume("task", &[("task.partition", s("users/1000"))]);
        assert_eq!(volume_dirs(&keyless), Err(RenderRefusal::NoVolumeKey));
        let unnamed = launch(&[
            ("volumes.name", l(&[".."])),
            ("volumes.access", l(&["rw"])),
            ("volumes.scope", l(&["task"])),
            ("volumes.path", l(&["/opt/v"])),
            ("task", s("t")),
        ]);
        assert_eq!(volume_dirs(&unnamed), Err(RenderRefusal::Volume));
    }

    #[test]
    fn a_volume_with_no_key_source_is_refused() {
        for ob in [
            one_volume("tasker", &[("task", s("t")), ("conversation", s("c"))]),
            one_volume("task", &[("task.partition", s("users/1000"))]),
            one_volume("tasker", &[("task.partition", s("users"))]),
            one_volume("tasker", &[("task.partition", s("groups/1000"))]),
            one_volume("tasker", &[("task.partition", s("users/"))]),
            one_volume("tasker", &[("task.partition", s("users/../x"))]),
            one_volume("tasker", &[("task.partition", s("agents/a.b"))]),
            one_volume("task", &[("task", s("a/b"))]),
            one_volume("task", &[("task", s(""))]),
            one_volume("task", &[("conversation", s("c.d"))]),
            one_volume("task", &[("conversation", s(".."))]),
        ] {
            assert_eq!(go(&ob), Err(RenderRefusal::NoVolumeKey), "{:?}", ob.params);
        }
        assert_eq!(
            go(&one_volume(
                "tasker",
                &[("task.partition", WireAttr::Int(1))]
            )),
            Err(RenderRefusal::Malformed("task.partition"))
        );
    }

    #[test]
    fn a_malformed_volume_list_is_refused() {
        for (k, v) in [
            ("volumes.name", l(&["v", "w"])),
            ("volumes.access", l(&[])),
            ("volumes.scope", l(&["task", "task"])),
            ("volumes.path", l(&[])),
            ("volumes.access", l(&["rx"])),
            ("volumes.scope", l(&["global"])),
            ("volumes.name", l(&[".."])),
            ("volumes.name", l(&["."])),
            ("volumes.name", l(&[""])),
            ("volumes.name", l(&["a/b"])),
            ("volumes.path", l(&["opt/v"])),
            ("volumes.path", l(&["/opt/../v"])),
            ("volumes.path", l(&["/opt/v/"])),
        ] {
            let ob = one_volume("task", &[("task", s("t")), (k, v.clone())]);
            assert_eq!(go(&ob), Err(RenderRefusal::Volume), "{k} {v:?}");
        }
        let two = launch(&[
            ("volumes.name", l(&["a", "b"])),
            ("volumes.access", l(&["rw", "ro"])),
            ("volumes.scope", l(&["task", "task"])),
            ("volumes.path", l(&["/opt/a", "/opt/a/b"])),
            ("task", s("t")),
        ]);
        assert_eq!(go(&two), Err(RenderRefusal::Volume));
        let shadow = one_volume(
            "task",
            &[("task", s("t")), ("ephemeral.path", l(&["/opt"]))],
        );
        assert_eq!(go(&shadow), Err(RenderRefusal::Volume));
        let twice = launch(&[("ephemeral.path", l(&["/root", "/root"]))]);
        assert_eq!(go(&twice), Err(RenderRefusal::Volume));
        assert_eq!(
            go(&launch(&[("ephemeral.path", l(&["root"]))])),
            Err(RenderRefusal::Volume)
        );
        assert_eq!(
            go(&launch(&[("volumes.name", s("v"))])),
            Err(RenderRefusal::Malformed("volumes.name"))
        );
    }

    #[test]
    fn a_volume_over_the_workspace_is_refused() {
        for path in [WS, "/home/alice/ws/target", "/home/alice", "/home"] {
            let ob = one_volume("task", &[("task", s("t")), ("volumes.path", l(&[path]))]);
            assert_eq!(
                go(&ob),
                Err(RenderRefusal::ReservedPath(path.into())),
                "{path}"
            );
            let eph = launch(&[("ephemeral.path", l(&[path]))]);
            assert_eq!(
                go(&eph),
                Err(RenderRefusal::ReservedPath(path.into())),
                "{path}"
            );
        }
        let unmounted = without(
            one_volume(
                "task",
                &[
                    ("task", s("t")),
                    ("workspace.mode", s("none")),
                    ("volumes.path", l(&[WS])),
                ],
            ),
            &["workspace.root"],
        );
        assert!(go(&unmounted).is_ok());
        let beside = one_volume(
            "task",
            &[("task", s("t")), ("volumes.path", l(&["/home/alice/wsx"]))],
        );
        assert!(go(&beside).is_ok());
    }

    #[test]
    fn a_volume_or_ephemeral_at_a_reserved_path_is_refused() {
        for path in [
            "/var/run",
            "/var/run/gh",
            "/var",
            "/run/maknae",
            "/run/maknae/credentials",
            "/run",
            "/home/maknae",
            "/home/maknae/.cache",
            "/proc",
            "/sys/fs",
            "/dev",
            "/tmp",
            "/tmp/x",
            "/.maknae",
            "/.maknae/confine",
            "/.maknae/maknae-confine",
        ] {
            let ob = one_volume("task", &[("task", s("t")), ("volumes.path", l(&[path]))]);
            assert_eq!(
                go(&ob),
                Err(RenderRefusal::ReservedPath(path.into())),
                "{path}"
            );
            let eph = launch(&[("ephemeral.path", l(&[path]))]);
            assert_eq!(
                go(&eph),
                Err(RenderRefusal::ReservedPath(path.into())),
                "{path}"
            );
        }
        assert_eq!(
            go(&launch(&[("ephemeral.path", l(&["/"]))])),
            Err(RenderRefusal::Volume)
        );
        for path in [
            "/var/runner",
            "/home/maknaex",
            "/procs",
            "/opt/tmp",
            "/.maknaex",
            "/maknae",
        ] {
            assert!(
                go(&launch(&[("ephemeral.path", l(&[path]))])).is_ok(),
                "{path}"
            );
        }
    }

    fn separator(path: &str) -> Option<RenderRefusal> {
        Some(RenderRefusal::Separator(path.to_string()))
    }

    #[test]
    fn a_path_with_a_colon_or_comma_refuses_the_render() {
        for root in ["/home/a:b", "/home/a,b"] {
            assert_eq!(
                go(&launch(&[("workspace.root", s(root))])).err(),
                separator(root)
            );
        }
        for hit in ["a:b", "c,d"] {
            let masks = MaskSet {
                files: vec![hit.into()],
                ..MaskSet::default()
            };
            assert_eq!(
                go_with(&launch(&[]), &base(), &layout(), &bare(), &masks).err(),
                separator(&format!("{WS}/{hit}"))
            );
        }
        let files =
            |path: &str| launch(&[("files.path", l(&[path])), ("files.sha256", l(&[DIGEST]))]);
        assert_eq!(
            go_with(
                &files("/run/maknae/slots/a:b"),
                &base(),
                &layout(),
                &placed(),
                &MaskSet::default()
            )
            .err(),
            separator("/run/maknae/slots/a:b")
        );
        let mut colon_input = placed();
        colon_input.inputs[0].1 = "/run/x:y".into();
        assert_eq!(
            go_with(
                &files("/run/maknae/slots/b"),
                &base(),
                &layout(),
                &colon_input,
                &MaskSet::default()
            )
            .err(),
            separator("/run/x:y")
        );
        for (scope, path) in [("task", "/opt/a:b"), ("task", "/opt/a,b")] {
            let ob = one_volume(scope, &[("task", s("t")), ("volumes.path", l(&[path]))]);
            assert_eq!(go(&ob).err(), separator(path));
        }
        let ob = launch(&[("ephemeral.path", l(&["/opt/a,b"]))]);
        assert_eq!(go(&ob).err(), separator("/opt/a,b"));
        let mut odd = layout();
        odd.empty_file = "/run/e,f".into();
        let masks = MaskSet {
            files: vec!["x".into()],
            ..MaskSet::default()
        };
        assert_eq!(
            go_with(&launch(&[]), &base(), &odd, &bare(), &masks).err(),
            separator("/run/e,f")
        );
        let mut store = layout();
        store.image_store = "/var/lib/a,b".into();
        assert_eq!(
            go_with(&launch(&[]), &base(), &store, &bare(), &MaskSet::default()).err(),
            separator("/var/lib/a,b")
        );
        let mut creds = placed();
        creds.credentials = Some("/run/c:d".into());
        assert_eq!(
            go_with(
                &launch(&[]),
                &base(),
                &layout(),
                &creds,
                &MaskSet::default()
            )
            .err(),
            separator("/run/c:d")
        );
    }

    #[test]
    fn inputs_bind_by_their_signed_digest() {
        let ob = launch(&[
            (
                "files.path",
                l(&["/run/maknae/slots/body", "/run/maknae/slots/notes"]),
            ),
            ("files.sha256", l(&[DIGEST, DIGEST])),
        ]);
        let got = go_with(&ob, &base(), &layout(), &placed(), &MaskSet::default()).unwrap();
        let input = format!("/run/maknae-launch/1000/l-1/placed/inputs/{DIGEST}");
        assert_eq!(
            volumes(&got)[1..3],
            [
                format!("{input}:/run/maknae/slots/body:ro,noexec,nosuid,nodev"),
                format!("{input}:/run/maknae/slots/notes:ro,noexec,nosuid,nodev"),
            ]
        );
        let other = "f".repeat(64);
        for (ob, why) in [
            (
                launch(&[("files.path", l(&["/a"])), ("files.sha256", l(&[]))]),
                "files.sha256",
            ),
            (
                launch(&[("files.path", l(&["/a"])), ("files.sha256", l(&[&other]))]),
                "files.sha256",
            ),
            (
                launch(&[("files.path", l(&["a"])), ("files.sha256", l(&[DIGEST]))]),
                "files.path",
            ),
            (
                launch(&[
                    ("files.path", l(&["/a/../b"])),
                    ("files.sha256", l(&[DIGEST])),
                ]),
                "files.path",
            ),
        ] {
            assert_eq!(
                go_with(&ob, &base(), &layout(), &placed(), &MaskSet::default()),
                Err(RenderRefusal::Malformed(why))
            );
        }
        let bare = go(&launch(&[])).unwrap();
        assert!(!bare.iter().any(|a| a.starts_with("--env-file")));
        assert!(!bare.iter().any(|a| a.contains("/run/maknae/credentials")));
        assert!(!bare.iter().any(|a| a.contains(".netrc")));
        assert!(!has(&bare, "--interactive"));
    }

    #[test]
    fn an_input_over_a_reserved_or_mounted_path_is_refused() {
        let input = |paths: &[&str], extra: &[(&str, WireAttr)]| {
            let hashes: Vec<&str> = paths.iter().map(|_| DIGEST).collect();
            let mut pairs = vec![("files.path", l(paths)), ("files.sha256", l(&hashes))];
            pairs.extend(extra.iter().cloned());
            go_with(
                &launch(&pairs),
                &base(),
                &layout(),
                &placed(),
                &MaskSet::default(),
            )
        };
        for path in [
            "/run/maknae/credentials",
            "/run/maknae/credentials/token",
            "/run/maknae",
            "/run/maknae/other",
            "/run/maknae/slots-x",
            "/run/maknae/slots-x/body",
            "/run/maknae/slots",
            "/run",
            "/home/maknae/.netrc",
            "/home/maknae/body",
            "/home/maknae",
            "/home",
            "/tmp/body",
            "/var/run/body",
            "/proc/body",
            "/dev/body",
            "/sys/body",
            "/.maknae/confine",
            "/.maknae/body",
            WS,
            "/home/alice/ws/body",
            "/home/alice",
        ] {
            assert_eq!(
                input(&[path], &[]),
                Err(RenderRefusal::ReservedPath(path.into())),
                "{path}"
            );
        }
        let volume = [
            ("volumes.name", l(&["v"])),
            ("volumes.access", l(&["rw"])),
            ("volumes.scope", l(&["task"])),
            ("volumes.path", l(&["/opt/v"])),
            ("task", s("t")),
        ];
        for path in ["/opt/v", "/opt/v/body", "/opt"] {
            assert_eq!(
                input(&[path], &volume),
                Err(RenderRefusal::Volume),
                "{path}"
            );
            assert_eq!(
                input(&[path], &[("ephemeral.path", l(&["/opt/v"]))]),
                Err(RenderRefusal::Volume),
                "{path}"
            );
        }
        assert_eq!(
            input(&["/opt/a", "/opt/a"], &[]),
            Err(RenderRefusal::Volume)
        );
        assert_eq!(
            input(&["/opt/a", "/opt/a/b"], &[]),
            Err(RenderRefusal::Volume)
        );
        for paths in [
            &["/run/maknae/slots/body"][..],
            &["/run/maknae/slots/body", "/run/maknae/slots/notes"],
            &["/run/maknae/slots/7"],
            &["/run/maknae/slots/a/b"],
            &["/opt/vx"],
        ] {
            assert!(input(paths, &volume).is_ok(), "{paths:?}");
        }
    }

    #[test]
    fn a_stdin_digest_and_a_placed_stdin_go_together() {
        let fed_ob = launch(&[("stdin.sha256", s(DIGEST))]);
        assert_eq!(
            go_with(&fed_ob, &base(), &layout(), &placed(), &MaskSet::default()),
            Err(RenderRefusal::Stdin)
        );
        assert_eq!(
            go_with(
                &launch(&[]),
                &base(),
                &layout(),
                &fed(),
                &MaskSet::default()
            ),
            Err(RenderRefusal::Stdin)
        );
        let got = go_with(&fed_ob, &base(), &layout(), &fed(), &MaskSet::default()).unwrap();
        assert!(has(&got, "--interactive"));
        let got = go_with(
            &launch(&[]),
            &base(),
            &layout(),
            &placed(),
            &MaskSet::default(),
        )
        .unwrap();
        assert!(!has(&got, "--interactive"));
    }

    #[test]
    fn a_credential_value_never_appears_in_argv() {
        const SENTINEL: &[u8] = b"sentinel-807-secret";
        let t = tempfile::tempdir().unwrap();
        let anchor = open_anchor(
            &t.path().canonicalize().unwrap(),
            AnchorRequired::OS_DAC,
            StrategyPref::Auto,
        )
        .unwrap();
        let mut lc = LaunchCredentials::new([9; 16]);
        for slot in [
            CredentialSlot::env_var("GH_TOKEN").unwrap(),
            CredentialSlot::file("token").unwrap(),
            CredentialSlot::Netrc,
            CredentialSlot::GitCredentialHelper,
            CredentialSlot::CargoCredentialProvider,
        ] {
            MaknaeSecretBytes::new(Zeroizing::new(SENTINEL.to_vec()))
                .unwrap()
                .into_delivered()
                .deliver_to(&mut lc, slot)
                .unwrap();
        }
        let locked = lc.lock_in_ram(&RamLocks::traced(None).0).unwrap();
        let body: &[u8] = b"sentinel-807-input";
        let digest = DIGEST;
        let placement = maknae_io::placement::place(
            &anchor,
            "l-1",
            &locked,
            Some("github.com"),
            Some(SENTINEL),
            &[(digest, body)],
        )
        .unwrap();
        let view = placement.view();
        let ob = launch(&[
            ("stdin.sha256", s(DIGEST)),
            ("files.path", l(&["/run/maknae/slots/body"])),
            ("files.sha256", l(&[digest])),
        ]);
        let got = render(&ob, &base(), &layout(), &view, &masks(), "maknae-l-1", None).unwrap();
        let needle = b"sentinel-807";
        for arg in &got {
            assert!(
                !arg.as_bytes().windows(needle.len()).any(|w| w == needle),
                "{arg:?}"
            );
        }
        let text: Vec<String> = got
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(text.iter().any(|a| a.starts_with("--env-file=")));
        assert!(text
            .iter()
            .any(|a| a.ends_with(":/run/maknae/credentials:ro,noexec,nosuid,nodev")));
        assert!(text
            .iter()
            .any(|a| a.ends_with(":/home/maknae/.netrc:ro,noexec,nosuid,nodev")));
        placement.wipe();
    }

    #[test]
    fn the_cgroup_parent_is_relative() {
        let got = go(&launch(&[])).unwrap();
        let parent: Vec<&String> = got
            .iter()
            .filter(|a| a.starts_with("--cgroup-parent="))
            .collect();
        assert_eq!(
            parent,
            ["--cgroup-parent=/user.slice/maknae-launch@1000.service/launch-1"]
        );
        for bad in [
            "/sys/fs/cgroup/user.slice/launch-1",
            "/sys",
            "user.slice/launch-1",
            "",
            "/user.slice/../launch-1",
            "/user.slice//launch-1",
        ] {
            let mut l = layout();
            l.cgroup_parent = bad.into();
            assert_eq!(
                go_with(&launch(&[]), &base(), &l, &bare(), &MaskSet::default()),
                Err(RenderRefusal::Malformed("cgroup_parent")),
                "{bad}"
            );
        }
    }

    #[test]
    fn resources_render_in_podmans_units() {
        for (memory, bytes) in [
            ("7B", "7"),
            ("3K", "3000"),
            ("3KB", "3000"),
            ("2M", "2000000"),
            ("2MB", "2000000"),
            ("1G", "1000000000"),
            ("1GB", "1000000000"),
            ("1T", "1000000000000"),
            ("1TB", "1000000000000"),
            ("3Ki", "3072"),
            ("3KiB", "3072"),
            ("2Mi", "2097152"),
            ("2MiB", "2097152"),
            ("1Gi", "1073741824"),
            ("1GiB", "1073741824"),
            ("1Ti", "1099511627776"),
            ("1TiB", "1099511627776"),
        ] {
            let got = go(&launch(&[("resources.memory", s(memory))])).unwrap();
            assert!(has(&got, &format!("--memory={bytes}")), "{memory}");
        }
        for memory in [
            "0Mi",
            "Mi",
            "5",
            "5Xi",
            "-5Mi",
            "99999999999999999999Ti",
            "18014398509481984Ki",
        ] {
            assert_eq!(
                go(&launch(&[("resources.memory", s(memory))])),
                Err(RenderRefusal::Malformed("resources.memory")),
                "{memory}"
            );
        }
        for cpus in ["1", "0.5", "12.25", "10", "0.01"] {
            let got = go(&launch(&[("resources.cpus", s(cpus))])).unwrap();
            assert!(has(&got, &format!("--cpus={cpus}")));
        }
        for cpus in [
            "", ".5", "1.", "1.2.3", "a", "-1", "1e3", "0", "0.0", "00", "0.000", "-0.5",
        ] {
            assert_eq!(
                go(&launch(&[("resources.cpus", s(cpus))])),
                Err(RenderRefusal::Malformed("resources.cpus")),
                "{cpus}"
            );
        }
        let bare = go(&launch(&[])).unwrap();
        assert!(!bare
            .iter()
            .any(|a| a.starts_with("--cpus") || a.starts_with("--memory")));
    }

    #[test]
    fn a_missing_program_or_argv_of_the_wrong_kind_is_refused() {
        assert_eq!(
            go(&without(launch(&[]), &["program"])),
            Err(RenderRefusal::Malformed("program"))
        );
        assert_eq!(
            go(&launch(&[("program", l(&["cargo"]))])),
            Err(RenderRefusal::Malformed("program"))
        );
        assert_eq!(
            go(&launch(&[("argv", s("build"))])),
            Err(RenderRefusal::Malformed("argv"))
        );
        let bare = go(&without(launch(&[]), &["argv"])).unwrap();
        assert_eq!(
            bare[bare.len() - 3..],
            [image(), "--".to_string(), "cargo".to_string()]
        );
        assert_eq!(
            go(&launch(&[("stdin.sha256", WireAttr::Bool(true))])),
            Err(RenderRefusal::Malformed("stdin.sha256"))
        );
    }

    fn golden_renders() -> Vec<(&'static str, Vec<String>)> {
        let shaped = launch(&[
            ("stdin.sha256", s(DIGEST)),
            ("files.path", l(&["/run/maknae/slots/body"])),
            ("files.sha256", l(&[DIGEST])),
            ("workspace.mode", s("ro")),
            ("executes_workspace", WireAttr::Bool(true)),
        ]);
        let none = without(
            launch(&[("workspace.mode", s("none"))]),
            &["workspace.root", "workspace.dev", "workspace.ino"],
        );
        let whole = launch(&[
            ("stdin.sha256", s(DIGEST)),
            ("files.path", l(&["/run/maknae/slots/body"])),
            ("files.sha256", l(&[DIGEST])),
            ("volumes.name", l(&["cargo_registry", "cargo_target"])),
            ("volumes.access", l(&["ro", "rw"])),
            ("volumes.scope", l(&["tasker", "task"])),
            (
                "volumes.path",
                l(&["/usr/local/cargo/registry", "/var/cache/cargo-target"]),
            ),
            ("ephemeral.path", l(&["/root"])),
            ("task.partition", s("agents/hobi")),
            ("task", s("0a1b")),
            ("resources.cpus", s("2")),
            ("resources.memory", s("512Mi")),
        ]);
        let proxied_ob = launch(&[("network.via", s(VIA_PROXY))]);
        let strings = |args: Vec<OsString>| -> Vec<String> {
            args.into_iter().map(|a| a.into_string().unwrap()).collect()
        };
        let one = |ob: &WireObligation, p: &PlacementView, m: &MaskSet, net: Option<&str>| {
            strings(render(ob, &base(), &layout(), p, m, "maknae-l-1", net).unwrap())
        };
        vec![
            (
                "bare",
                one(&launch(&[]), &bare(), &MaskSet::default(), None),
            ),
            (
                "placed-masked",
                one(&launch(&[]), &placed(), &masks(), None),
            ),
            ("shaped", one(&shaped, &fed(), &masks(), None)),
            ("rust-build", one(&rust_build(), &placed(), &masks(), None)),
            ("none", one(&none, &bare(), &MaskSet::default(), None)),
            ("whole", one(&whole, &fed(), &masks(), None)),
            (
                "proxied",
                one(
                    &proxied_ob,
                    &placed(),
                    &masks(),
                    Some("maknae-00112233445566778899aabbccddeeff"),
                ),
            ),
            ("globals", strings(global_args(&layout()).unwrap())),
        ]
    }

    #[test]
    fn rootless_layout_renders_byte_for_byte_as_before() {
        let golden = [
            ("bare", include_str!("golden/render-bare.txt")),
            (
                "placed-masked",
                include_str!("golden/render-placed-masked.txt"),
            ),
            ("shaped", include_str!("golden/render-shaped.txt")),
            ("rust-build", include_str!("golden/render-rust-build.txt")),
            ("none", include_str!("golden/render-none.txt")),
            ("whole", include_str!("golden/render-whole.txt")),
            ("proxied", include_str!("golden/render-proxied.txt")),
            ("globals", include_str!("golden/render-globals.txt")),
        ];
        let got = golden_renders();
        assert_eq!(got.len(), golden.len());
        for ((name, args), (want_name, want)) in got.into_iter().zip(golden) {
            assert_eq!(name, want_name);
            assert_eq!(args.join("\n") + "\n", want, "{name}");
        }
    }
}
