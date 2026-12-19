//! A launch's placed credentials and inputs: owner-only files in a directory the launch owns,
//! zeroed and removed when the launch ends (#807).

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use nix::sys::stat::Mode as NixMode;
use nix::unistd::UnlinkatFlags;
use zeroize::Zeroizing;

use crate::anchor::{Anchor, Kind, Mode};
use crate::credential::{CredentialSlot, LockedCredentials};
use crate::error::IoError;

const MAX_ENV_LINE: usize = 65_536;
const GIT_FILE: &str = "git-credentials";
const GIT_URL: &[u8] = b"https://x-access-token:";
const NETRC_LOGIN: &[u8] = b" login maknae password ";
const GIT_ENV: [&[u8]; 3] = [
    b"GIT_CONFIG_COUNT=1",
    b"GIT_CONFIG_KEY_0=credential.helper",
    b"GIT_CONFIG_VALUE_0=store --file=/run/maknae/credentials/git-credentials",
];
const CARGO_TOKEN: &str = "CARGO_REGISTRY_TOKEN";
const CARGO_PROVIDER: &[u8] = b"CARGO_REGISTRY_CREDENTIAL_PROVIDER=cargo:token";
const ZEROS: [u8; 8192] = [0; 8192];
const PROXY_ENV: [&str; 2] = ["HTTPS_PROXY", "https_proxy"];
const MAX_WIPE_DEPTH: usize = 64;
/// What [`Placement::fill`] places.
pub const PLACED: [&str; 5] = ["env", "credentials", "netrc", "stdin", "inputs"];

#[derive(Debug)]
pub enum PlacementError {
    Forbidden { slot: CredentialSlot },
    NoServer,
    TooLong,
    BadProxyUrl,
    BadDigest,
    Io(IoError),
}

impl std::fmt::Display for PlacementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlacementError::Forbidden { .. } => {
                write!(f, "a credential cannot be placed in its slot")
            }
            PlacementError::NoServer => write!(f, "a credential that needs a server names none"),
            PlacementError::TooLong => write!(f, "an environment line is too long"),
            PlacementError::BadProxyUrl => {
                write!(f, "the proxy URL would break an environment line")
            }
            PlacementError::BadDigest => write!(
                f,
                "an input's digest is not lowercase SHA-256 hex, or two inputs share one"
            ),
            PlacementError::Io(e) => e.fmt(f),
        }
    }
}

/// Where each placed file is; it holds no placed byte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlacementView {
    pub dir: PathBuf,
    pub env: Option<PathBuf>,
    pub credentials: Option<PathBuf>,
    pub netrc: Option<PathBuf>,
    pub stdin: Option<PathBuf>,
    pub inputs: Vec<(String, PathBuf)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WipeReport {
    pub files: usize,
    pub dirs: usize,
    pub failed: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// An owner-only directory holding a launch's placed files. Dropping it wipes it.
#[derive(Debug)]
pub struct Placement {
    held: Option<Held>,
}

#[derive(Debug)]
struct Held {
    parent: OwnedFd,
    name: String,
    dir: OwnedFd,
    view: PlacementView,
    owner: Option<Owner>,
}

type Observer<'a> = Option<&'a mut dyn FnMut(&Path, &[u8])>;

struct Planned {
    env: Zeroizing<Vec<u8>>,
    credentials: Vec<(String, Zeroizing<Vec<u8>>)>,
    netrc: Option<Zeroizing<Vec<u8>>>,
}

fn forbidden(slot: &CredentialSlot) -> PlacementError {
    PlacementError::Forbidden { slot: slot.clone() }
}

fn netrc_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn line_breaking(value: &[u8]) -> bool {
    value.iter().any(|b| matches!(b, 0 | b'\n' | b'\r'))
}

fn usable_server<'a>(
    slot: &CredentialSlot,
    server: Option<&'a str>,
) -> Result<&'a str, PlacementError> {
    let server = server.ok_or(PlacementError::NoServer)?;
    let bad = server.is_empty()
        || server.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'@' | b'/' | b'?' | b'#')
                || (b == b':' && *slot == CredentialSlot::Netrc)
        });
    if bad {
        return Err(forbidden(slot));
    }
    Ok(server)
}

fn push_env_line(
    env: &mut Zeroizing<Vec<u8>>,
    name: &str,
    value: &[u8],
) -> Result<(), PlacementError> {
    if name.len() + 1 + value.len() + 1 > MAX_ENV_LINE {
        return Err(PlacementError::TooLong);
    }
    env.extend_from_slice(name.as_bytes());
    env.push(b'=');
    env.extend_from_slice(value);
    env.push(b'\n');
    Ok(())
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// The bytes a git credential is written as: the value percent-encoded for a URL's userinfo.
pub(crate) fn git_placed(value: &[u8]) -> Zeroizing<Vec<u8>> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let len = value
        .iter()
        .map(|b| if unreserved(*b) { 1 } else { 3 })
        .sum();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    for &b in value {
        if unreserved(b) {
            out.push(b);
        } else {
            out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 0xf)]]);
        }
    }
    out
}

fn git_credentials(value: &[u8], server: &str) -> Zeroizing<Vec<u8>> {
    let placed = git_placed(value);
    let mut out = Zeroizing::new(Vec::with_capacity(
        GIT_URL.len() + placed.len() + 1 + server.len() + 1,
    ));
    out.extend_from_slice(GIT_URL);
    out.extend_from_slice(&placed);
    out.push(b'@');
    out.extend_from_slice(server.as_bytes());
    out.push(b'\n');
    out
}

fn netrc(value: &[u8], server: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        b"machine ".len() + server.len() + NETRC_LOGIN.len() + value.len() + 1,
    ));
    out.extend_from_slice(b"machine ");
    out.extend_from_slice(server.as_bytes());
    out.extend_from_slice(NETRC_LOGIN);
    out.extend_from_slice(value);
    out.push(b'\n');
    out
}

fn env_capacity(creds: &LockedCredentials, proxy: Option<&Zeroizing<String>>) -> usize {
    let proxy_lines = proxy.map_or(0, |url| {
        PROXY_ENV
            .iter()
            .map(|name| name.len() + url.len() + 2)
            .sum::<usize>()
    });
    proxy_lines
        + creds
            .credentials()
            .placed_values()
            .map(|(slot, value)| match slot {
                CredentialSlot::EnvVar(_) => slot.name().len() + value.len() + 2,
                CredentialSlot::CargoCredentialProvider => {
                    CARGO_TOKEN.len() + value.len() + CARGO_PROVIDER.len() + 3
                }
                CredentialSlot::GitCredentialHelper => GIT_ENV.iter().map(|l| l.len() + 1).sum(),
                CredentialSlot::Netrc | CredentialSlot::File(_) | CredentialSlot::ImagePull => 0,
            })
            .sum::<usize>()
}

fn plan(
    creds: &LockedCredentials,
    server: Option<&str>,
    proxy: Option<&Zeroizing<String>>,
) -> Result<Planned, PlacementError> {
    let mut planned = Planned {
        env: Zeroizing::new(Vec::with_capacity(env_capacity(creds, proxy))),
        credentials: Vec::new(),
        netrc: None,
    };
    let git_present = creds
        .credentials()
        .slots()
        .any(|s| *s == CredentialSlot::GitCredentialHelper);
    for (slot, value) in creds.credentials().placed_values() {
        let proxy_name =
            matches!(slot, CredentialSlot::EnvVar(_)) && PROXY_ENV.contains(&slot.name());
        if line_breaking(value) || proxy_name {
            return Err(forbidden(slot));
        }
        match slot {
            CredentialSlot::EnvVar(_) => {
                push_env_line(&mut planned.env, slot.name(), value)?;
            }
            CredentialSlot::CargoCredentialProvider => {
                push_env_line(&mut planned.env, CARGO_TOKEN, value)?;
                planned.env.extend_from_slice(CARGO_PROVIDER);
                planned.env.push(b'\n');
            }
            CredentialSlot::GitCredentialHelper => {
                let server = usable_server(slot, server)?;
                for line in GIT_ENV {
                    planned.env.extend_from_slice(line);
                    planned.env.push(b'\n');
                }
                planned
                    .credentials
                    .push((GIT_FILE.to_owned(), git_credentials(value, server)));
            }
            CredentialSlot::Netrc => {
                if value.iter().any(|b| netrc_space(*b)) {
                    return Err(forbidden(slot));
                }
                planned.netrc = Some(netrc(value, usable_server(slot, server)?));
            }
            CredentialSlot::ImagePull => return Err(forbidden(slot)),
            CredentialSlot::File(_) => {
                let name = slot.name();
                if git_present && name == GIT_FILE {
                    return Err(forbidden(slot));
                }
                planned
                    .credentials
                    .push((name.to_owned(), Zeroizing::new(value.to_vec())));
            }
        }
    }
    if let Some(url) = proxy {
        if line_breaking(url.as_bytes()) {
            return Err(PlacementError::BadProxyUrl);
        }
        for name in PROXY_ENV {
            push_env_line(&mut planned.env, name, url.as_bytes())?;
        }
    }
    Ok(planned)
}

fn is_digest(d: &str) -> bool {
    d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn one_component(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(only)), None) if only == name
    )
}

fn errno_at(at: &Path) -> impl Fn(nix::errno::Errno) -> PlacementError + '_ {
    move |e| PlacementError::Io(crate::checks::map_errno_no_disambiguation(e, at))
}

fn make_dir<F: AsFd>(parent: &F, name: &str, at: &Path) -> Result<OwnedFd, PlacementError> {
    crate::syscall::mkdir_at(parent, name).map_err(errno_at(at))?;
    let fd = crate::syscall::open_dir_at(parent, name).map_err(errno_at(at))?;
    nix::sys::stat::fchmod(fd.as_fd(), NixMode::S_IRWXU).map_err(errno_at(at))?;
    Ok(fd)
}

fn write_file<F: AsFd>(dir: &F, name: &str, bytes: &[u8], at: &Path) -> Result<(), PlacementError> {
    write_file_mode(dir, name, bytes, at, NixMode::from_bits_truncate(0o600))
}

fn chown_fd(fd: &OwnedFd, owner: Owner, at: &Path) -> Result<(), PlacementError> {
    nix::unistd::fchown(
        fd.as_fd(),
        Some(nix::unistd::Uid::from_raw(owner.uid)),
        Some(nix::unistd::Gid::from_raw(owner.gid)),
    )
    .map_err(errno_at(at))
}

fn write_secret<F: AsFd>(
    dir: &F,
    name: &str,
    bytes: &[u8],
    at: &Path,
    owner: Option<Owner>,
) -> Result<(), PlacementError> {
    let Some(owner) = owner else {
        return write_file(dir, name, bytes, at);
    };
    let fd = written(dir, name, bytes, at, NixMode::S_IRUSR)?;
    chown_fd(&fd, owner, at)
}

/// `0711` when owned, so the tool reaches its own files and cannot list or replace any.
fn secret_dir<F: AsFd>(
    parent: &F,
    name: &str,
    at: &Path,
    owner: Option<Owner>,
) -> Result<OwnedFd, PlacementError> {
    let fd = make_dir(parent, name, at)?;
    if owner.is_some() {
        nix::sys::stat::fchmod(fd.as_fd(), NixMode::from_bits_truncate(0o711))
            .map_err(errno_at(at))?;
    }
    Ok(fd)
}

fn write_file_mode<F: AsFd>(
    dir: &F,
    name: &str,
    bytes: &[u8],
    at: &Path,
    mode: NixMode,
) -> Result<(), PlacementError> {
    written(dir, name, bytes, at, mode).map(drop)
}

fn written<F: AsFd>(
    dir: &F,
    name: &str,
    bytes: &[u8],
    at: &Path,
    mode: NixMode,
) -> Result<OwnedFd, PlacementError> {
    let fd = crate::syscall::open_temp_excl(dir, name, Mode(0o600)).map_err(errno_at(at))?;
    nix::sys::stat::fchmod(fd.as_fd(), NixMode::from_bits_truncate(0o600)).map_err(errno_at(at))?;
    crate::write::write_all(&fd, bytes).map_err(errno_at(at))?;
    nix::sys::stat::fchmod(fd.as_fd(), mode).map_err(errno_at(at))?;
    Ok(fd)
}

/// Whether `Placement::fill` would refuse these credentials and inputs, without writing any.
/// `files` pairs each input's signed SHA-256 (lowercase hex) with its bytes.
pub fn check(
    creds: &LockedCredentials,
    server: Option<&str>,
    files: &[(&str, &[u8])],
) -> Result<(), PlacementError> {
    planned(creds, server, files, None).map(drop)
}

fn planned(
    creds: &LockedCredentials,
    server: Option<&str>,
    files: &[(&str, &[u8])],
    proxy: Option<&Zeroizing<String>>,
) -> Result<Planned, PlacementError> {
    if files.iter().any(|(digest, _)| !is_digest(digest)) {
        return Err(PlacementError::BadDigest);
    }
    plan(creds, server, proxy)
}

pub fn place(
    dir: &Anchor,
    name: &str,
    creds: &LockedCredentials,
    server: Option<&str>,
    stdin: Option<&[u8]>,
    files: &[(&str, &[u8])],
) -> Result<Placement, PlacementError> {
    let mut placement = create(dir, name)?;
    placement.fill(creds, server, stdin, files, None)?;
    Ok(placement)
}

fn held_at(dir: &Anchor, name: &str) -> Result<(PathBuf, OwnedFd), PlacementError> {
    if !one_component(name) {
        return Err(PlacementError::Io(IoError::EscapesAnchor {
            path: PathBuf::from(name),
        }));
    }
    let root = dir.path().join(name);
    let parent = crate::syscall::dup_cloexec(&dir.borrowed_fd()).map_err(errno_at(&root))?;
    Ok((root, parent))
}

fn holding(
    parent: OwnedFd,
    name: &str,
    dir: OwnedFd,
    root: PathBuf,
    owner: Option<Owner>,
) -> Placement {
    Placement {
        held: Some(Held {
            parent,
            name: name.to_owned(),
            dir,
            view: PlacementView {
                dir: root,
                ..PlacementView::default()
            },
            owner,
        }),
    }
}

/// A new, empty owner-only directory `name` under `dir`, wiped like any placement.
pub fn create(dir: &Anchor, name: &str) -> Result<Placement, PlacementError> {
    let (root, parent) = held_at(dir, name)?;
    let fd = make_dir(&parent, name, &root)?;
    Ok(holding(parent, name, fd, root, None))
}

/// As [`create`], for a tool that runs as `owner`: the directory and every directory beneath
/// stay the placing process's, `0711`; the credential, netrc and input files are `owner`'s,
/// `0400`; the env file stays the placing process's, `0400`.
pub fn create_for(dir: &Anchor, name: &str, owner: Owner) -> Result<Placement, PlacementError> {
    let (root, parent) = held_at(dir, name)?;
    let fd = secret_dir(&parent, name, &root, Some(owner))?;
    Ok(holding(parent, name, fd, root, Some(owner)))
}

pub fn traversable_dir(dir: &Anchor, name: &str) -> Result<Anchor, PlacementError> {
    let (root, parent) = held_at(dir, name)?;
    match crate::syscall::mkdir_at(&parent, name) {
        Ok(()) | Err(nix::errno::Errno::EEXIST) => {}
        Err(e) => return Err(errno_at(&root)(e)),
    }
    let fd = crate::syscall::open_dir_at(&parent, name).map_err(errno_at(&root))?;
    let st = crate::syscall::fstat(&fd).map_err(errno_at(&root))?;
    crate::checks::check_owner_mode(&st, &root, Some(crate::effective_uid()), Some(0o022))
        .map_err(PlacementError::Io)?;
    nix::sys::stat::fchmod(fd.as_fd(), NixMode::from_bits_truncate(0o711))
        .map_err(errno_at(&root))?;
    let held = crate::checks::AnchorRequired {
        owner: Some(crate::effective_uid()),
        mode_mask: Some(0o066),
    };
    crate::anchor::open_anchor(&root, held, crate::anchor::StrategyPref::Auto)
        .map_err(PlacementError::Io)
}

/// Refuses a directory already there that is not `owner`'s.
pub fn owned_dir(dir: &Anchor, name: &str, owner: Owner) -> Result<PathBuf, PlacementError> {
    let (root, parent) = held_at(dir, name)?;
    let made = match crate::syscall::mkdir_at(&parent, name) {
        Ok(()) => true,
        Err(nix::errno::Errno::EEXIST) => false,
        Err(e) => return Err(errno_at(&root)(e)),
    };
    let fd = crate::syscall::open_dir_at(&parent, name).map_err(errno_at(&root))?;
    if made {
        chown_fd(&fd, owner, &root)?;
    }
    let st = crate::syscall::fstat(&fd).map_err(errno_at(&root))?;
    crate::checks::check_owner_mode(&st, &root, Some(owner.uid), None)
        .map_err(PlacementError::Io)?;
    nix::sys::stat::fchmod(fd.as_fd(), NixMode::S_IRWXU).map_err(errno_at(&root))?;
    Ok(root)
}

pub fn private_dir(dir: &Anchor, name: &str) -> Result<Anchor, PlacementError> {
    let (root, parent) = held_at(dir, name)?;
    match crate::syscall::mkdir_at(&parent, name) {
        Ok(()) | Err(nix::errno::Errno::EEXIST) => {}
        Err(e) => return Err(errno_at(&root)(e)),
    }
    let private = crate::checks::AnchorRequired {
        owner: Some(crate::effective_uid()),
        mode_mask: Some(0o077),
    };
    crate::anchor::open_anchor(&root, private, crate::anchor::StrategyPref::Auto)
        .map_err(PlacementError::Io)
}

/// The existing directory `name` under `dir`, held for wiping. A link is not followed, and a
/// directory another uid owns is refused.
pub fn adopt(dir: &Anchor, name: &str) -> Result<Placement, PlacementError> {
    let (root, parent) = held_at(dir, name)?;
    let fd = crate::syscall::open_dir_at(&parent, name).map_err(errno_at(&root))?;
    let st = crate::syscall::fstat(&fd).map_err(errno_at(&root))?;
    crate::checks::check_owner_mode(&st, &root, Some(crate::effective_uid()), None)
        .map_err(PlacementError::Io)?;
    Ok(holding(parent, name, fd, root, None))
}

fn fill(
    held: &mut Held,
    root: &Path,
    planned: &Planned,
    stdin: Option<&[u8]>,
    files: &[(&str, &[u8])],
) -> Result<(), PlacementError> {
    let owner = held.owner;
    if !planned.env.is_empty() {
        let at = root.join("env");
        let mode = match owner {
            Some(_) => NixMode::S_IRUSR,
            None => NixMode::from_bits_truncate(0o600),
        };
        write_file_mode(&held.dir, "env", &planned.env, &at, mode)?;
        held.view.env = Some(at);
    }
    if !planned.credentials.is_empty() {
        let at = root.join("credentials");
        let creds = secret_dir(&held.dir, "credentials", &at, owner)?;
        for (name, bytes) in &planned.credentials {
            write_secret(&creds, name, bytes, &at.join(name), owner)?;
        }
        held.view.credentials = Some(at);
    }
    if let Some(bytes) = &planned.netrc {
        let at = root.join("netrc");
        write_secret(&held.dir, "netrc", bytes, &at, owner)?;
        held.view.netrc = Some(at);
    }
    if let Some(bytes) = stdin {
        let at = root.join("stdin");
        write_file(&held.dir, "stdin", bytes, &at)?;
        held.view.stdin = Some(at);
    }
    if !files.is_empty() {
        let at = root.join("inputs");
        let inputs = secret_dir(&held.dir, "inputs", &at, owner)?;
        let mut placed: Vec<(&str, &[u8])> = Vec::new();
        for &(digest, bytes) in files {
            match placed.iter().find(|(d, _)| *d == digest) {
                Some((_, earlier)) if *earlier == bytes => {}
                Some(_) => return Err(PlacementError::BadDigest),
                None => {
                    write_secret(&inputs, digest, bytes, &at.join(digest), owner)?;
                    placed.push((digest, bytes));
                }
            }
            held.view.inputs.push((digest.to_owned(), at.join(digest)));
        }
    }
    Ok(())
}

fn components(rel: &Path) -> Result<Vec<&str>, PlacementError> {
    let escapes = || {
        PlacementError::Io(IoError::EscapesAnchor {
            path: rel.to_path_buf(),
        })
    };
    let parts = rel
        .components()
        .map(|c| match c {
            std::path::Component::Normal(n) => n.to_str().ok_or_else(escapes),
            _ => Err(escapes()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if parts.is_empty() {
        return Err(escapes());
    }
    Ok(parts)
}

impl Placement {
    pub fn fill(
        &mut self,
        creds: &LockedCredentials,
        server: Option<&str>,
        stdin: Option<&[u8]>,
        files: &[(&str, &[u8])],
        proxy: Option<&Zeroizing<String>>,
    ) -> Result<(), PlacementError> {
        let planned = planned(creds, server, files, proxy)?;
        let held = self
            .held
            .as_mut()
            .ok_or(PlacementError::Io(IoError::EmptyRemainder))?;
        let root = held.view.dir.clone();
        fill(held, &root, &planned, stdin, files)
    }

    /// The directory `rel` beneath, owner-only; its parent must already exist.
    pub fn add_dir(&mut self, rel: &Path) -> Result<PathBuf, PlacementError> {
        self.add(rel, |parent, name, at| make_dir(parent, name, at).map(drop))
    }

    /// The owner-only file `rel` beneath holding `bytes`; its parent must already exist and the
    /// file must not.
    pub fn add_file(&mut self, rel: &Path, bytes: &[u8]) -> Result<PathBuf, PlacementError> {
        self.add(rel, |parent, name, at| write_file(parent, name, bytes, at))
    }

    /// As [`Placement::add_file`], but the file is left readable by its owner only (`0400`),
    /// or, in a placement for another owner, kept ours and readable by that owner's group
    /// (`0440`).
    pub fn add_read_only_file(
        &mut self,
        rel: &Path,
        bytes: &[u8],
    ) -> Result<PathBuf, PlacementError> {
        let Some(owner) = self.owner() else {
            return self.add(rel, |parent, name, at| {
                write_file_mode(parent, name, bytes, at, NixMode::S_IRUSR)
            });
        };
        self.add(rel, |parent, name, at| {
            let fd = written(parent, name, bytes, at, NixMode::from_bits_truncate(0o440))?;
            nix::unistd::fchown(
                fd.as_fd(),
                None,
                Some(nix::unistd::Gid::from_raw(owner.gid)),
            )
            .map_err(errno_at(at))
        })
    }

    /// An empty file `rel` beneath that the placement's owner may write: `0600`, and in a
    /// placement for another owner, that owner's.
    pub fn add_writable_file(&mut self, rel: &Path) -> Result<PathBuf, PlacementError> {
        let owner = self.owner();
        self.add(rel, |parent, name, at| {
            let fd = written(parent, name, b"", at, NixMode::from_bits_truncate(0o600))?;
            match owner {
                Some(owner) => chown_fd(&fd, owner, at),
                None => Ok(()),
            }
        })
    }

    /// The regular file `rel` beneath, refused when its `fstat` size is over `max`; the read
    /// stops at `max` bytes even if the file grows after the `fstat`.
    pub fn read_head(&mut self, rel: &Path, max: usize) -> Result<Vec<u8>, PlacementError> {
        let mut head = vec![0u8; max];
        let mut got = 0;
        self.add(rel, |parent, name, at| {
            let fd = crate::syscall::open_read_target(parent, name).map_err(errno_at(at))?;
            let st = crate::syscall::fstat(&fd).map_err(errno_at(at))?;
            if crate::dir::kind_of_mode(crate::syscall::mode_bits(st.st_mode)) != Kind::File {
                return Err(PlacementError::Io(IoError::NotRegularFile {
                    path: at.to_path_buf(),
                }));
            }
            let actual = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            let limit = u64::try_from(max).unwrap_or(u64::MAX);
            if actual > limit {
                return Err(PlacementError::Io(IoError::TargetTooLarge {
                    path: at.to_path_buf(),
                    limit,
                    actual,
                }));
            }
            loop {
                match nix::unistd::read(&fd, &mut head[got..]).map_err(errno_at(at))? {
                    0 => break,
                    n => got += n,
                }
            }
            Ok(())
        })?;
        head.truncate(got);
        Ok(head)
    }

    /// As [`Placement::add_dir`], but readable and searchable by anyone (`0555`) in a placement
    /// for another owner.
    pub fn add_visible_dir(&mut self, rel: &Path) -> Result<PathBuf, PlacementError> {
        let mode = self.shared_mode(
            NixMode::from_bits_truncate(0o700),
            NixMode::from_bits_truncate(0o555),
        );
        self.add(rel, |parent, name, at| {
            let fd = make_dir(parent, name, at)?;
            nix::sys::stat::fchmod(fd.as_fd(), mode).map_err(errno_at(at))
        })
    }

    /// As [`Placement::add_file`], but readable by anyone (`0444`) in a placement for another
    /// owner.
    pub fn add_visible_file(
        &mut self,
        rel: &Path,
        bytes: &[u8],
    ) -> Result<PathBuf, PlacementError> {
        let mode = self.shared_mode(
            NixMode::from_bits_truncate(0o600),
            NixMode::from_bits_truncate(0o444),
        );
        self.add(rel, |parent, name, at| {
            write_file_mode(parent, name, bytes, at, mode)
        })
    }

    /// A listening Unix socket `name` directly beneath, its path `0600` and the owner's: set
    /// through the placement's directory without following a link, because the path, not the
    /// socket's own inode, is what `connect` checks.
    pub fn add_socket(&mut self, name: &str) -> Result<OwnedFd, PlacementError> {
        let held = self
            .held
            .as_ref()
            .ok_or(PlacementError::Io(IoError::EmptyRemainder))?;
        if !one_component(name) {
            return Err(PlacementError::Io(IoError::EscapesAnchor {
                path: PathBuf::from(name),
            }));
        }
        let at = held.view.dir.join(name);
        let bound = crate::syscall::bind_path(&held.dir, name, &at);
        let listener = std::os::unix::net::UnixListener::bind(bound).map_err(|e| {
            errno_at(&at)(nix::errno::Errno::from_raw(
                e.raw_os_error().unwrap_or(nix::libc::EINVAL),
            ))
        })?;
        if let Some(owner) = held.owner {
            nix::unistd::fchownat(
                &held.dir,
                name,
                Some(nix::unistd::Uid::from_raw(owner.uid)),
                Some(nix::unistd::Gid::from_raw(owner.gid)),
                nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
            )
            .map_err(errno_at(&at))?;
        }
        nix::sys::stat::fchmodat(
            &held.dir,
            name,
            NixMode::from_bits_truncate(0o600),
            nix::sys::stat::FchmodatFlags::NoFollowSymlink,
        )
        .map_err(errno_at(&at))?;
        Ok(OwnedFd::from(listener))
    }

    pub fn owner(&self) -> Option<Owner> {
        self.held.as_ref().and_then(|h| h.owner)
    }

    fn shared_mode(&self, own: NixMode, shared: NixMode) -> NixMode {
        match self.owner() {
            Some(_) => shared,
            None => own,
        }
    }

    /// Zeroes the regular file `rel` beneath to its length, syncs and unlinks it.
    pub fn remove_file(&mut self, rel: &Path) -> Result<(), PlacementError> {
        self.add(rel, |parent, name, at| {
            let name = OsStr::new(name);
            zero_file(parent, name, at, &mut None).map_err(errno_at(at))?;
            unlink(parent, name, UnlinkatFlags::NoRemoveDir).map_err(errno_at(at))
        })
        .map(drop)
    }

    fn add(
        &mut self,
        rel: &Path,
        make: impl FnOnce(&OwnedFd, &str, &Path) -> Result<(), PlacementError>,
    ) -> Result<PathBuf, PlacementError> {
        let held = self
            .held
            .as_ref()
            .ok_or(PlacementError::Io(IoError::EmptyRemainder))?;
        let parts = components(rel)?;
        let at = held.view.dir.join(rel);
        let (last, dirs) = parts
            .split_last()
            .ok_or(PlacementError::Io(IoError::EmptyRemainder))?;
        let mut opened: Option<OwnedFd> = None;
        for part in dirs {
            let next = crate::syscall::open_dir_at(opened.as_ref().unwrap_or(&held.dir), part)
                .map_err(errno_at(&at))?;
            opened = Some(next);
        }
        make(opened.as_ref().unwrap_or(&held.dir), last, &at)?;
        Ok(at)
    }

    pub fn view(&self) -> PlacementView {
        self.held
            .as_ref()
            .map(|h| h.view.clone())
            .unwrap_or_default()
    }

    /// Zeroes every regular file beneath to its length, syncs and unlinks it, then removes every
    /// directory beneath and the placement's own.
    pub fn wipe(mut self) -> WipeReport {
        self.held
            .take()
            .map(|h| walk_held(h, Clear::Zero(None)))
            .unwrap_or_default()
    }

    /// Unlinks every entry beneath without zeroing, then the placement's own directory. As
    /// with [`Placement::wipe`], a link is unlinked and not followed, and a directory on another
    /// device is left.
    pub fn remove(mut self) -> WipeReport {
        self.held
            .take()
            .map(|h| walk_held(h, Clear::Unlink))
            .unwrap_or_default()
    }

    /// Zeroes, syncs and unlinks each of `rels` beneath, file or directory, that exists, and
    /// leaves everything else where it is. A component on another device is not entered.
    pub fn clear(&mut self, rels: &[&str]) -> WipeReport {
        let Some(held) = self.held.as_ref() else {
            return WipeReport::default();
        };
        let mut wiper = Wiper {
            report: WipeReport::default(),
            clear: Clear::Zero(None),
            device: 0,
            ancestors: Vec::new(),
        };
        match dir_id(&held.parent).and_then(|p| Ok((p, dir_id(&held.dir)?))) {
            Ok((parent, root)) => {
                wiper.device = root.0;
                wiper.ancestors = vec![parent, root];
            }
            Err(_) => {
                wiper.report.failed.push(PathBuf::new());
                return wiper.report;
            }
        }
        for rel in rels {
            let at = Path::new(rel);
            match cleared_parent(&held.dir, at, wiper.device) {
                Ok(Some((parent, last))) => {
                    let parent = parent.as_ref().unwrap_or(&held.dir);
                    match crate::syscall::fstatat_nofollow(parent, last) {
                        Ok(st) => {
                            let kind =
                                crate::dir::kind_of_mode(crate::syscall::mode_bits(st.st_mode));
                            wiper.entry(parent, OsStr::new(last), kind, at);
                        }
                        Err(nix::errno::Errno::ENOENT) => {}
                        Err(_) => wiper.report.failed.push(at.to_path_buf()),
                    }
                }
                Ok(None) => {}
                Err(()) => wiper.report.failed.push(at.to_path_buf()),
            }
        }
        wiper.report
    }

    /// Lets the directory go without wiping it.
    pub fn release(mut self) {
        self.held = None;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn wipe_observed(mut self, observe: &mut dyn FnMut(&Path, &[u8])) -> WipeReport {
        self.held
            .take()
            .map(|h| walk_held(h, Clear::Zero(Some(observe))))
            .unwrap_or_default()
    }
}

impl Drop for Placement {
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            let _ = walk_held(held, Clear::Zero(None));
        }
    }
}

type DirId = (u64, u64);

fn dir_id<F: AsFd>(fd: &F) -> nix::Result<DirId> {
    Ok(crate::syscall::file_id(&crate::syscall::fstat(&fd)?))
}

fn descends(child: DirId, device: u64, ancestors: &[DirId]) -> bool {
    child.0 == device && !ancestors.contains(&child)
}

fn dir_flags() -> OFlag {
    OFlag::O_RDONLY
        .union(OFlag::O_DIRECTORY)
        .union(OFlag::O_NOFOLLOW)
        .union(OFlag::O_NONBLOCK)
        .union(OFlag::O_CLOEXEC)
}

fn file_flags() -> OFlag {
    OFlag::O_RDWR
        .union(OFlag::O_NOFOLLOW)
        .union(OFlag::O_NONBLOCK)
        .union(OFlag::O_CLOEXEC)
}

enum Clear<'a> {
    Zero(Observer<'a>),
    Unlink,
}

struct Wiper<'a> {
    report: WipeReport,
    clear: Clear<'a>,
    device: u64,
    ancestors: Vec<DirId>,
}

fn walk_held(held: Held, clear: Clear<'_>) -> WipeReport {
    let ids = dir_id(&held.parent).and_then(|p| Ok((p, dir_id(&held.dir)?)));
    let mut wiper = Wiper {
        report: WipeReport::default(),
        clear,
        device: 0,
        ancestors: Vec::new(),
    };
    match ids {
        Ok((parent, root)) => {
            wiper.device = root.0;
            wiper.ancestors = vec![parent, root];
            wiper.dir(&held.dir, Path::new(""));
        }
        Err(_) => wiper.report.failed.push(PathBuf::new()),
    }
    drop(held.dir);
    match nix::unistd::unlinkat(&held.parent, held.name.as_str(), UnlinkatFlags::RemoveDir) {
        Ok(()) => wiper.report.dirs += 1,
        Err(_) => wiper.report.failed.push(PathBuf::from(&held.name)),
    }
    wiper.report
}

impl Wiper<'_> {
    fn dir(&mut self, dir: &OwnedFd, rel: &Path) {
        let Ok(entries) = crate::dir::enumerate_fd(dir, rel) else {
            self.report.failed.push(rel.to_path_buf());
            return;
        };
        for entry in entries {
            let name = entry.name.as_os_str();
            if name == OsStr::new(".") || name == OsStr::new("..") {
                continue;
            }
            self.entry(dir, name, entry.kind, &rel.join(name));
        }
    }

    fn entry(&mut self, dir: &OwnedFd, name: &OsStr, kind: Kind, at: &Path) {
        let removed = match kind {
            Kind::Dir => self.subdir(dir, name, at),
            Kind::File => {
                let zeroed = match &mut self.clear {
                    Clear::Zero(observe) => zero_file(dir, name, at, observe).is_ok(),
                    Clear::Unlink => true,
                };
                unlink(dir, name, UnlinkatFlags::NoRemoveDir).is_ok() && zeroed
            }
            Kind::Symlink | Kind::Other => unlink(dir, name, UnlinkatFlags::NoRemoveDir).is_ok(),
        };
        match (removed, kind) {
            (true, Kind::Dir) => self.report.dirs += 1,
            (true, Kind::File) => self.report.files += 1,
            (true, _) => {}
            (false, _) => self.report.failed.push(at.to_path_buf()),
        }
    }

    fn subdir(&mut self, dir: &OwnedFd, name: &OsStr, at: &Path) -> bool {
        if self.ancestors.len() > MAX_WIPE_DEPTH + 1 {
            return false;
        }
        let Ok(sub) = nix::fcntl::openat(dir, name, dir_flags(), NixMode::empty()) else {
            return false;
        };
        let Ok(id) = dir_id(&sub) else {
            return false;
        };
        if !descends(id, self.device, &self.ancestors) {
            return false;
        }
        self.ancestors.push(id);
        self.dir(&sub, at);
        self.ancestors.pop();
        drop(sub);
        unlink(dir, name, UnlinkatFlags::RemoveDir).is_ok()
    }
}

/// The directory holding `rel`'s last component beneath `root` (`None` for `root` itself) and
/// that component; `Ok(None)` when an intermediate directory does not exist.
fn cleared_parent<'a>(
    root: &OwnedFd,
    rel: &'a Path,
    device: u64,
) -> Result<Option<(Option<OwnedFd>, &'a str)>, ()> {
    let parts = components(rel).map_err(drop)?;
    let (last, dirs) = parts.split_last().ok_or(())?;
    let mut opened: Option<OwnedFd> = None;
    for part in dirs {
        let next = match crate::syscall::open_dir_at(opened.as_ref().unwrap_or(root), part) {
            Ok(next) => next,
            Err(nix::errno::Errno::ENOENT) => return Ok(None),
            Err(_) => return Err(()),
        };
        if dir_id(&next).map_err(drop)?.0 != device {
            return Err(());
        }
        opened = Some(next);
    }
    Ok(Some((opened, last)))
}

fn unlink(dir: &OwnedFd, name: &OsStr, flags: UnlinkatFlags) -> nix::Result<()> {
    nix::unistd::unlinkat(dir, name, flags)
}

/// An owner-read-only file, made owner-writable again so it can be zeroed.
fn writable(dir: &OwnedFd, name: &OsStr) -> nix::Result<OwnedFd> {
    let read = OFlag::O_RDONLY
        .union(OFlag::O_NOFOLLOW)
        .union(OFlag::O_NONBLOCK)
        .union(OFlag::O_CLOEXEC);
    let held = nix::fcntl::openat(dir, name, read, NixMode::empty())?;
    nix::sys::stat::fchmod(held.as_fd(), NixMode::from_bits_truncate(0o600))?;
    nix::fcntl::openat(dir, name, file_flags(), NixMode::empty())
}

fn zero_file(
    dir: &OwnedFd,
    name: &OsStr,
    at: &Path,
    observe: &mut Observer<'_>,
) -> nix::Result<()> {
    let fd = match nix::fcntl::openat(dir, name, file_flags(), NixMode::empty()) {
        Err(nix::errno::Errno::EACCES) => writable(dir, name)?,
        opened => opened?,
    };
    let st = crate::syscall::fstat(&fd)?;
    if crate::dir::kind_of_mode(crate::syscall::mode_bits(st.st_mode)) != Kind::File {
        return Err(nix::errno::Errno::EINVAL);
    }
    if crate::syscall::nlink_count(st.st_nlink) >= 2 {
        return Err(nix::errno::Errno::EMLINK);
    }
    let len = usize::try_from(st.st_size).map_err(|_| nix::errno::Errno::EFBIG)?;
    for start in (0..len).step_by(ZEROS.len()) {
        let n = (len - start).min(ZEROS.len());
        let offset = i64::try_from(start).map_err(|_| nix::errno::Errno::EFBIG)?;
        if crate::syscall::write_at(&fd, &ZEROS[..n], offset)? != n {
            return Err(nix::errno::Errno::EIO);
        }
    }
    nix::unistd::fsync(fd.as_fd())?;
    if let Some(observe) = observe.as_mut() {
        let now = crate::syscall::fstat(&fd)?.st_size;
        let mut seen = vec![0u8; usize::try_from(now).map_err(|_| nix::errno::Errno::EFBIG)?];
        let got = nix::sys::uio::pread(fd.as_fd(), &mut seen, 0)?;
        seen.truncate(got);
        observe(at, &seen);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::anchor::{open_anchor, StrategyPref};
    use crate::checks::AnchorRequired;
    use crate::credential::LaunchCredentials;
    use crate::host_memory::RamLocks;
    use crate::MaknaeSecretBytes;
    use std::os::unix::fs::PermissionsExt;

    const SENTINEL: &[u8] = b"sentinel-807-value";
    const DIGEST: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn creds(entries: &[(CredentialSlot, &[u8])]) -> LockedCredentials {
        let mut lc = LaunchCredentials::new([3; 16]);
        for (slot, value) in entries {
            MaknaeSecretBytes::new(Zeroizing::new(value.to_vec()))
                .unwrap()
                .into_delivered()
                .deliver_to(&mut lc, slot.clone())
                .unwrap();
        }
        lc.lock_in_ram(&RamLocks::traced(None).0).unwrap()
    }

    fn env(n: &str) -> CredentialSlot {
        CredentialSlot::env_var(n).unwrap()
    }

    fn fixture() -> (tempfile::TempDir, Anchor) {
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let a = open_anchor(
            &t.path().canonicalize().unwrap(),
            AnchorRequired::OS_DAC,
            StrategyPref::Auto,
        )
        .unwrap();
        (t, a)
    }

    fn place_with(
        entries: &[(CredentialSlot, &[u8])],
        server: Option<&str>,
    ) -> (tempfile::TempDir, Anchor, Result<Placement, PlacementError>) {
        let (t, a) = fixture();
        let r = place(&a, "launch", &creds(entries), server, None, &[]);
        (t, a, r)
    }

    fn read(p: &Path) -> Vec<u8> {
        std::fs::read(p).unwrap()
    }

    #[test]
    fn an_env_slot_is_a_line_in_the_env_file() {
        let (_t, _a, r) = place_with(
            &[
                (env("GH_TOKEN"), SENTINEL),
                (env("NPM_TOKEN"), b"npm-807"),
                (CredentialSlot::CargoCredentialProvider, b"cargo-807"),
                (CredentialSlot::GitCredentialHelper, b"git-807"),
            ],
            Some("github.com"),
        );
        let p = r.unwrap();
        let v = p.view();
        assert_eq!(
            read(v.env.as_ref().unwrap()),
            b"GH_TOKEN=sentinel-807-value\n\
              NPM_TOKEN=npm-807\n\
              CARGO_REGISTRY_TOKEN=cargo-807\n\
              CARGO_REGISTRY_CREDENTIAL_PROVIDER=cargo:token\n\
              GIT_CONFIG_COUNT=1\n\
              GIT_CONFIG_KEY_0=credential.helper\n\
              GIT_CONFIG_VALUE_0=store --file=/run/maknae/credentials/git-credentials\n"
                .to_vec()
        );
        assert_eq!(v.netrc, None);
        assert_eq!(v.stdin, None);
    }

    #[test]
    fn clearing_a_placement_zeroes_what_is_named_and_keeps_the_rest() {
        use std::io::Read;
        let (t, a) = fixture();
        let mut p = place(
            &a,
            "launch",
            &creds(&[
                (env("GH_TOKEN"), SENTINEL),
                (CredentialSlot::GitCredentialHelper, b"git-807"),
                (CredentialSlot::Netrc, b"netrc-807"),
            ]),
            Some("github.com"),
            Some(b"stdin-807"),
            &[(DIGEST, b"test")],
        )
        .unwrap();
        p.add_dir(Path::new("runroot")).unwrap();
        p.add_file(Path::new("runroot/kept"), b"kept").unwrap();
        let launch = p.view().dir;
        p.add_dir(Path::new("config")).unwrap();
        p.add_file(Path::new("config/auth.json"), b"sentinel-807-auth")
            .unwrap();
        let held = std::fs::File::open(launch.join("env")).unwrap();
        let mut rels = PLACED.to_vec();
        rels.extend(["config/auth.json", "config/absent.json", "absent/nested"]);
        let report = p.clear(&rels);
        p.release();
        assert_eq!(
            report,
            WipeReport {
                files: 6,
                dirs: 2,
                failed: Vec::new()
            }
        );
        for gone in PLACED.iter().chain(&["config/auth.json"]) {
            assert!(!launch.join(gone).exists(), "{gone}");
        }
        assert!(launch.join("config").exists());
        assert_eq!(read(&launch.join("runroot/kept")), b"kept");
        let mut seen = Vec::new();
        (&held).read_to_end(&mut seen).unwrap();
        assert!(!seen.is_empty() && seen.iter().all(|b| *b == 0), "{seen:?}");

        let mut empty = create(&a, "empty").unwrap();
        assert_eq!(empty.clear(&PLACED), WipeReport::default());
        empty.release();
        assert!(t.path().join("empty").exists());

        let mut shut = create(&a, "shut").unwrap();
        let at = shut.view().dir;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o000)).unwrap();
        let failed = shut.clear(&["env", "config/auth.json"]).failed;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
        shut.release();
        assert_eq!(
            failed,
            [PathBuf::from("env"), PathBuf::from("config/auth.json")],
            "{failed:?}"
        );
        assert!(at.exists());

        let mut odd = create(&a, "odd").unwrap();
        assert_eq!(
            odd.clear(&["../launch"]).failed,
            [PathBuf::from("../launch")]
        );
        drop(odd);
        assert!(launch.exists());
    }

    #[test]
    fn no_credential_places_no_env_or_credentials() {
        let (_t, _a, r) = place_with(&[], None);
        let p = r.unwrap();
        let v = p.view();
        assert_eq!(v.env, None);
        assert_eq!(v.credentials, None);
        assert!(v.dir.is_dir());
    }

    #[test]
    fn a_git_value_is_percent_encoded() {
        let (_t, _a, r) = place_with(
            &[(CredentialSlot::GitCredentialHelper, b"a b/c@d:e%f~g.h_i-j")],
            Some("git.example:8443"),
        );
        let p = r.unwrap();
        let v = p.view();
        let dir = v.credentials.unwrap();
        assert_eq!(
            read(&dir.join("git-credentials")),
            b"https://x-access-token:a%20b%2Fc%40d%3Ae%25f~g.h_i-j@git.example:8443\n".to_vec()
        );
        assert_eq!(
            git_credentials(&[0xff, 0x0f], "h").as_slice(),
            b"https://x-access-token:%FF%0F@h\n"
        );
    }

    #[test]
    fn a_file_slot_is_placed_under_credentials_and_netrc_names_the_server() {
        let (_t, _a, r) = place_with(
            &[
                (CredentialSlot::file("token.txt").unwrap(), SENTINEL),
                (CredentialSlot::Netrc, b"n-807"),
            ],
            Some("pkg.example"),
        );
        let p = r.unwrap();
        let v = p.view();
        assert_eq!(read(&v.credentials.unwrap().join("token.txt")), SENTINEL);
        assert_eq!(
            read(&v.netrc.unwrap()),
            b"machine pkg.example login maknae password n-807\n".to_vec()
        );
        assert_eq!(v.env, None);
    }

    #[test]
    fn a_netrc_value_with_whitespace_is_refused() {
        for value in [&b"a b"[..], b"a\tb", b"a\x0bb", b"a\x0cb"] {
            let (_t, a, r) = place_with(&[(CredentialSlot::Netrc, value)], Some("h"));
            assert!(
                matches!(
                    r,
                    Err(PlacementError::Forbidden {
                        slot: CredentialSlot::Netrc
                    })
                ),
                "{value:?}"
            );
            assert!(!a.path().join("launch").exists());
        }
    }

    #[test]
    fn a_carriage_return_is_refused_in_every_slot() {
        let slots = [
            env("GH_TOKEN"),
            CredentialSlot::GitCredentialHelper,
            CredentialSlot::CargoCredentialProvider,
            CredentialSlot::Netrc,
            CredentialSlot::file("t").unwrap(),
        ];
        for slot in slots {
            for value in [&b"a\rb"[..], b"a\nb", b"a\0b"] {
                let (_t, a, r) = place_with(&[(slot.clone(), value)], Some("h"));
                match r {
                    Err(PlacementError::Forbidden { slot: s }) => assert_eq!(s, slot),
                    other => panic!("{slot:?} {value:?}: {other:?}"),
                }
                assert!(!a.path().join("launch").exists());
            }
        }
    }

    #[test]
    fn an_env_line_over_64k_is_refused() {
        let name = "GH_TOKEN";
        let fits = vec![b'x'; 65_536 - name.len() - 2];
        let (_t, _a, r) = place_with(&[(env(name), &fits)], None);
        let p = r.unwrap();
        let v = p.view();
        assert_eq!(read(v.env.as_ref().unwrap()).len(), 65_536);
        let over = vec![b'x'; 65_536 - name.len() - 1];
        let (_t, a, r) = place_with(&[(env(name), &over)], None);
        assert!(matches!(r, Err(PlacementError::TooLong)), "{r:?}");
        assert!(!a.path().join("launch").exists());
        let cargo = vec![b'x'; 65_536 - CARGO_TOKEN.len() - 1];
        let (_t, _a, r) = place_with(&[(CredentialSlot::CargoCredentialProvider, &cargo)], None);
        assert!(matches!(r, Err(PlacementError::TooLong)), "{r:?}");
    }

    const IMAGE: &str = "registry.access.redhat.com/ubi9/ubi@sha256:16e9e43d99e181463513cc84a514859b1abb9460f1c4d9e208da4b4e51cd5cc3";

    fn podman_env(env_file: &Path) -> Vec<u8> {
        let out = crate::program::command(crate::program::Program::Podman)
            .args([
                "run",
                "--rm",
                "--pull=never",
                "--network=none",
                "--env-file",
            ])
            .arg(env_file)
            .args([IMAGE, "/usr/bin/env"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn has_line(out: &[u8], line: &[u8]) -> bool {
        out.split(|b| *b == b'\n').any(|l| l == line)
    }

    #[test]
    #[ignore = "needs rootless podman (.58)"]
    fn podman_reads_a_placed_env_value_byte_exact() {
        let value = b"\"lead # hash 'single' = eq  two  spaces\" tail ";
        let (_t, _a, r) = place_with(&[(env("MAKNAE_807"), value)], None);
        let p = r.unwrap();
        let out = podman_env(p.view().env.as_ref().unwrap());
        assert!(
            has_line(&out, &[b"MAKNAE_807=".as_slice(), value].concat()),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    #[ignore = "needs rootless podman (.58)"]
    fn podman_accepts_the_longest_env_line_place_allows() {
        let name = "MAKNAE_807";
        let fits = vec![b'x'; MAX_ENV_LINE - name.len() - 2];
        let (_t, _a, r) = place_with(&[(env(name), &fits)], None);
        let p = r.unwrap();
        let file = p.view().env.unwrap();
        assert_eq!(read(&file).len(), MAX_ENV_LINE);
        let out = podman_env(&file);
        assert!(has_line(&out, &[b"MAKNAE_807=".as_slice(), &fits].concat()));
        let over = vec![b'x'; fits.len() + 1];
        let (_t, _a, r) = place_with(&[(env(name), &over)], None);
        assert!(matches!(r, Err(PlacementError::TooLong)), "{r:?}");
    }

    #[test]
    fn a_git_helper_without_a_server_is_refused() {
        for slot in [CredentialSlot::GitCredentialHelper, CredentialSlot::Netrc] {
            let (_t, a, r) = place_with(&[(slot.clone(), b"v")], None);
            assert!(
                matches!(r, Err(PlacementError::NoServer)),
                "{slot:?}: {r:?}"
            );
            assert!(!a.path().join("launch").exists());
            for bad in ["", "a b", "u@h", "h/p", "h?q", "h#f", "h\n", "h\x01"] {
                let (_t, _a, r) = place_with(&[(slot.clone(), b"v")], Some(bad));
                match r {
                    Err(PlacementError::Forbidden { slot: s }) => assert_eq!(s, slot),
                    other => panic!("{slot:?} {bad:?}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn a_netrc_server_with_a_port_is_refused() {
        let (_t, _a, r) = place_with(&[(CredentialSlot::Netrc, b"v")], Some("h:8443"));
        assert!(
            matches!(
                r,
                Err(PlacementError::Forbidden {
                    slot: CredentialSlot::Netrc
                })
            ),
            "{r:?}"
        );
        let (_t, _a, r) = place_with(
            &[(CredentialSlot::GitCredentialHelper, b"v")],
            Some("h:8443"),
        );
        assert!(r.is_ok());
    }

    #[test]
    fn a_file_named_like_the_git_store_is_refused_beside_the_helper() {
        let file = CredentialSlot::file("git-credentials").unwrap();
        let (_t, _a, r) = place_with(
            &[
                (CredentialSlot::GitCredentialHelper, b"g"),
                (file.clone(), b"f"),
            ],
            Some("h"),
        );
        assert!(matches!(r, Err(PlacementError::Forbidden { slot }) if slot == file));
        let (_t, _a, r) = place_with(&[(file, b"f")], None);
        assert!(r.is_ok());
    }

    #[test]
    fn placed_buffers_are_sized_exactly() {
        let locked = creds(&[
            (env("GH_TOKEN"), SENTINEL),
            (CredentialSlot::CargoCredentialProvider, b"c"),
            (CredentialSlot::GitCredentialHelper, b"a b/~"),
            (CredentialSlot::Netrc, b"n"),
            (CredentialSlot::file("t").unwrap(), b"f"),
        ]);
        let proxy = Zeroizing::new(String::from("http://maknae:ab@10.89.0.1:9798"));
        let planned = plan(&locked, Some("host"), Some(&proxy)).unwrap();
        assert_eq!(planned.env.capacity(), planned.env.len());
        let netrc = planned.netrc.unwrap();
        assert_eq!(netrc.capacity(), netrc.len());
        for (name, bytes) in &planned.credentials {
            assert_eq!(bytes.capacity(), bytes.len(), "{name}");
        }
        let placed = git_placed(b"a b/~");
        assert_eq!((placed.len(), placed.capacity()), (9, 9));
    }

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn every_placed_file_is_owner_only() {
        let (t, a) = fixture();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let p = place(
            &a,
            "launch",
            &creds(&[
                (env("GH_TOKEN"), SENTINEL),
                (CredentialSlot::file("t").unwrap(), b"f"),
                (CredentialSlot::Netrc, b"n"),
            ]),
            Some("h"),
            Some(b"in"),
            &[(DIGEST, b"test")],
        )
        .unwrap();
        let v = p.view();
        let creds_dir = v.credentials.clone().unwrap();
        let dirs = [v.dir.clone(), creds_dir.clone(), v.dir.join("inputs")];
        for d in &dirs {
            assert_eq!(mode(d), 0o700, "{d:?}");
        }
        let files = [
            v.env.unwrap(),
            creds_dir.join("t"),
            v.netrc.unwrap(),
            v.stdin.unwrap(),
            v.inputs[0].1.clone(),
        ];
        for f in &files {
            assert_eq!(mode(f), 0o600, "{f:?}");
        }
    }

    #[test]
    fn input_files_are_placed_by_digest() {
        let (_t, a) = fixture();
        let other = "a".repeat(64);
        let p = place(
            &a,
            "launch",
            &creds(&[]),
            None,
            Some(b"stdin-807"),
            &[(DIGEST, b"test"), (&other, b"other"), (DIGEST, b"test")],
        )
        .unwrap();
        let v = p.view();
        let inputs = v.dir.join("inputs");
        assert_eq!(
            v.inputs,
            vec![
                (DIGEST.to_owned(), inputs.join(DIGEST)),
                (other.clone(), inputs.join(&other)),
                (DIGEST.to_owned(), inputs.join(DIGEST)),
            ]
        );
        assert_eq!(read(&inputs.join(DIGEST)), b"test");
        assert_eq!(read(&inputs.join(&other)), b"other");
        assert_eq!(read(&v.stdin.unwrap()), b"stdin-807");
        for bad in [
            "A".repeat(64),
            "a".repeat(63),
            "g".repeat(64),
            "../".repeat(21) + "a",
        ] {
            let r = place(&a, "bad", &creds(&[]), None, None, &[(&bad, b"x")]);
            assert!(matches!(r, Err(PlacementError::BadDigest)), "{bad}");
        }
        let r = place(
            &a,
            "clash",
            &creds(&[]),
            None,
            None,
            &[(DIGEST, b"x"), (DIGEST, b"y")],
        );
        assert!(matches!(r, Err(PlacementError::BadDigest)));
        assert!(!a.path().join("clash").exists());
    }

    #[test]
    fn a_name_that_is_not_one_component_is_refused() {
        let (_t, a) = fixture();
        for bad in ["", ".", "..", "a/b", "/abs"] {
            let r = place(&a, bad, &creds(&[]), None, None, &[]);
            assert!(
                matches!(r, Err(PlacementError::Io(IoError::EscapesAnchor { .. }))),
                "{bad}"
            );
        }
        std::fs::create_dir(a.path().join("taken")).unwrap();
        let r = place(&a, "taken", &creds(&[]), None, None, &[]);
        assert!(matches!(r, Err(PlacementError::Io(_))));
        assert!(a.path().join("taken").is_dir());
    }

    #[test]
    fn wipe_zeroes_before_unlinking() {
        let (_t, a) = fixture();
        let p = place(
            &a,
            "launch",
            &creds(&[
                (env("GH_TOKEN"), SENTINEL),
                (CredentialSlot::Netrc, b"n-807"),
            ]),
            Some("h"),
            Some(&[7u8; 20_000]),
            &[],
        )
        .unwrap();
        let root = p.view().dir;
        let mut seen = Vec::new();
        let report = p.wipe_observed(&mut |rel, bytes| {
            assert!(
                root.join(rel).exists(),
                "{rel:?} was unlinked before it was zeroed"
            );
            seen.push((rel.to_path_buf(), bytes.to_vec()));
        });
        seen.sort();
        let lens: Vec<_> = seen.iter().map(|(p, b)| (p.clone(), b.len())).collect();
        assert_eq!(
            lens,
            vec![
                (
                    PathBuf::from("env"),
                    b"GH_TOKEN=".len() + SENTINEL.len() + 1
                ),
                (
                    PathBuf::from("netrc"),
                    b"machine h login maknae password n-807\n".len()
                ),
                (PathBuf::from("stdin"), 20_000),
            ]
        );
        assert!(seen.iter().all(|(_, b)| b.iter().all(|x| *x == 0)));
        assert_eq!(
            report,
            WipeReport {
                files: 3,
                dirs: 1,
                failed: vec![]
            }
        );
        assert!(!root.exists());
    }

    #[test]
    fn wipe_removes_nested_directories() {
        let (_t, a) = fixture();
        let p = place(
            &a,
            "launch",
            &creds(&[(CredentialSlot::file("t").unwrap(), b"f")]),
            None,
            None,
            &[(DIGEST, b"test")],
        )
        .unwrap();
        let root = p.view().dir;
        std::fs::create_dir_all(root.join("root/overlay/l/deep")).unwrap();
        std::fs::write(root.join("root/overlay/l/deep/db.sql"), SENTINEL).unwrap();
        std::fs::write(root.join("root/outside"), b"o").unwrap();
        std::os::unix::fs::symlink(root.join("root/outside"), root.join("root/link")).unwrap();
        let outside = a.path().join("kept");
        std::fs::write(&outside, b"kept").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("root/escape")).unwrap();
        std::os::unix::net::UnixListener::bind(root.join("root/sock")).unwrap();
        let report = p.wipe();
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(report.files, 4);
        assert_eq!(report.dirs, 7);
        assert!(!root.exists());
        assert_eq!(read(&outside), b"kept");
    }

    #[test]
    fn a_wipe_never_descends_into_an_ancestor_or_another_device() {
        let ancestors = [(1, 2), (1, 3)];
        assert!(descends((1, 5), 1, &ancestors));
        assert!(!descends((1, 3), 1, &ancestors));
        assert!(!descends((1, 2), 1, &ancestors));
        assert!(!descends((2, 5), 1, &ancestors));
    }

    #[test]
    fn a_wipe_never_writes_through_a_hard_link() {
        let (_t, a) = fixture();
        let p = place(&a, "launch", &creds(&[]), None, Some(b"s"), &[]).unwrap();
        let root = p.view().dir;
        let outside = a.path().join("outside");
        std::fs::write(&outside, b"keep-807").unwrap();
        std::fs::hard_link(&outside, root.join("planted")).unwrap();
        let report = p.wipe();
        assert_eq!(read(&outside), b"keep-807");
        assert_eq!(report.failed, vec![PathBuf::from("planted")]);
        assert_eq!(report.files, 1);
        assert!(!root.exists());
    }

    #[test]
    fn a_private_dir_is_made_once_and_kept() {
        let (_t, a) = fixture();
        let made = private_dir(&a, "launches").unwrap();
        let at = a.path().join("launches");
        assert_eq!(made.path(), at.as_path());
        let mode = std::fs::metadata(&at).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::fs::write(at.join("kept"), b"x").unwrap();
        drop(made);
        let again = private_dir(&a, "launches").unwrap();
        assert!(
            at.join("kept").exists(),
            "an existing directory is reused, not replaced"
        );
        drop(again);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            private_dir(&a, "launches").is_err(),
            "a group-readable one is refused"
        );
        std::os::unix::fs::symlink(&at, a.path().join("link")).unwrap();
        assert!(private_dir(&a, "link").is_err(), "a link is not followed");
        assert!(private_dir(&a, "a/b").is_err());
        std::fs::write(a.path().join("file"), b"x").unwrap();
        assert!(private_dir(&a, "file").is_err());
        std::fs::set_permissions(a.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let denied = private_dir(&a, "new");
        std::fs::set_permissions(a.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        if crate::effective_uid() != 0 {
            assert!(
                denied.is_err(),
                "a directory that cannot be made is refused"
            );
        }
    }

    #[test]
    fn dropping_a_placement_wipes_it() {
        let (_t, a) = fixture();
        let p = place(
            &a,
            "launch",
            &creds(&[(env("GH_TOKEN"), SENTINEL)]),
            None,
            None,
            &[],
        )
        .unwrap();
        let root = p.view().dir;
        assert!(root.join("env").exists());
        drop(p);
        assert!(!root.exists());
    }

    #[test]
    fn a_wipe_reports_what_it_could_not_remove() {
        let (_t, a) = fixture();
        let p = place(&a, "launch", &creds(&[]), None, Some(b"s"), &[]).unwrap();
        let root = p.view().dir;
        std::fs::create_dir(root.join("locked")).unwrap();
        std::fs::write(root.join("locked/f"), b"x").unwrap();
        std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o500))
            .unwrap();
        let mut deep = root.clone();
        for _ in 0..=MAX_WIPE_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let report = p.wipe();
        std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let mut failed = report.failed.clone();
        failed.sort();
        assert!(failed.contains(&PathBuf::from("locked/f")), "{report:?}");
        assert!(failed.contains(&PathBuf::from("locked")), "{report:?}");
        assert!(failed.contains(&PathBuf::from("launch")), "{report:?}");
        assert!(
            failed
                .iter()
                .any(|f| f.components().count() == MAX_WIPE_DEPTH + 1),
            "{report:?}"
        );
        assert!(!root.join("stdin").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn each_placement_error_says_what_failed() {
        let slot = CredentialSlot::Netrc;
        for (e, said) in [
            (
                PlacementError::Forbidden { slot },
                "a credential cannot be placed in its slot",
            ),
            (
                PlacementError::NoServer,
                "a credential that needs a server names none",
            ),
            (PlacementError::TooLong, "an environment line is too long"),
            (
                PlacementError::BadProxyUrl,
                "the proxy URL would break an environment line",
            ),
            (
                PlacementError::BadDigest,
                "an input's digest is not lowercase SHA-256 hex, or two inputs share one",
            ),
        ] {
            assert_eq!(e.to_string(), said);
        }
        let io = IoError::EscapesAnchor {
            path: PathBuf::from("sentinel-807"),
        };
        assert_eq!(PlacementError::Io(io.clone()).to_string(), io.to_string());
    }

    #[test]
    fn a_created_placement_holds_the_tree_it_is_given() {
        let (_t, a) = fixture();
        let mut p = create(&a, "probe").unwrap();
        let root = p.view().dir;
        assert_eq!(root, a.path().join("probe"));
        assert_eq!(mode(&root), 0o700);
        assert_eq!(p.add_dir(Path::new("config")).unwrap(), root.join("config"));
        p.add_dir(Path::new("config/containers")).unwrap();
        let file = p
            .add_file(Path::new("config/containers/c.conf"), SENTINEL)
            .unwrap();
        assert_eq!(file, root.join("config/containers/c.conf"));
        assert_eq!(read(&file), SENTINEL);
        assert_eq!(mode(&root.join("config/containers")), 0o700);
        assert_eq!(mode(&file), 0o600);
        assert!(p
            .add_file(Path::new("config/containers/c.conf"), b"x")
            .is_err());
        assert_eq!(read(&file), SENTINEL);
        assert!(p.add_dir(Path::new("config")).is_err());
        assert!(p.add_dir(Path::new("missing/below")).is_err());
        assert!(!root.join("missing").exists());
        let report = p.wipe();
        assert_eq!(report.files, 1, "{report:?}");
        assert_eq!(report.dirs, 3, "{report:?}");
        assert!(!root.exists());
    }

    #[test]
    fn a_read_only_file_is_placed_0400_and_still_zeroed_by_the_wipe() {
        let (_t, a) = fixture();
        let mut p = create(&a, "probe").unwrap();
        let root = p.view().dir;
        let file = p
            .add_read_only_file(Path::new("sentinel-811-ruleset"), SENTINEL)
            .unwrap();
        assert_eq!(file, root.join("sentinel-811-ruleset"));
        assert_eq!(read(&file), SENTINEL);
        assert_eq!(mode(&file), 0o400);
        assert!(p
            .add_read_only_file(Path::new("sentinel-811-ruleset"), b"x")
            .is_err());
        assert!(p
            .add_read_only_file(Path::new("../sentinel-811-escape"), b"x")
            .is_err());
        let mut seen = Vec::new();
        let report =
            p.wipe_observed(&mut |rel, bytes| seen.push((rel.to_path_buf(), bytes.to_vec())));
        assert_eq!(
            seen,
            [(
                PathBuf::from("sentinel-811-ruleset"),
                vec![0; SENTINEL.len()]
            )]
        );
        assert_eq!(
            report,
            WipeReport {
                files: 1,
                dirs: 1,
                failed: vec![]
            }
        );
        assert!(!root.exists());
    }

    #[test]
    fn a_removed_file_is_zeroed_and_unlinked_and_may_be_added_again() {
        let (_t, a) = fixture();
        let mut p = create(&a, "probe").unwrap();
        let root = p.view().dir;
        p.add_dir(Path::new("config")).unwrap();
        let rel = Path::new("config/auth.json");
        let file = p.add_file(rel, SENTINEL).unwrap();
        let held = std::fs::File::open(&file).unwrap();
        p.remove_file(rel).unwrap();
        assert!(!file.exists());
        let mut left = Vec::new();
        std::io::Read::read_to_end(&mut &held, &mut left).unwrap();
        assert_eq!(left, vec![0; SENTINEL.len()]);
        assert!(p.remove_file(rel).is_err());
        p.add_file(rel, b"{}").unwrap();
        assert_eq!(read(&file), b"{}");
        assert!(p.remove_file(Path::new("config")).is_err());
        assert!(root.join("config").is_dir());
        assert!(p.remove_file(Path::new("../escape")).is_err());
    }

    fn cloexec(fd: &OwnedFd) -> bool {
        let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        nix::fcntl::FdFlag::from_bits_truncate(flags).contains(nix::fcntl::FdFlag::FD_CLOEXEC)
    }

    #[test]
    fn no_held_descriptor_survives_an_exec() {
        let (_t, a) = fixture();
        let made = create(&a, "made").unwrap();
        std::fs::create_dir(a.path().join("kept")).unwrap();
        std::fs::set_permissions(
            a.path().join("kept"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let adopted = adopt(&a, "kept").unwrap();
        for p in [&made, &adopted] {
            let held = p.held.as_ref().unwrap();
            assert!(cloexec(&held.parent), "parent");
            assert!(cloexec(&held.dir), "dir");
        }
    }

    #[test]
    fn a_created_placement_is_filled_later() {
        let (_t, a) = fixture();
        let mut p = create(&a, "launch").unwrap();
        let root = p.view().dir;
        p.add_dir(Path::new("config")).unwrap();
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            1,
            "only what was added"
        );
        let held = creds(&[(env("GH_TOKEN"), SENTINEL)]);
        p.fill(&held, None, Some(b"stdin-807"), &[(DIGEST, b"test")], None)
            .unwrap();
        let v = p.view();
        assert_eq!(
            read(v.env.as_ref().unwrap()),
            b"GH_TOKEN=sentinel-807-value\n"
        );
        assert_eq!(read(v.stdin.as_ref().unwrap()), b"stdin-807");
        assert_eq!(read(&root.join("inputs").join(DIGEST)), b"test");
        assert_eq!(mode(v.env.as_ref().unwrap()), 0o600);
        assert!(p.fill(&held, None, None, &[], None).is_err(), "filled once");
        assert_eq!(
            read(v.env.as_ref().unwrap()),
            b"GH_TOKEN=sentinel-807-value\n"
        );
        let report = p.wipe();
        assert_eq!(report.files, 3, "{report:?}");
        assert!(!root.exists());
        let mut empty = Placement { held: None };
        assert!(matches!(
            empty.fill(&held, None, None, &[], None),
            Err(PlacementError::Io(IoError::EmptyRemainder))
        ));
    }

    #[test]
    fn fill_with_a_proxy_writes_both_proxy_lines_into_the_env_file() {
        let proxy = Zeroizing::new(String::from(
            "http://maknae:sentinel-808-identity@10.89.0.1:9798",
        ));
        for (held, before) in [
            (
                creds(&[(env("GH_TOKEN"), SENTINEL)]),
                &b"GH_TOKEN=sentinel-807-value\n"[..],
            ),
            (creds(&[]), b""),
        ] {
            let (_t, a) = fixture();
            let mut p = create(&a, "launch").unwrap();
            p.fill(&held, None, None, &[], Some(&proxy)).unwrap();
            let mut want = before.to_vec();
            want.extend_from_slice(
                b"HTTPS_PROXY=http://maknae:sentinel-808-identity@10.89.0.1:9798\n\
                  https_proxy=http://maknae:sentinel-808-identity@10.89.0.1:9798\n",
            );
            let v = p.view();
            assert_eq!(read(v.env.as_ref().unwrap()), want);
            assert_eq!(mode(v.env.as_ref().unwrap()), 0o600);
            assert_eq!(v.credentials, None);
            let planned = plan(&held, None, Some(&proxy)).unwrap();
            assert_eq!(planned.env.capacity(), planned.env.len());
        }
        let (_t, a) = fixture();
        let mut p = create(&a, "launch").unwrap();
        p.fill(&creds(&[]), None, None, &[], None).unwrap();
        assert_eq!(p.view().env, None, "no proxy, no credential: no env file");
    }

    #[test]
    fn a_proxy_url_that_breaks_a_line_is_refused_as_such() {
        for bad in [
            "http://maknae:ab@10.89.0.1:9798\nX=1",
            "http://m\r@10.89.0.1:9798",
        ] {
            let proxy = Zeroizing::new(String::from(bad));
            let r = plan(&creds(&[]), None, Some(&proxy)).err();
            assert!(
                matches!(r, Some(PlacementError::BadProxyUrl)),
                "{bad:?}: {r:?}"
            );
        }
    }

    #[test]
    fn a_file_slot_named_like_a_proxy_variable_is_placed() {
        let proxy = Zeroizing::new(String::from("http://maknae:ab@10.89.0.1:9798"));
        for name in ["HTTPS_PROXY", "https_proxy"] {
            let held = creds(&[(CredentialSlot::file(name).unwrap(), SENTINEL)]);
            let planned = plan(&held, None, Some(&proxy)).unwrap();
            assert_eq!(planned.credentials.len(), 1, "{name}");
            assert_eq!(planned.credentials[0].0, name);
        }
    }

    #[test]
    fn a_slot_named_https_proxy_still_hijacks_and_is_refused() {
        assert_eq!(
            CredentialSlot::env_var("HTTPS_PROXY"),
            Err(crate::credential::SlotError::Refused)
        );
        assert_eq!(
            CredentialSlot::env_var("https_proxy"),
            Err(crate::credential::SlotError::InvalidName)
        );
        let proxy = Zeroizing::new(String::from("http://maknae:ab@10.89.0.1:9798"));
        for name in ["HTTPS_PROXY", "https_proxy"] {
            let slot = CredentialSlot::env_var_unchecked(name);
            let held = creds(&[(slot.clone(), SENTINEL)]);
            for proxy in [Some(&proxy), None] {
                assert!(
                    matches!(plan(&held, None, proxy), Err(PlacementError::Forbidden { slot: s }) if s == slot),
                    "{name}"
                );
            }
            assert!(check(&held, None, &[]).is_err(), "{name}");
        }
    }

    #[test]
    fn check_refuses_what_fill_would_and_writes_nothing() {
        let (_t, a) = fixture();
        let git = creds(&[(CredentialSlot::GitCredentialHelper, SENTINEL)]);
        assert!(check(&git, Some("github.com"), &[(DIGEST, b"test")]).is_ok());
        assert!(matches!(
            check(&git, None, &[]),
            Err(PlacementError::NoServer)
        ));
        assert!(matches!(
            check(&creds(&[]), None, &[("NOT-SHA-256", b"x")]),
            Err(PlacementError::BadDigest)
        ));
        let mut p = create(&a, "launch").unwrap();
        assert!(matches!(
            p.fill(&git, None, None, &[], None),
            Err(PlacementError::NoServer)
        ));
        assert!(matches!(
            p.fill(&creds(&[]), None, None, &[("NOT-SHA-256", b"x")], None),
            Err(PlacementError::BadDigest)
        ));
        assert_eq!(std::fs::read_dir(p.view().dir).unwrap().count(), 0);
    }

    #[test]
    fn nothing_is_added_outside_the_placement() {
        let (_t, a) = fixture();
        let mut p = create(&a, "probe").unwrap();
        let root = p.view().dir;
        let outside = a.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        for bad in ["", "..", "../x", "/abs", "./x", "a/../b", "link/x"] {
            assert!(p.add_dir(Path::new(bad)).is_err(), "{bad}");
            assert!(p.add_file(Path::new(bad), b"x").is_err(), "{bad}");
        }
        assert!(p.add_dir(Path::new("link")).is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        assert!(!a.path().join("x").exists());
        assert!(!root.join("b").exists());
        assert!(matches!(
            create(&a, "probe"),
            Err(PlacementError::Io(IoError::Io {
                kind: crate::IoKind::AlreadyExists,
                ..
            }))
        ));
        for bad in ["", ".", "..", "a/b"] {
            assert!(create(&a, bad).is_err(), "{bad}");
        }
        drop(p);
        assert!(outside.is_dir());
    }

    #[test]
    fn an_adopted_directory_is_wiped_and_a_link_is_not_followed() {
        let (_t, a) = fixture();
        let left = a.path().join("dead");
        std::fs::create_dir_all(left.join("root/overlay")).unwrap();
        std::fs::write(left.join("root/overlay/db.sql"), SENTINEL).unwrap();
        let outside = a.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        std::os::unix::fs::symlink(&outside, a.path().join("planted")).unwrap();
        std::fs::write(a.path().join("plain"), b"p").unwrap();

        assert!(adopt(&a, "planted").is_err());
        assert!(adopt(&a, "plain").is_err());
        assert!(adopt(&a, "absent").is_err());
        for bad in ["", "..", "a/b", "/abs"] {
            assert!(adopt(&a, bad).is_err(), "{bad}");
        }
        assert_eq!(read(&outside.join("kept")), b"kept");

        let p = adopt(&a, "dead").unwrap();
        assert_eq!(p.view().dir, left);
        let report = p.wipe();
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!((report.files, report.dirs), (1, 3));
        assert!(!left.exists());
        assert_eq!(read(&outside.join("kept")), b"kept");
    }

    #[test]
    fn an_adopted_directory_is_removed_without_zeroing_and_a_link_is_not_followed() {
        let (_t, a) = fixture();
        let left = a.path().join("dead");
        std::fs::create_dir_all(left.join("root/overlay/diff")).unwrap();
        std::fs::write(left.join("root/overlay/diff/layer"), SENTINEL).unwrap();
        let outside = a.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        std::fs::hard_link(left.join("root/overlay/diff/layer"), outside.join("linked")).unwrap();
        std::os::unix::fs::symlink(&outside, left.join("root/planted")).unwrap();

        let report = adopt(&a, "dead").unwrap().remove();
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!((report.files, report.dirs), (1, 4));
        assert!(!left.exists());
        assert_eq!(read(&outside.join("linked")), SENTINEL);
        assert_eq!(read(&outside.join("kept")), b"kept");
    }

    fn gid_of(p: &Path) -> u32 {
        std::os::unix::fs::MetadataExt::gid(&std::fs::symlink_metadata(p).unwrap())
    }

    fn uid_of(p: &Path) -> u32 {
        std::os::unix::fs::MetadataExt::uid(&std::fs::symlink_metadata(p).unwrap())
    }

    /// The tool's account for these tests: another uid when run as root; otherwise this uid
    /// with a group a new file here does not get, so a placed file shows by its group whether
    /// it was given to the tool.
    fn tool_owner(beside: &Path) -> Owner {
        let euid = crate::effective_uid();
        if euid == 0 {
            return Owner {
                uid: 4242,
                gid: 4343,
            };
        }
        let probe = beside.join("sentinel-845-probe");
        std::fs::write(&probe, b"").unwrap();
        let default = gid_of(&probe);
        std::fs::remove_file(&probe).unwrap();
        let groups = std::iter::once(nix::unistd::getegid().as_raw());
        #[cfg(target_os = "linux")]
        let groups = groups.chain(
            nix::unistd::getgroups()
                .unwrap()
                .into_iter()
                .map(|g| g.as_raw()),
        );
        let gid = groups
            .into_iter()
            .find(|g| *g != default)
            .expect("a group of this uid that a new file here does not get");
        Owner { uid: euid, gid }
    }

    fn given(p: &Path, owner: Owner) -> bool {
        (uid_of(p), gid_of(p)) == (owner.uid, owner.gid)
    }

    fn kept(p: &Path, owner: Owner) -> bool {
        uid_of(p) == crate::effective_uid() && gid_of(p) != owner.gid
    }

    fn owned_fixture() -> (tempfile::TempDir, Anchor, Owner, Placement) {
        let (t, a) = fixture();
        let owner = tool_owner(a.path());
        let mut p = create_for(&a, "launch", owner).unwrap();
        p.fill(
            &creds(&[
                (env("GH_TOKEN"), SENTINEL),
                (CredentialSlot::file("t").unwrap(), b"sentinel-845-file"),
                (CredentialSlot::Netrc, b"sentinel-845-netrc"),
            ]),
            Some("h"),
            Some(b"sentinel-845-stdin"),
            &[(DIGEST, b"test")],
            Some(&Zeroizing::new(
                "http://maknae:sentinel-845-identity@127.0.0.1:9798".to_owned(),
            )),
        )
        .unwrap();
        (t, a, owner, p)
    }

    #[test]
    fn a_writable_file_is_empty_0600_and_the_owners() {
        let (_t, a) = fixture();
        let mut p = create(&a, "probe").unwrap();
        let file = p.add_writable_file(Path::new("status")).unwrap();
        assert_eq!(file, p.view().dir.join("status"));
        assert_eq!(read(&file), b"");
        assert_eq!(mode(&file), 0o600);
        assert!(p.add_writable_file(Path::new("status")).is_err());
        let (_t, a) = fixture();
        let owner = tool_owner(a.path());
        let mut p = create_for(&a, "launch", owner).unwrap();
        let file = p.add_writable_file(Path::new("status")).unwrap();
        assert_eq!(mode(&file), 0o600);
        assert!(given(&file, owner), "{file:?}");
    }

    #[test]
    fn a_head_read_refuses_a_file_over_its_bound() {
        let (_t, a) = fixture();
        let mut p = create(&a, "probe").unwrap();
        let file = p.add_writable_file(Path::new("status")).unwrap();
        assert_eq!(p.read_head(Path::new("status"), 4).unwrap(), b"");
        std::fs::write(&file, b"sentinel-848").unwrap();
        assert_eq!(
            p.read_head(Path::new("status"), 12).unwrap(),
            b"sentinel-848"
        );
        assert!(matches!(
            p.read_head(Path::new("status"), 11),
            Err(PlacementError::Io(IoError::TargetTooLarge {
                limit: 11,
                actual: 12,
                ..
            }))
        ));
        assert_eq!(
            p.read_head(Path::new("status"), 64).unwrap(),
            b"sentinel-848"
        );
        let lines = vec![b'x'; 3 * 4096];
        std::fs::write(&file, &lines).unwrap();
        assert_eq!(p.read_head(Path::new("status"), 12288).unwrap(), lines);
        let e = p.read_head(Path::new("status"), 4999).unwrap_err();
        assert!(
            matches!(
                e,
                PlacementError::Io(IoError::TargetTooLarge {
                    limit: 4999,
                    actual: 12288,
                    ..
                })
            ),
            "{e:?}"
        );
        assert!(p.read_head(Path::new("absent"), 4).is_err());
        std::os::unix::fs::symlink(&file, p.view().dir.join("link")).unwrap();
        assert!(p.read_head(Path::new("link"), 4).is_err());
        std::fs::create_dir(p.view().dir.join("dir")).unwrap();
        assert!(p.read_head(Path::new("dir"), 4).is_err());
    }

    #[test]
    fn an_owned_placements_secrets_are_the_tools_own_and_0400() {
        let (_t, _a, owner, p) = owned_fixture();
        let v = p.view();
        assert_eq!(p.owner(), Some(owner));
        let creds_dir = v.credentials.clone().unwrap();
        for f in [
            creds_dir.join("t"),
            v.netrc.clone().unwrap(),
            v.inputs[0].1.clone(),
        ] {
            assert_eq!(mode(&f), 0o400, "{f:?}");
            assert!(given(&f, owner), "{f:?}");
        }
        assert_eq!(read(&creds_dir.join("t")), b"sentinel-845-file");
    }

    #[test]
    fn an_owned_placements_directories_env_and_stdin_stay_the_placers() {
        let (_t, _a, owner, p) = owned_fixture();
        let v = p.view();
        for d in [
            v.dir.clone(),
            v.credentials.clone().unwrap(),
            v.dir.join("inputs"),
        ] {
            assert_eq!(mode(&d), 0o711, "{d:?}");
            assert!(kept(&d, owner), "{d:?}");
        }
        let env = v.env.clone().unwrap();
        assert_eq!(mode(&env), 0o400);
        assert!(kept(&env, owner));
        assert!(String::from_utf8(read(&env))
            .unwrap()
            .contains("HTTPS_PROXY=http://maknae:sentinel-845-identity@127.0.0.1:9798\n"));
        let stdin = v.stdin.clone().unwrap();
        assert_eq!(mode(&stdin), 0o600);
        assert!(kept(&stdin, owner));
    }

    #[test]
    fn an_owned_placements_shared_files_are_readable_by_its_owner_and_writable_by_none() {
        let (_t, _a, owner, mut p) = owned_fixture();
        let ruleset = p
            .add_read_only_file(Path::new("confine"), b"sentinel-845-ruleset")
            .unwrap();
        let empty = p.add_visible_file(Path::new("empty"), b"").unwrap();
        let empty_dir = p.add_visible_dir(Path::new("empty.d")).unwrap();
        let config = p.add_dir(Path::new("config")).unwrap();
        let auth = p.add_file(Path::new("config/auth.json"), b"{}").unwrap();
        assert_eq!(mode(&ruleset), 0o440);
        assert_eq!(uid_of(&ruleset), crate::effective_uid());
        assert_eq!(gid_of(&ruleset), owner.gid);
        for (path, want) in [
            (&empty, 0o444),
            (&empty_dir, 0o555),
            (&config, 0o700),
            (&auth, 0o600),
        ] {
            assert_eq!(mode(path), want, "{path:?}");
            assert!(kept(path, owner), "{path:?}");
        }
        let root = p.view().dir;
        let report = p.wipe();
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(!root.exists());
    }

    #[test]
    fn a_placement_of_ones_own_keeps_the_owner_only_modes() {
        let (_t, a) = fixture();
        let mut p = create(&a, "probe").unwrap();
        assert_eq!(p.owner(), None);
        let empty = p.add_visible_file(Path::new("empty"), b"").unwrap();
        let empty_dir = p.add_visible_dir(Path::new("empty.d")).unwrap();
        assert_eq!((mode(&empty), mode(&empty_dir)), (0o600, 0o700));
        let sock = p.add_socket("proxy.sock").unwrap();
        let at = p.view().dir.join("proxy.sock");
        assert_eq!(mode(&at), 0o600);
        assert_eq!(uid_of(&at), crate::effective_uid());
        assert!(crate::peer_identity::socket_listening(&sock).unwrap());
    }

    #[test]
    fn an_owned_socket_path_is_the_tools_own_and_0600() {
        let (_t, _a, owner, mut p) = owned_fixture();
        let sock = p.add_socket("proxy.sock").unwrap();
        let at = p.view().dir.join("proxy.sock");
        let st = std::fs::symlink_metadata(&at).unwrap();
        assert!(std::os::unix::fs::FileTypeExt::is_socket(&st.file_type()));
        assert_eq!(mode(&at), 0o600);
        assert!(given(&at, owner));
        assert!(crate::peer_identity::socket_listening(&sock).unwrap());
        assert!(p.add_socket("proxy.sock").is_err());
        for bad in ["", "..", "a/b", "/abs"] {
            assert!(p.add_socket(bad).is_err(), "{bad}");
        }
        let root = p.view().dir;
        let report = p.wipe();
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(!root.exists());
        let mut empty = Placement { held: None };
        assert!(empty.add_socket("proxy.sock").is_err());
        assert_eq!(empty.owner(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_is_bound_in_the_held_directory_even_after_its_path_is_replaced() {
        let (_t, a) = fixture();
        let mut p = create(&a, "held").unwrap();
        let shown = p.view().dir;
        let moved = shown.with_file_name("moved");
        std::fs::rename(&shown, &moved).unwrap();
        std::fs::create_dir(&shown).unwrap();
        let _sock = p.add_socket("proxy.sock").unwrap();
        let st = std::fs::symlink_metadata(moved.join("proxy.sock")).unwrap();
        assert!(std::os::unix::fs::FileTypeExt::is_socket(&st.file_type()));
        assert!(!shown.join("proxy.sock").exists());
        assert_eq!(mode(&moved.join("proxy.sock")), 0o600);
    }

    #[test]
    fn a_traversable_dir_is_the_placers_and_0711() {
        let (_t, a) = fixture();
        let made = traversable_dir(&a, "sentinel-845-tree").unwrap();
        assert_eq!(mode(made.path()), 0o711);
        assert_eq!(uid_of(made.path()), crate::effective_uid());
        std::fs::set_permissions(made.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let again = traversable_dir(&a, "sentinel-845-tree").unwrap();
        assert_eq!(mode(again.path()), 0o711);
        std::fs::set_permissions(made.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            traversable_dir(&a, "sentinel-845-tree"),
            Err(PlacementError::Io(IoError::InsecurePermissions { .. }))
        ));
        std::os::unix::fs::symlink(made.path(), a.path().join("sentinel-845-link")).unwrap();
        assert!(traversable_dir(&a, "sentinel-845-link").is_err());
        for bad in ["", "..", "a/b"] {
            assert!(traversable_dir(&a, bad).is_err(), "{bad}");
        }
        std::fs::write(a.path().join("sentinel-845-file"), b"").unwrap();
        assert!(traversable_dir(&a, "sentinel-845-file").is_err());
        assert!(traversable_dir(&a, "sentinel-845-absent/below").is_err());
    }

    #[test]
    fn an_owned_dir_is_given_to_the_tool_0700_and_another_owners_is_refused() {
        let (_t, a) = fixture();
        let owner = tool_owner(a.path());
        let at = owned_dir(&a, "sentinel-845-volume", owner).unwrap();
        assert_eq!(at, a.path().join("sentinel-845-volume"));
        assert_eq!(mode(&at), 0o700);
        assert!(given(&at, owner));
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(owned_dir(&a, "sentinel-845-volume", owner).unwrap(), at);
        assert_eq!(mode(&at), 0o700);
        let other = Owner {
            uid: owner.uid + 1,
            gid: owner.gid,
        };
        assert!(matches!(
            owned_dir(&a, "sentinel-845-volume", other),
            Err(PlacementError::Io(IoError::NotOwned { .. }))
        ));
        std::os::unix::fs::symlink(&at, a.path().join("sentinel-845-link")).unwrap();
        assert!(owned_dir(&a, "sentinel-845-link", owner).is_err());
        for bad in ["", "..", "a/b"] {
            assert!(owned_dir(&a, bad, owner).is_err(), "{bad}");
        }
        assert!(owned_dir(&a, "sentinel-845-absent/below", owner).is_err());
    }
}
