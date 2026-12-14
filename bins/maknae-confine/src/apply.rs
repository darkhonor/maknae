use crate::{plan, read_spec, spec_err, tool_argv, Applied, ConfineRefusal};
use crate::{IOCTL_DEV, LANDLOCK, REFER, SCOPING, TCP, TRUNCATE};
use maknae_proto::launch::confine::{RulesetSpec, RULESET_PATH};
use maknae_sys::confine::*;
use std::ffi::{CString, OsString};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

const fn union(bits: &[u64]) -> u64 {
    let mut all = 0;
    let mut i = 0;
    while i < bits.len() {
        all |= bits[i];
        i += 1;
    }
    all
}

const FS_V1: u64 = union(&[
    LANDLOCK_ACCESS_FS_EXECUTE,
    LANDLOCK_ACCESS_FS_WRITE_FILE,
    LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_FS_READ_DIR,
    LANDLOCK_ACCESS_FS_REMOVE_DIR,
    LANDLOCK_ACCESS_FS_REMOVE_FILE,
    LANDLOCK_ACCESS_FS_MAKE_CHAR,
    LANDLOCK_ACCESS_FS_MAKE_DIR,
    LANDLOCK_ACCESS_FS_MAKE_REG,
    LANDLOCK_ACCESS_FS_MAKE_SOCK,
    LANDLOCK_ACCESS_FS_MAKE_FIFO,
    LANDLOCK_ACCESS_FS_MAKE_BLOCK,
    LANDLOCK_ACCESS_FS_MAKE_SYM,
]);
const FILE_ACCESS: u64 = union(&[
    LANDLOCK_ACCESS_FS_EXECUTE,
    LANDLOCK_ACCESS_FS_WRITE_FILE,
    LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_FS_TRUNCATE,
    LANDLOCK_ACCESS_FS_IOCTL_DEV,
]);
const READ: u64 = union(&[LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_READ_DIR]);
const READ_EXEC: u64 = union(&[READ, LANDLOCK_ACCESS_FS_EXECUTE]);
const WRITE: u64 = union(&[
    READ,
    LANDLOCK_ACCESS_FS_WRITE_FILE,
    LANDLOCK_ACCESS_FS_REMOVE_DIR,
    LANDLOCK_ACCESS_FS_REMOVE_FILE,
    LANDLOCK_ACCESS_FS_MAKE_DIR,
    LANDLOCK_ACCESS_FS_MAKE_REG,
    LANDLOCK_ACCESS_FS_MAKE_SOCK,
    LANDLOCK_ACCESS_FS_MAKE_FIFO,
    LANDLOCK_ACCESS_FS_MAKE_SYM,
    LANDLOCK_ACCESS_FS_REFER,
    LANDLOCK_ACCESS_FS_TRUNCATE,
]);
const DEVICE: u64 = union(&[
    LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_FS_WRITE_FILE,
    LANDLOCK_ACCESS_FS_TRUNCATE,
    LANDLOCK_ACCESS_FS_IOCTL_DEV,
]);
const STATUS: &str = "/proc/self/status";

fn handled_fs(abi: u32) -> u64 {
    let mut fs = FS_V1;
    if abi >= REFER.1 {
        fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= TRUNCATE.1 {
        fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= IOCTL_DEV.1 {
        fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    fs
}

fn open(path: &Path) -> Result<Option<(OwnedFd, bool)>, ConfineRefusal> {
    let fd = match maknae_io::open_path_only(path) {
        Ok(fd) => fd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(spec_err(format!(
                "the ruleset path {} is or passes through a symbolic link",
                path.display()
            )))
        }
        Err(e) => return os(&format!("cannot open {}", path.display()), Err(e)),
    };
    let st = os(
        &format!("cannot stat {}", path.display()),
        nix::sys::stat::fstat(&fd),
    )?;
    Ok(Some((
        fd,
        st.st_mode & nix::libc::S_IFMT == nix::libc::S_IFDIR,
    )))
}

/// The Landlock rules `spec` compiles to on ABI `abi`, or `None` when the kernel has no
/// Landlock. Each access is limited to what the ABI handles, and a file's to what a file can
/// carry. A path that does not exist is left out, and one that is or passes through a symbolic
/// link refuses.
pub fn rules(spec: &RulesetSpec, abi: u32) -> Result<Option<LandlockRules>, ConfineRefusal> {
    if abi < LANDLOCK.1 {
        return Ok(None);
    }
    let handled_fs = handled_fs(abi);
    let lists: [(&Vec<PathBuf>, u64); 4] = [
        (&spec.read_exec, READ_EXEC),
        (&spec.read, READ),
        (&spec.write, WRITE),
        (&spec.devices, DEVICE),
    ];
    let mut paths = Vec::new();
    for (list, access) in lists {
        for path in list {
            let Some((fd, dir)) = open(path)? else {
                continue;
            };
            let kind = if dir { u64::MAX } else { FILE_ACCESS };
            paths.push((fd, access & handled_fs & kind));
        }
    }
    let tcp = abi >= TCP.1;
    Ok(Some(LandlockRules {
        handled_fs,
        handled_net: if tcp {
            union(&[
                LANDLOCK_ACCESS_NET_BIND_TCP,
                LANDLOCK_ACCESS_NET_CONNECT_TCP,
            ])
        } else {
            0
        },
        scoped: if abi >= SCOPING.1 {
            union(&[LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, LANDLOCK_SCOPE_SIGNAL])
        } else {
            0
        },
        paths,
        tcp_connect: if tcp {
            spec.tcp_connect.clone()
        } else {
            Vec::new()
        },
    }))
}

fn os<T>(what: &str, r: Result<T, impl std::fmt::Display>) -> Result<T, ConfineRefusal> {
    r.map_err(|e| spec_err(format!("{what}: {e}")))
}

fn threads(status: &str) -> u32 {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0)
}

fn single_threaded() -> Result<(), ConfineRefusal> {
    let raw = os(
        &format!("cannot read {STATUS}"),
        maknae_io::read_kernel_attribute(
            Path::new(STATUS),
            maknae_io::TargetRequired::OS_DAC_REGULAR,
            64 * 1024,
        ),
    )?;
    match threads(&String::from_utf8_lossy(&raw)) {
        1 => Ok(()),
        n => Err(spec_err(format!(
            "{n} threads are running; Landlock and seccomp would confine only one"
        ))),
    }
}

/// Restricts this process to `spec` on Landlock ABI `abi`, and loads the seccomp socket
/// allowlist. The process must have one thread: neither restriction reaches another.
pub fn confine(spec: &RulesetSpec, abi: u32) -> Result<Applied, ConfineRefusal> {
    let applied = plan(spec, abi)?;
    let rules = rules(spec, abi)?;
    single_threaded()?;
    os(
        "Landlock",
        rules.as_ref().map_or(Ok(()), landlock_restrict_self),
    )?;
    os("seccomp", seccomp_socket_allowlist())?;
    Ok(applied)
}

/// [`run_with`] on the ruleset the container mounts at [`RULESET_PATH`].
pub fn run(args: impl IntoIterator<Item = OsString>) -> ConfineRefusal {
    run_with(Path::new(RULESET_PATH), args)
}

/// Confines this process to the ruleset at `ruleset` and execs the tool argv `args` carries.
/// It returns only to refuse.
pub fn run_with(ruleset: &Path, args: impl IntoIterator<Item = OsString>) -> ConfineRefusal {
    let prepared = tool_argv(args).and_then(|argv| {
        let spec = read_spec(ruleset)?;
        let abi = os("Landlock ABI", landlock_abi())?;
        confine(&spec, abi)?;
        os("SIGPIPE", default_sigpipe())?;
        Ok(argv)
    });
    match prepared {
        Ok(argv) => exec(&argv),
        Err(refusal) => refusal,
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "execs the signed tool argv inside the container; ADR-0036 amendment 2026-12-14"
)]
fn exec(argv: &[CString]) -> ConfineRefusal {
    let Err(e) = nix::unistd::execvp(&argv[0], argv);
    spec_err(format!("cannot exec {}: {e}", argv[0].to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::union;

    #[test]
    fn a_union_keeps_a_bit_two_sets_share() {
        assert_eq!(union(&[0b011, 0b110, 0b001]), 0b111);
        assert_eq!(union(&[]), 0);
    }
}
