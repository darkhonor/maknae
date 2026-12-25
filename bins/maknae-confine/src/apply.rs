use crate::REFUSED;
use crate::{forward, forwarder_ruleset, invocation, plan, read_spec, spec_err};
use crate::{Applied, ConfineRefusal, Invocation, FORWARD_ONLY, MAX_FORWARDS, READY, READY_WAIT};
use crate::{IOCTL_DEV, LANDLOCK, REFER, SCOPING, TCP, TRUNCATE};
use maknae_io::program::{self, Program};
use maknae_proto::component::ReportText;
use maknae_proto::launch::confine::{Forward, RulesetSpec, RULESET_PATH, STATUS_PATH};
use maknae_sys::confine::*;
use nix::poll::{PollFd, PollFlags, PollTimeout};
use std::ffi::{CString, OsStr, OsString};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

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
const PROC_STATUS: &str = "/proc/self/status";

/// The helper places the status file for the uid the tool runs as.
fn status_required() -> maknae_io::TargetRequired {
    maknae_io::TargetRequired {
        owner: Some(maknae_io::effective_uid()),
        mode_mask: Some(0o077),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: None,
    }
}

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
    let (fd, kind) = match maknae_io::open_path_only(path) {
        Ok(opened) => opened,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(spec_err(format!(
                "the ruleset path {path:?} is or passes through a symbolic link"
            )))
        }
        Err(e) => return os(&format!("cannot open {path:?}"), Err(e)),
    };
    Ok(Some((fd, kind == maknae_io::Kind::Dir)))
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
        &format!("cannot read {PROC_STATUS}"),
        maknae_io::read_kernel_attribute(
            Path::new(PROC_STATUS),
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

/// How the tool's `maknae-confine` starts its forwarder, and the ruleset the forwarder applies.
pub struct Forwarder {
    pub command: Command,
    pub ruleset: RulesetSpec,
}

const PROFILE_ENV: &str = "LLVM_PROFILE_FILE";

impl Forwarder {
    /// `/.maknae/maknae-confine --forward-only` with a cleared environment, under
    /// [`forwarder_ruleset`]. Only a coverage build's `LLVM_PROFILE_FILE` passes through.
    pub fn in_container() -> Self {
        let profile = std::env::var_os(PROFILE_ENV);
        let env: Vec<(&str, &OsStr)> = profile
            .iter()
            .map(|p| (PROFILE_ENV, p.as_os_str()))
            .collect();
        Self {
            command: program::command_clean(Program::ConfineInContainer, &env),
            ruleset: forwarder_ruleset(),
        }
    }
}

/// [`start_with`] on the status file and ruleset the container mounts at [`STATUS_PATH`] and
/// [`RULESET_PATH`].
pub fn start(args: impl IntoIterator<Item = OsString>) -> u8 {
    start_with(
        Path::new(STATUS_PATH),
        Path::new(RULESET_PATH),
        Forwarder::in_container(),
        args,
    )
}

/// Opens the status file at `status` first, then [`run_with`], and appends the refusal to it as
/// one bounded line. When the status file cannot be opened it refuses on standard error, without
/// running the tool, unless the ruleset turns the status channel off; the forwarder's refusal
/// goes to standard error too. It returns only to refuse, with [`REFUSED`].
pub fn start_with(
    status: &Path,
    ruleset: &Path,
    forwarder: Forwarder,
    args: impl IntoIterator<Item = OsString>,
) -> u8 {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.first().is_some_and(|a| a == FORWARD_ONLY) {
        eprintln!("maknae-confine: {}", run_with(ruleset, forwarder, args));
        return REFUSED;
    }
    let mut file = match maknae_io::open_append_absolute(status, &status_required()) {
        Ok(file) => file,
        Err(e) => {
            match read_spec(ruleset) {
                Ok(spec) if !spec.status => {
                    eprintln!("maknae-confine: {}", run_with(ruleset, forwarder, args));
                }
                Ok(_) => eprintln!("maknae-confine: cannot open the status file {status:?}: {e}"),
                Err(refusal) => eprintln!(
                    "maknae-confine: {refusal}; the status file {status:?} cannot be opened: {e}"
                ),
            }
            return REFUSED;
        }
    };
    let refusal = run_with(ruleset, forwarder, args).to_string();
    let mut line = ReportText::scrub(refusal.as_bytes()).as_str().to_owned();
    line.push('\n');
    if let Err(e) = file.write_all(line.as_bytes()) {
        eprintln!("maknae-confine: {refusal}; the status file cannot be written: {e}");
    }
    REFUSED
}

/// [`run_with`] on the ruleset the container mounts at [`RULESET_PATH`].
pub fn run(args: impl IntoIterator<Item = OsString>) -> ConfineRefusal {
    run_with(Path::new(RULESET_PATH), Forwarder::in_container(), args)
}

/// With `-- <argv>`: confines this process to the ruleset at `ruleset`, first starting the
/// forwarder when the ruleset asks for one, and execs the tool argv. With `--forward-only`:
/// runs as the forwarder. It returns only to refuse.
pub fn run_with(
    ruleset: &Path,
    forwarder: Forwarder,
    args: impl IntoIterator<Item = OsString>,
) -> ConfineRefusal {
    match invocation(args) {
        Err(refusal) => refusal,
        Ok(Invocation::Forward(fwd)) => forward_only(&fwd, &forwarder.ruleset),
        Ok(Invocation::Tool(argv)) => match prepare(ruleset, forwarder.command) {
            Ok(()) => exec(&argv),
            Err(refusal) => refusal,
        },
    }
}

fn prepare(ruleset: &Path, forwarder: Command) -> Result<(), ConfineRefusal> {
    let spec = read_spec(ruleset)?;
    let abi = os("Landlock ABI", landlock_abi())?;
    plan(&spec, abi)?;
    let started = match &spec.forward {
        Some(fwd) => Some(start_forwarder(forwarder, fwd)?),
        None => None,
    };
    let confined = confine(&spec, abi).and_then(|_| os("SIGPIPE", default_sigpipe()));
    if confined.is_err() {
        started.into_iter().for_each(end);
    }
    confined
}

fn end(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn start_forwarder(mut command: Command, fwd: &Forward) -> Result<Child, ConfineRefusal> {
    let mut child = os(
        "cannot start the proxy forwarder",
        command
            .arg(FORWARD_ONLY)
            .arg(fwd.listen_port.to_string())
            .arg(&fwd.socket)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn(),
    )?;
    let ready = match child.stdout.take() {
        Some(out) => ready_within(out, READY_WAIT),
        None => Err("has no standard output".into()),
    };
    match ready {
        Ok(()) => Ok(child),
        Err(why) => {
            end(child);
            Err(spec_err(format!("the proxy forwarder {why}")))
        }
    }
}

fn ready_within(mut out: ChildStdout, wait: Duration) -> Result<(), String> {
    let deadline = Instant::now() + wait;
    let mut got = Vec::with_capacity(READY.len());
    while got.len() < READY.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        let timeout = PollTimeout::from(u16::try_from(left.as_millis()).unwrap_or(u16::MAX));
        let mut fds = [PollFd::new(out.as_fd(), PollFlags::POLLIN)];
        let polled =
            nix::poll::poll(&mut fds, timeout).map_err(|e| format!("cannot be waited on: {e}"))?;
        if polled == 0 {
            return Err(format!("was not ready within {} s", wait.as_secs()));
        }
        let mut buf = [0u8; READY.len()];
        let n = out
            .read(&mut buf[..READY.len() - got.len()])
            .map_err(|e| format!("cannot be read: {e}"))?;
        if n == 0 {
            return Err("ended before it was ready".into());
        }
        got.extend_from_slice(&buf[..n]);
        if !READY.starts_with(&got) {
            return Err(format!(
                "said {:?}, not ready",
                String::from_utf8_lossy(&got)
            ));
        }
    }
    Ok(())
}

/// Listens on `127.0.0.1:<port>`, confines itself to `ruleset`, says [`READY`], and forwards.
fn forward_only(fwd: &Forward, ruleset: &RulesetSpec) -> ConfineRefusal {
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, fwd.listen_port)) {
        Ok(listener) => listener,
        Err(e) => {
            return spec_err(format!(
                "cannot listen on 127.0.0.1:{}: {e}",
                fwd.listen_port
            ))
        }
    };
    let abi = match os("Landlock ABI", landlock_abi()) {
        Ok(abi) => abi,
        Err(refusal) => return refusal,
    };
    if let Err(refusal) = confine(ruleset, abi) {
        return refusal;
    }
    let mut out = std::io::stdout().lock();
    if let Err(refusal) = os(
        "cannot say ready",
        out.write_all(READY).and_then(|()| out.flush()),
    ) {
        return refusal;
    }
    drop(out);
    let e = forward(&listener, &fwd.socket, MAX_FORWARDS);
    spec_err(format!(
        "cannot reach the proxy socket {:?}: {e}",
        fwd.socket
    ))
}

fn exec(argv: &[CString]) -> ConfineRefusal {
    #[allow(
        clippy::disallowed_methods,
        reason = "execs the signed tool argv inside the container; ADR-0036 amendment 2026-12-15"
    )]
    let Err(e) = nix::unistd::execvp(&argv[0], argv);
    spec_err(format!("cannot exec {:?}: {e}", argv[0]))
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
