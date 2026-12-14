use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 0x1;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 0x2;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 0x4;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 0x8;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 0x10;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 0x20;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 0x40;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 0x80;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 0x100;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 0x200;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 0x400;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 0x800;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 0x1000;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 0x2000;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 0x4000;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 0x8000;

pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 0x1;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 0x2;

pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 0x1;
pub const LANDLOCK_SCOPE_SIGNAL: u64 = 0x2;

const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 0x1;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;
const LANDLOCK_RULE_NET_PORT: libc::c_int = 2;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// What `landlock_restrict_self` enforces: the handled access, scope and network bits, each
/// directory (an `O_PATH` descriptor is enough) with the access allowed beneath it, and the TCP
/// ports `connect` may reach.
pub struct LandlockRules {
    pub handled_fs: u64,
    pub handled_net: u64,
    pub scoped: u64,
    pub paths: Vec<(OwnedFd, u64)>,
    pub tcp_connect: Vec<u16>,
}

/// The Landlock ABI version this kernel offers, or `0` when it has none (`ENOSYS`) or Landlock
/// is not enabled (`EOPNOTSUPP`).
#[allow(unsafe_code)]
pub fn landlock_abi() -> io::Result<u32> {
    // SAFETY: with a null attribute, size 0 and the VERSION flag the kernel reads and writes no
    // memory of this process; it returns the ABI version.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    abi_from(checked(rc))
}

fn abi_from(rc: io::Result<libc::c_long>) -> io::Result<u32> {
    match rc {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => Ok(0),
        Err(e) => Err(e),
        Ok(abi) => u32::try_from(abi)
            .map_err(|_| io::Error::other(format!("Landlock ABI {abi} is out of range"))),
    }
}

fn checked(rc: libc::c_long) -> io::Result<libc::c_long> {
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// Sets `PR_SET_NO_NEW_PRIVS`, which no exec can clear.
#[allow(unsafe_code)]
pub fn no_new_privs() -> io::Result<()> {
    let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only and touches no memory.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) };
    status(rc.into())
}

/// Sets no-new-privileges and restricts the calling thread, and every child it starts after,
/// to `rules`. An access bit the kernel does not know is an error, never ignored.
pub fn landlock_restrict_self(rules: &LandlockRules) -> io::Result<()> {
    no_new_privs()?;
    let ruleset = create_ruleset(&RulesetAttr {
        handled_access_fs: rules.handled_fs,
        handled_access_net: rules.handled_net,
        scoped: rules.scoped,
    })?;
    for (dir, allowed) in &rules.paths {
        add_path_rule(&ruleset, dir, *allowed)?;
    }
    for port in &rules.tcp_connect {
        add_port_rule(&ruleset, *port)?;
    }
    restrict_self(&ruleset)
}

#[allow(unsafe_code)]
fn create_ruleset(attr: &RulesetAttr) -> io::Result<OwnedFd> {
    // SAFETY: the pointer is to `attr`, a borrowed `RulesetAttr` laid out as
    // `struct landlock_ruleset_attr`, and the size passed is its size, so the kernel reads
    // exactly that struct and writes nothing.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::from_ref(attr),
            size_of::<RulesetAttr>(),
            0u32,
        )
    };
    owned(checked(rc)?)
}

#[allow(unsafe_code)]
fn owned(rc: libc::c_long) -> io::Result<OwnedFd> {
    let fd = libc::c_int::try_from(rc)
        .map_err(|_| io::Error::other(format!("descriptor {rc} is out of range")))?;
    // SAFETY: `fd` was just returned by landlock_create_ruleset, so it is open and owned by
    // nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[allow(unsafe_code)]
fn add_path_rule(ruleset: &OwnedFd, dir: &OwnedFd, allowed: u64) -> io::Result<()> {
    let attr = PathBeneathAttr {
        allowed_access: allowed,
        parent_fd: dir.as_raw_fd(),
    };
    // SAFETY: both descriptors are borrowed for the call. The pointer is to `attr`, a local
    // packed `PathBeneathAttr` laid out as `struct landlock_path_beneath_attr`, which the kernel
    // only reads.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const attr,
            0u32,
        )
    };
    status(rc)
}

#[allow(unsafe_code)]
fn add_port_rule(ruleset: &OwnedFd, port: u16) -> io::Result<()> {
    let attr = NetPortAttr {
        allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
        port: u64::from(port),
    };
    // SAFETY: the descriptor is borrowed for the call. The pointer is to `attr`, a local
    // `NetPortAttr` laid out as `struct landlock_net_port_attr`, which the kernel only reads.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_NET_PORT,
            &raw const attr,
            0u32,
        )
    };
    status(rc)
}

#[allow(unsafe_code)]
fn restrict_self(ruleset: &OwnedFd) -> io::Result<()> {
    // SAFETY: the descriptor is borrowed for the call, and the call takes no pointer.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    status(rc)
}

fn status(rc: libc::c_long) -> io::Result<()> {
    checked(rc).map(drop)
}

/// Restores `SIGPIPE` to its default action. The Rust runtime ignores it, and an `exec` would
/// pass that on to the program it starts.
#[allow(unsafe_code)]
pub fn default_sigpipe() -> io::Result<()> {
    // SAFETY: SIG_DFL installs no handler, so no code of this process runs in signal context.
    let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    if previous == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
#[cfg(any(test, target_arch = "aarch64"))]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(target_arch = "x86_64")]
const NATIVE_ARCH: Option<u32> = Some(AUDIT_ARCH_X86_64);
#[cfg(target_arch = "aarch64")]
const NATIVE_ARCH: Option<u32> = Some(AUDIT_ARCH_AARCH64);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const NATIVE_ARCH: Option<u32> = None;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;
const RET_EPERM: u32 = 0x0005_0001;
const RET_ENOSYS: u32 = 0x0005_0026;
const SOCK_TYPE_MASK: u32 = 0xfff7_f7ff;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const fn offset_arg(n: u32) -> u32 {
    16 + 8 * n
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Label {
    Allow,
    Eperm,
    Enosys,
    Kill,
    Socket,
    Inet,
    Pair,
}

enum Op {
    Mark(Label),
    Load(u32),
    And(u32),
    Jeq(u32, Option<Label>, Option<Label>),
    Jset(u32, Option<Label>, Option<Label>),
    Ret(u32),
}

fn sys(nr: libc::c_long) -> u32 {
    nr as u32
}

fn program(arch: u32) -> io::Result<Vec<libc::sock_filter>> {
    use Label::*;
    let as_u32 = |v: libc::c_int| v as u32;
    let mut ops = vec![
        Op::Load(OFFSET_ARCH),
        Op::Jeq(arch, None, Some(Kill)),
        Op::Load(OFFSET_NR),
    ];
    if arch == AUDIT_ARCH_X86_64 {
        ops.push(Op::Jset(X32_SYSCALL_BIT, Some(Enosys), None));
    }
    ops.extend([
        Op::Jeq(sys(libc::SYS_socket), Some(Socket), None),
        Op::Jeq(sys(libc::SYS_socketpair), Some(Pair), None),
        Op::Jeq(sys(libc::SYS_io_uring_setup), Some(Eperm), None),
        Op::Jeq(sys(libc::SYS_io_uring_enter), Some(Eperm), None),
        Op::Jeq(sys(libc::SYS_io_uring_register), Some(Eperm), Some(Allow)),
        Op::Mark(Socket),
        Op::Load(offset_arg(0)),
        Op::Jeq(as_u32(libc::AF_UNIX), Some(Allow), None),
        Op::Jeq(as_u32(libc::AF_INET), Some(Inet), None),
        Op::Jeq(as_u32(libc::AF_INET6), Some(Inet), Some(Eperm)),
        Op::Mark(Inet),
        Op::Load(offset_arg(1)),
        Op::And(SOCK_TYPE_MASK),
        Op::Jeq(as_u32(libc::SOCK_STREAM), None, Some(Eperm)),
        Op::Load(offset_arg(2)),
        Op::Jeq(0, Some(Allow), None),
        Op::Jeq(as_u32(libc::IPPROTO_TCP), Some(Allow), Some(Eperm)),
        Op::Mark(Pair),
        Op::Load(offset_arg(0)),
        Op::Jeq(as_u32(libc::AF_UNIX), Some(Allow), Some(Eperm)),
        Op::Mark(Allow),
        Op::Ret(libc::SECCOMP_RET_ALLOW),
        Op::Mark(Eperm),
        Op::Ret(RET_EPERM),
        Op::Mark(Enosys),
        Op::Ret(RET_ENOSYS),
        Op::Mark(Kill),
        Op::Ret(libc::SECCOMP_RET_KILL_PROCESS),
    ]);
    assemble(&ops)
}

fn assemble(ops: &[Op]) -> io::Result<Vec<libc::sock_filter>> {
    let mut marks = Vec::new();
    let mut at = 0usize;
    for op in ops {
        match op {
            Op::Mark(l) => marks.push((*l, at)),
            _ => at += 1,
        }
    }
    let jump = |from: usize, to: Option<Label>| -> io::Result<u8> {
        let Some(label) = to else { return Ok(0) };
        let target = marks
            .iter()
            .find_map(|(l, i)| (*l == label).then_some(*i))
            .ok_or_else(|| io::Error::other(format!("seccomp label {label:?} is not placed")))?;
        let distance = target
            .checked_sub(from + 1)
            .ok_or_else(|| io::Error::other(format!("seccomp jump to {label:?} is backward")))?;
        u8::try_from(distance)
            .map_err(|_| io::Error::other(format!("seccomp jump to {label:?} is out of range")))
    };
    let mut out = Vec::with_capacity(at);
    for op in ops {
        let i = out.len();
        let (c, jt, jf, k) = match *op {
            Op::Mark(_) => continue,
            Op::Load(off) => (BPF_LD_W_ABS, 0, 0, off),
            Op::And(k) => (BPF_ALU_AND_K, 0, 0, k),
            Op::Jeq(k, t, f) => (BPF_JMP_JEQ_K, jump(i, t)?, jump(i, f)?, k),
            Op::Jset(k, t, f) => (BPF_JMP_JSET_K, jump(i, t)?, jump(i, f)?, k),
            Op::Ret(k) => (BPF_RET_K, 0, 0, k),
        };
        out.push(libc::sock_filter { code: c, jt, jf, k });
    }
    Ok(out)
}

/// Sets no-new-privileges and loads a seccomp filter on the calling thread: `socket` only for
/// `AF_UNIX` and TCP over `AF_INET`/`AF_INET6`, `socketpair` only for `AF_UNIX`, no io_uring,
/// every other call allowed. On x86_64 an x32 call is `ENOSYS`; a foreign ABI kills the process.
pub fn seccomp_socket_allowlist() -> io::Result<()> {
    let arch = NATIVE_ARCH.ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    let mut filter = program(arch)?;
    no_new_privs()?;
    load_filter(&mut filter)
}

#[allow(unsafe_code)]
fn load_filter(filter: &mut [libc::sock_filter]) -> io::Result<()> {
    let prog = libc::sock_fprog {
        len: u16::try_from(filter.len())
            .map_err(|_| io::Error::other("seccomp program is too long"))?,
        filter: filter.as_mut_ptr(),
    };
    let zero: libc::c_ulong = 0;
    // SAFETY: the pointer is to `prog`, a local `sock_fprog` whose `filter` points at `len`
    // initialised instructions borrowed for the call; the kernel copies the program and keeps
    // no pointer into it.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
            &raw const prog,
            zero,
            zero,
        )
    };
    status(rc.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(prog: &[libc::sock_filter], nr: u32, arch: u32, args: [u32; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        for (n, a) in args.iter().enumerate() {
            let at = 16 + 8 * n;
            data[at..at + 8].copy_from_slice(&u64::from(*a).to_ne_bytes());
        }
        let (mut acc, mut pc) = (0u32, 0usize);
        loop {
            let ins = prog[pc];
            pc += 1;
            let c = u32::from(ins.code);
            match c {
                _ if c == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => {
                    let at = ins.k as usize;
                    acc = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
                }
                _ if c == libc::BPF_ALU | libc::BPF_AND | libc::BPF_K => acc &= ins.k,
                _ if c == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K => {
                    pc += usize::from(if acc == ins.k { ins.jt } else { ins.jf });
                }
                _ if c == libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K => {
                    pc += usize::from(if acc & ins.k != 0 { ins.jt } else { ins.jf });
                }
                _ if c == libc::BPF_RET | libc::BPF_K => return ins.k,
                _ => panic!("instruction {c:#x} is not interpreted"),
            }
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn x32_numbers_are_refused() {
        const EPERM: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        const ENOSYS: u32 = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
        let prog = program(AUDIT_ARCH_X86_64).unwrap();
        let udp = [libc::AF_INET as u32, libc::SOCK_DGRAM as u32, 0, 0, 0, 0];
        let tcp = [libc::AF_INET as u32, libc::SOCK_STREAM as u32, 0, 0, 0, 0];
        let x86_64_socket = sys(libc::SYS_socket);
        assert_eq!(run(&prog, x86_64_socket, AUDIT_ARCH_X86_64, udp), EPERM);
        assert_eq!(
            run(&prog, x86_64_socket, AUDIT_ARCH_X86_64, tcp),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run(
                &prog,
                X32_SYSCALL_BIT | x86_64_socket,
                AUDIT_ARCH_X86_64,
                udp
            ),
            ENOSYS
        );
        assert_eq!(
            run(
                &prog,
                X32_SYSCALL_BIT | x86_64_socket,
                AUDIT_ARCH_X86_64,
                tcp
            ),
            ENOSYS
        );
        assert_eq!(
            run(&prog, X32_SYSCALL_BIT, AUDIT_ARCH_X86_64, [0; 6]),
            ENOSYS
        );
    }

    #[test]
    fn the_landlock_bits_are_the_uapi_values() {
        let table = [
            (LANDLOCK_ACCESS_FS_EXECUTE, 1 << 0),
            (LANDLOCK_ACCESS_FS_WRITE_FILE, 1 << 1),
            (LANDLOCK_ACCESS_FS_READ_FILE, 1 << 2),
            (LANDLOCK_ACCESS_FS_READ_DIR, 1 << 3),
            (LANDLOCK_ACCESS_FS_REMOVE_DIR, 1 << 4),
            (LANDLOCK_ACCESS_FS_REMOVE_FILE, 1 << 5),
            (LANDLOCK_ACCESS_FS_MAKE_CHAR, 1 << 6),
            (LANDLOCK_ACCESS_FS_MAKE_DIR, 1 << 7),
            (LANDLOCK_ACCESS_FS_MAKE_REG, 1 << 8),
            (LANDLOCK_ACCESS_FS_MAKE_SOCK, 1 << 9),
            (LANDLOCK_ACCESS_FS_MAKE_FIFO, 1 << 10),
            (LANDLOCK_ACCESS_FS_MAKE_BLOCK, 1 << 11),
            (LANDLOCK_ACCESS_FS_MAKE_SYM, 1 << 12),
            (LANDLOCK_ACCESS_FS_REFER, 1 << 13),
            (LANDLOCK_ACCESS_FS_TRUNCATE, 1 << 14),
            (LANDLOCK_ACCESS_FS_IOCTL_DEV, 1 << 15),
            (LANDLOCK_ACCESS_NET_BIND_TCP, 1 << 0),
            (LANDLOCK_ACCESS_NET_CONNECT_TCP, 1 << 1),
            (LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, 1 << 0),
            (LANDLOCK_SCOPE_SIGNAL, 1 << 1),
            (u64::from(LANDLOCK_CREATE_RULESET_VERSION), 1 << 0),
        ];
        for (n, (got, want)) in table.into_iter().enumerate() {
            assert_eq!(got, want, "row {n}");
        }
        assert_eq!(size_of::<RulesetAttr>(), 24);
        assert_eq!(size_of::<PathBeneathAttr>(), 12);
        assert_eq!(size_of::<NetPortAttr>(), 16);
    }

    #[test]
    fn the_filter_opcodes_are_the_kernel_values() {
        let op = |v: u32| u16::try_from(v).unwrap();
        assert_eq!(BPF_LD_W_ABS, op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS));
        assert_eq!(
            BPF_ALU_AND_K,
            op(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K)
        );
        assert_eq!(
            BPF_JMP_JEQ_K,
            op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K)
        );
        assert_eq!(
            BPF_JMP_JSET_K,
            op(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K)
        );
        assert_eq!(BPF_RET_K, op(libc::BPF_RET | libc::BPF_K));
        assert_eq!(RET_EPERM, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
        assert_eq!(RET_ENOSYS, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
        assert_eq!(
            SOCK_TYPE_MASK,
            !((libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u32)
        );
    }

    #[test]
    fn minus_one_is_the_error_and_every_other_value_passes() {
        assert!(checked(-1).is_err());
        assert!(status(-1).is_err());
        assert_eq!(checked(0).unwrap(), 0);
        assert_eq!(checked(7).unwrap(), 7);
        assert!(status(0).is_ok());
        assert!(status(1).is_ok());
    }

    #[test]
    fn no_landlock_answers_abi_zero_and_any_other_failure_is_an_error() {
        let os = |e| Err(io::Error::from_raw_os_error(e));
        assert_eq!(abi_from(os(libc::ENOSYS)).unwrap(), 0);
        assert_eq!(abi_from(os(libc::EOPNOTSUPP)).unwrap(), 0);
        let other = abi_from(os(libc::EINVAL)).unwrap_err();
        assert_eq!(other.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(abi_from(Ok(6)).unwrap(), 6);
        assert!(abi_from(Ok(libc::c_long::from(u32::MAX) + 1)).is_err());
        assert!(owned(libc::c_long::MAX).is_err());
    }

    fn accepts(attr: RulesetAttr) -> bool {
        create_ruleset(&attr).is_ok()
    }

    fn fs(bits: u64) -> RulesetAttr {
        RulesetAttr {
            handled_access_fs: bits,
            handled_access_net: 0,
            scoped: 0,
        }
    }

    #[test]
    fn the_reported_abi_is_the_one_the_kernel_accepts() {
        let abi = landlock_abi().unwrap();
        let probes = [
            (1, accepts(fs(LANDLOCK_ACCESS_FS_EXECUTE))),
            (2, accepts(fs(LANDLOCK_ACCESS_FS_REFER))),
            (3, accepts(fs(LANDLOCK_ACCESS_FS_TRUNCATE))),
            (
                4,
                accepts(RulesetAttr {
                    handled_access_fs: 0,
                    handled_access_net: LANDLOCK_ACCESS_NET_BIND_TCP,
                    scoped: 0,
                }),
            ),
            (5, accepts(fs(LANDLOCK_ACCESS_FS_IOCTL_DEV))),
            (
                6,
                accepts(RulesetAttr {
                    handled_access_fs: 0,
                    handled_access_net: 0,
                    scoped: LANDLOCK_SCOPE_SIGNAL,
                }),
            ),
        ];
        for (version, accepted) in probes {
            assert_eq!(accepted, abi >= version, "ABI {abi}, probe {version}");
        }
    }

    fn errno<T>(r: io::Result<T>) -> Option<i32> {
        r.err().and_then(|e| e.raw_os_error())
    }

    #[test]
    fn a_landlock_call_the_kernel_refuses_returns_its_errno() {
        let abi = landlock_abi().unwrap();
        let refused = |got: Option<i32>, want: &[i32]| {
            let absent = abi == 0 && matches!(got, Some(libc::EOPNOTSUPP | libc::ENOSYS));
            assert!(
                absent || got.is_some_and(|e| want.contains(&e)),
                "{got:?}, want {want:?}"
            );
        };
        let file: OwnedFd = std::fs::File::open("/proc/self/stat").unwrap().into();
        let dir: OwnedFd = std::fs::File::open("/").unwrap().into();
        refused(errno(create_ruleset(&fs(1 << 63))), &[libc::EINVAL]);
        refused(errno(create_ruleset(&fs(0))), &[libc::ENOMSG]);
        refused(
            errno(add_path_rule(&file, &dir, LANDLOCK_ACCESS_FS_READ_FILE)),
            &[libc::EBADFD],
        );
        refused(errno(add_port_rule(&file, 80)), &[libc::EBADFD]);
        refused(errno(restrict_self(&file)), &[libc::EPERM, libc::EBADFD]);
    }

    #[test]
    fn a_filter_the_kernel_refuses_returns_its_errno() {
        assert_eq!(errno(load_filter(&mut [])), Some(libc::EINVAL));
        let blank = libc::sock_filter {
            code: 0,
            jt: 0,
            jf: 0,
            k: 0,
        };
        let too_long = load_filter(&mut vec![blank; usize::from(u16::MAX) + 1]).unwrap_err();
        assert_eq!(too_long.raw_os_error(), None);
    }

    #[test]
    fn a_jump_the_filter_cannot_take_is_refused() {
        use Label::*;
        let refusal = |ops: &[Op]| assemble(ops).unwrap_err().to_string();
        assert_eq!(
            refusal(&[Op::Jeq(0, Some(Kill), None), Op::Ret(0)]),
            "seccomp label Kill is not placed"
        );
        assert_eq!(
            refusal(&[Op::Mark(Allow), Op::Ret(0), Op::Jeq(0, Some(Allow), None)]),
            "seccomp jump to Allow is backward"
        );
        let mut far = vec![Op::Jeq(0, Some(Allow), None)];
        far.extend((0..256).map(|_| Op::Ret(0)));
        far.extend([Op::Mark(Allow), Op::Ret(0)]);
        assert_eq!(refusal(&far), "seccomp jump to Allow is out of range");
        far.remove(1);
        let ok = assemble(&far).unwrap();
        assert_eq!((ok[0].jt, ok[0].jf), (255, 0));
    }

    #[test]
    fn a_foreign_architecture_is_killed() {
        for (native, foreign) in [
            (AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64),
            (AUDIT_ARCH_X86_64, 0x4000_0003),
            (AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64),
        ] {
            let prog = program(native).unwrap();
            assert_eq!(
                run(&prog, 0, foreign, [0; 6]),
                libc::SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(run(&prog, 0, native, [0; 6]), libc::SECCOMP_RET_ALLOW);
        }
    }
}
