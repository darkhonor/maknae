#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

mod common;

use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::PathBuf;

use common::{errno, in_child, landlock_or_skip};
use maknae_sys::confine::{
    default_sigpipe, landlock_abi, landlock_restrict_self, no_new_privs, seccomp_socket_allowlist,
    LandlockRules, LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP,
};

const ROOT: &str = "MAKNAE_SYS_TEST_ROOT";

fn eacces() -> String {
    format!("errno {}", libc::EACCES)
}

fn eperm() -> String {
    format!("errno {}", libc::EPERM)
}

#[allow(unsafe_code)]
fn socket(domain: libc::c_int, ty: libc::c_int, protocol: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: socket(2) takes three integers and touches no memory of this process.
    let fd = unsafe { libc::socket(domain, ty, protocol) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by socket(2), so it is open and owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[allow(unsafe_code)]
fn socketpair(domain: libc::c_int) -> io::Result<()> {
    let mut fds = [-1; 2];
    // SAFETY: the pointer is to `fds`, a local two-element `c_int` array, which is what
    // socketpair(2) writes, and it outlives the call.
    let rc = unsafe { libc::socketpair(domain, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    for fd in fds {
        // SAFETY: socketpair(2) succeeded, so both descriptors are open and owned by nothing else.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    Ok(())
}

#[allow(unsafe_code)]
fn io_uring_setup() -> io::Result<()> {
    // SAFETY: a null parameter pointer: unfiltered, the kernel's copy of the parameters faults
    // and the call fails `EFAULT`; filtered, it never runs. No memory of this process is written.
    let rc = unsafe { libc::syscall(libc::SYS_io_uring_setup, 0, std::ptr::null_mut::<u8>()) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn scratch(test: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("sentinel-811-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("allowed")).unwrap();
    std::fs::create_dir_all(root.join("denied")).unwrap();
    std::fs::write(root.join("allowed/file"), "sentinel-811-allowed").unwrap();
    std::fs::write(root.join("denied/file"), "sentinel-811-denied").unwrap();
    root
}

fn o_path(p: &std::path::Path) -> OwnedFd {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(p)
        .unwrap()
        .into()
}

#[test]
fn abi_is_reported() {
    let answer = in_child("abi_is_reported", &[], || {
        landlock_abi().map_or_else(|e| format!("error {e}"), |abi| abi.to_string())
    });
    let abi: u32 = answer.parse().unwrap_or_else(|_| panic!("{answer}"));
    let listed = std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|l| l.trim().split(',').any(|m| m == "landlock"));
    if listed {
        assert!(abi >= 1, "{abi}");
    } else {
        assert_eq!(abi, 0);
    }
}

#[test]
fn a_restricted_child_cannot_read_outside_its_rules() {
    let test = "a_restricted_child_cannot_read_outside_its_rules";
    if !landlock_or_skip(test, 1) {
        return;
    }
    let root = std::env::var(ROOT).map_or_else(|_| scratch(test), PathBuf::from);
    let root_env = root.to_str().unwrap().to_owned();
    let answer = in_child(test, &[(ROOT, &root_env)], || {
        let read = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
        landlock_restrict_self(&LandlockRules {
            handled_fs: read,
            handled_net: 0,
            scoped: 0,
            paths: vec![(o_path(&root.join("allowed")), read)],
            tcp_connect: vec![],
        })
        .unwrap();
        let allowed = std::fs::read_to_string(root.join("allowed/file"));
        let denied = std::fs::read_to_string(root.join("denied/file"));
        format!(
            "{} / {}",
            allowed.unwrap_or_else(|e| e.to_string()),
            errno(denied)
        )
    });
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(answer, format!("sentinel-811-allowed / {}", eacces()));
}

#[test]
fn a_restricted_child_cannot_connect_to_an_unlisted_port() {
    let test = "a_restricted_child_cannot_connect_to_an_unlisted_port";
    if !landlock_or_skip(test, 4) {
        return;
    }
    let answer = in_child(test, &[], || {
        let p1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let (a1, a2) = (p1.local_addr().unwrap(), p2.local_addr().unwrap());
        landlock_restrict_self(&LandlockRules {
            handled_fs: 0,
            handled_net: LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
            scoped: 0,
            paths: vec![],
            tcp_connect: vec![a1.port()],
        })
        .unwrap();
        format!(
            "{} / {}",
            errno(TcpStream::connect(a1)),
            errno(TcpStream::connect(a2))
        )
    });
    assert_eq!(answer, format!("ok / {}", eacces()));
}

#[test]
fn a_restricted_child_cannot_bind_tcp() {
    let test = "a_restricted_child_cannot_bind_tcp";
    if !landlock_or_skip(test, 4) {
        return;
    }
    let answer = in_child(test, &[], || {
        landlock_restrict_self(&LandlockRules {
            handled_fs: 0,
            handled_net: LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
            scoped: 0,
            paths: vec![],
            tcp_connect: vec![],
        })
        .unwrap();
        errno(TcpListener::bind("127.0.0.1:0"))
    });
    assert_eq!(answer, eacces());
}

#[test]
fn a_udp_socket_is_refused_with_eperm() {
    let answer = in_child("a_udp_socket_is_refused_with_eperm", &[], || {
        seccomp_socket_allowlist().unwrap();
        format!(
            "{} / {} / {}",
            errno(UdpSocket::bind("127.0.0.1:0")),
            errno(socket(libc::AF_INET6, libc::SOCK_DGRAM, 0)),
            errno(socketpair(libc::AF_INET)),
        )
    });
    assert_eq!(answer, format!("{0} / {0} / {0}", eperm()));
}

#[test]
fn an_sctp_stream_socket_is_refused() {
    let answer = in_child("an_sctp_stream_socket_is_refused", &[], || {
        seccomp_socket_allowlist().unwrap();
        format!(
            "{} / {}",
            errno(socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP)),
            errno(socket(
                libc::AF_INET6,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                libc::IPPROTO_SCTP
            )),
        )
    });
    assert_eq!(answer, format!("{0} / {0}", eperm()));
}

#[test]
fn a_vsock_socket_is_refused() {
    let answer = in_child("a_vsock_socket_is_refused", &[], || {
        seccomp_socket_allowlist().unwrap();
        errno(socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0))
    });
    assert_eq!(answer, eperm());
}

#[test]
fn io_uring_setup_is_refused() {
    let answer = in_child("io_uring_setup_is_refused", &[], || {
        seccomp_socket_allowlist().unwrap();
        errno(io_uring_setup())
    });
    assert_eq!(answer, eperm());
}

#[test]
fn a_tcp_stream_and_a_unix_socket_still_open() {
    let answer = in_child("a_tcp_stream_and_a_unix_socket_still_open", &[], || {
        seccomp_socket_allowlist().unwrap();
        [
            errno(socket(libc::AF_INET, libc::SOCK_STREAM, 0)),
            errno(socket(
                libc::AF_INET6,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_TCP,
            )),
            errno(TcpListener::bind("127.0.0.1:0")),
            errno(UnixDatagram::unbound()),
            errno(UnixStream::pair()),
        ]
        .join(" / ")
    });
    assert_eq!(answer, ["ok"; 5].join(" / "));
}

fn sigpipe_ignored() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mask = status
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .unwrap();
    u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (libc::SIGPIPE - 1)) != 0
}

#[test]
fn sigpipe_is_restored_to_its_default() {
    let answer = in_child("sigpipe_is_restored_to_its_default", &[], || {
        let before = sigpipe_ignored();
        default_sigpipe().unwrap();
        format!("{before} {}", sigpipe_ignored())
    });
    assert_eq!(answer, "true false");
}

fn no_new_privs_reported() -> String {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    status
        .lines()
        .find_map(|l| l.strip_prefix("NoNewPrivs:"))
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn no_new_privs_is_what_the_kernel_reports() {
    let answer = in_child("no_new_privs_is_what_the_kernel_reports", &[], || {
        let before = no_new_privs_reported();
        no_new_privs().unwrap();
        format!("{before} {}", no_new_privs_reported())
    });
    assert_eq!(answer, "0 1");
}
