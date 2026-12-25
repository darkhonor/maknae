use crate::peercred::{capture, PeerCreds};
use std::io;
use std::os::fd::AsFd;
use std::path::Path;

/// Is the connected peer running as `expected_uid`?
///
/// Fail-closed in both directions: a capture error is a refusal, never an
/// assumption, and the comparison is exact — there is no "close enough" uid.
pub fn peer_uid_is<Fd: AsFd>(fd: &Fd, expected_uid: u32) -> std::io::Result<bool> {
    Ok(capture(fd)?.uid == expected_uid)
}

/// The pure decision, separated from the syscall so it is mutation-visible.
/// Used by [`peer_uid_is`] and directly by tests that build `PeerCreds`.
pub fn creds_match_uid(creds: &PeerCreds, expected_uid: u32) -> bool {
    creds.uid == expected_uid
}

/// Is the LISTENER this fd is connected to created by `expected_uid` — or
/// by root, the init system that creates a socket-activated listener on the
/// service's behalf?
///
/// The client side of a connection sees the credentials in effect at the
/// peer's `listen(2)` (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS).
/// Under socket activation that is the init system, uid 0, not the account
/// the service later runs as — so an exact check would refuse the very
/// listener the packaging ships (ADR-0023's correction 1, prototyped by
/// #240). A root-created listener at the service's path is the init
/// system's delegation: root needs no impersonation to read what a client
/// sends. Every other uid but the expected one is refused, and a capture
/// error is a refusal. Use [`peer_uid_is`] on an ACCEPTED connection, where
/// the credentials are the connecting process's own.
pub fn listener_uid_is<Fd: AsFd>(fd: &Fd, expected_uid: u32) -> std::io::Result<bool> {
    Ok(creds_match_listener_uid(&capture(fd)?, expected_uid))
}

/// The pure decision behind [`listener_uid_is`].
pub fn creds_match_listener_uid(creds: &PeerCreds, expected_uid: u32) -> bool {
    creds.uid == expected_uid || creds.uid == 0
}

/// The connected peer's SELinux context (`SO_PEERSEC`), or `None` where SELinux is off, which is
/// where [`crate::SELINUX_ENFORCE`] does not exist. A descriptor that is not a connected socket is
/// an error either way.
pub fn peer_security_context<Fd: AsFd>(fd: &Fd) -> io::Result<Option<String>> {
    security_context_where(fd, Path::new(crate::SELINUX_ENFORCE))
}

fn security_context_where<Fd: AsFd>(fd: &Fd, enforce: &Path) -> io::Result<Option<String>> {
    capture(fd)?;
    if !crate::presence(enforce)? {
        return Ok(None);
    }
    crate::syscall::peer_context(fd.as_fd())
        .and_then(context_of)
        .map(Some)
}

/// Whether the socket `fd` is listening (`SO_ACCEPTCONN`). Apple has no `SO_ACCEPTCONN`, so
/// there a socket with a peer is the one refused.
pub fn socket_listening<Fd: AsFd>(fd: &Fd) -> io::Result<bool> {
    crate::syscall::socket_listening(fd.as_fd())
}

/// Whether the socket `fd` is a byte stream (`SO_TYPE` is `SOCK_STREAM`), not a datagram or seqpacket socket.
pub fn socket_is_stream<Fd: AsFd>(fd: &Fd) -> io::Result<bool> {
    crate::syscall::socket_is_stream(fd.as_fd())
}

/// One trailing NUL, which SELinux includes, is not part of the context.
fn context_of(mut raw: Vec<u8>) -> io::Result<String> {
    if raw.last() == Some(&0) {
        raw.pop();
    }
    if raw.is_empty() || raw.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the peer's security context is empty or holds a NUL",
        ));
    }
    String::from_utf8(raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the peer's security context is not UTF-8",
        )
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    #[test]
    fn only_a_listening_socket_is_listening() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let listener = std::os::unix::net::UnixListener::bind(dir.path().join("s")).unwrap();
        assert!(socket_listening(&listener).unwrap());
        let (connected, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(!socket_listening(&connected).unwrap());
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(socket_listening(&tcp).unwrap());
        let client = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        assert!(!socket_listening(&client).unwrap());
    }

    #[test]
    fn only_a_stream_socket_is_a_stream() {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(socket_is_stream(&stream).unwrap());
        let dgram = std::os::unix::net::UnixDatagram::unbound().unwrap();
        assert!(!socket_is_stream(&dgram).unwrap());
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(socket_is_stream(&file).is_err());
    }

    #[test]
    fn a_context_loses_one_trailing_nul_and_nothing_else() {
        assert_eq!(
            context_of(b"sentinel_845_u:r:t:s0\0".to_vec()).unwrap(),
            "sentinel_845_u:r:t:s0"
        );
        assert_eq!(
            context_of(b"sentinel_845_u:r:t:s0".to_vec()).unwrap(),
            "sentinel_845_u:r:t:s0"
        );
        for bad in [&b""[..], b"\0", b"a\0\0", b"a\0b", b"\xff\xfe"] {
            let e = context_of(bad.to_vec()).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{bad:?}");
        }
    }

    #[test]
    fn with_selinux_off_the_context_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(
            security_context_where(&a, &dir.path().join("enforce")).unwrap(),
            None
        );
        assert!(security_context_where(&a, Path::new("relative/enforce")).is_err());
    }

    #[test]
    fn a_descriptor_that_is_not_a_socket_has_no_context_to_give() {
        let dir = tempfile::tempdir().unwrap();
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(security_context_where(&f, &dir.path().join("enforce")).is_err());
        assert!(peer_security_context(&f).is_err());
    }

    #[test]
    fn with_selinux_on_the_context_is_the_kernels_answer() {
        let dir = tempfile::tempdir().unwrap();
        let enforce = dir.path().join("enforce");
        std::fs::write(&enforce, b"1").unwrap();
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(security_context_where(&f, &enforce).is_err());
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let got = security_context_where(&a, &enforce);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(got.unwrap_err().kind(), io::ErrorKind::Unsupported);
        #[cfg(target_os = "linux")]
        if Path::new(crate::SELINUX_ENFORCE).exists() {
            let own = std::fs::read_to_string("/proc/self/attr/current").unwrap();
            assert_eq!(
                got.unwrap(),
                Some(own.trim_end_matches(['\0', '\n']).to_owned())
            );
        }
    }

    #[test]
    fn the_host_context_is_none_exactly_where_selinux_is_off() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let got = peer_security_context(&a).unwrap();
        if !Path::new(crate::SELINUX_ENFORCE).exists() {
            assert_eq!(got, None);
            return;
        }
        let own = std::fs::read_to_string("/proc/self/attr/current").unwrap();
        assert_eq!(got, Some(own.trim_end_matches(['\0', '\n']).to_owned()));
    }

    fn creds(uid: u32) -> PeerCreds {
        PeerCreds {
            uid,
            gid: None,
            pid: None,
        }
    }

    /// A uid that is not the expected one is refused. This is the whole
    /// control: without it any local process that can reach the socket gets
    /// provider replies paid for with the operator's key.
    #[test]
    fn a_peer_whose_uid_differs_is_refused() {
        assert!(creds_match_uid(&creds(1000), 1000));
        assert!(!creds_match_uid(&creds(1001), 1000));
        // uid 0 is not special-cased: root is not exempt from the check.
        assert!(!creds_match_uid(&creds(0), 1000));
    }

    /// Over a real socketpair, with a real uid, through the real syscall: the
    /// process's own uid matches and a neighbouring uid does not. This uses
    /// the value the production path actually produces, not a stand-in.
    #[test]
    fn peer_uid_is_agrees_with_the_running_uid_over_a_real_socket() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let me = nix::unistd::getuid().as_raw();
        assert!(peer_uid_is(&a, me).unwrap());
        assert!(!peer_uid_is(&a, me.wrapping_add(1)).unwrap());
    }

    /// A capture error is a REFUSAL, never an assumption: a peer we cannot
    /// identify cannot be policed. Exercised over a non-socket fd.
    #[test]
    fn a_peer_we_cannot_identify_is_an_error_not_a_pass() {
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(peer_uid_is(&f, 0).is_err());
    }

    /// The CLIENT side of an init-system-created listener: `SO_PEERCRED` /
    /// `LOCAL_PEERCRED` report the credentials in effect at `listen(2)`,
    /// which under socket activation are the init system's — uid 0 — not
    /// the service's. So a listener created by root at the deputy's path is
    /// accepted as the init system's delegation to the deputy; every other
    /// uid but the deputy's own is refused, exactly as before.
    #[test]
    fn a_listener_created_by_the_deputy_or_by_root_is_accepted_and_nothing_else() {
        assert!(creds_match_listener_uid(&creds(1000), 1000));
        assert!(creds_match_listener_uid(&creds(0), 1000));
        assert!(!creds_match_listener_uid(&creds(1001), 1000));
        assert!(!creds_match_listener_uid(&creds(1000), 1001));
        // and the plain check is UNCHANGED: root is not exempt from it
        assert!(!creds_match_uid(&creds(0), 1000));
    }

    /// Through the real syscall: the running uid is accepted as the listener's
    /// creator, a neighbouring uid is not (unless the test itself runs as
    /// root, whose listener is accepted by design), and a fd that is not a
    /// socket is an error, never a pass.
    #[test]
    fn listener_uid_is_agrees_with_the_running_uid_over_a_real_socket() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let me = nix::unistd::getuid().as_raw();
        assert!(listener_uid_is(&a, me).unwrap());
        if me != 0 {
            assert!(!listener_uid_is(&a, me.wrapping_add(1)).unwrap());
        }
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(listener_uid_is(&f, me).is_err());
    }
}
