use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

pub const PEERSEC_MAX: usize = 4096;

const _: () = assert!(PEERSEC_MAX <= libc::socklen_t::MAX as usize);

/// The security context the kernel reports for the peer of a connected socket
/// (`SO_PEERSEC`), as the bytes it returned. A context longer than [`PEERSEC_MAX`] is the
/// kernel's `ERANGE`.
pub fn peer_security_context(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; PEERSEC_MAX];
    let len = peersec_into(fd, &mut buf)?;
    buf.truncate(len);
    Ok(buf)
}

#[allow(unsafe_code)]
fn peersec_into(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: the descriptor is borrowed, so it stays open for the call. The value pointer is
    // to `buf`, which is writable for `len` bytes and outlives the call: the cast can only lower
    // `buf.len()`, and is exact for every buffer up to `PEERSEC_MAX`. The length pointer is to the
    // local `len`; the kernel writes at most `len` bytes and stores the length it wrote.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERSEC,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(len as usize)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::fd::AsFd;

    fn selinux() -> bool {
        std::path::Path::new("/sys/fs/selinux/enforce").exists()
    }

    fn own_context() -> Vec<u8> {
        let mut own = std::fs::read("/proc/self/attr/current").unwrap();
        while own.last().is_some_and(|b| *b == 0 || *b == b'\n') {
            own.pop();
        }
        own
    }

    #[test]
    fn the_peer_of_a_socketpair_has_this_processs_context() {
        if !selinux() {
            eprintln!("skipped: SO_PEERSEC reads an SELinux context and SELinux is off");
            return;
        }
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let got = peer_security_context(a.as_fd()).unwrap();
        let context = got.strip_suffix(&[0]).unwrap_or(&got);
        assert_eq!(context, own_context().as_slice());
    }

    #[test]
    fn a_buffer_shorter_than_the_context_is_erange() {
        if !selinux() {
            eprintln!("skipped: SO_PEERSEC reads an SELinux context and SELinux is off");
            return;
        }
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut short = [0u8; 2];
        let e = peersec_into(a.as_fd(), &mut short).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ERANGE));
    }

    #[test]
    fn a_descriptor_that_is_not_a_socket_is_an_error_not_an_answer() {
        let f = std::fs::File::open("/dev/null").unwrap();
        let e = peer_security_context(f.as_fd()).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK));
    }

    #[test]
    fn the_option_is_the_uapi_value() {
        assert_eq!(libc::SO_PEERSEC, 31);
        assert_eq!(PEERSEC_MAX, 4096);
    }
}
