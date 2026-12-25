use std::io;
use std::os::fd::OwnedFd;

/// The Landlock ABI version this kernel offers, or `0` when it has none or Landlock is off.
pub fn landlock_abi() -> io::Result<u32> {
    maknae_sys::confine::landlock_abi()
}

/// A location-only descriptor for the absolute `path` (`O_PATH|O_CLOEXEC`) that follows no
/// symbolic link, and the kind of what it names: a link anywhere on the path is `ELOOP`.
pub fn open_path_only(path: &std::path::Path) -> std::io::Result<(OwnedFd, crate::Kind)> {
    let fd = crate::syscall::open_path_only(path)?;
    let st = crate::syscall::fstat(&fd)?;
    Ok((fd, crate::dir::kind_of_mode(st.st_mode)))
}

pub const SOCKCREATE: &str = "/proc/thread-self/attr/sockcreate";

#[derive(Debug)]
pub enum SockCreateError {
    Failed(io::Error),
    /// The calling thread still creates sockets with the context.
    Uncleared(io::Error),
}

impl std::fmt::Display for SockCreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SockCreateError::Failed(e) => e.fmt(f),
            SockCreateError::Uncleared(e) => {
                write!(f, "the thread's socket context cannot be cleared: {e}")
            }
        }
    }
}

impl std::error::Error for SockCreateError {}

pub fn with_sockcreate<T>(
    context: &str,
    make: impl FnOnce() -> io::Result<T>,
) -> Result<T, SockCreateError> {
    with_sockcreate_at(std::path::Path::new(SOCKCREATE), context, make)
}

fn with_sockcreate_at<T>(
    attr: &std::path::Path,
    context: &str,
    make: impl FnOnce() -> io::Result<T>,
) -> Result<T, SockCreateError> {
    set_attr(attr, context.as_bytes()).map_err(SockCreateError::Failed)?;
    let made = make();
    set_attr(attr, b"").map_err(SockCreateError::Uncleared)?;
    made.map_err(SockCreateError::Failed)
}

const ATTR_FLAGS: nix::fcntl::OFlag = nix::fcntl::OFlag::O_WRONLY
    .union(nix::fcntl::OFlag::O_CLOEXEC)
    .union(nix::fcntl::OFlag::O_NOFOLLOW);

fn set_attr(attr: &std::path::Path, value: &[u8]) -> io::Result<()> {
    let fd = nix::fcntl::open(attr, ATTR_FLAGS, nix::sys::stat::Mode::empty())?;
    match nix::sys::uio::pwrite(&fd, value, 0)? == value.len() {
        true => Ok(()),
        false => Err(io::ErrorKind::WriteZero.into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_landlock_abi_is_the_kernels() {
        let abi = landlock_abi().unwrap();
        assert_eq!(abi, maknae_sys::confine::landlock_abi().unwrap());
        let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        if lsm.split(',').any(|m| m.trim() == "landlock") {
            assert!(abi >= 2, "this kernel lists Landlock; its ABI is {abi}");
        }
    }

    #[test]
    fn open_path_only_is_a_close_on_exec_location_that_follows_no_link() {
        use crate::syscall::{open_path_only_openat2, open_path_only_via, open_path_only_walk};
        use nix::errno::Errno;
        use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
        use nix::libc::{S_IFDIR, S_IFMT, S_IFREG};
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("sentinel-811-dir");
        std::fs::create_dir(&dir).unwrap();
        let real = dir.join("sentinel-811-real");
        std::fs::write(&real, b"x").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o000)).unwrap();
        let link = d.path().join("sentinel-811-link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let dir_link = d.path().join("sentinel-811-dir-link");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        let below = dir_link.join("sentinel-811-real");
        let fallback = |p: &std::path::Path| open_path_only_via(p, |_| Err(Errno::ENOSYS));
        let refused = |p: &std::path::Path| open_path_only_via(p, |_| Err(Errno::EPERM));
        type Open<'a> = &'a dyn Fn(&std::path::Path) -> nix::Result<OwnedFd>;
        let lanes: [(&str, Open); 4] = [
            ("openat2", &open_path_only_openat2),
            ("walk", &open_path_only_walk),
            ("ENOSYS fallback", &fallback),
            ("EPERM fallback", &refused),
        ];
        let root = std::path::PathBuf::from("/");
        for (lane, open) in lanes {
            for (p, want) in [(&root, S_IFDIR), (&dir, S_IFDIR), (&real, S_IFREG)] {
                let fd = open(p).unwrap_or_else(|e| panic!("{lane} {}: {e}", p.display()));
                let st = nix::sys::stat::fstat(&fd).unwrap();
                assert_eq!(st.st_mode & S_IFMT, want, "{lane} {}", p.display());
                let fl = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL).unwrap());
                assert!(fl.contains(OFlag::O_PATH), "{lane} {}", p.display());
                let fd_fl = FdFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFD).unwrap());
                assert!(fd_fl.contains(FdFlag::FD_CLOEXEC), "{lane} {}", p.display());
            }
            for p in [&link, &dir_link, &below] {
                assert_eq!(
                    open(p).map(|_| ()),
                    Err(Errno::ELOOP),
                    "{lane} {}",
                    p.display()
                );
            }
            assert_eq!(
                open(&d.path().join("sentinel-811-absent")).map(|_| ()),
                Err(Errno::ENOENT),
                "{lane}"
            );
        }
        for bad in ["sentinel-811-relative", "/tmp/../sentinel-811"] {
            assert_eq!(
                open_path_only_walk(std::path::Path::new(bad)).map(|_| ()),
                Err(Errno::EINVAL),
                "{bad}"
            );
        }
        let first = |p: &std::path::Path| open_path_only_via(p, open_path_only_openat2);
        let validated: [(&str, Open); 3] = [
            ("openat2", &first),
            ("ENOSYS fallback", &fallback),
            ("EPERM fallback", &refused),
        ];
        let name = dir.file_name().unwrap().to_str().unwrap();
        let unplain = [
            "src/lib.rs".to_string(),
            format!("{}/./sentinel-811-real", dir.display()),
            format!("{}/.", dir.display()),
            format!("{}/../{name}", dir.display()),
            format!("{}/sentinel-811-real/..", dir.display()),
        ];
        assert!(std::path::Path::new("src/lib.rs").exists());
        for (lane, open) in validated {
            for bad in &unplain {
                assert_eq!(
                    open(std::path::Path::new(bad)).map(|_| ()),
                    Err(Errno::EINVAL),
                    "{lane} {bad}"
                );
            }
        }
        assert_eq!(
            open_path_only(std::path::Path::new(&unplain[1]))
                .map(|_| ())
                .map_err(|e| e.raw_os_error()),
            Err(Some(nix::libc::EINVAL))
        );
        assert_eq!(
            open_path_only_via(&real, |_| Err(Errno::EACCES)).map(|_| ()),
            Err(Errno::EACCES),
            "only ENOSYS and EPERM fall back"
        );
        for (p, want) in [
            (&root, crate::Kind::Dir),
            (&dir, crate::Kind::Dir),
            (&real, crate::Kind::File),
        ] {
            let (fd, kind) = open_path_only(p).unwrap();
            assert_eq!(kind, want, "{}", p.display());
            let st = nix::sys::stat::fstat(&fd).unwrap();
            assert_eq!(
                crate::dir::kind_of_mode(st.st_mode),
                want,
                "{}",
                p.display()
            );
        }
        let fifo = d.path().join("sentinel-811-fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert_eq!(open_path_only(&fifo).unwrap().1, crate::Kind::Other);
        assert_eq!(
            open_path_only(&below).unwrap_err().raw_os_error(),
            Some(nix::libc::ELOOP)
        );
        let missing = open_path_only(&d.path().join("sentinel-811-absent")).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
    }

    fn context(raw: &str) -> &str {
        raw.trim_end_matches(['\0', '\n'])
    }

    fn sockcreate_now() -> String {
        context(&std::fs::read_to_string(SOCKCREATE).unwrap()).to_owned()
    }

    #[test]
    fn sockets_made_under_a_sockcreate_context_carry_it_and_the_context_is_cleared() {
        use std::os::unix::net::{UnixListener, UnixStream};
        if !std::path::Path::new(crate::SELINUX_ENFORCE).exists() {
            eprintln!("skipped: SELinux is not enabled on this host");
            return;
        }
        let own = std::fs::read_to_string("/proc/thread-self/attr/current").unwrap();
        let parts: Vec<&str> = context(&own).splitn(4, ':').collect();
        let want = format!("{}:{}:{}:s0:c845", parts[0], parts[1], parts[2]);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let at = dir.path().join("s");
        let (listener, client, during) = with_sockcreate(&want, || {
            let listener = UnixListener::bind(&at)?;
            let client = UnixStream::connect(&at)?;
            Ok((listener, client, sockcreate_now()))
        })
        .unwrap();
        assert_eq!(during, want);
        assert_eq!(sockcreate_now(), "");
        let _served = listener.accept().unwrap();
        let peer = crate::peer_identity::peer_security_context(&client).unwrap();
        assert_eq!(peer.as_deref().map(context), Some(want.as_str()));
        let outside = UnixStream::connect(&at).unwrap();
        let _served = listener.accept().unwrap();
        let peer = crate::peer_identity::peer_security_context(&outside).unwrap();
        assert_ne!(peer.as_deref().map(context), Some(want.as_str()));
    }

    #[test]
    fn a_failed_make_still_clears_the_context_and_keeps_its_own_error() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let attr = dir.path().join("sentinel-845-attr");
        std::fs::write(&attr, b"").unwrap();
        let got: Result<(), _> = with_sockcreate_at(&attr, "sentinel-845-ctx", || {
            assert_eq!(std::fs::read(&attr).unwrap(), b"sentinel-845-ctx");
            Err(io::Error::other("sentinel-845-make"))
        });
        assert!(
            matches!(&got, Err(SockCreateError::Failed(e)) if e.to_string() == "sentinel-845-make"),
            "{got:?}"
        );
        assert_eq!(got.unwrap_err().to_string(), "sentinel-845-make");
        let made = with_sockcreate_at(&attr, "x", || Ok(845)).unwrap();
        assert_eq!(made, 845);
    }

    #[test]
    fn a_context_that_cannot_be_set_or_cleared_is_an_error() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let absent = dir.path().join("sentinel-845-absent");
        let ran = std::cell::Cell::new(false);
        let got = with_sockcreate_at(&absent, "x", || {
            ran.set(true);
            Ok(())
        });
        assert!(
            matches!(&got, Err(SockCreateError::Failed(e)) if e.kind() == io::ErrorKind::NotFound),
            "{got:?}"
        );
        assert!(
            !ran.get(),
            "make never runs under a context that was not set"
        );
        let attr = dir.path().join("sentinel-845-attr");
        std::fs::write(&attr, b"").unwrap();
        let got = with_sockcreate_at(&attr, "x", || std::fs::remove_file(&attr));
        assert!(
            matches!(&got, Err(SockCreateError::Uncleared(e)) if e.kind() == io::ErrorKind::NotFound),
            "{got:?}"
        );
        std::fs::write(&attr, b"").unwrap();
        let got: Result<(), _> = with_sockcreate_at(&attr, "x", || {
            std::fs::remove_file(&attr)?;
            Err(io::Error::other("sentinel-845-make"))
        });
        assert!(
            matches!(&got, Err(SockCreateError::Uncleared(_))),
            "an uncleared context outranks the make's own error: {got:?}"
        );
        assert!(got
            .unwrap_err()
            .to_string()
            .starts_with("the thread's socket context cannot be cleared: "));
        let target = dir.path().join("sentinel-845-target");
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("sentinel-845-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let ran = std::cell::Cell::new(false);
        let got = with_sockcreate_at(&link, "x", || {
            ran.set(true);
            Ok(())
        });
        assert!(
            matches!(&got, Err(SockCreateError::Failed(e)) if e.raw_os_error() == Some(nix::libc::ELOOP)),
            "{got:?}"
        );
        assert!(!ran.get());
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"",
            "a link is never written through"
        );
        if std::path::Path::new(crate::SELINUX_ENFORCE).exists() {
            let refused = with_sockcreate("sentinel-845-not-a-context", || Ok(()));
            assert!(refused.is_err());
            assert_eq!(sockcreate_now(), "");
        }
    }
}
