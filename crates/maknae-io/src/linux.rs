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

#[cfg(test)]
mod tests {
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
}
