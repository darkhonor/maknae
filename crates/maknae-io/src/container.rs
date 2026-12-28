//! The host's view of a started container: what a path reaches inside its root, and the
//! rootless runtime's pause process (#807).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags, CWD};
use rustix::process::Pid;

use crate::anchor::{read_absolute, read_kernel_attribute, StrategyPref};
use crate::checks::TargetRequired;

const TMPFS_MAGIC: i128 = 0x0102_1994;
const MAX_PID_FILE: u64 = 32;
const MAX_COMM: usize = 64;
const MAX_MOUNTINFO: usize = 4 << 20;
const FINAL: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    pub id: (u64, u64),
    pub tmpfs: bool,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.to_owned())
}

fn step(dir: &OwnedFd, name: &OsStr, last: bool) -> io::Result<OwnedFd> {
    let flags = match last {
        true => FINAL,
        false => FINAL.union(OFlags::DIRECTORY),
    };
    Ok(rustix::fs::openat(dir, name, flags, Mode::empty())?)
}

/// `path` resolved in `pid`'s root one component at a time, never following a link; a link
/// as the last component is reached itself.
pub fn reach(pid: u32, path: &Path) -> io::Result<Reached> {
    let Some(rest) = path.as_os_str().as_bytes().strip_prefix(b"/") else {
        return Err(invalid("not an absolute path"));
    };
    let names = match rest {
        b"" => Vec::new(),
        rest => rest
            .split(|b| *b == b'/')
            .map(|name| match name {
                b"" | b"." | b".." => Err(invalid("not a plain path")),
                name => Ok(OsStr::from_bytes(name)),
            })
            .collect::<io::Result<Vec<_>>>()?,
    };
    let root = format!("/proc/{pid}/root");
    let mut at = rustix::fs::openat(
        CWD,
        root.as_str(),
        OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC),
        Mode::empty(),
    )?;
    for (i, name) in names.iter().enumerate() {
        at = step(&at, name, i + 1 == names.len())?;
    }
    let st = rustix::fs::fstat(&at)?;
    let fs = rustix::fs::fstatfs(&at)?;
    Ok(Reached {
        id: (st.st_dev, st.st_ino),
        tmpfs: i128::from(fs.f_type) == TMPFS_MAGIC,
    })
}

/// Whether descriptor 3 of `pid` is the pipe `pipe` is an end of.
pub fn holds_at_3(pid: u32, pipe: std::os::fd::BorrowedFd<'_>) -> io::Result<bool> {
    let theirs = rustix::fs::stat(format!("/proc/{pid}/fd/3").as_str())?;
    let ours = rustix::fs::fstat(pipe)?;
    let fifo = rustix::fs::FileType::from_raw_mode(theirs.st_mode) == rustix::fs::FileType::Fifo;
    Ok(fifo && (theirs.st_dev, theirs.st_ino) == (ours.st_dev, ours.st_ino))
}

/// The device of every mount in the calling process's mount namespace.
pub fn mount_devices() -> io::Result<BTreeSet<u64>> {
    devices_at(Path::new("/proc/self/mountinfo"))
}

fn devices_at(table: &Path) -> io::Result<BTreeSet<u64>> {
    let table = read_kernel_attribute(table, TargetRequired::OS_DAC_REGULAR, MAX_MOUNTINFO)
        .map_err(|e| io::Error::other(e.to_string()))?;
    devices_in(&table)
}

fn devices_in(text: &[u8]) -> io::Result<BTreeSet<u64>> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "not a mount table");
    let number = |n: &str| n.parse::<u32>().map_err(|_| malformed());
    text.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (major, minor) = line
                .split(|b| *b == b' ')
                .nth(2)
                .and_then(|f| std::str::from_utf8(f).ok())
                .and_then(|f| f.split_once(':'))
                .ok_or_else(malformed)?;
            Ok(rustix::fs::makedev(number(major)?, number(minor)?))
        })
        .collect()
}

fn pid_in(text: &[u8]) -> io::Result<Pid> {
    std::str::from_utf8(text)
        .ok()
        .map(str::trim)
        .and_then(|t| t.parse::<i32>().ok())
        .filter(|p| *p > 1)
        .and_then(Pid::from_raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a pid"))
}

fn comm_of(pid: Pid) -> io::Result<Vec<u8>> {
    let path = format!("/proc/{}/comm", pid.as_raw_nonzero());
    let fd = rustix::fs::openat(
        CWD,
        path.as_str(),
        OFlags::RDONLY.union(OFlags::CLOEXEC),
        Mode::empty(),
    )?;
    let mut buf = vec![0u8; MAX_COMM];
    let n = rustix::io::read(&fd, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// The process `pid_file` names, held by a pidfd, if it is alive and its `comm` is one of
/// `comms`.
fn named(pid_file: &Path, comms: &[&str]) -> io::Result<Option<(OwnedFd, Pid)>> {
    let owner_only = TargetRequired {
        owner: Some(crate::effective_uid()),
        mode_mask: Some(0o022),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(MAX_PID_FILE),
    };
    let text = match read_absolute(pid_file, owner_only, StrategyPref::Auto) {
        Ok(read) => read.value,
        Err(crate::IoError::Io {
            kind: crate::IoKind::NotFound,
            ..
        }) => return Ok(None),
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    let pid = pid_in(&text)?;
    let pidfd = match rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::SRCH) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let named = comm_of(pid).is_ok_and(|name| {
        let name = name.strip_suffix(b"\n").unwrap_or(&name);
        comms.iter().any(|c| name == c.as_bytes())
    });
    Ok(named.then_some((pidfd, pid)))
}

pub fn names_live(pid_file: &Path, comms: &[&str]) -> io::Result<bool> {
    Ok(named(pid_file, comms)?.is_some())
}

pub fn end_named(pid_file: &Path, comm: &str) -> io::Result<bool> {
    let Some((pidfd, _)) = named(pid_file, &[comm])? else {
        return Ok(false);
    };
    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL)?;
    Ok(true)
}

/// Hands the process `pid_file` names to `adopt` if its `comm` is one of `comms`, and fails if
/// it exited before `adopt` returned, when the pid may have named another process.
pub fn adopt_named(
    pid_file: &Path,
    comms: &[&str],
    adopt: impl FnOnce(u32) -> io::Result<()>,
) -> io::Result<bool> {
    let Some((pidfd, pid)) = named(pid_file, comms)? else {
        return Ok(false);
    };
    adopt(pid.as_raw_nonzero().get().unsigned_abs())?;
    let mut fds = [nix::poll::PollFd::new(
        std::os::fd::AsFd::as_fd(&pidfd),
        nix::poll::PollFlags::POLLIN,
    )];
    match nix::poll::poll(&mut fds, nix::poll::PollTimeout::ZERO) {
        Ok(0) => Ok(true),
        Ok(_) => Err(io::Error::other("the process exited while it was adopted")),
        Err(e) => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn own() -> u32 {
        std::process::id()
    }

    #[test]
    fn descriptor_3_holds_the_pipe_only_when_it_is_that_pipe() {
        use std::io::Read;
        use std::os::fd::AsFd;
        let waiting = |at_3: Option<OwnedFd>| {
            let mut cmd = crate::program::command(crate::program::Program::Env);
            cmd.args(["/bin/sh", "-c", "echo; read x"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            if let Some(fd) = at_3 {
                crate::program::pass_descriptor_3(&mut cmd, fd);
            }
            let mut child = cmd.spawn().unwrap();
            // spawn can return before the exec has closed what the child inherited.
            let started = child.stdout.as_mut().unwrap().read_exact(&mut [0]);
            started.unwrap();
            child
        };
        let (ours, theirs) = std::io::pipe().unwrap();
        let (other, _kept) = std::io::pipe().unwrap();
        let file = OwnedFd::from(tempfile::tempfile().unwrap());
        let mut piped = waiting(Some(theirs.into()));
        let mut filed = waiting(Some(file));
        let mut closed = waiting(None);
        assert!(holds_at_3(piped.id(), ours.as_fd()).unwrap());
        assert!(!holds_at_3(piped.id(), other.as_fd()).unwrap());
        assert!(!holds_at_3(filed.id(), ours.as_fd()).unwrap());
        assert_eq!(
            holds_at_3(closed.id(), ours.as_fd()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        for child in [&mut piped, &mut filed, &mut closed] {
            drop(child.stdin.take());
            child.wait().unwrap();
        }
    }

    #[test]
    fn the_mounts_of_this_namespace_are_listed_by_device() {
        let devices = mount_devices().unwrap();
        for path in ["/", "/proc", "/dev/shm"] {
            let dev = std::fs::metadata(path).unwrap().dev();
            assert!(devices.contains(&dev), "{path}");
        }
        let t = tempfile::tempdir().unwrap();
        assert!(devices_at(&t.path().join("absent")).is_err());
        let text = b"36 35 98:0 / /mnt rw - ext3 /dev/root rw\n37 36 0:52 /x /y rw shared:1 - tmpfs tmpfs rw\n";
        assert_eq!(
            devices_in(text).unwrap(),
            [rustix::fs::makedev(98, 0), rustix::fs::makedev(0, 52)].into()
        );
        for bad in [
            &b"36 35\n"[..],
            b"36 35 98 / /\n",
            b"36 35 x:0 / /\n",
            b"36 35 0:y / /\n",
            b"36 35 \xff:0 / /\n",
        ] {
            assert_eq!(
                devices_in(bad).map_err(|e| e.kind()),
                Err(io::ErrorKind::InvalidData),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_path_is_reached_at_its_own_identity() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        std::fs::create_dir(dir.join("ws")).unwrap();
        std::fs::write(dir.join("ws/file"), b"x").unwrap();
        for rel in ["ws", "ws/file"] {
            let meta = std::fs::metadata(dir.join(rel)).unwrap();
            let got = reach(own(), &dir.join(rel)).unwrap();
            assert_eq!(got.id, (meta.dev(), meta.ino()), "{rel}");
        }
    }

    #[test]
    fn a_link_on_the_way_is_never_followed() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        std::fs::create_dir(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/file"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        assert!(reach(own(), &dir.join("link/file")).is_err());
        let link = std::fs::symlink_metadata(dir.join("link")).unwrap();
        let real = std::fs::metadata(dir.join("real")).unwrap();
        let got = reach(own(), &dir.join("link")).unwrap();
        assert_eq!(got.id, (link.dev(), link.ino()));
        assert_ne!(got.id, (real.dev(), real.ino()));
        assert!(reach(own(), &dir.join("absent")).is_err());
    }

    #[test]
    fn only_a_plain_absolute_path_is_reached() {
        for path in ["relative", "/tmp/../tmp", "/tmp/./x", "/tmp//x", "/tmp/"] {
            let e = reach(own(), Path::new(path)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{path}");
        }
        assert!(reach(u32::MAX, Path::new("/")).is_err());
    }

    #[test]
    fn tmpfs_is_read_from_the_reached_filesystem() {
        let t = tempfile::tempdir().unwrap();
        for dir in [Path::new("/dev/shm"), t.path()] {
            let want = i128::from(rustix::fs::statfs(dir).unwrap().f_type) == TMPFS_MAGIC;
            let dir = dir.canonicalize().unwrap();
            assert_eq!(reach(own(), &dir).unwrap().tmpfs, want, "{}", dir.display());
        }
        assert!(reach(own(), Path::new("/dev/shm")).unwrap().tmpfs);
        assert!(!reach(own(), Path::new("/proc")).unwrap().tmpfs);
    }

    fn pid_file(dir: &Path, text: &str) -> std::path::PathBuf {
        let at = dir.join("pause.pid");
        std::fs::write(&at, text).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o644)).unwrap();
        at
    }

    #[test]
    fn only_the_named_process_is_ended() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while comm_of(pid).unwrap() != b"sleep\n" {
            assert!(
                std::time::Instant::now() < until,
                "the child never ran sleep"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let at = pid_file(&dir, &format!("{}\n", child.id()));
        assert!(names_live(&at, &["sleep"]).unwrap());
        assert!(!names_live(&at, &["catatonit"]).unwrap(), "a reused pid");
        assert!(!end_named(&at, "catatonit").unwrap());
        assert!(!end_named(&at, "slee").unwrap());
        assert!(child.try_wait().unwrap().is_none(), "another name is left");
        assert!(end_named(&at, "sleep").unwrap());
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(9)
        );
        assert!(!end_named(&at, "sleep").unwrap(), "a reaped pid is gone");
        assert!(
            !names_live(&at, &["sleep"]).unwrap(),
            "a dead pid is not live"
        );
    }

    #[test]
    fn a_missing_pid_file_ends_nothing_and_a_bad_one_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        assert!(!end_named(&dir.join("absent"), "sleep").unwrap());
        assert!(!names_live(&dir.join("absent"), &["sleep"]).unwrap());
        for text in ["", "x", "0", "1", "-4", "99999999999"] {
            let at = pid_file(&dir, text);
            let e = end_named(&at, "sleep").unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{text:?}");
            let e = names_live(&at, &["sleep"]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{text:?}");
        }
        let at = pid_file(&dir, "123");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            end_named(&at, "sleep").is_err(),
            "a writable pid file is refused"
        );
        let at = pid_file(&dir, &i32::MAX.to_string());
        assert!(!end_named(&at, "sleep").unwrap(), "no such process");
    }

    #[test]
    fn only_a_named_live_process_is_adopted() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while comm_of(pid).unwrap() != b"sleep\n" {
            assert!(
                std::time::Instant::now() < until,
                "the child never ran sleep"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let at = pid_file(&dir, &format!("{}\n", child.id()));
        let never = |_| -> io::Result<()> { panic!("adopted a process of another name") };
        assert!(!adopt_named(&at, &["pasta", "pasta.avx2"], never).unwrap());
        assert!(!adopt_named(&dir.join("absent"), &["sleep"], never).unwrap());
        let mut got = None;
        assert!(adopt_named(&at, &["pasta", "sleep"], |p| {
            got = Some(p);
            Ok(())
        })
        .unwrap());
        assert_eq!(got, Some(child.id()));
        let refused = adopt_named(&at, &["sleep"], |_| Err(io::Error::other("sentinel-808")));
        assert_eq!(refused.unwrap_err().to_string(), "sentinel-808");
        let gone = adopt_named(&at, &["sleep"], |p| {
            rustix::process::kill_process(
                Pid::from_raw(i32::try_from(p).unwrap()).unwrap(),
                rustix::process::Signal::KILL,
            )?;
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !std::fs::read_to_string(format!("/proc/{p}/stat"))
                .is_ok_and(|stat| stat.contains(") Z "))
            {
                assert!(std::time::Instant::now() < until, "the child never died");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Ok(())
        });
        assert!(
            gone.is_err(),
            "a process that exited while adopted is refused"
        );
        child.wait().unwrap();
    }

    #[test]
    fn a_thread_id_is_not_a_process_to_end() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let link = std::fs::read_link("/proc/thread-self").unwrap();
            let tid = link.file_name().unwrap().to_string_lossy().into_owned();
            tid_tx.send(tid).unwrap();
            let _ = done_rx.recv();
        });
        let tid = tid_rx.recv().unwrap();
        let at = pid_file(&dir, &tid);
        assert!(end_named(&at, "sleep").is_err());
        done_tx.send(()).unwrap();
        thread.join().unwrap();
    }
}
