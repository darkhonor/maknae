use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use nix::fcntl::OFlag;
use nix::sys::stat::Mode as NixMode;
use nix::unistd::UnlinkatFlags;

use super::{
    checked_name, child_relative, confirmed, join_relative, own_relative, pid_in_fdinfo, pids_in,
    populated_in, remove_walk, signal_walk, start_in_stat, subtree_control, CgroupOps, Children,
    Limits, Sighting, Signal, Tree,
};
use crate::anchor::Kind;

const ROOT: &str = "/sys/fs/cgroup";
const MAX_ATTRIBUTE: usize = 1 << 20;

/// A cgroup v2 directory, held open from its parent's descriptor without following a link.
#[derive(Debug)]
pub struct Cgroupfs {
    dir: OwnedFd,
    parent: Option<(OwnedFd, String)>,
    relative: String,
}

fn errno(e: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

fn read_all<F: AsFd>(fd: &F) -> io::Result<String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match nix::unistd::read(fd, &mut buf) {
            Ok(0) => break,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(errno(e)),
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
        if out.len() > MAX_ATTRIBUTE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "attribute too long",
            ));
        }
    }
    String::from_utf8(out).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))
}

fn open_dir<F: AsFd>(dir: &F, name: &str) -> io::Result<OwnedFd> {
    crate::syscall::open_dir_at(dir, name).map_err(errno)
}

fn read_attr<F: AsFd>(dir: &F, name: &str) -> io::Result<String> {
    let fd = nix::fcntl::openat(
        dir,
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        NixMode::empty(),
    )
    .map_err(errno)?;
    read_all(&fd)
}

fn write_attr<F: AsFd>(dir: &F, name: &str, value: &[u8]) -> io::Result<()> {
    let fd = nix::fcntl::openat(
        dir,
        name,
        OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        NixMode::empty(),
    )
    .map_err(errno)?;
    match nix::unistd::write(&fd, value).map_err(errno)? {
        n if n == value.len() => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short cgroup write",
        )),
    }
}

fn subdirs<F: AsFd>(dir: &F) -> io::Result<Vec<String>> {
    let entries = crate::dir::enumerate_fd(dir, Path::new(ROOT)).map_err(|e| match e {
        crate::IoError::Io {
            kind: crate::IoKind::NotFound,
            ..
        } => io::Error::from(io::ErrorKind::NotFound),
        e => io::Error::other(format!("{e:?}")),
    })?;
    Ok(entries
        .into_iter()
        .filter(|e| e.kind == Kind::Dir && e.name != OsStr::new(".") && e.name != OsStr::new(".."))
        .filter_map(|e| e.name.into_string().ok())
        .collect())
}

fn gone<T>(r: io::Result<T>) -> io::Result<Option<T>> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        r => r.map(Some),
    }
}

fn in_cgroup(proc_pid_cgroup: &str, node: &Path) -> bool {
    own_relative(proc_pid_cgroup).is_ok_and(|named| {
        node.strip_prefix(ROOT)
            .is_ok_and(|below| Path::new("/").join(below) == Path::new(named))
    })
}

struct Live;

impl Tree for Live {
    type Node = OwnedFd;
    type Pinned = OwnedFd;

    fn procs(&self, node: &OwnedFd) -> io::Result<Option<Vec<i32>>> {
        gone(read_attr(node, "cgroup.procs"))?
            .map(|text| pids_in(&text))
            .transpose()
    }

    fn children(&self, node: &OwnedFd) -> io::Result<Children<OwnedFd>> {
        let Some(names) = gone(subdirs(node))? else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            if let Some(fd) = gone(open_dir(node, &name))? {
                out.push((name, fd));
            }
        }
        Ok(Some(out))
    }

    fn pin(&self, pid: i32) -> io::Result<OwnedFd> {
        let pid = rustix::process::Pid::from_raw(pid).ok_or_else(|| io::Error::other("pid"))?;
        rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).map_err(Into::into)
    }

    fn member(&self, node: &OwnedFd, pid: i32) -> io::Result<bool> {
        let path = format!("/proc/{pid}/cgroup");
        let text = match nix::fcntl::open(
            path.as_str(),
            OFlag::O_RDONLY | OFlag::O_CLOEXEC,
            NixMode::empty(),
        ) {
            Ok(fd) => read_all(&fd)?,
            Err(nix::errno::Errno::ENOENT | nix::errno::Errno::ESRCH) => return Ok(false),
            Err(e) => return Err(errno(e)),
        };
        let at = crate::syscall::fd_path(node).map_err(errno)?;
        Ok(in_cgroup(&text, &at))
    }

    fn signal(&self, pinned: &OwnedFd, signal: Signal) -> io::Result<()> {
        let signal = match signal {
            Signal::Term => rustix::process::Signal::TERM,
            Signal::Kill => rustix::process::Signal::KILL,
        };
        rustix::process::pidfd_send_signal(pinned, signal).map_err(Into::into)
    }

    fn remove(&self, parent: &OwnedFd, name: &str) -> io::Result<()> {
        nix::unistd::unlinkat(parent, name, UnlinkatFlags::RemoveDir).map_err(errno)
    }
}

fn make_child<F: AsFd>(dir: &F, name: &str) -> io::Result<OwnedFd> {
    match crate::syscall::mkdir_at(dir, name) {
        Ok(()) | Err(nix::errno::Errno::EEXIST) => open_dir(dir, name),
        Err(e) => Err(errno(e)),
    }
}

fn own_cgroup() -> io::Result<String> {
    cgroup_file("/proc/self/cgroup")
}

fn cgroup_file(path: &str) -> io::Result<String> {
    let proc = nix::fcntl::open(path, OFlag::O_RDONLY | OFlag::O_CLOEXEC, NixMode::empty())
        .map_err(errno)?;
    read_all(&proc)
}

/// Moves this process into the cgroup at `relative`, below the root, and confirms that
/// `/proc/self/cgroup` then names it.
pub fn join(relative: &str) -> io::Result<()> {
    let relative = join_relative(relative)?;
    let dir = open_below_root(relative)?;
    write_attr(
        &dir,
        "cgroup.procs",
        std::process::id().to_string().as_bytes(),
    )?;
    match own_relative(&own_cgroup()?)? == relative {
        true => Ok(()),
        false => Err(io::Error::other("not in the cgroup it joined")),
    }
}

fn open_below_root(relative: &str) -> io::Result<OwnedFd> {
    let mut dir = crate::syscall::open_parent_by_path(Path::new(ROOT)).map_err(errno)?;
    for component in relative.split('/').skip(1) {
        dir = open_dir(&dir, component)?;
    }
    Ok(dir)
}

/// The child `cmd` spawns joins the cgroup at `relative`, below the root, before it execs; one
/// the kernel will not move there fails to spawn.
pub fn spawn_within(cmd: &mut std::process::Command, relative: &str) -> io::Result<()> {
    let dir = open_below_root(join_relative(relative)?)?;
    let procs = nix::fcntl::openat(
        &dir,
        "cgroup.procs",
        OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        NixMode::empty(),
    )
    .map_err(errno)?;
    maknae_sys::join_cgroup_before_exec(cmd, procs);
    Ok(())
}

/// A connection's peer process, held by a pidfd so a read of `/proc/<pid>/cgroup` is known
/// to be its own.
#[derive(Debug)]
pub struct PeerProcess {
    pidfd: OwnedFd,
    held: Held,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// `SO_PEERPIDFD`: the kernel's reference to the process that connected.
    Peer,
    /// `pidfd_open` on `SO_PEERCRED`'s pid, for a kernel without `SO_PEERPIDFD`.
    ByPid(Sighting),
}

impl PeerProcess {
    /// Holds the peer of `socket`. Without `SO_PEERPIDFD` it is held by pid only when
    /// `by_pid` allows it, and refused otherwise; `by_pid` is asked only then.
    pub fn of<Fd: AsFd>(
        socket: &Fd,
        by_pid: impl FnOnce() -> io::Result<bool>,
    ) -> io::Result<Self> {
        match nix::sys::socket::getsockopt(socket, nix::sys::socket::sockopt::PeerPidfd) {
            Ok(pidfd) => Ok(Self {
                pidfd,
                held: Held::Peer,
            }),
            Err(nix::errno::Errno::ENOPROTOOPT) => match by_pid() {
                Ok(true) => {
                    let pid = crate::peercred::capture(socket)?
                        .pid
                        .ok_or_else(|| io::Error::other("the peer has no pid"))?;
                    Self::by_pid(pid)
                }
                Ok(false) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this kernel has no SO_PEERPIDFD, and without it the peer is held only while SELinux is enforcing",
                )),
                Err(e) => Err(io::Error::other(format!(
                    "this kernel has no SO_PEERPIDFD, and whether SELinux is enforcing cannot be read: {e}"
                ))),
            },
            Err(e) => Err(errno(e)),
        }
    }

    fn by_pid(pid: u32) -> io::Result<Self> {
        let pidfd = pidfd_open(pid)?;
        let start = Some(start_time(pid)?);
        Ok(Self {
            pidfd,
            held: Held::ByPid(Sighting { pid, start }),
        })
    }

    /// The unified cgroup `/proc/<pid>/cgroup` names for the held peer of `socket`.
    pub fn cgroup<Fd: AsFd>(&self, socket: &Fd) -> io::Result<String> {
        let before = match self.held {
            Held::Peer => self.sighting(socket)?,
            Held::ByPid(pinned) => pinned,
        };
        let text = cgroup_file(&format!("/proc/{}/cgroup", before.pid))?;
        let relative = own_relative(&text)?.to_owned();
        let alive = self.alive()?;
        confirmed(before, relative, alive, self.sighting(socket)?)
    }

    fn sighting<Fd: AsFd>(&self, socket: &Fd) -> io::Result<Sighting> {
        match self.held {
            Held::Peer => Ok(Sighting {
                pid: pidfd_pid(&self.pidfd)?,
                start: None,
            }),
            Held::ByPid(_) => {
                let pid = crate::peercred::capture(socket)?
                    .pid
                    .ok_or_else(|| io::Error::other("the peer has no pid"))?;
                Ok(Sighting {
                    pid,
                    start: Some(start_time(pid)?),
                })
            }
        }
    }

    fn alive(&self) -> io::Result<bool> {
        let mut fds = [nix::poll::PollFd::new(
            self.pidfd.as_fd(),
            nix::poll::PollFlags::POLLIN,
        )];
        Ok(nix::poll::poll(&mut fds, nix::poll::PollTimeout::ZERO).map_err(errno)? == 0)
    }
}

fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let raw = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a pid"))?;
    Ok(rustix::process::pidfd_open(
        raw,
        rustix::process::PidfdFlags::empty(),
    )?)
}

/// The pid a pidfd names in this pid namespace, from `/proc/self/fdinfo/<fd>`.
fn pidfd_pid(pidfd: &OwnedFd) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let text = cgroup_file(&format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    pid_in_fdinfo(&text)
}

fn start_time(pid: u32) -> io::Result<u64> {
    let text = cgroup_file(&format!("/proc/{pid}/stat"))?;
    start_in_stat(&text)
}

impl Cgroupfs {
    pub fn own() -> io::Result<Self> {
        let text = own_cgroup()?;
        let relative = own_relative(&text)?.to_owned();
        let root = crate::syscall::open_parent_by_path(Path::new(ROOT)).map_err(errno)?;
        let mut parent = None;
        let mut dir = root;
        for component in relative.split('/').filter(|c| !c.is_empty()) {
            let next = open_dir(&dir, component)?;
            parent = Some((dir, component.to_owned()));
            dir = next;
        }
        Ok(Self {
            dir,
            parent,
            relative,
        })
    }
}

impl Cgroupfs {
    fn child_of(&self, name: &str) -> io::Result<Self> {
        let name = checked_name(name)?;
        let dir = make_child(&self.dir, name)?;
        Ok(Self {
            dir,
            parent: Some((
                crate::syscall::dup_cloexec(&self.dir).map_err(errno)?,
                name.to_owned(),
            )),
            relative: child_relative(&self.relative, name),
        })
    }
}

impl CgroupOps for Cgroupfs {
    fn enter_leaf(&self, name: &str) -> io::Result<()> {
        let leaf = make_child(&self.dir, checked_name(name)?)?;
        write_attr(
            &leaf,
            "cgroup.procs",
            std::process::id().to_string().as_bytes(),
        )
    }

    fn child(&self, name: &str) -> io::Result<Box<dyn CgroupOps>> {
        Ok(Box::new(self.child_of(name)?))
    }

    fn enable_controllers(&self, controllers: &[&str]) -> io::Result<()> {
        write_attr(
            &self.dir,
            "cgroup.subtree_control",
            subtree_control(controllers)?.as_bytes(),
        )
    }

    fn limit(&self, limits: &Limits) -> io::Result<()> {
        for (file, value) in limits.files() {
            write_attr(&self.dir, file, value.as_bytes())?;
        }
        Ok(())
    }

    fn swap_max(&self) -> io::Result<String> {
        Ok(read_attr(&self.dir, "memory.swap.max")?
            .trim_end()
            .to_owned())
    }

    fn children(&self) -> io::Result<Vec<String>> {
        subdirs(&self.dir)
    }

    fn populated(&self) -> io::Result<bool> {
        populated_in(&read_attr(&self.dir, "cgroup.events")?)
    }

    fn signal_subtree(&self, signal: Signal) -> io::Result<usize> {
        signal_walk(&Live, &self.dir, signal, 0)
    }

    fn kill(&self) -> io::Result<()> {
        write_attr(&self.dir, "cgroup.kill", b"1")
    }

    fn adopt(&self, pid: u32) -> io::Result<()> {
        write_attr(&self.dir, "cgroup.procs", pid.to_string().as_bytes())?;
        match own_relative(&cgroup_file(&format!("/proc/{pid}/cgroup"))?)? == self.relative {
            true => Ok(()),
            false => Err(io::Error::other("not in the cgroup it was moved to")),
        }
    }

    fn remove_subtree(&self) -> io::Result<()> {
        remove_walk(&Live, &self.dir, 0)?;
        let Some((parent, name)) = &self.parent else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the cgroup root",
            ));
        };
        nix::unistd::unlinkat(parent, name.as_str(), UnlinkatFlags::RemoveDir).map_err(errno)
    }

    fn relative(&self) -> &str {
        &self.relative
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::time::{Duration, Instant};

    fn cloexec(fd: &OwnedFd) -> bool {
        let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        nix::fcntl::FdFlag::from_bits_truncate(flags).contains(nix::fcntl::FdFlag::FD_CLOEXEC)
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn a_child_is_never_spawned_for_a_cgroup_that_cannot_be_held() {
        for bad in ["relative", "/a/../b", "/a//b", ""] {
            let mut cmd = std::process::Command::new("/bin/true");
            assert_eq!(
                spawn_within(&mut cmd, bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
        let mut cmd = std::process::Command::new("/bin/true");
        let absent = spawn_within(&mut cmd, "/maknae-io-sentinel-845-absent").unwrap_err();
        assert_eq!(absent.kind(), io::ErrorKind::NotFound, "{absent}");
    }

    #[test]
    fn a_limit_writes_each_bound_and_stops_at_the_first_it_cannot() {
        let t = tempfile::tempdir().unwrap();
        for f in ["memory.max", "memory.swap.max", "cpu.max", "pids.max"] {
            std::fs::write(t.path().join(f), b"").unwrap();
        }
        let cg = Cgroupfs {
            dir: crate::syscall::open_parent_by_path(t.path()).unwrap(),
            parent: None,
            relative: "/l".into(),
        };
        let limits = Limits {
            memory_bytes: 4 << 30,
            swap_bytes: 0,
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
            pids: 4096,
        };
        cg.limit(&limits).unwrap();
        let read = |f: &str| std::fs::read_to_string(t.path().join(f)).unwrap();
        assert_eq!(read("memory.max"), "4294967296");
        assert_eq!(read("memory.swap.max"), "0");
        assert_eq!(cg.swap_max().unwrap(), "0");
        assert_eq!(read("cpu.max"), "200000 100000");
        assert_eq!(read("pids.max"), "4096");
        std::fs::remove_file(t.path().join("cpu.max")).unwrap();
        std::fs::write(t.path().join("pids.max"), b"max").unwrap();
        assert_eq!(
            cg.limit(&limits).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(read("pids.max"), "max");
        std::fs::write(t.path().join("cpu.max"), b"max").unwrap();
        std::fs::remove_file(t.path().join("memory.swap.max")).unwrap();
        assert_eq!(
            cg.limit(&limits).unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "a host without swap accounting refuses the bound"
        );
        assert_eq!(read("cpu.max"), "max");
    }

    #[test]
    fn a_connected_peer_is_held_and_reads_its_own_cgroup() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let own = own_relative(&own_cgroup().unwrap()).unwrap().to_owned();
        let peerpidfd = nix::sys::socket::getsockopt(&a, nix::sys::socket::sockopt::PeerPidfd);
        match peerpidfd {
            Ok(_) => {
                for by_pid in [false, true] {
                    let held = PeerProcess::of(&a, || Ok(by_pid)).unwrap();
                    assert_eq!(held.held, Held::Peer);
                    assert_eq!(held.cgroup(&a).unwrap(), own);
                }
                let unasked = PeerProcess::of(&a, || panic!("by_pid was asked")).unwrap();
                assert_eq!(unasked.held, Held::Peer);
            }
            Err(nix::errno::Errno::ENOPROTOOPT) => {
                let refused = PeerProcess::of(&a, || Ok(false)).unwrap_err();
                assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
                assert!(
                    refused.to_string().contains("SELinux is enforcing"),
                    "{refused}"
                );
                let unread = PeerProcess::of(&a, || Err(io::Error::other("sentinel-845-enforce")));
                assert!(unread
                    .unwrap_err()
                    .to_string()
                    .contains("sentinel-845-enforce"));
                let held = PeerProcess::of(&a, || Ok(true)).unwrap();
                assert!(matches!(held.held, Held::ByPid(s) if s.pid == std::process::id()));
                assert_eq!(held.cgroup(&a).unwrap(), own);
            }
            Err(e) => panic!("SO_PEERPIDFD: {e}"),
        }
    }

    #[test]
    fn a_held_process_that_exits_reads_no_cgroup() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let held = PeerProcess {
            pidfd: pidfd_open(child.id()).unwrap(),
            held: Held::Peer,
        };
        assert_eq!(pidfd_pid(&held.pidfd).unwrap(), child.id());
        assert_eq!(
            held.cgroup(&a).unwrap(),
            own_relative(&own_cgroup().unwrap()).unwrap()
        );
        child.kill().unwrap();
        let stat = format!("/proc/{}/stat", child.id());
        let until = Instant::now() + Duration::from_secs(10);
        while !std::fs::read_to_string(&stat).unwrap().contains(") Z ") {
            assert!(Instant::now() < until, "the child never exited");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            held.cgroup(&a).unwrap_err().to_string(),
            "the process exited while its cgroup was read"
        );
        child.wait().unwrap();
        assert!(pidfd_pid(&held.pidfd).is_err());
        assert!(held.cgroup(&a).is_err());
        assert_eq!(
            pidfd_open(0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(pidfd_open(u32::MAX).is_err());
    }

    #[test]
    fn a_live_start_time_is_read_from_its_stat_line() {
        let own = start_time(std::process::id()).unwrap();
        assert_eq!(start_time(std::process::id()).unwrap(), own);
    }

    #[test]
    fn joining_a_cgroup_that_is_not_there_or_not_a_path_refuses() {
        assert_eq!(
            join("/maknae-808-absent/relay").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            join("relay").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_process_is_in_the_cgroup_its_proc_entry_names() {
        let node = Path::new("/sys/fs/cgroup/system.slice/u.service/launch-1");
        assert!(in_cgroup("0::/system.slice/u.service/launch-1\n", node));
        assert!(in_cgroup("0::/\n", Path::new("/sys/fs/cgroup")));
        for other in [
            "0::/system.slice/u.service/launch-2\n",
            "0::/system.slice/u.service/launch-1/inner\n",
            "0::/system.slice/u.service\n",
            "0::/system.slice/u.service/launch-1 (deleted)\n",
            "1:name=systemd:/system.slice/u.service/launch-1\n",
            "",
        ] {
            assert!(!in_cgroup(other, node), "{other:?}");
        }
        assert!(!in_cgroup(
            "0::/system.slice/u.service/launch-1\n",
            Path::new("/elsewhere/system.slice/u.service/launch-1")
        ));
    }

    #[test]
    fn a_live_membership_check_reads_the_processs_own_cgroup() {
        let own = Cgroupfs::own().unwrap();
        let me = i32::try_from(std::process::id()).unwrap();
        Live.pin(me).unwrap();
        assert!(Live.member(&own.dir, me).unwrap());
        if let Some((parent, _)) = &own.parent {
            assert!(!Live.member(parent, me).unwrap());
        }
        let mut gone = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = i32::try_from(gone.id()).unwrap();
        gone.wait().unwrap();
        assert!(!Live.member(&own.dir, pid).unwrap());
    }

    #[test]
    fn no_held_descriptor_survives_an_exec() {
        let t = tempfile::tempdir().unwrap();
        let top = Cgroupfs {
            dir: crate::syscall::open_parent_by_path(t.path()).unwrap(),
            parent: None,
            relative: "/top".into(),
        };
        let child = top.child_of("launch-1").unwrap();
        assert!(cloexec(&child.dir), "dir");
        assert!(cloexec(&child.parent.as_ref().unwrap().0), "parent");
    }

    fn sleeper_in(cg: &dyn CgroupOps) -> std::process::Child {
        let child = std::process::Command::new("/usr/bin/sleep")
            .arg("300")
            .spawn()
            .unwrap();
        let procs = Path::new(ROOT)
            .join(cg.relative().trim_start_matches('/'))
            .join("cgroup.procs");
        std::fs::write(procs, child.id().to_string()).unwrap();
        child
    }

    fn drained(cg: &dyn CgroupOps) -> bool {
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            if !cg.populated().unwrap() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    #[test]
    #[ignore = "needs rootless podman (.58)"]
    fn cgroupfs_signal_subtree_and_kill_empty_a_real_tree() {
        let own = Cgroupfs::own().unwrap();
        own.enter_leaf("helper").unwrap();
        own.enable_controllers(&["pids"]).unwrap();
        let launch = own.child("launch-807test").unwrap();
        assert_eq!(
            launch.relative(),
            child_relative(own.relative(), "launch-807test")
        );
        let inner = launch.child("libpod-807test").unwrap();
        assert_eq!(launch.children().unwrap(), ["libpod-807test"]);
        let mut names = own.children().unwrap();
        names.sort();
        assert!(
            names.contains(&"helper".to_owned()) && names.contains(&"launch-807test".to_owned()),
            "{names:?}"
        );
        assert!(!launch.populated().unwrap());

        let mut first = [sleeper_in(&*inner), sleeper_in(&*inner)];
        assert!(launch.populated().unwrap());
        assert_eq!(launch.signal_subtree(Signal::Term).unwrap(), 2);
        for c in &mut first {
            assert_eq!(c.wait().unwrap().signal(), Some(nix::libc::SIGTERM));
        }
        assert!(drained(&*launch));
        assert_eq!(launch.signal_subtree(Signal::Term).unwrap(), 0);

        let mut second = sleeper_in(&*inner);
        assert!(launch.populated().unwrap());
        launch.kill().unwrap();
        assert_eq!(second.wait().unwrap().signal(), Some(nix::libc::SIGKILL));
        assert!(drained(&*launch));

        launch.remove_subtree().unwrap();
        let gone = Path::new(ROOT).join(launch.relative().trim_start_matches('/'));
        assert!(!gone.exists());
    }
}
