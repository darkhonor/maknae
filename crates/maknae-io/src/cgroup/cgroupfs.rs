use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use nix::fcntl::OFlag;
use nix::sys::stat::Mode as NixMode;
use nix::unistd::UnlinkatFlags;

use super::{
    checked_name, child_relative, join_relative, own_relative, pids_in, populated_in, remove_walk,
    signal_walk, subtree_control, CgroupOps, Children, Limits, Signal, Tree,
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
    let mut dir = crate::syscall::open_parent_by_path(Path::new(ROOT)).map_err(errno)?;
    for component in relative.split('/').skip(1) {
        dir = open_dir(&dir, component)?;
    }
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

/// The pid a held peer has, and for one held by pid its start time (`/proc/<pid>/stat` field 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sighting {
    pub pid: u32,
    pub start: Option<u64>,
}

/// The cgroup read between `before` and `after` is the peer's only if the peer was still alive
/// after the read and neither its pid nor its start time moved.
pub fn confirmed(
    before: Sighting,
    cgroup: String,
    alive: bool,
    after: Sighting,
) -> io::Result<String> {
    if !alive {
        return Err(io::Error::other(
            "the process exited while its cgroup was read",
        ));
    }
    if after.pid != before.pid {
        return Err(io::Error::other(format!(
            "the peer's pid moved from {} to {} while its cgroup was read",
            before.pid, after.pid
        )));
    }
    if after.start != before.start {
        return Err(io::Error::other(format!(
            "pid {} is another process than the one held",
            before.pid
        )));
    }
    Ok(cgroup)
}

impl PeerProcess {
    /// Holds the peer of `socket`. Without `SO_PEERPIDFD` it is held by pid only when
    /// `by_pid` allows it, and refused otherwise.
    pub fn of<Fd: AsFd>(socket: &Fd, by_pid: bool) -> io::Result<Self> {
        match nix::sys::socket::getsockopt(socket, nix::sys::socket::sockopt::PeerPidfd) {
            Ok(pidfd) => Ok(Self {
                pidfd,
                held: Held::Peer,
            }),
            Err(nix::errno::Errno::ENOPROTOOPT) if by_pid => {
                let pid = crate::peercred::capture(socket)?
                    .pid
                    .ok_or_else(|| io::Error::other("the peer has no pid"))?;
                Self::by_pid(pid)
            }
            Err(nix::errno::Errno::ENOPROTOOPT) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this kernel has no SO_PEERPIDFD, which the peer check needs on this host",
            )),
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

fn pid_in_fdinfo(text: &str) -> io::Result<u32> {
    let field = text
        .lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .ok_or_else(|| io::Error::other("the pidfd's fdinfo has no Pid"))?;
    match field.trim().parse::<i64>() {
        Ok(pid) if pid > 0 => u32::try_from(pid).map_err(|_| io::Error::other("not a pid")),
        Ok(_) => Err(io::Error::other(
            "the held process has exited or is outside this pid namespace",
        )),
        Err(_) => Err(io::Error::other("the pidfd's Pid is not a number")),
    }
}

fn start_time(pid: u32) -> io::Result<u64> {
    let text = cgroup_file(&format!("/proc/{pid}/stat"))?;
    start_in_stat(&text)
}

/// Field 22 of `/proc/<pid>/stat`; the command name in field 2 may hold spaces and `)`.
fn start_in_stat(text: &str) -> io::Result<u64> {
    let (_, after) = text
        .rsplit_once(')')
        .ok_or_else(|| io::Error::other("the stat line has no command name"))?;
    after
        .split_whitespace()
        .nth(19)
        .and_then(|f| f.parse().ok())
        .ok_or_else(|| io::Error::other("the stat line has no start time"))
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
    fn a_limit_writes_each_bound_and_stops_at_the_first_it_cannot() {
        let t = tempfile::tempdir().unwrap();
        for f in ["memory.max", "cpu.max", "pids.max"] {
            std::fs::write(t.path().join(f), b"max").unwrap();
        }
        let cg = Cgroupfs {
            dir: crate::syscall::open_parent_by_path(t.path()).unwrap(),
            parent: None,
            relative: "/l".into(),
        };
        let limits = Limits {
            memory_bytes: 4 << 30,
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
            pids: 4096,
        };
        cg.limit(&limits).unwrap();
        let read = |f: &str| std::fs::read_to_string(t.path().join(f)).unwrap();
        assert_eq!(read("memory.max"), "4294967296");
        assert_eq!(read("cpu.max"), "200000 100000");
        assert_eq!(read("pids.max"), "4096");
        std::fs::remove_file(t.path().join("cpu.max")).unwrap();
        std::fs::write(t.path().join("pids.max"), b"max").unwrap();
        assert_eq!(
            cg.limit(&limits).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(read("pids.max"), "max");
    }

    #[test]
    fn a_connected_peer_is_held_and_reads_its_own_cgroup() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let own = own_relative(&own_cgroup().unwrap()).unwrap().to_owned();
        let peerpidfd = nix::sys::socket::getsockopt(&a, nix::sys::socket::sockopt::PeerPidfd);
        match peerpidfd {
            Ok(_) => {
                for by_pid in [false, true] {
                    let held = PeerProcess::of(&a, by_pid).unwrap();
                    assert_eq!(held.held, Held::Peer);
                    assert_eq!(held.cgroup(&a).unwrap(), own);
                }
            }
            Err(nix::errno::Errno::ENOPROTOOPT) => {
                assert_eq!(
                    PeerProcess::of(&a, false).unwrap_err().kind(),
                    io::ErrorKind::Unsupported
                );
                let held = PeerProcess::of(&a, true).unwrap();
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
    fn a_peer_whose_pid_or_start_time_moved_during_the_read_is_refused() {
        let at = |pid, start| Sighting { pid, start };
        let read = || "/system.slice/x.service".to_owned();
        assert_eq!(
            confirmed(at(7, Some(5)), read(), true, at(7, Some(5))).unwrap(),
            read()
        );
        assert_eq!(
            confirmed(at(7, None), read(), true, at(7, None)).unwrap(),
            read()
        );
        for (alive, after, why) in [
            (
                false,
                at(7, Some(5)),
                "the process exited while its cgroup was read",
            ),
            (
                true,
                at(8, Some(5)),
                "the peer's pid moved from 7 to 8 while its cgroup was read",
            ),
            (
                true,
                at(7, Some(6)),
                "pid 7 is another process than the one held",
            ),
            (
                true,
                at(7, None),
                "pid 7 is another process than the one held",
            ),
        ] {
            let e = confirmed(at(7, Some(5)), read(), alive, after).unwrap_err();
            assert_eq!(e.to_string(), why);
        }
    }

    #[test]
    fn fdinfo_and_stat_are_parsed_as_the_kernel_writes_them() {
        assert_eq!(
            pid_in_fdinfo("pos:\t0\nflags:\t02000002\nPid:\t4242\n").unwrap(),
            4242
        );
        for gone in ["Pid:\t-1\n", "Pid:\t0\n", "Pid:\tx\n", "pos:\t0\n"] {
            assert!(pid_in_fdinfo(gone).is_err(), "{gone:?}");
        }
        let fields: Vec<String> = (3..=52).map(|n| n.to_string()).collect();
        let line = format!("42 (a b) c) {}\n", fields.join(" "));
        assert_eq!(start_in_stat(&line).unwrap(), 22);
        assert!(start_in_stat("42 (x) S 1 2").is_err());
        assert!(start_in_stat("no name").is_err());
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
