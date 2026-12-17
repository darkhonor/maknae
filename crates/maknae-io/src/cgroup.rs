//! Control of the cgroup v2 subtree a launch's processes run in (#807).

use std::io;

#[cfg(target_os = "linux")]
mod cgroupfs;
#[cfg(target_os = "linux")]
pub use cgroupfs::{join, spawn_within, Cgroupfs, PeerProcess};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    Term,
    Kill,
}

pub trait CgroupOps: Send + Sync {
    fn enter_leaf(&self, name: &str) -> io::Result<()>;
    fn child(&self, name: &str) -> io::Result<Box<dyn CgroupOps>>;
    fn enable_controllers(&self, controllers: &[&str]) -> io::Result<()>;
    /// Bounds everything beneath this cgroup together.
    fn limit(&self, limits: &Limits) -> io::Result<()>;
    /// This cgroup's own `memory.swap.max`, as the kernel shows it.
    fn swap_max(&self) -> io::Result<String>;
    fn children(&self) -> io::Result<Vec<String>>;
    fn populated(&self) -> io::Result<bool>;
    /// Signals every process in every `cgroup.procs` beneath, this cgroup's own included; a
    /// process gone before its signal is not counted.
    fn signal_subtree(&self, signal: Signal) -> io::Result<usize>;
    fn kill(&self) -> io::Result<()>;
    /// Moves `pid` into this cgroup and confirms that its `/proc/<pid>/cgroup` then names it.
    fn adopt(&self, pid: u32) -> io::Result<()>;
    /// Removes every cgroup beneath, deepest first, then this one.
    fn remove_subtree(&self) -> io::Result<()>;
    /// The path below the cgroup root, as `--cgroup-parent` takes it.
    fn relative(&self) -> &str;
}

/// `memory.max`, `memory.swap.max`, `cpu.max` (quota over period, in microseconds) and
/// `pids.max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub memory_bytes: u64,
    pub swap_bytes: u64,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub pids: u64,
}

impl Limits {
    pub fn files(&self) -> [(&'static str, String); 4] {
        [
            ("memory.max", self.memory_bytes.to_string()),
            ("memory.swap.max", self.swap_bytes.to_string()),
            (
                "cpu.max",
                format!("{} {}", self.cpu_quota_us, self.cpu_period_us),
            ),
            ("pids.max", self.pids.to_string()),
        ]
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.to_owned())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn checked_name(name: &str) -> io::Result<&str> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if ok {
        Ok(name)
    } else {
        Err(invalid("not a cgroup name"))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn child_relative(parent: &str, name: &str) -> String {
    let mut out = String::with_capacity(parent.len() + 1 + name.len());
    out.push_str(parent.trim_end_matches('/'));
    out.push('/');
    out.push_str(name);
    out
}

/// The unified hierarchy's line of `/proc/self/cgroup`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn own_relative(proc_self_cgroup: &str) -> io::Result<&str> {
    let path = proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or_else(|| invalid("no cgroup v2 entry"))?;
    let lexical =
        path.starts_with('/') && path.split('/').skip(1).all(|c| !matches!(c, "." | ".."));
    if lexical {
        Ok(path)
    } else {
        Err(invalid("not an absolute cgroup path"))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn join_relative(relative: &str) -> io::Result<&str> {
    let ok = relative.starts_with('/')
        && !relative.contains('\0')
        && relative
            .split('/')
            .skip(1)
            .all(|c| !matches!(c, "" | "." | ".."));
    if ok {
        Ok(relative)
    } else {
        Err(invalid("not a cgroup below the root"))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn subtree_control(controllers: &[&str]) -> io::Result<String> {
    let mut out = String::new();
    for c in controllers {
        if c.is_empty() || !c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err(invalid("not a controller name"));
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push('+');
        out.push_str(c);
    }
    Ok(out)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn populated_in(events: &str) -> io::Result<bool> {
    match events.lines().find_map(|l| l.strip_prefix("populated ")) {
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        _ => Err(invalid("no populated line in cgroup.events")),
    }
}

/// The pid a held peer has, and for one held by pid its start time (`/proc/<pid>/stat` field 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Sighting {
    pub pid: u32,
    pub start: Option<u64>,
}

/// The cgroup read between `before` and `after` is the peer's only if the peer was still alive
/// after the read and neither its pid nor its start time moved.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn confirmed(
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn pid_in_fdinfo(text: &str) -> io::Result<u32> {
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

/// Field 22 of `/proc/<pid>/stat`; the command name in field 2 may hold spaces and `)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn start_in_stat(text: &str) -> io::Result<u64> {
    let (_, after) = text
        .rsplit_once(')')
        .ok_or_else(|| io::Error::other("the stat line has no command name"))?;
    after
        .split_whitespace()
        .nth(19)
        .and_then(|f| f.parse().ok())
        .ok_or_else(|| io::Error::other("the stat line has no start time"))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn pids_in(procs: &str) -> io::Result<Vec<i32>> {
    procs
        .lines()
        .map(|l| {
            l.parse::<i32>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| invalid("not a pid in cgroup.procs"))
        })
        .collect()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const MAX_TREE_DEPTH: usize = 32;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) type Children<N> = Option<Vec<(String, N)>>;

/// A cgroup hierarchy as the walks see it; `None` is a cgroup removed under the walk.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) trait Tree {
    type Node;
    type Pinned;
    fn procs(&self, node: &Self::Node) -> io::Result<Option<Vec<i32>>>;
    fn children(&self, node: &Self::Node) -> io::Result<Children<Self::Node>>;
    fn pin(&self, pid: i32) -> io::Result<Self::Pinned>;
    fn member(&self, node: &Self::Node, pid: i32) -> io::Result<bool>;
    fn signal(&self, pinned: &Self::Pinned, signal: Signal) -> io::Result<()>;
    fn remove(&self, parent: &Self::Node, name: &str) -> io::Result<()>;
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn too_deep(depth: usize) -> io::Result<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(io::Error::other("cgroup tree too deep"));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn signal_walk<T: Tree>(
    tree: &T,
    node: &T::Node,
    signal: Signal,
    depth: usize,
) -> io::Result<usize> {
    too_deep(depth)?;
    let mut sent = 0;
    for pid in tree.procs(node)?.unwrap_or_default() {
        let signalled = tree
            .pin(pid)
            .and_then(|pinned| match tree.member(node, pid)? {
                true => tree.signal(&pinned, signal).map(|()| true),
                false => Ok(false),
            });
        match signalled {
            Ok(true) => sent += 1,
            Ok(false) => {}
            Err(e) if matches!(e.raw_os_error(), Some(nix::libc::ESRCH | nix::libc::EPERM)) => {}
            Err(e) => return Err(e),
        }
    }
    for (_, child) in tree.children(node)?.unwrap_or_default() {
        sent += signal_walk(tree, &child, signal, depth + 1)?;
    }
    Ok(sent)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn remove_walk<T: Tree>(tree: &T, node: &T::Node, depth: usize) -> io::Result<()> {
    too_deep(depth)?;
    for (name, child) in tree.children(node)?.unwrap_or_default() {
        remove_walk(tree, &child, depth + 1)?;
        match tree.remove(node, &name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            r => r?,
        }
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
mod fake {
    use super::*;
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum CgroupCall {
        EnterLeaf(String),
        Child(String),
        Enable(String, Vec<String>),
        Limit(String, Limits),
        Children(String),
        Populated(String),
        Signal(String, Signal),
        Kill(String),
        Adopt(String, u32),
        RemoveSubtree(String),
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CgroupOp {
        EnterLeaf,
        Child,
        Enable,
        Limit,
        Children,
        Populated,
        Signal,
        Kill,
        Adopt,
        RemoveSubtree,
        SwapMax,
    }

    #[derive(Default)]
    struct State {
        swap_max: Option<String>,
        calls: Vec<CgroupCall>,
        children: Vec<String>,
        populated: bool,
        populated_after_kill: usize,
        killed: bool,
        signalled: usize,
        failing: Vec<CgroupOp>,
    }

    /// Records every call; its children share the record.
    #[derive(Clone)]
    pub struct RecordingCgroup {
        relative: String,
        state: Arc<Mutex<State>>,
    }

    impl RecordingCgroup {
        pub fn new(relative: &str) -> Self {
            Self {
                relative: relative.to_owned(),
                state: Arc::default(),
            }
        }

        pub fn calls(&self) -> Vec<CgroupCall> {
            self.with(|s| s.calls.clone())
        }

        pub fn set_children(&self, children: &[&str]) {
            self.with(|s| s.children = children.iter().map(|c| (*c).to_owned()).collect());
        }

        pub fn set_populated(&self, populated: bool) {
            self.with(|s| s.populated = populated);
        }

        /// After `kill`, `populated` stays true for this many more reads.
        pub fn set_populated_after_kill(&self, reads: usize) {
            self.with(|s| s.populated_after_kill = reads);
        }

        pub fn set_signalled(&self, signalled: usize) {
            self.with(|s| s.signalled = signalled);
        }

        /// What `swap_max` answers; `0` until set.
        pub fn set_swap_max(&self, value: &str) {
            self.with(|s| s.swap_max = Some(value.to_owned()));
        }

        pub fn fail(&self, op: CgroupOp) {
            self.with(|s| s.failing.push(op));
        }

        fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
            f(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
        }

        fn record(&self, op: CgroupOp, call: CgroupCall) -> io::Result<()> {
            self.with(|s| {
                s.calls.push(call);
                if s.failing.contains(&op) {
                    Err(io::Error::other("injected cgroup failure"))
                } else {
                    Ok(())
                }
            })
        }

        fn at(&self, name: &str) -> io::Result<String> {
            Ok(child_relative(&self.relative, checked_name(name)?))
        }
    }

    impl CgroupOps for RecordingCgroup {
        fn enter_leaf(&self, name: &str) -> io::Result<()> {
            self.record(CgroupOp::EnterLeaf, CgroupCall::EnterLeaf(self.at(name)?))
        }

        fn child(&self, name: &str) -> io::Result<Box<dyn CgroupOps>> {
            let relative = self.at(name)?;
            self.record(CgroupOp::Child, CgroupCall::Child(relative.clone()))?;
            Ok(Box::new(Self {
                relative,
                state: Arc::clone(&self.state),
            }))
        }

        fn enable_controllers(&self, controllers: &[&str]) -> io::Result<()> {
            subtree_control(controllers)?;
            self.record(
                CgroupOp::Enable,
                CgroupCall::Enable(
                    self.relative.clone(),
                    controllers.iter().map(|c| (*c).to_owned()).collect(),
                ),
            )
        }

        fn limit(&self, limits: &Limits) -> io::Result<()> {
            self.record(
                CgroupOp::Limit,
                CgroupCall::Limit(self.relative.clone(), *limits),
            )
        }

        fn swap_max(&self) -> io::Result<String> {
            self.with(|s| match s.failing.contains(&CgroupOp::SwapMax) {
                true => Err(io::Error::other("injected cgroup failure")),
                false => Ok(s.swap_max.clone().unwrap_or_else(|| "0".to_owned())),
            })
        }

        fn children(&self) -> io::Result<Vec<String>> {
            self.record(
                CgroupOp::Children,
                CgroupCall::Children(self.relative.clone()),
            )?;
            Ok(self.with(|s| s.children.clone()))
        }

        fn populated(&self) -> io::Result<bool> {
            self.record(
                CgroupOp::Populated,
                CgroupCall::Populated(self.relative.clone()),
            )?;
            Ok(self.with(|s| {
                let populated = s.populated;
                if s.killed && s.populated_after_kill > 0 {
                    s.populated_after_kill -= 1;
                    if s.populated_after_kill == 0 {
                        s.populated = false;
                    }
                }
                populated
            }))
        }

        fn signal_subtree(&self, signal: Signal) -> io::Result<usize> {
            self.record(
                CgroupOp::Signal,
                CgroupCall::Signal(self.relative.clone(), signal),
            )?;
            Ok(self.with(|s| s.signalled))
        }

        fn kill(&self) -> io::Result<()> {
            self.record(CgroupOp::Kill, CgroupCall::Kill(self.relative.clone()))?;
            self.with(|s| {
                s.killed = true;
                s.populated &= s.populated_after_kill > 0;
            });
            Ok(())
        }

        fn adopt(&self, pid: u32) -> io::Result<()> {
            self.record(
                CgroupOp::Adopt,
                CgroupCall::Adopt(self.relative.clone(), pid),
            )
        }

        fn remove_subtree(&self) -> io::Result<()> {
            self.record(
                CgroupOp::RemoveSubtree,
                CgroupCall::RemoveSubtree(self.relative.clone()),
            )
        }

        fn relative(&self) -> &str {
            &self.relative
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::{CgroupCall, CgroupOp, RecordingCgroup};

#[cfg(test)]
mod tests {
    use super::*;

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
    }

    #[test]
    fn the_own_cgroup_is_the_unified_line() {
        let proc = "12:pids:/user.slice\n0::/system.slice/maknae-launch@1001.service\n";
        assert_eq!(
            own_relative(proc).unwrap(),
            "/system.slice/maknae-launch@1001.service"
        );
        assert_eq!(own_relative("0::/\n").unwrap(), "/");
        for bad in [
            "",
            "1:name=systemd:/x\n",
            "0::relative\n",
            "0::/a/../b\n",
            "0::/a/./b\n",
            "0::/..\n",
        ] {
            assert_eq!(
                own_relative(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_cgroup_to_join_is_an_absolute_path_below_the_root() {
        for good in [
            "/user.slice/user-1001.slice/user@1001.service/maknae-l-01/relay",
            "/relay",
        ] {
            assert_eq!(join_relative(good).unwrap(), good);
        }
        for bad in [
            "", "/", "relay", "/a/../b", "/a/./b", "/a//b", "/a/b/", "/a/\0b",
        ] {
            assert_eq!(
                join_relative(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_child_is_named_below_its_parent() {
        assert_eq!(child_relative("/a/b", "launch-1"), "/a/b/launch-1");
        assert_eq!(child_relative("/", "helper"), "/helper");
        for good in ["helper", "launch-0af3", "libpod_x", &"a".repeat(128)] {
            assert_eq!(checked_name(good).unwrap(), good);
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "cgroup.procs",
            "a b",
            &"a".repeat(129),
        ] {
            assert!(checked_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn controllers_are_written_as_one_line() {
        assert_eq!(
            subtree_control(&["cpu", "memory", "pids"]).unwrap(),
            "+cpu +memory +pids"
        );
        assert_eq!(subtree_control(&["rdma_x"]).unwrap(), "+rdma_x");
        assert_eq!(subtree_control(&[]).unwrap(), "");
        for bad in [&[""][..], &["-cpu"], &["cpu memory"], &["CPU"]] {
            assert!(subtree_control(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn populated_and_procs_are_parsed_strictly() {
        assert!(!populated_in("populated 0\nfrozen 0\n").unwrap());
        assert!(populated_in("frozen 0\npopulated 1\n").unwrap());
        for bad in ["", "populated 2\n", "populated\n", "frozen 0\n"] {
            assert!(populated_in(bad).is_err(), "{bad:?}");
        }
        assert_eq!(pids_in("1\n42\n").unwrap(), vec![1, 42]);
        assert_eq!(pids_in("").unwrap(), Vec::<i32>::new());
        for bad in ["0\n", "-1\n", "x\n", "1 2\n"] {
            assert!(pids_in(bad).is_err(), "{bad:?}");
        }
    }

    struct FakeTree {
        procs: std::collections::HashMap<&'static str, Option<Vec<i32>>>,
        children: std::collections::HashMap<&'static str, Option<Vec<&'static str>>>,
        refuse: Vec<(i32, i32)>,
        unpinnable: Vec<(i32, i32)>,
        moved: Vec<i32>,
        unremovable: Vec<(&'static str, i32)>,
        signalled: std::sync::Mutex<Vec<i32>>,
        steps: std::sync::Mutex<Vec<(&'static str, i32)>>,
        removed: std::sync::Mutex<Vec<String>>,
    }

    impl Tree for FakeTree {
        type Node = &'static str;
        type Pinned = i32;

        fn procs(&self, node: &&'static str) -> io::Result<Option<Vec<i32>>> {
            Ok(self.procs.get(node).cloned().unwrap_or(Some(vec![])))
        }

        fn children(&self, node: &&'static str) -> io::Result<Children<&'static str>> {
            Ok(self
                .children
                .get(node)
                .cloned()
                .unwrap_or(Some(vec![]))
                .map(|c| c.into_iter().map(|n| (n.to_owned(), n)).collect()))
        }

        fn pin(&self, pid: i32) -> io::Result<i32> {
            self.steps.lock().unwrap().push(("pin", pid));
            if let Some((_, errno)) = self.unpinnable.iter().find(|(p, _)| *p == pid) {
                return Err(io::Error::from_raw_os_error(*errno));
            }
            Ok(pid)
        }

        fn member(&self, _node: &&'static str, pid: i32) -> io::Result<bool> {
            self.steps.lock().unwrap().push(("member", pid));
            Ok(!self.moved.contains(&pid))
        }

        fn signal(&self, pinned: &i32, _signal: Signal) -> io::Result<()> {
            let pid = *pinned;
            self.steps.lock().unwrap().push(("signal", pid));
            if let Some((_, errno)) = self.refuse.iter().find(|(p, _)| *p == pid) {
                return Err(io::Error::from_raw_os_error(*errno));
            }
            self.signalled.lock().unwrap().push(pid);
            Ok(())
        }

        fn remove(&self, _parent: &&'static str, name: &str) -> io::Result<()> {
            if let Some((_, errno)) = self.unremovable.iter().find(|(n, _)| *n == name) {
                return Err(io::Error::from_raw_os_error(*errno));
            }
            self.removed.lock().unwrap().push(name.to_owned());
            Ok(())
        }
    }

    fn tree() -> FakeTree {
        FakeTree {
            procs: [
                ("launch", Some(vec![1])),
                ("gone", None),
                ("a", Some(vec![2, 3, 4, 6])),
                ("b", Some(vec![5])),
            ]
            .into(),
            children: [
                ("launch", Some(vec!["a", "gone", "b"])),
                ("a", Some(vec!["a1"])),
                ("b", None),
            ]
            .into(),
            refuse: vec![(3, nix::libc::EPERM), (6, nix::libc::ESRCH)],
            unpinnable: vec![],
            moved: vec![],
            unremovable: vec![("gone", nix::libc::ENOENT)],
            signalled: Default::default(),
            steps: Default::default(),
            removed: Default::default(),
        }
    }

    #[test]
    fn a_vanished_cgroup_or_a_refused_pid_does_not_stop_the_others() {
        let t = tree();
        assert_eq!(signal_walk(&t, &"launch", Signal::Term, 0).unwrap(), 4);
        assert_eq!(*t.signalled.lock().unwrap(), vec![1, 2, 4, 5]);
        remove_walk(&t, &"launch", 0).unwrap();
        assert_eq!(*t.removed.lock().unwrap(), vec!["a1", "a", "b"]);
    }

    #[test]
    fn a_pid_no_longer_in_the_cgroup_is_never_signalled() {
        let mut t = tree();
        t.moved = vec![2];
        t.unpinnable = vec![(4, nix::libc::ESRCH)];
        assert_eq!(signal_walk(&t, &"launch", Signal::Term, 0).unwrap(), 2);
        assert_eq!(*t.signalled.lock().unwrap(), vec![1, 5]);
        let steps = t.steps.lock().unwrap();
        assert_eq!(
            steps.iter().filter(|(_, p)| *p == 1).collect::<Vec<_>>(),
            [&("pin", 1), &("member", 1), &("signal", 1)],
            "the pid is pinned before its membership is read"
        );
        assert_eq!(
            steps.iter().filter(|(_, p)| *p == 2).collect::<Vec<_>>(),
            [&("pin", 2), &("member", 2)]
        );
        assert_eq!(
            steps.iter().filter(|(_, p)| *p == 4).collect::<Vec<_>>(),
            [&("pin", 4)]
        );
    }

    #[test]
    fn any_other_failure_stops_the_walk() {
        let mut t = tree();
        t.refuse.push((2, nix::libc::EINVAL));
        assert_eq!(
            signal_walk(&t, &"launch", Signal::Term, 0)
                .unwrap_err()
                .raw_os_error(),
            Some(nix::libc::EINVAL)
        );
        t.unremovable.push(("a1", nix::libc::EBUSY));
        assert_eq!(
            remove_walk(&t, &"launch", 0).unwrap_err().raw_os_error(),
            Some(nix::libc::EBUSY)
        );
        assert!(t.removed.lock().unwrap().is_empty());
    }

    #[test]
    fn a_chain_deeper_than_the_bound_is_refused_from_its_root() {
        let names: Vec<&'static str> = (0..=MAX_TREE_DEPTH + 1)
            .map(|i| &*Box::leak(format!("c{i}").into_boxed_str()))
            .collect();
        let mut t = tree();
        t.children = names.windows(2).map(|w| (w[0], Some(vec![w[1]]))).collect();
        let last = names.len() - 1;
        assert!(signal_walk(&t, &names[1], Signal::Term, 0).is_ok());
        assert!(signal_walk(&t, &names[0], Signal::Term, 0).is_err());
        assert!(remove_walk(&t, &names[1], 0).is_ok());
        assert!(remove_walk(&t, &names[0], 0).is_err());
        assert!(t.removed.lock().unwrap().len() >= last - 1);
    }

    #[test]
    fn a_tree_deeper_than_the_bound_is_refused() {
        let t = tree();
        assert!(signal_walk(&t, &"a1", Signal::Term, MAX_TREE_DEPTH).is_ok());
        assert!(signal_walk(&t, &"a1", Signal::Term, MAX_TREE_DEPTH + 1).is_err());
        assert!(remove_walk(&t, &"a1", MAX_TREE_DEPTH).is_ok());
        assert!(remove_walk(&t, &"a1", MAX_TREE_DEPTH + 1).is_err());
    }

    const LIMITS: Limits = Limits {
        memory_bytes: 4 << 30,
        swap_bytes: 0,
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        pids: 4096,
    };

    #[test]
    fn limits_are_written_as_the_cgroup_files_take_them() {
        assert_eq!(
            LIMITS.files(),
            [
                ("memory.max", "4294967296".to_owned()),
                ("memory.swap.max", "0".to_owned()),
                ("cpu.max", "200000 100000".to_owned()),
                ("pids.max", "4096".to_owned()),
            ]
        );
    }

    #[test]
    fn the_recording_cgroup_records_and_injects() {
        let own = RecordingCgroup::new("/system.slice/u.service");
        own.enter_leaf("helper").unwrap();
        own.enable_controllers(&["cpu", "pids"]).unwrap();
        own.set_children(&["helper", "launch-1"]);
        assert_eq!(own.children().unwrap(), ["helper", "launch-1"]);
        let launch = own.child("launch-1").unwrap();
        assert_eq!(launch.relative(), "/system.slice/u.service/launch-1");
        own.set_populated(true);
        own.set_signalled(3);
        assert!(launch.populated().unwrap());
        assert_eq!(launch.signal_subtree(Signal::Term).unwrap(), 3);
        launch.kill().unwrap();
        assert!(!launch.populated().unwrap());
        launch.remove_subtree().unwrap();
        assert!(own.child("../x").is_err());
        assert!(own.enable_controllers(&["bad name"]).is_err());
        launch.limit(&LIMITS).unwrap();
        own.fail(CgroupOp::Kill);
        assert!(launch.kill().is_err());
        let l = "/system.slice/u.service/launch-1".to_owned();
        assert_eq!(
            own.calls(),
            vec![
                CgroupCall::EnterLeaf("/system.slice/u.service/helper".into()),
                CgroupCall::Enable(
                    "/system.slice/u.service".into(),
                    vec!["cpu".into(), "pids".into()]
                ),
                CgroupCall::Children("/system.slice/u.service".into()),
                CgroupCall::Child(l.clone()),
                CgroupCall::Populated(l.clone()),
                CgroupCall::Signal(l.clone(), Signal::Term),
                CgroupCall::Kill(l.clone()),
                CgroupCall::Populated(l.clone()),
                CgroupCall::RemoveSubtree(l.clone()),
                CgroupCall::Limit(l.clone(), LIMITS),
                CgroupCall::Kill(l),
            ]
        );
        for op in [
            CgroupOp::EnterLeaf,
            CgroupOp::Child,
            CgroupOp::Enable,
            CgroupOp::Limit,
            CgroupOp::Children,
            CgroupOp::Populated,
            CgroupOp::Signal,
            CgroupOp::Adopt,
            CgroupOp::RemoveSubtree,
        ] {
            let c = RecordingCgroup::new("/c");
            c.fail(op);
            let failed = match op {
                CgroupOp::EnterLeaf => c.enter_leaf("h").is_err(),
                CgroupOp::Child => c.child("h").is_err(),
                CgroupOp::Enable => c.enable_controllers(&["cpu"]).is_err(),
                CgroupOp::Limit => c.limit(&LIMITS).is_err(),
                CgroupOp::Children => c.children().is_err(),
                CgroupOp::Populated => c.populated().is_err(),
                CgroupOp::Signal => c.signal_subtree(Signal::Kill).is_err(),
                CgroupOp::Kill => c.kill().is_err(),
                CgroupOp::Adopt => c.adopt(7).is_err(),
                CgroupOp::RemoveSubtree => c.remove_subtree().is_err(),
                CgroupOp::SwapMax => unreachable!("not recorded"),
            };
            assert!(failed, "{op:?}");
            assert_eq!(c.calls().len(), 1, "{op:?}");
        }
        let c = RecordingCgroup::new("/c");
        assert_eq!(c.swap_max().unwrap(), "0");
        c.set_swap_max("max");
        assert_eq!(c.swap_max().unwrap(), "max");
        c.fail(CgroupOp::SwapMax);
        assert!(c.swap_max().is_err());
        assert_eq!(c.calls(), []);
    }

    #[test]
    fn the_recording_cgroup_empties_a_set_number_of_reads_after_the_kill() {
        let c = RecordingCgroup::new("/c");
        c.set_populated(true);
        c.set_populated_after_kill(2);
        for _ in 0..3 {
            assert!(c.populated().unwrap(), "only a kill starts the count");
        }
        c.kill().unwrap();
        let reads: Vec<bool> = (0..4).map(|_| c.populated().unwrap()).collect();
        assert_eq!(reads, [true, true, false, false]);
    }
}
