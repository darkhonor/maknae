//! A12 on a Linux host, as root: the runner places a relay it starts in the launch's cgroup, as
//! the caller's uid, before the relay serves a byte.
#![cfg(target_os = "linux")]

use maknae_io::cgroup::{CgroupOps, Cgroupfs};
use maknae_io::placement::Owner;
use maknae_io::program::Program;
use maknae_launch::podman::exec::HostExec;
use maknae_tool_run::run::{relay_spec, spawn_placed};
use std::ffi::OsString;
use std::os::fd::OwnedFd;

const NOBODY: u32 = 65534;

fn proc_file(pid: u32, name: &str) -> String {
    let path = format!("/proc/{pid}/{name}");
    String::from_utf8(
        maknae_io::read_kernel_attribute(
            std::path::Path::new(&path),
            maknae_io::TargetRequired::OS_DAC_REGULAR,
            1 << 16,
        )
        .unwrap()
        .to_vec(),
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "needs root and cgroup v2 (.58)"]
async fn a_relay_runs_in_the_launchs_cgroup_as_the_callers_uid() {
    assert_eq!(maknae_io::effective_uid(), 0, "run this as root");
    let own = Cgroupfs::own().unwrap();
    let leaf = Removed(
        own.child(&format!("sentinel-845-relay-{}", std::process::id()))
            .unwrap(),
    );
    let mut spec = relay_spec(
        Owner {
            uid: NOBODY,
            gid: NOBODY,
        },
        "127.0.0.1:9".parse().unwrap(),
        None,
    );
    assert_eq!(spec.program, Program::Setpriv);
    let at = spec.args.iter().position(|a| a == "--").unwrap();
    spec.args.truncate(at + 1);
    spec.args
        .extend(["/usr/bin/sleep", "30"].map(OsString::from));
    let stdin = OwnedFd::from(std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let mut relay = spawn_placed(&HostExec, spec, stdin, &*leaf.0).unwrap();
    let pid = relay.pid().unwrap();
    let cgroup = proc_file(pid, "cgroup");
    assert_eq!(
        cgroup.trim_end(),
        format!("0::/{}", leaf.relative().trim_start_matches('/'))
    );
    let status = proc_file(pid, "status");
    let uids = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    assert_eq!(
        uids.split_whitespace().skip(1).collect::<Vec<_>>(),
        ["65534"; 4]
    );
    let groups = status.lines().find(|l| l.starts_with("Groups:")).unwrap();
    assert_eq!(groups.trim_end(), "Groups:");
    relay.kill().unwrap();
}

/// Kills what is left in the leaf and removes it, pass or fail.
struct Removed(Box<dyn CgroupOps>);

impl std::ops::Deref for Removed {
    type Target = dyn CgroupOps;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl Drop for Removed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let began = std::time::Instant::now();
        while self.0.populated().unwrap_or(false) && began.elapsed().as_secs() < 10 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = self.0.remove_subtree();
    }
}
