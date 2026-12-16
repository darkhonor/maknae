use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// The child `cmd` spawns writes `0` to `procs`, a cgroup's `cgroup.procs` held open for
/// writing, between fork and exec, so the program `cmd` names starts in that cgroup. A write the
/// kernel refuses fails the spawn, and the program never runs.
#[allow(unsafe_code)]
pub fn join_cgroup_before_exec(cmd: &mut Command, procs: OwnedFd) {
    let procs = File::from(procs);
    let join = move || match (&procs).write(b"0")? {
        1 => Ok(()),
        _ => Err(io::Error::from(io::ErrorKind::WriteZero)),
    };
    // SAFETY: `pre_exec` requires its closure to be safe to run in the forked child before exec,
    // which means async-signal-safe. `join` makes one write(2) on a descriptor it owns and builds
    // its error from the errno or an `ErrorKind`; it takes no lock and allocates nothing.
    unsafe { cmd.pre_exec(join) };
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[test]
    fn the_child_writes_0_before_it_runs_the_program() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"]);
        join_cgroup_before_exec(&mut cmd, OwnedFd::from(theirs));
        assert!(cmd.status().unwrap().success());
        drop(cmd);
        let mut got = String::new();
        ours.read_to_string(&mut got).unwrap();
        assert_eq!(got, "0");
    }

    #[test]
    fn a_refused_write_fails_the_spawn_and_the_program_never_runs() {
        let dir = std::env::temp_dir().join(format!("maknae-sys-spawn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("ran");
        let read_only = File::open("/dev/null").unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &format!("touch {}", marker.display())]);
        join_cgroup_before_exec(&mut cmd, OwnedFd::from(read_only));
        let err = cmd.status().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF), "{err}");
        assert!(!marker.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
