use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// The child `cmd` spawns writes `0` to `procs`, a cgroup's `cgroup.procs` held open for
/// writing, between fork and exec, so the program `cmd` names starts in that cgroup. A write the
/// kernel refuses fails the spawn, and the program never runs.
#[allow(unsafe_code)]
pub fn join_cgroup_before_exec(cmd: &mut Command, procs: OwnedFd) {
    let join = hook(File::from(procs));
    // SAFETY: `pre_exec` requires its closure to be safe to run in the forked child before exec,
    // which means async-signal-safe. `join` writes one byte to a descriptor it owns and builds its
    // error from the errno or a constant; it takes no lock and allocates nothing.
    unsafe { cmd.pre_exec(join) };
}

fn hook(procs: File) -> impl FnMut() -> io::Result<()> + Send + Sync + 'static {
    move || join(&procs)
}

fn join(mut procs: &File) -> io::Result<()> {
    procs.write_all(b"0")
}

/// The child `cmd` spawns has `fd` at descriptor 3, open across its exec, before it runs the
/// program `cmd` names. A duplication the kernel refuses fails the spawn.
#[allow(unsafe_code)]
pub fn pass_as_descriptor_3(cmd: &mut Command, fd: OwnedFd) {
    let pass = onto_3(fd);
    // SAFETY: `pre_exec` requires its closure to be safe to run in the forked child before exec,
    // which means async-signal-safe. `pass` makes one `dup2` or one `fcntl` call on a descriptor
    // it owns and builds its error from the errno; it takes no lock and allocates nothing.
    unsafe { cmd.pre_exec(pass) };
}

fn onto_3(fd: OwnedFd) -> impl FnMut() -> io::Result<()> + Send + Sync + 'static {
    move || match fd.as_raw_fd() {
        3 => inheritable(fd.as_fd()),
        _ => dup_onto_3(fd.as_fd()),
    }
}

#[allow(unsafe_code)]
fn dup_onto_3(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: dup2 takes two descriptor numbers and touches no memory. It replaces the forked
    // child's descriptor 3, which after this hook only a later `pre_exec` hook or std's exec-error
    // channel could use; ADR-0027 decision 13 says when either can.
    match unsafe { libc::dup2(fd.as_raw_fd(), 3) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

#[allow(unsafe_code)]
fn inheritable(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: F_SETFD takes a descriptor and an integer and touches no memory; the descriptor
    // is borrowed for the call.
    match unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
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
    fn a_join_writes_0_once_and_refuses_what_the_kernel_refuses() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        hook(File::from(OwnedFd::from(theirs)))().unwrap();
        let mut got = [0u8; 2];
        assert_eq!(ours.read(&mut got).unwrap(), 1);
        assert_eq!(&got[..1], b"0");
        let refused = join(&File::open("/dev/null").unwrap()).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EBADF), "{refused}");
        let full = join(&File::options().write(true).open("/dev/full").unwrap()).unwrap_err();
        assert_eq!(full.raw_os_error(), Some(libc::ENOSPC), "{full}");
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

    #[test]
    fn the_child_has_the_passed_descriptor_at_3_and_it_survives_exec() {
        let (mut ours, theirs) = std::io::pipe().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf sentinel-881-x >&3"]);
        pass_as_descriptor_3(&mut cmd, OwnedFd::from(theirs));
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        drop(cmd);
        let mut got = String::new();
        ours.read_to_string(&mut got).unwrap();
        assert_eq!(got, "sentinel-881-x");
    }

    #[test]
    #[allow(unsafe_code)]
    fn a_duplication_the_kernel_refuses_fails_the_spawn_and_the_program_never_runs() {
        use nix::sys::resource::{setrlimit, Resource};
        let dir = std::env::temp_dir().join(format!("maknae-sys-pass-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("ran");
        let (_ours, theirs) = std::io::pipe().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &format!("touch {}", marker.display())]);
        let three = || setrlimit(Resource::RLIMIT_NOFILE, 3, 3).map_err(io::Error::from);
        // SAFETY: setrlimit is async-signal-safe and touches no memory of this process.
        unsafe { cmd.pre_exec(three) };
        pass_as_descriptor_3(&mut cmd, OwnedFd::from(theirs));
        let err = cmd.status().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF), "{err}");
        assert!(!marker.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
