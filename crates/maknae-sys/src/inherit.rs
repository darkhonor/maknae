use std::fs::File;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileTypeExt;
use std::sync::atomic::{AtomicBool, Ordering};

static TAKEN: AtomicBool = AtomicBool::new(false);

/// Descriptor 3, which this process's parent passed open, when it is a FIFO, with close-on-exec
/// set before it is returned. Closed, not a FIFO, or asked for a second time: an error.
#[allow(unsafe_code)]
pub fn inherited_fifo() -> io::Result<File> {
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "it was already taken",
        ));
    }
    // SAFETY: F_GETFD takes a descriptor number and touches no memory.
    if unsafe { libc::fcntl(3, libc::F_GETFD) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl found descriptor 3 open, the parent passed it to this process to own, and
    // TAKEN makes this the only claim on it in the process.
    let fifo = unsafe { File::from_raw_fd(3) };
    if !fifo.metadata()?.file_type().is_fifo() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "it is not a FIFO",
        ));
    }
    close_on_exec(&fifo)?;
    Ok(fifo)
}

#[allow(unsafe_code)]
fn close_on_exec(fifo: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: F_SETFD takes a descriptor and an integer and touches no memory; `fifo` is
    // borrowed for the call, so the descriptor stays open.
    match unsafe { libc::fcntl(fifo.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    const CASE: &str = "MAKNAE_SYS_INHERIT_CASE";
    const ANSWER: &str = "sentinel-881-answer:";
    const TEST: &str =
        "inherit::tests::descriptor_3_that_is_a_file_or_closed_is_refused_and_a_fifo_comes_back_close_on_exec";

    #[allow(unsafe_code)]
    fn answered() -> String {
        let fifo = match inherited_fifo() {
            Err(e) => return format!("refused: {e}"),
            Ok(fifo) => fifo,
        };
        // SAFETY: F_GETFD takes a descriptor number and touches no memory.
        let flags = unsafe { libc::fcntl(fifo.as_raw_fd(), libc::F_GETFD) };
        let again = inherited_fifo().map(drop).map_err(|e| e.kind());
        let at = fifo.as_raw_fd();
        let mut sh = Command::new("/bin/sh");
        sh.args(["-c", "printf sentinel-881-grandchild >&3"]);
        crate::pass_as_descriptor_3(&mut sh, OwnedFd::from(fifo));
        let ran = sh.status().map(|s| s.success()).map_err(|e| e.kind());
        format!(
            "at {at}, close-on-exec {}, again {again:?}, passed on {ran:?}",
            flags & libc::FD_CLOEXEC != 0
        )
    }

    #[allow(unsafe_code)]
    fn child(case: &str, at_3: Option<OwnedFd>) -> String {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CASE, case);
        match at_3 {
            Some(fd) => crate::pass_as_descriptor_3(&mut cmd, fd),
            None => {
                let close_3 = || {
                    // SAFETY: close takes a descriptor number and touches no memory; the forked
                    // child owns its descriptors and runs no other code before it execs.
                    unsafe { libc::close(3) };
                    Ok(())
                };
                // SAFETY: `close_3` makes one close call, which is async-signal-safe.
                unsafe { cmd.pre_exec(close_3) };
            }
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{case}: {out:?}");
        stdout
            .lines()
            .find_map(|l| l.split_once(ANSWER).map(|(_, a)| a.to_owned()))
            .unwrap_or_else(|| panic!("{case} gave no answer:\n{stdout}"))
    }

    fn unlinked_file() -> File {
        let path = std::env::temp_dir().join(format!("maknae-sys-inherit-{}", std::process::id()));
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }

    #[test]
    fn descriptor_3_that_is_a_file_or_closed_is_refused_and_a_fifo_comes_back_close_on_exec() {
        if std::env::var_os(CASE).is_some() {
            let mut out = std::io::stdout().lock();
            writeln!(out, "{ANSWER}{}", answered()).unwrap();
            return;
        }
        let (mut ours, theirs) = std::io::pipe().unwrap();
        assert_eq!(
            child("fifo", Some(OwnedFd::from(theirs))),
            "at 3, close-on-exec true, again Err(AlreadyExists), passed on Ok(true)"
        );
        let mut got = String::new();
        ours.read_to_string(&mut got).unwrap();
        assert_eq!(got, "sentinel-881-grandchild");
        assert_eq!(
            child("file", Some(OwnedFd::from(unlinked_file()))),
            "refused: it is not a FIFO"
        );
        assert_eq!(
            child("closed", None),
            format!("refused: {}", io::Error::from_raw_os_error(libc::EBADF))
        );
    }
}
