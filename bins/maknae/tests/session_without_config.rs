#![allow(clippy::disallowed_methods)]
use std::io::Read;
use std::os::fd::OwnedFd;
use std::process::{Command, Output, Stdio};

const DIR: &str = "/nonexistent/maknae-887-session";
const HINT: &str = "maknae: no session was opened; maknae --help lists the other commands";

fn maknae(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_maknae"));
    command
        .args(args)
        .env("MAKNAE_CONFIG_DIR", DIR)
        .stderr(Stdio::piped());
    command
}

/// `args` run with stdin and stdout on a pseudo-terminal.
fn on_a_terminal(args: &[&str]) -> Output {
    let pty = nix::pty::openpty(None, None).unwrap();
    let slave = |fd: &OwnedFd| Stdio::from(fd.try_clone().unwrap());
    let child = maknae(args)
        .stdin(slave(&pty.slave))
        .stdout(slave(&pty.slave))
        .spawn()
        .unwrap();
    drop(pty.slave);
    let mut master = std::fs::File::from(pty.master);
    let drain = std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = master.read_to_end(&mut sink);
    });
    let out = child.wait_with_output().unwrap();
    drop(drain);
    out
}

fn lines(out: &Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn plain_maknae_on_a_terminal_that_cannot_open_a_session_says_why_and_where_to_look() {
    let out = on_a_terminal(&[]);
    assert_eq!(out.status.code(), Some(1));
    let err = lines(&out);
    assert_eq!(err.len(), 2, "{err:?}");
    assert!(
        err[0].starts_with("maknae: ") && err[0].contains(DIR),
        "{err:?}"
    );
    assert_eq!(err[1], HINT);
}

#[test]
fn plain_maknae_off_a_terminal_prints_the_help_and_exits_2() {
    let out = maknae(&[]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = lines(&out);
    assert!(
        err.iter().any(|line| line.starts_with("Usage: maknae")),
        "{err:?}"
    );
    assert!(!err.iter().any(|line| line == HINT), "{err:?}");
    assert!(out.stdout.is_empty());
}

#[test]
fn an_agent_session_that_cannot_open_says_why_and_exits_1_on_a_terminal_and_off_it() {
    let off = maknae(&["agent", "hobi"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    for out in [on_a_terminal(&["agent", "hobi"]), off] {
        assert_eq!(out.status.code(), Some(1));
        let err = lines(&out);
        assert_eq!(err.len(), 1, "{err:?}");
        assert!(
            err[0].starts_with("maknae: ") && err[0].contains(DIR),
            "{err:?}"
        );
    }
}
