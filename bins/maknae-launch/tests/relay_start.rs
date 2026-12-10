//! A process of its own: `start` makes the process non-dumpable.
use maknae_launch::relay::{start, CGROUP, LISTEN, UPSTREAM};
use std::io;

#[test]
fn the_subcommand_parses_its_arguments_before_joining_the_cgroup() {
    let mut joined = false;
    let bad = start(["--listen".to_owned()], |_| {
        joined = true;
        Ok(())
    });
    assert_eq!(bad, Err("--listen needs a value".to_owned()));
    assert!(!joined);
    let args = [
        LISTEN,
        "127.0.0.1:9",
        UPSTREAM,
        "127.0.0.1:9",
        CGROUP,
        "/maknae-808/relay",
    ]
    .map(String::from);
    let refused = start(args, |at| {
        assert_eq!(at, "/maknae-808/relay");
        Err(io::ErrorKind::PermissionDenied.into())
    });
    assert!(refused
        .unwrap_err()
        .starts_with("cannot join /maknae-808/relay"));
}
