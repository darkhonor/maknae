#![allow(dead_code, clippy::disallowed_methods)]

use std::io::Write;
use std::process::Command;

const CHILD: &str = "MAKNAE_SYS_TEST_CHILD";
const ANSWER: &str = "sentinel-811-answer:";

/// Whether Landlock at `min_abi` or later is here. A host whose `/sys/kernel/security/lsm` does
/// not list `landlock`, or whose ABI is older, prints why `test` is skipped and answers `false`.
pub fn landlock_or_skip(test: &str, min_abi: u32) -> bool {
    let listed = std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|l| l.trim().split(',').any(|m| m == "landlock"))
        .unwrap_or(false);
    if !listed {
        eprintln!("skipping {test}: /sys/kernel/security/lsm does not list landlock");
        return false;
    }
    let abi = maknae_sys::confine::landlock_abi().unwrap();
    assert!(abi >= 1, "landlock is listed but its ABI is {abi}");
    if abi < min_abi {
        eprintln!("skipping {test}: Landlock ABI {abi} is older than {min_abi}");
        return false;
    }
    true
}

/// Runs `body` in a re-executed copy of this test binary, so a restriction it applies never
/// reaches the harness, and returns what `body` answered.
pub fn in_child(test: &str, env: &[(&str, &str)], body: impl FnOnce() -> String) -> String {
    if std::env::var(CHILD).as_deref() == Ok(test) {
        let answer = body();
        let mut out = std::io::stdout().lock();
        writeln!(out, "{ANSWER}{answer}").unwrap();
        out.flush().unwrap();
        std::process::exit(0);
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, test)
        .envs(env.iter().copied())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{test} child: {}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
        .lines()
        .find_map(|l| l.split_once(ANSWER).map(|(_, a)| a))
        .unwrap_or_else(|| panic!("{test} child gave no answer:\n{stdout}"))
        .to_owned()
}

pub fn errno(r: std::io::Result<impl Sized>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(-1)),
    }
}
