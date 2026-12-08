#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use std::os::unix::fs::MetadataExt;

use maknae_sys::{lock_bytes, unlock_range};
use nix::sys::resource::{setrlimit, Resource};

fn vm_lck_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmLck:"))
        .map(|v| v.trim().trim_end_matches("kB").trim().parse().unwrap())
        .unwrap()
}

#[test]
fn locking_pins_pages_unlocking_releases_them_and_the_limit_refuses() {
    let buf = vec![5u8; 16 * 4096];
    let before = vm_lck_kb();
    lock_bytes(&buf).unwrap();
    assert!(vm_lck_kb() >= before + 48, "{before} -> {}", vm_lck_kb());
    unlock_range(buf.as_ptr() as usize, buf.len()).unwrap();
    assert_eq!(vm_lck_kb(), before);

    let root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
    if !root {
        setrlimit(Resource::RLIMIT_MEMLOCK, 0, 0).unwrap();
        let e = lock_bytes(&buf).unwrap_err();
        assert!(
            matches!(e.raw_os_error(), Some(libc::ENOMEM | libc::EPERM)),
            "{e}"
        );
    }
}
