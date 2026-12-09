#![cfg(target_os = "linux")]

use std::path::Path;

use maknae_io::{
    active_swaps, is_tmpfs, open_anchor, read_kernel_attribute, AnchorRequired, RamLocks,
    StrategyPref, TargetRequired,
};

fn vm_lck_kb() -> u64 {
    let raw = read_kernel_attribute(
        Path::new("/proc/self/status"),
        TargetRequired::OS_DAC_REGULAR,
        1 << 16,
    )
    .unwrap();
    String::from_utf8_lossy(&raw)
        .lines()
        .find_map(|l| l.strip_prefix("VmLck:"))
        .map(|v| v.trim().trim_end_matches("kB").trim().parse().unwrap())
        .unwrap()
}

#[test]
fn is_tmpfs_is_true_on_dev_shm() {
    let a = open_anchor(
        Path::new("/dev/shm"),
        AnchorRequired::OS_DAC,
        StrategyPref::ForcePortable,
    )
    .unwrap();
    assert!(is_tmpfs(&a).unwrap());
}

#[test]
fn is_tmpfs_is_false_on_the_build_directory() {
    let a = open_anchor(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        AnchorRequired::OS_DAC,
        StrategyPref::ForcePortable,
    )
    .unwrap();
    assert!(!is_tmpfs(&a).unwrap());
}

#[test]
fn active_swaps_reads_this_hosts_swap() {
    for d in active_swaps().unwrap() {
        assert!(!d.name.is_empty());
    }
}

#[test]
fn locking_raises_vmlck() {
    let before = vm_lck_kb();
    let locks = RamLocks::process();
    let buf = vec![3u8; 16 * 4096];
    let lock = locks.lock(&buf).unwrap();
    assert!(vm_lck_kb() >= before + 48, "{} -> {}", before, vm_lck_kb());
    drop(lock);
    assert_eq!(vm_lck_kb(), before);
}
