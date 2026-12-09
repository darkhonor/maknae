#![cfg(target_os = "linux")]

use rustix::process::{dumpable_behavior, DumpableBehavior};

#[test]
fn deny_core_dumps_leaves_the_page_size_readable() {
    maknae_io::deny_core_dumps().unwrap();
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
    maknae_io::RamLocks::process();
    assert!(rustix::param::page_size().is_power_of_two());
}
