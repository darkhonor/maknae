#![cfg(target_os = "linux")]

use rustix::process::{dumpable_behavior, set_dumpable_behavior, DumpableBehavior};

#[test]
fn the_helper_is_not_dumpable() {
    set_dumpable_behavior(DumpableBehavior::Dumpable).unwrap();
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::Dumpable);
    let refused = maknae_launch::start::run().unwrap_err().to_string();
    assert!(!refused.contains("core dumps"), "{refused}");
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}
