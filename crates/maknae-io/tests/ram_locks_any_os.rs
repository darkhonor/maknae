use maknae_io::RamLocks;
use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

#[test]
fn the_process_locks_lock_and_release_and_the_memlock_limit_refuses() {
    let locks = RamLocks::process();
    let buf = vec![3u8; 16 * 4096];
    drop(locks.lock(&buf).unwrap());
    if rustix::process::geteuid().is_root() {
        return;
    }
    let hard = getrlimit(Resource::Memlock).maximum;
    setrlimit(
        Resource::Memlock,
        Rlimit {
            current: Some(0),
            maximum: hard,
        },
    )
    .unwrap();
    let other = vec![4u8; 16 * 4096];
    assert!(locks.lock(&other).is_err());
}
