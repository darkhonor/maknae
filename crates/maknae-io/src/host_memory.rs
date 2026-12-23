//! Host facts the launch helper checks before it holds a credential: whether its runtime directory
//! is on tmpfs, what its swap is made of, who it runs as, and which pages are pinned in RAM (#806).

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{active_swaps, is_tmpfs};

const MAX_DM_DEPTH: usize = 8;
const ENCRYPTING: [&str; 6] = [
    "CRYPT-LUKS1-",
    "CRYPT-LUKS2-",
    "CRYPT-PLAIN-",
    "CRYPT-TCRYPT-",
    "CRYPT-BITLK-",
    "CRYPT-LOOPAES-",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapKind {
    Zram,
    Encrypted,
    Unencrypted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapDevice {
    pub name: String,
    pub kind: SwapKind,
}

pub trait BlockInfo {
    fn uuid(&self, dm: &str) -> Option<String>;
    fn slaves(&self, dm: &str) -> Vec<String>;
    /// The zram device's writeback device, `none` when it has none; `None` when unreadable.
    fn zram_backing(&self, zram: &str) -> Option<String>;
}

pub fn classify_swaps(proc_swaps: &str, dm: &dyn BlockInfo) -> Vec<SwapDevice> {
    proc_swaps
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let name = cols.next()?;
            Some(SwapDevice {
                name: name.to_owned(),
                kind: classify(name, cols.next(), dm),
            })
        })
        .collect()
}

fn classify(name: &str, kind: Option<&str>, dm: &dyn BlockInfo) -> SwapKind {
    if kind != Some("partition") {
        return SwapKind::Unencrypted;
    }
    let base = name.rsplit('/').next().unwrap_or(name);
    if base.starts_with("zram") {
        if dm.zram_backing(base).as_deref() == Some("none") {
            SwapKind::Zram
        } else {
            SwapKind::Unencrypted
        }
    } else if encrypted(base, dm, MAX_DM_DEPTH, &mut Vec::new()) {
        SwapKind::Encrypted
    } else {
        SwapKind::Unencrypted
    }
}

fn encrypted(dev: &str, dm: &dyn BlockInfo, remaining: usize, path: &mut Vec<String>) -> bool {
    let Some(below) = remaining.checked_sub(1) else {
        return false;
    };
    if !dev.starts_with("dm-") || path.iter().any(|p| p == dev) {
        return false;
    }
    if dm
        .uuid(dev)
        .is_some_and(|u| ENCRYPTING.iter().any(|p| u.starts_with(p)))
    {
        return true;
    }
    let slaves = dm.slaves(dev);
    if slaves.is_empty() {
        return false;
    }
    path.push(dev.to_owned());
    let all = slaves.iter().all(|s| encrypted(s, dm, below, path));
    path.pop();
    all
}

pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The bytes this process may pin in RAM, `None` when unlimited.
pub fn memlock_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Memlock).current
}

trait Backend: Send + Sync {
    fn lock(&self, bytes: &[u8]) -> io::Result<()>;
    fn unlock(&self, addr: usize, len: usize);
    fn wiped(&self) {}
}

struct Sys;

impl Backend for Sys {
    fn lock(&self, bytes: &[u8]) -> io::Result<()> {
        maknae_sys::lock_bytes(bytes)
    }

    fn unlock(&self, addr: usize, len: usize) {
        unmapped_is_expected(maknae_sys::unlock_range(addr, len));
    }
}

fn unmapped_is_expected(released: io::Result<()>) {
    if let Err(e) = released {
        debug_assert_eq!(
            e.raw_os_error(),
            Some(rustix::io::Errno::NOMEM.raw_os_error()),
            "munlock: {e}"
        );
    }
}

struct Inner {
    page: usize,
    pages: Mutex<BTreeMap<usize, usize>>,
    backend: Box<dyn Backend>,
}

/// A process-wide count of the pages this process pinned. `mlock` does not nest and two buffers
/// can share a page, so a page is released only when its last holder drops.
#[derive(Clone)]
pub struct RamLocks(Arc<Inner>);

pub struct RamLock {
    inner: Arc<Inner>,
    first: usize,
    end: usize,
}

impl RamLocks {
    pub fn process() -> &'static RamLocks {
        static PROCESS: OnceLock<RamLocks> = OnceLock::new();
        PROCESS.get_or_init(Self::new)
    }

    fn new() -> Self {
        Self(Arc::new(Inner {
            page: rustix::param::page_size(),
            pages: Mutex::default(),
            backend: Box::new(Sys),
        }))
    }

    pub fn lock(&self, bytes: &[u8]) -> io::Result<RamLock> {
        let inner = &self.0;
        if bytes.is_empty() {
            return Ok(RamLock {
                inner: Arc::clone(inner),
                first: 0,
                end: 0,
            });
        }
        let start = bytes.as_ptr() as usize;
        let first = start / inner.page;
        let end = (start + bytes.len() - 1) / inner.page + 1;
        let mut pages = inner.pages.lock().unwrap_or_else(PoisonError::into_inner);
        inner.backend.lock(bytes)?;
        for page in first..end {
            *pages.entry(page).or_insert(0) += 1;
        }
        Ok(RamLock {
            inner: Arc::clone(inner),
            first,
            end,
        })
    }

    pub(crate) fn wiped(&self) {
        self.0.backend.wiped();
    }

    /// The most bytes `launches` launches pin at once: each holds every credential value at its
    /// largest, and a value spans one page more than its length rounds up to.
    pub fn pinned_bound(&self, launches: u32) -> u64 {
        let page = self.0.page as u64;
        let value = (crate::MAX_SECRET_BYTES as u64).div_ceil(page) * page + page;
        let values = crate::credential::MAX_CREDENTIALS as u64 + 2;
        u64::from(launches) * values * value
    }
}

impl Drop for RamLock {
    fn drop(&mut self) {
        let inner = &self.inner;
        let mut pages = inner.pages.lock().unwrap_or_else(PoisonError::into_inner);
        for page in self.first..self.end {
            let Some(count) = pages.get_mut(&page) else {
                continue;
            };
            *count -= 1;
            if *count == 0 {
                pages.remove(&page);
                inner.backend.unlock(page * inner.page, inner.page);
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
mod fake {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum LockEvent {
        Lock(usize),
        Unlock(usize),
        Wipe,
    }

    pub type Trace = Arc<Mutex<Vec<LockEvent>>>;

    struct Fake {
        trace: Trace,
        fail_from: Option<usize>,
        calls: Mutex<usize>,
    }

    impl Backend for Fake {
        fn lock(&self, bytes: &[u8]) -> io::Result<()> {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            if self.fail_from.is_some_and(|n| *calls > n) {
                return Err(io::Error::from_raw_os_error(12));
            }
            let addr = bytes.as_ptr() as usize;
            self.trace.lock().unwrap().push(LockEvent::Lock(addr));
            Ok(())
        }

        fn unlock(&self, addr: usize, _len: usize) {
            self.trace.lock().unwrap().push(LockEvent::Unlock(addr));
        }

        fn wiped(&self) {
            self.trace.lock().unwrap().push(LockEvent::Wipe);
        }
    }

    impl RamLocks {
        pub fn traced(fail_from: Option<usize>) -> (Self, Trace) {
            let trace = Trace::default();
            let page = rustix::param::page_size();
            let locks = Self(Arc::new(Inner {
                page,
                pages: Mutex::default(),
                backend: Box::new(Fake {
                    trace: Arc::clone(&trace),
                    fail_from,
                    calls: Mutex::new(0),
                }),
            }));
            (locks, trace)
        }

        pub fn page_size(&self) -> usize {
            self.0.page
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::LockEvent;
#[cfg(feature = "test-support")]
pub use fake::Trace;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn the_pinned_bound_holds_every_value_of_every_launch_page_aligned() {
        let (locks, _) = RamLocks::traced(None);
        let page = locks.page_size() as u64;
        let value = 65_536u64.div_ceil(page) * page + page;
        assert_eq!(locks.pinned_bound(0), 0);
        assert_eq!(locks.pinned_bound(1), 18 * value);
        assert_eq!(locks.pinned_bound(32), 32 * 18 * value);
        assert!(
            locks.pinned_bound(32) <= 80 << 20,
            "maknaed.service's LimitMEMLOCK"
        );
    }

    #[test]
    fn the_memlock_limit_is_the_processs_soft_limit() {
        let soft = rustix::process::getrlimit(rustix::process::Resource::Memlock).current;
        assert_eq!(memlock_limit(), soft);
    }

    #[derive(Default)]
    struct Dm {
        uuid: HashMap<&'static str, &'static str>,
        slaves: HashMap<&'static str, Vec<&'static str>>,
        backing: HashMap<&'static str, Option<&'static str>>,
    }

    impl BlockInfo for Dm {
        fn zram_backing(&self, zram: &str) -> Option<String> {
            self.backing.get(zram).copied().flatten().map(str::to_owned)
        }

        fn uuid(&self, dm: &str) -> Option<String> {
            self.uuid.get(dm).map(|s| (*s).to_owned())
        }

        fn slaves(&self, dm: &str) -> Vec<String> {
            self.slaves
                .get(dm)
                .map(|v| v.iter().map(|s| (*s).to_owned()).collect())
                .unwrap_or_default()
        }
    }

    pub(super) const HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

    fn kinds(body: &str, dm: &Dm) -> Vec<(String, SwapKind)> {
        classify_swaps(&format!("{HEADER}{body}"), dm)
            .into_iter()
            .map(|d| (d.name, d.kind))
            .collect()
    }

    #[test]
    fn the_header_line_is_not_a_device() {
        assert!(classify_swaps(HEADER, &Dm::default()).is_empty());
        assert!(classify_swaps("", &Dm::default()).is_empty());
    }

    #[test]
    fn zram_with_no_writeback_device_is_encrypted() {
        let mut dm = Dm::default();
        dm.backing.insert("zram0", Some("none"));
        let got = kinds("/dev/zram0\tpartition\t8192\t0\t100\n", &dm);
        assert_eq!(got, [("/dev/zram0".to_owned(), SwapKind::Zram)]);
    }

    #[test]
    fn zram_with_a_writeback_device_is_unencrypted() {
        let mut dm = Dm::default();
        dm.backing.insert("zram0", Some("/dev/sdb1"));
        let got = kinds("/dev/zram0\tpartition\t8192\t0\t100\n", &dm);
        assert_eq!(got, [("/dev/zram0".to_owned(), SwapKind::Unencrypted)]);
    }

    #[test]
    fn zram_whose_writeback_cannot_be_read_is_unencrypted() {
        let mut dm = Dm::default();
        dm.backing.insert("zram0", None);
        let got = kinds("/dev/zram0\tpartition\t8192\t0\t100\n", &dm);
        assert_eq!(got, [("/dev/zram0".to_owned(), SwapKind::Unencrypted)]);
    }

    #[test]
    fn a_dm_device_with_a_crypt_uuid_is_encrypted() {
        let mut dm = Dm::default();
        dm.uuid.insert("dm-0", "CRYPT-LUKS2-abc-swap");
        let got = kinds("/dev/dm-0\tpartition\t8192\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-0".to_owned(), SwapKind::Encrypted)]);
    }

    #[test]
    fn lvm_on_luks_is_encrypted() {
        let mut dm = Dm::default();
        dm.uuid.insert("dm-2", "LVM-x");
        dm.slaves.insert("dm-2", vec!["dm-0"]);
        dm.uuid.insert("dm-0", "CRYPT-LUKS2-y");
        let got = kinds("/dev/dm-2\tpartition\t8192\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-2".to_owned(), SwapKind::Encrypted)]);
    }

    #[test]
    fn a_volume_group_with_one_plain_leg_is_unencrypted() {
        let mut dm = Dm::default();
        dm.uuid.insert("dm-2", "LVM-x");
        dm.slaves.insert("dm-2", vec!["dm-0", "sdb2"]);
        dm.uuid.insert("dm-0", "CRYPT-LUKS2-y");
        let got = kinds("/dev/dm-2\tpartition\t8192\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-2".to_owned(), SwapKind::Unencrypted)]);
    }

    #[test]
    fn a_slave_cycle_is_unencrypted() {
        let mut dm = Dm::default();
        dm.uuid.insert("dm-0", "LVM-a");
        dm.uuid.insert("dm-1", "LVM-b");
        dm.slaves.insert("dm-0", vec!["dm-1"]);
        dm.slaves.insert("dm-1", vec!["dm-0"]);
        let got = kinds("/dev/dm-0\tpartition\t8192\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-0".to_owned(), SwapKind::Unencrypted)]);
    }

    #[test]
    fn a_chain_deeper_than_the_bound_is_unencrypted() {
        let names: Vec<&'static str> = vec![
            "dm-0", "dm-1", "dm-2", "dm-3", "dm-4", "dm-5", "dm-6", "dm-7", "dm-8", "dm-9", "dm-10",
        ];
        let mut dm = Dm::default();
        for w in names.windows(2) {
            dm.uuid.insert(w[0], "LVM-x");
            dm.slaves.insert(w[0], vec![w[1]]);
        }
        dm.uuid.insert("dm-10", "LVM-x");
        dm.uuid.insert("dm-8", "CRYPT-LUKS2-z");
        let got = kinds("/dev/dm-0\tpartition\t8192\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-0".to_owned(), SwapKind::Unencrypted)]);

        let mut near = Dm::default();
        for w in names[..8].windows(2) {
            near.uuid.insert(w[0], "LVM-x");
            near.slaves.insert(w[0], vec![w[1]]);
        }
        near.uuid.insert("dm-7", "CRYPT-LUKS2-z");
        let got = kinds("/dev/dm-0\tpartition\t8192\t0\t-2\n", &near);
        assert_eq!(got, [("/dev/dm-0".to_owned(), SwapKind::Encrypted)]);
    }

    #[test]
    fn a_dm_device_with_no_crypt_in_its_chain_is_unencrypted() {
        let mut dm = Dm::default();
        dm.uuid.insert("dm-1", "LVM-x");
        dm.slaves.insert("dm-1", vec!["sda2"]);
        let got = kinds("/dev/dm-1\tpartition\t8192\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-1".to_owned(), SwapKind::Unencrypted)]);

        let bare = kinds("/dev/dm-5\tpartition\t8192\t0\t-2\n", &Dm::default());
        assert_eq!(bare, [("/dev/dm-5".to_owned(), SwapKind::Unencrypted)]);
    }

    #[test]
    fn a_swap_file_and_a_plain_partition_are_unencrypted() {
        let got = kinds(
            "/swapfile\tfile\t8192\t0\t-2\n/dev/sda3\tpartition\t8192\t0\t-3\n",
            &Dm::default(),
        );
        assert_eq!(
            got,
            [
                ("/swapfile".to_owned(), SwapKind::Unencrypted),
                ("/dev/sda3".to_owned(), SwapKind::Unencrypted)
            ]
        );
    }

    #[test]
    fn a_non_dm_name_never_asks_the_dm_tables() {
        let mut dm = Dm::default();
        dm.uuid.insert("sda3", "CRYPT-LUKS2-fake");
        let got = kinds("/dev/sda3\tpartition\t8192\t0\t-3\n", &dm);
        assert_eq!(got, [("/dev/sda3".to_owned(), SwapKind::Unencrypted)]);
    }

    #[test]
    fn a_blank_or_malformed_line_is_skipped() {
        let mut dm = Dm::default();
        dm.backing.insert("zram1", Some("none"));
        let got = kinds("\n   \n/dev/zram1\tpartition\t1\t0\t1\n", &dm);
        assert_eq!(got, [("/dev/zram1".to_owned(), SwapKind::Zram)]);
    }

    #[test]
    fn effective_uid_is_the_process_euid() {
        assert_eq!(effective_uid(), nix::unistd::geteuid().as_raw());
    }

    fn aligned(buf: &[u8], page: usize) -> usize {
        let base = buf.as_ptr() as usize;
        (page - base % page) % page
    }

    #[test]
    fn an_empty_slice_locks_no_pages() {
        let (locks, trace) = RamLocks::traced(None);
        let l = locks.lock(&[]).unwrap();
        drop(l);
        assert!(trace.lock().unwrap().is_empty());
        assert!(locks.0.pages.lock().unwrap().is_empty());
    }

    #[test]
    fn a_range_spanning_pages_locks_each_and_unlocks_each() {
        let (locks, trace) = RamLocks::traced(None);
        let page = locks.page_size();
        let buf = vec![1u8; page * 4];
        let start = aligned(&buf, page);
        let base = buf.as_ptr() as usize + start;
        let slice = &buf[start + page - 1..start + page + 1];
        let l = locks.lock(slice).unwrap();
        assert_eq!(locks.0.pages.lock().unwrap().len(), 2);
        drop(l);
        assert!(locks.0.pages.lock().unwrap().is_empty());
        let t = trace.lock().unwrap().clone();
        assert!(t.contains(&LockEvent::Unlock(base)));
        assert!(t.contains(&LockEvent::Unlock(base + page)));
        assert_eq!(
            t.iter()
                .filter(|e| matches!(e, LockEvent::Unlock(_)))
                .count(),
            2
        );
    }

    #[test]
    fn a_range_ending_on_a_page_boundary_does_not_take_the_next_page() {
        let (locks, _t) = RamLocks::traced(None);
        let page = locks.page_size();
        let buf = vec![1u8; page * 3];
        let start = aligned(&buf, page);
        let l = locks.lock(&buf[start..start + page]).unwrap();
        assert_eq!(locks.0.pages.lock().unwrap().len(), 1);
        drop(l);
    }

    #[test]
    fn a_shared_page_stays_locked_until_its_last_holder_drops() {
        let (locks, trace) = RamLocks::traced(None);
        let page = locks.page_size();
        let buf = vec![1u8; page * 2];
        let start = aligned(&buf, page);
        let a = locks.lock(&buf[start..start + 10]).unwrap();
        let b = locks.lock(&buf[start + 20..start + 30]).unwrap();
        let unlocks = || {
            trace
                .lock()
                .unwrap()
                .iter()
                .filter(|e| matches!(e, LockEvent::Unlock(_)))
                .count()
        };
        assert_eq!(
            locks.0.pages.lock().unwrap().values().copied().next(),
            Some(2)
        );
        drop(a);
        assert_eq!(
            locks.0.pages.lock().unwrap().values().copied().next(),
            Some(1)
        );
        assert_eq!(unlocks(), 0);
        drop(b);
        assert_eq!(unlocks(), 1);
        assert!(locks.0.pages.lock().unwrap().is_empty());
    }

    #[test]
    fn a_failed_lock_counts_nothing() {
        let (locks, trace) = RamLocks::traced(Some(0));
        let buf = vec![1u8; 16];
        let e = locks.lock(&buf).err().unwrap();
        assert_eq!(e.raw_os_error(), Some(12));
        assert!(locks.0.pages.lock().unwrap().is_empty());
        assert!(trace.lock().unwrap().is_empty());
    }
    #[test]
    fn every_encrypting_crypt_target_is_encryption() {
        for (i, kind) in ["LUKS1", "LUKS2", "PLAIN", "TCRYPT", "BITLK", "LOOPAES"]
            .iter()
            .enumerate()
        {
            let mut dm = Dm::default();
            let uuid: &'static str = Box::leak(format!("CRYPT-{kind}-x").into_boxed_str());
            dm.uuid.insert("dm-0", uuid);
            let got = kinds("/dev/dm-0\tpartition\t1\t0\t-2\n", &dm);
            assert_eq!(got[0].1, SwapKind::Encrypted, "{i} {kind}");
        }
    }

    #[test]
    fn a_dm_integrity_device_is_not_encryption() {
        let mut dm = Dm::default();
        dm.uuid.insert("dm-0", "CRYPT-INTEGRITY-x");
        let got = kinds("/dev/dm-0\tpartition\t1\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-0".to_owned(), SwapKind::Unencrypted)]);
    }

    #[test]
    fn a_dm_verity_device_is_not_encryption() {
        let mut dm = Dm::default();
        dm.uuid.insert("dm-0", "CRYPT-VERITY-x");
        let got = kinds("/dev/dm-0\tpartition\t1\t0\t-2\n", &dm);
        assert_eq!(got, [("/dev/dm-0".to_owned(), SwapKind::Unencrypted)]);
    }
    #[test]
    fn a_file_swap_is_unencrypted_whatever_its_name() {
        let mut dm = Dm::default();
        dm.backing.insert("zram.swap", Some("none"));
        dm.backing.insert("zram0", Some("none"));
        let got = kinds("/var/zram.swap\tfile\t1\t0\t-2\n", &dm);
        assert_eq!(got, [("/var/zram.swap".to_owned(), SwapKind::Unencrypted)]);

        dm.uuid.insert("dm-0", "CRYPT-LUKS2-y");
        let got = kinds("/swap/dm-0\tfile\t1\t0\t-2\n", &dm);
        assert_eq!(got, [("/swap/dm-0".to_owned(), SwapKind::Unencrypted)]);

        let got = kinds("/dev/zram0\tother\t1\t0\t-2\n/dev/dm-0\n", &dm);
        assert_eq!(
            got.iter().map(|(_, k)| *k).collect::<Vec<_>>(),
            [SwapKind::Unencrypted, SwapKind::Unencrypted]
        );
    }

    #[test]
    fn an_unmapped_munlock_is_tolerated() {
        unmapped_is_expected(Ok(()));
        unmapped_is_expected(Err(io::Error::from_raw_os_error(12)));
    }

    #[test]
    #[should_panic(expected = "munlock")]
    #[cfg(debug_assertions)]
    fn any_other_munlock_error_is_a_failure() {
        unmapped_is_expected(Err(io::Error::from_raw_os_error(22)));
    }

    #[test]
    fn the_process_instance_is_one_count() {
        assert!(std::ptr::eq(RamLocks::process(), RamLocks::process()));
    }
}
