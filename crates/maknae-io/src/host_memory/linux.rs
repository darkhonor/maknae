use std::io;

use super::{classify_swaps, BlockInfo, SwapDevice};
use crate::anchor::{open_anchor_resolved, read_kernel_attribute, Anchor, StrategyPref};
use crate::checks::{AnchorRequired, TargetRequired};
use crate::{IoError, IoKind};

const TMPFS_MAGIC: i128 = 0x0102_1994;
const MAX_PROC_SWAPS: usize = 1 << 20;
const MAX_DM_UUID: usize = 256;
const MAX_ZRAM_BACKING: usize = 4096;

pub fn is_tmpfs(dir: &Anchor) -> io::Result<bool> {
    let st = rustix::fs::fstatfs(dir.borrowed_fd())?;
    Ok(i128::from(st.f_type) == TMPFS_MAGIC)
}

struct SysBlock<'a> {
    root: &'a std::path::Path,
}

impl BlockInfo for SysBlock<'_> {
    fn uuid(&self, dm: &str) -> Option<String> {
        let raw = read_kernel_attribute(
            &self.root.join(dm).join("dm/uuid"),
            TargetRequired::OS_DAC_REGULAR,
            MAX_DM_UUID,
        )
        .ok()?;
        Some(String::from_utf8_lossy(&raw).trim().to_owned())
    }

    fn slaves(&self, dm: &str) -> Vec<String> {
        let dir = self.root.join(dm).join("slaves");
        let Ok(anchor) =
            open_anchor_resolved(&dir, AnchorRequired::OS_DAC, StrategyPref::ForcePortable)
        else {
            return Vec::new();
        };
        match anchor.enumerate(std::path::Path::new(""), None) {
            Ok(out) => out
                .value
                .into_iter()
                .filter(|e| e.name != "." && e.name != "..")
                .filter_map(|e| e.name.into_string().ok())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// The kernel defines `backing_dev` only under `CONFIG_ZRAM_WRITEBACK`
    /// (`drivers/block/zram/zram_drv.c`), so a device whose `disksize` reads but which has no
    /// `backing_dev` cannot write back, and reads as `none`.
    fn zram_backing(&self, zram: &str) -> Option<String> {
        let dev = self.root.join(zram);
        let read = |name: &str| {
            read_kernel_attribute(
                &dev.join(name),
                TargetRequired::OS_DAC_REGULAR,
                MAX_ZRAM_BACKING,
            )
        };
        match read("backing_dev") {
            Ok(raw) => Some(String::from_utf8_lossy(&raw).trim().to_owned()),
            Err(IoError::Io {
                kind: IoKind::NotFound,
                ..
            }) => read("disksize").ok().map(|_| "none".to_owned()),
            Err(_) => None,
        }
    }
}

fn swaps_at(
    proc_swaps: &std::path::Path,
    sys_block: &std::path::Path,
) -> io::Result<Vec<SwapDevice>> {
    let raw = read_kernel_attribute(proc_swaps, TargetRequired::OS_DAC_REGULAR, MAX_PROC_SWAPS)
        .map_err(io::Error::other)?;
    let text =
        std::str::from_utf8(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(classify_swaps(text, &SysBlock { root: sys_block }))
}

pub fn active_swaps() -> io::Result<Vec<SwapDevice>> {
    swaps_at(
        std::path::Path::new("/proc/swaps"),
        std::path::Path::new("/sys/block"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_memory::tests::HEADER;
    use crate::host_memory::SwapKind;

    #[test]
    fn swaps_are_read_and_classified_from_the_kernel_files() {
        #![allow(clippy::disallowed_methods)]
        use std::fs;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("block");
        let w = |rel: &str, body: &str| {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        };
        w("dm-2/dm/uuid", "LVM-x\n");
        w("dm-2/slaves/dm-0", "");
        w("dm-0/dm/uuid", "CRYPT-LUKS2-y\n");
        w("dm-1/dm/uuid", "LVM-z\n");
        w("dm-1/slaves/dm-0", "");
        w("dm-1/slaves/sdb2", "");
        w("zram0/backing_dev", "none\n");
        w("zram0/disksize", "1\n");
        w("zram1/backing_dev", "/dev/sdb1\n");
        w("zram1/disksize", "1\n");
        w("zram2/disksize", "1\n");
        let swaps = d.path().join("swaps");
        let zram: String = (0..4)
            .map(|n| format!("/dev/zram{n}\tpartition\t1\t0\t5\n"))
            .collect();
        fs::write(
            &swaps,
            format!(
                "{HEADER}/dev/dm-2\tpartition\t1\t0\t-2\n/dev/dm-1\tpartition\t1\t0\t-3\n{zram}"
            ),
        )
        .unwrap();
        let got = swaps_at(&swaps, &root).unwrap();
        let kinds: Vec<_> = got.iter().map(|d| d.kind).collect();
        assert_eq!(
            kinds,
            [
                SwapKind::Encrypted,
                SwapKind::Unencrypted,
                SwapKind::Zram,
                SwapKind::Unencrypted,
                SwapKind::Zram,
                SwapKind::Unencrypted
            ]
        );
    }

    #[test]
    fn unreadable_block_facts_count_as_unencrypted() {
        #![allow(clippy::disallowed_methods)]
        use std::fs;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("block");
        fs::create_dir_all(root.join("zram0")).unwrap();
        fs::write(
            root.join("zram0/backing_dev"),
            vec![b'x'; MAX_ZRAM_BACKING + 1],
        )
        .unwrap();
        fs::write(root.join("zram0/disksize"), "1\n").unwrap();
        let swaps = d.path().join("swaps");
        fs::write(
            &swaps,
            format!("{HEADER}/dev/dm-5\tpartition\t1\t0\t-2\n/dev/zram0\tpartition\t1\t0\t5\n"),
        )
        .unwrap();
        let got = swaps_at(&swaps, &root).unwrap();
        let kinds: Vec<_> = got.iter().map(|d| d.kind).collect();
        assert_eq!(kinds, [SwapKind::Unencrypted, SwapKind::Unencrypted]);
    }

    #[test]
    fn a_swap_table_that_is_not_utf8_is_invalid_data() {
        #![allow(clippy::disallowed_methods)]
        let d = tempfile::tempdir().unwrap();
        let swaps = d.path().join("swaps");
        std::fs::write(&swaps, b"Filename\xff\n").unwrap();
        let e = swaps_at(&swaps, d.path()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn an_unreadable_swap_table_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        assert!(swaps_at(&d.path().join("absent"), d.path()).is_err());
    }
}
