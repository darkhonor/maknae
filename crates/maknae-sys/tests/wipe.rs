#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use std::fs::File;
use std::hint::black_box;
use std::os::unix::fs::FileExt;

use maknae_sys::WipeOnFree;

#[global_allocator]
static HEAP: WipeOnFree = WipeOnFree;

const BLOCK: usize = 4096;

struct Reader {
    mem: File,
    buf: Box<[u8; BLOCK]>,
}

impl Reader {
    fn new() -> Reader {
        Reader {
            mem: File::open("/proc/self/mem").expect("open /proc/self/mem"),
            buf: Box::new([0; BLOCK]),
        }
    }

    fn marks(&mut self, addr: usize, mark: [u8; 8]) -> usize {
        self.mem
            .read_exact_at(&mut self.buf[..], addr as u64)
            .expect("read the block's address");
        self.buf
            .as_chunks::<8>()
            .0
            .iter()
            .filter(|c| **c == mark)
            .count()
    }
}

fn marked(mark: [u8; 8]) -> Vec<u8> {
    black_box(mark.repeat(BLOCK / 8))
}

#[test]
fn a_freed_block_is_wiped() {
    const MARK: [u8; 8] = *b"wipe:fr\x01";
    let mut reader = Reader::new();
    let block = marked(MARK);
    let addr = block.as_ptr() as usize;
    let hold = black_box(vec![1u8; BLOCK]);
    drop(block);
    assert_eq!(reader.marks(addr, MARK), 0);
    drop(hold);
}

#[test]
fn a_block_that_grows_leaves_nothing_at_its_old_address() {
    const MARK: [u8; 8] = *b"wipe:gr\x02";
    let mut reader = Reader::new();
    let mut block = marked(MARK);
    let addr = block.as_ptr() as usize;
    let hold = black_box(vec![1u8; BLOCK]);
    block.reserve_exact(1 << 20);
    assert_ne!(block.as_ptr() as usize, addr);
    assert_eq!(reader.marks(addr, MARK), 0);
    drop(hold);
}

#[test]
fn a_block_that_shrinks_leaves_nothing_at_its_old_address() {
    const MARK: [u8; 8] = *b"wipe:sh\x03";
    let mut reader = Reader::new();
    let mut block = marked(MARK);
    let addr = block.as_ptr() as usize;
    let hold = black_box(vec![1u8; BLOCK]);
    block.truncate(16);
    block.shrink_to_fit();
    assert_eq!(reader.marks(addr, MARK), 0);
    drop(hold);
}
