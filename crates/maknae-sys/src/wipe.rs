use std::alloc::{GlobalAlloc, Layout, System};

/// The system allocator, wiping every block it frees. `realloc` is the trait's default, so a
/// block that moves or shrinks is freed through `dealloc` and wiped too.
pub struct WipeOnFree;

// SAFETY: every method forwards to `System` with the caller's own pointer and layout, so each
// keeps `System`'s guarantees; `dealloc` only writes inside the block it was handed first.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for WipeOnFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract, which is `System`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `GlobalAlloc::alloc_zeroed`'s contract, which is `System`'s.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a live block this allocator returned for `layout`, so its
        // `layout.size()` bytes are writable.
        unsafe { ptr.write_bytes(0, layout.size()) };
        // SAFETY: an empty template that only takes the pointer. Without `nomem` the compiler
        // must assume it reads the block, so the zeroing above cannot be removed as dead.
        unsafe { core::arch::asm!("/* {0} */", in(reg) ptr, options(nostack, preserves_flags)) };
        // SAFETY: the caller upholds `GlobalAlloc::dealloc`'s contract, which is `System`'s.
        unsafe { System.dealloc(ptr, layout) }
    }
}
