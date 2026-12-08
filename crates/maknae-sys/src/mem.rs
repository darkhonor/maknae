use std::io;

/// Pins the pages holding `bytes` in RAM (`mlock`); the kernel rounds the range out to whole pages.
#[allow(unsafe_code)]
pub fn lock_bytes(bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    // SAFETY: a slice is a valid, readable range of `len` bytes starting at `as_ptr`, and
    // `mlock` only changes the residency of the pages that contain it; it reads and writes nothing.
    let rc = unsafe { libc::mlock(bytes.as_ptr().cast(), bytes.len()) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Releases the pages holding `bytes` (`munlock`). It does not nest: one call unlocks every page
/// the range touches, however many `lock_bytes` calls named them.
pub fn unlock_bytes(bytes: &[u8]) -> io::Result<()> {
    unlock_range(bytes.as_ptr() as usize, bytes.len())
}

/// `munlock` of the address range `[addr, addr + len)`, for a caller that tracks pages by address
/// after the memory they held may have been freed. The call dereferences nothing: an unmapped range
/// is `ENOMEM`, never a fault.
#[allow(unsafe_code)]
pub fn unlock_range(addr: usize, len: usize) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: `munlock` only clears the lock on pages already mapped in this process, reports
    // `ENOMEM` for any part that is not, and neither reads nor writes the memory.
    let rc = unsafe { libc::munlock(addr as *const libc::c_void, len) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_range_is_not_a_call() {
        lock_bytes(&[]).unwrap();
        unlock_bytes(&[]).unwrap();
        unlock_range(1, 0).unwrap();
    }

    #[test]
    fn a_locked_buffer_unlocks() {
        let buf = vec![7u8; 4096];
        lock_bytes(&buf).unwrap();
        unlock_bytes(&buf).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn an_unmapped_range_is_an_error_not_a_fault() {
        let e = unlock_range(0x10000, 4096).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOMEM));
    }
}
