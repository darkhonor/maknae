use maknae_sys::{lock_bytes, unlock_range};

#[test]
fn a_locked_buffer_unlocks_and_a_range_past_the_address_space_is_refused() {
    let buf = vec![5u8; 16 * 4096];
    lock_bytes(&buf).unwrap();
    unlock_range(buf.as_ptr() as usize, buf.len()).unwrap();
    assert!(unlock_range(usize::MAX - 4095, 8192).is_err());
}
