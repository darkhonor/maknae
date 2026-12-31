//! A process holds one setting: a second, different one is refused.
use maknae_crypto::{init, init_with, CryptoError, External, ExternalProfile};

#[test]
fn a_second_setting_in_one_process_is_drift() {
    init().unwrap();
    let other = External {
        profile: ExternalProfile::Preferred,
        refuse_256_bit_curves: true,
    };
    assert_eq!(init_with(other), Err(CryptoError::PolicyDrift));
    assert_eq!(init_with(External::default()), Ok(()));
}
