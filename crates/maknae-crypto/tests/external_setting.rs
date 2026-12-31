//! A named setting, installed before anything else, is the process's policy.
use maknae_crypto::{
    assert_fips_provider, init, init_with, policy, resolve_external, External, ExternalProfile,
};

#[test]
fn init_with_installs_the_named_setting() {
    let setting = External {
        profile: ExternalProfile::Fips1403,
        refuse_256_bit_curves: true,
    };
    init_with(setting).unwrap();
    assert_eq!(policy().unwrap(), &resolve_external(setting).unwrap());
    assert_eq!(assert_fips_provider(), Ok(()));
    init_with(setting).unwrap();
    init().unwrap();
    assert_eq!(policy().unwrap(), &resolve_external(setting).unwrap());
}
