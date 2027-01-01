//! A process of its own: no profile may be installed before the test.

use maknae_vault::{init_crypto_holding, REWRITE_THE_COPY};

#[test]
fn a_refused_copy_is_held_once_the_provider_has_passed_its_own_check() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("external.yaml");
    assert!(maknae_crypto::assert_fips_provider().is_err());
    let why = init_crypto_holding(&path).unwrap().unwrap_err();
    assert!(why.starts_with(&format!("{}: ", path.display())), "{why}");
    assert!(why.ends_with(REWRITE_THE_COPY), "{why}");
    assert_eq!(maknae_crypto::assert_fips_provider(), Ok(()));
}
