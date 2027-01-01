//! A process of its own: the installed profile is the process's.

use maknae_crypto::{CryptoError, External, ExternalProfile};
use maknae_vault::{crypto_refusal_message, init_holding, Settings};

#[test]
fn a_provider_that_fails_its_own_check_is_not_held() {
    maknae_crypto::init_with(External {
        profile: ExternalProfile::Fips1403,
        refuse_256_bit_curves: true,
    })
    .unwrap();
    assert_eq!(
        init_holding(std::path::Path::new("/unread"), |_| Ok(Settings::default())),
        Err(crypto_refusal_message(&CryptoError::PolicyDrift))
    );
}
