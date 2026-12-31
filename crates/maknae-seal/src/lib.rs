mod aad;
mod credential;
mod error;
mod seal;

pub use aad::{
    CredentialDirection, CredentialSealContext, ForgePurpose, ForgeSealContext, SealAad,
    SealContext, AAD_DOMAIN, CREDENTIAL_AAD_DOMAIN, FORGE_AAD_DOMAIN, MAX_AAD_FIELD_BYTES,
};
pub use credential::{open_credential, seal_credential};
pub use error::SealError;
pub use seal::{
    open, seal, SealPrivateKey, SealPublicKey, SealedBlob, HEADER_LEN, MAX_PLAINTEXT_LEN,
    MAX_SEALED_LEN, MIN_SEALED_LEN, NONCE_LEN, SEAL_KEY_LEN, SEAL_PUB_LEN, SEAL_VERSION, TAG_LEN,
};
