//! Maknae's single door to its cryptography (ADR-0030, ADR-0031): the `crypto-profile-awslc4`
//! API, the service and client policies, and the plane signature keys. `rustls` is
//! re-exported because its types are API; `rcgen` only under `test-support`.
#![deny(missing_docs)]

pub use crypto_profile_awslc4::rustls;
pub use crypto_profile_awslc4::{aead, csr, digest, fips, kem, random, sealbox, signature, tls};
#[cfg(feature = "test-support")]
pub use crypto_profile_awslc4::{rcgen, test_support};
pub use crypto_profile_awslc4::{
    Admitted, AeadAlgorithm, Algorithm, CipherSuite, CryptoError, CsrError, HashAlgorithm,
    KdfAlgorithm, KemAlgorithm, KeyAgreementAlgorithm, KxGroup, Options, Profile, Resolved,
    SignatureAlgorithm, TlsError, TlsSignatureScheme, TlsVersion,
};

pub mod ca;
pub mod plane_key;
mod policy;

pub use policy::{
    admitted, assert_fips_provider, control_policy, init, init_with, policy, resolve_external,
    resolve_internal, sha384, sha384_hasher, External, ExternalProfile, Internal, InternalProfile,
};
