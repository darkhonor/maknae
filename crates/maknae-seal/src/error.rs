use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    FipsUnavailable,
    PlaintextLength,
    AadField,
    BlobLength,
    Version,
    PublicKey,
    PrivateKey,
    Open,
    Crypto,
    CoreDumps(Option<i32>),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::FipsUnavailable => "the aws-lc FIPS module is not active",
            SealError::PlaintextLength => "the sealed value must be 1..=1024 bytes",
            SealError::AadField => "a sealed-request field is empty or over 1024 bytes",
            SealError::BlobLength => "the sealed blob's length is out of bounds",
            SealError::Version => "the sealed blob has an unknown version",
            SealError::PublicKey => {
                "the sealing public key is not an ML-KEM-1024 encapsulation key"
            }
            SealError::PrivateKey => {
                "the sealing private key is not an ML-KEM-1024 decapsulation key"
            }
            SealError::Open => "the seal does not match this request",
            SealError::Crypto => "a cryptographic primitive failed",
            SealError::CoreDumps(Some(code)) => {
                return write!(
                    f,
                    "core dumps could not be denied: {}",
                    std::io::Error::from_raw_os_error(*code)
                )
            }
            SealError::CoreDumps(None) => "core dumps could not be denied",
        })
    }
}

impl std::error::Error for SealError {}

impl From<maknae_crypto::CryptoError> for SealError {
    fn from(e: maknae_crypto::CryptoError) -> Self {
        use maknae_crypto::CryptoError as C;
        match e {
            C::NotFips => SealError::FipsUnavailable,
            C::SealPlaintext => SealError::PlaintextLength,
            C::SealBlob => SealError::BlobLength,
            C::SealVersion => SealError::Version,
            C::KemEncapsulationKey { .. } => SealError::PublicKey,
            C::KemDecapsulationKey { .. } => SealError::PrivateKey,
            C::SealOpen => SealError::Open,
            _ => SealError::Crypto,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_crypto::CryptoError as C;

    #[test]
    fn a_core_dump_refusal_keeps_its_os_error() {
        let code = std::io::Error::from_raw_os_error(1).to_string();
        assert_eq!(
            SealError::CoreDumps(Some(1)).to_string(),
            format!("core dumps could not be denied: {code}")
        );
        assert!(code.contains("os error 1"), "{code}");
        assert_eq!(
            SealError::CoreDumps(None).to_string(),
            "core dumps could not be denied"
        );
    }

    #[test]
    fn each_crypto_refusal_maps_to_its_seal_error_and_message() {
        let crypto = "a cryptographic primitive failed";
        let mlkem = maknae_crypto::KemAlgorithm::MlKem1024;
        let table: [(C, SealError, &str); 14] = [
            (
                C::NotFips,
                SealError::FipsUnavailable,
                "the aws-lc FIPS module is not active",
            ),
            (
                C::SealPlaintext,
                SealError::PlaintextLength,
                "the sealed value must be 1..=1024 bytes",
            ),
            (
                C::SealBlob,
                SealError::BlobLength,
                "the sealed blob's length is out of bounds",
            ),
            (
                C::SealVersion,
                SealError::Version,
                "the sealed blob has an unknown version",
            ),
            (
                C::KemEncapsulationKey { algorithm: mlkem },
                SealError::PublicKey,
                "the sealing public key is not an ML-KEM-1024 encapsulation key",
            ),
            (
                C::KemDecapsulationKey { algorithm: mlkem },
                SealError::PrivateKey,
                "the sealing private key is not an ML-KEM-1024 decapsulation key",
            ),
            (
                C::SealOpen,
                SealError::Open,
                "the seal does not match this request",
            ),
            (
                C::KemCiphertext { algorithm: mlkem },
                SealError::Crypto,
                crypto,
            ),
            (
                C::SealKemAlgorithm { algorithm: mlkem },
                SealError::Crypto,
                crypto,
            ),
            (C::SealEphemeralKey, SealError::Crypto, crypto),
            (C::SealPublicKey, SealError::Crypto, crypto),
            (C::Random, SealError::Crypto, crypto),
            (C::AeadOpen, SealError::Crypto, crypto),
            (
                C::Tls(maknae_crypto::TlsError::PrivateKey),
                SealError::Crypto,
                crypto,
            ),
        ];
        for (from, want, text) in table {
            let got = SealError::from(from);
            assert_eq!(got, want);
            assert_eq!(got.to_string(), text);
        }
        assert_eq!(
            SealError::AadField.to_string(),
            "a sealed-request field is empty or over 1024 bytes"
        );
    }
}
