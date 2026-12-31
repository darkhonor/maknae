use crate::{SealAad, SealError};
use maknae_crypto::kem::{DecapsulationKey, EncapsulationKey};
use maknae_crypto::sealbox::mlkem;
use maknae_crypto::KemAlgorithm;
use std::fmt;
use zeroize::Zeroizing;

pub use maknae_crypto::sealbox::SealedBlob;
pub use maknae_crypto::sealbox::{NONCE_LEN, TAG_LEN};

const KEM: KemAlgorithm = KemAlgorithm::MlKem1024;

pub const SEAL_VERSION: u8 = mlkem::VERSION_MLKEM;
pub const SEAL_PUB_LEN: usize = KEM.encapsulation_key_len();
pub const SEAL_KEY_LEN: usize = KEM.decapsulation_key_len();
pub const HEADER_LEN: usize = mlkem::HEADER_LEN_MLKEM;
pub const MAX_PLAINTEXT_LEN: usize = 1024;
pub const MIN_SEALED_LEN: usize = HEADER_LEN + 1 + TAG_LEN;
pub const MAX_SEALED_LEN: usize = HEADER_LEN + MAX_PLAINTEXT_LEN + TAG_LEN;

const DOMAIN: &[u8] = b"maknae-seal-v1";

#[derive(Clone)]
pub struct SealPublicKey(EncapsulationKey);

impl SealPublicKey {
    pub fn from_bytes(key: &[u8]) -> Result<Self, SealError> {
        EncapsulationKey::from_bytes(maknae_crypto::admitted(), KEM, key)
            .map(Self)
            .map_err(SealError::from)
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl PartialEq for SealPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for SealPublicKey {}

impl fmt::Debug for SealPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealPublicKey(ML-KEM-1024)")
    }
}

pub struct SealPrivateKey {
    key: DecapsulationKey,
    public: SealPublicKey,
}

impl SealPrivateKey {
    pub fn generate() -> Result<Self, SealError> {
        DecapsulationKey::generate(maknae_crypto::admitted(), KEM)
            .map(Self::from_key)
            .map_err(SealError::from)
    }

    pub fn from_bytes(key: &[u8]) -> Result<Self, SealError> {
        DecapsulationKey::from_bytes(maknae_crypto::admitted(), KEM, key)
            .map(Self::from_key)
            .map_err(SealError::from)
    }

    fn from_key(key: DecapsulationKey) -> Self {
        let public = SealPublicKey(key.encapsulation_key().clone());
        Self { key, public }
    }

    pub fn to_bytes(&self) -> Result<maknae_io::MaknaeSecretBytes, SealError> {
        maknae_io::MaknaeSecretBytes::new(self.key.to_bytes()).map_err(key_secret_error)
    }

    pub fn public_key(&self) -> &SealPublicKey {
        &self.public
    }
}

impl fmt::Debug for SealPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealPrivateKey(<redacted>)")
    }
}

fn check_plaintext_len(n: usize) -> Result<(), SealError> {
    if !(1..=MAX_PLAINTEXT_LEN).contains(&n) {
        return Err(SealError::PlaintextLength);
    }
    Ok(())
}

fn check_blob_len(n: usize) -> Result<(), SealError> {
    if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&n) {
        return Err(SealError::BlobLength);
    }
    Ok(())
}

pub fn seal(
    recipient: &SealPublicKey,
    aad: &SealAad,
    plaintext: &[u8],
) -> Result<SealedBlob, SealError> {
    maknae_crypto::fips::assert_fips_module()
        .map_err(SealError::from)
        .and_then(|()| check_plaintext_len(plaintext.len()))?;
    mlkem::seal(
        maknae_crypto::admitted(),
        &recipient.0,
        DOMAIN,
        aad.as_bytes(),
        plaintext,
    )
    .map_err(SealError::from)
}

fn key_secret_error(e: maknae_io::SecretError) -> SealError {
    match e {
        maknae_io::SecretError::CoreDumps(io) => SealError::CoreDumps(io.raw_os_error()),
        _ => SealError::PrivateKey,
    }
}

pub fn open(
    recipient: &SealPrivateKey,
    aad: &SealAad,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    maknae_crypto::fips::assert_fips_module()
        .map_err(SealError::from)
        .and_then(|()| check_blob_len(blob.len()))?;
    mlkem::open(
        maknae_crypto::admitted(),
        &recipient.key,
        DOMAIN,
        aad.as_bytes(),
        blob,
    )
    .map_err(SealError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SealContext;
    use std::time::{Duration, Instant};

    const TOKEN: &[u8] = b"hvs.CAESIJ-wrapping-token-sentinel-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWX";
    const KEM_CIPHERTEXT_LEN: usize = HEADER_LEN - 1 - NONCE_LEN;

    fn ctx() -> SealContext<'static> {
        SealContext {
            conversation: "c-1",
            provider: "openai",
            model: "gpt-5.6-luna",
            expected_path: "maknae-kv/data/maknae/users/alice/openai/personal",
            key_field: "api_key",
        }
    }

    fn aad(c: SealContext<'_>) -> SealAad {
        SealAad::new(&c).unwrap()
    }

    fn refused(r: Result<Zeroizing<Vec<u8>>, SealError>) -> SealError {
        match r {
            Ok(_) => panic!("a blob that must be refused opened"),
            Err(e) => e,
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn flip(blob: &[u8], i: usize) -> Vec<u8> {
        let mut b = blob.to_vec();
        b[i] ^= 0x01;
        b
    }

    #[test]
    fn a_sealed_token_opens_to_itself_at_exact_sizes() {
        let key = SealPrivateKey::generate().unwrap();
        let blob = seal(key.public_key(), &aad(ctx()), TOKEN).unwrap();
        assert_eq!(blob.as_bytes().len(), HEADER_LEN + TOKEN.len() + TAG_LEN);
        assert_eq!(blob.as_bytes()[0], SEAL_VERSION);
        let opened = open(&key, &aad(ctx()), blob.as_bytes()).unwrap();
        assert!(opened.as_slice() == TOKEN);
        assert_eq!(opened.capacity(), blob.as_bytes().len() - HEADER_LEN);
        assert_eq!(
            format!("{blob:?}"),
            format!("SealedBlob(<{} bytes>)", blob.as_bytes().len())
        );
        let copy = blob.as_bytes().to_vec();
        assert_eq!(blob.into_bytes(), copy);
    }

    #[test]
    fn the_plaintext_bounds_hold_at_both_ends() {
        let key = SealPrivateKey::generate().unwrap();
        for n in [1, MAX_PLAINTEXT_LEN] {
            let pt = vec![b'x'; n];
            let blob = seal(key.public_key(), &aad(ctx()), &pt).unwrap();
            let opened = open(&key, &aad(ctx()), blob.as_bytes()).unwrap();
            assert!(opened.as_slice() == &pt[..]);
        }
        assert_eq!(
            seal(key.public_key(), &aad(ctx()), b"").unwrap_err(),
            SealError::PlaintextLength
        );
        assert_eq!(
            seal(
                key.public_key(),
                &aad(ctx()),
                &vec![b'x'; MAX_PLAINTEXT_LEN + 1]
            )
            .unwrap_err(),
            SealError::PlaintextLength
        );
    }

    #[test]
    fn two_seals_of_the_same_token_differ() {
        let key = SealPrivateKey::generate().unwrap();
        let a = seal(key.public_key(), &aad(ctx()), TOKEN).unwrap();
        let b = seal(key.public_key(), &aad(ctx()), TOKEN).unwrap();
        assert_ne!(a.as_bytes()[1..HEADER_LEN], b.as_bytes()[1..HEADER_LEN]);
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn a_blob_retargeted_to_another_request_fails_to_open() {
        let key = SealPrivateKey::generate().unwrap();
        let blob = seal(key.public_key(), &aad(ctx()), TOKEN).unwrap();
        let others = [
            SealContext {
                conversation: "c-2",
                ..ctx()
            },
            SealContext {
                provider: "anthropic",
                ..ctx()
            },
            SealContext {
                model: "gpt-5.6",
                ..ctx()
            },
            SealContext {
                expected_path: "maknae-kv/data/maknae/users/bob/openai/personal",
                ..ctx()
            },
            SealContext {
                key_field: "org",
                ..ctx()
            },
        ];
        for (i, other) in others.into_iter().enumerate() {
            assert_eq!(
                refused(open(&key, &aad(other), blob.as_bytes())),
                SealError::Open,
                "field {i}"
            );
        }
    }

    #[test]
    fn a_blob_sealed_to_another_key_fails_to_open() {
        let key = SealPrivateKey::generate().unwrap();
        let other = SealPrivateKey::generate().unwrap();
        let blob = seal(other.public_key(), &aad(ctx()), TOKEN).unwrap();
        assert_eq!(
            refused(open(&key, &aad(ctx()), blob.as_bytes())),
            SealError::Open
        );
    }

    #[test]
    fn a_private_key_reloaded_from_its_bytes_opens_what_was_sealed_to_it() {
        let key = SealPrivateKey::generate().unwrap();
        let blob = seal(key.public_key(), &aad(ctx()), TOKEN).unwrap();
        let bytes: maknae_io::MaknaeSecretBytes = key.to_bytes().unwrap();
        assert_eq!(bytes.expose().len(), SEAL_KEY_LEN);
        let reloaded = SealPrivateKey::from_bytes(bytes.expose()).unwrap();
        assert_eq!(
            reloaded.public_key().as_bytes(),
            key.public_key().as_bytes()
        );
        assert_eq!(reloaded.public_key(), key.public_key());
        let opened = open(&reloaded, &aad(ctx()), blob.as_bytes()).unwrap();
        assert!(opened.as_slice() == TOKEN);
        assert_ne!(
            SealPrivateKey::generate().unwrap().public_key(),
            key.public_key()
        );
    }

    #[test]
    fn a_public_key_reloaded_from_its_bytes_seals_to_the_same_key() {
        let key = SealPrivateKey::generate().unwrap();
        let public = SealPublicKey::from_bytes(key.public_key().as_bytes()).unwrap();
        assert_eq!(&public, key.public_key());
        let blob = seal(&public, &aad(ctx()), TOKEN).unwrap();
        assert!(open(&key, &aad(ctx()), blob.as_bytes()).unwrap().as_slice() == TOKEN);
    }

    const P384_PKCS8: &str = "3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201010430111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111a16403620004386e767ea5cb716c9cd620ff7342129c892a6fccefe612140c80bff59e943468019dda16e5079b0c1d9001d23a624b6dd088d0c3826394194787403e8a7d07e5e22f7e9c0b8e80fa1faff5d28b4bb597b267f0b87023ca61fc8454bddefd2e0e";
    const P384_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEOG52fqXLcWyc1iD/c0ISnIkqb8zv5hIU\nDIC/9Z6UNGgBndoW5QebDB2QAdI6Yktt0IjQw4JjlBlHh0A+in0H5eIvfpwLjoD6\nH6/10otLtZeyZ/C4cCPKYfyEVL3e/S4O\n-----END PUBLIC KEY-----\n";

    #[test]
    fn a_p384_pkcs8_or_garbage_private_key_is_refused() {
        let good = SealPrivateKey::generate().unwrap().to_bytes().unwrap();
        let good = good.expose();
        let mut bad_hash = good.to_vec();
        bad_hash[SEAL_KEY_LEN - 64] ^= 0x01;
        let mut longer = good.to_vec();
        longer.push(0);
        for (i, key) in [
            unhex(P384_PKCS8),
            good[..SEAL_KEY_LEN - 1].to_vec(),
            longer,
            bad_hash,
            Vec::new(),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                SealPrivateKey::from_bytes(key).unwrap_err(),
                SealError::PrivateKey,
                "case {i}"
            );
        }
        assert!(SealPrivateKey::from_bytes(good).is_ok());
    }

    #[test]
    fn a_public_key_of_the_wrong_length_or_content_is_refused() {
        let key = SealPrivateKey::generate().unwrap();
        let good = key.public_key().as_bytes();
        let mut longer = good.to_vec();
        longer.push(0);
        assert_eq!(P384_PUBLIC_PEM.len(), 215);
        for (i, bytes) in [
            good[..SEAL_PUB_LEN - 1].to_vec(),
            longer,
            P384_PUBLIC_PEM.as_bytes().to_vec(),
            vec![0xFF; SEAL_PUB_LEN],
            Vec::new(),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                SealPublicKey::from_bytes(bytes).unwrap_err(),
                SealError::PublicKey,
                "case {i}"
            );
        }
    }

    #[test]
    fn tampering_with_any_field_is_refused() {
        let key = SealPrivateKey::generate().unwrap();
        let blob = seal(key.public_key(), &aad(ctx()), TOKEN).unwrap();
        let b = blob.as_bytes();
        let open_it = |bytes: &[u8]| open(&key, &aad(ctx()), bytes);
        assert_eq!(refused(open_it(&flip(b, 0))), SealError::Version);
        for i in [
            1,
            KEM_CIPHERTEXT_LEN,
            1 + KEM_CIPHERTEXT_LEN,
            HEADER_LEN - 1,
            HEADER_LEN,
            b.len() - TAG_LEN,
            b.len() - 1,
        ] {
            assert_eq!(refused(open_it(&flip(b, i))), SealError::Open, "byte {i}");
        }
    }

    #[test]
    fn a_truncated_or_extended_blob_is_refused() {
        let key = SealPrivateKey::generate().unwrap();
        let blob = seal(key.public_key(), &aad(ctx()), TOKEN).unwrap();
        let b = blob.as_bytes();
        assert_eq!(
            refused(open(&key, &aad(ctx()), &b[..b.len() - 1])),
            SealError::Open
        );
        assert_eq!(
            refused(open(&key, &aad(ctx()), &b[..MIN_SEALED_LEN - 1])),
            SealError::BlobLength
        );
        let mut longer = b.to_vec();
        longer.push(0);
        assert_eq!(refused(open(&key, &aad(ctx()), &longer)), SealError::Open);
        let mut oversize = b.to_vec();
        oversize.resize(MAX_SEALED_LEN + 1, 0);
        assert_eq!(
            refused(open(&key, &aad(ctx()), &oversize)),
            SealError::BlobLength
        );
    }

    #[test]
    fn seal_and_open_measured_per_turn() {
        let key = SealPrivateKey::generate().unwrap();
        let aad = aad(ctx());
        let rounds: u32 = 200;
        let start = Instant::now();
        let blobs: Vec<SealedBlob> = (0..rounds)
            .map(|_| seal(key.public_key(), &aad, TOKEN).unwrap())
            .collect();
        let sealed = start.elapsed();
        let start = Instant::now();
        for blob in &blobs {
            assert!(open(&key, &aad, blob.as_bytes()).unwrap().as_slice() == TOKEN);
        }
        let opened = start.elapsed();
        eprintln!(
            "maknae-seal: seal {:?}/op, open {:?}/op over {rounds} rounds",
            sealed / rounds,
            opened / rounds
        );
        assert!(
            sealed + opened < Duration::from_secs(30),
            "{rounds} seal+open rounds took {:?}",
            sealed + opened
        );
    }

    #[test]
    fn the_v2_layout_is_pinned() {
        assert_eq!(
            (SEAL_VERSION, KEM_CIPHERTEXT_LEN, NONCE_LEN, TAG_LEN),
            (2, 1568, 12, 16)
        );
        assert_eq!(
            (
                HEADER_LEN,
                MIN_SEALED_LEN,
                MAX_SEALED_LEN,
                MAX_PLAINTEXT_LEN
            ),
            (1581, 1598, 2621, 1024)
        );
        assert_eq!((SEAL_PUB_LEN, SEAL_KEY_LEN), (1568, 3168));
    }

    #[test]
    fn the_proto_sealed_key_bounds_are_the_blob_bounds() {
        assert_eq!(
            (
                maknae_proto::SEALED_KEY_MIN_BYTES,
                maknae_proto::SEALED_KEY_MAX_BYTES
            ),
            (MIN_SEALED_LEN, MAX_SEALED_LEN)
        );
    }

    #[test]
    fn the_plaintext_bound_is_one_to_1024_inclusive() {
        assert_eq!(check_plaintext_len(0), Err(SealError::PlaintextLength));
        assert_eq!(check_plaintext_len(1), Ok(()));
        assert_eq!(check_plaintext_len(MAX_PLAINTEXT_LEN), Ok(()));
        assert_eq!(
            check_plaintext_len(MAX_PLAINTEXT_LEN + 1),
            Err(SealError::PlaintextLength)
        );
    }

    #[test]
    fn a_generated_key_has_a_1568_byte_public_key_and_a_redacted_debug() {
        let key = SealPrivateKey::generate().unwrap();
        assert_eq!(key.public_key().as_bytes().len(), SEAL_PUB_LEN);
        assert_eq!(format!("{key:?}"), "SealPrivateKey(<redacted>)");
        assert_eq!(
            format!("{:?}", key.public_key()),
            "SealPublicKey(ML-KEM-1024)"
        );
    }

    #[test]
    fn each_secret_error_maps_to_its_named_key_error() {
        let denied = maknae_io::SecretError::CoreDumps(std::io::Error::from_raw_os_error(1));
        assert_eq!(key_secret_error(denied), SealError::CoreDumps(Some(1)));
        for e in [
            maknae_io::SecretError::Empty,
            maknae_io::SecretError::TooLong,
            maknae_io::SecretError::NotUtf8,
            maknae_io::SecretError::NotAVaultToken,
        ] {
            assert_eq!(key_secret_error(e), SealError::PrivateKey);
        }
    }
}
