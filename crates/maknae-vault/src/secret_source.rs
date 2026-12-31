//! Per-component credential-SOURCE resolution (spec §5.1) — PURE decision logic,
//! no I/O. Each component has its own ordered list of places a credential may come
//! from; this module decides WHICH source wins, `secret_io.rs` then reads it. Keeping resolution pure (no filesystem/env
//! reads inside these functions — the caller supplies already-observed inputs) is what
//! makes the fail-closed precedence provably testable and mutation-hardened (T1).
use crate::agent_enroll::AGENT_CREDENTIAL_NAME;
use crate::error::secret_error;
use crate::VaultError;
use maknae_io::{MaknaeSecret, MaknaeSecretBytes};
use std::env::VarError;
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const DAEMON_SECRET_ID_CRED_NAME: &str = "maknaed-secret-id";
pub const EGRESS_SEAL_KEY_CRED_NAME: &str = "maknae-egress-seal-key";
pub const EGRESS_SECRET_ID_CRED_NAME: &str = "maknae-egress-secret-id";
pub const EGRESS_IDENTITY_KEY_CRED_NAME: &str = "maknae-egress-identity-key";
pub const PROXY_IDENTITY_KEY_CRED_NAME: &str = "maknae-proxy-identity-key";
pub const AGENT_IDENTITY_KEY_CRED_NAME: &str = "maknae-agent-identity-key";
pub const HELPER_IDENTITY_KEY_CRED_NAME: &str = "maknae-helper-identity-key";
pub const SEAL_KEY_BYTES: usize = 3168;
pub const GRAPH_KEY_CRED_NAME: &str = "maknaed-graph-key";
pub const ISSUER_KEY_CRED_NAME: &str = "maknae-internal-issuer-key";
pub const MAX_ISSUER_KEY_BYTES: usize = 512;
pub const ROOT_CA_KEY_CRED_NAME: &str = "maknae-root-ca-key";
pub const CLIENT_ISSUER_KEY_CRED_NAME: &str = "maknae-client-issuer-key";
pub const GRAPH_KEY_BYTES: usize = 32;

pub(crate) const GRAPH_KEY_LENGTH: &str = "not exactly 32 bytes";
const GRAPH_KEY_NOT_HEX: &str = "not 64 lower-case hexadecimal characters";
const SEAL_KEY_LENGTH: &str = "not exactly 3168 bytes";
const SEAL_KEY_NOT_HEX: &str = "not lower-case hexadecimal of even length";
const SEAL_KEY_HALF: &str = "one of its two keychain items is missing";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressSealKeySource {
    CredentialsDirectory(PathBuf),
    Keychain(PathBuf),
}

pub fn resolve_egress_seal_key_source(
    credentials_dir_env: Option<&str>,
    keychain_pointer: Option<&Path>,
) -> Result<EgressSealKeySource, VaultError> {
    match (credentials_dir_env, keychain_pointer) {
        (Some(""), _) => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is exported but empty — refusing rather than falling through"
                .to_string(),
        )),
        (Some(dir), _) => Ok(EgressSealKeySource::CredentialsDirectory(
            Path::new(dir).join(EGRESS_SEAL_KEY_CRED_NAME),
        )),
        (None, Some(p)) => Ok(EgressSealKeySource::Keychain(p.to_path_buf())),
        (None, None) => Err(VaultError::CredentialSource(
            "no egress seal key source: $CREDENTIALS_DIRECTORY is unset and no keychain pointer is enrolled"
                .to_string(),
        )),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn resolve_egress_secret_id_source(
    credentials_dir_env: Option<&Path>,
) -> Result<PathBuf, VaultError> {
    match credentials_dir_env {
        Some(dir) if dir.as_os_str().is_empty() => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is exported but empty — refusing rather than falling through"
                .to_string(),
        )),
        Some(dir) => Ok(dir.join(EGRESS_SECRET_ID_CRED_NAME)),
        None => Err(VaultError::CredentialSource(
            "no egress SecretID source: $CREDENTIALS_DIRECTORY is unset".to_string(),
        )),
    }
}

/// Where `maknaed` reads its Vault SecretID when Vault is the internal CA: its unit's credential,
/// or the macOS System-keychain item its pointer names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonSecretSource {
    CredentialsDirectory(PathBuf),
    Keychain(PathBuf),
}

/// The sealed SecretID `maknae enroll` writes and the drop-in it writes loads.
pub fn daemon_sealed_credential(config_dir: &Path) -> PathBuf {
    config_dir
        .join("private")
        .join(format!("{DAEMON_SECRET_ID_CRED_NAME}.cred"))
}

/// `$CREDENTIALS_DIRECTORY/maknaed-secret-id` when the variable is set, else on macOS the
/// keychain pointer under `config_dir`; an unset variable off macOS, or an exported-empty one,
/// is refused.
pub fn resolve_daemon_secret_source(
    credentials_dir: Option<&Path>,
    config_dir: &Path,
) -> Result<DaemonSecretSource, VaultError> {
    daemon_secret_source_on(credentials_dir, config_dir, cfg!(target_os = "macos"))
}

pub(crate) fn daemon_secret_source_on(
    credentials_dir: Option<&Path>,
    config_dir: &Path,
    keychain: bool,
) -> Result<DaemonSecretSource, VaultError> {
    match credentials_dir {
        Some(dir) if dir.as_os_str().is_empty() => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is exported but empty — refusing rather than falling through"
                .to_string(),
        )),
        Some(dir) => Ok(DaemonSecretSource::CredentialsDirectory(
            dir.join(DAEMON_SECRET_ID_CRED_NAME),
        )),
        None if keychain => Ok(DaemonSecretSource::Keychain(
            crate::keychain_policy::daemon_keychain_pointer(config_dir),
        )),
        None => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is unset; maknaed's Vault SecretID comes only from the credential `sudo maknae enroll` places"
                .to_string(),
        )),
    }
}

/// Where `maknaed` reads the internal issuer's private key: its unit's credential, or the macOS
/// System-keychain item its pointer names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerKeySource {
    CredentialsDirectory(PathBuf),
    Keychain(PathBuf),
}

/// The sealed issuer key first start writes, which the posture marker names on Linux.
pub fn issuer_sealed_credential(config_dir: &Path) -> PathBuf {
    config_dir
        .join("private")
        .join(format!("{ISSUER_KEY_CRED_NAME}.cred"))
}

/// `$CREDENTIALS_DIRECTORY/maknae-internal-issuer-key` when the variable is set, else on macOS
/// the keychain pointer under `config_dir`; an unset variable off macOS, or an exported-empty
/// one, is refused.
pub fn resolve_issuer_key_source(
    credentials_dir: Option<&Path>,
    config_dir: &Path,
) -> Result<IssuerKeySource, VaultError> {
    issuer_key_source_on(credentials_dir, config_dir, cfg!(target_os = "macos"))
}

/// `keychain`: whether this platform keeps the issuer key in a keychain item.
pub(crate) fn issuer_key_source_on(
    credentials_dir: Option<&Path>,
    config_dir: &Path,
    keychain: bool,
) -> Result<IssuerKeySource, VaultError> {
    match credentials_dir {
        Some(dir) if dir.as_os_str().is_empty() => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is exported but empty — refusing rather than falling through"
                .to_string(),
        )),
        Some(dir) => Ok(IssuerKeySource::CredentialsDirectory(
            dir.join(ISSUER_KEY_CRED_NAME),
        )),
        None if keychain => Ok(IssuerKeySource::Keychain(
            crate::keychain_policy::issuer_keychain_pointer(config_dir),
        )),
        None => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is unset; the issuer key comes only from its unit's credentials"
                .to_string(),
        )),
    }
}

/// The issuer key's PKCS#8 as its keychain item holds it, in lowercase hex.
pub fn issuer_key_from_hex(text: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let hex = text.as_bytes();
    if hex.is_empty() || !hex.len().is_multiple_of(2) || hex.len() / 2 > MAX_ISSUER_KEY_BYTES {
        return Err(VaultError::IssuerKey(ISSUER_KEY_SHAPE));
    }
    decode_hex(hex).map_err(|_| VaultError::IssuerKey(ISSUER_KEY_SHAPE))
}

pub(crate) const ISSUER_KEY_SHAPE: &str =
    "not lower-case hexadecimal of at most 512 bytes, or empty";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphKeySource {
    CredentialsDirectory(PathBuf),
    Keychain(PathBuf),
}

pub fn resolve_graph_key_source(
    credentials_dir_env: Option<&str>,
    keychain_pointer: Option<&Path>,
) -> Result<GraphKeySource, VaultError> {
    match (credentials_dir_env, keychain_pointer) {
        (Some(""), _) => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is exported but empty — refusing rather than falling through"
                .to_string(),
        )),
        (Some(dir), _) => Ok(GraphKeySource::CredentialsDirectory(
            Path::new(dir).join(GRAPH_KEY_CRED_NAME),
        )),
        (None, Some(p)) => Ok(GraphKeySource::Keychain(p.to_path_buf())),
        (None, None) => Err(VaultError::GraphKeyAbsent(
            "$CREDENTIALS_DIRECTORY is unset and no keychain pointer is enrolled".to_string(),
        )),
    }
}

pub fn generate_graph_key() -> Result<MaknaeSecret<[u8; GRAPH_KEY_BYTES]>, VaultError> {
    let mut key = Zeroizing::new([0u8; GRAPH_KEY_BYTES]);
    maknae_crypto::random::fill(&mut key[..]).map_err(|_| VaultError::Random)?;
    graph_key(key)
}

fn graph_key(
    key: Zeroizing<[u8; GRAPH_KEY_BYTES]>,
) -> Result<MaknaeSecret<[u8; GRAPH_KEY_BYTES]>, VaultError> {
    MaknaeSecret::new(key).map_err(|e| secret_error("graph key", e))
}

pub fn graph_key_from_bytes(
    bytes: &[u8],
) -> Result<MaknaeSecret<[u8; GRAPH_KEY_BYTES]>, VaultError> {
    if bytes.len() != GRAPH_KEY_BYTES {
        return Err(VaultError::GraphKey(GRAPH_KEY_LENGTH));
    }
    let mut key = Zeroizing::new([0u8; GRAPH_KEY_BYTES]);
    key.copy_from_slice(bytes);
    graph_key(key)
}

pub(crate) fn graph_key_from_credential(
    path: &Path,
    read: Result<Zeroizing<Vec<u8>>, VaultError>,
) -> Result<MaknaeSecret<[u8; GRAPH_KEY_BYTES]>, VaultError> {
    match read {
        Ok(bytes) => graph_key_from_bytes(&bytes),
        Err(VaultError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => Err(
            VaultError::GraphKeyAbsent(format!("{} does not exist", path.display())),
        ),
        Err(VaultError::Io { source, .. }) if source.kind() == std::io::ErrorKind::FileTooLarge => {
            Err(VaultError::GraphKey(GRAPH_KEY_LENGTH))
        }
        Err(e) => Err(e),
    }
}

pub fn graph_key_from_hex(text: &str) -> Result<MaknaeSecret<[u8; GRAPH_KEY_BYTES]>, VaultError> {
    let hex = text.as_bytes();
    if hex.len() != 2 * GRAPH_KEY_BYTES {
        return Err(VaultError::GraphKey(GRAPH_KEY_NOT_HEX));
    }
    let mut key = Zeroizing::new([0u8; GRAPH_KEY_BYTES]);
    for (out, [hi, lo]) in key.iter_mut().zip(hex.as_chunks::<2>().0) {
        let digit = |c| nibble(c).map_err(|_| VaultError::GraphKey(GRAPH_KEY_NOT_HEX));
        *out = digit(*hi)? * 16 + digit(*lo)?;
    }
    graph_key(key)
}

pub(crate) fn check_seal_key_len(n: usize) -> Result<(), VaultError> {
    if n != SEAL_KEY_BYTES {
        return Err(VaultError::SealKey(SEAL_KEY_LENGTH));
    }
    Ok(())
}

pub(crate) fn encode_hex(bytes: &[u8]) -> Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = Zeroizing::new(String::with_capacity(2 * bytes.len()));
    for b in bytes {
        hex.push(char::from(DIGITS[usize::from(b >> 4)]));
        hex.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    hex
}

pub(crate) fn decode_hex(hex: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut der = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for [hi, lo] in hex.as_chunks::<2>().0 {
        der.push(nibble(*hi)? * 16 + nibble(*lo)?);
    }
    Ok(der)
}

pub(crate) fn exact_text(text: &str) -> Zeroizing<String> {
    let mut owned = Zeroizing::new(String::with_capacity(text.len()));
    owned.push_str(text);
    owned
}

pub fn seal_key_to_hex(key: &[u8]) -> Result<MaknaeSecret, VaultError> {
    MaknaeSecret::new(encode_hex(key)).map_err(|e| secret_error("seal key", e))
}

pub(crate) fn seal_key_bytes(key: Zeroizing<Vec<u8>>) -> Result<MaknaeSecretBytes, VaultError> {
    check_seal_key_len(key.len())?;
    MaknaeSecretBytes::new(key).map_err(|e| secret_error("seal key", e))
}

/// The seal key from the hex of its two keychain items, joined into one buffer sized once.
pub(crate) fn seal_key_from_halves(
    first: &str,
    rest: Option<&str>,
) -> Result<MaknaeSecretBytes, VaultError> {
    let rest = rest.ok_or(VaultError::SealKey(SEAL_KEY_HALF))?;
    let mut hex = Zeroizing::new(String::with_capacity(first.len() + rest.len()));
    hex.push_str(first);
    hex.push_str(rest);
    seal_key_from_hex(&hex)
}

pub fn seal_key_from_hex(text: &str) -> Result<MaknaeSecretBytes, VaultError> {
    let hex = text.as_bytes();
    if !hex.len().is_multiple_of(2) {
        return Err(VaultError::SealKey(SEAL_KEY_NOT_HEX));
    }
    check_seal_key_len(hex.len() / 2)?;
    seal_key_bytes(decode_hex(hex)?)
}

fn nibble(c: u8) -> Result<u8, VaultError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(VaultError::SealKey(SEAL_KEY_NOT_HEX)),
    }
}

pub const MAX_AGENT_SECRET_BYTES: u64 = 1024;

pub(crate) fn agent_secret_from_trimmed(text: &str) -> Result<MaknaeSecret, SecretSourceError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(SecretSourceError::Empty);
    }
    if text.len() as u64 > MAX_AGENT_SECRET_BYTES {
        return Err(SecretSourceError::TooLarge {
            max: MAX_AGENT_SECRET_BYTES,
        });
    }
    MaknaeSecret::new(exact_text(text))
        .map_err(|e| SecretSourceError::Read(crate::error::secret_error("agent SecretID", e)))
}

#[derive(Debug)]
pub enum SecretSourceError {
    CredentialsDirectoryUnset,
    CredentialsDirectoryEmpty,
    WrongUser { euid: u32, enrolled: u32 },
    Empty,
    TooLarge { max: u64 },
    Read(VaultError),
}

impl fmt::Display for SecretSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretSourceError::CredentialsDirectoryUnset => write!(
                f,
                "$CREDENTIALS_DIRECTORY is unset; the agent's SecretID comes only from \
                 $CREDENTIALS_DIRECTORY/{AGENT_CREDENTIAL_NAME}, so start maknae-agentd from its systemd unit"
            ),
            SecretSourceError::CredentialsDirectoryEmpty => write!(
                f,
                "$CREDENTIALS_DIRECTORY is exported but empty; refusing"
            ),
            SecretSourceError::WrongUser { euid, enrolled } => write!(
                f,
                "refusing the agent's keychain read: running as uid {euid}, not as the enrolled uid {enrolled}"
            ),
            SecretSourceError::Empty => write!(f, "the agent's SecretID is empty"),
            SecretSourceError::TooLarge { max } => {
                write!(f, "the agent's SecretID is over {max} bytes")
            }
            SecretSourceError::Read(e) => write!(f, "reading the agent's SecretID: {e}"),
        }
    }
}

impl std::error::Error for SecretSourceError {}

pub fn resolve_agent_secret_source(
    credentials_dir_env: Option<&str>,
) -> Result<PathBuf, SecretSourceError> {
    match credentials_dir_env {
        None => Err(SecretSourceError::CredentialsDirectoryUnset),
        Some("") => Err(SecretSourceError::CredentialsDirectoryEmpty),
        Some(dir) => Ok(Path::new(dir).join(AGENT_CREDENTIAL_NAME)),
    }
}

/// `$CREDENTIALS_DIRECTORY`: unset is `None`; set but not UTF-8 refuses rather
/// than reading as unset (#76 codex r3).
pub fn credentials_directory_env() -> Result<Option<String>, VaultError> {
    classify(std::env::var("CREDENTIALS_DIRECTORY"))
}

fn classify(r: Result<String, VarError>) -> Result<Option<String>, VaultError> {
    match r {
        Ok(s) => Ok(Some(s)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(VaultError::CredentialSource(
            "$CREDENTIALS_DIRECTORY is set but not UTF-8 — refusing".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn every_agent_secret_refusal_names_its_cause() {
        let io = VaultError::Keychain { status: -25300 };
        for (e, want) in [
            (
                SecretSourceError::CredentialsDirectoryUnset,
                "$CREDENTIALS_DIRECTORY/maknae-agent-secret-id",
            ),
            (
                SecretSourceError::CredentialsDirectoryEmpty,
                "exported but empty",
            ),
            (
                SecretSourceError::WrongUser {
                    euid: 501,
                    enrolled: 990,
                },
                "uid 501, not as the enrolled uid 990",
            ),
            (SecretSourceError::Empty, "SecretID is empty"),
            (SecretSourceError::Read(io), "-25300"),
        ] {
            assert!(e.to_string().contains(want), "{e}");
        }
    }

    #[test]
    fn the_agent_secret_path_is_its_one_credential() {
        assert_eq!(
            resolve_agent_secret_source(Some("/run/credentials/maknae-agent@hobi.service"))
                .unwrap(),
            PathBuf::from("/run/credentials/maknae-agent@hobi.service/maknae-agent-secret-id")
        );
        assert!(matches!(
            agent_secret_from_trimmed(" \t\n"),
            Err(SecretSourceError::Empty)
        ));
        let s = agent_secret_from_trimmed("\n sid \n").unwrap();
        assert_eq!(s.expose(), "sid");
        let exact = exact_text("sid");
        assert_eq!((exact.as_str(), exact.capacity()), ("sid", 3));
    }

    #[test]
    fn classify_ok_is_some() {
        assert_eq!(
            classify(Ok("/run/creds".to_string())).unwrap(),
            Some("/run/creds".to_string())
        );
    }

    #[test]
    fn classify_not_present_is_none() {
        assert_eq!(classify(Err(VarError::NotPresent)).unwrap(), None);
    }

    #[test]
    fn classify_not_unicode_refuses() {
        let bytes = OsString::from_vec(vec![0xff]);
        assert!(matches!(
            classify(Err(VarError::NotUnicode(bytes))),
            Err(VaultError::CredentialSource(_))
        ));
    }

    #[test]
    fn the_seal_key_comes_from_its_own_credential_then_the_keychain() {
        let ptr = Path::new("/etc/maknae/egress/maknae-egress-secret-id.keychain");
        assert_eq!(
            resolve_egress_seal_key_source(
                Some("/run/credentials/maknae-egress.service"),
                Some(ptr)
            )
            .unwrap(),
            EgressSealKeySource::CredentialsDirectory(PathBuf::from(
                "/run/credentials/maknae-egress.service/maknae-egress-seal-key"
            ))
        );
        assert_eq!(
            resolve_egress_seal_key_source(None, Some(ptr)).unwrap(),
            EgressSealKeySource::Keychain(ptr.to_path_buf())
        );
        assert!(matches!(
            resolve_egress_seal_key_source(None, None),
            Err(VaultError::CredentialSource(m)) if m.starts_with("no egress seal key source")
        ));
        assert!(matches!(
            resolve_egress_seal_key_source(Some(""), Some(ptr)),
            Err(VaultError::CredentialSource(m)) if m.contains("exported but empty")
        ));
        assert_eq!(EGRESS_SEAL_KEY_CRED_NAME, "maknae-egress-seal-key");
    }

    #[test]
    fn the_egress_secret_id_resolves_only_under_credentials_directory() {
        assert_eq!(
            resolve_egress_secret_id_source(Some(Path::new(
                "/run/credentials/maknae-egress.service"
            )))
            .unwrap(),
            PathBuf::from("/run/credentials/maknae-egress.service/maknae-egress-secret-id")
        );
        assert!(matches!(
            resolve_egress_secret_id_source(None),
            Err(VaultError::CredentialSource(m)) if m.starts_with("no egress SecretID source")
        ));
        assert!(matches!(
            resolve_egress_secret_id_source(Some(Path::new(""))),
            Err(VaultError::CredentialSource(m)) if m.contains("exported but empty")
        ));
    }

    #[test]
    fn a_seal_key_is_exactly_3168_bytes() {
        assert_eq!(SEAL_KEY_BYTES, maknae_seal::SEAL_KEY_LEN);
        assert!(seal_key_bytes(Zeroizing::new(vec![7; SEAL_KEY_BYTES])).is_ok());
        assert!(seal_key_from_hex(&"07".repeat(SEAL_KEY_BYTES)).is_ok());
        for n in [0, 512, SEAL_KEY_BYTES - 1, SEAL_KEY_BYTES + 1] {
            for (from, got) in [
                (
                    "credential",
                    seal_key_bytes(Zeroizing::new(vec![7; n])).err(),
                ),
                ("hex", seal_key_from_hex(&"07".repeat(n)).err()),
            ] {
                assert!(
                    matches!(got, Some(VaultError::SealKey("not exactly 3168 bytes"))),
                    "{n} bytes from {from}: {got:?}"
                );
            }
        }
    }

    #[test]
    fn the_hex_the_enroller_writes_is_the_hex_the_reader_accepts() {
        let key = maknae_seal::SealPrivateKey::generate().unwrap();
        let bytes = key.to_bytes().unwrap();
        let bytes = bytes.expose();
        assert_eq!(bytes.len(), SEAL_KEY_BYTES);
        let hex = seal_key_to_hex(bytes).unwrap();
        assert_eq!(hex.expose().len(), 2 * SEAL_KEY_BYTES);
        let back = seal_key_from_hex(hex.expose()).unwrap();
        assert!(back.expose() == bytes);
        let (small, small_bytes) = (encode_hex(&[1, 2, 3]), decode_hex(b"010203").unwrap());
        assert_eq!((small.capacity(), small_bytes.capacity()), (6, 3));
        let encoded = encode_hex(bytes);
        assert_eq!(encoded.capacity(), encoded.len());
        assert_eq!(encoded.len(), 2 * bytes.len());
        let decoded = decode_hex(encoded.as_bytes()).unwrap();
        assert_eq!(decoded.capacity(), decoded.len());
        assert_eq!(decoded.as_slice(), bytes);
        assert_eq!(
            seal_key_to_hex(&[0x00, 0x0f, 0xa5, 0xff]).unwrap().expose(),
            "000fa5ff"
        );
        assert_eq!(
            decode_hex(b"000fa5ff").unwrap().as_slice(),
            [0x00, 0x0f, 0xa5, 0xff]
        );
        assert_eq!(decode_hex(b"09af").unwrap().as_slice(), [0x09, 0xaf]);
        let mut mixed = "09af".repeat(SEAL_KEY_BYTES / 2);
        mixed.replace_range(..4, "000f");
        let got = seal_key_from_hex(&mixed).unwrap();
        assert_eq!(got.expose().len(), SEAL_KEY_BYTES);
        assert_eq!(got.expose()[..4], [0x00, 0x0f, 0x09, 0xaf]);
    }

    #[test]
    fn one_half_alone_is_no_key() {
        let hex = "07".repeat(SEAL_KEY_BYTES);
        let (first, rest) = hex.split_at(SEAL_KEY_BYTES);
        let joined = seal_key_from_halves(first, Some(rest)).unwrap();
        assert_eq!(joined.expose(), vec![7; SEAL_KEY_BYTES]);
        assert_eq!(joined.expose().len(), SEAL_KEY_BYTES);
        assert!(matches!(
            seal_key_from_halves(first, None),
            Err(VaultError::SealKey(
                "one of its two keychain items is missing"
            ))
        ));
        assert!(matches!(
            seal_key_from_halves(first, Some(&rest[2..])),
            Err(VaultError::SealKey("not exactly 3168 bytes"))
        ));
    }

    #[test]
    fn the_halves_of_two_keys_join_to_no_key() {
        let hex = |k: &maknae_seal::SealPrivateKey| seal_key_to_hex(k.to_bytes().unwrap().expose());
        let (old, new) = (
            maknae_seal::SealPrivateKey::generate().unwrap(),
            maknae_seal::SealPrivateKey::generate().unwrap(),
        );
        let (old, new) = (hex(&old).unwrap(), hex(&new).unwrap());
        let mixed = seal_key_from_halves(
            &new.expose()[..SEAL_KEY_BYTES],
            Some(&old.expose()[SEAL_KEY_BYTES..]),
        )
        .unwrap();
        assert_eq!(
            maknae_seal::SealPrivateKey::from_bytes(mixed.expose()).unwrap_err(),
            maknae_seal::SealError::PrivateKey
        );
        let whole = seal_key_from_halves(
            &new.expose()[..SEAL_KEY_BYTES],
            Some(&new.expose()[SEAL_KEY_BYTES..]),
        )
        .unwrap();
        assert!(maknae_seal::SealPrivateKey::from_bytes(whole.expose()).is_ok());
    }

    #[test]
    fn malformed_seal_key_hex_is_refused() {
        let full = |lead: &str| format!("{lead}{}", "0".repeat(2 * SEAL_KEY_BYTES - lead.len()));
        let oversize = "00".repeat(SEAL_KEY_BYTES + 1);
        let odd = "0".repeat(2 * SEAL_KEY_BYTES - 1);
        for (bad, why) in [
            (String::new(), "not exactly 3168 bytes"),
            (odd, "not lower-case hexadecimal of even length"),
            (full("0g"), "not lower-case hexadecimal of even length"),
            (full("AB"), "not lower-case hexadecimal of even length"),
            (full("0A"), "not lower-case hexadecimal of even length"),
            (full("0 "), "not lower-case hexadecimal of even length"),
            (full("zz"), "not lower-case hexadecimal of even length"),
            (oversize, "not exactly 3168 bytes"),
        ] {
            assert!(
                matches!(seal_key_from_hex(&bad), Err(VaultError::SealKey(w)) if w == why),
                "{:?}",
                &bad[..bad.len().min(8)]
            );
        }
    }

    #[test]
    fn the_seal_key_holders_print_nothing_of_the_key() {
        let der = MaknaeSecretBytes::new(Zeroizing::new(vec![0xde, 0xad, 0xbe, 0xef])).unwrap();
        let hex = seal_key_to_hex(der.expose()).unwrap();
        assert_eq!(format!("{der:?}"), "MaknaeSecret(<redacted>)");
        assert_eq!(format!("{hex:?}"), "MaknaeSecret(<redacted>)");
        assert_eq!(
            format!("{:#?}", (&der, &hex)).matches("<redacted>").count(),
            2
        );
        for shown in [format!("{der:?}"), format!("{hex:?}")] {
            for leak in ["deadbeef", "222, 173", "de, ad", "DEADBEEF"] {
                assert!(!shown.contains(leak), "{shown}");
            }
        }
        assert_eq!(hex.expose(), "deadbeef");
    }

    #[test]
    fn the_graph_key_comes_from_its_own_credential_then_the_keychain() {
        let ptr = Path::new("/etc/maknae/private/maknaed-graph-key.keychain");
        assert_eq!(
            resolve_graph_key_source(Some("/run/credentials/maknaed.service"), Some(ptr)).unwrap(),
            GraphKeySource::CredentialsDirectory(PathBuf::from(
                "/run/credentials/maknaed.service/maknaed-graph-key"
            ))
        );
        assert_eq!(
            resolve_graph_key_source(None, Some(ptr)).unwrap(),
            GraphKeySource::Keychain(ptr.to_path_buf())
        );
        assert!(matches!(
            resolve_graph_key_source(None, None),
            Err(VaultError::GraphKeyAbsent(_))
        ));
        assert!(resolve_graph_key_source(None, None)
            .unwrap_err()
            .to_string()
            .ends_with("run `sudo maknae enroll`"));
        assert!(matches!(
            resolve_graph_key_source(Some(""), Some(ptr)),
            Err(VaultError::CredentialSource(m)) if m.contains("exported but empty")
        ));
        assert_eq!(GRAPH_KEY_CRED_NAME, "maknaed-graph-key");
        assert_eq!(GRAPH_KEY_BYTES, 32);
    }

    #[test]
    fn a_graph_key_is_exactly_32_bytes() {
        let bytes: Vec<u8> = (0u8..32).collect();
        assert_eq!(
            *graph_key_from_bytes(&bytes).unwrap().into_zeroizing(),
            *<&[u8; 32]>::try_from(bytes.as_slice()).unwrap()
        );
        for n in [0, 31, 33, 64] {
            assert!(
                matches!(
                    graph_key_from_bytes(&vec![7; n]),
                    Err(VaultError::GraphKey("not exactly 32 bytes"))
                ),
                "{n}"
            );
        }
    }

    #[test]
    fn a_graph_key_credential_read_is_classified_absent_malformed_or_refused() {
        let path = Path::new("/run/credentials/maknaed.service/maknaed-graph-key");
        let io = |kind: std::io::ErrorKind| {
            Err(VaultError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from(kind),
            })
        };
        let key: Vec<u8> = (1u8..=32).collect();
        assert_eq!(
            *graph_key_from_credential(path, Ok(Zeroizing::new(key.clone())))
                .unwrap()
                .into_zeroizing(),
            key[..]
        );
        assert!(matches!(
            graph_key_from_credential(path, Ok(Zeroizing::new(vec![1; 31]))),
            Err(VaultError::GraphKey(GRAPH_KEY_LENGTH))
        ));
        match graph_key_from_credential(path, io(std::io::ErrorKind::NotFound)) {
            Err(VaultError::GraphKeyAbsent(detail)) => assert_eq!(
                detail,
                "/run/credentials/maknaed.service/maknaed-graph-key does not exist"
            ),
            other => panic!("expected GraphKeyAbsent, got {other:?}"),
        }
        assert!(matches!(
            graph_key_from_credential(path, io(std::io::ErrorKind::FileTooLarge)),
            Err(VaultError::GraphKey(GRAPH_KEY_LENGTH))
        ));
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::IsADirectory,
            std::io::ErrorKind::Other,
        ] {
            match graph_key_from_credential(path, io(kind)) {
                Err(VaultError::Io { source, .. }) => assert_eq!(source.kind(), kind),
                other => panic!("expected Io for {kind:?}, got {other:?}"),
            }
        }
        assert!(matches!(
            graph_key_from_credential(path, Err(VaultError::Random)),
            Err(VaultError::Random)
        ));
    }

    #[test]
    fn the_graph_key_hex_is_64_lower_case_digits() {
        let hex = format!("000fa5ff{}", "19".repeat(28));
        let mut want = [0x19u8; 32];
        want[..4].copy_from_slice(&[0x00, 0x0f, 0xa5, 0xff]);
        assert_eq!(*graph_key_from_hex(&hex).unwrap().into_zeroizing(), want);
        let enrolled = seal_key_to_hex(&want).unwrap();
        assert_eq!(
            *graph_key_from_hex(enrolled.expose())
                .unwrap()
                .into_zeroizing(),
            want
        );
        let upper = hex.to_uppercase();
        let short = "ab".repeat(31);
        let long = "ab".repeat(33);
        let odd = format!("{}a", "ab".repeat(31));
        let spaced = format!("{} ", "ab".repeat(31));
        let not_hex = format!("{}zz", "ab".repeat(31));
        for bad in [
            "",
            upper.as_str(),
            short.as_str(),
            long.as_str(),
            odd.as_str(),
            spaced.as_str(),
            not_hex.as_str(),
        ] {
            assert!(
                matches!(
                    graph_key_from_hex(bad),
                    Err(VaultError::GraphKey(
                        "not 64 lower-case hexadecimal characters"
                    ))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn two_generated_graph_keys_differ_and_are_32_bytes() {
        let a = generate_graph_key().unwrap().into_zeroizing();
        let b = generate_graph_key().unwrap().into_zeroizing();
        assert_ne!(*a, *b);
        assert_ne!(*a, [0u8; GRAPH_KEY_BYTES]);
    }

    #[test]
    fn the_daemon_secret_id_comes_from_its_credential_or_the_kernels_keychain_pointer() {
        let etc = Path::new("/etc/maknae");
        assert_eq!(DAEMON_SECRET_ID_CRED_NAME, "maknaed-secret-id");
        assert_eq!(
            daemon_sealed_credential(etc),
            PathBuf::from("/etc/maknae/private/maknaed-secret-id.cred")
        );
        let unit = Path::new("/run/credentials/maknaed.service");
        for keychain in [false, true] {
            assert_eq!(
                daemon_secret_source_on(Some(unit), etc, keychain).unwrap(),
                DaemonSecretSource::CredentialsDirectory(PathBuf::from(
                    "/run/credentials/maknaed.service/maknaed-secret-id"
                ))
            );
        }
        assert_eq!(
            daemon_secret_source_on(None, etc, true).unwrap(),
            DaemonSecretSource::Keychain(PathBuf::from(
                "/etc/maknae/private/maknaed-secret-id.keychain"
            ))
        );
        assert!(matches!(
            daemon_secret_source_on(None, etc, false),
            Err(VaultError::CredentialSource(m)) if m.contains("$CREDENTIALS_DIRECTORY is unset") && m.contains("sudo maknae enroll")
        ));
        assert_eq!(
            resolve_daemon_secret_source(None, etc).is_ok(),
            cfg!(target_os = "macos"),
            "only macOS keeps maknaed's SecretID in a keychain"
        );
        assert_eq!(
            resolve_daemon_secret_source(Some(unit), etc).unwrap(),
            DaemonSecretSource::CredentialsDirectory(unit.join(DAEMON_SECRET_ID_CRED_NAME))
        );
    }

    #[test]
    fn an_exported_empty_credentials_directory_is_refused() {
        let etc = Path::new("/etc/maknae");
        for keychain in [false, true] {
            assert!(
                matches!(
                    daemon_secret_source_on(Some(Path::new("")), etc, keychain),
                    Err(VaultError::CredentialSource(m)) if m.contains("exported but empty")
                ),
                "{keychain}"
            );
        }
        assert!(resolve_daemon_secret_source(Some(Path::new("")), etc).is_err());
    }

    #[test]
    fn the_graph_key_prints_nothing_of_the_key() {
        let key = graph_key_from_bytes(&[0xde; 32]).unwrap();
        let shown = format!("{key:?}");
        assert_eq!(shown, "MaknaeSecret(<redacted>)");
        assert!(!shown.contains("222") && !shown.contains("de"), "{shown}");
    }
}
