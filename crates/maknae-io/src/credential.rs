use std::fmt;
use std::io;

use zeroize::Zeroizing;

use crate::filter::{FilterError, Source, ValueFilter};
use crate::host_memory::{RamLock, RamLocks};
use crate::{MaknaeSecret, MaknaeSecretBytes, SecretError, MAX_SECRET_BYTES};

/// A credential a front end holds to deliver to a tool. It never prints, copies or compares,
/// and its only encoding is the frame `deliver_to` and `send` write (#751).
///
/// ```
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = format!("{c:?}");
/// ```
///
/// ```compile_fail,E0277
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = format!("{c}");
/// ```
///
/// ```compile_fail,E0599
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = c.clone();
/// ```
///
/// ```compile_fail,E0616
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = &c.0;
/// ```
///
/// ```compile_fail,E0624
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = c.expose();
/// ```
///
/// ```compile_fail,E0369
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = c == c;
/// ```
///
/// ```compile_fail,E0277
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = serde_json::to_string(&c);
/// ```
///
/// ```
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = c;
/// ```
///
/// ```compile_fail,E0599
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// let _ = c.into_secret();
/// ```
pub struct DeliveredCredential(MaknaeSecretBytes);

impl MaknaeSecret<String> {
    pub fn into_delivered(self) -> DeliveredCredential {
        DeliveredCredential(self.into_utf8_bytes())
    }
}

impl MaknaeSecretBytes {
    pub fn into_delivered(self) -> DeliveredCredential {
        DeliveredCredential(self)
    }
}

impl DeliveredCredential {
    fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl fmt::Debug for DeliveredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeliveredCredential(<redacted>)")
    }
}

const PROXY_IDENTITY_LABEL: &str = "proxy-identity";
const PROXY_BASIC_LABEL: &str = "proxy-basic";
const PULL_IDENTITY_LABEL: &str = "pull-identity";
const PULL_BASIC_LABEL: &str = "pull-basic";
const IMAGE_PULL_PASSWORD_LABEL: &str = "image-pull-password";
pub const PROXY_USER: &str = "maknae";

fn proxy_basic(identity: &[u8]) -> Zeroizing<Vec<u8>> {
    use base64::Engine;
    let mut plain = Zeroizing::new(Vec::with_capacity(PROXY_USER.len() + 1 + identity.len()));
    plain.extend_from_slice(PROXY_USER.as_bytes());
    plain.push(b':');
    plain.extend_from_slice(identity);
    let mut out = Zeroizing::new(vec![0u8; plain.len().div_ceil(3) * 4]);
    let n = base64::engine::general_purpose::STANDARD
        .encode_slice(plain.as_slice(), out.as_mut_slice())
        .unwrap_or(0);
    out.truncate(n);
    out
}

pub const MAX_CREDENTIALS: usize = 16;
const MAX_NAME: usize = 64;
const FRAME_TAG: &[u8; 4] = b"MKLC";
const TAG_ENV: u8 = 1;
const TAG_GIT: u8 = 2;
const TAG_CARGO: u8 = 3;
const TAG_NETRC: u8 = 4;
const TAG_FILE: u8 = 5;
const TAG_PROXY: u8 = 6;
const TAG_PULL: u8 = 7;
const TAG_IMAGE_PULL: u8 = 8;
const HIJACK_ENV: [&str; 40] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "BASH_ENV",
    "ENV",
    "IFS",
    "SHELLOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "GCONV_PATH",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_GLOBAL",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTFLAGS",
    "PYTHONHOME",
    "NODE_PATH",
    "ZDOTDIR",
    "GIT_CONFIG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvVarName(String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileName(String);

/// Where a delivered credential is placed: a plug-in point the tool already supports
/// (ADR-0036 decision 13). The names are validated when the slot is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialSlot {
    EnvVar(EnvVarName),
    GitCredentialHelper,
    CargoCredentialProvider,
    Netrc,
    File(FileName),
    ImagePull,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotError {
    InvalidName,
    Refused,
}

impl CredentialSlot {
    /// A loader or shell variable is refused; the bound that matters is the signed
    /// obligation naming the slot (#755).
    pub fn env_var(name: &str) -> Result<Self, SlotError> {
        let mut bytes = name.bytes();
        let first_ok = matches!(bytes.next(), Some(b'A'..=b'Z' | b'_'));
        if !first_ok
            || name.len() > MAX_NAME
            || !bytes.all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_'))
        {
            return Err(SlotError::InvalidName);
        }
        let prefixed = ["LD_", "DYLD_", "MALLOC_", "GIT_CONFIG_"]
            .iter()
            .any(|p| name.starts_with(p));
        if prefixed || HIJACK_ENV.contains(&name) {
            return Err(SlotError::Refused);
        }
        Ok(Self::EnvVar(EnvVarName(name.to_owned())))
    }

    #[cfg(test)]
    pub(crate) fn env_var_unchecked(name: &str) -> Self {
        Self::EnvVar(EnvVarName(name.to_owned()))
    }

    pub fn file(name: &str) -> Result<Self, SlotError> {
        let charset = name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if name.is_empty() || name.len() > MAX_NAME || !charset || name.starts_with(['.', '-']) {
            return Err(SlotError::InvalidName);
        }
        Ok(Self::File(FileName(name.to_owned())))
    }

    fn tag(&self) -> u8 {
        match self {
            Self::EnvVar(_) => TAG_ENV,
            Self::GitCredentialHelper => TAG_GIT,
            Self::CargoCredentialProvider => TAG_CARGO,
            Self::Netrc => TAG_NETRC,
            Self::File(_) => TAG_FILE,
            Self::ImagePull => TAG_IMAGE_PULL,
        }
    }

    pub(crate) fn name(&self) -> &str {
        match self {
            Self::EnvVar(EnvVarName(n)) | Self::File(FileName(n)) => n,
            Self::GitCredentialHelper
            | Self::CargoCredentialProvider
            | Self::Netrc
            | Self::ImagePull => "",
        }
    }

    fn from_wire(tag: u8, name: &[u8]) -> Result<Self, DecodeError> {
        let named = |f: fn(&str) -> Result<Self, SlotError>| {
            std::str::from_utf8(name)
                .ok()
                .and_then(|n| f(n).ok())
                .ok_or(DecodeError::BadName)
        };
        let nameless = |slot: Self| {
            if name.is_empty() {
                Ok(slot)
            } else {
                Err(DecodeError::BadName)
            }
        };
        match tag {
            TAG_ENV => named(Self::env_var),
            TAG_GIT => nameless(Self::GitCredentialHelper),
            TAG_CARGO => nameless(Self::CargoCredentialProvider),
            TAG_NETRC => nameless(Self::Netrc),
            TAG_FILE => named(Self::file),
            TAG_IMAGE_PULL => nameless(Self::ImagePull),
            _ => Err(DecodeError::BadSlotTag),
        }
    }
}

/// The credentials half of a launch request: they travel beside the signed obligation,
/// bound by its invocation id (ADR-0036, amendment 2026-11-27, statement 2).
///
/// ```
/// use maknae_io::credential::{CredentialSlot, LaunchCredentials};
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let mut lc = LaunchCredentials::new([0; 16]);
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// c.deliver_to(&mut lc, CredentialSlot::Netrc).unwrap();
/// let _ = format!("{lc:?}");
/// ```
///
/// ```compile_fail,E0277
/// use maknae_io::credential::{CredentialSlot, LaunchCredentials};
/// use maknae_io::{MaknaeSecretBytes, Zeroizing};
/// let mut lc = LaunchCredentials::new([0; 16]);
/// let c = MaknaeSecretBytes::new(Zeroizing::new(b"t".to_vec())).unwrap().into_delivered();
/// c.deliver_to(&mut lc, CredentialSlot::Netrc).unwrap();
/// let _ = format!("{lc}");
/// ```
pub struct LaunchCredentials {
    invocation: [u8; 16],
    entries: Vec<(CredentialSlot, DeliveredCredential)>,
    proxy_identity: Option<DeliveredCredential>,
    pull_identity: Option<DeliveredCredential>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliverErrorKind {
    DuplicateSlot,
    TooMany,
}

#[derive(Debug)]
pub struct DeliverError {
    kind: DeliverErrorKind,
    credential: DeliveredCredential,
}

impl DeliverError {
    pub fn kind(&self) -> DeliverErrorKind {
        self.kind
    }

    pub fn into_credential(self) -> DeliveredCredential {
        self.credential
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    BadTag,
    TooMany,
    BadSlotTag,
    BadName,
    ValueTooLong,
    EmptyValue,
    DuplicateSlot,
    DuplicateProxyIdentity,
    DuplicatePullIdentity,
    Trailing,
    Process,
}

/// One frame: the 4-byte tag, the invocation, the count, at most `MAX_CREDENTIALS` entries of a
/// tag, a name, a length and the value, and at most one nameless entry each for the proxy
/// identity and the pull identity.
pub const MAX_FRAME: usize = 4
    + 16
    + 1
    + MAX_CREDENTIALS * (2 + MAX_NAME + 4 + MAX_SECRET_BYTES)
    + 2 * (2 + 4 + MAX_SECRET_BYTES);

#[derive(Debug)]
pub enum ReceiveError {
    NotBlocking,
    NoTimeout,
    TooLong,
    Io(io::Error),
    Decode(DecodeError),
}

impl DeliveredCredential {
    pub fn deliver_to(
        self,
        into: &mut LaunchCredentials,
        slot: CredentialSlot,
    ) -> Result<(), DeliverError> {
        let kind = if into.entries.iter().any(|(s, _)| *s == slot) {
            DeliverErrorKind::DuplicateSlot
        } else if into.entries.len() >= MAX_CREDENTIALS {
            DeliverErrorKind::TooMany
        } else {
            into.entries.push((slot, self));
            return Ok(());
        };
        Err(DeliverError {
            kind,
            credential: self,
        })
    }
}

impl DeliveredCredential {
    /// The proxy bearer is not a slot: it travels in the credential frame as its own entry, and
    /// a second one replaces the first.
    pub fn deliver_as_proxy_identity(self, into: &mut LaunchCredentials) {
        into.proxy_identity = Some(self);
    }

    /// The pull bearer is the helper's own: it never reaches the container, and a second one
    /// replaces the first.
    pub fn deliver_as_pull_identity(self, into: &mut LaunchCredentials) {
        into.pull_identity = Some(self);
    }
}

impl LaunchCredentials {
    pub fn new(invocation: [u8; 16]) -> Self {
        Self {
            invocation,
            entries: Vec::new(),
            proxy_identity: None,
            pull_identity: None,
        }
    }

    pub fn invocation(&self) -> [u8; 16] {
        self.invocation
    }

    pub fn carries_proxy_identity(&self) -> bool {
        self.proxy_identity.is_some()
    }

    /// False when no proxy identity travels.
    pub fn proxy_identity_is(&self, shape: impl FnOnce(&[u8]) -> bool) -> bool {
        self.proxy_identity
            .as_ref()
            .is_some_and(|id| shape(id.expose()))
    }

    pub fn carries_pull_identity(&self) -> bool {
        self.pull_identity.is_some()
    }

    /// A proxy or pull bearer travels in the frame.
    pub fn carries_identity(&self) -> bool {
        self.carries_proxy_identity() || self.carries_pull_identity()
    }

    /// False when no pull identity travels.
    pub fn pull_identity_is(&self, shape: impl FnOnce(&[u8]) -> bool) -> bool {
        self.pull_identity
            .as_ref()
            .is_some_and(|id| shape(id.expose()))
    }

    pub fn proxy_identity(&self) -> Option<&[u8]> {
        self.proxy_identity
            .as_ref()
            .map(DeliveredCredential::expose)
    }

    pub fn pull_identity(&self) -> Option<&[u8]> {
        self.pull_identity.as_ref().map(DeliveredCredential::expose)
    }

    pub fn image_pull_credential(&self) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(slot, _)| *slot == CredentialSlot::ImagePull)
            .map(|(_, c)| c.expose())
    }

    pub fn identities_are_distinct(&self) -> bool {
        match (&self.proxy_identity, &self.pull_identity) {
            (Some(a), Some(b)) => a.expose() != b.expose(),
            _ => true,
        }
    }

    pub fn slots(&self) -> impl Iterator<Item = &CredentialSlot> {
        self.entries.iter().map(|(slot, _)| slot)
    }

    pub(crate) fn placed_values(&self) -> impl Iterator<Item = (&CredentialSlot, &[u8])> {
        self.entries
            .iter()
            .filter(|(slot, _)| *slot != CredentialSlot::ImagePull)
            .map(|(slot, c)| (slot, c.expose()))
    }

    pub fn delivers_file(&self) -> bool {
        self.entries
            .iter()
            .any(|(slot, _)| matches!(slot, CredentialSlot::File(_)))
    }

    pub fn value_filter(&self) -> Result<ValueFilter, FilterError> {
        self.filter(false)
    }

    /// [`Self::value_filter`], with what a launch's journal may quote and its tool output
    /// never holds: the image-pull login, whole and its password alone, and the pull identity
    /// with its Basic form.
    pub fn journal_filter(&self) -> Result<ValueFilter, FilterError> {
        self.filter(true)
    }

    fn filter(&self, journal: bool) -> Result<ValueFilter, FilterError> {
        let placed: Vec<(&CredentialSlot, Zeroizing<Vec<u8>>)> = self
            .entries
            .iter()
            .filter(|(slot, _)| *slot == CredentialSlot::GitCredentialHelper)
            .map(|(slot, c)| (slot, c.expose(), crate::placement::git_placed(c.expose())))
            .filter(|(_, raw, placed)| *raw != placed.as_slice())
            .map(|(slot, _, placed)| (slot, placed))
            .collect();
        let mut builder = ValueFilter::builder();
        for (slot, credential) in &self.entries {
            builder = match slot {
                CredentialSlot::EnvVar(_)
                | CredentialSlot::GitCredentialHelper
                | CredentialSlot::CargoCredentialProvider
                | CredentialSlot::Netrc => {
                    builder.source(Source::Slot(slot.clone()), credential.expose())
                }
                CredentialSlot::ImagePull if journal => {
                    let password = credential
                        .expose()
                        .splitn(2, |b| *b == b':')
                        .nth(1)
                        .filter(|p| !p.is_empty());
                    let builder = builder.source(Source::Slot(slot.clone()), credential.expose());
                    match password {
                        Some(p) => builder.source(Source::Label(IMAGE_PULL_PASSWORD_LABEL), p),
                        None => builder,
                    }
                }
                CredentialSlot::File(_) | CredentialSlot::ImagePull => builder.skip(),
            };
        }
        for (slot, bytes) in &placed {
            builder = builder.source(Source::Slot((*slot).clone()), bytes);
        }
        let basic = self
            .proxy_identity
            .as_ref()
            .map(|id| proxy_basic(id.expose()));
        if let (Some(id), Some(basic)) = (&self.proxy_identity, &basic) {
            builder = builder
                .source(Source::Label(PROXY_IDENTITY_LABEL), id.expose())
                .source(Source::Label(PROXY_BASIC_LABEL), basic);
        }
        let pull_basic = self
            .pull_identity
            .as_ref()
            .filter(|_| journal)
            .map(|id| proxy_basic(id.expose()));
        if let (Some(id), Some(basic)) = (&self.pull_identity, &pull_basic) {
            builder = builder
                .source(Source::Label(PULL_IDENTITY_LABEL), id.expose())
                .source(Source::Label(PULL_BASIC_LABEL), basic);
        }
        builder.build()
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let len = FRAME_TAG.len()
            + self.invocation.len()
            + 1
            + self
                .entries
                .iter()
                .map(|(s, c)| 2 + s.name().len() + 4 + c.expose().len())
                .sum::<usize>()
            + self
                .proxy_identity
                .as_ref()
                .map_or(0, |c| 2 + 4 + c.expose().len())
            + self
                .pull_identity
                .as_ref()
                .map_or(0, |c| 2 + 4 + c.expose().len());
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(FRAME_TAG);
        out.extend_from_slice(&self.invocation);
        out.push(
            (self.entries.len()
                + usize::from(self.carries_proxy_identity())
                + usize::from(self.carries_pull_identity())) as u8,
        );
        let entries = self
            .entries
            .iter()
            .map(|(slot, cred)| (slot.tag(), slot.name(), cred))
            .chain(self.proxy_identity.iter().map(|cred| (TAG_PROXY, "", cred)))
            .chain(self.pull_identity.iter().map(|cred| (TAG_PULL, "", cred)));
        for (tag, name, cred) in entries {
            out.push(tag);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(cred.expose().len() as u32).to_be_bytes());
            out.extend_from_slice(cred.expose());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader(bytes);
        if r.take(FRAME_TAG.len())? != FRAME_TAG {
            return Err(DecodeError::BadTag);
        }
        let invocation: [u8; 16] = r.take(16)?.try_into().map_err(|_| DecodeError::Truncated)?;
        let count = usize::from(r.byte()?);
        if count > MAX_CREDENTIALS + 2 {
            return Err(DecodeError::TooMany);
        }
        let mut lc = Self::new(invocation);
        for _ in 0..count {
            let tag = r.byte()?;
            let name_len = usize::from(r.byte()?);
            let name = r.take(name_len)?;
            let slot = match tag {
                TAG_PROXY if !name.is_empty() => return Err(DecodeError::BadName),
                TAG_PULL if !name.is_empty() => return Err(DecodeError::BadName),
                TAG_PROXY | TAG_PULL => None,
                _ => Some(CredentialSlot::from_wire(tag, name)?),
            };
            let value_len =
                u32::from_be_bytes(r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?)
                    as usize;
            if value_len > MAX_SECRET_BYTES {
                return Err(DecodeError::ValueTooLong);
            }
            if value_len == 0 {
                return Err(DecodeError::EmptyValue);
            }
            let value = Zeroizing::new(r.take(value_len)?.to_vec());
            let cred = MaknaeSecretBytes::new(value)
                .map_err(|_: SecretError| DecodeError::Process)?
                .into_delivered();
            match slot {
                None if tag == TAG_PULL && lc.carries_pull_identity() => {
                    return Err(DecodeError::DuplicatePullIdentity)
                }
                None if tag == TAG_PULL => cred.deliver_as_pull_identity(&mut lc),
                None if lc.carries_proxy_identity() => {
                    return Err(DecodeError::DuplicateProxyIdentity)
                }
                None => cred.deliver_as_proxy_identity(&mut lc),
                Some(slot) => cred.deliver_to(&mut lc, slot).map_err(|e| match e.kind() {
                    DeliverErrorKind::DuplicateSlot => DecodeError::DuplicateSlot,
                    DeliverErrorKind::TooMany => DecodeError::TooMany,
                })?,
            }
        }
        if !r.0.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(lc)
    }
}

impl fmt::Debug for LaunchCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchCredentials")
            .field("slots", &self.slots().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.0.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
}

/// Launch credentials whose pages are pinned in RAM from `lock_in_ram` until drop, which wipes
/// every value before any page is released. They were not pinned while being received (ADR-0036,
/// amendment 2026-12-08, statement 9).
pub struct LockedCredentials {
    credentials: LaunchCredentials,
    locks: Vec<RamLock>,
    owner: RamLocks,
}

impl LaunchCredentials {
    pub fn lock_in_ram(mut self, locks: &RamLocks) -> io::Result<LockedCredentials> {
        let mut held = Vec::new();
        let values = self
            .entries
            .iter()
            .map(|(_, c)| c)
            .chain(self.proxy_identity.as_ref())
            .chain(self.pull_identity.as_ref());
        for c in values {
            match locks.lock(c.expose()) {
                Ok(l) => held.push(l),
                Err(e) => {
                    self.wipe(locks);
                    drop(held);
                    return Err(io::Error::new(
                        e.kind(),
                        "credential memory could not be locked (RLIMIT_MEMLOCK)",
                    ));
                }
            }
        }
        Ok(LockedCredentials {
            credentials: self,
            locks: held,
            owner: locks.clone(),
        })
    }

    fn wipe(&mut self, owner: &RamLocks) {
        self.entries.clear();
        self.proxy_identity = None;
        self.pull_identity = None;
        owner.wiped();
    }
}

impl LockedCredentials {
    pub fn credentials(&self) -> &LaunchCredentials {
        &self.credentials
    }

    /// Names the launch the credentials are for; the invocation is not secret, so no locked value
    /// moves.
    pub fn bind_to(&mut self, invocation: [u8; 16]) {
        self.credentials.invocation = invocation;
    }
}

impl Drop for LockedCredentials {
    fn drop(&mut self) {
        self.credentials.wipe(&self.owner);
        self.locks.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{LeakHook, Screened};
    use rustix::process::{getrlimit, Resource};
    use zeroize::Zeroizing;

    const SENTINEL: &str = "hunter2-sentinel-751";

    fn cred() -> DeliveredCredential {
        MaknaeSecretBytes::new(Zeroizing::new(SENTINEL.as_bytes().to_vec()))
            .unwrap()
            .into_delivered()
    }

    #[test]
    fn debug_prints_the_marker_only() {
        let shown = format!("{:?}", cred());
        assert_eq!(shown, "DeliveredCredential(<redacted>)");
        assert!(!shown.contains("hunter2"));
    }

    #[test]
    fn expose_returns_the_bytes() {
        assert_eq!(cred().expose(), SENTINEL.as_bytes());
    }

    #[test]
    fn a_text_secret_becomes_a_delivered_credential_without_a_copy() {
        let text = Zeroizing::new(SENTINEL.to_owned());
        let at = text.as_ptr();
        let c = MaknaeSecret::new(text).unwrap().into_delivered();
        assert_eq!(c.expose(), SENTINEL.as_bytes());
        assert_eq!(c.expose().as_ptr(), at);
    }

    #[test]
    fn constructing_one_denies_core_dumps() {
        let _ = cred();
        assert_eq!(getrlimit(Resource::Core).current, Some(0));
        #[cfg(target_os = "linux")]
        assert_eq!(
            rustix::process::dumpable_behavior().unwrap(),
            rustix::process::DumpableBehavior::NotDumpable
        );
    }

    fn slot_env(n: &str) -> CredentialSlot {
        CredentialSlot::env_var(n).unwrap()
    }

    fn sample() -> LaunchCredentials {
        let mut lc = LaunchCredentials::new([7; 16]);
        cred().deliver_to(&mut lc, slot_env("GH_TOKEN")).unwrap();
        MaknaeSecretBytes::new(Zeroizing::new(b"netrc-body".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut lc, CredentialSlot::Netrc)
            .unwrap();
        MaknaeSecretBytes::new(Zeroizing::new(b"file-body".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut lc, CredentialSlot::file("token.txt").unwrap())
            .unwrap();
        lc
    }

    const GH: &[u8] = b"ghp_AAAAaaaa1111BBBBbbbb2222CCCC";
    const NPM: &[u8] = b"npm_ZZZZzzzz9999YYYYyyyy8888XXXX";

    #[derive(Default)]
    struct Recorder {
        calls: usize,
        seen: Vec<Source>,
    }

    impl LeakHook for Recorder {
        fn leaked(&mut self, sources: &[Source]) {
            self.calls += 1;
            self.seen.clear();
            self.seen.extend_from_slice(sources);
        }
    }

    fn deliver(lc: &mut LaunchCredentials, slot: CredentialSlot, value: &[u8]) {
        MaknaeSecretBytes::new(Zeroizing::new(value.to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(lc, slot)
            .unwrap();
    }

    fn two_env() -> LaunchCredentials {
        let mut lc = LaunchCredentials::new([0; 16]);
        deliver(&mut lc, slot_env("GH_TOKEN"), GH);
        deliver(&mut lc, slot_env("NPM_TOKEN"), NPM);
        lc
    }

    fn output(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(parts.concat())
    }

    fn screened(lc: &LaunchCredentials, out: Zeroizing<Vec<u8>>) -> (Screened, Recorder) {
        let mut rec = Recorder::default();
        let s = lc.value_filter().unwrap().screen(out, &mut rec);
        (s, rec)
    }

    const IDENT: &[u8] = b"5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0001";

    fn with_identity(mut lc: LaunchCredentials) -> LaunchCredentials {
        MaknaeSecretBytes::new(Zeroizing::new(IDENT.to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_as_proxy_identity(&mut lc);
        lc
    }

    fn basic(identity: &[u8]) -> Vec<u8> {
        use base64::Engine;
        let plain = [b"maknae:".as_slice(), identity].concat();
        base64::engine::general_purpose::STANDARD
            .encode(plain)
            .into_bytes()
    }

    #[test]
    fn a_proxy_identity_is_not_a_slot_and_travels_in_the_frame() {
        let without = sample();
        let with = with_identity(sample());
        assert!(!without.carries_proxy_identity());
        assert!(with.carries_proxy_identity());
        assert_eq!(with.slots().count(), without.slots().count());
        assert_ne!(*with.encode(), *without.encode());
        let decoded = LaunchCredentials::decode(&with.encode()).unwrap();
        assert!(decoded.carries_proxy_identity());
        assert_eq!(decoded.slots().count(), without.slots().count());
        assert!(!LaunchCredentials::decode(&without.encode())
            .unwrap()
            .carries_proxy_identity());
        assert!(!format!("{with:?}").contains("5e17e1d0"));
    }

    #[test]
    fn the_proxy_identity_survives_the_wire() {
        let sent = with_identity(two_env());
        let bytes = sent.encode();
        assert_eq!(bytes.capacity(), bytes.len());
        let back = LaunchCredentials::decode(&bytes).unwrap();
        assert_eq!(back.proxy_identity(), Some(IDENT));
        assert_eq!(back.invocation(), sent.invocation());
        let values = |l: &LaunchCredentials| {
            l.entries
                .iter()
                .map(|(s, c)| (s.clone(), c.expose().to_vec()))
                .collect::<Vec<_>>()
        };
        assert_eq!(values(&back), values(&sent));
        let alone = with_identity(LaunchCredentials::new([4; 16]));
        let back = LaunchCredentials::decode(&alone.encode()).unwrap();
        assert_eq!(back.proxy_identity.unwrap().expose(), IDENT);
        assert_eq!(back.entries.len(), 0);
    }

    fn proxy_entry(value: &[u8]) -> Vec<u8> {
        let mut b = vec![TAG_PROXY, 0];
        b.extend_from_slice(&(value.len() as u32).to_be_bytes());
        b.extend_from_slice(value);
        b
    }

    #[test]
    fn a_second_proxy_identity_is_refused() {
        let mut two = one_env(b"GH_TOKEN", b"v");
        two[20] = 3;
        two.extend(proxy_entry(IDENT));
        two.extend(proxy_entry(b"other"));
        assert_eq!(
            LaunchCredentials::decode(&two).unwrap_err(),
            DecodeError::DuplicateProxyIdentity
        );
        let mut one = one_env(b"GH_TOKEN", b"v");
        one[20] = 2;
        one.extend(proxy_entry(IDENT));
        assert!(LaunchCredentials::decode(&one)
            .unwrap()
            .carries_proxy_identity());
    }

    #[test]
    fn a_malformed_proxy_identity_is_refused_with_its_reason() {
        let with = |entry: Vec<u8>| {
            let mut b = one_env(b"GH_TOKEN", b"v");
            b[20] = 2;
            b.extend(entry);
            LaunchCredentials::decode(&b).unwrap_err()
        };
        let mut named = vec![TAG_PROXY, 1, b'x'];
        named.extend_from_slice(&1u32.to_be_bytes());
        named.push(b'v');
        assert_eq!(with(named), DecodeError::BadName);
        assert_eq!(with(proxy_entry(b"")), DecodeError::EmptyValue);
        let mut long = vec![TAG_PROXY, 0];
        long.extend_from_slice(&(MAX_SECRET_BYTES as u32 + 1).to_be_bytes());
        assert_eq!(with(long), DecodeError::ValueTooLong);
    }

    #[test]
    fn seventeen_slots_are_refused_even_beside_room_for_the_identity() {
        let mut b = b"MKLC".to_vec();
        b.extend_from_slice(&[3; 16]);
        b.push(MAX_CREDENTIALS as u8 + 1);
        for i in 0..=MAX_CREDENTIALS {
            let name = format!("T{i:02}");
            b.extend_from_slice(&[TAG_ENV, name.len() as u8]);
            b.extend_from_slice(name.as_bytes());
            b.extend_from_slice(&1u32.to_be_bytes());
            b.push(b'v');
        }
        assert_eq!(
            LaunchCredentials::decode(&b).unwrap_err(),
            DecodeError::TooMany
        );
    }

    const PULL: &[u8] = b"a9b8c7d6e5f4a9b8c7d6e5f4a9b8c7d6e5f4a9b8c7d6e5f4a9b8c7d6e5f40002";

    fn secret(bytes: &[u8]) -> DeliveredCredential {
        MaknaeSecretBytes::new(Zeroizing::new(bytes.to_vec()))
            .unwrap()
            .into_delivered()
    }

    fn pull_entry(value: &[u8]) -> Vec<u8> {
        let mut b = vec![TAG_PULL, 0];
        b.extend_from_slice(&(value.len() as u32).to_be_bytes());
        b.extend_from_slice(value);
        b
    }

    #[test]
    fn a_frame_carries_an_identity_when_either_bearer_travels() {
        assert!(!sample().carries_identity());
        assert!(with_identity(sample()).carries_identity());
        let mut pulled = sample();
        secret(PULL).deliver_as_pull_identity(&mut pulled);
        assert!(pulled.carries_identity());
        let mut image = sample();
        secret(b"registry-secret")
            .deliver_to(&mut image, CredentialSlot::ImagePull)
            .unwrap();
        assert!(!image.carries_identity());
    }

    #[test]
    fn the_pull_identity_round_trips_and_a_duplicate_is_refused() {
        let mut sent = with_identity(two_env());
        secret(PULL).deliver_as_pull_identity(&mut sent);
        secret(b"registry-secret")
            .deliver_to(&mut sent, CredentialSlot::ImagePull)
            .unwrap();
        let bytes = sent.encode();
        assert_eq!(bytes.capacity(), bytes.len());
        let back = LaunchCredentials::decode(&bytes).unwrap();
        assert_eq!(back.pull_identity(), Some(PULL));
        assert_eq!(back.proxy_identity(), Some(IDENT));
        assert_eq!(
            back.image_pull_credential(),
            Some(b"registry-secret".as_slice())
        );
        assert_eq!(back.slots().count(), 3);
        assert!(!format!("{back:?}").contains("a9b8c7d6"));
        assert!(!LaunchCredentials::decode(&sample().encode())
            .unwrap()
            .carries_pull_identity());

        let mut two = one_env(b"GH_TOKEN", b"v");
        two[20] = 3;
        two.extend(pull_entry(PULL));
        two.extend(pull_entry(b"other"));
        assert_eq!(
            LaunchCredentials::decode(&two).unwrap_err(),
            DecodeError::DuplicatePullIdentity
        );
        let mut named = one_env(b"GH_TOKEN", b"v");
        named[20] = 2;
        named.extend([TAG_PULL, 1, b'x']);
        named.extend_from_slice(&1u32.to_be_bytes());
        named.push(b'v');
        assert_eq!(
            LaunchCredentials::decode(&named).unwrap_err(),
            DecodeError::BadName
        );
    }

    #[test]
    fn the_journal_filter_adds_the_image_pull_login_and_the_pull_identity() {
        use base64::Engine;
        const LOGIN: &[u8] = b"robot:sentinel-881-image-password";
        let mut lc = with_identity(two_env());
        secret(PULL).deliver_as_pull_identity(&mut lc);
        secret(LOGIN)
            .deliver_to(&mut lc, CredentialSlot::ImagePull)
            .unwrap();
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let percent = String::from("robot%3Asentinel-881-image-password");
        let pull_basic = b64(&[PROXY_USER.as_bytes(), b":", PULL].concat());
        let quoted = [
            String::from_utf8(LOGIN.to_vec()).unwrap(),
            String::from("sentinel-881-image-password"),
            b64(LOGIN),
            percent,
            String::from_utf8(PULL.to_vec()).unwrap(),
            pull_basic,
            String::from_utf8(GH.to_vec()).unwrap(),
        ];
        let journal = lc.journal_filter().unwrap();
        let tool = lc.value_filter().unwrap();
        for q in &quoted {
            let text = format!("said {q} here");
            assert_eq!(journal.redact_text(&text), "said <redacted> here", "{q}");
        }
        for q in &quoted[..6] {
            let text = format!("said {q} here");
            assert_eq!(tool.redact_text(&text), text, "{q}");
        }
    }

    #[test]
    fn the_pull_identity_stays_out_of_the_value_filter_and_the_placed_values() {
        let mut lc = with_identity(two_env());
        secret(PULL).deliver_as_pull_identity(&mut lc);
        secret(b"registry-secret")
            .deliver_to(&mut lc, CredentialSlot::ImagePull)
            .unwrap();
        let (screened, _) = screened(&lc, output(&[b"x", PULL, b"registry-secret"]));
        assert!(matches!(screened, Screened::Clean(_)), "{screened:?}");
        assert_eq!(lc.placed_values().count(), 2);
        assert!(lc.identities_are_distinct());
        secret(IDENT).deliver_as_pull_identity(&mut lc);
        assert!(!lc.identities_are_distinct());
    }

    #[test]
    fn the_pull_identity_is_pinned_and_wiped() {
        use crate::host_memory::LockEvent;
        let mut lc = LaunchCredentials::new([5; 16]);
        secret(PULL).deliver_as_pull_identity(&mut lc);
        let (locks, trace) = RamLocks::traced(None);
        let locked = lc.lock_in_ram(&locks).unwrap();
        assert!(locked.credentials().carries_pull_identity());
        let t = trace.lock().unwrap().clone();
        assert_eq!(
            t.iter().filter(|e| matches!(e, LockEvent::Lock(_))).count(),
            1
        );
        drop(locked);
        let t = trace.lock().unwrap().clone();
        assert!(t.contains(&LockEvent::Wipe));

        let (locks, _) = RamLocks::traced(None);
        let mut lc = LaunchCredentials::new([5; 16]);
        secret(PULL).deliver_as_pull_identity(&mut lc);
        lc.wipe(&locks);
        assert!(!lc.carries_pull_identity());
    }

    #[test]
    fn the_proxy_identity_is_shown_only_to_its_shape_check() {
        let with = with_identity(sample());
        assert!(with.proxy_identity_is(|id| id == IDENT));
        assert!(!with.proxy_identity_is(|id| id != IDENT));
        assert!(!sample().proxy_identity_is(|_| true));
        assert_eq!(sample().proxy_identity(), None);
    }

    #[test]
    fn the_pull_identity_is_shown_only_to_its_shape_check() {
        let mut with = sample();
        secret(PULL).deliver_as_pull_identity(&mut with);
        assert!(with.pull_identity_is(|id| id == PULL));
        assert!(!with.pull_identity_is(|id| id != PULL));
        assert!(!sample().pull_identity_is(|_| true));
    }

    #[test]
    fn a_second_proxy_identity_replaces_the_first() {
        let lc = with_identity(with_identity(LaunchCredentials::new([1; 16])));
        assert_eq!(lc.proxy_identity.unwrap().expose(), IDENT);
    }

    #[test]
    fn output_with_the_proxy_identity_or_its_basic_form_is_withheld() {
        let lc = with_identity(two_env());
        let basic = basic(IDENT);
        for text in [
            output(&[b"id=", IDENT, b"\n"]),
            output(&[b"Proxy-Authorization: Basic ", &basic, b"\r\n"]),
            output(&[b"http://maknae:", IDENT, b"@127.0.0.1:3128"]),
        ] {
            let len = text.len();
            let (s, rec) = screened(&lc, text);
            assert!(
                matches!(s, Screened::Withheld { len: l } if l == len),
                "{s:?}"
            );
            assert_eq!(rec.calls, 1);
        }
        let (s, _) = screened(&lc, output(&[b"nothing to see"]));
        assert!(matches!(s, Screened::Clean(_)), "{s:?}");
    }

    #[test]
    fn the_basic_form_alone_is_reported_as_its_own_source() {
        let lc = with_identity(LaunchCredentials::new([0; 16]));
        let mut text = basic(IDENT);
        text.splice(0..0, *b"Basic ");
        let (s, rec) = screened(&lc, output(&[&text]));
        assert!(matches!(s, Screened::Withheld { .. }), "{s:?}");
        assert!(rec.seen.contains(&Source::Label("proxy-basic")));
    }

    #[test]
    fn output_echoing_one_credential_is_withheld_and_its_slot_reported() {
        let lc = two_env();
        for (value, name) in [(GH, "GH_TOKEN"), (NPM, "NPM_TOKEN")] {
            let out = output(&[b"token is ", value, b"\n"]);
            let len = out.len();
            let (s, rec) = screened(&lc, out);
            assert!(
                matches!(s, Screened::Withheld { len: l } if l == len),
                "{s:?}"
            );
            assert_eq!(rec.calls, 1);
            assert_eq!(rec.seen, [Source::Slot(slot_env(name))]);
            let shown = format!("{:?}", rec.seen);
            assert!(!shown.contains(std::str::from_utf8(&value[..16]).unwrap()));
        }
    }

    #[test]
    fn two_credentials_in_one_output_are_reported_once_in_one_call() {
        let (s, rec) = screened(&two_env(), output(&[NPM, b" ", GH, b" ", NPM, GH]));
        let len = 2 * (GH.len() + NPM.len()) + 2;
        assert!(
            matches!(s, Screened::Withheld { len: l } if l == len),
            "{s:?}"
        );
        assert_eq!(rec.calls, 1);
        assert_eq!(
            rec.seen,
            [
                Source::Slot(slot_env("NPM_TOKEN")),
                Source::Slot(slot_env("GH_TOKEN"))
            ]
        );
    }

    #[test]
    fn clean_output_is_returned_unchanged_and_not_reported() {
        let out = output(&[b"ok ", &GH[..15], b" ", &NPM[1..16], b" done"]);
        let expected = out.to_vec();
        let at = out.as_ptr();
        let (s, rec) = screened(&two_env(), out);
        let Screened::Clean(back) = s else {
            panic!("withheld clean output");
        };
        assert_eq!(*back, expected);
        assert_eq!(back.as_ptr(), at);
        assert_eq!(rec.calls, 0);
        assert!(rec.seen.is_empty());
    }

    #[test]
    fn output_ending_in_a_value_s_prefix_is_clean() {
        let lc = two_env();
        for n in [1, 15] {
            let (s, rec) = screened(&lc, output(&[b"partial ", &GH[..n]]));
            assert!(matches!(s, Screened::Clean(_)), "{n}");
            assert_eq!(rec.calls, 0, "{n}");
        }
    }

    fn token_slots() -> [(CredentialSlot, &'static [u8]); 4] {
        [
            (slot_env("TOOL_TOKEN"), b"envSLOTsecret0000envSLOT"),
            (
                CredentialSlot::GitCredentialHelper,
                b"protocol=https host=example password=gitHELPERsecret0001",
            ),
            (
                CredentialSlot::CargoCredentialProvider,
                b"cargoPROVIDERsecret0002cargoPROVIDER",
            ),
            (
                CredentialSlot::Netrc,
                b"machine example login u password netrcSECRET0003",
            ),
        ]
    }

    #[test]
    fn a_git_credential_is_screened_as_it_is_placed_at_every_length() {
        let long: Vec<u8> = b"a/".repeat(2100);
        let long_placed = b"a%2F".repeat(2100);
        for (value, placed) in [
            (&b"ab/cdEFG"[..], &b"ab%2FcdEFG"[..]),
            (b"p@ss:word/12", b"p%40ss%3Aword%2F12"),
            (&long[..], &long_placed[..]),
        ] {
            let mut lc = LaunchCredentials::new([0; 16]);
            deliver(&mut lc, CredentialSlot::GitCredentialHelper, value);
            let f = lc.value_filter().unwrap();
            assert_eq!((f.skipped(), f.too_short()), (0, 0), "{}", value.len());
            let mut rec = Recorder::default();
            let s = f.screen(output(&[b"https://maknae:", placed, b"@host\n"]), &mut rec);
            assert!(matches!(s, Screened::Withheld { .. }), "{}", value.len());
            assert_eq!(
                rec.seen,
                [Source::Slot(CredentialSlot::GitCredentialHelper)],
                "{}",
                value.len()
            );
            assert_eq!(
                crate::placement::git_placed(value).as_slice(),
                placed,
                "the filter indexes what placement writes"
            );
        }
        let mut lc = LaunchCredentials::new([0; 16]);
        deliver(&mut lc, CredentialSlot::Netrc, b"ab/cdEFG");
        let (s, _) = screened(&lc, output(&[b"ab%2FcdEFG"]));
        assert!(
            matches!(s, Screened::Clean(_)),
            "only the git placement is percent-encoded"
        );
    }

    #[test]
    fn each_token_slot_is_indexed() {
        for (slot, value) in token_slots() {
            let value = &value[..20];
            let mut lc = LaunchCredentials::new([0; 16]);
            deliver(&mut lc, slot.clone(), value);
            let f = lc.value_filter().unwrap();
            assert_eq!(f.skipped(), 0, "{slot:?}");
            let mut rec = Recorder::default();
            let s = f.screen(output(&[b"echo ", value]), &mut rec);
            assert!(matches!(s, Screened::Withheld { .. }), "{slot:?}");
            assert_eq!(rec.seen, [Source::Slot(slot.clone())], "{slot:?}");
        }
    }

    #[test]
    fn a_file_slot_is_still_skipped_and_reported() {
        let value = b"fileSLOTsecret0004fileSLOTsecret0004";
        let mut lc = LaunchCredentials::new([0; 16]);
        deliver(&mut lc, slot_env("GH_TOKEN"), GH);
        deliver(&mut lc, CredentialSlot::file("token.txt").unwrap(), value);
        let f = lc.value_filter().unwrap();
        assert_eq!(f.skipped(), 1);
        let mut rec = Recorder::default();
        let s = f.screen(output(&[b"echo ", value]), &mut rec);
        assert!(matches!(s, Screened::Clean(_)));
        assert_eq!(rec.calls, 0);
        assert_eq!(format!("{f:?}"), "ValueFilter(1 values)");
    }

    #[test]
    fn an_image_pull_slot_is_skipped() {
        let mut lc = two_env();
        deliver(
            &mut lc,
            CredentialSlot::ImagePull,
            b"pullSECRET00000000pull",
        );
        let f = lc.value_filter().unwrap();
        assert_eq!((f.skipped(), f.too_short()), (1, 0));
        deliver(&mut lc, CredentialSlot::Netrc, b"s767tok");
        let f = lc.value_filter().unwrap();
        assert_eq!((f.skipped(), f.too_short()), (2, 1));
    }

    #[test]
    fn delivers_file_is_true_only_with_a_file_slot() {
        assert!(!LaunchCredentials::new([0; 16]).delivers_file());
        assert!(!two_env().delivers_file());
        let mut lc = LaunchCredentials::new([0; 16]);
        for (slot, value) in token_slots() {
            deliver(&mut lc, slot, value);
        }
        deliver(
            &mut lc,
            CredentialSlot::ImagePull,
            b"pullSECRET00000000pull",
        );
        assert!(!lc.delivers_file());
        deliver(
            &mut lc,
            CredentialSlot::file("t.txt").unwrap(),
            b"fileSECRET0000000file",
        );
        assert!(lc.delivers_file());
    }

    #[test]
    fn an_empty_set_screens_everything_clean() {
        let lc = LaunchCredentials::new([0; 16]);
        let (s, rec) = screened(&lc, output(&[GH]));
        let Screened::Clean(back) = s else {
            panic!("withheld with no credentials");
        };
        assert_eq!(*back, GH);
        assert_eq!(rec.calls, 0);
    }

    #[test]
    fn env_var_names_are_validated_and_hijack_names_refused() {
        for ok in ["GH_TOKEN", "_X", "A1", &"A".repeat(64)] {
            assert!(CredentialSlot::env_var(ok).is_ok(), "{ok}");
        }
        for bad in ["", "gh_token", "1A", "A-B", &"A".repeat(65)] {
            assert_eq!(
                CredentialSlot::env_var(bad),
                Err(SlotError::InvalidName),
                "{bad}"
            );
        }
        for refused in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "MALLOC_CONF",
            "GIT_CONFIG_COUNT",
            "HOME",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "GIT_SSH_COMMAND",
            "PATH",
            "BASH_ENV",
            "ENV",
            "IFS",
            "SHELLOPTS",
            "PS4",
        ] {
            assert_eq!(
                CredentialSlot::env_var(refused),
                Err(SlotError::Refused),
                "{refused}"
            );
        }
    }

    #[test]
    fn file_names_are_validated() {
        for ok in ["token.txt", "a", "x-y_z.1", &"a".repeat(64)] {
            assert!(CredentialSlot::file(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "../x", "a b", &"a".repeat(65)] {
            assert_eq!(
                CredentialSlot::file(bad),
                Err(SlotError::InvalidName),
                "{bad}"
            );
        }
    }

    #[test]
    fn deliver_to_refuses_a_duplicate_slot_and_returns_the_credential() {
        let mut lc = sample();
        let err = cred()
            .deliver_to(&mut lc, CredentialSlot::Netrc)
            .unwrap_err();
        assert_eq!(err.kind(), DeliverErrorKind::DuplicateSlot);
        assert_eq!(err.into_credential().expose(), SENTINEL.as_bytes());
    }

    #[test]
    fn deliver_to_refuses_the_seventeenth() {
        let mut lc = LaunchCredentials::new([0; 16]);
        for i in 0..MAX_CREDENTIALS {
            cred()
                .deliver_to(&mut lc, slot_env(&format!("T{i}")))
                .unwrap();
        }
        let err = cred().deliver_to(&mut lc, slot_env("T99")).unwrap_err();
        assert_eq!(err.kind(), DeliverErrorKind::TooMany);
    }

    #[test]
    fn encode_then_decode_returns_the_same_invocation_slots_and_values() {
        let lc = sample();
        let back = LaunchCredentials::decode(&lc.encode()).unwrap();
        assert_eq!(back.invocation(), [7; 16]);
        assert_eq!(
            back.slots().collect::<Vec<_>>(),
            lc.slots().collect::<Vec<_>>()
        );
        let values = |l: &LaunchCredentials| {
            l.entries
                .iter()
                .map(|(_, c)| c.expose().to_vec())
                .collect::<Vec<_>>()
        };
        assert_eq!(values(&back), values(&lc));
    }

    #[test]
    fn encode_allocates_exactly_once() {
        let bytes = sample().encode();
        assert_eq!(bytes.capacity(), bytes.len());
    }

    #[test]
    fn launch_credentials_debug_shows_slots_never_values() {
        let shown = format!("{:?}", sample());
        assert!(shown.contains("GH_TOKEN") && shown.contains("Netrc"));
        assert!(
            !shown.contains("hunter2")
                && !shown.contains("netrc-body")
                && !shown.contains("file-body")
        );
    }

    fn one_env(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut b = b"MKLC".to_vec();
        b.extend_from_slice(&[3; 16]);
        b.push(1);
        b.push(TAG_ENV);
        b.push(name.len() as u8);
        b.extend_from_slice(name);
        b.extend_from_slice(&(value.len() as u32).to_be_bytes());
        b.extend_from_slice(value);
        b
    }

    #[test]
    fn decode_refuses_each_malformed_input_with_its_reason() {
        assert!(LaunchCredentials::decode(&one_env(b"GH_TOKEN", b"v")).is_ok());
        let mut bad_tag = one_env(b"GH_TOKEN", b"v");
        bad_tag[0] = b'X';
        let mut count19 = one_env(b"GH_TOKEN", b"v");
        count19[20] = 19;
        let mut slot_tag = one_env(b"GH_TOKEN", b"v");
        slot_tag[21] = 99;
        let mut named_netrc = one_env(b"GH_TOKEN", b"v");
        named_netrc[21] = TAG_NETRC;
        let mut too_long = one_env(b"GH_TOKEN", b"v");
        let at = 21 + 2 + 8;
        too_long[at..at + 4].copy_from_slice(&(MAX_SECRET_BYTES as u32 + 1).to_be_bytes());
        let mut trailing = one_env(b"GH_TOKEN", b"v");
        trailing.push(0);
        let mut dup = one_env(b"GH_TOKEN", b"v");
        dup[20] = 2;
        dup.extend_from_slice(&one_env(b"GH_TOKEN", b"w")[21..]);
        let cases: Vec<(&str, Vec<u8>, DecodeError)> = vec![
            ("bad tag", bad_tag, DecodeError::BadTag),
            ("count 19", count19, DecodeError::TooMany),
            ("unknown slot tag", slot_tag, DecodeError::BadSlotTag),
            (
                "a name on a nameless slot",
                named_netrc,
                DecodeError::BadName,
            ),
            ("value over the max", too_long, DecodeError::ValueTooLong),
            (
                "empty value",
                one_env(b"GH_TOKEN", b""),
                DecodeError::EmptyValue,
            ),
            ("trailing byte", trailing, DecodeError::Trailing),
            ("duplicate slot", dup, DecodeError::DuplicateSlot),
            (
                "bad env name",
                one_env(b"gh-token", b"v"),
                DecodeError::BadName,
            ),
            (
                "hijack env name",
                one_env(b"LD_PRELOAD", b"v"),
                DecodeError::BadName,
            ),
            (
                "bad file name",
                {
                    let mut b = one_env(b"../x", b"v");
                    b[21] = TAG_FILE;
                    b
                },
                DecodeError::BadName,
            ),
        ];
        for (what, bytes, want) in cases {
            assert_eq!(
                LaunchCredentials::decode(&bytes).unwrap_err(),
                want,
                "{what}"
            );
        }
        let good = one_env(b"GH_TOKEN", b"v");
        for cut in 0..good.len() {
            assert_eq!(
                LaunchCredentials::decode(&good[..cut]).unwrap_err(),
                DecodeError::Truncated,
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn decode_never_panics_on_arbitrary_bytes() {
        let good = sample().encode().to_vec();
        for i in 0..good.len() {
            for flip in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut b = good.clone();
                b[i] ^= flip;
                let _ = LaunchCredentials::decode(&b);
            }
        }
    }

    fn largest() -> LaunchCredentials {
        let mut lc = LaunchCredentials::new([1; 16]);
        for i in 0..MAX_CREDENTIALS {
            let name = format!("T{i:02}{}", "A".repeat(MAX_NAME - 3));
            MaknaeSecretBytes::new(Zeroizing::new(vec![b'v'; MAX_SECRET_BYTES]))
                .unwrap()
                .into_delivered()
                .deliver_to(&mut lc, CredentialSlot::env_var(&name).unwrap())
                .unwrap();
        }
        MaknaeSecretBytes::new(Zeroizing::new(vec![b'p'; MAX_SECRET_BYTES]))
            .unwrap()
            .into_delivered()
            .deliver_as_proxy_identity(&mut lc);
        MaknaeSecretBytes::new(Zeroizing::new(vec![b'q'; MAX_SECRET_BYTES]))
            .unwrap()
            .into_delivered()
            .deliver_as_pull_identity(&mut lc);
        lc
    }

    #[test]
    fn the_largest_bundle_encodes_to_exactly_the_frame_bound_and_decodes() {
        let bytes = largest().encode();
        assert_eq!(bytes.len(), MAX_FRAME);
        let back = LaunchCredentials::decode(&bytes).unwrap();
        assert_eq!(back.slots().count(), MAX_CREDENTIALS);
        assert!(back.carries_proxy_identity());
    }

    #[test]
    fn the_largest_bundle_carries_every_kind_of_entry_at_its_longest() {
        let LaunchCredentials {
            invocation: _,
            entries,
            proxy_identity,
            pull_identity,
        } = largest();
        assert!(proxy_identity.is_some() && pull_identity.is_some());
        let longest = |slot: &CredentialSlot| match slot {
            CredentialSlot::EnvVar(_) | CredentialSlot::File(_) => MAX_NAME,
            CredentialSlot::GitCredentialHelper
            | CredentialSlot::CargoCredentialProvider
            | CredentialSlot::Netrc
            | CredentialSlot::ImagePull => 0,
        };
        assert_eq!(entries.len(), MAX_CREDENTIALS);
        for (slot, cred) in &entries {
            assert_eq!(slot.name().len(), longest(slot));
            assert_eq!(slot.name().len(), MAX_NAME);
            assert_eq!(cred.expose().len(), MAX_SECRET_BYTES);
        }
    }

    #[test]
    fn every_nameless_slot_round_trips() {
        let mut lc = LaunchCredentials::new([2; 16]);
        for slot in [
            CredentialSlot::GitCredentialHelper,
            CredentialSlot::CargoCredentialProvider,
            CredentialSlot::Netrc,
        ] {
            cred().deliver_to(&mut lc, slot).unwrap();
        }
        let back = LaunchCredentials::decode(&lc.encode()).unwrap();
        assert_eq!(
            back.slots().collect::<Vec<_>>(),
            lc.slots().collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_largest_frame_travels_over_a_socket() {
        let (mut a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        for s in [&a, &b] {
            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            s.set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
        }
        let sender = std::thread::spawn(move || largest().send(&mut a));
        let got = LaunchCredentials::receive(&mut b).unwrap();
        sender.join().unwrap().unwrap();
        assert_eq!(got.slots().count(), MAX_CREDENTIALS);
        assert!(got.carries_proxy_identity());
    }

    #[test]
    fn file_names_that_hide_or_look_like_options_are_refused() {
        for bad in [".netrc", ".git-credentials", ".bashrc", "-rf", "-"] {
            assert_eq!(
                CredentialSlot::file(bad),
                Err(SlotError::InvalidName),
                "{bad}"
            );
        }
    }

    #[test]
    fn more_hijack_names_are_refused() {
        for refused in [
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GIT_PROXY_COMMAND",
            "GIT_EXTERNAL_DIFF",
            "GIT_PAGER",
            "PAGER",
            "EDITOR",
            "VISUAL",
            "RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "RUSTFLAGS",
            "PYTHONHOME",
            "NODE_PATH",
            "ZDOTDIR",
            "GIT_CONFIG",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
        ] {
            assert_eq!(
                CredentialSlot::env_var(refused),
                Err(SlotError::Refused),
                "{refused}"
            );
        }
        assert!(CredentialSlot::env_var("CARGO_REGISTRY_TOKEN").is_ok());
    }
    fn two() -> LaunchCredentials {
        let mut lc = LaunchCredentials::new([5; 16]);
        cred().deliver_to(&mut lc, CredentialSlot::Netrc).unwrap();
        cred()
            .deliver_to(&mut lc, CredentialSlot::env_var("TOKEN_A").unwrap())
            .unwrap();
        cred().deliver_as_proxy_identity(&mut lc);
        lc
    }

    #[test]
    fn locked_credentials_wipe_before_unlocking() {
        use crate::host_memory::LockEvent;
        let (locks, trace) = RamLocks::traced(None);
        let locked = two().lock_in_ram(&locks).unwrap();
        assert!(locked.credentials().carries_proxy_identity());
        assert_eq!(locked.credentials().slots().count(), 2);
        assert!(trace
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, LockEvent::Lock(_))));
        assert!(!trace.lock().unwrap().contains(&LockEvent::Wipe));
        drop(locked);
        let t = trace.lock().unwrap().clone();
        let wipe = t.iter().position(|e| *e == LockEvent::Wipe).unwrap();
        let first_unlock = t
            .iter()
            .position(|e| matches!(e, LockEvent::Unlock(_)))
            .unwrap();
        assert!(wipe < first_unlock, "{t:?}");
        assert!(t
            .iter()
            .all(|e| !matches!(e, LockEvent::Unlock(_))
                || t.iter().position(|x| x == e).unwrap() > wipe));
    }

    #[test]
    fn binding_locked_credentials_names_the_launch_and_moves_no_value() {
        use crate::host_memory::LockEvent;
        let (locks, trace) = RamLocks::traced(None);
        let mut locked = two().lock_in_ram(&locks).unwrap();
        let before = trace.lock().unwrap().clone();
        let value = locked.credentials().proxy_identity().unwrap().as_ptr();
        locked.bind_to([0x87; 16]);
        assert_eq!(locked.credentials().invocation(), [0x87; 16]);
        assert_eq!(&locked.credentials().encode()[4..20], &[0x87; 16]);
        assert_eq!(
            locked.credentials().proxy_identity().unwrap().as_ptr(),
            value
        );
        assert_eq!(locked.credentials().slots().count(), 2);
        assert_eq!(*trace.lock().unwrap(), before);
        assert!(!before.contains(&LockEvent::Wipe));
    }

    #[test]
    fn credentials_without_values_lock_nothing() {
        let (locks, trace) = RamLocks::traced(None);
        let locked = LaunchCredentials::new([1; 16]).lock_in_ram(&locks).unwrap();
        drop(locked);
        assert_eq!(
            *trace.lock().unwrap(),
            [crate::host_memory::LockEvent::Wipe]
        );
    }

    #[test]
    fn a_failed_lock_refuses_with_the_rlimit_diagnostic_and_releases_what_it_held() {
        use crate::host_memory::LockEvent;
        let (locks, trace) = RamLocks::traced(Some(1));
        let e = two().lock_in_ram(&locks).err().unwrap();
        assert_eq!(
            e.to_string(),
            "credential memory could not be locked (RLIMIT_MEMLOCK)"
        );
        assert_eq!(e.raw_os_error(), None);
        let t = trace.lock().unwrap().clone();
        assert!(t.iter().any(|e| matches!(e, LockEvent::Lock(_))));
        let wipe = t.iter().position(|e| *e == LockEvent::Wipe).unwrap();
        let unlock = t
            .iter()
            .position(|e| matches!(e, LockEvent::Unlock(_)))
            .unwrap();
        assert!(wipe < unlock, "{t:?}");
    }
    #[test]
    fn wiping_empties_every_credential() {
        let (locks, trace) = RamLocks::traced(None);
        let mut lc = two();
        lc.wipe(&locks);
        assert_eq!(
            *trace.lock().unwrap(),
            [crate::host_memory::LockEvent::Wipe]
        );
        assert_eq!(lc.slots().count(), 0);
        assert!(!lc.carries_proxy_identity());
    }
}
