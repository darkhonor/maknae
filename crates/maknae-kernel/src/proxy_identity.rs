//! The per-invocation proxy identity (#566): minted when a proxy-network launch is signed,
//! resolved by the proxy socket. Only `sha256(raw)` is kept.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use maknae_config::{AgentId, Site};
use maknae_io::Zeroizing;
use maknae_proto::desired::WorkScope;
use maknae_proto::{InvocationId, ProxyIdentityHex};
use maknae_security::Lane;

use crate::handler::{Stamp, TaskStamp};

const RAW_LEN: usize = 32;
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantStamp {
    Client,
    Agent {
        agent: AgentId,
        task: Option<TaskStamp>,
    },
}

impl GrantStamp {
    pub(crate) fn scope(&self, uid: u32) -> WorkScope {
        match self {
            GrantStamp::Client => Stamp::Client.scope(uid),
            GrantStamp::Agent { agent, task } => Stamp::Agent {
                agent,
                task: task.as_ref(),
            }
            .scope(uid),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebAction {
    Fetch,
    Search,
}

impl WebAction {
    pub fn action(self) -> &'static str {
        match self {
            WebAction::Fetch => "web.fetch",
            WebAction::Search => "web.search",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantOrigin {
    Tool(String),
    Pull { entry: String, image_ref: String },
    Web(WebAction),
}

impl GrantOrigin {
    /// The action the grant was minted for, which `net.connect` rides.
    pub fn action(&self) -> &'static str {
        match self {
            GrantOrigin::Tool(_) | GrantOrigin::Pull { .. } => "tool.invoke",
            GrantOrigin::Web(web) => web.action(),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            GrantOrigin::Tool(_) => "tool",
            GrantOrigin::Pull { .. } => "pull",
            GrantOrigin::Web(web) => web.action(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyGrant {
    pub invocation: InvocationId,
    pub origin: GrantOrigin,
    pub subject: String,
    pub role: String,
    pub stamp: GrantStamp,
    pub lane: Lane,
    pub run_as_uid: u32,
    pub sites: Vec<Site>,
    pub expires_at: SystemTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintRefusal {
    Random,
    Full,
}

/// The map is replaced entry by entry under one lock hold, so a holder that panicked leaves
/// it valid and the lock is recovered.
pub struct ProxyIdentities {
    grants: Mutex<HashMap<[u8; 32], ProxyGrant>>,
    max_total: usize,
    max_per_subject: usize,
}

impl std::fmt::Debug for ProxyIdentities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyIdentities(<redacted>)")
    }
}

fn digest_of_hex(text: &str) -> Option<[u8; 32]> {
    let text = text.as_bytes();
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut raw = Zeroizing::new([0u8; RAW_LEN]);
    if text.len() != 2 * RAW_LEN {
        return None;
    }
    for (out, pair) in raw.iter_mut().zip(text.as_chunks::<2>().0) {
        *out = (nibble(pair[0])? << 4) + nibble(pair[1])?;
    }
    Some(maknae_crypto::sha256(raw.as_slice()))
}

fn draw() -> Result<([u8; 32], ProxyIdentityHex), MintRefusal> {
    let mut raw = Zeroizing::new([0u8; RAW_LEN]);
    maknae_crypto::random::fill(raw.as_mut_slice()).map_err(|_| MintRefusal::Random)?;
    let mut hex = Zeroizing::new(String::with_capacity(2 * RAW_LEN));
    for b in raw.iter() {
        hex.push(char::from(LOWER_HEX[usize::from(b >> 4)]));
        hex.push(char::from(LOWER_HEX[usize::from(b & 0x0f)]));
    }
    let digest = maknae_crypto::sha256(raw.as_slice());
    let identity = ProxyIdentityHex::new(hex).map_err(|_| MintRefusal::Random)?;
    Ok((digest, identity))
}

impl ProxyIdentities {
    pub fn new(max_total: usize, max_per_subject: usize) -> Self {
        ProxyIdentities {
            grants: Mutex::default(),
            max_total,
            max_per_subject,
        }
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], ProxyGrant>> {
        self.grants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn mint(
        &self,
        grant: ProxyGrant,
        now: SystemTime,
    ) -> Result<ProxyIdentityHex, MintRefusal> {
        let mut minted = self.mint_all(vec![grant], now)?;
        minted.pop().ok_or(MintRefusal::Random)
    }

    /// Mints every grant or none, under one hold of the lock. Drops every grant at or past
    /// `now` before it checks the limits, so only live grants count against them.
    pub fn mint_all(
        &self,
        grants: Vec<ProxyGrant>,
        now: SystemTime,
    ) -> Result<Vec<ProxyIdentityHex>, MintRefusal> {
        let mut drawn = Vec::with_capacity(grants.len());
        for _ in &grants {
            drawn.push(draw()?);
        }
        let mut held = self.locked();
        held.retain(|_, g| g.expires_at > now);
        if held.len() + grants.len() > self.max_total {
            return Err(MintRefusal::Full);
        }
        for grant in &grants {
            let asked = grants.iter().filter(|g| g.subject == grant.subject).count();
            let holds = held.values().filter(|g| g.subject == grant.subject).count();
            if holds + asked > self.max_per_subject {
                return Err(MintRefusal::Full);
            }
        }
        let mut minted = Vec::with_capacity(grants.len());
        for ((digest, identity), grant) in drawn.into_iter().zip(grants) {
            held.insert(digest, grant);
            minted.push(identity);
        }
        Ok(minted)
    }

    pub fn resolve(&self, id: &ProxyIdentityHex, now: SystemTime) -> Option<ProxyGrant> {
        let digest = digest_of_hex(id.as_str())?;
        self.locked()
            .get(&digest)
            .filter(|g| g.expires_at > now)
            .cloned()
    }

    /// Grants held, expired ones included until the next mint sweeps them.
    pub fn len(&self) -> usize {
        self.locked().len()
    }

    pub fn is_empty(&self) -> bool {
        self.locked().is_empty()
    }

    #[cfg(test)]
    fn digests(&self) -> Vec<[u8; 32]> {
        self.locked().keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn grant(tag: u8, expires: u64) -> ProxyGrant {
        ProxyGrant {
            invocation: InvocationId([tag; 16]),
            origin: GrantOrigin::Tool("github-read".into()),
            subject: format!("subject-{tag}"),
            role: "dev".into(),
            stamp: GrantStamp::Client,
            lane: Lane::Local,
            run_as_uid: 501,
            sites: vec![Site::parse("github.com").unwrap()],
            expires_at: at(expires),
        }
    }

    fn raw_of(id: &ProxyIdentityHex) -> Vec<u8> {
        id.as_str()
            .as_bytes()
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn mint_all_mints_every_grant_or_none() {
        let same_subject = |tag: u8| ProxyGrant {
            subject: "subject-1".into(),
            ..grant(tag, 100)
        };
        let ids = ProxyIdentities::new(3, 3);
        ids.mint(grant(9, 100), at(1)).unwrap();
        assert_eq!(
            ids.mint_all(
                vec![same_subject(1), same_subject(2), same_subject(3)],
                at(1)
            )
            .err(),
            Some(MintRefusal::Full)
        );
        assert_eq!(ids.len(), 1);
        let pair = ids
            .mint_all(vec![same_subject(1), same_subject(2)], at(1))
            .unwrap();
        assert_eq!(pair.len(), 2);
        assert_eq!(ids.len(), 3);
        assert_eq!(
            ids.resolve(&pair[1], at(1)).unwrap().invocation,
            InvocationId([2; 16])
        );

        let per_subject = ProxyIdentities::new(64, 2);
        per_subject.mint(same_subject(7), at(1)).unwrap();
        assert_eq!(
            per_subject
                .mint_all(vec![same_subject(1), same_subject(2)], at(1))
                .err(),
            Some(MintRefusal::Full)
        );
        assert_eq!(per_subject.len(), 1);
        assert_eq!(
            per_subject
                .mint_all(vec![same_subject(1), grant(2, 100)], at(1))
                .map(|ids| ids.len()),
            Ok(2)
        );
    }

    #[test]
    fn a_minted_identity_resolves_to_its_grant() {
        let ids = ProxyIdentities::new(64, 64);
        let a = ids.mint(grant(1, 100), at(0)).unwrap();
        let b = ids.mint(grant(2, 100), at(0)).unwrap();
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 64);
        assert_eq!(ids.resolve(&a, at(1)), Some(grant(1, 100)));
        assert_eq!(ids.resolve(&b, at(1)), Some(grant(2, 100)));
    }

    #[test]
    fn the_hex_decoder_refuses_what_is_not_64_lowercase_hex() {
        let good = "ab".repeat(32);
        assert_eq!(
            digest_of_hex(&good),
            Some(maknae_crypto::sha256(&[0xab; 32]))
        );
        assert_eq!(digest_of_hex(&good[..62]), None);
        assert_eq!(digest_of_hex(&format!("{good}00")), None);
        assert_eq!(digest_of_hex(&"AB".repeat(32)), None);
        assert_eq!(digest_of_hex(&format!("{}g", &good[..63])), None);
        assert_eq!(digest_of_hex(&format!("g{}", &good[1..])), None);
    }

    #[test]
    fn each_origin_names_the_action_it_was_minted_for() {
        assert_eq!(GrantOrigin::Tool("x".into()).action(), "tool.invoke");
        assert_eq!(GrantOrigin::Web(WebAction::Fetch).action(), "web.fetch");
        assert_eq!(GrantOrigin::Web(WebAction::Search).action(), "web.search");
    }

    #[test]
    fn a_new_map_is_empty() {
        let ids = ProxyIdentities::new(64, 64);
        assert!(ids.is_empty());
        assert_eq!(ids.len(), 0);
    }

    #[test]
    fn an_identity_never_minted_resolves_to_nothing() {
        let ids = ProxyIdentities::new(64, 64);
        let _held = ids.mint(grant(1, 100), at(0)).unwrap();
        let other = ProxyIdentities::new(64, 64)
            .mint(grant(1, 100), at(0))
            .unwrap();
        assert_eq!(ids.resolve(&other, at(1)), None);
    }

    #[test]
    fn a_grant_is_live_strictly_before_its_expiry() {
        let ids = ProxyIdentities::new(64, 64);
        let id = ids.mint(grant(1, 100), at(0)).unwrap();
        assert!(ids.resolve(&id, at(99)).is_some());
        assert_eq!(ids.resolve(&id, at(100)), None);
        assert_eq!(ids.resolve(&id, at(101)), None);
    }

    #[test]
    fn mint_sweeps_the_expired_and_keeps_the_live() {
        let ids = ProxyIdentities::new(64, 64);
        let old = ids.mint(grant(1, 10), at(0)).unwrap();
        let edge = ids.mint(grant(2, 20), at(0)).unwrap();
        let live = ids.mint(grant(3, 100), at(0)).unwrap();
        assert_eq!(ids.len(), 3);
        let fresh = ids.mint(grant(4, 100), at(20)).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(!ids.is_empty());
        assert_eq!(ids.resolve(&old, at(5)), None);
        assert_eq!(ids.resolve(&edge, at(5)), None);
        assert!(ids.resolve(&live, at(21)).is_some());
        assert!(ids.resolve(&fresh, at(21)).is_some());
    }

    #[test]
    fn the_map_holds_the_digest_of_the_raw_bytes_and_never_the_raw_or_the_hex() {
        let ids = ProxyIdentities::new(64, 64);
        let id = ids.mint(grant(1, 100), at(0)).unwrap();
        let raw = raw_of(&id);
        assert_eq!(raw.len(), 32);
        let keys = ids.digests();
        assert_eq!(keys, vec![maknae_crypto::sha256(&raw)]);
        assert_ne!(keys[0].as_slice(), raw.as_slice());
    }

    #[test]
    fn nothing_printed_carries_the_identity() {
        let ids = ProxyIdentities::new(64, 64);
        let id = ids.mint(grant(1, 100), at(0)).unwrap();
        let resolved = ids.resolve(&id, at(1)).unwrap();
        assert_eq!(format!("{ids:?}"), "ProxyIdentities(<redacted>)");
        for shown in [
            format!("{ids:?}"),
            format!("{resolved:?}"),
            format!("{id:?}"),
        ] {
            assert!(!shown.contains(id.as_str()), "{shown}");
        }
    }

    fn subject_grant(subject: &str, tag: u8, expires: u64) -> ProxyGrant {
        ProxyGrant {
            subject: subject.into(),
            ..grant(tag, expires)
        }
    }

    #[test]
    fn mint_refuses_past_the_per_subject_limit_and_admits_another_subject() {
        let ids = ProxyIdentities::new(10, 2);
        ids.mint(subject_grant("alice", 1, 100), at(0)).unwrap();
        ids.mint(subject_grant("alice", 2, 100), at(0)).unwrap();
        assert_eq!(
            ids.mint(subject_grant("alice", 3, 100), at(0)),
            Err(MintRefusal::Full)
        );
        assert!(ids.mint(subject_grant("bob", 4, 100), at(0)).is_ok());
        assert_eq!(ids.len(), 3);
    }

    #[test]
    fn mint_refuses_past_the_total_limit() {
        let ids = ProxyIdentities::new(2, 2);
        ids.mint(subject_grant("alice", 1, 100), at(0)).unwrap();
        ids.mint(subject_grant("bob", 2, 100), at(0)).unwrap();
        assert_eq!(
            ids.mint(subject_grant("carol", 3, 100), at(0)),
            Err(MintRefusal::Full)
        );
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn an_expired_grant_frees_room_before_the_limit_is_checked() {
        let ids = ProxyIdentities::new(2, 1);
        let old = ids.mint(subject_grant("alice", 1, 10), at(0)).unwrap();
        ids.mint(subject_grant("bob", 2, 100), at(0)).unwrap();
        assert_eq!(
            ids.mint(subject_grant("alice", 3, 100), at(9)),
            Err(MintRefusal::Full)
        );
        let fresh = ids.mint(subject_grant("alice", 4, 100), at(10)).unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids.resolve(&old, at(5)), None);
        assert!(ids.resolve(&fresh, at(11)).is_some());
    }

    #[test]
    fn a_poisoned_map_still_mints_and_resolves() {
        let ids = ProxyIdentities::new(64, 64);
        let held = ids.mint(grant(1, 100), at(0)).unwrap();
        let poisoner = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ids.grants.lock().unwrap();
            panic!("poison");
        }));
        assert!(poisoner.is_err());
        assert!(ids.resolve(&held, at(1)).is_some());
        assert!(ids.mint(grant(2, 100), at(1)).is_ok());
    }
}
