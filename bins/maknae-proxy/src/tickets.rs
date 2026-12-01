//! Admitted tickets: each one's screen rule and revoker, grouped by a keyed digest of the
//! identity that was admitted, with one timer per group that revokes every ticket in it.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use maknae_proto::{ProxyIdentityHex, ScreenRule};
use microkosmos_proxy_engine::{revocation, Revocation, RevokeReason, Revoker};
use tokio::task::AbortHandle;

struct Entry {
    screen: ScreenRule,
    digest: u64,
    revoker: Revoker,
}

struct Group {
    tickets: Vec<String>,
    timer: AbortHandle,
}

#[derive(Default)]
struct State {
    tickets: HashMap<String, Entry>,
    groups: HashMap<u64, Group>,
}

/// The state is changed entry by entry under one lock hold, so a holder that panicked leaves
/// it valid and the lock is recovered.
#[derive(Default)]
pub(crate) struct Tickets {
    keys: RandomState,
    state: Mutex<State>,
}

impl Tickets {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn digest(&self, identity: &ProxyIdentityHex) -> u64 {
        self.keys.hash_one(identity.as_str())
    }

    /// Holds `ticket` until it is released; its group's timer revokes it after `expires_in`.
    pub(crate) fn admit(
        self: &Arc<Self>,
        ticket: String,
        screen: ScreenRule,
        digest: u64,
        expires_in: Duration,
    ) -> Revocation {
        let (revoker, revocation) = revocation();
        let mut state = self.state();
        let group = state.groups.entry(digest).or_insert_with(|| Group {
            tickets: Vec::new(),
            timer: self.timer(digest, expires_in),
        });
        group.tickets.push(ticket.clone());
        state.tickets.insert(
            ticket,
            Entry {
                screen,
                digest,
                revoker,
            },
        );
        revocation
    }

    fn timer(self: &Arc<Self>, digest: u64, wait: Duration) -> AbortHandle {
        let tickets = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            if let Some(tickets) = tickets.upgrade() {
                tickets.revoke_identity(digest);
            }
        })
        .abort_handle()
    }

    pub(crate) fn screen_of(&self, ticket: &str) -> Option<ScreenRule> {
        self.state().tickets.get(ticket).map(|e| e.screen)
    }

    /// Revokes every ticket the identity holds; each stays held until its outcome is reported.
    pub(crate) fn revoke_identity(&self, digest: u64) {
        let mut state = self.state();
        let Some(group) = state.groups.remove(&digest) else {
            return;
        };
        group.timer.abort();
        for ticket in &group.tickets {
            if let Some(entry) = state.tickets.get(ticket) {
                entry.revoker.revoke(RevokeReason::Revoked);
            }
        }
    }

    /// Forgets `ticket`; false if it was not held.
    pub(crate) fn release(&self, ticket: &str) -> bool {
        let mut state = self.state();
        let Some(entry) = state.tickets.remove(ticket) else {
            return false;
        };
        if let Some(group) = state.groups.get_mut(&entry.digest) {
            group.tickets.retain(|t| t != ticket);
            if group.tickets.is_empty() {
                group.timer.abort();
                state.groups.remove(&entry.digest);
            }
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.state().tickets.len()
    }

    #[cfg(test)]
    pub(crate) fn groups(&self) -> usize {
        self.state().groups.len()
    }

    #[cfg(test)]
    pub(crate) fn hold_for_test(&self, ticket: &str, screen: ScreenRule) {
        let (revoker, _) = revocation();
        self.state().tickets.insert(
            ticket.into(),
            Entry {
                screen,
                digest: 0,
                revoker,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_io::Zeroizing;

    fn identity(c: char) -> ProxyIdentityHex {
        ProxyIdentityHex::new(Zeroizing::new(c.to_string().repeat(64))).unwrap()
    }

    fn later(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    async fn fired(mut r: Revocation, within: Duration) -> Option<RevokeReason> {
        tokio::time::timeout(within, r.fired()).await.ok()
    }

    #[test]
    fn the_digest_is_stable_per_identity_and_differs_between_identities() {
        let t = Tickets::default();
        assert_eq!(t.digest(&identity('a')), t.digest(&identity('a')));
        assert_ne!(t.digest(&identity('a')), t.digest(&identity('b')));
    }

    #[tokio::test]
    async fn expiry_revokes_every_ticket_of_the_identity_and_no_other() {
        let t = Arc::new(Tickets::default());
        let (a, b) = (t.digest(&identity('a')), t.digest(&identity('b')));
        let r1 = t.admit("1".into(), ScreenRule::Named, a, later(150));
        let r2 = t.admit("2".into(), ScreenRule::Named, a, later(150));
        let r3 = t.admit("3".into(), ScreenRule::Named, b, later(60_000));
        assert_eq!(t.groups(), 2);
        let s = Duration::from_secs(5);
        assert_eq!(fired(r1, s).await, Some(RevokeReason::Revoked));
        assert_eq!(fired(r2, s).await, Some(RevokeReason::Revoked));
        assert_eq!(fired(r3, Duration::from_millis(200)).await, None);
        assert_eq!(t.groups(), 1);
        assert_eq!(t.held(), 3);
    }

    #[tokio::test]
    async fn an_identity_revoked_now_revokes_its_tickets_and_drops_its_timer() {
        let t = Arc::new(Tickets::default());
        let a = t.digest(&identity('a'));
        let r = t.admit("1".into(), ScreenRule::Named, a, later(60_000));
        t.revoke_identity(a);
        assert_eq!(
            fired(r, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
        assert_eq!(t.groups(), 0);
        t.revoke_identity(a);
        assert_eq!(t.screen_of("1"), Some(ScreenRule::Named));
    }

    #[tokio::test]
    async fn a_past_expiry_revokes_at_once() {
        let t = Arc::new(Tickets::default());
        let a = t.digest(&identity('a'));
        let r = t.admit("1".into(), ScreenRule::Named, a, Duration::ZERO);
        assert_eq!(
            fired(r, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
    }

    #[tokio::test]
    async fn release_forgets_the_ticket_and_the_last_one_drops_the_group_without_revoking() {
        let t = Arc::new(Tickets::default());
        let a = t.digest(&identity('a'));
        let lit = ScreenRule::Literal("192.0.2.7".parse().unwrap());
        let _r1 = t.admit("1".into(), lit, a, later(150));
        let r2 = t.admit("2".into(), ScreenRule::Named, a, later(150));
        assert_eq!(t.screen_of("1"), Some(lit));
        assert!(t.release("1"));
        assert!(!t.release("1"));
        assert_eq!(t.screen_of("1"), None);
        assert_eq!((t.held(), t.groups()), (1, 1));
        assert!(t.release("2"));
        assert_eq!((t.held(), t.groups()), (0, 0));
        drop(r2);
        let r4 = t.admit("4".into(), ScreenRule::Named, a, later(60_000));
        let r5 = t.admit("5".into(), ScreenRule::Named, a, later(60_000));
        assert!(t.release("4"));
        t.revoke_identity(a);
        assert_eq!(
            fired(r5, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
        drop(r4);
        assert!(t.release("5"));
        let r3 = t.admit("3".into(), ScreenRule::Named, a, later(60_000));
        assert_eq!(fired(r3, Duration::from_millis(400)).await, None);
    }

    #[tokio::test]
    async fn the_timer_does_not_keep_the_table_alive() {
        let t = Arc::new(Tickets::default());
        let a = t.digest(&identity('a'));
        let r = t.admit("1".into(), ScreenRule::Named, a, later(100));
        let weak = Arc::downgrade(&t);
        drop(t);
        assert!(weak.upgrade().is_none());
        assert_eq!(
            fired(r, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
    }
}
