//! Admitted tickets: each one's screen rule and revoker, grouped by a keyed digest of the
//! identity that was admitted, with one timer per group that revokes every ticket in it and
//! abandons, after a grace, any the engine never reported.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use maknae_proto::{ProxyIdentityHex, ScreenRule};
use microkosmos_proxy_engine::{revocation, Revocation, RevokeReason, Revoker};
use tokio::task::AbortHandle;
use tokio::time::Instant;

struct Entry {
    screen: ScreenRule,
    attribution: String,
    digest: u64,
    revoker: Revoker,
    expires_at: Option<Instant>,
    revoked: bool,
    expired: bool,
}

/// A ticket forgotten by [`Tickets::release`]: `expired` when its identity's expiry revoked it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Released {
    pub(crate) expired: bool,
}

struct Group {
    tickets: Vec<String>,
    generation: u64,
    timer: AbortHandle,
}

#[derive(Default)]
struct State {
    tickets: HashMap<String, Entry>,
    groups: HashMap<u64, Group>,
    generations: u64,
}

/// Reports a ticket the engine never reported, and releases it.
pub(crate) type Abandon = Box<dyn Fn(&str) + Send + Sync>;

/// The state is changed entry by entry under one lock hold, so a holder that panicked leaves
/// it valid and the lock is recovered.
#[derive(Default)]
pub(crate) struct Tickets {
    keys: RandomState,
    state: Mutex<State>,
    grace: Duration,
    abandon: OnceLock<Abandon>,
}

impl Tickets {
    /// A ticket still held `grace` after its identity's tunnels were revoked is abandoned.
    pub(crate) fn new(grace: Duration) -> Self {
        Self {
            grace,
            ..Self::default()
        }
    }

    pub(crate) fn on_abandon(&self, abandon: Abandon) {
        let _ = self.abandon.set(abandon);
    }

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
        attribution: String,
    ) -> Revocation {
        let (revoker, revocation) = revocation();
        let mut state = self.state();
        if !state.groups.contains_key(&digest) {
            state.generations += 1;
            let generation = state.generations;
            let group = Group {
                tickets: Vec::new(),
                generation,
                timer: self.timer(digest, generation, expires_in),
            };
            state.groups.insert(digest, group);
        }
        if let Some(group) = state.groups.get_mut(&digest) {
            group.tickets.push(ticket.clone());
        }
        state.tickets.insert(
            ticket,
            Entry {
                screen,
                attribution,
                digest,
                revoker,
                expires_at: Instant::now().checked_add(expires_in),
                revoked: false,
                expired: false,
            },
        );
        revocation
    }

    fn timer(self: &Arc<Self>, digest: u64, generation: u64, wait: Duration) -> AbortHandle {
        let tickets = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            if let Some(tickets) = tickets.upgrade() {
                tickets.end_group(digest, Some(generation));
            }
        })
        .abort_handle()
    }

    /// The ticket's screen rule; none once its identity is revoked or past its expiry.
    pub(crate) fn screen_of(&self, ticket: &str) -> Option<ScreenRule> {
        self.screen_at(ticket, Instant::now())
    }

    fn screen_at(&self, ticket: &str, now: Instant) -> Option<ScreenRule> {
        self.state()
            .tickets
            .get(ticket)
            .filter(|e| !e.revoked && e.expires_at.is_none_or(|at| now < at))
            .map(|e| e.screen)
    }

    /// The attribution `maknaed` sent with the ticket's admit, while the ticket is held.
    pub(crate) fn attribution_of(&self, ticket: &str) -> Option<String> {
        self.state()
            .tickets
            .get(ticket)
            .map(|e| e.attribution.clone())
    }

    fn holds(&self, ticket: &str) -> bool {
        self.state().tickets.contains_key(ticket)
    }

    /// Revokes every ticket the identity holds; one still held after the grace is abandoned.
    pub(crate) fn revoke_identity(self: &Arc<Self>, digest: u64) {
        self.end_group(digest, None);
    }

    fn end_group(self: &Arc<Self>, digest: u64, generation: Option<u64>) {
        let ended = {
            let mut state = self.state();
            match state.groups.get(&digest) {
                Some(g) if generation.is_none_or(|n| n == g.generation) => {}
                _ => return,
            }
            let Some(group) = state.groups.remove(&digest) else {
                return;
            };
            group.timer.abort();
            for ticket in &group.tickets {
                if let Some(entry) = state.tickets.get_mut(ticket) {
                    entry.expired = generation.is_some();
                    entry.revoked = true;
                    entry.revoker.revoke(RevokeReason::Revoked);
                }
            }
            group.tickets
        };
        let tickets = Arc::downgrade(self);
        let grace = self.grace;
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            if let Some(tickets) = tickets.upgrade() {
                for ticket in ended {
                    tickets.abandon(&ticket);
                }
            }
        });
    }

    /// Abandons `ticket` if it is still held; the abandon sink releases it.
    fn abandon(&self, ticket: &str) {
        if !self.holds(ticket) {
            return;
        }
        match self.abandon.get() {
            Some(abandon) => abandon(ticket),
            None => {
                let _ = self.release(ticket);
            }
        }
    }

    /// Abandons every ticket still held, at shutdown.
    pub(crate) fn abandon_all(&self) {
        let held: Vec<String> = self.state().tickets.keys().cloned().collect();
        for ticket in held {
            self.abandon(&ticket);
        }
    }

    /// Forgets `ticket`; `None` if it was not held.
    pub(crate) fn release(&self, ticket: &str) -> Option<Released> {
        let mut state = self.state();
        let entry = state.tickets.remove(ticket)?;
        if let Some(group) = state.groups.get_mut(&entry.digest) {
            group.tickets.retain(|t| t != ticket);
            if group.tickets.is_empty() {
                group.timer.abort();
                state.groups.remove(&entry.digest);
            }
        }
        Some(Released {
            expired: entry.expired,
        })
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
                attribution: String::new(),
                digest: 0,
                revoker,
                expires_at: None,
                revoked: false,
                expired: false,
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

    fn table(grace_ms: u64) -> Arc<Tickets> {
        Arc::new(Tickets::new(Duration::from_millis(grace_ms)))
    }

    fn recording(t: &Tickets) -> Arc<std::sync::Mutex<Vec<String>>> {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = Arc::clone(&seen);
        t.on_abandon(Box::new(move |ticket| {
            into.lock().unwrap().push(ticket.to_owned())
        }));
        seen
    }

    impl Tickets {
        fn release_held(&self, ticket: &str) -> bool {
            self.release(ticket).is_some()
        }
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

    #[tokio::test(start_paused = true)]
    async fn expiry_revokes_every_ticket_of_the_identity_and_no_other() {
        let t = table(60_000);
        let (a, b) = (t.digest(&identity('a')), t.digest(&identity('b')));
        let r1 = t.admit("1".into(), ScreenRule::Named, a, later(150), String::new());
        let r2 = t.admit("2".into(), ScreenRule::Named, a, later(150), String::new());
        let r3 = t.admit(
            "3".into(),
            ScreenRule::Named,
            b,
            later(60_000),
            String::new(),
        );
        assert_eq!(t.groups(), 2);
        let s = Duration::from_secs(5);
        assert_eq!(fired(r1, s).await, Some(RevokeReason::Revoked));
        assert_eq!(fired(r2, s).await, Some(RevokeReason::Revoked));
        assert_eq!(fired(r3, Duration::from_millis(200)).await, None);
        assert_eq!(t.groups(), 1);
        assert_eq!(t.held(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_released_ticket_says_whether_its_identitys_expiry_revoked_it() {
        let t = table(60_000);
        let (a, b) = (t.digest(&identity('a')), t.digest(&identity('b')));
        let r1 = t.admit(
            "1".into(),
            ScreenRule::Named,
            a,
            Duration::ZERO,
            String::new(),
        );
        let r2 = t.admit(
            "2".into(),
            ScreenRule::Named,
            b,
            later(60_000),
            String::new(),
        );
        let _r3 = t.admit(
            "3".into(),
            ScreenRule::Named,
            b,
            later(60_000),
            String::new(),
        );
        assert!(fired(r1, Duration::from_secs(1)).await.is_some());
        t.revoke_identity(b);
        assert!(fired(r2, Duration::from_secs(1)).await.is_some());
        assert_eq!(t.release("1"), Some(Released { expired: true }));
        assert_eq!(t.release("2"), Some(Released { expired: false }));
        let _r4 = t.admit(
            "4".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        assert_eq!(t.release("4"), Some(Released { expired: false }));
        assert_eq!(t.release("4"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_identity_revoked_now_revokes_its_tickets_and_drops_its_timer() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let r = t.admit(
            "1".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        t.revoke_identity(a);
        assert_eq!(
            fired(r, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
        assert_eq!(t.groups(), 0);
        t.revoke_identity(a);
        assert_eq!(t.held(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_ticket_past_its_expiry_has_no_screen_before_its_timer_runs() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let _r = t.admit(
            "1".into(),
            ScreenRule::Named,
            a,
            Duration::ZERO,
            String::new(),
        );
        assert_eq!(t.screen_of("1"), None);
        assert_eq!(t.held(), 1);
        let _r = t.admit(
            "2".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        assert_eq!(t.screen_of("2"), Some(ScreenRule::Named));
        let _r = t.admit(
            "3".into(),
            ScreenRule::Named,
            a,
            Duration::MAX,
            String::new(),
        );
        assert_eq!(t.screen_of("3"), Some(ScreenRule::Named));
        let at = t.state().tickets["2"].expires_at.unwrap();
        assert_eq!(t.screen_at("2", at), None);
        let just_before = at - Duration::from_nanos(1);
        assert_eq!(t.screen_at("2", just_before), Some(ScreenRule::Named));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_or_revoked_ticket_has_no_screen_through_its_grace() {
        let t = table(60_000);
        let (a, b) = (t.digest(&identity('a')), t.digest(&identity('b')));
        let r1 = t.admit("1".into(), ScreenRule::Named, a, later(50), String::new());
        let _r2 = t.admit(
            "2".into(),
            ScreenRule::Named,
            b,
            later(60_000),
            String::new(),
        );
        assert!(fired(r1, Duration::from_secs(1)).await.is_some());
        assert_eq!(t.screen_of("1"), None);
        assert_eq!(t.screen_of("2"), Some(ScreenRule::Named));
        t.revoke_identity(b);
        assert_eq!(t.screen_of("2"), None);
        assert_eq!(t.held(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_past_expiry_revokes_at_once() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let r = t.admit(
            "1".into(),
            ScreenRule::Named,
            a,
            Duration::ZERO,
            String::new(),
        );
        assert_eq!(
            fired(r, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn release_forgets_the_ticket_and_the_last_one_drops_the_group_without_revoking() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let lit = ScreenRule::Literal("192.0.2.7".parse().unwrap());
        let _r1 = t.admit("1".into(), lit, a, later(150), String::new());
        let r2 = t.admit("2".into(), ScreenRule::Named, a, later(150), String::new());
        assert_eq!(t.screen_of("1"), Some(lit));
        assert!(t.release_held("1"));
        assert!(!t.release_held("1"));
        assert_eq!(t.screen_of("1"), None);
        assert_eq!((t.held(), t.groups()), (1, 1));
        assert!(t.release_held("2"));
        assert_eq!((t.held(), t.groups()), (0, 0));
        drop(r2);
        let r4 = t.admit(
            "4".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        let r5 = t.admit(
            "5".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        assert!(t.release_held("4"));
        t.revoke_identity(a);
        assert_eq!(
            fired(r5, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
        drop(r4);
        assert!(t.release_held("5"));
        let r3 = t.admit(
            "3".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        assert_eq!(fired(r3, Duration::from_millis(400)).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_timer_does_not_keep_the_table_alive() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let r = t.admit("1".into(), ScreenRule::Named, a, later(100), String::new());
        let weak = Arc::downgrade(&t);
        drop(t);
        assert!(weak.upgrade().is_none());
        assert_eq!(
            fired(r, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_ticket_the_engine_never_reports_is_abandoned_once_after_the_grace() {
        let t = table(150);
        let seen = recording(&t);
        let a = t.digest(&identity('a'));
        let _r = t.admit("1".into(), ScreenRule::Named, a, later(50), String::new());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(seen.lock().unwrap().is_empty());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(*seen.lock().unwrap(), vec!["1".to_owned()]);
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_sink_an_abandoned_ticket_is_released() {
        let t = table(50);
        let a = t.digest(&identity('a'));
        let _r = t.admit("1".into(), ScreenRule::Named, a, later(50), String::new());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!((t.held(), t.groups()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_ticket_reported_within_the_grace_is_not_abandoned() {
        let t = table(300);
        let seen = recording(&t);
        let a = t.digest(&identity('a'));
        let r = t.admit("1".into(), ScreenRule::Named, a, later(50), String::new());
        assert_eq!(
            fired(r, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
        assert!(t.release_held("1"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_challenge_abandons_what_the_engine_never_reports() {
        let t = table(50);
        let seen = recording(&t);
        let a = t.digest(&identity('a'));
        let _r = t.admit(
            "1".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        t.revoke_identity(a);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(*seen.lock().unwrap(), vec!["1".to_owned()]);
    }

    #[tokio::test(start_paused = true)]
    async fn abandon_all_abandons_every_held_ticket() {
        let t = table(60_000);
        let seen = recording(&t);
        let (a, b) = (t.digest(&identity('a')), t.digest(&identity('b')));
        let _r1 = t.admit(
            "1".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        let _r2 = t.admit(
            "2".into(),
            ScreenRule::Named,
            b,
            later(60_000),
            String::new(),
        );
        t.abandon_all();
        let mut got = seen.lock().unwrap().clone();
        got.sort();
        assert_eq!(got, vec!["1".to_owned(), "2".to_owned()]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stale_timer_cannot_end_a_newer_group_of_the_same_identity() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let _r1 = t.admit(
            "1".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        assert!(t.release_held("1"));
        let r2 = t.admit(
            "2".into(),
            ScreenRule::Named,
            a,
            later(60_000),
            String::new(),
        );
        t.end_group(a, Some(1));
        assert_eq!(fired(r2, Duration::from_millis(200)).await, None);
        assert_eq!(t.groups(), 1);
        t.end_group(a, Some(2));
        assert_eq!(t.groups(), 0);
    }
}
