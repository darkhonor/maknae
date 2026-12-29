//! Admitted tickets: each one's screen rule, revoker and the scope `maknaed` admitted it for,
//! grouped by a keyed digest of the identity that was admitted, with one timer per group that
//! revokes every ticket in it and abandons, after a grace, any the engine never reported; and
//! the kernel's stop state, which revokes the tickets it covers and refuses new ones.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use maknae_proto::desired::{Resource, ResourceKind, TaskRun, WorkScope};
use maknae_proto::{ProxyIdentityHex, ScreenRule};
use maknae_vault::standing::StopSet;
use microkosmos_proxy_engine::{revocation, Revocation, RevokeReason, Revoker};
use tokio::sync::Notify;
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
    scope: WorkScope,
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
    stops: StopSet,
}

/// Reports a ticket by name: one the engine never reported, or one refused here.
pub(crate) type Abandon = Box<dyn Fn(&str) + Send + Sync>;

/// The state is changed entry by entry under one lock hold, so a holder that panicked leaves
/// it valid and the lock is recovered.
#[derive(Default)]
pub(crate) struct Tickets {
    keys: RandomState,
    state: Mutex<State>,
    grace: Duration,
    abandon: OnceLock<Abandon>,
    refused: OnceLock<Abandon>,
    released: Notify,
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

    /// Where a ticket `maknaed` admitted and the stop state refused is reported.
    pub(crate) fn on_refused(&self, refused: Abandon) {
        let _ = self.refused.set(refused);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn digest(&self, identity: &ProxyIdentityHex) -> u64 {
        self.keys.hash_one(identity.as_str())
    }

    /// Holds `ticket` until it is released; its group's timer revokes it after `expires_in`.
    /// A scope the stop state refuses is not held, and is answered with what refused it.
    pub(crate) fn admit(
        self: &Arc<Self>,
        ticket: String,
        screen: ScreenRule,
        digest: u64,
        expires_in: Duration,
        attribution: String,
        scope: WorkScope,
    ) -> Result<Revocation, ResourceKind> {
        let mut state = self.state();
        if let Some(kind) = state.stops.refusing(&scope) {
            drop(state);
            if let Some(refused) = self.refused.get() {
                refused(&ticket);
            }
            return Err(kind);
        }
        let (revoker, revocation) = revocation();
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
                scope,
            },
        );
        Ok(revocation)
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
        let mut state = self.state();
        match state.groups.get(&digest) {
            Some(g) if generation.is_none_or(|n| n == g.generation) => {}
            _ => return,
        }
        let Some(group) = state.groups.remove(&digest) else {
            return;
        };
        group.timer.abort();
        self.end(state, group.tickets, generation.is_some());
    }

    /// Puts `stopped` in force and revokes every held ticket it covers; the count revoked.
    pub(crate) fn replace_stops(self: &Arc<Self>, stopped: Vec<Resource>) -> usize {
        let mut state = self.state();
        state.stops.replace(stopped);
        self.cut(state)
    }

    /// Revokes every held ticket and refuses every new one until the next [`Self::replace_stops`].
    pub(crate) fn stop_everything(self: &Arc<Self>) -> usize {
        let mut state = self.state();
        state.stops.stop_everything();
        self.cut(state)
    }

    fn cut(self: &Arc<Self>, state: MutexGuard<'_, State>) -> usize {
        let covered: Vec<String> = state
            .tickets
            .iter()
            .filter(|(_, e)| state.stops.cutting(&e.scope).is_some())
            .map(|(ticket, _)| ticket.clone())
            .collect();
        self.end(state, covered, false)
    }

    /// Revokes each of `tickets` not already revoked, so none has a screen rule from then on, and
    /// abandons any of those still held after the grace; the count revoked.
    fn end(
        self: &Arc<Self>,
        mut state: MutexGuard<'_, State>,
        tickets: Vec<String>,
        expired: bool,
    ) -> usize {
        let tickets: Vec<String> = tickets
            .into_iter()
            .filter(|ticket| match state.tickets.get_mut(ticket) {
                Some(entry) if !entry.revoked => {
                    entry.expired = expired;
                    entry.revoked = true;
                    entry.revoker.revoke(RevokeReason::Revoked);
                    true
                }
                Some(_) | None => false,
            })
            .collect();
        drop(state);
        let revoked = tickets.len();
        let weak = Arc::downgrade(self);
        let grace = self.grace;
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            if let Some(held) = weak.upgrade() {
                for ticket in tickets {
                    held.abandon(&ticket);
                }
            }
        });
        revoked
    }

    /// How many held tickets the stop state in force covers, revoked or not.
    pub(crate) fn held_covered(&self) -> usize {
        let state = self.state();
        state
            .tickets
            .values()
            .filter(|e| state.stops.cutting(&e.scope).is_some())
            .count()
    }

    /// The task runs of the held tickets the stop state in force covers, sorted, without repeats.
    pub(crate) fn held_covered_runs(&self) -> Vec<TaskRun> {
        let state = self.state();
        let runs: BTreeSet<TaskRun> = state
            .tickets
            .values()
            .filter(|e| state.stops.cutting(&e.scope).is_some())
            .filter_map(|e| e.scope.task)
            .collect();
        runs.into_iter().collect()
    }

    /// Resolves once no held ticket is covered by the stop state in force.
    pub(crate) async fn uncovered(&self) {
        loop {
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if self.held_covered() == 0 {
                return;
            }
            released.await;
        }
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
        let released = {
            let mut state = self.state();
            let entry = state.tickets.remove(ticket)?;
            if let Some(group) = state.groups.get_mut(&entry.digest) {
                group.tickets.retain(|t| t != ticket);
                if group.tickets.is_empty() {
                    group.timer.abort();
                    state.groups.remove(&entry.digest);
                }
            }
            Released {
                expired: entry.expired,
            }
        };
        self.released.notify_waiters();
        Some(released)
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
                scope: WorkScope {
                    uid: 0,
                    agent: None,
                    task: None,
                    since: 0,
                },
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
        let r1 = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(150),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let r2 = t
            .admit(
                "2".into(),
                ScreenRule::Named,
                a,
                later(150),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let r3 = t
            .admit(
                "3".into(),
                ScreenRule::Named,
                b,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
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
        let r1 = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                Duration::ZERO,
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let r2 = t
            .admit(
                "2".into(),
                ScreenRule::Named,
                b,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let _r3 = t
            .admit(
                "3".into(),
                ScreenRule::Named,
                b,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert!(fired(r1, Duration::from_secs(1)).await.is_some());
        t.revoke_identity(b);
        assert!(fired(r2, Duration::from_secs(1)).await.is_some());
        assert_eq!(t.release("1"), Some(Released { expired: true }));
        assert_eq!(t.release("2"), Some(Released { expired: false }));
        let _r4 = t
            .admit(
                "4".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert_eq!(t.release("4"), Some(Released { expired: false }));
        assert_eq!(t.release("4"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_identity_revoked_now_revokes_its_tickets_and_drops_its_timer() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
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
        let _r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                Duration::ZERO,
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert_eq!(t.screen_of("1"), None);
        assert_eq!(t.held(), 1);
        let _r = t
            .admit(
                "2".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert_eq!(t.screen_of("2"), Some(ScreenRule::Named));
        let _r = t
            .admit(
                "3".into(),
                ScreenRule::Named,
                a,
                Duration::MAX,
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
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
        let r1 = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(50),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let _r2 = t
            .admit(
                "2".into(),
                ScreenRule::Named,
                b,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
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
        let r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                Duration::ZERO,
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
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
        let _r1 = t
            .admit(
                "1".into(),
                lit,
                a,
                later(150),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let r2 = t
            .admit(
                "2".into(),
                ScreenRule::Named,
                a,
                later(150),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert_eq!(t.screen_of("1"), Some(lit));
        assert!(t.release_held("1"));
        assert!(!t.release_held("1"));
        assert_eq!(t.screen_of("1"), None);
        assert_eq!((t.held(), t.groups()), (1, 1));
        assert!(t.release_held("2"));
        assert_eq!((t.held(), t.groups()), (0, 0));
        drop(r2);
        let r4 = t
            .admit(
                "4".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let r5 = t
            .admit(
                "5".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert!(t.release_held("4"));
        t.revoke_identity(a);
        assert_eq!(
            fired(r5, Duration::from_secs(1)).await,
            Some(RevokeReason::Revoked)
        );
        drop(r4);
        assert!(t.release_held("5"));
        let r3 = t
            .admit(
                "3".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert_eq!(fired(r3, Duration::from_millis(400)).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_timer_does_not_keep_the_table_alive() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(100),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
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
        let _r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(50),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(seen.lock().unwrap().is_empty());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(*seen.lock().unwrap(), vec!["1".to_owned()]);
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_sink_an_abandoned_ticket_is_released() {
        let t = table(50);
        let a = t.digest(&identity('a'));
        let _r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(50),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!((t.held(), t.groups()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_ticket_reported_within_the_grace_is_not_abandoned() {
        let t = table(300);
        let seen = recording(&t);
        let a = t.digest(&identity('a'));
        let r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(50),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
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
        let _r = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        t.revoke_identity(a);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(*seen.lock().unwrap(), vec!["1".to_owned()]);
    }

    #[tokio::test(start_paused = true)]
    async fn abandon_all_abandons_every_held_ticket() {
        let t = table(60_000);
        let seen = recording(&t);
        let (a, b) = (t.digest(&identity('a')), t.digest(&identity('b')));
        let _r1 = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let _r2 = t
            .admit(
                "2".into(),
                ScreenRule::Named,
                b,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        t.abandon_all();
        let mut got = seen.lock().unwrap().clone();
        got.sort();
        assert_eq!(got, vec!["1".to_owned(), "2".to_owned()]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stale_timer_cannot_end_a_newer_group_of_the_same_identity() {
        let t = table(60_000);
        let a = t.digest(&identity('a'));
        let _r1 = t
            .admit(
                "1".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert!(t.release_held("1"));
        let r2 = t
            .admit(
                "2".into(),
                ScreenRule::Named,
                a,
                later(60_000),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        t.end_group(a, Some(1));
        assert_eq!(fired(r2, Duration::from_millis(200)).await, None);
        assert_eq!(t.groups(), 1);
        t.end_group(a, Some(2));
        assert_eq!(t.groups(), 0);
    }

    fn agent(agent: &str, uid: u32, task: u8, run: u64) -> WorkScope {
        WorkScope {
            uid,
            agent: Some(agent.into()),
            task: Some(maknae_proto::desired::TaskRun {
                task: maknae_proto::TaskId([task; 16]),
                run,
            }),
            since: 0,
        }
    }

    fn task(task: u8, run: u64) -> Resource {
        Resource::Task(maknae_proto::desired::TaskRun {
            task: maknae_proto::TaskId([task; 16]),
            run,
        })
    }

    fn scoped(
        t: &Arc<Tickets>,
        ticket: &str,
        scope: WorkScope,
    ) -> Result<Revocation, ResourceKind> {
        let digest = t.digest(&identity(ticket.chars().next().unwrap()));
        t.admit(
            ticket.into(),
            ScreenRule::Named,
            digest,
            later(600_000),
            String::new(),
            scope,
        )
    }

    async fn revoked(r: Revocation) -> bool {
        fired(r, Duration::from_secs(1)).await == Some(RevokeReason::Revoked)
    }

    /// Releases each ticket the abandon sink is given, as the reporter does, and records it.
    fn releasing(t: &Arc<Tickets>) -> Arc<std::sync::Mutex<Vec<String>>> {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = Arc::clone(&seen);
        let weak = Arc::downgrade(t);
        t.on_abandon(Box::new(move |ticket| {
            into.lock().unwrap().push(ticket.to_owned());
            if let Some(t) = weak.upgrade() {
                t.release(ticket);
            }
        }));
        seen
    }

    #[tokio::test(start_paused = true)]
    async fn each_resource_kind_revokes_exactly_its_tickets() {
        let hobi = agent("hobi", 2000, 1, 2);
        let jin = agent("jin", 2001, 2, 1);
        for (stopped, covered, kind) in [
            (task(1, 2), [false, true, false], ResourceKind::Task),
            (
                Resource::Agent("hobi".into()),
                [false, true, false],
                ResourceKind::Agent,
            ),
            (
                Resource::User(1000),
                [true, false, false],
                ResourceKind::User,
            ),
            (
                Resource::User(2001),
                [false, false, true],
                ResourceKind::User,
            ),
            (Resource::Site, [true, true, true], ResourceKind::Site),
        ] {
            let t = table(60_000);
            let held = [
                scoped(&t, "a", crate::test_fakes::a_person()).unwrap(),
                scoped(&t, "b", hobi.clone()).unwrap(),
                scoped(&t, "c", jin.clone()).unwrap(),
            ];
            let cut = t.replace_stops(vec![stopped.clone()]);
            assert_eq!(cut, covered.iter().filter(|c| **c).count(), "{stopped:?}");
            assert_eq!(t.held_covered(), cut, "{stopped:?}");
            let mut got = Vec::new();
            for r in held {
                got.push(revoked(r).await);
            }
            assert_eq!(got, covered, "{stopped:?}");
            for (ticket, scope) in [
                ("a", crate::test_fakes::a_person()),
                ("b", hobi.clone()),
                ("c", jin.clone()),
            ] {
                let again = scoped(&t, &format!("{ticket}2"), scope.clone()).err();
                let refused = covered[usize::from(ticket.as_bytes()[0] - b'a')].then_some(kind);
                assert_eq!(again, refused, "{stopped:?} {ticket}");
            }
            assert_eq!(
                t.replace_stops(vec![stopped.clone()]),
                0,
                "a ticket is cut once"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_user_work_entry_cuts_the_ticket_begun_before_it_and_admits_one_begun_after() {
        let at = |since| WorkScope {
            since,
            ..crate::test_fakes::a_person()
        };
        let t = table(60_000);
        let before = scoped(&t, "a", at(5)).unwrap();
        let after = scoped(&t, "b", at(6)).unwrap();
        let stop = Resource::UserWork {
            uid: at(0).uid,
            through: 5,
        };
        assert_eq!(t.replace_stops(vec![stop]), 1);
        assert!(revoked(before).await);
        assert!(!revoked(after).await);
        assert_eq!(t.screen_of("b"), Some(ScreenRule::Named));
        assert_eq!(scoped(&t, "c", at(5)).err(), Some(ResourceKind::User));
        assert!(scoped(&t, "d", at(6)).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_covered_ticket_still_held_is_named_by_its_task_run() {
        let run = |task: u8, run| maknae_proto::desired::TaskRun {
            task: maknae_proto::TaskId([task; 16]),
            run,
        };
        let t = table(60_000);
        scoped(&t, "a", agent("hobi", 2000, 1, 3)).unwrap();
        scoped(&t, "b", agent("hobi", 2000, 1, 2)).unwrap();
        scoped(&t, "c", agent("hobi", 2000, 1, 2)).unwrap();
        scoped(&t, "d", agent("jin", 2001, 2, 1)).unwrap();
        scoped(&t, "e", crate::test_fakes::a_person()).unwrap();
        assert_eq!(t.held_covered_runs(), []);
        t.replace_stops(vec![Resource::Agent("hobi".into()), Resource::User(1000)]);
        assert_eq!(t.held_covered_runs(), [run(1, 2), run(1, 3)]);
        t.release("b");
        assert_eq!(t.held_covered_runs(), [run(1, 2), run(1, 3)]);
        t.release("c");
        assert_eq!(t.held_covered_runs(), [run(1, 3)]);
        t.release("a");
        assert_eq!(t.held_covered_runs(), []);
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_entry_revokes_the_run_it_names_and_not_the_resumed_one() {
        let t = table(60_000);
        let earlier = scoped(&t, "a", agent("hobi", 2000, 1, 1)).unwrap();
        let named = scoped(&t, "b", agent("hobi", 2000, 1, 2)).unwrap();
        let resumed = scoped(&t, "c", agent("hobi", 2000, 1, 3)).unwrap();
        let other = scoped(&t, "d", agent("hobi", 2000, 2, 2)).unwrap();
        assert_eq!(t.replace_stops(vec![task(1, 2)]), 2);
        assert!(revoked(earlier).await);
        assert!(revoked(named).await);
        assert!(!revoked(resumed).await);
        assert!(!revoked(other).await);
        assert_eq!(
            scoped(&t, "e", agent("hobi", 2000, 1, 2)).err(),
            Some(ResourceKind::Task)
        );
        assert!(scoped(&t, "f", agent("hobi", 2000, 1, 3)).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_ticket_has_no_screen_through_its_grace() {
        let t = table(60_000);
        let _r = scoped(&t, "a", crate::test_fakes::a_person()).unwrap();
        let _other = scoped(&t, "b", agent("hobi", 2000, 1, 1)).unwrap();
        assert_eq!(t.screen_of("a"), Some(ScreenRule::Named));
        t.replace_stops(vec![Resource::User(1000)]);
        assert_eq!(t.screen_of("a"), None);
        assert_eq!(t.screen_of("b"), Some(ScreenRule::Named));
        tokio::time::sleep(Duration::from_millis(59_000)).await;
        assert_eq!(t.screen_of("a"), None);
        assert_eq!(t.held(), 2);
        assert_eq!(t.groups(), 2, "a stop ends no identity group");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_ticket_the_engine_never_reports_is_abandoned_once_after_the_grace() {
        let t = table(150);
        let seen = releasing(&t);
        let _r = scoped(&t, "a", crate::test_fakes::a_person()).unwrap();
        let _kept = scoped(&t, "b", agent("hobi", 2000, 1, 1)).unwrap();
        t.replace_stops(vec![Resource::User(1000)]);
        let uncovered = t.uncovered();
        tokio::pin!(uncovered);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut uncovered)
                .await
                .is_err(),
            "the ticket is still held inside its grace"
        );
        assert!(seen.lock().unwrap().is_empty());
        tokio::time::timeout(Duration::from_millis(100), &mut uncovered)
            .await
            .expect("the abandoned ticket is released after the grace");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(*seen.lock().unwrap(), vec!["a".to_owned()]);
        assert_eq!(t.held(), 1);
        assert_eq!(t.held_covered(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_ticket_admitted_as_the_state_arrives_is_revoked_or_refused() {
        let t = table(600_000);
        let admitting: Vec<_> = (0..4u8)
            .map(|n| {
                let t = Arc::clone(&t);
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    for i in 0..200u32 {
                        let ticket = format!("{n}-{i}");
                        got.push((
                            ticket.clone(),
                            scoped(&t, &ticket, agent("hobi", 2000, 1, 2)),
                        ));
                        tokio::task::yield_now().await;
                    }
                    got
                })
            })
            .collect();
        tokio::task::yield_now().await;
        t.replace_stops(vec![Resource::Agent("hobi".into())]);
        let (mut cut, mut refused) = (0, 0);
        for a in admitting {
            for (ticket, held) in a.await.unwrap() {
                match held {
                    Ok(r) => {
                        assert!(revoked(r).await, "{ticket} runs on");
                        assert_eq!(t.screen_of(&ticket), None);
                        cut += 1;
                    }
                    Err(kind) => {
                        assert_eq!(kind, ResourceKind::Agent);
                        refused += 1;
                    }
                }
            }
        }
        assert_eq!(cut + refused, 800);
        assert_eq!(t.held(), cut);
    }

    #[tokio::test(start_paused = true)]
    async fn a_ticket_admitted_after_its_runs_entry_left_the_state_is_refused() {
        let t = table(60_000);
        assert_eq!(t.replace_stops(vec![task(1, 2)]), 0);
        assert_eq!(t.replace_stops(Vec::new()), 0);
        assert_eq!(
            scoped(&t, "a", agent("hobi", 2000, 1, 2)).err(),
            Some(ResourceKind::Task)
        );
        assert_eq!(
            scoped(&t, "b", agent("hobi", 2000, 1, 1)).err(),
            Some(ResourceKind::Task)
        );
        assert!(scoped(&t, "c", agent("hobi", 2000, 1, 3)).is_ok());
        assert_eq!(t.held(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_connection_for_a_stopped_resource_is_refused() {
        let t = table(60_000);
        let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = Arc::clone(&refused);
        t.on_refused(Box::new(move |ticket| {
            into.lock().unwrap().push(ticket.to_owned())
        }));
        t.replace_stops(vec![Resource::User(1000), Resource::Agent("hobi".into())]);
        assert_eq!(
            scoped(&t, "a", crate::test_fakes::a_person()).err(),
            Some(ResourceKind::User)
        );
        assert_eq!(
            scoped(&t, "b", agent("hobi", 2000, 1, 1)).err(),
            Some(ResourceKind::Agent)
        );
        assert!(scoped(&t, "c", agent("jin", 2001, 2, 1)).is_ok());
        assert_eq!(*refused.lock().unwrap(), ["a", "b"]);
        assert_eq!((t.held(), t.groups()), (1, 1));
        assert_eq!(t.screen_of("a"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_release_admits_the_resource_again() {
        let t = table(60_000);
        for (stopped, refused) in [
            (Resource::User(1000), [true, false]),
            (Resource::Agent("hobi".into()), [false, true]),
            (Resource::Site, [true, true]),
        ] {
            t.replace_stops(vec![stopped.clone()]);
            let held = [
                scoped(&t, "a", crate::test_fakes::a_person()).is_err(),
                scoped(&t, "b", agent("hobi", 2000, 1, 1)).is_err(),
            ];
            assert_eq!(held, refused, "{stopped:?}");
            t.release("a");
            t.release("b");
            t.replace_stops(Vec::new());
            assert!(
                scoped(&t, "a", crate::test_fakes::a_person()).is_ok(),
                "{stopped:?}"
            );
            assert!(
                scoped(&t, "b", agent("hobi", 2000, 1, 1)).is_ok(),
                "{stopped:?}"
            );
            t.release("a");
            t.release("b");
        }
        t.stop_everything();
        assert_eq!(
            scoped(&t, "a", crate::test_fakes::a_person()).err(),
            Some(ResourceKind::Site)
        );
        t.replace_stops(Vec::new());
        assert!(scoped(&t, "a", crate::test_fakes::a_person()).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn stop_everything_revokes_every_held_ticket_until_the_next_state() {
        let t = table(60_000);
        let a = scoped(&t, "a", crate::test_fakes::a_person()).unwrap();
        let b = scoped(&t, "b", agent("hobi", 2000, 1, 1)).unwrap();
        assert_eq!(t.stop_everything(), 2);
        assert!(revoked(a).await);
        assert!(revoked(b).await);
        assert_eq!(t.held_covered(), 2);
        assert_eq!(t.stop_everything(), 0);
        t.replace_stops(Vec::new());
        assert_eq!(t.held_covered(), 0, "the next state lifts it");
    }

    #[tokio::test(start_paused = true)]
    async fn uncovered_resolves_as_the_last_covered_ticket_is_released() {
        let t = table(600_000);
        let _a = scoped(&t, "a", crate::test_fakes::a_person()).unwrap();
        let _b = scoped(&t, "b", crate::test_fakes::a_person()).unwrap();
        let _c = scoped(&t, "c", agent("hobi", 2000, 1, 1)).unwrap();
        let quiet = Duration::from_millis(50);
        tokio::time::timeout(quiet, t.uncovered())
            .await
            .expect("nothing is covered before a stop");
        t.replace_stops(vec![Resource::User(1000)]);
        let uncovered = t.uncovered();
        tokio::pin!(uncovered);
        assert!(tokio::time::timeout(quiet, &mut uncovered).await.is_err());
        t.release("a");
        assert!(tokio::time::timeout(quiet, &mut uncovered).await.is_err());
        assert_eq!(t.held_covered(), 1);
        t.release("c");
        assert!(tokio::time::timeout(quiet, &mut uncovered).await.is_err());
        t.release("b");
        tokio::time::timeout(quiet, &mut uncovered)
            .await
            .expect("the last covered release resolves it");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_ticket_is_not_relabelled_expired_by_its_identitys_expiry() {
        let t = table(60_000);
        let digest = t.digest(&identity('a'));
        let r = t
            .admit(
                "a".into(),
                ScreenRule::Named,
                digest,
                Duration::from_millis(100),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        assert_eq!(t.replace_stops(vec![Resource::User(1000)]), 1);
        assert!(revoked(r).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(t.groups(), 0, "the expiry timer has run");
        assert_eq!(t.release("a"), Some(Released { expired: false }));
    }
}
