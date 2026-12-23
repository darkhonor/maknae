//! The launches the kernel signed, held in memory so a component's report about one can be bound
//! to the uid it was signed for (#772). Nothing is persisted: after a restart every earlier
//! invocation is unknown, and its report is recorded unbound.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use maknae_proto::InvocationId;
use maknae_security::Lane;

use crate::proxy_identity::GrantStamp;

/// The entries one uid holds; past it the oldest goes, an expired one first.
pub const PER_UID_MAX: usize = 4096;
/// How long past its deadline a launch's entry is kept.
pub const KEPT_PAST_DEADLINE: Duration = Duration::from_secs(10 * 60);

/// What a signed launch was decided on: the uid it runs as, the conversation it cited, its
/// deadline, the stamp and lane of its `tool.invoke` decision, and the binding its call selected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub uid: u32,
    pub conversation: Option<String>,
    pub deadline: SystemTime,
    pub stamp: GrantStamp,
    pub lane: Lane,
    pub binding: Option<usize>,
}

impl Entry {
    fn held_at(&self, now: SystemTime) -> bool {
        self.deadline
            .checked_add(KEPT_PAST_DEADLINE)
            .is_none_or(|until| now < until)
    }
}

#[derive(Default)]
struct Held {
    entries: HashMap<InvocationId, Entry>,
    order: HashMap<u32, VecDeque<InvocationId>>,
}

impl Held {
    fn forget(&mut self, invocation: &InvocationId) {
        if let Some(old) = self.entries.remove(invocation) {
            if let Some(order) = self.order.get_mut(&old.uid) {
                order.retain(|i| i != invocation);
            }
        }
    }

    fn evict(&mut self, uid: u32, now: SystemTime) {
        let Some(order) = self.order.get_mut(&uid) else {
            return;
        };
        let entries = &mut self.entries;
        order.retain(|i| match entries.get(i) {
            Some(e) if e.held_at(now) => true,
            Some(_) | None => {
                entries.remove(i);
                false
            }
        });
        if order.len() > PER_UID_MAX {
            if let Some(oldest) = order.pop_front() {
                entries.remove(&oldest);
            }
        }
        if order.is_empty() {
            self.order.remove(&uid);
        }
    }
}

/// Entries are inserted and removed whole under one lock hold, so a holder that panicked leaves
/// every held entry valid and the lock is recovered.
#[derive(Default)]
pub struct LaunchLedger {
    held: Mutex<Held>,
}

impl LaunchLedger {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Never refuses: at the bound the uid's oldest entry goes, an expired one first.
    pub fn insert(&self, invocation: InvocationId, entry: Entry, now: SystemTime) {
        let mut held = self.held();
        held.forget(&invocation);
        let uid = entry.uid;
        held.entries.insert(invocation, entry);
        held.order.entry(uid).or_default().push_back(invocation);
        held.evict(uid, now);
    }

    /// The entry while it is held: until its deadline plus [`KEPT_PAST_DEADLINE`].
    pub fn lookup(&self, invocation: &InvocationId, now: SystemTime) -> Option<Entry> {
        let mut held = self.held();
        let entry = held.entries.get(invocation)?.clone();
        if entry.held_at(now) {
            return Some(entry);
        }
        held.forget(invocation);
        None
    }

    #[cfg(test)]
    pub(crate) fn held_for(&self, uid: u32) -> usize {
        self.held().order.get(&uid).map_or(0, VecDeque::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn id(n: u32) -> InvocationId {
        let mut raw = [0x84; 16];
        raw[..4].copy_from_slice(&n.to_be_bytes());
        InvocationId(raw)
    }

    fn entry(uid: u32, deadline: u64) -> Entry {
        Entry {
            uid,
            conversation: Some("sentinel-848-conversation".into()),
            deadline: at(deadline),
            stamp: GrantStamp::Client,
            lane: Lane::Local,
            binding: None,
        }
    }

    #[test]
    fn an_entry_is_held_until_ten_minutes_past_its_deadline() {
        let ledger = LaunchLedger::default();
        ledger.insert(id(1), entry(1001, 1_000), at(10));
        assert_eq!(ledger.lookup(&id(1), at(10)), Some(entry(1001, 1_000)));
        assert_eq!(ledger.lookup(&id(1), at(1_599)), Some(entry(1001, 1_000)));
        assert_eq!(ledger.lookup(&id(1), at(1_600)), None);
        assert_eq!(ledger.held_for(1001), 0);
        assert_eq!(
            ledger.lookup(&id(1), at(10)),
            None,
            "an expired entry is forgotten"
        );
        assert_eq!(ledger.lookup(&id(2), at(10)), None);
        assert_eq!(KEPT_PAST_DEADLINE, Duration::from_secs(600));
    }

    #[test]
    fn a_deadline_past_the_clock_never_expires() {
        let ledger = LaunchLedger::default();
        let mut far = entry(1001, 0);
        far.deadline = UNIX_EPOCH + Duration::from_secs(i64::MAX.unsigned_abs() - 10);
        assert_eq!(far.deadline.checked_add(KEPT_PAST_DEADLINE), None);
        ledger.insert(id(1), far.clone(), at(10));
        assert_eq!(ledger.lookup(&id(1), far.deadline), Some(far));
    }

    #[test]
    fn a_uid_holds_at_most_4096_and_the_oldest_goes_first() {
        assert_eq!(PER_UID_MAX, 4096);
        let ledger = LaunchLedger::default();
        let n = u32::try_from(PER_UID_MAX).unwrap();
        for i in 0..n {
            ledger.insert(id(i), entry(1001, 5_000), at(10));
        }
        ledger.insert(id(9_999), entry(2002, 5_000), at(10));
        assert_eq!(ledger.held_for(1001), PER_UID_MAX);
        ledger.insert(id(n), entry(1001, 5_000), at(10));
        assert_eq!(ledger.held_for(1001), PER_UID_MAX);
        assert_eq!(ledger.lookup(&id(0), at(10)), None);
        assert!(ledger.lookup(&id(1), at(10)).is_some());
        assert!(ledger.lookup(&id(n), at(10)).is_some(), "never refused");
        assert!(
            ledger.lookup(&id(9_999), at(10)).is_some(),
            "another uid's entry stays"
        );
    }

    #[test]
    fn an_expired_entry_goes_before_the_oldest_live_one() {
        let ledger = LaunchLedger::default();
        let n = u32::try_from(PER_UID_MAX).unwrap();
        ledger.insert(id(0), entry(1001, 5_000), at(10));
        ledger.insert(id(1), entry(1001, 20), at(10));
        for i in 2..n {
            ledger.insert(id(i), entry(1001, 5_000), at(10));
        }
        assert_eq!(ledger.held_for(1001), PER_UID_MAX);
        ledger.insert(id(n), entry(1001, 5_000), at(700));
        assert_eq!(ledger.held_for(1001), PER_UID_MAX);
        assert!(ledger.lookup(&id(0), at(700)).is_some());
        assert_eq!(ledger.lookup(&id(1), at(10)), None);
        assert!(ledger.lookup(&id(n), at(700)).is_some());
    }

    #[test]
    fn an_invocation_inserted_again_is_held_once_for_its_new_uid() {
        let ledger = LaunchLedger::default();
        ledger.insert(id(1), entry(1001, 5_000), at(10));
        ledger.insert(id(1), entry(2002, 5_000), at(10));
        assert_eq!(ledger.held_for(1001), 0);
        assert_eq!(ledger.held_for(2002), 1);
        assert_eq!(ledger.lookup(&id(1), at(10)).unwrap().uid, 2002);
    }
}
