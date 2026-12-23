//! A journal throttle for refusals, counted per uid so one uid's flood never hides another's
//! first refusal.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

/// The distinct uids counted on their own; later uids share the overflow count.
pub const UIDS: usize = 64;

/// The count a line should name, when one is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tally {
    /// The uid's own count, at its 1st, 2nd, 4th, 8th … event.
    Own(u64),
    /// The shared count of every uid past the first [`UIDS`], throttled the same way.
    Overflow(u64),
}

/// Each count moves by one saturating step under one lock hold, so a holder that panicked
/// leaves them valid and the lock is recovered.
#[derive(Debug, Default)]
pub struct PerUid {
    counts: Mutex<(BTreeMap<Option<u32>, u64>, u64)>,
}

impl PerUid {
    /// Counts one event for `uid` (`None` where the peer's uid could not be read).
    pub fn count(&self, uid: Option<u32>) -> Option<Tally> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let (own, overflow) = &mut *counts;
        let held = own.len();
        let tally = match own.get_mut(&uid) {
            Some(n) => {
                *n = n.saturating_add(1);
                Tally::Own(*n)
            }
            None if held < UIDS => {
                own.insert(uid, 1);
                Tally::Own(1)
            }
            None => {
                *overflow = overflow.saturating_add(1);
                Tally::Overflow(*overflow)
            }
        };
        let (Tally::Own(n) | Tally::Overflow(n)) = tally;
        n.is_power_of_two().then_some(tally)
    }
}

/// `<n> <what> from uid <uid>`, or from the uids past the first [`UIDS`].
pub fn line(tally: Tally, what: &str, uid: Option<u32>) -> String {
    let uid = uid.map_or_else(|| "unknown".to_string(), |u| u.to_string());
    match tally {
        Tally::Own(n) => format!("{n} {what} from uid {uid}"),
        Tally::Overflow(n) => {
            format!("{n} {what} from uids past the first {UIDS} (uid {uid})")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_uid_is_journalled_at_its_own_powers_of_two() {
        let t = PerUid::default();
        let a: Vec<Option<Tally>> = (0..5).map(|_| t.count(Some(7))).collect();
        assert_eq!(
            a,
            [
                Some(Tally::Own(1)),
                Some(Tally::Own(2)),
                None,
                Some(Tally::Own(4)),
                None
            ]
        );
        assert_eq!(t.count(Some(8)), Some(Tally::Own(1)));
        assert_eq!(t.count(None), Some(Tally::Own(1)));
        assert_eq!(t.count(Some(7)), None);
    }

    #[test]
    fn uids_past_the_cap_share_one_throttled_count() {
        let t = PerUid::default();
        for uid in 0..UIDS as u32 {
            assert_eq!(t.count(Some(uid)), Some(Tally::Own(1)));
        }
        let past: Vec<Option<Tally>> = (0..4).map(|i| t.count(Some(1000 + i))).collect();
        assert_eq!(
            past,
            [
                Some(Tally::Overflow(1)),
                Some(Tally::Overflow(2)),
                None,
                Some(Tally::Overflow(4))
            ]
        );
        assert_eq!(t.count(Some(0)), Some(Tally::Own(2)));
        assert_eq!(t.counts.lock().unwrap().0.len(), UIDS);
    }

    #[test]
    fn a_line_names_the_uid_or_the_overflow() {
        assert_eq!(
            line(Tally::Own(4), "order connections refused", Some(5)),
            "4 order connections refused from uid 5"
        );
        assert_eq!(
            line(Tally::Own(1), "relay connections refused", None),
            "1 relay connections refused from uid unknown"
        );
        assert_eq!(
            line(Tally::Overflow(2), "peers refused", Some(9)),
            "2 peers refused from uids past the first 64 (uid 9)"
        );
    }
}
