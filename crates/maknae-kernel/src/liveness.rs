//! What the replies on the closed exemption list leave instead of a record: a count per
//! exemption and each agent's last-seen time. A metric, in memory only; a restart loses it.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use maknae_config::AgentId;

use crate::handler::Exempt;

#[derive(Default)]
pub struct Liveness {
    unchanged_state_poll: AtomicU64,
    idle_claim: AtomicU64,
    lease_renewal: AtomicU64,
    seen: Mutex<BTreeMap<AgentId, u64>>,
}

impl Liveness {
    /// `agent` was answered at `now`, in unix seconds.
    pub fn seen(&self, agent: &AgentId, now: u64) {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(agent.clone(), now);
    }

    /// Drops the last-seen time of every agent not in `enrolled`.
    pub fn keep_only(&self, enrolled: std::collections::BTreeSet<AgentId>) {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|agent, _| enrolled.contains(agent));
    }

    /// One reply released unrecorded for `why`.
    pub fn count(&self, why: Exempt) {
        self.counter(why).fetch_add(1, Ordering::Relaxed);
    }

    /// One `<counter>=<n>` per exemption, then one `seen:<agent>=<unix seconds>` per agent.
    pub fn view(&self) -> Vec<String> {
        let mut lines: Vec<String> = [
            Exempt::UnchangedStatePoll,
            Exempt::IdleClaim,
            Exempt::LeaseRenewal,
        ]
        .into_iter()
        .map(|why| {
            let n = self.counter(why).load(Ordering::Relaxed);
            format!("{}={n}", name(why))
        })
        .collect();
        let seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lines.extend(
            seen.iter()
                .map(|(agent, at)| format!("seen:{}={at}", agent.as_str())),
        );
        lines
    }

    fn counter(&self, why: Exempt) -> &AtomicU64 {
        match why {
            Exempt::UnchangedStatePoll => &self.unchanged_state_poll,
            Exempt::IdleClaim => &self.idle_claim,
            Exempt::LeaseRenewal => &self.lease_renewal,
        }
    }
}

fn name(why: Exempt) -> &'static str {
    match why {
        Exempt::UnchangedStatePoll => "unchanged_state_poll",
        Exempt::IdleClaim => "idle_claim",
        Exempt::LeaseRenewal => "lease_renewal",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(id: &str) -> AgentId {
        AgentId::parse(id).unwrap()
    }

    #[test]
    fn each_exemption_counts_on_its_own_line_and_each_agent_shows_its_latest_time() {
        let l = Liveness::default();
        assert_eq!(
            l.view(),
            ["unchanged_state_poll=0", "idle_claim=0", "lease_renewal=0"]
        );
        l.count(Exempt::UnchangedStatePoll);
        l.count(Exempt::UnchangedStatePoll);
        l.count(Exempt::UnchangedStatePoll);
        l.count(Exempt::IdleClaim);
        l.count(Exempt::LeaseRenewal);
        l.count(Exempt::LeaseRenewal);
        l.seen(&agent("suga"), 50);
        l.seen(&agent("hobi"), 7);
        l.seen(&agent("hobi"), 9);
        assert_eq!(
            l.view(),
            [
                "unchanged_state_poll=3",
                "idle_claim=1",
                "lease_renewal=2",
                "seen:hobi=9",
                "seen:suga=50"
            ]
        );
    }
}
