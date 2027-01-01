//! What the replies on the closed exemption list leave instead of a record: a count per
//! exemption, over every agent and for each one, and each agent's last-seen time. A metric, in
//! memory only; a restart loses it.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use maknae_config::AgentId;

use crate::handler::Exempt;

/// The most agents [`Liveness::view`] lists, the most recently seen.
pub const VIEW_AGENTS: usize = 256;

const KINDS: [Exempt; 3] = [
    Exempt::UnchangedStatePoll,
    Exempt::IdleClaim,
    Exempt::LeaseRenewal,
];

#[derive(Default)]
pub struct Liveness {
    unchanged_state_poll: AtomicU64,
    idle_claim: AtomicU64,
    lease_renewal: AtomicU64,
    agents: Mutex<BTreeMap<AgentId, Seen>>,
}

/// One agent's last-seen time and its count of each exemption.
#[derive(Clone, Copy, Default)]
struct Seen {
    at: u64,
    counts: [u64; KINDS.len()],
}

impl Liveness {
    /// `agent` was answered at `now`, in unix seconds.
    pub fn seen(&self, agent: &AgentId, now: u64) {
        self.agents().entry(agent.clone()).or_default().at = now;
    }

    /// Drops the last-seen time and the counts of every agent not in `enrolled`.
    pub fn keep_only(&self, enrolled: std::collections::BTreeSet<AgentId>) {
        self.agents().retain(|agent, _| enrolled.contains(agent));
    }

    /// One reply to `agent` released unrecorded for `why`.
    pub fn count(&self, agent: &AgentId, why: Exempt) {
        self.counter(why).fetch_add(1, Ordering::Relaxed);
        let mut agents = self.agents();
        let seen = agents.entry(agent.clone()).or_default();
        seen.counts[slot(why)] = seen.counts[slot(why)].saturating_add(1);
    }

    /// One `<counter>=<n>` per exemption over every agent, then, for each of the
    /// [`VIEW_AGENTS`] agents seen last, `seen:<agent>=<unix seconds>` and its own counts on one
    /// line, then `agents_left_out=<n>` when more were seen.
    pub fn view(&self) -> Vec<String> {
        let mut lines: Vec<String> = KINDS
            .into_iter()
            .map(|why| {
                let n = self.counter(why).load(Ordering::Relaxed);
                format!("{}={n}", name(why))
            })
            .collect();
        let agents = self.agents();
        let mut latest: Vec<(&AgentId, &Seen)> = agents.iter().collect();
        latest.sort_by(|(a, x), (b, y)| y.at.cmp(&x.at).then_with(|| a.cmp(b)));
        let left_out = latest.len().saturating_sub(VIEW_AGENTS);
        latest.truncate(VIEW_AGENTS);
        latest.sort_by_key(|(a, _)| *a);
        lines.extend(latest.into_iter().map(|(agent, seen)| {
            let counts: Vec<String> = KINDS
                .into_iter()
                .map(|why| format!("{}={}", name(why), seen.counts[slot(why)]))
                .collect();
            format!("seen:{}={} {}", agent.as_str(), seen.at, counts.join(" "))
        }));
        if left_out > 0 {
            lines.push(format!("agents_left_out={left_out}"));
        }
        lines
    }

    fn agents(&self) -> std::sync::MutexGuard<'_, BTreeMap<AgentId, Seen>> {
        self.agents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn counter(&self, why: Exempt) -> &AtomicU64 {
        match why {
            Exempt::UnchangedStatePoll => &self.unchanged_state_poll,
            Exempt::IdleClaim => &self.idle_claim,
            Exempt::LeaseRenewal => &self.lease_renewal,
        }
    }
}

fn slot(why: Exempt) -> usize {
    match why {
        Exempt::UnchangedStatePoll => 0,
        Exempt::IdleClaim => 1,
        Exempt::LeaseRenewal => 2,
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
    fn each_exemption_counts_over_every_agent_and_under_the_agent_it_answered() {
        let l = Liveness::default();
        assert_eq!(
            l.view(),
            ["unchanged_state_poll=0", "idle_claim=0", "lease_renewal=0"]
        );
        let (hobi, suga) = (agent("hobi"), agent("suga"));
        l.seen(&suga, 50);
        l.count(&suga, Exempt::UnchangedStatePoll);
        l.count(&suga, Exempt::UnchangedStatePoll);
        l.count(&hobi, Exempt::UnchangedStatePoll);
        l.count(&hobi, Exempt::IdleClaim);
        l.count(&suga, Exempt::LeaseRenewal);
        l.count(&suga, Exempt::LeaseRenewal);
        l.seen(&hobi, 7);
        l.seen(&hobi, 9);
        assert_eq!(
            l.view(),
            [
                "unchanged_state_poll=3",
                "idle_claim=1",
                "lease_renewal=2",
                "seen:hobi=9 unchanged_state_poll=1 idle_claim=1 lease_renewal=0",
                "seen:suga=50 unchanged_state_poll=2 idle_claim=0 lease_renewal=2"
            ]
        );
    }

    #[test]
    fn the_view_lists_the_agents_seen_last_and_counts_the_rest() {
        let l = Liveness::default();
        let named = |n: usize| agent(&format!("a{n:03}"));
        for n in 0..VIEW_AGENTS {
            l.seen(&named(n), 100 + n as u64);
        }
        assert_eq!(
            l.view().len(),
            3 + VIEW_AGENTS,
            "all of them, nothing left out"
        );
        l.seen(&named(VIEW_AGENTS), 1);
        l.seen(&named(VIEW_AGENTS + 1), 1);
        l.seen(&named(0), 1_000);
        let view = l.view();
        assert_eq!(view.len(), 3 + VIEW_AGENTS + 1);
        assert_eq!(view.last().unwrap(), "agents_left_out=2");
        let listed = |n: usize| {
            let prefix = format!("seen:{}=", named(n).as_str());
            view.iter().any(|line| line.starts_with(&prefix))
        };
        assert!(listed(0), "seen again, latest of all");
        assert!(listed(1) && listed(VIEW_AGENTS - 1));
        assert!(
            !listed(VIEW_AGENTS) && !listed(VIEW_AGENTS + 1),
            "seen first"
        );
    }

    #[test]
    fn the_widest_view_fits_a_control_response_with_room_to_spare() {
        let l = Liveness::default();
        for n in 0..VIEW_AGENTS + 10 {
            let id = agent(&format!("{n:0>32}"));
            l.seen(&id, u64::MAX);
            let mut agents = l.agents();
            agents.get_mut(&id).unwrap().counts = [u64::MAX; KINDS.len()];
        }
        let view = l.view();
        assert_eq!(view.len(), 3 + VIEW_AGENTS + 1);
        let status = maknae_proto::StatusView {
            version: String::new(),
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            listener: String::new(),
            authz_backend: String::new(),
            classification_policy: String::new(),
            plane_key: None,
            kernel_graph_revision: None,
            kernel_graph_anchor: None,
            identity_problem_counts: Vec::new(),
            baseline_pending: Vec::new(),
            identity_sync: Vec::new(),
            containment: Vec::new(),
            control: Vec::new(),
            liveness: view,
            incidents: u64::MAX,
            notices: u64::MAX,
            external: maknae_vault::side_status(
                maknae_vault::CaChoice::CertManager.as_str(),
                maknae_crypto::ExternalProfile::Preferred.as_str(),
                false,
            ),
            internal: maknae_vault::side_status(
                maknae_vault::CaChoice::CertManager.as_str(),
                maknae_crypto::InternalProfile::Fips1403.as_str(),
                false,
            )
            .into_iter()
            .chain(["warning=the internal profile is fips1403, weaker than cnsa2".to_string()])
            .collect(),
        };
        let framed = maknae_proto::encode_response(&maknae_proto::Response {
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            result: maknae_proto::RespResult::Ok(maknae_proto::Payload::Status(status)),
            catalog_digest: None,
            obligations: None,
            board_unseen: None,
        })
        .unwrap()
        .len();
        assert!(
            framed < maknae_proto::CONTROL_RESPONSE_MAX * 3 / 4,
            "{framed}"
        );
    }

    #[test]
    fn an_agent_kept_out_drops_its_counts_with_its_time() {
        let l = Liveness::default();
        let (hobi, jin) = (agent("hobi"), agent("jin"));
        l.seen(&hobi, 7);
        l.count(&hobi, Exempt::IdleClaim);
        l.seen(&jin, 9);
        l.keep_only([jin.clone()].into());
        assert_eq!(
            l.view()[1..],
            [
                "idle_claim=1",
                "lease_renewal=0",
                "seen:jin=9 unchanged_state_poll=0 idle_claim=0 lease_renewal=0"
            ]
        );
        l.seen(&hobi, 11);
        assert_eq!(
            l.view()[3],
            "seen:hobi=11 unchanged_state_poll=0 idle_claim=0 lease_renewal=0",
            "enrolled again, it counts from nothing"
        );
    }
}
