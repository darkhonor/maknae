//! Which agents the installed snapshot enrolls, and under which uid (#609).
use std::sync::Arc;

use maknae_authz_basic::Baseline;
use maknae_config::AgentId;

use crate::Composition;

pub trait EnrollmentView: Send + Sync {
    fn agent_uid(&self, id: &AgentId) -> Option<u32>;
    /// Every enrolled agent and its uid, by id.
    fn agents(&self) -> Vec<(AgentId, u32)>;
    fn is_enrolled(&self, uid: u32) -> bool;
    /// Whether the person or agent `uid` is contained.
    fn contained(&self, uid: u32) -> bool;
    /// The uids among `uids` that are contained, every answer from one load.
    fn contained_among(
        &self,
        uids: &std::collections::BTreeSet<u32>,
    ) -> std::collections::BTreeSet<u32> {
        uids.iter()
            .copied()
            .filter(|uid| self.contained(*uid))
            .collect()
    }
    /// Every contained uid the load names, person or agent, read from one load.
    fn contained_uids(&self) -> std::collections::BTreeSet<u32>;
    /// Whether `uid`'s lack of a role may only be a name the load could not resolve.
    fn unresolved(&self, uid: u32) -> bool;
    /// Whether the enrolled agent's own `board:` switch is on.
    fn board(&self, agent: &AgentId) -> bool;
    /// The load these answers are read from.
    fn load(&self) -> Load {
        Load::fixed()
    }
    /// The install generation of the live values, the principal among them, these answers
    /// are read with.
    fn generation(&self) -> u64 {
        0
    }
}

/// One installed policy load, held so that a later reading can be compared with it. A
/// view that never changes has none, and every reading of it is the same.
#[derive(Clone)]
pub struct Load(Option<Arc<dyn std::any::Any + Send + Sync>>);

impl Load {
    /// The load of a view that never changes.
    pub fn fixed() -> Load {
        Load(None)
    }

    /// A load identified by `of`, which it keeps alive.
    pub fn installed(of: Arc<dyn std::any::Any + Send + Sync>) -> Load {
        Load(Some(of))
    }

    pub fn same(&self, other: &Load) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

impl PartialEq for Load {
    fn eq(&self, other: &Load) -> bool {
        self.same(other)
    }
}

impl Eq for Load {}

impl std::fmt::Debug for Load {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            None => "Load(fixed)",
            Some(_) => "Load(installed)",
        })
    }
}

pub struct SnapshotEnrollment<B: Baseline>(pub Arc<Composition<B>>);

impl<B: Baseline> Clone for SnapshotEnrollment<B> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// Every agent `snapshot` enrolls and its uid, by id.
pub(crate) fn enrolled(snapshot: &maknae_authz_basic::snapshot::Snapshot) -> Vec<(AgentId, u32)> {
    let mut agents: Vec<(AgentId, u32)> = snapshot
        .agents()
        .into_iter()
        .filter_map(|(uid, name)| AgentId::parse(&name).ok().map(|id| (id, uid)))
        .collect();
    agents.sort();
    agents
}

impl<B: Baseline> EnrollmentView for SnapshotEnrollment<B> {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.0.baseline().snapshot().agent_uid(id.as_str())
    }

    fn agents(&self) -> Vec<(AgentId, u32)> {
        enrolled(&self.0.baseline().snapshot())
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.0.baseline().snapshot().agent_of(uid).is_some()
    }

    fn contained(&self, uid: u32) -> bool {
        let baseline = self.0.baseline();
        baseline.snapshot().contained(uid, baseline.principal().uid)
    }

    fn contained_among(
        &self,
        uids: &std::collections::BTreeSet<u32>,
    ) -> std::collections::BTreeSet<u32> {
        let baseline = self.0.baseline();
        let (snapshot, principal) = (baseline.snapshot(), baseline.principal().uid);
        uids.iter()
            .copied()
            .filter(|uid| snapshot.contained(*uid, principal))
            .collect()
    }

    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        let baseline = self.0.baseline();
        let (snapshot, principal) = (baseline.snapshot(), baseline.principal().uid);
        snapshot
            .subject_entries(principal)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| s.uid)
            .filter(|uid| snapshot.contained(*uid, principal))
            .collect()
    }

    fn unresolved(&self, uid: u32) -> bool {
        let baseline = self.0.baseline();
        baseline
            .snapshot()
            .unresolved(uid, baseline.principal().uid)
    }

    fn board(&self, agent: &AgentId) -> bool {
        self.0.baseline().snapshot().agent_board(agent.as_str())
    }

    fn load(&self) -> Load {
        Load::installed(self.0.baseline().snapshot())
    }

    fn generation(&self) -> u64 {
        self.0.live().generation()
    }
}

#[cfg(any(test, feature = "hermetic-test-seam"))]
#[derive(Clone)]
pub struct FixedEnrollment(pub std::collections::BTreeMap<AgentId, u32>);

#[cfg(any(test, feature = "hermetic-test-seam"))]
impl EnrollmentView for FixedEnrollment {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.0.get(id).copied()
    }

    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.0.iter().map(|(id, uid)| (id.clone(), *uid)).collect()
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.0.values().any(|u| *u == uid)
    }

    fn contained(&self, _uid: u32) -> bool {
        false
    }

    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        std::collections::BTreeSet::new()
    }

    fn unresolved(&self, _uid: u32) -> bool {
        false
    }

    fn board(&self, _agent: &AgentId) -> bool {
        false
    }
}

/// `view`, in which the uids named have no role only because a name did not resolve.
#[cfg(any(test, feature = "hermetic-test-seam"))]
pub struct Unresolving<V>(pub V, pub std::collections::BTreeSet<u32>);

#[cfg(any(test, feature = "hermetic-test-seam"))]
impl<V: EnrollmentView> EnrollmentView for Unresolving<V> {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.0.agent_uid(id)
    }

    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.0.agents()
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.0.is_enrolled(uid)
    }

    fn contained(&self, uid: u32) -> bool {
        self.0.contained(uid)
    }

    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        self.0.contained_uids()
    }

    fn unresolved(&self, uid: u32) -> bool {
        self.1.contains(&uid)
    }

    fn board(&self, agent: &AgentId) -> bool {
        self.0.board(agent)
    }
}

/// `view`, with `contained` contained.
#[cfg(any(test, feature = "hermetic-test-seam"))]
pub struct Containing<V>(pub V, pub std::collections::BTreeSet<u32>);

#[cfg(any(test, feature = "hermetic-test-seam"))]
impl<V: EnrollmentView> EnrollmentView for Containing<V> {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.0.agent_uid(id)
    }

    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.0.agents()
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.0.is_enrolled(uid)
    }

    fn contained(&self, uid: u32) -> bool {
        self.1.contains(&uid)
    }

    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        self.1.clone()
    }

    fn unresolved(&self, uid: u32) -> bool {
        self.0.unresolved(uid)
    }

    fn board(&self, agent: &AgentId) -> bool {
        self.0.board(agent)
    }
}

/// `view`, in which the agents named have their `board:` switch on.
#[cfg(any(test, feature = "hermetic-test-seam"))]
#[derive(Clone)]
pub struct Boarding<V>(pub V, pub std::collections::BTreeSet<AgentId>);

#[cfg(any(test, feature = "hermetic-test-seam"))]
impl<V: EnrollmentView> EnrollmentView for Boarding<V> {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.0.agent_uid(id)
    }

    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.0.agents()
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.0.is_enrolled(uid)
    }

    fn contained(&self, uid: u32) -> bool {
        self.0.contained(uid)
    }

    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        self.0.contained_uids()
    }

    fn unresolved(&self, uid: u32) -> bool {
        self.0.unresolved(uid)
    }

    fn board(&self, agent: &AgentId) -> bool {
        self.1.contains(agent)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    fn id(s: &str) -> AgentId {
        AgentId::parse(s).unwrap()
    }

    #[test]
    fn the_fixed_view_answers_by_id_and_by_uid() {
        let view = FixedEnrollment([(id("hobi"), 2001)].into());
        assert_eq!(view.agent_uid(&id("hobi")), Some(2001));
        assert_eq!(view.agent_uid(&id("jin")), None);
        assert!(view.is_enrolled(2001));
        assert!(!view.is_enrolled(2002));
        assert!(!view.contained(2001));
    }

    #[test]
    fn every_view_lists_its_agents_by_id() {
        let fixed = FixedEnrollment([(id("jin"), 2002), (id("hobi"), 2001)].into());
        let want = vec![(id("hobi"), 2001), (id("jin"), 2002)];
        assert_eq!(fixed.agents(), want);
        assert_eq!(Containing(fixed.clone(), [2001].into()).agents(), want);
        assert_eq!(Unresolving(fixed, [2001].into()).agents(), want);
    }

    #[test]
    fn the_containing_view_adds_only_who_is_contained() {
        let view = Containing(FixedEnrollment([(id("hobi"), 2001)].into()), [1000].into());
        assert_eq!(view.agent_uid(&id("hobi")), Some(2001));
        assert!(view.is_enrolled(2001) && !view.is_enrolled(1000));
        assert!(view.contained(1000) && !view.contained(2001));
        assert!(!view.unresolved(1000));
        let view = Unresolving(view, [1000].into());
        assert_eq!(view.agent_uid(&id("hobi")), Some(2001));
        assert!(view.is_enrolled(2001) && view.contained(1000));
        assert!(view.unresolved(1000) && !view.unresolved(2001));
        assert!(!view.is_enrolled(1000), "enrollment is the inner view's");
        let outer = Containing(view, [2001].into());
        assert!(
            outer.unresolved(1000) && !outer.unresolved(2001),
            "resolution is the inner view's"
        );
    }

    #[test]
    fn the_snapshot_view_reads_the_installed_snapshot() {
        let (_g, basic) = crate::test_fixtures::fixture(
            "enrollment-view",
            crate::test_fixtures::READ_POLICY,
            None,
        );
        let pdp = Arc::new(Composition::new(
            basic,
            crate::CeilingAuthorizer::new(
                maknae_config::Ceiling::baseline_for(&maknae_config::BasicPolicy),
                &maknae_config::BasicPolicy,
            ),
        ));
        let view = SnapshotEnrollment(pdp);
        assert_eq!(view.agent_uid(&id("hobi")), None);
        assert!(!view.is_enrolled(nix::unistd::geteuid().as_raw()));
        assert!(!view.contained(nix::unistd::geteuid().as_raw()));
        assert!(!view.unresolved(nix::unistd::geteuid().as_raw()));
        let (first, again) = (view.load(), view.load());
        assert!(first.same(&again), "one installed snapshot");
        view.0.baseline().reload_from_file().unwrap();
        assert_ne!(first, view.load(), "another was installed");
        let fixed = FixedEnrollment(Default::default());
        assert!(!first.same(&fixed.load()) && !fixed.load().same(&first));
        assert_eq!(fixed.load(), fixed.load());
        assert_eq!(
            (format!("{first:?}"), format!("{:?}", fixed.load())),
            ("Load(installed)".to_string(), "Load(fixed)".to_string())
        );
    }

    #[test]
    fn the_snapshot_view_names_an_enrolled_agent_by_id_and_by_uid() {
        let (g, basic) = crate::test_fixtures::fixture(
            "enrollment-view-hobi",
            crate::test_fixtures::READ_POLICY,
            None,
        );
        basic.set_hosts(crate::test_fixtures::HOBI_HOSTS);
        crate::test_fixtures::write_agent(&g.0, "hobi", "hobi-svc", 2001, "user");
        basic.reload_from_file().unwrap();
        let view = SnapshotEnrollment(Arc::new(Composition::new(
            basic,
            crate::CeilingAuthorizer::new(
                maknae_config::Ceiling::baseline_for(&maknae_config::BasicPolicy),
                &maknae_config::BasicPolicy,
            ),
        )));
        assert_eq!(view.agent_uid(&id("hobi")), Some(2001));
        assert!(view.is_enrolled(2001));
        assert!(!view.is_enrolled(2002));
        assert_eq!(view.agents(), [(id("hobi"), 2001)]);
    }

    #[test]
    fn the_snapshot_view_reads_an_agents_board_switch_and_a_reinstall_changes_it() {
        let (g, basic) = crate::test_fixtures::fixture(
            "enrollment-view-board",
            crate::test_fixtures::READ_POLICY,
            None,
        );
        basic.set_hosts(crate::test_fixtures::HOBI_HOSTS);
        crate::test_fixtures::write_agent(&g.0, "hobi", "hobi-svc", 2001, "user");
        crate::test_fixtures::write_agent_policy(&g.0, "hobi", "schema_version: 1\nboard: true\n");
        basic.reload_from_file().unwrap();
        let view = SnapshotEnrollment(Arc::new(Composition::new(
            basic,
            crate::CeilingAuthorizer::new(
                maknae_config::Ceiling::baseline_for(&maknae_config::BasicPolicy),
                &maknae_config::BasicPolicy,
            ),
        )));
        assert!(view.board(&id("hobi")));
        assert!(!view.board(&id("jin")), "an unknown agent is off");
        crate::test_fixtures::write_agent_policy(&g.0, "hobi", "schema_version: 1\nboard: false\n");
        view.0.baseline().reload_from_file().unwrap();
        assert!(!view.board(&id("hobi")), "the reinstalled snapshot answers");
    }

    #[test]
    fn a_view_with_no_policy_answers_off_and_a_wrapper_delegates() {
        let fixed = FixedEnrollment([(id("hobi"), 2001)].into());
        assert!(!fixed.board(&id("hobi")));
        let on = Boarding(fixed, [id("hobi")].into());
        assert!(on.board(&id("hobi")) && !on.board(&id("jin")));
        assert!(Containing(on.clone(), [].into()).board(&id("hobi")));
        assert!(Unresolving(on, [].into()).board(&id("hobi")));
    }

    #[test]
    fn boarding_answers_board_from_its_set_and_every_other_question_from_its_view() {
        let fixed = FixedEnrollment([(id("hobi"), 2001), (id("jin"), 2002)].into());
        let inner = Unresolving(Containing(fixed, [2001].into()), [4001].into());
        assert!(!inner.board(&id("hobi")));
        let view = Boarding(inner, [id("hobi")].into());

        assert_eq!(view.agent_uid(&id("hobi")), Some(2001));
        assert_eq!(view.agent_uid(&id("jin")), Some(2002));
        assert_eq!(view.agent_uid(&id("suga")), None);
        assert_eq!(view.agents(), [(id("hobi"), 2001), (id("jin"), 2002)]);
        assert!(view.is_enrolled(2002));
        assert!(!view.is_enrolled(4001));
        assert!(view.contained(2001));
        assert!(!view.contained(2002));
        assert!(view.unresolved(4001));
        assert!(!view.unresolved(2001));
        assert!(view.board(&id("hobi")));
        assert!(
            !view.board(&id("jin")),
            "an enrolled agent outside the set is off"
        );
        assert!(!view.board(&id("suga")), "an unknown agent is off");
    }

    #[test]
    fn containing_and_unresolving_answer_board_from_their_view() {
        let boarding = || {
            Boarding(
                FixedEnrollment([(id("hobi"), 2001), (id("jin"), 2002)].into()),
                [id("hobi")].into(),
            )
        };
        let containing = Containing(boarding(), [2001, 2002].into());
        let unresolving = Unresolving(boarding(), [2001, 2002].into());
        for (wrapper, view) in [
            ("Containing", &containing as &dyn EnrollmentView),
            ("Unresolving", &unresolving),
        ] {
            assert!(view.board(&id("hobi")), "{wrapper}: in the set");
            assert!(
                !view.board(&id("jin")),
                "{wrapper}: enrolled, not in the set"
            );
            assert!(!view.board(&id("suga")), "{wrapper}: unknown");
        }
    }

    #[test]
    fn the_snapshot_view_lists_a_contained_person_and_a_contained_enrolled_agent() {
        let (_g, pdp) = crate::test_fixtures::shipped_composition_with(
            "",
            Some("schema_version: 1\nbindings:\n  adversary: [{uid: 4242}, {uid: 2001}]\n"),
        );
        let view = SnapshotEnrollment(Arc::new(pdp));
        assert_eq!(view.agent_uid(&id("hobi")), Some(2001));
        assert_eq!(view.contained_uids(), [2001, 4242].into());
    }
}
