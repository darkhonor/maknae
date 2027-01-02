//! The authorization composition root (ADR-0008 decision 1; #154, #148).
//!
//! T1 — this is where "a vendor cannot relax our baselines" stops being a hope
//! and becomes an invariant. Four non-removable floors are NAMED FIELDS, never
//! elements of an operand vector:
//!
//! - `baseline` — the discretionary (RBAC) floor, [`Baseline`]-bounded. The
//!   trait is SEALED in `maknae-authz-basic`, so nothing outside that crate can
//!   satisfy the bound, and a `Composition` cannot be constructed without one.
//!   The absent state is not expressible. (ADR-0008 wrote the field as the
//!   concrete `BasicAuthorizer`; the sealed trait carries the same property
//!   and is additionally constructible off-root — see the trait's doc.)
//! - `ceiling` — the mandatory (MAC) floor: the booted ceiling in the booted
//!   classification SYSTEM (ADR-0022). ADR-0020 §3: mandatory operands are
//!   ALWAYS composed, never silently absent.
//! - `sensitive` — the second mandatory (MAC) floor: `sensitive.yaml` (#617,
//!   ADR-0034). The field names it; each decision batch builds the operand from
//!   the same snapshot the baseline decides on, so a reload never pairs one
//!   snapshot's grants with another's list.
//! - `partition` — the third mandatory (MAC) floor: an agent's file verbs stay in
//!   the partition of the task it cites (#628). It holds no state, so the field
//!   itself decides.
//!
//! **No `extensions` vector yet.** ADR-0008's struct shows one; the property
//! it names — baseline as a named field — holds with or without it, and an
//! always-empty vector plus a constructor nothing calls is a tested thing that
//! decides nothing. It arrives with the first extension, together with the
//! composed-vocabulary check (ADR-0008 decision 5 / amendment item 5), which
//! that extension owns.
//!
//! **Order is load-bearing.** The baseline is folded FIRST: `combine` rule 4
//! keeps the first annotated absence, so baseline testimony outranks (#181).
//!
//! **`combine` is not modified** (ADR-0008 decision 3). This type folds
//! through the same free functions [`ConjunctionAuthorizer`] uses, so the
//! panic boundary, the sanitize-once name rule and the exactly-one
//! enumeration rule are defined in one place, the seam.
//!
//! [`ConjunctionAuthorizer`]: maknae_security::ConjunctionAuthorizer

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ceiling_authz::CeilingAuthorizer;
use crate::partition_authz::PartitionOperand;
use crate::sensitive_authz::{SensitiveAuthorizer, SensitiveOperand};
use maknae_authz_basic::catalog::{CatalogError, SubjectCatalog};
use maknae_authz_basic::snapshot::Snapshot;
use maknae_authz_basic::Baseline;
use maknae_proto::CatalogDigest;
use maknae_security::{
    compose_backend_name, compose_decide_cited, compose_decide_cited_all, compose_subjects,
    Authorizer, Decided, Request, SubjectBinding, Verdict,
};

/// The daemon's PDP: baseline ∧ ceiling ∧ sensitive ∧ partition, deny-overrides.
pub struct Composition<B: Baseline> {
    /// The non-removable discretionary floor. A named field, not a vector
    /// element: there is no way to build this type without one.
    baseline: B,
    /// The non-removable mandatory floor: the booted classification ceiling,
    /// evaluated on every request.
    ceiling: CeilingAuthorizer,
    /// The non-removable `sensitive.yaml` floor, decided over each batch's snapshot.
    sensitive: SensitiveOperand,
    /// The non-removable partition floor: an agent's file verbs stay in its task's partition.
    partition: PartitionOperand,
    /// The view and providers the request path serves; installed only in the live turn.
    live: Arc<crate::live::LiveConfig>,
    #[cfg(test)]
    pub(crate) panic_on_install: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) candidate_decisions: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(crate) candidate_threads: std::sync::Mutex<Vec<std::thread::ThreadId>>,
    #[cfg(test)]
    pub(crate) candidate_requests: std::sync::Mutex<Vec<Request>>,
}

impl<B: Baseline> Composition<B> {
    pub fn new(baseline: B, ceiling: CeilingAuthorizer) -> Self {
        Self {
            baseline,
            ceiling,
            sensitive: SensitiveOperand,
            partition: PartitionOperand,
            live: Arc::new(crate::live::LiveConfig::new(Default::default(), None)),
            #[cfg(test)]
            panic_on_install: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            candidate_decisions: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            candidate_threads: std::sync::Mutex::default(),
            #[cfg(test)]
            candidate_requests: std::sync::Mutex::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_us_baseline_ceiling(baseline: B) -> Self {
        const US: &maknae_config::BasicPolicy = &maknae_config::BasicPolicy;
        #[expect(clippy::disallowed_methods, reason = "a test fixture's composition")]
        let fixture = Self::new(
            baseline,
            CeilingAuthorizer::new(maknae_config::Ceiling::baseline_for(US), US),
        );
        fixture
    }

    /// The booted view and providers, set before the composition is shared.
    pub fn with_live(mut self, live: crate::live::LiveConfig) -> Self {
        self.live = Arc::new(live);
        self
    }

    /// What the request path serves: the one `LiveConfig` the live turn installs into.
    pub fn live(&self) -> &Arc<crate::live::LiveConfig> {
        &self.live
    }

    /// The baseline operand, for the reload's snapshot swap.
    pub fn baseline(&self) -> &B {
        &self.baseline
    }

    pub fn ceiling(&self) -> &CeilingAuthorizer {
        &self.ceiling
    }

    /// The installed snapshot's host `sensitive.yaml` list.
    pub fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
        Arc::clone(self.baseline.snapshot().sensitive())
    }

    /// `uid`'s tool catalog on the installed baseline snapshot.
    pub fn catalog_for(
        &self,
        uid: u32,
        principal_uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<SubjectCatalog>, CatalogError> {
        self.baseline.catalog_for(uid, principal_uid, forges)
    }

    #[cfg(any(test, feature = "hermetic-test-seam"))]
    pub fn install_live(&self, values: crate::live::LiveValues) -> Result<(), String> {
        self.install_live_within(
            values,
            Instant::now() + crate::blocking_guard::BLOCKING_OPERATION_TIMEOUT,
        )
    }

    /// Polls for the turn rather than queueing on it, and never takes it at or after
    /// `deadline`, so an install that timed out has changed nothing and cannot land later.
    #[cfg(any(test, feature = "hermetic-test-seam"))]
    pub(crate) fn install_live_within(
        &self,
        values: crate::live::LiveValues,
        deadline: Instant,
    ) -> Result<(), String> {
        let turn = self.take_turn_by(deadline).ok_or_else(|| {
            "in-flight decisions held the live turn past the install deadline; nothing was installed"
                .to_string()
        })?;
        self.install_in(&turn, values)
    }

    fn take_turn_by(&self, deadline: Instant) -> Option<maknae_authz_basic::LiveTurn<'_>> {
        loop {
            if Instant::now() >= deadline {
                return None;
            }
            match self.baseline.live_turn().try_take() {
                Some(turn) => return Some(turn),
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }

    fn install_in(
        &self,
        turn: &maknae_authz_basic::LiveTurn<'_>,
        values: crate::live::LiveValues,
    ) -> Result<(), String> {
        if !self.baseline.live_turn().holds(turn) {
            return Err("the live values are installed only in this composition's own turn".into());
        }
        #[cfg(test)]
        assert!(!self
            .panic_on_install
            .load(std::sync::atomic::Ordering::SeqCst));
        self.baseline.install_principal(turn, values.principal)?;
        self.live.install(turn, values.view, values.providers);
        Ok(())
    }

    /// Holds the turn as a decision in flight does.
    #[cfg(test)]
    pub(crate) fn hold_live_turn(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.baseline.live_turn().share()
    }

    /// Decides `reqs` on `candidate` with the installed principal, through every operand.
    /// Called only under the reload turn, which keeps that principal installed.
    pub(crate) fn decide_candidate_all(
        &self,
        candidate: &maknae_authz_basic::snapshot::Snapshot,
        reqs: &[Request],
    ) -> Vec<Decided> {
        #[cfg(test)]
        self.candidate_decisions
            .fetch_add(reqs.len(), std::sync::atomic::Ordering::SeqCst);
        #[cfg(test)]
        self.candidate_threads
            .lock()
            .unwrap()
            .extend(reqs.iter().map(|_| std::thread::current().id()));
        #[cfg(test)]
        self.candidate_requests
            .lock()
            .unwrap()
            .extend(reqs.iter().cloned());
        let base = maknae_authz_basic::Candidate::new(candidate, self.baseline.principal());
        #[expect(
            clippy::disallowed_methods,
            reason = "the per-batch sensitive operand over the candidate's host list"
        )]
        let sensitive = SensitiveAuthorizer::new(candidate.sensitive());
        compose_decide_cited_all(&self.operands_with(&base, &sensitive), reqs)
    }

    /// Baseline FIRST — see the module doc. Names and subjects only: a decision
    /// goes through [`Composition::operands_with`] over one snapshot.
    fn operands(&self) -> [&dyn Authorizer; 4] {
        [
            &self.baseline,
            &self.ceiling,
            &self.sensitive,
            &self.partition,
        ]
    }

    fn operands_with<'a>(
        &'a self,
        base: &'a dyn Authorizer,
        sensitive: &'a SensitiveAuthorizer<'a>,
    ) -> [&'a dyn Authorizer; 4] {
        [base, &self.ceiling, sensitive, &self.partition]
    }

    /// The snapshot, principal and providers installed together, read in one live turn.
    pub(crate) fn policy_read(&self) -> crate::desired::graphs::PolicyRead {
        let _turn = self.baseline.live_turn().share();
        crate::desired::graphs::PolicyRead {
            snapshot: self.baseline.snapshot(),
            principal_uid: self.baseline.principal().uid,
            providers: self.live.providers(),
        }
    }

    /// The live operands, all over the one snapshot installed when the batch starts.
    fn on_live<R>(
        &self,
        decide: impl FnOnce(&[&dyn Authorizer; 4], &Arc<maknae_config::SensitiveList>) -> R,
    ) -> R {
        self.on_live_pinned(|ops, host, _| decide(ops, host))
    }

    /// [`Composition::on_live`], also handing over that snapshot's tools catalog.
    fn on_live_pinned<R>(
        &self,
        decide: impl FnOnce(
            &[&dyn Authorizer; 4],
            &Arc<maknae_config::SensitiveList>,
            &maknae_config::ToolsCatalog,
        ) -> R,
    ) -> R {
        let _turn = self.baseline.live_turn().share();
        let snap = self.baseline.snapshot();
        let base = OnSnapshot {
            baseline: &self.baseline,
            snap: &snap,
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "the per-batch sensitive operand over the live snapshot's host list"
        )]
        let sensitive = SensitiveAuthorizer::new(snap.sensitive());
        decide(
            &self.operands_with(&base, &sensitive),
            snap.sensitive(),
            snap.tools(),
        )
    }
}

impl<B: Baseline> crate::workspace::DecidesPinned for Composition<B> {
    fn decide_all_pinned(
        &self,
        reqs: &[Request],
    ) -> (Vec<Decided>, Arc<maknae_config::SensitiveList>) {
        self.on_live(|ops, host| (compose_decide_cited_all(ops, reqs), Arc::clone(host)))
    }

    fn with_pinned<R>(&self, f: impl FnOnce(&dyn crate::workspace::PinnedPolicy) -> R) -> R {
        self.on_live_pinned(|ops, host, tools| f(&PinnedView { ops, host, tools }))
    }
}

/// The operands, host list and tools catalog of one live snapshot, captured once.
pub(crate) struct PinnedView<'a> {
    ops: &'a [&'a dyn Authorizer; 4],
    host: &'a Arc<maknae_config::SensitiveList>,
    tools: &'a maknae_config::ToolsCatalog,
}

impl crate::workspace::DecidesPinned for PinnedView<'_> {
    fn decide_all_pinned(
        &self,
        reqs: &[Request],
    ) -> (Vec<Decided>, Arc<maknae_config::SensitiveList>) {
        (
            compose_decide_cited_all(self.ops, reqs),
            Arc::clone(self.host),
        )
    }

    fn with_pinned<R>(&self, f: impl FnOnce(&dyn crate::workspace::PinnedPolicy) -> R) -> R {
        f(self)
    }
}

impl crate::workspace::PinnedPolicy for PinnedView<'_> {
    fn tools(&self) -> &maknae_config::ToolsCatalog {
        self.tools
    }

    fn decide(&self, req: &Request) -> Decided {
        compose_decide_cited(self.ops, req)
    }

    fn mount(
        &self,
        subject: &crate::workspace::SubjectFacts<'_>,
        root: &str,
        mode: crate::workspace::MountMode,
    ) -> crate::workspace::MountDecision {
        subject.mount(self, root, mode)
    }
}

/// The tool catalog the request path serves and stamps, on the installed snapshot.
pub trait CatalogNow {
    /// `NotAdmitted` for a uid that holds no role or is contained on the snapshot built from.
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<SubjectCatalog>, CatalogError>;

    /// `None` for a uid that holds no role or is contained, and for a catalog that cannot be built.
    fn catalog_stamp(&self, uid: u32, forges: &maknae_config::ForgeSet) -> Option<CatalogDigest>;

    /// An agent's forge credentials on the installed snapshot; empty for anything else.
    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef>;

    /// Runs `f` on one pinned policy snapshot, or on `None` when there is none to pin.
    fn with_pinned_tools(&self, f: &mut dyn FnMut(Option<&PinnedTools<'_>>)) {
        f(None)
    }
}

/// One pinned snapshot a configured tool call is decided on (#771).
pub struct PinnedTools<'a>(pub(crate) &'a dyn crate::workspace::PinnedPolicy);

impl<B: Baseline> CatalogNow for B {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<SubjectCatalog>, CatalogError> {
        self.admitted_catalog(uid, self.principal().uid, forges)
    }

    fn catalog_stamp(&self, uid: u32, forges: &maknae_config::ForgeSet) -> Option<CatalogDigest> {
        self.admitted_catalog(uid, self.principal().uid, forges)
            .ok()
            .map(|c| c.digest)
    }

    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Baseline::forge_credentials(self, agent_uid, self.principal().uid)
    }
}

impl<B: Baseline> CatalogNow for Composition<B> {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<SubjectCatalog>, CatalogError> {
        self.baseline.catalog_now(uid, forges)
    }

    fn catalog_stamp(&self, uid: u32, forges: &maknae_config::ForgeSet) -> Option<CatalogDigest> {
        self.baseline.catalog_stamp(uid, forges)
    }

    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        CatalogNow::forge_credentials(&self.baseline, agent_uid)
    }

    fn with_pinned_tools(&self, f: &mut dyn FnMut(Option<&PinnedTools<'_>>)) {
        crate::workspace::DecidesPinned::with_pinned(self, |pinned| f(Some(&PinnedTools(pinned))))
    }
}

impl<B: Baseline> crate::sensitive_authz::SensitiveNow for Composition<B> {
    fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
        Composition::sensitive_now(self)
    }
}

/// The baseline, deciding on a snapshot it was handed rather than the one installed now.
struct OnSnapshot<'a, B: Baseline> {
    baseline: &'a B,
    snap: &'a Snapshot,
}

impl<B: Baseline> Authorizer for OnSnapshot<'_, B> {
    fn decide(&self, req: &Request) -> Verdict {
        self.decide_cited(req).verdict
    }

    fn decide_reporting_role(&self, req: &Request) -> (Verdict, Option<&'static str>) {
        self.decide_cited(req).into()
    }

    fn decide_cited(&self, req: &Request) -> Decided {
        self.decide_cited_all(std::slice::from_ref(req))
            .swap_remove(0)
    }

    fn decide_cited_all(&self, reqs: &[Request]) -> Vec<Decided> {
        self.baseline.decide_cited_all_on(self.snap, reqs)
    }
}

/// The live turn, taken by a deadline and held on a blocking thread across an async
/// persist: no decision runs until [`HeldLiveTurn::install`] or a drop releases it.
pub(crate) struct HeldLiveTurn {
    values: std::sync::mpsc::SyncSender<crate::live::LiveValues>,
    installed: tokio::sync::oneshot::Receiver<Result<(), String>>,
}

impl HeldLiveTurn {
    /// `None` when decisions in flight held the turn past `deadline`.
    pub(crate) async fn take<B: Baseline>(
        pdp: Arc<Composition<B>>,
        board: Arc<crate::board::BoardStore>,
        deadline: Instant,
    ) -> Option<Self> {
        let (taken_tx, taken) = tokio::sync::oneshot::channel();
        let (values, values_rx) = std::sync::mpsc::sync_channel(1);
        let (installed_tx, installed) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let Some(turn) = pdp.take_turn_by(deadline) else {
                return;
            };
            if taken_tx.send(()).is_err() {
                return;
            }
            if let Ok(v) = values_rx.recv() {
                let view = crate::enrollment::SnapshotEnrollment(Arc::clone(&pdp));
                let installed = board.install_and_mark(|| pdp.install_in(&turn, v), &view);
                let _ = installed_tx.send(installed);
            }
        });
        taken.await.ok().map(|()| Self { values, installed })
    }

    pub(crate) async fn install(self, values: crate::live::LiveValues) -> Result<(), String> {
        let released = || "the live turn was released before the install".to_string();
        self.values.send(values).map_err(|_| released())?;
        self.installed.await.map_err(|_| released())?
    }
}

/// Build the daemon's PDP from the BOOTED configuration and the gate's baseline.
///
/// Extracted from `run.rs` (T3, mutation-excluded) into this T1 file because
/// this is the one line on which the whole of #148 rests: the CONFIGURED
/// ceiling, in the CONFIGURED system, must be what the operand evaluates.
/// Critical-review round 4 of the prototype replaced `boot.ceiling().clone()`
/// with the baseline in `run.rs` and every gate stayed green and all kernel
/// tests passed — nothing observed the difference. Here it is a mutation
/// target, and the test below proves a `CONFIDENTIAL` boot yields an operand
/// that refuses SECRET-marked content, and an `AUS` boot ranks by PSPF.
pub fn build_pdp<B: Baseline>(boot: &crate::boot::BootConfig, baseline: B) -> Composition<B> {
    #[expect(
        clippy::disallowed_methods,
        reason = "build_pdp is the composition's one builder"
    )]
    let pdp = Composition::new(
        baseline,
        CeilingAuthorizer::new(boot.ceiling().clone(), boot.policy()),
    );
    pdp
}

impl<B: Baseline> Authorizer for Composition<B> {
    fn decide(&self, req: &Request) -> Verdict {
        self.decide_reporting_role(req).0
    }

    fn decide_reporting_role(&self, req: &Request) -> (Verdict, Option<&'static str>) {
        self.decide_cited(req).into()
    }

    /// The one decision path (#275). Folds through the seam's
    /// `compose_decide_cited`, so `combine` and the panic boundary stay defined
    /// in one place and a future extensions operand is picked up by
    /// `operands()` automatically. `decide` and `decide_reporting_role` are its
    /// projections, so every existing composition test covers what production
    /// runs.
    fn decide_cited(&self, req: &Request) -> Decided {
        self.on_live(|ops, _| compose_decide_cited(ops, req))
    }

    fn decide_cited_all(&self, reqs: &[Request]) -> Vec<Decided> {
        self.on_live(|ops, _| compose_decide_cited_all(ops, reqs))
    }

    fn subjects(&self) -> Option<Vec<SubjectBinding>> {
        compose_subjects(&self.operands())
    }

    fn backend_name(&self) -> String {
        compose_backend_name(&self.operands())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_fixtures::{fixture, permitted_read_marked, secret, READ_POLICY};
    use maknae_authz_basic::HermeticAuthorizer;
    use maknae_config::{BasicPolicy, Ceiling, ClassificationPolicy, Principal};
    use maknae_security::{Action, AttrValue, Attributes, Context, Resource, Subject};

    /// A policy that grants `admin.status` to the admin role.
    fn status_policy() -> String {
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.status\"]\n".to_string()
    }

    const ADMIN_ROOT: &str = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";

    const US: &BasicPolicy = &BasicPolicy;

    fn ceiling(c: Ceiling) -> CeilingAuthorizer {
        CeilingAuthorizer::new(c, US)
    }

    fn request(action: &str) -> Request {
        let mut subject = Attributes::new();
        // uid 0: the fixture binds `root` to admin, exactly as enforce_loop's
        // status test drives as peer_uid 0. A CLAIMED attribute here -- this is
        // a unit test of the fold, not of the daemon door that stamps uids.
        subject.insert("uid", AttrValue::Int(0));
        subject.insert(
            maknae_security::SUBJECT_CHANNEL,
            AttrValue::Str(maknae_security::CHANNEL_CLIENT.into()),
        );
        let mut context = Attributes::new();
        context.insert(
            maknae_security::CONTEXT_DAC_LANE,
            AttrValue::Str(maknae_security::Lane::Local.as_str().to_string()),
        );
        Request {
            subject: Subject(subject),
            resource: Resource(Attributes::new()),
            action: Action(action.into()),
            context: Context(context),
        }
    }

    #[test]
    fn the_stamp_is_the_installed_catalogs_digest_and_none_without_a_live_role() {
        let (_g, basic) = fixture(
            "stamp",
            "schema_version: 1\n",
            Some("schema_version: 1\nbindings:\n  user: [\"root\"]\n  adversary: [\"daemon\"]\n"),
        );
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let forges = maknae_config::ForgeSet::empty();
        let principal = c.baseline().principal().uid;
        let daemon = nix::unistd::User::from_name("daemon")
            .unwrap()
            .expect("the host has a daemon account")
            .uid
            .as_raw();
        let root = c.catalog_for(0, principal, &forges).unwrap();
        assert_eq!(c.catalog_stamp(0, &forges), Some(root.digest));
        assert!(c.baseline().snapshot().contained(daemon, principal));
        assert!(c.catalog_for(daemon, principal, &forges).is_ok());
        assert_eq!(c.catalog_stamp(daemon, &forges), None);
        assert!(c.catalog_for(4242, principal, &forges).is_ok());
        assert_eq!(c.catalog_stamp(4242, &forges), None);
    }

    #[test]
    fn the_composed_name_lists_the_four_operands_in_order() {
        let (_g, basic) = fixture("name", &status_policy(), Some(ADMIN_ROOT));
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        assert_eq!(
            c.backend_name(),
            "maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition"
        );
        // And through the kernel's choke point, sanitized once.
        assert_eq!(
            maknae_security::guarded_backend_name(&c),
            "maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition"
        );
    }

    #[test]
    fn a_control_plane_grant_survives_an_above_baseline_ceiling() {
        // Diagnosability: admin.status still answers under SECRET.
        let (_g, basic) = fixture("status-secret", &status_policy(), Some(ADMIN_ROOT));
        let c = Composition::new(basic, ceiling(secret()));
        let v = c.decide(&request("admin.status"));
        assert!(
            matches!(v, Verdict::Permit { .. }),
            "the ceiling must abstain on control plane; got {v:?}"
        );
    }

    /// A read the baseline PERMITS: a real `Read(~/**)` grant, a path under the
    /// requester's home, prepared as a local read attempt.
    fn permitted_read(home: &std::path::Path) -> Request {
        permitted_read_marked(home, None)
    }

    #[test]
    fn the_snapshot_operand_answers_alike_on_every_entry_point() {
        use maknae_authz_basic::Baseline;
        let (g, basic) = fixture("on-snapshot", READ_POLICY, None);
        let snap = basic.snapshot();
        let on = OnSnapshot {
            baseline: &basic,
            snap: &snap,
        };
        for (req, permits) in [
            (permitted_read(&g.0), true),
            (request("admin.status"), false),
        ] {
            let cited = on.decide_cited(&req);
            assert_eq!(matches!(cited.verdict, Verdict::Permit { .. }), permits);
            assert_eq!(
                format!("{:?}", on.decide(&req)),
                format!("{:?}", cited.verdict)
            );
            let (verdict, role) = on.decide_reporting_role(&req);
            assert_eq!(format!("{verdict:?}"), format!("{:?}", cited.verdict));
            assert_eq!(role, cited.role);
        }
    }

    #[test]
    fn a_mandatory_deny_is_not_waivable_by_a_baseline_permit() {
        // ADR-0020 decision 4, asserted rather than assumed: the baseline
        // GRANTS this read (proved alone first), the content is marked ABOVE
        // the declared ceiling, and the ceiling's Deny wins the fold. No role,
        // no grant, lifts a mandatory refusal.
        let (g, basic) = fixture("mac-wins", READ_POLICY, None);
        let req = permitted_read_marked(&g.0, Some("TOP SECRET"));
        assert!(
            matches!(basic.decide(&req), Verdict::Permit { .. }),
            "premise: the baseline alone must PERMIT this read, got {:?}",
            basic.decide(&req)
        );
        let c = Composition::new(basic, ceiling(secret()));
        match c.decide(&req) {
            Verdict::Deny { reason } => assert_eq!(
                reason,
                "ceiling: content marked TOP SECRET exceeds the declared ceiling SECRET"
            ),
            other => panic!("expected the ceiling's Deny over a baseline Permit, got {other:?}"),
        }
    }

    #[test]
    fn the_composition_cites_the_baselines_rule_only_when_its_verdict_stands() {
        use maknae_authz_basic::Baseline;
        let (g, basic) = fixture("cite", READ_POLICY, None);
        let held = basic.snapshot();
        let c = Composition::new(basic, ceiling(secret()));
        assert!(std::sync::Arc::ptr_eq(&c.baseline().snapshot(), &held));
        let flows = c.decide_cited(&permitted_read(&g.0));
        assert!(matches!(flows.verdict, Verdict::Permit { .. }), "{flows:?}");
        let rule = flows.rule.clone().expect("the baseline's allow rule");
        assert!(rule.section.ends_with("authz.yaml#permissions"), "{rule:?}");
        assert_eq!(
            c.decide_reporting_role(&permitted_read(&g.0)),
            (flows.verdict.clone(), flows.role)
        );
        assert_eq!(c.decide(&permitted_read(&g.0)), flows.verdict);
        let refused = c.decide_cited(&permitted_read_marked(&g.0, Some("TOP SECRET")));
        assert!(matches!(refused.verdict, Verdict::Deny { .. }));
        assert_eq!(
            refused.rule, None,
            "a ceiling Deny never cites the baseline's allow"
        );
        let batch = [
            permitted_read(&g.0),
            permitted_read_marked(&g.0, Some("TOP SECRET")),
        ];
        assert_eq!(c.decide_cited_all(&batch), vec![flows, refused]);
    }

    /// An install that lands between two of a batch's baseline evaluations
    /// does not reach the rest of the batch, through the production fold.
    #[test]
    fn the_composed_batch_decides_from_one_snapshot() {
        use maknae_authz_basic::{Baseline, EvaluationGate};
        let (g, mut basic) = fixture("batch", READ_POLICY, None);
        let gate = std::sync::Arc::new(EvaluationGate {
            arrived: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        basic.park_evaluations(gate.clone());
        std::fs::write(
            g.0.join("authz.yaml"),
            READ_POLICY.replace("deny: []", "deny:\n    - \"Read(~/**)\""),
        )
        .unwrap();
        let next = basic.compile_from_file().unwrap();
        let c = std::sync::Arc::new(Composition::new(basic, ceiling(secret())));
        let arrives = || {
            let (tx, rx) = std::sync::mpsc::channel();
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.arrived.wait();
                let _ = tx.send(());
            });
            rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok()
        };
        let releases = || {
            let (tx, rx) = std::sync::mpsc::channel();
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.release.wait();
                let _ = tx.send(());
            });
            assert!(
                rx.recv_timeout(std::time::Duration::from_secs(30)).is_ok(),
                "the evaluation never reached its release"
            );
        };
        let batch = {
            let (c, home) = (c.clone(), g.0.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ =
                    tx.send(c.decide_cited_all(&[permitted_read(&home), permitted_read(&home)]));
            });
            rx
        };
        assert!(arrives(), "the batch never reached evaluation");
        c.baseline().install(next.clone());
        releases();
        assert!(arrives(), "the batch stopped after one evaluation");
        releases();
        let all = batch
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the batch never finished");
        assert_eq!(all.len(), 2);
        for d in all {
            assert!(matches!(d.verdict, Verdict::Permit { .. }), "{d:?}");
        }
        assert!(std::sync::Arc::ptr_eq(&c.baseline().snapshot(), &next));
        let probe = {
            let (c, home) = (c.clone(), g.0.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(c.decide(&permitted_read(&home)));
            });
            rx
        };
        assert!(arrives(), "the probe never reached evaluation");
        releases();
        let probed = probe
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the probe never finished");
        assert!(matches!(probed, Verdict::Deny { .. }), "{probed:?}");
    }

    const FOUR: [&str; 4] = [
        "maknae-authz-basic",
        "maknae-ceiling",
        "maknae-sensitive",
        "maknae-partition",
    ];

    #[test]
    fn the_composition_names_four_operands() {
        let (_g, basic) = fixture("named-four", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let names: Vec<_> = c.operands().iter().map(|o| o.backend_name()).collect();
        assert_eq!(names, FOUR);
        let snap = c.baseline().snapshot();
        let sensitive = SensitiveAuthorizer::new(snap.sensitive());
        let deciding: Vec<_> = c
            .operands_with(c.baseline(), &sensitive)
            .iter()
            .map(|o| o.backend_name())
            .collect();
        assert_eq!(deciding, FOUR);
    }

    const HOBI_HOME: &str = "/home/hobi-svc";
    use crate::test_fixtures::AGENTS;

    fn agents_composition(
        tag: &str,
        policy: &str,
    ) -> (
        crate::test_fixtures::DirGuard,
        Composition<HermeticAuthorizer>,
    ) {
        let (g, basic) = fixture(tag, policy, None);
        basic.set_hosts(crate::test_fixtures::BTS_HOSTS);
        for (id, uid, agent_policy) in AGENTS {
            crate::test_fixtures::write_agent(&g.0, id, &format!("{id}-svc"), *uid, "user");
            if let Some(agent_policy) = agent_policy {
                crate::test_fixtures::write_agent_policy(&g.0, id, agent_policy);
            }
        }
        basic.install(basic.compile_from_file().unwrap());
        (
            g,
            Composition::new(basic, ceiling(Ceiling::baseline_for(US))),
        )
    }

    fn hobi_composition(
        tag: &str,
    ) -> (
        crate::test_fixtures::DirGuard,
        Composition<HermeticAuthorizer>,
    ) {
        agents_composition(tag, READ_POLICY)
    }

    fn agent_asks(
        agent: (&str, u32),
        home: &str,
        action: &str,
        op: &str,
        path: &str,
        root: Option<&str>,
    ) -> Request {
        let mut r = request(action);
        let s = |v: &str| AttrValue::Str(v.into());
        r.subject
            .0
            .insert("uid", AttrValue::Int(i64::from(agent.1)));
        r.subject.0.insert(
            maknae_security::SUBJECT_CHANNEL,
            s(maknae_security::CHANNEL_AGENT),
        );
        r.subject
            .0
            .insert(maknae_security::SUBJECT_AGENT, s(agent.0));
        r.subject.0.insert(maknae_security::SUBJECT_HOME, s(home));
        if let Some(root) = root {
            r.subject
                .0
                .insert(maknae_security::SUBJECT_ROOT_TASKER, s(root));
        }
        r.resource.0.insert("path", s(path));
        r.context
            .0
            .insert(maknae_security::CONTEXT_FS_OPERATION, s(op));
        r
    }

    fn hobi_asks(action: &str, op: &str, path: &str, root: Option<&str>) -> Request {
        agent_asks(("hobi", 2001), HOBI_HOME, action, op, path, root)
    }

    #[test]
    fn another_taskers_partition_is_denied_to_an_agent_holding_only_the_right() {
        let (_g, c) = hobi_composition("partition-right-only");
        let jin = |path: &str| {
            agent_asks(
                ("jin", 2002),
                "/home/jin-svc",
                "fs.write",
                "write-create",
                path,
                Some("users/1"),
            )
        };
        let other = c.decide_cited(&jin("/home/jin-svc/tasks/users/2/x"));
        assert!(
            matches!(other.verdict, Verdict::Deny { ref reason } if reason.starts_with("partition: ")),
            "{other:?}"
        );
        let own = c.decide_cited(&jin("/home/jin-svc/tasks/users/1/x"));
        assert!(matches!(own.verdict, Verdict::Permit { .. }), "{own:?}");
        assert_eq!(
            own.rule.map(|c| c.key),
            Some("rule:agents.jin.tasks-right:allow:2".to_owned())
        );
    }

    #[test]
    fn another_taskers_partition_is_denied_whatever_the_role_grants() {
        let (_g, c) = hobi_composition("partition-wins");
        let mine = Some("users/1000");
        for (action, op) in [("fs.read", "read"), ("fs.write", "write-create")] {
            let own = c.decide_cited(&hobi_asks(
                action,
                op,
                "/home/hobi-svc/tasks/users/1000/sentinel-628",
                mine,
            ));
            assert!(
                matches!(own.verdict, Verdict::Permit { .. }),
                "the role grants the agent its whole home: {own:?}"
            );
            for (path, root) in [
                ("/home/hobi-svc/tasks/users/1001/sentinel-628", mine),
                ("/home/hobi-svc/tasks/agents/jin/sentinel-628", mine),
                ("/home/hobi-svc/tasks/users/1000/sentinel-628", None),
            ] {
                let refused = c.decide_cited(&hobi_asks(action, op, path, root));
                assert!(
                    matches!(refused.verdict, Verdict::Deny { ref reason } if reason.starts_with("partition: ")),
                    "{action} {path}: {refused:?}"
                );
                assert_eq!(refused.rule, None, "a partition Deny never cites the allow");
            }
        }
    }

    fn protecting(g: &crate::test_fixtures::DirGuard, basic: &HermeticAuthorizer, entry: &str) {
        crate::test_fixtures::write_sensitive(
            &g.0,
            &format!("schema_version: 1\nsensitive:\n  - \"{entry}\"\n"),
        );
        basic.install(basic.compile_from_file().unwrap());
    }

    #[test]
    fn a_host_entry_is_not_waivable_by_a_baseline_permit() {
        let (g, basic) = fixture("sensitive-wins", READ_POLICY, None);
        let req = permitted_read(&g.0);
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        assert!(matches!(c.decide(&req), Verdict::Permit { .. }), "premise");
        protecting(&g, c.baseline(), "~/notes.txt");
        assert!(
            matches!(c.baseline().decide(&req), Verdict::Permit { .. }),
            "premise: the baseline alone still permits"
        );
        let refused = c.decide_cited(&req);
        assert_eq!(
            refused.verdict,
            Verdict::Deny {
                reason: "sensitive: host ~/notes.txt".into()
            }
        );
        assert_eq!(refused.rule, None, "a sensitive Deny never cites the allow");
        assert_eq!(
            c.decide_cited_all(std::slice::from_ref(&req)),
            vec![refused.clone()]
        );
        assert_eq!(c.decide_reporting_role(&req).0, refused.verdict);
    }

    fn shipped_effective_decisions() -> String {
        let (_g, c) = crate::test_fixtures::shipped_composition();
        let principal = i64::from(nix::unistd::geteuid().as_raw());
        let mut out = String::from(
            "# The shipped authz.yaml and sensitive.yaml, decided through the Composition.\n",
        );
        type Case<'a> = (&'a str, Option<&'a str>, &'a [&'a str], &'a [&'a str]);
        let cases: &[Case] = &[
            ("liveness.ping", None, &[""], &[]),
            ("session.new", None, &[""], &[]),
            ("tool.catalog", None, &[""], &[]),
            ("fs.read", Some("read"), FS_TARGETS, TASKS_AND_PARENTS),
            (
                "fs.write",
                Some("write-existing"),
                FS_TARGETS,
                TASKS_TARGETS,
            ),
            ("fs.write", Some("write-create"), FS_TARGETS, TASKS_TARGETS),
            ("fs.delete", Some("delete-entry"), FS_TARGETS, TASKS_TARGETS),
            (
                "fs.delete",
                Some("delete-tree"),
                &[
                    "/home/operator",
                    "/home/operator/projects",
                    "/home/operator/.ssh",
                ],
                &[],
            ),
            ("fs.mkdir", Some("mkdir"), FS_TARGETS, TASKS_TARGETS),
            ("fs.list", Some("read"), &[], TASKS_AND_PARENTS),
            ("fs.stat", Some("read"), &[], TASKS_TARGETS),
        ];
        let mut subjects: Vec<(String, i64, Option<&str>)> = vec![
            ("principal".into(), principal, None),
            ("unbound".into(), 4242, None),
        ];
        subjects.extend(
            AGENTS
                .iter()
                .map(|(id, uid, _)| (format!("agent {id}"), i64::from(*uid), Some(*id))),
        );
        for (who, uid, agent) in &subjects {
            for (term, op, targets, agent_targets) in cases {
                let tasks: &[&str] = if agent.is_some() { agent_targets } else { &[] };
                let targets = targets.iter().chain(tasks);
                for path in targets {
                    let tasked = path.contains("/tasks");
                    let roots: &[Option<&str>] = if agent.is_some() && tasked {
                        &[Some("users/1"), None]
                    } else {
                        &[None]
                    };
                    for root in roots {
                        let mut r = request(term);
                        r.subject.0.insert("uid", AttrValue::Int(*uid));
                        if let Some(agent) = agent {
                            r.subject.0.insert(
                                maknae_security::SUBJECT_CHANNEL,
                                AttrValue::Str(maknae_security::CHANNEL_AGENT.into()),
                            );
                            r.subject.0.insert(
                                maknae_security::SUBJECT_AGENT,
                                AttrValue::Str((*agent).into()),
                            );
                        }
                        if let Some(root) = root {
                            r.subject.0.insert(
                                maknae_security::SUBJECT_ROOT_TASKER,
                                AttrValue::Str((*root).into()),
                            );
                        }
                        r.subject.0.insert(
                            maknae_security::SUBJECT_HOME,
                            AttrValue::Str("/home/operator".into()),
                        );
                        if !path.is_empty() {
                            r.resource.0.insert("path", AttrValue::Str((*path).into()));
                        }
                        if let Some(o) = op {
                            r.context.0.insert(
                                maknae_security::CONTEXT_FS_OPERATION,
                                AttrValue::Str((*o).into()),
                            );
                        }
                        let twin = matches!(*term, "fs.write" | "fs.mkdir" | "fs.delete")
                            .then(|| crate::mutation::read_of(&r));
                        for (half, r) in [("", Some(r)), (" read-twin", twin)] {
                            let Some(r) = r else { continue };
                            let op = match r.context.0.get(maknae_security::CONTEXT_FS_OPERATION) {
                                Some(AttrValue::Str(o)) => Some(o.as_str()),
                                _ => None,
                            };
                            let d = c.decide_cited(&r);
                            let rule = d.rule.map(|c| {
                                let section =
                                    c.section.rsplit('#').next().unwrap_or_default().to_owned();
                                format!("{} in #{section}", c.key)
                            });
                            let root = root.map_or(String::new(), |r| format!(" root={r}"));
                            out.push_str(&format!(
                                "{who}{root} {term}{half} {op:?} {path:?} -> {:?} {:?} {rule:?}\n",
                                d.verdict, d.role
                            ));
                        }
                    }
                }
            }
        }
        out.push_str(&tool_invoke_decisions());
        out.push_str(&workspace_mount_decisions());
        out.push_str(&tool_launch_decisions());
        out.push_str(&board_decisions());
        out
    }

    fn board_verbs() -> [maknae_proto::Verb; 2] {
        [
            maknae_proto::Verb::BoardPost {
                post: maknae_proto::PostDraft {
                    kind: maknae_proto::PostKind::Note,
                    to: maknae_proto::Addressee::Board,
                    in_reply_to: None,
                    body: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(
                        "sentinel-695-body".into(),
                    )),
                    attachments: vec![],
                },
            },
            maknae_proto::Verb::BoardRead { seen_through: None },
        ]
    }

    fn board_task() -> crate::handler::TaskStamp {
        crate::handler::TaskStamp {
            id: maknae_proto::TaskId([0x95; 16]),
            tasker: "uid:1000".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        }
    }

    fn manage_verbs() -> [maknae_proto::Verb; 4] {
        use maknae_proto::{BoardOp, BoardReport, BoardSettings, Verb};
        [
            Verb::BoardManage {
                op: BoardOp::Settings { set: None },
            },
            Verb::BoardManage {
                op: BoardOp::Settings {
                    set: Some(BoardSettings {
                        enabled: true,
                        report: BoardReport::Every,
                    }),
                },
            },
            Verb::BoardManage { op: BoardOp::Clear },
            Verb::BoardManage {
                op: BoardOp::Seen { through: 7 },
            },
        ]
    }

    fn board_decisions() -> String {
        use crate::handler::{build_authz_request, Stamp};
        let (_g, shipped) = crate::test_fixtures::shipped_composition();
        let (_h, guests) = crate::test_fixtures::shipped_composition_with(
            "",
            Some("schema_version: 1\nbindings:\n  guest: [\"daemon\"]\n"),
        );
        let (_u, users) = crate::test_fixtures::shipped_composition_with(
            "",
            Some("schema_version: 1\nbindings:\n  user: [\"nobody\"]\n"),
        );
        let user = nix::unistd::User::from_name("nobody")
            .unwrap()
            .expect("the nobody account exists on every supported host")
            .uid
            .as_raw();
        let principal = nix::unistd::geteuid().as_raw();
        let guest = nix::unistd::User::from_name("daemon")
            .unwrap()
            .expect("the daemon system account exists on every supported host")
            .uid
            .as_raw();
        let task = board_task();
        let ids: Vec<maknae_config::AgentId> = AGENTS
            .iter()
            .map(|(id, _, _)| maknae_config::AgentId::parse(id).unwrap())
            .collect();
        type Row<'a> = (String, u32, Stamp<'a>, Option<&'a str>);
        let mut rows: Vec<Row> = vec![
            ("principal".into(), principal, Stamp::Client, None),
            ("unbound".into(), 4242, Stamp::Client, None),
            ("guest".into(), guest, Stamp::Client, None),
        ];
        for (agent, (id, uid, _)) in ids.iter().zip(AGENTS) {
            let tasked = Stamp::Agent {
                agent,
                task: Some(&task),
            };
            rows.push((format!("agent {id} tasked"), *uid, tasked, None));
            rows.push((
                format!("agent {id} tasked"),
                *uid,
                tasked,
                Some("users/1002"),
            ));
            rows.push((
                format!("agent {id}"),
                *uid,
                Stamp::Agent { agent, task: None },
                None,
            ));
        }
        let mut out = String::from(
            "# board.post and board.read through the Composition, stamped by build_authz_request: the partition operand confines an agent to its task's root board and abstains for people.\n",
        );
        for (who, uid, stamp, overwrite) in &rows {
            let c = if who == "guest" { &guests } else { &shipped };
            for verb in &board_verbs() {
                let mut r = build_authz_request(
                    verb,
                    *uid,
                    None,
                    maknae_security::Lane::Local,
                    None,
                    None,
                    stamp,
                );
                if let Some(board) = overwrite {
                    r.resource.0.insert(
                        maknae_security::RESOURCE_BOARD,
                        AttrValue::Str((*board).into()),
                    );
                }
                let d = c.decide_cited(&r);
                let rule = d.rule.map(|c| {
                    let section = c.section.rsplit('#').next().unwrap_or_default().to_owned();
                    format!("{} in #{section}", c.key)
                });
                let board = r.resource.0.get(maknae_security::RESOURCE_BOARD);
                out.push_str(&format!(
                    "{who} {} board={board:?} -> {:?} {:?} {rule:?} => {:?}\n",
                    r.action.0,
                    d.verdict,
                    d.role,
                    maknae_security::finalize(d.verdict.clone())
                ));
            }
        }
        out.push_str(
            "# board.manage through the Composition: a person's own board (users/<uid>, shown as own), decided by the role's grant; denied to every agent; the partition operand abstains.\n",
        );
        rows.insert(3, ("user".into(), user, Stamp::Client, None));
        for (who, uid, stamp, overwrite) in &rows {
            let c = match who.as_str() {
                "guest" => &guests,
                "user" => &users,
                _ => &shipped,
            };
            for verb in &manage_verbs() {
                let mut r = build_authz_request(
                    verb,
                    *uid,
                    None,
                    maknae_security::Lane::Local,
                    None,
                    None,
                    stamp,
                );
                if let Some(board) = overwrite {
                    r.resource.0.insert(
                        maknae_security::RESOURCE_BOARD,
                        AttrValue::Str((*board).into()),
                    );
                }
                let d = c.decide_cited(&r);
                let rule = d.rule.map(|c| {
                    let section = c.section.rsplit('#').next().unwrap_or_default().to_owned();
                    format!("{} in #{section}", c.key)
                });
                let board = match r.resource.0.get(maknae_security::RESOURCE_BOARD) {
                    Some(AttrValue::Str(b)) if *b == format!("users/{uid}") => "own".to_owned(),
                    other => format!("{other:?}"),
                };
                let op = r.context.0.str(maknae_security::CONTEXT_BOARD_OP);
                out.push_str(&format!(
                    "{who} {} {op:?} board={board} -> {:?} {:?} {rule:?} => {:?}\n",
                    r.action.0,
                    d.verdict,
                    d.role,
                    maknae_security::finalize(d.verdict.clone())
                ));
            }
        }
        out.push_str(
            "# a person's board listing through the Composition: board.read on the client channel, the caller's own board (shown as own); the partition operand abstains.\n",
        );
        for (who, uid, stamp, _) in rows.iter().filter(|r| matches!(r.2, Stamp::Client)) {
            let c = match who.as_str() {
                "guest" => &guests,
                "user" => &users,
                _ => &shipped,
            };
            let verb = maknae_proto::Verb::BoardList {
                before: None,
                new: false,
            };
            let r = build_authz_request(
                &verb,
                *uid,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                stamp,
            );
            let d = c.decide_cited(&r);
            let rule = d.rule.map(|c| {
                let section = c.section.rsplit('#').next().unwrap_or_default().to_owned();
                format!("{} in #{section}", c.key)
            });
            let board = match r.resource.0.get(maknae_security::RESOURCE_BOARD) {
                Some(AttrValue::Str(b)) if *b == format!("users/{uid}") => "own".to_owned(),
                other => format!("{other:?}"),
            };
            let op = r.context.0.str(maknae_security::CONTEXT_BOARD_OP);
            out.push_str(&format!(
                "{who} {} {op:?} board={board} -> {:?} {:?} {rule:?} => {:?}\n",
                r.action.0,
                d.verdict,
                d.role,
                maknae_security::finalize(d.verdict.clone())
            ));
        }
        out
    }

    const TOOL_SITE_POLICY: &str = concat!(
        "schema_version: 1\n",
        "permissions:\n",
        "  allow: [\"Tool(github-read gh:pr.view)\", \"Tool(rust-build cargo build *)\"]\n",
        "  deny: [\"Tool(rust-build cargo build --release *)\"]\n",
        "subjects:\n",
        "  operator:\n",
        "    permissions:\n",
        "      allow: [\"Tool(github-read git fetch *)\"]\n",
        "roles:\n",
        "  admin:\n",
        "    allow: [\"session.new\"]\n",
        "  user:\n",
        "    allow: [\"session.new\"]\n",
    );

    const TOOL_AGENT_POLICY: &str = concat!(
        "schema_version: 1\n",
        "permissions:\n",
        "  allow: [\"Tool(rust-build cargo check *)\"]\n",
    );

    fn tool_invoke_decisions() -> String {
        use crate::handler::{Stamp, TaskStamp};
        use crate::test_fixtures::build_tool_request;
        use maknae_authz_basic::Baseline;
        let (g, basic) =
            crate::test_fixtures::fixture("tool-invoke-golden", TOOL_SITE_POLICY, None);
        crate::test_fixtures::write_sensitive(
            &g.0,
            include_str!("../../../packaging/common/sensitive.yaml"),
        );
        crate::test_fixtures::write_tools(
            &g.0,
            include_str!("../../../packaging/common/tools-homelab.yaml"),
        );
        crate::test_fixtures::write_shipped_gh_grammar(&g.0);
        basic.set_hosts(crate::test_fixtures::BTS_HOSTS);
        for (id, uid, policy) in [("hobi", 2001, Some(TOOL_AGENT_POLICY)), ("jin", 2002, None)] {
            crate::test_fixtures::write_agent(&g.0, id, &format!("{id}-svc"), uid, "user");
            if let Some(policy) = policy {
                crate::test_fixtures::write_agent_policy(&g.0, id, policy);
            }
        }
        basic.install(basic.compile_from_file().unwrap());
        let c = Composition::with_us_baseline_ceiling(basic);

        let principal = nix::unistd::geteuid().as_raw();
        let task = TaskStamp {
            id: maknae_proto::TaskId([0x74; 16]),
            tasker: "uid:1000".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        };
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let jin = maknae_config::AgentId::parse("jin").unwrap();
        let calls: &[(&str, &str, &[&str])] = &[
            ("github-read", "gh", &["pr", "view", "1"]),
            ("github-read", "git", &["fetch", "origin"]),
            ("github-read", "gh", &["pr", "diff", "1"]),
            ("rust-build", "cargo", &["build", "--release"]),
            ("rust-build", "cargo", &["build", "--config=x"]),
            ("rust-build", "cargo", &["check"]),
            ("rust-fetch", "cargo", &["fetch", "--locked"]),
            ("sentinel-674-absent", "cargo", &["build"]),
        ];
        let subjects: [(&str, u32, Stamp, bool); 6] = [
            ("principal", principal, Stamp::Client, false),
            (
                "agent hobi",
                2001,
                Stamp::Agent {
                    agent: &hobi,
                    task: None,
                },
                false,
            ),
            (
                "agent hobi",
                2001,
                Stamp::Agent {
                    agent: &hobi,
                    task: Some(&task),
                },
                true,
            ),
            (
                "agent jin",
                2002,
                Stamp::Agent {
                    agent: &jin,
                    task: None,
                },
                false,
            ),
            (
                "agent jin",
                2002,
                Stamp::Agent {
                    agent: &jin,
                    task: Some(&task),
                },
                true,
            ),
            ("unbound", 4242, Stamp::Client, false),
        ];
        let mut out = String::from(
            "# tool.invoke through the Composition, against tools-homelab.yaml: the tools.yaml ceiling decides first for every subject with a role, a subject with no role abstains, a Tool(...) deny is decided before the role step, and the role step has no rule for tool.invoke, so every row finalizes to Deny.\n",
        );
        for (who, uid, stamp, tasked) in &subjects {
            let tasked = if *tasked { " tasked" } else { "" };
            for (entry, program, argv) in calls {
                let call = maknae_config::ToolCall {
                    entry: (*entry).into(),
                    program: (*program).into(),
                    argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                    bound: Vec::new(),
                    shape: None,
                };
                let r = build_tool_request(
                    stamp,
                    *uid,
                    Some(std::path::Path::new("/home/operator")),
                    maknae_security::Lane::Local,
                    None,
                    &call,
                    None,
                );
                let d = c.decide_cited(&r);
                let rule = d.rule.map(|c| {
                    let section = c.section.rsplit('#').next().unwrap_or_default().to_owned();
                    format!("{} in #{section}", c.key)
                });
                out.push_str(&format!(
                    "{who}{tasked} tool.invoke {entry} {program} {argv:?} -> {:?} {:?} {rule:?} => {:?}\n",
                    d.verdict,
                    d.role,
                    maknae_security::finalize(d.verdict.clone())
                ));
            }
        }
        out
    }

    fn tool_launch_decisions() -> String {
        use crate::handler::{Stamp, TaskStamp};
        use crate::tool_call::{
            decide_tool_call, CallInput, ToolCallDecision, ToolCallRequest, Work,
        };
        use crate::workspace::SubjectFacts;
        use maknae_proto::{Binding, GitBinding};
        let (_g, c) = crate::test_fixtures::homelab_launch_composition("tool-launch-golden");
        let git = |change: Option<u64>| {
            vec![Binding::Git(GitBinding {
                server: "github.com".into(),
                base: "octo/repo".into(),
                head: None,
                change,
            })]
        };
        let of = crate::test_fixtures::cited_task_of;
        let hobi_task = of("hobi", 2001, git(Some(42)));
        let jin_task = of("jin", 2002, git(Some(42)));
        let changeless = of("hobi", 2001, git(None));
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let jin = maknae_config::AgentId::parse("jin").unwrap();
        let hobi_stamp = TaskStamp::of(&hobi_task);
        let jin_stamp = TaskStamp::of(&jin_task);
        let changeless_stamp = TaskStamp::of(&changeless);
        struct Who<'a> {
            label: &'a str,
            uid: u32,
            home: &'a str,
            stamp: Stamp<'a>,
        }
        let principal = Who {
            label: "principal",
            uid: nix::unistd::geteuid().as_raw(),
            home: "/home/operator",
            stamp: Stamp::Client,
        };
        let agent_hobi = |task| Who {
            label: "agent hobi tasked",
            uid: 2001,
            home: "/var/lib/maknae-agents/hobi",
            stamp: Stamp::Agent {
                agent: &hobi,
                task: Some(task),
            },
        };
        let agent_jin = Who {
            label: "agent jin tasked",
            uid: 2002,
            home: "/var/lib/maknae-agents/jin",
            stamp: Stamp::Agent {
                agent: &jin,
                task: Some(&jin_stamp),
            },
        };
        let shape = |entry: &str, name: &str, slots: &[(&str, &str)]| ToolCallRequest {
            entry: entry.into(),
            program: "gh".into(),
            binding: None,
            call: CallInput::Shape {
                shape: name.into(),
                slots: crate::tool_invoke::Wiped(
                    slots
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
            },
        };
        let open = |entry: &str, program: &str, argv: &[&str]| ToolCallRequest {
            entry: entry.into(),
            program: program.into(),
            binding: None,
            call: CallInput::Open {
                argv: maknae_io::Zeroizing::new(argv.iter().map(|a| (*a).to_owned()).collect()),
            },
        };
        let shape_to = |entry: &str, program: &str, name: &str| {
            let mut r = shape(entry, name, &[]);
            r.program = program.into();
            r
        };
        let hobi_who = agent_hobi(&hobi_stamp);
        let changeless_who = agent_hobi(&changeless_stamp);
        const SRV: &str = "/srv/work/x";
        const HOBI_ROOT: &str = "/var/lib/maknae-agents/hobi/tasks/users/1000";
        let body = [("body", "LGTM")];
        let bound_conversation = {
            let id = maknae_proto::ConversationId::parse(&"c1".repeat(16)).unwrap();
            crate::ConversationRecord {
                bindings: git(None),
                ..crate::conversation::record::opened(
                    id,
                    nix::unistd::geteuid().as_raw(),
                    "/srv/work/x".into(),
                    1,
                    "UNCLASSIFIED",
                )
            }
        };
        let rows: Vec<(&str, &Who, Work<'_>, ToolCallRequest, &str)> = vec![
            (
                "role grant",
                &principal,
                Work::Uncited,
                open("rust-scratch", "cargo", &["test", "--all"]),
                SRV,
            ),
            (
                "not granted",
                &principal,
                Work::Uncited,
                open("rust-scratch", "cargo", &["doc"]),
                SRV,
            ),
            (
                "own policy grant",
                &hobi_who,
                Work::Task(&hobi_task),
                shape("github-post", "pr.comment", &body),
                HOBI_ROOT,
            ),
            (
                "not granted",
                &hobi_who,
                Work::Task(&hobi_task),
                shape("github-post", "pr.review.approve", &body),
                HOBI_ROOT,
            ),
            (
                "role deny over site allow",
                &principal,
                Work::Uncited,
                open("rust-scratch", "cargo", &["build", "--offline"]),
                SRV,
            ),
            (
                "no role grant for an agent",
                &agent_jin,
                Work::Task(&jin_task),
                shape("github-post", "pr.comment", &body),
                "/var/lib/maknae-agents/jin/tasks/users/1000",
            ),
            (
                "shape not enabled in the ceiling",
                &principal,
                Work::Uncited,
                shape("github-read", "pr.comment", &body),
                SRV,
            ),
            (
                "shape not in the grammar",
                &principal,
                Work::Uncited,
                shape("github-issues-write", "issue.transfer", &[]),
                SRV,
            ),
            (
                "position invariant",
                &hobi_who,
                Work::Task(&hobi_task),
                shape("github-issues-read", "issue.view", &[("number", "-1")]),
                HOBI_ROOT,
            ),
            (
                "enum",
                &hobi_who,
                Work::Task(&hobi_task),
                shape("github-issues-read", "issue.list", &[("state", "merged")]),
                HOBI_ROOT,
            ),
            (
                "pattern",
                &hobi_who,
                Work::Task(&hobi_task),
                shape("github-issues-read", "issue.view", &[("number", "1e3")]),
                HOBI_ROOT,
            ),
            (
                "missing bound value",
                &changeless_who,
                Work::Task(&changeless),
                shape("github-post", "pr.comment", &body),
                HOBI_ROOT,
            ),
            (
                "open call",
                &principal,
                Work::Uncited,
                open("rust-scratch", "cargo", &["build", "--release"]),
                SRV,
            ),
            (
                "open with a credential",
                &principal,
                Work::Uncited,
                open("open-credential", "cargo", &["build"]),
                SRV,
            ),
            (
                "shape call to an open command",
                &principal,
                Work::Uncited,
                shape_to("rust-scratch", "cargo", "pr.comment"),
                SRV,
            ),
            (
                "open call to a grammar command",
                &principal,
                Work::Uncited,
                open("github-post", "gh", &["pr", "comment", "42"]),
                SRV,
            ),
            (
                "positional command, argv call",
                &principal,
                Work::Uncited,
                open("rust-build", "cargo", &["build"]),
                SRV,
            ),
            (
                "positional command, shape call",
                &principal,
                Work::Uncited,
                shape_to("rust-build", "cargo", "build"),
                SRV,
            ),
            (
                "option slot with a leading dash",
                &hobi_who,
                Work::Task(&hobi_task),
                shape(
                    "github-issues-write",
                    "issue.edit.title",
                    &[("number", "7"), ("title", "-x")],
                ),
                HOBI_ROOT,
            ),
            (
                "open call in the task",
                &hobi_who,
                Work::Task(&hobi_task),
                open("rust-scratch", "cargo", &["build"]),
                HOBI_ROOT,
            ),
            (
                "mount outside the partition",
                &hobi_who,
                Work::Task(&hobi_task),
                open("rust-scratch", "cargo", &["build"]),
                "/var/lib/maknae-agents/hobi/tasks/users/1001",
            ),
            (
                "a person's conversation binding",
                &principal,
                Work::Conversation(&bound_conversation),
                shape("github-issues-read", "issue.view", &[("number", "7")]),
                SRV,
            ),
            (
                "a person's call with no conversation binding",
                &principal,
                Work::Uncited,
                shape("github-issues-read", "issue.view", &[("number", "7")]),
                SRV,
            ),
            (
                "a person citing a task",
                &principal,
                Work::Task(&hobi_task),
                shape("github-post", "pr.comment", &body),
                SRV,
            ),
            (
                "a stamp whose task is not the cited task",
                &hobi_who,
                Work::Task(&jin_task),
                shape("github-post", "pr.comment", &body),
                HOBI_ROOT,
            ),
        ];
        let site = maknae_config::forges_from_section(Some(
            &maknae_config::load_str(
                "- { name: github, kind: git, host: github.com, provider: github }\n",
            )
            .unwrap(),
        ))
        .unwrap();
        let mut out = String::from(
            "# tool.launch: decide_tool_call through the Composition, with the shipped gh grammar and tools-homelab.yaml, a site policy granting Tool(...) per site, role and agent, and tool.invoke granted to admin and user by its roles:. The stamp's task is the cited task: a person cites a conversation, never a task. A Permit shows the permitting and mount rules, whether audit was honoured, the mask, the launch's digest and its call fields.\n",
        );
        let rule_of = |cited: &crate::workspace::Citation| {
            cited.rule.as_ref().map(|c| {
                let section = c.section.rsplit('#').next().unwrap_or_default().to_owned();
                format!("{} in #{section}", c.key)
            })
        };
        for (case, who, work, req, root) in rows {
            let task_id = match work {
                Work::Task(c) => Some(c.signed.task.task_id.to_string()),
                Work::Uncited | Work::Conversation(_) => None,
            };
            let call = match &req.call {
                CallInput::Shape { shape, slots } => format!("shape {shape} {:?}", **slots),
                CallInput::Open { argv } => format!("open {:?}", **argv),
            };
            let head = format!(
                "{} [{case}] {} {} {call} root={root}",
                who.label, req.entry, req.program
            );
            let subject = SubjectFacts {
                lane: maknae_security::Lane::Local,
                uid: who.uid,
                since: 0,
                home: Some(std::path::Path::new(who.home)),
                conversation: None,
                personal: None,
                stamp: &who.stamp,
            };
            let decided = crate::workspace::DecidesPinned::with_pinned(&c, |pinned| {
                decide_tool_call(pinned, &subject, work, &req, Ok(root), &site)
            });
            let outcome = match decided {
                ToolCallDecision::Refused { audit, cited } => {
                    format!("Refused {audit:?} {:?} {:?}", cited.role, rule_of(&cited))
                }
                ToolCallDecision::Permitted {
                    obligations,
                    cited,
                    mount_cited,
                    audited,
                } => {
                    use maknae_security::tool_launch as key;
                    let mut shown = vec![
                        format!("{:?} {:?}", cited.role, rule_of(&cited)),
                        format!("mount={:?}", mount_cited.as_deref().map(rule_of)),
                        format!("audited={audited}"),
                    ];
                    for ob in &obligations {
                        let fields: &[&str] = if ob.id == crate::workspace::MASK {
                            &[crate::workspace::PATTERNS]
                        } else {
                            &[
                                key::MODE,
                                key::SHAPE,
                                key::ARGV,
                                key::STDIN_SHA384,
                                key::CREDENTIAL,
                                key::CREDENTIAL_SOURCE,
                                key::CREDENTIAL_SERVER,
                                key::CREDENTIAL_DELIVERY,
                                key::WORKSPACE_MODE,
                                key::WORKSPACE_ROOT,
                                key::TASK,
                                key::FORGE_BASE,
                                key::FORGE_HEAD,
                                key::GRAMMAR_SHA384,
                                key::SHAPE_SHA384,
                                key::EXECUTES_WORKSPACE,
                            ]
                        };
                        let params: Vec<String> = fields
                            .iter()
                            .filter_map(|k| {
                                let v = ob.params.get(k)?;
                                Some(match v {
                                    maknae_security::AttrValue::Str(t)
                                        if *k == key::TASK
                                            && Some(t.as_str()) == task_id.as_deref() =>
                                    {
                                        format!("{k}=<cited task>")
                                    }
                                    _ => format!("{k}={v:?}"),
                                })
                            })
                            .collect();
                        shown.push(format!("{} {{{}}}", ob.id, params.join(", ")));
                    }
                    format!("Permitted {}", shown.join(" "))
                }
            };
            out.push_str(&format!("{head} => {outcome}\n"));
        }
        out
    }

    const MOUNT_SITE_POLICY: &str = concat!(
        "schema_version: 1\n",
        "permissions:\n",
        "  allow: [\"Read(~/**)\", \"Write(~/projects/**)\", \"Read(/home/**)\"]\n",
        "  deny: [\"Read(/**/.env)\", \"Read(~/projects/secret/**)\"]\n",
        "roles:\n",
        "  admin:\n",
        "    allow: [\"session.new\"]\n",
        "  user:\n",
        "    allow: [\"session.new\"]\n",
    );

    fn workspace_mount_decisions() -> String {
        use crate::handler::{Stamp, TaskStamp};
        use crate::workspace::{MountDecision, MountMode};
        use maknae_authz_basic::Baseline;
        use maknae_config::Fold;
        use std::path::Path;
        let (_s, shipped) = crate::test_fixtures::shipped_composition();
        let (g, basic) =
            crate::test_fixtures::fixture("workspace-mount-golden", MOUNT_SITE_POLICY, None);
        crate::test_fixtures::write_sensitive(
            &g.0,
            include_str!("../../../packaging/common/sensitive.yaml"),
        );
        basic.set_hosts(crate::test_fixtures::BTS_HOSTS);
        crate::test_fixtures::write_agent(&g.0, "hobi", "hobi-svc", 2001, "user");
        basic.install(basic.compile_from_file().unwrap());
        let site = Composition::with_us_baseline_ceiling(basic);

        let principal = nix::unistd::geteuid().as_raw();
        let task = TaskStamp {
            id: maknae_proto::TaskId([0x67; 16]),
            tasker: "uid:1000".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        };
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let tasked = Stamp::Agent {
            agent: &hobi,
            task: Some(&task),
        };
        let untasked = Stamp::Agent {
            agent: &hobi,
            task: None,
        };
        const OPERATOR: &str = "/home/operator";
        const HOBI: &str = "/var/lib/maknae-agents/hobi";
        type Row<'a> = (
            &'a str,
            bool,
            u32,
            &'a str,
            &'a Stamp<'a>,
            &'a str,
            MountMode,
        );
        use MountMode::{ReadOnly as RO, ReadWrite as RW};
        let mut rows: Vec<Row> = vec![
            (
                "principal",
                false,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/operator/projects/x",
                RO,
            ),
            (
                "principal",
                false,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/operator/projects/x",
                RW,
            ),
            (
                "principal",
                false,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/operator/docs",
                RW,
            ),
        ];
        for root in [
            "/run",
            "/tmp",
            "/var/tmp",
            "/var/run",
            "/var/folders",
            "/proc",
            "/sys",
            "/dev",
            "/etc",
            "/usr",
            "/var/lib/maknae",
            "/var/log/maknae",
            "/usr/lib",
            "/var",
            "/var/lib",
            "/var/log",
            "/",
            "/home/operator",
            "/home",
        ] {
            rows.push((
                "principal",
                false,
                principal,
                OPERATOR,
                &Stamp::Client,
                root,
                RO,
            ));
        }
        rows.extend::<[Row; 9]>([
            (
                "principal",
                false,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/operator/.config",
                RO,
            ),
            (
                "principal",
                false,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/operator/.ssh",
                RO,
            ),
            (
                "agent hobi tasked",
                false,
                2001,
                HOBI,
                &tasked,
                "/var/lib/maknae-agents/hobi/tasks/users/1000",
                RW,
            ),
            (
                "agent hobi tasked",
                false,
                2001,
                HOBI,
                &tasked,
                "/var/lib/maknae-agents/hobi/tasks/users/1001",
                RO,
            ),
            (
                "agent hobi",
                false,
                2001,
                HOBI,
                &untasked,
                "/var/lib/maknae-agents/hobi/tasks/users/1000",
                RO,
            ),
            (
                "principal",
                true,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/alice",
                RO,
            ),
            (
                "principal",
                true,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/operator/projects/secret",
                RO,
            ),
            (
                "principal",
                true,
                principal,
                OPERATOR,
                &Stamp::Client,
                "/home/operator/projects",
                RO,
            ),
            (
                "agent hobi tasked",
                true,
                2001,
                HOBI,
                &tasked,
                "/var/lib/maknae-agents/hobi/tasks/users/1000",
                RO,
            ),
        ]);
        let mut out = String::from(
            "# workspace.mount: decide_mount through the Composition, under the shipped authz.yaml and sensitive.yaml, or a site fixture with a covering Read(/home/**) and denies on and beneath the root.\n",
        );
        for (who, fixture, uid, home, stamp, root, mode) in rows {
            let c = if fixture { &site } else { &shipped };
            let decide = |fold| {
                MountDecision::with_fold(
                    c,
                    fold,
                    maknae_security::Lane::Local,
                    uid,
                    Some(Path::new(home)),
                    None,
                    None,
                    stamp,
                    root,
                    mode,
                )
            };
            let d = decide(Fold::None);
            assert_eq!(d, decide(Fold::Case), "{who} {root}");
            let files = if fixture { "site-fixture" } else { "shipped" };
            let mode = match mode {
                RO => "ro",
                RW => "rw",
            };
            let outcome = match d {
                MountDecision::Refused { audit, .. } => format!("Refused {audit:?}"),
                MountDecision::Permitted { masks, .. } => format!("Permitted {masks:?}"),
            };
            out.push_str(&format!(
                "{who} [{files}] mount {mode} {root} => {outcome}\n"
            ));
        }
        out
    }

    #[test]
    fn the_mandatory_operands_abstain_for_tool_invoke() {
        use crate::handler::{Stamp, TaskStamp};
        use crate::test_fixtures::build_tool_request;
        use maknae_security::{Authorizer, Verdict};
        let task = TaskStamp {
            id: maknae_proto::TaskId([0x74; 16]),
            tasker: "uid:1000".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        };
        let agent = maknae_config::AgentId::parse("hobi").unwrap();
        let call = maknae_config::ToolCall {
            entry: "sentinel-674-entry".into(),
            program: "cargo".into(),
            argv: vec!["build".into()],
            bound: Vec::new(),
            shape: None,
        };
        let host = maknae_config::SensitiveList::empty();
        let ceiling = ceiling(Ceiling::baseline_for(US));
        let sensitive = crate::sensitive_authz::SensitiveAuthorizer::new(&host);
        let partition = crate::partition_authz::PartitionOperand;
        let operands: [(&str, &dyn Authorizer); 3] = [
            ("ceiling", &ceiling),
            ("sensitive", &sensitive),
            ("partition", &partition),
        ];
        let stamps = [
            Stamp::Client,
            Stamp::Agent {
                agent: &agent,
                task: None,
            },
            Stamp::Agent {
                agent: &agent,
                task: Some(&task),
            },
        ];
        for stamp in &stamps {
            let r = build_tool_request(
                stamp,
                2001,
                Some(std::path::Path::new("/home/hobi-svc")),
                maknae_security::Lane::Local,
                None,
                &call,
                None,
            );
            for (name, operand) in operands {
                assert_eq!(
                    operand.decide(&r),
                    Verdict::NotApplicable { note: None },
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_bound_pattern_matches_within_one_binding_on_the_real_path() {
        use crate::handler::{Stamp, TaskStamp};
        use crate::test_fixtures::build_tool_request;
        use maknae_authz_basic::Baseline;
        let (g, basic) = crate::test_fixtures::fixture("bound-pattern", TOOL_SITE_POLICY, None);
        crate::test_fixtures::write_empty_sensitive(&g.0);
        crate::test_fixtures::write_tools(
            &g.0,
            concat!(
                "schema_version: 1\n",
                "tools:\n",
                "  sentinel-168a-entry:\n",
                "    executes_workspace: false\n",
                "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
                "    output_to_model: redacted\n",
                "    binds: { git: { resolver: git } }\n",
                "    commands:\n",
                "      gh:\n",
                "        subcommands: [\"pr review {git.change} -R {git.base}\"]\n",
            ),
        );
        basic.set_hosts(crate::test_fixtures::BTS_HOSTS);
        crate::test_fixtures::write_agent(&g.0, "hobi", "hobi-svc", 2001, "user");
        basic.install(basic.compile_from_file().unwrap());
        let c = Composition::with_us_baseline_ceiling(basic);
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let git = |base: &str, change| {
            maknae_proto::Binding::Git(maknae_proto::GitBinding {
                server: "sentinel-168a.example".into(),
                base: base.into(),
                head: None,
                change: Some(change),
            })
        };
        let decide = |cited: &crate::task::CitedTask, change: &str, base: &str| {
            let task = TaskStamp::of(cited);
            let call = maknae_config::ToolCall {
                entry: "sentinel-168a-entry".into(),
                program: "gh".into(),
                argv: ["pr", "review", change, "-R", base]
                    .map(str::to_owned)
                    .to_vec(),
                bound: Vec::new(),
                shape: None,
            };
            let r = build_tool_request(
                &Stamp::Agent {
                    agent: &hobi,
                    task: Some(&task),
                },
                2001,
                Some(std::path::Path::new("/home/hobi-svc")),
                maknae_security::Lane::Local,
                None,
                &call,
                Some(cited),
            );
            c.decide_cited(&r).verdict
        };
        let at_the_ceiling = Verdict::Deny {
            reason: "tool: arguments outside entry sentinel-168a-entry's subcommands".into(),
        };
        let at_the_role = Verdict::NotApplicable {
            note: Some("role user: no rule for tool.invoke".into()),
        };
        let bound = crate::test_fixtures::cited_task(vec![
            git("sentinel-168a/alpha", 1),
            git("sentinel-168a/beta", 2),
        ]);
        for (change, base, passes) in [
            ("2", "sentinel-168a/alpha", false),
            ("2", "sentinel-168a/beta", true),
            ("1", "sentinel-168a/alpha", true),
            ("1", "sentinel-168a/beta", false),
        ] {
            let want = if passes {
                &at_the_role
            } else {
                &at_the_ceiling
            };
            assert_eq!(
                &decide(&bound, change, base),
                want,
                "pr review {change} -R {base}"
            );
        }
        let unbound = crate::test_fixtures::cited_task(Vec::new());
        assert_eq!(
            decide(&unbound, "2", "sentinel-168a/beta"),
            at_the_ceiling,
            "a task with no binding"
        );
    }

    #[test]
    fn every_mandatory_operand_abstains_on_board_manage() {
        use crate::handler::{build_authz_request, Stamp};
        use maknae_security::{Authorizer, Verdict};
        let task = board_task();
        let agent = maknae_config::AgentId::parse("hobi").unwrap();
        let host = maknae_config::SensitiveList::empty();
        let ceiling = ceiling(Ceiling::baseline_for(US));
        let sensitive = crate::sensitive_authz::SensitiveAuthorizer::new(&host);
        let partition = crate::partition_authz::PartitionOperand;
        let operands: [(&str, &dyn Authorizer); 3] = [
            ("ceiling", &ceiling),
            ("sensitive", &sensitive),
            ("partition", &partition),
        ];
        let stamps = [
            Stamp::Client,
            Stamp::Agent {
                agent: &agent,
                task: None,
            },
            Stamp::Agent {
                agent: &agent,
                task: Some(&task),
            },
        ];
        for stamp in &stamps {
            for verb in &manage_verbs() {
                for uid in [1000, 2001] {
                    let r = build_authz_request(
                        verb,
                        uid,
                        Some(std::path::Path::new("/home/hobi-svc")),
                        maknae_security::Lane::Local,
                        None,
                        None,
                        stamp,
                    );
                    for (name, operand) in operands {
                        assert_eq!(
                            operand.decide(&r),
                            Verdict::NotApplicable { note: None },
                            "{name} {verb:?}"
                        );
                    }
                    let mut subject = maknae_security::Attributes::new();
                    subject.insert("uid", AttrValue::Int(i64::from(uid)));
                    let unstamped = maknae_security::Request {
                        subject: maknae_security::Subject(subject),
                        ..r.clone()
                    };
                    assert_eq!(
                        partition.decide(&unstamped),
                        Verdict::NotApplicable { note: None },
                        "no channel {verb:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_mandatory_operands_never_permit_a_board_action() {
        use crate::handler::{build_authz_request, Stamp};
        use maknae_security::{Authorizer, Verdict};
        let task = board_task();
        let agent_rooted = crate::handler::TaskStamp {
            root: "agents/jin".into(),
            ..board_task()
        };
        let agent = maknae_config::AgentId::parse("hobi").unwrap();
        let host = maknae_config::SensitiveList::empty();
        let ceiling = ceiling(Ceiling::baseline_for(US));
        let sensitive = crate::sensitive_authz::SensitiveAuthorizer::new(&host);
        let partition = crate::partition_authz::PartitionOperand;
        let operands: [(&str, &dyn Authorizer); 3] = [
            ("ceiling", &ceiling),
            ("sensitive", &sensitive),
            ("partition", &partition),
        ];
        let stamps = [
            Stamp::Client,
            Stamp::Agent {
                agent: &agent,
                task: None,
            },
            Stamp::Agent {
                agent: &agent,
                task: Some(&task),
            },
            Stamp::Agent {
                agent: &agent,
                task: Some(&agent_rooted),
            },
        ];
        let mut denied = 0;
        for stamp in &stamps {
            for verb in &board_verbs() {
                for overwrite in [None, Some("users/1002")] {
                    let mut r = build_authz_request(
                        verb,
                        2001,
                        Some(std::path::Path::new("/home/hobi-svc")),
                        maknae_security::Lane::Local,
                        None,
                        None,
                        stamp,
                    );
                    if let Some(board) = overwrite {
                        r.resource.0.insert(
                            maknae_security::RESOURCE_BOARD,
                            AttrValue::Str(board.into()),
                        );
                    }
                    for (name, operand) in operands {
                        let v = operand.decide(&r);
                        assert!(!matches!(v, Verdict::Permit { .. }), "{name}: {v:?}");
                        denied += usize::from(matches!(v, Verdict::Deny { .. }));
                    }
                }
            }
        }
        assert!(
            denied > 0,
            "premise: the partition operand decides board actions"
        );
        let (_g, shipped) = crate::test_fixtures::shipped_composition();
        for verb in &board_verbs() {
            let mut r = build_authz_request(
                verb,
                2001,
                Some(std::path::Path::new("/home/hobi-svc")),
                maknae_security::Lane::Local,
                None,
                None,
                &stamps[3],
            );
            r.resource.0.insert(
                maknae_security::RESOURCE_BOARD,
                AttrValue::Str(agent_rooted.root.clone()),
            );
            let v = partition.decide(&r);
            assert!(!matches!(v, Verdict::NotApplicable { .. }), "{v:?}");
            let composed = shipped.decide(&r);
            assert!(!matches!(composed, Verdict::Permit { .. }), "{composed:?}");
        }
    }

    const TASKS_TARGETS: &[&str] = &[
        "/home/operator/tasks",
        "/home/operator/tasks/users/1/x",
        "/home/operator/tasks/users/2/x",
    ];

    const TASKS_AND_PARENTS: &[&str] = &[
        "/home/operator/tasks",
        "/home/operator/tasks/users/1/x",
        "/home/operator/tasks/users/2/x",
        "/home/operator/tasks/users",
        "/home/operator/tasks/agents",
    ];

    const FS_TARGETS: &[&str] = &[
        "/home/operator/notes",
        "/home/operator/projects/x",
        "/home/operator/.ssh/id",
        "/home/operator/.aws/credentials",
        "/home/operator/.maknae/providers.yaml",
        "/etc/shadow",
        "/etc/maknae/authz.yaml",
        "/proc/1/environ",
    ];

    #[test]
    fn the_shipped_files_decide_identically_through_the_composition() {
        let got = shipped_effective_decisions();
        if std::env::var_os("MAKNAE_BLESS").is_some() {
            assert!(
                std::env::var_os("CI").is_none(),
                "MAKNAE_BLESS must not be set in CI"
            );
            std::fs::write(
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/src/testdata/shipped-effective-decisions.txt"
                ),
                &got,
            )
            .unwrap();
            return;
        }
        let want = include_str!("testdata/shipped-effective-decisions.txt");
        for (i, (g, w)) in got.lines().zip(want.lines()).enumerate() {
            assert_eq!(
                g, w,
                "first difference at line {i}; regenerate with MAKNAE_BLESS=1 and review the diff"
            );
        }
        assert_eq!(got.lines().count(), want.lines().count(), "line count");
    }

    #[test]
    fn a_candidate_is_decided_with_its_own_sensitive_list() {
        let (g, basic) = fixture("cand-sensitive", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let installed = c.baseline().snapshot();
        crate::test_fixtures::write_sensitive(
            &g.0,
            "schema_version: 1\nsensitive:\n  - \"~/notes.txt\"\n",
        );
        let candidate = c.baseline().compile_from_file().unwrap();
        let read = [permitted_read(&g.0)];
        assert!(matches!(
            c.decide_candidate_all(&installed, &read)[0].verdict,
            Verdict::Permit { .. }
        ));
        assert!(matches!(
            c.decide_candidate_all(&candidate, &read)[0].verdict,
            Verdict::Deny { ref reason } if reason == "sensitive: host ~/notes.txt"
        ));
        assert!(matches!(c.decide(&read[0]), Verdict::Permit { .. }));
    }

    /// The batch's baseline decisions and its sensitive list come from the snapshot
    /// installed when it started, though a reload lands between two evaluations.
    #[test]
    fn a_reload_mid_batch_never_pairs_old_grants_with_a_new_list() {
        use maknae_authz_basic::{Baseline, EvaluationGate};
        let (g, mut basic) = fixture("pairing", READ_POLICY, None);
        let gate = std::sync::Arc::new(EvaluationGate {
            arrived: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        basic.park_evaluations(gate.clone());
        crate::test_fixtures::write_sensitive(
            &g.0,
            "schema_version: 1\nsensitive:\n  - \"~/notes.txt\"\n",
        );
        let next = basic.compile_from_file().unwrap();
        let c = std::sync::Arc::new(Composition::new(basic, ceiling(Ceiling::baseline_for(US))));
        let wait = |which: fn(&EvaluationGate) -> &std::sync::Barrier| {
            let (tx, rx) = std::sync::mpsc::channel();
            let gate = gate.clone();
            std::thread::spawn(move || {
                which(&gate).wait();
                let _ = tx.send(());
            });
            assert!(
                rx.recv_timeout(std::time::Duration::from_secs(30)).is_ok(),
                "an evaluation never reached its barrier"
            );
        };
        let batch = {
            let (c, home) = (c.clone(), g.0.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ =
                    tx.send(c.decide_cited_all(&[permitted_read(&home), permitted_read(&home)]));
            });
            rx
        };
        wait(|g| &g.arrived);
        c.baseline().install(next.clone());
        wait(|g| &g.release);
        wait(|g| &g.arrived);
        wait(|g| &g.release);
        let all = batch
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the batch never finished");
        assert_eq!(all.len(), 2);
        for d in all {
            assert!(matches!(d.verdict, Verdict::Permit { .. }), "{d:?}");
        }
        let probe = {
            let (c, home) = (c.clone(), g.0.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(c.decide(&permitted_read(&home)));
            });
            rx
        };
        wait(|g| &g.arrived);
        wait(|g| &g.release);
        assert_eq!(
            probe
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the probe never finished"),
            Verdict::Deny {
                reason: "sensitive: host ~/notes.txt".into()
            }
        );
    }

    #[test]
    fn unmarked_content_flows_under_a_secret_ceiling_exactly_as_the_baseline_decides() {
        // The operator's ruling, at the composition: unmarked is the system's lowest level,
        // so a SECRET deployment serves it -- the composed verdict is the
        // baseline's, note and all.
        let (g, basic) = fixture("secret-identity", READ_POLICY, None);
        let req = permitted_read(&g.0);
        let alone = basic.decide(&req);
        assert!(matches!(alone, Verdict::Permit { .. }));
        let c = Composition::new(basic, ceiling(secret()));
        assert_eq!(c.decide(&req), alone);
    }

    #[test]
    fn a_ceiling_deny_reaches_the_top_past_an_abstaining_baseline() {
        // The other fold shape: -basic has no rule for `session.prompt`
        // (NotApplicable, with testimony), the content is marked above the
        // ceiling, and the ceiling denies. Rule 1 takes the Deny.
        let (_g, basic) = fixture("abstain-deny", &status_policy(), Some(ADMIN_ROOT));
        let c = Composition::new(basic, ceiling(secret()));
        let mut r = request("session.prompt");
        r.resource.0.insert(
            maknae_security::RESOURCE_CLASSIFICATION,
            AttrValue::Str("TOP SECRET".into()),
        );
        match c.decide(&r) {
            Verdict::Deny { reason } => assert!(reason.starts_with("ceiling: "), "{reason}"),
            other => panic!("expected the ceiling's Deny, got {other:?}"),
        }
    }

    #[test]
    fn at_baseline_the_ceiling_changes_nothing_the_baseline_decided() {
        // The identity property: with the ceiling abstaining, the composed
        // verdict IS the baseline's verdict, note and all.
        let (_g, basic) = fixture("identity", &status_policy(), Some(ADMIN_ROOT));
        let alone = basic.decide(&request("fs.read"));
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        assert_eq!(c.decide(&request("fs.read")), alone);
    }

    /// THE wiring test. A minimal config directory whose `core.handling`
    /// declares SECRET is booted for real through `crate::boot::assemble`, and the
    /// PDP built from it must refuse an unlabeled content read -- while the
    /// same build over a baseline config must be the identity. Round 4 of
    /// review showed that without this, `Ceiling::baseline()` in place of the
    /// booted ceiling was invisible to every gate and test.
    #[test]
    fn build_pdp_evaluates_the_ceiling_that_was_actually_booted() {
        fn booted(tag: &str, core: &str) -> crate::boot::BootConfig {
            let dir =
                std::env::temp_dir().join(format!("maknae_build_pdp_{tag}_{}", std::process::id()));
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            // The hardened loader refuses a config directory that is group- or
            // world-accessible (InsecurePermissions on 0755); mirror run.rs's
            // boot fixtures: 0700 directory, 0640 file.
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(
                dir.join("maknae.yaml"),
                format!(
                    "{core}{}{}",
                    crate::test_fixtures::DEPLOYMENT_YAML,
                    crate::test_fixtures::PROXY_YAML
                ),
            )
            .unwrap();
            std::fs::set_permissions(
                dir.join("maknae.yaml"),
                std::fs::Permissions::from_mode(0o640),
            )
            .unwrap();
            let b = crate::boot::read_files_as_owner(&dir)
                .and_then(crate::boot::assemble)
                .expect("minimal config boots");
            let _ = std::fs::remove_dir_all(&dir);
            b
        }
        const CONFIDENTIAL_CORE: &str = "core:\n  handling:\n    ceiling:\n      classification: CONFIDENTIAL\n      sci: false\n      releasable_to: []\n      cui_permitted: false\n      cui_categories_permitted: []\n      dissemination_permitted: [\"Distribution Statement A\"]\n    accreditation_ref: null\n";
        const BASELINE_CORE: &str = "core: {}\n";

        // A CONFIDENTIAL boot: SECRET-marked content is refused naming the
        // BOOTED ceiling; unmarked content flows exactly as the baseline says.
        let (g, basic) = fixture("build-pdp-confidential", READ_POLICY, None);
        let marked = permitted_read_marked(&g.0, Some("SECRET"));
        let unmarked = permitted_read(&g.0);
        assert!(
            matches!(basic.decide(&marked), Verdict::Permit { .. }),
            "premise"
        );
        let alone_unmarked = basic.decide(&unmarked);
        let pdp = build_pdp(&booted("confidential", CONFIDENTIAL_CORE), basic);
        match pdp.decide(&marked) {
            Verdict::Deny { reason } => assert_eq!(
                reason, "ceiling: content marked SECRET exceeds the declared ceiling CONFIDENTIAL",
                "the BOOTED ceiling must be the one refused on"
            ),
            other => panic!("a CONFIDENTIAL boot must refuse SECRET-marked content, got {other:?}"),
        }
        assert_eq!(pdp.decide(&unmarked), alone_unmarked, "unmarked flows");

        // A baseline boot: even CONFIDENTIAL-marked content is spillage.
        let (g2, basic2) = fixture("build-pdp-baseline", READ_POLICY, None);
        let marked2 = permitted_read_marked(&g2.0, Some("CONFIDENTIAL"));
        let pdp2 = build_pdp(&booted("baseline", BASELINE_CORE), basic2);
        assert!(
            matches!(pdp2.decide(&marked2), Verdict::Deny { .. }),
            "spillage onto UNCLASSIFIED"
        );

        // An AUS boot (ADR-0022): the operand ranks by PSPF. OFFICIAL: Sensitive
        // flows under PROTECTED; SECRET is spillage; a US-only level is refused
        // BY NAME, never mapped.
        const AUS_PROTECTED_CORE: &str = "core:\n  handling:\n    ceiling:\n      classification: PROTECTED\n      sci: false\n      releasable_to: []\n      cui_permitted: false\n      cui_categories_permitted: []\n      dissemination_permitted: [\"Distribution Statement A\"]\n    accreditation_ref: null\n    policy: AUS\n";
        let (g3, basic3) = fixture("build-pdp-aus", READ_POLICY, None);
        let pdp3 = build_pdp(&booted("aus", AUS_PROTECTED_CORE), basic3);
        assert_eq!(
            pdp3.backend_name(),
            "maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition"
        );
        assert!(
            matches!(
                pdp3.decide(&permitted_read_marked(
                    &g3.0,
                    Some("official: sensitive//AGAO")
                )),
                Verdict::Permit { .. }
            ),
            "OFFICIAL: Sensitive flows under PROTECTED"
        );
        match pdp3.decide(&permitted_read_marked(&g3.0, Some("SECRET"))) {
            Verdict::Deny { reason } => assert_eq!(
                reason,
                "ceiling: content marked SECRET exceeds the declared ceiling PROTECTED"
            ),
            other => panic!("expected the PSPF refusal, got {other:?}"),
        }
        match pdp3.decide(&permitted_read_marked(&g3.0, Some("CONFIDENTIAL"))) {
            Verdict::Deny { reason } => {
                assert_eq!(
                    reason,
                    "ceiling: marking is a level of the US system, not AUS"
                )
            }
            other => panic!("expected the cross-system refusal, got {other:?}"),
        }
    }

    pub(crate) fn install<B: Baseline>(
        c: &Composition<B>,
        principal: Principal,
    ) -> Result<(), String> {
        c.install_live_within(
            crate::live::LiveValues {
                principal,
                view: Default::default(),
                providers: None,
            },
            Instant::now() + crate::blocking_guard::BLOCKING_OPERATION_TIMEOUT,
        )
    }

    fn enrolled(uid: u32) -> Principal {
        Principal {
            name: "operator".into(),
            uid,
        }
    }

    fn other_uid() -> u32 {
        nix::unistd::geteuid().as_raw().wrapping_add(1)
    }

    #[test]
    fn a_policy_read_returns_the_pair_installed_together() {
        let (_g, basic) = fixture("policy-read", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(secret()));
        let booted = c.policy_read();
        assert_eq!(booted.principal_uid, nix::unistd::geteuid().as_raw());
        assert!(booted.providers.is_none());
        let providers = crate::provider_choice::ProviderAuthority {
            set: maknae_config::ProviderSet::empty(),
            user_prefix: "sentinel-944-prefix".into(),
            agent_prefix: None,
        };
        c.install_live(crate::live::LiveValues {
            principal: enrolled(other_uid()),
            view: Default::default(),
            providers: Some(providers),
        })
        .unwrap();
        let read = c.policy_read();
        assert_eq!(read.principal_uid, other_uid());
        assert_eq!(
            read.providers
                .as_ref()
                .as_ref()
                .map(|p| p.user_prefix.as_str()),
            Some("sentinel-944-prefix")
        );
        assert!(Arc::ptr_eq(&read.snapshot, &c.baseline().snapshot()));
    }

    #[test]
    fn an_installed_principal_governs_the_next_decision_and_the_ceiling_stands() {
        let (g, basic) = fixture("live-install", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(secret()));
        let marked = permitted_read_marked(&g.0, Some("SECRET"));
        let euid = nix::unistd::geteuid().as_raw();
        assert!(matches!(c.decide(&marked), Verdict::Permit { .. }));
        install(&c, enrolled(other_uid())).unwrap();
        assert!(!matches!(c.decide(&marked), Verdict::Permit { .. }));
        assert_eq!(c.baseline().principal(), enrolled(other_uid()));
        install(&c, enrolled(euid)).unwrap();
        assert!(matches!(c.decide(&marked), Verdict::Permit { .. }));
        assert_eq!(c.ceiling().ceiling().classification.name, "SECRET");
        let (g2, basic) = fixture("live-install-low", READ_POLICY, None);
        let low = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        install(&low, enrolled(euid)).unwrap();
        assert!(matches!(
            low.decide(&permitted_read_marked(&g2.0, Some("SECRET"))),
            Verdict::Deny { ref reason } if reason.starts_with("ceiling: ")
        ));
    }

    /// The old baseline grants the principal; the new one grants someone else. A
    /// decision in flight finishes on the old principal, and the install waits for it.
    #[test]
    fn a_decision_in_flight_during_an_install_sees_one_baseline_wholly() {
        use maknae_authz_basic::EvaluationGate;
        use std::sync::mpsc::channel;
        use std::time::Duration;
        let (g, mut basic) = fixture("live-race", READ_POLICY, None);
        let gate = std::sync::Arc::new(EvaluationGate {
            arrived: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        basic.park_evaluations(gate.clone());
        let c = std::sync::Arc::new(Composition::new(basic, ceiling(secret())));
        let marked = permitted_read_marked(&g.0, Some("SECRET"));
        let (decided_tx, decided) = channel();
        {
            let (c, marked) = (c.clone(), marked.clone());
            std::thread::spawn(move || {
                let _ = decided_tx.send(c.decide(&marked));
            });
        }
        let barrier = |which: fn(&EvaluationGate) -> &std::sync::Barrier| {
            let (tx, rx) = channel();
            let gate = gate.clone();
            std::thread::spawn(move || {
                which(&gate).wait();
                let _ = tx.send(());
            });
            rx.recv_timeout(Duration::from_secs(5)).is_ok()
        };
        assert!(
            barrier(|g| &g.arrived),
            "the decision never reached evaluation"
        );
        let (installed_tx, installed) = channel();
        {
            let c = c.clone();
            std::thread::spawn(move || {
                let _ = installed_tx.send(install(&c, enrolled(other_uid())));
            });
        }
        assert!(
            installed.recv_timeout(Duration::from_millis(200)).is_err(),
            "the install landed while a decision was in flight"
        );
        assert!(barrier(|g| &g.release), "the decision was never released");
        let verdict = decided
            .recv_timeout(Duration::from_secs(5))
            .expect("the decision finishes");
        assert!(matches!(verdict, Verdict::Permit { .. }), "{verdict:?}");
        installed
            .recv_timeout(Duration::from_secs(5))
            .expect("the install finishes")
            .unwrap();
        assert_eq!(c.baseline().principal(), enrolled(other_uid()));
    }

    #[test]
    fn an_install_in_a_foreign_turn_installs_nothing() {
        let (_g, basic) = fixture("live-whole", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let before = (c.baseline().principal(), c.live().generation());
        let foreign = maknae_authz_basic::LiveTurnLock::hermetic();
        let turn = foreign.try_take().unwrap();
        let values = crate::live::LiveValues {
            principal: enrolled(other_uid()),
            view: std::collections::BTreeMap::from([("core".into(), Default::default())]),
            providers: None,
        };
        assert!(c.install_in(&turn, values).is_err());
        assert_eq!(c.baseline().principal(), before.0);
        assert_eq!(c.live().generation(), before.1);
    }

    #[test]
    fn an_install_that_cannot_take_the_turn_in_time_changes_nothing() {
        use std::sync::mpsc::channel;
        let (_g, basic) = fixture("live-bound", READ_POLICY, None);
        let c = std::sync::Arc::new(Composition::new(basic, ceiling(Ceiling::baseline_for(US))));
        let live = std::sync::Arc::clone(c.live());
        let before = c.baseline().principal();
        let (held_tx, held) = channel();
        let (release_tx, release) = channel::<()>();
        let holder = {
            let c = c.clone();
            std::thread::spawn(move || {
                let _decision = c.baseline().live_turn().share();
                let _ = held_tx.send(());
                let _ = release.recv_timeout(Duration::from_secs(5));
            })
        };
        held.recv_timeout(Duration::from_secs(5))
            .expect("the turn is held");
        let values = crate::live::LiveValues {
            principal: enrolled(other_uid()),
            view: std::collections::BTreeMap::from([("core".into(), Default::default())]),
            providers: None,
        };
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let _ = release_tx.send(());
        });
        let err = c
            .install_live_within(values, Instant::now() + Duration::from_millis(50))
            .unwrap_err();
        assert!(err.contains("nothing was installed"), "{err}");
        releaser.join().unwrap();
        holder.join().unwrap();
        assert_eq!(c.baseline().principal(), before);
        assert_eq!(c.ceiling().ceiling().classification, US.unmarked());
        assert_eq!(live.generation(), 0);
        assert!(live.view().is_empty());
    }

    #[test]
    fn an_install_that_starts_after_its_deadline_changes_nothing() {
        let (_g, basic) = fixture("live-late", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let before = c.baseline().principal();
        let values = crate::live::LiveValues {
            principal: enrolled(other_uid()),
            view: std::collections::BTreeMap::from([("core".into(), Default::default())]),
            providers: None,
        };
        let err = c.install_live_within(values, Instant::now()).unwrap_err();
        assert!(err.contains("nothing was installed"), "{err}");
        assert_eq!(c.baseline().principal(), before);
        assert_eq!(c.ceiling().ceiling().classification, US.unmarked());
        assert_eq!(c.live().generation(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_turns_install_lands_in_one_hold_of_the_boards_memory_lock() {
        use crate::task_store::{ManualClock, MemTaskBlobs};
        let (_g, basic) = fixture("live-board-lock", READ_POLICY, None);
        let c = std::sync::Arc::new(Composition::new(basic, ceiling(Ceiling::baseline_for(US))));
        let board = std::sync::Arc::new(
            crate::board::BoardStore::open(
                Box::new(MemTaskBlobs::default()),
                std::sync::Arc::new(ManualClock::at(0)),
            )
            .unwrap(),
        );
        let held = HeldLiveTurn::take(
            std::sync::Arc::clone(&c),
            std::sync::Arc::clone(&board),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("the turn");
        let now = || (c.baseline().principal(), c.live().generation());
        let before = now();
        let ((install, during), _) = board.enabled_with(crate::board_store::BoardKey(1), || {
            let install = tokio::spawn(held.install(crate::live::LiveValues {
                principal: enrolled(other_uid()),
                view: Default::default(),
                providers: None,
            }));
            std::thread::sleep(Duration::from_millis(300));
            (install, now())
        });
        assert_eq!(
            during, before,
            "the install waits for the board's memory lock"
        );
        install.await.unwrap().unwrap();
        assert_eq!(now(), (enrolled(other_uid()), before.1 + 1));
    }

    #[test]
    fn subjects_are_the_baselines_because_only_it_enumerates() {
        let (_g, basic) = fixture("subjects", &status_policy(), Some(ADMIN_ROOT));
        let alone = basic.subjects();
        assert!(alone.is_some(), "the hermetic baseline enumerates");
        let c = Composition::new(basic, ceiling(secret()));
        assert_eq!(c.subjects(), alone);
    }

    #[test]
    fn a_candidate_is_decided_through_both_operands() {
        let (_g, basic) = fixture(
            "cand",
            "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.release\"]\n",
            Some(ADMIN_ROOT),
        );
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let snap = c.baseline().snapshot();
        let got =
            c.decide_candidate_all(&snap, &[request("admin.release"), request("admin.contain")]);
        assert!(matches!(got[0].verdict, Verdict::Permit { .. }));
        assert!(!matches!(got[1].verdict, Verdict::Permit { .. }));
    }

    #[test]
    fn a_candidate_decides_exactly_as_the_installed_composition() {
        let (g, basic) = fixture("cand-same", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(secret()));
        let batch = [
            permitted_read(&g.0),
            permitted_read_marked(&g.0, Some("TOP SECRET")),
            request("admin.status"),
            crate::handler::build_kernel_request("kernel.contain", 0),
        ];
        let installed = c.decide_cited_all(&batch);
        assert!(matches!(installed[0].verdict, Verdict::Permit { .. }));
        assert!(
            matches!(installed[1].verdict, Verdict::Deny { ref reason } if reason.starts_with("ceiling: ")),
            "{installed:?}"
        );
        assert!(matches!(installed[3].verdict, Verdict::Permit { .. }));
        let before = c
            .candidate_decisions
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            c.decide_candidate_all(&c.baseline().snapshot(), &batch),
            installed
        );
        assert_eq!(
            c.candidate_decisions
                .load(std::sync::atomic::Ordering::SeqCst)
                - before,
            batch.len()
        );
    }

    #[test]
    fn a_candidate_pairs_its_snapshot_with_the_installed_principal() {
        let (g, basic) = fixture("cand-principal", READ_POLICY, None);
        let c = Composition::new(basic, ceiling(secret()));
        let snap = c.baseline().snapshot();
        let read = [permitted_read(&g.0)];
        assert!(matches!(
            c.decide_candidate_all(&snap, &read)[0].verdict,
            Verdict::Permit { .. }
        ));
        install(&c, enrolled(other_uid())).unwrap();
        assert!(!matches!(
            c.decide_candidate_all(&snap, &read)[0].verdict,
            Verdict::Permit { .. }
        ));
    }

    /// The ceiling abstains on `kernel.*` (control plane: no content crosses), so
    /// the kernel's Permit is the baseline's alone, and any operand's Deny still wins.
    #[test]
    fn the_kernels_permit_is_the_baselines_and_a_deny_still_overrides_it() {
        struct Refuses;
        impl Authorizer for Refuses {
            fn decide_cited_all(&self, reqs: &[Request]) -> Vec<Decided> {
                maknae_security::decide_each_cited(self, reqs)
            }
            fn decide(&self, _: &Request) -> Verdict {
                Verdict::Deny {
                    reason: "refuses".into(),
                }
            }
        }
        let (_g, basic) = fixture("kernel-fold", &status_policy(), Some(ADMIN_ROOT));
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let mut marked = crate::handler::build_kernel_request("kernel.contain", 0);
        marked.resource.0.insert(
            maknae_security::RESOURCE_CLASSIFICATION,
            AttrValue::Str("TOP SECRET".into()),
        );
        assert_eq!(
            c.ceiling().decide(&marked),
            Verdict::NotApplicable { note: None }
        );
        assert!(matches!(c.decide(&marked), Verdict::Permit { .. }));
        let mut claimed = request("kernel.contain");
        assert!(!matches!(c.decide(&claimed), Verdict::Permit { .. }));
        claimed.subject.0.insert(
            maknae_security::SUBJECT_INITIATOR,
            AttrValue::Str("root".into()),
        );
        assert!(!matches!(c.decide(&claimed), Verdict::Permit { .. }));
        let snap = c.baseline().snapshot();
        let base = maknae_authz_basic::Candidate::new(&snap, c.baseline().principal());
        let sensitive = SensitiveAuthorizer::new(snap.sensitive());
        let ops = c.operands_with(&base, &sensitive);
        assert!(matches!(
            compose_decide_cited(&[ops[0], ops[1], ops[2], &Refuses], &marked).verdict,
            Verdict::Deny { ref reason } if reason == "refuses"
        ));
    }

    fn state_poll(uid: u32) -> Request {
        crate::handler::build_control_request(
            uid,
            &maknae_config::AgentId::parse("hobi").unwrap(),
            &maknae_proto::ControlVerb::StatePoll {
                epoch: 0,
                received: 0,
                applied: maknae_proto::desired::Applied::Nothing,
            },
            maknae_security::Lane::Local,
        )
    }

    #[test]
    fn the_composition_permits_an_enrolled_agents_state_poll_and_every_mandatory_operand_abstains()
    {
        let (_g, c) = hobi_composition("state-poll");
        let r = state_poll(2001);
        assert!(matches!(c.decide(&r), Verdict::Permit { .. }));
        let snap = c.baseline().snapshot();
        let base = maknae_authz_basic::Candidate::new(&snap, c.baseline().principal());
        let sensitive = SensitiveAuthorizer::new(snap.sensitive());
        let ops = c.operands_with(&base, &sensitive);
        let mandatory: Vec<_> = ops[1..].iter().map(|o| o.backend_name()).collect();
        assert_eq!(
            mandatory,
            ["maknae-ceiling", "maknae-sensitive", "maknae-partition"]
        );
        for operand in &ops[1..] {
            assert_eq!(
                operand.decide(&r),
                Verdict::NotApplicable { note: None },
                "{}",
                operand.backend_name()
            );
        }
    }

    #[test]
    fn the_composition_denies_a_contained_agents_state_poll() {
        let (g, basic) = fixture(
            "state-poll-contained",
            READ_POLICY,
            Some("schema_version: 1\nbindings:\n  adversary:\n    - uid: 2001\n"),
        );
        basic.set_hosts(crate::test_fixtures::BTS_HOSTS);
        crate::test_fixtures::write_agent(&g.0, "hobi", "hobi-svc", 2001, "user");
        basic.install(basic.compile_from_file().unwrap());
        let c = Composition::new(basic, ceiling(Ceiling::baseline_for(US)));
        let d = c.decide_cited(&state_poll(2001));
        assert_eq!(
            d.verdict,
            Verdict::Deny {
                reason: "subject contained: role=adversary".into()
            }
        );
        assert_eq!(d.role, Some("adversary"));
    }
}
