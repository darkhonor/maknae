//! maknae-authz-basic — the RBAC PDP backend behind the `maknae-security`
//! seam (#85). Four code-defined roles (`admin`/`user`/`guest`/`adversary`)
//! decide four-valued verdicts from `authz.yaml` and `bindings.yaml`, per
//! request, deny-by-default, fail-closed. Spec:
//! `2026-08-26-maknae-authz-basic-design.md` (out-of-repo design spec; specs
//! never live in this repository).
//!
//! Composition: `maknaed` compiles the policy into a [`snapshot::Snapshot`] at
//! boot (#77, `maknae-kernel::boot_gate`) and decides every request from the
//! snapshot installed at the time; a reload installs a new one. The seam stays
//! policy-agnostic (ADR-0004).
#![forbid(unsafe_code)]

mod binding;
pub mod catalog;
mod decide;

/// The grantable term set, re-exported for cross-crate tripwires (#181).
pub fn grantable_actions() -> &'static [&'static str] {
    &decide::GRANTABLE_ACTIONS
}

mod role;
pub mod snapshot;
mod vocabulary;
pub use vocabulary::{class_name, compiled_set, ACTION_TERMS, CLASSES, KERNEL_TERMS};

use binding::UidMap;
pub use binding::{shown, AgentRefusal, IdentityProblem, ListedSubject, SubjectState};
use snapshot::Snapshot;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

pub(crate) const USER_GRANTABLE: [&str; 13] = maknae_config::View::UserGrantable.names();

/// Subject attribute key for the authenticated uid (pinned for #77; ADR-0018:
/// the per-request authorization principal is the uid, from peer-cred).
pub const SUBJECT_UID_KEY: &str = decide::SUBJECT_UID;
/// Resource attribute key carrying the (already-resolved) filesystem path for
/// `fs.*` actions (spec §4.4).
pub const RESOURCE_PATH_KEY: &str = decide::RESOURCE_PATH;
pub const RESOURCE_CONVERSATION_OWNER_KEY: &str = decide::RESOURCE_CONVERSATION_OWNER;
pub const RESOURCE_CONVERSATION_STATE_KEY: &str = decide::RESOURCE_CONVERSATION_STATE;
pub const RESOURCE_CONVERSATION_EXTENDS_KEY: &str = decide::RESOURCE_CONVERSATION_EXTENDS;
pub const CONVERSATION_ACTIVE: &str = decide::CONVERSATION_ACTIVE;
pub const CONVERSATION_UNKNOWN: &str = decide::CONVERSATION_UNKNOWN;
pub const CONVERSATION_ERROR: &str = decide::CONVERSATION_ERROR;
pub const EXTENDS_RETRY: &str = decide::EXTENDS_RETRY;
pub const EXTENDS_ADVANCE: &str = decide::EXTENDS_ADVANCE;
pub const EXTENDS_REWRITE: &str = decide::EXTENDS_REWRITE;

/// Why loading or compiling the policy refused (all fail-closed; §3a). The
/// daemon's boot gate (#77) surfaces this as a boot refusal, a reload as a
/// refused reload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthzBasicError {
    /// The policy file failed the hardened load (ownership/mode/symlink/
    /// grammar) — the message is `AuthzError`'s rendering.
    Load(String),
    /// `bindings.yaml` is refused as a whole (unknown role, an entry twice in
    /// one list, a `uid:` entry outside `adversary`, a failed account lookup).
    Bindings(String),
    /// A `roles:` key names something that is not a role in the closed
    /// vocabulary (#162). Carries the offending key.
    UnknownRole(String),
    /// A `roles:`/`destinations:` key names a STRUCTURAL role (`guest`,
    /// `adversary`) that takes no grants. Distinct from `UnknownRole` on
    /// purpose: "takes none" and "does not exist" are different operator
    /// problems, and collapsing them would tell an operator their correct
    /// spelling was a typo. *(Corrected 2026-09-09, #172: `user` left this
    /// set; it holds the content-plane term.)*
    RoleNotSupportedYet(String),
    /// A `roles:` allow/deny list names a term outside `GRANTABLE_ACTIONS`
    /// (#162). Carries the offending term.
    UnknownActionTerm(String),
    /// A `roles:` list names a grantable term that THIS role may not hold
    /// (#172, #170: `user` may hold the session terms only; the admin disclosure
    /// terms are admin-only, ADR-0010 decision 4 as superseded 2026-09-08).
    TermNotGrantableForRole {
        role: String,
        term: String,
    },
    /// A `subjects:` list names no family or term in the action vocabulary.
    UnknownAction(String),
    /// A `subjects:` list names a `kernel` or `liveness` family or term.
    UngrantableAction(String),
    /// A list names `fs.stat`, which is decided as `fs.read` (#161 M15).
    DecidedAsRead(String),
    /// An account lookup for a `subjects:` name failed.
    SubjectLookup(String),
    /// Two `subjects:` names resolve to one account.
    DuplicateSubjectUid {
        uid: u32,
        names: (String, String),
    },
    /// A host lookup an enrollment or a `taskers:` entry needs failed.
    AgentLookup(String),
    /// An agent's service account is bound to `admin` in `bindings.yaml`.
    AgentAccountAdmin {
        agent: String,
        account: String,
    },
    /// An enrolled agent's uid is also an `authz.yaml` `subjects:` entry.
    AgentPolicyTwice {
        agent: String,
        account: String,
        name: String,
    },
    /// An agent's `actions.deny` names a term of the built-in tasks right's session half.
    AgentDeniesTasksRight {
        agent: String,
        action: String,
    },
    /// The snapshot compiler refused the policy against the persisted identity
    /// layer or the vocabulary.
    Compile(snapshot::CompileError),
    PromptWithoutNew {
        scope: String,
    },
}

impl std::fmt::Display for AuthzBasicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthzBasicError::Load(m) => write!(f, "authz policy load refused: {m}"),
            AuthzBasicError::Bindings(m) => write!(f, "authz bindings invalid: {m}"),
            AuthzBasicError::SubjectLookup(m) => write!(f, "authz subjects: {m}"),
            AuthzBasicError::UnknownRole(k) => {
                write!(f, "authz roles: unknown role `{k}`")
            }
            AuthzBasicError::RoleNotSupportedYet(k) => write!(
                f,
                "authz roles: role `{k}` takes no grants (guest and adversary are structural)"
            ),
            AuthzBasicError::UnknownActionTerm(t) => write!(
                f,
                "authz roles: `{t}` is not a grantable action term (grantable: {})",
                decide::GRANTABLE_ACTIONS.join(", ")
            ),
            AuthzBasicError::TermNotGrantableForRole { role, term } => write!(
                f,
                "authz roles: `{term}` is not grantable to role `{role}` (admin: {}; user: {})",
                decide::GRANTABLE_ACTIONS.join(", "),
                USER_GRANTABLE.join(", ")
            ),
            AuthzBasicError::UnknownAction(a) => {
                write!(f, "authz subjects: `{a}` names no action family or term")
            }
            AuthzBasicError::DecidedAsRead(a) => write!(
                f,
                "authz: `{a}` is decided as `fs.read` (#161 M15) and no list may name it; name `fs.read`"
            ),
            AuthzBasicError::UngrantableAction(a) => write!(
                f,
                "authz subjects: `{a}` is a kernel or liveness action and no list may name it"
            ),
            AuthzBasicError::DuplicateSubjectUid { uid, names: (a, b) } => write!(
                f,
                "authz subjects: `{a}` and `{b}` resolve to the same uid {uid}"
            ),
            AuthzBasicError::AgentLookup(m) => write!(f, "authz agents: {m}"),
            AuthzBasicError::AgentAccountAdmin { agent, account } => write!(
                f,
                "authz agents: the service account {account} of agent `{agent}` is bound to admin in bindings.yaml; an agent never holds admin"
            ),
            AuthzBasicError::AgentPolicyTwice {
                agent,
                account,
                name,
            } => write!(
                f,
                "authz subjects: `{name}` is the account of agent `{agent}` ({account}); an agent's policy lives only in agents/{agent}/policy.yaml"
            ),
            AuthzBasicError::AgentDeniesTasksRight { agent, action } => write!(
                f,
                "authz agents: agents/{agent}/policy.yaml denies `{action}`, but every agent holds {} to work its tasks",
                tasks_right_action_list()
            ),
            AuthzBasicError::Compile(e) => write!(f, "authz {e}"),
            AuthzBasicError::PromptWithoutNew { scope } => write!(
                f,
                "`{scope}`: session.prompt needs session.new (a person who can prompt must be able to open a conversation)"
            ),
        }
    }
}

impl std::error::Error for AuthzBasicError {}

fn tasks_right_action_list() -> String {
    match maknae_config::TASKS_RIGHT_ACTIONS {
        [a, b, c, d, e, f] => format!("{a}, {b}, {c}, {d}, {e} and {f}"),
    }
}

/// The RBAC PDP backend: the enrolled principal and the compiled policy
/// snapshot every decision reads. `paths` and `digest` are what a reload loads
/// and compiles with; nothing reads the files per request.
#[derive(Debug)]
pub struct BasicAuthorizer {
    principal: RwLock<Arc<maknae_config::Principal>>,
    paths: PolicyPaths,
    digest: fn(&[u8]) -> [u8; 48],
    snapshot: RwLock<Arc<Snapshot>>,
    live_turn: LiveTurnLock,
    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    evaluation_gate: Option<Arc<EvaluationGate>>,
    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    decision_log: std::sync::Mutex<Option<DecisionLog>>,
}

/// Each decided subject uid and the thread that decided it.
#[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
pub type DecisionLog = Vec<(u32, std::thread::ThreadId)>;

/// A baseline's live turn: every composed decision shares it, and a live install
/// takes it alone. Only a baseline owns one, so a [`LiveTurn`] is always a baseline's.
#[derive(Debug)]
pub struct LiveTurnLock(RwLock<()>);

/// The live turn, held exclusively; every live install requires one.
pub struct LiveTurn<'a> {
    _held: std::sync::RwLockWriteGuard<'a, ()>,
    of: &'a LiveTurnLock,
}

impl LiveTurnLock {
    fn new() -> Self {
        Self(RwLock::new(()))
    }

    /// A lock owned by no baseline, for unit tests of the other live holders.
    #[cfg(all(unix, feature = "hermetic-test-seam"))]
    pub fn hermetic() -> Self {
        Self::new()
    }

    /// Held for the length of one decision.
    pub fn share(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` while any decision or another install holds the turn.
    pub fn try_take(&self) -> Option<LiveTurn<'_>> {
        let held = match self.0.try_write() {
            Ok(held) => held,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(LiveTurn {
            _held: held,
            of: self,
        })
    }

    pub fn holds(&self, turn: &LiveTurn<'_>) -> bool {
        std::ptr::eq(self, turn.of)
    }
}

/// Parks each evaluation after it has decided on its snapshot and before it
/// cites: `arrived`, then `release`.
#[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
#[derive(Debug)]
pub struct EvaluationGate {
    pub arrived: std::sync::Barrier,
    pub release: std::sync::Barrier,
}

impl BasicAuthorizer {
    pub fn from_snapshot(
        principal: maknae_config::Principal,
        paths: PolicyPaths,
        digest: fn(&[u8]) -> [u8; 48],
        snapshot: Arc<Snapshot>,
    ) -> Self {
        Self {
            principal: RwLock::new(Arc::new(principal)),
            paths,
            digest,
            snapshot: RwLock::new(snapshot),
            live_turn: LiveTurnLock::new(),
            #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
            evaluation_gate: None,
            #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
            decision_log: std::sync::Mutex::new(None),
        }
    }

    /// The installed snapshot. The read guard is released before this returns,
    /// so an evaluation never holds the lock.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The hot swap: the next decision reads `snapshot`; a decision already
    /// holding the previous one finishes on it.
    pub fn install(&self, snapshot: Arc<Snapshot>) {
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = snapshot;
    }

    /// The installed principal; the read guard is released before this returns.
    fn current_principal(&self) -> Arc<maknae_config::Principal> {
        self.principal
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The next decision reads `principal`; a decision holding the previous one
    /// finishes on it.
    fn install_principal(&self, principal: maknae_config::Principal) {
        *self
            .principal
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(principal);
    }

    fn decide_on(
        &self,
        snap: &Snapshot,
        principal: &maknae_config::Principal,
        req: &maknae_security::Request,
    ) -> maknae_security::Decided {
        let d = decide::decide_loaded_cited(snap.loaded(), principal, req);
        #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
        if let Some(log) = self
            .decision_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            log.push((logged_uid(req), std::thread::current().id()));
        }
        #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
        if let Some(gate) = &self.evaluation_gate {
            gate.arrived.wait();
            gate.release.wait();
        }
        cited_on(snap, d)
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    fn set_decision_log(&self, log: Option<DecisionLog>) {
        *self
            .decision_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = log;
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    fn read_decision_log(&self) -> DecisionLog {
        self.decision_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default()
    }

    /// The file-based evaluator the snapshot path must agree with.
    #[cfg(test)]
    fn decide_oracle(
        &self,
        source: &PolicySource,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        match tests::oracle::assemble(source) {
            Ok(lp) => decide::decide_loaded_with_role(&lp, &self.current_principal(), req),
            Err(_) => (maknae_security::Verdict::Indeterminate, None),
        }
    }
}

#[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
fn logged_uid(req: &maknae_security::Request) -> u32 {
    match req.subject.0.get(decide::SUBJECT_UID) {
        Some(maknae_security::AttrValue::Int(u)) => u32::try_from(*u).unwrap_or(u32::MAX),
        _ => u32::MAX,
    }
}

fn cited_on(snap: &Snapshot, d: decide::Decided) -> maknae_security::Decided {
    maknae_security::Decided {
        verdict: d.verdict,
        role: d.role,
        rule: d.cited.as_ref().and_then(|c| snap.cite(c)),
    }
}

/// Decides on a compiled snapshot that need not be the installed one.
pub struct Candidate<'a> {
    snapshot: &'a Snapshot,
    principal: maknae_config::Principal,
}

impl<'a> Candidate<'a> {
    pub fn new(snapshot: &'a Snapshot, principal: maknae_config::Principal) -> Self {
        Self {
            snapshot,
            principal,
        }
    }
}

impl maknae_security::Authorizer for Candidate<'_> {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.decide_cited(req).verdict
    }

    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.decide_cited(req).into()
    }

    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        cited_on(
            self.snapshot,
            decide::decide_loaded_cited(self.snapshot.loaded(), &self.principal, req),
        )
    }

    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        maknae_security::decide_each_cited(self, reqs)
    }
}

/// Where the policy files live: `authz.yaml` (grants, denies, roles), `bindings.yaml`
/// (identity), `sensitive.yaml` (the host list) and the `agents/` directory under
/// `config_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPaths {
    pub authz: PathBuf,
    pub bindings: PathBuf,
    pub sensitive: PathBuf,
    pub config_dir: PathBuf,
    pub grammar_vendor: PathBuf,
}

impl PolicyPaths {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            authz: dir.join("authz.yaml"),
            bindings: dir.join(maknae_config::BINDINGS_FILE),
            sensitive: dir.join(maknae_config::SENSITIVE_FILE),
            config_dir: dir.to_path_buf(),
            grammar_vendor: PathBuf::from(maknae_config::VENDOR_GRAMMAR_DIR),
        }
    }

    pub fn with_grammar_vendor(mut self, vendor: impl Into<PathBuf>) -> Self {
        self.grammar_vendor = vendor.into();
        self
    }

    fn agent_policy(&self, id: &str) -> PathBuf {
        self.config_dir
            .join(maknae_config::AGENTS_DIR)
            .join(id)
            .join(maknae_config::POLICY_FILE)
    }
}

fn utf8(p: &Path) -> Result<String, AuthzBasicError> {
    p.to_str()
        .map(str::to_string)
        .ok_or_else(|| AuthzBasicError::Load(format!("policy path {} is not UTF-8", p.display())))
}

pub type AccountLookup = fn(u32) -> Result<Option<maknae_io::HostAccount>, String>;
pub type DaemonLookup = fn() -> Result<maknae_io::DaemonFacts, String>;
pub type GroupLookup = fn(&str) -> Result<Option<u32>, String>;

#[derive(Clone, Copy, Debug)]
pub struct HostLookups {
    pub account: AccountLookup,
    pub daemons: DaemonLookup,
    pub group: GroupLookup,
}

impl HostLookups {
    pub const HOST: HostLookups = HostLookups {
        account: host_account,
        daemons: daemon_facts,
        group: group_gid,
    };
}

fn host_account(uid: u32) -> Result<Option<maknae_io::HostAccount>, String> {
    maknae_io::host_account(uid).map_err(|e| e.to_string())
}

fn daemon_facts() -> Result<maknae_io::DaemonFacts, String> {
    maknae_io::daemon_facts().map_err(|e| e.to_string())
}

fn group_gid(name: &str) -> Result<Option<u32>, String> {
    maknae_io::group_gid(name).map_err(|e| e.to_string())
}

/// What a file load made of `agents/`: computed once with host lookups, and reused by a
/// live identity edit, which can only drop an agent its bindings now name.
#[derive(Debug, Clone, Default)]
struct AgentOutcome {
    load: maknae_config::AgentsLoad,
    enrolled:
        std::collections::BTreeMap<maknae_config::AgentId, (u32, String, maknae_config::AgentRole)>,
    problems: Vec<IdentityProblem>,
    taskers: decide::AgentTaskers,
    boards: decide::AgentBoards,
}

struct Parts {
    policy: maknae_config::AuthzPolicy,
    bindings: maknae_config::Bindings,
    sensitive: Arc<maknae_config::SensitiveList>,
    tools: Arc<maknae_config::ToolsCatalog>,
    grammars: Arc<maknae_config::GrammarSet>,
    lookups: Lookups,
    lookup: NssLookup,
    hosts: HostLookups,
    agents: Agents,
    principal: maknae_config::Principal,
    paths: PolicyPaths,
}

enum Agents {
    Load(maknae_config::AgentsLoad),
    Kept(AgentOutcome),
}

/// A loaded, validated `authz.yaml`, `bindings.yaml` and `agents/` with the bound
/// usernames resolved to uids: the policy input the snapshot compiler takes.
#[derive(Debug, Clone)]
pub struct PolicySource {
    policy: maknae_config::AuthzPolicy,
    bindings: maknae_config::Bindings,
    sensitive: Arc<maknae_config::SensitiveList>,
    tools: Arc<maknae_config::ToolsCatalog>,
    grammars: Arc<maknae_config::GrammarSet>,
    lookups: Lookups,
    lookup: NssLookup,
    hosts: HostLookups,
    resolved: binding::Resolved,
    agents: AgentOutcome,
    problems: Vec<IdentityProblem>,
    subjects: decide::SubjectGrants,
    principal: maknae_config::Principal,
    paths: PolicyPaths,
    policy_source: String,
    identity_source: String,
}

type Lookups = std::collections::BTreeMap<String, Option<u32>>;

type NssLookup = fn(&str) -> Result<Option<u32>, i32>;

impl PolicySource {
    /// The production loaders (root-owned, `mode & 0o027 == 0`, symlink-refused) for
    /// every file, then one getpwnam per bound username and eager validation.
    pub fn load(
        paths: PolicyPaths,
        principal: maknae_config::Principal,
    ) -> Result<Self, AuthzBasicError> {
        let policy = maknae_config::load_authz(&paths.authz)
            .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let bindings = maknae_config::load_bindings(&paths.bindings)
            .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let agents = maknae_config::load_agents(&paths.config_dir)
            .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let sensitive = maknae_config::load_host_sensitive(&paths.sensitive)
            .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let grammars = maknae_config::load_grammars(&paths.config_dir, &paths.grammar_vendor)
            .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let tools = maknae_config::ToolsCatalog::load(&paths.config_dir, &grammars)
            .map_err(tools_load_error)?;
        Self::resolved_from(
            policy,
            bindings,
            sensitive,
            tools,
            grammars,
            agents,
            lookup_uid,
            HostLookups::HOST,
            principal,
            paths,
        )
    }

    #[cfg(all(unix, feature = "hermetic-test-seam"))]
    pub fn load_with_requirement(
        paths: PolicyPaths,
        principal: maknae_config::Principal,
        req: maknae_config::TargetRequired,
    ) -> Result<Self, AuthzBasicError> {
        Self::load_with_hosts(paths, principal, req, HostLookups::HOST)
    }

    #[cfg(all(unix, feature = "hermetic-test-seam"))]
    pub fn load_with_hosts(
        paths: PolicyPaths,
        principal: maknae_config::Principal,
        req: maknae_config::TargetRequired,
        hosts: HostLookups,
    ) -> Result<Self, AuthzBasicError> {
        let policy = maknae_config::load_authz_with_requirement(&paths.authz, req.clone())
            .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let bindings = maknae_config::load_bindings_with_requirement(&paths.bindings, req.clone())
            .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let dir = maknae_io::AnchorRequired {
            owner: req.owner,
            mode_mask: req.mode_mask,
        };
        let agents =
            maknae_config::load_agents_with_requirement(&paths.config_dir, dir, req.clone())
                .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let sensitive =
            maknae_config::load_host_sensitive_with_requirement(&paths.sensitive, req.clone())
                .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let grammars = maknae_config::load_grammars_with_requirement(
            &paths.config_dir,
            &paths.grammar_vendor,
            maknae_config::GrammarRequirement::from_member(req.clone()),
        )
        .map_err(|e| AuthzBasicError::Load(e.to_string()))?;
        let tools =
            maknae_config::ToolsCatalog::load_with_requirement(&paths.config_dir, req, &grammars)
                .map_err(tools_load_error)?;
        Self::resolved_from(
            policy, bindings, sensitive, tools, grammars, agents, lookup_uid, hosts, principal,
            paths,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolved_from(
        policy: maknae_config::AuthzPolicy,
        bindings: maknae_config::Bindings,
        sensitive: maknae_config::SensitiveList,
        tools: maknae_config::ToolsCatalog,
        grammars: maknae_config::GrammarSet,
        agents: maknae_config::AgentsLoad,
        lookup: NssLookup,
        hosts: HostLookups,
        principal: maknae_config::Principal,
        paths: PolicyPaths,
    ) -> Result<Self, AuthzBasicError> {
        let lookups =
            resolve_uid_map_with(&policy, &bindings, &tasker_names(&agents), classify(lookup))?;
        Self::from_lookups(Parts {
            policy,
            bindings,
            sensitive: Arc::new(sensitive),
            tools: Arc::new(tools),
            grammars: Arc::new(grammars),
            lookups,
            lookup,
            hosts,
            agents: Agents::Load(agents),
            principal,
            paths,
        })
    }

    /// Reads no file: the host list is empty until [`PolicySource::with_sensitive`].
    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    pub fn from_parts(
        policy: maknae_config::AuthzPolicy,
        bindings: maknae_config::Bindings,
        uid_map: std::collections::BTreeMap<String, u32>,
        agents: maknae_config::AgentsLoad,
        principal: maknae_config::Principal,
        paths: PolicyPaths,
    ) -> Result<Self, AuthzBasicError> {
        Self::parts_with(
            policy,
            bindings,
            uid_map,
            agents,
            HostLookups::HOST,
            principal,
            paths,
        )
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    pub fn from_parts_with_hosts(
        policy: maknae_config::AuthzPolicy,
        bindings: maknae_config::Bindings,
        uid_map: std::collections::BTreeMap<String, u32>,
        agents: maknae_config::AgentsLoad,
        hosts: HostLookups,
        principal: maknae_config::Principal,
        paths: PolicyPaths,
    ) -> Result<Self, AuthzBasicError> {
        Self::parts_with(policy, bindings, uid_map, agents, hosts, principal, paths)
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    fn parts_with(
        policy: maknae_config::AuthzPolicy,
        bindings: maknae_config::Bindings,
        uid_map: std::collections::BTreeMap<String, u32>,
        agents: maknae_config::AgentsLoad,
        hosts: HostLookups,
        principal: maknae_config::Principal,
        paths: PolicyPaths,
    ) -> Result<Self, AuthzBasicError> {
        let lookups = uid_map.into_iter().map(|(n, u)| (n, Some(u))).collect();
        Self::from_lookups(Parts {
            policy,
            bindings,
            sensitive: Arc::new(maknae_config::SensitiveList::empty()),
            tools: Arc::new(maknae_config::ToolsCatalog::empty()),
            grammars: Arc::new(maknae_config::GrammarSet::empty()),
            lookups,
            lookup: lookup_uid,
            hosts,
            agents: Agents::Load(agents),
            principal,
            paths,
        })
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    pub fn with_sensitive(mut self, sensitive: maknae_config::SensitiveList) -> Self {
        self.sensitive = Arc::new(sensitive);
        self
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    pub fn with_tools(mut self, tools: maknae_config::ToolsCatalog) -> Self {
        self.tools = Arc::new(tools);
        self.problems = self.problems_with_tools();
        self
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    fn problems_with_tools(&self) -> Vec<IdentityProblem> {
        self.resolved
            .problems
            .iter()
            .chain(&self.agents.problems)
            .cloned()
            .chain(tool_problems(
                &self.policy,
                &self.agents,
                &self.tools,
                &self.grammars,
            ))
            .collect()
    }

    fn from_lookups(parts: Parts) -> Result<Self, AuthzBasicError> {
        let Parts {
            policy,
            bindings,
            sensitive,
            tools,
            grammars,
            lookups,
            lookup,
            hosts,
            agents,
            principal,
            paths,
        } = parts;
        let policy_source = utf8(&paths.authz)?;
        let identity_source = utf8(&paths.bindings)?;
        let uid_of = found(&lookups);
        let resolved = binding::resolve_subjects(&bindings, &uid_of)
            .map_err(|e| AuthzBasicError::Bindings(e.to_string()))?;
        validate_grants(&policy.action_grants)?;
        validate_destinations(&policy.destinations)?;
        let mut subjects = validate_subjects(&policy, &lookups)?;
        let agents = match agents {
            Agents::Load(load) => enroll(load, hosts, &principal, &bindings, &uid_of)?,
            Agents::Kept(kept) => rebound(kept, &bindings, &uid_of)?,
        };
        let agents = AgentOutcome {
            taskers: resolve_taskers(&agents.load, &lookups, &agents.enrolled),
            boards: resolve_boards(&agents.load, &agents.enrolled),
            ..agents
        };
        agent_subjects(&agents, &mut subjects)?;
        let problems = resolved
            .problems
            .iter()
            .chain(&agents.problems)
            .cloned()
            .chain(tool_problems(&policy, &agents, &tools, &grammars))
            .collect();
        Ok(Self {
            policy,
            bindings,
            sensitive,
            tools,
            grammars,
            lookups,
            lookup,
            hosts,
            resolved,
            agents,
            problems,
            subjects,
            principal,
            paths,
            policy_source,
            identity_source,
        })
    }

    /// Blocking: one getpwnam per bound username, and the host account of each enrollment.
    pub fn with_bindings(
        &self,
        bindings: maknae_config::Bindings,
    ) -> Result<Self, AuthzBasicError> {
        let lookups = resolve_uid_map_with(
            &self.policy,
            &bindings,
            &tasker_names(&self.agents.load),
            classify(self.lookup),
        )?;
        Self::from_lookups(Parts {
            policy: self.policy.clone(),
            bindings,
            sensitive: Arc::clone(&self.sensitive),
            tools: Arc::clone(&self.tools),
            grammars: Arc::clone(&self.grammars),
            lookups,
            lookup: self.lookup,
            hosts: self.hosts,
            agents: Agents::Load(self.agents.load.clone()),
            principal: self.principal.clone(),
            paths: self.paths.clone(),
        })
    }

    /// Blocking only for a name this load never looked up; the rest reuse its answers.
    pub fn with_live_bindings(
        &self,
        bindings: maknae_config::Bindings,
    ) -> Result<Self, AuthzBasicError> {
        self.with_live_bindings_using(bindings, classify(self.lookup))
    }

    fn with_live_bindings_using(
        &self,
        bindings: maknae_config::Bindings,
        lookup: impl Fn(&str) -> Lookup,
    ) -> Result<Self, AuthzBasicError> {
        let lookups = resolve_uid_map_with(
            &self.policy,
            &bindings,
            &tasker_names(&self.agents.load),
            |n| self.lookups.get(n).map_or_else(|| lookup(n), |&r| r.into()),
        )?;
        self.with_bindings_resolved(bindings, lookups)
    }

    fn with_bindings_resolved(
        &self,
        bindings: maknae_config::Bindings,
        lookups: Lookups,
    ) -> Result<Self, AuthzBasicError> {
        Self::from_lookups(Parts {
            policy: self.policy.clone(),
            bindings,
            sensitive: Arc::clone(&self.sensitive),
            tools: Arc::clone(&self.tools),
            grammars: Arc::clone(&self.grammars),
            lookups,
            lookup: self.lookup,
            hosts: self.hosts,
            agents: Agents::Kept(self.agents.clone()),
            principal: self.principal.clone(),
            paths: self.paths.clone(),
        })
    }

    /// Every later resolution of this source asks `lookup` instead of the host.
    #[cfg(all(unix, feature = "hermetic-test-seam"))]
    pub fn set_lookup(&mut self, lookup: fn(&str) -> Result<Option<u32>, i32>) {
        self.lookup = lookup;
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    pub fn set_account_lookup(&mut self, lookup: AccountLookup) {
        self.hosts.account = lookup;
    }

    #[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
    pub fn set_group_lookup(&mut self, lookup: GroupLookup) {
        self.hosts.group = lookup;
    }

    pub fn policy(&self) -> &maknae_config::AuthzPolicy {
        &self.policy
    }

    pub fn bindings(&self) -> &maknae_config::Bindings {
        &self.bindings
    }

    pub fn sensitive(&self) -> &Arc<maknae_config::SensitiveList> {
        &self.sensitive
    }

    pub fn tools(&self) -> &Arc<maknae_config::ToolsCatalog> {
        &self.tools
    }

    pub fn grammars(&self) -> &maknae_config::GrammarSet {
        &self.grammars
    }

    pub fn principal(&self) -> &maknae_config::Principal {
        &self.principal
    }

    pub fn paths(&self) -> &PolicyPaths {
        &self.paths
    }

    pub fn agent_uid(&self, id: &str) -> Option<u32> {
        self.agents
            .enrolled
            .iter()
            .find(|(a, _)| a.as_str() == id)
            .map(|(_, (uid, _, _))| *uid)
    }

    pub(crate) fn policy_source(&self) -> &str {
        &self.policy_source
    }

    pub(crate) fn subject_grants(&self) -> &decide::SubjectGrants {
        &self.subjects
    }

    pub(crate) fn agent_uids(&self) -> decide::AgentUids {
        decide::AgentUids(
            self.agents
                .enrolled
                .iter()
                .map(|(id, (uid, _, _))| (*uid, id.as_str().to_string()))
                .collect(),
        )
    }

    pub(crate) fn agent_taskers(&self) -> &decide::AgentTaskers {
        &self.agents.taskers
    }

    pub(crate) fn agent_boards(&self) -> &decide::AgentBoards {
        &self.agents.boards
    }

    pub(crate) fn agent_policies(
        &self,
    ) -> impl Iterator<Item = (&str, PathBuf, &maknae_config::AgentPolicy)> {
        self.agents
            .load
            .policies
            .iter()
            .filter(|p| self.agents.enrolled.contains_key(&p.id))
            .map(|p| (p.id.as_str(), self.paths.agent_policy(p.id.as_str()), p))
    }

    #[cfg(test)]
    pub(crate) fn uid_map(&self) -> UidMap {
        found(&self.lookups)
    }

    #[cfg(test)]
    fn lookups_for_test(&self) -> Lookups {
        self.lookups.clone()
    }

    /// The subjects and enrollments this load could not take as written; each is decided
    /// alone.
    pub fn identity_problems(&self) -> &[IdentityProblem] {
        &self.problems
    }

    /// Whether this load asked for `name`, found or absent.
    pub fn answered(&self, name: &str) -> bool {
        self.lookups.contains_key(name)
    }

    /// The `adversary:` names this load could not resolve, in problem order.
    pub fn unresolved_adversaries(&self) -> Vec<String> {
        self.resolved
            .problems
            .iter()
            .filter_map(|p| match p {
                IdentityProblem::UnresolvedAdversary { name } => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    /// `bindings_sha384` is `None` iff `bindings.yaml` has no `bindings:` key. Subjects are
    /// in uid order, as `identity::extract` produces them, so an unchanged load compares
    /// equal to its persisted layer.
    pub fn identity_layer(
        &self,
        label: &str,
        bindings_sha384: Option<[u8; 48]>,
    ) -> maknae_graph::identity::IdentityLayer {
        let mut subjects: Vec<maknae_graph::identity::SubjectEntry> = self
            .resolved
            .subjects
            .iter()
            .map(|(uid, role, name)| maknae_graph::identity::SubjectEntry {
                uid: *uid,
                name: name.clone(),
                role: role.key().into(),
            })
            .collect();
        for (uid, account, role) in self.agents.enrolled.values() {
            if !subjects.iter().any(|s| s.uid == *uid) {
                subjects.push(maknae_graph::identity::SubjectEntry {
                    uid: *uid,
                    name: account.clone(),
                    role: role.key().into(),
                });
            }
        }
        subjects.sort_by_key(|s| s.uid);
        maknae_graph::identity::IdentityLayer {
            source: self.identity_source.clone(),
            label: label.into(),
            bindings_sha384,
            subjects,
            aliases: std::collections::BTreeMap::new(),
            agents: self
                .agents
                .enrolled
                .iter()
                .map(|(id, (uid, _, _))| (id.as_str().to_string(), *uid))
                .collect(),
        }
        .with_claims(self.resolved.adversary_names.clone())
    }

    /// `authz.yaml`'s top-level sections, `"bindings"` from `bindings.yaml` when it has
    /// the key, `"sensitive"` from `sensitive.yaml`, `"tools"` from `tools.yaml`, its `tools.d/`
    /// drop-ins and the grammars its enabled entries name (authored documents, disabled
    /// entries included), `"agents.<id>"` for each enrolled
    /// agent's `policy.yaml` and `"agents.<id>#tasks-right"` for every enrolled agent,
    /// each canonical JSON through the caller's digest, by key.
    pub fn section_digests(
        &self,
        digest: fn(&[u8]) -> [u8; 48],
    ) -> std::collections::BTreeMap<String, [u8; 48]> {
        let mut out: std::collections::BTreeMap<String, [u8; 48]> = self
            .policy
            .sections()
            .map(|(k, v)| (k.to_string(), digest(v.as_bytes())))
            .collect();
        if let Some(b) = self.bindings.section_canonical() {
            out.insert("bindings".into(), digest(b.as_bytes()));
        }
        out.insert(
            "sensitive".into(),
            digest(self.sensitive.canonical().as_bytes()),
        );
        out.insert("tools".into(), digest(self.tools.canonical().as_bytes()));
        for (id, _, p) in self.agent_policies() {
            out.insert(format!("agents.{id}"), digest(p.canonical.as_bytes()));
        }
        let right = digest(maknae_config::tasks_right_canonical().as_bytes());
        for id in self.agents.enrolled.keys() {
            out.insert(format!("agents.{}#tasks-right", id.as_str()), right);
        }
        out
    }
}

fn tools_load_error(e: maknae_config::ToolsError) -> AuthzBasicError {
    AuthzBasicError::Load(e.to_string())
}

fn tool_problems(
    policy: &maknae_config::AuthzPolicy,
    agents: &AgentOutcome,
    tools: &maknae_config::ToolsCatalog,
    grammars: &maknae_config::GrammarSet,
) -> Vec<IdentityProblem> {
    let grammar_files = grammars
        .disabled
        .iter()
        .map(|d| IdentityProblem::ToolEntryDisabled {
            entry: format!("{}/{}", maknae_config::GRAMMARS_DIR, d.file),
            reason: d.reason.clone(),
        });
    let grammar_shapes = grammars.grammars.iter().flat_map(|(program, g)| {
        g.disabled
            .iter()
            .map(move |(shape, reason)| IdentityProblem::ToolEntryDisabled {
                entry: format!("{}/{program}.yaml#{shape}", maknae_config::GRAMMARS_DIR),
                reason: reason.clone(),
            })
    });
    let disabled = grammar_files
        .chain(grammar_shapes)
        .chain(
            tools
                .disabled()
                .iter()
                .map(|d| IdentityProblem::ToolEntryDisabled {
                    entry: d.entry.clone(),
                    reason: d.reason.clone(),
                }),
        );
    let subjects = policy.subjects.iter().filter_map(|(name, s)| {
        Some((
            format!("subjects.{name}.permissions"),
            s.permissions.as_ref()?,
        ))
    });
    let roles = policy.action_grants.iter().map(|(role, g)| {
        (
            format!("roles.{role}.permissions"),
            (g.permissions.deny(), g.permissions.deny_sources()),
            (g.permissions.allow(), g.permissions.allow_sources()),
        )
    });
    let agent_lists = agents
        .load
        .policies
        .iter()
        .filter(|p| agents.enrolled.contains_key(&p.id))
        .filter_map(|p| {
            Some((
                format!("agents.{}.permissions", p.id.as_str()),
                p.entry.permissions.as_ref()?,
            ))
        });
    let site = std::iter::once((
        "permissions".to_string(),
        (&policy.deny[..], policy.deny_sources()),
        (&policy.allow[..], policy.allow_sources()),
    ));
    type Listed<'p> = (&'p [maknae_config::Pattern], &'p [String]);
    fn own(
        (section, p): (String, &maknae_config::SubjectPermissions),
    ) -> (String, Listed<'_>, Listed<'_>) {
        (
            section,
            (&p.deny[..], p.deny_sources()),
            (&p.allow[..], p.allow_sources()),
        )
    }
    let lists = site
        .chain(subjects.map(own))
        .chain(roles)
        .chain(agent_lists.map(own))
        .flat_map(|(section, deny, allow)| {
            [
                (format!("{section}.deny"), deny.0, deny.1),
                (format!("{section}.allow"), allow.0, allow.1),
            ]
        });
    let unknown = lists.flat_map(|(section, patterns, sources)| {
        patterns
            .iter()
            .zip(sources)
            .filter_map(move |(pattern, source)| {
                let source = format!("{section} {source}");
                match pattern {
                    maknae_config::Pattern::Tool(t) => match tools.entry(&t.entry) {
                        None => Some(IdentityProblem::ToolGrantUnknownEntry { source }),
                        Some(e) => match e.commands.get(&t.program) {
                            None => Some(IdentityProblem::ToolGrantUnknownProgram { source }),
                            Some(command) => match (&t.target, &command.form) {
                                (
                                    maknae_config::ToolTarget::Shape(pattern),
                                    maknae_config::CommandForm::Grammar { shapes, .. },
                                ) if !shapes.keys().any(|name| pattern.matches(name)) => {
                                    Some(IdentityProblem::ToolGrantUnknownShape { source })
                                }
                                (
                                    maknae_config::ToolTarget::Shape(_),
                                    maknae_config::CommandForm::Positional(_)
                                    | maknae_config::CommandForm::Open,
                                ) => Some(IdentityProblem::ToolGrantUnknownShape { source }),
                                (
                                    maknae_config::ToolTarget::Args(_),
                                    maknae_config::CommandForm::Grammar { .. },
                                ) => Some(IdentityProblem::ToolGrantFormMismatch { source }),
                                (
                                    maknae_config::ToolTarget::Shape(_),
                                    maknae_config::CommandForm::Grammar { .. },
                                )
                                | (
                                    maknae_config::ToolTarget::Args(_),
                                    maknae_config::CommandForm::Positional(_)
                                    | maknae_config::CommandForm::Open,
                                ) => None,
                            },
                        },
                    },
                    maknae_config::Pattern::Read(_) | maknae_config::Pattern::Write(_) => None,
                }
            })
    });
    disabled.chain(unknown).collect()
}

fn tasker_names(load: &maknae_config::AgentsLoad) -> Vec<String> {
    load.policies
        .iter()
        .flat_map(|p| p.taskers.iter().flatten())
        .filter_map(|t| match t {
            maknae_config::TaskerRef::Account(name) => Some(name.clone()),
            maknae_config::TaskerRef::Uid(_) | maknae_config::TaskerRef::Agent(_) => None,
        })
        .collect()
}

fn bound_role(
    bindings: &maknae_config::Bindings,
    uid_of: &UidMap,
    account: &str,
    uid: u32,
) -> Option<role::Role> {
    maknae_config::bindings_conflict(bindings, account, uid, |n| uid_of.get(n).copied())
        .and_then(role::Role::from_key)
}

/// An account that passed every service-account check and is bound under `admin` is
/// an agent's, so it refuses the load; under any other role the enrollment is ignored.
fn bound_refusal(
    id: &maknae_config::AgentId,
    account: &str,
    role: role::Role,
) -> Result<AgentRefusal, AuthzBasicError> {
    match role {
        role::Role::Admin => Err(AuthzBasicError::AgentAccountAdmin {
            agent: id.as_str().to_string(),
            account: account.to_string(),
        }),
        role::Role::User | role::Role::Guest | role::Role::Adversary => {
            Ok(AgentRefusal::Bound { role: role.key() })
        }
    }
}

/// Per enrollment, in order: the account at the recorded uid, the service-account
/// predicate, then `bindings.yaml`.
fn enroll(
    load: maknae_config::AgentsLoad,
    hosts: HostLookups,
    principal: &maknae_config::Principal,
    bindings: &maknae_config::Bindings,
    uid_of: &UidMap,
) -> Result<AgentOutcome, AuthzBasicError> {
    let mut out = AgentOutcome {
        problems: load
            .skipped
            .iter()
            .map(|s| {
                let (entry, why) = match s {
                    maknae_config::SkippedAgentEntry::NotADirectory(e) => {
                        (e, "it is not a directory")
                    }
                    maknae_config::SkippedAgentEntry::NoEnrollment(e) => {
                        (e, "it holds no enrollment.yaml")
                    }
                    maknae_config::SkippedAgentEntry::InvalidName(e) => {
                        (e, "its name is not an agent id")
                    }
                };
                IdentityProblem::AgentSkipped {
                    entry: entry.clone(),
                    why,
                }
            })
            .collect(),
        ..AgentOutcome::default()
    };
    if load.enrollments.is_empty() {
        out.load = load;
        return Ok(out);
    }
    let failed = |what: &str, e: String| {
        AuthzBasicError::AgentLookup(format!(
            "looking up {what} failed ({e}); nothing was changed"
        ))
    };
    let daemons = (hosts.daemons)().map_err(|e| failed("the Maknae daemon accounts", e))?;
    let maknae_gid =
        (hosts.group)(maknae_io::MAKNAE_GROUP).map_err(|e| failed("the maknae group", e))?;
    let others: Vec<(String, u32)> = load
        .enrollments
        .iter()
        .map(|e| (e.id.as_str().to_string(), e.uid))
        .collect();
    let host = maknae_config::HostAccounts {
        maknae_gid,
        principal_uid: principal.uid,
        daemons: &daemons,
        other_agents: &others,
    };
    for e in &load.enrollments {
        let acct = (hosts.account)(e.uid).map_err(|err| failed(&format!("uid {}", e.uid), err))?;
        let refused = |why| IdentityProblem::AgentRefused {
            agent: e.id.as_str().to_string(),
            uid: e.uid,
            why,
        };
        if let Some(a) = acct.as_ref().filter(|a| a.name != e.account) {
            out.problems.push(refused(AgentRefusal::AccountChanged {
                now: a.name.clone(),
            }));
            continue;
        }
        if let Err(r) =
            maknae_config::service_account_check(acct.as_ref(), &e.account, &e.id, &host)
        {
            out.problems.push(refused(AgentRefusal::Account(r)));
            continue;
        }
        if let Some(other) = load
            .enrollments
            .iter()
            .find(|o| o.id != e.id && o.account == e.account)
        {
            out.problems.push(refused(AgentRefusal::Account(
                maknae_config::AccountRefusal::AccountInUse {
                    account: e.account.clone(),
                    agent: other.id.as_str().to_string(),
                },
            )));
            continue;
        }
        if let Some(role) = bound_role(bindings, uid_of, &e.account, e.uid) {
            out.problems
                .push(refused(bound_refusal(&e.id, &e.account, role)?));
            continue;
        }
        out.enrolled
            .insert(e.id.clone(), (e.uid, e.account.clone(), e.role));
    }
    out.load = load;
    Ok(out)
}

/// A live edit looks nothing up and can only drop an agent the new bindings name. An
/// enrollment ignored as `Bound` passed every account check, so `admin` refuses it too.
fn rebound(
    mut kept: AgentOutcome,
    bindings: &maknae_config::Bindings,
    uid_of: &UidMap,
) -> Result<AgentOutcome, AuthzBasicError> {
    for p in &kept.problems {
        let IdentityProblem::AgentRefused {
            agent,
            uid,
            why: AgentRefusal::Bound { .. },
        } = p
        else {
            continue;
        };
        let Some(e) = kept
            .load
            .enrollments
            .iter()
            .find(|e| e.id.as_str() == agent)
        else {
            continue;
        };
        if let Some(role) = bound_role(bindings, uid_of, &e.account, *uid) {
            bound_refusal(&e.id, &e.account, role)?;
        }
    }
    let enrolled = std::mem::take(&mut kept.enrolled);
    for (id, (uid, account, role)) in enrolled {
        match bound_role(bindings, uid_of, &account, uid) {
            Some(bound) => kept.problems.push(IdentityProblem::AgentRefused {
                agent: id.as_str().to_string(),
                uid,
                why: bound_refusal(&id, &account, bound)?,
            }),
            None => {
                kept.enrolled.insert(id, (uid, account, role));
            }
        }
    }
    Ok(kept)
}

/// An absent account or an agent this load did not enroll is inert.
fn resolve_taskers(
    load: &maknae_config::AgentsLoad,
    lookups: &Lookups,
    enrolled: &std::collections::BTreeMap<
        maknae_config::AgentId,
        (u32, String, maknae_config::AgentRole),
    >,
) -> decide::AgentTaskers {
    let policy = |id: &maknae_config::AgentId| load.policies.iter().find(|p| p.id == *id);
    decide::AgentTaskers(
        enrolled
            .keys()
            .map(|id| {
                let listed = policy(id).and_then(|p| p.taskers.as_ref()).map(|taskers| {
                    taskers
                        .iter()
                        .filter_map(|t| match t {
                            maknae_config::TaskerRef::Uid(uid) => Some(*uid),
                            maknae_config::TaskerRef::Account(name) => {
                                lookups.get(name).copied().flatten()
                            }
                            maknae_config::TaskerRef::Agent(a) => {
                                enrolled.get(a).map(|(uid, _, _)| *uid)
                            }
                        })
                        .collect()
                });
                (id.as_str().to_string(), listed)
            })
            .collect(),
    )
}

fn resolve_boards(
    load: &maknae_config::AgentsLoad,
    enrolled: &std::collections::BTreeMap<
        maknae_config::AgentId,
        (u32, String, maknae_config::AgentRole),
    >,
) -> decide::AgentBoards {
    decide::AgentBoards(
        load.policies
            .iter()
            .filter(|p| p.board && enrolled.contains_key(&p.id))
            .map(|p| p.id.as_str().to_string())
            .collect(),
    )
}

/// An enrolled agent's uid that `authz.yaml` `subjects:` also resolves refuses the load.
fn agent_subjects(
    agents: &AgentOutcome,
    subjects: &mut decide::SubjectGrants,
) -> Result<(), AuthzBasicError> {
    let right = maknae_config::tasks_right().map_err(|e| AuthzBasicError::Load(e.to_string()))?;
    let mut entries = std::collections::BTreeMap::new();
    for p in &agents.load.policies {
        let actions = action_set(&p.entry)?.map(|mut set| {
            for term in maknae_config::TASKS_RIGHT_ACTIONS {
                set.allow
                    .entry(term)
                    .or_insert_with(|| "tasks-right".into());
            }
            set
        });
        if let Some(action) = actions.as_ref().and_then(|set| {
            maknae_config::TASKS_RIGHT_ACTIONS
                .iter()
                .find_map(|t| set.deny.get(t))
        }) {
            return Err(AuthzBasicError::AgentDeniesTasksRight {
                agent: p.id.as_str().to_string(),
                action: action.clone(),
            });
        }
        entries.insert(p.id.clone(), (actions, &p.entry));
    }
    for (id, (uid, account, _)) in &agents.enrolled {
        if let Some(named) = subjects.0.get(uid) {
            return Err(AuthzBasicError::AgentPolicyTwice {
                agent: id.as_str().to_string(),
                account: account.clone(),
                name: named.name.clone(),
            });
        }
        let (actions, entry) = match entries.get(id) {
            Some((actions, entry)) => (actions.clone(), Some(*entry)),
            None => (None, None),
        };
        subjects.0.insert(
            *uid,
            decide::SubjectEntry {
                name: account.clone(),
                permissions: Some(
                    entry
                        .and_then(|e| e.permissions.clone())
                        .unwrap_or_default(),
                ),
                actions,
                models: entry.and_then(|e| e.models.clone()),
                origin: decide::SubjectOrigin::Agent(id.as_str().to_string()),
                right: Some(right.clone()),
            },
        );
    }
    Ok(())
}

fn action_set(
    entry: &maknae_config::SubjectPolicy,
) -> Result<Option<decide::SubjectActionSet>, AuthzBasicError> {
    let Some(lists) = &entry.actions else {
        return Ok(None);
    };
    let expand_all = |patterns: &[maknae_config::ActionPattern]| {
        let mut terms = std::collections::BTreeMap::new();
        for p in patterns {
            for (t, source) in decide::expand(p)? {
                terms.entry(t).or_insert(source);
            }
        }
        Ok::<_, AuthzBasicError>(terms)
    };
    Ok(Some(decide::SubjectActionSet {
        allow: expand_all(&lists.allow)?,
        deny: expand_all(&lists.deny)?,
    }))
}

/// `destinations:` keys must be roles that can hold a prompt grant (#172):
/// `admin` and `user`. Structural roles refuse like `roles:` does; an unknown
/// key refuses by name. Runs on every load.
fn validate_destinations(
    raw: &std::collections::BTreeMap<String, maknae_config::RawDestinations>,
) -> Result<decide::DestinationGrants, AuthzBasicError> {
    let mut out = std::collections::BTreeMap::new();
    for (key, d) in raw {
        match role::Role::from_key(key) {
            None => return Err(AuthzBasicError::UnknownRole(key.clone())),
            Some(role::Role::Admin | role::Role::User) => {}
            Some(_) => return Err(AuthzBasicError::RoleNotSupportedYet(key.clone())),
        }
        out.insert(key.clone(), d.allow.clone());
    }
    Ok(decide::DestinationGrants(out))
}

/// Validate the raw `roles:` grants against the closed vocabularies (#162).
///
/// Three checks, because `Role::from_key` answers only the first: the key is
/// a role; the role may hold grants at all (`admin` and, since #172, `user`;
/// `guest`/`adversary` are structural); and the term is one that role may
/// hold (`user`: the session terms only — the admin disclosure terms stay
/// admin-only, ADR-0010 decision 4 as superseded 2026-09-08). Gates **both**
/// `allow` and `deny`, so a typo'd deny cannot be silently accepted as an
/// unenforced denial. *(Corrected 2026-09-09: this said Phase 1 grants
/// `admin` alone.)* `role.rs` is untouched: a grant surface over the existing
/// vocabulary, not an addition to it.
fn validate_grants(
    raw: &std::collections::BTreeMap<String, maknae_config::RawActionGrants>,
) -> Result<decide::ActionGrants, AuthzBasicError> {
    let mut out = std::collections::BTreeMap::new();
    for (key, grants) in raw {
        let role = match role::Role::from_key(key) {
            None => return Err(AuthzBasicError::UnknownRole(key.clone())),
            Some(r @ (role::Role::Admin | role::Role::User)) => r,
            Some(_) => return Err(AuthzBasicError::RoleNotSupportedYet(key.clone())),
        };
        let check = |entries: &Vec<maknae_config::ActionPattern>| -> Result<Vec<decide::Grant>, AuthzBasicError> {
            let mut out = Vec::new();
            for p in entries {
                out.extend(role_terms(key, role, p)?.into_iter().map(|t| (t, p.source())));
            }
            Ok(out)
        };
        let (allow, deny) = (check(&grants.allow)?, check(&grants.deny)?);
        validate_prompt_pairing(
            &format!("roles.{key}"),
            allow.iter().map(|(t, _)| *t),
            deny.iter().map(|(t, _)| *t),
        )?;
        out.insert(key.clone(), (allow, deny));
    }
    Ok(decide::ActionGrants::from_validated(out))
}

fn validate_prompt_pairing<'a>(
    scope: &str,
    allow: impl Iterator<Item = &'a str> + Clone,
    deny: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), AuthzBasicError> {
    let holds = |t: &str| allow.clone().any(|a| a == t) && !deny.clone().any(|d| d == t);
    if holds("session.prompt") && !holds("session.new") {
        return Err(AuthzBasicError::PromptWithoutNew {
            scope: scope.to_string(),
        });
    }
    Ok(())
}

/// The terms one written `roles:` entry grants `role`. A family keeps only the terms
/// the role may hold, and one that keeps none is refused like an unknown term.
pub(crate) fn role_terms(
    key: &str,
    role: role::Role,
    p: &maknae_config::ActionPattern,
) -> Result<Vec<&'static str>, AuthzBasicError> {
    let unknown = || AuthzBasicError::UnknownActionTerm(p.source());
    let holds = |t: &str| role != role::Role::User || USER_GRANTABLE.contains(&t);
    let terms: Vec<&'static str> = decide::expand(p)
        .map_err(|_| unknown())?
        .into_iter()
        .map(|(t, _)| t)
        .filter(|t| decide::GRANTABLE_ACTIONS.contains(t))
        .collect();
    match p {
        maknae_config::ActionPattern::Exact(t) => match terms.first() {
            None => Err(unknown()),
            Some(term) if !holds(term) => Err(AuthzBasicError::TermNotGrantableForRole {
                role: key.to_string(),
                term: t.clone(),
            }),
            Some(_) => Ok(terms),
        },
        maknae_config::ActionPattern::Family(_) => {
            let held: Vec<&'static str> = terms.into_iter().filter(|t| holds(t)).collect();
            if held.is_empty() {
                Err(unknown())
            } else {
                Ok(held)
            }
        }
    }
}

/// `subjects:` entries keyed by the uid each name resolves to. Every action list is
/// validated, whether or not its name resolves.
fn validate_subjects(
    policy: &maknae_config::AuthzPolicy,
    lookups: &Lookups,
) -> Result<decide::SubjectGrants, AuthzBasicError> {
    let mut out: std::collections::BTreeMap<u32, decide::SubjectEntry> = Default::default();
    for (name, entry) in &policy.subjects {
        let actions = action_set(entry)?;
        if let Some(set) = &actions {
            validate_prompt_pairing(
                &format!("subjects.{name}"),
                set.allow.keys().copied(),
                set.deny.keys().copied(),
            )?;
        }
        let Some(&Some(uid)) = lookups.get(name) else {
            continue;
        };
        if let Some(first) = out.get(&uid) {
            return Err(AuthzBasicError::DuplicateSubjectUid {
                uid,
                names: (first.name.clone(), name.clone()),
            });
        }
        out.insert(
            uid,
            decide::SubjectEntry {
                name: name.clone(),
                permissions: entry.permissions.clone(),
                actions,
                models: entry.models.clone(),
                origin: decide::SubjectOrigin::Authz,
                right: None,
            },
        );
    }
    Ok(decide::SubjectGrants(out))
}

/// What one account lookup said. `Absent` is decided per subject; `Failed`
/// refuses the whole load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Found(u32),
    Absent,
    Failed(i32),
}

impl From<Option<u32>> for Lookup {
    fn from(r: Option<u32>) -> Self {
        r.map_or(Lookup::Absent, Lookup::Found)
    }
}

fn classify(lookup: NssLookup) -> impl Fn(&str) -> Lookup {
    move |name| lookup(name).map_or_else(Lookup::Failed, Lookup::from)
}

fn found(lookups: &Lookups) -> UidMap {
    lookups
        .iter()
        .filter_map(|(n, u)| u.map(|u| (n.clone(), u)))
        .collect()
}

#[cfg(unix)]
pub(crate) fn classify_lookup(r: Result<Option<u32>, nix::errno::Errno>) -> Lookup {
    match maknae_io::not_found_is_none(r) {
        Ok(Some(uid)) => Lookup::Found(uid),
        Ok(None) => Lookup::Absent,
        Err(e) => Lookup::Failed(e as i32),
    }
}

/// One lookup per distinct bound, `subjects:` or `taskers:` username; a `uid:` entry
/// needs none.
fn resolve_uid_map_with(
    policy: &maknae_config::AuthzPolicy,
    bindings: &maknae_config::Bindings,
    taskers: &[String],
    lookup: impl Fn(&str) -> Lookup,
) -> Result<Lookups, AuthzBasicError> {
    let mut map = Lookups::new();
    let mut asked = std::collections::BTreeSet::new();
    let bound: Vec<&String> = bindings
        .roles
        .iter()
        .flat_map(|r| r.values())
        .flatten()
        .filter_map(|e| match e {
            maknae_config::BindingEntry::Name(name) => Some(name),
            maknae_config::BindingEntry::Uid(_) => None,
        })
        .collect();
    let bound_names: std::collections::BTreeSet<&str> = bound.iter().map(|n| n.as_str()).collect();
    for name in bound
        .iter()
        .copied()
        .chain(policy.subjects.keys())
        .chain(taskers)
    {
        if !asked.insert(name.as_str()) {
            continue;
        }
        match lookup(name) {
            Lookup::Found(uid) => {
                map.insert(name.clone(), Some(uid));
            }
            Lookup::Absent => {
                map.insert(name.clone(), None);
            }
            Lookup::Failed(errno) => {
                let m = format!("looking up '{name}' failed (errno {errno}); nothing was changed");
                return Err(if bound_names.contains(name.as_str()) {
                    AuthzBasicError::Bindings(m)
                } else if policy.subjects.contains_key(name) {
                    AuthzBasicError::SubjectLookup(m)
                } else {
                    AuthzBasicError::AgentLookup(m)
                });
            }
        }
    }
    Ok(map)
}

/// One function with an INLINE `#[cfg(unix)]`/`#[cfg(not(unix))]` split
/// (the `security_load` idiom): a standalone `#[cfg(not(unix))] fn` would be
/// its own mutation target whose body never compiles on a unix runner.
fn lookup_uid(name: &str) -> Result<Option<u32>, i32> {
    #[cfg(not(unix))]
    {
        let _ = name;
        Err(0)
    }
    #[cfg(unix)]
    {
        match classify_lookup(maknae_io::user_by_name(name).map(|u| u.map(|u| u.uid.as_raw()))) {
            Lookup::Found(uid) => Ok(Some(uid)),
            Lookup::Absent => Ok(None),
            Lookup::Failed(errno) => Err(errno),
        }
    }
}

impl maknae_security::Authorizer for BasicAuthorizer {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.decide_cited(req).verdict
    }

    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.decide_cited(req).into()
    }

    /// One decision from one snapshot: the verdict, the role and the cited
    /// rule all come from the `Arc` cloned out here.
    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        self.decide_on(&self.snapshot(), &self.current_principal(), req)
    }

    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        Baseline::decide_cited_all_on(self, &self.snapshot(), reqs)
    }

    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.snapshot().subjects(self.current_principal().uid)
    }

    fn backend_name(&self) -> String {
        "maknae-authz-basic".to_string()
    }
}

/// The NON-REMOVABLE baseline operand of the authorization composition
/// (ADR-0008 decision 1; #154).
///
/// **Sealed.** Only this crate can implement it, and it implements it for
/// exactly two types: [`BasicAuthorizer`] (production) and, under the
/// `hermetic-test-seam` feature only, `HermeticAuthorizer` — which wraps a real
/// `BasicAuthorizer` with the loader requirement parameterized, so the kernel's
/// unprivileged integration suites can construct a composition without a
/// root-owned policy file. `ci/gates/feature-resolution-pin.sh` pins production
/// resolution featureless, so in a shipped binary the ONLY `Baseline` is
/// `-basic`.
///
/// Why a sealed trait rather than the ADR's literal `baseline: BasicAuthorizer`
/// field: the field form cannot be constructed off-root, which would have left
/// every kernel composition test unwritable. The property the ADR names — the
/// absent state is not expressible — holds identically: `Composition` requires
/// a `B: Baseline`, and nothing outside this crate can satisfy that bound.
pub trait Baseline: maknae_security::Authorizer + sealed::Sealed + Send + Sync + 'static {
    fn snapshot(&self) -> Arc<Snapshot>;
    fn install(&self, snapshot: Arc<Snapshot>);
    fn principal(&self) -> maknae_config::Principal;
    fn live_turn(&self) -> &LiveTurnLock;
    /// Decides `reqs` on `snap` with the installed principal, as `decide_cited_all` does
    /// on the installed snapshot.
    fn decide_cited_all_on(
        &self,
        snap: &Snapshot,
        reqs: &[maknae_security::Request],
    ) -> Vec<maknae_security::Decided>;
    /// The next decision resolves the enrolled principal to `principal`; refused
    /// unless `turn` is this baseline's own.
    fn install_principal(
        &self,
        turn: &LiveTurn<'_>,
        principal: maknae_config::Principal,
    ) -> Result<(), String>;
    /// Load and validate the policy file through this baseline's own loader.
    /// Blocking I/O, including getpwnam: call it off the async workers.
    fn load_source(&self) -> Result<PolicySource, AuthzBasicError>;
    /// The section digest this baseline's snapshots are compiled with.
    fn digest(&self) -> fn(&[u8]) -> [u8; 48];
    /// The installed snapshot's catalog for `uid`, built once per snapshot.
    fn catalog_for(
        &self,
        uid: u32,
        principal_uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<catalog::SubjectCatalog>, catalog::CatalogError>;

    /// [`Baseline::catalog_for`], refused as `NotAdmitted` for a uid that holds no role or
    /// is contained, with the check and the build on one snapshot.
    fn admitted_catalog(
        &self,
        uid: u32,
        principal_uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<catalog::SubjectCatalog>, catalog::CatalogError> {
        let snap = self.snapshot();
        if snap.no_role(uid, principal_uid) || snap.contained(uid, principal_uid) {
            return Err(catalog::CatalogError::NotAdmitted);
        }
        snap.catalog_for(uid, principal_uid, forges, self.digest())
    }

    /// The installed snapshot's [`Snapshot::forge_credentials`].
    fn forge_credentials(
        &self,
        agent_uid: u32,
        principal_uid: u32,
    ) -> Vec<maknae_proto::CredentialRef> {
        self.snapshot().forge_credentials(agent_uid, principal_uid)
    }

    /// The installed snapshot's [`Snapshot::policy_sha384`].
    fn policy_sha384(&self) -> String {
        self.snapshot().policy_sha384(self.digest())
    }
}

mod sealed {
    pub trait Sealed {}
}

impl sealed::Sealed for BasicAuthorizer {}
impl Baseline for BasicAuthorizer {
    fn snapshot(&self) -> Arc<Snapshot> {
        BasicAuthorizer::snapshot(self)
    }

    fn install(&self, snapshot: Arc<Snapshot>) {
        BasicAuthorizer::install(self, snapshot)
    }

    fn principal(&self) -> maknae_config::Principal {
        (*self.current_principal()).clone()
    }

    fn live_turn(&self) -> &LiveTurnLock {
        &self.live_turn
    }

    fn decide_cited_all_on(
        &self,
        snap: &Snapshot,
        reqs: &[maknae_security::Request],
    ) -> Vec<maknae_security::Decided> {
        let principal = self.current_principal();
        reqs.iter()
            .map(|r| self.decide_on(snap, &principal, r))
            .collect()
    }

    fn install_principal(
        &self,
        turn: &LiveTurn<'_>,
        principal: maknae_config::Principal,
    ) -> Result<(), String> {
        if !self.live_turn.holds(turn) {
            return Err("the principal is installed only in this baseline's live turn".into());
        }
        BasicAuthorizer::install_principal(self, principal);
        Ok(())
    }

    fn load_source(&self) -> Result<PolicySource, AuthzBasicError> {
        PolicySource::load(self.paths.clone(), Baseline::principal(self))
    }

    fn digest(&self) -> fn(&[u8]) -> [u8; 48] {
        self.digest
    }

    fn catalog_for(
        &self,
        uid: u32,
        principal_uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<catalog::SubjectCatalog>, catalog::CatalogError> {
        self.snapshot()
            .catalog_for(uid, principal_uid, forges, self.digest)
    }
}

#[cfg(all(unix, feature = "hermetic-test-seam"))]
impl sealed::Sealed for HermeticAuthorizer {}
#[cfg(all(unix, feature = "hermetic-test-seam"))]
impl Baseline for HermeticAuthorizer {
    fn snapshot(&self) -> Arc<Snapshot> {
        self.inner.snapshot()
    }

    fn install(&self, snapshot: Arc<Snapshot>) {
        self.inner.install(snapshot)
    }

    fn principal(&self) -> maknae_config::Principal {
        Baseline::principal(&self.inner)
    }

    fn live_turn(&self) -> &LiveTurnLock {
        Baseline::live_turn(&self.inner)
    }

    fn decide_cited_all_on(
        &self,
        snap: &Snapshot,
        reqs: &[maknae_security::Request],
    ) -> Vec<maknae_security::Decided> {
        Baseline::decide_cited_all_on(&self.inner, snap, reqs)
    }

    fn install_principal(
        &self,
        turn: &LiveTurn<'_>,
        principal: maknae_config::Principal,
    ) -> Result<(), String> {
        Baseline::install_principal(&self.inner, turn, principal)
    }

    fn load_source(&self) -> Result<PolicySource, AuthzBasicError> {
        PolicySource::load_with_hosts(
            self.inner.paths.clone(),
            Baseline::principal(&self.inner),
            self.req.clone(),
            *self.hosts.read().unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn digest(&self) -> fn(&[u8]) -> [u8; 48] {
        self.inner.digest
    }

    fn catalog_for(
        &self,
        uid: u32,
        principal_uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<Arc<catalog::SubjectCatalog>, catalog::CatalogError> {
        Baseline::catalog_for(&self.inner, uid, principal_uid, forges)
    }
}

/// Test-only, requirement-parameterized door over the production load and
/// compile sequence (#77; the PR #139 pattern): the loader's `TargetRequired`
/// is the caller's, everything else — eager validation, the snapshot compiler,
/// the decision core — is the production code. `BasicAuthorizer`'s own shape is
/// untouched by the feature. Production resolution is pinned featureless by
/// `ci/gates/feature-resolution-pin.sh`.
#[cfg(all(unix, feature = "hermetic-test-seam"))]
#[derive(Debug)]
pub struct HermeticAuthorizer {
    inner: BasicAuthorizer,
    req: maknae_config::TargetRequired,
    label: String,
    hosts: RwLock<HostLookups>,
}

#[cfg(all(unix, feature = "hermetic-test-seam"))]
impl HermeticAuthorizer {
    /// Compiles the first snapshot over an identity graph built in memory at
    /// revision 1, labelled with the US system's lowest level.
    pub fn new(
        paths: PolicyPaths,
        principal: maknae_config::Principal,
        req: maknae_config::TargetRequired,
        digest: fn(&[u8]) -> [u8; 48],
    ) -> Result<Self, AuthzBasicError> {
        let label =
            maknae_security::ClassificationPolicy::unmarked(&maknae_config::BasicPolicy).name;
        let source =
            PolicySource::load_with_requirement(paths.clone(), principal.clone(), req.clone())?;
        let snapshot = snapshot_over(&source, &label, digest, None)?;
        Ok(Self {
            inner: BasicAuthorizer::from_snapshot(principal, paths, digest, snapshot),
            req,
            label,
            hosts: RwLock::new(HostLookups::HOST),
        })
    }

    /// Compiles the first snapshot against `persisted`, which must carry the
    /// identity layer the file declares.
    pub fn new_over_graph(
        paths: PolicyPaths,
        principal: maknae_config::Principal,
        req: maknae_config::TargetRequired,
        digest: fn(&[u8]) -> [u8; 48],
        persisted: Arc<maknae_graph::graph::Graph>,
    ) -> Result<Self, AuthzBasicError> {
        let label = maknae_graph::identity::extract(&persisted)
            .map_err(|e| AuthzBasicError::Compile(snapshot::CompileError::Identity(e.to_string())))?
            .layer
            .label;
        let source =
            PolicySource::load_with_requirement(paths.clone(), principal.clone(), req.clone())?;
        let snapshot = snapshot::compile(
            persisted,
            &source,
            &compiled_set(&label),
            &source.section_digests(digest),
        )
        .map_err(AuthzBasicError::Compile)?;
        Ok(Self {
            inner: BasicAuthorizer::from_snapshot(principal, paths, digest, Arc::new(snapshot)),
            req,
            label,
            hosts: RwLock::new(HostLookups::HOST),
        })
    }

    /// Load, re-resolve and compile the file against the installed snapshot's
    /// identity graph, advanced one revision when the file's layer differs.
    pub fn compile_from_file(&self) -> Result<Arc<Snapshot>, AuthzBasicError> {
        let source = Baseline::load_source(self)?;
        let current = self.inner.snapshot();
        snapshot_over(
            &source,
            &self.label,
            self.inner.digest,
            Some(current.persisted()),
        )
    }

    pub fn set_hosts(&self, hosts: HostLookups) {
        *self.hosts.write().unwrap_or_else(PoisonError::into_inner) = hosts;
    }

    /// [`Self::compile_from_file`] then install; an `Err` leaves the old snapshot.
    pub fn reload_from_file(&self) -> Result<(), AuthzBasicError> {
        let next = self.compile_from_file()?;
        self.inner.install(next);
        Ok(())
    }

    pub fn digest(&self) -> fn(&[u8]) -> [u8; 48] {
        self.inner.digest
    }

    /// Every later evaluation parks on `gate`.
    pub fn park_evaluations(&mut self, gate: Arc<EvaluationGate>) {
        self.inner.evaluation_gate = Some(gate);
    }

    /// Every later decision appends its subject uid and thread to the log.
    pub fn arm_decision_log(&self) {
        self.inner.set_decision_log(Some(DecisionLog::new()));
    }

    pub fn decision_log(&self) -> DecisionLog {
        self.inner.read_decision_log()
    }

    /// Empties the log and leaves it armed as it was.
    pub fn clear_decision_log(&self) {
        let mut log = self
            .inner
            .decision_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(l) = log.as_mut() {
            l.clear();
        }
    }
}

/// Every seam method DELEGATES: a default here would make every kernel e2e
/// assert against a stub and prove nothing about what production answers.
#[cfg(all(unix, feature = "hermetic-test-seam"))]
impl maknae_security::Authorizer for HermeticAuthorizer {
    fn decide(&self, r: &maknae_security::Request) -> maknae_security::Verdict {
        self.inner.decide(r)
    }

    fn decide_reporting_role(
        &self,
        r: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.inner.decide_reporting_role(r)
    }

    fn decide_cited(&self, r: &maknae_security::Request) -> maknae_security::Decided {
        self.inner.decide_cited(r)
    }

    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        self.inner.decide_cited_all(reqs)
    }

    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.inner.subjects()
    }

    fn backend_name(&self) -> String {
        self.inner.backend_name()
    }
}

#[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
const SYNCED_GRAPH: &str = "a graph with a sync base reloads through maknaed, not the file seam";

/// Builds the identity graph `source` declares — fresh at revision 1, or `base`
/// carried forward (unchanged, or at its revision + 1 when the layer differs) —
/// and compiles the snapshot over it.
#[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
fn snapshot_over(
    source: &PolicySource,
    label: &str,
    digest: fn(&[u8]) -> [u8; 48],
    base: Option<&Arc<maknae_graph::graph::Graph>>,
) -> Result<Arc<Snapshot>, AuthzBasicError> {
    use maknae_graph::record::ProvenanceKind;
    let refused = |m: String| AuthzBasicError::Compile(snapshot::CompileError::Identity(m));
    let digests = source.section_digests(digest);
    let file = source.identity_layer(label, digests.get("bindings").copied());
    let stored = base
        .map(|g| maknae_graph::identity::extract(g).map_err(|e| refused(e.to_string())))
        .transpose()?;
    if stored.as_ref().is_some_and(|s| s.sync.is_some()) {
        return Err(refused(SYNCED_GRAPH.into()));
    }
    let layer = match &stored {
        None => file,
        Some(stored) => {
            if let Some(m) = maknae_graph::identity::drops_explicit_bindings(
                &stored.layer,
                &file,
                source.bindings().is_missing(),
            ) {
                return Err(refused(m.into()));
            }
            maknae_graph::identity::carry_forward(
                &file,
                &source.unresolved_adversaries(),
                &stored.layer,
            )
            .0
        }
    };
    let persisted_set = maknae_graph::kernel::persisted_compiled_set(label);
    let vocabulary = digest(
        &persisted_set
            .canonical_bytes()
            .map_err(|e| refused(e.to_string()))?,
    );
    let control = stored
        .as_ref()
        .map(|s| s.control.clone())
        .unwrap_or_default();
    let build = |revision: u64, initiator: ProvenanceKind| {
        maknae_graph::identity::build(
            &layer,
            stored.as_ref().and_then(|s| s.baseline.as_ref()),
            None,
            &control,
            &persisted_set,
            vocabulary,
            revision,
            initiator,
        )
        .map(Arc::new)
        .map_err(|e| refused(e.to_string()))
    };
    let persisted = match (base, &stored) {
        (Some(g), Some(stored)) if stored.layer == layer => g.clone(),
        (Some(g), _) => build(g.revision() + 1, ProvenanceKind::RootFile)?,
        (None, _) => build(1, ProvenanceKind::Seed)?,
    };
    snapshot::compile(persisted, source, &compiled_set(label), &digests)
        .map(Arc::new)
        .map_err(AuthzBasicError::Compile)
}

/// A deterministic 48-byte fold of `bytes` (six FNV-1a-64 lanes). NOT
/// cryptographic: it stands in for SHA-384 where no store is involved, and a
/// digest value never enters a verdict.
#[cfg(any(test, all(unix, feature = "hermetic-test-seam")))]
pub fn test_digest(bytes: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    for (lane, chunk) in out.chunks_mut(8).enumerate() {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ lane as u64;
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        chunk.copy_from_slice(&h.to_le_bytes());
    }
    out
}

/// P2 artifact-witness marker: this is a PRIVILEGED trust-plane crate,
/// forbidden from the untrusted client binary (the P1 gate keys on
/// `PRIVILEGED_CRATES`; this marker is the P2 witness that a shipped
/// artifact actually links it).
#[used]
pub static PRIVILEGED_MARKER: &[u8] = b"PRIVILEGED_MAKNAE_AUTHZ_BASIC";

// Integration proofs live in-crate (they need pub(crate) reach into the pure
// core). Spec §6: (a) shipped-content defaults proof; (b) the bindings-fixture
// matrix proof rides decide.rs's golden vectors; (c) containment e2e below.
#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]

    /// The re-export is pinned IN THIS CRATE: the kernel's cross-crate
    /// tripwire cannot kill a `-basic` mutant (per-package mutation runs only
    /// this crate's tests), and the gate's run reported exactly that — three
    /// `grantable_actions -> Vec::leak(...)` mutants MISSED. Exact equality
    /// against the literal, both directions of drift covered. (Lives inside
    /// the crate's single `#[cfg(test)]` module: coverage_check.py hard-fails
    /// a second column-0 marker, which the first placement added — caught by
    /// diff-CR running the LIVE coverage lane, `coverage-tiers.sh --root .`.)
    #[test]
    fn the_reexport_returns_the_real_constant_exactly() {
        assert_eq!(
            super::grantable_actions(),
            [
                "admin.status",
                "admin.config.show",
                "admin.subject.list",
                "admin.baseline.show",
                "admin.baseline.accept",
                "admin.contain",
                "admin.release",
                "admin.notice.list",
                "admin.notice.acknowledge",
                "admin.cert.revoke",
                "session.prompt",
                "session.new",
                "session.close",
                "session.list",
                "session.delete",
                "session.task",
                "tool.catalog",
                "tool.invoke",
                "board.post",
                "board.read",
                "board.manage",
                "web.fetch",
                "web.search"
            ]
        );
    }
    use super::*;
    use maknae_security::{
        Action, AttrValue, Attributes, Authorizer, Context, Resource, Subject, Verdict,
    };

    /// The resolution `maknaed` used before #496 — whole-policy refusals — kept
    /// as the equivalence oracle. Production never reaches it.
    pub(crate) mod oracle {
        use crate::binding::{Resolution, UidMap};
        use crate::role::Role;
        use crate::AuthzBasicError;
        use std::collections::btree_map::Entry;
        use std::collections::BTreeMap;

        pub(crate) type LegacyBindings = Option<BTreeMap<String, Vec<String>>>;

        /// The file's entries as the name-keyed resolver reads them: a `uid:` entry becomes
        /// the name `uid:N` mapped to N. `uid:` entries are accepted under `adversary` only.
        pub(crate) fn legacy_bindings(
            bindings: &maknae_config::Bindings,
            mut uid_map: UidMap,
        ) -> Result<(LegacyBindings, UidMap), AuthzBasicError> {
            let Some(roles) = &bindings.roles else {
                return Ok((None, uid_map));
            };
            let mut out = std::collections::BTreeMap::new();
            for (role, entries) in roles {
                let mut names = Vec::new();
                for e in entries {
                    if let maknae_config::BindingEntry::Uid(u) = e {
                        if role != "adversary" {
                            return Err(AuthzBasicError::Bindings(format!(
                        "role '{role}' lists a uid entry; `uid:` entries are accepted under adversary only"
                    )));
                        }
                        uid_map.insert(e.render(), *u);
                    }
                    names.push(e.render());
                }
                out.insert(role.clone(), names);
            }
            Ok((Some(out), uid_map))
        }

        /// Validated, uid-keyed bindings for one loaded policy snapshot.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub(crate) struct ResolvedBindings {
            by_uid: BTreeMap<u32, (Role, String)>,
            agents: BTreeMap<u32, Role>,
            /// The `bindings:` key was PRESENT in the file → defaults suppressed
            /// entirely (spec §3 precedence; what makes `admin: []` mean "no admin").
            explicit: bool,
        }

        /// Why a `bindings:` block is invalid (spec §3a). Every variant names the
        /// offending token so the boot refusal / audit record is actionable.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub(crate) enum BindingError {
            UnknownRole(String),
            DualMembership(String),
            Duplicate(String),
            Unresolvable(String),
            DuplicateUid { uid: u32, names: (String, String) },
        }

        impl std::fmt::Display for BindingError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    BindingError::UnknownRole(k) => write!(f, "bindings names unknown role '{k}'"),
                    BindingError::DualMembership(n) => {
                        write!(f, "identity '{n}' appears in more than one role")
                    }
                    BindingError::Duplicate(n) => {
                        write!(f, "identity '{n}' listed twice in one role")
                    }
                    BindingError::Unresolvable(n) => {
                        write!(f, "identity '{n}' has no resolved uid")
                    }
                    BindingError::DuplicateUid { uid, names: (a, b) } => write!(
                f,
                "identities '{a}' and '{b}' resolve to the same uid {uid}; bind one of them"
            ),
                }
            }
        }

        /// Validate a parsed `bindings` value against the closed role vocabulary and
        /// the construction-time `UidMap`.
        pub(crate) fn resolve(
            bindings: &Option<BTreeMap<String, Vec<String>>>,
            lookup: &UidMap,
        ) -> Result<ResolvedBindings, BindingError> {
            let Some(map) = bindings else {
                return Ok(ResolvedBindings {
                    by_uid: BTreeMap::new(),
                    agents: BTreeMap::new(),
                    explicit: false,
                });
            };
            let mut by_uid: BTreeMap<u32, (Role, String)> = BTreeMap::new();
            let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
            for (key, members) in map {
                let role =
                    Role::from_key(key).ok_or_else(|| BindingError::UnknownRole(key.clone()))?;
                for name in members {
                    if seen.insert(name.as_str(), ()).is_some() {
                        // Same name earlier — in this role (Duplicate) or another
                        // (DualMembership). Distinguish for the error message only;
                        // both refuse.
                        let dup_in_this_role = members
                            .iter()
                            .filter(|m| m.as_str() == name.as_str())
                            .count()
                            > 1;
                        return Err(if dup_in_this_role {
                            BindingError::Duplicate(name.clone())
                        } else {
                            BindingError::DualMembership(name.clone())
                        });
                    }
                    let uid = lookup
                        .get(name)
                        .copied()
                        .ok_or_else(|| BindingError::Unresolvable(name.clone()))?;
                    match by_uid.entry(uid) {
                        Entry::Vacant(v) => {
                            v.insert((role, name.clone()));
                        }
                        Entry::Occupied(o) if o.get().0 == role => {}
                        Entry::Occupied(o) => {
                            return Err(BindingError::DuplicateUid {
                                uid,
                                names: (o.get().1.clone(), name.clone()),
                            })
                        }
                    }
                }
            }
            Ok(ResolvedBindings {
                by_uid,
                agents: BTreeMap::new(),
                explicit: true,
            })
        }

        impl ResolvedBindings {
            /// The explicit block by role, members as `uid:N`; `None` without a `bindings:` key.
            pub(crate) fn as_subject_bindings(
                &self,
            ) -> Option<Vec<maknae_security::SubjectBinding>> {
                if !self.explicit && self.agents.is_empty() {
                    return None;
                }
                let mut out: std::collections::BTreeMap<String, Vec<String>> = Default::default();
                for (uid, (role, _)) in self.by_uid.iter() {
                    out.entry(role.key().to_string())
                        .or_default()
                        .push(format!("uid:{uid}"));
                }
                for (uid, role) in self
                    .agents
                    .iter()
                    .filter(|(u, _)| !self.by_uid.contains_key(u))
                {
                    out.entry(role.key().to_string())
                        .or_default()
                        .push(format!("uid:{uid}"));
                }
                Some(
                    out.into_iter()
                        .map(|(role, mut members)| {
                            members.sort();
                            maknae_security::SubjectBinding { role, members }
                        })
                        .collect(),
                )
            }

            pub(crate) fn explicit(&self) -> bool {
                self.explicit
            }

            pub(crate) fn with_agents(mut self, agents: BTreeMap<u32, Role>) -> Self {
                self.agents = agents;
                self
            }

            /// Subject → role on the uid; an enrolled agent holds its own role unless
            /// contained, and defaults apply only without a `bindings:` key.
            pub(crate) fn role_for(&self, uid: u32, principal_uid: u32) -> Resolution {
                if let Some(role) = self.agents.get(&uid) {
                    return match self.by_uid.get(&uid) {
                        Some((Role::Adversary, _)) => Resolution::Role(Role::Adversary),
                        _ => Resolution::Role(*role),
                    };
                }
                if self.explicit {
                    match self.by_uid.get(&uid) {
                        Some((r, _)) => Resolution::Role(*r),
                        None => Resolution::NoRole,
                    }
                } else if uid == principal_uid {
                    Resolution::Role(Role::Admin)
                } else {
                    Resolution::NoRole
                }
            }
        }

        impl ResolvedBindings {
            /// Every bound uid in uid order, with its role and the name it was bound under.
            pub(crate) fn subjects(&self) -> impl Iterator<Item = (u32, Role, &str)> {
                self.by_uid
                    .iter()
                    .map(|(uid, (role, name))| (*uid, *role, name.as_str()))
            }
        }

        #[derive(Debug, PartialEq, Eq)]
        pub(crate) enum Refused {
            Bindings(BindingError),
            Other(String),
        }

        pub(crate) fn assemble(
            src: &crate::PolicySource,
        ) -> Result<crate::decide::LoadedPolicy, Refused> {
            let other = |e: AuthzBasicError| Refused::Other(e.to_string());
            let (legacy, uid_map) =
                legacy_bindings(src.bindings(), src.uid_map().clone()).map_err(other)?;
            Ok(crate::decide::LoadedPolicy {
                policy: src.policy().clone(),
                roles: crate::binding::Roles::File(
                    resolve(&legacy, &uid_map)
                        .map_err(Refused::Bindings)?
                        .with_agents(agent_roles(src)),
                ),
                action_grants: crate::validate_grants(&src.policy().action_grants)
                    .map_err(other)?,
                destinations: crate::validate_destinations(&src.policy().destinations)
                    .map_err(other)?,
                subjects: subjects(src).map_err(Refused::Other)?,
                agents: src.agent_uids(),
                taskers: src.agent_taskers().clone(),
                boards: src.agent_boards().clone(),
                sensitive: std::sync::Arc::clone(src.sensitive()),
                tools: std::sync::Arc::clone(src.tools()),
                fold: maknae_config::native_fold(),
            })
        }

        pub(crate) fn agent_roles(src: &crate::PolicySource) -> BTreeMap<u32, Role> {
            src.agents
                .enrolled
                .values()
                .map(|(uid, _, role)| {
                    let role = match role {
                        maknae_config::AgentRole::User => Role::User,
                    };
                    (*uid, role)
                })
                .collect()
        }

        const TERMS: [&str; 17] = [
            "admin.status",
            "admin.config.show",
            "admin.subject.list",
            "admin.baseline.show",
            "admin.baseline.accept",
            "admin.contain",
            "admin.release",
            "session.prompt",
            "session.new",
            "session.close",
            "session.list",
            "session.delete",
            "session.task",
            "fs.read",
            "fs.write",
            "fs.delete",
            "fs.mkdir",
        ];

        /// `subjects:` read from the raw file, without `validate_subjects` or `decide::expand`.
        fn subjects(src: &crate::PolicySource) -> Result<crate::decide::SubjectGrants, String> {
            let terms = |patterns: &[maknae_config::ActionPattern]| {
                let mut out = BTreeMap::new();
                for p in patterns {
                    let written = p.source();
                    let (family, exact) = match written.strip_suffix(".*") {
                        Some(f) => (f, None),
                        None => (written.split('.').next().unwrap_or(""), Some(&written)),
                    };
                    if !["admin", "session", "fs", "terminal", "mcp"].contains(&family)
                        || exact.is_some_and(|e| !TERMS.contains(&e.as_str()))
                    {
                        return Err(format!("oracle refuses {written}"));
                    }
                    for t in TERMS {
                        let hit = match exact {
                            Some(e) => t == e,
                            None => t.starts_with(&format!("{family}.")),
                        };
                        if hit {
                            out.entry(t).or_insert_with(|| written.clone());
                        }
                    }
                }
                Ok(out)
            };
            let uids = src.uid_map();
            let mut by_uid = BTreeMap::new();
            for (name, entry) in &src.policy().subjects {
                let actions = match &entry.actions {
                    Some(a) => Some(crate::decide::SubjectActionSet {
                        allow: terms(&a.allow)?,
                        deny: terms(&a.deny)?,
                    }),
                    None => None,
                };
                let Some(uid) = uids.get(name) else {
                    continue;
                };
                let compiled = crate::decide::SubjectEntry {
                    name: name.clone(),
                    permissions: entry.permissions.clone(),
                    actions,
                    models: entry.models.clone(),
                    origin: crate::decide::SubjectOrigin::Authz,
                    right: None,
                };
                if by_uid.insert(*uid, compiled).is_some() {
                    return Err(format!("oracle refuses a second subject on uid {uid}"));
                }
            }
            for (uid, entry) in &src.subject_grants().0 {
                if matches!(entry.origin, crate::decide::SubjectOrigin::Agent(_)) {
                    by_uid.insert(*uid, entry.clone());
                }
            }
            Ok(crate::decide::SubjectGrants(by_uid))
        }

        mod pinned {
            use super::*;

            fn b(pairs: &[(&str, &[&str])]) -> Option<BTreeMap<String, Vec<String>>> {
                Some(
                    pairs
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
                        .collect(),
                )
            }

            fn uids(pairs: &[(&str, u32)]) -> UidMap {
                pairs.iter().map(|(n, u)| (n.to_string(), *u)).collect()
            }

            const PRINCIPAL_UID: u32 = 501;

            #[test]
            fn unknown_role_key_is_refused_never_defaulted() {
                let got = resolve(&b(&[("advesary", &["alex"])]), &uids(&[("alex", 501)]));
                assert_eq!(got, Err(BindingError::UnknownRole("advesary".into())));
            }

            #[test]
            fn a_name_in_two_role_sets_is_dual_membership() {
                let got = resolve(
                    &b(&[("admin", &["alex"]), ("user", &["alex"])]),
                    &uids(&[("alex", 501)]),
                );
                assert_eq!(got, Err(BindingError::DualMembership("alex".into())));
            }

            #[test]
            fn a_name_twice_in_one_list_is_duplicate() {
                let got = resolve(&b(&[("user", &["alex", "alex"])]), &uids(&[("alex", 501)]));
                assert_eq!(got, Err(BindingError::Duplicate("alex".into())));
            }

            #[test]
            fn a_name_missing_from_the_uid_map_is_unresolvable() {
                let got = resolve(&b(&[("user", &["nobody-new"])]), &UidMap::new());
                assert_eq!(got, Err(BindingError::Unresolvable("nobody-new".into())));
            }

            /// #276: `agent` is an ordinary username now. It resolves through NSS like
            /// any other bound name and fails closed when no such account exists --
            /// which is the behaviour change an operator could actually notice, so it
            /// gets a test. Replaces `agent_token_is_never_looked_up`, whose subject
            /// (a name that bypasses the uid map) no longer exists.
            #[test]
            fn agent_is_an_ordinary_name_and_fails_closed_when_unresolvable() {
                let got = resolve(&b(&[("adversary", &["agent"])]), &UidMap::new());
                assert_eq!(got, Err(BindingError::Unresolvable("agent".into())));
                // And when it DOES resolve, it binds like any other name.
                let r =
                    resolve(&b(&[("adversary", &["agent"])]), &uids(&[("agent", 4242)])).unwrap();
                assert_eq!(
                    r.role_for(4242, PRINCIPAL_UID),
                    Resolution::Role(Role::Adversary)
                );
            }

            #[test]
            fn present_but_empty_bindings_suppress_defaults_entirely() {
                // The no-discretionary-admin posture (spec §3): with an explicit
                // empty map, even the enrolled principal has NO role.
                let r = resolve(&Some(BTreeMap::new()), &UidMap::new()).unwrap();
                assert_eq!(r.role_for(PRINCIPAL_UID, PRINCIPAL_UID), Resolution::NoRole);
            }

            #[test]
            fn absent_bindings_apply_defaults() {
                let r = resolve(&None, &UidMap::new()).unwrap();
                assert_eq!(
                    r.role_for(PRINCIPAL_UID, PRINCIPAL_UID),
                    Resolution::Role(Role::Admin)
                );
                assert_eq!(r.role_for(999, PRINCIPAL_UID), Resolution::NoRole);
            }

            #[test]
            fn explicit_bindings_bind_by_resolved_uid() {
                let r = resolve(
                    &b(&[("admin", &["alex"]), ("adversary", &["mallory"])]),
                    &uids(&[("alex", 501), ("mallory", 666)]),
                )
                .unwrap();
                assert_eq!(r.role_for(501, 501), Resolution::Role(Role::Admin));
                assert_eq!(r.role_for(666, 501), Resolution::Role(Role::Adversary));
                assert_eq!(r.role_for(1000, 501), Resolution::NoRole);
            }

            // `missing_uid_with_no_reserved_name_is_no_role` retired with its subject
            // (#276): `role_for` now takes `u32`, so "no uid" is not expressible here.
            // The property moved UP to `decide_loaded_with_role`'s guard, which returns
            // Indeterminate before reaching this function -- see
            // `decide::tests::missing_identity_is_indeterminate_distinct_from_unbound`.

            #[test]
            fn one_uid_under_two_roles_refuses_naming_both_names() {
                let got = resolve(
                    &b(&[("admin", &["root"]), ("adversary", &["toor"])]),
                    &uids(&[("root", 0), ("toor", 0)]),
                );
                let want = BindingError::DuplicateUid {
                    uid: 0,
                    names: ("root".into(), "toor".into()),
                };
                assert_eq!(got, Err(want.clone()));
                assert_eq!(
                    want.to_string(),
                    "identities 'root' and 'toor' resolve to the same uid 0; bind one of them"
                );
            }

            #[test]
            fn one_uid_twice_under_one_role_keeps_the_first_name() {
                let r = resolve(
                    &b(&[("admin", &["root", "toor"])]),
                    &uids(&[("root", 0), ("toor", 0)]),
                )
                .unwrap();
                let got: Vec<(u32, Role, &str)> = r.subjects().collect();
                assert_eq!(got, vec![(0, Role::Admin, "root")]);
                assert_eq!(r.role_for(0, PRINCIPAL_UID), Resolution::Role(Role::Admin));
            }

            #[test]
            fn subjects_lists_every_binding_in_uid_order() {
                let r = resolve(
                    &b(&[("user", &["ursula"]), ("admin", &["alex"])]),
                    &uids(&[("alex", 1000), ("ursula", 7)]),
                )
                .unwrap();
                let got: Vec<(u32, Role, &str)> = r.subjects().collect();
                assert_eq!(
                    got,
                    vec![(7, Role::User, "ursula"), (1000, Role::Admin, "alex")]
                );
            }
        }
    }

    const LABEL: &str = "UNCLASSIFIED";
    const DIR: &str = "/etc/maknae";
    const PATH: &str = "/etc/maknae/authz.yaml";
    const EMPTY: &str = "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n";
    const SSH_SENSITIVE: &str = "schema_version: 1\nsensitive: [\"~/.ssh/**\"]\n";
    const ADMIN_ROOT: &str = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
    const ADVERSARY_ROOT: &str = "schema_version: 1\nbindings:\n  adversary: [\"root\"]\n";
    const CONTAINED: &str = "subject contained: role=adversary";

    fn principal() -> maknae_config::Principal {
        maknae_config::Principal {
            name: "operator".into(),
            uid: 501,
        }
    }

    fn parse(body: &str) -> maknae_config::AuthzPolicy {
        maknae_config::parse_authz(body).expect("grammar is valid")
    }

    /// The production post-load half: one getpwnam per bound name, then eager
    /// validation.
    fn finish(policy: maknae_config::AuthzPolicy) -> Result<PolicySource, AuthzBasicError> {
        finish_with(policy, maknae_config::Bindings::missing())
    }

    fn finish_with(
        policy: maknae_config::AuthzPolicy,
        bindings: maknae_config::Bindings,
    ) -> Result<PolicySource, AuthzBasicError> {
        let lookups = resolve_uid_map_with(&policy, &bindings, &[], classify(lookup_uid))?;
        PolicySource::from_lookups(Parts {
            sensitive: Default::default(),
            tools: Default::default(),
            grammars: Arc::new(maknae_config::GrammarSet::empty()),
            policy,
            bindings,
            lookups,
            lookup: lookup_uid,
            hosts: HostLookups::HOST,
            agents: Agents::Load(Default::default()),
            principal: principal(),
            paths: paths(),
        })
    }

    fn bound(body: &str) -> maknae_config::Bindings {
        maknae_config::parse_bindings(body).expect("bindings grammar is valid")
    }

    fn paths() -> PolicyPaths {
        PolicyPaths::in_dir(Path::new(DIR))
    }

    #[test]
    fn grammar_vendor_defaults_per_os_and_is_overridable() {
        assert_eq!(
            paths().grammar_vendor,
            PathBuf::from(maknae_config::VENDOR_GRAMMAR_DIR)
        );
        assert_eq!(
            paths().with_grammar_vendor("/v").grammar_vendor,
            PathBuf::from("/v")
        );
    }

    fn source_with(authz: &str, bindings: Option<&str>, uids: &[(&str, u32)]) -> PolicySource {
        PolicySource::from_parts(
            parse(authz),
            bindings.map_or_else(maknae_config::Bindings::missing, bound),
            uids.iter().map(|(n, u)| (n.to_string(), *u)).collect(),
            maknae_config::AgentsLoad::default(),
            principal(),
            paths(),
        )
        .unwrap()
    }

    #[test]
    fn a_replacement_section_is_resolved_and_hashed_as_the_enforced_section() {
        let src = source_with(EMPTY, Some(ADMIN_ROOT), &[("root", 0), ("mallory", 4242)]);
        let live = maknae_config::parse_bindings(
            "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"mallory\"]\n",
        )
        .unwrap();
        let next = src
            .with_bindings_resolved(
                live.clone(),
                [("root".into(), Some(0)), ("mallory".into(), Some(4242))].into(),
            )
            .unwrap();
        assert_eq!(next.bindings(), &live);
        let layer = next.identity_layer("UNCLASSIFIED", None);
        assert!(layer
            .subjects
            .iter()
            .any(|s| s.uid == 4242 && s.role == "adversary"));
        let d = test_digest;
        assert_eq!(
            next.section_digests(d)["bindings"],
            d(live.section_canonical().unwrap().as_bytes())
        );
        assert_ne!(
            next.section_digests(d)["bindings"],
            src.section_digests(d)["bindings"]
        );
        assert_eq!(next.policy(), src.policy(), "authz.yaml is not re-read");
        let refused =
            maknae_config::parse_bindings("schema_version: 1\nbindings:\n  root: [\"x\"]\n")
                .unwrap();
        assert!(src
            .with_bindings_resolved(refused, Default::default())
            .is_err());
    }

    #[test]
    fn with_bindings_resolves_uid_entries_without_a_lookup() {
        let src = source_with(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        let live = maknae_config::parse_bindings(
            "schema_version: 1\nbindings:\n  adversary:\n    - uid: 4242\n",
        )
        .unwrap();
        let next = src.with_bindings(live).unwrap();
        assert!(next
            .identity_layer("UNCLASSIFIED", Some([0; 48]))
            .subjects
            .iter()
            .any(|s| s.uid == 4242 && s.role == "adversary"));
    }

    #[cfg(unix)]
    #[test]
    fn with_bindings_resolves_a_named_entry_through_the_account_lookup() {
        let src = source_with(EMPTY, Some(ADMIN_ROOT), &[]);
        let live = maknae_config::parse_bindings(
            "schema_version: 1\nbindings:\n  adversary: [\"root\"]\n",
        )
        .unwrap();
        let next = src.with_bindings(live).unwrap();
        assert!(next
            .identity_layer("UNCLASSIFIED", Some([0; 48]))
            .subjects
            .iter()
            .any(|s| s.uid == 0 && s.role == "adversary"));
    }

    fn source_with_lookups(lookups: &[(&str, Option<u32>)]) -> PolicySource {
        PolicySource::from_lookups(Parts {
            sensitive: Default::default(),
            tools: Default::default(),
            grammars: Arc::new(maknae_config::GrammarSet::empty()),
            policy: parse(EMPTY),
            bindings: bound(
                "schema_version: 1\nbindings:\n  admin: [\"alice\"]\n  user: [\"ghost\"]\n",
            ),
            lookups: lookups.iter().map(|(n, u)| (n.to_string(), *u)).collect(),
            lookup: lookup_uid,
            hosts: HostLookups::HOST,
            agents: Agents::Load(Default::default()),
            principal: principal(),
            paths: paths(),
        })
        .unwrap()
    }

    #[test]
    fn an_answered_name_is_one_the_load_asked_found_or_absent() {
        let source = source_with_lookups(&[("alice", Some(1001)), ("ghost", None)]);
        assert!(source.answered("alice"));
        assert!(source.answered("ghost"));
        assert!(!source.answered("bob"));
    }

    #[test]
    fn an_armed_decision_log_records_each_decided_uid_and_its_thread() {
        let auth = authorizer_over(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        auth.decide(&whoami(0));
        assert!(
            auth.read_decision_log().is_empty(),
            "a disarmed log records nothing"
        );
        auth.set_decision_log(Some(DecisionLog::new()));
        auth.decide_cited_all(&[whoami(0), whoami(7)]);
        let here = std::thread::current().id();
        let elsewhere = {
            let auth = Arc::new(auth);
            let a = Arc::clone(&auth);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                a.decide(&whoami(9));
                let _ = tx.send(std::thread::current().id());
            });
            let id = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("the decision finishes");
            assert_eq!(auth.read_decision_log(), [(0, here), (7, here), (9, id)]);
            id
        };
        assert_ne!(elsewhere, here);
    }

    #[test]
    fn live_bindings_look_up_only_names_the_applied_load_never_asked() {
        let asked = std::cell::RefCell::new(Vec::new());
        let source = source_with_lookups(&[("alice", Some(1001)), ("ghost", None)]);
        let b = bound("schema_version: 1\nbindings:\n  admin: [\"alice\"]\n  user: [\"ghost\", \"bob\"]\n  adversary:\n    - uid: 4242\n");
        let next = source
            .with_live_bindings_using(b, |n| {
                asked.borrow_mut().push(n.to_string());
                Lookup::Found(2002)
            })
            .unwrap();
        assert_eq!(*asked.borrow(), ["bob"]);
        assert_eq!(
            next.lookups_for_test(),
            [
                ("alice".into(), Some(1001)),
                ("bob".into(), Some(2002)),
                ("ghost".into(), None)
            ]
            .into()
        );
    }

    pub(crate) fn compiled(src: &PolicySource) -> Arc<Snapshot> {
        snapshot_over(src, LABEL, test_digest, None).unwrap()
    }

    fn authorizer_over(
        authz: &str,
        bindings: Option<&str>,
        uids: &[(&str, u32)],
    ) -> BasicAuthorizer {
        BasicAuthorizer::from_snapshot(
            principal(),
            paths(),
            test_digest,
            compiled(&source_with(authz, bindings, uids)),
        )
    }

    #[test]
    fn the_production_path_never_permits_a_contained_subject() {
        let grants: String = decide::GRANTABLE_ACTIONS
            .iter()
            .map(|t| format!("      - \"{t}\"\n"))
            .collect();
        let authz = format!(
            "{EMPTY}roles:\n  admin:\n    allow:\n{grants}  user:\n    allow: [\"session.prompt\", \"session.new\"]\n"
        );
        let bindings =
            "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"mallory\"]\n";
        let uids = [("root", 0), ("mallory", 4242)];
        let auth = authorizer_over(&authz, Some(bindings), &uids);
        let snap = compiled(&source_with(&authz, Some(bindings), &uids));
        let candidate = Candidate::new(&snap, principal());
        let request = |uid: i64, action: &str, kernel: bool| {
            let mut s = Attributes::new();
            s.insert(SUBJECT_UID_KEY, AttrValue::Int(uid));
            s.insert(
                maknae_security::SUBJECT_HOME,
                AttrValue::Str("/root".into()),
            );
            if kernel {
                s.insert(
                    maknae_security::SUBJECT_INITIATOR,
                    AttrValue::Str(maknae_security::INITIATOR_KERNEL.into()),
                );
            }
            let mut r = Attributes::new();
            r.insert(RESOURCE_PATH_KEY, AttrValue::Str("/root/x".into()));
            r.insert("destination", AttrValue::Str("provider:any".into()));
            maknae_security::Request {
                subject: Subject(s),
                resource: Resource(r),
                action: Action(action.into()),
                context: Context(Attributes::new()),
            }
        };
        for path in [
            &auth as &dyn maknae_security::Authorizer,
            &candidate as &dyn maknae_security::Authorizer,
        ] {
            assert!(
                matches!(
                    path.decide_cited(&request(0, "admin.status", false))
                        .verdict,
                    maknae_security::Verdict::Permit { .. }
                ),
                "an uncontained admin under the same policy is granted"
            );
            for action in vocabulary::ACTION_TERMS
                .iter()
                .chain(vocabulary::KERNEL_TERMS.iter())
                .chain(["liveness", "unknown.term", "kernel"].iter())
            {
                for kernel in [false, true] {
                    let d = path.decide_cited(&request(4242, action, kernel));
                    assert_eq!(
                        matches!(d.verdict, maknae_security::Verdict::Permit { .. }),
                        *action == "kernel.contain" && kernel,
                        "{action} kernel={kernel}: {d:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_production_path_never_permits_a_contained_agents_control_request() {
        use agents::{hobi, load, try_source, HOBI};
        let grants: String = decide::GRANTABLE_ACTIONS
            .iter()
            .map(|t| format!("      - \"{t}\"\n"))
            .collect();
        let authz = format!("{EMPTY}roles:\n  admin:\n    allow:\n{grants}");
        let source = |bindings: &str| {
            try_source(
                &authz,
                Some(bindings),
                &[("root", 0), ("hobi-svc", HOBI)],
                load(vec![hobi()], &[]),
            )
            .unwrap()
        };
        let request = |plane: Option<AttrValue>, channel: Option<&str>, op: Option<&str>| {
            let mut s = Attributes::new();
            s.insert(SUBJECT_UID_KEY, AttrValue::Int(i64::from(HOBI)));
            if let Some(c) = channel {
                s.insert(maknae_security::SUBJECT_CHANNEL, AttrValue::Str(c.into()));
                s.insert(
                    maknae_security::SUBJECT_AGENT,
                    AttrValue::Str("hobi".into()),
                );
            }
            if let Some(p) = plane {
                s.insert(maknae_security::SUBJECT_PLANE, p);
            }
            let mut c = Attributes::new();
            if let Some(op) = op {
                c.insert(
                    maknae_security::CONTEXT_CONTROL_OP,
                    AttrValue::Str(op.into()),
                );
            }
            maknae_security::Request {
                subject: Subject(s),
                resource: Resource(Attributes::new()),
                action: Action(maknae_security::ACTION_AGENT_CONTROL.into()),
                context: Context(c),
            }
        };
        let control = || Some(AttrValue::Str(maknae_security::PLANE_CONTROL.into()));
        let polls = [maknae_security::CONTROL_OP_STATE_POLL];
        let poll = |op| request(control(), Some(maknae_security::CHANNEL_AGENT), Some(op));
        let auth_over = |src: &PolicySource| {
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(src))
        };
        let free = source("schema_version: 1\nbindings:\n  admin: [\"root\"]\n");
        for op in polls {
            assert!(
                matches!(
                    auth_over(&free).decide_cited(&poll(op)).verdict,
                    maknae_security::Verdict::Permit { .. }
                ),
                "{op}"
            );
        }
        let src = source(
            "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"hobi-svc\"]\n",
        );
        let snap = compiled(&src);
        let auth = auth_over(&src);
        let candidate = Candidate::new(&snap, principal());
        for path in [
            &auth as &dyn maknae_security::Authorizer,
            &candidate as &dyn maknae_security::Authorizer,
        ] {
            for op in polls {
                let d = path.decide_cited(&poll(op));
                assert_eq!(
                    (d.verdict, d.role),
                    (
                        maknae_security::Verdict::Deny {
                            reason: CONTAINED.into()
                        },
                        Some("adversary")
                    ),
                    "{op}"
                );
            }
            for plane in [None, control(), Some(AttrValue::Str("data".into()))] {
                for channel in [
                    None,
                    Some(maknae_security::CHANNEL_CLIENT),
                    Some(maknae_security::CHANNEL_AGENT),
                ] {
                    for op in [
                        None,
                        Some(maknae_security::CONTROL_OP_STATE_POLL),
                        Some("reboot"),
                    ] {
                        let d = path.decide_cited(&request(plane.clone(), channel, op));
                        assert!(
                            !matches!(d.verdict, maknae_security::Verdict::Permit { .. }),
                            "{plane:?} {channel:?} {op:?}: {d:?}"
                        );
                    }
                }
            }
        }
    }

    fn liveness_req(uid: Option<i64>) -> maknae_security::Request {
        let mut s = Attributes::new();
        if let Some(u) = uid {
            s.insert(SUBJECT_UID_KEY, AttrValue::Int(u));
        }
        maknae_security::Request {
            subject: Subject(s),
            resource: Resource(Attributes::new()),
            action: Action("liveness.ping".into()),
            context: Context(Attributes::new()),
        }
    }

    fn whoami(uid: i64) -> maknae_security::Request {
        let mut r = liveness_req(Some(uid));
        r.action = Action("admin.whoami".into());
        r
    }

    fn audit_permit() -> Verdict {
        Verdict::Permit {
            obligations: vec![maknae_security::Obligation {
                id: "audit".into(),
                params: Attributes::new(),
            }],
        }
    }

    fn contained() -> Verdict {
        Verdict::Deny {
            reason: CONTAINED.into(),
        }
    }

    fn ssh_read(uid: i64) -> maknae_security::Request {
        let mut r = liveness_req(Some(uid));
        r.action = Action("fs.read".into());
        r.subject.0.insert(
            maknae_security::SUBJECT_HOME,
            AttrValue::Str("/home/operator".into()),
        );
        r.resource.0.insert(
            RESOURCE_PATH_KEY,
            AttrValue::Str("/home/operator/.ssh/id_rsa".into()),
        );
        r.context.0.insert(
            maknae_security::CONTEXT_DAC_LANE,
            AttrValue::Str("local".into()),
        );
        r.context.0.insert(
            maknae_security::CONTEXT_FS_OPERATION,
            AttrValue::Str("read".into()),
        );
        r
    }

    const SHIPPED: &str = include_str!("../../../packaging/common/authz.yaml");

    pub(crate) fn tool_request(
        uid: u32,
        entry: &str,
        program: &str,
        argv: &[&str],
    ) -> maknae_security::Request {
        use maknae_security::{Action, AttrValue, Attributes, Context, Resource, Subject};
        let mut subject = Attributes::new();
        subject.insert(decide::SUBJECT_UID, AttrValue::Int(i64::from(uid)));
        let mut resource = Attributes::new();
        resource.insert(
            maknae_security::RESOURCE_TOOL_ENTRY,
            AttrValue::Str(entry.into()),
        );
        resource.insert(
            maknae_security::RESOURCE_TOOL_PROGRAM,
            AttrValue::Str(program.into()),
        );
        resource.insert(
            maknae_security::RESOURCE_TOOL_ARGV,
            AttrValue::List(argv.iter().map(|a| a.to_string()).collect()),
        );
        resource.insert(
            maknae_security::RESOURCE_BINDING_KINDS,
            AttrValue::Set(Default::default()),
        );
        resource.insert(
            maknae_security::RESOURCE_TOOL_MODE,
            AttrValue::Str(maknae_security::TOOL_MODE_POSITIONAL.into()),
        );
        maknae_security::Request {
            subject: Subject(subject),
            resource: Resource(resource),
            action: Action("tool.invoke".into()),
            context: Context(Attributes::new()),
        }
    }

    pub(crate) fn copied(l: &decide::LoadedPolicy) -> decide::LoadedPolicy {
        decide::LoadedPolicy {
            policy: l.policy.clone(),
            roles: l.roles.clone(),
            action_grants: l.action_grants.clone(),
            destinations: l.destinations.clone(),
            subjects: l.subjects.clone(),
            agents: l.agents.clone(),
            taskers: l.taskers.clone(),
            boards: l.boards.clone(),
            sensitive: Arc::clone(&l.sensitive),
            tools: Arc::clone(&l.tools),
            fold: l.fold,
        }
    }

    /// The shipped file with the nine credential denies restored, for deny-path tests.
    pub(crate) fn shipped_denying() -> &'static str {
        static DENYING: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            let denies: String = ["Read", "Write"]
                .iter()
                .flat_map(|verb| {
                    [
                        "~/.ssh/**",
                        "~/.gnupg/**",
                        "~/.aws/**",
                        "~/.vault-token",
                        "~/.netrc",
                        "~/.git-credentials",
                        "~/.kube/**",
                        "~/.docker/config.json",
                        "~/.maknae/**",
                    ]
                    .map(move |p| format!("    - \"{verb}({p})\"\n"))
                })
                .collect();
            let d = SHIPPED.replacen("  deny: []\n", &format!("  deny:\n{denies}"), 1);
            assert_ne!(d, SHIPPED, "the shipped file no longer carries `deny: []`");
            d
        });
        DENYING.as_str()
    }

    /// [`shipped_denying`] with its `roles:` block cut, for tests that write their own.
    pub(crate) fn shipped_without_roles() -> &'static str {
        let d = shipped_denying();
        let cut = d
            .find("\nroles:")
            .expect("the shipped file has a roles block");
        &d[..=cut]
    }

    /// Proof (a): the REAL shipped authz.yaml (byte-identical, via
    /// include_str!) parses, and with bindings absent the defaults branch
    /// decides: enrolled uid → admin rows; agent name → user rows.
    #[test]
    fn shipped_content_defaults_proof() {
        let policy = maknae_config::parse_authz(SHIPPED).expect("shipped authz.yaml parses");
        let action_grants = validate_grants(&policy.action_grants).expect("shipped grants");
        let lp = decide::LoadedPolicy {
            policy,
            roles: binding::Roles::File(tests::oracle::resolve(&None, &UidMap::new()).unwrap()),
            action_grants,
            destinations: decide::DestinationGrants::default(),
            subjects: decide::SubjectGrants::default(),
            agents: Default::default(),
            taskers: Default::default(),
            boards: Default::default(),
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        };
        let ask = |uid: i64, action: &str| {
            let mut r = liveness_req(Some(uid));
            r.action = Action(action.into());
            decide::decide_loaded(&lp, &principal(), &r)
        };
        let (plain, session) = SHIPPED_ADMIN_TERMS.split_at(5);
        for term in session {
            assert!(
                !matches!(ask(501, term), Verdict::NotApplicable { .. }),
                "{term} for the principal"
            );
            assert_eq!(
                ask(4242, term),
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                },
                "{term} for an unbound uid"
            );
        }
        for term in plain {
            assert_eq!(ask(501, term), audit_permit(), "{term} for the principal");
            assert_eq!(
                ask(4242, term),
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                },
                "{term} for an unbound uid"
            );
        }
        assert_eq!(
            ask(501, "admin.config.show"),
            Verdict::NotApplicable {
                note: Some("role admin: no rule for admin.config.show".into())
            }
        );
        let admin_whoami = decide::decide_loaded(&lp, &principal(), &whoami(501));
        assert!(matches!(admin_whoami, Verdict::Permit { .. }));
        assert!(matches!(
            decide::decide_loaded(&lp, &principal(), &ssh_read(501)),
            Verdict::Permit { .. }
        ));
        // An UNBOUND uid gets no role under the shipped defaults -- the half
        // that used to be asserted through the reserved `agent` name (#276).
        assert_eq!(
            decide::decide_loaded(&lp, &principal(), &liveness_req(Some(4242))),
            Verdict::NotApplicable {
                note: Some("subject resolves to no role".into())
            }
        );
    }

    const SHIPPED_ADMIN_TERMS: [&str; 10] = [
        "admin.status",
        "admin.subject.list",
        "admin.baseline.show",
        "admin.baseline.accept",
        "admin.release",
        "session.prompt",
        "session.new",
        "session.close",
        "session.list",
        "session.delete",
    ];

    #[test]
    fn a_grant_of_contain_or_release_to_user_guest_or_adversary_refuses_at_load() {
        for role in ["user", "guest", "adversary"] {
            for term in ["admin.contain", "admin.release"] {
                let got = finish(parse_with_roles(&format!(
                    "roles:\n  {role}:\n    allow: [\"{term}\"]\n"
                )));
                match role {
                    "user" => assert!(
                        matches!(got, Err(AuthzBasicError::TermNotGrantableForRole { ref role, term: ref t }) if role == "user" && t == term),
                        "user {term}: {got:?}"
                    ),
                    _ => assert!(
                        matches!(got, Err(AuthzBasicError::RoleNotSupportedYet(ref r)) if r == role),
                        "{role} {term}: {got:?}"
                    ),
                }
            }
        }
    }

    #[test]
    fn the_shipped_policy_grants_release_and_not_contain_to_admin() {
        let src = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"daemon\"]\n"),
            &[("root", 0), ("daemon", 1)],
        );
        let auth =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&src));
        let ask = |uid: i64, action: &str| {
            let mut r = liveness_req(Some(uid));
            r.action = Action(action.into());
            auth.decide(&r)
        };
        assert_eq!(ask(0, "admin.release"), audit_permit());
        assert!(!matches!(ask(0, "admin.contain"), Verdict::Permit { .. }));
        assert!(!matches!(ask(1, "admin.release"), Verdict::Permit { .. }));
    }

    #[test]
    fn tool_catalog_is_permitted_for_admin_and_user_and_refused_for_guest() {
        let src = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"daemon\"]\n  guest: [\"bin\"]\n  adversary: [\"sys\"]\n"),
            &[("root", 0), ("daemon", 1), ("bin", 2), ("sys", 3)],
        );
        let auth =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&src));
        let ask = |uid: i64| {
            let mut r = liveness_req(Some(uid));
            r.action = Action("tool.catalog".into());
            auth.decide_cited(&r)
        };
        for (uid, role, entry) in [(0, "admin", 11), (1, "user", 6)] {
            let d = ask(uid);
            assert_eq!(d.verdict, audit_permit(), "{role}");
            assert_eq!(d.role, Some(role));
            assert_eq!(
                d.rule.map(|r| r.key),
                Some(format!("rule:roles.{role}:allow:{entry}")),
                "{role}"
            );
        }
        assert_eq!(
            ask(2).verdict,
            Verdict::NotApplicable {
                note: Some("role guest: no rule for tool.catalog".into())
            }
        );
        assert_eq!(
            ask(3).verdict,
            Verdict::Deny {
                reason: "subject contained: role=adversary".into()
            }
        );
        assert_eq!(
            ask(4242).verdict,
            Verdict::NotApplicable {
                note: Some("subject resolves to no role".into())
            }
        );
    }

    #[test]
    fn board_post_and_read_are_permitted_for_admin_and_user_and_refused_for_guest() {
        let src = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"daemon\"]\n  guest: [\"bin\"]\n  adversary: [\"sys\"]\n"),
            &[("root", 0), ("daemon", 1), ("bin", 2), ("sys", 3)],
        );
        let auth =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&src));
        for (action, admin_entry, user_entry) in [("board.post", 12, 7), ("board.read", 13, 8)] {
            let ask = |uid: i64| {
                let mut r = liveness_req(Some(uid));
                r.action = Action(action.into());
                auth.decide_cited(&r)
            };
            for (uid, role, entry) in [(0, "admin", admin_entry), (1, "user", user_entry)] {
                let d = ask(uid);
                assert_eq!(d.verdict, audit_permit(), "{action} {role}");
                assert_eq!(d.role, Some(role));
                assert_eq!(
                    d.rule.map(|r| r.key),
                    Some(format!("rule:roles.{role}:allow:{entry}")),
                    "{action} {role}"
                );
            }
            let guest = ask(2);
            assert_eq!(
                guest.verdict,
                Verdict::NotApplicable {
                    note: Some(format!("role guest: no rule for {action}"))
                }
            );
            assert_eq!(guest.role, Some("guest"));
            assert_eq!(
                ask(3).verdict,
                Verdict::Deny {
                    reason: "subject contained: role=adversary".into()
                }
            );
            assert_eq!(
                ask(4242).verdict,
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                }
            );
        }
    }

    #[test]
    fn board_manage_is_permitted_for_admin_and_user_and_refused_for_guest() {
        let src = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"daemon\"]\n  guest: [\"bin\"]\n  adversary: [\"sys\"]\n"),
            &[("root", 0), ("daemon", 1), ("bin", 2), ("sys", 3)],
        );
        let auth =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&src));
        for op in ["settings", "clear"] {
            let ask = |uid: i64| {
                let mut r = liveness_req(Some(uid));
                r.action = Action("board.manage".into());
                r.context
                    .0
                    .insert(maknae_security::CONTEXT_BOARD_OP, AttrValue::Str(op.into()));
                auth.decide_cited(&r)
            };
            for (uid, role, entry) in [(0, "admin", 14), (1, "user", 9)] {
                let d = ask(uid);
                assert_eq!(d.verdict, audit_permit(), "{op} {role}");
                assert_eq!(d.role, Some(role));
                assert_eq!(
                    d.rule.map(|r| r.key),
                    Some(format!("rule:roles.{role}:allow:{entry}")),
                    "{op} {role}"
                );
            }
            let guest = ask(2);
            assert_eq!(
                guest.verdict,
                Verdict::NotApplicable {
                    note: Some("role guest: no rule for board.manage".into())
                }
            );
            assert_eq!(guest.role, Some("guest"));
            assert_eq!(
                ask(3).verdict,
                Verdict::Deny {
                    reason: "subject contained: role=adversary".into()
                }
            );
            assert_eq!(
                ask(4242).verdict,
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                }
            );
        }
        let denied = source_with(
            "schema_version: 1\nroles:\n  user:\n    allow: [\"board.*\"]\n    deny: [\"board.manage\"]\n",
            Some("schema_version: 1\nbindings:\n  user: [\"daemon\"]\n"),
            &[("daemon", 1)],
        );
        let pdp =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&denied));
        let mut r = liveness_req(Some(1));
        r.action = Action("board.manage".into());
        assert_eq!(
            pdp.decide(&r),
            Verdict::Deny {
                reason: "denied by role grant board.manage".into()
            }
        );
        r.action = Action("board.read".into());
        assert_eq!(pdp.decide(&r), audit_permit());
        let limited = source_with(
            &format!("{SHIPPED}subjects:\n  daemon:\n    actions:\n      allow: [\"board.post\", \"board.read\"]\n"),
            Some("schema_version: 1\nbindings:\n  user: [\"daemon\"]\n"),
            &[("daemon", 1)],
        );
        let pdp =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&limited));
        r.action = Action("board.manage".into());
        assert_eq!(
            pdp.decide(&r),
            Verdict::Deny {
                reason: "subject daemon: board.manage is not in subjects.daemon.actions allow"
                    .into()
            }
        );
    }

    #[test]
    fn tool_catalog_is_subject_limitable_and_deniable_by_role() {
        let limited = source_with(
            &format!("{SHIPPED}subjects:\n  daemon:\n    actions:\n      allow: [\"session.*\"]\n"),
            Some("schema_version: 1\nbindings:\n  user: [\"daemon\"]\n"),
            &[("daemon", 1)],
        );
        let auth =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&limited));
        let mut r = liveness_req(Some(1));
        r.action = Action("tool.catalog".into());
        assert_eq!(
            auth.decide(&r),
            Verdict::Deny {
                reason: "subject daemon: tool.catalog is not in subjects.daemon.actions allow"
                    .into()
            }
        );
        let denied = source_with(
            "schema_version: 1\nroles:\n  user:\n    allow: [\"session.new\"]\n    deny: [\"tool.catalog\"]\n",
            Some("schema_version: 1\nbindings:\n  user: [\"daemon\"]\n"),
            &[("daemon", 1)],
        );
        let auth =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&denied));
        assert_eq!(
            auth.decide(&r),
            Verdict::Deny {
                reason: "denied by role grant tool.catalog".into()
            }
        );
    }

    #[test]
    fn the_shipped_file_grants_exactly_what_each_disposition_records() {
        use maknae_config::{Action, Grant, Shipped};
        let policy = maknae_config::parse_authz(SHIPPED).expect("shipped authz.yaml parses");
        let allowed = |role: &str| -> std::collections::BTreeSet<String> {
            policy.action_grants[role]
                .allow
                .iter()
                .map(maknae_config::ActionPattern::source)
                .collect()
        };
        let recorded = |user: bool| -> std::collections::BTreeSet<String> {
            Action::ALL
                .iter()
                .filter(|a| match a.disposition().grant {
                    Grant::Grantable(Shipped::AdminAndUser) => true,
                    Grant::Grantable(Shipped::Admin) => !user,
                    Grant::Grantable(Shipped::Nobody)
                    | Grant::Granted
                    | Grant::NotGranted
                    | Grant::Kernel
                    | Grant::Channel => false,
                })
                .map(|a| a.as_str().to_owned())
                .collect()
        };
        assert_eq!(allowed("admin"), recorded(false));
        assert_eq!(allowed("user"), recorded(true));
    }

    #[test]
    fn the_shipped_file_grants_both_roles_their_terms() {
        let policy = maknae_config::parse_authz(SHIPPED).expect("shipped authz.yaml parses");
        let roles: Vec<&String> = policy.action_grants.keys().collect();
        assert_eq!(roles, ["admin", "user"]);
        let allowed = |role: &str| -> Vec<String> {
            policy.action_grants[role]
                .allow
                .iter()
                .map(maknae_config::ActionPattern::source)
                .collect()
        };
        let mut admin_terms = SHIPPED_ADMIN_TERMS.to_vec();
        admin_terms.extend([
            "session.task",
            "tool.catalog",
            "board.post",
            "board.read",
            "board.manage",
            "web.fetch",
            "web.search",
            "tool.invoke",
            "admin.notice.list",
            "admin.notice.acknowledge",
            "admin.cert.revoke",
        ]);
        assert_eq!(allowed("admin"), admin_terms);
        let mut user = allowed("user");
        assert_eq!(user.pop().as_deref(), Some("tool.invoke"));
        let at = USER_GRANTABLE
            .iter()
            .position(|t| *t == "tool.invoke")
            .unwrap();
        user.insert(at, "tool.invoke".into());
        assert_eq!(user, USER_GRANTABLE);
        assert!(policy.action_grants.values().all(|g| g.deny.is_empty()));
        assert!(policy.destinations.is_empty());
        assert!(validate_grants(&policy.action_grants).is_ok());
    }

    /// The decision names its rule, from the snapshot it was made on.
    #[test]
    fn decide_cited_names_the_rule_from_the_same_snapshot() {
        let auth = BasicAuthorizer::from_snapshot(
            principal(),
            paths(),
            test_digest,
            compiled(&source_with(shipped_denying(), None, &[])),
        );
        let d = auth.decide_cited(&ssh_read(501));
        assert!(
            matches!(d.verdict, Verdict::Deny { ref reason } if reason.contains("Read(~/.ssh/**)"))
        );
        assert_eq!(d.role, Some("admin"));
        let rule = d.rule.expect("a path deny cites its rule");
        assert_eq!(rule.section, format!("{PATH}#permissions"));
        let node = auth
            .snapshot()
            .graph()
            .node(maknae_graph::record::NodeId(rule.node))
            .unwrap()
            .clone();
        assert_eq!(node.key, "rule:permissions:deny:0");
        assert_eq!(rule.key, node.key);
        assert_eq!(
            (
                auth.decide(&ssh_read(501)),
                auth.decide_reporting_role(&ssh_read(501))
            ),
            (d.verdict.clone(), (d.verdict, d.role))
        );
        let uncited = auth.decide_cited(&whoami(501));
        assert_eq!((uncited.verdict, uncited.rule), (audit_permit(), None));
    }

    /// The `cfg(test)` file-based evaluator agrees with the snapshot path.
    #[test]
    fn the_oracle_and_the_snapshot_agree() {
        let src = source_with(
            shipped_denying(),
            Some(
                "schema_version: 1\nbindings:\n  user: [\"ursula\"]\n  adversary: [\"mallory\"]\n",
            ),
            &[("ursula", 1001), ("mallory", 666)],
        );
        let auth = BasicAuthorizer::from_snapshot(
            principal(),
            src.paths().clone(),
            test_digest,
            compiled(&src),
        );
        for req in [
            whoami(501),
            whoami(1001),
            whoami(666),
            whoami(4242),
            ssh_read(501),
            ssh_read(1001),
        ] {
            assert_eq!(
                auth.decide_oracle(&src, &req),
                auth.decide_reporting_role(&req)
            );
        }
        let subjects = source_with(
            &format!("{}subjects:\n  ursula:\n    permissions:\n      allow: [\"Read(~/docs/**)\"]\n      deny: [\"Read(~/docs/secret/**)\"]\n    actions:\n      allow: [\"fs.*\", \"session.prompt\", \"session.new\"]\n    models:\n      allow: [\"openai/gpt-5\"]\n", shipped_denying()),
            Some(
                "schema_version: 1\nbindings:\n  user: [\"ursula\"]\n  adversary: [\"mallory\"]\n",
            ),
            &[("ursula", 1001), ("mallory", 666)],
        );
        let auth = BasicAuthorizer::from_snapshot(
            principal(),
            subjects.paths().clone(),
            test_digest,
            compiled(&subjects),
        );
        let read = |uid: i64, path: &str| {
            let mut r = ssh_read(uid);
            r.resource
                .0
                .insert(RESOURCE_PATH_KEY, AttrValue::Str(path.into()));
            r
        };
        let act = |uid: i64, action: &str| {
            let mut r = liveness_req(Some(uid));
            r.action = Action(action.into());
            r
        };
        let shape = |v: &Verdict| match v {
            Verdict::Permit { .. } => "permit".to_string(),
            Verdict::NotApplicable { .. } => "absent".to_string(),
            Verdict::Deny { reason } => reason.clone(),
            Verdict::Indeterminate => "indeterminate".to_string(),
        };
        for (req, expected) in [
            (whoami(501), "absent"),
            (whoami(1001), "absent"),
            (ssh_read(501), "absent"),
            (ssh_read(1001), "denied by policy entry Read(~/.ssh/**)"),
            (read(1001, "/home/operator/docs/a"), "permit"),
            (
                read(1001, "/home/operator/docs/secret/a"),
                "denied by subjects.ursula.permissions entry Read(~/docs/secret/**)",
            ),
            (read(1001, "/home/operator/notes"), "absent"),
            (
                act(1001, "admin.status"),
                "subject ursula: admin.status is not in subjects.ursula.actions allow",
            ),
        ] {
            let oracle = auth.decide_oracle(&subjects, &req);
            assert_eq!(shape(&oracle.0), expected, "{}", req.action.0);
            assert_eq!(oracle, auth.decide_reporting_role(&req), "{}", req.action.0);
        }
        let broken = PolicySource {
            lookups: Lookups::new(),
            ..src.clone()
        };
        assert_eq!(
            auth.decide_oracle(&broken, &whoami(1001)),
            (Verdict::Indeterminate, None)
        );
    }

    fn shipped_decisions() -> String {
        let src = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [\"alex\"]\n  user: [\"ursula\"]\n  guest: [\"gus\"]\n  adversary: [\"mallory\"]\n"),
            &[("alex", 1000), ("ursula", 1001), ("gus", 1002), ("mallory", 666)],
        );
        let auth =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&src));
        let mut out = String::from(
            "# The shipped authz.yaml through the baseline operand alone; sensitive.yaml is not applied.\n",
        );
        for term in ACTION_TERMS.iter().chain(KERNEL_TERMS.iter()) {
            let op = match *term {
                "fs.read" => Some("read"),
                "fs.write" => Some("write-existing"),
                "fs.delete" => Some("delete-entry"),
                "fs.mkdir" => Some("mkdir"),
                "fs.stat" | "fs.list" => Some("read"),
                _ => None,
            };
            let targets: &[Option<&str>] = if op.is_some() {
                &[
                    Some("/home/operator/notes"),
                    Some("/home/operator/projects/x"),
                    Some("/home/operator/.ssh/id"),
                    Some("/home/operator/.maknae/k"),
                ]
            } else {
                &[None]
            };
            for uid in [1000_i64, 1001, 1002, 666, 4242] {
                for path in targets {
                    let mut r = liveness_req(Some(uid));
                    r.action = Action((*term).into());
                    r.subject.0.insert(
                        maknae_security::SUBJECT_HOME,
                        AttrValue::Str("/home/operator".into()),
                    );
                    r.resource
                        .0
                        .insert("destination", AttrValue::Str("provider:openai".into()));
                    if let Some(p) = path {
                        r.resource
                            .0
                            .insert(RESOURCE_PATH_KEY, AttrValue::Str((*p).into()));
                    }
                    r.context.0.insert(
                        maknae_security::CONTEXT_DAC_LANE,
                        AttrValue::Str("local".into()),
                    );
                    if let Some(o) = op {
                        r.context.0.insert(
                            maknae_security::CONTEXT_FS_OPERATION,
                            AttrValue::Str(o.into()),
                        );
                    }
                    let d = auth.decide_cited(&r);
                    let rule = d.rule.map(|c| format!("{} in {}", c.key, c.section));
                    out.push_str(&format!(
                        "{uid} {term} {path:?} -> {:?} {:?} {rule:?}\n",
                        d.verdict, d.role
                    ));
                }
            }
        }
        out
    }

    fn first_difference(got: &str, want: &str) -> Option<String> {
        if got == want {
            return None;
        }
        let (gl, wl) = (got.lines().count(), want.lines().count());
        let got_lines = if gl == 1 {
            "1 line".to_string()
        } else {
            format!("{gl} lines")
        };
        Some(
            match got.lines().zip(want.lines()).enumerate().find(|(_, (g, w))| g != w) {
                Some((i, (g, w))) => format!(
                    "first difference at line {i} (got {got_lines}, expected {wl}):\n expected: {w}\n      got: {g}"
                ),
                None => format!("lines agree up to {}; got {got_lines}, expected {wl}", gl.min(wl)),
            },
        )
    }

    #[test]
    fn the_first_difference_names_the_line_or_the_length() {
        assert_eq!(first_difference("a\nb\n", "a\nb\n"), None);
        let mid = first_difference("a\nX\nc\n", "a\nb\nc\n").unwrap();
        assert!(
            mid.contains("line 1") && mid.contains("expected: b") && mid.contains("got: X"),
            "{mid}"
        );
        let tail = first_difference("a\nb\nc\n", "a\nb\n").unwrap();
        assert_eq!(tail, "lines agree up to 2; got 3 lines, expected 2");
        let short = first_difference("a\n", "a\nb\n").unwrap();
        assert_eq!(short, "lines agree up to 1; got 1 line, expected 2");
    }

    #[test]
    fn the_shipped_authz_yaml_still_decides_identically() {
        let got = shipped_decisions();
        let want = include_str!("testdata/shipped-decisions.txt");
        if let Some(d) = first_difference(&got, want) {
            panic!("{d}");
        }
    }

    #[test]
    fn subjects_reports_none_without_a_bindings_section_and_an_empty_set_with_one() {
        let none = authorizer_over("schema_version: 1\n", None, &[]);
        assert_eq!(
            none.subjects(),
            None,
            "no bindings key means CANNOT ENUMERATE, not `nobody is bound`"
        );
        let empty = authorizer_over(
            "schema_version: 1\n",
            Some("schema_version: 1\nbindings:\n  admin: []\n"),
            &[],
        );
        assert_eq!(empty.subjects(), Some(vec![]));
        let one = authorizer_over(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        assert_eq!(
            one.subjects(),
            Some(vec![maknae_security::SubjectBinding {
                role: "admin".into(),
                members: vec!["uid:0".into()],
            }])
        );
    }

    #[test]
    fn subjects_on_the_shipped_tilde_policy_needs_no_home() {
        let auth = authorizer_over(SHIPPED, Some(ADMIN_ROOT), &[("root", 0)]);
        assert!(auth.subjects().is_some());
    }

    /// TWO members under one role, asserted BY EQUALITY on the sorted vector.
    /// uids 2 and 10, deliberately: `BTreeMap` iterates them NUMERICALLY
    /// while `members.sort()` orders the rendered strings LEXICALLY.
    #[test]
    fn subjects_reports_every_member_of_a_role_sorted() {
        let auth = authorizer_over(
            "schema_version: 1\n",
            Some("schema_version: 1\nbindings:\n  admin: [\"ten\", \"two\"]\n"),
            &[("two", 2), ("ten", 10)],
        );
        let got = auth.subjects().expect("an explicit block");
        let admin = got.iter().find(|b| b.role == "admin").expect("admin");
        assert_eq!(
            admin.members,
            vec!["uid:10".to_string(), "uid:2".to_string()],
            "both members, LEXICALLY sorted -- not BTreeMap's numeric order"
        );
    }

    #[test]
    fn backend_name_identifies_this_backend() {
        assert_eq!(
            authorizer_over("schema_version: 1\n", None, &[]).backend_name(),
            "maknae-authz-basic"
        );
    }

    fn no_role() -> Verdict {
        Verdict::NotApplicable {
            note: Some("subject resolves to no role".into()),
        }
    }

    #[test]
    fn an_installed_principal_is_admin_on_the_next_decision_when_bindings_are_absent() {
        let auth = authorizer_over(EMPTY, None, &[]);
        assert_eq!(auth.decide(&whoami(501)), audit_permit());
        let held = Baseline::principal(&auth);
        let next = maknae_config::Principal {
            name: "b".into(),
            uid: 777,
        };
        let turn = auth.live_turn().try_take().unwrap();
        Baseline::install_principal(&auth, &turn, next.clone()).unwrap();
        drop(turn);
        assert_eq!(auth.decide(&whoami(501)), no_role());
        assert_eq!(auth.decide(&whoami(777)), audit_permit());
        assert_eq!(Baseline::principal(&auth), next);
        assert_eq!(held, principal());
        let all = auth.decide_cited_all(&[whoami(501), whoami(777)]);
        assert_eq!(all[0].verdict, no_role());
        assert_eq!(all[1].verdict, audit_permit());
    }

    #[test]
    fn the_live_turn_is_taken_alone_and_installs_only_into_its_own_baseline() {
        let auth = authorizer_over(EMPTY, None, &[]);
        let other = authorizer_over(EMPTY, None, &[]);
        let next = maknae_config::Principal {
            name: "b".into(),
            uid: 777,
        };
        let decision = auth.live_turn().share();
        assert!(auth.live_turn().try_take().is_none());
        drop(decision);
        let foreign = other.live_turn().try_take().unwrap();
        assert!(!auth.live_turn().holds(&foreign));
        let err = Baseline::install_principal(&auth, &foreign, next.clone()).unwrap_err();
        assert!(err.contains("live turn"), "{err}");
        assert_eq!(Baseline::principal(&auth), principal());
        drop(foreign);
        let turn = auth.live_turn().try_take().unwrap();
        assert!(auth.live_turn().holds(&turn));
        assert!(auth.live_turn().try_take().is_none());
        Baseline::install_principal(&auth, &turn, next.clone()).unwrap();
        assert_eq!(Baseline::principal(&auth), next);
    }

    #[test]
    fn a_poisoned_live_turn_is_still_taken() {
        let auth = Arc::new(authorizer_over(EMPTY, None, &[]));
        let poisoner = Arc::clone(&auth);
        let _ = std::thread::spawn(move || {
            let _turn = poisoner.live_turn().try_take().unwrap();
            panic!("poison the turn");
        })
        .join();
        drop(auth.live_turn().share());
        assert!(auth.live_turn().try_take().is_some());
    }

    #[test]
    fn a_poisoned_principal_holder_still_decides_and_installs() {
        let auth = Arc::new(authorizer_over(EMPTY, None, &[]));
        let poisoner = Arc::clone(&auth);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.principal.write().unwrap();
            panic!("poison the holder");
        })
        .join();
        assert!(auth.principal.is_poisoned());
        assert_eq!(auth.decide(&whoami(501)), audit_permit());
        let turn = auth.live_turn().try_take().unwrap();
        Baseline::install_principal(
            &*auth,
            &turn,
            maknae_config::Principal {
                name: "b".into(),
                uid: 777,
            },
        )
        .unwrap();
        drop(turn);
        assert_eq!(auth.decide(&whoami(777)), audit_permit());
        assert_eq!(auth.decide(&whoami(501)), no_role());
    }

    #[test]
    fn the_baseline_trait_reports_this_authorizers_parts() {
        let auth = authorizer_over(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        assert_eq!(Baseline::principal(&auth), principal());
        assert_eq!(Baseline::digest(&auth)(b"maknae"), test_digest(b"maknae"));
        let held = Baseline::snapshot(&auth);
        assert!(Arc::ptr_eq(&held, &auth.snapshot()));
        let folded = |body: &str| {
            let lines: String = source_with(EMPTY, Some(body), &[("root", 0)])
                .section_digests(test_digest)
                .iter()
                .map(|(k, d)| format!("{k}={}\n", maknae_graph::identity::hex(d)))
                .collect();
            maknae_graph::identity::hex(&test_digest(lines.as_bytes()))
        };
        assert_eq!(Baseline::policy_sha384(&auth), folded(ADMIN_ROOT));
        let next = compiled(&source_with(EMPTY, Some(ADVERSARY_ROOT), &[("root", 0)]));
        Baseline::install(&auth, next.clone());
        assert!(Arc::ptr_eq(&auth.snapshot(), &next));
        assert_eq!(auth.decide(&whoami(0)), contained());
        assert_eq!(Baseline::policy_sha384(&auth), folded(ADVERSARY_ROOT));
        assert_ne!(folded(ADVERSARY_ROOT), folded(ADMIN_ROOT));
    }

    /// The production `load_source` sits behind the root-owned door.
    #[test]
    fn production_load_source_sits_behind_the_root_owned_door() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mab_load_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        for (name, body) in [
            ("authz.yaml", EMPTY),
            ("bindings.yaml", ADMIN_ROOT),
            (maknae_config::SENSITIVE_FILE, SSH_SENSITIVE),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let auth = BasicAuthorizer::from_snapshot(
            principal(),
            PolicyPaths::in_dir(&dir),
            test_digest,
            compiled(&source_with("schema_version: 1\n", None, &[])),
        );
        let got = Baseline::load_source(&auth);
        let _ = std::fs::remove_dir_all(&dir);
        if nix::unistd::geteuid().is_root() {
            let src = got.expect("as root the fixture IS root-owned");
            assert_eq!(src.uid_map().get("root"), Some(&0));
            assert_eq!(src.sensitive().entries().collect::<Vec<_>>(), ["~/.ssh/**"]);
        } else {
            assert!(
                matches!(got, Err(AuthzBasicError::Load(ref m)) if m.contains("root")),
                "unprivileged load must refuse the euid-owned fixture: {got:?}"
            );
        }
    }

    #[test]
    fn concurrent_decisions_see_whole_snapshots() {
        let admin = compiled(&source_with(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]));
        let adversary = compiled(&source_with(EMPTY, Some(ADVERSARY_ROOT), &[("root", 0)]));
        let auth = Arc::new(BasicAuthorizer::from_snapshot(
            principal(),
            paths(),
            test_digest,
            admin.clone(),
        ));
        let start = Arc::new(std::sync::Barrier::new(5));
        let deciders: Vec<_> = (0..4)
            .map(|_| {
                let auth = auth.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    (0..2_000)
                        .map(|_| auth.decide(&whoami(0)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        start.wait();
        let mut installs = 0u32;
        while installs < 500 || !deciders.iter().all(|d| d.is_finished()) {
            auth.install(if installs.is_multiple_of(2) {
                adversary.clone()
            } else {
                admin.clone()
            });
            installs += 1;
        }
        if !installs.is_multiple_of(2) {
            auth.install(admin.clone());
        }
        let mut seen = (0, 0);
        for d in deciders {
            for v in d.join().unwrap() {
                if v == audit_permit() {
                    seen.0 += 1;
                } else {
                    assert_eq!(v, contained());
                    seen.1 += 1;
                }
            }
        }
        assert_eq!(seen.0 + seen.1, 8_000);
        assert!(Arc::ptr_eq(&auth.snapshot(), &admin));
    }

    #[test]
    fn a_poisoned_lock_is_recovered_not_propagated() {
        let auth = authorizer_over(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = auth.snapshot.write().unwrap();
                    panic!("poison the snapshot lock");
                })
                .join();
        });
        assert!(auth.snapshot.is_poisoned());
        assert_eq!(auth.decide(&whoami(0)), audit_permit());
        auth.install(compiled(&source_with(
            EMPTY,
            Some(ADVERSARY_ROOT),
            &[("root", 0)],
        )));
        assert_eq!(auth.decide(&whoami(0)), contained());
    }

    #[test]
    fn install_is_visible_to_the_next_decide_only() {
        let auth = authorizer_over(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        let held = auth.snapshot();
        auth.install(compiled(&source_with(
            EMPTY,
            Some(ADVERSARY_ROOT),
            &[("root", 0)],
        )));
        let d = decide::decide_loaded_cited(held.loaded(), &principal(), &whoami(0));
        assert_eq!(
            d.verdict,
            audit_permit(),
            "the held snapshot keeps its answer"
        );
        assert_eq!(auth.decide(&whoami(0)), contained());
    }

    fn arrives(gate: &Arc<EvaluationGate>) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        let gate = gate.clone();
        std::thread::spawn(move || {
            gate.arrived.wait();
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok()
    }

    /// A decision parked after cloning its snapshot out must not block an
    /// install, and it cites from the snapshot it decided on.
    #[test]
    fn decide_never_holds_the_lock_while_evaluating() {
        let mut auth = BasicAuthorizer::from_snapshot(
            principal(),
            paths(),
            test_digest,
            compiled(&source_with(shipped_denying(), None, &[])),
        );
        let before = auth.decide_cited(&ssh_read(501));
        assert_eq!(
            before.rule.as_ref().expect("a path deny cites").key,
            "rule:permissions:deny:0"
        );
        let next = compiled(&source_with(
            &shipped_denying().replacen("  deny:\n", "  deny:\n    - \"Read(~/.cache/**)\"\n", 1),
            None,
            &[],
        ));
        let after = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, next.clone())
            .decide_cited(&ssh_read(501));
        assert_eq!(after.verdict, before.verdict);
        let (old, new) = (before.rule.clone().unwrap(), after.rule.unwrap());
        assert_ne!(old.key, new.key);
        assert_ne!(old.node, new.node);
        let gate = Arc::new(EvaluationGate {
            arrived: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        auth.evaluation_gate = Some(gate.clone());
        let auth = Arc::new(auth);
        let parked = {
            let auth = auth.clone();
            std::thread::spawn(move || auth.decide_cited(&ssh_read(501)))
        };
        assert!(arrives(&gate), "the decision never reached evaluation");
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let auth = auth.clone();
            std::thread::spawn(move || {
                auth.install(next);
                let _ = tx.send(());
            });
        }
        let installed = rx.recv_timeout(std::time::Duration::from_secs(5));
        assert!(
            installed.is_ok(),
            "install blocked behind an evaluating decision"
        );
        gate.release.wait();
        assert_eq!(
            parked.join().unwrap(),
            before,
            "the parked decision cites from the snapshot it decided on"
        );
    }

    /// An install that lands between two of a batch's evaluations does not
    /// reach the rest of the batch.
    #[test]
    fn decide_cited_all_reads_one_snapshot_for_the_whole_batch() {
        let mut auth = authorizer_over(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        let gate = Arc::new(EvaluationGate {
            arrived: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        auth.evaluation_gate = Some(gate.clone());
        let auth = Arc::new(auth);
        let next = compiled(&source_with(EMPTY, Some(ADVERSARY_ROOT), &[("root", 0)]));
        let installed = next.clone();
        let batch = {
            let auth = auth.clone();
            std::thread::spawn(move || auth.decide_cited_all(&[whoami(0), whoami(0)]))
        };
        assert!(arrives(&gate), "the batch never reached evaluation");
        auth.install(next);
        gate.release.wait();
        assert!(arrives(&gate), "the batch stopped after one evaluation");
        gate.release.wait();
        let verdicts: Vec<_> = batch
            .join()
            .unwrap()
            .into_iter()
            .map(|d| d.verdict)
            .collect();
        assert_eq!(verdicts, vec![audit_permit(), audit_permit()]);
        assert!(Arc::ptr_eq(&auth.snapshot(), &installed));
        let probe = std::thread::spawn(move || auth.decide(&whoami(0)));
        assert!(arrives(&gate), "the probe never reached evaluation");
        gate.release.wait();
        assert_eq!(probe.join().unwrap(), contained());
    }

    #[test]
    fn decide_cited_all_on_decides_on_the_snapshot_it_is_given() {
        let auth = authorizer_over(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]);
        auth.set_decision_log(Some(Vec::new()));
        let held = auth.snapshot();
        auth.install(compiled(&source_with(
            EMPTY,
            Some(ADVERSARY_ROOT),
            &[("root", 0)],
        )));
        let on = |snap: &Snapshot| -> Vec<_> {
            Baseline::decide_cited_all_on(&auth, snap, &[whoami(0), whoami(0)])
                .into_iter()
                .map(|d| d.verdict)
                .collect()
        };
        assert_eq!(on(&held), vec![audit_permit(), audit_permit()]);
        assert_eq!(on(&auth.snapshot()), vec![contained(), contained()]);
        assert_eq!(auth.read_decision_log().len(), 4);
    }

    #[test]
    fn test_digest_is_a_pinned_six_lane_fold() {
        assert_eq!(
            test_digest(b""),
            [
                0x25, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb, 0x24, 0x23, 0x22, 0x84, 0xe4, 0x9c,
                0xf2, 0xcb, 0x27, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb, 0x26, 0x23, 0x22, 0x84,
                0xe4, 0x9c, 0xf2, 0xcb, 0x21, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb, 0x20, 0x23,
                0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb
            ]
        );
        assert_eq!(
            &test_digest(b"a")[..8],
            &0xaf63_dc4c_8601_ec8c_u64.to_le_bytes()
        );
        assert_ne!(test_digest(b"ab"), test_digest(b"ba"));
    }

    #[test]
    fn every_subject_the_load_named_is_one_entry_with_its_state() {
        let file = Some(
            "schema_version: 1\nbindings:\n  admin: [alex]\n  user: [ursula, ghost, gus, eve]\n  guest: [gustav]\n  adversary: [mallory, nobody, eve, {uid: 4242}]\n",
        );
        let uids = vec![
            ("alex", 1000),
            ("ursula", 1001),
            ("gus", 1002),
            ("gustav", 1002),
            ("eve", 1003),
        ];
        let resolving = [uids.clone(), vec![("mallory", 666)]].concat();
        let first = compiled(&source_with(SHIPPED, file, &resolving));
        let next = snapshot_over(
            &source_with(SHIPPED, file, &uids),
            LABEL,
            test_digest,
            Some(first.persisted()),
        )
        .unwrap();
        let e = |uid: Option<u32>, names: &[&str], state| ListedSubject {
            uid,
            names: names.iter().map(|n| n.to_string()).collect(),
            state,
        };
        assert_eq!(
            next.subject_entries(principal().uid).unwrap(),
            [
                e(Some(666), &["mallory"], SubjectState::CarriedForward),
                e(Some(1000), &["alex"], SubjectState::Bound("admin")),
                e(Some(1001), &["ursula"], SubjectState::Bound("user")),
                e(
                    Some(1002),
                    &["gustav", "gus"],
                    SubjectState::Unbound(vec!["guest", "user"])
                ),
                e(Some(1003), &["eve"], SubjectState::Contained),
                e(Some(4242), &[], SubjectState::Contained),
                e(None, &["ghost"], SubjectState::Unresolved("user")),
                e(None, &["nobody"], SubjectState::Unresolved("adversary")),
            ]
        );
        assert_eq!(
            compiled(&source_with(SHIPPED, None, &resolving)).subject_entries(principal().uid),
            None,
            "absent bindings enumerate nothing"
        );
        assert_eq!(
            compiled(&source_with(
                SHIPPED,
                Some("schema_version: 1\nbindings: {}\n"),
                &resolving
            ))
            .subject_entries(principal().uid),
            Some(vec![])
        );
    }

    #[test]
    fn a_contained_name_that_stops_resolving_stays_contained_across_a_recompile() {
        let file = Some("schema_version: 1\nbindings:\n  admin: [alex]\n  adversary: [mallory]\n");
        let first = compiled(&source_with(
            SHIPPED,
            file,
            &[("alex", 1000), ("mallory", 666)],
        ));
        assert!(first.identity_problems().is_empty());
        let gone = source_with(SHIPPED, file, &[("alex", 1000)]);
        assert_eq!(gone.unresolved_adversaries(), ["mallory"]);
        let next = snapshot_over(&gone, LABEL, test_digest, Some(first.persisted())).unwrap();
        assert!(
            Arc::ptr_eq(next.persisted(), first.persisted()),
            "the carried layer compares equal"
        );
        let a =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, Arc::clone(&next));
        assert_eq!(
            a.decide_reporting_role(&liveness_req(Some(666))),
            (
                Verdict::Deny {
                    reason: CONTAINED.into()
                },
                Some("adversary")
            )
        );
        assert_eq!(
            next.identity_problems().as_ref(),
            [IdentityProblem::CarriedForward {
                uid: 666,
                name: "mallory".into(),
                overrides: vec![]
            }]
        );
        let again = snapshot_over(&gone, LABEL, test_digest, Some(next.persisted())).unwrap();
        assert!(
            Arc::ptr_eq(again.persisted(), first.persisted()),
            "idempotent"
        );
        let released = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [alex]\n"),
            &[("alex", 1000)],
        );
        let after = snapshot_over(&released, LABEL, test_digest, Some(next.persisted())).unwrap();
        let b = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, after);
        assert_eq!(
            b.decide_reporting_role(&liveness_req(Some(666))).1,
            None,
            "removing the name releases it"
        );
    }

    #[test]
    fn a_never_contained_unresolved_adversary_is_not_carried() {
        let first = compiled(&source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  user: [mallory]\n"),
            &[("mallory", 666)],
        ));
        let file = "schema_version: 1\nbindings:\n  adversary: [mallory]\n";
        let next = snapshot_over(
            &source_with(SHIPPED, Some(file), &[]),
            LABEL,
            test_digest,
            Some(first.persisted()),
        )
        .unwrap();
        assert_eq!(
            next.identity_problems().as_ref(),
            [IdentityProblem::UnresolvedAdversary {
                name: "mallory".into()
            }]
        );
        let a = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, next);
        assert_eq!(a.decide_reporting_role(&liveness_req(Some(666))).1, None);
    }

    #[test]
    fn a_reused_uid_stays_contained_and_the_problem_names_the_overridden_binding() {
        let file = "schema_version: 1\nbindings:\n  user: [bob]\n  adversary: [mallory]\n";
        let first = compiled(&source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  adversary: [mallory]\n"),
            &[("mallory", 666)],
        ));
        let reused = source_with(SHIPPED, Some(file), &[("bob", 666)]);
        let next = snapshot_over(&reused, LABEL, test_digest, Some(first.persisted())).unwrap();
        assert_eq!(
            next.identity_problems().as_ref(),
            [IdentityProblem::CarriedForward {
                uid: 666,
                name: "mallory".into(),
                overrides: vec![("bob".into(), "user")]
            }]
        );
        assert_eq!(
            next.identity_problems()[0].to_string(),
            "'mallory' under adversary no longer resolves; uid 666 stays contained (carried forward); this overrides bob (user)"
        );
        let a =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, Arc::clone(&next));
        assert_eq!(
            a.decide_reporting_role(&liveness_req(Some(666))),
            (
                Verdict::Deny {
                    reason: CONTAINED.into()
                },
                Some("adversary")
            ),
            "bob's uid is contained"
        );
    }

    #[test]
    fn a_carried_uid_that_the_file_also_binds_twice_is_one_carried_subject() {
        let first = compiled(&source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  adversary: [mallory]\n"),
            &[("mallory", 666)],
        ));
        let file = "schema_version: 1\nbindings:\n  admin: [bob]\n  user: [bobby]\n  adversary: [mallory]\n";
        let reused = source_with(SHIPPED, Some(file), &[("bob", 666), ("bobby", 666)]);
        let next = snapshot_over(&reused, LABEL, test_digest, Some(first.persisted())).unwrap();
        assert_eq!(
            next.identity_problems().as_ref(),
            [IdentityProblem::CarriedForward {
                uid: 666,
                name: "mallory".into(),
                overrides: vec![("bob".into(), "admin"), ("bobby".into(), "user")]
            }]
        );
        assert_eq!(
            next.identity_problems()[0].to_string(),
            "'mallory' under adversary no longer resolves; uid 666 stays contained (carried forward); this overrides bob (admin), bobby (user)"
        );
        assert_eq!(
            next.subject_entries(principal().uid).unwrap(),
            [crate::ListedSubject {
                uid: Some(666),
                names: vec!["mallory".into(), "bob".into(), "bobby".into()],
                state: crate::SubjectState::CarriedForward,
            }]
        );
        let a = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, next);
        assert_eq!(
            a.decide_reporting_role(&liveness_req(Some(666))).1,
            Some("adversary")
        );
    }

    #[test]
    fn an_unresolved_adversary_keeps_its_claim_while_a_uid_entry_contains_the_uid() {
        let first = compiled(&source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  adversary: [mallory]\n"),
            &[("mallory", 666)],
        ));
        let file = "schema_version: 1\nbindings:\n  adversary: [mallory, {uid: 666}]\n";
        let next = snapshot_over(
            &source_with(SHIPPED, Some(file), &[]),
            LABEL,
            test_digest,
            Some(first.persisted()),
        )
        .unwrap();
        assert_eq!(
            next.identity_problems().as_ref(),
            [IdentityProblem::CarriedForward {
                uid: 666,
                name: "mallory".into(),
                overrides: vec![]
            }]
        );
        let dropped = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  adversary: [mallory]\n"),
            &[],
        );
        let after = snapshot_over(&dropped, LABEL, test_digest, Some(next.persisted())).unwrap();
        let a = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, after);
        assert_eq!(
            a.decide_reporting_role(&liveness_req(Some(666))).1,
            Some("adversary"),
            "dropping the uid entry leaves the name's claim"
        );
    }

    #[test]
    fn an_alias_that_stops_resolving_keeps_its_uid_contained_after_the_other_alias_moves() {
        let file = Some(
            "schema_version: 1\nbindings:\n  admin: [operator]\n  adversary: [alice, alicia]\n",
        );
        let first = compiled(&source_with(
            SHIPPED,
            file,
            &[("alice", 1001), ("alicia", 1001), ("operator", 1001)],
        ));
        let moved = source_with(SHIPPED, file, &[("alice", 1002), ("operator", 1001)]);
        assert_eq!(moved.unresolved_adversaries(), ["alicia"]);
        let next = snapshot_over(&moved, LABEL, test_digest, Some(first.persisted())).unwrap();
        let a =
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, Arc::clone(&next));
        for uid in [1001, 1002] {
            assert_eq!(
                a.decide_reporting_role(&liveness_req(Some(uid))),
                (
                    Verdict::Deny {
                        reason: CONTAINED.into()
                    },
                    Some("adversary")
                ),
                "uid {uid}"
            );
        }
        assert_eq!(
            next.identity_problems().as_ref(),
            [IdentityProblem::CarriedForward {
                uid: 1001,
                name: "alicia".into(),
                overrides: vec![("operator".into(), "admin")]
            }]
        );
        assert_eq!(
            next.subject_entries(principal().uid).unwrap(),
            [
                crate::ListedSubject {
                    uid: Some(1001),
                    names: vec!["alicia".into(), "operator".into()],
                    state: crate::SubjectState::CarriedForward,
                },
                crate::ListedSubject {
                    uid: Some(1002),
                    names: vec!["alice".into()],
                    state: crate::SubjectState::Contained,
                },
            ]
        );
        let again = snapshot_over(&moved, LABEL, test_digest, Some(next.persisted())).unwrap();
        assert!(
            Arc::ptr_eq(again.persisted(), next.persisted()),
            "idempotent"
        );
    }

    #[test]
    fn a_uid_two_aliases_claim_is_released_only_when_neither_claims_it() {
        let both = Some("schema_version: 1\nbindings:\n  adversary: [alice, alicia]\n");
        let first = compiled(&source_with(
            SHIPPED,
            both,
            &[("alice", 1001), ("alicia", 1001)],
        ));
        assert_eq!(
            first.subject_entries(principal().uid).unwrap(),
            [crate::ListedSubject {
                uid: Some(1001),
                names: vec!["alice".into(), "alicia".into()],
                state: crate::SubjectState::Contained,
            }]
        );
        let held = source_with(SHIPPED, both, &[("alice", 1001)]);
        let next = snapshot_over(&held, LABEL, test_digest, Some(first.persisted())).unwrap();
        assert_eq!(
            next.identity_problems().as_ref(),
            [IdentityProblem::CarriedForward {
                uid: 1001,
                name: "alicia".into(),
                overrides: vec![]
            }]
        );
        let alice_gone = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  adversary: [alicia]\n"),
            &[],
        );
        let still = snapshot_over(&alice_gone, LABEL, test_digest, Some(next.persisted())).unwrap();
        let a = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, still);
        assert_eq!(
            a.decide_reporting_role(&liveness_req(Some(1001))).1,
            Some("adversary"),
            "alicia still claims 1001"
        );
        let elsewhere = source_with(SHIPPED, both, &[("alice", 1002), ("alicia", 1003)]);
        let after = snapshot_over(&elsewhere, LABEL, test_digest, Some(next.persisted())).unwrap();
        let b = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, after);
        assert_eq!(
            b.decide_reporting_role(&liveness_req(Some(1001))).1,
            None,
            "no listed name claims 1001"
        );
    }

    #[test]
    fn a_missing_file_over_explicit_bindings_refuses_the_hermetic_reload() {
        let explicit = compiled(&source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings: {}\n"),
            &[],
        ));
        let gone = source_with(SHIPPED, None, &[]);
        match snapshot_over(&gone, LABEL, test_digest, Some(explicit.persisted())) {
            Err(AuthzBasicError::Compile(snapshot::CompileError::Identity(m))) => {
                assert_eq!(m, maknae_graph::identity::BINDINGS_MISSING)
            }
            other => panic!("expected the missing-file refusal, got {other:?}"),
        }
        let absent = source_with(SHIPPED, Some("schema_version: 1\n"), &[]);
        match snapshot_over(&absent, LABEL, test_digest, Some(explicit.persisted())) {
            Err(AuthzBasicError::Compile(snapshot::CompileError::Identity(m))) => {
                assert_eq!(m, maknae_graph::identity::BINDINGS_KEY_DROPPED)
            }
            other => panic!("expected the dropped-key refusal, got {other:?}"),
        }
        let bare = compiled(&source_with(SHIPPED, Some("schema_version: 1\n"), &[]));
        assert!(
            snapshot_over(&gone, LABEL, test_digest, Some(bare.persisted())).is_ok(),
            "nothing explicit to drop"
        );
    }

    #[test]
    fn a_layer_from_authz_yaml_refuses_until_the_block_is_pasted() {
        let set = maknae_graph::kernel::persisted_compiled_set(LABEL);
        let old = Arc::new(
            maknae_graph::identity::build(
                &maknae_graph::identity::IdentityLayer {
                    aliases: Default::default(),
                    agents: Default::default(),
                    source: PATH.into(),
                    label: LABEL.into(),
                    bindings_sha384: Some([7; 48]),
                    subjects: vec![maknae_graph::identity::SubjectEntry {
                        uid: 666,
                        name: "mallory".into(),
                        role: "adversary".into(),
                    }],
                },
                None,
                None,
                &maknae_graph::control::ControlLayer::default(),
                &set,
                test_digest(&set.canonical_bytes().unwrap()),
                1,
                maknae_graph::record::ProvenanceKind::Seed,
            )
            .unwrap(),
        );
        let shipped = source_with(SHIPPED, Some("schema_version: 1\n"), &[]);
        assert_eq!(shipped.policy_source(), PATH);
        match snapshot_over(&shipped, LABEL, test_digest, Some(&old)) {
            Err(AuthzBasicError::Compile(snapshot::CompileError::Identity(m))) => {
                assert_eq!(m, maknae_graph::identity::BINDINGS_NOT_MOVED)
            }
            other => panic!("expected the not-moved refusal, got {other:?}"),
        }
        let pasted = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  adversary: [mallory]\n"),
            &[("mallory", 666)],
        );
        let next = snapshot_over(&pasted, LABEL, test_digest, Some(&old)).unwrap();
        assert_eq!(next.revision(), 2);
        let a = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, next);
        assert_eq!(
            a.decide_reporting_role(&liveness_req(Some(666))).1,
            Some("adversary")
        );
    }

    #[test]
    fn a_rebuild_over_a_graph_carrying_a_baseline_keeps_it() {
        let set = maknae_graph::kernel::persisted_compiled_set(LABEL);
        let baseline = maknae_graph::baseline::BaselineLayer {
            sections: [("core".to_string(), r#"{"deployment_id":"d"}"#.to_string())]
                .into_iter()
                .collect(),
            system: "US".into(),
            ceiling: "UNCLASSIFIED".into(),
            sha384: [3; 48],
            moved_from: Some("/var/log/maknae/old.jsonl".into()),
        };
        let old = Arc::new(
            maknae_graph::identity::build(
                &maknae_graph::identity::IdentityLayer {
                    aliases: Default::default(),
                    agents: Default::default(),
                    source: PATH.into(),
                    label: LABEL.into(),
                    bindings_sha384: Some([7; 48]),
                    subjects: vec![],
                },
                Some(&baseline),
                None,
                &maknae_graph::control::ControlLayer::default(),
                &set,
                test_digest(&set.canonical_bytes().unwrap()),
                1,
                maknae_graph::record::ProvenanceKind::Seed,
            )
            .unwrap(),
        );
        let edited = source_with(SHIPPED, Some("schema_version: 1\nbindings: {}\n"), &[]);
        let next = snapshot_over(&edited, LABEL, test_digest, Some(&old)).unwrap();
        assert_eq!(next.revision(), 2);
        let kept = maknae_graph::identity::extract(next.persisted()).unwrap();
        assert_eq!(kept.baseline, Some(baseline));
    }

    #[test]
    fn unresolved_adversaries_are_the_adversary_names_that_did_not_resolve() {
        let src = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  user: [ghost]\n  adversary: [eve, mallory, trudy]\n"),
            &[("mallory", 666)],
        );
        assert_eq!(src.unresolved_adversaries(), ["eve", "trudy"]);
        assert!(source_with(SHIPPED, None, &[])
            .unresolved_adversaries()
            .is_empty());
    }

    #[test]
    fn snapshot_over_carries_an_unchanged_layer_and_advances_a_changed_one() {
        let first = compiled(&source_with(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]));
        assert_eq!(first.revision(), 1);
        let same = snapshot_over(
            &source_with(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]),
            LABEL,
            test_digest,
            Some(first.persisted()),
        )
        .unwrap();
        assert!(Arc::ptr_eq(same.persisted(), first.persisted()));
        let moved = snapshot_over(
            &source_with(EMPTY, Some(ADVERSARY_ROOT), &[("root", 0)]),
            LABEL,
            test_digest,
            Some(first.persisted()),
        )
        .unwrap();
        assert_eq!(moved.revision(), 2);
        assert!(moved
            .persisted()
            .nodes()
            .iter()
            .any(|n| n.provenance.kind == maknae_graph::record::ProvenanceKind::RootFile));
        let g = first.persisted();
        let b = g.nodes().iter().cloned().map(|mut n| {
            if n.key == maknae_graph::kernel::VOCABULARY_SOURCE_KEY {
                n.attrs.insert(
                    maknae_graph::kernel::ATTR_SHA384.into(),
                    maknae_graph::record::AttrValue::Str("zz".into()),
                );
            }
            n
        });
        let b = b.fold(
            maknae_graph::graph::GraphBuilder::new(maknae_graph::record::GraphSpace::Kernel, 1),
            maknae_graph::graph::GraphBuilder::node,
        );
        let bad = Arc::new(
            g.edges()
                .iter()
                .cloned()
                .fold(b, maknae_graph::graph::GraphBuilder::edge)
                .build(
                    &maknae_graph::kernel::SCHEMA,
                    &maknae_graph::kernel::persisted_compiled_set(LABEL),
                )
                .unwrap(),
        );
        let unreadable = snapshot_over(
            &source_with(EMPTY, Some(ADMIN_ROOT), &[("root", 0)]),
            LABEL,
            test_digest,
            Some(&bad),
        );
        assert!(
            matches!(
                unreadable,
                Err(AuthzBasicError::Compile(snapshot::CompileError::Identity(
                    _
                )))
            ),
            "{unreadable:?}"
        );
    }

    /// The post-load half (one getpwnam per name, eager validation) over a
    /// host-independent identity (`root` — uid 0 exists everywhere).
    #[test]
    fn finish_resolves_root_validates_eagerly_and_reports_an_unresolvable_name() {
        let src = finish_with(parse(EMPTY), bound(ADMIN_ROOT)).unwrap();
        assert_eq!(
            src.uid_map().get("root"),
            Some(&0),
            "root resolves to uid 0"
        );
        assert_eq!(
            src.uid_map().len(),
            1,
            "every bound name resolves, no exception"
        );
        let typo = finish_with(
            parse(EMPTY),
            bound("schema_version: 1\nbindings:\n  advesary: [\"root\"]\n"),
        );
        assert!(matches!(typo, Err(AuthzBasicError::Bindings(ref m)) if m.contains("advesary")));
        let ghost = finish_with(
            parse(EMPTY),
            bound("schema_version: 1\nbindings:\n  user: [\"no-such-user-maknae-85\"]\n"),
        )
        .expect("an unresolvable name leaves only that subject unbound");
        assert_eq!(
            ghost.identity_problems(),
            [IdentityProblem::Unresolved {
                role: "user",
                name: "no-such-user-maknae-85".into()
            }]
        );
        assert_eq!(
            tests::oracle::assemble(&ghost).err(),
            Some(tests::oracle::Refused::Bindings(
                tests::oracle::BindingError::Unresolvable("no-such-user-maknae-85".into())
            )),
            "before #496 the whole file refused"
        );
    }

    // ---- `roles:` action grants: refusal at load (#162) ----

    const GRANT_PREAMBLE: &str = "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n";

    fn parse_with_roles(roles_block: &str) -> maknae_config::AuthzPolicy {
        maknae_config::parse_authz(&format!("{GRANT_PREAMBLE}{roles_block}"))
            .expect("grammar is valid; the SEMANTIC refusal is what is under test")
    }

    /// A `roles:` key outside the role vocabulary refuses the load, and the
    /// error names the offending key.
    #[test]
    fn roles_unknown_role_refuses_construction_naming_the_key() {
        let got = finish(parse_with_roles(
            "roles:\n  admn:\n    allow: [\"admin.status\"]\n",
        ));
        assert!(
            matches!(got, Err(AuthzBasicError::UnknownRole(ref k)) if k == "admn"),
            "expected UnknownRole(\"admn\"), got {got:?}"
        );
    }

    /// A REAL but STRUCTURAL role gets its own variant, not `UnknownRole`.
    #[test]
    fn roles_real_but_ungrantable_role_refuses_with_its_own_variant() {
        for key in ["guest", "adversary"] {
            let got = finish(parse_with_roles(&format!(
                "roles:\n  {key}:\n    allow: [\"admin.status\"]\n"
            )));
            assert!(
                matches!(got, Err(AuthzBasicError::RoleNotSupportedYet(ref k)) if k == key),
                "role `{key}`: expected RoleNotSupportedYet, got {got:?}"
            );
        }
    }

    #[test]
    fn user_may_hold_only_the_content_plane_term_and_the_error_names_role_and_term() {
        let got = finish(parse_with_roles(
            "roles:\n  user:\n    allow: [\"admin.status\"]\n",
        ));
        assert!(
            matches!(got, Err(AuthzBasicError::TermNotGrantableForRole { ref role, ref term }) if role == "user" && term == "admin.status"),
            "{got:?}"
        );
        assert!(finish(parse_with_roles(
            "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\n"
        ))
        .is_ok());
    }

    #[test]
    fn user_may_hold_session_task_and_its_family_holds_every_session_term() {
        assert_eq!(
            role_terms(
                "user",
                role::Role::User,
                &maknae_config::ActionPattern::Exact("session.task".into())
            ),
            Ok(vec!["session.task"])
        );
        assert_eq!(
            role_terms(
                "user",
                role::Role::User,
                &maknae_config::ActionPattern::Family("session".into())
            ),
            Ok(vec![
                "session.prompt",
                "session.new",
                "session.close",
                "session.list",
                "session.delete",
                "session.task"
            ])
        );
        assert!(finish(parse_with_roles(
            "roles:\n  user:\n    allow: [\"session.task\"]\n    deny: [\"session.task\"]\n  admin:\n    allow: [\"session.task\"]\n"
        ))
        .is_ok());
        let got = finish(parse_with_roles(
            "roles:\n  user:\n    allow: [\"admin.subject.list\"]\n",
        ));
        assert!(
            matches!(got, Err(AuthzBasicError::TermNotGrantableForRole { ref role, ref term }) if role == "user" && term == "admin.subject.list"),
            "{got:?}"
        );
    }

    #[test]
    fn destinations_for_a_structural_or_unknown_role_refuse_at_boot_naming_the_role() {
        for (role, want_unknown) in [("guest", false), ("adversary", false), ("ghost", true)] {
            let got = finish(parse_with_roles(&format!(
                "destinations:\n  {role}:\n    allow: [\"provider:x\"]\n"
            )));
            match got {
                Err(AuthzBasicError::UnknownRole(ref k)) if want_unknown => assert_eq!(k, role),
                Err(AuthzBasicError::RoleNotSupportedYet(ref k)) if !want_unknown => {
                    assert_eq!(k, role)
                }
                other => panic!("{role}: {other:?}"),
            }
        }
        assert!(finish(parse_with_roles(
            "destinations:\n  user:\n    allow: [\"provider:x\"]\n  admin:\n    allow: []\n",
        ))
        .is_ok());
    }

    /// A term outside `GRANTABLE_ACTIONS` refuses, whether it is a real verb
    /// this phase withholds (`admin.credential.rotate`) or nonexistent (`admin.stauts`).
    #[test]
    fn roles_ungrantable_term_refuses_construction_naming_the_term() {
        for term in [
            "admin.credential.rotate",
            "admin.policy.reload",
            "admin.stauts",
            "fs.read",
        ] {
            let got = finish(parse_with_roles(&format!(
                "roles:\n  admin:\n    allow: [\"{term}\"]\n"
            )));
            assert!(
                matches!(got, Err(AuthzBasicError::UnknownActionTerm(ref t)) if t == term),
                "term `{term}`: expected UnknownActionTerm, got {got:?}"
            );
        }
    }

    #[test]
    fn the_baseline_terms_are_not_grantable_to_user() {
        for term in ["admin.baseline.show", "admin.baseline.accept"] {
            let got = finish(parse_with_roles(&format!(
                "roles:\n  user:\n    allow: [\"{term}\"]\n"
            )));
            assert!(
                matches!(got, Err(AuthzBasicError::TermNotGrantableForRole { ref role, term: ref t }) if role == "user" && t == term),
                "{term}: {got:?}"
            );
        }
        assert!(finish(parse_with_roles(
            "roles:\n  admin:\n    allow: [\"admin.baseline.show\", \"admin.baseline.accept\"]\n"
        ))
        .is_ok());
    }

    #[test]
    fn role_errors_keep_unknown_action_term() {
        for (role, entry) in [
            ("admin", "admin.credential.rotate"),
            ("admin", "fs.read"),
            ("admin", "fs.stat"),
            ("user", "fs.stat"),
            ("admin", "fs.list"),
            ("user", "fs.list"),
            ("admin", "kernel.contain"),
            ("admin", "fs.*"),
            ("admin", "kernel.*"),
            ("admin", "liveness.*"),
            ("admin", "nope.*"),
            ("admin", "terminal.*"),
            ("user", "admin.*"),
        ] {
            for list in ["allow", "deny"] {
                let got = finish(parse_with_roles(&format!(
                    "roles:\n  {role}:\n    {list}: [\"{entry}\"]\n"
                )));
                assert_eq!(
                    got.err(),
                    Some(AuthzBasicError::UnknownActionTerm(entry.into())),
                    "{role} {list} {entry}"
                );
            }
        }
    }

    #[test]
    fn role_grants_take_family_wildcards_under_todays_role_rule() {
        let src = finish(parse_with_roles(
            "roles:\n  admin:\n    allow: [\"admin.*\", \"session.*\"]\n    deny: [\"admin.contain\"]\n  user:\n    allow: [\"session.*\", \"tool.*\", \"board.*\", \"web.*\"]\n",
        ))
        .unwrap();
        let grants = validate_grants(&src.policy().action_grants).unwrap();
        let (allow, deny) = &grants.0["admin"];
        let mut admin: Vec<(&str, &str)> = allow.iter().map(|(t, s)| (*t, s.as_str())).collect();
        admin.sort_unstable();
        assert_eq!(
            admin,
            [
                ("admin.baseline.accept", "admin.*"),
                ("admin.baseline.show", "admin.*"),
                ("admin.cert.revoke", "admin.*"),
                ("admin.config.show", "admin.*"),
                ("admin.contain", "admin.*"),
                ("admin.notice.acknowledge", "admin.*"),
                ("admin.notice.list", "admin.*"),
                ("admin.release", "admin.*"),
                ("admin.status", "admin.*"),
                ("admin.subject.list", "admin.*"),
                ("session.close", "session.*"),
                ("session.delete", "session.*"),
                ("session.list", "session.*"),
                ("session.new", "session.*"),
                ("session.prompt", "session.*"),
                ("session.task", "session.*"),
            ]
        );
        assert_eq!(deny, &[("admin.contain", "admin.contain".to_string())]);
        assert_eq!(
            grants.0["user"],
            (
                USER_GRANTABLE
                    .map(|t| (t, format!("{}.*", t.split('.').next().unwrap())))
                    .to_vec(),
                vec![]
            )
        );
        assert_eq!(
            grants.evaluate3_action("admin", "admin.status"),
            maknae_config::Match3::AllowMatch {
                source: "admin.*".into()
            }
        );
        assert_eq!(
            grants.evaluate3_action("admin", "admin.contain"),
            maknae_config::Match3::DenyMatch {
                source: "admin.contain".into()
            }
        );
        assert_eq!(
            grants.evaluate3_action("admin", "admin.whoami"),
            maknae_config::Match3::NoMatch
        );
    }

    fn with_subjects(subjects: &str) -> maknae_config::AuthzPolicy {
        parse(&format!("{EMPTY}subjects:\n{subjects}"))
    }

    fn finish_looking_up(
        policy: maknae_config::AuthzPolicy,
        lookup: impl Fn(&str) -> Lookup,
    ) -> Result<PolicySource, AuthzBasicError> {
        let bindings = bound(ADMIN_ROOT);
        let lookups = resolve_uid_map_with(&policy, &bindings, &[], lookup)?;
        PolicySource::from_lookups(Parts {
            sensitive: Default::default(),
            tools: Default::default(),
            grammars: Arc::new(maknae_config::GrammarSet::empty()),
            policy,
            bindings,
            lookups,
            lookup: lookup_uid,
            hosts: HostLookups::HOST,
            agents: Agents::Load(Default::default()),
            principal: principal(),
            paths: paths(),
        })
    }

    const ZED: &str = "  zed:\n    permissions:\n      allow: [\"Read(~/docs/**)\"]\n      deny: [\"Read(~/docs/secret/**)\"]\n    actions:\n      allow: [\"fs.*\", \"session.prompt\", \"session.new\"]\n    models:\n      allow: [\"openai/gpt-5\"]\n";

    #[test]
    fn a_subject_name_resolves_to_its_uid() {
        let asked = std::cell::RefCell::new(Vec::new());
        let src = finish_looking_up(with_subjects(ZED), |n| {
            asked.borrow_mut().push(n.to_string());
            match n {
                "zed" => Lookup::Found(7001),
                _ => Lookup::Found(0),
            }
        })
        .unwrap();
        assert_eq!(*asked.borrow(), ["root", "zed"]);
        let grants = src.subject_grants();
        assert_eq!(grants.0.keys().collect::<Vec<_>>(), [&7001]);
        assert!(grants.get(0).is_none());
        let zed = grants.get(7001).unwrap();
        assert_eq!(zed.name, "zed");
        assert_eq!(
            zed.permissions.as_ref().unwrap().allow_sources(),
            ["Read(~/docs/**)"]
        );
        assert_eq!(
            zed.permissions.as_ref().unwrap().deny_sources(),
            ["Read(~/docs/secret/**)"]
        );
        let actions = zed.actions.as_ref().unwrap();
        assert_eq!(
            actions.allow,
            [
                ("fs.delete", "fs.*".to_string()),
                ("fs.mkdir", "fs.*".to_string()),
                ("fs.read", "fs.*".to_string()),
                ("fs.write", "fs.*".to_string()),
                ("session.new", "session.new".to_string()),
                ("session.prompt", "session.prompt".to_string()),
            ]
            .into_iter()
            .collect()
        );
        assert!(actions.deny.is_empty());
        assert_eq!(
            zed.models.as_ref().unwrap(),
            &[maknae_config::ModelRef {
                provider: "openai".into(),
                model: "gpt-5".into()
            }]
        );
        let bare = finish_looking_up(with_subjects("  zed: {}\n"), |n| match n {
            "zed" => Lookup::Found(7001),
            _ => Lookup::Found(0),
        })
        .unwrap();
        let zed = bare.subject_grants().get(7001).unwrap();
        assert_eq!(
            (&zed.permissions, &zed.actions, &zed.models),
            (&None, &None, &None)
        );
    }

    #[test]
    fn an_absent_subject_name_is_inert() {
        let found = |n: &str| match n {
            "zed" => Lookup::Absent,
            _ => Lookup::Found(0),
        };
        let src = finish_looking_up(with_subjects(ZED), found).unwrap();
        assert!(src.subject_grants().0.is_empty());
        assert!(src.answered("zed"));
        let plain = finish_looking_up(parse(EMPTY), found).unwrap();
        let (with, without) = (
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&src)),
            BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, compiled(&plain)),
        );
        for req in [whoami(0), whoami(7001), ssh_read(0), ssh_read(7001)] {
            assert_eq!(
                with.decide_reporting_role(&req),
                without.decide_reporting_role(&req)
            );
        }
    }

    #[test]
    fn a_failed_subject_lookup_refuses_the_load() {
        let got = finish_looking_up(with_subjects(ZED), |n| match n {
            "zed" => Lookup::Failed(5),
            _ => Lookup::Found(0),
        });
        assert_eq!(
            got.err(),
            Some(AuthzBasicError::SubjectLookup(
                "looking up 'zed' failed (errno 5); nothing was changed".into()
            ))
        );
    }

    #[test]
    fn two_names_for_one_uid_refuse_the_load() {
        let got = finish_looking_up(with_subjects("  amy: {}\n  zed: {}\n"), |n| match n {
            "root" => Lookup::Found(0),
            _ => Lookup::Found(7001),
        });
        assert_eq!(
            got.err(),
            Some(AuthzBasicError::DuplicateSubjectUid {
                uid: 7001,
                names: ("amy".into(), "zed".into())
            })
        );
        assert!(
            finish_looking_up(with_subjects("  amy: {}\n  zed: {}\n"), |n| match n {
                "amy" => Lookup::Found(7001),
                "zed" => Lookup::Found(7002),
                _ => Lookup::Found(0),
            })
            .is_ok()
        );
    }

    #[test]
    fn a_subject_action_list_is_validated_whether_or_not_its_name_resolves() {
        for (entry, want) in [
            (
                "kernel.*",
                AuthzBasicError::UngrantableAction("kernel.*".into()),
            ),
            ("fs.exec", AuthzBasicError::UnknownAction("fs.exec".into())),
        ] {
            for lookup in [Lookup::Found(7001), Lookup::Absent] {
                let got = finish_looking_up(
                    with_subjects(&format!(
                        "  zed:\n    actions:\n      allow: [\"{entry}\"]\n"
                    )),
                    |n| if n == "zed" { lookup } else { Lookup::Found(0) },
                );
                assert_eq!(got.err(), Some(want.clone()), "{entry} {lookup:?}");
            }
        }
    }

    #[test]
    fn a_policy_that_names_launch_report_is_refused_at_load_as_unknown() {
        for term in ["launch.report", "launch.*"] {
            for list in ["allow", "deny"] {
                let roles = format!("roles:\n  user:\n    {list}: [\"{term}\"]\n");
                assert_eq!(
                    finish(parse_with_roles(&roles)).err(),
                    Some(AuthzBasicError::UnknownActionTerm(term.into())),
                    "{list}"
                );
                let subjects = format!("  zed:\n    actions:\n      {list}: [\"{term}\"]\n");
                let got = finish_looking_up(with_subjects(&subjects), |_| Lookup::Found(7001));
                assert_eq!(
                    got.err(),
                    Some(AuthzBasicError::UnknownAction(term.into())),
                    "{list}"
                );
            }
        }
    }

    #[test]
    fn subject_action_deny_expands_like_allow() {
        let src = finish_looking_up(
            with_subjects("  zed:\n    actions:\n      allow: [\"fs.*\"]\n      deny: [\"fs.*\", \"terminal.*\", \"admin.status\"]\n"),
            |n| if n == "zed" { Lookup::Found(7001) } else { Lookup::Found(0) },
        )
        .unwrap();
        let actions = src
            .subject_grants()
            .get(7001)
            .unwrap()
            .actions
            .clone()
            .unwrap();
        assert_eq!(actions.allow.len(), 4);
        assert_eq!(
            actions.deny,
            [
                ("admin.status", "admin.status".to_string()),
                ("fs.delete", "fs.*".to_string()),
                ("fs.mkdir", "fs.*".to_string()),
                ("fs.read", "fs.*".to_string()),
                ("fs.write", "fs.*".to_string()),
            ]
            .into_iter()
            .collect()
        );
        for (entry, want) in [
            (
                "kernel.*",
                AuthzBasicError::UngrantableAction("kernel.*".into()),
            ),
            (
                "liveness.ping",
                AuthzBasicError::UngrantableAction("liveness.ping".into()),
            ),
            ("fs.exec", AuthzBasicError::UnknownAction("fs.exec".into())),
            (
                "admin.whoami",
                AuthzBasicError::UnknownAction("admin.whoami".into()),
            ),
        ] {
            for lookup in [Lookup::Found(7001), Lookup::Absent] {
                let got = finish_looking_up(
                    with_subjects(&format!(
                        "  zed:\n    actions:\n      deny: [\"{entry}\"]\n"
                    )),
                    |n| if n == "zed" { lookup } else { Lookup::Found(0) },
                );
                assert_eq!(got.err(), Some(want.clone()), "{entry} {lookup:?}");
            }
        }
    }

    #[test]
    fn a_subjects_list_naming_fs_stat_or_fs_list_is_refused_as_decided_by_fs_read() {
        for action in ["fs.stat", "fs.list"] {
            let want = Some(AuthzBasicError::DecidedAsRead(action.into()));
            for list in ["allow", "deny"] {
                let got = finish_looking_up(
                    with_subjects(&format!(
                        "  zed:\n    actions:\n      {list}: [\"{action}\"]\n"
                    )),
                    |n| {
                        if n == "zed" {
                            Lookup::Found(7001)
                        } else {
                            Lookup::Found(0)
                        }
                    },
                );
                assert_eq!(got.err(), want, "subjects {list} {action}");
            }
        }
        let shown = AuthzBasicError::DecidedAsRead("fs.stat".into()).to_string();
        assert!(shown.contains("decided as `fs.read`"), "{shown}");
    }

    #[test]
    fn a_failed_lookup_for_a_name_in_bindings_and_subjects_names_bindings() {
        let got = resolve_uid_map_with(
            &with_subjects("  zed: {}\n"),
            &maknae_config::parse_bindings("schema_version: 1\nbindings:\n  user: [\"zed\"]\n")
                .unwrap(),
            &[],
            |_| Lookup::Failed(5),
        )
        .unwrap_err();
        assert!(matches!(got, AuthzBasicError::Bindings(_)), "{got:?}");
    }

    #[test]
    fn a_deny_only_subject_has_an_empty_allow_set() {
        let src = finish_looking_up(
            with_subjects("  zed:\n    actions:\n      deny: [\"fs.delete\"]\n"),
            |n| {
                if n == "zed" {
                    Lookup::Found(7001)
                } else {
                    Lookup::Found(0)
                }
            },
        )
        .unwrap();
        let actions = src
            .subject_grants()
            .get(7001)
            .unwrap()
            .actions
            .clone()
            .unwrap();
        assert!(actions.allow.is_empty());
        assert_eq!(
            actions.deny.keys().copied().collect::<Vec<_>>(),
            ["fs.delete"]
        );
    }

    #[test]
    fn a_failed_subject_lookup_names_the_subjects_section() {
        let got = finish_looking_up(with_subjects(ZED), |n| match n {
            "zed" => Lookup::Failed(5),
            _ => Lookup::Found(0),
        })
        .err()
        .unwrap();
        let text = got.to_string();
        assert!(
            text.contains("subjects") && !text.contains("bindings"),
            "{text}"
        );
        assert!(text.contains("'zed'") && text.contains("errno 5"), "{text}");
    }

    #[test]
    fn subject_errors_name_the_offending_token() {
        assert_eq!(
            AuthzBasicError::DuplicateSubjectUid {
                uid: 7001,
                names: ("amy".into(), "zed".into())
            }
            .to_string(),
            "authz subjects: `amy` and `zed` resolve to the same uid 7001"
        );
        assert_eq!(
            AuthzBasicError::UnknownAction("fs.exec".into()).to_string(),
            "authz subjects: `fs.exec` names no action family or term"
        );
        assert_eq!(
            AuthzBasicError::UngrantableAction("kernel.*".into()).to_string(),
            "authz subjects: `kernel.*` is a kernel or liveness action and no list may name it"
        );
    }

    /// Validation gates the DENY list too: a typo'd deny would read as a
    /// denial in force while denying nothing.
    #[test]
    fn roles_ungrantable_term_in_deny_list_also_refuses() {
        let got = finish(parse_with_roles(
            "roles:\n  admin:\n    deny: [\"admin.credential.rotate\"]\n",
        ));
        assert!(
            matches!(got, Err(AuthzBasicError::UnknownActionTerm(ref t)) if t == "admin.credential.rotate"),
            "deny lists are gated identically to allow lists, got {got:?}"
        );
    }

    #[test]
    fn a_role_with_prompt_but_not_new_refuses_at_load() {
        for (role, lists) in [
            ("user", "allow: [\"session.prompt\"]"),
            ("admin", "allow: [\"session.prompt\", \"session.list\"]"),
            (
                "user",
                "allow: [\"session.*\"]\n    deny: [\"session.new\"]",
            ),
            (
                "user",
                "allow: [\"session.prompt\", \"session.new\"]\n    deny: [\"session.new\"]",
            ),
        ] {
            let got = finish(parse_with_roles(&format!(
                "roles:\n  {role}:\n    {lists}\n"
            )));
            assert_eq!(
                got.err(),
                Some(AuthzBasicError::PromptWithoutNew {
                    scope: format!("roles.{role}")
                }),
                "{role}: {lists}"
            );
        }
        for lists in [
            "allow: [\"session.prompt\", \"session.new\"]",
            "allow: [\"session.*\"]",
            "allow: [\"session.new\"]",
            "allow: [\"session.*\"]\n    deny: [\"session.prompt\", \"session.new\"]",
            "allow: [\"session.prompt\"]\n    deny: [\"session.prompt\"]",
            "allow: [\"session.list\"]",
        ] {
            assert!(
                finish(parse_with_roles(&format!("roles:\n  user:\n    {lists}\n"))).is_ok(),
                "{lists}"
            );
        }
        assert_eq!(
            AuthzBasicError::PromptWithoutNew {
                scope: "roles.user".into()
            }
            .to_string(),
            "`roles.user`: session.prompt needs session.new (a person who can prompt must be able to open a conversation)"
        );
    }

    #[test]
    fn a_subject_with_prompt_but_not_new_refuses_at_load() {
        let lookup = |n: &str| match n {
            "sentinel-170-pairing" => Lookup::Found(7170),
            _ => Lookup::Found(0),
        };
        for (actions, resolves) in [
            ("allow: [\"session.prompt\"]", true),
            (
                "allow: [\"session.*\"]\n      deny: [\"session.new\"]",
                true,
            ),
            ("allow: [\"session.prompt\", \"fs.*\"]", false),
        ] {
            let name = if resolves {
                "sentinel-170-pairing"
            } else {
                "sentinel-170-unresolved"
            };
            let got = finish_looking_up(
                with_subjects(&format!("  {name}:\n    actions:\n      {actions}\n")),
                |n| {
                    if n == "sentinel-170-unresolved" {
                        Lookup::Absent
                    } else {
                        lookup(n)
                    }
                },
            );
            assert_eq!(
                got.err(),
                Some(AuthzBasicError::PromptWithoutNew {
                    scope: format!("subjects.{name}")
                }),
                "{actions}"
            );
        }
        for actions in [
            "allow: [\"session.prompt\", \"session.new\"]",
            "allow: [\"session.*\"]\n      deny: [\"session.prompt\"]",
            "allow: [\"fs.*\"]",
        ] {
            assert!(
                finish_looking_up(
                    with_subjects(&format!(
                        "  sentinel-170-pairing:\n    actions:\n      {actions}\n"
                    )),
                    lookup,
                )
                .is_ok(),
                "{actions}"
            );
        }
        assert!(finish_looking_up(
            with_subjects(
                "  sentinel-170-pairing:\n    permissions:\n      allow: [\"Read(~/**)\"]\n"
            ),
            lookup,
        )
        .is_ok());
    }

    #[test]
    fn guest_or_adversary_grants_refuse_at_load() {
        for key in ["guest", "adversary"] {
            for term in [
                "session.new",
                "session.close",
                "session.list",
                "session.delete",
                "session.*",
            ] {
                assert_eq!(
                    finish(parse_with_roles(&format!(
                        "roles:\n  {key}:\n    allow: [\"{term}\"]\n"
                    )))
                    .err(),
                    Some(AuthzBasicError::RoleNotSupportedYet(key.into())),
                    "{key} {term}"
                );
            }
        }
        for term in [
            "session.new",
            "session.close",
            "session.list",
            "session.delete",
        ] {
            assert!(
                finish(parse_with_roles(&format!(
                    "roles:\n  user:\n    allow: [\"{term}\"]\n"
                )))
                .is_ok(),
                "user may hold {term}"
            );
        }
    }

    /// A valid `roles:` block loads. The refusal tests above all pass against
    /// a validator that refuses everything, so this keeps them honest.
    #[test]
    fn roles_valid_grant_block_constructs() {
        finish(parse_with_roles(
            "roles:\n  admin:\n    allow: [\"admin.status\", \"admin.config.show\"]\n    deny: [\"admin.subject.list\"]\n",
        ))
        .expect("every role key and term is in vocabulary");
    }

    /// Every error variant renders its offending token.
    #[test]
    fn roles_error_display_names_the_offending_token() {
        assert!(AuthzBasicError::UnknownRole("admn".into())
            .to_string()
            .contains("admn"));
        // `starts_with`, not `contains`: the static tail names guest and
        // adversary, so a `contains` would pass without the interpolation.
        assert!(AuthzBasicError::RoleNotSupportedYet("adversary".into())
            .to_string()
            .starts_with("authz roles: role `adversary` takes no grants"));
        assert!(AuthzBasicError::TermNotGrantableForRole {
            role: "user".into(),
            term: "admin.status".into()
        }
        .to_string()
        .starts_with("authz roles: `admin.status` is not grantable to role `user`"));
        let d = AuthzBasicError::UnknownActionTerm("admin.credential.rotate".into()).to_string();
        assert!(d.contains("admin.credential.rotate"), "{d}");
        // ...and lists what IS grantable, so the fix is in the message.
        assert!(d.contains("admin.status"), "{d}");
        assert_eq!(
            AuthzBasicError::Compile(snapshot::CompileError::Policy("p".into())).to_string(),
            "authz snapshot policy refused: p"
        );
    }

    #[test]
    fn finish_without_bindings_needs_no_lookups_and_defaults_apply() {
        let src = finish(parse(
            "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n",
        ))
        .unwrap();
        assert!(
            src.uid_map().is_empty(),
            "no bindings → no NSS resolution at all"
        );
    }

    #[test]
    fn error_displays_name_their_cause() {
        assert!(AuthzBasicError::Load("boom".into())
            .to_string()
            .contains("load refused"));
        assert!(AuthzBasicError::Bindings("b".into())
            .to_string()
            .contains("bindings invalid"));
        use crate::binding::BindingError;
        for (e, needle) in [
            (BindingError::UnknownRole("r".into()), "unknown role"),
            (BindingError::Duplicate("n".into()), "twice"),
            (
                BindingError::UidOutsideAdversary("r".into()),
                "adversary only",
            ),
        ] {
            assert!(e.to_string().contains(needle), "{e:?}");
        }
    }

    fn stand_in_digest(b: &[u8]) -> [u8; 48] {
        let mut d = [0u8; 48];
        for (i, x) in b.iter().enumerate() {
            d[i % 48] ^= x.wrapping_add(i as u8);
        }
        d[0] = b.len() as u8;
        d
    }

    #[test]
    fn the_sensitive_digest_is_the_canonical_list_and_moves_the_policy_digest() {
        let empty = source_with(SHIPPED, None, &[]);
        let listed = source_with(SHIPPED, None, &[]).with_sensitive(
            maknae_config::SensitiveList::from_entries(&["~/.ssh/**".to_string()]).unwrap(),
        );
        assert_eq!(
            empty.section_digests(stand_in_digest)["sensitive"],
            stand_in_digest(b"[]")
        );
        assert_eq!(
            listed.section_digests(stand_in_digest)["sensitive"],
            stand_in_digest(br#"["~/.ssh/**"]"#)
        );
        assert_ne!(
            compiled(&empty).policy_sha384(test_digest),
            compiled(&listed).policy_sha384(test_digest)
        );
        assert!(compiled(&empty).sensitive().is_empty());
        assert_eq!(
            compiled(&listed).sensitive().entries().collect::<Vec<_>>(),
            ["~/.ssh/**"]
        );
    }

    const TOOLS_ONE: &str = "schema_version: 1\ntools:\n  sentinel-674-one:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      echo: { subcommands: [\"hi *\"] }\n";
    const TOOLS_TWO: &str = "schema_version: 1\ntools:\n  sentinel-674-one:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      echo: { subcommands: [\"bye *\"] }\n";
    const TOOLS_674_BUILD: &str = "schema_version: 1\ntools:\n  sentinel-674-build:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo: { subcommands: [\"build *\"] }\n";
    const TOOLS_BAD_ENTRY: &str = "schema_version: 1\ntools:\n  sentinel-674-bad:\n    isolation: sentinel-674-nope\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n";

    fn tools(text: &str) -> maknae_config::ToolsCatalog {
        maknae_config::ToolsCatalog::parse(text).unwrap()
    }

    #[test]
    fn tools_section_digest_changes_with_the_file() {
        let digest = |t: &str| {
            let src = source_with(SHIPPED, None, &[]).with_tools(tools(t));
            src.section_digests(stand_in_digest)["tools"]
        };
        let empty = source_with(SHIPPED, None, &[]);
        assert_eq!(
            empty.section_digests(stand_in_digest)["tools"],
            stand_in_digest(maknae_config::ToolsCatalog::empty().canonical().as_bytes())
        );
        assert_ne!(digest(TOOLS_ONE), digest(TOOLS_TWO));
        assert_ne!(
            digest(TOOLS_ONE),
            empty.section_digests(stand_in_digest)["tools"]
        );
        assert_eq!(digest(TOOLS_ONE), digest(TOOLS_ONE));
        assert_ne!(
            compiled(&empty).policy_sha384(test_digest),
            compiled(&empty.clone().with_tools(tools(TOOLS_ONE))).policy_sha384(test_digest)
        );
    }

    #[test]
    fn disabled_entries_appear_in_problems() {
        let src = source_with(SHIPPED, None, &[]).with_tools(tools(TOOLS_BAD_ENTRY));
        let snap = compiled(&src);
        let problems = snap.identity_problems();
        assert_eq!(problems.len(), 1, "{problems:?}");
        match &problems[0] {
            IdentityProblem::ToolEntryDisabled { entry, reason } => {
                assert_eq!(entry, "sentinel-674-bad");
                assert!(reason.contains("isolation"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        assert!(snap.tools().entry("sentinel-674-bad").is_none());
        assert!(compiled(&source_with(SHIPPED, None, &[]))
            .identity_problems()
            .is_empty());
    }

    #[test]
    fn grant_naming_missing_entry_grants_nothing_and_is_a_problem() {
        let text = "schema_version: 1\ntools:\n  sentinel-674-build:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo: { subcommands: [\"build *\"] }\n  sentinel-674-off:\n    enabled: false\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n";
        let authz = "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-build cargo build *)\", \"Tool(sentinel-674-gone cargo build *)\", \"Tool(sentinel-674-off cargo build *)\"]\n  deny: [\"Tool(sentinel-674-gone-deny cargo build *)\"]\nsubjects:\n  ursula:\n    permissions:\n      allow: [\"Tool(sentinel-674-subject cargo build *)\", \"Read(~/**)\"]\n      deny: [\"Tool(sentinel-674-subject-deny cargo build *)\", \"Tool(sentinel-674-build cargo build --x)\"]\n";
        let src = source_with(authz, None, &[("ursula", 1001)]).with_tools(tools(text));
        let unknown = |snap_problems: &[IdentityProblem]| -> Vec<String> {
            snap_problems
                .iter()
                .filter_map(|p| match p {
                    IdentityProblem::ToolGrantUnknownEntry { source } => Some(source.clone()),
                    _ => None,
                })
                .collect()
        };
        let expected = [
            "permissions.deny Tool(sentinel-674-gone-deny cargo build *)",
            "permissions.allow Tool(sentinel-674-gone cargo build *)",
            "permissions.allow Tool(sentinel-674-off cargo build *)",
            "subjects.ursula.permissions.deny Tool(sentinel-674-subject-deny cargo build *)",
            "subjects.ursula.permissions.allow Tool(sentinel-674-subject cargo build *)",
        ];
        assert_eq!(unknown(src.identity_problems()), expected);
        let snap = compiled(&src);
        assert_eq!(unknown(snap.identity_problems()), expected);
        assert_eq!(snap.identity_problems().len(), 5);
    }

    #[test]
    fn grant_naming_a_program_its_entry_lacks_is_a_problem() {
        let authz = "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-build rustc build *)\", \"Tool(sentinel-674-build cargo build *)\"]\n  deny: [\"Tool(sentinel-674-build sentinel-674-prog x)\"]\nsubjects:\n  ursula:\n    permissions:\n      allow: [\"Tool(sentinel-674-build git status)\"]\n";
        let src = source_with(authz, None, &[("ursula", 1001)]).with_tools(tools(TOOLS_674_BUILD));
        let expected = [
            IdentityProblem::ToolGrantUnknownProgram {
                source: "permissions.deny Tool(sentinel-674-build sentinel-674-prog x)".into(),
            },
            IdentityProblem::ToolGrantUnknownProgram {
                source: "permissions.allow Tool(sentinel-674-build rustc build *)".into(),
            },
            IdentityProblem::ToolGrantUnknownProgram {
                source: "subjects.ursula.permissions.allow Tool(sentinel-674-build git status)"
                    .into(),
            },
        ];
        assert_eq!(src.identity_problems(), expected);
        assert_eq!(compiled(&src).identity_problems()[..], expected);
    }

    #[test]
    fn grant_naming_a_disabled_shape_is_inert_with_a_warning() {
        let mut grammars = maknae_config::GrammarSet::empty();
        grammars.grammars.insert(
            "gh".into(),
            maknae_config::Grammar::parse("gh", "schema_version: 1\nprogram: gh\ntested: { version: \"1\", date: d }\nshapes:\n  pr.view:\n    description: View.\n    class: read\n    argv: [pr, view]\n  issue.list:\n    description: List.\n    class: read\n    argv: [issue, list]\n").unwrap(),
        );
        let text = "schema_version: 1\ntools:\n  sentinel-674-shape:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      gh: { grammar: gh, shapes: [pr.view] }\n      sh: { open: true }\n      cargo: { subcommands: [\"build *\"] }\n";
        let catalog = maknae_config::ToolsCatalog::parse_with(text, &grammars).unwrap();
        assert!(catalog.disabled().is_empty(), "{:?}", catalog.disabled());
        let authz = "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-shape gh:pr.view)\", \"Tool(sentinel-674-shape gh:pr.*)\", \"Tool(sentinel-674-shape gh:*)\", \"Tool(sentinel-674-shape gh:issue.list)\", \"Tool(sentinel-674-shape gh:issue.*)\", \"Tool(sentinel-674-shape gh:pr)\", \"Tool(sentinel-674-shape sh:x)\", \"Tool(sentinel-674-shape cargo:x)\", \"Tool(sentinel-674-shape glab:x)\", \"Tool(sentinel-674-gone gh:pr.view)\"]\n  deny: [\"Tool(sentinel-674-shape gh:issue.close)\"]\nsubjects:\n  ursula:\n    permissions:\n      allow: [\"Tool(sentinel-674-shape gh:renamed.*)\", \"Tool(sentinel-674-shape gh:pr.view)\"]\n";
        let src = source_with(authz, None, &[("ursula", 1001)]).with_tools(catalog);
        let shapes = |problems: &[IdentityProblem]| -> Vec<String> {
            problems
                .iter()
                .filter_map(|p| match p {
                    IdentityProblem::ToolGrantUnknownShape { source } => Some(source.clone()),
                    _ => None,
                })
                .collect()
        };
        let expected = [
            "permissions.deny Tool(sentinel-674-shape gh:issue.close)",
            "permissions.allow Tool(sentinel-674-shape gh:issue.list)",
            "permissions.allow Tool(sentinel-674-shape gh:issue.*)",
            "permissions.allow Tool(sentinel-674-shape gh:pr)",
            "permissions.allow Tool(sentinel-674-shape sh:x)",
            "permissions.allow Tool(sentinel-674-shape cargo:x)",
            "subjects.ursula.permissions.allow Tool(sentinel-674-shape gh:renamed.*)",
        ];
        assert_eq!(shapes(src.identity_problems()), expected);
        let snap = compiled(&src);
        assert_eq!(shapes(snap.identity_problems()), expected);
        let others: Vec<_> = snap
            .identity_problems()
            .iter()
            .filter(|p| !matches!(p, IdentityProblem::ToolGrantUnknownShape { .. }))
            .collect();
        assert!(
            others.iter().all(|p| matches!(
                p,
                IdentityProblem::ToolGrantUnknownEntry { .. }
                    | IdentityProblem::ToolGrantUnknownProgram { .. }
            )),
            "{others:?}"
        );
        assert_eq!(others.len(), 2, "{others:?}");
    }

    #[test]
    fn an_argument_pattern_on_a_grammar_program_is_reported_in_either_list() {
        let mut grammars = maknae_config::GrammarSet::empty();
        grammars.grammars.insert(
            "gh".into(),
            maknae_config::Grammar::parse("gh", "schema_version: 1\nprogram: gh\ntested: { version: \"1\", date: d }\nshapes:\n  pr.view:\n    description: View.\n    class: read\n    argv: [pr, view]\n").unwrap(),
        );
        let text = "schema_version: 1\ntools:\n  sentinel-674-shape:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      gh: { grammar: gh, shapes: [pr.view] }\n      sh: { open: true }\n      cargo: { subcommands: [\"build *\"] }\n";
        let catalog = maknae_config::ToolsCatalog::parse_with(text, &grammars).unwrap();
        let authz = "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-shape gh pr view)\", \"Tool(sentinel-674-shape sh -c *)\", \"Tool(sentinel-674-shape cargo build *)\"]\n  deny: [\"Tool(sentinel-674-shape gh pr review *)\", \"Tool(sentinel-674-shape gh *)\"]\nroles:\n  user:\n    permissions:\n      deny: [\"Tool(sentinel-674-shape gh pr *)\"]\n";
        let src = source_with(authz, None, &[]).with_tools(catalog);
        let expected = [
            IdentityProblem::ToolGrantFormMismatch {
                source: "permissions.deny Tool(sentinel-674-shape gh pr review *)".into(),
            },
            IdentityProblem::ToolGrantFormMismatch {
                source: "permissions.deny Tool(sentinel-674-shape gh *)".into(),
            },
            IdentityProblem::ToolGrantFormMismatch {
                source: "permissions.allow Tool(sentinel-674-shape gh pr view)".into(),
            },
            IdentityProblem::ToolGrantFormMismatch {
                source: "roles.user.permissions.deny Tool(sentinel-674-shape gh pr *)".into(),
            },
        ];
        assert_eq!(src.identity_problems(), expected);
        assert_eq!(compiled(&src).identity_problems()[..], expected);
    }

    #[test]
    fn role_tool_grants_are_scanned_like_every_other_list() {
        let mut grammars = maknae_config::GrammarSet::empty();
        grammars.grammars.insert(
            "gh".into(),
            maknae_config::Grammar::parse("gh", "schema_version: 1\nprogram: gh\ntested: { version: \"1\", date: d }\nshapes:\n  pr.view:\n    description: View.\n    class: read\n    argv: [pr, view]\n").unwrap(),
        );
        let text = "schema_version: 1\ntools:\n  sentinel-674-shape:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      gh: { grammar: gh, shapes: [pr.view] }\n";
        let catalog = maknae_config::ToolsCatalog::parse_with(text, &grammars).unwrap();
        let authz = "schema_version: 1\nsubjects:\n  ursula:\n    permissions:\n      allow: [\"Tool(sentinel-674-gone-subject x y)\"]\nroles:\n  admin:\n    permissions:\n      deny: [\"Tool(sentinel-674-gone-admin x y)\"]\n  user:\n    permissions:\n      allow: [\"Tool(sentinel-674-shape gh:pr.view)\", \"Tool(sentinel-674-shape gh:renamed)\", \"Tool(sentinel-674-shape glab x)\"]\n      deny: [\"Tool(sentinel-674-gone x y)\"]\n";
        let src = source_with(authz, None, &[("ursula", 1001)]).with_tools(catalog);
        let expected = [
            IdentityProblem::ToolGrantUnknownEntry {
                source: "subjects.ursula.permissions.allow Tool(sentinel-674-gone-subject x y)"
                    .into(),
            },
            IdentityProblem::ToolGrantUnknownEntry {
                source: "roles.admin.permissions.deny Tool(sentinel-674-gone-admin x y)".into(),
            },
            IdentityProblem::ToolGrantUnknownEntry {
                source: "roles.user.permissions.deny Tool(sentinel-674-gone x y)".into(),
            },
            IdentityProblem::ToolGrantUnknownShape {
                source: "roles.user.permissions.allow Tool(sentinel-674-shape gh:renamed)".into(),
            },
            IdentityProblem::ToolGrantUnknownProgram {
                source: "roles.user.permissions.allow Tool(sentinel-674-shape glab x)".into(),
            },
        ];
        assert_eq!(src.identity_problems(), expected);
        assert_eq!(compiled(&src).identity_problems()[..], expected);
    }

    #[test]
    fn a_failed_credential_class_is_reported_under_its_qualified_name() {
        let text = "schema_version: 1\ncredential_classes:\n  sentinel-674-class:\n    kind: sentinel-674-nope\n";
        let src = source_with(SHIPPED, None, &[]).with_tools(tools(text));
        let problems = compiled(&src).identity_problems().to_vec();
        assert!(
            matches!(&problems[..], [IdentityProblem::ToolEntryDisabled { entry, .. }]
                if entry == "credential_classes.sentinel-674-class"),
            "{problems:?}"
        );
    }

    #[test]
    fn the_bindings_digest_is_the_section_of_bindings_yaml_under_the_same_key() {
        let s = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [\"alex\"]\n"),
            &[("alex", 1000)],
        );
        let d = s.section_digests(stand_in_digest);
        assert_eq!(d["bindings"], stand_in_digest(br#"{"admin":["alex"]}"#));
        assert_eq!(
            d["permissions"],
            stand_in_digest(
                s.policy()
                    .section_canonical("permissions")
                    .unwrap()
                    .as_bytes()
            )
        );
        let keys: Vec<&str> = d.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "bindings",
                "permissions",
                "roles",
                "schema_version",
                "sensitive",
                "tools"
            ]
        );
        let empty = source_with(SHIPPED, Some("schema_version: 1\nbindings: {}\n"), &[])
            .section_digests(stand_in_digest);
        assert_eq!(empty["bindings"], stand_in_digest(b"{}"));
        let none = source_with(SHIPPED, None, &[]).section_digests(stand_in_digest);
        assert!(!none.contains_key("bindings"));
        let no_key = source_with(SHIPPED, Some("schema_version: 1\n"), &[]);
        assert!(!no_key
            .section_digests(stand_in_digest)
            .contains_key("bindings"));
    }

    #[test]
    fn policy_paths_in_dir_names_both_files() {
        assert_eq!(
            PolicyPaths::in_dir(Path::new("/x")),
            PolicyPaths {
                authz: "/x/authz.yaml".into(),
                bindings: "/x/bindings.yaml".into(),
                sensitive: "/x/sensitive.yaml".into(),
                config_dir: "/x".into(),
                grammar_vendor: maknae_config::VENDOR_GRAMMAR_DIR.into(),
            }
        );
    }

    #[test]
    fn the_identity_layer_comes_from_bindings_yaml() {
        let s = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [alex]\n  adversary: [mallory, {uid: 4242}]\n"),
            &[("alex", 1000), ("mallory", 666)],
        );
        let layer = s.identity_layer(LABEL, Some([7; 48]));
        assert_eq!(layer.source, "/etc/maknae/bindings.yaml");
        let got: Vec<(u32, &str, &str)> = layer
            .subjects
            .iter()
            .map(|e| (e.uid, e.name.as_str(), e.role.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (666, "mallory", "adversary"),
                (1000, "alex", "admin"),
                (4242, "uid:4242", "adversary")
            ]
        );
        assert_eq!(s.paths(), &paths());
        assert!(s.bindings().roles.is_some());
        assert_eq!(s.policy_source(), PATH);
    }

    #[test]
    fn absent_and_empty_bindings_differ_across_both_spellings_of_absent() {
        let missing = compiled(&source_with(SHIPPED, None, &[]));
        let no_key = compiled(&source_with(SHIPPED, Some("schema_version: 1\n"), &[]));
        let empty = compiled(&source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings: {}\n"),
            &[],
        ));
        let principal_req = liveness_req(Some(501));
        for absent in [&missing, &no_key] {
            assert_eq!(absent.subjects(501), None);
            let a = BasicAuthorizer::from_snapshot(
                principal(),
                paths(),
                test_digest,
                Arc::clone(absent),
            );
            assert_eq!(a.decide_reporting_role(&principal_req).1, Some("admin"));
        }
        assert_eq!(empty.subjects(501), Some(vec![]));
        let e = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, empty);
        assert_eq!(e.decide_reporting_role(&principal_req).1, None);
    }

    #[test]
    fn a_uid_entry_outside_adversary_refuses_the_file() {
        let got = PolicySource::from_parts(
            parse(SHIPPED),
            bound("schema_version: 1\nbindings:\n  user: [{uid: 7}]\n"),
            UidMap::new(),
            maknae_config::AgentsLoad::default(),
            principal(),
            paths(),
        );
        assert!(
            matches!(got, Err(AuthzBasicError::Bindings(ref m)) if m.contains("adversary")),
            "{got:?}"
        );
    }

    #[test]
    fn a_missing_account_is_per_subject_and_a_failed_lookup_refuses() {
        use nix::errno::Errno;
        assert_eq!(classify_lookup(Ok(Some(7))), Lookup::Found(7));
        for absent in [
            Ok(None),
            Err(Errno::ENOENT),
            Err(Errno::ESRCH),
            Err(Errno::EBADF),
            Err(Errno::EPERM),
        ] {
            assert_eq!(classify_lookup(absent), Lookup::Absent, "{absent:?}");
        }
        for failed in [
            Errno::UnknownErrno,
            Errno::ERANGE,
            Errno::EIO,
            Errno::EMFILE,
            Errno::ENFILE,
            Errno::ENOMEM,
            Errno::EINTR,
        ] {
            assert_eq!(
                classify_lookup(Err(failed)),
                Lookup::Failed(failed as i32),
                "{failed:?}"
            );
        }
    }

    #[test]
    fn a_failed_lookup_refuses_and_a_missing_account_does_not() {
        let b = maknae_config::parse_bindings(
            "schema_version: 1\nbindings:\n  admin: [alex]\n  user: [ghost, alex]\n  adversary: [mallory, {uid: 9}]\n",
        )
        .unwrap();
        let calls = std::cell::RefCell::new(Vec::new());
        let none = parse(EMPTY);
        let map = resolve_uid_map_with(&none, &b, &[], |n| {
            calls.borrow_mut().push(n.to_string());
            match n {
                "alex" => Lookup::Found(1000),
                "mallory" => Lookup::Found(666),
                _ => Lookup::Absent,
            }
        })
        .unwrap();
        assert_eq!(
            map,
            [
                ("alex".to_string(), Some(1000)),
                ("ghost".to_string(), None),
                ("mallory".to_string(), Some(666))
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(
            *calls.borrow(),
            ["alex", "mallory", "ghost"],
            "each name once; uid entries are never looked up"
        );
        let e = resolve_uid_map_with(&none, &b, &[], |n| {
            if n == "mallory" {
                Lookup::Failed(5)
            } else {
                Lookup::Absent
            }
        })
        .unwrap_err();
        assert_eq!(
            e,
            AuthzBasicError::Bindings(
                "looking up 'mallory' failed (errno 5); nothing was changed".into()
            )
        );
        assert_eq!(
            resolve_uid_map_with(&none, &maknae_config::Bindings::missing(), &[], |_| {
                Lookup::Failed(5)
            }),
            Ok(Lookups::new())
        );
    }

    #[test]
    fn the_host_lookup_resolves_root_and_reports_a_missing_name_as_absent() {
        assert_eq!(lookup_uid("root"), Ok(Some(0)));
        assert_eq!(lookup_uid("no-such-user-maknae-496"), Ok(None));
    }

    /// Measured on macOS 26 (aarch64): a missing name is `Ok(None)`. `getpwnam_r` with a
    /// buffer too small for the record returns ERANGE and leaves errno as it was.
    #[test]
    #[ignore = "measurement: run with --ignored on each platform and record the output"]
    fn measure_the_lookup_of_a_name_with_no_account() {
        let raw = nix::unistd::User::from_name("no-such-user-maknae-496")
            .map(|u| u.map(|u| u.uid.as_raw()));
        println!(
            "from_name -> {raw:?}; classified {:?}",
            classify_lookup(raw)
        );
    }

    #[test]
    fn an_unresolvable_name_leaves_only_that_subject_unbound() {
        let s = source_with(
            SHIPPED,
            Some("schema_version: 1\nbindings:\n  admin: [alex]\n  user: [ghost]\n"),
            &[("alex", 1000)],
        );
        assert_eq!(
            s.identity_problems(),
            [IdentityProblem::Unresolved {
                role: "user",
                name: "ghost".into()
            }]
        );
        let snap = compiled(&s);
        assert_eq!(snap.identity_problems().as_ref(), s.identity_problems());
        let a = BasicAuthorizer::from_snapshot(principal(), paths(), test_digest, snap);
        assert_eq!(
            a.decide_reporting_role(&liveness_req(Some(1000))).1,
            Some("admin")
        );
        assert_eq!(
            a.decide_oracle(&s, &liveness_req(Some(1000))),
            (Verdict::Indeterminate, None),
            "before #496 the whole file refused"
        );
    }

    #[test]
    fn policy_source_keeps_its_parts_and_declares_its_identity_layer() {
        let policy = parse("schema_version: 1\n");
        let bindings = bound(
            "schema_version: 1\nbindings:\n  user: [\"ursula\"]\n  admin: [\"alex\"]\n  adversary: [\"mallory\"]\n",
        );
        let uid_map: UidMap = [("alex", 1000), ("ursula", 7), ("mallory", 666)]
            .iter()
            .map(|(n, u)| (n.to_string(), *u))
            .collect();
        let src = PolicySource::from_parts(
            policy.clone(),
            bindings.clone(),
            uid_map.clone(),
            maknae_config::AgentsLoad::default(),
            principal(),
            paths(),
        )
        .unwrap();
        assert_eq!(src.policy(), &policy);
        assert_eq!(src.bindings(), &bindings);
        assert_eq!(src.principal(), &principal());
        assert_eq!(src.paths(), &paths());
        assert_eq!(src.uid_map(), uid_map);
        let layer = src.identity_layer("UNCLASSIFIED", Some([4; 48]));
        let entry = |uid: u32, name: &str, role: &str| maknae_graph::identity::SubjectEntry {
            uid,
            name: name.into(),
            role: role.into(),
        };
        assert_eq!(
            layer,
            maknae_graph::identity::IdentityLayer {
                aliases: Default::default(),
                agents: Default::default(),
                source: "/etc/maknae/bindings.yaml".into(),
                label: "UNCLASSIFIED".into(),
                bindings_sha384: Some([4; 48]),
                subjects: vec![
                    entry(7, "ursula", "user"),
                    entry(666, "mallory", "adversary"),
                    entry(1000, "alex", "admin"),
                ],
            }
        );
    }

    #[test]
    fn policy_source_refuses_a_non_utf8_policy_path() {
        use std::os::unix::ffi::OsStrExt;
        let bad = PathBuf::from(std::ffi::OsStr::from_bytes(b"/etc/maknae/auth\xffz.yaml"));
        for paths in [
            PolicyPaths {
                authz: bad.clone(),
                ..paths()
            },
            PolicyPaths {
                bindings: bad.clone(),
                ..paths()
            },
        ] {
            let got = PolicySource::from_parts(
                parse("schema_version: 1\n"),
                maknae_config::Bindings::missing(),
                UidMap::new(),
                maknae_config::AgentsLoad::default(),
                principal(),
                paths,
            );
            assert!(
                matches!(got, Err(AuthzBasicError::Load(ref m)) if m.contains("is not UTF-8")),
                "{got:?}"
            );
        }
    }

    #[test]
    fn policy_source_validates_like_construction() {
        let parts = |body: &str, uids: &[(&str, u32)]| {
            PolicySource::from_parts(
                maknae_config::parse_authz(body).unwrap(),
                maknae_config::Bindings::missing(),
                uids.iter().map(|(n, u)| (n.to_string(), *u)).collect(),
                maknae_config::AgentsLoad::default(),
                principal(),
                paths(),
            )
        };
        let ghost = PolicySource::from_parts(
            parse("schema_version: 1\n"),
            bound("schema_version: 1\nbindings:\n  user: [\"ghost\"]\n"),
            UidMap::new(),
            maknae_config::AgentsLoad::default(),
            principal(),
            paths(),
        )
        .unwrap();
        assert_eq!(ghost.identity_problems()[0].names(), ["ghost"]);
        assert!(matches!(
            PolicySource::from_parts(
                parse("schema_version: 1\n"),
                bound("schema_version: 1\nbindings:\n  gest: [\"ghost\"]\n"),
                UidMap::new(),
                maknae_config::AgentsLoad::default(),
                principal(),
                paths(),
            ),
            Err(AuthzBasicError::Bindings(ref m)) if m.contains("'gest'")
        ));
        assert_eq!(
            parts(
                "schema_version: 1\nroles:\n  admin:\n    allow: [\"admin.credential.rotate\"]\n",
                &[]
            )
            .unwrap_err(),
            AuthzBasicError::UnknownActionTerm("admin.credential.rotate".into())
        );
        assert_eq!(
            parts(
                "schema_version: 1\ndestinations:\n  guest:\n    allow: [\"provider:x\"]\n",
                &[]
            )
            .unwrap_err(),
            AuthzBasicError::RoleNotSupportedYet("guest".into())
        );
    }

    #[test]
    fn policy_source_load_sits_behind_the_production_door() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mab_src_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        for (name, body) in [
            ("authz.yaml", "schema_version: 1\n"),
            ("bindings.yaml", "schema_version: 1\n"),
            (maknae_config::SENSITIVE_FILE, SSH_SENSITIVE),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let got = PolicySource::load(PolicyPaths::in_dir(&dir), principal());
        let _ = std::fs::remove_dir_all(&dir);
        if nix::unistd::geteuid().is_root() {
            let src = got.expect("as root the fixture IS root-owned");
            assert_eq!(src.sensitive().entries().collect::<Vec<_>>(), ["~/.ssh/**"]);
        } else {
            assert!(
                matches!(got, Err(AuthzBasicError::Load(ref m)) if m.contains("root")),
                "{got:?}"
            );
        }
    }

    #[test]
    fn the_host_lookups_read_this_hosts_accounts_and_groups() {
        let uid = nix::unistd::geteuid();
        let gid = nix::unistd::getegid();
        let acct = (HostLookups::HOST.account)(uid.as_raw())
            .unwrap()
            .expect("the test account has a passwd entry");
        assert_eq!(acct.uid, uid.as_raw());
        assert_eq!(acct.primary_gid, gid.as_raw());
        let group = nix::unistd::Group::from_gid(gid)
            .unwrap()
            .expect("the test account's group has a group entry");
        assert_eq!(
            (HostLookups::HOST.group)(&group.name),
            Ok(Some(gid.as_raw()))
        );
        assert_eq!(
            (HostLookups::HOST.group)("maknae-no-such-group-609"),
            Ok(None)
        );
    }

    /// In-crate killers for the feature-gated wrapper (`cargo mutants -p` runs
    /// only in-package tests, so these — not the kernel e2e — are what kill the
    /// wrapper's mutants).
    #[cfg(all(unix, feature = "hermetic-test-seam"))]
    mod hermetic {
        use super::super::*;
        use super::{
            arrives, audit_permit, bound, contained, no_role, principal, whoami, CONTAINED, EMPTY,
            LABEL, TOOLS_BAD_ENTRY, TOOLS_ONE,
        };
        use maknae_security::{Authorizer, Verdict};
        use std::os::unix::fs::PermissionsExt;

        fn hobi_account(uid: u32) -> Result<Option<maknae_io::HostAccount>, String> {
            Ok((uid == 2001).then(|| maknae_io::HostAccount {
                uid,
                name: "hobi-svc".into(),
                primary_gid: uid,
                shell: "/usr/sbin/nologin".into(),
                dir: "/var/empty".into(),
                named_groups: Vec::new(),
            }))
        }

        fn no_daemons() -> Result<maknae_io::DaemonFacts, String> {
            Ok(maknae_io::DaemonFacts {
                uids: Vec::new(),
                gids: Vec::new(),
            })
        }

        fn no_group(_: &str) -> Result<Option<u32>, String> {
            Ok(None)
        }

        #[test]
        fn set_hosts_decides_the_next_load_with_the_given_lookups() {
            let fx = Fixture::new("set_hosts");
            write(&fx.policy(), EMPTY);
            let agents = fx.0.join(maknae_config::AGENTS_DIR);
            let dir = agents.join("hobi");
            std::fs::create_dir_all(&dir).unwrap();
            for d in [&agents, &dir] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o750)).unwrap();
            }
            write(
                &dir.join(maknae_config::ENROLLMENT_FILE),
                "agent_id: hobi\naccount: hobi-svc\nuid: 2001\nrole: user\n",
            );
            let auth = HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest)
                .unwrap();
            auth.set_hosts(HostLookups {
                account: |_| Ok(None),
                daemons: no_daemons,
                group: no_group,
            });
            auth.reload_from_file().unwrap();
            assert_eq!(auth.snapshot().agent_uid("hobi"), None);
            auth.set_hosts(HostLookups {
                account: hobi_account,
                daemons: no_daemons,
                group: no_group,
            });
            auth.reload_from_file().unwrap();
            assert_eq!(auth.snapshot().agent_uid("hobi"), Some(2001));
        }

        const EMPTY_SENSITIVE: &str = "schema_version: 1\nsensitive: []\n";

        fn fixture_req() -> maknae_config::TargetRequired {
            maknae_config::TargetRequired {
                owner: None,
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: None,
            }
        }

        fn write(p: &std::path::Path, body: &str) {
            std::fs::write(p, body).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o640)).unwrap();
        }

        struct Fixture(std::path::PathBuf);

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        impl Fixture {
            fn new(tag: &str) -> Self {
                let d = std::env::temp_dir().join(format!("mab_herm_{tag}_{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&d);
                std::fs::create_dir_all(&d).unwrap();
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
                write(&d.join(maknae_config::SENSITIVE_FILE), EMPTY_SENSITIVE);
                Fixture(d)
            }

            fn policy(&self) -> std::path::PathBuf {
                self.paths().authz
            }

            fn bindings(&self) -> std::path::PathBuf {
                self.paths().bindings
            }

            fn paths(&self) -> PolicyPaths {
                PolicyPaths::in_dir(&self.0).with_grammar_vendor(self.0.join("vendor"))
            }

            fn bind(&self, role: &str) {
                write(
                    &self.bindings(),
                    &format!("schema_version: 1\nbindings:\n  {role}: [\"root\"]\n"),
                );
            }

            fn write_bindings(&self, body: &str) {
                write(&self.bindings(), body);
            }

            fn authorizer(&self, role: &str) -> HermeticAuthorizer {
                write(&self.policy(), EMPTY);
                self.bind(role);
                HermeticAuthorizer::new(self.paths(), principal(), fixture_req(), test_digest)
                    .unwrap()
            }
        }

        fn admin_request(uid: i64, action: &str) -> maknae_security::Request {
            let mut r = whoami(uid);
            r.action = maknae_security::Action(action.into());
            r
        }

        fn write_tools(fx: &Fixture, body: &str) {
            write(&fx.0.join(maknae_config::TOOLS_FILE), body);
        }

        const GH_GRAMMAR: &str = "schema_version: 1\nprogram: gh\ntested: { version: \"2.105.0\", date: 2026-11-24 }\nshapes:\n  pr.view:\n    description: View a pull request.\n    class: read\n    argv: [pr, view]\n";
        const GH_ENTRY: &str = "schema_version: 1\ntools:\n  sentinel-674-gh:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      gh: { grammar: gh, shapes: [pr.view] }\n";

        fn write_grammar(fx: &Fixture, name: &str, body: &str) {
            let dir = fx.0.join(maknae_config::GRAMMARS_DIR);
            if !dir.exists() {
                std::fs::create_dir(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
            }
            write(&dir.join(name), body);
        }

        fn write_dropin(fx: &Fixture, name: &str, body: &str) {
            let dir = fx.0.join(maknae_config::TOOLS_DROPIN_DIR);
            if !dir.exists() {
                std::fs::create_dir(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
            }
            write(&dir.join(name), body);
        }

        fn loaded(fx: &Fixture) -> PolicySource {
            PolicySource::load_with_requirement(fx.paths(), principal(), fixture_req()).unwrap()
        }

        fn tools_digest(fx: &Fixture) -> [u8; 48] {
            loaded(fx).section_digests(super::stand_in_digest)["tools"]
        }

        fn policy_fixture(tag: &str) -> Fixture {
            let fx = Fixture::new(tag);
            write(&fx.policy(), EMPTY);
            fx.bind("admin");
            fx
        }

        #[test]
        fn tools_digest_changes_with_a_dropin() {
            let fx = policy_fixture("digest_dropin");
            write_tools(&fx, TOOLS_ONE);
            let alone = tools_digest(&fx);
            write_dropin(&fx, "a.yaml", "schema_version: 1\n");
            let empty_dropin = tools_digest(&fx);
            assert_ne!(alone, empty_dropin);
            write_dropin(&fx, "a.yaml", "schema_version:    1\n\n");
            assert_eq!(tools_digest(&fx), empty_dropin);
            write_dropin(
                &fx,
                "a.yaml",
                &TOOLS_ONE.replace("sentinel-674-one", "sentinel-674-two"),
            );
            let with_entry = tools_digest(&fx);
            assert_ne!(with_entry, empty_dropin);
            let src = loaded(&fx);
            assert!(src.tools().entry("sentinel-674-two").is_some());
            assert!(src.tools().entry("sentinel-674-one").is_some());
            let auth = HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest)
                .unwrap();
            assert!(auth.snapshot().tools().entry("sentinel-674-two").is_some());
        }

        #[test]
        fn tools_digest_changes_with_an_enabled_grammar() {
            let fx = policy_fixture("digest_grammar");
            write_tools(&fx, GH_ENTRY);
            let without = loaded(&fx);
            assert!(without.tools().entry("sentinel-674-gh").is_none());
            write_grammar(&fx, "gh.yaml", GH_GRAMMAR);
            let src = loaded(&fx);
            assert!(src.grammars().grammars.contains_key("gh"));
            assert!(src.tools().entry("sentinel-674-gh").is_some());
            let first = tools_digest(&fx);
            assert_ne!(
                first,
                without.section_digests(super::stand_in_digest)["tools"]
            );
            write_grammar(
                &fx,
                "gh.yaml",
                &GH_GRAMMAR.replace("View a pull request.", "Show a pull request."),
            );
            assert_ne!(tools_digest(&fx), first);
            let auth = HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest)
                .unwrap();
            assert!(auth.snapshot().tools().entry("sentinel-674-gh").is_some());
        }

        #[test]
        fn tools_digest_ignores_a_grammar_no_entry_names() {
            let fx = policy_fixture("digest_unnamed");
            write_tools(&fx, TOOLS_ONE);
            let before = tools_digest(&fx);
            write_grammar(&fx, "gh.yaml", GH_GRAMMAR);
            assert!(loaded(&fx).grammars().grammars.contains_key("gh"));
            assert_eq!(tools_digest(&fx), before);
            let off = GH_ENTRY.replace(
                "  sentinel-674-gh:\n",
                "  sentinel-674-gh:\n    enabled: false\n",
            );
            write_tools(&fx, &off);
            let off_digest = tools_digest(&fx);
            write_grammar(
                &fx,
                "gh.yaml",
                &GH_GRAMMAR.replace("View a pull request.", "Show a pull request."),
            );
            assert_eq!(tools_digest(&fx), off_digest);
        }

        #[test]
        fn disabled_grammars_and_shapes_are_identity_problems() {
            let fx = policy_fixture("grammar_problems");
            write_grammar(
                &fx,
                "gh.yaml",
                "schema_version: 1\nprogram: sentinel-674-other\n",
            );
            write_grammar(
                &fx,
                "git.yaml",
                "schema_version: 1\nprogram: git\ntested: { version: \"1\", date: d }\nshapes:\n  st:\n    description: Status.\n    class: read\n    argv: [status]\n  sentinel-674-bad:\n    description: Bad.\n    class: sentinel-674-nope\n    argv: [x]\n",
            );
            write_tools(&fx, GH_ENTRY);
            let src = loaded(&fx);
            let problems: Vec<(String, String)> = src
                .identity_problems()
                .iter()
                .map(|p| match p {
                    IdentityProblem::ToolEntryDisabled { entry, reason } => {
                        (entry.clone(), reason.clone())
                    }
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(problems.len(), 3, "{problems:?}");
            assert_eq!(problems[0].0, "grammars/gh.yaml");
            assert!(problems[0].1.contains("sentinel-674-other"), "{problems:?}");
            assert_eq!(problems[1].0, "grammars/git.yaml#sentinel-674-bad");
            assert!(problems[1].1.contains("sentinel-674-nope"), "{problems:?}");
            assert_eq!(problems[2].0, "sentinel-674-gh");
            assert!(
                problems[2].1.contains("grammar `gh` is disabled"),
                "{problems:?}"
            );
            assert_eq!(
                src.grammars().disabled[0].file,
                "gh.yaml",
                "{:?}",
                src.grammars()
            );
        }

        #[test]
        fn load_without_tools_yaml_has_empty_catalog() {
            let fx = Fixture::new("tools_absent");
            let auth = fx.authorizer("admin");
            assert!(auth.snapshot().tools().is_empty());
            assert!(auth.snapshot().identity_problems().is_empty());
        }

        #[test]
        fn malformed_tools_yaml_fails_policy_load() {
            let fx = Fixture::new("tools_bad");
            write(&fx.policy(), EMPTY);
            fx.bind("admin");
            for body in [
                "schema_version: 1\ntools: [\n",
                "schema_version: 2\n",
                "schema_version: 1\nsentinel-674-key: 1\n",
            ] {
                write_tools(&fx, body);
                let got =
                    PolicySource::load_with_requirement(fx.paths(), principal(), fixture_req());
                assert!(
                    matches!(&got, Err(AuthzBasicError::Load(m)) if m.contains(maknae_config::TOOLS_FILE)),
                    "{body:?}: {got:?}"
                );
            }
        }

        #[test]
        fn the_hermetic_baseline_serves_the_installed_snapshots_catalog() {
            let fx = Fixture::new("tools_catalog");
            write_tools(&fx, TOOLS_ONE);
            write(
                &fx.policy(),
                "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-one echo hi *)\"]\n",
            );
            fx.bind("user");
            let auth = HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest)
                .unwrap();
            let forges = maknae_config::ForgeSet::empty();
            let got = Baseline::catalog_for(&auth, 0, 501, &forges).unwrap();
            assert!(Arc::ptr_eq(
                &got,
                &auth
                    .snapshot()
                    .catalog_for(0, 501, &forges, test_digest)
                    .unwrap()
            ));
            let g = maknae_graph::catalog::decode(&got.bytes).unwrap();
            assert_eq!(maknae_graph::catalog::entries(&g), ["sentinel-674-one"]);
        }

        #[test]
        fn a_present_tools_yaml_reaches_the_snapshot() {
            let fx = Fixture::new("tools_present");
            write_tools(&fx, TOOLS_ONE);
            let auth = fx.authorizer("admin");
            assert!(auth.snapshot().tools().entry("sentinel-674-one").is_some());
        }

        #[test]
        fn a_disabled_entry_in_the_file_is_reported_by_the_loaded_snapshot() {
            let fx = Fixture::new("tools_disabled");
            write_tools(&fx, TOOLS_BAD_ENTRY);
            let auth = fx.authorizer("admin");
            let snap = auth.snapshot();
            assert!(matches!(
                snap.identity_problems().as_ref(),
                [IdentityProblem::ToolEntryDisabled { entry, .. }] if entry == "sentinel-674-bad"
            ));
        }

        #[test]
        fn the_decision_log_is_empty_until_armed_and_a_clear_keeps_it_armed() {
            let fx = Fixture::new("decision-log");
            let auth = fx.authorizer("admin");
            auth.decide(&whoami(0));
            assert!(auth.decision_log().is_empty());
            auth.arm_decision_log();
            auth.decide(&whoami(3));
            let here = std::thread::current().id();
            assert_eq!(auth.decision_log(), [(3, here)]);
            auth.clear_decision_log();
            assert!(auth.decision_log().is_empty());
            auth.decide(&whoami(4));
            assert_eq!(
                auth.decision_log(),
                [(4, here)],
                "still armed after a clear"
            );
        }

        #[test]
        fn a_batch_on_a_snapshot_answers_each_request_as_a_single_decision_does() {
            let fx = Fixture::new("batch-on-snapshot");
            let auth = fx.authorizer("admin");
            let reqs = [whoami(0), admin_request(0, "admin.status")];
            let snap = auth.snapshot();
            let all = Baseline::decide_cited_all_on(&auth, &snap, &reqs);
            assert_eq!(all.len(), reqs.len());
            for (got, req) in all.iter().zip(&reqs) {
                assert_eq!(
                    format!("{:?}", got.verdict),
                    format!("{:?}", auth.decide_cited(req).verdict)
                );
            }
        }

        #[test]
        fn a_candidate_decides_on_its_own_snapshot_not_the_installed_one() {
            let fx = Fixture::new("candidate");
            let auth = fx.authorizer("admin");
            let installed = auth.snapshot();
            fx.write_bindings(
                "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary:\n    - uid: 0\n",
            );
            let next = auth.compile_from_file().unwrap();
            let req = admin_request(0, "admin.whoami");
            assert!(matches!(
                Candidate::new(&next, auth.principal()).decide(&req),
                Verdict::Deny { .. }
            ));
            assert!(matches!(
                Candidate::new(&installed, auth.principal()).decide(&req),
                Verdict::Permit { .. }
            ));
            assert!(
                Arc::ptr_eq(&installed, &auth.snapshot()),
                "nothing was installed"
            );
            assert_eq!(
                Candidate::new(&next, auth.principal())
                    .decide_cited_all(&[req.clone(), req.clone()])
                    .len(),
                2
            );
            let on_installed = Candidate::new(&installed, auth.principal());
            assert_eq!(on_installed.decide_cited(&req), auth.decide_cited(&req));
            assert_eq!(
                on_installed.decide_reporting_role(&req),
                (audit_permit(), Some("admin"))
            );
            assert_eq!(
                on_installed.decide_cited_all(&[admin_request(0, "admin.status"), req.clone()]),
                auth.decide_cited_all(&[admin_request(0, "admin.status"), req])
            );
        }

        static ASKED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

        fn counting(name: &str) -> Result<Option<u32>, i32> {
            ASKED.lock().unwrap().push(name.to_string());
            match name {
                "dave" => Err(5),
                "nobody" => Ok(None),
                _ => Ok(Some(7000)),
            }
        }

        #[test]
        fn a_swapped_lookup_answers_every_resolution_of_that_source() {
            let fx = Fixture::new("set_lookup");
            write(&fx.policy(), EMPTY);
            fx.bind("admin");
            let mut src =
                PolicySource::load_with_requirement(fx.paths(), principal(), fixture_req())
                    .unwrap();
            src.set_lookup(counting);
            let asked = || std::mem::take(&mut *ASKED.lock().unwrap());
            let b = |extra: &str| {
                bound(&format!(
                    "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"{extra}\"]\n"
                ))
            };

            let reloaded = src.with_bindings(b("bob")).unwrap();
            assert_eq!(asked(), ["root", "bob"]);
            assert_eq!(
                reloaded.uid_map(),
                [("bob".into(), 7000), ("root".into(), 7000)].into()
            );

            let live = src.with_live_bindings(b("carol")).unwrap();
            assert_eq!(asked(), ["carol"]);
            assert_eq!(
                live.uid_map(),
                [("carol".into(), 7000), ("root".into(), 0)].into()
            );

            let absent = live.with_live_bindings(b("nobody")).unwrap();
            assert_eq!(asked(), ["nobody"]);
            assert_eq!(absent.lookups_for_test()["nobody"], None);

            assert_eq!(
                src.with_live_bindings(b("dave")).unwrap_err(),
                AuthzBasicError::Bindings(
                    "looking up 'dave' failed (errno 5); nothing was changed".into()
                )
            );
            assert_eq!(asked(), ["dave"]);
        }

        #[test]
        fn policy_source_loads_through_the_hermetic_door_resolving_uids() {
            let fx = Fixture::new("source");
            write(&fx.policy(), EMPTY);
            fx.bind("admin");
            let got = PolicySource::load_with_requirement(fx.paths(), principal(), fixture_req());
            write(
                &fx.bindings(),
                "schema_version: 1\nbindings:\n  user: [\"no-such-user-maknae-489\"]\n",
            );
            let unresolvable =
                PolicySource::load_with_requirement(fx.paths(), principal(), fixture_req());
            let missing_authz = PolicySource::load_with_requirement(
                PolicyPaths {
                    authz: fx.0.join("absent.yaml"),
                    ..fx.paths()
                },
                principal(),
                fixture_req(),
            );
            std::fs::remove_file(fx.bindings()).unwrap();
            let missing_bindings =
                PolicySource::load_with_requirement(fx.paths(), principal(), fixture_req());
            let src = got.unwrap();
            assert_eq!(src.uid_map().get("root"), Some(&0));
            assert_eq!(src.paths(), &fx.paths());
            assert_eq!(
                unresolvable.unwrap().identity_problems(),
                [IdentityProblem::Unresolved {
                    role: "user",
                    name: "no-such-user-maknae-489".into()
                }]
            );
            assert!(matches!(missing_authz, Err(AuthzBasicError::Load(_))));
            let absent = missing_bindings.expect("a missing bindings.yaml is bindings absent");
            assert!(absent.bindings().is_missing());
        }

        #[test]
        fn constructor_loads_and_reports_an_unresolvable_binding() {
            let fx = Fixture::new("bindfail");
            write(&fx.policy(), EMPTY);
            write(
                &fx.bindings(),
                "schema_version: 1\nbindings:\n  user: [\"no-such-user-maknae-77\"]\n",
            );
            let got = HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest)
                .unwrap();
            assert_eq!(
                got.snapshot().identity_problems()[0].names(),
                ["no-such-user-maknae-77"]
            );
            assert_eq!(got.decide_reporting_role(&whoami(501)).1, None);
        }

        /// #275: the decision reports the role it was MADE ON. All four shipped
        /// roles, through the real decide path.
        #[test]
        fn the_decision_reports_the_role_it_was_made_on_for_every_shipped_role() {
            for role in ["admin", "user", "guest", "adversary"] {
                let fx = Fixture::new(&format!("role_{role}"));
                let auth = fx.authorizer(role);
                let (_v, got) = auth.decide_reporting_role(&whoami(0));
                assert_eq!(got, Some(role), "role reported for binding {role}");
            }
        }

        #[test]
        fn a_subject_resolving_to_no_role_reports_none_not_a_default() {
            let fx = Fixture::new("norole");
            let auth = fx.authorizer("admin");
            let (v, got) = auth.decide_reporting_role(&whoami(4242));
            assert_eq!(got, None, "an unbound uid must never be given a role");
            assert!(
                matches!(v, Verdict::NotApplicable { .. }),
                "expected the annotated absence, got {v:?}"
            );
        }

        /// The wrapper DELEGATES every seam method; a trait default would
        /// answer `None`/`unknown` and prove nothing.
        #[test]
        fn the_wrapper_delegates_every_seam_method() {
            let fx = Fixture::new("delegate");
            write(
                &fx.policy(),
                include_str!("../../../packaging/common/authz.yaml"),
            );
            fx.bind("admin");
            let auth = HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest)
                .unwrap();
            let (v, got) = auth.decide_reporting_role(&whoami(0));
            assert_eq!((v, got), (audit_permit(), Some("admin")));
            assert_eq!(auth.decide(&whoami(0)), audit_permit());
            let d = auth.decide_cited(&super::ssh_read(0));
            assert_eq!(d.role, Some("admin"));
            assert!(d
                .rule
                .clone()
                .expect("cited")
                .section
                .ends_with("#permissions"));
            let batch = [whoami(0), super::ssh_read(0)];
            assert_eq!(
                auth.decide_cited_all(&batch),
                vec![auth.inner.decide_cited(&batch[0]), d]
            );
            assert_eq!(auth.backend_name(), "maknae-authz-basic");
            assert_eq!(
                auth.subjects().expect("an explicit block")[0].members,
                vec!["uid:0".to_string()]
            );
        }

        #[test]
        fn decide_agrees_with_the_role_reporting_path() {
            let fx = Fixture::new("agree");
            let auth = fx.authorizer("admin");
            for uid in [0, 501, 4242] {
                assert_eq!(
                    auth.decide(&whoami(uid)),
                    auth.decide_reporting_role(&whoami(uid)).0,
                    "uid {uid}"
                );
            }
        }

        /// A file edit changes nothing until a reload; a refused reload keeps
        /// the old snapshot.
        #[test]
        fn containment_bites_on_the_next_request_after_a_reload() {
            let fx = Fixture::new("contain");
            let auth = fx.authorizer("user");
            let ping = super::liveness_req(Some(0));
            assert_eq!(auth.decide(&ping), audit_permit());

            fx.bind("adversary");
            assert_eq!(
                auth.decide(&ping),
                audit_permit(),
                "the per-request re-read is removed; a reload is the only transition"
            );
            auth.reload_from_file().unwrap();
            assert_eq!(auth.decide(&whoami(0)), contained());

            write(&fx.policy(), "not: [valid");
            assert!(matches!(
                auth.reload_from_file(),
                Err(AuthzBasicError::Load(_))
            ));
            assert_eq!(auth.decide(&whoami(0)), contained());

            write(&fx.policy(), EMPTY);
            write(
                &fx.bindings(),
                "schema_version: 1\nbindings:\n  adversary: [\"root\"]\n  user: [\"nobody-new-maknae-489\"]\n",
            );
            auth.reload_from_file().unwrap();
            assert_eq!(
                auth.snapshot().identity_problems()[0].names(),
                ["nobody-new-maknae-489"]
            );
            assert_eq!(auth.decide(&whoami(0)), contained());
        }

        #[test]
        fn invalid_grants_edited_in_after_boot_refuse_the_reload() {
            let fx = Fixture::new("grants");
            let auth = fx.authorizer("admin");
            let before = auth.snapshot();
            write(
                &fx.policy(),
                &format!("{EMPTY}roles:\n  admin:\n    allow: [\"admin.credential.rotate\"]\n"),
            );
            assert_eq!(
                auth.reload_from_file(),
                Err(AuthzBasicError::UnknownActionTerm(
                    "admin.credential.rotate".into()
                ))
            );
            assert!(Arc::ptr_eq(&before, &auth.snapshot()));
        }

        #[test]
        fn a_reload_whose_subjects_fail_keeps_the_installed_snapshot_deciding() {
            const GRANT: &str = "roles:\n  admin:\n    allow: [\"admin.status\"]\n";
            let fx = Fixture::new("subjfail");
            let auth = fx.authorizer("admin");
            write(
                &fx.policy(),
                &format!("{EMPTY}{GRANT}subjects:\n  root:\n    actions:\n      allow: [\"admin.status\"]\n"),
            );
            auth.reload_from_file().unwrap();
            let status = admin_request(0, "admin.status");
            let decided = auth.decide(&status);
            assert!(matches!(decided, Verdict::Permit { .. }), "{decided:?}");
            let before = auth.snapshot();
            write(
                &fx.policy(),
                &format!(
                    "{EMPTY}{GRANT}subjects:\n  root:\n    actions:\n      allow: [\"fs.read\", \"fs.exec\"]\n"
                ),
            );
            assert_eq!(
                auth.reload_from_file(),
                Err(AuthzBasicError::UnknownAction("fs.exec".into()))
            );
            assert!(Arc::ptr_eq(&before, &auth.snapshot()));
            assert_eq!(auth.decide(&status), decided);
        }

        #[test]
        fn trait_path_flips_only_at_reload() {
            let fx = Fixture::new("flip");
            let auth = fx.authorizer("admin");
            assert_eq!(auth.decide(&whoami(0)), audit_permit());
            fx.bind("adversary");
            assert_eq!(auth.decide(&whoami(0)), audit_permit());
            auth.reload_from_file().unwrap();
            assert_eq!(
                auth.decide(&whoami(0)),
                Verdict::Deny {
                    reason: CONTAINED.into()
                }
            );
        }

        #[test]
        fn wrapper_subjects_delegate_and_follow_the_snapshot() {
            let fx = Fixture::new("subjects");
            let auth = fx.authorizer("admin");
            assert_eq!(auth.subjects().unwrap()[0].role, "admin");
            fx.bind("adversary");
            assert_eq!(auth.subjects().unwrap()[0].role, "admin");
            auth.reload_from_file().unwrap();
            assert_eq!(auth.subjects().unwrap()[0].role, "adversary");
        }

        #[test]
        fn a_graph_with_a_sync_base_does_not_reload_through_the_file_seam() {
            let fx = Fixture::new("synced");
            let auth = fx.authorizer("admin");
            let current = auth.snapshot();
            let e = maknae_graph::identity::extract(current.persisted()).unwrap();
            let token = if e.layer.bindings_sha384.is_some() {
                r#"{"admin":["root"]}"#
            } else {
                "null"
            };
            let sync = maknae_graph::sync::SyncBase {
                base: token.into(),
                live: token.into(),
                conflicts: "[]".into(),
            };
            let synced = maknae_graph::identity::build(
                &e.layer,
                e.baseline.as_ref(),
                Some(&sync),
                &maknae_graph::control::ControlLayer::default(),
                &maknae_graph::kernel::persisted_compiled_set(LABEL),
                e.vocabulary_sha384.unwrap(),
                current.revision(),
                maknae_graph::record::ProvenanceKind::Seed,
            )
            .unwrap();
            let source = Baseline::load_source(&auth).unwrap();
            let snap = snapshot::compile(
                Arc::new(synced),
                &source,
                &compiled_set(LABEL),
                &source.section_digests(test_digest),
            )
            .unwrap();
            Baseline::install(&auth, Arc::new(snap));
            match auth.reload_from_file() {
                Err(AuthzBasicError::Compile(snapshot::CompileError::Identity(m))) => {
                    assert_eq!(m, SYNCED_GRAPH);
                    assert!(m.contains("sync base"), "{m}");
                }
                other => panic!("expected the sync-base refusal, got {other:?}"),
            }
        }

        #[test]
        fn decide_never_touches_the_file() {
            let fx = Fixture::new("gone");
            let auth = fx.authorizer("admin");
            std::fs::remove_file(fx.policy()).unwrap();
            assert_eq!(auth.decide(&whoami(0)), audit_permit());
            assert!(matches!(
                auth.reload_from_file(),
                Err(AuthzBasicError::Load(_))
            ));
        }

        /// A reload that changes the identity layer advances the in-memory
        /// identity graph one revision; an unchanged one keeps it.
        #[test]
        fn compile_from_file_advances_the_revision_only_when_the_layer_changes() {
            let fx = Fixture::new("revision");
            let auth = fx.authorizer("admin");
            assert_eq!(auth.snapshot().revision(), 1);
            let same = auth.compile_from_file().unwrap();
            assert!(Arc::ptr_eq(same.persisted(), auth.snapshot().persisted()));
            fx.bind("adversary");
            let next = auth.compile_from_file().unwrap();
            assert_eq!(next.revision(), 2);
            assert_eq!(auth.snapshot().revision(), 1, "compile does not install");
            assert_eq!(Baseline::digest(&auth)(b"x"), test_digest(b"x"));
            assert_eq!(auth.digest()(b"y"), test_digest(b"y"));
        }

        #[test]
        fn an_installed_principal_is_admin_on_the_next_hermetic_decision_when_bindings_are_absent()
        {
            let fx = Fixture::new("principal");
            write(&fx.policy(), EMPTY);
            write(&fx.bindings(), "schema_version: 1\n");
            let auth = HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest)
                .unwrap();
            assert_eq!(auth.decide(&whoami(501)), audit_permit());
            let next = maknae_config::Principal {
                name: "b".into(),
                uid: 777,
            };
            let turn = auth.live_turn().try_take().unwrap();
            Baseline::install_principal(&auth, &turn, next.clone()).unwrap();
            drop(turn);
            assert_eq!(auth.decide(&whoami(501)), no_role());
            assert_eq!(auth.decide(&whoami(777)), audit_permit());
            assert_eq!(Baseline::principal(&auth), next);
            assert_eq!(
                Baseline::load_source(&auth).unwrap().principal(),
                &next,
                "a reload loads with the installed principal"
            );
            auth.reload_from_file().unwrap();
            assert_eq!(auth.decide(&whoami(777)), audit_permit());
            assert_eq!(auth.decide(&whoami(501)), no_role());
        }

        #[test]
        fn the_hermetic_baseline_delegates_to_its_inner_authorizer() {
            let fx = Fixture::new("baseline");
            let auth = fx.authorizer("admin");
            assert_eq!(Baseline::principal(&auth), principal());
            assert!(Arc::ptr_eq(
                &Baseline::snapshot(&auth),
                &auth.inner.snapshot()
            ));
            let src = Baseline::load_source(&auth).expect("the hermetic loader");
            assert_eq!(src.uid_map().get("root"), Some(&0));
            fx.bind("adversary");
            let next = auth.compile_from_file().unwrap();
            Baseline::install(&auth, next.clone());
            assert!(Arc::ptr_eq(&auth.inner.snapshot(), &next));
            assert_eq!(auth.decide(&whoami(0)), contained());
        }

        #[test]
        fn park_evaluations_parks_every_later_evaluation() {
            let fx = Fixture::new("park");
            let mut auth = fx.authorizer("admin");
            let gate = Arc::new(EvaluationGate {
                arrived: std::sync::Barrier::new(2),
                release: std::sync::Barrier::new(2),
            });
            auth.park_evaluations(gate.clone());
            let auth = Arc::new(auth);
            let parked = {
                let auth = auth.clone();
                std::thread::spawn(move || auth.decide(&whoami(0)))
            };
            assert!(arrives(&gate), "the evaluation did not park");
            gate.release.wait();
            assert_eq!(parked.join().unwrap(), audit_permit());
        }

        #[test]
        fn the_hermetic_batch_reads_one_snapshot() {
            let fx = Fixture::new("batch");
            let mut auth = fx.authorizer("admin");
            let gate = Arc::new(EvaluationGate {
                arrived: std::sync::Barrier::new(2),
                release: std::sync::Barrier::new(2),
            });
            auth.park_evaluations(gate.clone());
            fx.bind("adversary");
            let next = auth.compile_from_file().unwrap();
            let auth = Arc::new(auth);
            let batch = {
                let auth = auth.clone();
                std::thread::spawn(move || auth.decide_cited_all(&[whoami(0), whoami(0)]))
            };
            assert!(arrives(&gate), "the batch never reached evaluation");
            Baseline::install(&*auth, next.clone());
            gate.release.wait();
            assert!(arrives(&gate), "the batch stopped after one evaluation");
            gate.release.wait();
            let verdicts: Vec<_> = batch
                .join()
                .unwrap()
                .into_iter()
                .map(|d| d.verdict)
                .collect();
            assert_eq!(verdicts, vec![audit_permit(), audit_permit()]);
            assert!(Arc::ptr_eq(&auth.inner.snapshot(), &next));
            let probe = std::thread::spawn(move || auth.decide(&whoami(0)));
            assert!(arrives(&gate), "the probe never reached evaluation");
            gate.release.wait();
            assert_eq!(probe.join().unwrap(), contained());
        }

        #[test]
        fn new_over_graph_compiles_against_the_given_identity_graph() {
            let fx = Fixture::new("overgraph");
            let first = fx.authorizer("admin");
            let persisted = first.snapshot().persisted().clone();
            let over = HermeticAuthorizer::new_over_graph(
                fx.paths(),
                principal(),
                fixture_req(),
                test_digest,
                persisted.clone(),
            )
            .unwrap();
            assert!(Arc::ptr_eq(over.snapshot().persisted(), &persisted));
            assert_eq!(over.decide(&whoami(0)), audit_permit());
            fx.bind("adversary");
            let refused = HermeticAuthorizer::new_over_graph(
                fx.paths(),
                principal(),
                fixture_req(),
                test_digest,
                persisted,
            );
            assert!(
                matches!(
                    refused,
                    Err(AuthzBasicError::Compile(snapshot::CompileError::Identity(
                        _
                    )))
                ),
                "{refused:?}"
            );
            let empty = Arc::new(
                maknae_graph::graph::GraphBuilder::new(maknae_graph::record::GraphSpace::Kernel, 1)
                    .build(
                        &maknae_graph::kernel::SCHEMA,
                        &maknae_graph::schema::CompiledSet::default(),
                    )
                    .unwrap(),
            );
            let no_source = HermeticAuthorizer::new_over_graph(
                fx.paths(),
                principal(),
                fixture_req(),
                test_digest,
                empty,
            );
            assert!(
                matches!(no_source, Err(AuthzBasicError::Compile(_))),
                "{no_source:?}"
            );
        }

        #[test]
        fn wrapper_permit_carries_exactly_audit_obligation() {
            let fx = Fixture::new("oblig");
            let auth = fx.authorizer("admin");
            match auth.decide(&whoami(0)) {
                Verdict::Permit { obligations } => {
                    assert_eq!(obligations.len(), 1);
                    assert_eq!(obligations[0].id, "audit");
                    assert!(obligations[0].params.is_empty());
                }
                other => panic!("expected Permit, got {other:?}"),
            }
        }

        /// The wrapper honors ITS requirement: a fixture violating the declared
        /// mode requirement is refused at construction (the checks are real).
        #[test]
        fn constructor_honors_the_declared_requirement() {
            let fx = Fixture::new("mode");
            for loose in [fx.policy(), fx.bindings()] {
                write(&fx.policy(), EMPTY);
                fx.bind("admin");
                std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).unwrap();
                let got =
                    HermeticAuthorizer::new(fx.paths(), principal(), fixture_req(), test_digest);
                assert!(
                    matches!(got, Err(AuthzBasicError::Load(_))),
                    "{loose:?}: {got:?}"
                );
            }
        }
    }

    /// File-resolved vs graph-resolved roles over one shared evaluator, compared as
    /// full `(Verdict, role)`; the evaluator itself is pinned by decide.rs's golden vectors.
    mod equivalence {
        use super::*;
        use maknae_security::FsOperation;

        const BASE_UIDS: &[(&str, u32)] = &[
            ("alex", 1000),
            ("ursula", 1001),
            ("gus", 1002),
            ("mallory", 666),
        ];
        const EXPLICIT: &str = "schema_version: 1\nbindings: { admin: [alex], user: [ursula], guest: [gus], adversary: [mallory] }\n";
        const GRANTS: &str = "roles: { admin: { allow: [admin.status, admin.subject.list, session.prompt, session.new], deny: [admin.config.show] }, user: { allow: [session.prompt, session.new] } }\ndestinations: { user: { allow: [\"provider:openai\"] }, admin: { allow: [\"provider:anthropic\"] } }\n";

        const SUBJECTS: &str = "subjects:\n  ursula:\n    permissions:\n      allow: [\"Read(~/projects/**)\", \"Write(~/projects/**)\"]\n      deny: [\"Read(~/projects/a/**)\"]\n    actions:\n      allow: [\"fs.*\", \"session.prompt\", \"session.new\"]\n      deny: [\"fs.delete\"]\n    models:\n      allow: [\"openai/gpt-5\"]\n";

        fn explicit_with(admin: &str, user: &str, guest: &str, adversary: &str) -> String {
            format!("schema_version: 1\nbindings: {{ admin: [{admin}], user: [{user}], guest: [{guest}], adversary: [{adversary}] }}\n")
        }

        /// `(variant, subject source, oracle source)`: each per-subject case is
        /// compared with the oracle over the file it is equivalent to.
        fn policies() -> Vec<(&'static str, PolicySource, PolicySource)> {
            let uids: &[(&str, u32)] = BASE_UIDS;
            let alias_uids: &[(&str, u32)] = &[BASE_UIDS, &[("gustav", 1002)]].concat();
            let same = |v: &'static str, src: PolicySource| (v, src.clone(), src);
            vec![
                same("absent", source_with(super::shipped_denying(), None, &[])),
                same(
                    "absent-key",
                    source_with(super::shipped_denying(), Some("schema_version: 1\n"), &[]),
                ),
                same(
                    "empty",
                    source_with(
                        super::shipped_denying(),
                        Some("schema_version: 1\nbindings: {}\n"),
                        &[],
                    ),
                ),
                same(
                    "explicit",
                    source_with(super::shipped_denying(), Some(EXPLICIT), uids),
                ),
                same(
                    "explicit+grants",
                    source_with(
                        &format!("{}{GRANTS}", super::shipped_without_roles()),
                        Some(EXPLICIT),
                        uids,
                    ),
                ),
                same(
                    "explicit+subjects",
                    source_with(
                        &format!("{}{SUBJECTS}", super::shipped_denying()),
                        Some(EXPLICIT),
                        uids,
                    ),
                ),
                same(
                    "explicit-no-match",
                    source_with(
                        super::shipped_denying(),
                        Some("schema_version: 1\nbindings: { admin: [alex] }\n"),
                        uids,
                    ),
                ),
                same(
                    "adversary-by-uid",
                    source_with(
                        super::shipped_denying(),
                        Some(&explicit_with("alex", "ursula", "gus", "{uid: 666}")),
                        uids,
                    ),
                ),
                (
                    "unresolved-name",
                    source_with(
                        super::shipped_denying(),
                        Some(&explicit_with("alex", "ursula, ghost", "gus", "mallory")),
                        uids,
                    ),
                    source_with(super::shipped_denying(), Some(EXPLICIT), uids),
                ),
                (
                    "overlap",
                    source_with(
                        super::shipped_denying(),
                        Some(&explicit_with("alex, mallory", "ursula", "gus", "mallory")),
                        uids,
                    ),
                    source_with(super::shipped_denying(), Some(EXPLICIT), uids),
                ),
                (
                    "conflict",
                    source_with(
                        super::shipped_denying(),
                        Some(&explicit_with("alex", "ursula, gus", "gus", "mallory")),
                        uids,
                    ),
                    source_with(
                        super::shipped_denying(),
                        Some(&explicit_with("alex", "ursula", "", "mallory")),
                        uids,
                    ),
                ),
                (
                    "alias",
                    source_with(
                        super::shipped_denying(),
                        Some(&explicit_with("alex", "ursula, gustav", "gus", "mallory")),
                        alias_uids,
                    ),
                    source_with(
                        super::shipped_denying(),
                        Some(&explicit_with("alex", "ursula", "", "mallory")),
                        alias_uids,
                    ),
                ),
            ]
        }

        #[test]
        fn the_policy_variants_are_pairwise_distinct() {
            let all = policies();
            let names: std::collections::BTreeSet<_> = all.iter().map(|p| p.0).collect();
            let sources: std::collections::BTreeSet<_> =
                all.iter().map(|p| format!("{:?}", p.1)).collect();
            assert_eq!((names.len(), sources.len()), (all.len(), all.len()));
        }

        fn uids() -> Vec<Option<AttrValue>> {
            let mut v: Vec<Option<AttrValue>> = [1000, 1001, 1002, 666, 501, 4242]
                .into_iter()
                .map(|u| Some(AttrValue::Int(u)))
                .collect();
            v.push(None);
            v.push(Some(AttrValue::Str("1000".into())));
            v.push(Some(AttrValue::Int(-1)));
            v
        }

        fn paths() -> Vec<Option<AttrValue>> {
            let mut v: Vec<Option<AttrValue>> = [
                "/home/alex/.ssh/id_rsa",
                "/home/alex/.ssh",
                "/home/alex/.sshkeys",
                "/home/alex/projects/a/b.rs",
                "/home/alex/projects",
                "/home/alex/projectsX/y",
                "/home/alex/.aws/credentials",
                "/home/alex/.docker/config.json",
                "/home/alex/.docker/other",
                "/home/alex/notes.txt",
                "/home/alex",
                "/home/other/notes.txt",
                "/etc/passwd",
                "/opt/x",
                "/",
                "~/.ssh/id_rsa",
                "/home/alex/projects/../.ssh/id_rsa",
                "/home/alex//x",
                "/home/alex/x/",
                "",
            ]
            .into_iter()
            .map(|p| Some(AttrValue::Str(p.into())))
            .collect();
            v.push(None);
            v.push(Some(AttrValue::Int(7)));
            v
        }

        fn homes() -> Vec<Option<AttrValue>> {
            vec![
                Some(AttrValue::Str("/home/alex".into())),
                None,
                Some(AttrValue::Str("/".into())),
                Some(AttrValue::Str("relative".into())),
                Some(AttrValue::Int(7)),
            ]
        }

        fn operations() -> Vec<Option<&'static str>> {
            let mut v: Vec<Option<&'static str>> = [
                FsOperation::WriteExisting,
                FsOperation::WriteCreate,
                FsOperation::DeleteEntry,
                FsOperation::DeleteTree,
                FsOperation::Mkdir,
                FsOperation::Read,
                FsOperation::Mount,
            ]
            .into_iter()
            .map(|o| Some(o.as_str()))
            .collect();
            v.push(None);
            v
        }

        const FS_TERMS: [&str; 6] = [
            "fs.read",
            "fs.write",
            "fs.delete",
            "fs.mkdir",
            "fs.stat",
            "fs.list",
        ];

        fn request(
            action: &str,
            uid: &Option<AttrValue>,
            home: &Option<AttrValue>,
            resource: Option<(&'static str, &AttrValue)>,
            lane: bool,
            operation: Option<&str>,
        ) -> maknae_security::Request {
            let mut s = Attributes::new();
            if let Some(u) = uid {
                s.insert(SUBJECT_UID_KEY, u.clone());
            }
            if let Some(h) = home {
                s.insert(maknae_security::SUBJECT_HOME, h.clone());
            }
            let mut r = Attributes::new();
            if let Some((k, v)) = resource {
                r.insert(k, v.clone());
            }
            let mut c = Attributes::new();
            if lane {
                c.insert(
                    maknae_security::CONTEXT_DAC_LANE,
                    AttrValue::Str("local".into()),
                );
            }
            if let Some(o) = operation {
                c.insert(
                    maknae_security::CONTEXT_FS_OPERATION,
                    AttrValue::Str(o.into()),
                );
            }
            maknae_security::Request {
                subject: Subject(s),
                resource: Resource(r),
                action: Action(action.into()),
                context: Context(c),
            }
        }

        #[derive(Default)]
        struct Arms {
            allow: bool,
            deny: bool,
            none: bool,
        }

        #[test]
        fn every_shipped_cell_agrees_between_the_file_oracle_and_the_snapshot() {
            let terms: Vec<&str> = ACTION_TERMS
                .iter()
                .chain(KERNEL_TERMS.iter())
                .copied()
                .collect();
            assert_eq!(terms.len(), 71);
            let (uids, paths, homes, ops) = (uids(), paths(), homes(), operations());
            assert_eq!(
                (uids.len(), paths.len(), homes.len(), ops.len()),
                (9, 22, 5, 8)
            );
            let destinations = [
                Some(AttrValue::Str("provider:openai".into())),
                Some(AttrValue::Str("provider:anthropic".into())),
                Some(AttrValue::Str("provider:other".into())),
                None,
            ];

            fn distinct<T: std::fmt::Debug>(v: &[T]) -> usize {
                v.iter()
                    .map(|x| format!("{x:?}"))
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
            }
            assert_eq!(
                (
                    distinct(&terms),
                    distinct(&uids),
                    distinct(&paths),
                    distinct(&homes),
                    distinct(&ops),
                    distinct(&destinations),
                ),
                (71, 9, 22, 5, 8, 4)
            );
            let mut cells = 0usize;
            let mut mismatches: Vec<String> = Vec::new();
            let mut roles_seen = std::collections::BTreeSet::new();
            let mut arms: std::collections::BTreeMap<&'static str, Arms> = Default::default();
            let mut grant_arms = (false, false, false);
            let mut subject_entries = 0;
            let mut subject_arms = (false, false, false);
            for (variant, src, oracle_src) in policies() {
                let snap = compiled(&src);
                subject_entries += snap.loaded().subjects.0.len();
                let auth = BasicAuthorizer::from_snapshot(
                    principal(),
                    src.paths().clone(),
                    test_digest,
                    snap,
                );
                let mut check = |req: maknae_security::Request, cell: &dyn Fn() -> String| {
                    cells += 1;
                    let oracle = auth.decide_oracle(&oracle_src, &req);
                    let snap = auth.decide_reporting_role(&req);
                    roles_seen.insert(oracle.1);
                    match (&oracle.0, req.action.0.as_str()) {
                        (Verdict::Permit { .. }, "session.prompt") if oracle.1 == Some("user") => {
                            grant_arms.0 = true
                        }
                        (Verdict::Permit { .. }, "session.prompt") => grant_arms.2 = true,
                        (Verdict::Deny { reason }, _)
                            if reason.starts_with("denied by role grant ") =>
                        {
                            grant_arms.1 = true
                        }
                        _ => {}
                    }
                    if FS_TERMS.contains(&req.action.0.as_str()) {
                        if let Some(role) = oracle.1 {
                            let a = arms.entry(role).or_default();
                            match &oracle.0 {
                                Verdict::Permit { .. } => a.allow = true,
                                Verdict::Deny { reason }
                                    if reason.starts_with("denied by policy entry ") =>
                                {
                                    a.deny = true
                                }
                                Verdict::NotApplicable { note: Some(n) }
                                    if n.contains("no capability entry") =>
                                {
                                    a.none = true
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Verdict::Deny { reason } = &oracle.0 {
                        if reason.starts_with("subject ursula: ") {
                            subject_arms.0 = true
                        } else if reason.starts_with("denied by subjects.ursula.permissions ") {
                            subject_arms.1 = true
                        }
                    }
                    if oracle.1 == Some("user")
                        && matches!(oracle.0, Verdict::Permit { .. })
                        && FS_TERMS.contains(&req.action.0.as_str())
                        && auth.decide_cited(&req).rule.is_some_and(|r| {
                            r.key.starts_with("rule:subjects.ursula.permissions:allow:")
                        })
                    {
                        subject_arms.2 = true
                    }
                    if oracle != snap {
                        mismatches.push(format!(
                            "{variant} {}: oracle {oracle:?} != snapshot {snap:?}",
                            cell()
                        ));
                    }
                };
                for uid in &uids {
                    for term in &terms {
                        if FS_TERMS.contains(term) {
                            let lanes: &[bool] = if *term == "fs.read" {
                                &[true, false]
                            } else {
                                &[true]
                            };
                            for &lane in lanes {
                                for op in &ops {
                                    for path in &paths {
                                        for home in &homes {
                                            let req = request(
                                                term,
                                                uid,
                                                home,
                                                path.as_ref().map(|p| (RESOURCE_PATH_KEY, p)),
                                                lane,
                                                *op,
                                            );
                                            check(req, &|| {
                                                format!(
                                                    "{term} uid={uid:?} lane={lane} op={op:?} path={path:?} home={home:?}"
                                                )
                                            });
                                        }
                                    }
                                }
                            }
                        } else if *term == "session.prompt" {
                            for d in &destinations {
                                let mut req = request(
                                    term,
                                    uid,
                                    &None,
                                    d.as_ref().map(|d| (decide::RESOURCE_DESTINATION, d)),
                                    false,
                                    None,
                                );
                                let owner = match uid {
                                    Some(AttrValue::Int(u)) => *u,
                                    _ => 0,
                                };
                                for (k, v) in [
                                    (
                                        decide::RESOURCE_CONVERSATION_STATE,
                                        AttrValue::Str("active".into()),
                                    ),
                                    (decide::RESOURCE_CONVERSATION_OWNER, AttrValue::Int(owner)),
                                    (
                                        decide::RESOURCE_CONVERSATION_EXTENDS,
                                        AttrValue::Str("advance".into()),
                                    ),
                                ] {
                                    req.resource.0.insert(k, v);
                                }
                                check(req, &|| format!("{term} uid={uid:?} destination={d:?}"));
                            }
                        } else {
                            let req = request(term, uid, &None, None, false, None);
                            check(req, &|| format!("{term} uid={uid:?}"));
                        }
                    }
                }
            }

            assert!(
                mismatches.is_empty(),
                "{} of {cells} cells disagree; first: {:#?}",
                mismatches.len(),
                &mismatches[..mismatches.len().min(10)]
            );
            let fs_cells = 6 * 8 * 22 * 5 + 8 * 22 * 5;
            let other_cells = 64 + 4;
            assert_eq!(cells, 12 * 9 * (fs_cells + other_cells));
            assert_eq!(subject_entries, 1);
            assert_eq!(
                subject_arms,
                (true, true, true),
                "the subjects variant must decide by action limit, subject deny and subject allow"
            );
            assert_eq!(
                roles_seen,
                [
                    None,
                    Some("admin"),
                    Some("user"),
                    Some("guest"),
                    Some("adversary")
                ]
                .into_iter()
                .collect()
            );
            assert_eq!(
                grant_arms,
                (true, true, true),
                "the grants variant must decide by grant"
            );
            for role in ["admin", "user"] {
                let a = &arms[role];
                assert!(
                    a.allow && a.deny && a.none,
                    "role {role} must reach every match arm"
                );
            }
        }

        #[test]
        fn subjects_agree_between_the_file_oracle_and_the_snapshot() {
            let mut seen = Vec::new();
            for (variant, src, oracle_src) in policies() {
                let oracle = tests::oracle::assemble(&oracle_src)
                    .unwrap()
                    .roles
                    .as_subject_bindings();
                let snap = compiled(&src).subjects(principal().uid);
                assert_eq!(oracle, snap, "{variant}");
                seen.push(oracle.map(|v| v.len()));
            }
            assert_eq!(
                seen,
                [
                    None,
                    None,
                    Some(0),
                    Some(4),
                    Some(4),
                    Some(4),
                    Some(1),
                    Some(4),
                    Some(4),
                    Some(4),
                    Some(3),
                    Some(3)
                ]
            );
        }

        #[test]
        fn each_per_subject_case_is_a_verdict_change_from_the_whole_policy_refusal() {
            use tests::oracle::{BindingError, Refused};
            let uids: &[(&str, u32)] = &[BASE_UIDS, &[("gustav", 1002)]].concat();
            let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            for (variant, body, subject_uid, new_subject, refused, problem) in [
                (
                    "unresolved-name",
                    "admin: [alex]\n  user: [ursula, ghost]\n  adversary: [mallory]",
                    1001_i64,
                    Some("user"),
                    BindingError::Unresolvable("ghost".into()),
                    IdentityProblem::Unresolved {
                        role: "user",
                        name: "ghost".into(),
                    },
                ),
                (
                    "overlap",
                    "admin: [alex, mallory]\n  adversary: [mallory]",
                    666,
                    Some("adversary"),
                    BindingError::DualMembership("mallory".into()),
                    IdentityProblem::Contained {
                        uid: 666,
                        names: names(&["mallory"]),
                        roles: vec!["admin", "adversary"],
                    },
                ),
                (
                    "conflict",
                    "admin: [alex]\n  guest: [gus]\n  user: [gus]",
                    1002,
                    None,
                    BindingError::DualMembership("gus".into()),
                    IdentityProblem::Unbound {
                        uid: 1002,
                        names: names(&["gus"]),
                        roles: vec!["guest", "user"],
                    },
                ),
                (
                    "alias",
                    "admin: [alex]\n  guest: [gus]\n  user: [gustav]",
                    1002,
                    None,
                    BindingError::DuplicateUid {
                        uid: 1002,
                        names: ("gus".into(), "gustav".into()),
                    },
                    IdentityProblem::Unbound {
                        uid: 1002,
                        names: names(&["gus", "gustav"]),
                        roles: vec!["guest", "user"],
                    },
                ),
            ] {
                let src = source_with(
                    SHIPPED,
                    Some(&format!("schema_version: 1\nbindings:\n  {body}\n")),
                    uids,
                );
                let auth = BasicAuthorizer::from_snapshot(
                    principal(),
                    src.paths().clone(),
                    test_digest,
                    compiled(&src),
                );
                assert_eq!(
                    tests::oracle::assemble(&src).err(),
                    Some(Refused::Bindings(refused)),
                    "{variant}: before #496 the whole file refused"
                );
                assert_eq!(
                    auth.decide_oracle(&src, &whoami(1000)),
                    (Verdict::Indeterminate, None),
                    "{variant}"
                );
                assert_eq!(
                    auth.decide_reporting_role(&whoami(1000)).1,
                    Some("admin"),
                    "{variant}: the rest loads"
                );
                assert_eq!(
                    auth.decide_reporting_role(&whoami(subject_uid)).1,
                    new_subject,
                    "{variant}"
                );
                assert_eq!(src.identity_problems(), [problem], "{variant}");
            }
        }
    }

    pub(crate) mod agents {
        use super::*;
        use maknae_config::{AccountRefusal, AgentEnrollment, AgentId, AgentRole, AgentsLoad};
        use maknae_io::{DaemonFacts, HostAccount};

        pub(crate) const HOBI: u32 = 2001;
        const SUGA: u32 = 2002;
        const JIN: u32 = 2003;
        const SHELLED: u32 = 2004;
        const JOINER: u32 = 2005;
        const MOVED: u32 = 2006;
        const TWIN: u32 = 2007;
        const DAEMON: u32 = 970;
        const MAKNAE_GID: u32 = 980;
        const URSULA: u32 = 1001;

        fn svc(name: &str, uid: u32) -> HostAccount {
            HostAccount {
                uid,
                name: name.into(),
                primary_gid: uid,
                shell: "/usr/sbin/nologin".into(),
                dir: "/var/empty".into(),
                named_groups: Vec::new(),
            }
        }

        fn account(uid: u32) -> Result<Option<HostAccount>, String> {
            Ok(match uid {
                HOBI => Some(svc("hobi-svc", HOBI)),
                SUGA => Some(svc("suga-svc", SUGA)),
                JIN => Some(HostAccount {
                    shell: "/bin/zsh".into(),
                    named_groups: vec![MAKNAE_GID],
                    ..svc("jin", JIN)
                }),
                SHELLED => Some(HostAccount {
                    shell: "/bin/bash".into(),
                    ..svc("rm-svc", SHELLED)
                }),
                JOINER => Some(svc("jk-svc", JOINER)),
                MOVED => Some(svc("new-svc", MOVED)),
                TWIN => Some(svc("hobi-svc", TWIN)),
                DAEMON => Some(svc("egress-helper", DAEMON)),
                501 => Some(svc("operator", 501)),
                _ => None,
            })
        }

        fn joined(uid: u32) -> Result<Option<HostAccount>, String> {
            match uid {
                JOINER => Ok(Some(HostAccount {
                    named_groups: vec![MAKNAE_GID],
                    ..svc("jk-svc", JOINER)
                })),
                other => account(other),
            }
        }

        fn daemons() -> Result<DaemonFacts, String> {
            Ok(DaemonFacts {
                uids: vec![DAEMON],
                gids: vec![DAEMON],
            })
        }

        fn group(name: &str) -> Result<Option<u32>, String> {
            Ok((name == maknae_io::MAKNAE_GROUP).then_some(MAKNAE_GID))
        }

        fn no_group(_: &str) -> Result<Option<u32>, String> {
            Ok(None)
        }

        fn unanswered_account(_: u32) -> Result<Option<HostAccount>, String> {
            Err("the account database did not answer".into())
        }

        fn unanswered_daemons() -> Result<DaemonFacts, String> {
            Err("the account database did not answer".into())
        }

        fn unanswered_group(_: &str) -> Result<Option<u32>, String> {
            Err("the group database did not answer".into())
        }

        const HOSTS: HostLookups = HostLookups {
            account,
            daemons,
            group,
        };

        fn enrollment(id: &str, account: &str, uid: u32, role: AgentRole) -> AgentEnrollment {
            AgentEnrollment {
                id: AgentId::parse(id).unwrap(),
                account: account.into(),
                uid,
                role,
            }
        }

        pub(crate) fn hobi() -> AgentEnrollment {
            enrollment("hobi", "hobi-svc", HOBI, AgentRole::User)
        }

        pub(crate) fn load(
            enrollments: Vec<AgentEnrollment>,
            policies: &[(&str, &str)],
        ) -> AgentsLoad {
            AgentsLoad {
                enrollments,
                policies: policies
                    .iter()
                    .map(|(id, body)| {
                        maknae_config::parse_agent_policy(&AgentId::parse(id).unwrap(), body)
                            .unwrap()
                    })
                    .collect(),
                skipped: Vec::new(),
            }
        }

        pub(crate) fn try_source(
            authz: &str,
            bindings: Option<&str>,
            uids: &[(&str, u32)],
            agents: AgentsLoad,
        ) -> Result<PolicySource, AuthzBasicError> {
            PolicySource::from_parts_with_hosts(
                parse(authz),
                bindings.map_or_else(maknae_config::Bindings::missing, bound),
                uids.iter().map(|(n, u)| (n.to_string(), *u)).collect(),
                agents,
                HOSTS,
                principal(),
                paths(),
            )
        }

        fn source(
            bindings: Option<&str>,
            uids: &[(&str, u32)],
            agents: AgentsLoad,
        ) -> PolicySource {
            try_source(super::shipped_denying(), bindings, uids, agents).unwrap()
        }

        fn auth(src: &PolicySource, principal_uid: u32) -> BasicAuthorizer {
            BasicAuthorizer::from_snapshot(
                maknae_config::Principal {
                    name: "operator".into(),
                    uid: principal_uid,
                },
                src.paths().clone(),
                test_digest,
                compiled(src),
            )
        }

        fn agent_channel(mut r: maknae_security::Request, agent: &str) -> maknae_security::Request {
            r.subject.0.insert(
                maknae_security::SUBJECT_CHANNEL,
                AttrValue::Str(maknae_security::CHANNEL_AGENT.into()),
            );
            r.subject
                .0
                .insert(maknae_security::SUBJECT_AGENT, AttrValue::Str(agent.into()));
            r
        }

        fn stamped(
            src: &PolicySource,
            r: maknae_security::Request,
            uid: u32,
        ) -> maknae_security::Request {
            match compiled(src).agent_of(uid) {
                Some(id) => agent_channel(r, id),
                None => r,
            }
        }

        fn role_of(src: &PolicySource, uid: u32) -> Option<&'static str> {
            auth(src, 501)
                .decide_reporting_role(&stamped(src, whoami(i64::from(uid)), uid))
                .1
        }

        fn refused(agent: &str, uid: u32, why: AgentRefusal) -> IdentityProblem {
            IdentityProblem::AgentRefused {
                agent: agent.into(),
                uid,
                why,
            }
        }

        fn read(uid: u32, path: &str) -> maknae_security::Request {
            let mut r = ssh_read(i64::from(uid));
            r.resource
                .0
                .insert(RESOURCE_PATH_KEY, AttrValue::Str(path.into()));
            r
        }

        #[test]
        fn an_enrolled_agent_is_bound_to_its_role_without_bindings() {
            let suga = enrollment("suga", "suga-svc", SUGA, AgentRole::User);
            let src = source(None, &[], load(vec![hobi(), suga], &[]));
            let snap = compiled(&src);
            assert_eq!(snap.agent_uid("hobi"), Some(HOBI));
            assert_eq!(snap.agent_uid("suga"), Some(SUGA));
            assert_eq!(snap.agent_of(HOBI), Some("hobi"));
            assert_eq!(snap.agent_of(501), None);
            assert_eq!(role_of(&src, HOBI), Some("user"));
            assert_eq!(role_of(&src, SUGA), Some("user"));
            assert!(src.identity_problems().is_empty());
            let layer = src.identity_layer(LABEL, None);
            assert_eq!(
                layer.agents,
                [("hobi".to_string(), HOBI), ("suga".to_string(), SUGA)].into()
            );
            assert_eq!(
                layer
                    .subjects
                    .iter()
                    .map(|s| (s.uid, s.name.as_str(), s.role.as_str()))
                    .collect::<Vec<_>>(),
                [(HOBI, "hobi-svc", "user"), (SUGA, "suga-svc", "user")]
            );
        }

        #[test]
        fn an_agent_tool_citation_resolves_through_a_compiled_snapshot() {
            let src = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-build cargo build *)\"]\n",
                    )],
                ),
            )
            .with_tools(tools(TOOLS_674_BUILD));
            let snap = compiled(&src);
            let d = decide::decide_loaded_cited(
                snap.loaded(),
                &principal(),
                &agent_channel(
                    super::tool_request(HOBI, "sentinel-674-build", "cargo", &["build"]),
                    "hobi",
                ),
            );
            assert!(
                matches!(d.verdict, maknae_security::Verdict::Permit { .. }),
                "{d:?}"
            );
            assert_eq!(
                d.cited,
                Some(decide::Cited::AgentPath {
                    agent: "hobi".into(),
                    effect: decide::Effect::Allow,
                    source: "Tool(sentinel-674-build cargo build *)".into(),
                })
            );
            let c = snap.cite(d.cited.as_ref().unwrap()).unwrap();
            assert!(c.section.ends_with("#agents.hobi"), "{}", c.section);
        }

        #[test]
        fn an_agent_tool_grant_naming_a_missing_entry_is_a_problem() {
            let src = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-gone cargo build *)\"]\n  deny: [\"Tool(sentinel-674-gone-deny cargo build *)\"]\n",
                    )],
                ),
            )
            .with_tools(maknae_config::ToolsCatalog::empty());
            assert_eq!(
                src.identity_problems(),
                [
                    IdentityProblem::ToolGrantUnknownEntry {
                        source:
                            "agents.hobi.permissions.deny Tool(sentinel-674-gone-deny cargo build *)"
                                .into()
                    },
                    IdentityProblem::ToolGrantUnknownEntry {
                        source: "agents.hobi.permissions.allow Tool(sentinel-674-gone cargo build *)"
                            .into()
                    }
                ]
            );
        }

        #[test]
        fn the_principal_stays_admin_beside_an_agent_without_bindings() {
            let src = source(None, &[], load(vec![hobi()], &[]));
            assert_eq!(role_of(&src, 501), Some("admin"));
            assert_eq!(role_of(&src, 4242), None);
            assert_eq!(role_of(&src, HOBI), Some("user"));
        }

        #[test]
        fn an_enrollment_of_the_principals_uid_is_ignored_and_the_principal_stays_admin() {
            let src = source(
                None,
                &[],
                load(
                    vec![enrollment("hobi", "operator", 501, AgentRole::User)],
                    &[],
                ),
            );
            assert_eq!(
                src.identity_problems(),
                [refused(
                    "hobi",
                    501,
                    AgentRefusal::Account(AccountRefusal::IsPrincipal)
                )]
            );
            let snap = compiled(&src);
            assert_eq!(snap.agent_uid("hobi"), None);
            assert_eq!(snap.agent_of(501), None);
            assert_eq!(role_of(&src, 501), Some("admin"));
        }

        #[test]
        fn an_enrolled_agent_that_becomes_the_principal_is_not_admin() {
            let src = source(None, &[], load(vec![hobi()], &[]));
            let a = auth(&src, HOBI);
            assert_eq!(
                a.decide_reporting_role(&agent_channel(whoami(i64::from(HOBI)), "hobi"))
                    .1,
                Some("user")
            );
            assert_eq!(a.decide_reporting_role(&whoami(501)).1, None);
        }

        #[test]
        fn an_agent_account_that_joins_maknae_is_not_enrolled_at_the_next_load() {
            let joiner = enrollment("jk", "jk-svc", JOINER, AgentRole::User);
            let mut src = source(None, &[], load(vec![joiner], &[]));
            assert_eq!(src.agent_uid("jk"), Some(JOINER));
            src.set_account_lookup(joined);
            let next = src.with_bindings(src.bindings().clone()).unwrap();
            assert_eq!(next.agent_uid("jk"), None);
            assert_eq!(
                next.identity_problems(),
                [refused(
                    "jk",
                    JOINER,
                    AgentRefusal::Account(AccountRefusal::MaknaeGroupMember)
                )]
            );
            assert_eq!(compiled(&next).agent_uid("jk"), None);
            src.set_group_lookup(no_group);
            let no_maknae_group = src.with_bindings(src.bindings().clone()).unwrap();
            assert_eq!(no_maknae_group.agent_uid("jk"), Some(JOINER));
        }

        #[test]
        fn an_agent_with_a_login_shell_is_not_enrolled() {
            let src = source(
                None,
                &[],
                load(
                    vec![enrollment("rm", "rm-svc", SHELLED, AgentRole::User)],
                    &[],
                ),
            );
            assert_eq!(src.agent_uid("rm"), None);
            assert_eq!(
                src.identity_problems(),
                [refused(
                    "rm",
                    SHELLED,
                    AgentRefusal::Account(AccountRefusal::LoginShell("/bin/bash".into()))
                )]
            );
            assert_eq!(role_of(&src, SHELLED), None);
        }

        #[test]
        fn the_uid_of_an_ignored_enrollment_on_the_agent_channel_is_denied() {
            let src = source(
                None,
                &[],
                load(
                    vec![enrollment("rm", "rm-svc", SHELLED, AgentRole::User)],
                    &[],
                ),
            );
            assert_eq!(src.agent_uid("rm"), None);
            let a = auth(&src, 501);
            let client = a.decide_cited(&liveness_req(Some(i64::from(SHELLED))));
            assert_eq!(
                client.verdict,
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                }
            );
            let agent =
                a.decide_cited(&agent_channel(liveness_req(Some(i64::from(SHELLED))), "rm"));
            assert_eq!(
                agent.verdict,
                Verdict::Deny {
                    reason: format!("agent channel: uid {SHELLED} is not enrolled agent rm")
                }
            );
            assert_eq!(agent.role, None);
        }

        #[test]
        fn a_de_enrolled_uid_with_no_role_on_the_agent_channel_is_denied_with_the_agent_reason() {
            let enrolled = source(None, &[], load(vec![hobi()], &[]));
            let req = agent_channel(liveness_req(Some(i64::from(HOBI))), "hobi");
            assert_eq!(
                auth(&enrolled, 501).decide_cited(&req).verdict,
                audit_permit()
            );
            let removed = source(None, &[], load(vec![], &[]));
            assert_eq!(removed.agent_uid("hobi"), None);
            let d = auth(&removed, 501).decide_cited(&req);
            assert_eq!(
                d.verdict,
                Verdict::Deny {
                    reason: format!("agent channel: uid {HOBI} is not enrolled agent hobi")
                }
            );
            assert_eq!(d.role, None);
        }

        #[test]
        fn a_daemon_account_is_not_enrolled() {
            let src = source(
                None,
                &[],
                load(
                    vec![enrollment("eg", "egress-helper", DAEMON, AgentRole::User)],
                    &[],
                ),
            );
            assert_eq!(src.agent_uid("eg"), None);
            assert_eq!(
                src.identity_problems(),
                [refused(
                    "eg",
                    DAEMON,
                    AgentRefusal::Account(AccountRefusal::MaknaeDaemonAccount(
                        "egress-helper".into()
                    ))
                )]
            );
        }

        #[test]
        fn two_enrollments_of_one_uid_are_both_refused() {
            let suga = enrollment("suga", "hobi-svc", HOBI, AgentRole::User);
            let src = source(None, &[], load(vec![hobi(), suga], &[]));
            assert_eq!(src.agent_uid("hobi"), None);
            assert_eq!(src.agent_uid("suga"), None);
            let in_use = |agent: &str| {
                AgentRefusal::Account(AccountRefusal::AccountInUse {
                    account: "hobi-svc".into(),
                    agent: agent.into(),
                })
            };
            assert_eq!(
                src.identity_problems(),
                [
                    refused("hobi", HOBI, in_use("suga")),
                    refused("suga", HOBI, in_use("hobi"))
                ]
            );
            let twin = enrollment("twin", "hobi-svc", TWIN, AgentRole::User);
            let src = source(None, &[], load(vec![hobi(), twin], &[]));
            assert_eq!(src.agent_uid("hobi"), None);
            assert_eq!(src.agent_uid("twin"), None);
            assert_eq!(
                src.identity_problems(),
                [
                    refused("hobi", HOBI, in_use("twin")),
                    refused("twin", TWIN, in_use("hobi"))
                ]
            );
            assert!(compiled(&src).agent_of(HOBI).is_none());
        }

        #[test]
        fn a_recorded_uid_that_now_names_another_account_is_not_enrolled() {
            let moved = enrollment("moved", "old-svc", MOVED, AgentRole::User);
            let gone = enrollment("gone", "ghost-svc", 4040, AgentRole::User);
            let src = source(None, &[], load(vec![moved, gone], &[]));
            assert_eq!(src.agent_uid("moved"), None);
            assert_eq!(src.agent_uid("gone"), None);
            assert_eq!(
                src.identity_problems(),
                [
                    refused(
                        "moved",
                        MOVED,
                        AgentRefusal::AccountChanged {
                            now: "new-svc".into()
                        }
                    ),
                    refused(
                        "gone",
                        4040,
                        AgentRefusal::Account(AccountRefusal::NoSuchAccount("ghost-svc".into()))
                    )
                ]
            );
            assert_eq!(role_of(&src, MOVED), None);
        }

        #[test]
        fn a_failed_host_lookup_refuses_the_load() {
            let hosts = [
                HostLookups {
                    account: unanswered_account,
                    ..HOSTS
                },
                HostLookups {
                    daemons: unanswered_daemons,
                    ..HOSTS
                },
                HostLookups {
                    group: unanswered_group,
                    ..HOSTS
                },
            ];
            for hosts in hosts {
                let got = PolicySource::from_parts_with_hosts(
                    parse(SHIPPED),
                    maknae_config::Bindings::missing(),
                    Default::default(),
                    load(vec![hobi()], &[]),
                    hosts,
                    principal(),
                    paths(),
                );
                assert!(
                    matches!(got, Err(AuthzBasicError::AgentLookup(ref m)) if m.contains("did not answer")),
                    "{got:?}"
                );
            }
        }

        fn enoent_account(uid: u32) -> Result<Option<HostAccount>, String> {
            maknae_io::not_found_is_none(Err::<Option<HostAccount>, _>(nix::errno::Errno::ENOENT))
                .map_err(|e| format!("uid {uid}: {e}"))
        }

        fn erange_account(uid: u32) -> Result<Option<HostAccount>, String> {
            maknae_io::not_found_is_none(Err::<Option<HostAccount>, _>(nix::errno::Errno::ERANGE))
                .map_err(|e| format!("uid {uid}: {e}"))
        }

        #[test]
        fn a_not_found_errno_for_an_enrolled_uid_is_no_such_account_and_the_load_succeeds() {
            let enoent = HostLookups {
                account: enoent_account,
                ..HOSTS
            };
            let src = PolicySource::from_parts_with_hosts(
                parse(SHIPPED),
                maknae_config::Bindings::missing(),
                Default::default(),
                load(vec![hobi()], &[]),
                enoent,
                principal(),
                paths(),
            )
            .unwrap();
            assert_eq!(src.agent_uid("hobi"), None);
            assert_eq!(
                src.identity_problems(),
                [refused(
                    "hobi",
                    HOBI,
                    AgentRefusal::Account(AccountRefusal::NoSuchAccount("hobi-svc".into()))
                )]
            );
            let erange = PolicySource::from_parts_with_hosts(
                parse(SHIPPED),
                maknae_config::Bindings::missing(),
                Default::default(),
                load(vec![hobi()], &[]),
                HostLookups {
                    account: erange_account,
                    ..HOSTS
                },
                principal(),
                paths(),
            );
            assert!(matches!(erange, Err(AuthzBasicError::AgentLookup(_))));
        }

        #[test]
        fn a_bindings_entry_for_an_agent_other_than_adversary_ignores_the_enrollment() {
            for role in ["user", "guest"] {
                let bindings = format!("schema_version: 1\nbindings:\n  {role}: [\"hobi-svc\"]\n");
                let src = source(
                    Some(&bindings),
                    &[("hobi-svc", HOBI)],
                    load(vec![hobi()], &[]),
                );
                assert_eq!(
                    src.identity_problems(),
                    [refused(
                        "hobi",
                        HOBI,
                        AgentRefusal::Bound {
                            role: crate::role::Role::from_key(role).unwrap().key()
                        }
                    )],
                    "{role}"
                );
                assert_eq!(compiled(&src).agent_uid("hobi"), None, "{role}");
                assert_eq!(role_of(&src, HOBI), Some(role), "{role}");
            }
        }

        #[test]
        fn a_bindings_name_that_resolves_to_an_agents_uid_ignores_the_enrollment() {
            let src = source(
                Some("schema_version: 1\nbindings:\n  user: [\"alias\"]\n"),
                &[("alias", HOBI)],
                load(vec![hobi()], &[]),
            );
            assert_eq!(
                src.identity_problems(),
                [refused("hobi", HOBI, AgentRefusal::Bound { role: "user" })]
            );
            assert_eq!(compiled(&src).agent_uid("hobi"), None);
            assert_eq!(role_of(&src, HOBI), Some("user"));
        }

        fn admin_refusal() -> AuthzBasicError {
            AuthzBasicError::AgentAccountAdmin {
                agent: "hobi".into(),
                account: "hobi-svc".into(),
            }
        }

        #[test]
        fn an_agent_service_account_bound_to_admin_refuses_the_load() {
            for (bindings, uids) in [
                (
                    "schema_version: 1\nbindings:\n  admin: [\"hobi-svc\"]\n",
                    &[("hobi-svc", HOBI)],
                ),
                (
                    "schema_version: 1\nbindings:\n  admin: [\"alias\"]\n",
                    &[("alias", HOBI)],
                ),
            ] {
                let got = try_source(SHIPPED, Some(bindings), uids, load(vec![hobi()], &[]));
                assert_eq!(got.unwrap_err(), admin_refusal(), "{bindings}");
            }
            assert_eq!(
                admin_refusal().to_string(),
                "authz agents: the service account hobi-svc of agent `hobi` is bound to admin in bindings.yaml; an agent never holds admin"
            );
        }

        #[test]
        fn a_live_edit_binding_an_agent_to_admin_is_refused() {
            let mut src = source(
                Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n"),
                &[("root", 0), ("hobi-svc", HOBI)],
                load(vec![hobi()], &[]),
            );
            assert_eq!(src.agent_uid("hobi"), Some(HOBI));
            src.set_account_lookup(unanswered_account);
            let got = src.with_live_bindings(bound(
                "schema_version: 1\nbindings:\n  admin: [\"root\", \"hobi-svc\"]\n",
            ));
            assert_eq!(got.unwrap_err(), admin_refusal());
            let user = src
                .with_live_bindings(bound(
                    "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"hobi-svc\"]\n",
                ))
                .unwrap();
            assert_eq!(user.agent_uid("hobi"), None);
            let then_admin = user.with_live_bindings(bound(
                "schema_version: 1\nbindings:\n  admin: [\"root\", \"hobi-svc\"]\n",
            ));
            assert_eq!(then_admin.unwrap_err(), admin_refusal(), "user, then admin");
        }

        #[test]
        fn every_live_edit_chain_ending_with_an_agent_under_admin_is_refused() {
            const ROOT: &str = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
            const ADMIN: &str = "schema_version: 1\nbindings:\n  admin: [\"root\", \"hobi-svc\"]\n";
            for (tag, steps, last) in [
                (
                    "guest, then admin",
                    vec!["schema_version: 1\nbindings:\n  admin: [\"root\"]\n  guest: [\"hobi-svc\"]\n"],
                    ADMIN,
                ),
                (
                    "contained, released, then admin",
                    vec![
                        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"hobi-svc\"]\n",
                        ROOT,
                    ],
                    ADMIN,
                ),
                (
                    "an alias added, then moved to admin",
                    vec!["schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"alias\"]\n"],
                    "schema_version: 1\nbindings:\n  admin: [\"root\", \"alias\"]\n",
                ),
                (
                    "removed, then re-added under admin",
                    vec![
                        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"hobi-svc\"]\n",
                        ROOT,
                    ],
                    ADMIN,
                ),
            ] {
                let mut src = source(
                    Some(ROOT),
                    &[("root", 0), ("hobi-svc", HOBI), ("alias", HOBI)],
                    load(vec![hobi()], &[]),
                );
                assert_eq!(src.agent_uid("hobi"), Some(HOBI), "{tag}");
                src.set_account_lookup(unanswered_account);
                for step in steps {
                    src = src
                        .with_live_bindings(bound(step))
                        .unwrap_or_else(|e| panic!("{tag}: {step}: {e}"));
                }
                let got = src.with_live_bindings(bound(last));
                assert_eq!(got.unwrap_err(), admin_refusal(), "{tag}");
            }
        }

        #[test]
        fn a_live_edit_moving_a_load_bound_agent_to_admin_is_refused() {
            let mut src = source(
                Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"hobi-svc\"]\n"),
                &[("root", 0), ("hobi-svc", HOBI)],
                load(vec![hobi()], &[]),
            );
            assert_eq!(src.agent_uid("hobi"), None);
            src.set_account_lookup(unanswered_account);
            let got = src.with_live_bindings(bound(
                "schema_version: 1\nbindings:\n  admin: [\"root\", \"hobi-svc\"]\n",
            ));
            assert_eq!(got.unwrap_err(), admin_refusal());
        }

        #[test]
        fn an_admin_binding_by_any_path_refuses_whatever_else_lists_the_account() {
            for bindings in [
                "schema_version: 1\nbindings:\n  user: [\"hobi-svc\"]\n  admin: [\"alias\"]\n",
                "schema_version: 1\nbindings:\n  guest: [\"hobi-svc\"]\n  admin: [\"alias\"]\n",
                "schema_version: 1\nbindings:\n  admin: [\"hobi-svc\"]\n  user: [\"alias\"]\n",
                "schema_version: 1\nbindings:\n  user: [\"alias\"]\n  admin: [\"hobi-svc\"]\n",
                "schema_version: 1\nbindings:\n  adversary: [\"hobi-svc\"]\n  admin: [\"alias\"]\n",
            ] {
                let got = try_source(
                    SHIPPED,
                    Some(bindings),
                    &[("hobi-svc", HOBI), ("alias", HOBI)],
                    load(vec![hobi()], &[]),
                );
                assert_eq!(got.unwrap_err(), admin_refusal(), "{bindings}");
            }
            let user_and_guest = source(
                Some(
                    "schema_version: 1\nbindings:\n  guest: [\"hobi-svc\"]\n  user: [\"alias\"]\n",
                ),
                &[("hobi-svc", HOBI), ("alias", HOBI)],
                load(vec![hobi()], &[]),
            );
            assert_eq!(user_and_guest.agent_uid("hobi"), None);
            assert_eq!(
                user_and_guest
                    .identity_problems()
                    .iter()
                    .filter(|p| matches!(p, IdentityProblem::AgentRefused { .. }))
                    .collect::<Vec<_>>(),
                [&refused("hobi", HOBI, AgentRefusal::Bound { role: "user" })]
            );
        }

        #[test]
        fn a_human_named_by_an_enrollment_is_not_locked_out() {
            for role in ["user", "admin"] {
                let bindings = format!("schema_version: 1\nbindings:\n  {role}: [\"jin\"]\n");
                let src = source(
                    Some(&bindings),
                    &[("jin", JIN)],
                    load(vec![enrollment("jin", "jin", JIN, AgentRole::User)], &[]),
                );
                assert_eq!(
                    src.identity_problems(),
                    [refused(
                        "jin",
                        JIN,
                        AgentRefusal::Account(AccountRefusal::MaknaeGroupMember)
                    )],
                    "{role}"
                );
                assert_eq!(compiled(&src).agent_uid("jin"), None, "{role}");
                assert_eq!(role_of(&src, JIN), Some(role), "{role}");
            }
            let shelled = source(
                Some("schema_version: 1\nbindings:\n  admin: [\"rm-svc\"]\n"),
                &[("rm-svc", SHELLED)],
                load(
                    vec![enrollment("rm", "rm-svc", SHELLED, AgentRole::User)],
                    &[],
                ),
            );
            assert_eq!(role_of(&shelled, SHELLED), Some("admin"));
            assert_eq!(shelled.agent_uid("rm"), None);
        }

        #[test]
        fn the_subject_list_names_enrolled_agents_without_explicit_bindings() {
            let gone = enrollment("gone", "ghost-svc", 4040, AgentRole::User);
            let snap = compiled(&source(None, &[], load(vec![hobi(), gone], &[])));
            assert!(!snap.has_explicit_bindings());
            let binding = |role: &str, uid: u32| maknae_security::SubjectBinding {
                role: role.into(),
                members: vec![format!("uid:{uid}")],
            };
            assert_eq!(
                snap.subjects(501),
                Some(vec![binding("admin", 501), binding("user", HOBI)])
            );
            assert_eq!(
                snap.subject_entries(501),
                Some(vec![
                    ListedSubject {
                        uid: Some(501),
                        names: vec![],
                        state: SubjectState::Principal,
                    },
                    ListedSubject {
                        uid: Some(HOBI),
                        names: vec!["hobi-svc".into()],
                        state: SubjectState::Bound("user"),
                    },
                ])
            );
            assert_eq!(snap.subjects(HOBI), Some(vec![binding("user", HOBI)]));
            assert_eq!(snap.agents(), [(HOBI, "hobi".to_string())].into());
            let a = auth(&source(None, &[], load(vec![hobi()], &[])), 501);
            assert_eq!(
                maknae_security::Authorizer::subjects(&a),
                Some(vec![binding("admin", 501), binding("user", HOBI)])
            );
            let none = compiled(&source(None, &[], load(vec![], &[])));
            assert_eq!(none.subjects(501), None);
            assert_eq!(none.subject_entries(501), None);
            let explicit = compiled(&source(
                Some(URSULA_USER),
                &[("ursula", URSULA)],
                load(vec![hobi()], &[]),
            ));
            assert!(explicit.has_explicit_bindings());
            assert_eq!(
                explicit
                    .subject_entries(501)
                    .unwrap()
                    .iter()
                    .map(|s| s.uid)
                    .collect::<Vec<_>>(),
                [Some(URSULA), Some(HOBI)]
            );
        }

        #[test]
        fn an_agent_listed_as_adversary_is_enrolled_and_contained() {
            let src = source(
                Some("schema_version: 1\nbindings:\n  adversary: [\"hobi-svc\"]\n"),
                &[("hobi-svc", HOBI)],
                load(vec![hobi()], &[]),
            );
            assert!(src.identity_problems().is_empty());
            assert_eq!(compiled(&src).agent_uid("hobi"), Some(HOBI));
            assert_eq!(role_of(&src, HOBI), Some("adversary"));
        }

        #[test]
        fn a_live_contain_succeeds_while_the_account_lookup_fails() {
            let mut src = source(
                Some("schema_version: 1\nbindings:\n  user: [\"ursula\"]\n"),
                &[("ursula", URSULA)],
                load(vec![hobi()], &[]),
            );
            src.set_account_lookup(unanswered_account);
            assert!(matches!(
                src.with_bindings(src.bindings().clone()),
                Err(AuthzBasicError::AgentLookup(_))
            ));
            let live = src
                .with_live_bindings(bound(
                    "schema_version: 1\nbindings:\n  user: [\"ursula\"]\n  adversary: [{uid: 4242}]\n",
                ))
                .unwrap();
            assert_eq!(live.agent_uid("hobi"), Some(HOBI));
            assert_eq!(compiled(&live).agent_uid("hobi"), Some(HOBI));
        }

        #[test]
        fn a_live_edit_cannot_change_the_agent_set() {
            let named = source(
                Some("schema_version: 1\nbindings:\n  user: [\"hobi-svc\"]\n"),
                &[("hobi-svc", HOBI)],
                load(vec![hobi()], &[]),
            );
            assert_eq!(named.agent_uid("hobi"), None);
            let unnamed = named
                .with_live_bindings(bound("schema_version: 1\nbindings:\n  user: [\"root\"]\n"))
                .unwrap();
            assert_eq!(unnamed.agent_uid("hobi"), None, "a live edit adds no agent");

            let src = source(
                Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n"),
                &[("root", 0), ("hobi-svc", HOBI)],
                load(vec![hobi()], &[]),
            );
            assert_eq!(src.agent_uid("hobi"), Some(HOBI));
            let bound_user = src
                .with_live_bindings(bound(
                    "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"hobi-svc\"]\n",
                ))
                .unwrap();
            assert_eq!(bound_user.agent_uid("hobi"), None);
            assert_eq!(
                bound_user.identity_problems(),
                [refused("hobi", HOBI, AgentRefusal::Bound { role: "user" })]
            );
            assert_eq!(role_of(&bound_user, HOBI), Some("user"));
            let back = bound_user
                .with_live_bindings(bound("schema_version: 1\nbindings:\n  admin: [\"root\"]\n"))
                .unwrap();
            assert_eq!(back.agent_uid("hobi"), None, "only a file load enrolls");
        }

        const URSULA_USER: &str = "schema_version: 1\nbindings:\n  user: [\"ursula\"]\n";

        const TASKS: &str = "/home/operator/tasks";

        fn hobi_fs(action: &str, op: &str, path: &str) -> maknae_security::Request {
            let mut r = read(HOBI, path);
            r.action = Action(action.into());
            r.context.0.insert(
                maknae_security::CONTEXT_FS_OPERATION,
                AttrValue::Str(op.into()),
            );
            agent_channel(r, "hobi")
        }

        fn hobi_session(action: &str) -> maknae_security::Request {
            let mut r = agent_channel(whoami(i64::from(HOBI)), "hobi");
            r.action = Action(action.into());
            r.context.0.insert(
                maknae_security::CONTEXT_DAC_LANE,
                AttrValue::Str("local".into()),
            );
            if action != "session.new" {
                for (k, v) in [
                    (
                        RESOURCE_CONVERSATION_STATE_KEY,
                        AttrValue::Str("active".into()),
                    ),
                    (
                        RESOURCE_CONVERSATION_OWNER_KEY,
                        AttrValue::Int(i64::from(HOBI)),
                    ),
                    (
                        RESOURCE_CONVERSATION_EXTENDS_KEY,
                        AttrValue::Str("advance".into()),
                    ),
                    (
                        decide::RESOURCE_DESTINATION,
                        AttrValue::Str("provider:openai".into()),
                    ),
                ] {
                    r.resource.0.insert(k, v);
                }
            }
            r
        }

        fn by_the_right(d: &maknae_security::Decided, entry: usize, why: &str) {
            assert_eq!(d.verdict, audit_permit(), "{why}: {d:?}");
            let rule = d.rule.as_ref().unwrap_or_else(|| panic!("{why}: {d:?}"));
            assert_eq!(
                (rule.key.as_str(), rule.section.as_str()),
                (
                    format!("rule:agents.hobi.tasks-right:allow:{entry}").as_str(),
                    "maknaed:tasks-right#agents.hobi.tasks-right"
                ),
                "{why}"
            );
        }

        fn works_its_tasks(a: &BasicAuthorizer, why: &str) {
            for (action, op, path, entry) in [
                ("fs.mkdir", "mkdir", TASKS.to_string(), 1),
                ("fs.write", "write-create", format!("{TASKS}/users/1/x"), 2),
                ("fs.read", "read", format!("{TASKS}/users/1/x"), 0),
                ("fs.list", "read", format!("{TASKS}/users/1"), 0),
                ("fs.delete", "delete-tree", format!("{TASKS}/users/1/d"), 2),
                ("fs.read", "delete-tree", format!("{TASKS}/users/1/d"), 0),
            ] {
                by_the_right(
                    &a.decide_cited(&hobi_fs(action, op, &path)),
                    entry,
                    &format!("{why} {action} {op} {path}"),
                );
            }
        }

        fn with_destination() -> String {
            format!(
                "{}destinations:\n  user:\n    allow: [\"provider:openai\"]\n",
                super::shipped_denying()
            )
        }

        #[test]
        fn an_agent_without_policy_works_its_tasks() {
            let src = source(
                Some(URSULA_USER),
                &[("ursula", URSULA)],
                load(vec![hobi()], &[]),
            );
            let a = auth(&src, 501);
            works_its_tasks(&a, "no policy");
            let notes = a.decide_cited(&hobi_fs("fs.read", "read", "/home/operator/notes/x"));
            assert!(
                matches!(notes.verdict, Verdict::NotApplicable { .. }),
                "{notes:?}"
            );
            assert_eq!(notes.role, Some("user"));
            for action in ["session.new", "session.close"] {
                let d = a.decide_cited(&hobi_session(action));
                assert_eq!(d.verdict, audit_permit(), "{action}: {d:?}");
                assert_eq!(d.role, Some("user"), "{action}");
            }
            let mut unbound = whoami(i64::from(HOBI));
            unbound.action = Action("fs.mkdir".into());
            unbound
                .resource
                .0
                .insert(RESOURCE_PATH_KEY, AttrValue::Str(TASKS.into()));
            for (k, v) in [
                (maknae_security::CONTEXT_DAC_LANE, "local"),
                (maknae_security::CONTEXT_FS_OPERATION, "mkdir"),
            ] {
                unbound.context.0.insert(k, AttrValue::Str(v.into()));
            }
            assert_eq!(
                a.decide(&agent_channel(unbound, "hobi")),
                Verdict::Indeterminate
            );
            let human = a.decide_cited(&read(URSULA, "/home/operator/notes"));
            assert_eq!(human.verdict, audit_permit());
        }

        #[test]
        fn an_empty_policy_and_a_notes_only_policy_both_work_their_tasks() {
            for policy in [
                "schema_version: 1\n",
                "schema_version: 1\npermissions:\n  allow: [\"Read(~/notes/**)\", \"Write(~/notes/**)\"]\n",
            ] {
                let src = source(None, &[], load(vec![hobi()], &[("hobi", policy)]));
                works_its_tasks(&auth(&src, 501), policy);
            }
            let notes_only = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\npermissions:\n  allow: [\"Read(~/notes/**)\"]\n",
                    )],
                ),
            );
            let d = auth(&notes_only, 501).decide_cited(&hobi_fs(
                "fs.read",
                "read",
                "/home/operator/notes/x",
            ));
            assert_eq!(d.verdict, audit_permit());
            assert_eq!(d.rule.unwrap().key, "rule:agents.hobi.permissions:allow:0");
        }

        #[test]
        fn an_actions_list_limits_everything_but_the_right() {
            let src = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\npermissions:\n  allow: [\"Read(~/notes/**)\"]\nactions:\n  allow: [\"session.prompt\"]\n",
                    )],
                ),
            );
            let a = auth(&src, 501);
            by_the_right(
                &a.decide_cited(&hobi_fs("fs.mkdir", "mkdir", TASKS)),
                1,
                "mkdir",
            );
            assert_eq!(
                a.decide(&hobi_fs("fs.read", "read", "/home/operator/notes/x")),
                Verdict::Deny {
                    reason: "subject hobi-svc: fs.read is not in agents.hobi.policy.actions allow"
                        .into()
                }
            );
        }

        #[test]
        fn an_actions_list_limits_a_mount_the_right_does_not_decide() {
            let src = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\npermissions:\n  allow: [\"Read(~/notes/**)\"]\nactions:\n  allow: [\"session.prompt\"]\n",
                    )],
                ),
            );
            let a = auth(&src, 501);
            let tasks = a.decide_cited(&hobi_fs("fs.read", "mount", &format!("{TASKS}/users/1")));
            assert!(
                matches!(&tasks.verdict, Verdict::Permit { obligations } if obligations.iter().any(|o| o.id == "workspace.mask")),
                "{tasks:?}"
            );
            assert_eq!(
                tasks.rule.map(|r| r.key),
                Some("rule:agents.hobi.tasks-right:allow:0".to_string())
            );
            assert_eq!(
                a.decide(&hobi_fs("fs.read", "mount", "/home/operator/notes")),
                Verdict::Deny {
                    reason: "subject hobi-svc: fs.read is not in agents.hobi.policy.actions allow"
                        .into()
                }
            );
        }

        #[test]
        fn a_broad_policy_deny_is_outranked_only_inside_tasks() {
            let src = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\npermissions:\n  allow: [\"Write(~/notes/**)\"]\n  deny: [\"Write(~/**)\"]\n",
                    )],
                ),
            );
            let a = auth(&src, 501);
            by_the_right(
                &a.decide_cited(&hobi_fs(
                    "fs.write",
                    "write-create",
                    &format!("{TASKS}/users/1/x"),
                )),
                2,
                "tasks write",
            );
            let notes = a.decide_cited(&hobi_fs(
                "fs.write",
                "write-create",
                "/home/operator/notes/x",
            ));
            assert_eq!(
                notes.verdict,
                Verdict::Deny {
                    reason: "denied by agents.hobi.policy.permissions entry Write(~/**)".into()
                }
            );
            assert_eq!(
                notes.rule.unwrap().key,
                "rule:agents.hobi.permissions:deny:0"
            );
        }

        #[test]
        fn the_site_deny_floor_holds_inside_tasks() {
            let site = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n  deny: [\"Write(~/tasks/users/1/secret/**)\", \"Read(~/tasks/users/1/secret/**)\"]\n";
            for policy in [None, Some("schema_version: 1\n")] {
                let policies: Vec<(&str, &str)> = policy.map(|p| ("hobi", p)).into_iter().collect();
                let src = try_source(site, None, &[], load(vec![hobi()], &policies)).unwrap();
                let a = auth(&src, 501);
                for (action, op, path, entry) in [
                    (
                        "fs.write",
                        "write-create",
                        format!("{TASKS}/users/1/secret/x"),
                        "Write(~/tasks/users/1/secret/**)",
                    ),
                    (
                        "fs.read",
                        "read",
                        format!("{TASKS}/users/1/secret/x"),
                        "Read(~/tasks/users/1/secret/**)",
                    ),
                    (
                        "fs.delete",
                        "delete-tree",
                        format!("{TASKS}/users/1"),
                        "Write(~/tasks/users/1/secret/**)",
                    ),
                    (
                        "fs.read",
                        "delete-tree",
                        format!("{TASKS}/users/1"),
                        "Read(~/tasks/users/1/secret/**)",
                    ),
                ] {
                    let d = a.decide_cited(&hobi_fs(action, op, &path));
                    assert_eq!(
                        d.verdict,
                        Verdict::Deny {
                            reason: format!("denied by policy entry {entry}")
                        },
                        "{policy:?} {action} {op} {path}"
                    );
                    assert_eq!(d.rule.unwrap().section, format!("{PATH}#permissions"));
                }
            }
        }

        #[test]
        fn an_agent_gets_its_catalog_by_its_built_in_right() {
            let src = try_source(
                super::shipped_denying(),
                None,
                &[],
                load(
                    vec![hobi()],
                    &[("hobi", "schema_version: 1\nactions:\n  allow: [\"fs.*\"]\n")],
                ),
            )
            .unwrap();
            let mut r = agent_channel(whoami(i64::from(HOBI)), "hobi");
            r.action = Action("tool.catalog".into());
            let d = auth(&src, 501).decide_cited(&r);
            assert_eq!(d.verdict, audit_permit(), "{d:?}");
            assert_eq!(d.role, Some("user"));
        }

        #[test]
        fn board_terms_are_subject_limitable_and_deniable_by_role() {
            let limited = super::source_with(
                &format!(
                    "{}subjects:\n  daemon:\n    actions:\n      allow: [\"session.*\"]\n",
                    super::SHIPPED
                ),
                Some("schema_version: 1\nbindings:\n  user: [\"daemon\"]\n"),
                &[("daemon", 1)],
            );
            let pdp = BasicAuthorizer::from_snapshot(
                super::principal(),
                super::paths(),
                super::test_digest,
                super::compiled(&limited),
            );
            for action in ["board.post", "board.read"] {
                let mut r = super::liveness_req(Some(1));
                r.action = Action(action.into());
                assert_eq!(
                    pdp.decide(&r),
                    Verdict::Deny {
                        reason: format!(
                            "subject daemon: {action} is not in subjects.daemon.actions allow"
                        )
                    }
                );
            }
            let denied = super::source_with(
                "schema_version: 1\nroles:\n  user:\n    allow: [\"session.new\", \"board.post\"]\n    deny: [\"board.read\"]\n",
                Some("schema_version: 1\nbindings:\n  user: [\"daemon\"]\n"),
                &[("daemon", 1)],
            );
            let pdp = BasicAuthorizer::from_snapshot(
                super::principal(),
                super::paths(),
                super::test_digest,
                super::compiled(&denied),
            );
            let mut r = super::liveness_req(Some(1));
            r.action = Action("board.read".into());
            assert_eq!(
                pdp.decide(&r),
                Verdict::Deny {
                    reason: "denied by role grant board.read".into()
                }
            );
            let ungranted = try_source(
                "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  user:\n    allow: [\"session.new\"]\n",
                None,
                &[],
                load(
                    vec![hobi()],
                    &[("hobi", "schema_version: 1\nactions:\n  allow: [\"fs.*\"]\n")],
                ),
            )
            .unwrap();
            let a = auth(&ungranted, 501);
            for action in ["board.post", "board.read"] {
                let mut r = agent_channel(whoami(i64::from(HOBI)), "hobi");
                r.action = Action(action.into());
                assert_eq!(
                    a.decide(&r),
                    Verdict::NotApplicable {
                        note: Some(format!("role user: no rule for {action}"))
                    },
                    "{action}"
                );
            }
        }

        #[test]
        fn an_agent_gets_the_board_terms_by_its_built_in_right() {
            let src = try_source(
                super::shipped_denying(),
                None,
                &[],
                load(
                    vec![hobi()],
                    &[("hobi", "schema_version: 1\nactions:\n  allow: [\"fs.*\"]\n")],
                ),
            )
            .unwrap();
            let a = auth(&src, 501);
            for action in ["board.post", "board.read"] {
                let mut r = agent_channel(whoami(i64::from(HOBI)), "hobi");
                r.action = Action(action.into());
                let d = a.decide_cited(&r);
                assert_eq!(d.verdict, audit_permit(), "{action}: {d:?}");
                assert_eq!(d.role, Some("user"), "{action}");
            }
        }

        #[test]
        fn an_agent_policy_denying_a_board_term_refuses_load() {
            for denied in ["board.post", "board.read", "board.*"] {
                let got = try_source(
                    super::shipped_denying(),
                    None,
                    &[],
                    load(
                        vec![hobi()],
                        &[(
                            "hobi",
                            &format!("schema_version: 1\nactions:\n  deny: [\"{denied}\"]\n"),
                        )],
                    ),
                );
                let err = got.err();
                assert_eq!(
                    err,
                    Some(AuthzBasicError::AgentDeniesTasksRight {
                        agent: "hobi".into(),
                        action: denied.into()
                    }),
                    "{denied}"
                );
                assert_eq!(
                    err.unwrap().to_string(),
                    format!("authz agents: agents/hobi/policy.yaml denies `{denied}`, but every agent holds session.new, session.prompt, session.close, tool.catalog, board.post and board.read to work its tasks")
                );
            }
        }

        #[test]
        fn an_enrolled_agent_never_holds_board_manage() {
            let allowing = "schema_version: 1\nactions:\n  allow: [\"board.manage\", \"fs.*\"]\n";
            let contained = Some("schema_version: 1\nbindings:\n  adversary: [\"hobi-svc\"]\n");
            for (who, bindings, enrolled, role, reason) in [
                (
                    "user",
                    None,
                    hobi(),
                    "user",
                    "agent hobi: board.manage is never permitted to an agent",
                ),
                (
                    "adversary",
                    contained,
                    hobi(),
                    "adversary",
                    "subject contained: role=adversary",
                ),
            ] {
                let src = try_source(
                    super::SHIPPED,
                    bindings,
                    &[("hobi-svc", HOBI)],
                    load(vec![enrolled], &[("hobi", allowing)]),
                )
                .unwrap();
                let a = auth(&src, 501);
                for op in ["settings", "clear"] {
                    let mut r = agent_channel(whoami(i64::from(HOBI)), "hobi");
                    r.action = Action("board.manage".into());
                    r.context
                        .0
                        .insert(maknae_security::CONTEXT_BOARD_OP, AttrValue::Str(op.into()));
                    let d = a.decide_cited(&r);
                    assert_eq!(
                        d.verdict,
                        Verdict::Deny {
                            reason: reason.into()
                        },
                        "{who} {op}"
                    );
                    assert_eq!(d.role, Some(role), "{who} {op}");
                    r.action = Action("board.read".into());
                    let read = a.decide(&r);
                    if who == "adversary" {
                        assert!(matches!(read, Verdict::Deny { .. }), "{read:?}");
                    } else {
                        assert_eq!(read, audit_permit(), "{who}: the agent still reads");
                    }
                }
            }
        }

        #[test]
        fn an_agent_policy_denying_board_manage_still_loads() {
            let src = try_source(
                super::shipped_denying(),
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\nactions:\n  deny: [\"board.manage\"]\n",
                    )],
                ),
            )
            .expect("board.manage is not in an agent's tasks right");
            let a = auth(&src, 501);
            let mut r = agent_channel(whoami(i64::from(HOBI)), "hobi");
            r.action = Action("board.post".into());
            assert_eq!(a.decide(&r), audit_permit());
            r.action = Action("board.manage".into());
            assert_eq!(
                a.decide(&r),
                Verdict::Deny {
                    reason: "agent hobi: board.manage is never permitted to an agent".into()
                }
            );
        }

        #[test]
        fn an_agent_policy_denying_tool_catalog_refuses_load() {
            for denied in ["tool.catalog", "tool.*"] {
                let got = try_source(
                    super::shipped_denying(),
                    None,
                    &[],
                    load(
                        vec![hobi()],
                        &[(
                            "hobi",
                            &format!("schema_version: 1\nactions:\n  deny: [\"{denied}\"]\n"),
                        )],
                    ),
                );
                assert_eq!(
                    got.err(),
                    Some(AuthzBasicError::AgentDeniesTasksRight {
                        agent: "hobi".into(),
                        action: denied.into()
                    }),
                    "{denied}"
                );
            }
        }

        #[test]
        fn the_session_half_is_granted_under_an_actions_list() {
            let src = try_source(
                &with_destination(),
                None,
                &[],
                load(
                    vec![hobi()],
                    &[("hobi", "schema_version: 1\nactions:\n  allow: [\"fs.*\"]\n")],
                ),
            )
            .unwrap();
            let a = auth(&src, 501);
            for action in ["session.new", "session.prompt", "session.close"] {
                let d = a.decide_cited(&hobi_session(action));
                assert_eq!(d.verdict, audit_permit(), "{action}: {d:?}");
            }
            assert_eq!(
                a.decide(&hobi_session("session.list")),
                Verdict::Deny {
                    reason:
                        "subject hobi-svc: session.list is not in agents.hobi.policy.actions allow"
                            .into()
                }
            );
        }

        #[test]
        fn an_actions_deny_of_the_session_half_refuses_the_load() {
            let policy = |actions: &str| format!("schema_version: 1\nactions:\n{actions}");
            for denied in ["session.new", "session.*"] {
                let got = try_source(
                    super::shipped_denying(),
                    None,
                    &[],
                    load(
                        vec![hobi()],
                        &[("hobi", &policy(&format!("  deny: [\"{denied}\"]\n")))],
                    ),
                );
                assert_eq!(
                    got.err(),
                    Some(AuthzBasicError::AgentDeniesTasksRight {
                        agent: "hobi".into(),
                        action: denied.into()
                    }),
                    "{denied}"
                );
            }
            assert_eq!(
                AuthzBasicError::AgentDeniesTasksRight {
                    agent: "hobi".into(),
                    action: "session.*".into()
                }
                .to_string(),
                "authz agents: agents/hobi/policy.yaml denies `session.*`, but every agent holds session.new, session.prompt, session.close, tool.catalog, board.post and board.read to work its tasks"
            );
            for denied in ["session.task", "fs.write"] {
                try_source(
                    super::shipped_denying(),
                    None,
                    &[],
                    load(
                        vec![hobi()],
                        &[("hobi", &policy(&format!("  deny: [\"{denied}\"]\n")))],
                    ),
                )
                .unwrap_or_else(|e| panic!("{denied}: {e}"));
            }
            let src = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\npermissions:\n  allow: [\"Write(~/notes/**)\"]\nactions:\n  allow: [\"fs.*\"]\n  deny: [\"fs.write\"]\n",
                    )],
                ),
            );
            let a = auth(&src, 501);
            by_the_right(
                &a.decide_cited(&hobi_fs(
                    "fs.write",
                    "write-create",
                    &format!("{TASKS}/users/1/x"),
                )),
                2,
                "tasks write under an fs.write deny",
            );
            assert_eq!(
                a.decide(&hobi_fs("fs.write", "write-create", "/home/operator/notes/x")),
                Verdict::Deny {
                    reason: "subject hobi-svc: fs.write denied by agents.hobi.policy.actions entry fs.write".into()
                }
            );
        }

        #[test]
        fn every_enrolled_agent_has_its_tasks_right_section() {
            let suga = enrollment("suga", "suga-svc", SUGA, AgentRole::User);
            let src = source(
                None,
                &[],
                load(vec![hobi(), suga], &[("hobi", HOBI_POLICY)]),
            );
            let graph = compiled(&src).graph().clone();
            let right = graph
                .lookup(maknae_graph::kernel::CONFIG_SOURCE, "maknaed:tasks-right")
                .expect("one config source for the built-in right");
            let digests = src.section_digests(test_digest);
            let want = test_digest(maknae_config::tasks_right_canonical().as_bytes());
            for id in ["hobi", "suga"] {
                let section = graph
                    .lookup(
                        maknae_graph::kernel::SECTION,
                        &format!("maknaed:tasks-right#agents.{id}.tasks-right"),
                    )
                    .unwrap_or_else(|| panic!("{id}'s tasks-right section"));
                assert!(graph
                    .out_edges(section.id, maknae_graph::kernel::PART_OF)
                    .any(|e| e.to == right.id));
                for i in 0..maknae_config::TASKS_RIGHT_PATHS.len() {
                    assert!(
                        graph
                            .lookup(
                                maknae_graph::kernel::RULE,
                                &format!("rule:agents.{id}.tasks-right:allow:{i}")
                            )
                            .is_some(),
                        "{id} {i}"
                    );
                }
                assert_eq!(
                    digests.get(&format!("agents.{id}#tasks-right")),
                    Some(&want),
                    "{id}"
                );
            }
            assert_eq!(digests.get("agents.suga"), None, "suga has no policy.yaml");
        }

        #[test]
        fn an_agent_named_like_a_tasks_right_key_keeps_its_policy_digest() {
            let policy =
                |allow: &str| format!("schema_version: 1\npermissions:\n  allow: [\"{allow}\"]\n");
            let built = |twin_policy: &str| {
                let src = source(
                    None,
                    &[],
                    load(
                        vec![
                            enrollment("x", "hobi-svc", HOBI, AgentRole::User),
                            enrollment("x.tasks-right", "suga-svc", SUGA, AgentRole::User),
                        ],
                        &[
                            ("x", &policy("Read(~/a/**)")),
                            ("x.tasks-right", twin_policy),
                        ],
                    ),
                );
                (
                    src.section_digests(test_digest),
                    compiled(&src).policy_sha384(test_digest),
                )
            };
            let (digests, before) = built(&policy("Read(~/b/**)"));
            let right = test_digest(maknae_config::tasks_right_canonical().as_bytes());
            assert!(digests.contains_key("agents.x"));
            assert!(
                digests
                    .iter()
                    .any(|(k, d)| k.starts_with("agents.x.tasks-right") && *d != right),
                "the policy of agent x.tasks-right must have its own digest"
            );
            let (_, after) = built(&policy("Read(~/c/**)"));
            assert_ne!(before, after);
        }

        const HOBI_POLICY: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n  deny: [\"Read(~/docs/secret/**)\"]\n";

        #[test]
        fn an_agent_policy_permits_what_it_names_and_cites_its_file() {
            let src = source(None, &[], load(vec![hobi()], &[("hobi", HOBI_POLICY)]));
            let a = auth(&src, 501);
            let d = a.decide_cited(&agent_channel(read(HOBI, "/home/operator/docs/a"), "hobi"));
            assert_eq!(d.verdict, audit_permit());
            let rule = d.rule.expect("an agent's path permit cites its rule");
            assert_eq!(
                rule.section,
                "/etc/maknae/agents/hobi/policy.yaml#agents.hobi"
            );
            assert_eq!(rule.key, "rule:agents.hobi.permissions:allow:0");
            let graph = a.snapshot().graph().clone();
            let node = graph.node(maknae_graph::record::NodeId(rule.node)).unwrap();
            assert_eq!(node.key, rule.key);
            let section = graph
                .lookup(maknae_graph::kernel::SECTION, &rule.section)
                .expect("the agent policy section is a node");
            let file = graph
                .lookup(
                    maknae_graph::kernel::CONFIG_SOURCE,
                    "/etc/maknae/agents/hobi/policy.yaml",
                )
                .expect("the agent policy file is a config source");
            assert!(graph
                .out_edges(section.id, maknae_graph::kernel::PART_OF)
                .any(|e| e.to == file.id));
            let digests = src.section_digests(test_digest);
            let canonical = &load(vec![], &[("hobi", HOBI_POLICY)]).policies[0].canonical;
            assert_eq!(digests["agents.hobi"], test_digest(canonical.as_bytes()));
            let without = source(None, &[], load(vec![hobi()], &[]));
            assert_ne!(
                compiled(&src).policy_sha384(test_digest),
                compiled(&without).policy_sha384(test_digest)
            );
        }

        #[test]
        fn the_site_deny_floor_holds_under_an_agent_policy() {
            let src = source(None, &[], load(vec![hobi()], &[("hobi", HOBI_POLICY)]));
            let d = auth(&src, 501).decide_cited(&agent_channel(
                read(HOBI, "/home/operator/.ssh/id_rsa"),
                "hobi",
            ));
            assert_eq!(
                d.verdict,
                Verdict::Deny {
                    reason: "denied by policy entry Read(~/.ssh/**)".into()
                }
            );
            assert_eq!(d.rule.unwrap().section, format!("{PATH}#permissions"));
        }

        #[test]
        fn an_agent_policy_deny_beats_its_allow() {
            let src = source(None, &[], load(vec![hobi()], &[("hobi", HOBI_POLICY)]));
            let d = auth(&src, 501).decide_cited(&agent_channel(
                read(HOBI, "/home/operator/docs/secret/a"),
                "hobi",
            ));
            assert_eq!(
                d.verdict,
                Verdict::Deny {
                    reason: "denied by agents.hobi.policy.permissions entry Read(~/docs/secret/**)"
                        .into()
                }
            );
            assert_eq!(d.rule.unwrap().key, "rule:agents.hobi.permissions:deny:0");
            let limited = source(
                None,
                &[],
                load(
                    vec![hobi()],
                    &[(
                        "hobi",
                        "schema_version: 1\nactions:\n  allow: [\"fs.read\"]\n",
                    )],
                ),
            );
            let mut status = agent_channel(whoami(i64::from(HOBI)), "hobi");
            status.action = Action("session.list".into());
            assert_eq!(
                auth(&limited, 501).decide(&status),
                Verdict::Deny {
                    reason:
                        "subject hobi-svc: session.list is not in agents.hobi.policy.actions allow"
                            .into()
                }
            );
        }

        #[test]
        fn an_agent_policy_naming_fs_stat_or_fs_list_is_refused_and_its_fs_read_entry_permits_both()
        {
            for action in ["fs.stat", "fs.list"] {
                agent_policy_decides_as_read(action);
            }
        }

        fn agent_policy_decides_as_read(action: &str) {
            let policy = |list: &str| {
                format!(
                    "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\nactions:\n  {list}\n"
                )
            };
            for list in [
                format!("allow: [\"{action}\"]"),
                format!("deny: [\"{action}\"]"),
            ] {
                let got = try_source(
                    super::shipped_denying(),
                    None,
                    &[],
                    load(vec![hobi()], &[("hobi", &policy(&list))]),
                );
                assert_eq!(
                    got.err(),
                    Some(AuthzBasicError::DecidedAsRead(action.into())),
                    "{list}"
                );
            }
            let stat = |src: &PolicySource| {
                let mut r = read(HOBI, "/home/operator/stat-161");
                r.action = Action(action.into());
                auth(src, 501).decide(&agent_channel(r, "hobi"))
            };
            let read_only = source(
                None,
                &[],
                load(vec![hobi()], &[("hobi", &policy("allow: [\"fs.read\"]"))]),
            );
            assert!(
                matches!(stat(&read_only), Verdict::Permit { .. }),
                "{:?}",
                stat(&read_only)
            );
            let no_read = source(
                None,
                &[],
                load(vec![hobi()], &[("hobi", &policy("allow: [\"fs.write\"]"))]),
            );
            assert_eq!(
                stat(&no_read),
                Verdict::Deny {
                    reason: "subject hobi-svc: fs.read is not in agents.hobi.policy.actions allow"
                        .into()
                }
            );
        }

        #[test]
        fn an_agent_also_named_in_authz_subjects_refuses_the_load() {
            let authz = format!(
                "{SHIPPED}subjects:\n  hobi-svc:\n    actions:\n      allow: [\"fs.read\"]\n"
            );
            let got = try_source(&authz, None, &[("hobi-svc", HOBI)], load(vec![hobi()], &[]));
            assert_eq!(
                got.unwrap_err(),
                AuthzBasicError::AgentPolicyTwice {
                    agent: "hobi".into(),
                    account: "hobi-svc".into(),
                    name: "hobi-svc".into()
                }
            );
            let shelled = format!(
                "{SHIPPED}subjects:\n  rm-svc:\n    actions:\n      allow: [\"fs.read\"]\n"
            );
            let ignored = try_source(
                &shelled,
                None,
                &[("rm-svc", SHELLED)],
                load(
                    vec![enrollment("rm", "rm-svc", SHELLED, AgentRole::User)],
                    &[],
                ),
            )
            .unwrap();
            assert_eq!(ignored.agent_uid("rm"), None);
        }

        #[test]
        fn an_agent_uid_named_in_authz_subjects_under_another_name_refuses_the_load() {
            let authz =
                format!("{SHIPPED}subjects:\n  alias:\n    actions:\n      allow: [\"fs.read\"]\n");
            let got = try_source(&authz, None, &[("alias", HOBI)], load(vec![hobi()], &[]));
            assert_eq!(
                got.unwrap_err(),
                AuthzBasicError::AgentPolicyTwice {
                    agent: "hobi".into(),
                    account: "hobi-svc".into(),
                    name: "alias".into()
                }
            );
            assert_eq!(
                AuthzBasicError::AgentPolicyTwice {
                    agent: "hobi".into(),
                    account: "hobi-svc".into(),
                    name: "alias".into()
                }
                .to_string(),
                "authz subjects: `alias` is the account of agent `hobi` (hobi-svc); an agent's policy lives only in agents/hobi/policy.yaml"
            );
        }

        #[test]
        fn taskers_resolve_accounts_uids_and_enrolled_agents() {
            let suga = enrollment("suga", "suga-svc", SUGA, AgentRole::User);
            let src = source(
                None,
                &[("ursula", URSULA)],
                load(
                    vec![hobi(), suga],
                    &[(
                        "hobi",
                        "schema_version: 1\ntaskers: [\"uid:1500\", \"ursula\", \"agent:suga\", \"agent:ghost\"]\n",
                    )],
                ),
            );
            let snap = compiled(&src);
            let want: std::collections::BTreeSet<u32> = [1500, URSULA, SUGA].into();
            assert_eq!(snap.taskers("hobi"), Some(Some(&want)));
            assert_eq!(snap.taskers("suga"), Some(None));
            assert_eq!(snap.taskers("ghost"), None);
        }

        #[test]
        fn subject_names_lists_each_resolved_subject_and_each_enrolled_agents_account() {
            let authz = format!(
                "{SHIPPED}subjects:\n  ursula:\n    actions:\n      allow: [\"fs.read\"]\n  gone:\n    actions:\n      allow: [\"fs.read\"]\n"
            );
            let hosts = [("ursula", URSULA)];
            let snap =
                compiled(&try_source(&authz, None, &hosts, load(vec![hobi()], &[])).unwrap());
            let want = [(URSULA, "ursula".into()), (HOBI, "hobi-svc".into())];
            assert_eq!(snap.subject_names(), want.into());
        }

        #[test]
        fn an_enrolled_agents_board_switch_is_compiled_and_only_enrolled_agents_count() {
            let suga = enrollment("suga", "suga-svc", SUGA, AgentRole::User);
            let src = source(
                None,
                &[],
                load(
                    vec![hobi(), suga],
                    &[
                        ("hobi", "schema_version: 1\nboard: true\n"),
                        ("suga", "schema_version: 1\nboard: false\n"),
                        ("ghost", "schema_version: 1\nboard: true\n"),
                    ],
                ),
            );
            let snap = compiled(&src);
            assert!(snap.agent_board("hobi"));
            assert!(!snap.agent_board("suga"));
            assert!(!snap.agent_board("ghost"), "not enrolled");
            assert!(!snap.agent_board("nobody"));
            let bare = source(None, &[], load(vec![hobi()], &[]));
            assert!(
                !compiled(&bare).agent_board("hobi"),
                "no policy.yaml is off"
            );
        }

        #[test]
        fn an_agent_a_live_identity_edit_drops_no_longer_has_its_board_switch() {
            let mut src = source(
                Some("schema_version: 1\nbindings:\n  admin: [\"root\"]\n"),
                &[("root", 0), ("hobi-svc", HOBI)],
                load(
                    vec![hobi()],
                    &[("hobi", "schema_version: 1\nboard: true\n")],
                ),
            );
            assert!(compiled(&src).agent_board("hobi"));
            src.set_account_lookup(unanswered_account);
            let dropped = src
                .with_live_bindings(bound(
                    "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"hobi-svc\"]\n",
                ))
                .unwrap();
            assert_eq!(dropped.agent_uid("hobi"), None);
            assert!(!compiled(&dropped).agent_board("hobi"));
        }

        #[test]
        fn flipping_an_agents_board_switch_moves_its_digest_and_the_policy_digest() {
            let with = |board: &str| {
                source(
                    None,
                    &[],
                    load(
                        vec![hobi()],
                        &[("hobi", &format!("schema_version: 1\nboard: {board}\n"))],
                    ),
                )
            };
            let (on, off) = (with("true"), with("false"));
            assert_ne!(
                on.section_digests(test_digest)["agents.hobi"],
                off.section_digests(test_digest)["agents.hobi"]
            );
            assert_ne!(
                compiled(&on).policy_sha384(test_digest),
                compiled(&off).policy_sha384(test_digest)
            );
        }

        #[test]
        fn an_unresolved_tasker_account_is_inert() {
            let policy = "schema_version: 1\ntaskers: [\"no-such-account-609\", \"agent:jin\"]\n";
            let src = source(None, &[], load(vec![hobi()], &[("hobi", policy)]));
            let empty = std::collections::BTreeSet::new();
            assert_eq!(compiled(&src).taskers("hobi"), Some(Some(&empty)));
            let reloaded = src.with_bindings(src.bindings().clone()).unwrap();
            assert!(reloaded.answered("no-such-account-609"));
            assert_eq!(compiled(&reloaded).taskers("hobi"), Some(Some(&empty)));
        }

        #[test]
        fn a_skipped_entry_is_reported_and_the_load_succeeds() {
            let mut agents = load(vec![hobi()], &[]);
            agents.skipped = vec![
                maknae_config::SkippedAgentEntry::InvalidName("Bad".into()),
                maknae_config::SkippedAgentEntry::NoEnrollment("old".into()),
                maknae_config::SkippedAgentEntry::NotADirectory("stray".into()),
            ];
            let src = source(None, &[], agents);
            assert_eq!(src.agent_uid("hobi"), Some(HOBI));
            let skipped = |entry: &str, why| IdentityProblem::AgentSkipped {
                entry: entry.into(),
                why,
            };
            assert_eq!(
                src.identity_problems(),
                [
                    skipped("Bad", "its name is not an agent id"),
                    skipped("old", "it holds no enrollment.yaml"),
                    skipped("stray", "it is not a directory"),
                ]
            );
            assert_eq!(
                compiled(&src).identity_problems().as_ref(),
                src.identity_problems()
            );
        }

        #[test]
        fn the_file_resolver_and_the_graph_agree_on_agents() {
            let src = source(
                Some("schema_version: 1\nbindings:\n  user: [\"ursula\"]\n  admin: [\"jin\"]\n"),
                &[("ursula", URSULA), ("jin", JIN)],
                load(
                    vec![hobi(), enrollment("jin", "jin", JIN, AgentRole::User)],
                    &[],
                ),
            );
            let a = auth(&src, 501);
            for uid in [HOBI, JIN, URSULA, 501, 4242] {
                let req = whoami(i64::from(uid));
                assert_eq!(
                    a.decide_oracle(&src, &req),
                    a.decide_reporting_role(&req),
                    "{uid}"
                );
            }
            let none = source(None, &[], load(vec![hobi()], &[]));
            let a = auth(&none, HOBI);
            for uid in [HOBI, 501] {
                let req = whoami(i64::from(uid));
                assert_eq!(
                    a.decide_oracle(&none, &req),
                    a.decide_reporting_role(&req),
                    "{uid}"
                );
            }
        }
    }
}
