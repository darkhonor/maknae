//! The pure decision core (#85, spec §4/§5): (loaded policy, request) →
//! four-valued verdict. No I/O, no NSS, no clocks — deterministic w.r.t. its
//! inputs, which is what makes the full role × class matrix hermetically
//! testable and the golden vectors below the crate's contract.
//!
//! Total by construction: no `unwrap`/`expect`/panicking indexing — every
//! absent-or-wrong-typed input required at its point of use is
//! failed-to-evaluate → `Indeterminate` (ADR-0004 §3 matcher invariant,
//! discharged here per `maknae-security/tests/golden.rs`'s deferral), never a
//! silent non-match.

use crate::binding::{Resolution, Roles};
use crate::role::Role;
use maknae_config::AgentMatch;
use maknae_security::{AttrValue, Attributes, Obligation, Request as SecRequest, Verdict};

/// Subject attribute key (spec §6, pinned for #77): `uid`, the authenticated
/// datum (ADR-0018), and since #276 the ONLY one. A sibling `name` key
/// carried a reserved runtime token; ADR-0024 decision 3 struck it, so there
/// is no second identity datum and no fall-back between them.
pub(crate) const SUBJECT_UID: &str = "uid";
/// Resource attribute key for `fs.*` (spec §4.4).
pub(crate) const RESOURCE_PATH: &str = "path";
/// Resource attribute carrying the resolved egress destination of a
/// `session.prompt` (#172): `provider:<name>` from the admitted provider choice.
/// Set by the kernel, never the client; the arm refuses it absent.
pub(crate) const RESOURCE_DESTINATION: &str = "destination";
pub(crate) const RESOURCE_MODEL: &str = "model";
pub(crate) const RESOURCE_CONVERSATION_OWNER: &str = "conversation_owner";
pub(crate) const RESOURCE_CONVERSATION_STATE: &str = "conversation_state";
pub(crate) const RESOURCE_CONVERSATION_EXTENDS: &str = "conversation_extends";
pub(crate) const CONVERSATION_ACTIVE: &str = "active";
pub(crate) const CONVERSATION_UNKNOWN: &str = "unknown";
pub(crate) const CONVERSATION_ERROR: &str = "error";
pub(crate) const EXTENDS_RETRY: &str = "retry";
pub(crate) const EXTENDS_ADVANCE: &str = "advance";
pub(crate) const EXTENDS_REWRITE: &str = "rewrite";

/// One loaded policy snapshot: the parsed grammar + validated bindings.
pub(crate) struct LoadedPolicy {
    pub(crate) policy: maknae_config::AuthzPolicy,
    pub(crate) roles: Roles,
    pub(crate) action_grants: ActionGrants,
    pub(crate) destinations: DestinationGrants,
    pub(crate) subjects: SubjectGrants,
    pub(crate) agents: AgentUids,
    pub(crate) taskers: AgentTaskers,
    pub(crate) boards: AgentBoards,
    pub(crate) sensitive: std::sync::Arc<maknae_config::SensitiveList>,
    pub(crate) tools: std::sync::Arc<maknae_config::ToolsCatalog>,
    pub(crate) fold: maknae_config::Fold,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct AgentUids(pub(crate) std::collections::BTreeMap<u32, String>);

impl AgentUids {
    pub(crate) fn get(&self, uid: u32) -> Option<&str> {
        self.0.get(&uid).map(String::as_str)
    }
}

/// Each enrolled agent's `taskers:` resolved to uids; `None` where its policy lists none.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct AgentTaskers(
    pub(crate) std::collections::BTreeMap<String, Option<std::collections::BTreeSet<u32>>>,
);

/// The enrolled agents whose `board:` switch is on.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct AgentBoards(pub(crate) std::collections::BTreeSet<String>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SubjectOrigin {
    Authz,
    Agent(String),
}

/// `subjects:` entries by resolved uid; a name that resolves to no account has none.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct SubjectGrants(pub(crate) std::collections::BTreeMap<u32, SubjectEntry>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SubjectEntry {
    pub(crate) name: String,
    pub(crate) permissions: Option<maknae_config::SubjectPermissions>,
    pub(crate) actions: Option<SubjectActionSet>,
    pub(crate) models: Option<Vec<maknae_config::ModelRef>>,
    pub(crate) origin: SubjectOrigin,
    pub(crate) right: Option<maknae_config::SubjectPermissions>,
}

impl SubjectEntry {
    pub(crate) fn agent_right(&self) -> Option<(&str, &maknae_config::SubjectPermissions)> {
        match (&self.origin, &self.right) {
            (SubjectOrigin::Agent(id), Some(right)) => Some((id.as_str(), right)),
            (SubjectOrigin::Agent(_), None) | (SubjectOrigin::Authz, _) => None,
        }
    }

    fn section(&self) -> String {
        match &self.origin {
            SubjectOrigin::Authz => format!("subjects.{}", self.name),
            SubjectOrigin::Agent(id) => format!("agents.{id}.policy"),
        }
    }

    fn cited_path(&self, effect: Effect, source: String) -> Cited {
        match &self.origin {
            SubjectOrigin::Authz => Cited::SubjectPath {
                subject: self.name.clone(),
                effect,
                source,
            },
            SubjectOrigin::Agent(id) => Cited::AgentPath {
                agent: id.clone(),
                effect,
                source,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct SubjectActionSet {
    pub(crate) allow: std::collections::BTreeMap<&'static str, String>,
    pub(crate) deny: std::collections::BTreeMap<&'static str, String>,
}

impl SubjectGrants {
    pub(crate) fn get(&self, uid: u32) -> Option<&SubjectEntry> {
        self.0.get(&uid)
    }
}

/// The policy entry a verdict was decided by, in the terms the rule index keys on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Cited {
    Path {
        effect: Effect,
        source: String,
    },
    Grant {
        role: &'static str,
        term: String,
        effect: Effect,
    },
    Destination {
        role: &'static str,
        destination: String,
    },
    SubjectPath {
        subject: String,
        effect: Effect,
        source: String,
    },
    AgentPath {
        agent: String,
        effect: Effect,
        source: String,
    },
    AgentRight {
        agent: String,
        source: String,
    },
    RolePath {
        role: &'static str,
        effect: Effect,
        source: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Decided {
    pub(crate) verdict: Verdict,
    pub(crate) role: Option<&'static str>,
    pub(crate) cited: Option<Cited>,
}

/// Validated `destinations:` allowlists (#172), role key → `provider:<name>`
/// entries. Built only by `validate_destinations`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct DestinationGrants(pub(crate) std::collections::BTreeMap<String, Vec<String>>);

impl DestinationGrants {
    /// Absent role or empty list is `false`: the allowlist never defaults open
    /// (#172 spec §2.2).
    pub(crate) fn allows(&self, role_key: &str, destination: &str) -> bool {
        self.0
            .get(role_key)
            .is_some_and(|l| l.iter().any(|e| e == destination))
    }
}

/// The terms `roles:` may grant or deny; a term absent here is refused at load. Only
/// [`crate::USER_GRANTABLE`] may be granted to `user`; `admin.baseline.accept` changes state.
// One line: the drift gate's extractor reads only the matched line.
#[rustfmt::skip]
pub(crate) const GRANTABLE_ACTIONS: [&str; 20] = ["admin.status", "admin.config.show", "admin.subject.list", "admin.baseline.show", "admin.baseline.accept", "admin.contain", "admin.release", "session.prompt", "session.new", "session.close", "session.list", "session.delete", "session.task", "tool.catalog", "tool.invoke", "board.post", "board.read", "board.manage", "web.fetch", "web.search"];

/// The terms a `subjects:` action list or a family wildcard can name.
#[rustfmt::skip]
pub(crate) const ACTION_VOCABULARY: [&str; 25] = ["admin.status", "admin.config.show", "admin.subject.list", "admin.baseline.show", "admin.baseline.accept", "admin.contain", "admin.release", "session.prompt", "session.new", "session.close", "session.list", "session.delete", "session.task", "tool.catalog", "tool.invoke", "board.post", "board.read", "board.manage", "web.fetch", "web.search", "fs.read", "fs.write", "fs.delete", "fs.mkdir", "net.connect"];

/// Decided as `fs.read` wherever an action is limited, and never named by a list (#161 M15).
pub(crate) const DECIDED_AS_READ: [&str; 2] = ["fs.stat", "fs.list"];

/// An action entry as compiled against [`ACTION_VOCABULARY`]: `(term, entry as written)`.
pub(crate) fn expand(
    p: &maknae_config::ActionPattern,
) -> Result<Vec<(&'static str, String)>, crate::AuthzBasicError> {
    use crate::AuthzBasicError::{DecidedAsRead, UngrantableAction, UnknownAction};
    let source = p.source();
    if matches!(p, maknae_config::ActionPattern::Exact(name) if DECIDED_AS_READ.contains(&name.as_str()))
    {
        return Err(DecidedAsRead(source));
    }
    let (maknae_config::ActionPattern::Exact(name) | maknae_config::ActionPattern::Family(name)) =
        p;
    let class = match class_of(name) {
        Some(Class::Kernel | Class::Liveness | Class::Launch) => {
            return Err(UngrantableAction(source))
        }
        Some(c) => c,
        None => return Err(UnknownAction(source)),
    };
    let terms: Vec<_> = ACTION_VOCABULARY
        .into_iter()
        .filter(|t| match p {
            maknae_config::ActionPattern::Exact(e) => t == e,
            maknae_config::ActionPattern::Family(_) => class_of(t) == Some(class),
        })
        .map(|t| (t, source.clone()))
        .collect();
    match p {
        maknae_config::ActionPattern::Exact(_) if terms.is_empty() => Err(UnknownAction(source)),
        _ => Ok(terms),
    }
}

/// Byte-wise `&str` equality usable in a `const` context.
///
/// `PartialEq::eq` for `&str` is not a `const fn` (E0015), so the compile-time
/// pin below cannot use `==` or `[&str]::contains`. Hoisted to module scope
/// rather than nested inside the const block so it can be TESTED: the pin
/// asserts `!str_eq(term, "admin.whoami")`, which a `str_eq` that always
/// returned `false` would satisfy vacuously while still compiling.
const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// `admin.whoami` must NEVER join [`GRANTABLE_ACTIONS`]. It has its own arm and
/// is permitted unconditionally for admins; routing it through grants would
/// make an operator's empty `roles:` block revoke it -- a silent downgrade of
/// working behaviour, from a file that says nothing about `whoami`.
///
/// Enforced at COMPILE time, so the mistake cannot reach a test run.
///
/// Written as a DESTRUCTURING rather than a `while` loop, deliberately. A loop
/// carries a bound, and `cargo mutants` weakens bounds: `<` to `==` or `>` both
/// make the pin check fewer terms -- or none -- while still compiling, and both
/// were reported MISSED, because compile-time code is unreachable from a test
/// run and no assertion can observe it. There is no bound here to weaken. The
/// array's LENGTH is in its type, so this destructuring is exhaustive by
/// construction: adding a fourth term makes it fail to compile (E0527) and
/// demands the fourth assertion, which is the failure mode an unrolled check
/// would otherwise have had.
const _: () = {
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q, r, s, t] = GRANTABLE_ACTIONS;
    const WHY: &str = "admin.whoami is unconditional for admins and must not be grantable";
    assert!(!str_eq(a, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(b, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(c, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(d, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(e, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(f, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(g, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(h, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(i, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(j, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(k, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(l, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(m, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(n, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(o, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(p, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(q, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(r, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(s, "admin.whoami"), "{}", WHY);
    assert!(!str_eq(t, "admin.whoami"), "{}", WHY);
};

/// One expanded grant: the term and the entry it was written as.
pub(crate) type Grant = (&'static str, String);

/// Validated per-role action grants: role key → (allow, deny), each expanded.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct ActionGrants(
    pub(crate) std::collections::BTreeMap<String, (Vec<Grant>, Vec<Grant>)>,
);

impl ActionGrants {
    /// Construct from already-validated parts. Private to the crate, and the
    /// only constructor besides `Default`, so every term inside has been
    /// through `validate_grants`.
    pub(crate) fn from_validated(
        m: std::collections::BTreeMap<String, (Vec<Grant>, Vec<Grant>)>,
    ) -> Self {
        ActionGrants(m)
    }

    /// Three-valued lookup for one role's grants on one action.
    ///
    /// **Takes the role key.** A one-argument form would be the flattening the
    /// spec forbids, hidden one layer down: a Phase-2 `Role::User` arm would
    /// call it and silently receive admin's grants.
    ///
    /// Deny beats allow within the role, matching `AuthzPolicy::evaluate3`'s
    /// stance -- and the composition layer above is deny-overrides regardless,
    /// so a grant here can never waive a mandatory deny.
    pub(crate) fn evaluate3_action(&self, role_key: &str, action: &str) -> maknae_config::Match3 {
        let Some((allow, deny)) = self.0.get(role_key) else {
            return maknae_config::Match3::NoMatch;
        };
        if let Some((_, source)) = deny.iter().find(|(t, _)| *t == action) {
            return maknae_config::Match3::DenyMatch {
                source: source.clone(),
            };
        }
        if let Some((_, source)) = allow.iter().find(|(t, _)| *t == action) {
            return maknae_config::Match3::AllowMatch {
                source: source.clone(),
            };
        }
        maknae_config::Match3::NoMatch
    }
}

/// The closed action-class vocabulary (spec §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Liveness,
    Admin,
    Session,
    Fs,
    Terminal,
    Mcp,
    Kernel,
    Tool,
    Board,
    Net,
    Web,
    Launch,
}

/// Exact-segment class match (spec §5): `a == c` or `a.starts_with(c + ".")`,
/// byte-wise. `liveness_bypass.exec` is NOT in `liveness` — the over-matching
/// `starts_with(c)` implementation is the pinned negative.
pub(crate) fn class_of(action: &str) -> Option<Class> {
    fn in_class(a: &str, c: &str) -> bool {
        a == c || (a.len() > c.len() && a.as_bytes()[c.len()] == b'.' && a.starts_with(c))
    }
    // Flat namespace after the `acp.` rename: no class name is a prefix of
    // another, so ordering is no longer load-bearing. Kept explicit for reading.
    if in_class(action, "liveness") {
        Some(Class::Liveness)
    } else if in_class(action, "admin") {
        Some(Class::Admin)
    } else if in_class(action, "session") {
        Some(Class::Session)
    } else if in_class(action, "fs") {
        Some(Class::Fs)
    } else if in_class(action, "terminal") {
        Some(Class::Terminal)
    } else if in_class(action, "mcp") {
        Some(Class::Mcp)
    } else if in_class(action, "kernel") {
        Some(Class::Kernel)
    } else if in_class(action, "tool") {
        Some(Class::Tool)
    } else if in_class(action, "board") {
        Some(Class::Board)
    } else if in_class(action, "net") {
        Some(Class::Net)
    } else if in_class(action, "web") {
        Some(Class::Web)
    } else if in_class(action, "launch") {
        Some(Class::Launch)
    } else {
        None
    }
}

/// The one obligation every `Permit` carries (spec §4.5, pinned literally:
/// ADR-0004 §5's non-removable `audit`; empty params — same-id/different-
/// params is an unrankable conflict under `merge_obligations`).
pub(crate) fn audit_obligation() -> Obligation {
    Obligation {
        id: "audit".into(),
        params: Attributes::new(),
    }
}

pub(crate) const CONTAINED: &str = "subject contained: role=adversary";

fn permit_with_audit() -> Verdict {
    Verdict::Permit {
        obligations: vec![audit_obligation()],
    }
}

/// The lexical canonical-form pre-gate (spec §4.4): absolute; no `.`/`..`
/// components; no empty segment after the leading `/` (no `//`, no trailing
/// `/`; bare `/` passes vacuously). Returns the offending component on
/// violation.
fn canonical_violation(path: &str) -> Option<&'static str> {
    if path.contains('\0') {
        return Some("NUL byte");
    }
    if !path.starts_with('/') {
        return Some("not absolute");
    }
    if path == "/" {
        return None;
    }
    for seg in path[1..].split('/') {
        match seg {
            "" => return Some("empty segment ('//' or trailing '/')"),
            "." => return Some("'.' component"),
            ".." => return Some("'..' component"),
            _ => {}
        }
    }
    None
}

/// The one spelling of the absence note, shared by every arm that abstains
/// on a role's reach (#172): three tests depend on the class arm and the
/// prompt arm agreeing byte for byte, so the agreement is one function.
fn no_rule_note(role_key: &str, action: &str) -> String {
    format!("role {role_key}: no rule for {action}")
}

type Decision = (Verdict, Option<Cited>);

fn refused(reason: &str) -> Decision {
    (
        Verdict::Deny {
            reason: reason.into(),
        },
        None,
    )
}

fn granted(lp: &LoadedPolicy, role_key: &'static str, term: &str) -> Result<String, Decision> {
    match lp.action_grants.evaluate3_action(role_key, term) {
        maknae_config::Match3::AllowMatch { source } => Ok(source),
        maknae_config::Match3::DenyMatch { source } => Err((
            Verdict::Deny {
                reason: format!("denied by role grant {source}"),
            },
            Some(Cited::Grant {
                role: role_key,
                term: source,
                effect: Effect::Deny,
            }),
        )),
        maknae_config::Match3::NoMatch => Err((
            Verdict::NotApplicable {
                note: Some(no_rule_note(role_key, term)),
            },
            None,
        )),
    }
}

enum Conversation {
    Absent,
    Active { owned: bool },
    Unknown,
}

/// `None` is failed-to-evaluate.
fn conversation(req: &SecRequest, uid: u32) -> Option<Conversation> {
    let attrs = &req.resource.0;
    let state = match attrs.get(RESOURCE_CONVERSATION_STATE) {
        None if attrs.get(RESOURCE_CONVERSATION_OWNER).is_none() => {
            return Some(Conversation::Absent)
        }
        Some(AttrValue::Str(s)) => s.as_str(),
        _ => return None,
    };
    match state {
        CONVERSATION_ACTIVE => match attrs.get(RESOURCE_CONVERSATION_OWNER) {
            Some(AttrValue::Int(owner)) => Some(Conversation::Active {
                owned: *owner == i64::from(uid),
            }),
            _ => None,
        },
        CONVERSATION_UNKNOWN => Some(Conversation::Unknown),
        _ => None,
    }
}

const NOT_ACTIVE: &str = "conversation not active";
const FOREIGN: &str = "conversation belongs to another subject";

fn grant_permit(role_key: &'static str, source: String) -> Decision {
    (
        permit_with_audit(),
        Some(Cited::Grant {
            role: role_key,
            term: source,
            effect: Effect::Allow,
        }),
    )
}

fn decide_session(
    lp: &LoadedPolicy,
    req: &SecRequest,
    role_key: &'static str,
    uid: u32,
) -> Decision {
    let action = req.action.0.as_str();
    let source = match granted(lp, role_key, action) {
        Ok(source) => source,
        Err(decision) => return decision,
    };
    match (action, conversation(req, uid)) {
        ("session.new", _) => {
            if req.context.0.str(maknae_security::CONTEXT_DAC_LANE) != Some("local") {
                return refused("session.new requires a local subject");
            }
            grant_permit(role_key, source)
        }
        ("session.list", _) => grant_permit(role_key, source),
        ("session.close", Some(Conversation::Active { owned: true }))
        | ("session.delete", Some(Conversation::Active { owned: true } | Conversation::Unknown)) => {
            grant_permit(role_key, source)
        }
        (_, Some(Conversation::Active { owned: false })) => refused(FOREIGN),
        ("session.close", Some(Conversation::Unknown)) => refused(NOT_ACTIVE),
        _ => (Verdict::Indeterminate, None),
    }
}

/// A missing destination is a Deny, not a policy gap.
fn decide_prompt(
    lp: &LoadedPolicy,
    req: &SecRequest,
    role_key: &'static str,
    uid: u32,
    subject: Option<&SubjectEntry>,
) -> Decision {
    if let Err(decision) = granted(lp, role_key, "session.prompt") {
        return decision;
    }
    match conversation(req, uid) {
        Some(Conversation::Active { owned: true }) => {}
        Some(Conversation::Absent) => return refused("prompt needs an active conversation"),
        Some(Conversation::Unknown) => return refused(NOT_ACTIVE),
        Some(Conversation::Active { owned: false }) => return refused(FOREIGN),
        None => return (Verdict::Indeterminate, None),
    }
    match req.resource.0.str(RESOURCE_CONVERSATION_EXTENDS) {
        Some(EXTENDS_RETRY | EXTENDS_ADVANCE) => {}
        Some(EXTENDS_REWRITE) => return refused("history rewrite refused"),
        _ => return (Verdict::Indeterminate, None),
    }
    let destination = match req.resource.0.get(RESOURCE_DESTINATION) {
        Some(AttrValue::Str(d)) => d.as_str(),
        Some(_) => return (Verdict::Indeterminate, None),
        None => {
            return (
                Verdict::Deny {
                    reason: "no destination on session.prompt".into(),
                },
                None,
            )
        }
    };
    if !lp.destinations.allows(role_key, destination) {
        return (
            Verdict::Deny {
                reason: format!("destination not allowlisted for role {role_key}: {destination}"),
            },
            None,
        );
    }
    if let Some((entry, listed)) = subject.and_then(|s| Some((s, s.models.as_ref()?))) {
        let model = match req.resource.0.get(RESOURCE_MODEL) {
            Some(AttrValue::Str(m)) => m.as_str(),
            _ => return (Verdict::Indeterminate, None),
        };
        if !listed.iter().any(|m| m.as_resource() == model) {
            return (
                Verdict::Deny {
                    reason: format!(
                        "subject {}: model {model} is not in {}.models allow",
                        entry.name,
                        entry.section()
                    ),
                },
                None,
            );
        }
    }
    (
        permit_with_audit(),
        Some(Cited::Destination {
            role: role_key,
            destination: destination.to_string(),
        }),
    )
}

/// The `taskers:` default: without a list only people may task the agent.
pub(crate) fn taskers_admit(
    list: Option<&std::collections::BTreeSet<u32>>,
    uid: u32,
    requester_is_agent: bool,
) -> bool {
    match list {
        None => !requester_is_agent,
        Some(l) => l.contains(&uid),
    }
}

enum TaskOp {
    Submit,
    Add,
    Status,
    List,
    Stop,
    Drop,
    Collect,
    Claim,
    Report,
}

fn task_op(req: &SecRequest) -> Option<TaskOp> {
    Some(match req.context.0.str(maknae_security::CONTEXT_TASK_OP)? {
        "submit" => TaskOp::Submit,
        "add" => TaskOp::Add,
        "status" => TaskOp::Status,
        "list" => TaskOp::List,
        "stop" => TaskOp::Stop,
        "drop" => TaskOp::Drop,
        "collect" => TaskOp::Collect,
        "claim" => TaskOp::Claim,
        "report" => TaskOp::Report,
        _ => return None,
    })
}

const NOT_THE_TASKER: &str = "session.task: the task is not the caller's";

/// The `session.task` arm: the role's grant, then the operation's own rule. A submission
/// needs an enrolled target whose `taskers:` admit the requester; an operation on a task
/// needs the caller to be its tasker and the task in the state the operation acts on.
fn decide_task(
    lp: &LoadedPolicy,
    req: &SecRequest,
    role_key: &'static str,
    uid: u32,
    principal_uid: u32,
) -> (Verdict, Option<Cited>) {
    let source = match lp.action_grants.evaluate3_action(role_key, "session.task") {
        maknae_config::Match3::DenyMatch { source } => {
            return (
                Verdict::Deny {
                    reason: format!("denied by role grant {source}"),
                },
                Some(Cited::Grant {
                    role: role_key,
                    term: source,
                    effect: Effect::Deny,
                }),
            )
        }
        maknae_config::Match3::NoMatch => {
            return (
                Verdict::NotApplicable {
                    note: Some(no_rule_note(role_key, "session.task")),
                },
                None,
            )
        }
        maknae_config::Match3::AllowMatch { source } => source,
    };
    let checked = match task_op(req) {
        None => return (Verdict::Indeterminate, None),
        Some(TaskOp::Submit) => submission(lp, req, uid, principal_uid),
        Some(TaskOp::Add | TaskOp::Stop) => on_own_task(req, &[TASK_WORKING]),
        Some(TaskOp::Drop) => on_own_task(req, &[TASK_QUEUED]),
        Some(TaskOp::Status) => on_own_task(
            req,
            &[
                TASK_QUEUED,
                TASK_WORKING,
                TASK_REPORTED,
                TASK_CLOSED,
                TASK_HELD,
            ],
        ),
        Some(TaskOp::List | TaskOp::Collect) => named_agent(req),
        Some(TaskOp::Claim | TaskOp::Report) => Err((Verdict::Indeterminate, None)),
    };
    if let Err(refused) = checked {
        return refused;
    }
    (
        permit_with_audit(),
        Some(Cited::Grant {
            role: role_key,
            term: source,
            effect: Effect::Allow,
        }),
    )
}

const TASK_QUEUED: &str = "queued";
const TASK_WORKING: &str = "working";
const TASK_REPORTED: &str = "reported";
const TASK_CLOSED: &str = "closed";
const TASK_HELD: &str = "held";

type Refused = (Verdict, Option<Cited>);

fn task_deny(reason: String) -> Refused {
    (Verdict::Deny { reason }, None)
}

fn submission(
    lp: &LoadedPolicy,
    req: &SecRequest,
    uid: u32,
    principal_uid: u32,
) -> Result<(), Refused> {
    let target = match req.resource.0.get(maknae_security::RESOURCE_AGENT) {
        Some(AttrValue::Str(t)) => t.as_str(),
        Some(_) => return Err((Verdict::Indeterminate, None)),
        None => return Err(task_deny("no agent on session.task".into())),
    };
    let Some((target_uid, _)) = lp.agents.0.iter().find(|(_, id)| *id == target) else {
        return Err(task_deny(format!(
            "session.task: agent {target} is not enrolled"
        )));
    };
    if lp.roles.role_for(*target_uid, principal_uid) == Resolution::Role(Role::Adversary) {
        return Err(task_deny(format!(
            "session.task: agent {target} is contained"
        )));
    }
    let Some(list) = lp.taskers.0.get(target) else {
        return Err((Verdict::Indeterminate, None));
    };
    if !taskers_admit(list.as_ref(), uid, lp.agents.get(uid).is_some()) {
        return Err(task_deny(format!(
            "agent {target}: uid {uid} is not a tasker"
        )));
    }
    Ok(())
}

fn on_own_task(req: &SecRequest, states: &[&str]) -> Result<(), Refused> {
    let attrs = &req.resource.0;
    match attrs.get(maknae_security::RESOURCE_TASK_OWNED) {
        Some(AttrValue::Bool(true)) => {}
        Some(AttrValue::Bool(false)) => return Err(task_deny(NOT_THE_TASKER.into())),
        Some(_) | None => return Err((Verdict::Indeterminate, None)),
    }
    let state = match attrs.get(maknae_security::RESOURCE_TASK_STATE) {
        Some(AttrValue::Str(s)) => s.as_str(),
        Some(_) | None => return Err((Verdict::Indeterminate, None)),
    };
    if ![
        TASK_QUEUED,
        TASK_WORKING,
        TASK_REPORTED,
        TASK_CLOSED,
        TASK_HELD,
    ]
    .contains(&state)
    {
        return Err((Verdict::Indeterminate, None));
    }
    if !states.contains(&state) {
        return Err(task_deny(format!("session.task: the task is {state}")));
    }
    Ok(())
}

fn named_agent(req: &SecRequest) -> Result<(), Refused> {
    match req.resource.0.get(maknae_security::RESOURCE_AGENT) {
        Some(AttrValue::Str(a)) if maknae_config::AgentId::parse(a).is_ok() => Ok(()),
        Some(AttrValue::Str(_)) => Err(task_deny(
            "session.task: the agent name is not an agent id".into(),
        )),
        Some(_) => Err((Verdict::Indeterminate, None)),
        None => Err(task_deny("no agent on session.task".into())),
    }
}

/// (loaded policy, principal, request) → verdict. Spec §4 steps 2–6.
///
/// A thin `.0` over [`decide_loaded_with_role`]. **Test-only since #275:**
/// production now decides through the role-reporting path, and this wrapper
/// exists so the 54 in-file assertions keep asserting on a bare `Verdict`
/// rather than being rewritten to `.0` — the verdict they check is byte-for-byte
/// the one production enforces.
#[allow(dead_code)]
pub(crate) fn decide_loaded(
    lp: &LoadedPolicy,
    principal: &maknae_config::Principal,
    req: &SecRequest,
) -> Verdict {
    decide_loaded_with_role(lp, principal, req).0
}

/// The verdict AND the role it was decided on, from the SAME `LoadedPolicy`
/// (#275). One policy read, one resolution, both facts — so the audit record
/// can never attest a role the decision was not made on.
///
/// `None` means no role was resolved: either the subject data could not be
/// evaluated at all (the four pre-resolution returns below) or the bindings
/// resolve the subject to nothing. A role that WAS resolved is reported even
/// when the verdict is later `Indeterminate` — the resolution happened, and the
/// trail should say which role was being evaluated.
pub(crate) fn decide_loaded_with_role(
    lp: &LoadedPolicy,
    principal: &maknae_config::Principal,
    req: &SecRequest,
) -> (Verdict, Option<&'static str>) {
    let d = decide_loaded_cited(lp, principal, req);
    (d.verdict, d.role)
}

/// [`decide_loaded_with_role`] plus the policy entry that decided, where one did.
pub(crate) fn decide_loaded_cited(
    lp: &LoadedPolicy,
    principal: &maknae_config::Principal,
    req: &SecRequest,
) -> Decided {
    let undecided = |verdict| Decided {
        verdict,
        role: None,
        cited: None,
    };
    // Step 2 — subject resolution, matcher invariant first: a PRESENT but
    // wrong-typed `uid` is failed-to-evaluate, never a fall-through. Since
    // #276 struck the reserved subject name, `uid` is the ONLY identity datum
    // and this is the only gate.
    let uid: Option<u32> = match req.subject.0.get(SUBJECT_UID) {
        None => None,
        Some(AttrValue::Int(i)) => match u32::try_from(*i) {
            Ok(u) => Some(u),
            Err(_) => return undecided(Verdict::Indeterminate), // out-of-range carriage
        },
        Some(_) => return undecided(Verdict::Indeterminate),
    };
    // No uid: the subject cannot be evaluated. Since #276 struck the reserved
    // subject-name token there is no second identity datum to fall back to, so
    // this is the ONLY identity gate -- and it must stay a return, never a
    // fall-through.
    let Some(uid) = uid else {
        return undecided(Verdict::Indeterminate);
    };
    if let Some(reason) = plane_refusal(req) {
        return undecided(Verdict::Deny { reason });
    }
    if class_of(&req.action.0) == Some(Class::Kernel) {
        return undecided(kernel_decided(req));
    }
    if let Some(reason) = channel_refusal(&lp.agents, uid, req) {
        return undecided(Verdict::Deny { reason });
    }
    let role = match lp.roles.role_for(uid, principal.uid) {
        Resolution::Role(r) => r,
        // Case-1 testimony (#181): the FACT, audit-only. The absence still
        // composes as an absence -- an extension may yet grant.
        Resolution::NoRole => {
            return undecided(Verdict::NotApplicable {
                note: Some("subject resolves to no role".into()),
            })
        }
    };

    // Step 3 — role gates over the closed class vocabulary. The match is BOUND
    // so the role can ride out beside the verdict; every arm stays a tail
    // expression exactly as before.
    let class = class_of(&req.action.0);
    let (verdict, cited) = match role {
        Role::Adversary => (
            Verdict::Deny {
                reason: CONTAINED.into(),
            },
            None,
        ),
        Role::Admin | Role::User | Role::Guest
            if let Some(refused) = tool_ceiling_refusal(lp, req, uid) =>
        {
            refused
        }
        Role::Admin | Role::User | Role::Guest
            if let Some(decided) = control_arm(&lp.agents, uid, role, req) =>
        {
            (decided, None)
        }
        Role::Admin | Role::User | Role::Guest
            if let Some(decided) = holding_arm(&lp.agents, uid, role, req) =>
        {
            (decided, None)
        }
        Role::Admin | Role::User | Role::Guest
            if let Some(decided) = agent_arm(&lp.agents, uid, role, req) =>
        {
            (decided, None)
        }
        Role::Admin | Role::User | Role::Guest
            if let Some(limited) = action_limit(lp, lp.subjects.get(uid), req) =>
        {
            (limited, None)
        }
        Role::User | Role::Guest
            if req.action.0 == "admin.whoami" && lp.agents.get(uid).is_some() =>
        {
            (permit_with_audit(), None)
        }
        // #158, operator ruling 2026-09-07: admin governs Maknae management,
        // not filesystem privilege. Users and admins share the universal path
        // policy. Key the implemented terms exactly; adding a path to an unbuilt
        // fs verb must never grant it access.
        Role::Admin | Role::User
            if matches!(
                req.action.0.as_str(),
                "fs.read" | "fs.write" | "fs.delete" | "fs.mkdir" | "fs.stat" | "fs.list"
            ) =>
        {
            match attempt_scope(req) {
                Ok(scope) => decide_fs(lp, req, role.key(), scope, lp.subjects.get(uid), uid),
                Err(verdict) => (verdict, None),
            }
        }
        // #172: the content-plane egress term, decided for admin AND user by
        // each role's OWN grant plus its OWN destination allowlist. The
        // position is load-bearing: the `Guest | User` class arm and the
        // `Admin` class arm below both match this action, so this arm must
        // precede both or it is dead for that role; it sits after the fs arms
        // only for reading order (their guards key on other action strings).
        Role::Admin | Role::User if req.action.0 == "session.prompt" => {
            decide_prompt(lp, req, role.key(), uid, lp.subjects.get(uid))
        }
        Role::Admin | Role::User
            if matches!(
                req.action.0.as_str(),
                "session.new" | "session.close" | "session.list" | "session.delete"
            ) =>
        {
            decide_session(lp, req, role.key(), uid)
        }
        Role::Admin | Role::User if req.action.0 == "tool.catalog" => {
            match (
                granted(lp, role.key(), "tool.catalog"),
                conversation(req, uid),
            ) {
                (Err(decision), _) => decision,
                (Ok(source), Some(Conversation::Absent | Conversation::Active { owned: true })) => {
                    grant_permit(role.key(), source)
                }
                (Ok(_), Some(Conversation::Active { owned: false })) => refused(FOREIGN),
                (Ok(_), Some(Conversation::Unknown)) => refused(NOT_ACTIVE),
                (Ok(_), None) => (Verdict::Indeterminate, None),
            }
        }
        Role::Admin | Role::User
            if matches!(
                req.action.0.as_str(),
                "board.post" | "board.read" | "board.manage"
            ) =>
        {
            match granted(lp, role.key(), &req.action.0) {
                Ok(source) => grant_permit(role.key(), source),
                Err(decision) => decision,
            }
        }
        Role::Admin | Role::User if req.action.0 == "session.task" => {
            decide_task(lp, req, role.key(), uid, principal.uid)
        }
        Role::Admin | Role::User if req.action.0 == "tool.invoke" => {
            match tool_ceiling(lp, req, uid) {
                Ok(call) => decide_tool(lp, &call, role.key(), uid),
                Err(refused) => refused,
            }
        }
        Role::Admin | Role::User if req.action.0 == "net.connect" => {
            decide_net(lp, req, role.key())
        }
        Role::Admin | Role::User if req.action.0 == "launch.report" => {
            match granted(lp, role.key(), "tool.invoke") {
                Ok(source) => grant_permit(role.key(), source),
                Err(decision) => decision,
            }
        }
        Role::Admin | Role::User if matches!(req.action.0.as_str(), "web.fetch" | "web.search") => {
            decide_web(lp, role.key(), &req.action.0, req)
        }
        Role::Guest if req.action.0 == "tool.invoke" => match tool_ceiling(lp, req, uid) {
            Ok(call) => tool_denies(lp, &call, role.key(), uid).unwrap_or_else(|| {
                (
                    Verdict::NotApplicable {
                        note: Some(no_rule_note(role.key(), "tool.invoke")),
                    },
                    None,
                )
            }),
            Err(refused) => refused,
        },
        Role::Guest | Role::User => match class {
            Some(Class::Liveness) => (permit_with_audit(), None),
            // Case-2 testimony: ROLE-REACH OUTRANKS BUILD-STATE (#181 D4).
            // A non-admin's trail reads its own operational fact -- its reach
            // -- never the roadmap, which is admin-visible only; the wire is
            // the same generic Unauthorized either way.
            _ => (
                Verdict::NotApplicable {
                    note: Some(no_rule_note(role.key(), &req.action.0)),
                },
                None,
            ),
        },
        Role::Admin => match class {
            Some(Class::Liveness) => (permit_with_audit(), None),
            Some(Class::Admin) if req.action.0 == "admin.whoami" => (permit_with_audit(), None),
            // The three disclosure terms are decided per-ACTION by the operator's
            // `roles:` grants (#162), never by the class. The guard keys on the
            // CONSTANT, not on membership in the grant map: keying on the map
            // would make a term the operator explicitly DENIED fall through to
            // the NotApplicable arm below, and an explicit deny would silently
            // become an absence. Nothing falls through -- all three answers are
            // produced inside this arm.
            //
            // `"admin"` is a literal because the arm sits inside `Role::Admin`,
            // so the role is statically known here. A Phase-2 `Role::User` arm
            // must pass its own key; it cannot inherit admin's grants by
            // omitting the argument.
            Some(Class::Admin) if GRANTABLE_ACTIONS.contains(&req.action.0.as_str()) => {
                match lp.action_grants.evaluate3_action("admin", &req.action.0) {
                    maknae_config::Match3::AllowMatch { source } => (
                        permit_with_audit(),
                        Some(Cited::Grant {
                            role: "admin",
                            term: source,
                            effect: Effect::Allow,
                        }),
                    ),
                    // Names the term, matching what `decide_fs` does for a path
                    // entry: an audit record that says WHICH entry decided.
                    maknae_config::Match3::DenyMatch { source } => (
                        Verdict::Deny {
                            reason: format!("denied by role grant {source}"),
                        },
                        Some(Cited::Grant {
                            role: "admin",
                            term: source,
                            effect: Effect::Deny,
                        }),
                    ),
                    // No grant is an ABSENCE, not a refusal: deny-by-default
                    // happens once, at `finalize`, with "no grant" kept
                    // distinguishable from an explicit deny.
                    // Case-2 testimony: a grant COULD exist and none is
                    // written -- a policy question, named by term.
                    maknae_config::Match3::NoMatch => (
                        Verdict::NotApplicable {
                            note: Some(no_rule_note("admin", &req.action.0)),
                        },
                        None,
                    ),
                }
            }
            // Case-3 testimony: an enumerated admin term outside the grantable
            // set is unbuilt -- a roadmap question, and the admin trail may say
            // so (the wire still may not).
            Some(Class::Admin) | Some(Class::Fs) => (
                Verdict::NotApplicable {
                    note: Some(format!(
                        "term enumerated, not implemented: {}",
                        req.action.0
                    )),
                },
                None,
            ),
            // Case-3 testimony for whole unbuilt classes. `None` (a term the
            // class map cannot place) shares the arm and the note; for that
            // sub-case the "enumerated" wording is inexact -- and the sub-case
            // is production-unreachable (`class_of` is total over the closed
            // set every decoded Verb maps into). The unknown-vocabulary Deny
            // (ADR-0008 D5) is a COMPOSITION-layer control with no carrier
            // until a second operand exists (spec D5: pinned, deferred, owner
            // named); it, not this note, owns the unreachable case.
            Some(Class::Session)
            | Some(Class::Terminal)
            | Some(Class::Mcp)
            | Some(Class::Kernel)
            | Some(Class::Tool)
            | Some(Class::Board)
            | Some(Class::Net)
            | Some(Class::Web)
            | Some(Class::Launch)
            | None => (
                Verdict::NotApplicable {
                    note: Some(format!(
                        "term enumerated, not implemented: {}",
                        req.action.0
                    )),
                },
                None,
            ),
        },
    };
    Decided {
        verdict,
        role: Some(role.key()),
        cited,
    }
}

fn plane_refusal(req: &SecRequest) -> Option<String> {
    let control = req.action.0 == maknae_security::ACTION_AGENT_CONTROL;
    match req.subject.0.get(maknae_security::SUBJECT_PLANE) {
        None if control => Some("agent.control: only on the control plane".into()),
        None => None,
        Some(AttrValue::Str(p)) if p == maknae_security::PLANE_CONTROL => {
            (!control).then(|| "plane control: only agent.control".into())
        }
        Some(_) => Some("plane: no known plane".into()),
    }
}

fn control_arm(agents: &AgentUids, uid: u32, role: Role, req: &SecRequest) -> Option<Verdict> {
    if req.action.0 != maknae_security::ACTION_AGENT_CONTROL {
        return None;
    }
    let deny = |reason: String| Some(Verdict::Deny { reason });
    let Some(id) = agents.get(uid) else {
        return deny("agent.control: an enrolled agent's, on the agent channel".into());
    };
    match role {
        Role::Admin => return deny(format!("agent {id}: an agent never holds admin")),
        Role::Adversary => return deny(CONTAINED.into()),
        Role::User | Role::Guest => {}
    }
    match req.context.0.get(maknae_security::CONTEXT_CONTROL_OP) {
        Some(AttrValue::Str(op))
            if op == maknae_security::CONTROL_OP_NOTICE_POLL
                || op == maknae_security::CONTROL_OP_STATE_POLL =>
        {
            Some(permit_with_audit())
        }
        Some(AttrValue::Str(_)) => deny("agent.control: unknown operation".into()),
        Some(_) | None => Some(Verdict::Indeterminate),
    }
}

fn channel_refusal(agents: &AgentUids, uid: u32, req: &SecRequest) -> Option<String> {
    let enrolled = agents.get(uid);
    let off_channel = || enrolled.map(|id| format!("agent {id}: not on the agent channel"));
    match req.subject.0.get(maknae_security::SUBJECT_CHANNEL) {
        None => off_channel(),
        Some(AttrValue::Str(c)) if c == maknae_security::CHANNEL_CLIENT => off_channel(),
        Some(AttrValue::Str(c)) if c == maknae_security::CHANNEL_AGENT => {
            let named = match req.subject.0.get(maknae_security::SUBJECT_AGENT) {
                Some(AttrValue::Str(a)) => Some(a.as_str()),
                _ => None,
            };
            match (enrolled, named) {
                (Some(id), Some(n)) if id == n => None,
                (_, n) => Some(format!(
                    "agent channel: uid {uid} is not enrolled agent {}",
                    n.unwrap_or("(none)")
                )),
            }
        }
        Some(_) => Some(format!("channel: uid {uid} arrived on no known channel")),
    }
}

/// `claim` and `report` come with holding a task, whatever the agent's own action
/// limits say of `session.task`: an enrolled agent on the agent channel may claim, and may
/// report on the working task its request cites. Nobody else may do either.
fn holding_arm(agents: &AgentUids, uid: u32, role: Role, req: &SecRequest) -> Option<Verdict> {
    if req.action.0 != "session.task" {
        return None;
    }
    let op = match task_op(req)? {
        TaskOp::Claim => "claim",
        TaskOp::Report => "report",
        TaskOp::Submit
        | TaskOp::Add
        | TaskOp::Status
        | TaskOp::List
        | TaskOp::Stop
        | TaskOp::Drop
        | TaskOp::Collect => return None,
    };
    let deny = |reason: String| Some(Verdict::Deny { reason });
    let on_agent_channel = matches!(
        req.subject.0.get(maknae_security::SUBJECT_CHANNEL),
        Some(AttrValue::Str(c)) if c == maknae_security::CHANNEL_AGENT
    );
    let Some(id) = agents.get(uid).filter(|_| on_agent_channel) else {
        return deny(format!(
            "session.task: {op} is an enrolled agent's, on the agent channel"
        ));
    };
    match role {
        Role::Admin => return deny(format!("agent {id}: an agent never holds admin")),
        Role::Adversary => return deny(CONTAINED.into()),
        Role::User | Role::Guest => {}
    }
    if op == "claim" {
        return Some(permit_with_audit());
    }
    match req.resource.0.get(maknae_security::RESOURCE_TASK_HELD) {
        Some(AttrValue::Bool(true)) => Some(permit_with_audit()),
        Some(AttrValue::Bool(false)) => deny(format!(
            "agent {id}: report cites no working task of its own"
        )),
        Some(_) | None => Some(Verdict::Indeterminate),
    }
}

fn agent_arm(agents: &AgentUids, uid: u32, role: Role, req: &SecRequest) -> Option<Verdict> {
    let id = agents.get(uid)?;
    let action = req.action.0.as_str();
    let deny = |reason: String| Some(Verdict::Deny { reason });
    match role {
        Role::Admin => return deny(format!("agent {id}: an agent never holds admin")),
        Role::Adversary => return deny(CONTAINED.into()),
        Role::User | Role::Guest => {}
    }
    match class_of(action) {
        Some(Class::Admin) if action == "admin.whoami" => None,
        Some(Class::Admin) => deny(format!(
            "agent {id}: {action} is never permitted to an agent"
        )),
        Some(Class::Board) if action == "board.manage" => deny(format!(
            "agent {id}: {action} is never permitted to an agent"
        )),
        Some(
            Class::Liveness
            | Class::Session
            | Class::Fs
            | Class::Terminal
            | Class::Mcp
            | Class::Kernel
            | Class::Tool
            | Class::Board
            | Class::Net
            | Class::Web
            | Class::Launch,
        )
        | None => None,
    }
}

/// The operator's `actions:` limit, except on a file request the entry's built-in right decides.
fn action_limit(
    lp: &LoadedPolicy,
    entry: Option<&SubjectEntry>,
    req: &SecRequest,
) -> Option<Verdict> {
    let entry = entry?;
    let action = req.action.0.as_str();
    let action = if DECIDED_AS_READ.contains(&action) {
        "fs.read"
    } else {
        action
    };
    let set = entry.actions.as_ref()?;
    match class_of(action) {
        Some(Class::Liveness | Class::Kernel | Class::Launch) | None => return None,
        Some(Class::Admin) if action == "admin.whoami" => return None,
        Some(Class::Fs) if right_decides(lp, entry, req) => return None,
        Some(
            Class::Admin
            | Class::Session
            | Class::Fs
            | Class::Terminal
            | Class::Mcp
            | Class::Tool
            | Class::Board
            | Class::Net
            | Class::Web,
        ) => {}
    }
    let (name, section) = (&entry.name, entry.section());
    if let Some(source) = set.deny.get(action) {
        return Some(Verdict::Deny {
            reason: format!("subject {name}: {action} denied by {section}.actions entry {source}"),
        });
    }
    if set.allow.contains_key(action) {
        None
    } else {
        Some(Verdict::Deny {
            reason: format!("subject {name}: {action} is not in {section}.actions allow"),
        })
    }
}

fn kernel_decided(req: &SecRequest) -> Verdict {
    let kernel = matches!(
        req.subject.0.get(maknae_security::SUBJECT_INITIATOR),
        Some(AttrValue::Str(s)) if s == maknae_security::INITIATOR_KERNEL
    );
    match (req.action.0.as_str(), kernel) {
        ("kernel.contain", true) => permit_with_audit(),
        (a, false) => Verdict::NotApplicable {
            note: Some(format!(
                "kernel action requested by a subject that is not the kernel: {a}"
            )),
        },
        (a, true) => Verdict::NotApplicable {
            note: Some(format!("term enumerated, not implemented: {a}")),
        },
    }
}

/// Universal filesystem capability grammar (#158). `role_key` supplies audit
/// testimony only; it does not select a different path permission set.
#[derive(Clone, Copy)]
enum FsScope {
    Read,
    ReadSubtree,
    Write,
    WriteSubtree,
    MountRead,
    MountWrite,
}

impl FsScope {
    fn mount_side(self) -> Option<maknae_config::MountSide> {
        match self {
            FsScope::MountRead => Some(maknae_config::MountSide::Read),
            FsScope::MountWrite => Some(maknae_config::MountSide::Write),
            FsScope::Read | FsScope::ReadSubtree | FsScope::Write | FsScope::WriteSubtree => None,
        }
    }
}

fn attempt_scope(req: &SecRequest) -> Result<FsScope, Verdict> {
    use maknae_security::{
        FsOperation, CONTEXT_DAC_LANE, CONTEXT_FS_OPERATION, RESOURCE_OS_ACCESSIBLE,
    };
    let refuse = |reason: &str| Verdict::Deny {
        reason: reason.into(),
    };
    if req.context.0.str(CONTEXT_DAC_LANE) != Some("local") {
        return Err(refuse("filesystem attempt requires a local subject"));
    }
    let operation = req
        .context
        .0
        .str(CONTEXT_FS_OPERATION)
        .and_then(FsOperation::parse)
        .ok_or_else(|| refuse("filesystem attempt preparation absent or invalid"))?;
    let scope = match (req.action.0.as_str(), operation) {
        ("fs.read" | "fs.stat" | "fs.list", FsOperation::Read) => FsScope::Read,
        ("fs.write", FsOperation::WriteExisting | FsOperation::WriteCreate)
        | ("fs.delete", FsOperation::DeleteEntry)
        | ("fs.mkdir", FsOperation::Mkdir) => FsScope::Write,
        ("fs.delete", FsOperation::DeleteTree) => FsScope::WriteSubtree,
        ("fs.read", FsOperation::DeleteTree) => FsScope::ReadSubtree,
        ("fs.read", FsOperation::Mount) => FsScope::MountRead,
        ("fs.write", FsOperation::Mount) => FsScope::MountWrite,
        _ => {
            return Err(refuse(
                "filesystem attempt preparation does not match action",
            ))
        }
    };
    if req.resource.0.get(RESOURCE_OS_ACCESSIBLE).is_some() {
        return Err(refuse("filesystem attempt cannot carry an OS preapproval"));
    }
    Ok(scope)
}

/// The request's canonical path and the home `~` binds to; a missing or wrong-typed
/// attribute is failed-to-evaluate, a non-canonical path a refusal (spec §4.4).
fn fs_target(req: &SecRequest) -> Result<(&std::path::Path, Option<&std::path::Path>), Decision> {
    let path = match req.resource.0.get(RESOURCE_PATH) {
        Some(AttrValue::Str(s)) => s.as_str(),
        _ => return Err((Verdict::Indeterminate, None)),
    };
    if let Some(offense) = canonical_violation(path) {
        return Err((
            Verdict::Deny {
                reason: format!("non-canonical resource path ({offense})"),
            },
            None,
        ));
    }
    let home = match req.subject.0.get(maknae_security::SUBJECT_HOME) {
        None => None,
        Some(AttrValue::Str(h)) => Some(std::path::Path::new(h.as_str())),
        Some(_) => return Err((Verdict::Indeterminate, None)),
    };
    Ok((std::path::Path::new(path), home))
}

fn evaluate_floored(
    lp: &LoadedPolicy,
    set: Option<&maknae_config::SubjectPermissions>,
    scope: FsScope,
    path: &std::path::Path,
    home: Option<&std::path::Path>,
) -> Result<maknae_config::Match3, maknae_config::HomeUnbound> {
    match scope {
        FsScope::Read => {
            lp.policy
                .evaluate3_floored(set, &maknae_config::Request::Read(path), home, lp.fold)
        }
        FsScope::Write => {
            lp.policy
                .evaluate3_floored(set, &maknae_config::Request::Write(path), home, lp.fold)
        }
        FsScope::ReadSubtree => lp
            .policy
            .evaluate_read_subtree_floored(set, path, home, lp.fold),
        FsScope::WriteSubtree => lp
            .policy
            .evaluate_write_subtree_floored(set, path, home, lp.fold),
        FsScope::MountRead => lp.policy.evaluate_mount_floored(
            set,
            maknae_config::MountSide::Read,
            path,
            home,
            lp.fold,
        ),
        FsScope::MountWrite => lp.policy.evaluate_mount_floored(
            set,
            maknae_config::MountSide::Write,
            path,
            home,
            lp.fold,
        ),
    }
}

fn evaluate_agent(
    lp: &LoadedPolicy,
    right: &maknae_config::SubjectPermissions,
    set: Option<&maknae_config::SubjectPermissions>,
    scope: FsScope,
    path: &std::path::Path,
    home: Option<&std::path::Path>,
) -> Result<AgentMatch, maknae_config::HomeUnbound> {
    match scope {
        FsScope::Read => lp.policy.evaluate3_agent(
            right,
            set,
            &maknae_config::Request::Read(path),
            home,
            lp.fold,
        ),
        FsScope::Write => lp.policy.evaluate3_agent(
            right,
            set,
            &maknae_config::Request::Write(path),
            home,
            lp.fold,
        ),
        FsScope::ReadSubtree => lp
            .policy
            .evaluate_read_subtree_agent(right, set, path, home, lp.fold),
        FsScope::WriteSubtree => lp
            .policy
            .evaluate_write_subtree_agent(right, set, path, home, lp.fold),
        FsScope::MountRead => lp.policy.evaluate_mount_agent(
            right,
            set,
            maknae_config::MountSide::Read,
            path,
            home,
            lp.fold,
        ),
        FsScope::MountWrite => lp.policy.evaluate_mount_agent(
            right,
            set,
            maknae_config::MountSide::Write,
            path,
            home,
            lp.fold,
        ),
    }
}

fn right_decides(lp: &LoadedPolicy, entry: &SubjectEntry, req: &SecRequest) -> bool {
    let Some((_, right)) = entry.agent_right() else {
        return false;
    };
    let (Ok(scope), Ok((path, home))) = (attempt_scope(req), fs_target(req)) else {
        return false;
    };
    matches!(
        evaluate_agent(lp, right, entry.permissions.as_ref(), scope, path, home),
        Ok(AgentMatch::Right { .. })
    )
}

fn decide_fs(
    lp: &LoadedPolicy,
    req: &SecRequest,
    role_key: &str,
    scope: FsScope,
    entry: Option<&SubjectEntry>,
    uid: u32,
) -> Decision {
    match conversation(req, uid) {
        Some(Conversation::Absent | Conversation::Active { owned: true }) => {}
        Some(Conversation::Unknown) => return refused(NOT_ACTIVE),
        Some(Conversation::Active { owned: false }) => return refused(FOREIGN),
        None => return (Verdict::Indeterminate, None),
    }
    let (path, home) = match fs_target(req) {
        Ok(target) => target,
        Err(decision) => return decision,
    };
    let decided = decide_grants(
        lp,
        entry,
        None,
        |right, set| evaluate_agent(lp, right, set, scope, path, home),
        |set, _| evaluate_floored(lp, set, scope, path, home),
        // Case-5 testimony (#181): role and term ONLY -- never the path (the
        // D9 hazard). "No capability entry" is accurate where "no rule" would
        // be false: a rule for fs.read exists; no ENTRY matched this request.
        format!("role {role_key}: no capability entry for {}", req.action.0),
    );
    let Some(side) = scope.mount_side() else {
        return decided;
    };
    let (Verdict::Permit { mut obligations }, cited) = decided else {
        return decided;
    };
    let right = entry.and_then(SubjectEntry::agent_right).map(|(_, r)| r);
    let set = entry.and_then(|e| e.permissions.as_ref());
    match lp.policy.mount_masks(right, set, side, path, home, lp.fold) {
        Ok(masks) => {
            obligations.push(mask_obligation(masks));
            (Verdict::Permit { obligations }, cited)
        }
        Err(_) => (Verdict::Indeterminate, None),
    }
}

fn mask_obligation(patterns: Vec<String>) -> Obligation {
    let mut params = Attributes::new();
    params.insert(
        maknae_security::workspace_mask::PATTERNS,
        AttrValue::List(patterns),
    );
    Obligation {
        id: maknae_security::workspace_mask::ID.into(),
        params,
    }
}

/// A person's role and its `roles.<role>.permissions`, which join the floored lists; an
/// agent, by its entry or by `lp.agents`, inherits none.
pub(crate) fn role_stage<'a>(
    lp: &'a LoadedPolicy,
    uid: u32,
    entry: Option<&SubjectEntry>,
    role_key: &'static str,
) -> Option<(&'static str, &'a maknae_config::ToolPermissions)> {
    if lp.agents.get(uid).is_some() {
        return None;
    }
    match entry.map(|e| &e.origin) {
        Some(SubjectOrigin::Agent(_)) => None,
        Some(SubjectOrigin::Authz) | None => {
            Some((role_key, lp.policy.role_permissions(role_key)?))
        }
    }
}

/// Which written list a matched entry came from, in the order the lists are consulted.
enum Origin<'e> {
    Site,
    Subject(&'e SubjectEntry),
    Role(&'static str),
}

/// The first list, in consult order, that holds `source`; the lists' sources are
/// index-aligned with their patterns, so one always does.
fn origin_of<'e, const N: usize>(
    source: &str,
    lists: [Option<(&[String], Origin<'e>)>; N],
) -> Origin<'e> {
    lists
        .into_iter()
        .flatten()
        .find(|(sources, _)| sources.iter().any(|s| s == source))
        .map_or(Origin::Site, |(_, origin)| origin)
}

/// Deny-first over the site, the subject's or agent's own lists and the role's `Tool(...)`
/// grants, citing the entry that decided; `absent` is the note when no entry matches.
fn decide_grants<'p>(
    lp: &LoadedPolicy,
    entry: Option<&SubjectEntry>,
    role_permissions: Option<(&'static str, &'p maknae_config::ToolPermissions)>,
    agent: impl FnOnce(
        &maknae_config::SubjectPermissions,
        Option<&maknae_config::SubjectPermissions>,
    ) -> Result<AgentMatch, maknae_config::HomeUnbound>,
    floored: impl FnOnce(
        Option<&maknae_config::SubjectPermissions>,
        Option<&'p maknae_config::ToolPermissions>,
    ) -> Result<maknae_config::Match3, maknae_config::HomeUnbound>,
    absent: String,
) -> Decision {
    let subject = entry.and_then(|e| e.permissions.as_ref().map(|p| (e, p)));
    let set = subject.map(|(_, p)| p);
    let matched = match entry.and_then(SubjectEntry::agent_right) {
        Some((id, right)) => match agent(right, set) {
            Ok(AgentMatch::Right { source }) => {
                return (
                    permit_with_audit(),
                    Some(Cited::AgentRight {
                        agent: id.to_string(),
                        source,
                    }),
                )
            }
            Ok(AgentMatch::Floored(m)) => Ok(m),
            Err(unbound) => Err(unbound),
        },
        None => floored(set, role_permissions.map(|(_, p)| p)),
    };
    let Ok(matched) = matched else {
        return (Verdict::Indeterminate, None);
    };
    match matched {
        maknae_config::Match3::DenyMatch { source } => {
            let origin = origin_of(
                &source,
                [
                    Some((lp.policy.deny_sources(), Origin::Site)),
                    subject.map(|(e, p)| (p.deny_sources(), Origin::Subject(e))),
                    role_permissions.map(|(r, p)| (p.deny_sources(), Origin::Role(r))),
                ],
            );
            let (reason, cited) = match origin {
                // Audit-only provenance (spec §4.4): this reason reaches the
                // audit record; #77's wiring must never copy it onto the wire.
                Origin::Site => (
                    format!("denied by policy entry {source}"),
                    Cited::Path {
                        effect: Effect::Deny,
                        source,
                    },
                ),
                Origin::Subject(e) => (
                    format!("denied by {}.permissions entry {source}", e.section()),
                    e.cited_path(Effect::Deny, source),
                ),
                Origin::Role(role) => (
                    format!("denied by roles.{role}.permissions entry {source}"),
                    Cited::RolePath {
                        role,
                        effect: Effect::Deny,
                        source,
                    },
                ),
            };
            (Verdict::Deny { reason }, Some(cited))
        }
        maknae_config::Match3::AllowMatch { source } => {
            let in_force = match subject {
                Some((e, p)) => (p.allow_sources(), Origin::Subject(e)),
                None => (lp.policy.allow_sources(), Origin::Site),
            };
            let origin = origin_of(
                &source,
                [
                    Some(in_force),
                    role_permissions.map(|(r, p)| (p.allow_sources(), Origin::Role(r))),
                ],
            );
            let cited = match origin {
                Origin::Site => Cited::Path {
                    effect: Effect::Allow,
                    source,
                },
                Origin::Subject(e) => e.cited_path(Effect::Allow, source),
                Origin::Role(role) => Cited::RolePath {
                    role,
                    effect: Effect::Allow,
                    source,
                },
            };
            (permit_with_audit(), Some(cited))
        }
        maknae_config::Match3::NoMatch => (Verdict::NotApplicable { note: Some(absent) }, None),
    }
}

/// `tool.invoke` (#674): the `tools.yaml` ceiling's refusal, decided for every role but
/// `adversary` before any other arm.
fn tool_ceiling_refusal(lp: &LoadedPolicy, req: &SecRequest, uid: u32) -> Option<Decision> {
    if req.action.0 != "tool.invoke" {
        return None;
    }
    tool_ceiling(lp, req, uid).err()
}

#[derive(Clone, Copy)]
enum Mode {
    Shape,
    Open,
    Positional,
}

impl Mode {
    fn parse(text: &str) -> Option<Self> {
        match text {
            maknae_security::TOOL_MODE_SHAPE => Some(Mode::Shape),
            maknae_security::TOOL_MODE_OPEN => Some(Mode::Open),
            maknae_security::TOOL_MODE_POSITIONAL => Some(Mode::Positional),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Mode::Shape => maknae_security::TOOL_MODE_SHAPE,
            Mode::Open => maknae_security::TOOL_MODE_OPEN,
            Mode::Positional => maknae_security::TOOL_MODE_POSITIONAL,
        }
    }
}

fn tool_ceiling(
    lp: &LoadedPolicy,
    req: &SecRequest,
    uid: u32,
) -> Result<maknae_config::ToolCall, Decision> {
    use maknae_security::{
        RESOURCE_BINDING_KINDS, RESOURCE_TOOL_ARGV, RESOURCE_TOOL_ENTRY, RESOURCE_TOOL_MODE,
        RESOURCE_TOOL_PROGRAM, RESOURCE_TOOL_SHAPE, SUBJECT_TASK,
    };
    let undecidable = || Err((Verdict::Indeterminate, None));
    let deny = |reason: &str| Err(refused(reason));
    let attrs = &req.resource.0;
    let (Some(name), Some(program), Some(argv), Some(mode)) = (
        attrs.str(RESOURCE_TOOL_ENTRY),
        attrs.str(RESOURCE_TOOL_PROGRAM),
        attrs.list(RESOURCE_TOOL_ARGV),
        attrs.str(RESOURCE_TOOL_MODE).and_then(Mode::parse),
    ) else {
        return undecidable();
    };
    let stray_shape = match mode {
        Mode::Shape => false,
        Mode::Open | Mode::Positional => attrs.get(RESOURCE_TOOL_SHAPE).is_some(),
    };
    if stray_shape {
        return undecidable();
    }
    let none = std::collections::BTreeSet::new();
    let kinds = match (
        attrs.get(RESOURCE_BINDING_KINDS),
        attrs.set_of(RESOURCE_BINDING_KINDS),
    ) {
        (None, _) => &none,
        (Some(_), Some(kinds)) => kinds,
        (Some(_), None) => return undecidable(),
    };
    let Ok(bound) = maknae_security::decode_git_bound(attrs) else {
        return undecidable();
    };
    if kinds.contains("git") == bound.is_empty() {
        return undecidable();
    }
    let bound: Vec<maknae_config::Bound> = bound
        .iter()
        .map(|fields| {
            let mut b = maknae_config::Bound::empty();
            for (k, v) in fields {
                b.insert(k, v);
            }
            b
        })
        .collect();
    let task = match (
        req.subject.0.get(SUBJECT_TASK),
        req.subject.0.str(SUBJECT_TASK),
    ) {
        (None, _) => false,
        (Some(_), Some(_)) => true,
        (Some(_), None) => return undecidable(),
    };
    match conversation(req, uid) {
        Some(Conversation::Absent | Conversation::Active { owned: true }) => {}
        Some(Conversation::Unknown) => return deny(NOT_ACTIVE),
        Some(Conversation::Active { owned: false }) => return deny(FOREIGN),
        None => return undecidable(),
    }
    if lp.tools.is_empty() {
        return deny("tool: no tools configured");
    }
    let Some(entry) = lp.tools.entry(name) else {
        return deny("tool: unknown or disabled entry");
    };
    let Some(command) = entry.commands.get(program) else {
        return deny(&format!("tool: program not in entry {name}"));
    };
    use maknae_config::CommandForm;
    let mut shape = None;
    match (mode, &command.form) {
        (Mode::Positional, CommandForm::Positional(patterns)) => {
            if !patterns.iter().any(|p| p.matches_any(argv, &bound)) {
                return deny(&format!(
                    "tool: arguments outside entry {name}'s subcommands"
                ));
            }
        }
        (Mode::Shape, CommandForm::Grammar { shapes, .. }) => {
            let Some(requested) = attrs.str(RESOURCE_TOOL_SHAPE) else {
                return undecidable();
            };
            let Some(template) = shapes.get(requested) else {
                return deny(&format!(
                    "tool: the shape is not enabled for {name}/{program}"
                ));
            };
            let empty = maknae_config::Bound::empty();
            let selected = match bound.as_slice() {
                [] => &empty,
                [one] => one,
                [_, _, ..] => return deny("tool: a shape call carries more than one binding"),
            };
            if !template.matches_argv(argv, selected) {
                return deny(&format!(
                    "tool: arguments are not shape {requested}'s template"
                ));
            }
            shape = Some(requested.to_string());
        }
        (Mode::Open, CommandForm::Open) => {
            if maknae_config::check_open_argv(argv).is_err() {
                return deny(&format!(
                    "tool: open arguments refused for {name}/{program}"
                ));
            }
        }
        (Mode::Positional | Mode::Open, CommandForm::Grammar { .. })
        | (Mode::Shape | Mode::Open, CommandForm::Positional(_))
        | (Mode::Shape | Mode::Positional, CommandForm::Open) => {
            return deny(&format!(
                "tool: {name}/{program} is not a {} command",
                mode.as_str()
            ))
        }
    }
    if let Some(n) = maknae_config::first_denied(&command.deny_args, argv) {
        return deny(&format!("tool: denied argument {n} for {name}/{program}"));
    }
    if let Some(kind) = maknae_config::missing_binding(&entry.binds, kinds) {
        return deny(&format!("tool: missing binding {kind} for {name}"));
    }
    if let (true, Some(class)) = (task, entry.credential.as_deref()) {
        match lp.tools.class(class).map(|c| c.kind.has_reach_check()) {
            Some(true) => {}
            Some(false) => {
                return deny(&format!(
                    "tool: credential class {class} has no reach check (task)"
                ))
            }
            None => return undecidable(),
        }
    }
    Ok(maknae_config::ToolCall {
        entry: name.to_string(),
        program: program.to_string(),
        argv: argv.to_vec(),
        bound,
        shape,
    })
}

/// `tool.invoke` past the ceiling: a role-level deny, then the `Tool(...)` entries, whose
/// deny is decided even for a role that holds no `tool.invoke` grant.
fn decide_tool(
    lp: &LoadedPolicy,
    call: &maknae_config::ToolCall,
    role_key: &'static str,
    uid: u32,
) -> Decision {
    match granted(lp, role_key, "tool.invoke") {
        Ok(_) => tool_entries(lp, call, role_key, uid),
        Err(absent @ (Verdict::NotApplicable { .. }, _)) => {
            tool_denies(lp, call, role_key, uid).unwrap_or(absent)
        }
        Err(denied) => denied,
    }
}

const NET_GRANT_ACTIONS: [&str; 3] = ["tool.invoke", "web.fetch", "web.search"];

/// `net.connect` rides the role's grant of the action the proxy grant was minted for; the kernel
/// stamps that action, the grant's sites and how the connecting uid compared with the grant's.
fn decide_net(lp: &LoadedPolicy, req: &SecRequest, role_key: &'static str) -> Decision {
    let Some(action) = req
        .resource
        .0
        .str(maknae_security::RESOURCE_NET_GRANT_ACTION)
        .filter(|a| NET_GRANT_ACTIONS.contains(a))
    else {
        return (Verdict::Indeterminate, None);
    };
    let source = match granted(lp, role_key, action) {
        Ok(source) => source,
        Err(decision) => return decision,
    };
    match net_refusal(&req.resource.0) {
        Some(Ok(None)) => grant_permit(role_key, source),
        Some(Ok(Some(reason))) => (Verdict::Deny { reason }, None),
        Some(Err(())) | None => (Verdict::Indeterminate, None),
    }
}

fn host_port(target: &str) -> Option<(&str, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((host, port.parse().ok()?))
}

fn sites_in(bag: &Attributes, key: &str) -> Option<Vec<maknae_config::Site>> {
    bag.set_of(key)?
        .iter()
        .map(|text| maknae_config::Site::parse(text).ok())
        .collect()
}

fn net_refusal(bag: &Attributes) -> Option<Result<Option<String>, ()>> {
    use maknae_security::{NET_PEER_MATCH, NET_PEER_MISMATCH, NET_PEER_UNKNOWN};
    let target = bag.str(maknae_security::RESOURCE_NET_TARGET)?;
    let (host, port) = host_port(target)?;
    let sites = sites_in(bag, maknae_security::RESOURCE_NET_SITES)?;
    let peer = bag.str(maknae_security::RESOURCE_NET_PEER)?;
    let peer_ok = match peer {
        NET_PEER_MATCH => true,
        NET_PEER_UNKNOWN => !cfg!(target_os = "linux"),
        NET_PEER_MISMATCH => false,
        _ => return Some(Err(())),
    };
    Some(Ok(if !peer_ok {
        Some(format!(
            "net.connect: the connecting uid is not the grant's ({peer})"
        ))
    } else if sites.iter().any(|s| s.allows(host, port)) {
        None
    } else {
        Some(format!(
            "net.connect: {target} is not one of the grant's sites"
        ))
    }))
}

fn decide_web(
    lp: &LoadedPolicy,
    role_key: &'static str,
    action: &str,
    req: &SecRequest,
) -> Decision {
    let source = match granted(lp, role_key, action) {
        Ok(source) => source,
        Err(decision) => return decision,
    };
    let bag = &req.resource.0;
    let Some(target) = bag.str(maknae_security::RESOURCE_WEB_TARGET) else {
        return (Verdict::Indeterminate, None);
    };
    let (Some((host, port)), Some(sites)) = (
        host_port(target),
        sites_in(bag, maknae_security::RESOURCE_WEB_SITES),
    ) else {
        return (Verdict::Indeterminate, None);
    };
    if sites.iter().any(|s| s.allows(host, port)) {
        grant_permit(role_key, source)
    } else {
        (
            Verdict::Deny {
                reason: format!("{action}: {target} is not one of the web sites"),
            },
            None,
        )
    }
}

fn tool_entries(
    lp: &LoadedPolicy,
    call: &maknae_config::ToolCall,
    role_key: &'static str,
    uid: u32,
) -> Decision {
    let entry = lp.subjects.get(uid);
    decide_grants(
        lp,
        entry,
        role_stage(lp, uid, entry, role_key),
        |right, set| {
            lp.policy.evaluate3_agent(
                right,
                set,
                &maknae_config::Request::Tool(call),
                None,
                lp.fold,
            )
        },
        |set, role| lp.policy.evaluate_tool_floored(set, role, call, lp.fold),
        format!("role {role_key}: no capability entry for tool.invoke"),
    )
}

fn tool_denies(
    lp: &LoadedPolicy,
    call: &maknae_config::ToolCall,
    role_key: &'static str,
    uid: u32,
) -> Option<Decision> {
    refusal_of(tool_entries(lp, call, role_key, uid))
}

fn refusal_of(decided: Decision) -> Option<Decision> {
    match decided.0 {
        Verdict::Deny { .. } | Verdict::Indeterminate => Some(decided),
        Verdict::Permit { .. } | Verdict::NotApplicable { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::UidMap;
    use crate::tests::oracle::resolve;
    use maknae_security::{Action, Context, Resource, Subject};
    use std::collections::BTreeMap;

    const OPERATOR_UID: u32 = 501;
    const OTHER_UID: u32 = 666;
    const REQUESTER_HOME: &str = "/home/operator";

    fn principal() -> maknae_config::Principal {
        maknae_config::Principal {
            name: "operator".into(),
            uid: OPERATOR_UID,
        }
    }

    fn shipped_policy() -> maknae_config::AuthzPolicy {
        maknae_config::parse_authz("schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny:\n    - \"Read(~/.ssh/**)\"\n")
        .unwrap()
    }

    /// Fixture bindings over host-independent identities only (issue #138
    /// lesson): uids supplied via the map. The reserved `agent` token used to
    /// be the other half of that; #276 struck it, so the map is all of it.
    fn lp_with(bindings: Option<&[(&str, &[&str])]>, uid_map: &[(&str, u32)]) -> LoadedPolicy {
        let b: Option<BTreeMap<String, Vec<String>>> = bindings.map(|pairs| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
                .collect()
        });
        let lookup: UidMap = uid_map.iter().map(|(n, u)| (n.to_string(), *u)).collect();
        LoadedPolicy {
            policy: shipped_policy(),
            roles: Roles::File(resolve(&b, &lookup).unwrap()),
            // Grants are a SEPARATE fixture (`lp_with_grants`). All 16 call
            // sites of `lp_with` -- the golden matrix among them -- must keep
            // seeing an empty grant map, or the pin stops pinning.
            action_grants: ActionGrants::default(),
            destinations: DestinationGrants::default(),
            subjects: SubjectGrants::default(),
            agents: Default::default(),
            taskers: Default::default(),
            boards: Default::default(),
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        }
    }

    fn request(uid: Option<i64>, action: &str, path: Option<&str>) -> SecRequest {
        let mut s = Attributes::new();
        if let Some(u) = uid {
            s.insert(SUBJECT_UID, AttrValue::Int(u));
        }
        s.insert(
            maknae_security::SUBJECT_HOME,
            AttrValue::Str(REQUESTER_HOME.into()),
        );
        let mut r = Attributes::new();
        if let Some(p) = path {
            r.insert(RESOURCE_PATH, AttrValue::Str(p.into()));
        }
        let mut c = Attributes::new();
        c.insert(
            maknae_security::CONTEXT_DAC_LANE,
            AttrValue::Str(maknae_security::Lane::Local.as_str().into()),
        );
        // Grammar vectors decide a prepared local read.
        if action == "fs.read" {
            c.insert(
                maknae_security::CONTEXT_FS_OPERATION,
                AttrValue::Str("read".into()),
            );
        }
        SecRequest {
            subject: Subject(s),
            resource: Resource(r),
            action: Action(action.into()),
            context: Context(c),
        }
    }

    /// The production role and capability decision, with kernel preparation facts.
    #[test]
    fn filesystem_mutation_attempts_share_user_and_admin_policy() {
        for role in ["admin", "user"] {
            let mut lp = lp_with(
                Some(&[(role, &["operator"])]),
                &[("operator", OPERATOR_UID)],
            );
            lp.policy = maknae_config::parse_authz("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/projects/**)\"]\n  deny: [\"Write(~/projects/private/**)\"]\n").unwrap();
            for (action, operation) in [
                ("fs.write", "write-existing"),
                ("fs.write", "write-create"),
                ("fs.delete", "delete-entry"),
                ("fs.delete", "delete-tree"),
                ("fs.mkdir", "mkdir"),
            ] {
                let mut req = read_req(Some("local"), None);
                req.action.0 = action.into();
                req.context
                    .0
                    .insert("fs_operation", AttrValue::Str(operation.into()));
                req.resource.0.insert(
                    RESOURCE_PATH,
                    AttrValue::Str("/home/operator/projects/sentinel-158".into()),
                );
                assert!(
                    matches!(
                        decide_loaded(&lp, &principal(), &req),
                        Verdict::Permit { .. }
                    ),
                    "{role} {operation} must reach its universal Write grant"
                );
                req.resource.0.insert(
                    RESOURCE_PATH,
                    AttrValue::Str("/home/operator/projects/private/sentinel-158".into()),
                );
                let refused = decide_loaded(&lp, &principal(), &req);
                assert!(
                    matches!(refused, Verdict::Deny { ref reason } if reason.contains("Write(~/projects/private/**)")),
                    "wrong refusal: {refused:?}"
                );
                req.resource.0.insert(
                    RESOURCE_PATH,
                    AttrValue::Str("/home/operator/read-only-sentinel-158".into()),
                );
                assert!(
                    matches!(
                        decide_loaded(&lp, &principal(), &req),
                        Verdict::NotApplicable { .. }
                    ),
                    "Read authority must not imply Write"
                );
            }
        }
    }

    #[test]
    fn a_read_twin_of_a_tree_delete_is_decided_over_the_whole_subtree() {
        for role in ["admin", "user"] {
            let mut lp = lp_with(
                Some(&[(role, &["operator"])]),
                &[("operator", OPERATOR_UID)],
            );
            lp.policy = maknae_config::parse_authz("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/projects/**)\"]\n  deny: [\"Read(~/projects/hidden-660/**)\"]\n").unwrap();
            let decide = |op: &str, path: &str| {
                let mut req = read_req(Some("local"), None);
                req.context
                    .0
                    .insert("fs_operation", AttrValue::Str(op.into()));
                req.resource
                    .0
                    .insert(RESOURCE_PATH, AttrValue::Str(path.into()));
                decide_loaded(&lp, &principal(), &req)
            };
            let refused = decide("delete-tree", "/home/operator/projects");
            assert!(
                matches!(refused, Verdict::Deny { ref reason } if reason.contains("Read(~/projects/hidden-660/**)")),
                "{role}: {refused:?}"
            );
            assert!(
                matches!(
                    decide("read", "/home/operator/projects"),
                    Verdict::Permit { .. }
                ),
                "{role}: a point read of the root is not the subtree"
            );
            assert!(
                matches!(
                    decide("delete-tree", "/home/operator/projects/open-660"),
                    Verdict::Permit { .. }
                ),
                "{role}"
            );
            assert!(
                matches!(
                    decide("delete-entry", "/home/operator/projects/open-660"),
                    Verdict::Deny { ref reason } if reason == "filesystem attempt preparation does not match action"
                ),
                "{role}"
            );
        }
    }

    fn mount_req(uid: u32, action: &str, op: &str, path: &str) -> SecRequest {
        let mut req = request(Some(i64::from(uid)), action, Some(path));
        req.context.0.insert(
            maknae_security::CONTEXT_FS_OPERATION,
            AttrValue::Str(op.into()),
        );
        req
    }

    fn masked(patterns: &[&str]) -> Verdict {
        let mut params = Attributes::new();
        params.insert(
            "patterns",
            AttrValue::List(patterns.iter().map(|p| p.to_string()).collect()),
        );
        Verdict::Permit {
            obligations: vec![
                audit_obligation(),
                Obligation {
                    id: "workspace.mask".into(),
                    params,
                },
            ],
        }
    }

    fn lp_mount(site: &str) -> LoadedPolicy {
        let mut lp = lp_with(
            Some(&[("user", &["operator"])]),
            &[("operator", OPERATOR_UID)],
        );
        lp.policy = maknae_config::parse_authz(site).unwrap();
        lp
    }

    #[test]
    fn mount_read_permits_with_mask() {
        let lp = lp_mount("schema_version: 1\npermissions:\n  allow: [\"Read(/w/**)\"]\n  deny: [\"Read(/w/secret/**)\"]\n");
        let req = mount_req(OPERATOR_UID, "fs.read", "mount", "/w");
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            masked(&["/w/secret/**"])
        );
    }

    #[test]
    fn mount_write_is_its_own_side() {
        let lp = lp_mount("schema_version: 1\npermissions:\n  allow: [\"Write(/w/**)\"]\n  deny: [\"Read(/w/secret/**)\"]\n");
        let write = mount_req(OPERATOR_UID, "fs.write", "mount", "/w");
        assert_eq!(decide_loaded(&lp, &principal(), &write), masked(&[]));
        let read = mount_req(OPERATOR_UID, "fs.read", "mount", "/w");
        assert!(matches!(
            decide_loaded(&lp, &principal(), &read),
            Verdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn mount_deny_on_root_denies() {
        let lp = lp_mount(
            "schema_version: 1\npermissions:\n  allow: [\"Read(/w/**)\"]\n  deny: [\"Read(/w)\"]\n",
        );
        let req = mount_req(OPERATOR_UID, "fs.read", "mount", "/w");
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Deny {
                reason: "denied by policy entry Read(/w)".into()
            }
        );
    }

    #[test]
    fn mount_wrong_action_refused() {
        let lp = lp_mount(
            "schema_version: 1\npermissions:\n  allow: [\"Read(/w/**)\", \"Write(/w/**)\"]\n",
        );
        for action in ["fs.delete", "fs.mkdir", "fs.stat", "fs.list"] {
            let req = mount_req(OPERATOR_UID, action, "mount", "/w");
            assert_eq!(
                decide_loaded(&lp, &principal(), &req),
                Verdict::Deny {
                    reason: "filesystem attempt preparation does not match action".into()
                },
                "{action}"
            );
        }
    }

    #[test]
    fn mount_agent_right_permits() {
        let mut lp = lp_agent(
            "user",
            Some("schema_version: 1\npermissions:\n  deny: [\"Read(/**/.own-deny)\"]\n"),
        );
        lp.policy = maknae_config::parse_authz(&AGENT_SITE.replace(
            "deny: [\"Read(~/.ssh/**)\"]",
            "deny: [\"Read(~/.ssh/**)\", \"Read(/**/.env)\"]",
        ))
        .unwrap();
        for (action, patterns) in [("fs.read", &["/**/.env"][..]), ("fs.write", &[][..])] {
            let req = on_channel(
                mount_req(HOBI_UID, action, "mount", "/home/operator/tasks/users/1"),
                Some(maknae_security::CHANNEL_AGENT),
                Some("hobi"),
            );
            let d = decide_loaded_cited(&lp, &principal(), &req);
            assert_eq!(d.verdict, masked(patterns), "{action}");
            assert!(
                matches!(d.cited, Some(Cited::AgentRight { ref agent, .. }) if agent == "hobi"),
                "{action}: {d:?}"
            );
        }
    }

    #[test]
    fn mount_masks_carry_the_subjects_own_denies_when_no_right_decides() {
        let mut lp = lp_agent(
            "user",
            Some("schema_version: 1\npermissions:\n  allow: [\"Read(/w/**)\"]\n  deny: [\"Read(/w/own/**)\"]\n"),
        );
        lp.policy = maknae_config::parse_authz(&AGENT_SITE.replace(
            "deny: [\"Read(~/.ssh/**)\"]",
            "deny: [\"Read(~/.ssh/**)\", \"Read(/**/.env)\"]",
        ))
        .unwrap();
        let req = on_channel(
            mount_req(HOBI_UID, "fs.read", "mount", "/w"),
            Some(maknae_security::CHANNEL_AGENT),
            Some("hobi"),
        );
        let d = decide_loaded_cited(&lp, &principal(), &req);
        assert_eq!(d.verdict, masked(&["/**/.env", "/w/own/**"]));
    }

    #[test]
    fn a_deny_decides_through_the_policys_fold() {
        let mut lp = lp_mount("schema_version: 1\npermissions:\n  allow: [\"Read(/w/**)\"]\n  deny: [\"Read(/w/Secret/**)\"]\n");
        let req = mount_req(OPERATOR_UID, "fs.read", "mount", "/w/secret");
        assert!(matches!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Permit { .. }
        ));
        lp.fold = maknae_config::Fold::Case;
        assert!(matches!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Deny { .. }
        ));
    }

    fn read_at_home(lp: &LoadedPolicy, req: SecRequest, home: &str) -> Verdict {
        let mut req = req;
        req.subject
            .0
            .insert(maknae_security::SUBJECT_HOME, AttrValue::Str(home.into()));
        decide_loaded(lp, &principal(), &req)
    }

    #[test]
    fn a_home_deny_decides_through_the_folded_home() {
        let mut lp = lp_mount("schema_version: 1\npermissions:\n  allow: [\"Read(/**)\"]\n  deny: [\"Read(~/.ssh/**)\"]\n");
        let req = || {
            request(
                Some(i64::from(OPERATOR_UID)),
                "fs.read",
                Some("/users/alex/.SSH/id_rsa"),
            )
        };
        assert!(matches!(
            read_at_home(&lp, req(), "/Users/Alex"),
            Verdict::Permit { .. }
        ));
        lp.fold = maknae_config::Fold::Case;
        assert!(matches!(
            read_at_home(&lp, req(), "/Users/Alex"),
            Verdict::Deny { .. }
        ));
    }

    #[test]
    fn mount_with_an_unbound_home_is_indeterminate() {
        let lp = lp_mount("schema_version: 1\npermissions:\n  allow: [\"Read(/w/**)\"]\n  deny: [\"Read(~/x/**)\"]\n");
        let mut req = mount_req(OPERATOR_UID, "fs.read", "mount", "/w");
        let mut subject = Attributes::new();
        subject.insert(SUBJECT_UID, AttrValue::Int(i64::from(OPERATOR_UID)));
        req.subject = Subject(subject);
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Indeterminate
        );
    }

    #[test]
    fn fs_stat_and_fs_list_are_decided_by_the_read_grant() {
        for action in ["fs.stat", "fs.list"] {
            for role in ["admin", "user"] {
                let lp = lp_with(
                    Some(&[(role, &["operator"])]),
                    &[("operator", OPERATOR_UID)],
                );
                let decide = |path: &str, op: &str| {
                    let mut req = request(Some(i64::from(OPERATOR_UID)), action, Some(path));
                    req.context.0.insert(
                        maknae_security::CONTEXT_FS_OPERATION,
                        AttrValue::Str(op.into()),
                    );
                    decide_loaded(&lp, &principal(), &req)
                };
                assert!(
                    matches!(
                        decide("/home/operator/stat-161", "read"),
                        Verdict::Permit { .. }
                    ),
                    "{role}: Read(~/**) permits {action}"
                );
                assert!(
                    matches!(decide("/home/operator/.ssh/id", "read"), Verdict::Deny { ref reason } if reason.contains("Read(~/.ssh/**)")),
                    "{role}: a Read deny refuses {action}"
                );
                assert_eq!(
                    decide("/srv/stat-161", "read"),
                    Verdict::NotApplicable {
                        note: Some(format!("role {role}: no capability entry for {action}")),
                    }
                );
                assert!(
                    matches!(decide("/home/operator/stat-161", "write-existing"), Verdict::Deny { ref reason } if reason == "filesystem attempt preparation does not match action"),
                    "{role}: {action} is prepared as a read only"
                );
            }
            assert!(!ACTION_VOCABULARY.contains(&action));
            assert!(!GRANTABLE_ACTIONS.contains(&action));
            assert!(DECIDED_AS_READ.contains(&action));
        }
    }

    #[test]
    fn mutation_preparation_cannot_substitute_for_other_os_evidence() {
        let mut lp = lp_with(None, &[]);
        lp.policy = maknae_config::parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\"]\n",
        )
        .unwrap();
        for (action, operation, lane, accessible) in [
            (
                "fs.write",
                "write-existing",
                "local",
                Some(AttrValue::Bool(true)),
            ),
            (
                "fs.write",
                "write-existing",
                "local",
                Some(AttrValue::Bool(false)),
            ),
            (
                "fs.write",
                "write-create",
                "local",
                Some(AttrValue::Bool(true)),
            ),
            ("fs.mkdir", "mkdir", "local", Some(AttrValue::Bool(false))),
            (
                "fs.delete",
                "delete-entry",
                "local",
                Some(AttrValue::Int(1)),
            ),
            (
                "fs.write",
                "write-existing",
                "remote",
                Some(AttrValue::Bool(true)),
            ),
            ("fs.write", "write-create", "remote", None),
            ("fs.delete", "write-create", "local", None),
            ("fs.write", "mkdir", "local", None),
            ("fs.mkdir", "unknown", "local", None),
            ("fs.read", "write-create", "local", None),
        ] {
            let mut req = read_req(Some(lane), accessible);
            req.action.0 = action.into();
            req.context
                .0
                .insert("fs_operation", AttrValue::Str(operation.into()));
            assert!(
                matches!(decide_loaded(&lp, &principal(), &req), Verdict::Deny { .. }),
                "{action} {operation} {lane}"
            );
        }
        let mut req = read_req(Some("local"), Some(AttrValue::Bool(true)));
        req.action.0 = "fs.write".into();
        assert!(
            matches!(decide_loaded(&lp, &principal(), &req), Verdict::Deny { .. }),
            "bare positive OS access is not a prepared write"
        );
        req.context
            .0
            .insert("fs_operation", AttrValue::Str("write-existing".into()));
        req.resource
            .0
            .insert(maknae_security::RESOURCE_OS_ACCESSIBLE, AttrValue::Int(1));
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Deny {
                reason: "filesystem attempt cannot carry an OS preapproval".into()
            }
        );
        let mut plain = read_req(Some("local"), None);
        plain.action.0 = "fs.write".into();
        plain
            .context
            .0
            .insert("fs_operation", AttrValue::Str("write-existing".into()));
        assert!(matches!(
            decide_loaded(&lp, &principal(), &plain),
            Verdict::Permit { .. }
        ));
    }

    #[test]
    fn mutation_capability_checks_reject_noncanonical_paths_before_matching() {
        let mut lp = lp_with(None, &[]);
        lp.policy = maknae_config::parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Write(/**)\"]\n",
        )
        .unwrap();
        for path in [
            "relative",
            "/home//operator/x",
            "/home/operator/../x",
            "/home/operator/x/",
            "/home/operator/\0x",
        ] {
            let mut req = read_req(Some("local"), None);
            req.action.0 = "fs.write".into();
            req.context
                .0
                .insert("fs_operation", AttrValue::Str("write-existing".into()));
            req.resource
                .0
                .insert(RESOURCE_PATH, AttrValue::Str(path.into()));
            assert!(
                matches!(decide_loaded(&lp, &principal(), &req), Verdict::Deny { ref reason } if reason.starts_with("non-canonical resource path")),
                "{path:?}"
            );
        }
    }

    #[test]
    fn the_requesters_home_decides_tilde_not_the_enrolled_principals() {
        let lp = lp_with(None, &[]);
        let mut req = request(
            Some(i64::from(OPERATOR_UID)),
            "fs.read",
            Some("/home/b/notes.txt"),
        );
        req.subject.0.insert(
            maknae_security::SUBJECT_HOME,
            AttrValue::Str("/home/b".into()),
        );
        assert!(matches!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Permit { .. }
        ));
        req.subject.0.insert(
            maknae_security::SUBJECT_HOME,
            AttrValue::Str("/home/c".into()),
        );
        assert!(matches!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn a_filesystem_request_with_no_home_is_indeterminate_under_a_tilde_policy() {
        let lp = lp_with(None, &[]);
        let mut req = request(
            Some(i64::from(OPERATOR_UID)),
            "fs.read",
            Some("/home/b/notes.txt"),
        );
        req.subject.0 = {
            let mut s = Attributes::new();
            s.insert(SUBJECT_UID, AttrValue::Int(i64::from(OPERATOR_UID)));
            s
        };
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Indeterminate
        );
    }

    #[test]
    fn a_root_home_is_unbound_under_a_tilde_policy() {
        let lp = lp_with(None, &[]);
        let mut req = request(Some(i64::from(OPERATOR_UID)), "fs.read", Some("/x"));
        req.subject
            .0
            .insert(maknae_security::SUBJECT_HOME, AttrValue::Str("/".into()));
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Indeterminate
        );
    }

    #[test]
    fn a_homeless_request_is_decided_normally_under_an_absolute_only_policy() {
        let mut lp = lp_with(None, &[]);
        lp.policy = maknae_config::parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/srv/**)\"\n  deny: []\n",
        )
        .unwrap();
        let mut req = request(Some(i64::from(OPERATOR_UID)), "fs.read", Some("/srv/x"));
        req.subject.0 = {
            let mut s = Attributes::new();
            s.insert(SUBJECT_UID, AttrValue::Int(i64::from(OPERATOR_UID)));
            s
        };
        assert!(matches!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Permit { .. }
        ));
    }

    #[test]
    fn a_wrong_typed_home_is_indeterminate() {
        let lp = lp_with(None, &[]);
        let mut req = request(
            Some(i64::from(OPERATOR_UID)),
            "fs.read",
            Some("/home/b/notes.txt"),
        );
        req.subject
            .0
            .insert(maknae_security::SUBJECT_HOME, AttrValue::Int(7));
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Indeterminate
        );
    }

    #[test]
    fn a_wrong_typed_home_is_indeterminate_even_where_no_pattern_needs_one() {
        let mut lp = lp_with(None, &[]);
        lp.policy = maknae_config::parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/srv/**)\"\n  deny: []\n",
        )
        .unwrap();
        let mut req = request(
            Some(i64::from(OPERATOR_UID)),
            "fs.read",
            Some("/srv/notes.txt"),
        );
        assert!(matches!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Permit { .. }
        ));
        req.subject
            .0
            .insert(maknae_security::SUBJECT_HOME, AttrValue::Int(7));
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Indeterminate
        );
    }

    /// A read request with an explicit lane and optional OS attribute; no preparation.
    fn read_req(lane: Option<&str>, accessible: Option<AttrValue>) -> SecRequest {
        let mut r = request(Some(501), "fs.read", Some("/home/operator/x"));
        r.resource.0 = {
            let mut fresh = Attributes::new();
            fresh.insert(RESOURCE_PATH, AttrValue::Str("/home/operator/x".into()));
            fresh
        };
        let mut c = Attributes::new();
        if let Some(l) = lane {
            c.insert(maknae_security::CONTEXT_DAC_LANE, AttrValue::Str(l.into()));
        }
        if let Some(a) = accessible {
            r.resource
                .0
                .insert(maknae_security::RESOURCE_OS_ACCESSIBLE, a);
        }
        r.context = Context(c);
        r
    }

    #[test]
    fn a_read_is_decided_only_as_a_local_prepared_attempt_without_os_preapproval() {
        let lp = lp_with(None, &[]);
        let decide = |lane: Option<&str>, op: Option<&str>, accessible: Option<AttrValue>| {
            let mut req = read_req(lane, accessible);
            if let Some(op) = op {
                req.context.0.insert(
                    maknae_security::CONTEXT_FS_OPERATION,
                    AttrValue::Str(op.into()),
                );
            }
            decide_loaded(&lp, &principal(), &req)
        };
        assert!(matches!(
            decide(Some("local"), Some("read"), None),
            Verdict::Permit { .. }
        ));
        for (lane, op, accessible, reason) in [
            (
                Some("remote"),
                Some("read"),
                None,
                "filesystem attempt requires a local subject",
            ),
            (
                None,
                Some("read"),
                None,
                "filesystem attempt requires a local subject",
            ),
            (
                Some("local"),
                None,
                None,
                "filesystem attempt preparation absent or invalid",
            ),
            (
                Some("local"),
                Some("write-existing"),
                None,
                "filesystem attempt preparation does not match action",
            ),
            (
                Some("local"),
                Some("read"),
                Some(AttrValue::Bool(true)),
                "filesystem attempt cannot carry an OS preapproval",
            ),
            (
                Some("local"),
                Some("read"),
                Some(AttrValue::Bool(false)),
                "filesystem attempt cannot carry an OS preapproval",
            ),
        ] {
            assert_eq!(
                decide(lane, op, accessible),
                Verdict::Deny {
                    reason: reason.into()
                },
                "{lane:?} {op:?}"
            );
        }
        let mut write = read_req(Some("local"), None);
        write.action.0 = "fs.write".into();
        write.context.0.insert(
            maknae_security::CONTEXT_FS_OPERATION,
            AttrValue::Str("read".into()),
        );
        assert!(matches!(
            decide_loaded(&lp, &principal(), &write),
            Verdict::Deny { .. }
        ));
    }

    /// A SUPERSET of the golden matrix's columns, not the same list. The loops
    /// over this (adversary-denies-everything, guest-and-user-permit-only-
    /// liveness) must exercise the grantable terms too, so a future
    /// permissive arm for them turns those tests red as well as the matrix.
    const ALL_ACTIONS: &[&str] = &[
        "liveness.ping",
        "admin.whoami",
        "admin.status",
        "admin.config.show",
        "admin.subject.list",
        "admin.baseline.show",
        "admin.baseline.accept",
        "session.prompt",
        "fs.read",
        "terminal.create",
        "unknown.thing",
    ];

    // ---- the golden matrix (spec §5, authoritative) ----

    #[test]
    fn adversary_denies_everything_including_liveness() {
        let lp = lp_with(
            Some(&[("adversary", &["mallory"])]),
            &[("mallory", OTHER_UID)],
        );
        for action in ALL_ACTIONS {
            let v = decide_loaded(
                &lp,
                &principal(),
                &request(Some(OTHER_UID as i64), action, Some("/etc/hosts")),
            );
            assert!(
                matches!(v, Verdict::Deny { ref reason } if reason.contains("role=adversary")),
                "adversary must be denied {action}: {v:?}"
            );
        }
    }

    #[test]
    fn guest_stays_liveness_only_and_user_can_read() {
        for (role_key, ident, uid) in [("guest", "guestic", 700_u32), ("user", "usery", 701)] {
            let lp = lp_with(Some(&[(role_key, &[ident])]), &[(ident, uid)]);
            for action in ALL_ACTIONS {
                let v = decide_loaded(
                    &lp,
                    &principal(),
                    &request(Some(uid as i64), action, Some("/home/operator/x")),
                );
                if *action == "liveness.ping" || (role_key == "user" && *action == "fs.read") {
                    assert!(
                        matches!(v, Verdict::Permit { .. }),
                        "{role_key} {action}: {v:?}"
                    );
                } else {
                    // Exact case-2 note per cell (#181 D4): role-reach outranks
                    // build-state for non-admin roles, whatever the term.
                    assert_eq!(
                        v,
                        Verdict::NotApplicable {
                            note: Some(format!("role {role_key}: no rule for {action}"))
                        },
                        "{role_key} {action}"
                    );
                }
            }
        }
    }

    #[test]
    fn user_and_admin_share_filesystem_permissions_and_refuse_os_preapproval() {
        let lp = lp_with(
            Some(&[("admin", &["alex"]), ("user", &["usery"])]),
            &[("alex", OPERATOR_UID), ("usery", 701)],
        );
        for uid in [OPERATOR_UID, 701] {
            let mut req = request(
                Some(uid as i64),
                "fs.read",
                Some("/home/operator/notes.txt"),
            );
            assert_eq!(decide_loaded(&lp, &principal(), &req), permit_with_audit());
            req.resource.0.insert(
                RESOURCE_PATH,
                AttrValue::Str("/home/operator/.ssh/key".into()),
            );
            assert_eq!(
                decide_loaded(&lp, &principal(), &req),
                Verdict::Deny {
                    reason: "denied by policy entry Read(~/.ssh/**)".into(),
                }
            );
            req.resource.0.insert(
                RESOURCE_PATH,
                AttrValue::Str("/home/operator/notes.txt".into()),
            );
            req.resource.0.insert(
                maknae_security::RESOURCE_OS_ACCESSIBLE,
                AttrValue::Bool(false),
            );
            assert_eq!(
                decide_loaded(&lp, &principal(), &req),
                Verdict::Deny {
                    reason: "filesystem attempt cannot carry an OS preapproval".into(),
                }
            );
        }
    }

    #[test]
    fn admin_grammar_deny_overrides_and_carries_source() {
        let lp = lp_with(None, &[]);
        let v = decide_loaded(
            &lp,
            &principal(),
            &request(
                Some(OPERATOR_UID as i64),
                "fs.read",
                Some("/home/operator/.ssh/id_rsa"),
            ),
        );
        assert!(
            matches!(v, Verdict::Deny { ref reason } if reason.contains("Read(~/.ssh/**)")),
            "{v:?}"
        );
    }

    #[test]
    fn admin_dotdot_evasion_is_denied_by_the_pregate_not_allowed_by_the_glob() {
        // The C1 discriminator (spec §4.4/§7), exercised as ADMIN — any other
        // role short-circuits at step 3 and would pass for the wrong reason.
        let lp = lp_with(None, &[]);
        let v = decide_loaded(
            &lp,
            &principal(),
            &request(
                Some(OPERATOR_UID as i64),
                "fs.read",
                Some("/home/operator/docs/../.ssh/id_rsa"),
            ),
        );
        assert!(
            matches!(v, Verdict::Deny { ref reason } if reason.contains("..")),
            "the pre-gate, not the glob, must decide: {v:?}"
        );
    }

    #[test]
    fn admin_fs_nomatch_is_not_applicable_and_bare_root_passes_pregate() {
        let lp = lp_with(None, &[]);
        for path in ["/etc/hosts", "/"] {
            let v = decide_loaded(
                &lp,
                &principal(),
                &request(Some(OPERATOR_UID as i64), "fs.read", Some(path)),
            );
            // Case-5 note: role and term only — the PATH stays out (D9).
            assert_eq!(
                v,
                Verdict::NotApplicable {
                    note: Some("role admin: no capability entry for fs.read".into())
                },
                "{path}"
            );
        }
    }

    #[test]
    fn admin_reserved_classes_are_not_applicable() {
        let lp = lp_with(None, &[]);
        // `session.prompt` left this list with #172: it has an arm now, and its
        // absence note is pinned by the prompt tests (`role admin: no rule…`).
        for action in ["terminal.create", "unknown.thing"] {
            let v = decide_loaded(
                &lp,
                &principal(),
                &request(Some(OPERATOR_UID as i64), action, None),
            );
            // Case-3 note, including `unknown.thing` (class None): build-state
            // is the true fact either way; the D5 unknown-vocabulary Deny is a
            // composition-layer control with no carrier yet.
            assert_eq!(
                v,
                Verdict::NotApplicable {
                    note: Some(format!("term enumerated, not implemented: {action}"))
                },
                "{action}"
            );
        }
    }

    // ---- matcher invariant golden vectors (spec §4.2, golden.rs deferral) ----

    #[test]
    fn missing_identity_is_indeterminate_distinct_from_unbound() {
        let lp = lp_with(None, &[]);
        // No uid → failed-to-evaluate. (Was "missing BOTH identity attrs";
        // #276 struck the reserved subject name, so uid is the only one.)
        let v = decide_loaded(&lp, &principal(), &request(None, "liveness.ping", None));
        assert_eq!(v, Verdict::Indeterminate);
        // Present-but-unbound uid → NotApplicable (defaults: not the principal).
        let v = decide_loaded(
            &lp,
            &principal(),
            &request(Some(999), "liveness.ping", None),
        );
        assert_eq!(
            v,
            Verdict::NotApplicable {
                note: Some("subject resolves to no role".into())
            }
        );
    }

    #[test]
    fn wrong_typed_or_out_of_range_uid_is_indeterminate() {
        let lp = lp_with(None, &[]);
        let v = decide_loaded(&lp, &principal(), &request(Some(-1), "liveness.ping", None));
        assert_eq!(
            v,
            Verdict::Indeterminate,
            "negative uid is out-of-range carriage"
        );
        let mut s = Attributes::new();
        s.insert(SUBJECT_UID, AttrValue::Str("501".into()));
        let req = SecRequest {
            subject: Subject(s),
            resource: Resource(Attributes::new()),
            action: Action("liveness.ping".into()),
            context: Context(Attributes::new()),
        };
        assert_eq!(
            decide_loaded(&lp, &principal(), &req),
            Verdict::Indeterminate
        );
    }

    #[test]
    fn admin_missing_or_wrong_typed_path_is_indeterminate_at_the_grammar() {
        let lp = lp_with(None, &[]);
        let v = decide_loaded(
            &lp,
            &principal(),
            &request(Some(OPERATOR_UID as i64), "fs.read", None),
        );
        assert_eq!(v, Verdict::Indeterminate);
        // But for a role that never reaches the grammar, absent path is
        // NotApplicable at step 3 (spec R3 should-fix: the invariant fires at
        // the point of use, not globally).
        let lp2 = lp_with(Some(&[("guest", &["g"])]), &[("g", 700)]);
        let v2 = decide_loaded(&lp2, &principal(), &request(Some(700), "fs.read", None));
        assert_eq!(
            v2,
            Verdict::NotApplicable {
                note: Some("role guest: no rule for fs.read".into())
            }
        );
    }

    // ---- class-match rule pins (spec §5) ----

    /// The admin class is NOT a blanket grant. A class-granular permit here
    /// would grant every future admin term — containment, policy reload — off an
    /// arm that keys nothing.
    #[test]
    fn admin_class_permits_only_whoami() {
        let lp = lp_with(None, &[]); // shipped default: enrolled uid → admin
        let req = |a: &str| request(Some(OPERATOR_UID as i64), a, None);
        assert!(
            matches!(
                decide_loaded(&lp, &principal(), &req("admin.whoami")),
                Verdict::Permit { .. }
            ),
            "the one built admin term must still permit"
        );
        for action in [
            "admin.status",
            "admin.contain",
            "admin.release",
            "admin.policy.reload",
            "admin.subject.bind",
        ] {
            // The note tells the two absences apart (#181 D4): a GRANTABLE
            // sibling with no grant is a policy question (case 2); an
            // ungrantable admin term is a roadmap question (case 3). Exact
            // equality on both — the distinction IS the new behaviour.
            let expected = if GRANTABLE_ACTIONS.contains(&action) {
                format!("role admin: no rule for {action}")
            } else {
                format!("term enumerated, not implemented: {action}")
            };
            assert_eq!(
                decide_loaded(&lp, &principal(), &req(action)),
                Verdict::NotApplicable {
                    note: Some(expected)
                },
                "{action} must NOT permit off the admin class arm"
            );
        }
    }

    /// `str_eq` is what makes the compile-time pin mean something. The pin
    /// reads `!str_eq(term, "admin.whoami")`, so a `str_eq` that always
    /// returned `false` would satisfy it vacuously and still compile -- the
    /// assertion would be green while asserting nothing. These cases are the
    /// ones that distinguish a real comparison from a constant `false`.
    #[test]
    fn str_eq_actually_compares() {
        assert!(str_eq("admin.whoami", "admin.whoami"), "equal strings");
        assert!(str_eq("", ""), "both empty");
        assert!(
            !str_eq("admin.whoami", "admin.status"),
            "same length, differ"
        );
        assert!(
            !str_eq("admin.status", "admin.status2"),
            "prefix, differing length"
        );
        assert!(!str_eq("", "a"), "empty vs non-empty");
        // The exact comparison the pin performs, both ways round.
        for t in GRANTABLE_ACTIONS {
            assert!(!str_eq(t, "admin.whoami"));
        }
        assert!(str_eq(GRANTABLE_ACTIONS[0], "admin.status"));
    }

    fn expanded(p: &str) -> Result<Vec<(&'static str, String)>, crate::AuthzBasicError> {
        expand(&maknae_config::ActionPattern::parse(p).unwrap())
    }

    #[test]
    fn a_family_wildcard_expands_to_its_members() {
        let terms = |p: &str| -> Vec<&'static str> {
            let got = expanded(p).unwrap();
            assert!(got.iter().all(|(_, s)| s == p), "{p}: {got:?}");
            got.into_iter().map(|(t, _)| t).collect()
        };
        assert_eq!(
            terms("fs.*"),
            ["fs.read", "fs.write", "fs.delete", "fs.mkdir"]
        );
        assert_eq!(
            terms("admin.*"),
            [
                "admin.status",
                "admin.config.show",
                "admin.subject.list",
                "admin.baseline.show",
                "admin.baseline.accept",
                "admin.contain",
                "admin.release"
            ]
        );
        assert_eq!(
            terms("session.*"),
            [
                "session.prompt",
                "session.new",
                "session.close",
                "session.list",
                "session.delete",
                "session.task"
            ]
        );
        assert!(terms("terminal.*").is_empty());
        assert!(terms("mcp.*").is_empty());
        assert_eq!(terms("tool.*"), ["tool.catalog", "tool.invoke"]);
        assert_eq!(terms("fs.write"), ["fs.write"]);
        assert_eq!(terms("admin.status"), ["admin.status"]);
    }

    #[test]
    fn kernel_and_liveness_are_never_patterns() {
        for p in ["kernel.*", "liveness.*", "kernel.contain", "liveness.ping"] {
            assert_eq!(
                expanded(p),
                Err(crate::AuthzBasicError::UngrantableAction(p.into())),
                "{p}"
            );
        }
        for p in [
            "nope.*",
            "fs.exec",
            "admin.whoami",
            "admin.policy.reload",
            "agent.control",
            "agent.*",
        ] {
            assert_eq!(
                expanded(p),
                Err(crate::AuthzBasicError::UnknownAction(p.into())),
                "{p}"
            );
        }
    }

    #[test]
    fn the_vocabulary_is_the_grantable_terms_the_four_fs_terms_and_net_connect() {
        assert_eq!(
            ACTION_VOCABULARY[..GRANTABLE_ACTIONS.len()],
            GRANTABLE_ACTIONS
        );
        assert_eq!(
            ACTION_VOCABULARY[GRANTABLE_ACTIONS.len()..],
            [
                "fs.read",
                "fs.write",
                "fs.delete",
                "fs.mkdir",
                "net.connect"
            ]
        );
    }

    #[test]
    fn the_fs_terms_of_the_vocabulary_are_the_fs_arm_guard() {
        let lp = lp_with(Some(&[("admin", &["alex"])]), &[("alex", 1001)]);
        let unbuilt = |t: &str| Verdict::NotApplicable {
            note: Some(format!("term enumerated, not implemented: {t}")),
        };
        let fs_terms: Vec<&str> = crate::ACTION_TERMS
            .iter()
            .copied()
            .filter(|t| class_of(t) == Some(Class::Fs))
            .collect();
        assert_eq!(fs_terms.len(), 10);
        for t in fs_terms {
            let mut req = request(Some(1001), t, Some("/home/operator/x"));
            req.context.0.insert(
                maknae_security::CONTEXT_FS_OPERATION,
                AttrValue::Str("mkdir".into()),
            );
            let keyed = decide_loaded(&lp, &principal(), &req) != unbuilt(t);
            assert_eq!(
                keyed,
                ACTION_VOCABULARY.contains(&t) || DECIDED_AS_READ.contains(&t),
                "{t}"
            );
        }
    }

    /// The arm's guard is a SECOND lock, and this is what proves it locks.
    ///
    /// `validate_grants` already refuses a term outside `GRANTABLE_ACTIONS` at
    /// load, so in production the map can only hold grantable terms -- which
    /// makes the guard look redundant, and a mutation that weakens it to `true`
    /// behaviourally identical. It is not redundant: it is the reason the arm
    /// does not have to TRUST the map's contents. Here the map is built past
    /// the validator, holding a term the arm must never honour.
    #[test]
    fn the_arm_does_not_trust_a_grant_map_holding_an_ungrantable_term() {
        let forged = ActionGrants::from_validated(std::collections::BTreeMap::from([(
            "admin".to_string(),
            (
                vec![("admin.policy.reload", "admin.policy.reload".into())],
                Vec::new(),
            ),
        )]));
        let mut lp = lp_with_grants("", GRANT_UIDS);
        lp.action_grants = forged;
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &request(Some(1001), "admin.policy.reload", None)
            ),
            Verdict::NotApplicable {
                note: Some("term enumerated, not implemented: admin.policy.reload".into())
            },
            "a term outside GRANTABLE_ACTIONS must not be honoured even if it \
             somehow reaches the grant map"
        );
    }

    /// The same property the compile-time pin holds, held again at runtime so
    /// it is carried by a KILLABLE test. The const block is unreachable from a
    /// test run by construction, so on its own it is a control nothing can
    /// prove fires except by breaking the build on purpose.
    /// Every grantable term must be in `Class::Admin` -- the arm's OTHER
    /// precondition, and until this test the unenforced one.
    ///
    /// `validate_grants` admits a term on membership in `GRANTABLE_ACTIONS`
    /// alone, but the arm also requires `class_of(action) == Some(Class::Admin)`
    /// to be reached at all. Add `session.list` to the constant and everything
    /// passes -- the const pin (it only excludes `admin.whoami`), validation,
    /// the drift gate with a manifest row, boot -- and the request routes to
    /// `Some(Class::Session) => NotApplicable`. The grant parses, passes, and
    /// does nothing: exactly the "accepted but inert" outcome the spec claims
    /// is impossible by construction. It was impossible by one check, not two.
    #[test]
    fn every_grantable_term_has_an_arm_that_consults_grants() {
        let mut lp = lp_with_grants(
            &format!(
                "roles:\n  admin:\n    allow: [{}]\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo build *)\"]\ndestinations:\n  admin:\n    allow: [\"provider:openai\"]\n",
                GRANTABLE_ACTIONS.map(|t| format!("\"{t}\"")).join(", ")
            ),
            GRANT_UIDS,
        );
        lp.tools = std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_674).unwrap());
        lp.agents.0.insert(HOBI_UID, "hobi".into());
        lp.taskers.0.insert("hobi".into(), None);
        for t in GRANTABLE_ACTIONS {
            assert_eq!(
                decide_loaded(&lp, &principal(), &granted_req(1001, t, "every-grantable")),
                permit_with_audit(),
                "`{t}` is grantable but no arm consulted its grant"
            );
        }
    }

    fn prompt_req(uid: u32, destination: Option<&str>) -> SecRequest {
        with_conversation(
            bare_prompt(uid, destination),
            Some(AttrValue::Str("active".into())),
            Some(AttrValue::Int(uid.into())),
            Some(AttrValue::Str("advance".into())),
        )
    }
    fn bare_prompt(uid: u32, destination: Option<&str>) -> SecRequest {
        let mut r = request(Some(uid as i64), "session.prompt", None);
        if let Some(d) = destination {
            r.resource
                .0
                .insert(RESOURCE_DESTINATION, AttrValue::Str(d.into()));
        }
        r
    }
    fn lp_prompt(roles: &str, dests: &str) -> LoadedPolicy {
        lp_with_grants(&format!("{roles}{dests}"), GRANT_UIDS)
    }
    const USER_PROMPT: &str = "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\n";
    const USER_OPENAI: &str = "destinations:\n  user:\n    allow: [\"provider:openai\"]\n";

    #[test]
    fn prompt_permits_only_with_the_grant_and_an_allowlisted_destination() {
        let lp = lp_prompt(USER_PROMPT, USER_OPENAI);
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &prompt_req(1002, Some("provider:openai"))
            ),
            permit_with_audit()
        );
    }

    #[test]
    fn prompt_with_the_grant_but_an_unlisted_destination_is_a_deny_naming_it() {
        let lp = lp_prompt(USER_PROMPT, USER_OPENAI);
        assert_eq!(
            decide_loaded(&lp, &principal(), &prompt_req(1002, Some("provider:other"))),
            Verdict::Deny {
                reason: "destination not allowlisted for role user: provider:other".into()
            }
        );
    }

    #[test]
    fn prompt_with_no_destinations_block_or_an_empty_one_is_a_deny() {
        // Spec §6: "observed failing if absence defaults open" (observed at
        // implementation time by making `allows` default open; the deny below
        // went red on the "" case and green on revert).
        for dests in ["", "destinations:\n  user:\n    allow: []\n"] {
            let lp = lp_prompt(USER_PROMPT, dests);
            assert_eq!(
                decide_loaded(
                    &lp,
                    &principal(),
                    &prompt_req(1002, Some("provider:openai"))
                ),
                Verdict::Deny {
                    reason: "destination not allowlisted for role user: provider:openai".into()
                },
                "{dests:?}"
            );
        }
    }

    #[test]
    fn prompt_with_no_destination_is_a_deny_and_a_non_string_destination_is_indeterminate() {
        let lp = lp_prompt(USER_PROMPT, USER_OPENAI);
        assert_eq!(
            decide_loaded(&lp, &principal(), &prompt_req(1002, None)),
            Verdict::Deny {
                reason: "no destination on session.prompt".into()
            }
        );
        let mut r = prompt_req(1002, None);
        r.resource.0.insert(RESOURCE_DESTINATION, AttrValue::Int(1));
        assert_eq!(decide_loaded(&lp, &principal(), &r), Verdict::Indeterminate);
    }

    #[test]
    fn prompt_without_the_action_grant_is_an_absence_even_with_a_destination() {
        let lp = lp_prompt("", USER_OPENAI);
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &prompt_req(1002, Some("provider:openai"))
            ),
            Verdict::NotApplicable {
                note: Some("role user: no rule for session.prompt".into())
            }
        );
        // The admin absence note (this term left `admin_reserved_classes_are_not_applicable`).
        assert_eq!(
            decide_loaded(
                &lp_prompt("", ""),
                &principal(),
                &prompt_req(1001, Some("provider:openai"))
            ),
            Verdict::NotApplicable {
                note: Some("role admin: no rule for session.prompt".into())
            }
        );
    }

    #[test]
    fn prompt_deny_grant_beats_allow_and_names_the_source() {
        let lp = lp_prompt(
            "roles:\n  user:\n    allow: [\"session.prompt\"]\n    deny: [\"session.prompt\"]\n",
            USER_OPENAI,
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &prompt_req(1002, Some("provider:openai"))
            ),
            Verdict::Deny {
                reason: "denied by role grant session.prompt".into()
            }
        );
    }

    #[test]
    fn prompt_grants_are_per_role_admin_and_user_do_not_share() {
        let lp = lp_prompt(
            "roles:\n  admin:\n    allow: [\"session.prompt\", \"session.new\"]\n",
            "destinations:\n  admin:\n    allow: [\"provider:openai\"]\n",
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &prompt_req(1001, Some("provider:openai"))
            ),
            permit_with_audit()
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &prompt_req(1002, Some("provider:openai"))
            ),
            Verdict::NotApplicable {
                note: Some("role user: no rule for session.prompt".into())
            }
        );
    }

    #[test]
    fn prompt_is_contained_for_adversary_and_absent_for_guest() {
        let lp = lp_prompt(USER_PROMPT, USER_OPENAI);
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &prompt_req(1004, Some("provider:openai"))
            ),
            Verdict::Deny {
                reason: "subject contained: role=adversary".into()
            }
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &prompt_req(1003, Some("provider:openai"))
            ),
            Verdict::NotApplicable {
                note: Some("role guest: no rule for session.prompt".into())
            }
        );
    }

    #[test]
    fn the_other_session_terms_did_not_flip() {
        let lp = lp_prompt(USER_PROMPT, USER_OPENAI);
        for term in ["session.cancel", "session.update"] {
            assert_eq!(
                decide_loaded(&lp, &principal(), &request(Some(1001), term, None)),
                Verdict::NotApplicable {
                    note: Some(format!("term enumerated, not implemented: {term}"))
                }
            );
            assert!(matches!(
                decide_loaded(&lp, &principal(), &request(Some(1002), term, None)),
                Verdict::NotApplicable { .. }
            ));
        }
    }

    #[test]
    fn admin_whoami_is_not_in_the_grantable_set() {
        assert!(
            !GRANTABLE_ACTIONS.contains(&"admin.whoami"),
            "admin.whoami is unconditional for admins; granting it would let an \
             empty roles: block revoke working behaviour"
        );
    }

    // ---- action-scoped grants: the decide arm (#162 step 4) ----

    /// A SEPARATE fixture, so none of `lp_with`'s 16 call sites -- the golden
    /// matrix among them -- ever sees a non-empty grant map. Grants are built
    /// by the REAL validator over REAL parsed YAML: a hand-built `ActionGrants`
    /// would prove the arm and hide the parse-and-validate path feeding it.
    fn lp_with_grants(roles_block: &str, uid_map: &[(&str, u32)]) -> LoadedPolicy {
        let body = format!(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny:\n    - \"Read(~/.ssh/**)\"\n{roles_block}"
        );
        let policy = maknae_config::parse_authz(&body).unwrap();
        let lookup: UidMap = uid_map.iter().map(|(n, u)| (n.to_string(), *u)).collect();
        let bindings = [
            ("admin", "alex"),
            ("user", "ursula"),
            ("guest", "gwen"),
            ("adversary", "adam"),
        ]
        .into_iter()
        .map(|(r, n)| (r.to_string(), vec![n.to_string()]))
        .collect();
        // Bound BEFORE the literal: `policy` is moved into it. This is also the
        // killer for the `Ok(DestinationGrants::default())` mutant on
        // `validate_destinations`: every permit test builds its allowlist here.
        let destinations = crate::validate_destinations(&policy.destinations).unwrap();
        LoadedPolicy {
            roles: Roles::File(resolve(&Some(bindings), &lookup).unwrap()),
            action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
            destinations,
            subjects: SubjectGrants::default(),
            agents: Default::default(),
            taskers: Default::default(),
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        }
    }

    const GRANT_UIDS: &[(&str, u32)] = &[
        ("alex", 1001),
        ("ursula", 1002),
        ("gwen", 1003),
        ("adam", 1004),
    ];

    fn kernel_request(uid: u32, action: &str, initiator: Option<&str>) -> SecRequest {
        let mut r = request(Some(i64::from(uid)), action, None);
        if let Some(i) = initiator {
            r.subject
                .0
                .insert(maknae_security::SUBJECT_INITIATOR, AttrValue::Str(i.into()));
        }
        r
    }

    #[test]
    fn kernel_contain_is_permitted_only_for_the_kernel_subject() {
        let lp = lp_with_grants("", GRANT_UIDS);
        assert!(matches!(
            decide_loaded(
                &lp,
                &principal(),
                &kernel_request(70, "kernel.contain", Some("kernel"))
            ),
            Verdict::Permit { .. }
        ));
        for (action, initiator, note) in [
            (
                "kernel.contain",
                None,
                "kernel action requested by a subject that is not the kernel: kernel.contain",
            ),
            (
                "kernel.contain",
                Some("operator"),
                "kernel action requested by a subject that is not the kernel: kernel.contain",
            ),
            (
                "kernel.session.terminate",
                Some("kernel"),
                "term enumerated, not implemented: kernel.session.terminate",
            ),
        ] {
            assert_eq!(
                decide_loaded(&lp, &principal(), &kernel_request(70, action, initiator)),
                Verdict::NotApplicable {
                    note: Some(note.into())
                },
                "{action} {initiator:?}"
            );
        }
    }

    #[test]
    fn the_initiator_attribute_grants_nothing_outside_the_kernel_class() {
        let lp = lp_with_grants("", GRANT_UIDS);
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &kernel_request(1004, "admin.status", Some("kernel"))
            ),
            Verdict::Deny {
                reason: "subject contained: role=adversary".into()
            }
        );
        for uid in [70, 1001, 1002, 1004] {
            for action in [
                "admin.status",
                "admin.contain",
                "admin.release",
                "liveness.ping",
                "admin.whoami",
                "session.prompt",
                "fs.read",
            ] {
                assert_eq!(
                    decide_loaded(
                        &lp,
                        &principal(),
                        &kernel_request(uid, action, Some("kernel"))
                    ),
                    decide_loaded(&lp, &principal(), &kernel_request(uid, action, None)),
                    "{uid} {action}"
                );
            }
        }
    }

    /// A granted term permits, and ONLY that term. The other two grantable
    /// terms stay `NotApplicable` -- the arm keys on the action, so one grant
    /// is one grant, not a class-granular opening of `admin.*`.
    #[test]
    fn granted_admin_term_permits_and_ungranted_siblings_do_not() {
        let lp = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.status\"]\n",
            GRANT_UIDS,
        );
        let req = |a: &str| request(Some(1001), a, None);
        assert_eq!(
            decide_loaded(&lp, &principal(), &req("admin.status")),
            Verdict::Permit {
                obligations: vec![audit_obligation()]
            }
        );
        for other in ["admin.config.show", "admin.subject.list"] {
            assert_eq!(
                decide_loaded(&lp, &principal(), &req(other)),
                Verdict::NotApplicable {
                    note: Some(format!("role admin: no rule for {other}"))
                },
                "granting one term must not grant `{other}`"
            );
        }
        // And the term that was never grantable is untouched by any of this.
        assert_eq!(
            decide_loaded(&lp, &principal(), &req("admin.whoami")),
            Verdict::Permit {
                obligations: vec![audit_obligation()]
            },
            "admin.whoami keeps its own arm; it is not routed through grants"
        );
    }

    /// An explicit deny beats an explicit allow within the role, and the
    /// verdict NAMES the term that denied it -- so the audit record says which
    /// entry decided, not merely that something did.
    #[test]
    fn denied_admin_term_denies_naming_the_source_even_when_also_allowed() {
        let lp = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.status\", \"admin.config.show\"]\n    deny: [\"admin.status\"]\n",
            GRANT_UIDS,
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &request(Some(1001), "admin.status", None)
            ),
            Verdict::Deny {
                reason: "denied by role grant admin.status".into()
            }
        );
        // The co-listed allow is unaffected -- deny is per-term, not per-role.
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &request(Some(1001), "admin.config.show", None)
            ),
            Verdict::Permit {
                obligations: vec![audit_obligation()]
            }
        );
    }

    /// `evaluate3_action` keys on the ROLE, tested DIRECTLY.
    ///
    /// This has to be a unit test on the function. The end-to-end version
    /// (`admin_grants_do_not_leak_to_other_roles`, below) cannot reach it:
    /// `Role::Guest | Role::User` returns `NotApplicable` for every non-liveness
    /// class before the `Role::Admin` block that holds the only call site. So
    /// `evaluate3_action` could ignore `role_key` entirely -- taking the first
    /// value in the map -- and the whole suite stayed green. Measured, not
    /// supposed: that mutation was applied and 58/58 still passed.
    ///
    /// This is what the two-argument form buys, and until now nothing bought it.
    /// A Phase-2 `Role::User` arm calling a one-argument version would silently
    /// receive admin's grants, one layer below where any end-to-end test looks.
    #[test]
    fn evaluate3_action_answers_per_role_not_per_map() {
        let grants = ActionGrants::from_validated(std::collections::BTreeMap::from([(
            "admin".to_string(),
            (
                vec![("admin.status", "admin.status".into())],
                vec![("admin.config.show", "admin.config.show".into())],
            ),
        )]));
        assert_eq!(
            grants.evaluate3_action("admin", "admin.status"),
            maknae_config::Match3::AllowMatch {
                source: "admin.status".into()
            }
        );
        assert_eq!(
            grants.evaluate3_action("admin", "admin.config.show"),
            maknae_config::Match3::DenyMatch {
                source: "admin.config.show".into()
            }
        );
        // The whole point: a DIFFERENT role gets nothing from admin's entry --
        // not the allow, and not the deny either.
        for role in ["user", "guest", "adversary", "", "Admin"] {
            assert_eq!(
                grants.evaluate3_action(role, "admin.status"),
                maknae_config::Match3::NoMatch,
                "role `{role}` must not read admin's allow list"
            );
            assert_eq!(
                grants.evaluate3_action(role, "admin.config.show"),
                maknae_config::Match3::NoMatch,
                "role `{role}` must not read admin's deny list either"
            );
        }
    }

    #[test]
    fn the_baseline_terms_permit_only_a_granted_admin() {
        let lp = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.status\", \"admin.config.show\", \"admin.subject.list\", \"admin.baseline.show\", \"admin.baseline.accept\", \"admin.contain\", \"admin.release\", \"session.prompt\", \"session.new\"]\n",
            GRANT_UIDS,
        );
        for term in ["admin.baseline.show", "admin.baseline.accept"] {
            let at = |uid: i64| decide_loaded(&lp, &principal(), &request(Some(uid), term, None));
            assert_eq!(at(1001), permit_with_audit(), "admin {term}");
            for (uid, role) in [(1002, "user"), (1003, "guest")] {
                assert_eq!(
                    at(uid),
                    Verdict::NotApplicable {
                        note: Some(format!("role {role}: no rule for {term}"))
                    },
                    "{role} {term}"
                );
            }
            assert_eq!(
                at(1099),
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                },
                "unbound {term}"
            );
            assert_eq!(
                at(1004),
                Verdict::Deny {
                    reason: "subject contained: role=adversary".into()
                },
                "contained {term}"
            );
        }
    }

    /// The end-to-end companion. It pins that the Guest/User arms abstain and
    /// that containment precedes the class match -- NOT that `evaluate3_action`
    /// keys on the role, which it never reaches. See the test above for that.
    #[test]
    fn admin_grants_do_not_leak_to_other_roles() {
        let lp = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.status\"]\n",
            GRANT_UIDS,
        );
        for (uid, role) in [(1002u32, "user"), (1003, "guest")] {
            assert_eq!(
                decide_loaded(
                    &lp,
                    &principal(),
                    &request(Some(uid as i64), "admin.status", None)
                ),
                Verdict::NotApplicable {
                    note: Some(format!("role {role}: no rule for admin.status"))
                },
                "role `{role}` must not inherit admin's grant"
            );
        }
        // Containment is upstream of the class match and stays unconditional.
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &request(Some(1004), "admin.status", None)
            ),
            Verdict::Deny {
                reason: "subject contained: role=adversary".into()
            },
            "a grant can never reach a contained subject"
        );
    }

    #[test]
    fn contain_and_release_are_granted_separately_and_never_by_membership() {
        let only_release = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.release\"]\n",
            GRANT_UIDS,
        );
        let only_contain = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.contain\"]\n",
            GRANT_UIDS,
        );
        let neither = lp_with_grants("", GRANT_UIDS);
        let permits = |lp: &LoadedPolicy, a: &str| {
            matches!(
                decide_loaded(lp, &principal(), &request(Some(1001), a, None)),
                Verdict::Permit { .. }
            )
        };
        assert!(
            permits(&only_release, "admin.release") && !permits(&only_release, "admin.contain")
        );
        assert!(
            permits(&only_contain, "admin.contain") && !permits(&only_contain, "admin.release")
        );
        assert!(!permits(&neither, "admin.contain") && !permits(&neither, "admin.release"));
        let denied = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.release\"]\n    deny: [\"admin.release\"]\n",
            GRANT_UIDS,
        );
        assert!(matches!(
            decide_loaded(
                &denied,
                &principal(),
                &request(Some(1001), "admin.release", None)
            ),
            Verdict::Deny { .. }
        ));
    }

    #[test]
    fn a_contained_subject_granted_both_terms_is_still_denied_everything() {
        let lp = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.release\", \"admin.contain\", \"admin.status\"]\n",
            GRANT_UIDS,
        );
        for a in [
            "liveness.ping",
            "admin.whoami",
            "admin.status",
            "admin.release",
            "admin.contain",
        ] {
            assert_eq!(
                decide_loaded(&lp, &principal(), &request(Some(1004), a, None)),
                Verdict::Deny {
                    reason: "subject contained: role=adversary".into()
                },
                "{a}"
            );
        }
    }

    /// An empty `roles:` block behaves exactly as an absent one. This is the
    /// assertion that makes the plain-map-not-Option decision in maknae-config
    /// testable rather than merely asserted.
    #[test]
    fn empty_roles_block_leaves_the_grantable_terms_not_applicable() {
        // `decide_prompt`'s NoMatch note is byte-identical to the class arm's on
        // purpose (`no_rule_note`), which is why this loop covers all four.
        for block in ["", "roles: {}\n", "roles:\n  admin: {}\n"] {
            let mut lp = lp_with_grants(block, GRANT_UIDS);
            lp.tools = std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_674).unwrap());
            for t in GRANTABLE_ACTIONS {
                let req = match t {
                    "tool.invoke" => build(1001, &["build"]),
                    _ => request(Some(1001), t, None),
                };
                assert_eq!(
                    decide_loaded(&lp, &principal(), &req),
                    Verdict::NotApplicable {
                        note: Some(format!("role admin: no rule for {t}"))
                    },
                    "block {block:?}, term {t}"
                );
            }
        }
    }

    /// GOLDEN MATRIX: roles against management and filesystem requests.
    /// Corrected 2026-09-07, #158: the prior "never edit any verdict" rule
    /// preserved #85's initial user-liveness-only scope beyond its purpose.
    /// Operator-approved ordinary development changes exactly the two user
    /// fs.read cells: a matching allow permits and an explicit path deny denies.
    /// Management, guest, containment, and unknown-action cells are unchanged.
    /// Full verdict equality distinguishes each refusal's actual reason.
    #[test]
    fn golden_matrix_pins_every_role_against_every_class() {
        let lp = lp_with(
            Some(&[
                ("admin", &["alex"][..]),
                ("user", &["ursula"][..]),
                ("guest", &["gwen"][..]),
                ("adversary", &["adam"][..]),
            ]),
            // Distinct names AND distinct uids: `resolve` refuses a repeated name,
            // and `by_uid` is uid-keyed, so a shared uid would silently overwrite.
            &[
                ("alex", 1001),
                ("ursula", 1002),
                ("gwen", 1003),
                ("adam", 1004),
            ],
        );

        let permit = || Verdict::Permit {
            obligations: vec![audit_obligation()],
        };
        let contained = || Verdict::Deny {
            reason: "subject contained: role=adversary".into(),
        };
        let policy_deny = || Verdict::Deny {
            reason: "denied by policy entry Read(~/.ssh/**)".into(),
        };
        // The note argument is #181's only edit to this table (see the dated
        // correction above): the CELL verdicts are untouched.
        let na = |n: &str| Verdict::NotApplicable {
            note: Some(n.into()),
        };

        // (action, path) x (admin 1001, user 1002, guest 1003, adversary 1004)
        // The literal tuple type, NOT a `type Row` alias. clippy::type_complexity
        // fires here and is allowed rather than satisfied: this table's docstring
        // and the plan both say no line of it is ever edited, and an alias
        // extracted for lint comfort makes that claim false the first time
        // someone checks the diff. The shape IS the contract.
        #[allow(clippy::type_complexity)]
        let matrix: &[(&str, Option<&str>, Verdict, Verdict, Verdict, Verdict)] = &[
            (
                "liveness.ping",
                None,
                permit(),
                permit(),
                permit(),
                contained(),
            ),
            (
                "admin.whoami",
                None,
                permit(),
                na("role user: no rule for admin.whoami"),
                na("role guest: no rule for admin.whoami"),
                contained(),
            ),
            (
                "admin.status",
                None,
                na("role admin: no rule for admin.status"),
                na("role user: no rule for admin.status"),
                na("role guest: no rule for admin.status"),
                contained(),
            ),
            (
                "admin.config.show",
                None,
                na("role admin: no rule for admin.config.show"),
                na("role user: no rule for admin.config.show"),
                na("role guest: no rule for admin.config.show"),
                contained(),
            ),
            (
                "admin.subject.list",
                None,
                na("role admin: no rule for admin.subject.list"),
                na("role user: no rule for admin.subject.list"),
                na("role guest: no rule for admin.subject.list"),
                contained(),
            ),
            (
                "admin.baseline.show",
                None,
                na("role admin: no rule for admin.baseline.show"),
                na("role user: no rule for admin.baseline.show"),
                na("role guest: no rule for admin.baseline.show"),
                contained(),
            ),
            (
                "admin.baseline.accept",
                None,
                na("role admin: no rule for admin.baseline.accept"),
                na("role user: no rule for admin.baseline.accept"),
                na("role guest: no rule for admin.baseline.accept"),
                contained(),
            ),
            (
                "fs.read",
                Some("/home/operator/x"),
                permit(),
                permit(),
                na("role guest: no rule for fs.read"),
                contained(),
            ),
            (
                "fs.read",
                Some("/home/operator/.ssh/k"),
                policy_deny(),
                policy_deny(),
                na("role guest: no rule for fs.read"),
                contained(),
            ),
            (
                "unknown.thing",
                None,
                na("term enumerated, not implemented: unknown.thing"),
                na("role user: no rule for unknown.thing"),
                na("role guest: no rule for unknown.thing"),
                contained(),
            ),
        ];

        for (action, path, adm, usr, gst, adv) in matrix {
            for (uid, role, expected) in [
                (1001i64, "admin", adm),
                (1002, "user", usr),
                (1003, "guest", gst),
                (1004, "adversary", adv),
            ] {
                let req = request(Some(uid), action, *path);
                assert_eq!(
                    &decide_loaded(&lp, &principal(), &req),
                    expected,
                    "role={role} action={action} path={path:?}"
                );
            }
        }

        let mut lp = lp_with(
            Some(&[("user", &["ursula", SENTINEL][..])]),
            &[("ursula", 1002), (SENTINEL, SENTINEL_UID)],
        );
        let entry = maknae_config::parse_authz(&format!(
            "schema_version: 1\n{}",
            sentinel_entry(
                "    permissions:\n      allow: [\"Read(~/notes/**)\"]\n    actions:\n      allow: [\"fs.read\"]\n"
            )
        ))
        .unwrap();
        let lookups: crate::Lookups = [(SENTINEL.to_string(), Some(SENTINEL_UID))].into();
        lp.subjects = crate::validate_subjects(&entry, &lookups).unwrap();
        let limited = |a: &str| Verdict::Deny {
            reason: format!("subject {SENTINEL}: {a} is not in subjects.{SENTINEL}.actions allow"),
        };
        let subject_row: &[(&str, Option<&str>, Verdict)] = &[
            ("liveness.ping", None, permit()),
            (
                "admin.whoami",
                None,
                na("role user: no rule for admin.whoami"),
            ),
            ("admin.status", None, limited("admin.status")),
            ("admin.config.show", None, limited("admin.config.show")),
            ("admin.subject.list", None, limited("admin.subject.list")),
            ("admin.baseline.show", None, limited("admin.baseline.show")),
            (
                "admin.baseline.accept",
                None,
                limited("admin.baseline.accept"),
            ),
            (
                "fs.read",
                Some("/home/operator/x"),
                na("role user: no capability entry for fs.read"),
            ),
            ("fs.read", Some("/home/operator/.ssh/k"), policy_deny()),
            (
                "unknown.thing",
                None,
                na("role user: no rule for unknown.thing"),
            ),
        ];
        assert_eq!(subject_row.len(), matrix.len());
        for (action, path, expected) in subject_row {
            assert_eq!(
                &decide_loaded(
                    &lp,
                    &principal(),
                    &request(Some(i64::from(SENTINEL_UID)), action, *path)
                ),
                expected,
                "subject action={action} path={path:?}"
            );
        }
    }

    /// Each new class RESOLVES (so this cannot pass merely because `class_of`
    /// returns None, as it would have before the rename) and ABSTAINS. Adding
    /// a permissive arm for any of them turns this red.
    #[test]
    fn every_new_class_resolves_and_abstains() {
        let lp = lp_with(None, &[]);
        for (action, expect, note) in [
            (
                "terminal.create",
                Class::Terminal,
                "term enumerated, not implemented",
            ),
            (
                "mcp.tool.call",
                Class::Mcp,
                "term enumerated, not implemented",
            ),
            ("fs.move", Class::Fs, "term enumerated, not implemented"),
            ("fs.link", Class::Fs, "term enumerated, not implemented"),
            (
                "kernel.contain",
                Class::Kernel,
                "kernel action requested by a subject that is not the kernel",
            ),
        ] {
            assert_eq!(class_of(action), Some(expect), "{action} must resolve");
            assert_eq!(
                decide_loaded(
                    &lp,
                    &principal(),
                    &request(Some(OPERATOR_UID as i64), action, Some("/home/operator/x")),
                ),
                Verdict::NotApplicable {
                    note: Some(format!("{note}: {action}"))
                },
                "{action} must abstain"
            );
        }
        // `session.prompt` still resolves; its abstention is pinned by
        // `prompt_without_the_action_grant_is_an_absence_even_with_a_destination`
        // with a different note, because the arm exists now (#172).
        assert_eq!(class_of("session.prompt"), Some(Class::Session));
    }

    /// The old prefix is GONE, not aliased — a stale caller resolves to no
    /// class and is denied, rather than silently hitting the fs grammar.
    #[test]
    fn the_acp_prefix_no_longer_resolves() {
        for stale in ["acp.fs.read", "acp.session.prompt", "acp.terminal.exec"] {
            assert_eq!(class_of(stale), None, "{stale} must not resolve");
        }
    }

    #[test]
    fn liveness_bypass_prefix_is_not_liveness() {
        assert_eq!(class_of("liveness_bypass.exec"), None);
        assert_eq!(class_of("liveness.ping"), Some(Class::Liveness));
        assert_eq!(class_of("liveness"), Some(Class::Liveness));
        assert_eq!(class_of("admindeed"), None);
        assert_eq!(class_of("session"), Some(Class::Session));
        assert_eq!(class_of("sessionX"), None);
        assert_eq!(class_of("fs.read"), Some(Class::Fs));
        assert_eq!(class_of("terminal.create"), Some(Class::Terminal));
        assert_eq!(class_of(""), None);
    }

    #[test]
    fn every_permit_carries_exactly_the_audit_obligation() {
        let lp = lp_with(None, &[]);
        for (action, path) in [
            ("liveness.ping", None),
            ("admin.whoami", None),
            ("fs.read", Some("/home/operator/x")),
        ] {
            let v = decide_loaded(
                &lp,
                &principal(),
                &request(Some(OPERATOR_UID as i64), action, path),
            );
            match v {
                Verdict::Permit { obligations } => {
                    assert_eq!(obligations, vec![audit_obligation()], "{action}")
                }
                other => panic!("{action} expected Permit, got {other:?}"),
            }
        }
    }

    #[test]
    fn canonical_pregate_rejections_name_the_offense() {
        assert_eq!(canonical_violation("relative/x"), Some("not absolute"));
        assert!(canonical_violation("/a//b").unwrap().contains("empty"));
        assert!(canonical_violation("/a/b/").unwrap().contains("empty"));
        assert!(canonical_violation("/a/./b").unwrap().contains("'.'"));
        assert!(canonical_violation("/a/../b").unwrap().contains("'..'"));
        assert_eq!(canonical_violation("/"), None);
        assert_eq!(canonical_violation("/a/b"), None);
    }

    #[test]
    fn decide_loaded_cited_names_the_entry_for_every_cited_arm() {
        let lp = lp_with_grants(
            "roles:\n  admin:\n    allow: [\"admin.status\", \"session.prompt\", \"session.new\"]\n    deny: [\"admin.config.show\"]\n  user:\n    allow: [\"session.prompt\"]\n    deny: [\"session.prompt\"]\ndestinations:\n  admin:\n    allow: [\"provider:openai\"]\n",
            GRANT_UIDS,
        );
        let path = |uid: u32, p: &str| request(Some(i64::from(uid)), "fs.read", Some(p));
        let act = |uid: u32, a: &str| request(Some(i64::from(uid)), a, None);
        let cases: Vec<(SecRequest, Option<&'static str>, Option<Cited>)> = vec![
            (
                path(1001, "/home/operator/.ssh/id_ed25519"),
                Some("admin"),
                Some(Cited::Path {
                    effect: Effect::Deny,
                    source: "Read(~/.ssh/**)".into(),
                }),
            ),
            (
                path(1002, "/home/operator/notes"),
                Some("user"),
                Some(Cited::Path {
                    effect: Effect::Allow,
                    source: "Read(~/**)".into(),
                }),
            ),
            (
                act(1001, "admin.config.show"),
                Some("admin"),
                Some(Cited::Grant {
                    role: "admin",
                    term: "admin.config.show".into(),
                    effect: Effect::Deny,
                }),
            ),
            (
                act(1001, "admin.status"),
                Some("admin"),
                Some(Cited::Grant {
                    role: "admin",
                    term: "admin.status".into(),
                    effect: Effect::Allow,
                }),
            ),
            (
                prompt_req(1001, Some("provider:openai")),
                Some("admin"),
                Some(Cited::Destination {
                    role: "admin",
                    destination: "provider:openai".into(),
                }),
            ),
            (
                prompt_req(1002, Some("provider:openai")),
                Some("user"),
                Some(Cited::Grant {
                    role: "user",
                    term: "session.prompt".into(),
                    effect: Effect::Deny,
                }),
            ),
            (
                prompt_req(1001, Some("provider:other")),
                Some("admin"),
                None,
            ),
            (act(1001, "liveness.ping"), Some("admin"), None),
            (act(1001, "admin.subject.list"), Some("admin"), None),
            (path(1001, "/etc/passwd"), Some("admin"), None),
            (act(1004, "liveness.ping"), Some("adversary"), None),
            (act(9999, "liveness.ping"), None, None),
        ];
        for (req, role, cited) in cases {
            let d = decide_loaded_cited(&lp, &principal(), &req);
            assert_eq!((d.role, &d.cited), (role, &cited), "{}", req.action.0);
            assert_eq!(
                decide_loaded_with_role(&lp, &principal(), &req),
                (d.verdict.clone(), d.role)
            );
            if cited.is_some() {
                assert!(!matches!(d.verdict, Verdict::NotApplicable { .. }));
            }
        }
    }

    const SENTINEL: &str = "subject-608-sentinel";
    const SENTINEL_UID: u32 = 1608;
    const SUBJECT_SITE: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\"]\n  deny: [\"Read(~/.ssh/**)\"]\nroles:\n  admin:\n    allow: [\"admin.status\", \"session.prompt\", \"session.new\"]\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\ndestinations:\n  admin:\n    allow: [\"provider:openai\"]\n  user:\n    allow: [\"provider:openai\"]\n";

    fn subject_lookups() -> crate::Lookups {
        [("operator", OPERATOR_UID), (SENTINEL, SENTINEL_UID)]
            .into_iter()
            .map(|(n, u)| (n.to_string(), Some(u)))
            .collect()
    }

    fn lp_subject(role: &str, subjects_block: &str) -> LoadedPolicy {
        let policy =
            maknae_config::parse_authz(&format!("{SUBJECT_SITE}{subjects_block}")).unwrap();
        let mut bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
        bindings.insert("admin".into(), vec!["operator".into()]);
        bindings
            .entry(role.into())
            .or_default()
            .push(SENTINEL.into());
        let lookups = subject_lookups();
        let uid_map: UidMap = crate::found(&lookups);
        LoadedPolicy {
            roles: Roles::File(resolve(&Some(bindings), &uid_map).unwrap()),
            action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
            destinations: crate::validate_destinations(&policy.destinations).unwrap(),
            subjects: crate::validate_subjects(&policy, &lookups).unwrap(),
            agents: Default::default(),
            taskers: Default::default(),
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        }
    }

    fn sentinel_entry(body: &str) -> String {
        format!("subjects:\n  {SENTINEL}:\n{body}")
    }

    fn fs_op(uid: u32, action: &str, rel: &str) -> SecRequest {
        let mut r = request(
            Some(i64::from(uid)),
            action,
            Some(&format!("{REQUESTER_HOME}/{rel}")),
        );
        let op = match action {
            "fs.read" => "read",
            "fs.write" => "write-existing",
            "fs.delete" => "delete-entry",
            _ => "mkdir",
        };
        r.context.0.insert(
            maknae_security::CONTEXT_FS_OPERATION,
            AttrValue::Str(op.into()),
        );
        r
    }

    fn any_action(uid: u32, action: &str) -> SecRequest {
        match action {
            "session.prompt" => prompt_req(uid, Some("provider:openai")),
            a if a.starts_with("fs.") => fs_op(uid, a, "x"),
            a => request(Some(i64::from(uid)), a, None),
        }
    }

    fn assert_limited(d: &Decided, action: &str) {
        assert!(
            matches!(&d.verdict, Verdict::Deny { reason } if reason.contains(SENTINEL) && reason.contains(action) && reason.contains("subjects")),
            "{action}: {d:?}"
        );
        assert_eq!(d.cited, None, "{action}");
    }

    fn site(effect: Effect, source: &str) -> Option<Cited> {
        Some(Cited::Path {
            effect,
            source: source.into(),
        })
    }

    fn by_subject(effect: Effect, source: &str) -> Option<Cited> {
        Some(Cited::SubjectPath {
            subject: SENTINEL.into(),
            effect,
            source: source.into(),
        })
    }

    #[test]
    fn a_subject_allow_replaces_the_site_allow() {
        let lp = lp_subject(
            "user",
            &sentinel_entry("    permissions:\n      allow: [\"Read(~/notes/**)\"]\n"),
        );
        let notes = decide_loaded_cited(
            &lp,
            &principal(),
            &fs_op(SENTINEL_UID, "fs.read", "notes/a"),
        );
        assert_eq!(
            (notes.verdict, notes.cited),
            (
                permit_with_audit(),
                by_subject(Effect::Allow, "Read(~/notes/**)")
            )
        );
        let other = decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.read", "b"));
        assert!(
            matches!(
                maknae_security::finalize(other.verdict),
                maknae_security::Decision::Deny { .. }
            ),
            "the site allow Read(~/**) must not reach a subject with its own set"
        );
        assert_eq!(other.cited, None);
    }

    #[test]
    fn the_site_deny_floor_holds_under_a_subject_set() {
        let lp = lp_subject(
            "user",
            &sentinel_entry(
                "    permissions:\n      allow: [\"Read(~/**)\"]\n      deny: [\"Read(~/private/**)\"]\n",
            ),
        );
        let ask = |rel: &str| {
            let d = decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.read", rel));
            (d.verdict, d.cited)
        };
        assert_eq!(
            ask(".ssh/id_ed25519"),
            (
                Verdict::Deny {
                    reason: "denied by policy entry Read(~/.ssh/**)".into()
                },
                site(Effect::Deny, "Read(~/.ssh/**)")
            )
        );
        assert_eq!(
            ask("private/k"),
            (
                Verdict::Deny {
                    reason: format!(
                        "denied by subjects.{SENTINEL}.permissions entry Read(~/private/**)"
                    )
                },
                by_subject(Effect::Deny, "Read(~/private/**)")
            )
        );
        assert_eq!(
            ask("notes"),
            (permit_with_audit(), by_subject(Effect::Allow, "Read(~/**)"))
        );
    }

    #[test]
    fn a_delete_tree_is_decided_by_the_subject_set() {
        let delete_tree = |rel: &str| {
            let mut r = fs_op(SENTINEL_UID, "fs.delete", rel);
            r.context.0.insert(
                maknae_security::CONTEXT_FS_OPERATION,
                AttrValue::Str("delete-tree".into()),
            );
            r
        };
        let narrow = lp_subject(
            "user",
            &sentinel_entry("    permissions:\n      allow: [\"Read(~/notes/**)\"]\n"),
        );
        let refused = decide_loaded_cited(&narrow, &principal(), &delete_tree("x"));
        assert!(
            matches!(
                maknae_security::finalize(refused.verdict.clone()),
                maknae_security::Decision::Deny { .. }
            ),
            "the site Write(~/**) must not reach a subject with its own set: {refused:?}"
        );
        assert_eq!(refused.cited, None);
        let covering = lp_subject(
            "user",
            &sentinel_entry("    permissions:\n      allow: [\"Write(~/scratch/**)\"]\n"),
        );
        let permitted = decide_loaded_cited(&covering, &principal(), &delete_tree("scratch/x"));
        assert_eq!(
            (permitted.verdict, permitted.cited),
            (
                permit_with_audit(),
                by_subject(Effect::Allow, "Write(~/scratch/**)")
            )
        );
    }

    #[test]
    fn an_empty_subject_permission_set_grants_no_file_access() {
        let lp = lp_subject("admin", &sentinel_entry("    permissions: {}\n"));
        for action in ["fs.read", "fs.write", "fs.delete", "fs.mkdir"] {
            let d = decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, action, "x"));
            assert_eq!(
                (d.verdict, d.cited),
                (
                    Verdict::NotApplicable {
                        note: Some(format!("role admin: no capability entry for {action}"))
                    },
                    None
                ),
                "{action}"
            );
        }
        let ssh = decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.read", ".ssh/k"));
        assert_eq!(ssh.cited, site(Effect::Deny, "Read(~/.ssh/**)"));
    }

    #[test]
    fn a_subject_without_an_entry_is_decided_as_today() {
        let with = lp_subject(
            "user",
            "subjects:\n  operator:\n    permissions:\n      allow: []\n    actions:\n      allow: []\n",
        );
        let without = lp_subject("user", "");
        assert_eq!(without.subjects, SubjectGrants::default());
        assert!(with.subjects.get(OPERATOR_UID).is_some());
        for action in [
            "fs.read",
            "fs.write",
            "fs.delete",
            "fs.mkdir",
            "session.prompt",
            "admin.status",
            "liveness.ping",
        ] {
            let req = any_action(SENTINEL_UID, action);
            assert_eq!(
                decide_loaded_cited(&with, &principal(), &req),
                decide_loaded_cited(&without, &principal(), &req),
                "{action}"
            );
        }
    }

    #[test]
    fn the_entry_is_keyed_on_the_requester_not_the_principal() {
        let lp = lp_subject(
            "admin",
            &sentinel_entry(
                "    permissions:\n      allow: [\"Read(~/notes/**)\"]\n    actions:\n      allow: [\"fs.read\"]\n",
            ),
        );
        let sentinel_read =
            decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.read", "b"));
        assert!(matches!(
            sentinel_read.verdict,
            Verdict::NotApplicable { .. }
        ));
        assert_limited(
            &decide_loaded_cited(&lp, &principal(), &any_action(SENTINEL_UID, "admin.status")),
            "admin.status",
        );
        let principal_read =
            decide_loaded_cited(&lp, &principal(), &fs_op(OPERATOR_UID, "fs.read", "b"));
        assert_eq!(
            (principal_read.verdict, principal_read.cited),
            (permit_with_audit(), site(Effect::Allow, "Read(~/**)"))
        );
        assert!(matches!(
            decide_loaded(&lp, &principal(), &any_action(OPERATOR_UID, "admin.status")),
            Verdict::Permit { .. }
        ));
    }

    #[test]
    fn a_subject_action_limit_refuses_unlisted_actions() {
        let lp = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"fs.read\"]\n"),
        );
        for action in ["fs.write", "fs.delete", "fs.mkdir", "session.prompt"] {
            assert_limited(
                &decide_loaded_cited(&lp, &principal(), &any_action(SENTINEL_UID, action)),
                action,
            );
        }
        let read = decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.read", "x"));
        assert_eq!(
            (read.verdict, read.cited),
            (permit_with_audit(), site(Effect::Allow, "Read(~/**)"))
        );
        let ssh = decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.read", ".ssh/k"));
        assert_eq!(ssh.cited, site(Effect::Deny, "Read(~/.ssh/**)"));
    }

    #[test]
    fn fs_stat_and_fs_list_follow_the_fs_read_entry_of_an_actions_limit() {
        for action in ["fs.stat", "fs.list"] {
            fs_read_entry_limits(action);
        }
    }

    fn fs_read_entry_limits(action: &str) {
        let stat = |lp: &LoadedPolicy| {
            let mut r = fs_op(SENTINEL_UID, "fs.read", "stat-161");
            r.action.0 = action.into();
            decide_loaded_cited(lp, &principal(), &r)
        };
        let read_only = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"fs.read\"]\n"),
        );
        assert_eq!(
            (stat(&read_only).verdict, stat(&read_only).cited),
            (permit_with_audit(), site(Effect::Allow, "Read(~/**)"))
        );
        let no_read = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"fs.write\"]\n"),
        );
        assert_limited(&stat(&no_read), "fs.read");
        let read_denied = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"fs.*\"]\n      deny: [\"fs.read\"]\n"),
        );
        assert_limited(&stat(&read_denied), "fs.read");
    }

    fn model_req(uid: u32, model: Option<AttrValue>) -> SecRequest {
        let mut r = prompt_req(uid, Some("provider:openai"));
        if let Some(m) = model {
            r.resource.0.insert("model", m);
        }
        r
    }

    #[test]
    fn a_subject_model_limit_refuses_an_unlisted_model() {
        let lp = lp_subject(
            "user",
            &sentinel_entry("    models:\n      allow: [\"openai/a\"]\n"),
        );
        let b = decide_loaded_cited(
            &lp,
            &principal(),
            &model_req(SENTINEL_UID, Some(AttrValue::Str("openai/b".into()))),
        );
        assert!(
            matches!(&b.verdict, Verdict::Deny { reason } if reason.contains(SENTINEL) && reason.contains("openai/b") && reason.contains("subjects")),
            "{b:?}"
        );
        assert_eq!(b.cited, None);
        let a = decide_loaded_cited(
            &lp,
            &principal(),
            &model_req(SENTINEL_UID, Some(AttrValue::Str("openai/a".into()))),
        );
        assert!(matches!(a.verdict, Verdict::Permit { .. }), "{a:?}");
        for bad in [None, Some(AttrValue::Int(1))] {
            let d = decide_loaded_cited(&lp, &principal(), &model_req(SENTINEL_UID, bad));
            assert_eq!(d.verdict, Verdict::Indeterminate);
        }
    }

    #[test]
    fn an_extra_model_entry_does_not_block_a_listed_model_and_an_entry_free_subject_is_not_asked_for_a_model(
    ) {
        let lp = lp_subject(
            "user",
            &sentinel_entry("    models:\n      allow: [\"openai/gone\", \"openai/a\"]\n"),
        );
        let a = decide_loaded_cited(
            &lp,
            &principal(),
            &model_req(SENTINEL_UID, Some(AttrValue::Str("openai/a".into()))),
        );
        assert!(matches!(a.verdict, Verdict::Permit { .. }), "{a:?}");
        let lp = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"session.prompt\", \"session.new\"]\n"),
        );
        let d = decide_loaded_cited(&lp, &principal(), &model_req(SENTINEL_UID, None));
        assert!(matches!(d.verdict, Verdict::Permit { .. }), "{d:?}");
    }

    #[test]
    fn a_family_wildcard_admits_the_whole_family() {
        let lp = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"fs.*\"]\n"),
        );
        for action in ["fs.read", "fs.write", "fs.delete", "fs.mkdir"] {
            assert_eq!(
                decide_loaded(&lp, &principal(), &fs_op(SENTINEL_UID, action, "x")),
                permit_with_audit(),
                "{action}"
            );
        }
        assert_limited(
            &decide_loaded_cited(
                &lp,
                &principal(),
                &any_action(SENTINEL_UID, "session.prompt"),
            ),
            "session.prompt",
        );
    }

    #[test]
    fn a_specific_deny_beats_a_family_allow() {
        let lp = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"fs.*\"]\n      deny: [\"fs.delete\"]\n"),
        );
        assert_limited(
            &decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.delete", "x")),
            "fs.delete",
        );
        for action in ["fs.read", "fs.write", "fs.mkdir"] {
            assert_eq!(
                decide_loaded(&lp, &principal(), &fs_op(SENTINEL_UID, action, "x")),
                permit_with_audit(),
                "{action}"
            );
        }
    }

    #[test]
    fn a_family_deny_beats_a_specific_allow() {
        let lp = lp_subject(
            "user",
            &sentinel_entry("    actions:\n      allow: [\"fs.read\"]\n      deny: [\"fs.*\"]\n"),
        );
        let d = decide_loaded_cited(&lp, &principal(), &fs_op(SENTINEL_UID, "fs.read", "x"));
        assert_limited(&d, "fs.read");
        assert!(
            matches!(&d.verdict, Verdict::Deny { reason } if reason.contains("fs.*")),
            "the deny names the entry as written: {d:?}"
        );
    }

    #[test]
    fn an_empty_action_list_refuses_every_limited_action_but_not_liveness() {
        for role in ["admin", "user"] {
            let lp = lp_subject(role, &sentinel_entry("    actions:\n      allow: []\n"));
            for action in [
                "fs.read",
                "fs.write",
                "session.prompt",
                "admin.status",
                "terminal.create",
                "mcp.tool.call",
            ] {
                assert_limited(
                    &decide_loaded_cited(&lp, &principal(), &any_action(SENTINEL_UID, action)),
                    action,
                );
            }
            assert_eq!(
                decide_loaded(
                    &lp,
                    &principal(),
                    &any_action(SENTINEL_UID, "liveness.ping")
                ),
                permit_with_audit(),
                "{role}"
            );
            let unknown = decide_loaded(
                &lp,
                &principal(),
                &any_action(SENTINEL_UID, "unknown.thing"),
            );
            assert!(
                matches!(unknown, Verdict::NotApplicable { .. }),
                "{role}: {unknown:?}"
            );
        }
    }

    #[test]
    fn a_subject_entry_cannot_widen_a_structural_role() {
        let wide = "    permissions:\n      allow: [\"Read(~/**)\", \"Write(~/**)\"]\n    actions:\n      allow: [\"fs.*\", \"session.*\", \"admin.*\"]\n";
        let guest = lp_subject("guest", &sentinel_entry(wide));
        let bare_guest = lp_subject("guest", "");
        for action in ["fs.read", "fs.write", "session.prompt", "admin.status"] {
            let got = decide_loaded_cited(&guest, &principal(), &any_action(SENTINEL_UID, action));
            assert_eq!(
                got,
                decide_loaded_cited(&bare_guest, &principal(), &any_action(SENTINEL_UID, action)),
                "{action}"
            );
            assert!(
                matches!(got.verdict, Verdict::NotApplicable { .. }),
                "{action}"
            );
        }
        let adversary = lp_subject(
            "adversary",
            &sentinel_entry("    actions:\n      allow: [\"fs.read\"]\n"),
        );
        for action in ["fs.write", "fs.read", "session.prompt", "liveness.ping"] {
            assert_eq!(
                decide_loaded_cited(&adversary, &principal(), &any_action(SENTINEL_UID, action)),
                Decided {
                    verdict: Verdict::Deny {
                        reason: "subject contained: role=adversary".into()
                    },
                    role: Some("adversary"),
                    cited: None,
                },
                "{action}"
            );
        }
    }

    #[test]
    fn an_actions_limit_never_revokes_whoami() {
        let today = decide_loaded_cited(
            &lp_subject("admin", ""),
            &principal(),
            &any_action(SENTINEL_UID, "admin.whoami"),
        );
        assert_eq!(today.verdict, permit_with_audit());
        for list in ["[\"admin.*\"]", "[]"] {
            let lp = lp_subject(
                "admin",
                &sentinel_entry(&format!("    actions:\n      allow: {list}\n")),
            );
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &any_action(SENTINEL_UID, "admin.whoami")),
                today,
                "{list}"
            );
        }
        let named = maknae_config::parse_authz(&format!(
            "{SUBJECT_SITE}{}",
            sentinel_entry("    actions:\n      allow: [\"admin.whoami\"]\n")
        ))
        .unwrap();
        assert_eq!(
            crate::validate_subjects(&named, &subject_lookups()),
            Err(crate::AuthzBasicError::UnknownAction("admin.whoami".into()))
        );
    }

    const S170_ADMIN: u32 = 1701;
    const S170_USER: u32 = 1702;
    const S170_GUEST: u32 = 1703;
    const S170_ADVERSARY: u32 = 1704;
    const S170_OTHER: i64 = 1799;
    const SESSION_TERMS: [&str; 4] = [
        "session.new",
        "session.close",
        "session.list",
        "session.delete",
    ];

    fn lp_170(case: &str, roles_block: &str) -> LoadedPolicy {
        let body = format!(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny:\n    - \"Read(~/.ssh/**)\"\n{roles_block}"
        );
        let policy = maknae_config::parse_authz(&body).unwrap();
        let names = [
            ("admin", format!("sentinel-170-{case}-admin"), S170_ADMIN),
            ("user", format!("sentinel-170-{case}"), S170_USER),
            ("guest", format!("sentinel-170-{case}-guest"), S170_GUEST),
            (
                "adversary",
                format!("sentinel-170-{case}-adversary"),
                S170_ADVERSARY,
            ),
        ];
        let lookup: UidMap = names.iter().map(|(_, n, u)| (n.clone(), *u)).collect();
        let bindings = names
            .iter()
            .map(|(r, n, _)| (r.to_string(), vec![n.clone()]))
            .collect();
        let destinations = crate::validate_destinations(&policy.destinations).unwrap();
        LoadedPolicy {
            roles: Roles::File(resolve(&Some(bindings), &lookup).unwrap()),
            action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
            destinations,
            subjects: SubjectGrants::default(),
            agents: AgentUids::default(),
            taskers: AgentTaskers::default(),
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        }
    }

    fn with_conversation(
        mut r: SecRequest,
        state: Option<AttrValue>,
        owner: Option<AttrValue>,
        extends: Option<AttrValue>,
    ) -> SecRequest {
        for (k, v) in [
            (RESOURCE_CONVERSATION_STATE, state),
            (RESOURCE_CONVERSATION_OWNER, owner),
            (RESOURCE_CONVERSATION_EXTENDS, extends),
        ] {
            if let Some(v) = v {
                r.resource.0.insert(k, v);
            }
        }
        r
    }

    fn conv(uid: u32, action: &str, state: &str, owner: i64) -> SecRequest {
        with_conversation(
            request(Some(uid.into()), action, None),
            Some(AttrValue::Str(state.into())),
            Some(AttrValue::Int(owner)),
            None,
        )
    }

    fn granted_req(uid: u32, term: &str, case: &str) -> SecRequest {
        match term {
            "session.prompt" => prompt_req(uid, Some("provider:openai")),
            "session.new" => request(
                Some(uid.into()),
                term,
                Some(&format!("/home/operator/sentinel-170-{case}")),
            ),
            "session.close" | "session.delete" => conv(uid, term, "active", uid.into()),
            "session.task" => task_req(uid, Some(AttrValue::Str("hobi".into()))),
            "tool.invoke" => build(uid, &["build"]),
            "web.fetch" | "web.search" => {
                let mut r = request(Some(uid.into()), term, None);
                r.resource.0.insert(
                    maknae_security::RESOURCE_WEB_TARGET,
                    AttrValue::Str("example.com:443".into()),
                );
                r.resource.0.insert(
                    maknae_security::RESOURCE_WEB_SITES,
                    AttrValue::Set(
                        [
                            format!("sentinel-566-{case}.example.com"),
                            "example.com".into(),
                        ]
                        .into(),
                    ),
                );
                r
            }
            _ => request(Some(uid.into()), term, None),
        }
    }

    const ALL_SESSION_GRANTS: &str = "roles:\n  admin:\n    allow: [\"session.prompt\", \"session.new\", \"session.close\", \"session.list\", \"session.delete\"]\n  user:\n    allow: [\"session.*\"]\ndestinations:\n  admin:\n    allow: [\"provider:openai\"]\n  user:\n    allow: [\"provider:openai\"]\n";

    fn grant_cite(role: &'static str, term: &str) -> Option<Cited> {
        Some(Cited::Grant {
            role,
            term: term.into(),
            effect: Effect::Allow,
        })
    }

    fn deny(reason: &str) -> Verdict {
        Verdict::Deny {
            reason: reason.into(),
        }
    }

    #[test]
    fn tool_catalog_citing_a_conversation_is_held_to_its_owner() {
        let lp = lp_170(
            "catalog-owner",
            "roles:\n  admin:\n    allow: [\"tool.catalog\"]\n  user:\n    allow: [\"tool.catalog\"]\n",
        );
        for uid in [S170_ADMIN, S170_USER] {
            let decide = |r: &SecRequest| decide_loaded(&lp, &principal(), r);
            assert_eq!(
                decide(&request(Some(uid.into()), "tool.catalog", None)),
                permit_with_audit(),
                "{uid}"
            );
            assert_eq!(
                decide(&conv(uid, "tool.catalog", CONVERSATION_ACTIVE, uid.into())),
                permit_with_audit(),
                "{uid}"
            );
            assert_eq!(
                decide(&conv(uid, "tool.catalog", CONVERSATION_ACTIVE, 4242)),
                deny(FOREIGN),
                "{uid}"
            );
            assert_eq!(
                decide(&conv(uid, "tool.catalog", CONVERSATION_UNKNOWN, uid.into())),
                deny(NOT_ACTIVE),
                "{uid}"
            );
            assert!(
                matches!(
                    decide(&conv(uid, "tool.catalog", "error", uid.into())),
                    Verdict::Indeterminate
                ),
                "{uid}"
            );
        }
    }

    #[test]
    fn each_session_term_is_decided_by_its_arm() {
        let lp = lp_170("arm", ALL_SESSION_GRANTS);
        for (uid, role, written) in [
            (S170_ADMIN, "admin", None),
            (S170_USER, "user", Some("session.*")),
        ] {
            for term in SESSION_TERMS {
                let d = decide_loaded_cited(&lp, &principal(), &granted_req(uid, term, "arm"));
                assert_eq!(d.verdict, permit_with_audit(), "{role} {term}");
                assert_eq!(
                    d.cited,
                    grant_cite(role, written.unwrap_or(term)),
                    "{role} {term}"
                );
            }
        }
    }

    #[test]
    fn ungranted_session_terms_answer_no_rule() {
        let lp = lp_170("ungranted", "");
        for (uid, role) in [(S170_ADMIN, "admin"), (S170_USER, "user")] {
            for term in SESSION_TERMS.into_iter().chain(["session.prompt"]) {
                assert_eq!(
                    decide_loaded(&lp, &principal(), &granted_req(uid, term, "ungranted")),
                    Verdict::NotApplicable {
                        note: Some(format!("role {role}: no rule for {term}"))
                    },
                    "{role} {term}"
                );
            }
        }
        let denied = lp_170(
            "denied",
            "roles:\n  user:\n    allow: [\"session.*\"]\n    deny: [\"session.list\", \"session.close\"]\n",
        );
        for term in ["session.list", "session.close"] {
            let d = decide_loaded_cited(
                &denied,
                &principal(),
                &granted_req(S170_USER, term, "denied"),
            );
            assert_eq!(d.verdict, deny(&format!("denied by role grant {term}")));
            assert_eq!(
                d.cited,
                Some(Cited::Grant {
                    role: "user",
                    term: term.into(),
                    effect: Effect::Deny
                })
            );
        }
    }

    #[test]
    fn session_new_is_decided_by_the_grant_alone_wherever_its_cwd() {
        let lp = lp_170("new", ALL_SESSION_GRANTS);
        let at = |path: Option<&str>| request(Some(S170_USER.into()), "session.new", path);
        for path in [
            Some("/home/operator/sentinel-170-new"),
            Some("/home/operator/.ssh/sentinel-170-new"),
            Some("/srv/sentinel-170-new"),
            Some("/home/operator/../sentinel-170-new"),
            None,
        ] {
            let d = decide_loaded_cited(&lp, &principal(), &at(path));
            assert_eq!(d.verdict, permit_with_audit(), "{path:?}");
            assert_eq!(d.cited, grant_cite("user", "session.*"), "{path:?}");
        }
        let denied = lp_170(
            "new-denied",
            "roles:\n  user:\n    allow: [\"session.close\", \"session.new\"]\n    deny: [\"session.new\"]\n",
        );
        assert_eq!(
            decide_loaded(&denied, &principal(), &at(Some("/srv/sentinel-170-new"))),
            deny("denied by role grant session.new")
        );
        let mut remote = at(Some("/home/operator/sentinel-170-new"));
        remote.context.0.insert(
            maknae_security::CONTEXT_DAC_LANE,
            AttrValue::Str("remote".into()),
        );
        assert_eq!(
            decide_loaded(&lp, &principal(), &remote),
            deny("session.new requires a local subject")
        );
        remote.context = Context(Attributes::new());
        assert_eq!(
            decide_loaded(&lp, &principal(), &remote),
            deny("session.new requires a local subject")
        );
    }

    #[test]
    fn close_and_delete_are_owner_only() {
        let lp = lp_170("owner", ALL_SESSION_GRANTS);
        for uid in [S170_ADMIN, S170_USER] {
            for term in ["session.close", "session.delete"] {
                assert_eq!(
                    decide_loaded(&lp, &principal(), &conv(uid, term, "active", uid.into())),
                    permit_with_audit(),
                    "{uid} {term}"
                );
                assert_eq!(
                    decide_loaded(&lp, &principal(), &conv(uid, term, "active", S170_OTHER)),
                    deny("conversation belongs to another subject"),
                    "{uid} {term}"
                );
            }
        }
    }

    #[test]
    fn delete_of_an_archived_conversation_permits_on_the_grant() {
        let lp = lp_170("archived", ALL_SESSION_GRANTS);
        let d = decide_loaded_cited(
            &lp,
            &principal(),
            &conv(S170_USER, "session.delete", "unknown", S170_OTHER),
        );
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(d.cited, grant_cite("user", "session.*"));
        assert!(matches!(
            decide_loaded(
                &lp_170("archived-none", ""),
                &principal(),
                &conv(S170_USER, "session.delete", "unknown", S170_OTHER)
            ),
            Verdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn close_of_an_unknown_conversation_is_denied() {
        let lp = lp_170("unknown", ALL_SESSION_GRANTS);
        for owner in [S170_USER.into(), S170_OTHER] {
            assert_eq!(
                decide_loaded(
                    &lp,
                    &principal(),
                    &conv(S170_USER, "session.close", "unknown", owner)
                ),
                deny("conversation not active")
            );
        }
    }

    #[test]
    fn a_store_error_is_indeterminate_never_permit() {
        let lp = lp_170("error", ALL_SESSION_GRANTS);
        let own = || Some(AttrValue::Int(S170_USER.into()));
        let state = |s: &str| Some(AttrValue::Str(s.into()));
        let reqs = |st: Option<AttrValue>, owner: Option<AttrValue>, ext: Option<AttrValue>| {
            let mut fs = request(
                Some(S170_USER.into()),
                "fs.read",
                Some("/home/operator/sentinel-170-error"),
            );
            fs = with_conversation(fs, st.clone(), owner.clone(), None);
            vec![
                with_conversation(
                    request(Some(S170_USER.into()), "session.close", None),
                    st.clone(),
                    owner.clone(),
                    None,
                ),
                with_conversation(
                    request(Some(S170_USER.into()), "session.delete", None),
                    st.clone(),
                    owner.clone(),
                    None,
                ),
                with_conversation(
                    bare_prompt(S170_USER, Some("provider:openai")),
                    st,
                    owner,
                    ext,
                ),
                fs,
            ]
        };
        let advance = || Some(AttrValue::Str("advance".into()));
        for (case, st, owner) in [
            ("error", state("error"), own()),
            ("unrecognised state", state("sentinel-170-state"), own()),
            ("state wrong type", Some(AttrValue::Int(1)), own()),
            (
                "owner wrong type",
                state("active"),
                Some(AttrValue::Str("1702".into())),
            ),
            ("owner absent", state("active"), None),
            ("owner without state", None, own()),
        ] {
            for r in reqs(st.clone(), owner.clone(), advance()) {
                assert_eq!(
                    decide_loaded(&lp, &principal(), &r),
                    Verdict::Indeterminate,
                    "{case}: {}",
                    r.action.0
                );
            }
        }
        for (case, ext) in [
            ("extends absent", None),
            ("extends wrong type", Some(AttrValue::Int(0))),
            (
                "extends unrecognised",
                Some(AttrValue::Str("sentinel-170-extends".into())),
            ),
        ] {
            let r = with_conversation(
                bare_prompt(S170_USER, Some("provider:openai")),
                state("active"),
                own(),
                ext,
            );
            assert_eq!(
                decide_loaded(&lp, &principal(), &r),
                Verdict::Indeterminate,
                "{case}"
            );
        }
        for term in ["session.close", "session.delete"] {
            assert_eq!(
                decide_loaded(
                    &lp,
                    &principal(),
                    &request(Some(S170_USER.into()), term, None)
                ),
                Verdict::Indeterminate,
                "{term} with no conversation"
            );
        }
    }

    #[test]
    fn close_does_not_imply_delete() {
        let lp = lp_170(
            "close-only",
            "roles:\n  user:\n    allow: [\"session.close\"]\n",
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &granted_req(S170_USER, "session.close", "close-only")
            ),
            permit_with_audit()
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &granted_req(S170_USER, "session.delete", "close-only")
            ),
            Verdict::NotApplicable {
                note: Some("role user: no rule for session.delete".into())
            }
        );
    }

    #[test]
    fn new_does_not_imply_list() {
        let lp = lp_170(
            "new-only",
            "roles:\n  user:\n    allow: [\"session.new\"]\n",
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &granted_req(S170_USER, "session.new", "new-only")
            ),
            permit_with_audit()
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &granted_req(S170_USER, "session.list", "new-only")
            ),
            Verdict::NotApplicable {
                note: Some("role user: no rule for session.list".into())
            }
        );
    }

    #[test]
    fn a_prompt_without_an_active_owned_extending_conversation_is_denied() {
        let lp = lp_170("prompt", ALL_SESSION_GRANTS);
        let state = |s: &str| Some(AttrValue::Str(s.into()));
        let mine = || Some(AttrValue::Int(S170_USER.into()));
        let advance = || state("advance");
        for (st, owner, ext, reason) in [
            (None, None, None, "prompt needs an active conversation"),
            (None, None, advance(), "prompt needs an active conversation"),
            (
                state("unknown"),
                mine(),
                advance(),
                "conversation not active",
            ),
            (state("unknown"), None, None, "conversation not active"),
            (
                state("active"),
                Some(AttrValue::Int(S170_OTHER)),
                advance(),
                "conversation belongs to another subject",
            ),
            (
                state("active"),
                mine(),
                state("rewrite"),
                "history rewrite refused",
            ),
        ] {
            for uid in [S170_ADMIN, S170_USER] {
                let owner = owner.clone().map(|o| match o {
                    AttrValue::Int(i) if i == i64::from(S170_USER) => AttrValue::Int(uid.into()),
                    o => o,
                });
                let r = with_conversation(
                    bare_prompt(uid, Some("provider:openai")),
                    st.clone(),
                    owner,
                    ext.clone(),
                );
                assert_eq!(
                    decide_loaded(&lp, &principal(), &r),
                    deny(reason),
                    "{uid} {reason}"
                );
            }
        }
    }

    #[test]
    fn a_prompt_retry_and_advance_are_permitted() {
        let lp = lp_170("extend", ALL_SESSION_GRANTS);
        for ext in ["retry", "advance"] {
            for uid in [S170_ADMIN, S170_USER] {
                let r = with_conversation(
                    bare_prompt(uid, Some("provider:openai")),
                    Some(AttrValue::Str("active".into())),
                    Some(AttrValue::Int(uid.into())),
                    Some(AttrValue::Str(ext.into())),
                );
                let d = decide_loaded_cited(&lp, &principal(), &r);
                assert_eq!(d.verdict, permit_with_audit(), "{uid} {ext}");
                assert!(matches!(d.cited, Some(Cited::Destination { .. })));
            }
        }
    }

    fn fs_read_170(owner: Option<i64>, state: Option<&str>) -> SecRequest {
        with_conversation(
            request(
                Some(S170_USER.into()),
                "fs.read",
                Some("/home/operator/sentinel-170-fs"),
            ),
            state.map(|s| AttrValue::Str(s.into())),
            owner.map(AttrValue::Int),
            None,
        )
    }

    #[test]
    fn fs_read_citing_a_foreign_conversation_is_denied() {
        let lp = lp_170("fs", ALL_SESSION_GRANTS);
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &fs_read_170(Some(S170_OTHER), Some("active"))
            ),
            deny("conversation belongs to another subject")
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &fs_read_170(Some(S170_USER.into()), Some("unknown"))
            ),
            deny("conversation not active")
        );
        assert_eq!(
            decide_loaded(
                &lp,
                &principal(),
                &fs_read_170(Some(S170_USER.into()), Some("active"))
            ),
            permit_with_audit()
        );
        let mut write = fs_read_170(Some(S170_OTHER), Some("active"));
        write.action.0 = "fs.write".into();
        write.context.0.insert(
            maknae_security::CONTEXT_FS_OPERATION,
            AttrValue::Str("write-existing".into()),
        );
        assert_eq!(
            decide_loaded(&lp, &principal(), &write),
            deny("conversation belongs to another subject")
        );
    }

    #[test]
    fn fs_read_without_a_conversation_is_unchanged() {
        let lp = lp_170("fs-none", ALL_SESSION_GRANTS);
        let d = decide_loaded_cited(&lp, &principal(), &fs_read_170(None, None));
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(
            d.cited,
            Some(Cited::Path {
                effect: Effect::Allow,
                source: "Read(~/**)".into()
            })
        );
        let mut denied = fs_read_170(None, None);
        denied.resource.0.insert(
            RESOURCE_PATH,
            AttrValue::Str("/home/operator/.ssh/sentinel-170-fs".into()),
        );
        assert_eq!(
            decide_loaded(&lp, &principal(), &denied),
            deny("denied by policy entry Read(~/.ssh/**)")
        );
    }

    #[test]
    fn adversary_is_denied_all_four_before_class() {
        let lp = lp_170("adversary", ALL_SESSION_GRANTS);
        for term in SESSION_TERMS.into_iter().chain(["session.prompt"]) {
            let d = decide_loaded_cited(
                &lp,
                &principal(),
                &granted_req(S170_ADVERSARY, term, "adversary"),
            );
            assert_eq!(
                d.verdict,
                deny("subject contained: role=adversary"),
                "{term}"
            );
            assert_eq!((d.role, d.cited), (Some("adversary"), None), "{term}");
            assert_eq!(
                decide_loaded(
                    &lp,
                    &principal(),
                    &granted_req(S170_GUEST, term, "adversary")
                ),
                Verdict::NotApplicable {
                    note: Some(format!("role guest: no rule for {term}"))
                },
                "{term}"
            );
        }
    }

    #[test]
    fn session_new_ignores_a_subjects_narrowed_permissions() {
        const NAME: &str = "sentinel-170-subject-narrowed-cwd";
        const UID: u32 = 1705;
        let policy = maknae_config::parse_authz(&format!(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\nroles:\n  user:\n    allow: [\"session.new\"]\nsubjects:\n  {NAME}:\n    permissions:\n      allow: [\"Read(~/docs/**)\"]\n"
        ))
        .unwrap();
        let lookups: crate::Lookups = [(NAME.to_string(), Some(UID))].into_iter().collect();
        let bindings = BTreeMap::from([("user".to_string(), vec![NAME.to_string()])]);
        let lp = LoadedPolicy {
            roles: Roles::File(resolve(&Some(bindings), &crate::found(&lookups)).unwrap()),
            action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
            destinations: crate::validate_destinations(&policy.destinations).unwrap(),
            subjects: crate::validate_subjects(&policy, &lookups).unwrap(),
            agents: AgentUids::default(),
            taskers: AgentTaskers::default(),
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        };
        let at = |path: &str| request(Some(UID.into()), "session.new", Some(path));
        for path in ["/home/operator/projects/x", "/home/operator/docs/x"] {
            let d = decide_loaded_cited(&lp, &principal(), &at(path));
            assert_eq!(d.verdict, permit_with_audit(), "{path}");
            assert_eq!(d.cited, grant_cite("user", "session.new"), "{path}");
        }
    }

    const HOBI_UID: u32 = 2001;
    const HUMAN_UID: u32 = 1002;
    const AGENT_SITE: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n  deny: [\"Read(~/.ssh/**)\"]\nroles:\n  admin:\n    allow: [\"admin.*\", \"session.prompt\", \"session.new\"]\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\ndestinations:\n  admin:\n    allow: [\"provider:openai\"]\n  user:\n    allow: [\"provider:openai\"]\n";

    fn lp_agent_over(role: &str, agent_policy: Option<&str>, enrolled: bool) -> LoadedPolicy {
        let policy = maknae_config::parse_authz(AGENT_SITE).unwrap();
        let lookups: crate::Lookups = [
            ("operator", OPERATOR_UID),
            ("hobi-svc", HOBI_UID),
            ("ursula", HUMAN_UID),
        ]
        .into_iter()
        .map(|(n, u)| (n.to_string(), Some(u)))
        .collect();
        let mut bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
        bindings.insert("admin".into(), vec!["operator".into()]);
        bindings
            .entry("user".into())
            .or_default()
            .push("ursula".into());
        if !role.is_empty() {
            bindings
                .entry(role.into())
                .or_default()
                .push("hobi-svc".into());
        }
        let mut subjects = crate::validate_subjects(&policy, &lookups).unwrap();
        let mut agents = AgentUids::default();
        if enrolled {
            let id = maknae_config::AgentId::parse("hobi").unwrap();
            let outcome = crate::AgentOutcome {
                load: maknae_config::AgentsLoad {
                    enrollments: Vec::new(),
                    policies: agent_policy
                        .map(|b| maknae_config::parse_agent_policy(&id, b).unwrap())
                        .into_iter()
                        .collect(),
                    skipped: Vec::new(),
                },
                enrolled: [(
                    id,
                    (HOBI_UID, "hobi-svc".into(), maknae_config::AgentRole::User),
                )]
                .into(),
                problems: Vec::new(),
                taskers: Default::default(),
                boards: Default::default(),
            };
            crate::agent_subjects(&outcome, &mut subjects).unwrap();
            agents.0.insert(HOBI_UID, "hobi".into());
        }
        LoadedPolicy {
            roles: Roles::File(resolve(&Some(bindings), &crate::found(&lookups)).unwrap()),
            action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
            destinations: crate::validate_destinations(&policy.destinations).unwrap(),
            subjects,
            agents,
            taskers: Default::default(),
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        }
    }

    fn lp_agent(role: &str, agent_policy: Option<&str>) -> LoadedPolicy {
        lp_agent_over(role, agent_policy, true)
    }

    fn on_channel(mut r: SecRequest, channel: Option<&str>, agent: Option<&str>) -> SecRequest {
        if let Some(c) = channel {
            r.subject
                .0
                .insert(maknae_security::SUBJECT_CHANNEL, AttrValue::Str(c.into()));
        }
        if let Some(a) = agent {
            r.subject
                .0
                .insert(maknae_security::SUBJECT_AGENT, AttrValue::Str(a.into()));
        }
        r
    }

    fn as_hobi(action: &str) -> SecRequest {
        on_channel(
            any_action(HOBI_UID, action),
            Some(maknae_security::CHANNEL_AGENT),
            Some("hobi"),
        )
    }

    #[test]
    fn an_agent_deny_decides_through_the_policys_fold() {
        let site = AGENT_SITE.replace(
            "deny: [\"Read(~/.ssh/**)\"]",
            "deny: [\"Read(~/.ssh/**)\", \"Read(~/tasks/Blocked/**)\"]",
        );
        for path in ["/Users/Hobi/tasks/blocked/x", "/Users/Hobi/.SSH/id_rsa"] {
            let mut lp = lp_agent(
                "user",
                Some("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n"),
            );
            lp.policy = maknae_config::parse_authz(&site).unwrap();
            let req = || {
                on_channel(
                    request(Some(i64::from(HOBI_UID)), "fs.read", Some(path)),
                    Some(maknae_security::CHANNEL_AGENT),
                    Some("hobi"),
                )
            };
            assert!(
                matches!(
                    read_at_home(&lp, req(), "/Users/Hobi"),
                    Verdict::Permit { .. }
                ),
                "{path}"
            );
            lp.fold = maknae_config::Fold::Case;
            assert!(
                matches!(
                    read_at_home(&lp, req(), "/Users/Hobi"),
                    Verdict::Deny { .. }
                ),
                "{path}"
            );
        }
    }

    fn admin_terms() -> impl Iterator<Item = &'static str> {
        GRANTABLE_ACTIONS
            .into_iter()
            .filter(|t| class_of(t) == Some(Class::Admin))
    }

    #[test]
    fn an_agent_with_admin_wildcard_in_its_policy_is_denied() {
        let lp = lp_agent(
            "user",
            Some("schema_version: 1\nactions:\n  allow: [\"admin.*\"]\n"),
        );
        let d = decide_loaded_cited(&lp, &principal(), &as_hobi("admin.status"));
        assert_eq!(
            d.verdict,
            deny("agent hobi: admin.status is never permitted to an agent")
        );
        assert_eq!(d.role, Some("user"));
    }

    #[test]
    fn an_agent_bound_to_admin_with_a_role_grant_is_still_denied() {
        let lp = lp_agent("admin", None);
        for term in admin_terms() {
            let d = decide_loaded_cited(&lp, &principal(), &as_hobi(term));
            assert!(
                matches!(&d.verdict, Verdict::Deny { reason } if reason.contains("hobi")),
                "{term}: {d:?}"
            );
            let human = decide_loaded_cited(&lp, &principal(), &any_action(OPERATOR_UID, term));
            assert_eq!(human.verdict, permit_with_audit(), "{term}");
        }
    }

    #[test]
    fn an_agent_is_denied_board_manage_whatever_its_role_or_actions_say() {
        let granting = AGENT_SITE
            .replace(
                "allow: [\"admin.*\", \"session.prompt\", \"session.new\"]",
                "allow: [\"admin.*\", \"session.prompt\", \"session.new\", \"board.manage\"]",
            )
            .replace(
                "allow: [\"session.prompt\", \"session.new\"]\ndestinations",
                "allow: [\"session.prompt\", \"session.new\", \"board.manage\"]\ndestinations",
            );
        let allowing =
            Some("schema_version: 1\nactions:\n  allow: [\"board.manage\", \"board.*\"]\n");
        for (role, reason) in [
            (
                "user",
                "agent hobi: board.manage is never permitted to an agent",
            ),
            (
                "guest",
                "agent hobi: board.manage is never permitted to an agent",
            ),
            ("admin", "agent hobi: an agent never holds admin"),
            ("adversary", "subject contained: role=adversary"),
        ] {
            let mut lp = lp_agent(role, allowing);
            lp.policy = maknae_config::parse_authz(&granting).unwrap();
            lp.action_grants = crate::validate_grants(&lp.policy.action_grants).unwrap();
            let d = decide_loaded_cited(&lp, &principal(), &as_hobi("board.manage"));
            assert_eq!(d.verdict, deny(reason), "{role}");
            assert_eq!(d.role, Some(role), "{role}");
            assert!(d.cited.is_none(), "{role}");
            let off_channel =
                decide_loaded_cited(&lp, &principal(), &any_action(HOBI_UID, "board.manage"));
            assert!(
                matches!(off_channel.verdict, Verdict::Deny { .. }),
                "{role}: {off_channel:?}"
            );
        }
        let lp = {
            let mut lp = lp_agent("user", allowing);
            lp.policy = maknae_config::parse_authz(&granting).unwrap();
            lp.action_grants = crate::validate_grants(&lp.policy.action_grants).unwrap();
            lp
        };
        for uid in [OPERATOR_UID, HUMAN_UID] {
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &any_action(uid, "board.manage")).verdict,
                permit_with_audit(),
                "{uid}"
            );
        }
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &as_hobi("board.read")).verdict,
            Verdict::NotApplicable {
                note: Some("role user: no rule for board.read".into())
            },
            "the agent's actions list admits board.*; only the arm refuses board.manage"
        );
    }

    #[test]
    fn a_user_agent_may_ask_whoami() {
        let d = decide_loaded_cited(
            &lp_agent("user", None),
            &principal(),
            &as_hobi("admin.whoami"),
        );
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(d.role, Some("user"));
        let guest = lp_agent("guest", None);
        assert_eq!(
            decide_loaded_cited(&guest, &principal(), &as_hobi("admin.whoami")).verdict,
            permit_with_audit()
        );
        let human =
            decide_loaded_cited(&guest, &principal(), &any_action(HUMAN_UID, "admin.whoami"));
        assert!(
            matches!(human.verdict, Verdict::NotApplicable { .. }),
            "{human:?}"
        );
    }

    #[test]
    fn a_whoami_permit_follows_the_action_limit() {
        let lp = lp_agent(
            "user",
            Some("schema_version: 1\nactions:\n  allow: []\n  deny: [\"admin.*\"]\n"),
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &as_hobi("admin.whoami")).verdict,
            permit_with_audit()
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &as_hobi("session.list")).verdict,
            deny("subject hobi-svc: session.list is not in agents.hobi.policy.actions allow")
        );
    }

    #[test]
    fn an_enrolled_agent_resolving_to_admin_is_denied_everything() {
        let lp = lp_agent("admin", None);
        for action in ["admin.whoami", "liveness.ping", "session.prompt", "fs.read"] {
            let d = decide_loaded_cited(&lp, &principal(), &as_hobi(action));
            assert_eq!(
                d.verdict,
                deny("agent hobi: an agent never holds admin"),
                "{action}"
            );
            assert_eq!(d.role, Some("admin"), "{action}");
        }
    }

    #[test]
    fn the_pdp_refuses_an_agent_channel_request_whose_agent_names_another_uid() {
        let lp = lp_agent("user", None);
        let agent = Some(maknae_security::CHANNEL_AGENT);
        for (uid, named, reason) in [
            (
                HOBI_UID,
                Some("suga"),
                "agent channel: uid 2001 is not enrolled agent suga",
            ),
            (
                HOBI_UID,
                None,
                "agent channel: uid 2001 is not enrolled agent (none)",
            ),
            (
                HUMAN_UID,
                Some("hobi"),
                "agent channel: uid 1002 is not enrolled agent hobi",
            ),
        ] {
            let d = decide_loaded_cited(
                &lp,
                &principal(),
                &on_channel(any_action(uid, "liveness.ping"), agent, named),
            );
            assert_eq!(
                d,
                Decided {
                    verdict: deny(reason),
                    role: None,
                    cited: None
                },
                "{uid} {named:?}"
            );
        }
        let mut wrong_type = any_action(HOBI_UID, "liveness.ping");
        wrong_type.subject.0.insert(
            maknae_security::SUBJECT_CHANNEL,
            AttrValue::Str("agent".into()),
        );
        wrong_type
            .subject
            .0
            .insert(maknae_security::SUBJECT_AGENT, AttrValue::Int(2001));
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &wrong_type).verdict,
            deny("agent channel: uid 2001 is not enrolled agent (none)")
        );
    }

    #[test]
    fn an_agent_uid_on_the_client_channel_is_denied() {
        for role in ["user", "guest", "admin", "adversary"] {
            let lp = lp_agent(role, None);
            for channel in [Some(maknae_security::CHANNEL_CLIENT), None] {
                for action in ["liveness.ping", "admin.whoami"] {
                    let d = decide_loaded_cited(
                        &lp,
                        &principal(),
                        &on_channel(any_action(HOBI_UID, action), channel, Some("hobi")),
                    );
                    assert_eq!(
                        d,
                        Decided {
                            verdict: deny("agent hobi: not on the agent channel"),
                            role: None,
                            cited: None
                        },
                        "{role} {channel:?} {action}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_human_on_the_agent_channel_is_denied() {
        let lp = lp_agent("user", None);
        for uid in [HUMAN_UID, OPERATOR_UID, OTHER_UID] {
            let d = decide_loaded_cited(
                &lp,
                &principal(),
                &on_channel(
                    any_action(uid, "liveness.ping"),
                    Some(maknae_security::CHANNEL_AGENT),
                    None,
                ),
            );
            assert_eq!(
                d.verdict,
                deny(&format!(
                    "agent channel: uid {uid} is not enrolled agent (none)"
                )),
                "{uid}"
            );
            assert_eq!(d.role, None, "{uid}");
        }
    }

    #[test]
    fn an_unrecognised_channel_is_denied() {
        let lp = lp_agent("user", None);
        for uid in [HUMAN_UID, HOBI_UID] {
            let mut r = any_action(uid, "liveness.ping");
            r.subject.0.insert(
                maknae_security::SUBJECT_CHANNEL,
                AttrValue::Str("remote".into()),
            );
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &r).verdict,
                deny(&format!("channel: uid {uid} arrived on no known channel")),
                "{uid}"
            );
            r.subject
                .0
                .insert(maknae_security::SUBJECT_CHANNEL, AttrValue::Int(1));
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &r).verdict,
                deny(&format!("channel: uid {uid} arrived on no known channel")),
                "{uid}"
            );
        }
    }

    #[test]
    fn a_contained_agent_is_reported_contained() {
        let lp = lp_agent("adversary", None);
        assert_eq!(
            agent_arm(
                &lp.agents,
                HOBI_UID,
                Role::Adversary,
                &as_hobi("admin.whoami")
            ),
            Some(deny("subject contained: role=adversary"))
        );
        for action in ["liveness.ping", "admin.whoami", "admin.status"] {
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &as_hobi(action)),
                Decided {
                    verdict: deny("subject contained: role=adversary"),
                    role: Some("adversary"),
                    cited: None
                },
                "{action}"
            );
        }
    }

    #[test]
    fn the_arm_leaves_session_and_fs_to_their_own_arms() {
        let lp = lp_agent(
            "user",
            Some("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\nactions:\n  allow: [\"fs.read\", \"session.prompt\"]\n"),
        );
        let read = decide_loaded_cited(&lp, &principal(), &as_hobi("fs.read"));
        assert_eq!(read.verdict, permit_with_audit());
        assert_eq!(
            read.cited,
            Some(Cited::AgentPath {
                agent: "hobi".into(),
                effect: Effect::Allow,
                source: "Read(~/**)".into()
            })
        );
        let prompt = decide_loaded_cited(&lp, &principal(), &as_hobi("session.prompt"));
        assert_eq!(prompt.verdict, permit_with_audit());
        assert_eq!(
            prompt.cited,
            Some(Cited::Destination {
                role: "user",
                destination: "provider:openai".into()
            })
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &as_hobi("fs.write")).verdict,
            deny("subject hobi-svc: fs.write is not in agents.hobi.policy.actions allow")
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &as_hobi("liveness.ping")).verdict,
            permit_with_audit()
        );
    }

    #[test]
    fn requests_without_a_channel_attribute_are_unchanged_for_non_agents() {
        let with = lp_agent("user", None);
        let without = lp_agent_over("", None, false);
        for uid in [HUMAN_UID, OPERATOR_UID, OTHER_UID] {
            for action in [
                "liveness.ping",
                "admin.whoami",
                "admin.status",
                "session.prompt",
                "session.new",
                "fs.read",
            ] {
                let bare = any_action(uid, action);
                let today = decide_loaded_cited(&without, &principal(), &bare);
                assert_eq!(
                    decide_loaded_cited(&with, &principal(), &bare),
                    today,
                    "{uid} {action}"
                );
                let client = on_channel(bare, Some(maknae_security::CHANNEL_CLIENT), None);
                assert_eq!(
                    decide_loaded_cited(&with, &principal(), &client),
                    today,
                    "{uid} {action} client"
                );
            }
        }
        assert_eq!(
            decide_loaded_cited(&with, &principal(), &any_action(HUMAN_UID, "session.new")).verdict,
            permit_with_audit()
        );
    }

    #[test]
    fn an_agents_session_new_is_decided_by_its_role() {
        for policy in [
            None,
            Some("schema_version: 1\n"),
            Some("schema_version: 1\nactions:\n  allow: [\"session.prompt\"]\n"),
            Some("schema_version: 1\nactions:\n  allow: []\n"),
        ] {
            for role in ["user", "guest"] {
                let lp = lp_agent(role, policy);
                let d = decide_loaded_cited(&lp, &principal(), &as_hobi("session.new"));
                let want = match role {
                    "user" => permit_with_audit(),
                    _ => Verdict::NotApplicable {
                        note: Some(format!("role {role}: no rule for session.new")),
                    },
                };
                assert_eq!(d.verdict, want, "{role} {policy:?}");
                assert_eq!(d.role, Some(role), "{policy:?}");
            }
        }
    }

    #[test]
    fn session_new_is_subject_limitable_and_role_grantable() {
        let site = format!(
            "{SUBJECT_SITE}{}",
            sentinel_entry("    actions:\n      allow: [\"session.new\"]\n")
        );
        let policy = maknae_config::parse_authz(&site).unwrap();
        let subjects = crate::validate_subjects(&policy, &subject_lookups()).unwrap();
        assert!(subjects
            .get(SENTINEL_UID)
            .unwrap()
            .actions
            .as_ref()
            .unwrap()
            .allow
            .contains_key("session.new"));
        for role in ["user", "admin"] {
            let body = format!("schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  {role}:\n    allow: [\"session.new\"]\n");
            let policy = maknae_config::parse_authz(&body).unwrap();
            assert!(
                crate::validate_grants(&policy.action_grants).is_ok(),
                "{role}"
            );
        }
        assert!(GRANTABLE_ACTIONS.contains(&"session.new"));
    }

    #[test]
    fn the_agent_arm_abstains_for_a_uid_that_is_not_an_enrolled_agent() {
        let lp = lp_agent("user", None);
        for role in [Role::Admin, Role::User, Role::Guest, Role::Adversary] {
            for action in ["admin.status", "session.new", "liveness.ping"] {
                let req = any_action(HUMAN_UID, action);
                assert_eq!(
                    agent_arm(&lp.agents, HUMAN_UID, role, &req),
                    None,
                    "{role:?} {action}"
                );
            }
        }
    }

    const JIN_UID: u32 = 2002;
    const GWEN_UID: u32 = 1003;
    const TASK_ROLES: &str =
        "roles:\n  admin:\n    allow: [\"session.task\"]\n  user:\n    allow: [\"session.task\"]\n";

    fn lp_task(site: &str, hobi_taskers: Option<&[u32]>) -> LoadedPolicy {
        let policy = maknae_config::parse_authz(&format!(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n{site}"
        ))
        .unwrap();
        let lookups: crate::Lookups = [
            ("operator", OPERATOR_UID),
            ("ursula", HUMAN_UID),
            ("gwen", GWEN_UID),
            ("hobi-svc", HOBI_UID),
            ("jin-svc", JIN_UID),
        ]
        .into_iter()
        .map(|(n, u)| (n.to_string(), Some(u)))
        .collect();
        let bindings: BTreeMap<String, Vec<String>> = [
            ("admin", vec!["operator"]),
            ("user", vec!["ursula", "hobi-svc", "jin-svc"]),
            ("guest", vec!["gwen"]),
        ]
        .into_iter()
        .map(|(r, n)| (r.to_string(), n.into_iter().map(String::from).collect()))
        .collect();
        let mut subjects = crate::validate_subjects(&policy, &lookups).unwrap();
        let enrolled = [("hobi", HOBI_UID, "hobi-svc"), ("jin", JIN_UID, "jin-svc")];
        let outcome = crate::AgentOutcome {
            load: maknae_config::AgentsLoad::default(),
            enrolled: enrolled
                .iter()
                .map(|(id, uid, account)| {
                    (
                        maknae_config::AgentId::parse(id).unwrap(),
                        (*uid, account.to_string(), maknae_config::AgentRole::User),
                    )
                })
                .collect(),
            problems: Vec::new(),
            taskers: Default::default(),
            boards: Default::default(),
        };
        crate::agent_subjects(&outcome, &mut subjects).unwrap();
        let mut agents = AgentUids::default();
        let mut taskers = AgentTaskers::default();
        for (id, uid, _) in enrolled {
            agents.0.insert(uid, id.into());
            taskers.0.insert(id.into(), None);
        }
        taskers.0.insert(
            "hobi".into(),
            hobi_taskers.map(|l| l.iter().copied().collect()),
        );
        LoadedPolicy {
            roles: Roles::File(resolve(&Some(bindings), &crate::found(&lookups)).unwrap()),
            action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
            destinations: crate::validate_destinations(&policy.destinations).unwrap(),
            subjects,
            agents,
            taskers,
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        }
    }

    fn task_req(uid: u32, target: Option<AttrValue>) -> SecRequest {
        let mut r = request(Some(i64::from(uid)), "session.task", None);
        r.context.0.insert(
            maknae_security::CONTEXT_TASK_OP,
            AttrValue::Str("submit".into()),
        );
        if let Some(t) = target {
            r.resource.0.insert(maknae_security::RESOURCE_AGENT, t);
        }
        r
    }

    fn task_of(uid: u32, target: &str) -> SecRequest {
        let r = task_req(uid, Some(AttrValue::Str(target.into())));
        if uid == JIN_UID {
            on_channel(r, Some(maknae_security::CHANNEL_AGENT), Some("jin"))
        } else {
            r
        }
    }

    fn task_verdict(lp: &LoadedPolicy, uid: u32, target: &str) -> Verdict {
        decide_loaded_cited(lp, &principal(), &task_of(uid, target)).verdict
    }

    fn not_a_tasker(uid: u32) -> Verdict {
        deny(&format!("agent hobi: uid {uid} is not a tasker"))
    }

    #[test]
    fn a_user_with_the_grant_may_task_an_enrolled_agent() {
        let lp = lp_task(TASK_ROLES, None);
        for (uid, role) in [(HUMAN_UID, "user"), (OPERATOR_UID, "admin")] {
            let d = decide_loaded_cited(&lp, &principal(), &task_of(uid, "hobi"));
            assert_eq!(d.verdict, permit_with_audit(), "{role}");
            assert_eq!(d.role, Some(role));
            assert_eq!(
                d.cited,
                Some(Cited::Grant {
                    role: if role == "admin" { "admin" } else { "user" },
                    term: "session.task".into(),
                    effect: Effect::Allow,
                })
            );
        }
    }

    #[test]
    fn tasking_an_agent_that_is_not_enrolled_is_denied() {
        let lp = lp_task(TASK_ROLES, None);
        for target in ["ghost", "hobi-svc", ""] {
            assert_eq!(
                task_verdict(&lp, HUMAN_UID, target),
                deny(&format!("session.task: agent {target} is not enrolled")),
                "{target}"
            );
        }
        let d = decide_loaded_cited(&lp, &principal(), &task_req(HUMAN_UID, None));
        assert_eq!(d.verdict, deny("no agent on session.task"));
        let d = decide_loaded_cited(
            &lp,
            &principal(),
            &task_req(HUMAN_UID, Some(AttrValue::Int(i64::from(HOBI_UID)))),
        );
        assert_eq!(d.verdict, Verdict::Indeterminate);
    }

    #[test]
    fn tasking_without_the_grant_is_not_applicable() {
        let lp = lp_task("", None);
        for (uid, role) in [(HUMAN_UID, "user"), (OPERATOR_UID, "admin")] {
            let d = decide_loaded_cited(&lp, &principal(), &task_of(uid, "hobi"));
            assert_eq!(
                d.verdict,
                Verdict::NotApplicable {
                    note: Some(format!("role {role}: no rule for session.task"))
                }
            );
            assert_eq!(d.cited, None);
        }
        let lp = lp_task(
            "roles:\n  user:\n    allow: [\"session.*\"]\n    deny: [\"session.task\"]\n",
            None,
        );
        let d = decide_loaded_cited(&lp, &principal(), &task_of(HUMAN_UID, "hobi"));
        assert_eq!(d.verdict, deny("denied by role grant session.task"));
        assert_eq!(
            d.cited,
            Some(Cited::Grant {
                role: "user",
                term: "session.task".into(),
                effect: Effect::Deny,
            })
        );
        let lp = lp_task("roles:\n  admin:\n    allow: [\"session.task\"]\n", None);
        assert_eq!(
            task_verdict(&lp, HUMAN_UID, "hobi"),
            Verdict::NotApplicable {
                note: Some("role user: no rule for session.task".into())
            }
        );
    }

    #[test]
    fn a_guest_may_not_task() {
        let lp = lp_task(TASK_ROLES, None);
        let d = decide_loaded_cited(&lp, &principal(), &task_of(GWEN_UID, "hobi"));
        assert_eq!(
            d.verdict,
            Verdict::NotApplicable {
                note: Some("role guest: no rule for session.task".into())
            }
        );
        assert_eq!(d.role, Some("guest"));
    }

    #[test]
    fn a_subject_actions_limit_can_withhold_session_task() {
        let lp = lp_task(
            &format!(
                "{TASK_ROLES}subjects:\n  ursula:\n    actions:\n      allow: [\"session.prompt\", \"session.new\"]\n"
            ),
            None,
        );
        assert_eq!(
            task_verdict(&lp, HUMAN_UID, "hobi"),
            deny("subject ursula: session.task is not in subjects.ursula.actions allow")
        );
        assert_eq!(task_verdict(&lp, OPERATOR_UID, "hobi"), permit_with_audit());
        let lp = lp_task(
            &format!(
                "{TASK_ROLES}subjects:\n  ursula:\n    actions:\n      allow: [\"session.*\"]\n      deny: [\"session.task\"]\n"
            ),
            None,
        );
        assert_eq!(
            task_verdict(&lp, HUMAN_UID, "hobi"),
            deny(
                "subject ursula: session.task denied by subjects.ursula.actions entry session.task"
            )
        );
    }

    #[test]
    fn a_listed_tasker_is_permitted() {
        let lp = lp_task(TASK_ROLES, Some(&[HUMAN_UID]));
        assert_eq!(task_verdict(&lp, HUMAN_UID, "hobi"), permit_with_audit());
    }

    #[test]
    fn an_unlisted_user_is_refused() {
        let lp = lp_task(TASK_ROLES, Some(&[1500]));
        assert_eq!(
            task_verdict(&lp, HUMAN_UID, "hobi"),
            not_a_tasker(HUMAN_UID)
        );
        assert_eq!(
            task_verdict(&lp, OPERATOR_UID, "hobi"),
            not_a_tasker(OPERATOR_UID)
        );
    }

    #[test]
    fn an_unlisted_agent_is_refused() {
        let lp = lp_task(TASK_ROLES, Some(&[HUMAN_UID]));
        assert_eq!(task_verdict(&lp, JIN_UID, "hobi"), not_a_tasker(JIN_UID));
    }

    #[test]
    fn an_absent_taskers_list_permits_a_user() {
        let lp = lp_task(TASK_ROLES, None);
        assert_eq!(task_verdict(&lp, HUMAN_UID, "hobi"), permit_with_audit());
        assert_eq!(task_verdict(&lp, OPERATOR_UID, "hobi"), permit_with_audit());
    }

    #[test]
    fn an_absent_taskers_list_refuses_an_agent() {
        let lp = lp_task(TASK_ROLES, None);
        assert_eq!(task_verdict(&lp, JIN_UID, "hobi"), not_a_tasker(JIN_UID));
        assert_eq!(
            task_verdict(&lp, HUMAN_UID, "jin"),
            permit_with_audit(),
            "jin's own list is absent too"
        );
    }

    #[test]
    fn a_listed_agent_is_permitted() {
        let lp = lp_task(TASK_ROLES, Some(&[JIN_UID]));
        let d = decide_loaded_cited(&lp, &principal(), &task_of(JIN_UID, "hobi"));
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(d.role, Some("user"));
        assert_eq!(
            task_verdict(&lp, HUMAN_UID, "hobi"),
            not_a_tasker(HUMAN_UID)
        );
    }

    #[test]
    fn a_contained_agent_is_given_no_task() {
        let mut lp = lp_task(TASK_ROLES, None);
        assert_eq!(task_verdict(&lp, HUMAN_UID, "hobi"), permit_with_audit());
        let lookups: crate::Lookups = [
            ("operator", OPERATOR_UID),
            ("ursula", HUMAN_UID),
            ("hobi-svc", HOBI_UID),
            ("jin-svc", JIN_UID),
        ]
        .into_iter()
        .map(|(n, u)| (n.to_string(), Some(u)))
        .collect();
        let bindings: BTreeMap<String, Vec<String>> = [
            ("admin", vec!["operator"]),
            ("user", vec!["ursula", "jin-svc"]),
            ("adversary", vec!["hobi-svc"]),
        ]
        .into_iter()
        .map(|(r, n)| (r.to_string(), n.into_iter().map(String::from).collect()))
        .collect();
        lp.roles = Roles::File(resolve(&Some(bindings), &crate::found(&lookups)).unwrap());
        for uid in [HUMAN_UID, OPERATOR_UID] {
            assert_eq!(
                task_verdict(&lp, uid, "hobi"),
                deny("session.task: agent hobi is contained"),
                "{uid}"
            );
        }
        assert_eq!(
            task_verdict(&lp, HUMAN_UID, "jin"),
            permit_with_audit(),
            "another agent is still tasked"
        );
    }

    #[test]
    fn an_empty_taskers_list_refuses_everyone() {
        let lp = lp_task(TASK_ROLES, Some(&[]));
        for uid in [HUMAN_UID, OPERATOR_UID, JIN_UID] {
            assert_eq!(task_verdict(&lp, uid, "hobi"), not_a_tasker(uid), "{uid}");
        }
    }

    fn on_task(op: Option<&str>, owned: Option<AttrValue>, state: Option<&str>) -> SecRequest {
        let mut r = request(Some(i64::from(HUMAN_UID)), "session.task", None);
        if let Some(op) = op {
            r.context
                .0
                .insert(maknae_security::CONTEXT_TASK_OP, AttrValue::Str(op.into()));
        }
        if let Some(o) = owned {
            r.resource.0.insert(maknae_security::RESOURCE_TASK_OWNED, o);
        }
        if let Some(st) = state {
            r.resource.0.insert(
                maknae_security::RESOURCE_TASK_STATE,
                AttrValue::Str(st.into()),
            );
        }
        r
    }

    fn on_task_verdict(op: &str, owned: bool, state: &str) -> Verdict {
        let lp = lp_task(TASK_ROLES, None);
        decide_loaded_cited(
            &lp,
            &principal(),
            &on_task(Some(op), Some(AttrValue::Bool(owned)), Some(state)),
        )
        .verdict
    }

    #[test]
    fn each_task_op_acts_only_on_its_own_tasks_in_the_state_it_needs() {
        let permits = |op: &str, state: &str| {
            matches!(on_task_verdict(op, true, state), Verdict::Permit { .. })
        };
        for (op, allowed) in [
            ("add", &["working"][..]),
            ("stop", &["working"][..]),
            ("drop", &["queued"][..]),
            ("status", &["queued", "working", "reported", "closed"][..]),
        ] {
            for state in ["queued", "working", "reported", "closed"] {
                assert_eq!(
                    permits(op, state),
                    allowed.contains(&state),
                    "{op} on a {state} task"
                );
                if !allowed.contains(&state) {
                    assert_eq!(
                        on_task_verdict(op, true, state),
                        deny(&format!("session.task: the task is {state}"))
                    );
                }
                assert_eq!(
                    on_task_verdict(op, false, "none"),
                    deny("session.task: the task is not the caller's"),
                    "{op}"
                );
            }
            assert_eq!(on_task_verdict(op, true, "none"), Verdict::Indeterminate);
            let lp = lp_task(TASK_ROLES, None);
            for (owned, state) in [
                (None, Some("working")),
                (Some(AttrValue::Str("true".into())), Some("working")),
                (Some(AttrValue::Bool(true)), None),
                (Some(AttrValue::Bool(true)), Some("Working")),
            ] {
                assert_eq!(
                    decide_loaded_cited(&lp, &principal(), &on_task(Some(op), owned, state))
                        .verdict,
                    Verdict::Indeterminate,
                    "{op}"
                );
            }
        }
    }

    #[test]
    fn a_missing_unknown_or_unbuilt_task_op_is_indeterminate() {
        let lp = lp_task(TASK_ROLES, None);
        for op in [None, Some("Submit"), Some("")] {
            let mut r = on_task(op, Some(AttrValue::Bool(true)), Some("working"));
            r.resource.0.insert(
                maknae_security::RESOURCE_AGENT,
                AttrValue::Str("hobi".into()),
            );
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &r).verdict,
                Verdict::Indeterminate,
                "{op:?}"
            );
        }
        let lp = lp_task("", None);
        assert!(matches!(
            decide_loaded_cited(&lp, &principal(), &on_task(None, None, None)).verdict,
            Verdict::NotApplicable { .. }
        ));
    }

    fn holding(op: &str, held: Option<AttrValue>) -> SecRequest {
        let mut r = as_hobi("session.task");
        r.context
            .0
            .insert(maknae_security::CONTEXT_TASK_OP, AttrValue::Str(op.into()));
        if let Some(h) = held {
            r.resource.0.insert(maknae_security::RESOURCE_TASK_HELD, h);
        }
        r
    }

    const TASK_DENIED: &str =
        "schema_version: 1\nactions:\n  allow: [\"fs.read\"]\n  deny: [\"session.task\"]\n";

    #[test]
    fn claim_and_report_come_with_holding_whatever_the_agents_limits_say() {
        for role in ["user", "guest"] {
            let lp = lp_agent(role, Some(TASK_DENIED));
            let decided = |r: &SecRequest| decide_loaded_cited(&lp, &principal(), r);
            let d = decided(&holding("claim", None));
            assert_eq!(d.verdict, permit_with_audit(), "{role}");
            assert_eq!((d.role, d.cited), (Some(role), None));
            assert_eq!(
                decided(&holding("report", Some(AttrValue::Bool(true)))).verdict,
                permit_with_audit(),
                "{role}"
            );
            assert_eq!(
                decided(&holding("report", Some(AttrValue::Bool(false)))).verdict,
                deny("agent hobi: report cites no working task of its own")
            );
            for held in [None, Some(AttrValue::Str("true".into()))] {
                assert_eq!(
                    decided(&holding("report", held)).verdict,
                    Verdict::Indeterminate
                );
            }
            let mut submit = holding("submit", Some(AttrValue::Bool(true)));
            submit.resource.0.insert(
                maknae_security::RESOURCE_AGENT,
                AttrValue::Str("hobi".into()),
            );
            assert_eq!(
                decided(&submit).verdict,
                deny("subject hobi-svc: session.task denied by agents.hobi.policy.actions entry session.task"),
                "holding grants no submission"
            );
        }
    }

    #[test]
    fn claim_and_report_are_denied_off_the_agent_channel_and_to_an_admin_agent() {
        for op in ["claim", "report"] {
            let held = Some(AttrValue::Bool(true));
            let lp = lp_task(TASK_ROLES, None);
            for uid in [HUMAN_UID, OPERATOR_UID, GWEN_UID] {
                let mut r = on_task(Some(op), None, None);
                r.subject
                    .0
                    .insert(SUBJECT_UID, AttrValue::Int(i64::from(uid)));
                r.resource
                    .0
                    .insert(maknae_security::RESOURCE_TASK_HELD, AttrValue::Bool(true));
                assert_eq!(
                    decide_loaded_cited(&lp, &principal(), &r).verdict,
                    deny(&format!(
                        "session.task: {op} is an enrolled agent's, on the agent channel"
                    )),
                    "{op} by uid {uid}"
                );
            }
            let lp = lp_agent("user", None);
            let mut off = holding(op, held.clone());
            off.subject.0.insert(
                maknae_security::SUBJECT_CHANNEL,
                AttrValue::Str(maknae_security::CHANNEL_CLIENT.into()),
            );
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &off).verdict,
                deny("agent hobi: not on the agent channel")
            );
            let lp = lp_agent("admin", None);
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &holding(op, held.clone())).verdict,
                deny("agent hobi: an agent never holds admin")
            );
            let lp = lp_agent("adversary", None);
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &holding(op, held)).verdict,
                deny("subject contained: role=adversary")
            );
        }
        assert_eq!(
            holding_arm(
                &AgentUids::default(),
                HUMAN_UID,
                Role::Adversary,
                &holding("claim", None)
            ),
            Some(deny(
                "session.task: claim is an enrolled agent's, on the agent channel"
            ))
        );
        let lp = lp_agent("user", None);
        assert_eq!(
            holding_arm(
                &lp.agents,
                HOBI_UID,
                Role::Adversary,
                &holding("claim", None)
            ),
            Some(deny("subject contained: role=adversary"))
        );
        assert_eq!(
            holding_arm(&lp.agents, HOBI_UID, Role::User, &as_hobi("session.prompt")),
            None
        );
        assert_eq!(
            decide_task(
                &lp_task(TASK_ROLES, None),
                &on_task(Some("claim"), None, None),
                "user",
                HUMAN_UID,
                OPERATOR_UID
            )
            .0,
            Verdict::Indeterminate,
            "the tasker arm never decides a holding verb"
        );
    }

    #[test]
    fn list_and_collect_need_only_a_well_formed_agent_name() {
        let lp = lp_task(TASK_ROLES, None);
        for op in ["list", "collect"] {
            let with = |agent: Option<AttrValue>| {
                let mut r = on_task(Some(op), None, None);
                if let Some(a) = agent {
                    r.resource.0.insert(maknae_security::RESOURCE_AGENT, a);
                }
                decide_loaded_cited(&lp, &principal(), &r).verdict
            };
            assert!(matches!(
                with(Some(AttrValue::Str("hobi".into()))),
                Verdict::Permit { .. }
            ));
            assert!(
                matches!(
                    with(Some(AttrValue::Str("gone-agent".into()))),
                    Verdict::Permit { .. }
                ),
                "an agent no longer enrolled still lets its tasker collect"
            );
            assert_eq!(
                with(Some(AttrValue::Str("Not An Agent".into()))),
                deny("session.task: the agent name is not an agent id")
            );
            assert_eq!(with(None), deny("no agent on session.task"));
            assert_eq!(with(Some(AttrValue::Int(1))), Verdict::Indeterminate);
        }
    }

    #[test]
    fn taskers_admit_holds_the_default() {
        let listed: std::collections::BTreeSet<u32> = [5, 7].into();
        for agent in [false, true] {
            assert!(taskers_admit(Some(&listed), 5, agent));
            assert!(!taskers_admit(Some(&listed), 6, agent));
            assert!(!taskers_admit(Some(&Default::default()), 5, agent));
        }
        assert!(taskers_admit(None, 5, false));
        assert!(!taskers_admit(None, 5, true));
    }

    #[test]
    fn a_target_with_no_taskers_entry_is_indeterminate() {
        let mut lp = lp_task(TASK_ROLES, None);
        lp.taskers.0.remove("hobi");
        assert_eq!(task_verdict(&lp, HUMAN_UID, "hobi"), Verdict::Indeterminate);
    }

    const TOOL_ADMIN: u32 = 1101;
    const TOOL_USER: u32 = 1102;
    const TOOL_GUEST: u32 = 1103;
    const TOOLS_674: &str = "schema_version: 1\ncredential_classes:\n  sentinel-674-vault-class:\n    kind: vault-child-token\n    delivery: [\"env:VAULT_TOKEN\"]\n  sentinel-674-app:\n    kind: github-app-installation\n    source: minted-per-task\n    narrowing: provider\n    minting: trust-plane\n    app: sentinel-674-app\ntools:\n  sentinel-674-app:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    credential: sentinel-674-app\n    commands:\n      gh:\n        subcommands: [\"pr view *\"]\n  sentinel-674-build:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo:\n        subcommands: [\"build *\", \"test *\"]\n        deny_args: [\"--config*\", \"-Z*\"]\n  sentinel-674-bound:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    binds: { git: { resolver: git } }\n    commands:\n      git:\n        subcommands: [\"status\"]\n  sentinel-674-vault:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    credential: sentinel-674-vault-class\n    commands:\n      vault:\n        subcommands: [\"read *\"]\n  sentinel-674-off:\n    enabled: false\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo:\n        subcommands: [\"build *\"]\n";
    const TOOL_SITE_ALLOW: &str = "permissions:\n  allow: [\"Tool(sentinel-674-build cargo build *)\", \"Tool(sentinel-674-build cargo test *)\", \"Tool(sentinel-674-bound git status)\", \"Tool(sentinel-674-vault vault read *)\", \"Tool(sentinel-674-off cargo build *)\", \"Tool(sentinel-674-app gh pr view *)\"]\n";

    fn tool_grants(allow: &[&str], deny: &[&str]) -> ActionGrants {
        let invoke = |roles: &[&str], role: &str| {
            if roles.contains(&role) {
                "\"tool.invoke\""
            } else {
                ""
            }
        };
        let roles: String = ["admin", "user"]
            .into_iter()
            .map(|role| {
                format!(
                    "  {role}:\n    allow: [{}]\n    deny: [{}]\n",
                    invoke(allow, role),
                    invoke(deny, role)
                )
            })
            .collect();
        let policy =
            maknae_config::parse_authz(&format!("schema_version: 1\nroles:\n{roles}")).unwrap();
        crate::validate_grants(&policy.action_grants).unwrap()
    }

    fn lp_tool(body: &str, allow: &[&str], deny: &[&str]) -> LoadedPolicy {
        let policy = maknae_config::parse_authz(&format!("schema_version: 1\n{body}")).unwrap();
        let lookups: crate::Lookups = [
            ("tadmin", TOOL_ADMIN),
            ("tuser", TOOL_USER),
            ("tguest", TOOL_GUEST),
            ("tadversary", TOOL_ADVERSARY),
        ]
        .into_iter()
        .map(|(n, u)| (n.to_string(), Some(u)))
        .collect();
        let bindings: BTreeMap<String, Vec<String>> = [
            ("admin", "tadmin"),
            ("user", "tuser"),
            ("guest", "tguest"),
            ("adversary", "tadversary"),
        ]
        .into_iter()
        .map(|(r, n)| (r.to_string(), vec![n.to_string()]))
        .collect();
        LoadedPolicy {
            roles: Roles::File(resolve(&Some(bindings), &crate::found(&lookups)).unwrap()),
            action_grants: tool_grants(allow, deny),
            destinations: DestinationGrants::default(),
            subjects: crate::validate_subjects(&policy, &lookups).unwrap(),
            agents: Default::default(),
            taskers: Default::default(),
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_674).unwrap()),
            fold: maknae_config::Fold::None,
        }
    }

    fn tool_req(uid: u32, entry: &str, program: &str, argv: &[&str]) -> SecRequest {
        let mut r = request(Some(i64::from(uid)), "tool.invoke", None);
        let res = &mut r.resource.0;
        res.insert(
            maknae_security::RESOURCE_TOOL_ENTRY,
            AttrValue::Str(entry.into()),
        );
        res.insert(
            maknae_security::RESOURCE_TOOL_PROGRAM,
            AttrValue::Str(program.into()),
        );
        res.insert(
            maknae_security::RESOURCE_TOOL_ARGV,
            AttrValue::List(argv.iter().map(|a| a.to_string()).collect()),
        );
        res.insert(
            maknae_security::RESOURCE_BINDING_KINDS,
            AttrValue::Set(Default::default()),
        );
        res.insert(
            maknae_security::RESOURCE_TOOL_MODE,
            AttrValue::Str(maknae_security::TOOL_MODE_POSITIONAL.into()),
        );
        r
    }

    fn build(uid: u32, argv: &[&str]) -> SecRequest {
        tool_req(uid, "sentinel-674-build", "cargo", argv)
    }

    fn no_tool_entry(role: &str) -> Verdict {
        Verdict::NotApplicable {
            note: Some(format!("role {role}: no capability entry for tool.invoke")),
        }
    }

    fn tool_decided(lp: &LoadedPolicy, r: &SecRequest) -> Decided {
        decide_loaded_cited(lp, &principal(), r)
    }

    fn site_cite(effect: Effect, source: &str) -> Option<Cited> {
        Some(Cited::Path {
            effect,
            source: source.into(),
        })
    }

    #[test]
    fn tool_class_resolves_and_tool_family_is_both_terms() {
        assert_eq!(class_of("tool.invoke"), Some(Class::Tool));
        assert_eq!(class_of("tool"), Some(Class::Tool));
        assert_eq!(class_of("toolbox.invoke"), None);
        assert!(ACTION_VOCABULARY.contains(&"tool.invoke"));
        assert!(GRANTABLE_ACTIONS.contains(&"tool.invoke"));
        let family: Vec<_> = expanded("tool.*")
            .unwrap()
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        assert_eq!(family, ["tool.catalog", "tool.invoke"]);
    }

    const TOOLS_771: &str = "schema_version: 1\ntools:\n  sentinel-771-build:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo:\n        subcommands: [\"build *\", \"test *\"]\n  sentinel-771-open:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo: { open: true }\n";
    const DENY_771_BUILD: &str = "Tool(sentinel-771-build cargo build *)";

    fn lp_771(body: &str, allow: &[&str]) -> LoadedPolicy {
        let mut lp = lp_tool(body, allow, &[]);
        lp.tools = std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_771).unwrap());
        lp
    }

    fn denying_771_build() -> String {
        format!("permissions:\n  allow: [\"Tool(sentinel-771-build cargo test *)\"]\n  deny: [\"{DENY_771_BUILD}\"]\n")
    }

    fn build_771(uid: u32, argv: &[&str]) -> SecRequest {
        tool_req(uid, "sentinel-771-build", "cargo", argv)
    }

    fn open_771(uid: u32, argv: &[&str]) -> SecRequest {
        with_mode(
            tool_req(uid, "sentinel-771-open", "cargo", argv),
            maknae_security::TOOL_MODE_OPEN,
        )
    }

    #[test]
    fn a_tool_deny_beats_a_peer_operands_permit_for_a_role_without_tool_invoke() {
        let lp = lp_771(&denying_771_build(), &[]);
        let basic = tool_decided(&lp, &build_771(TOOL_USER, &["build", "--release"]));
        assert_eq!(
            basic.verdict,
            deny(&format!("denied by policy entry {DENY_771_BUILD}"))
        );
        assert_eq!(basic.cited, site_cite(Effect::Deny, DENY_771_BUILD));
        assert!(matches!(
            maknae_security::finalize(maknae_security::combine(vec![
                Verdict::Permit {
                    obligations: vec![]
                },
                basic.verdict,
            ])),
            maknae_security::Decision::Deny { .. }
        ));
    }

    #[test]
    fn an_indeterminate_tool_evaluation_is_kept_for_a_role_without_tool_invoke() {
        let cite = site_cite(Effect::Deny, DENY_771_BUILD);
        assert_eq!(
            refusal_of((Verdict::Indeterminate, None)),
            Some((Verdict::Indeterminate, None))
        );
        assert_eq!(
            refusal_of((deny("sentinel-771-deny"), cite.clone())),
            Some((deny("sentinel-771-deny"), cite.clone()))
        );
        assert_eq!(refusal_of((permit_with_audit(), cite)), None);
        assert_eq!(
            refusal_of((
                Verdict::NotApplicable {
                    note: Some("sentinel-771-absent".into())
                },
                None
            )),
            None
        );
    }

    #[test]
    fn a_role_without_tool_invoke_and_no_matching_deny_is_still_not_applicable() {
        let lp = lp_771(&denying_771_build(), &[]);
        let d = tool_decided(&lp, &build_771(TOOL_USER, &["test", "--release"]));
        assert_eq!(
            (d.verdict, d.cited),
            (
                Verdict::NotApplicable {
                    note: Some(no_rule_note("user", "tool.invoke"))
                },
                None
            )
        );
    }

    #[test]
    fn a_guest_tool_deny_is_a_deny_and_a_guest_otherwise_is_not_applicable() {
        let lp = lp_771(&denying_771_build(), &["user"]);
        let denied = tool_decided(&lp, &build_771(TOOL_GUEST, &["build"]));
        assert_eq!(
            (denied.verdict, denied.cited, denied.role),
            (
                deny(&format!("denied by policy entry {DENY_771_BUILD}")),
                site_cite(Effect::Deny, DENY_771_BUILD),
                Some("guest")
            )
        );
        let allowed = tool_decided(&lp, &build_771(TOOL_GUEST, &["test"]));
        assert_eq!(
            (allowed.verdict, allowed.cited),
            (
                Verdict::NotApplicable {
                    note: Some(no_rule_note("guest", "tool.invoke"))
                },
                None
            )
        );
        assert_eq!(
            tool_decided(&lp, &build_771(TOOL_USER, &["test"])).verdict,
            permit_with_audit()
        );
    }

    #[test]
    fn an_agent_open_call_needs_its_own_agent_grant() {
        let site = AGENT_SITE.replace(
            "  allow: [\"Read(~/**)\"]\n",
            "  allow: [\"Read(~/**)\", \"Tool(sentinel-771-open cargo *)\"]\n",
        );
        assert_ne!(site, AGENT_SITE);
        let ask = |agent_policy: &str| {
            let mut lp = lp_agent("user", Some(agent_policy));
            lp.policy = maknae_config::parse_authz(&site).unwrap();
            lp.action_grants = tool_grants(&["user"], &[]);
            lp.tools = std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_771).unwrap());
            tool_decided(
                &lp,
                &on_channel(
                    open_771(HOBI_UID, &["build", "--release"]),
                    Some(maknae_security::CHANNEL_AGENT),
                    Some("hobi"),
                ),
            )
        };
        let without = ask("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n");
        assert_eq!(
            (without.verdict, without.cited),
            (no_tool_entry("user"), None)
        );
        let with = ask(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Tool(sentinel-771-open cargo *)\"]\n",
        );
        assert_eq!(with.verdict, permit_with_audit());
        assert_eq!(
            with.cited,
            Some(Cited::AgentPath {
                agent: "hobi".into(),
                effect: Effect::Allow,
                source: "Tool(sentinel-771-open cargo *)".into(),
            })
        );
    }

    #[test]
    fn a_persons_open_call_is_decided_by_subject_or_role_grants() {
        const GRANT: &str = "Tool(sentinel-771-open cargo *)";
        let call = || open_771(TOOL_USER, &["build", "--release"]);
        let role = lp_771(
            &format!("permissions:\n  allow: []\nroles:\n  user:\n    permissions:\n      allow: [\"{GRANT}\"]\n"),
            &["user"],
        );
        let d = tool_decided(&role, &call());
        assert_eq!(
            (d.verdict, d.cited),
            (permit_with_audit(), role_cite(Effect::Allow, GRANT))
        );
        let subject = lp_771(
            &format!("permissions:\n  allow: []\nsubjects:\n  tuser:\n    permissions:\n      allow: [\"{GRANT}\"]\n"),
            &["user"],
        );
        let d = tool_decided(&subject, &call());
        assert_eq!(
            (d.verdict, d.cited),
            (
                permit_with_audit(),
                Some(Cited::SubjectPath {
                    subject: "tuser".into(),
                    effect: Effect::Allow,
                    source: GRANT.into(),
                })
            )
        );
        let neither = lp_771("permissions:\n  allow: []\n", &["user"]);
        let d = tool_decided(&neither, &call());
        assert_eq!((d.verdict, d.cited), (no_tool_entry("user"), None));
    }

    #[test]
    fn permit_cites_the_matching_rule() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["admin", "user"], &[]);
        for uid in [TOOL_ADMIN, TOOL_USER] {
            let d = tool_decided(&lp, &build(uid, &["build", "--release"]));
            assert_eq!(d.verdict, permit_with_audit(), "{uid}");
            assert_eq!(
                d.cited,
                site_cite(Effect::Allow, "Tool(sentinel-674-build cargo build *)")
            );
        }
        let test = tool_decided(&lp, &build(TOOL_USER, &["test"]));
        assert_eq!(
            test.cited,
            site_cite(Effect::Allow, "Tool(sentinel-674-build cargo test *)")
        );
        let subject = lp_tool(
            "permissions:\n  allow: []\nsubjects:\n  tuser:\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo test *)\"]\n",
            &["user"],
            &[],
        );
        let d = tool_decided(&subject, &build(TOOL_USER, &["test", "a b"]));
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(
            d.cited,
            Some(Cited::SubjectPath {
                subject: "tuser".into(),
                effect: Effect::Allow,
                source: "Tool(sentinel-674-build cargo test *)".into(),
            })
        );
    }

    #[test]
    fn guest_is_never_decided_by_the_tool_arm() {
        let mut lp = lp_tool(TOOL_SITE_ALLOW, &[], &[]);
        lp.action_grants = ActionGrants::from_validated(
            [(
                "guest".to_string(),
                (vec![("tool.invoke", "tool.invoke".to_string())], Vec::new()),
            )]
            .into(),
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_GUEST, &["build"])).verdict,
            Verdict::NotApplicable {
                note: Some(no_rule_note("guest", "tool.invoke"))
            }
        );
    }

    #[test]
    fn role_without_tool_invoke_grant_is_not_permitted() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &[], &[]);
        for (uid, role) in [(TOOL_ADMIN, "admin"), (TOOL_USER, "user")] {
            let d = tool_decided(&lp, &build(uid, &["build"]));
            assert_eq!(
                (d.verdict, d.cited),
                (
                    Verdict::NotApplicable {
                        note: Some(no_rule_note(role, "tool.invoke"))
                    },
                    None
                )
            );
        }
    }

    #[test]
    fn role_deny_of_tool_invoke_beats_tool_allow() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &["user"]);
        let d = tool_decided(&lp, &build(TOOL_USER, &["build"]));
        assert_eq!(d.verdict, deny("denied by role grant tool.invoke"));
        assert_eq!(
            d.cited,
            Some(Cited::Grant {
                role: "user",
                term: "tool.invoke".into(),
                effect: Effect::Deny,
            })
        );
    }

    #[test]
    fn no_tools_configured_is_refused() {
        let mut lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        lp.tools = Default::default();
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build"])).verdict,
            deny("tool: no tools configured")
        );
    }

    #[test]
    fn unknown_or_disabled_entry_is_refused() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        for e in ["sentinel-674-missing", "sentinel-674-off"] {
            assert_eq!(
                tool_decided(&lp, &tool_req(TOOL_USER, e, "cargo", &["build"])).verdict,
                deny("tool: unknown or disabled entry")
            );
        }
    }

    #[test]
    fn no_ceiling_reason_echoes_the_requested_entry_or_program() {
        const EVIL: &str = "sentinel-674-evil\n";
        let lp = lp_tool(TOOL_SITE_ALLOW, &["admin", "user"], &[]);
        let requests = [
            (EVIL, "cargo", &["build"][..]),
            (EVIL, EVIL, &["build"][..]),
            ("sentinel-674-build", EVIL, &["build"][..]),
            ("sentinel-674-build", "cargo", &[EVIL][..]),
            (
                "sentinel-674-build",
                "cargo",
                &["build", EVIL, "--config=x"][..],
            ),
        ];
        for uid in [TOOL_ADMIN, TOOL_USER, TOOL_GUEST, TOOL_NOBODY] {
            for (entry, program, argv) in requests {
                let d = tool_decided(&lp, &tool_req(uid, entry, program, argv));
                let text = match &d.verdict {
                    Verdict::Deny { reason } => reason.clone(),
                    Verdict::NotApplicable { note } => note.clone().unwrap_or_default(),
                    other => panic!("{uid} {entry:?} {program:?}: {other:?}"),
                };
                assert!(
                    !text.contains("sentinel-674-evil"),
                    "{uid} {entry:?} {program:?} {argv:?}: {text}"
                );
            }
        }
    }

    #[test]
    fn program_outside_the_entry_is_refused() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        assert_eq!(
            tool_decided(
                &lp,
                &tool_req(TOOL_USER, "sentinel-674-build", "rustc", &["build"])
            )
            .verdict,
            deny("tool: program not in entry sentinel-674-build")
        );
    }

    #[test]
    fn arguments_outside_the_subcommands_are_refused() {
        let lp = lp_tool(
            "permissions:\n  allow: [\"Tool(sentinel-674-build cargo run *)\", \"Tool(sentinel-674-build cargo build)\"]\n",
            &["user"],
            &[],
        );
        for argv in [&["run", "x"][..], &["Build"], &[]] {
            assert_eq!(
                tool_decided(&lp, &build(TOOL_USER, argv)).verdict,
                deny("tool: arguments outside entry sentinel-674-build's subcommands"),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn a_lone_star_grant_permits_only_what_the_positional_ceiling_admits() {
        let lp = lp_tool(
            "permissions:\n  allow: [\"Tool(sentinel-674-build cargo *)\"]\n",
            &["user"],
            &[],
        );
        for argv in [&["build"][..], &["build", "--release"], &["test", "x"]] {
            assert_eq!(
                tool_decided(&lp, &build(TOOL_USER, argv)).verdict,
                permit_with_audit(),
                "{argv:?}"
            );
        }
        for argv in [&["run", "x"][..], &["publish"], &["Build"], &[]] {
            assert_eq!(
                tool_decided(&lp, &build(TOOL_USER, argv)).verdict,
                deny("tool: arguments outside entry sentinel-674-build's subcommands"),
                "{argv:?}"
            );
        }
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build", "--config=x"])).verdict,
            deny("tool: denied argument 1 for sentinel-674-build/cargo"),
        );
    }

    const GH_V1: &str = "schema_version: 1\nprogram: gh\ntested: { version: \"1\", date: d }\nshapes:\n  pr.view:\n    description: View.\n    class: read\n    argv: [pr, view, \"{git.change}\", -R, \"{git.base}\"]\n  issue.view:\n    description: View.\n    class: read\n    argv: [issue, view, \"{number}\"]\n    slots:\n      number: { at: token, pattern: \"[1-9][0-9]{0,9}\", description: n }\n  issue.list:\n    description: List.\n    class: read\n    argv: [issue, list]\n";
    const GH_V2: &str = "schema_version: 1\nprogram: gh\ntested: { version: \"2\", date: d }\nshapes:\n  pr.view:\n    description: View.\n    class: read\n    argv: [pr, view, \"{git.change}\", --repo, \"{git.base}\"]\n  issue.view:\n    description: View.\n    class: read\n    argv: [issue, view, \"{number}\"]\n    slots:\n      number: { at: token, pattern: \"[1-9][0-9]{0,9}\", description: n }\n  issue.list:\n    description: List.\n    class: read\n    argv: [issue, list]\n";
    const FORMS_TOOLS: &str = "schema_version: 1\ntools:\n  sentinel-674-open:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      sh: { open: true, deny_args: [\"--exec*\"] }\n  sentinel-674-shape:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    binds: { git: { resolver: git } }\n    commands:\n      gh: { grammar: gh, shapes: [pr.view, issue.view], deny_args: [\"--web*\"] }\n  sentinel-674-build:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo:\n        subcommands: [\"build *\"]\n        deny_args: [\"--config*\"]\n";
    const FORMS_ALLOW: &str = "permissions:\n  allow: [\"Tool(sentinel-674-open sh -c *)\", \"Tool(sentinel-674-shape gh:*)\", \"Tool(sentinel-674-build cargo build *)\"]\n";

    fn forms_catalog(grammar: &str) -> std::sync::Arc<maknae_config::ToolsCatalog> {
        let mut grammars = maknae_config::GrammarSet::empty();
        grammars.grammars.insert(
            "gh".into(),
            maknae_config::Grammar::parse("gh", grammar).unwrap(),
        );
        let tools = maknae_config::ToolsCatalog::parse_with(FORMS_TOOLS, &grammars).unwrap();
        assert!(tools.disabled().is_empty(), "{:?}", tools.disabled());
        std::sync::Arc::new(tools)
    }

    fn lp_forms(allow: &str) -> LoadedPolicy {
        let mut lp = lp_tool(allow, &["user"], &[]);
        lp.tools = forms_catalog(GH_V1);
        lp
    }

    fn with_mode(mut r: SecRequest, mode: &str) -> SecRequest {
        r.resource.0.insert(
            maknae_security::RESOURCE_TOOL_MODE,
            AttrValue::Str(mode.into()),
        );
        r
    }

    fn shape_call(shape: &str, argv: &[&str], bindings: &[(&str, Option<u64>)]) -> SecRequest {
        let mut r = with_mode(
            tool_req(TOOL_USER, "sentinel-674-shape", "gh", argv),
            maknae_security::TOOL_MODE_SHAPE,
        );
        r.resource.0.insert(
            maknae_security::RESOURCE_TOOL_SHAPE,
            AttrValue::Str(shape.into()),
        );
        stamp_bound(&mut r, bindings);
        r
    }

    fn open_call(argv: &[&str]) -> SecRequest {
        with_mode(
            tool_req(TOOL_USER, "sentinel-674-open", "sh", argv),
            maknae_security::TOOL_MODE_OPEN,
        )
    }

    const ONE: [(&str, Option<u64>); 1] = [("o/a", Some(7))];

    fn drop_fact(r: &mut SecRequest, key: &str) {
        let mut kept = Attributes::new();
        let bound = maknae_security::GIT_BOUND_FIELDS.map(|f| maknae_security::bound_key("git", f));
        for k in [
            maknae_security::RESOURCE_TOOL_ENTRY,
            maknae_security::RESOURCE_TOOL_PROGRAM,
            maknae_security::RESOURCE_TOOL_ARGV,
            maknae_security::RESOURCE_TOOL_MODE,
            maknae_security::RESOURCE_TOOL_SHAPE,
            maknae_security::RESOURCE_BINDING_KINDS,
        ]
        .into_iter()
        .chain(bound.iter().map(String::as_str))
        {
            if let (true, Some(v)) = (k != key, r.resource.0.get(k)) {
                kept.insert(k, v.clone());
            }
        }
        r.resource.0 = kept;
    }

    #[test]
    fn ceiling_denies_mode_form_mismatch() {
        let lp = lp_forms(FORMS_ALLOW);
        let shape_on_open = with_mode(
            tool_req(TOOL_USER, "sentinel-674-open", "sh", &["-c", "x"]),
            maknae_security::TOOL_MODE_SHAPE,
        );
        let mut open_on_shape = shape_call("pr.view", &["pr", "view", "7", "-R", "o/a"], &ONE);
        open_on_shape.resource.0.insert(
            maknae_security::RESOURCE_TOOL_MODE,
            AttrValue::Str(maknae_security::TOOL_MODE_OPEN.into()),
        );
        drop_fact(&mut open_on_shape, maknae_security::RESOURCE_TOOL_SHAPE);
        let open_on_positional = with_mode(
            build(TOOL_USER, &["build"]),
            maknae_security::TOOL_MODE_OPEN,
        );
        let mut positional_on_grammar = with_mode(
            shape_call("pr.view", &["pr", "view", "7", "-R", "o/a"], &ONE),
            maknae_security::TOOL_MODE_POSITIONAL,
        );
        drop_fact(
            &mut positional_on_grammar,
            maknae_security::RESOURCE_TOOL_SHAPE,
        );
        let positional_on_open = tool_req(TOOL_USER, "sentinel-674-open", "sh", &["-c", "x"]);
        let shape_on_positional = with_mode(
            build(TOOL_USER, &["build"]),
            maknae_security::TOOL_MODE_SHAPE,
        );
        for (r, entry, program, mode) in [
            (shape_on_open, "sentinel-674-open", "sh", "shape"),
            (open_on_shape, "sentinel-674-shape", "gh", "open"),
            (open_on_positional, "sentinel-674-build", "cargo", "open"),
            (
                positional_on_grammar,
                "sentinel-674-shape",
                "gh",
                "positional",
            ),
            (positional_on_open, "sentinel-674-open", "sh", "positional"),
            (shape_on_positional, "sentinel-674-build", "cargo", "shape"),
        ] {
            let d = tool_decided(&lp, &r);
            assert_eq!(
                (d.verdict, d.cited),
                (
                    deny(&format!("tool: {entry}/{program} is not a {mode} command")),
                    None
                ),
                "{entry} {mode}"
            );
        }
    }

    #[test]
    fn ceiling_denies_shape_not_enabled() {
        let lp = lp_forms(FORMS_ALLOW);
        for shape in ["issue.list", "pr.close", "pr"] {
            assert_eq!(
                tool_decided(&lp, &shape_call(shape, &["issue", "list"], &ONE)).verdict,
                deny("tool: the shape is not enabled for sentinel-674-shape/gh"),
                "{shape}"
            );
        }
    }

    #[test]
    fn ceiling_permits_open_call_on_open_command() {
        let lp = lp_forms(FORMS_ALLOW);
        for argv in [
            &["-c", "echo hi; rm -rf x"][..],
            &["-c"],
            &["-c", "--", "a\tb"],
        ] {
            let d = tool_decided(&lp, &open_call(argv));
            assert_eq!(
                (d.verdict, d.cited),
                (
                    permit_with_audit(),
                    site_cite(Effect::Allow, "Tool(sentinel-674-open sh -c *)")
                ),
                "{argv:?}"
            );
        }
        let edge: Vec<String> = ["-c".to_string()]
            .into_iter()
            .chain((0..62).map(|i| i.to_string()))
            .chain(["a".repeat(4096)])
            .collect();
        let edge: Vec<&str> = edge.iter().map(String::as_str).collect();
        assert_eq!(
            tool_decided(&lp, &open_call(&edge)).verdict,
            permit_with_audit()
        );
        let none = lp_forms("permissions:\n  allow: [\"Tool(sentinel-674-open sh -e *)\"]\n");
        assert_eq!(
            tool_decided(&none, &open_call(&["-x"])).verdict,
            no_tool_entry("user")
        );
    }

    #[test]
    fn ceiling_refuses_open_argv_failing_lexical_checks() {
        let lp = lp_forms(FORMS_ALLOW);
        let refused = deny("tool: open arguments refused for sentinel-674-open/sh");
        let long = "a".repeat(4097);
        let many: Vec<String> = (0..65).map(|i| i.to_string()).collect();
        for argv in [
            vec!["-c".to_string(), "a\0b".to_string()],
            vec!["x\u{7}".to_string()],
            vec!["line\nbreak".to_string()],
            vec![long],
            many,
        ] {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            assert_eq!(
                tool_decided(&lp, &open_call(&refs)).verdict,
                refused,
                "{}",
                argv.len()
            );
        }
    }

    #[test]
    fn deny_args_apply_to_rendered_argv_in_every_mode() {
        let lp = lp_forms(FORMS_ALLOW);
        assert_eq!(
            tool_decided(&lp, &open_call(&["-c", "--exec=x"])).verdict,
            deny("tool: denied argument 1 for sentinel-674-open/sh")
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build", "--config=x"])).verdict,
            deny("tool: denied argument 1 for sentinel-674-build/cargo")
        );
        let mut web = maknae_config::GrammarSet::empty();
        web.grammars.insert(
            "gh".into(),
            maknae_config::Grammar::parse(
                "gh",
                &GH_V1.replace(
                    "argv: [pr, view, \"{git.change}\", -R, \"{git.base}\"]",
                    "argv: [pr, view, \"{git.change}\", -R, \"{git.base}\", --web]",
                ),
            )
            .unwrap(),
        );
        let mut lp = lp_forms(FORMS_ALLOW);
        lp.tools = std::sync::Arc::new(
            maknae_config::ToolsCatalog::parse_with(FORMS_TOOLS, &web).unwrap(),
        );
        assert_eq!(
            tool_decided(
                &lp,
                &shape_call("pr.view", &["pr", "view", "7", "-R", "o/a", "--web"], &ONE)
            )
            .verdict,
            deny("tool: denied argument 5 for sentinel-674-shape/gh")
        );
    }

    #[test]
    fn missing_mode_is_indeterminate() {
        let lp = lp_forms(FORMS_ALLOW);
        let shape = shape_call("pr.view", &["pr", "view", "7", "-R", "o/a"], &ONE);
        assert_eq!(tool_decided(&lp, &shape).verdict, permit_with_audit());
        for value in [
            None,
            Some(AttrValue::Int(1)),
            Some(AttrValue::Set(["shape".to_string()].into())),
            Some(AttrValue::Str("Shape".into())),
            Some(AttrValue::Str(String::new())),
        ] {
            for base in [
                shape.clone(),
                open_call(&["-c"]),
                build(TOOL_USER, &["build"]),
            ] {
                let mut r = base;
                match &value {
                    None => drop_fact(&mut r, maknae_security::RESOURCE_TOOL_MODE),
                    Some(v) => r
                        .resource
                        .0
                        .insert(maknae_security::RESOURCE_TOOL_MODE, v.clone()),
                };
                undecidable(tool_decided(&lp, &r));
            }
        }
        for value in [
            None,
            Some(AttrValue::Int(1)),
            Some(AttrValue::List(vec!["pr.view".into()])),
        ] {
            let mut r = shape.clone();
            match value {
                None => drop_fact(&mut r, maknae_security::RESOURCE_TOOL_SHAPE),
                Some(v) => r.resource.0.insert(maknae_security::RESOURCE_TOOL_SHAPE, v),
            };
            undecidable(tool_decided(&lp, &r));
        }
    }

    #[test]
    fn grant_matches_shape_call() {
        let lp = lp_forms("permissions:\n  allow: [\"Tool(sentinel-674-shape gh:pr.*)\", \"Tool(sentinel-674-shape gh issue *)\"]\n  deny: [\"Tool(sentinel-674-shape gh:pr.diff)\"]\n");
        let d = tool_decided(
            &lp,
            &shape_call("pr.view", &["pr", "view", "7", "-R", "o/a"], &ONE),
        );
        assert_eq!(
            (d.verdict, d.cited),
            (
                permit_with_audit(),
                site_cite(Effect::Allow, "Tool(sentinel-674-shape gh:pr.*)")
            )
        );
        assert_eq!(
            tool_decided(
                &lp,
                &shape_call("issue.view", &["issue", "view", "3"], &ONE)
            )
            .verdict,
            no_tool_entry("user"),
            "a positional pattern never grants a shape call"
        );
    }

    #[test]
    fn ceiling_denies_argv_not_from_the_shape_template() {
        let lp = lp_forms(FORMS_ALLOW);
        let refused =
            |shape: &str| deny(&format!("tool: arguments are not shape {shape}'s template"));
        for (shape, argv) in [
            ("pr.view", &["pr", "view", "8", "-R", "o/a"][..]),
            ("pr.view", &["pr", "view", "7", "-R", "o/b"]),
            ("pr.view", &["pr", "view", "7", "-R", "o/a", "--json"]),
            ("pr.view", &["pr", "close", "7", "-R", "o/a"]),
            ("pr.view", &["issue", "view", "3"]),
            ("issue.view", &["issue", "view", "0"]),
            ("issue.view", &["issue", "view", "3", "x"]),
            ("issue.view", &["pr", "view", "7", "-R", "o/a"]),
        ] {
            assert_eq!(
                tool_decided(&lp, &shape_call(shape, argv, &ONE)).verdict,
                refused(shape),
                "{shape} {argv:?}"
            );
        }
        assert_eq!(
            tool_decided(
                &lp,
                &shape_call("issue.view", &["issue", "view", "3"], &ONE)
            )
            .verdict,
            permit_with_audit()
        );
        let mut unbound = shape_call("pr.view", &["pr", "view", "7", "-R", "o/a"], &[]);
        unbound.resource.0.insert(
            maknae_security::RESOURCE_BINDING_KINDS,
            AttrValue::Set(Default::default()),
        );
        assert_eq!(tool_decided(&lp, &unbound).verdict, refused("pr.view"));
    }

    #[test]
    fn a_positional_deny_refuses_a_shape_call_whose_rendered_argv_it_matches() {
        let argv = ["pr", "view", "7", "-R", "o/a"];
        let lp = lp_forms(&format!(
            "{FORMS_ALLOW}  deny: [\"Tool(sentinel-674-shape gh pr view *)\"]\n"
        ));
        assert_eq!(
            tool_decided(&lp, &shape_call("pr.view", &argv, &ONE)).verdict,
            deny("denied by policy entry Tool(sentinel-674-shape gh pr view *)")
        );
        let lp = lp_forms(&format!(
            "{FORMS_ALLOW}  deny: [\"Tool(sentinel-674-shape gh issue *)\"]\n"
        ));
        assert_eq!(
            tool_decided(&lp, &shape_call("pr.view", &argv, &ONE)).verdict,
            permit_with_audit()
        );
        let lp = lp_forms("permissions:\n  allow: [\"Tool(sentinel-674-shape gh pr view *)\"]\n");
        assert_ne!(
            tool_decided(&lp, &shape_call("pr.view", &argv, &ONE)).verdict,
            permit_with_audit()
        );
    }

    #[test]
    fn ceiling_denies_argv_rendered_from_an_older_template() {
        let argv = ["pr", "view", "7", "-R", "o/a"];
        let mut lp = lp_forms(FORMS_ALLOW);
        assert_eq!(
            tool_decided(&lp, &shape_call("pr.view", &argv, &ONE)).verdict,
            permit_with_audit()
        );
        lp.tools = forms_catalog(GH_V2);
        assert_eq!(
            tool_decided(&lp, &shape_call("pr.view", &argv, &ONE)).verdict,
            deny("tool: arguments are not shape pr.view's template")
        );
        assert_eq!(
            tool_decided(
                &lp,
                &shape_call("pr.view", &["pr", "view", "7", "--repo", "o/a"], &ONE)
            )
            .verdict,
            permit_with_audit()
        );
    }

    fn with_stray_shape(mut r: SecRequest, value: AttrValue) -> SecRequest {
        r.resource
            .0
            .insert(maknae_security::RESOURCE_TOOL_SHAPE, value);
        r
    }

    #[test]
    fn stray_shape_on_open_call_is_indeterminate() {
        let lp = lp_forms(FORMS_ALLOW);
        assert_eq!(
            tool_decided(&lp, &open_call(&["-c", "x"])).verdict,
            permit_with_audit()
        );
        for value in [AttrValue::Str("pr.view".into()), AttrValue::Int(1)] {
            undecidable(tool_decided(
                &lp,
                &with_stray_shape(open_call(&["-c", "x"]), value),
            ));
        }
        undecidable(tool_decided(
            &lp,
            &with_stray_shape(
                with_mode(
                    tool_req(TOOL_USER, "sentinel-674-shape", "gh", &["pr"]),
                    maknae_security::TOOL_MODE_OPEN,
                ),
                AttrValue::Str("pr.view".into()),
            ),
        ));
    }

    #[test]
    fn stray_shape_on_positional_call_is_indeterminate() {
        let lp = lp_forms(FORMS_ALLOW);
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build"])).verdict,
            permit_with_audit()
        );
        for value in [AttrValue::Str("pr.view".into()), AttrValue::Int(1)] {
            undecidable(tool_decided(
                &lp,
                &with_stray_shape(build(TOOL_USER, &["build"]), value),
            ));
        }
        undecidable(tool_decided(
            &lp,
            &with_stray_shape(
                tool_req(TOOL_USER, "sentinel-674-shape", "gh", &["pr"]),
                AttrValue::Str("pr.view".into()),
            ),
        ));
    }

    #[test]
    fn ceiling_denies_a_shape_call_with_two_bindings() {
        let lp = lp_forms(FORMS_ALLOW);
        let two = [("o/a", Some(7)), ("o/b", Some(8))];
        for argv in [
            &["pr", "view", "7", "-R", "o/a"][..],
            &["pr", "view", "8", "-R", "o/b"],
        ] {
            let d = tool_decided(&lp, &shape_call("pr.view", argv, &two));
            assert_eq!(
                (d.verdict, d.cited),
                (
                    deny("tool: a shape call carries more than one binding"),
                    None
                ),
                "{argv:?}"
            );
        }
        assert_eq!(
            tool_decided(
                &lp,
                &shape_call("pr.view", &["pr", "view", "8", "-R", "o/b"], &two[1..])
            )
            .verdict,
            permit_with_audit()
        );
    }

    #[test]
    fn a_denied_argument_is_refused_by_position() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        for (argv, n) in [
            (&["build", "--config=x"][..], 1),
            (&["build", "--release", "-Zfoo"], 2),
            (&["build", "--", "--config", "y"], 2),
        ] {
            assert_eq!(
                tool_decided(&lp, &build(TOOL_USER, argv)).verdict,
                deny(&format!(
                    "tool: denied argument {n} for sentinel-674-build/cargo"
                )),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn a_missing_binding_is_refused() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        let mut r = tool_req(TOOL_USER, "sentinel-674-bound", "git", &["status"]);
        assert_eq!(
            tool_decided(&lp, &r).verdict,
            deny("tool: missing binding git for sentinel-674-bound")
        );
        stamp_bound(&mut r, &[("o/a", Some(1))]);
        assert_eq!(tool_decided(&lp, &r).verdict, permit_with_audit());
    }

    const BOUND_ENTRY: &str = "sentinel-168a-entry";
    const BOUND_SERVER: &str = "sentinel-168a.example";
    const BOUND_REFUSED: &str = "tool: arguments outside entry sentinel-168a-entry's subcommands";

    fn git_bound(bindings: &[(&str, Option<u64>)]) -> Vec<maknae_security::GitBoundValues> {
        bindings
            .iter()
            .map(|(base, change)| maknae_security::GitBoundValues {
                server: BOUND_SERVER.into(),
                base: (*base).into(),
                head: None,
                change: *change,
            })
            .collect()
    }

    fn stamp_bound(r: &mut SecRequest, bindings: &[(&str, Option<u64>)]) {
        r.resource.0.insert(
            maknae_security::RESOURCE_BINDING_KINDS,
            AttrValue::Set(["git".to_string()].into()),
        );
        for (k, v) in maknae_security::encode_git_bound(&git_bound(bindings)) {
            r.resource.0.insert(k, v);
        }
    }

    fn lp_bound() -> LoadedPolicy {
        let mut lp = lp_tool(
            "permissions:\n  allow: [\"Tool(sentinel-168a-entry gh pr review *)\"]\n",
            &["user"],
            &[],
        );
        lp.tools = std::sync::Arc::new(
            maknae_config::ToolsCatalog::parse("schema_version: 1\ntools:\n  sentinel-168a-entry:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    binds: { git: { resolver: git } }\n    commands:\n      gh:\n        subcommands: [\"pr review {git.change} -R {git.base}\"]\n").unwrap(),
        );
        lp
    }

    fn review<'a>(change: &'a str, base: &'a str) -> [&'a str; 5] {
        ["pr", "review", change, "-R", base]
    }

    fn bound_decided(bindings: &[(&str, Option<u64>)], argv: &[&str]) -> Decided {
        let mut r = tool_req(TOOL_USER, BOUND_ENTRY, "gh", argv);
        stamp_bound(&mut r, bindings);
        tool_decided(&lp_bound(), &r)
    }

    fn undecidable(d: Decided) {
        assert_eq!((d.verdict, d.cited), (Verdict::Indeterminate, None));
    }

    #[test]
    fn tool_ceiling_reads_one_bound_per_binding() {
        let two = [("o/a", Some(1)), ("o/b", Some(2))];
        for (change, base, admitted) in [
            ("2", "o/a", false),
            ("2", "o/b", true),
            ("1", "o/a", true),
            ("1", "o/b", false),
            ("3", "o/c", false),
        ] {
            let want = if admitted {
                permit_with_audit()
            } else {
                deny(BOUND_REFUSED)
            };
            assert_eq!(
                bound_decided(&two, &review(change, base)).verdict,
                want,
                "review {change} -R {base}"
            );
        }
        assert_eq!(
            bound_decided(&two, &review("{git.change}", "{git.base}")).verdict,
            deny(BOUND_REFUSED)
        );
    }

    #[test]
    fn unequal_bound_lists_are_undecidable() {
        let mut r = tool_req(TOOL_USER, BOUND_ENTRY, "gh", &review("1", "o/a"));
        stamp_bound(&mut r, &[("o/a", Some(1)), ("o/b", Some(2))]);
        r.resource.0.insert(
            maknae_security::bound_key("git", "base"),
            AttrValue::List(vec!["o/a".into()]),
        );
        undecidable(tool_decided(&lp_bound(), &r));
    }

    #[test]
    fn a_kind_without_its_bound_lists_is_undecidable() {
        let lp = lp_bound();
        let mut r = tool_req(TOOL_USER, BOUND_ENTRY, "gh", &review("1", "o/a"));
        r.resource.0.insert(
            maknae_security::RESOURCE_BINDING_KINDS,
            AttrValue::Set(["git".to_string()].into()),
        );
        undecidable(tool_decided(&lp, &r));
        for field in maknae_security::GIT_BOUND_FIELDS {
            r.resource.0.insert(
                maknae_security::bound_key("git", field),
                AttrValue::List(Vec::new()),
            );
        }
        undecidable(tool_decided(&lp, &r));
    }

    #[test]
    fn bound_lists_for_an_absent_kind_are_undecidable() {
        let lp = lp_bound();
        let mut r = tool_req(TOOL_USER, BOUND_ENTRY, "gh", &review("1", "o/a"));
        stamp_bound(&mut r, &[("o/a", Some(1))]);
        assert_eq!(tool_decided(&lp, &r).verdict, permit_with_audit());
        r.resource.0.insert(
            maknae_security::RESOURCE_BINDING_KINDS,
            AttrValue::Set(Default::default()),
        );
        undecidable(tool_decided(&lp, &r));
        let mut kept = Attributes::new();
        for k in [
            maknae_security::RESOURCE_TOOL_ENTRY,
            maknae_security::RESOURCE_TOOL_PROGRAM,
            maknae_security::RESOURCE_TOOL_ARGV,
            maknae_security::RESOURCE_TOOL_MODE,
        ] {
            kept.insert(k, r.resource.0.get(k).unwrap().clone());
        }
        for field in maknae_security::GIT_BOUND_FIELDS {
            let k = maknae_security::bound_key("git", field);
            kept.insert(k.clone(), r.resource.0.get(&k).unwrap().clone());
        }
        r.resource.0 = kept;
        undecidable(tool_decided(&lp, &r));
    }

    #[test]
    fn a_bound_attribute_of_the_wrong_type_is_undecidable() {
        let lp = lp_bound();
        for wrong in [
            AttrValue::Str("1".into()),
            AttrValue::Set(["1".to_string()].into()),
            AttrValue::Int(1),
            AttrValue::Bool(true),
        ] {
            let mut r = tool_req(TOOL_USER, BOUND_ENTRY, "gh", &review("1", "o/a"));
            stamp_bound(&mut r, &[("o/a", Some(1))]);
            r.resource
                .0
                .insert(maknae_security::bound_key("git", "change"), wrong.clone());
            undecidable(tool_decided(&lp, &r));
            let mut unbound = build(TOOL_USER, &["build"]);
            unbound
                .resource
                .0
                .insert(maknae_security::bound_key("git", "change"), wrong.clone());
            undecidable(tool_decided(
                &lp_tool(TOOL_SITE_ALLOW, &["user"], &[]),
                &unbound,
            ));
        }
    }

    #[test]
    fn an_empty_string_is_an_absent_field() {
        let one = [("o/a", None)];
        for change in ["", "{git.change}", "1"] {
            assert_eq!(
                bound_decided(&one, &review(change, "o/a")).verdict,
                deny(BOUND_REFUSED),
                "review {change:?} -R o/a"
            );
        }
        assert_eq!(
            bound_decided(&[("o/a", Some(1))], &review("1", "o/a")).verdict,
            permit_with_audit()
        );
        undecidable(bound_decided(&[("", Some(1))], &review("1", "")));
        let mut r = tool_req(TOOL_USER, BOUND_ENTRY, "gh", &review("1", "o/a"));
        stamp_bound(&mut r, &[("o/a", Some(1))]);
        r.resource.0.insert(
            maknae_security::bound_key("git", "server"),
            AttrValue::List(vec![String::new()]),
        );
        undecidable(tool_decided(&lp_bound(), &r));
    }

    #[test]
    fn a_task_refuses_a_credential_class_with_no_reach_check() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        let mut r = tool_req(TOOL_USER, "sentinel-674-vault", "vault", &["read", "x"]);
        assert_eq!(tool_decided(&lp, &r).verdict, permit_with_audit());
        r.subject.0.insert(
            maknae_security::SUBJECT_TASK,
            AttrValue::Str("sentinel-674-task".into()),
        );
        assert_eq!(
            tool_decided(&lp, &r).verdict,
            deny("tool: credential class sentinel-674-vault-class has no reach check (task)")
        );
        let mut none = build(TOOL_USER, &["build"]);
        none.subject.0.insert(
            maknae_security::SUBJECT_TASK,
            AttrValue::Str("sentinel-674-task".into()),
        );
        assert_eq!(tool_decided(&lp, &none).verdict, permit_with_audit());
        r.subject
            .0
            .insert(maknae_security::SUBJECT_TASK, AttrValue::Int(7));
        assert_eq!(tool_decided(&lp, &r).verdict, Verdict::Indeterminate);
    }

    #[test]
    fn a_task_proceeds_to_grants_for_a_credential_class_with_a_reach_check() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        assert!(lp
            .tools
            .class("sentinel-674-app")
            .is_some_and(|c| c.kind.has_reach_check()));
        let mut r = tool_req(TOOL_USER, "sentinel-674-app", "gh", &["pr", "view", "1"]);
        r.subject.0.insert(
            maknae_security::SUBJECT_TASK,
            AttrValue::Str("sentinel-674-task".into()),
        );
        let d = tool_decided(&lp, &r);
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(
            d.cited,
            site_cite(Effect::Allow, "Tool(sentinel-674-app gh pr view *)")
        );
    }

    #[test]
    fn the_ceiling_is_decided_before_the_role_grant() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &[], &[]);
        let d = tool_decided(
            &lp,
            &tool_req(TOOL_USER, "sentinel-674-missing", "cargo", &["build"]),
        );
        assert_eq!(
            (d.verdict, d.cited, d.role),
            (deny("tool: unknown or disabled entry"), None, Some("user"))
        );
    }

    const TOOL_NOBODY: u32 = 1199;
    const TOOL_ADVERSARY: u32 = 1104;

    #[test]
    fn containment_is_decided_before_the_ceiling() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["admin", "user"], &[]);
        for (entry, argv) in [
            ("sentinel-674-missing", &["build"][..]),
            ("sentinel-674-build", &["build", "--config=x"][..]),
        ] {
            let d = tool_decided(&lp, &tool_req(TOOL_ADVERSARY, entry, "cargo", argv));
            assert_eq!(
                (d.verdict, d.role, d.cited),
                (
                    deny("subject contained: role=adversary"),
                    Some("adversary"),
                    None
                ),
                "{entry}"
            );
        }
    }

    #[test]
    fn the_ceiling_binds_a_guest_and_a_roleless_subject_abstains() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &[], &[]);
        for e in ["sentinel-674-missing", "sentinel-674-off"] {
            let d = tool_decided(&lp, &tool_req(TOOL_GUEST, e, "cargo", &["build"]));
            assert_eq!(
                (d.verdict, d.role),
                (deny("tool: unknown or disabled entry"), Some("guest")),
                "{e}"
            );
        }
        assert_eq!(
            tool_decided(&lp, &build(TOOL_GUEST, &["build", "--config=x"])).verdict,
            deny("tool: denied argument 1 for sentinel-674-build/cargo")
        );
        for argv in [&["build"][..], &["build", "--config=x"]] {
            for e in ["sentinel-674-missing", "sentinel-674-build"] {
                let d = tool_decided(&lp, &tool_req(TOOL_NOBODY, e, "cargo", argv));
                assert_eq!(
                    (d.verdict, d.role),
                    (
                        Verdict::NotApplicable {
                            note: Some("subject resolves to no role".into())
                        },
                        None
                    ),
                    "{e} {argv:?}"
                );
            }
        }
    }

    #[test]
    fn the_conversation_is_decided_before_the_role_grant() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &[], &[]);
        let mut r = build(TOOL_USER, &["build"]);
        r.resource.0.insert(
            RESOURCE_CONVERSATION_STATE,
            AttrValue::Str(CONVERSATION_ACTIVE.into()),
        );
        r.resource.0.insert(
            RESOURCE_CONVERSATION_OWNER,
            AttrValue::Int(i64::from(TOOL_ADMIN)),
        );
        assert_eq!(tool_decided(&lp, &r).verdict, deny(FOREIGN));
    }

    #[test]
    fn site_deny_overrides_subject_allow() {
        let lp = lp_tool(
            "permissions:\n  allow: []\n  deny: [\"Tool(sentinel-674-build cargo build --release*)\"]\nsubjects:\n  tuser:\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo build *)\"]\n      deny: [\"Tool(sentinel-674-build cargo build --offline)\"]\n",
            &["user"],
            &[],
        );
        let d = tool_decided(&lp, &build(TOOL_USER, &["build", "--release"]));
        assert_eq!(
            d.verdict,
            deny("denied by policy entry Tool(sentinel-674-build cargo build --release*)")
        );
        assert_eq!(
            d.cited,
            site_cite(
                Effect::Deny,
                "Tool(sentinel-674-build cargo build --release*)"
            )
        );
        let own = tool_decided(&lp, &build(TOOL_USER, &["build", "--offline"]));
        assert_eq!(
            own.verdict,
            deny("denied by subjects.tuser.permissions entry Tool(sentinel-674-build cargo build --offline)")
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build", "x"])).verdict,
            permit_with_audit()
        );
    }

    #[test]
    fn grant_absence_is_not_applicable_and_finalizes_to_deny() {
        let lp = lp_tool("permissions:\n  allow: []\n", &["admin", "user"], &[]);
        for (uid, role) in [(TOOL_ADMIN, "admin"), (TOOL_USER, "user")] {
            let d = tool_decided(&lp, &build(uid, &["build"]));
            assert_eq!((d.verdict.clone(), d.cited), (no_tool_entry(role), None));
            assert!(matches!(
                maknae_security::finalize(d.verdict),
                maknae_security::Decision::Deny { .. }
            ));
        }
    }

    #[test]
    fn grant_naming_missing_entry_grants_nothing() {
        let lp = lp_tool(
            "permissions:\n  allow: [\"Tool(sentinel-674-gone cargo build *)\", \"Tool(sentinel-674-off cargo build *)\"]\n",
            &["user"],
            &[],
        );
        for e in ["sentinel-674-gone", "sentinel-674-off"] {
            let d = tool_decided(&lp, &tool_req(TOOL_USER, e, "cargo", &["build"]));
            assert_eq!(d.verdict, deny("tool: unknown or disabled entry"));
        }
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build"])).verdict,
            no_tool_entry("user")
        );
    }

    #[test]
    fn bound_grant_never_matches_without_binding() {
        let lp = lp_tool(
            "permissions:\n  allow: [\"Tool(sentinel-674-build cargo build {git.repo})\", \"Tool(sentinel-674-build cargo test *)\"]\n",
            &["admin"],
            &[],
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_ADMIN, &["build", "x"])).verdict,
            no_tool_entry("admin")
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_ADMIN, &["test", "x"])).verdict,
            permit_with_audit()
        );
    }

    #[test]
    fn an_unresolved_bound_in_a_deny_refuses_what_a_wildcard_allow_grants() {
        let mut lp = lp_tool(
            "permissions:\n  allow: [\"Tool(sentinel-674-co git checkout *)\"]\n  deny: [\"Tool(sentinel-674-co git checkout {git.base})\"]\n",
            &["user"],
            &[],
        );
        lp.tools = std::sync::Arc::new(
            maknae_config::ToolsCatalog::parse("schema_version: 1\ntools:\n  sentinel-674-co:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      git:\n        subcommands: [\"checkout *\"]\n").unwrap(),
        );
        let ask = |argv: &[&str]| {
            tool_decided(&lp, &tool_req(TOOL_USER, "sentinel-674-co", "git", argv)).verdict
        };
        assert_eq!(
            ask(&["checkout", "sentinel-674-main"]),
            deny("denied by policy entry Tool(sentinel-674-co git checkout {git.base})")
        );
        assert_eq!(ask(&["checkout", "-b", "x"]), permit_with_audit());
    }

    #[test]
    fn wrong_attr_variant_is_indeterminate() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        for (key, value) in [
            (maknae_security::RESOURCE_TOOL_ENTRY, AttrValue::Int(1)),
            (
                maknae_security::RESOURCE_TOOL_ENTRY,
                AttrValue::List(vec!["sentinel-674-build".into()]),
            ),
            (
                maknae_security::RESOURCE_TOOL_PROGRAM,
                AttrValue::Set(["cargo".to_string()].into()),
            ),
            (
                maknae_security::RESOURCE_TOOL_ARGV,
                AttrValue::Str("build".into()),
            ),
            (
                maknae_security::RESOURCE_TOOL_ARGV,
                AttrValue::Set(["build".to_string()].into()),
            ),
            (
                maknae_security::RESOURCE_BINDING_KINDS,
                AttrValue::List(vec![]),
            ),
            (maknae_security::RESOURCE_TOOL_MODE, AttrValue::Int(0)),
            (
                maknae_security::RESOURCE_TOOL_MODE,
                AttrValue::List(vec!["positional".into()]),
            ),
        ] {
            let mut r = build(TOOL_USER, &["build"]);
            r.resource.0.insert(key, value.clone());
            let d = tool_decided(&lp, &r);
            assert_eq!(
                (d.verdict, d.cited),
                (Verdict::Indeterminate, None),
                "{key} {value:?}"
            );
        }
        let without = |key: &str| {
            let mut r = build(TOOL_USER, &["build"]);
            let mut kept = Attributes::new();
            for k in [
                maknae_security::RESOURCE_TOOL_ENTRY,
                maknae_security::RESOURCE_TOOL_PROGRAM,
                maknae_security::RESOURCE_TOOL_ARGV,
                maknae_security::RESOURCE_TOOL_MODE,
                maknae_security::RESOURCE_BINDING_KINDS,
            ] {
                if let (true, Some(v)) = (k != key, r.resource.0.get(k)) {
                    kept.insert(k, v.clone());
                }
            }
            r.resource.0 = kept;
            tool_decided(&lp, &r).verdict
        };
        for key in [
            maknae_security::RESOURCE_TOOL_ENTRY,
            maknae_security::RESOURCE_TOOL_PROGRAM,
            maknae_security::RESOURCE_TOOL_ARGV,
            maknae_security::RESOURCE_TOOL_MODE,
        ] {
            assert_eq!(without(key), Verdict::Indeterminate, "{key}");
        }
        assert_eq!(
            without(maknae_security::RESOURCE_BINDING_KINDS),
            permit_with_audit()
        );
    }

    #[test]
    fn foreign_conversation_is_refused() {
        let lp = lp_tool(TOOL_SITE_ALLOW, &["user"], &[]);
        let with = |state: &str, owner: u32| {
            let mut r = build(TOOL_USER, &["build"]);
            r.resource
                .0
                .insert(RESOURCE_CONVERSATION_STATE, AttrValue::Str(state.into()));
            r.resource.0.insert(
                RESOURCE_CONVERSATION_OWNER,
                AttrValue::Int(i64::from(owner)),
            );
            tool_decided(&lp, &r).verdict
        };
        assert_eq!(with(CONVERSATION_ACTIVE, TOOL_ADMIN), deny(FOREIGN));
        assert_eq!(with(CONVERSATION_UNKNOWN, TOOL_USER), deny(NOT_ACTIVE));
        assert_eq!(with(CONVERSATION_ACTIVE, TOOL_USER), permit_with_audit());
        assert_eq!(
            with("sentinel-674-state", TOOL_USER),
            Verdict::Indeterminate
        );
    }

    fn limit(lp: &mut LoadedPolicy, uid: u32, allow: &[&'static str]) {
        let entry = lp.subjects.0.get_mut(&uid).unwrap();
        entry.actions = Some(SubjectActionSet {
            allow: allow.iter().map(|a| (*a, (*a).to_string())).collect(),
            deny: BTreeMap::new(),
        });
    }

    const LIMITED_SUBJECT: &str = "permissions:\n  allow: []\nsubjects:\n  tuser:\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo build *)\"]\n";

    #[test]
    fn actions_limit_without_tool_invoke_refuses_after_the_ceiling_and_before_the_role() {
        let mut lp = lp_tool(LIMITED_SUBJECT, &[], &[]);
        limit(&mut lp, TOOL_USER, &["session.new"]);
        let d = tool_decided(&lp, &build(TOOL_USER, &["build"]));
        assert!(
            matches!(&d.verdict, Verdict::Deny { reason } if reason.contains("tool.invoke is not in") && reason.contains("actions allow")),
            "{d:?}"
        );
        assert_eq!(d.role, Some("user"));
        lp.tools = Default::default();
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build"])).verdict,
            deny("tool: no tools configured")
        );
        let mut denied = lp_tool(LIMITED_SUBJECT, &["user"], &[]);
        denied.subjects.0.get_mut(&TOOL_USER).unwrap().actions = Some(SubjectActionSet {
            allow: BTreeMap::new(),
            deny: [("tool.invoke", "tool.*".to_string())].into(),
        });
        assert_eq!(
            tool_decided(&denied, &build(TOOL_USER, &["build"])).verdict,
            deny("subject tuser: tool.invoke denied by subjects.tuser.actions entry tool.*")
        );
    }

    #[test]
    fn actions_limit_listing_tool_invoke_proceeds() {
        let mut lp = lp_tool(LIMITED_SUBJECT, &["user"], &[]);
        limit(&mut lp, TOOL_USER, &["tool.invoke"]);
        let d = tool_decided(&lp, &build(TOOL_USER, &["build"]));
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(
            d.cited,
            Some(Cited::SubjectPath {
                subject: "tuser".into(),
                effect: Effect::Allow,
                source: "Tool(sentinel-674-build cargo build *)".into(),
            })
        );
    }

    fn role_cite(effect: Effect, source: &str) -> Option<Cited> {
        Some(Cited::RolePath {
            role: "user",
            effect,
            source: source.into(),
        })
    }

    const ROLE_USER_TOOLS: &str = "roles:\n  user:\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo test *)\", \"Tool(sentinel-674-vault vault read *)\"]\n      deny: [\"Tool(sentinel-674-build cargo build --release*)\", \"Tool(sentinel-674-build cargo build -v*)\"]\n";

    #[test]
    fn role_tool_allow_joins_site_list() {
        let lp = lp_tool(
            &format!("permissions:\n  allow: [\"Tool(sentinel-674-build cargo build *)\"]\n{ROLE_USER_TOOLS}"),
            &["admin", "user"],
            &[],
        );
        let user = tool_decided(&lp, &build(TOOL_USER, &["test", "x"]));
        assert_eq!(
            (user.verdict, user.cited),
            (
                permit_with_audit(),
                role_cite(Effect::Allow, "Tool(sentinel-674-build cargo test *)")
            )
        );
        let site = tool_decided(&lp, &build(TOOL_USER, &["build", "x"]));
        assert_eq!(
            (site.verdict, site.cited),
            (
                permit_with_audit(),
                site_cite(Effect::Allow, "Tool(sentinel-674-build cargo build *)")
            )
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_ADMIN, &["test", "x"])).verdict,
            no_tool_entry("admin")
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_ADMIN, &["build", "x"])).cited,
            site_cite(Effect::Allow, "Tool(sentinel-674-build cargo build *)")
        );
    }

    #[test]
    fn role_tool_allow_joins_subject_list_that_replaces_site() {
        let lp = lp_tool(
            &format!("permissions:\n  allow: [\"Tool(sentinel-674-build cargo build *)\"]\nsubjects:\n  tuser:\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo test *)\"]\n{ROLE_USER_TOOLS}"),
            &["user"],
            &[],
        );
        assert_eq!(
            tool_decided(&lp, &build(TOOL_USER, &["build", "x"])).verdict,
            no_tool_entry("user")
        );
        let subject = tool_decided(&lp, &build(TOOL_USER, &["test", "x"]));
        assert_eq!(subject.verdict, permit_with_audit());
        assert_eq!(
            subject.cited,
            Some(Cited::SubjectPath {
                subject: "tuser".into(),
                effect: Effect::Allow,
                source: "Tool(sentinel-674-build cargo test *)".into(),
            })
        );
        let role = tool_decided(
            &lp,
            &tool_req(TOOL_USER, "sentinel-674-vault", "vault", &["read", "x"]),
        );
        assert_eq!(
            (role.verdict, role.cited),
            (
                permit_with_audit(),
                role_cite(Effect::Allow, "Tool(sentinel-674-vault vault read *)")
            )
        );
    }

    #[test]
    fn role_deny_overrides_site_allow() {
        let site = "permissions:\n  allow: [\"Tool(sentinel-674-build cargo build *)\"]\n  deny: [\"Tool(sentinel-674-build cargo build -v*)\"]\n";
        let replaced = "subjects:\n  tuser:\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo build *)\"]\n      deny: [\"Tool(sentinel-674-build cargo build --release-x*)\"]\n";
        for body in [
            format!("{site}{ROLE_USER_TOOLS}"),
            format!("{site}{replaced}{ROLE_USER_TOOLS}"),
        ] {
            let lp = lp_tool(&body, &["admin", "user"], &[]);
            let d = tool_decided(&lp, &build(TOOL_USER, &["build", "--release"]));
            assert_eq!(
                d.verdict,
                deny("denied by roles.user.permissions entry Tool(sentinel-674-build cargo build --release*)"),
                "{body}"
            );
            assert_eq!(
                d.cited,
                role_cite(
                    Effect::Deny,
                    "Tool(sentinel-674-build cargo build --release*)"
                )
            );
            let first = tool_decided(&lp, &build(TOOL_USER, &["build", "-v"]));
            assert_eq!(
                (first.verdict, first.cited),
                (
                    deny("denied by policy entry Tool(sentinel-674-build cargo build -v*)"),
                    site_cite(Effect::Deny, "Tool(sentinel-674-build cargo build -v*)")
                )
            );
            assert_eq!(
                tool_decided(&lp, &build(TOOL_ADMIN, &["build", "--release"])).verdict,
                permit_with_audit()
            );
        }
        let lp = lp_tool(
            &format!("{site}{replaced}{ROLE_USER_TOOLS}"),
            &["user"],
            &[],
        );
        let own = tool_decided(&lp, &build(TOOL_USER, &["build", "--release-x"]));
        assert_eq!(
            own.verdict,
            deny("denied by subjects.tuser.permissions entry Tool(sentinel-674-build cargo build --release-x*)")
        );
    }

    #[test]
    fn a_uid_lp_agents_knows_has_no_role_stage_whatever_its_entry() {
        let mut lp = lp_tool(ROLE_USER_TOOLS, &["user"], &[]);
        let user = lp.policy.role_permissions("user").unwrap().clone();
        assert_eq!(
            role_stage(&lp, TOOL_USER, None, "user"),
            Some(("user", &user))
        );
        assert_eq!(role_stage(&lp, TOOL_USER, None, "admin"), None);
        lp.agents.0.insert(TOOL_USER, "hobi".into());
        assert_eq!(role_stage(&lp, TOOL_USER, None, "user"), None);
    }

    #[test]
    fn agent_ignores_role_tool_grants() {
        let site = AGENT_SITE.replace(
            "  user:\n    allow: [\"session.prompt\", \"session.new\"]\n",
            "  user:\n    allow: [\"session.prompt\", \"session.new\"]\n    permissions:\n      allow: [\"Tool(sentinel-674-build cargo build *)\"]\n      deny: [\"Tool(sentinel-674-build cargo test --x*)\"]\n",
        );
        assert_ne!(site, AGENT_SITE);
        for agent_policy in [
            None,
            Some("schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-build cargo test *)\"]\n"),
        ] {
            let mut lp = lp_agent("user", agent_policy);
            lp.policy = maknae_config::parse_authz(&site).unwrap();
            lp.action_grants = tool_grants(&["user"], &[]);
            lp.tools = std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_674).unwrap());
            let agent = tool_decided(
                &lp,
                &on_channel(
                    build(HOBI_UID, &["build"]),
                    Some(maknae_security::CHANNEL_AGENT),
                    Some("hobi"),
                ),
            );
            assert_eq!(agent.verdict, no_tool_entry("user"), "{agent_policy:?}");
            let human = tool_decided(&lp, &build(HUMAN_UID, &["build"]));
            assert_eq!(
                (human.verdict, human.cited),
                (
                    permit_with_audit(),
                    role_cite(Effect::Allow, "Tool(sentinel-674-build cargo build *)")
                )
            );
        }
        let mut lp = lp_agent(
            "user",
            Some("schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-build cargo test *)\"]\n"),
        );
        lp.policy = maknae_config::parse_authz(&site).unwrap();
        lp.action_grants = tool_grants(&["user"], &[]);
        lp.tools = std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_674).unwrap());
        let own = tool_decided(
            &lp,
            &on_channel(
                build(HOBI_UID, &["test", "--x"]),
                Some(maknae_security::CHANNEL_AGENT),
                Some("hobi"),
            ),
        );
        assert_eq!(own.verdict, permit_with_audit());
    }

    #[test]
    fn an_agent_is_decided_by_its_own_tool_grants_on_the_agent_channel() {
        let mut lp = lp_agent(
            "user",
            Some("schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-674-build cargo build *)\"]\n"),
        );
        lp.action_grants = tool_grants(&["user"], &[]);
        lp.tools = std::sync::Arc::new(maknae_config::ToolsCatalog::parse(TOOLS_674).unwrap());
        let ask = |lp: &LoadedPolicy, argv: &[&str]| {
            tool_decided(
                lp,
                &on_channel(
                    build(HOBI_UID, argv),
                    Some(maknae_security::CHANNEL_AGENT),
                    Some("hobi"),
                ),
            )
        };
        let d = ask(&lp, &["build"]);
        assert_eq!(d.verdict, permit_with_audit());
        assert_eq!(
            d.cited,
            Some(Cited::AgentPath {
                agent: "hobi".into(),
                effect: Effect::Allow,
                source: "Tool(sentinel-674-build cargo build *)".into(),
            })
        );
        assert_eq!(ask(&lp, &["test"]).verdict, no_tool_entry("user"));
        let off = tool_decided(&lp, &build(HOBI_UID, &["build"]));
        assert_eq!(off.verdict, deny("agent hobi: not on the agent channel"));
        limit(&mut lp, HOBI_UID, &["session.new"]);
        assert!(matches!(
            &ask(&lp, &["build"]).verdict,
            Verdict::Deny { reason } if reason.contains("tool.invoke is not in") && reason.contains("actions allow")
        ));
    }

    fn on_plane(mut r: SecRequest, plane: Option<AttrValue>) -> SecRequest {
        if let Some(p) = plane {
            r.subject.0.insert(maknae_security::SUBJECT_PLANE, p);
        }
        r
    }

    fn control_plane() -> Option<AttrValue> {
        Some(AttrValue::Str(maknae_security::PLANE_CONTROL.into()))
    }

    fn poll_on(
        uid: u32,
        channel: &str,
        agent: Option<&str>,
        plane: Option<AttrValue>,
        op: Option<AttrValue>,
    ) -> SecRequest {
        let mut s = Attributes::new();
        s.insert(SUBJECT_UID, AttrValue::Int(i64::from(uid)));
        let mut c = Attributes::new();
        c.insert(
            maknae_security::CONTEXT_DAC_LANE,
            AttrValue::Str(maknae_security::Lane::Local.as_str().into()),
        );
        if let Some(op) = op {
            c.insert(maknae_security::CONTEXT_CONTROL_OP, op);
        }
        let r = SecRequest {
            subject: Subject(s),
            resource: Resource(Attributes::new()),
            action: Action(maknae_security::ACTION_AGENT_CONTROL.into()),
            context: Context(c),
        };
        on_plane(on_channel(r, Some(channel), agent), plane)
    }

    fn poll_by(uid: u32, plane: Option<AttrValue>, op: Option<AttrValue>) -> SecRequest {
        poll_on(uid, maknae_security::CHANNEL_AGENT, Some("hobi"), plane, op)
    }

    fn notice_poll() -> Option<AttrValue> {
        Some(AttrValue::Str(
            maknae_security::CONTROL_OP_NOTICE_POLL.into(),
        ))
    }

    fn poll() -> SecRequest {
        poll_by(HOBI_UID, control_plane(), notice_poll())
    }

    #[test]
    fn an_enrolled_agents_notice_poll_on_the_control_plane_is_permitted() {
        for role in ["user", "guest"] {
            let d = decide_loaded_cited(&lp_agent(role, None), &principal(), &poll());
            assert_eq!(d.verdict, permit_with_audit(), "{role}");
            assert_eq!((d.role, d.cited), (Some(role), None), "{role}");
        }
    }

    fn state_poll() -> SecRequest {
        let op = AttrValue::Str(maknae_security::CONTROL_OP_STATE_POLL.into());
        poll_by(HOBI_UID, control_plane(), Some(op))
    }

    #[test]
    fn an_enrolled_agents_state_poll_on_the_control_plane_is_permitted() {
        for role in ["user", "guest"] {
            let d = decide_loaded_cited(&lp_agent(role, None), &principal(), &state_poll());
            assert_eq!(d.verdict, permit_with_audit(), "{role}");
            assert_eq!((d.role, d.cited), (Some(role), None), "{role}");
        }
    }

    #[test]
    fn a_contained_agents_state_poll_is_denied() {
        let lp = lp_agent("adversary", None);
        let d = decide_loaded_cited(&lp, &principal(), &state_poll());
        assert_eq!(d.verdict, deny("subject contained: role=adversary"));
        assert_eq!(d.role, Some("adversary"));
        assert_eq!(
            control_arm(&lp.agents, HOBI_UID, Role::Adversary, &state_poll()),
            Some(deny("subject contained: role=adversary"))
        );
    }

    #[test]
    fn agent_control_without_the_control_plane_is_denied() {
        let lp = lp_agent("user", None);
        let person = poll_on(
            HUMAN_UID,
            maknae_security::CHANNEL_CLIENT,
            None,
            None,
            notice_poll(),
        );
        for r in [poll_by(HOBI_UID, None, notice_poll()), person] {
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &r).verdict,
                deny("agent.control: only on the control plane")
            );
        }
    }

    #[test]
    fn any_other_action_on_the_control_plane_is_denied() {
        let lp = lp_agent("user", None);
        for action in [
            "session.task",
            "liveness.ping",
            "admin.whoami",
            "fs.read",
            "board.read",
            "session.prompt",
        ] {
            let mut off = as_hobi(action);
            if action == "session.task" {
                off.context.0.insert(
                    maknae_security::CONTEXT_TASK_OP,
                    AttrValue::Str("claim".into()),
                );
            }
            let r = on_plane(off.clone(), control_plane());
            assert!(
                !matches!(
                    decide_loaded_cited(&lp, &principal(), &off).verdict,
                    Verdict::Deny { ref reason } if reason == "plane control: only agent.control"
                ),
                "{action}"
            );
            assert_eq!(
                decide_loaded_cited(&lp, &principal(), &r).verdict,
                deny("plane control: only agent.control"),
                "{action}"
            );
        }
    }

    #[test]
    fn a_kernel_class_action_on_the_control_plane_is_denied() {
        let lp = lp_agent("user", None);
        let mut kernel = request(Some(i64::from(OPERATOR_UID)), "kernel.contain", None);
        kernel.subject.0.insert(
            maknae_security::SUBJECT_INITIATOR,
            AttrValue::Str(maknae_security::INITIATOR_KERNEL.into()),
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &kernel).verdict,
            permit_with_audit()
        );
        for r in [
            on_plane(kernel, control_plane()),
            on_plane(as_hobi("kernel.session.terminate"), control_plane()),
        ] {
            let d = decide_loaded_cited(&lp, &principal(), &r);
            assert_eq!(d.verdict, deny("plane control: only agent.control"));
            assert_eq!(d.role, None);
        }
    }

    #[test]
    fn an_unknown_plane_value_is_denied() {
        let lp = lp_agent("user", None);
        for plane in [AttrValue::Str("data".into()), AttrValue::Int(1)] {
            for r in [
                poll_by(HOBI_UID, Some(plane.clone()), notice_poll()),
                on_plane(as_hobi("liveness.ping"), Some(plane.clone())),
            ] {
                assert_eq!(
                    decide_loaded_cited(&lp, &principal(), &r).verdict,
                    deny("plane: no known plane"),
                    "{plane:?}"
                );
            }
        }
    }

    #[test]
    fn an_unknown_control_operation_is_denied() {
        let lp = lp_agent("user", None);
        let r = poll_by(
            HOBI_UID,
            control_plane(),
            Some(AttrValue::Str("reboot".into())),
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &r).verdict,
            deny("agent.control: unknown operation")
        );
    }

    #[test]
    fn a_missing_control_operation_is_indeterminate() {
        let lp = lp_agent("user", None);
        for op in [None, Some(AttrValue::Int(0))] {
            let d = decide_loaded_cited(&lp, &principal(), &poll_by(HOBI_UID, control_plane(), op));
            assert_eq!(d.verdict, Verdict::Indeterminate);
            assert_eq!(d.role, Some("user"));
        }
    }

    #[test]
    fn a_contained_agents_notice_poll_is_denied() {
        let lp = lp_agent("adversary", None);
        let d = decide_loaded_cited(&lp, &principal(), &poll());
        assert_eq!(d.verdict, deny("subject contained: role=adversary"));
        assert_eq!(d.role, Some("adversary"));
        assert_eq!(
            control_arm(&lp.agents, HOBI_UID, Role::Adversary, &poll()),
            Some(deny("subject contained: role=adversary"))
        );
    }

    #[test]
    fn a_person_on_the_control_plane_is_denied() {
        let lp = lp_agent("user", None);
        assert_eq!(
            decide_loaded_cited(
                &lp,
                &principal(),
                &poll_by(HUMAN_UID, control_plane(), notice_poll())
            )
            .verdict,
            deny("agent channel: uid 1002 is not enrolled agent hobi")
        );
        let client = poll_on(
            HUMAN_UID,
            maknae_security::CHANNEL_CLIENT,
            None,
            control_plane(),
            notice_poll(),
        );
        let d = decide_loaded_cited(&lp, &principal(), &client);
        assert_eq!(
            d.verdict,
            deny("agent.control: an enrolled agent's, on the agent channel")
        );
        assert_eq!(d.role, Some("user"));
        assert_eq!(
            control_arm(&AgentUids::default(), HOBI_UID, Role::User, &poll()),
            Some(deny(
                "agent.control: an enrolled agent's, on the agent channel"
            ))
        );
        assert_eq!(
            control_arm(&lp.agents, HOBI_UID, Role::User, &as_hobi("liveness.ping")),
            None
        );
    }

    #[test]
    fn an_admin_bound_agents_poll_is_denied() {
        let d = decide_loaded_cited(&lp_agent("admin", None), &principal(), &poll());
        assert_eq!(d.verdict, deny("agent hobi: an agent never holds admin"));
        assert_eq!(d.role, Some("admin"));
    }

    #[test]
    fn agent_control_is_not_grantable() {
        for role in ["admin", "user"] {
            let policy = maknae_config::parse_authz(&format!(
                "schema_version: 1\nroles:\n  {role}:\n    allow: [\"agent.control\"]\n"
            ))
            .unwrap();
            assert_eq!(
                crate::validate_grants(&policy.action_grants),
                Err(crate::AuthzBasicError::UnknownActionTerm(
                    "agent.control".into()
                )),
                "{role}"
            );
        }
    }

    #[test]
    fn an_agent_policy_cannot_deny_the_notice_poll() {
        let lp = lp_agent(
            "user",
            Some("schema_version: 1\nactions:\n  allow: [\"session.prompt\"]\n"),
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &as_hobi("session.delete")).verdict,
            deny("subject hobi-svc: session.delete is not in agents.hobi.policy.actions allow")
        );
        assert_eq!(
            decide_loaded_cited(&lp, &principal(), &poll()).verdict,
            permit_with_audit()
        );
    }

    mod net_connect {
        use super::*;

        const NET_SENTINEL: &str = "net-566-sentinel";
        const NET_SENTINEL_UID: u32 = 1566;
        const NET_SITE: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\nroles:\n  admin:\n    allow: [\"tool.invoke\"]\n  user:\n    allow: [\"tool.invoke\"]\n";

        fn lp_net(role: &str, roles_tail: &str, subjects_block: &str) -> LoadedPolicy {
            let policy =
                maknae_config::parse_authz(&format!("{NET_SITE}{roles_tail}{subjects_block}"))
                    .unwrap();
            let lookups: crate::Lookups =
                [("operator", OPERATOR_UID), (NET_SENTINEL, NET_SENTINEL_UID)]
                    .into_iter()
                    .map(|(n, u)| (n.to_string(), Some(u)))
                    .collect();
            let mut bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
            bindings.insert("admin".into(), vec!["operator".into()]);
            bindings
                .entry(role.into())
                .or_default()
                .push(NET_SENTINEL.into());
            let uid_map: UidMap = crate::found(&lookups);
            LoadedPolicy {
                roles: Roles::File(resolve(&Some(bindings), &uid_map).unwrap()),
                action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
                destinations: crate::validate_destinations(&policy.destinations).unwrap(),
                subjects: crate::validate_subjects(&policy, &lookups).unwrap(),
                agents: Default::default(),
                taskers: Default::default(),
                boards: Default::default(),
                policy,
                sensitive: Default::default(),
                tools: Default::default(),
                fold: maknae_config::Fold::None,
            }
        }

        fn connect(uid: u32, target: &str, sites: &[&str], peer: &str) -> SecRequest {
            let mut r = request(Some(i64::from(uid)), "net.connect", None);
            let bag = &mut r.resource.0;
            bag.insert(
                maknae_security::RESOURCE_NET_TARGET,
                AttrValue::Str(target.into()),
            );
            bag.insert(
                maknae_security::RESOURCE_NET_SITES,
                AttrValue::Set(sites.iter().map(|s| s.to_string()).collect()),
            );
            bag.insert(
                maknae_security::RESOURCE_NET_METHOD,
                AttrValue::Str("connect".into()),
            );
            bag.insert(
                maknae_security::RESOURCE_NET_PEER,
                AttrValue::Str(peer.into()),
            );
            bag.insert(
                maknae_security::RESOURCE_NET_GRANT_ACTION,
                AttrValue::Str("tool.invoke".into()),
            );
            r
        }

        fn decided(lp: &LoadedPolicy, r: &SecRequest) -> Decided {
            decide_loaded_cited(lp, &principal(), r)
        }

        fn off_site(target: &str) -> Verdict {
            deny(&format!(
                "net.connect: {target} is not one of the grant's sites"
            ))
        }

        #[test]
        fn the_class_and_the_vocabulary_carry_net_connect() {
            assert_eq!(class_of("net.connect"), Some(Class::Net));
            assert_eq!(class_of("net"), Some(Class::Net));
            assert_eq!(class_of("netx.connect"), None);
            assert_eq!(
                expanded("net.*").unwrap(),
                vec![("net.connect", "net.*".to_string())]
            );
            assert_eq!(
                expanded("net.connect").unwrap(),
                vec![("net.connect", "net.connect".to_string())]
            );
            for p in ["net.connect", "net.*"] {
                let policy = maknae_config::parse_authz(&format!(
                    "schema_version: 1\nroles:\n  user:\n    allow: [\"{p}\"]\n"
                ))
                .unwrap();
                assert_eq!(
                    crate::validate_grants(&policy.action_grants),
                    Err(crate::AuthzBasicError::UnknownActionTerm(p.into())),
                    "{p}"
                );
            }
        }

        #[test]
        fn a_granted_role_reaches_its_sites_with_a_matching_peer() {
            for (role, uid) in [("user", NET_SENTINEL_UID), ("admin", OPERATOR_UID)] {
                let lp = lp_net(role, "", "");
                for (target, sites) in [
                    ("example.com:443", &["example.com"][..]),
                    ("example.com:80", &["example.com"][..]),
                    ("example.com:8080", &["other.net", "example.com:8080"][..]),
                    ("[2001:db8::1]:443", &["[2001:db8::1]"][..]),
                    ("192.0.2.7:443", &["192.0.2.7"][..]),
                ] {
                    let d = decided(&lp, &connect(uid, target, sites, "match"));
                    assert_eq!(d.verdict, permit_with_audit(), "{role} {target}");
                    assert_eq!(
                        d.cited,
                        grant_cite(Role::from_key(role).unwrap().key(), "tool.invoke")
                    );
                }
            }
        }

        #[test]
        fn a_star_grant_permits_net_connect_to_any_host() {
            let lp = lp_net("user", "", "");
            for (target, sites) in [
                ("example.com:443", &["*"][..]),
                ("10.0.0.1:80", &["*"][..]),
                ("[2001:db8::1]:443", &["*"][..]),
                ("169.254.169.254:80", &["*"][..]),
                ("example.com:8443", &["*:8443"][..]),
            ] {
                let d = decided(&lp, &connect(NET_SENTINEL_UID, target, sites, "match"));
                assert_eq!(d.verdict, permit_with_audit(), "{target}");
            }
            for (target, sites) in [
                ("example.com:8443", &["*"][..]),
                ("example.com:443", &["*:8443"][..]),
            ] {
                assert_eq!(
                    decided(&lp, &connect(NET_SENTINEL_UID, target, sites, "match")).verdict,
                    off_site(target),
                    "{target}"
                );
            }
        }

        #[test]
        fn a_target_no_site_allows_is_denied() {
            let lp = lp_net("user", "", "");
            for (target, sites) in [
                ("example.com:8080", &["example.com"][..]),
                ("evil.example:443", &["example.com"][..]),
                ("example.com:443", &["example.com:8443"][..]),
                ("[2001:db8::2]:443", &["[2001:db8::1]"][..]),
                ("example.com:443", &[][..]),
            ] {
                assert_eq!(
                    decided(&lp, &connect(NET_SENTINEL_UID, target, sites, "match")).verdict,
                    off_site(target),
                    "{target}"
                );
            }
        }

        #[test]
        fn a_peer_that_is_not_the_grants_is_denied() {
            let lp = lp_net("user", "", "");
            let r = |peer| connect(NET_SENTINEL_UID, "example.com:443", &["example.com"], peer);
            assert_eq!(
                decided(&lp, &r("mismatch")).verdict,
                deny("net.connect: the connecting uid is not the grant's (mismatch)")
            );
            let unknown = decided(&lp, &r("unknown")).verdict;
            if cfg!(target_os = "linux") {
                assert_eq!(
                    unknown,
                    deny("net.connect: the connecting uid is not the grant's (unknown)")
                );
            } else {
                assert_eq!(unknown, permit_with_audit());
            }
            assert_eq!(decided(&lp, &r("matched")).verdict, Verdict::Indeterminate);
        }

        #[test]
        fn a_role_without_the_tool_grant_is_never_permitted() {
            let r = |uid| connect(uid, "example.com:443", &["example.com"], "match");
            let mut ungranted = lp_net("user", "", "");
            ungranted.action_grants = ActionGrants::default();
            assert_eq!(
                decided(&ungranted, &r(NET_SENTINEL_UID)).verdict,
                Verdict::NotApplicable {
                    note: Some("role user: no rule for tool.invoke".into())
                }
            );
            let mut denied = lp_net("user", "", "");
            denied.action_grants = crate::validate_grants(
                    &maknae_config::parse_authz(
                        "schema_version: 1\nroles:\n  user:\n    allow: [\"tool.invoke\"]\n    deny: [\"tool.invoke\"]\n",
                    )
                    .unwrap()
                    .action_grants,
            )
            .unwrap();
            let d = decided(&denied, &r(NET_SENTINEL_UID));
            assert_eq!(d.verdict, deny("denied by role grant tool.invoke"));
            for (role, verdict) in [
                (
                    "guest",
                    Verdict::NotApplicable {
                        note: Some("role guest: no rule for net.connect".into()),
                    },
                ),
                ("adversary", deny(CONTAINED)),
            ] {
                assert_eq!(
                    decided(&lp_net(role, "", ""), &r(NET_SENTINEL_UID)).verdict,
                    verdict,
                    "{role}"
                );
            }
            assert_eq!(
                decided(&lp_net("user", "", ""), &r(4242)).verdict,
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                }
            );
        }

        #[test]
        fn a_bag_the_kernel_did_not_stamp_whole_is_indeterminate() {
            let lp = lp_net("user", "", "");
            let good = connect(
                NET_SENTINEL_UID,
                "example.com:443",
                &["example.com"],
                "match",
            );
            assert_eq!(decided(&lp, &good).verdict, permit_with_audit());
            let with = |key: &str, v: Option<AttrValue>| {
                let mut r = good.clone();
                match v {
                    Some(v) => r.resource.0.insert(key, v),
                    None => {
                        let mut kept = Attributes::new();
                        for (k, v) in r.resource.0.iter().filter(|(k, _)| *k != key) {
                            kept.insert(k, v.clone());
                        }
                        r.resource.0 = kept;
                    }
                }
                r
            };
            let s = |t: &str| Some(AttrValue::Str(t.into()));
            for (key, v) in [
                (maknae_security::RESOURCE_NET_TARGET, None),
                (maknae_security::RESOURCE_NET_TARGET, s("example.com")),
                (maknae_security::RESOURCE_NET_TARGET, s("example.com:+443")),
                (maknae_security::RESOURCE_NET_TARGET, s("example.com:65536")),
                (maknae_security::RESOURCE_NET_TARGET, s("example.com:")),
                (
                    maknae_security::RESOURCE_NET_TARGET,
                    Some(AttrValue::Int(443)),
                ),
                (maknae_security::RESOURCE_NET_SITES, None),
                (maknae_security::RESOURCE_NET_SITES, s("example.com")),
                (
                    maknae_security::RESOURCE_NET_SITES,
                    Some(AttrValue::Set(["*.example.com".to_string()].into())),
                ),
                (maknae_security::RESOURCE_NET_PEER, None),
                (
                    maknae_security::RESOURCE_NET_PEER,
                    Some(AttrValue::Bool(true)),
                ),
                (maknae_security::RESOURCE_NET_GRANT_ACTION, None),
                (maknae_security::RESOURCE_NET_GRANT_ACTION, s("net.connect")),
                (
                    maknae_security::RESOURCE_NET_GRANT_ACTION,
                    Some(AttrValue::Bool(true)),
                ),
            ] {
                assert_eq!(
                    decided(&lp, &with(key, v.clone())).verdict,
                    Verdict::Indeterminate,
                    "{key} {v:?}"
                );
            }
        }

        #[test]
        fn a_subjects_actions_list_limits_net_connect() {
            let r = connect(
                NET_SENTINEL_UID,
                "example.com:443",
                &["example.com"],
                "match",
            );
            let limited = lp_net(
                "user",
                "",
                &format!(
                    "subjects:\n  {NET_SENTINEL}:\n    actions:\n      allow: [\"tool.invoke\"]\n"
                ),
            );
            assert_eq!(
                decided(&limited, &r).verdict,
                deny(&format!(
                    "subject {NET_SENTINEL}: net.connect is not in subjects.{NET_SENTINEL}.actions allow"
                ))
            );
            let listed = lp_net(
                "user",
                "",
                &format!("subjects:\n  {NET_SENTINEL}:\n    actions:\n      allow: [\"tool.invoke\", \"net.*\"]\n"),
            );
            assert_eq!(decided(&listed, &r).verdict, permit_with_audit());
        }

        #[test]
        fn an_enrolled_agent_on_its_channel_is_decided_like_its_role() {
            let mut lp = lp_agent_over("user", None, true);
            lp.action_grants = crate::validate_grants(
                &maknae_config::parse_authz(
                    "schema_version: 1\nroles:\n  user:\n    allow: [\"tool.invoke\"]\n",
                )
                .unwrap()
                .action_grants,
            )
            .unwrap();
            let on = on_channel(
                connect(HOBI_UID, "example.com:443", &["example.com"], "match"),
                Some(maknae_security::CHANNEL_AGENT),
                Some("hobi"),
            );
            assert_eq!(decided(&lp, &on).verdict, permit_with_audit());
            let off = connect(HOBI_UID, "example.com:443", &["example.com"], "match");
            assert_eq!(
                decided(&lp, &off).verdict,
                deny("agent hobi: not on the agent channel")
            );
        }
    }

    mod launch_report {
        use super::*;

        const LAUNCH_SENTINEL: &str = "launch-848-sentinel";
        const LAUNCH_SENTINEL_UID: u32 = 1848;
        const LAUNCH_SITE: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\nroles:\n  admin:\n    allow: [\"tool.invoke\"]\n  user:\n    allow: [\"tool.invoke\"]\n";

        fn lp_launch(role: &str, subjects_block: &str) -> LoadedPolicy {
            let policy =
                maknae_config::parse_authz(&format!("{LAUNCH_SITE}{subjects_block}")).unwrap();
            let lookups: crate::Lookups = [
                ("operator", OPERATOR_UID),
                (LAUNCH_SENTINEL, LAUNCH_SENTINEL_UID),
            ]
            .into_iter()
            .map(|(n, u)| (n.to_string(), Some(u)))
            .collect();
            let mut bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
            bindings.insert("admin".into(), vec!["operator".into()]);
            bindings
                .entry(role.into())
                .or_default()
                .push(LAUNCH_SENTINEL.into());
            let uid_map: UidMap = crate::found(&lookups);
            LoadedPolicy {
                roles: Roles::File(resolve(&Some(bindings), &uid_map).unwrap()),
                action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
                destinations: crate::validate_destinations(&policy.destinations).unwrap(),
                subjects: crate::validate_subjects(&policy, &lookups).unwrap(),
                agents: Default::default(),
                taskers: Default::default(),
                boards: Default::default(),
                policy,
                sensitive: Default::default(),
                tools: Default::default(),
                fold: maknae_config::Fold::None,
            }
        }

        fn report(uid: u32) -> SecRequest {
            request(Some(i64::from(uid)), "launch.report", None)
        }

        fn decided(lp: &LoadedPolicy, r: &SecRequest) -> Decided {
            decide_loaded_cited(lp, &principal(), r)
        }

        #[test]
        fn the_class_carries_launch_report_and_no_list_or_grant_may_name_it() {
            assert_eq!(class_of("launch.report"), Some(Class::Launch));
            assert_eq!(class_of("launch"), Some(Class::Launch));
            assert_eq!(class_of("launchx.report"), None);
            for p in ["launch.report", "launch.*"] {
                assert_eq!(
                    expanded(p),
                    Err(crate::AuthzBasicError::UngrantableAction(p.into())),
                    "{p}"
                );
                let policy = maknae_config::parse_authz(&format!(
                    "schema_version: 1\nroles:\n  user:\n    allow: [\"{p}\"]\n"
                ))
                .unwrap();
                assert_eq!(
                    crate::validate_grants(&policy.action_grants),
                    Err(crate::AuthzBasicError::UnknownActionTerm(p.into())),
                    "{p}"
                );
            }
            assert!(!ACTION_VOCABULARY.contains(&"launch.report"));
            assert!(!GRANTABLE_ACTIONS.contains(&"launch.report"));
        }

        #[test]
        fn launch_report_rides_the_roles_tool_invoke_grant() {
            for (role, uid) in [("user", LAUNCH_SENTINEL_UID), ("admin", OPERATOR_UID)] {
                let d = decided(&lp_launch(role, ""), &report(uid));
                assert_eq!(d.verdict, permit_with_audit(), "{role}");
                assert_eq!(
                    d.cited,
                    grant_cite(Role::from_key(role).unwrap().key(), "tool.invoke")
                );
                assert_eq!(d.role, Some(Role::from_key(role).unwrap().key()));
            }
        }

        #[test]
        fn a_role_without_the_tool_grant_is_never_permitted_a_report() {
            let mut ungranted = lp_launch("user", "");
            ungranted.action_grants = ActionGrants::default();
            assert_eq!(
                decided(&ungranted, &report(LAUNCH_SENTINEL_UID)).verdict,
                Verdict::NotApplicable {
                    note: Some("role user: no rule for tool.invoke".into())
                }
            );
            let mut denied = lp_launch("user", "");
            denied.action_grants = crate::validate_grants(
                &maknae_config::parse_authz(
                    "schema_version: 1\nroles:\n  user:\n    allow: [\"tool.invoke\"]\n    deny: [\"tool.invoke\"]\n",
                )
                .unwrap()
                .action_grants,
            )
            .unwrap();
            assert_eq!(
                decided(&denied, &report(LAUNCH_SENTINEL_UID)).verdict,
                deny("denied by role grant tool.invoke")
            );
            for (role, verdict) in [
                (
                    "guest",
                    Verdict::NotApplicable {
                        note: Some("role guest: no rule for launch.report".into()),
                    },
                ),
                ("adversary", deny(CONTAINED)),
            ] {
                assert_eq!(
                    decided(&lp_launch(role, ""), &report(LAUNCH_SENTINEL_UID)).verdict,
                    verdict,
                    "{role}"
                );
            }
            assert_eq!(
                decided(&lp_launch("user", ""), &report(4242)).verdict,
                Verdict::NotApplicable {
                    note: Some("subject resolves to no role".into())
                }
            );
        }

        #[test]
        fn a_subjects_actions_list_never_limits_launch_report() {
            let limited = lp_launch(
                "user",
                &format!(
                    "subjects:\n  {LAUNCH_SENTINEL}:\n    actions:\n      allow: [\"tool.invoke\"]\n"
                ),
            );
            assert_eq!(
                decided(&limited, &report(LAUNCH_SENTINEL_UID)).verdict,
                permit_with_audit()
            );
            let none = lp_launch(
                "user",
                &format!(
                    "subjects:\n  {LAUNCH_SENTINEL}:\n    actions:\n      allow: []\n      deny: [\"tool.invoke\"]\n"
                ),
            );
            assert_eq!(
                decided(&none, &report(LAUNCH_SENTINEL_UID)).verdict,
                permit_with_audit()
            );
        }

        #[test]
        fn an_agent_reports_launch_with_an_actions_list_that_omits_it() {
            let mut lp = lp_agent_over(
                "user",
                Some("schema_version: 1\nactions:\n  allow: [\"session.prompt\"]\n"),
                true,
            );
            lp.action_grants = crate::validate_grants(
                &maknae_config::parse_authz(
                    "schema_version: 1\nroles:\n  user:\n    allow: [\"tool.invoke\"]\n",
                )
                .unwrap()
                .action_grants,
            )
            .unwrap();
            let on = on_channel(
                report(HOBI_UID),
                Some(maknae_security::CHANNEL_AGENT),
                Some("hobi"),
            );
            assert_eq!(decided(&lp, &on).verdict, permit_with_audit());
            assert_eq!(
                decided(&lp, &report(HOBI_UID)).verdict,
                deny("agent hobi: not on the agent channel")
            );
            let admin = lp_agent_over("admin", None, true);
            assert_eq!(
                decided(&admin, &on).verdict,
                deny("agent hobi: an agent never holds admin")
            );
        }

        #[test]
        fn plane_refusal_admits_a_report_only_on_the_data_plane() {
            assert_eq!(plane_refusal(&report(LAUNCH_SENTINEL_UID)), None);
            let mut control = report(LAUNCH_SENTINEL_UID);
            control.subject.0.insert(
                maknae_security::SUBJECT_PLANE,
                AttrValue::Str(maknae_security::PLANE_CONTROL.into()),
            );
            assert_eq!(
                plane_refusal(&control),
                Some("plane control: only agent.control".into())
            );
        }
    }

    mod web {
        use super::*;

        const WEB_SENTINEL: &str = "web-566-sentinel";
        const WEB_SENTINEL_UID: u32 = 1567;

        fn lp_web(role: &str, grants: &str, subjects_block: &str) -> LoadedPolicy {
            let policy = maknae_config::parse_authz(&format!(
                "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\nroles:\n  admin:\n    allow: [{grants}]\n  user:\n    allow: [{grants}]\n{subjects_block}"
            ))
            .unwrap();
            let lookups: crate::Lookups =
                [("operator", OPERATOR_UID), (WEB_SENTINEL, WEB_SENTINEL_UID)]
                    .into_iter()
                    .map(|(n, u)| (n.to_string(), Some(u)))
                    .collect();
            let mut bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
            bindings.insert("admin".into(), vec!["operator".into()]);
            bindings
                .entry(role.into())
                .or_default()
                .push(WEB_SENTINEL.into());
            let uid_map: UidMap = crate::found(&lookups);
            LoadedPolicy {
                roles: Roles::File(resolve(&Some(bindings), &uid_map).unwrap()),
                action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
                destinations: crate::validate_destinations(&policy.destinations).unwrap(),
                subjects: crate::validate_subjects(&policy, &lookups).unwrap(),
                agents: Default::default(),
                taskers: Default::default(),
                boards: Default::default(),
                policy,
                sensitive: Default::default(),
                tools: Default::default(),
                fold: maknae_config::Fold::None,
            }
        }

        const BOTH: &str = "\"web.fetch\", \"web.search\"";

        fn asked(uid: u32, action: &str, target: &str, sites: &[&str]) -> SecRequest {
            let mut r = request(Some(i64::from(uid)), action, None);
            let bag = &mut r.resource.0;
            bag.insert(
                maknae_security::RESOURCE_WEB_TARGET,
                AttrValue::Str(target.into()),
            );
            bag.insert(
                maknae_security::RESOURCE_WEB_SITES,
                AttrValue::Set(sites.iter().map(|s| s.to_string()).collect()),
            );
            r
        }

        fn decided(lp: &LoadedPolicy, r: &SecRequest) -> Decided {
            decide_loaded_cited(lp, &principal(), r)
        }

        #[test]
        fn the_class_and_the_vocabulary_carry_the_web_terms() {
            assert_eq!(class_of("web.fetch"), Some(Class::Web));
            assert_eq!(class_of("web.search"), Some(Class::Web));
            assert_eq!(class_of("web"), Some(Class::Web));
            assert_eq!(class_of("webx.fetch"), None);
            assert_eq!(
                expanded("web.*").unwrap(),
                vec![
                    ("web.fetch", "web.*".to_string()),
                    ("web.search", "web.*".to_string())
                ]
            );
            for t in ["web.fetch", "web.search"] {
                assert!(GRANTABLE_ACTIONS.contains(&t));
                assert!(crate::USER_GRANTABLE.contains(&t));
            }
            let lp = lp_web("user", "\"web.*\"", "");
            assert_eq!(
                lp.action_grants.evaluate3_action("user", "web.search"),
                maknae_config::Match3::AllowMatch {
                    source: "web.*".into()
                }
            );
        }

        #[test]
        fn a_granted_role_reaches_a_site_the_web_sites_allow() {
            for (role, uid) in [("user", WEB_SENTINEL_UID), ("admin", OPERATOR_UID)] {
                let lp = lp_web(role, BOTH, "");
                for action in ["web.fetch", "web.search"] {
                    for (target, sites) in [
                        ("example.com:443", &["example.com"][..]),
                        ("example.com:80", &["example.com"][..]),
                        ("example.com:8080", &["other.net", "example.com:8080"][..]),
                        ("[2001:db8::1]:443", &["[2001:db8::1]"][..]),
                    ] {
                        let d = decided(&lp, &asked(uid, action, target, sites));
                        assert_eq!(d.verdict, permit_with_audit(), "{role} {action} {target}");
                        assert_eq!(
                            d.cited,
                            grant_cite(Role::from_key(role).unwrap().key(), action)
                        );
                    }
                    for (target, sites) in [
                        ("example.com:8080", &["example.com"][..]),
                        ("evil.example:443", &["example.com"][..]),
                        ("example.com:443", &[][..]),
                    ] {
                        let d = decided(&lp, &asked(uid, action, target, sites));
                        assert_eq!(
                            d.verdict,
                            deny(&format!("{action}: {target} is not one of the web sites"))
                        );
                        assert_eq!(d.cited, None);
                    }
                }
            }
        }

        #[test]
        fn a_role_without_the_web_grant_is_never_permitted() {
            let r = |uid, action| asked(uid, action, "example.com:443", &["example.com"]);
            let fetch_only = lp_web("user", "\"web.fetch\"", "");
            assert_eq!(
                decided(&fetch_only, &r(WEB_SENTINEL_UID, "web.search")).verdict,
                Verdict::NotApplicable {
                    note: Some("role user: no rule for web.search".into())
                }
            );
            assert_eq!(
                decided(&fetch_only, &r(WEB_SENTINEL_UID, "web.fetch")).verdict,
                permit_with_audit()
            );
            let mut denied = lp_web("user", BOTH, "");
            denied.action_grants = crate::validate_grants(
                &maknae_config::parse_authz(
                    "schema_version: 1\nroles:\n  user:\n    allow: [\"web.*\"]\n    deny: [\"web.fetch\"]\n",
                )
                .unwrap()
                .action_grants,
            )
            .unwrap();
            assert_eq!(
                decided(&denied, &r(WEB_SENTINEL_UID, "web.fetch")).verdict,
                deny("denied by role grant web.fetch")
            );
            for (role, verdict) in [
                (
                    "guest",
                    Verdict::NotApplicable {
                        note: Some("role guest: no rule for web.fetch".into()),
                    },
                ),
                ("adversary", deny(CONTAINED)),
            ] {
                assert_eq!(
                    decided(&lp_web(role, BOTH, ""), &r(WEB_SENTINEL_UID, "web.fetch")).verdict,
                    verdict,
                    "{role}"
                );
            }
        }

        #[test]
        fn a_web_bag_the_kernel_did_not_stamp_whole_is_indeterminate() {
            let lp = lp_web("user", BOTH, "");
            let good = asked(
                WEB_SENTINEL_UID,
                "web.fetch",
                "example.com:443",
                &["example.com"],
            );
            assert_eq!(decided(&lp, &good).verdict, permit_with_audit());
            let with = |key: &str, v: Option<AttrValue>| {
                let mut r = good.clone();
                let mut kept = Attributes::new();
                for (k, v) in r.resource.0.iter().filter(|(k, _)| *k != key) {
                    kept.insert(k, v.clone());
                }
                if let Some(v) = v {
                    kept.insert(key, v);
                }
                r.resource.0 = kept;
                r
            };
            let s = |t: &str| Some(AttrValue::Str(t.into()));
            for (key, v) in [
                (maknae_security::RESOURCE_WEB_TARGET, None),
                (maknae_security::RESOURCE_WEB_TARGET, s("example.com")),
                (maknae_security::RESOURCE_WEB_TARGET, s("example.com:+443")),
                (maknae_security::RESOURCE_WEB_TARGET, s("example.com:65536")),
                (maknae_security::RESOURCE_WEB_TARGET, s("example.com:")),
                (
                    maknae_security::RESOURCE_WEB_TARGET,
                    Some(AttrValue::Int(443)),
                ),
                (maknae_security::RESOURCE_WEB_SITES, None),
                (maknae_security::RESOURCE_WEB_SITES, s("example.com")),
                (
                    maknae_security::RESOURCE_WEB_SITES,
                    Some(AttrValue::Set(["*.example.com".to_string()].into())),
                ),
            ] {
                assert_eq!(
                    decided(&lp, &with(key, v.clone())).verdict,
                    Verdict::Indeterminate,
                    "{key} {v:?}"
                );
            }
        }

        #[test]
        fn a_subjects_actions_list_limits_the_web_terms() {
            let r = asked(
                WEB_SENTINEL_UID,
                "web.fetch",
                "example.com:443",
                &["example.com"],
            );
            let limited = lp_web(
                "user",
                BOTH,
                &format!(
                    "subjects:\n  {WEB_SENTINEL}:\n    actions:\n      allow: [\"web.search\"]\n"
                ),
            );
            assert_eq!(
                decided(&limited, &r).verdict,
                deny(&format!(
                    "subject {WEB_SENTINEL}: web.fetch is not in subjects.{WEB_SENTINEL}.actions allow"
                ))
            );
            let listed = lp_web(
                "user",
                BOTH,
                &format!("subjects:\n  {WEB_SENTINEL}:\n    actions:\n      allow: [\"web.*\"]\n"),
            );
            assert_eq!(decided(&listed, &r).verdict, permit_with_audit());
        }

        #[test]
        fn an_enrolled_agent_on_its_channel_is_decided_like_its_role() {
            let mut lp = lp_agent_over("user", None, true);
            lp.action_grants = crate::validate_grants(
                &maknae_config::parse_authz(
                    "schema_version: 1\nroles:\n  user:\n    allow: [\"web.fetch\"]\n",
                )
                .unwrap()
                .action_grants,
            )
            .unwrap();
            let r = asked(HOBI_UID, "web.fetch", "example.com:443", &["example.com"]);
            let on = on_channel(
                r.clone(),
                Some(maknae_security::CHANNEL_AGENT),
                Some("hobi"),
            );
            assert_eq!(decided(&lp, &on).verdict, permit_with_audit());
            assert_eq!(
                decided(&lp, &r).verdict,
                deny("agent hobi: not on the agent channel")
            );
        }

        #[test]
        fn net_connect_is_decided_on_the_grant_action_it_carries() {
            let connect = |action: &str| {
                let mut r = request(Some(i64::from(WEB_SENTINEL_UID)), "net.connect", None);
                let bag = &mut r.resource.0;
                for (k, v) in [
                    (maknae_security::RESOURCE_NET_TARGET, "example.com:443"),
                    (maknae_security::RESOURCE_NET_METHOD, "connect"),
                    (maknae_security::RESOURCE_NET_PEER, "match"),
                    (maknae_security::RESOURCE_NET_GRANT_ACTION, action),
                ] {
                    bag.insert(k, AttrValue::Str(v.into()));
                }
                bag.insert(
                    maknae_security::RESOURCE_NET_SITES,
                    AttrValue::Set(["example.com".to_string()].into()),
                );
                r
            };
            let lp = lp_web("user", "\"web.fetch\"", "");
            let d = decided(&lp, &connect("web.fetch"));
            assert_eq!(d.verdict, permit_with_audit());
            assert_eq!(d.cited, grant_cite("user", "web.fetch"));
            for action in ["web.search", "tool.invoke"] {
                assert_eq!(
                    decided(&lp, &connect(action)).verdict,
                    Verdict::NotApplicable {
                        note: Some(format!("role user: no rule for {action}")),
                    }
                );
            }
            let lp = lp_web("user", "\"web.search\"", "");
            assert_eq!(
                decided(&lp, &connect("web.search")).verdict,
                permit_with_audit()
            );
            for action in ["tool.catalog", "web.*", "net.connect", "WEB.FETCH"] {
                assert_eq!(
                    decided(&lp, &connect(action)).verdict,
                    Verdict::Indeterminate,
                    "{action}"
                );
            }
        }
    }
}
