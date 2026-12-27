//! Subject → role binding resolution (#85, #496; spec §3/§3a/§3b).
//!
//! Identity semantics (ADR-0018: the per-request authorization principal is
//! the **uid**): `bindings.yaml` entries are usernames resolved to uids once per
//! policy load (the `UidMap`), or `uid:` entries under `adversary`; **matching
//! is uid vs uid, with no exception.** `agent` is an ordinary username
//! ([ADR-0024](../../../design/adr/ADR-0024-tenancy-model-and-agent-identity.md)
//! decision 3, #276).
//!
//! A file-level defect (unknown role key, one entry twice in one list, a `uid:`
//! entry outside `adversary`) refuses the whole file. Resolution outcomes are
//! per subject and reported as [`IdentityProblem`]s: a name with no account
//! holds no role, a uid under `adversary` and another role is contained, and a
//! uid under two other roles holds none.

use crate::role::Role;
use maknae_graph::graph::Graph;
use maknae_graph::identity::{bindings_section_key, claim_names, subject_key};
use maknae_graph::kernel::{
    ADVERSARY, ATTR_NAME, ATTR_UID, BINDS, CONTAINED, ENROLLS, SECTION, SUBJECT,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// username → uid, built once per policy load (start or reload) via getpwnam.
pub(crate) type UidMap = BTreeMap<String, u32>;

pub(crate) use maknae_config::RoleRuleError as BindingError;

const ROLE_ORDER: [Role; 4] = [Role::Admin, Role::User, Role::Guest, Role::Adversary];

/// A subject `bindings.yaml` names that could not be bound as written. Each is
/// decided for that subject alone; the rest of the policy loads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityProblem {
    Unresolved {
        role: &'static str,
        name: String,
    },
    UnresolvedAdversary {
        name: String,
    },
    Contained {
        uid: u32,
        names: Vec<String>,
        roles: Vec<&'static str>,
    },
    Unbound {
        uid: u32,
        names: Vec<String>,
        roles: Vec<&'static str>,
    },
    CarriedForward {
        uid: u32,
        name: String,
        overrides: Vec<(String, &'static str)>,
    },
    Released {
        uid: u32,
        name: String,
        cause: String,
    },
    /// Explicit bindings ended, so the enrolled principal `uid` holds admin.
    PrincipalAdmin {
        uid: u32,
    },
    AgentRefused {
        agent: String,
        uid: u32,
        why: AgentRefusal,
    },
    AgentSkipped {
        entry: String,
        why: &'static str,
    },
    ToolEntryDisabled {
        entry: String,
        reason: String,
    },
    ToolGrantUnknownEntry {
        source: String,
    },
    ToolGrantUnknownProgram {
        source: String,
    },
    ToolGrantUnknownShape {
        source: String,
    },
    ToolGrantFormMismatch {
        source: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentRefusal {
    Account(maknae_config::AccountRefusal),
    AccountChanged { now: String },
    Bound { role: &'static str },
}

impl std::fmt::Display for AgentRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Account(r) => write!(f, "{r}"),
            Self::AccountChanged { now } => write!(
                f,
                "the enrolled uid now belongs to account '{}'; enroll the agent again",
                shown(now)
            ),
            Self::Bound { role } => write!(
                f,
                "bindings.yaml lists the account under {role}; an agent's role comes from its enrollment"
            ),
        }
    }
}

/// A name as a problem's text prints it: `escape_default`, then `,` as `\,`. A name
/// persisted before #496 was never validated.
pub fn shown(name: &str) -> String {
    name.escape_default().to_string().replace(',', "\\,")
}

fn joined(names: &[String]) -> String {
    names
        .iter()
        .map(|n| shown(n))
        .collect::<Vec<_>>()
        .join(", ")
}

impl From<&maknae_graph::identity::Released> for IdentityProblem {
    fn from(r: &maknae_graph::identity::Released) -> Self {
        Self::Released {
            uid: r.uid,
            name: r.name.clone(),
            cause: r.cause.to_string(),
        }
    }
}

impl IdentityProblem {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Unresolved { .. } => "unresolved",
            Self::UnresolvedAdversary { .. } => "unresolved_adversary",
            Self::Contained { .. } => "contained",
            Self::Unbound { .. } => "unbound_conflict",
            Self::CarriedForward { .. } => "carried_forward",
            Self::Released { .. } => "released",
            Self::PrincipalAdmin { .. } => "principal_admin",
            Self::AgentRefused { .. } => "agent_refused",
            Self::AgentSkipped { .. } => "agent_skipped",
            Self::ToolEntryDisabled { .. } => "tool_entry_disabled",
            Self::ToolGrantUnknownEntry { .. } => "tool_grant_unknown_entry",
            Self::ToolGrantUnknownProgram { .. } => "tool_grant_unknown_program",
            Self::ToolGrantUnknownShape { .. } => "tool_grant_unknown_shape",
            Self::ToolGrantFormMismatch { .. } => "tool_grant_form_mismatch",
        }
    }

    pub fn uid(&self) -> Option<u32> {
        match self {
            Self::Unresolved { .. }
            | Self::UnresolvedAdversary { .. }
            | Self::AgentSkipped { .. }
            | Self::ToolEntryDisabled { .. }
            | Self::ToolGrantUnknownEntry { .. }
            | Self::ToolGrantUnknownProgram { .. }
            | Self::ToolGrantUnknownShape { .. }
            | Self::ToolGrantFormMismatch { .. } => None,
            Self::Contained { uid, .. }
            | Self::Unbound { uid, .. }
            | Self::CarriedForward { uid, .. }
            | Self::Released { uid, .. }
            | Self::AgentRefused { uid, .. }
            | Self::PrincipalAdmin { uid } => Some(*uid),
        }
    }

    pub fn names(&self) -> Vec<String> {
        match self {
            Self::Unresolved { name, .. } | Self::UnresolvedAdversary { name } => {
                vec![name.clone()]
            }
            Self::Contained { names, .. } | Self::Unbound { names, .. } => names.clone(),
            Self::CarriedForward {
                name, overrides, ..
            } => std::iter::once(name.clone())
                .chain(overrides.iter().map(|(n, _)| n.clone()))
                .collect(),
            Self::Released { name, .. } => vec![name.clone()],
            Self::AgentRefused { agent, .. } => vec![agent.clone()],
            Self::AgentSkipped { entry, .. } | Self::ToolEntryDisabled { entry, .. } => {
                vec![entry.clone()]
            }
            Self::ToolGrantUnknownEntry { source }
            | Self::ToolGrantUnknownProgram { source }
            | Self::ToolGrantUnknownShape { source }
            | Self::ToolGrantFormMismatch { source } => vec![source.clone()],
            Self::PrincipalAdmin { .. } => Vec::new(),
        }
    }

    pub fn roles(&self) -> Vec<&'static str> {
        match self {
            Self::Unresolved { role, .. } => vec![*role],
            Self::UnresolvedAdversary { .. } => vec![ADVERSARY],
            Self::Contained { roles, .. } | Self::Unbound { roles, .. } => roles.clone(),
            Self::CarriedForward { overrides, .. } => std::iter::once(ADVERSARY)
                .chain(overrides.iter().map(|(_, r)| *r))
                .collect(),
            Self::Released { .. } => vec![ADVERSARY],
            Self::PrincipalAdmin { .. } => vec![Role::Admin.key()],
            Self::AgentRefused {
                why: AgentRefusal::Bound { role },
                ..
            } => vec![*role],
            Self::AgentRefused {
                why: AgentRefusal::Account(_) | AgentRefusal::AccountChanged { .. },
                ..
            }
            | Self::AgentSkipped { .. }
            | Self::ToolEntryDisabled { .. }
            | Self::ToolGrantUnknownEntry { .. }
            | Self::ToolGrantUnknownProgram { .. }
            | Self::ToolGrantUnknownShape { .. }
            | Self::ToolGrantFormMismatch { .. } => Vec::new(),
        }
    }
}

impl std::fmt::Display for IdentityProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unresolved { role, name } => write!(
                f,
                "'{}' under {role} has no account on this host; it holds no role",
                shown(name)
            ),
            Self::UnresolvedAdversary { name } => write!(
                f,
                "'{}' under adversary has no account on this host, so the name contains nothing; a \"- uid: <n>\" entry contains an id whether or not it has an account",
                shown(name)
            ),
            Self::Contained { uid, names, roles } => write!(
                f,
                "uid {uid} ({}) is under {}; containment wins and it is contained",
                joined(names),
                roles.join(", ")
            ),
            Self::Unbound { uid, names, roles } => write!(
                f,
                "uid {uid} ({}) is under {}; it holds no role",
                joined(names),
                roles.join(", ")
            ),
            Self::CarriedForward {
                uid,
                name,
                overrides,
            } => {
                write!(
                    f,
                    "'{}' under adversary no longer resolves; uid {uid} stays contained (carried forward)",
                    shown(name)
                )?;
                if !overrides.is_empty() {
                    let o: Vec<String> = overrides
                        .iter()
                        .map(|(n, r)| format!("{} ({r})", shown(n)))
                        .collect();
                    write!(f, "; this overrides {}", o.join(", "))?;
                }
                Ok(())
            }
            Self::Released { uid, name, cause } if *name == format!("uid:{uid}") => {
                write!(f, "uid {uid} is no longer contained: {cause}")
            }
            Self::Released { uid, name, cause } => write!(
                f,
                "uid {uid} ('{}') is no longer contained: {cause}",
                shown(name)
            ),
            Self::PrincipalAdmin { uid } => write!(
                f,
                "uid {uid}, the enrolled principal, now holds admin: bindings.yaml has no bindings: key"
            ),
            Self::AgentRefused { agent, uid, why } => write!(
                f,
                "agent '{}' (uid {uid}) is not enrolled: {why}",
                shown(agent)
            ),
            Self::AgentSkipped { entry, why } => {
                write!(f, "agents/{} is skipped: {why}", shown(entry))
            }
            Self::ToolEntryDisabled { entry, reason } => write!(
                f,
                "tool policy '{}' is disabled: {}",
                shown(entry),
                shown(reason)
            ),
            Self::ToolGrantUnknownEntry { source } => write!(
                f,
                "{} names a tool entry that is missing or disabled; it has no effect",
                shown(source)
            ),
            Self::ToolGrantUnknownProgram { source } => write!(
                f,
                "{} names a program its tool entry does not run; it has no effect",
                shown(source)
            ),
            Self::ToolGrantUnknownShape { source } => write!(
                f,
                "{} names a shape its tool entry does not enable; it has no effect",
                shown(source)
            ),
            Self::ToolGrantFormMismatch { source } => write!(
                f,
                "{} is an argument pattern for a program its tool entry runs by shape; as an allow it grants nothing, as a deny it matches each shape's rendered arguments",
                shown(source)
            ),
        }
    }
}

/// The subjects one load binds, in uid order, and the problems it reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub(crate) subjects: Vec<(u32, Role, String)>,
    pub(crate) problems: Vec<IdentityProblem>,
    /// Every `adversary:` name that resolved, with its uid.
    pub(crate) adversary_names: BTreeMap<String, u32>,
}

/// Resolve `bindings.yaml` against the load's `UidMap`, one subject at a time.
pub(crate) fn resolve_subjects(
    bindings: &maknae_config::Bindings,
    lookup: &UidMap,
) -> Result<Resolved, BindingError> {
    use maknae_config::BindingEntry;
    let mut out = Resolved {
        subjects: Vec::new(),
        problems: Vec::new(),
        adversary_names: BTreeMap::new(),
    };
    let roles = maknae_config::checked_roles(bindings)?;
    let (by_uid, unresolved) = maknae_config::subjects_by_uid(&roles, |e| match e {
        BindingEntry::Uid(u) => Some(*u),
        BindingEntry::Name(n) => lookup.get(n).copied(),
    });
    for (idx, e) in unresolved {
        let name = e.render();
        match ROLE_ORDER[idx] {
            Role::Adversary => out
                .problems
                .push(IdentityProblem::UnresolvedAdversary { name }),
            role => out.problems.push(IdentityProblem::Unresolved {
                role: role.key(),
                name,
            }),
        }
    }
    for (uid, entries) in by_uid {
        let held: Vec<(Role, String)> = entries
            .iter()
            .map(|(idx, e)| (ROLE_ORDER[*idx], e.render()))
            .collect();
        for ((role, name), (_, e)) in held.iter().zip(&entries) {
            if *role == Role::Adversary && matches!(e, BindingEntry::Name(_)) {
                out.adversary_names.insert(name.clone(), uid);
            }
        }
        let mut roles: Vec<&'static str> = held.iter().map(|(r, _)| r.key()).collect();
        roles.sort_unstable();
        roles.dedup();
        let mut names: Vec<String> = Vec::new();
        for (_, n) in &held {
            if !names.contains(n) {
                names.push(n.clone());
            }
        }
        let idxs: Vec<usize> = entries.iter().map(|(i, _)| *i).collect();
        let adversary = held.iter().find(|(r, _)| *r == Role::Adversary);
        match (maknae_config::effective(&idxs), adversary) {
            (Some(maknae_config::Effective::Contained), Some((_, first))) => {
                out.subjects.push((uid, Role::Adversary, first.clone()));
                if roles.len() > 1 {
                    out.problems
                        .push(IdentityProblem::Contained { uid, names, roles });
                }
            }
            (Some(maknae_config::Effective::Bound(_)), _) => {
                out.subjects.push((uid, held[0].0, held[0].1.clone()));
            }
            _ => out
                .problems
                .push(IdentityProblem::Unbound { uid, names, roles }),
        }
    }
    Ok(out)
}

/// The outcome of subject resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    Role(Role),
    NoRole,
}

/// Subject resolution by graph hops over a compiled snapshot's identity layer.
#[derive(Clone, Debug)]
pub(crate) struct GraphBindings {
    graph: Arc<Graph>,
    explicit: bool,
}

impl GraphBindings {
    pub(crate) fn new(graph: Arc<Graph>, source: &str) -> Self {
        let explicit = graph
            .lookup(SECTION, &bindings_section_key(source))
            .is_some();
        Self { graph, explicit }
    }

    /// `contained` is consulted before `binds`, so containment outranks any binding. An
    /// enrolled agent resolves by its hops before the principal shortcut.
    pub(crate) fn role_for(&self, uid: u32, principal_uid: u32) -> Resolution {
        let subject = self.graph.lookup(SUBJECT, &subject_key(uid));
        let enrolled = subject.is_some_and(|s| self.graph.in_edges(s.id, ENROLLS).next().is_some());
        if !self.explicit && !enrolled {
            return if uid == principal_uid {
                Resolution::Role(Role::Admin)
            } else {
                Resolution::NoRole
            };
        }
        let Some(subject) = subject else {
            return Resolution::NoRole;
        };
        if self.graph.out_edges(subject.id, CONTAINED).next().is_some() {
            return Resolution::Role(Role::Adversary);
        }
        self.graph
            .out_edges(subject.id, BINDS)
            .next()
            .and_then(|e| self.graph.node(e.to))
            .and_then(|r| Role::from_key(&r.key))
            .map_or(Resolution::NoRole, Resolution::Role)
    }

    fn listed(&self, subject: &maknae_graph::record::NodeRecord) -> bool {
        self.explicit || self.graph.in_edges(subject.id, ENROLLS).next().is_some()
    }

    /// Without explicit bindings only enrolled agents are listed, and with none `None`.
    pub(crate) fn as_subject_bindings(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for s in self
            .graph
            .nodes()
            .iter()
            .filter(|n| n.kind == SUBJECT && self.listed(n))
        {
            let role = if self.graph.out_edges(s.id, CONTAINED).next().is_some() {
                Some(ADVERSARY.to_string())
            } else {
                self.graph
                    .out_edges(s.id, BINDS)
                    .next()
                    .and_then(|e| self.graph.node(e.to))
                    .and_then(|r| Role::from_key(&r.key))
                    .map(|r| r.key().to_string())
            };
            if let Some(role) = role {
                out.entry(role).or_default().push(s.key.clone());
            }
        }
        if !self.explicit && out.is_empty() {
            return None;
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

    /// Every subject the load named, bound or not; `None` when bindings are absent.
    pub(crate) fn entries(&self, problems: &[IdentityProblem]) -> Option<Vec<ListedSubject>> {
        let mut out = Vec::new();
        for s in self
            .graph
            .nodes()
            .iter()
            .filter(|n| n.kind == SUBJECT && self.listed(n))
        {
            let Some(maknae_graph::record::AttrValue::U64(uid)) = s.attrs.get(ATTR_UID) else {
                continue;
            };
            let Ok(uid) = u32::try_from(*uid) else {
                continue;
            };
            let name = match s.attrs.get(ATTR_NAME) {
                Some(maknae_graph::record::AttrValue::Str(n)) if *n != subject_key(uid) => {
                    vec![n.clone()]
                }
                _ => Vec::new(),
            };
            let mut claimed = claim_names(s);
            claimed.sort();
            let mut carried = problems.iter().filter(
                |p| matches!(p, IdentityProblem::CarriedForward { uid: u, .. } if *u == uid),
            );
            let entry = if let Some(first) = carried.next() {
                let mut names = claimed;
                for n in std::iter::once(first)
                    .chain(carried)
                    .flat_map(|p| p.names())
                {
                    if !names.contains(&n) {
                        names.push(n);
                    }
                }
                ListedSubject {
                    uid: Some(uid),
                    names,
                    state: SubjectState::CarriedForward,
                }
            } else if self.graph.out_edges(s.id, CONTAINED).next().is_some() {
                ListedSubject {
                    uid: Some(uid),
                    names: claimed,
                    state: SubjectState::Contained,
                }
            } else {
                let Some(role) = self
                    .graph
                    .out_edges(s.id, BINDS)
                    .next()
                    .and_then(|e| self.graph.node(e.to))
                    .and_then(|r| Role::from_key(&r.key))
                else {
                    continue;
                };
                ListedSubject {
                    uid: Some(uid),
                    names: name,
                    state: SubjectState::Bound(role.key()),
                }
            };
            out.push(entry);
        }
        for p in problems {
            out.push(match p {
                IdentityProblem::Unresolved { role, name } => ListedSubject {
                    uid: None,
                    names: vec![name.clone()],
                    state: SubjectState::Unresolved(role),
                },
                IdentityProblem::UnresolvedAdversary { name } => ListedSubject {
                    uid: None,
                    names: vec![name.clone()],
                    state: SubjectState::Unresolved(ADVERSARY),
                },
                IdentityProblem::Unbound { uid, names, roles } => ListedSubject {
                    uid: Some(*uid),
                    names: names.clone(),
                    state: SubjectState::Unbound(roles.clone()),
                },
                IdentityProblem::Contained { .. }
                | IdentityProblem::CarriedForward { .. }
                | IdentityProblem::Released { .. }
                | IdentityProblem::PrincipalAdmin { .. }
                | IdentityProblem::AgentRefused { .. }
                | IdentityProblem::AgentSkipped { .. }
                | IdentityProblem::ToolEntryDisabled { .. }
                | IdentityProblem::ToolGrantUnknownEntry { .. }
                | IdentityProblem::ToolGrantUnknownProgram { .. }
                | IdentityProblem::ToolGrantUnknownShape { .. }
                | IdentityProblem::ToolGrantFormMismatch { .. } => continue,
            });
        }
        if !self.explicit && out.is_empty() {
            return None;
        }
        out.sort_by(|a, b| {
            (a.uid.is_none(), a.uid, &a.names).cmp(&(b.uid.is_none(), b.uid, &b.names))
        });
        Some(out)
    }
}

/// One subject `bindings.yaml` named, as the load that produced a snapshot left it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedSubject {
    pub uid: Option<u32>,
    /// The file's names for it; empty for a `uid:` entry.
    pub names: Vec<String>,
    pub state: SubjectState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectState {
    Bound(&'static str),
    /// The enrolled principal, admin because `bindings.yaml` has no `bindings:` key.
    Principal,
    Contained,
    CarriedForward,
    /// The roles its names are listed under; it holds none of them.
    Unbound(Vec<&'static str>),
    /// The role its name is listed under; the name has no account.
    Unresolved(&'static str),
}

/// Where a loaded policy resolves subjects: the file's bindings, or a compiled snapshot's graph.
#[derive(Clone, Debug)]
pub(crate) enum Roles {
    #[cfg(test)]
    File(crate::tests::oracle::ResolvedBindings),
    Graph(GraphBindings),
}

impl Roles {
    pub(crate) fn role_for(&self, uid: u32, principal_uid: u32) -> Resolution {
        match self {
            #[cfg(test)]
            Roles::File(r) => r.role_for(uid, principal_uid),
            Roles::Graph(g) => g.role_for(uid, principal_uid),
        }
    }

    pub(crate) fn as_subject_bindings(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        match self {
            #[cfg(test)]
            Roles::File(r) => r.as_subject_bindings(),
            Roles::Graph(g) => g.as_subject_bindings(),
        }
    }

    pub(crate) fn explicit(&self) -> bool {
        match self {
            #[cfg(test)]
            Roles::File(r) => r.explicit(),
            Roles::Graph(g) => g.explicit,
        }
    }

    pub(crate) fn entries(&self, problems: &[IdentityProblem]) -> Option<Vec<ListedSubject>> {
        match self {
            #[cfg(test)]
            Roles::File(_) => None,
            Roles::Graph(g) => g.entries(problems),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::oracle::resolve;

    use maknae_config::parse_bindings;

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

    fn file(body: &str) -> maknae_config::Bindings {
        parse_bindings(&format!("schema_version: 1\nbindings:\n{body}")).unwrap()
    }

    fn subjects(r: &Resolved) -> Vec<(u32, &'static str, &str)> {
        r.subjects
            .iter()
            .map(|(u, role, n)| (*u, role.key(), n.as_str()))
            .collect()
    }

    #[test]
    fn an_unresolvable_name_drops_only_that_name() {
        let r = resolve_subjects(
            &file("  admin: [alex]\n  user: [ursula, ghost]\n"),
            &uids(&[("alex", 1000), ("ursula", 1001)]),
        )
        .unwrap();
        assert_eq!(
            subjects(&r),
            [(1000, "admin", "alex"), (1001, "user", "ursula")]
        );
        assert_eq!(
            r.problems,
            [IdentityProblem::Unresolved {
                role: "user",
                name: "ghost".into()
            }]
        );
    }

    #[test]
    fn an_unresolvable_adversary_name_is_its_own_problem() {
        let r = resolve_subjects(
            &file("  adversary: [mallory, ghost]\n"),
            &uids(&[("mallory", 666)]),
        )
        .unwrap();
        assert_eq!(subjects(&r), [(666, "adversary", "mallory")]);
        assert_eq!(
            r.problems,
            [IdentityProblem::UnresolvedAdversary {
                name: "ghost".into()
            }]
        );
    }

    #[test]
    fn an_overlap_by_name_alias_or_uid_is_contained() {
        let map = uids(&[("mallory", 666), ("root", 0), ("toor", 0), ("alex", 1000)]);
        for (body, uid, name, names, roles) in [
            (
                "  admin: [mallory]\n  adversary: [mallory]\n",
                666,
                "mallory",
                vec!["mallory"],
                vec!["admin", "adversary"],
            ),
            (
                "  admin: [root]\n  adversary: [toor]\n",
                0,
                "toor",
                vec!["root", "toor"],
                vec!["admin", "adversary"],
            ),
            (
                "  user: [alex]\n  adversary: [{uid: 1000}]\n",
                1000,
                "uid:1000",
                vec!["uid:1000", "alex"],
                vec!["adversary", "user"],
            ),
            (
                "  admin: [root]\n  user: [toor]\n  adversary: [{uid: 0}]\n",
                0,
                "uid:0",
                vec!["root", "uid:0", "toor"],
                vec!["admin", "adversary", "user"],
            ),
        ] {
            let r = resolve_subjects(&file(body), &map).unwrap();
            assert_eq!(subjects(&r), [(uid, "adversary", name)], "{body}");
            assert_eq!(
                r.problems,
                [IdentityProblem::Contained {
                    uid,
                    names: names.into_iter().map(String::from).collect(),
                    roles
                }],
                "{body}"
            );
        }
    }

    #[test]
    fn one_uid_in_two_roles_without_adversary_is_unbound() {
        let map = uids(&[("gus", 1002), ("root", 0), ("toor", 0), ("alex", 1000)]);
        for (body, uid, names, roles) in [
            (
                "  admin: [alex]\n  guest: [gus]\n  user: [gus]\n",
                1002,
                vec!["gus"],
                vec!["guest", "user"],
            ),
            (
                "  admin: [root, alex]\n  user: [toor]\n",
                0,
                vec!["root", "toor"],
                vec!["admin", "user"],
            ),
        ] {
            let r = resolve_subjects(&file(body), &map).unwrap();
            assert!(r.subjects.iter().all(|(u, ..)| *u != uid), "{body}");
            assert!(
                r.subjects.iter().any(|(u, ..)| *u == 1000),
                "the rest loads"
            );
            assert!(
                r.problems.contains(&IdentityProblem::Unbound {
                    uid,
                    names: names.into_iter().map(String::from).collect(),
                    roles
                }),
                "{body}: {:?}",
                r.problems
            );
        }
    }

    #[test]
    fn two_names_for_one_uid_in_one_role_deduplicate_to_the_first() {
        let r = resolve_subjects(
            &file("  admin: [root, toor]\n"),
            &uids(&[("root", 0), ("toor", 0)]),
        )
        .unwrap();
        assert_eq!(subjects(&r), [(0, "admin", "root")]);
        assert!(r.problems.is_empty());
        let a = resolve_subjects(
            &file("  adversary: [mallory, {uid: 666}]\n"),
            &uids(&[("mallory", 666)]),
        )
        .unwrap();
        assert_eq!(subjects(&a), [(666, "adversary", "mallory")]);
        assert!(
            a.problems.is_empty(),
            "a name and a uid for one adversary is not an overlap: {:?}",
            a.problems
        );
    }

    #[test]
    fn the_config_role_list_is_the_compiled_role_set() {
        let keys: Vec<&str> = maknae_config::BINDING_ROLES.to_vec();
        assert_eq!(keys, maknae_graph::kernel::ROLES);
        for (i, k) in keys.into_iter().enumerate() {
            assert_eq!(crate::role::Role::from_key(k).map(|r| r.key()), Some(k));
            assert_eq!(crate::binding::ROLE_ORDER[i].key(), k);
        }
    }

    #[test]
    fn file_level_defects_refuse_the_whole_file() {
        let map = uids(&[("a", 1)]);
        assert_eq!(
            resolve_subjects(&file("  advesary: [a]\n"), &map),
            Err(BindingError::UnknownRole("advesary".into()))
        );
        assert_eq!(
            resolve_subjects(&file("  user: [a, a]\n"), &map),
            Err(BindingError::Duplicate("a".into()))
        );
        assert_eq!(
            resolve_subjects(&file("  adversary: [{uid: 5}, {uid: 5}]\n"), &map),
            Err(BindingError::Duplicate("uid:5".into()))
        );
        assert_eq!(
            resolve_subjects(&file("  guest: [{uid: 5}]\n"), &map),
            Err(BindingError::UidOutsideAdversary("guest".into()))
        );
        for (e, text) in [
            (
                BindingError::UnknownRole("x".into()),
                "bindings names unknown role 'x'",
            ),
            (
                BindingError::Duplicate("y".into()),
                "identity 'y' listed twice in one role",
            ),
            (
                BindingError::UidOutsideAdversary("z".into()),
                "role 'z' lists a uid entry; `uid:` entries are accepted under adversary only",
            ),
        ] {
            assert_eq!(e.to_string(), text);
        }
    }

    #[test]
    fn absent_and_empty_resolve_to_nothing() {
        let nothing = Resolved {
            subjects: vec![],
            problems: vec![],
            adversary_names: BTreeMap::new(),
        };
        for b in [
            maknae_config::Bindings::missing(),
            maknae_config::Bindings::absent(),
            parse_bindings("schema_version: 1\nbindings: {}\n").unwrap(),
        ] {
            assert_eq!(resolve_subjects(&b, &UidMap::new()), Ok(nothing.clone()));
        }
    }

    #[test]
    fn problems_come_in_a_fixed_order() {
        let body =
            "  admin: [ghost1, root]\n  adversary: [ghost2, toor]\n  guest: [gus]\n  user: [gus]\n";
        let map = uids(&[("root", 0), ("toor", 0), ("gus", 1002)]);
        let kinds: Vec<&str> = resolve_subjects(&file(body), &map)
            .unwrap()
            .problems
            .iter()
            .map(IdentityProblem::kind)
            .collect();
        assert_eq!(
            kinds,
            [
                "unresolved",
                "unresolved_adversary",
                "contained",
                "unbound_conflict"
            ]
        );
    }

    #[test]
    fn every_problem_reports_its_kind_uid_names_roles_and_text() {
        let cases = [
            (
                IdentityProblem::Unresolved {
                    role: "user",
                    name: "ghost".into(),
                },
                "unresolved",
                None,
                vec!["ghost"],
                vec!["user"],
                "'ghost' under user has no account on this host; it holds no role",
            ),
            (
                IdentityProblem::UnresolvedAdversary {
                    name: "ghost".into(),
                },
                "unresolved_adversary",
                None,
                vec!["ghost"],
                vec!["adversary"],
                "'ghost' under adversary has no account on this host, so the name contains nothing; a \"- uid: <n>\" entry contains an id whether or not it has an account",
            ),
            (
                IdentityProblem::Contained {
                    uid: 0,
                    names: vec!["root".into(), "toor".into()],
                    roles: vec!["admin", "adversary"],
                },
                "contained",
                Some(0),
                vec!["root", "toor"],
                vec!["admin", "adversary"],
                "uid 0 (root, toor) is under admin, adversary; containment wins and it is contained",
            ),
            (
                IdentityProblem::Unbound {
                    uid: 1002,
                    names: vec!["gus".into()],
                    roles: vec!["guest", "user"],
                },
                "unbound_conflict",
                Some(1002),
                vec!["gus"],
                vec!["guest", "user"],
                "uid 1002 (gus) is under guest, user; it holds no role",
            ),
            (
                IdentityProblem::CarriedForward {
                    uid: 666,
                    name: "mallory".into(),
                    overrides: vec![],
                },
                "carried_forward",
                Some(666),
                vec!["mallory"],
                vec!["adversary"],
                "'mallory' under adversary no longer resolves; uid 666 stays contained (carried forward)",
            ),
            (
                IdentityProblem::CarriedForward {
                    uid: 666,
                    name: "mallory".into(),
                    overrides: vec![("bob".into(), "user"), ("carol".into(), "admin")],
                },
                "carried_forward",
                Some(666),
                vec!["mallory", "bob", "carol"],
                vec!["adversary", "user", "admin"],
                "'mallory' under adversary no longer resolves; uid 666 stays contained (carried forward); this overrides bob (user), carol (admin)",
            ),
            (
                IdentityProblem::Released {
                    uid: 666,
                    name: "mallory".into(),
                    cause: "bindings.yaml no longer lists it under adversary".into(),
                },
                "released",
                Some(666),
                vec!["mallory"],
                vec!["adversary"],
                "uid 666 ('mallory') is no longer contained: bindings.yaml no longer lists it under adversary",
            ),
            (
                IdentityProblem::PrincipalAdmin { uid: 501 },
                "principal_admin",
                Some(501),
                vec![],
                vec!["admin"],
                "uid 501, the enrolled principal, now holds admin: bindings.yaml has no bindings: key",
            ),
            (
                IdentityProblem::AgentRefused {
                    agent: "hobi".into(),
                    uid: 2001,
                    why: AgentRefusal::Account(maknae_config::AccountRefusal::LoginShell(
                        "/bin/bash".into(),
                    )),
                },
                "agent_refused",
                Some(2001),
                vec!["hobi"],
                vec![],
                "agent 'hobi' (uid 2001) is not enrolled: the account's shell /bin/bash is not a non-login shell; give the Agent Daemon account /usr/sbin/nologin (Linux) or /usr/bin/false (macOS)",
            ),
            (
                IdentityProblem::AgentRefused {
                    agent: "hobi".into(),
                    uid: 2001,
                    why: AgentRefusal::AccountChanged {
                        now: "new\nsvc".into(),
                    },
                },
                "agent_refused",
                Some(2001),
                vec!["hobi"],
                vec![],
                "agent 'hobi' (uid 2001) is not enrolled: the enrolled uid now belongs to account 'new\\nsvc'; enroll the agent again",
            ),
            (
                IdentityProblem::AgentRefused {
                    agent: "hobi".into(),
                    uid: 2001,
                    why: AgentRefusal::Bound { role: "user" },
                },
                "agent_refused",
                Some(2001),
                vec!["hobi"],
                vec!["user"],
                "agent 'hobi' (uid 2001) is not enrolled: bindings.yaml lists the account under user; an agent's role comes from its enrollment",
            ),
            (
                IdentityProblem::AgentSkipped {
                    entry: "a,b".into(),
                    why: "it is not a directory",
                },
                "agent_skipped",
                None,
                vec!["a,b"],
                vec![],
                "agents/a\\,b is skipped: it is not a directory",
            ),
            (
                IdentityProblem::ToolEntryDisabled {
                    entry: "sentinel-674-a,b".into(),
                    reason: "isolation is not a known mode".into(),
                },
                "tool_entry_disabled",
                None,
                vec!["sentinel-674-a,b"],
                vec![],
                "tool policy 'sentinel-674-a\\,b' is disabled: isolation is not a known mode",
            ),
            (
                IdentityProblem::ToolGrantUnknownEntry {
                    source: "agents/sentinel-674-x".into(),
                },
                "tool_grant_unknown_entry",
                None,
                vec!["agents/sentinel-674-x"],
                vec![],
                "agents/sentinel-674-x names a tool entry that is missing or disabled; it has no effect",
            ),
            (
                IdentityProblem::ToolGrantUnknownProgram {
                    source: "agents/sentinel-674-y".into(),
                },
                "tool_grant_unknown_program",
                None,
                vec!["agents/sentinel-674-y"],
                vec![],
                "agents/sentinel-674-y names a program its tool entry does not run; it has no effect",
            ),
            (
                IdentityProblem::ToolGrantUnknownShape {
                    source: "agents/sentinel-674-z".into(),
                },
                "tool_grant_unknown_shape",
                None,
                vec!["agents/sentinel-674-z"],
                vec![],
                "agents/sentinel-674-z names a shape its tool entry does not enable; it has no effect",
            ),
            (
                IdentityProblem::ToolGrantFormMismatch {
                    source: "agents/sentinel-674-w".into(),
                },
                "tool_grant_form_mismatch",
                None,
                vec!["agents/sentinel-674-w"],
                vec![],
                "agents/sentinel-674-w is an argument pattern for a program its tool entry runs by shape; as an allow it grants nothing, as a deny it matches each shape's rendered arguments",
            ),
        ];
        for (p, kind, uid, names, roles, text) in cases {
            assert_eq!(p.kind(), kind);
            assert_eq!(p.uid(), uid);
            assert_eq!(p.names(), names);
            assert_eq!(p.roles(), roles);
            assert_eq!(p.to_string(), text);
        }
    }

    #[test]
    fn a_release_becomes_a_released_problem_naming_its_cause() {
        let r = maknae_graph::identity::Released {
            uid: 666,
            name: "mallory".into(),
            cause: maknae_graph::identity::ReleaseCause::NameNowResolvesTo(777),
        };
        assert_eq!(
            IdentityProblem::from(&r),
            IdentityProblem::Released {
                uid: 666,
                name: "mallory".into(),
                cause: "its name now resolves to uid 777".into(),
            }
        );
    }

    #[test]
    fn a_released_uid_entry_is_named_by_its_uid_only() {
        let released = |uid, name: &str| {
            IdentityProblem::from(&maknae_graph::identity::Released {
                uid,
                name: name.into(),
                cause: maknae_graph::identity::ReleaseCause::NotListed,
            })
            .to_string()
        };
        assert_eq!(
            released(4242, "uid:4242"),
            "uid 4242 is no longer contained: bindings.yaml no longer lists it under adversary"
        );
        assert_eq!(
            released(4242, "uid:4243"),
            "uid 4242 ('uid:4243') is no longer contained: bindings.yaml no longer lists it under adversary"
        );
    }

    #[test]
    fn a_wire_release_names_the_operator_and_not_bindings_yaml() {
        let r = maknae_graph::identity::Released {
            uid: 666,
            name: "mallory".into(),
            cause: maknae_graph::identity::ReleaseCause::Live(
                maknae_graph::record::ProvenanceKind::Operator,
            ),
        };
        assert_eq!(
            IdentityProblem::from(&r).to_string(),
            "uid 666 ('mallory') is no longer contained: an operator released it over the wire"
        );
    }

    #[test]
    fn every_printed_name_is_escaped_and_its_commas_marked() {
        assert_eq!(shown("é\u{7f},x"), "\\u{e9}\\u{7f}\\,x");
        assert_eq!(shown("mallory"), "mallory");
        let odd = "a,b\n".to_string();
        let texts = [
            IdentityProblem::Unresolved {
                role: "user",
                name: odd.clone(),
            },
            IdentityProblem::UnresolvedAdversary { name: odd.clone() },
            IdentityProblem::Contained {
                uid: 1,
                names: vec![odd.clone()],
                roles: vec!["adversary"],
            },
            IdentityProblem::Unbound {
                uid: 1,
                names: vec![odd.clone()],
                roles: vec!["user"],
            },
            IdentityProblem::CarriedForward {
                uid: 1,
                name: odd.clone(),
                overrides: vec![],
            },
            IdentityProblem::CarriedForward {
                uid: 1,
                name: "m".into(),
                overrides: vec![(odd.clone(), "user")],
            },
            IdentityProblem::Released {
                uid: 1,
                name: odd.clone(),
                cause: "c".into(),
            },
        ]
        .map(|p| p.to_string());
        for t in texts {
            assert!(t.contains("a\\,b\\n") && !t.contains('\n'), "{t}");
        }
    }

    #[test]
    fn a_contained_subject_never_carries_a_binds_edge() {
        let r = resolve_subjects(
            &file("  admin: [root]\n  adversary: [toor]\n"),
            &uids(&[("root", 0), ("toor", 0)]),
        )
        .unwrap();
        let layer = maknae_graph::identity::IdentityLayer {
            aliases: Default::default(),
            agents: Default::default(),
            source: SOURCE.into(),
            label: "UNCLASSIFIED".into(),
            bindings_sha256: Some([3; 32]),
            subjects: r
                .subjects
                .iter()
                .map(|(uid, role, name)| SubjectEntry {
                    uid: *uid,
                    name: name.clone(),
                    role: role.key().into(),
                })
                .collect(),
        };
        let g = graph(&layer);
        let s = g.lookup(SUBJECT, "uid:0").unwrap().id;
        assert_eq!(g.out_edges(s, CONTAINED).count(), 1);
        assert_eq!(g.out_edges(s, BINDS).count(), 0);
        let gb = GraphBindings::new(g, SOURCE);
        assert_eq!(gb.role_for(0, 0), Resolution::Role(Role::Adversary));
    }

    use maknae_graph::graph::GraphBuilder;
    use maknae_graph::identity::{build, IdentityLayer, SubjectEntry};
    use maknae_graph::kernel::{persisted_compiled_set, ROLE, SCHEMA};
    use maknae_graph::record::{EdgeId, EdgeRecord, GraphSpace, Provenance, ProvenanceKind};
    use maknae_graph::schema::{CompiledNode, CompiledSet};

    const SOURCE: &str = "/etc/maknae/authz.yaml";

    fn layer(explicit: bool, subjects: &[(u32, &str, &str)]) -> IdentityLayer {
        IdentityLayer {
            aliases: Default::default(),
            agents: Default::default(),
            source: SOURCE.into(),
            label: "UNCLASSIFIED".into(),
            bindings_sha256: explicit.then_some([3; 32]),
            subjects: subjects
                .iter()
                .map(|(uid, name, role)| SubjectEntry {
                    uid: *uid,
                    name: (*name).into(),
                    role: (*role).into(),
                })
                .collect(),
        }
    }

    fn graph_with(l: &IdentityLayer, compiled: &CompiledSet) -> Arc<Graph> {
        Arc::new(
            build(
                l,
                None,
                None,
                &maknae_graph::control::ControlLayer::default(),
                compiled,
                [1; 32],
                5,
                ProvenanceKind::Seed,
            )
            .unwrap(),
        )
    }

    fn graph(l: &IdentityLayer) -> Arc<Graph> {
        graph_with(l, &persisted_compiled_set("UNCLASSIFIED"))
    }

    #[test]
    fn an_enrolled_agent_resolves_by_hops_before_the_principal_shortcut() {
        let mut l = layer(
            false,
            &[(2001, "hobi-svc", "user"), (2002, "suga-svc", "guest")],
        );
        l.agents = [("hobi".to_string(), 2001), ("suga".to_string(), 2002)].into();
        let g = GraphBindings::new(graph(&l), SOURCE);
        let file = resolve(&None, &UidMap::new())
            .unwrap()
            .with_agents([(2001, Role::User), (2002, Role::Guest)].into());
        for (uid, principal, want) in [
            (2001, 2001, Resolution::Role(Role::User)),
            (2002, 2002, Resolution::Role(Role::Guest)),
            (PRINCIPAL_UID, PRINCIPAL_UID, Resolution::Role(Role::Admin)),
            (4242, PRINCIPAL_UID, Resolution::NoRole),
        ] {
            assert_eq!(g.role_for(uid, principal), want, "{uid}");
            assert_eq!(file.role_for(uid, principal), want, "{uid}");
        }
        let agents_only = Some(vec![
            maknae_security::SubjectBinding {
                role: "guest".into(),
                members: vec!["uid:2002".into()],
            },
            maknae_security::SubjectBinding {
                role: "user".into(),
                members: vec!["uid:2001".into()],
            },
        ]);
        assert_eq!(g.as_subject_bindings(), agents_only);
        assert_eq!(file.as_subject_bindings(), agents_only);
    }

    #[test]
    fn without_bindings_only_enrolled_agents_are_listed() {
        let mut l = layer(
            false,
            &[(2001, "hobi-svc", "user"), (3000, "stray-svc", "user")],
        );
        l.agents = [("hobi".to_string(), 2001)].into();
        let g = GraphBindings::new(graph(&l), SOURCE);
        assert_eq!(
            g.as_subject_bindings(),
            Some(vec![maknae_security::SubjectBinding {
                role: "user".into(),
                members: vec!["uid:2001".into()],
            }])
        );
        let listed: Vec<Option<u32>> = g.entries(&[]).unwrap().iter().map(|s| s.uid).collect();
        assert_eq!(listed, vec![Some(2001)]);
    }

    #[test]
    fn absent_and_empty_bindings_differ() {
        let absent = GraphBindings::new(graph(&layer(false, &[])), SOURCE);
        assert_eq!(
            absent.role_for(PRINCIPAL_UID, PRINCIPAL_UID),
            Resolution::Role(Role::Admin)
        );
        assert_eq!(absent.role_for(999, PRINCIPAL_UID), Resolution::NoRole);
        assert_eq!(absent.as_subject_bindings(), None);

        let empty = GraphBindings::new(graph(&layer(true, &[])), SOURCE);
        assert_eq!(
            empty.role_for(PRINCIPAL_UID, PRINCIPAL_UID),
            Resolution::NoRole
        );
        assert_eq!(empty.as_subject_bindings(), Some(vec![]));
    }

    #[test]
    fn the_bindings_section_is_looked_up_under_the_named_source() {
        let g = GraphBindings::new(graph(&layer(true, &[])), "/other/authz.yaml");
        assert_eq!(
            g.role_for(PRINCIPAL_UID, PRINCIPAL_UID),
            Resolution::Role(Role::Admin)
        );
    }

    #[test]
    fn explicit_bindings_resolve_by_graph_hops() {
        let mut l = layer(
            true,
            &[
                (1000, "alex", "admin"),
                (1001, "ursula", "user"),
                (1002, "gus", "guest"),
                (666, "mallory", "adversary"),
                (1003, "alice", "admin"),
                (2001, "hobi-svc", "user"),
            ],
        );
        l.agents = [("hobi".to_string(), 2001)].into();
        let g = GraphBindings::new(graph(&l), SOURCE);
        assert_eq!(g.role_for(1000, 1000), Resolution::Role(Role::Admin));
        assert_eq!(g.role_for(1001, 1000), Resolution::Role(Role::User));
        assert_eq!(g.role_for(1002, 1000), Resolution::Role(Role::Guest));
        assert_eq!(g.role_for(666, 1000), Resolution::Role(Role::Adversary));
        assert_eq!(g.role_for(4242, 4242), Resolution::NoRole);

        let file = resolve(
            &b(&[
                ("admin", &["alex", "alice"]),
                ("user", &["ursula"]),
                ("guest", &["gus"]),
                ("adversary", &["mallory"]),
            ]),
            &uids(&[
                ("alex", 1000),
                ("alice", 1003),
                ("ursula", 1001),
                ("gus", 1002),
                ("mallory", 666),
            ]),
        )
        .unwrap()
        .with_agents([(2001, Role::User)].into());
        let want = file.as_subject_bindings();
        assert!(want
            .iter()
            .flatten()
            .any(|b| b.role == "user" && b.members.contains(&"uid:2001".to_string())));
        assert_eq!(g.as_subject_bindings(), want);
        assert_eq!(Roles::Graph(g.clone()).as_subject_bindings(), want);
        assert_eq!(Roles::File(file.clone()).as_subject_bindings(), want);
        for uid in [1000, 1001, 1002, 666, 4242, 2001, 2004] {
            assert_eq!(
                Roles::Graph(g.clone()).role_for(uid, 1000),
                file.role_for(uid, 1000)
            );
            assert_eq!(
                Roles::File(file.clone()).role_for(uid, 1000),
                file.role_for(uid, 1000)
            );
        }
    }

    fn with_extra_edge(
        g: &Graph,
        from: &str,
        kind: maknae_graph::record::EdgeKind,
        to: (maknae_graph::record::NodeKind, &str),
        compiled: &CompiledSet,
    ) -> Arc<Graph> {
        let from = g.lookup(SUBJECT, from).unwrap().id;
        let to = g.lookup(to.0, to.1).unwrap().id;
        let next = g.edges().iter().map(|e| e.id.0).max().unwrap_or(0) + 1;
        let b = g.nodes().iter().cloned().fold(
            GraphBuilder::new(GraphSpace::Kernel, g.revision()),
            |b, n| b.node(n),
        );
        let b = g.edges().iter().cloned().fold(b, |b, e| b.edge(e));
        let b = b.edge(EdgeRecord {
            id: EdgeId(next),
            space: GraphSpace::Kernel,
            from,
            to,
            kind,
            label: "UNCLASSIFIED".into(),
            provenance: Provenance {
                kind: ProvenanceKind::Seed,
                transition: 5,
            },
            revision: 5,
            attrs: Default::default(),
        });
        Arc::new(b.build(&SCHEMA, compiled).unwrap())
    }

    #[test]
    fn a_uid_only_subject_lists_no_name() {
        let l = layer(
            true,
            &[
                (4242, "uid:4242", "adversary"),
                (4243, "uid:4243", "user"),
                (1001, "ursula", "user"),
            ],
        );
        let g = GraphBindings::new(graph(&l), SOURCE);
        assert_eq!(
            g.entries(&[]),
            Some(vec![
                ListedSubject {
                    uid: Some(1001),
                    names: vec!["ursula".into()],
                    state: SubjectState::Bound("user"),
                },
                ListedSubject {
                    uid: Some(4242),
                    names: vec![],
                    state: SubjectState::Contained,
                },
                ListedSubject {
                    uid: Some(4243),
                    names: vec![],
                    state: SubjectState::Bound("user"),
                },
            ])
        );
    }

    #[test]
    fn contained_outranks_binds() {
        let g = graph(&layer(true, &[(7, "mallory", "adversary")]));
        let both = with_extra_edge(
            &g,
            "uid:7",
            BINDS,
            (ROLE, "user"),
            &persisted_compiled_set("UNCLASSIFIED"),
        );
        let s = both.lookup(SUBJECT, "uid:7").unwrap().id;
        assert_eq!(both.out_edges(s, BINDS).count(), 1);
        assert_eq!(both.out_edges(s, CONTAINED).count(), 1);
        let gb = GraphBindings::new(both, SOURCE);
        assert_eq!(gb.role_for(7, 1000), Resolution::Role(Role::Adversary));
        assert_eq!(
            gb.as_subject_bindings(),
            Some(vec![maknae_security::SubjectBinding {
                role: ADVERSARY.into(),
                members: vec!["uid:7".into()],
            }])
        );
    }

    #[test]
    fn a_binds_to_a_role_the_binary_lacks_is_no_role() {
        let mut nodes: Vec<CompiledNode> = persisted_compiled_set("UNCLASSIFIED")
            .iter()
            .cloned()
            .collect();
        nodes.push(CompiledNode {
            kind: ROLE,
            key: "superadmin".into(),
            label: "UNCLASSIFIED".into(),
            attrs: Default::default(),
        });
        let wide = CompiledSet::new(nodes);
        let g = graph_with(&layer(true, &[(9, "sam", "superadmin")]), &wide);
        let gb = GraphBindings::new(g, SOURCE);
        assert_eq!(gb.role_for(9, 9), Resolution::NoRole);
        assert_eq!(gb.as_subject_bindings(), Some(vec![]));
    }

    #[test]
    fn a_subject_with_no_edges_is_no_role_and_unlisted() {
        let g = graph(&layer(true, &[(9, "sam", "user")]));
        let s = g.lookup(SUBJECT, "uid:9").unwrap().id;
        let b = g.nodes().iter().cloned().fold(
            GraphBuilder::new(GraphSpace::Kernel, g.revision()),
            |b, n| b.node(n),
        );
        let b = g
            .edges()
            .iter()
            .filter(|e| !(e.from == s && e.kind == BINDS))
            .cloned()
            .fold(b, |b, e| b.edge(e));
        let bare = Arc::new(
            b.build(&SCHEMA, &persisted_compiled_set("UNCLASSIFIED"))
                .unwrap(),
        );
        let gb = GraphBindings::new(bare, SOURCE);
        assert_eq!(gb.role_for(9, 9), Resolution::NoRole);
        assert_eq!(gb.as_subject_bindings(), Some(vec![]));
    }

    fn contained_policy(also: Option<&str>) -> crate::decide::LoadedPolicy {
        let g = graph(&layer(
            true,
            &[(7, "mallory", "adversary"), (8, "alex", "admin")],
        ));
        let g = match also {
            Some(role) => with_extra_edge(
                &g,
                "uid:7",
                BINDS,
                (ROLE, role),
                &persisted_compiled_set("UNCLASSIFIED"),
            ),
            None => g,
        };
        let quoted = |terms: &[&str]| {
            terms
                .iter()
                .map(|t| format!("      - \"{t}\"\n"))
                .collect::<String>()
        };
        let policy = maknae_config::parse_authz(&format!(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\nroles:\n  admin:\n    allow:\n{}  user:\n    allow:\n{}",
            quoted(&crate::decide::GRANTABLE_ACTIONS),
            quoted(&["session.prompt", "session.new"]),
        ))
        .unwrap();
        crate::decide::LoadedPolicy {
            roles: Roles::Graph(GraphBindings::new(g, SOURCE)),
            action_grants: crate::validate_grants(&policy.action_grants).unwrap(),
            destinations: crate::validate_destinations(&policy.destinations).unwrap(),
            subjects: crate::decide::SubjectGrants::default(),
            agents: Default::default(),
            taskers: Default::default(),
            boards: Default::default(),
            policy,
            sensitive: Default::default(),
            tools: Default::default(),
            fold: maknae_config::Fold::None,
        }
    }

    fn contained_request(uid: i64, action: &str, kernel: bool) -> maknae_security::Request {
        use maknae_security::{Action, AttrValue as V, Attributes, Context, Resource, Subject};
        let mut s = Attributes::new();
        s.insert(crate::decide::SUBJECT_UID, V::Int(uid));
        s.insert(
            maknae_security::SUBJECT_HOME,
            V::Str("/home/mallory".into()),
        );
        if kernel {
            s.insert(
                maknae_security::SUBJECT_INITIATOR,
                V::Str(maknae_security::INITIATOR_KERNEL.into()),
            );
        }
        let mut r = Attributes::new();
        r.insert(
            crate::decide::RESOURCE_PATH,
            V::Str("/home/mallory/x".into()),
        );
        r.insert(
            crate::decide::RESOURCE_DESTINATION,
            V::Str("provider:any".into()),
        );
        let mut c = Attributes::new();
        c.insert(
            maknae_security::CONTEXT_DAC_LANE,
            V::Str(maknae_security::Lane::Local.as_str().into()),
        );
        c.insert(maknae_security::CONTEXT_FS_OPERATION, V::Str("read".into()));
        maknae_security::Request {
            subject: Subject(s),
            resource: Resource(r),
            action: Action(action.into()),
            context: Context(c),
        }
    }

    #[test]
    fn a_contained_subject_is_denied_every_term_whatever_else_it_is_bound_to() {
        let terms: Vec<&str> = crate::vocabulary::ACTION_TERMS
            .iter()
            .chain(crate::decide::GRANTABLE_ACTIONS.iter())
            .chain(crate::vocabulary::KERNEL_TERMS.iter())
            .chain(["liveness", "unknown.term", "kernel"].iter())
            .copied()
            .collect();
        let operator = maknae_config::Principal {
            name: "operator".into(),
            uid: 501,
        };
        for also in [None, Some("admin"), Some("user"), Some("guest")] {
            let lp = contained_policy(also);
            for action in ["admin.status", "liveness.ping"] {
                let d = crate::decide::decide_loaded_cited(
                    &lp,
                    &operator,
                    &contained_request(8, action, false),
                );
                assert!(
                    matches!(d.verdict, maknae_security::Verdict::Permit { .. }),
                    "an uncontained admin under the same policy is granted {action}: {d:?}"
                );
            }
            for &action in &terms {
                for kernel in [false, true] {
                    let d = crate::decide::decide_loaded_cited(
                        &lp,
                        &operator,
                        &contained_request(7, action, kernel),
                    );
                    let kernel_class =
                        crate::decide::class_of(action) == Some(crate::decide::Class::Kernel);
                    if !kernel_class {
                        assert_eq!(
                            d.verdict,
                            maknae_security::Verdict::Deny {
                                reason: "subject contained: role=adversary".into()
                            },
                            "{action} kernel={kernel} also={also:?}"
                        );
                    } else if action == "kernel.contain" && kernel {
                        assert!(
                            matches!(d.verdict, maknae_security::Verdict::Permit { .. }),
                            "the kernel's own containment is the one exempt case: {d:?}"
                        );
                    } else {
                        assert!(
                            matches!(d.verdict, maknae_security::Verdict::NotApplicable { .. }),
                            "{action} kernel={kernel} also={also:?}: {d:?}"
                        );
                    }
                }
            }
        }
    }
}
