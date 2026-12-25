//! Capability-grant policy schema v1 (spec §7, PR-J1 Task 6) — the
//! Claude-Code/Codex-style capability grammar (`Read(...)`, `Write(...)`) the PDP
//! evaluates. This module ships and VALIDATES the contract: parse, fail-closed
//! validation, and the matching grammar as an executable pin.
//!
//! **Vocabulary (ADR-0020, CNSSI 4009-aligned).** This is the *capability-grant
//! policy*. In CNSSI 4009 terms it is **discretionary in policy type**, and it
//! is **decided by RBAC** (`maknae-authz-basic`) — policy type and decision
//! model are orthogonal axes, not synonyms. It was formerly called "the DAC
//! authz policy", which collided with **OS DAC** (file permissions and ACLs,
//! the thing ADR-0009's descriptor delegation asks the kernel about). Two
//! different controls, one label; renamed 2026-08-31 per #108. Where this tree
//! says "OS DAC" it means file permissions; where it says "capability-grant
//! policy" it means this file.
//!
//! *(Corrected 2026-08-31: the header previously said a "FUTURE per-request
//! PDP" evaluates this and that evaluation "does not wire into any request path
//! yet". Superseded by #77 — every request is decided through the
//! `maknae-security` seam, and `permissions:` denies are enforced on every
//! file verb's PEP; the shipped file's credential denies moved to `sensitive.yaml`
//! (#617).)*
//!
//! `authz.yaml` carries three independent surfaces: `permissions:` decides
//! PATHS by capability pattern; `roles:` decides ACTIONS per role, per term
//! (#162, [ADR-0010]); `destinations:` allowlists egress per role (#172).
//! Each is parsed structurally and handed to `maknae-authz-basic` to decide.
//! Identity→role bindings live in `bindings.yaml` ([`crate::parse_bindings`]);
//! this file refuses a `bindings:` key.
//!
//! **The grammar is a durable contract:** operators write policy files against
//! it and it is hard to change once shipped, so parse/match semantics are
//! specified precisely (spec §7) and pinned exhaustively by test.
//!
//! `AuthzError` is deliberately its own type, not `ConfigError`: `authz.yaml`
//! is a standalone file (not a `maknae.yaml` section), the `Value` tree is
//! span-free (no line numbers survive parsing), so every variant here names
//! the offending KEY or PATTERN text rather than a location. Mapping each
//! variant to a `MsgId` is the daemon call site's job (`run.rs`), not this
//! crate's — keeps `maknae-config` off the `maknae-msgs` dependency (spec §4.3).

use crate::argpattern::{ArgPattern, Bound};
use crate::sensitive::{Fold, Folded};
use crate::{ConfigError, Value};
use std::path::Path;

// ============================================================================
// Public policy schema
// ============================================================================

/// Per-role egress destination allowlist (`destinations:`, #172). Raw strings:
/// role-name semantics belong to `maknae-authz-basic`, never this crate. Allow only:
/// an allowlist over one registered provider has nothing to deny, and a
/// `deny:` key refuses at load so it cannot be silently ignored.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RawDestinations {
    pub allow: Vec<String>,
}

/// `provider:<name>`, `<name>` in #243's provider-name charset
/// (`[A-Za-z0-9._-]+`) and within its length bound
/// (`MAX_PROVIDER_NAME_BYTES`): an entry no provider could ever be registered
/// under would load and never match, which is the silent-inert grant this
/// surface exists to refuse. URL patterns are #147's later grammar: refused now.
pub fn destination_entry_is_acceptable(entry: &str) -> bool {
    entry
        .strip_prefix("provider:")
        .is_some_and(crate::provider_name_is_acceptable)
}

/// One role's action grants as they appear on disk (#162): the `allow` and
/// `deny` lists under `roles.<name>`, parsed to [`ActionPattern`]s. This crate
/// owns the syntax; whether `"admin"` names a real role and whether a term or
/// family exists are `maknae-authz-basic`'s questions.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RawActionGrants {
    pub allow: Vec<ActionPattern>,
    pub deny: Vec<ActionPattern>,
    pub permissions: ToolPermissions,
}

/// One action entry as written: an exact term (`fs.read`) or a family
/// wildcard (`fs.*`). Syntax only; whether a family or term exists is
/// `maknae-authz-basic`'s question.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActionPattern {
    Exact(String),
    Family(String),
}

impl ActionPattern {
    pub fn parse(s: &str) -> Result<ActionPattern, AuthzError> {
        let bad = || AuthzError::BadPattern(s.to_string());
        let segment_ok = |seg: &str| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if let Some(family) = s.strip_suffix(".*") {
            return if segment_ok(family) {
                Ok(ActionPattern::Family(family.to_string()))
            } else {
                Err(bad())
            };
        }
        if s.contains('.') && s.split('.').all(segment_ok) {
            Ok(ActionPattern::Exact(s.to_string()))
        } else {
            Err(bad())
        }
    }

    pub fn source(&self) -> String {
        match self {
            ActionPattern::Exact(t) => t.clone(),
            ActionPattern::Family(f) => format!("{f}.*"),
        }
    }
}

/// `"<provider>/<model>"`, split on the first `/`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModelRef {
    pub provider: String,
    pub model: String,
}

impl ModelRef {
    fn parse(s: &str) -> Result<ModelRef, AuthzError> {
        match s.split_once('/') {
            Some((provider, model))
                if crate::provider_name_is_acceptable(provider)
                    && crate::model_is_acceptable(model) =>
            {
                Ok(ModelRef {
                    provider: provider.to_string(),
                    model: model.to_string(),
                })
            }
            _ => Err(AuthzError::Yaml(format!(
                "subjects: model `{s}` is not `<provider>/<model>`"
            ))),
        }
    }

    pub fn as_resource(&self) -> String {
        format!("{}/{}", self.provider, self.model)
    }
}

/// One `subjects:` entry; each key is optional and absent means no limit of
/// that kind.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SubjectPolicy {
    pub permissions: Option<SubjectPermissions>,
    pub actions: Option<SubjectActions>,
    pub models: Option<Vec<ModelRef>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SubjectActions {
    pub allow: Vec<ActionPattern>,
    pub deny: Vec<ActionPattern>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SubjectPermissions {
    pub allow: Vec<Pattern>,
    pub deny: Vec<Pattern>,
    allow_sources: Vec<String>,
    deny_sources: Vec<String>,
}

impl SubjectPermissions {
    pub fn allow_sources(&self) -> &[String] {
        &self.allow_sources
    }

    pub fn deny_sources(&self) -> &[String] {
        &self.deny_sources
    }
}

/// `roles.<role>.permissions`: only [`role_permissions`] builds one, and every pattern it
/// holds is a `Pattern::Tool`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ToolPermissions {
    allow: Vec<Pattern>,
    deny: Vec<Pattern>,
    allow_sources: Vec<String>,
    deny_sources: Vec<String>,
}

impl ToolPermissions {
    fn of(
        allow: Vec<ToolPattern>,
        deny: Vec<ToolPattern>,
        allow_sources: Vec<String>,
        deny_sources: Vec<String>,
    ) -> Self {
        ToolPermissions {
            allow: allow.into_iter().map(Pattern::Tool).collect(),
            deny: deny.into_iter().map(Pattern::Tool).collect(),
            allow_sources,
            deny_sources,
        }
    }

    pub fn allow(&self) -> &[Pattern] {
        &self.allow
    }

    pub fn deny(&self) -> &[Pattern] {
        &self.deny
    }

    pub fn allow_sources(&self) -> &[String] {
        &self.allow_sources
    }

    pub fn deny_sources(&self) -> &[String] {
        &self.deny_sources
    }
}

/// The parsed `permissions:` wrapper (spec §7): an allow list and a deny list
/// of patterns. Deny beats allow; anything matching neither is denied
/// (default-deny) — see [`AuthzPolicy::evaluate3`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AuthzPolicy {
    pub allow: Vec<Pattern>,
    pub deny: Vec<Pattern>,
    /// Role → action-term grants from the additive `roles:` key (#162).
    /// **A plain map, NOT an `Option`**: an absent `roles:`
    /// and an empty one behave identically under the additivity ruling, so an
    /// `Option` would make the `None`↔`Some(empty)` mutant undetectable by
    /// construction: reported MISSED with no killable test available, and the
    /// T1 zero-missed gate goes red with nothing to write.
    pub action_grants: std::collections::BTreeMap<String, RawActionGrants>,
    /// Role → egress destination allowlist from the additive `destinations:`
    /// key (#172). A plain map like `action_grants`, for the same mutant
    /// reason: absent and empty behave identically (both refuse every prompt).
    /// Raw strings: role-name semantics belong to `maknae-authz-basic`.
    pub destinations: std::collections::BTreeMap<String, RawDestinations>,
    /// Account name → per-subject restrictions from the additive `subjects:`
    /// key (#608). A plain map like `destinations`.
    pub subjects: std::collections::BTreeMap<String, SubjectPolicy>,
    /// Original entry text for each `allow`/`deny` pattern, index-aligned
    /// (#85): [`AuthzPolicy::evaluate3`] reports WHICH entry matched for
    /// the audit record. Private — provenance is not a matching input, and
    /// keeping it un-constructible outside the parser means the pair can
    /// never drift out of alignment.
    allow_sources: Vec<String>,
    deny_sources: Vec<String>,
    sections: std::collections::BTreeMap<String, String>,
}

/// [`AuthzPolicy::evaluate3`]'s answer (#85): three-valued. The PDP backend
/// maps `NoMatch` to `NotApplicable`; deny-by-default happens at `finalize`,
/// with the reason "no grant" distinguishable from "explicit deny". The backend
/// annotates that absence (#181): `NotApplicable { note }` carries the role and
/// term testimony the audit trail renders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Match3 {
    AllowMatch { source: String },
    DenyMatch { source: String },
    NoMatch,
}

/// [`AuthzPolicy::evaluate3_agent`]'s answer: whether the built-in right
/// granted the request, or the floored evaluation decided it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentMatch {
    Right { source: String },
    Floored(Match3),
}

/// A single filesystem capability request the PDP asks the policy about.
#[derive(Clone, Copy, Debug)]
pub enum Request<'a> {
    Read(&'a Path),
    Write(&'a Path),
    Tool(&'a ToolCall),
}

/// One tool invocation a `Tool(...)` pattern is matched against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCall {
    pub entry: String,
    pub program: String,
    pub argv: Vec<String>,
    pub bound: Vec<Bound>,
    pub shape: Option<String>,
}

/// A `~` pattern was evaluated with no home, or with one that is not an
/// absolute, `.`/`..`-free, UTF-8 path other than `/` (#435).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HomeUnbound;

fn valid_home(home: Option<&Path>) -> Option<&Path> {
    home.filter(|h| {
        h.to_str().is_some_and(|s| {
            let comps: Vec<&str> = s.split('/').filter(|c| !c.is_empty()).collect();
            s.starts_with('/')
                && !comps.is_empty()
                && !comps.iter().any(|c| matches!(*c, "." | ".."))
        })
    })
}

impl AuthzPolicy {
    /// Canonical JSON of each top-level key present in the file, by key.
    pub fn section_canonical(&self, key: &str) -> Option<&str> {
        self.sections.get(key).map(String::as_str)
    }

    pub fn sections(&self) -> impl Iterator<Item = (&str, &str)> {
        self.sections.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn allow_sources(&self) -> &[String] {
        &self.allow_sources
    }

    pub fn deny_sources(&self) -> &[String] {
        &self.deny_sources
    }

    /// Three-valued evaluation with deny provenance (#85, spec §6a.1).
    /// Deny-wins, default-deny (spec §7): deny is checked first; the matched
    /// deny entry's ORIGINAL text rides in `source` for the audit record
    /// (audit-only — never onto the wire, spec §4.4). `HomeUnbound` when any
    /// `~` pattern of the request's capability has no valid `home`, whatever
    /// its position in either list. `fold` applies to denies only; allows match as written.
    pub fn evaluate3(
        &self,
        req: &Request<'_>,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<Match3, HomeUnbound> {
        self.evaluate3_floored(None, req, home, fold)
    }

    /// [`Self::evaluate3`] under a subject's own permission set (#608): `None` is exactly
    /// `evaluate3`; `Some` consults the site deny, then the subject's deny, then the
    /// subject's allow, and ignores the site allow.
    pub fn evaluate3_floored(
        &self,
        subject: Option<&SubjectPermissions>,
        req: &Request<'_>,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<Match3, HomeUnbound> {
        let (deny, allow) = self.lists(subject, None);
        evaluate3_over(&deny, &allow, req, home, fold)
    }

    /// [`Self::evaluate3_floored`] of a tool call with a role's `Tool(...)` grants: the
    /// role's deny after the others, its allow after the allow in force.
    pub fn evaluate_tool_floored(
        &self,
        subject: Option<&SubjectPermissions>,
        role: Option<&ToolPermissions>,
        call: &ToolCall,
        fold: Fold,
    ) -> Result<Match3, HomeUnbound> {
        let (deny, allow) = self.lists(subject, role);
        evaluate3_over(&deny, &allow, &Request::Tool(call), None, fold)
    }

    /// [`Self::evaluate3_floored`] for an agent: the site deny, then the built-in
    /// `right`'s allow, then the floored evaluation over `subject`.
    pub fn evaluate3_agent(
        &self,
        right: &SubjectPermissions,
        subject: Option<&SubjectPermissions>,
        req: &Request<'_>,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<AgentMatch, HomeUnbound> {
        let (deny, allow) = self.right_lists(right);
        agent_match(evaluate3_over(&deny, &allow, req, home, fold)?, || {
            self.evaluate3_floored(subject, req, home, fold)
        })
    }

    /// The lists `evaluate3_agent` (with `right`) and `evaluate3_floored` consult, by stage.
    pub fn effective_lists<'a>(
        &'a self,
        right: Option<&'a SubjectPermissions>,
        subject: Option<&'a SubjectPermissions>,
        role: Option<&'a ToolPermissions>,
    ) -> EffectiveLists<'a> {
        EffectiveLists {
            right: right.map(|r| Stage::of(self.right_lists(r))),
            floored: Stage::of(self.lists(subject, role)),
        }
    }

    /// `role`'s `roles.<role>.permissions`, if the role has an entry.
    pub fn role_permissions(&self, role: &str) -> Option<&ToolPermissions> {
        self.action_grants.get(role).map(|g| &g.permissions)
    }

    fn lists<'a>(
        &'a self,
        subject: Option<&'a SubjectPermissions>,
        role: Option<&'a ToolPermissions>,
    ) -> (DenyLists<'a>, AllowLists<'a>) {
        let site_deny = SourcedList {
            patterns: &self.deny,
            sources: &self.deny_sources,
        };
        let role_deny = role.map(|r| SourcedList {
            patterns: &r.deny,
            sources: &r.deny_sources,
        });
        let role_allow = role.map(|r| SourcedList {
            patterns: &r.allow,
            sources: &r.allow_sources,
        });
        match subject {
            None => (
                [Some(site_deny), None, role_deny],
                [
                    Some(SourcedList {
                        patterns: &self.allow,
                        sources: &self.allow_sources,
                    }),
                    role_allow,
                ],
            ),
            Some(s) => (
                [
                    Some(site_deny),
                    Some(SourcedList {
                        patterns: &s.deny,
                        sources: &s.deny_sources,
                    }),
                    role_deny,
                ],
                [
                    Some(SourcedList {
                        patterns: &s.allow,
                        sources: &s.allow_sources,
                    }),
                    role_allow,
                ],
            ),
        }
    }

    fn right_lists<'a>(&'a self, right: &'a SubjectPermissions) -> (DenyLists<'a>, AllowLists<'a>) {
        let (deny, _) = self.lists(None, None);
        (
            deny,
            [
                Some(SourcedList {
                    patterns: &right.allow,
                    sources: &right.allow_sources,
                }),
                None,
            ],
        )
    }

    /// Authorize the whole subtree for recursive deletion (#158). A point grant
    /// cannot authorize destruction of descendants. Denies use conservative
    /// intersection; allows require a provable literal-prefix/** covering grant.
    /// This examines policy only, never a potentially changing directory walk.
    pub fn evaluate_write_subtree(
        &self,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<Match3, HomeUnbound> {
        self.evaluate_write_subtree_floored(None, root, home, fold)
    }

    /// [`Self::evaluate_write_subtree`] under a subject's own permission set;
    /// the list order is [`Self::evaluate3_floored`]'s.
    pub fn evaluate_write_subtree_floored(
        &self,
        subject: Option<&SubjectPermissions>,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<Match3, HomeUnbound> {
        self.evaluate_subtree_floored(subject, root, home, fold, write_glob)
    }

    /// [`Self::evaluate_write_subtree_floored`] over `Read` patterns: a read of every
    /// path beneath `root`, so any `Read` deny that may intersect the subtree refuses.
    pub fn evaluate_read_subtree_floored(
        &self,
        subject: Option<&SubjectPermissions>,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<Match3, HomeUnbound> {
        self.evaluate_subtree_floored(subject, root, home, fold, read_glob)
    }

    /// [`Self::evaluate3_agent`] for [`Self::evaluate_write_subtree_floored`].
    pub fn evaluate_write_subtree_agent(
        &self,
        right: &SubjectPermissions,
        subject: Option<&SubjectPermissions>,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<AgentMatch, HomeUnbound> {
        self.subtree_agent(right, subject, root, home, fold, write_glob)
    }

    /// [`Self::evaluate3_agent`] for [`Self::evaluate_read_subtree_floored`].
    pub fn evaluate_read_subtree_agent(
        &self,
        right: &SubjectPermissions,
        subject: Option<&SubjectPermissions>,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<AgentMatch, HomeUnbound> {
        self.subtree_agent(right, subject, root, home, fold, read_glob)
    }

    fn subtree_agent(
        &self,
        right: &SubjectPermissions,
        subject: Option<&SubjectPermissions>,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
        glob_of: fn(&Pattern) -> Option<&PathGlob>,
    ) -> Result<AgentMatch, HomeUnbound> {
        let (deny, allow) = self.right_lists(right);
        agent_match(
            evaluate_subtree_over(&deny, &allow, root, home, fold, glob_of)?,
            || self.evaluate_subtree_floored(subject, root, home, fold, glob_of),
        )
    }

    fn evaluate_subtree_floored(
        &self,
        subject: Option<&SubjectPermissions>,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
        glob_of: fn(&Pattern) -> Option<&PathGlob>,
    ) -> Result<Match3, HomeUnbound> {
        let (deny, allow) = self.lists(subject, None);
        evaluate_subtree_over(&deny, &allow, root, home, fold, glob_of)
    }

    /// A workspace mount of `root`: a deny of the side's capability refuses only when it
    /// matches `root` itself; the allow must cover the whole subtree. List order is
    /// [`Self::evaluate3_floored`]'s.
    pub fn evaluate_mount_floored(
        &self,
        subject: Option<&SubjectPermissions>,
        side: MountSide,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<Match3, HomeUnbound> {
        let (deny, allow) = self.lists(subject, None);
        evaluate_mount_over(&deny, &allow, root, home, fold, side.glob_of())
    }

    /// [`Self::evaluate3_agent`] for [`Self::evaluate_mount_floored`].
    pub fn evaluate_mount_agent(
        &self,
        right: &SubjectPermissions,
        subject: Option<&SubjectPermissions>,
        side: MountSide,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<AgentMatch, HomeUnbound> {
        let (deny, allow) = self.right_lists(right);
        agent_match(
            evaluate_mount_over(&deny, &allow, root, home, fold, side.glob_of())?,
            || self.evaluate_mount_floored(subject, side, root, home, fold),
        )
    }

    /// The deny patterns of the side's capability that may reach beneath `root`, from the
    /// deny lists that decide the mount: the site floor alone when `right` decides it,
    /// otherwise the site floor and `subject`'s denies. `~` is written as `home`;
    /// deduplicated and sorted.
    pub fn mount_masks(
        &self,
        right: Option<&SubjectPermissions>,
        subject: Option<&SubjectPermissions>,
        side: MountSide,
        root: &Path,
        home: Option<&Path>,
        fold: Fold,
    ) -> Result<Vec<String>, HomeUnbound> {
        let by_right = match right {
            Some(r) => matches!(
                self.evaluate_mount_agent(r, subject, side, root, home, fold)?,
                AgentMatch::Right { .. }
            ),
            None => false,
        };
        let (deny, _) = if by_right {
            self.lists(None, None)
        } else {
            self.lists(subject, None)
        };
        let Some(text) = canonical_root(root) else {
            return Ok(Vec::new());
        };
        let glob_of = side.glob_of();
        let folded = folded_at(text, home, fold, true);
        let mut masks = std::collections::BTreeSet::new();
        for glob in deny
            .iter()
            .flatten()
            .flat_map(|l| l.patterns)
            .filter_map(glob_of)
        {
            if glob.hit(text, home, folded.as_ref(), PathGlob::may_intersect_subtree)? {
                masks.insert(glob.expanded(home)?);
            }
        }
        Ok(masks.into_iter().collect())
    }
}

/// Which side of a workspace mount is decided: the read, or the write a read-write mount adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountSide {
    Read,
    Write,
}

impl MountSide {
    fn glob_of(self) -> fn(&Pattern) -> Option<&PathGlob> {
        match self {
            MountSide::Read => read_glob,
            MountSide::Write => write_glob,
        }
    }
}

fn write_glob(p: &Pattern) -> Option<&PathGlob> {
    match p {
        Pattern::Write(g) => Some(g),
        Pattern::Read(_) | Pattern::Tool(_) => None,
    }
}

fn read_glob(p: &Pattern) -> Option<&PathGlob> {
    match p {
        Pattern::Read(g) => Some(g),
        Pattern::Write(_) | Pattern::Tool(_) => None,
    }
}

/// One stage of a decision: its denies, in the order consulted, then its allow list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stage<'a> {
    pub allow: Vec<&'a [Pattern]>,
    pub deny: Vec<&'a [Pattern]>,
}

impl<'a> Stage<'a> {
    fn of((deny, allow): (DenyLists<'a>, AllowLists<'a>)) -> Self {
        Stage {
            allow: allow.iter().flatten().map(|l| l.patterns).collect(),
            deny: deny.iter().flatten().map(|l| l.patterns).collect(),
        }
    }
}

/// [`AuthzPolicy::effective_lists`]: an agent's built-in right, then the floored stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveLists<'a> {
    pub right: Option<Stage<'a>>,
    pub floored: Stage<'a>,
}

struct SourcedList<'a> {
    patterns: &'a [Pattern],
    sources: &'a [String],
}

impl SourcedList<'_> {
    fn source(&self, i: usize, kind: &str) -> String {
        self.sources
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("<unknown {kind} entry>"))
    }
}

type DenyLists<'a> = [Option<SourcedList<'a>>; 3];
type AllowLists<'a> = [Option<SourcedList<'a>>; 2];

#[derive(Clone, Copy)]
enum Side {
    Allow,
    Deny,
}

fn evaluate3_over(
    deny: &DenyLists<'_>,
    allow: &AllowLists<'_>,
    req: &Request<'_>,
    home: Option<&Path>,
    fold: Fold,
) -> Result<Match3, HomeUnbound> {
    let home = valid_home(home);
    if unbound_home(home, deny, allow, |p| {
        p.glob_for(req).is_some_and(|(g, _)| g.is_home())
    }) {
        return Err(HomeUnbound);
    }
    let folded = match req {
        Request::Read(p) | Request::Write(p) => {
            p.to_str().and_then(|t| folded_at(t, home, fold, false))
        }
        Request::Tool(_) => None,
    };
    for list in deny.iter().flatten() {
        for (i, p) in list.patterns.iter().enumerate() {
            if p.deny_hit(req, home, folded.as_ref())? {
                return Ok(Match3::DenyMatch {
                    source: list.source(i, "deny"),
                });
            }
        }
    }
    for list in allow.iter().flatten() {
        for (i, p) in list.patterns.iter().enumerate() {
            if p.matches_req(req, home, Side::Allow)? {
                return Ok(Match3::AllowMatch {
                    source: list.source(i, "allow"),
                });
            }
        }
    }
    Ok(Match3::NoMatch)
}

fn canonical_root(root: &Path) -> Option<&str> {
    let text = root.to_str()?;
    (text.starts_with('/')
        && !text.contains('\0')
        && (text == "/" || !text[1..].split('/').any(|c| matches!(c, "" | "." | ".."))))
    .then_some(text)
}

type GlobOf = fn(&Pattern) -> Option<&PathGlob>;
type DenyHit = fn(&PathGlob, &str, Option<&Path>) -> Result<bool, HomeUnbound>;

fn evaluate_subtree_over(
    deny: &DenyLists<'_>,
    allow: &AllowLists<'_>,
    root: &Path,
    home: Option<&Path>,
    fold: Fold,
    glob_of: GlobOf,
) -> Result<Match3, HomeUnbound> {
    decide_tree_over(
        deny,
        allow,
        root,
        home,
        glob_of,
        (fold, true, PathGlob::may_intersect_subtree),
    )
}

fn evaluate_mount_over(
    deny: &DenyLists<'_>,
    allow: &AllowLists<'_>,
    root: &Path,
    home: Option<&Path>,
    fold: Fold,
    glob_of: GlobOf,
) -> Result<Match3, HomeUnbound> {
    decide_tree_over(
        deny,
        allow,
        root,
        home,
        glob_of,
        (fold, false, |g, r, h| g.matches(Path::new(r), h)),
    )
}

fn decide_tree_over(
    deny: &DenyLists<'_>,
    allow: &AllowLists<'_>,
    root: &Path,
    home: Option<&Path>,
    glob_of: GlobOf,
    (fold, subtree, deny_hit): (Fold, bool, DenyHit),
) -> Result<Match3, HomeUnbound> {
    let Some(text) = canonical_root(root) else {
        return Ok(Match3::NoMatch);
    };
    let home = valid_home(home);
    if unbound_home(home, deny, allow, |p| {
        glob_of(p).is_some_and(PathGlob::is_home)
    }) {
        return Err(HomeUnbound);
    }
    let folded = folded_at(text, home, fold, subtree);
    for list in deny.iter().flatten() {
        for (i, pattern) in list.patterns.iter().enumerate() {
            if let Some(glob) = glob_of(pattern) {
                if glob.hit(text, home, folded.as_ref(), deny_hit)? {
                    return Ok(Match3::DenyMatch {
                        source: list.source(i, "deny"),
                    });
                }
            }
        }
    }
    for list in allow.iter().flatten() {
        for (i, pattern) in list.patterns.iter().enumerate() {
            if let Some(glob) = glob_of(pattern) {
                if glob.covers_subtree(text, home)? {
                    return Ok(Match3::AllowMatch {
                        source: list.source(i, "allow"),
                    });
                }
            }
        }
    }
    Ok(Match3::NoMatch)
}

fn folded_at(path: &str, home: Option<&Path>, fold: Fold, subtree: bool) -> Option<Folded> {
    (fold == Fold::Case).then(|| Folded::new(path, home, subtree))
}

fn agent_match(
    right_first: Match3,
    floored: impl FnOnce() -> Result<Match3, HomeUnbound>,
) -> Result<AgentMatch, HomeUnbound> {
    match right_first {
        Match3::DenyMatch { source } => Ok(AgentMatch::Floored(Match3::DenyMatch { source })),
        Match3::AllowMatch { source } => Ok(AgentMatch::Right { source }),
        Match3::NoMatch => floored().map(AgentMatch::Floored),
    }
}

fn unbound_home(
    home: Option<&Path>,
    deny: &DenyLists<'_>,
    allow: &AllowLists<'_>,
    mut wants: impl FnMut(&Pattern) -> bool,
) -> bool {
    home.is_none()
        && deny
            .iter()
            .chain(allow.iter())
            .flatten()
            .flat_map(|l| l.patterns)
            .any(&mut wants)
}

/// One `Capability(specifier)` entry. `Read` and `Write` are independent
/// filesystem capabilities; neither grants the other (#158).
/// `Bash` was RETIRED by #67 in favour of the `terminal.*` action class: it was a
/// second way to express execution authority, and argv matching is a
/// categorically harder problem than the path globs this grammar was built for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pattern {
    Read(PathGlob),
    Write(PathGlob),
    Tool(ToolPattern),
}

/// `Tool(<entry> <program> <argv pattern>)` or `Tool(<entry> <program>:<shape>)`:
/// decides `tool.invoke`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolPattern {
    pub entry: String,
    pub program: String,
    pub target: ToolTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolTarget {
    Args(ArgPattern),
    Shape(ShapePattern),
}

/// A shape name, or the whole-segment prefix before `.*` (`""` for `*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShapePattern {
    Exact(String),
    Prefix(String),
}

impl ShapePattern {
    fn parse(text: &str) -> Option<ShapePattern> {
        if text == "*" {
            return Some(ShapePattern::Prefix(String::new()));
        }
        if let Some(prefix) = text.strip_suffix(".*") {
            return crate::grammar::shape_name_ok(prefix)
                .then(|| ShapePattern::Prefix(prefix.to_string()));
        }
        crate::grammar::shape_name_ok(text).then(|| ShapePattern::Exact(text.to_string()))
    }

    pub fn matches(&self, shape: &str) -> bool {
        match self {
            ShapePattern::Exact(name) => name == shape,
            ShapePattern::Prefix(prefix) => {
                prefix.is_empty()
                    || shape
                        .strip_prefix(prefix.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
            }
        }
    }

    pub fn covers(&self, other: &ShapePattern) -> bool {
        match (self, other) {
            (ShapePattern::Exact(a), ShapePattern::Exact(b)) => a == b,
            (ShapePattern::Exact(_), ShapePattern::Prefix(_)) => false,
            (ShapePattern::Prefix(_), ShapePattern::Exact(name)) => self.matches(name),
            (ShapePattern::Prefix(a), ShapePattern::Prefix(b)) => {
                a.is_empty()
                    || a == b
                    || b.strip_prefix(a.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
            }
        }
    }

    pub fn overlaps(&self, other: &ShapePattern) -> bool {
        self.covers(other) || other.covers(self)
    }
}

impl ToolPattern {
    fn parse(spec: &str, inner: &str) -> Result<ToolPattern, AuthzError> {
        let bad = || AuthzError::BadPattern(spec.to_string());
        let mut parts = inner.splitn(3, ' ');
        let (Some(entry), Some(second), third) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        if !crate::tools::tool_entry_name_ok(entry) {
            return Err(bad());
        }
        let (program, target) = match second.split_once(':') {
            Some((program, shape)) => {
                if third.is_some() {
                    return Err(bad());
                }
                let shape = ShapePattern::parse(shape).ok_or_else(bad)?;
                (program, ToolTarget::Shape(shape))
            }
            None => {
                let rest = third.ok_or_else(bad)?;
                let args = ArgPattern::parse_grant(rest).map_err(|_| bad())?;
                (second, ToolTarget::Args(args))
            }
        };
        if !crate::tools::tool_program_name_ok(program) {
            return Err(bad());
        }
        Ok(ToolPattern {
            entry: entry.to_string(),
            program: program.to_string(),
            target,
        })
    }

    fn matches(&self, call: &ToolCall, side: Side) -> bool {
        self.entry == call.entry
            && self.program == call.program
            && match (&self.target, &call.shape) {
                (ToolTarget::Args(args), None) => match side {
                    Side::Allow => args.matches_any(&call.argv, &call.bound),
                    Side::Deny => args.matches_any_for_deny(&call.argv, &call.bound),
                },
                (ToolTarget::Args(args), Some(_)) => match side {
                    Side::Allow => false,
                    Side::Deny => args.matches_any_for_deny(&call.argv, &call.bound),
                },
                (ToolTarget::Shape(pattern), Some(shape)) => pattern.matches(shape),
                (ToolTarget::Shape(_), None) => false,
            }
    }
}

impl Pattern {
    fn glob_for<'a>(&'a self, req: &Request<'a>) -> Option<(&'a PathGlob, &'a Path)> {
        match (self, req) {
            (Pattern::Read(g), Request::Read(p)) | (Pattern::Write(g), Request::Write(p)) => {
                Some((g, *p))
            }
            (Pattern::Read(_) | Pattern::Write(_) | Pattern::Tool(_), _) => None,
        }
    }

    fn deny_hit(
        &self,
        req: &Request<'_>,
        home: Option<&Path>,
        folded: Option<&Folded>,
    ) -> Result<bool, HomeUnbound> {
        let Some((glob, path)) = self.glob_for(req) else {
            return self.matches_req(req, home, Side::Deny);
        };
        let Some(text) = path.to_str() else {
            return Ok(false);
        };
        glob.hit(text, home, folded, |g, p, h| g.matches(Path::new(p), h))
    }

    fn matches_req(
        &self,
        req: &Request<'_>,
        home: Option<&Path>,
        side: Side,
    ) -> Result<bool, HomeUnbound> {
        match (self, req) {
            (Pattern::Tool(t), Request::Tool(call)) => Ok(t.matches(call, side)),
            (Pattern::Tool(_), Request::Read(_) | Request::Write(_)) => Ok(false),
            (Pattern::Read(_) | Pattern::Write(_), _) => self
                .glob_for(req)
                .map_or(Ok(false), |(g, p)| g.matches(p, home)),
        }
    }
}

// ============================================================================
// PathGlob — the hand-rolled glob matcher (spec §7)
// ============================================================================

/// A compiled filesystem capability's path specifier: a path anchored at the root
/// or at the home, split into `/`-separated segments, each either a literal
/// component (which may itself contain `*` wildcards, e.g. `*.json`) or `**`
/// (matches across zero or more components — see [`PathGlob::matches`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathGlob {
    anchor: Anchor,
    segments: Vec<GlobSeg>,
    /// The case-folded glob and the globs it reads as beneath each macOS alias; `None` on those.
    folded: Option<Box<(PathGlob, Vec<PathGlob>)>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Anchor {
    Root,
    Home,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GlobSeg {
    DoubleStar,
    Comp(String),
}

impl PathGlob {
    /// `~` is kept symbolic and bound at match time to the home the request carries (#435);
    /// `~name` is refused (#438).
    pub fn parse(spec: &str) -> Result<PathGlob, AuthzError> {
        let mut glob = Self::parse_one(spec)?;
        let lowered = Self::parse_one(&crate::sensitive::case_folded(spec))?;
        let aliased = lowered.aliased();
        glob.folded = Some(Box::new((lowered, aliased)));
        Ok(glob)
    }

    /// This glob and, for each alias `crate::fold_path` maps away, the glob of what it
    /// matches beneath the alias, rewritten to the mapped spelling.
    fn aliased(&self) -> Vec<PathGlob> {
        let mut out = vec![self.clone()];
        if self.anchor != Anchor::Root {
            return out;
        }
        for (alias, mapped) in ALIASES {
            let mut rests = vec![self.segments.clone()];
            for comp in alias {
                let mut next: Vec<Vec<GlobSeg>> = Vec::new();
                for rest in rests.iter().flat_map(|r| beneath(r, comp)) {
                    if !next.contains(&rest) {
                        next.push(rest);
                    }
                }
                rests = next;
            }
            for rest in rests {
                let segments = mapped
                    .iter()
                    .map(|c| GlobSeg::Comp((*c).to_string()))
                    .chain(rest)
                    .collect();
                let glob = PathGlob {
                    anchor: Anchor::Root,
                    segments,
                    folded: None,
                };
                if !out.contains(&glob) {
                    out.push(glob);
                }
            }
        }
        out
    }

    fn parse_one(spec: &str) -> Result<PathGlob, AuthzError> {
        let bad = || AuthzError::BadPattern(spec.to_string());
        let (anchor, rest) = if let Some(rest) = spec.strip_prefix('~') {
            if !rest.is_empty() && !rest.starts_with('/') {
                return Err(bad());
            }
            (Anchor::Home, rest)
        } else if spec.starts_with('/') {
            (Anchor::Root, spec)
        } else {
            return Err(bad());
        };
        let segments = rest
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| {
                if c == "**" {
                    GlobSeg::DoubleStar
                } else {
                    GlobSeg::Comp(c.to_string())
                }
            })
            .collect();
        Ok(PathGlob {
            anchor,
            segments,
            folded: None,
        })
    }

    fn is_home(&self) -> bool {
        self.anchor == Anchor::Home
    }

    /// `test` on the glob as written against `path`; then, when `folded` is given, on the
    /// case-folded glob against the folded path and on the mapped glob against each mapped root.
    pub(crate) fn hit(
        &self,
        path: &str,
        home: Option<&Path>,
        folded: Option<&crate::sensitive::Folded>,
        test: impl Fn(&PathGlob, &str, Option<&Path>) -> Result<bool, HomeUnbound>,
    ) -> Result<bool, HomeUnbound> {
        if test(self, path, home)? {
            return Ok(true);
        }
        let (Some(f), Some((lowered, aliased))) = (folded, self.folded.as_deref()) else {
            return Ok(false);
        };
        if test(
            lowered,
            &f.lowered,
            f.home_lowered.as_deref().map(Path::new),
        )? {
            return Ok(true);
        }
        let home = f.home_mapped.as_deref().map(Path::new);
        for root in &f.mapped {
            for glob in aliased {
                if test(glob, root, home)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(crate) fn within_home_tasks(&self) -> bool {
        self.is_home() && matches!(self.segments.first(), Some(GlobSeg::Comp(c)) if c == "tasks")
    }

    fn base<'h>(&self, home: Option<&'h Path>) -> Result<Vec<&'h str>, HomeUnbound> {
        if self.anchor == Anchor::Root {
            return Ok(Vec::new());
        }
        let h = valid_home(home).and_then(Path::to_str).ok_or(HomeUnbound)?;
        Ok(h.split('/').filter(|c| !c.is_empty()).collect())
    }

    /// Match a canonical absolute path against the compiled glob (spec §7):
    /// `*` matches within one path component; `**` matches across components
    /// — INCLUDING zero components, so `X/**` also matches `X` itself. Both
    /// `*` and `**` match dotfiles (no special-casing of a leading `.`).
    /// Matching is byte-wise case-sensitive. A `~` glob's home is a literal
    /// prefix compared component by component, never a pattern.
    pub fn matches(&self, path: &Path, home: Option<&Path>) -> Result<bool, HomeUnbound> {
        let base = self.base(home)?;
        let Some(s) = path.to_str() else {
            return Ok(false);
        };
        let comps: Vec<&str> = s.split('/').filter(|c| !c.is_empty()).collect();
        Ok(comps.starts_with(&base) && match_segs(&self.segments, &comps[base.len()..]))
    }

    fn covers_subtree(&self, root: &str, home: Option<&Path>) -> Result<bool, HomeUnbound> {
        let base = self.base(home)?;
        let Some((GlobSeg::DoubleStar, prefix)) = self.segments.split_last() else {
            return Ok(false);
        };
        let mut components = root.split('/').filter(|c| !c.is_empty());
        Ok(base.iter().all(|b| components.next() == Some(*b))
            && prefix.iter().all(|seg| match seg {
                // Exact component equality is sufficient even when the actual
                // directory name contains '*': that glob matches its own text.
                // Other wildcard matches are deliberately not inferred here.
                GlobSeg::Comp(literal) => components.next() == Some(literal.as_str()),
                _ => false,
            }))
    }

    /// The glob's text, with a leading `~` written as `home`.
    pub(crate) fn expanded(&self, home: Option<&Path>) -> Result<String, HomeUnbound> {
        let comps: Vec<&str> = self
            .base(home)?
            .into_iter()
            .chain(self.segments.iter().map(|seg| match seg {
                GlobSeg::DoubleStar => "**",
                GlobSeg::Comp(c) => c.as_str(),
            }))
            .collect();
        Ok(format!("/{}", comps.join("/")))
    }

    pub(crate) fn may_intersect_subtree(
        &self,
        root: &str,
        home: Option<&Path>,
    ) -> Result<bool, HomeUnbound> {
        let base = self.base(home)?;
        let root: Vec<&str> = root.split('/').filter(|c| !c.is_empty()).collect();
        let shared = base.len().min(root.len());
        Ok(base[..shared] == root[..shared] && reaches_beneath(&self.segments, &root[shared..]))
    }
}

/// The case-folded components `crate::fold_path` removes or rewrites, and what replaces them.
const ALIASES: [(&[&str], &[&str]); 7] = [
    (&["system", "volumes", "data", "private", "etc"], &["etc"]),
    (&["system", "volumes", "data", "private", "tmp"], &["tmp"]),
    (&["system", "volumes", "data", "private", "var"], &["var"]),
    (&["system", "volumes", "data"], &[]),
    (&["private", "etc"], &["etc"]),
    (&["private", "tmp"], &["tmp"]),
    (&["private", "var"], &["var"]),
];

/// What remains of `pat` to match after it has matched the component `comp`.
fn beneath(pat: &[GlobSeg], comp: &str) -> Vec<Vec<GlobSeg>> {
    match pat.split_first() {
        None => Vec::new(),
        Some((GlobSeg::Comp(p), rest)) if component_matches(p, comp) => vec![rest.to_vec()],
        Some((GlobSeg::Comp(_), _)) => Vec::new(),
        Some((GlobSeg::DoubleStar, rest)) => {
            let mut out = vec![pat.to_vec()];
            out.extend(beneath(rest, comp));
            out
        }
    }
}

/// Whether some path at or beneath `root` can match `pat`: a `*` segment
/// consumes exactly one root component, and only `**` reaches any depth.
fn reaches_beneath(pat: &[GlobSeg], root: &[&str]) -> bool {
    match (pat.split_first(), root.split_first()) {
        (_, None) | (Some((GlobSeg::DoubleStar, _)), Some(_)) => true,
        (Some((GlobSeg::Comp(p), rest)), Some((c, tail))) => {
            component_matches(p, c) && reaches_beneath(rest, tail)
        }
        (None, Some(_)) => false,
    }
}

/// `**`-aware recursive matcher: `**` may consume zero or more remaining
/// components (zero-consumption is the `X/**` ⇒ `X` rule); a literal segment
/// must consume exactly one component that satisfies [`component_matches`].
fn match_segs(pat: &[GlobSeg], comps: &[&str]) -> bool {
    match pat.split_first() {
        None => comps.is_empty(),
        Some((GlobSeg::DoubleStar, rest)) => {
            if match_segs(rest, comps) {
                return true;
            }
            match comps.split_first() {
                Some((_, tail)) => match_segs(pat, tail),
                None => false,
            }
        }
        Some((GlobSeg::Comp(p), rest)) => match comps.split_first() {
            Some((c, tail)) if component_matches(p, c) => match_segs(rest, tail),
            _ => false,
        },
    }
}

/// `*`-only wildcard match WITHIN one path component: split the pattern on
/// `*` into literal fragments and require them to appear in `text`, in
/// order, non-overlapping — the first fragment anchored at the start (unless
/// the pattern itself starts with `*`) and the last anchored at the end
/// (unless the pattern itself ends with `*`); interior fragments are found
/// greedily left-to-right. `*` never crosses a `/` because this function only
/// ever sees one path component's bytes. Byte-wise, case-sensitive (`&str`
/// slicing below is on UTF-8 boundaries only, which `split`/`find` respect).
///
/// Start-anchor and end-anchor are INDEPENDENT constraints, not mutually
/// exclusive: a pattern with no `*` at all (e.g. `passwd`) splits into a
/// SINGLE fragment where `i == 0` and `i == last` coincide, and BOTH anchors
/// must apply to that one fragment — i.e. exact equality, not merely a
/// prefix. (An earlier version used `if … else if …`, so the end-anchor was
/// silently skipped whenever it coincided with the start-anchor, making
/// every starless literal component behave like an implicit trailing `*` —
/// an over-ALLOW: `Read(/etc/passwd)` matched `/etc/passwd-backup`, and the
/// shipped-default `Read(~/**)` matched a different user's home directory
/// whose name extended the home's last component, e.g. `/home/operatorbot`
/// when `~` was `/home/operator`.)
fn component_matches(pattern: &str, text: &str) -> bool {
    let fragments: Vec<&str> = pattern.split('*').collect();
    let last = fragments.len() - 1;
    let anchored_start = !pattern.starts_with('*');
    let anchored_end = !pattern.ends_with('*');
    let mut pos = 0usize;
    for (i, frag) in fragments.iter().enumerate() {
        if frag.is_empty() {
            continue; // a `*` itself, or two adjacent `*`s — no constraint here
        }
        let is_first = i == 0;
        let is_last = i == last;

        if is_first && anchored_start {
            if !text[pos..].starts_with(frag) {
                return false;
            }
            pos += frag.len();
            if is_last && anchored_end {
                // Single-fragment pattern (no `*` anywhere): both anchors
                // apply to this SAME occurrence, so it must consume the
                // entire remaining text — a prefix match is not enough.
                return pos == text.len();
            }
            continue;
        }

        if is_last && anchored_end {
            if !text[pos..].ends_with(frag) {
                return false;
            }
            // last fragment — no `pos` advance needed, nothing follows it
            continue;
        }

        match text[pos..].find(frag) {
            Some(offset) => pos += offset + frag.len(),
            None => return false,
        }
    }
    true
}

// ============================================================================
// AuthzError
// ============================================================================

/// Fail-closed error for the capability-grant policy (spec §7). Span-free by design
/// (the `Value` tree carries no line numbers) — every variant names the
/// offending key or pattern text instead.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthzError {
    /// `schema_version` is missing, not an integer, or not `1`.
    UnknownSchemaVersion(i64),
    /// A shared `maknae-config` refusal raised on the authz path — today that is
    /// [`ConfigError::UnknownKey`] (#210). This variant replaced a private
    /// `UnknownKey(String)` of its own: an unknown key is the SAME defect
    /// wherever it appears, so there is one error for it and one sentence, not a
    /// per-file lookalike. Nothing outside this module ever matched the old
    /// variant, so the convergence cost no caller.
    Config(ConfigError),
    /// A pattern specifier failed to parse (bad shape, unknown capability,
    /// non-absolute `Read` glob, unknown capability name, …).
    BadPattern(String),
    /// `authz.yaml` is world/other-accessible OR writable by group/other
    /// (spec §4.6/§7 — the refusal mask is `0o027`, both halves).
    ///
    /// World/other-accessible: ANY other-class bit (`0o007` — read, write, or
    /// execute) exposes the capability-grant policy to every local account; the shipped
    /// mode is `0640`, which grants nothing to `other`.
    ///
    /// Group/other-writable (`0o022`): `authz.yaml` is `root:_maknae` and the
    /// daemon runs as `_maknae`, whose primary group is `_maknae` — a
    /// group-writable file lets a compromised daemon rewrite its own grants
    /// policy even though root ownership and a world-bit-only gate both pass.
    /// Group READ is deliberately permitted, so the daemon can read it.
    InsecurePermissions,
    /// `authz.yaml` (or a path component) is a symlink — refused.
    Symlink,
    /// `authz.yaml` is not owned by root (uid 0) — spec §4.6/§7: root
    /// ownership is the control that stops a compromised `_maknae` from
    /// widening its own grants by editing this file.
    NotRootOwned,
    /// The directory holding `authz.yaml` is not root-owned, or is group- or
    /// other-writable; carries the directory.
    InsecureDirectory(String),
    /// File I/O failure (missing file, unreadable, non-UTF-8, …).
    Io(String),
    /// The document is not well-formed YAML, or a section has the wrong shape
    /// (root not a mapping, `permissions` not a mapping, an `allow`/`deny`
    /// entry not a string, …).
    Yaml(String),
    /// `bindings:` moved to bindings.yaml (#496).
    BindingsMoved,
}

impl std::fmt::Display for AuthzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthzError::UnknownSchemaVersion(v) => {
                write!(f, "unknown authz schema_version: {v}")
            }
            AuthzError::Config(e) => write!(f, "{e}"),
            AuthzError::BadPattern(p) => write!(f, "malformed authz pattern: '{p}'"),
            AuthzError::InsecurePermissions => {
                write!(
                    f,
                    "authz.yaml has insecure permissions: world/other-accessible or group/other-writable"
                )
            }
            AuthzError::Symlink => write!(f, "authz.yaml path is a symlink (refused)"),
            AuthzError::NotRootOwned => write!(f, "authz.yaml is not owned by root (uid 0)"),
            AuthzError::InsecureDirectory(d) => write!(f, "{}", insecure_directory(d, "authz.yaml")),
            AuthzError::Io(m) => write!(f, "authz i/o error: {m}"),
            AuthzError::Yaml(m) => write!(f, "authz yaml error: {m}"),
            AuthzError::BindingsMoved => f.write_str(
                "authz.yaml no longer carries `bindings:`; move the block unchanged to bindings.yaml in the same directory (docs/upgrading.md)",
            ),
        }
    }
}

impl std::error::Error for AuthzError {}

// ============================================================================
// Grammar parsing (pure — no file I/O)
// ============================================================================

fn get<'a>(map: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Fail-closed unknown-key gate (spec §7: "unknown keys at ANY level →
/// refuse"). Applied to the top-level map and separately to the `permissions`
/// map, so a typo like `denny:` is caught wherever it appears.
/// #210: the authz grammar's closed-vocabulary check, now a thin adapter over
/// the shared [`crate::reject_unknown_keys`]. `level` is the DOTTED path being
/// checked (`authz`, `authz.permissions`, `authz.roles.<role>`), so a nested
/// typo names where it appeared instead of just which token was wrong.
fn check_known_keys(
    level: &str,
    map: &[(String, Value)],
    allowed: &[&str],
) -> Result<(), AuthzError> {
    crate::reject_unknown_keys(level, map, allowed).map_err(AuthzError::Config)
}

fn str_seq(v: &Value) -> Result<Vec<String>, AuthzError> {
    match v {
        Value::Seq(items) => items
            .iter()
            .map(|item| match item {
                Value::Str(s) => Ok(s.clone()),
                _ => Err(AuthzError::Yaml(
                    "permissions list entries must be strings".into(),
                )),
            })
            .collect(),
        _ => Err(AuthzError::Yaml(
            "permissions list must be a sequence".into(),
        )),
    }
}

/// Parse one `Capability(specifier)` string (spec §7).
fn parse_pattern(spec: &str) -> Result<Pattern, AuthzError> {
    let bad = || AuthzError::BadPattern(spec.to_string());
    let open = spec.find('(').ok_or_else(bad)?;
    if !spec.ends_with(')') {
        return Err(bad());
    }
    let capability = &spec[..open];
    let inner = &spec[open + 1..spec.len() - 1];
    match capability {
        "Read" => Ok(Pattern::Read(PathGlob::parse(inner)?)),
        "Write" => Ok(Pattern::Write(PathGlob::parse(inner)?)),
        "Tool" => Ok(Pattern::Tool(ToolPattern::parse(spec, inner)?)),
        _ => Err(bad()),
    }
}

/// A `roles.<name>.{allow,deny}` term list: a sequence of strings,
/// refused otherwise with a roles-specific message. **Not `str_seq`** — whose
/// text reads "permissions list entries must be strings" and would send an
/// operator debugging a `roles:` typo to the wrong section of the file. It is
/// a separate function rather than a shared one with a passed-in noun: the
/// message is the diagnostic, so it is written out where a reader can see it.
/// `destinations:` allow lists: the same YAML-shape checks as `roles_term_list`;
/// the entry grammar is `destination_entry_is_acceptable`'s, applied by the caller.
fn destination_list(v: &Value) -> Result<Vec<String>, AuthzError> {
    match v {
        Value::Seq(items) => items
            .iter()
            .map(|item| match item {
                Value::Str(s) => Ok(s.clone()),
                _ => Err(AuthzError::Yaml(
                    "destinations allow entries must be strings (quote every entry; #172)".into(),
                )),
            })
            .collect(),
        _ => Err(AuthzError::Yaml(
            "destinations allow list must be a sequence (write `allow: []` for empty)".into(),
        )),
    }
}

fn roles_term_list(v: &Value) -> Result<Vec<ActionPattern>, AuthzError> {
    match v {
        Value::Seq(items) => items
            .iter()
            .map(|item| match item {
                Value::Str(s) => ActionPattern::parse(s),
                _ => Err(AuthzError::Yaml(
                    "roles action entries must be strings (quote every term; #162)".into(),
                )),
            })
            .collect(),
        _ => Err(AuthzError::Yaml(
            "roles action list must be a sequence (write `allow: []` for empty)".into(),
        )),
    }
}

/// `roles.<role>.permissions`: `Tool(...)` entries only.
fn role_permissions(role: &str, pm: &[(String, Value)]) -> Result<ToolPermissions, AuthzError> {
    check_known_keys(
        &format!("authz.roles.{role}.permissions"),
        pm,
        &["allow", "deny"],
    )?;
    let list = |key: &str| -> Result<(Vec<ToolPattern>, Vec<String>), AuthzError> {
        let sources: Vec<String> = match get(pm, key) {
            None => Vec::new(),
            Some(Value::Seq(items)) => items
                .iter()
                .map(|item| match item {
                    Value::Str(s) => Ok(s.clone()),
                    _ => Err(AuthzError::Yaml(format!(
                        "roles.{role}.permissions entries must be strings"
                    ))),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => {
                return Err(AuthzError::Yaml(format!(
                    "roles.{role}.permissions.{key} must be a sequence"
                )))
            }
        };
        let patterns = sources
            .iter()
            .map(|s| match parse_pattern(s)? {
                Pattern::Tool(t) => Ok(t),
                Pattern::Read(_) | Pattern::Write(_) => Err(AuthzError::Yaml(format!(
                    "roles.{role}.permissions: `{s}` is not a Tool(...) grant"
                ))),
            })
            .collect::<Result<_, _>>()?;
        Ok((patterns, sources))
    };
    let (allow, allow_sources) = list("allow")?;
    let (deny, deny_sources) = list("deny")?;
    Ok(ToolPermissions::of(
        allow,
        deny,
        allow_sources,
        deny_sources,
    ))
}

fn subject_list(v: &Value, what: &str) -> Result<Vec<String>, AuthzError> {
    match v {
        Value::Seq(items) => items
            .iter()
            .map(|item| match item {
                Value::Str(s) => Ok(s.clone()),
                _ => Err(AuthzError::Yaml(format!(
                    "subjects: {what} entries must be strings (quote every entry; #608)"
                ))),
            })
            .collect(),
        _ => Err(AuthzError::Yaml(format!(
            "subjects: {what} must be a sequence (write `[]` for empty)"
        ))),
    }
}

fn subject_section<'a>(
    level: &str,
    name: &str,
    body: &'a [(String, Value)],
    key: &str,
    allowed: &[&str],
) -> Result<Option<&'a [(String, Value)]>, AuthzError> {
    match get(body, key) {
        None => Ok(None),
        Some(Value::Map(m)) => {
            check_known_keys(&format!("{level}.{key}"), m, allowed)?;
            Ok(Some(m))
        }
        Some(_) => Err(AuthzError::Yaml(format!(
            "subjects: `{key}` for `{name}` must be a map"
        ))),
    }
}

fn subject_name_fault(fault: crate::bindings::NameFault) -> String {
    use crate::bindings::NameFault;
    let why = match fault {
        NameFault::Empty => "an empty account name restricts nobody; remove it",
        NameFault::Colon => "an account name cannot contain ':'",
        NameFault::Comma => "an account name cannot contain ','",
        NameFault::Control => "an account name cannot contain a control character",
    };
    format!("subjects: {why}")
}

pub fn parse_subject_entry(name: &str, body: &Value) -> Result<SubjectPolicy, AuthzError> {
    parse_subject(name, body)
}

fn parse_subject(name: &str, body: &Value) -> Result<SubjectPolicy, AuthzError> {
    parse_subject_at(&format!("authz.subjects.{name}"), name, body)
}

/// `level` is the dotted label an unknown-key refusal names for this entry.
pub(crate) fn parse_subject_at(
    level: &str,
    name: &str,
    body: &Value,
) -> Result<SubjectPolicy, AuthzError> {
    let Value::Map(body) = body else {
        return Err(AuthzError::Yaml(format!(
            "subjects: entry `{name}` must be a map"
        )));
    };
    check_known_keys(level, body, &["permissions", "actions", "models"])?;
    let permissions = subject_section(level, name, body, "permissions", &["allow", "deny"])?
        .map(|pm| {
            let list = |key: &str| {
                get(pm, key)
                    .map(|v| subject_list(v, "permissions"))
                    .transpose()
                    .map(Option::unwrap_or_default)
            };
            let (allow_sources, deny_sources) = (list("allow")?, list("deny")?);
            let parse_all = |srcs: &[String]| {
                srcs.iter()
                    .map(|s| parse_pattern(s))
                    .collect::<Result<Vec<_>, _>>()
            };
            Ok::<_, AuthzError>(SubjectPermissions {
                allow: parse_all(&allow_sources)?,
                deny: parse_all(&deny_sources)?,
                allow_sources,
                deny_sources,
            })
        })
        .transpose()?;
    let actions = subject_section(level, name, body, "actions", &["allow", "deny"])?
        .map(|am| {
            let list = |key: &str| {
                get(am, key)
                    .map(|v| subject_list(v, "actions"))
                    .transpose()?
                    .unwrap_or_default()
                    .iter()
                    .map(|s| ActionPattern::parse(s))
                    .collect::<Result<Vec<_>, _>>()
            };
            Ok::<_, AuthzError>(SubjectActions {
                allow: list("allow")?,
                deny: list("deny")?,
            })
        })
        .transpose()?;
    let models = subject_section(level, name, body, "models", &["allow"])?
        .map(|mm| {
            get(mm, "allow")
                .map(|v| subject_list(v, "models"))
                .transpose()?
                .unwrap_or_default()
                .iter()
                .map(|s| ModelRef::parse(s))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    Ok(SubjectPolicy {
        permissions,
        actions,
        models,
    })
}

/// Public pure parse (#85, spec §6a.3): already-read authz YAML text →
/// [`AuthzPolicy`], no file I/O and no ownership requirement — the hermetic
/// door for the PDP backend's proofs. Production loading stays [`load_authz`]
/// (root-owned, hardened path); this function never touches the filesystem.
pub fn parse_authz(body: &str) -> Result<AuthzPolicy, AuthzError> {
    parse_policy(body)
}

/// Parse a `schema_version: 1 / permissions: {allow, deny}` document (spec
/// §7) into an [`AuthzPolicy`]. Pure — takes already-read YAML text, no file
/// I/O (that's [`load_authz`]'s job); factored out so the grammar/contract
/// tests can pin parse semantics without touching the filesystem.
fn parse_policy(body: &str) -> Result<AuthzPolicy, AuthzError> {
    let root = crate::load_str(body).map_err(|e| AuthzError::Yaml(e.to_string()))?;
    let map = match root {
        Value::Map(m) => m,
        _ => return Err(AuthzError::Yaml("authz root must be a mapping".into())),
    };
    if get(&map, "bindings").is_some() {
        return Err(AuthzError::BindingsMoved);
    }
    check_known_keys(
        "authz",
        &map,
        &[
            "schema_version",
            "permissions",
            "roles",
            "destinations",
            "subjects",
        ],
    )?;
    let sections = map
        .iter()
        .map(|(k, v)| (k.clone(), crate::value::canonical_json(v)))
        .collect();

    // Missing or non-integer schema_version is represented by the sentinel 0
    // (valid versions start at 1) so both cases refuse via the same variant.
    let schema_version = match get(&map, "schema_version") {
        Some(Value::Int(n)) => *n,
        _ => 0,
    };
    if schema_version != 1 {
        return Err(AuthzError::UnknownSchemaVersion(schema_version));
    }

    let (allow_raw, deny_raw) = match get(&map, "permissions") {
        None => (Vec::new(), Vec::new()),
        Some(Value::Map(pm)) => {
            check_known_keys("authz.permissions", pm, &["allow", "deny"])?;
            let allow = get(pm, "allow")
                .map(str_seq)
                .transpose()?
                .unwrap_or_default();
            let deny = get(pm, "deny")
                .map(str_seq)
                .transpose()?
                .unwrap_or_default();
            (allow, deny)
        }
        Some(_) => return Err(AuthzError::Yaml("permissions section must be a map".into())),
    };

    let allow = allow_raw
        .iter()
        .map(|s| parse_pattern(s))
        .collect::<Result<Vec<_>, _>>()?;
    let deny = deny_raw
        .iter()
        .map(|s| parse_pattern(s))
        .collect::<Result<Vec<_>, _>>()?;

    let action_grants = match get(&map, "roles") {
        None => std::collections::BTreeMap::new(),
        Some(Value::Map(rm)) => {
            let mut out = std::collections::BTreeMap::new();
            for (role, body) in rm {
                // A bare `admin:` parses Null, not an empty map. Refuse rather
                // than silently treating it as "no grants" — fail-closed.
                let rb = match body {
                    Value::Map(m) => m,
                    _ => {
                        return Err(AuthzError::Yaml(
                            "roles entries must be a map of allow/deny".into(),
                        ))
                    }
                };
                check_known_keys(
                    &format!("authz.roles.{role}"),
                    rb,
                    &["allow", "deny", "permissions"],
                )?;
                let allow = get(rb, "allow")
                    .map(roles_term_list)
                    .transpose()?
                    .unwrap_or_default();
                let deny = get(rb, "deny")
                    .map(roles_term_list)
                    .transpose()?
                    .unwrap_or_default();
                // `insert` is last-wins, and that is SAFE only because a
                // duplicate role key never reaches here: `crate::load_str`
                // refuses the document with `DuplicateKey` before this runs.
                // The invariant is cross-module, so it is pinned from this
                // layer by `roles_duplicate_role_key_refused_by_the_loader` --
                // without that test, swapping the loader for a last-wins one
                // would turn a written `deny:` into a silent permit, and
                // nothing here would notice.
                let permissions = match get(rb, "permissions") {
                    None => ToolPermissions::default(),
                    Some(Value::Map(pm)) => role_permissions(role, pm)?,
                    Some(_) => {
                        return Err(AuthzError::Yaml(format!(
                            "roles.{role}.permissions must be a map of allow/deny"
                        )))
                    }
                };
                out.insert(
                    role.clone(),
                    RawActionGrants {
                        allow,
                        deny,
                        permissions,
                    },
                );
            }
            out
        }
        Some(_) => {
            return Err(AuthzError::Yaml(
                "roles section must be a map of role to action grants".into(),
            ))
        }
    };

    let destinations = match get(&map, "destinations") {
        None => std::collections::BTreeMap::new(),
        Some(Value::Map(dm)) => {
            let mut out = std::collections::BTreeMap::new();
            for (role, body) in dm {
                // Any key parses here; which roles may hold an allowlist is
                // maknae-authz-basic's decision (validate_destinations), like `roles:`.
                let Value::Map(rb) = body else {
                    return Err(AuthzError::Yaml(format!(
                        "destinations: role `{role}` must be a map with `allow`"
                    )));
                };
                check_known_keys(&format!("authz.destinations.{role}"), rb, &["allow"])?;
                let allow = get(rb, "allow")
                    .map(destination_list)
                    .transpose()?
                    .unwrap_or_default();
                if let Some(e) = allow.iter().find(|e| !destination_entry_is_acceptable(e)) {
                    return Err(AuthzError::Yaml(format!(
                        "destinations: entry `{e}` for role `{role}` is not `provider:<name>`"
                    )));
                }
                out.insert(role.clone(), RawDestinations { allow });
            }
            out
        }
        Some(_) => {
            return Err(AuthzError::Yaml(
                "destinations section must be a map of role to allowlist".into(),
            ))
        }
    };

    let subjects = match get(&map, "subjects") {
        None => std::collections::BTreeMap::new(),
        Some(Value::Map(sm)) => {
            let mut out = std::collections::BTreeMap::new();
            for (name, body) in sm {
                if let Some(fault) = crate::bindings::name_fault(name) {
                    return Err(AuthzError::Yaml(subject_name_fault(fault)));
                }
                out.insert(name.clone(), parse_subject(name, body)?);
            }
            out
        }
        Some(_) => {
            return Err(AuthzError::Yaml(
                "subjects section must be a map of account name to restrictions".into(),
            ))
        }
    };

    Ok(AuthzPolicy {
        allow,
        deny,
        action_grants,
        destinations,
        subjects,
        allow_sources: allow_raw,
        deny_sources: deny_raw,
        sections,
    })
}

// ============================================================================
// Secure load (spec §4.6/§7)
// ============================================================================

/// Pure owner-check boundary, factored out so it is unit-testable without
/// filesystem access or root privilege (mirrors the mode-mask precedent in
/// `loader.rs::mode_is_secure`).
#[cfg(unix)]
pub(crate) fn root_policy_file_required() -> maknae_io::TargetRequired {
    maknae_io::TargetRequired {
        owner: Some(0),
        // 0o027 = 0o007 (ANY other/world access: read, write, or execute)
        // | 0o022 (group- or other-WRITE). Composed, not either alone.
        //
        // The failure that motivated restoring it (issue #129, review of PR
        // #128): the pre-#128 loader refused on `mode & 0o007 != 0` AND on
        // `mode & 0o022 != 0`, an effective 0o027. The maknae-io migration
        // named only 0o022 here, dropping the world-any half — so a
        // root-owned but world-READABLE `authz.yaml` (0644, 0604) loaded at
        // boot where it had previously been refused, exposing the capability-grant policy
        // to every local account. Group READ stays permitted on purpose:
        // spec §4.6 ships `root:_maknae 0640` and the daemon must read it.
        mode_mask: Some(0o027),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: None,
    }
}

/// Read `authz.yaml` through a pinned [`maknae_io`] anchor with an explicit
/// root-owner requirement and a `mode & 0o027 == 0` target requirement. Root
/// ownership stops a compromised `_maknae` process from replacing its own
/// policy; the mode mask separately rejects world/other-accessible policy
/// (`0o007`) and group- or other-writable policy (`0o022`).
///
/// The world-any half keeps the capability-grant policy unreadable to every local account
/// — a root-owned `0644` is not writable by anyone but root, yet publishes
/// the policy. The group-write half closes a gap the two controls above leave
/// open: `authz.yaml` is `root:_maknae` (spec §4.6), and the daemon runs as
/// `_maknae`, whose primary group is `_maknae` — so `root:_maknae 0660` is
/// root-owned but still writable by the daemon's group. Spec §4.6's shipped
/// mode is `0640`, which deliberately permits group read. `maknae-io` checks
/// ownership, type, mode, and the bytes read against the same opened inode.
///
/// One function with an INLINE `#[cfg(unix)]`/`#[cfg(not(unix))]` split
/// (mirrors `loader.rs::load_config`'s idiom), not two separate `fn` items —
/// a standalone `#[cfg(not(unix))] fn security_load` would still exist as
/// its own mutation target on a unix build even though its body never
/// compiles in, which is not exercisable/killable on a unix CI runner and
/// would report as a permanently-missed mutant for dead code.
fn security_load(path: &Path) -> Result<String, AuthzError> {
    #[cfg(not(unix))]
    {
        // The permission/ownership model this control depends on is
        // unavailable on this target — refuse to load rather than proceed
        // unchecked (fail-closed). Not exercisable on a unix CI runner,
        // hence no mutation/coverage obligation on this arm.
        let _ = path;
        return Err(AuthzError::Io(
            "authz permission enforcement is unavailable on this platform; refusing to load".into(),
        ));
    }
    #[cfg(unix)]
    {
        security_load_required(path, root_policy_file_required())
    }
}

/// [`security_load`]'s unix body with the artifact requirement supplied by the
/// caller instead of fixed at [`root_policy_file_required`]. Crate-private (the
/// `load_required_file` property, issue #138/PR #139: nothing outside this
/// crate can choose a weaker requirement) — the ONLY external door is the
/// non-default `hermetic-test-seam` feature below, which production consumers
/// never enable.
#[cfg(unix)]
pub(crate) fn security_load_required(
    path: &Path,
    target: maknae_io::TargetRequired,
) -> Result<String, AuthzError> {
    let absolute = std::path::absolute(path).map_err(|e| AuthzError::Io(e.to_string()))?;
    let bytes = read_in_root_dir(&absolute, target).map_err(map_authz_io)?;
    decode_policy_utf8(&bytes)
}

/// The refusal for a policy file's directory that fails its owner or mode check.
pub(crate) fn insecure_directory(dir: &str, file: &str) -> String {
    format!(
        "the directory {dir} holding {file} must be owned by root (uid 0) and not group- or other-writable"
    )
}

/// Why [`read_in_root_dir`] refused.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum RootReadError {
    /// The directory failed its owner or mode check.
    Directory(std::path::PathBuf),
    Io(maknae_io::IoError),
}

/// Read a root policy file through an anchor on its directory that requires the
/// file's owner and no group or other write, so only that owner can add, replace
/// or remove the file. `path` is absolute.
#[cfg(unix)]
pub(crate) fn read_in_root_dir(
    path: &Path,
    target: maknae_io::TargetRequired,
) -> Result<maknae_io::Zeroizing<Vec<u8>>, RootReadError> {
    let parent = path
        .parent()
        .ok_or(RootReadError::Io(maknae_io::IoError::RootAnchor))?;
    let name = path.file_name().ok_or_else(|| {
        RootReadError::Io(maknae_io::IoError::AnchorEndsInDotDot {
            path: path.to_path_buf(),
        })
    })?;
    let dir = maknae_io::AnchorRequired {
        owner: target.owner,
        mode_mask: Some(0o022),
    };
    let anchor = maknae_io::open_anchor_resolved(parent, dir, maknae_io::StrategyPref::Auto)
        .map_err(|e| match e {
            maknae_io::IoError::InsecurePermissions { .. }
            | maknae_io::IoError::NotOwned { .. } => RootReadError::Directory(parent.to_path_buf()),
            other => RootReadError::Io(other),
        })?;
    Ok(anchor
        .read(Path::new(name), None, target)
        .map_err(RootReadError::Io)?
        .value)
}

/// Hermetic-test seam (#85 spec §6a.4): [`load_authz`] with a caller-supplied
/// artifact requirement, so a PDP-backend test can drive the IDENTICAL
/// load→parse path against a fixture its own euid genuinely owns. Exists only
/// under the non-default `hermetic-test-seam` feature; `load_authz` itself
/// still hardcodes the root-owned requirement and a CI check pins the daemon's
/// normal-dependency feature resolution to exclude this.
#[cfg(all(unix, feature = "hermetic-test-seam"))]
pub fn load_authz_with_requirement(
    path: &Path,
    target: maknae_io::TargetRequired,
) -> Result<AuthzPolicy, AuthzError> {
    let body = security_load_required(path, target)?;
    parse_policy(&body)
}

/// Decode the bytes `maknae-io` returned for `authz.yaml` as UTF-8.
///
/// Split out of [`security_load`] as its own item because it is the only part
/// of that function reachable without a genuinely root-owned fixture: the
/// target requirement is `owner: Some(0)`, which an unprivileged test process
/// cannot satisfy and must not be given a seam to fake (the injected-owner
/// stand-in this module used before the `maknae-io` adoption is exactly what
/// that adoption removed). As a free function it is the REAL decoder under
/// test — both arms exercised directly — rather than a stubbed stand-in.
#[cfg(unix)]
fn decode_policy_utf8(bytes: &[u8]) -> Result<String, AuthzError> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| AuthzError::Io(format!("invalid UTF-8: {e}")))
}

#[cfg(unix)]
fn map_authz_io(e: RootReadError) -> AuthzError {
    match e {
        RootReadError::Directory(d) => AuthzError::InsecureDirectory(d.display().to_string()),
        RootReadError::Io(maknae_io::IoError::Symlink { .. }) => AuthzError::Symlink,
        RootReadError::Io(maknae_io::IoError::InsecurePermissions { .. }) => {
            AuthzError::InsecurePermissions
        }
        RootReadError::Io(maknae_io::IoError::NotOwned { .. }) => AuthzError::NotRootOwned,
        RootReadError::Io(other) => AuthzError::Io(other.to_string()),
    }
}

/// Load and validate `/etc/maknae/authz.yaml` (spec §5.4/§7): secure read +
/// root-ownership assertion, then fail-closed grammar validation. `~` in any
/// pattern stays symbolic until evaluation binds it at match time to the home the request
/// carries.
pub fn load_authz(path: &Path) -> Result<AuthzPolicy, AuthzError> {
    let body = security_load(path)?;
    parse_policy(&body)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    #[test]
    fn tool_permissions_expose_their_allow_and_deny_patterns() {
        let tool = |spec: &str| match parse_pattern(spec).unwrap() {
            Pattern::Tool(t) => t,
            other => panic!("{other:?}"),
        };
        let perms = ToolPermissions::of(
            vec![tool("Tool(a-tool echo hi *)")],
            vec![tool("Tool(b-tool echo bye *)")],
            vec!["Tool(a-tool echo hi *)".to_string()],
            vec!["Tool(b-tool echo bye *)".to_string()],
        );
        assert_eq!(
            perms.allow(),
            [Pattern::Tool(tool("Tool(a-tool echo hi *)"))]
        );
        assert_eq!(
            perms.deny(),
            [Pattern::Tool(tool("Tool(b-tool echo bye *)"))]
        );
    }

    const DEST_BASE: &str = "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n";
    fn parse_dest(body: &str) -> Result<AuthzPolicy, AuthzError> {
        parse_authz(body)
    }

    #[test]
    fn destinations_absent_means_empty_for_every_role() {
        assert!(parse_dest(DEST_BASE).unwrap().destinations.is_empty());
    }

    #[test]
    fn destinations_parse_per_role_allow_lists() {
        let p = parse_dest(&format!(
            "{DEST_BASE}destinations:\n  user:\n    allow: [\"provider:openai\"]\n  admin:\n    allow: []\n"
        ))
        .unwrap();
        assert_eq!(
            p.destinations["user"].allow,
            vec!["provider:openai".to_string()]
        );
        assert!(p.destinations["admin"].allow.is_empty());
    }

    #[test]
    fn destinations_refuse_a_deny_key_an_unknown_key_a_non_map_and_a_non_map_section() {
        // The last two reach destination_list's two error arms (T1: both regions, both mutants).
        for tail in [
            "destinations:\n  user:\n    deny: [\"provider:x\"]\n",
            "destinations:\n  user:\n    allow: []\n    extra: 1\n",
            "destinations:\n  user: [\"provider:x\"]\n",
            "destinations: 3\n",
            "destinations:\n  user:\n    allow: 3\n",
            "destinations:\n  user:\n    allow: [3]\n",
        ] {
            assert!(parse_dest(&format!("{DEST_BASE}{tail}")).is_err(), "{tail}");
        }
    }

    #[test]
    fn destination_entries_must_be_provider_colon_name_and_the_error_names_the_entry() {
        for bad in [
            "openai",
            "provider:",
            "provider:open ai",
            "https://api.openai.com/v1",
            "provider:a/b",
            "PROVIDER:x",
        ] {
            let err = parse_dest(&format!(
                "{DEST_BASE}destinations:\n  user:\n    allow: [\"{bad}\"]\n"
            ))
            .unwrap_err();
            assert!(err.to_string().contains(bad), "{bad}: {err}");
        }
        assert!(destination_entry_is_acceptable("provider:open-ai_2.0"));
        assert!(!destination_entry_is_acceptable("provider:"));
        // The registration bound applies: an entry no provider can carry never loads.
        let at = format!("provider:{}", "n".repeat(crate::MAX_PROVIDER_NAME_BYTES));
        let over = format!(
            "provider:{}",
            "n".repeat(crate::MAX_PROVIDER_NAME_BYTES + 1)
        );
        assert!(destination_entry_is_acceptable(&at));
        assert!(!destination_entry_is_acceptable(&over));
        assert!(parse_dest(&format!(
            "{DEST_BASE}destinations:\n  user:\n    allow: [\"{over}\"]\n"
        ))
        .is_err());
    }

    #[test]
    fn destinations_parse_any_role_key_because_role_semantics_are_not_this_crates() {
        // Role-name semantics belong to maknae-authz-basic (grammar, not decision):
        // `guest`/`adversary`/unknown keys refuse at boot in `validate_destinations`, not here.
        let p = parse_dest(&format!(
            "{DEST_BASE}destinations:\n  guest:\n    allow: [\"provider:x\"]\n"
        ))
        .unwrap();
        assert_eq!(
            p.destinations["guest"].allow,
            vec!["provider:x".to_string()]
        );
    }

    // ---- the exact spec §7 shipped default ----

    // Exercise the actual packaged policy: a hand-copied fixture can stay green
    // when the file operators install loses a deny (#158).
    const SHIPPED_DEFAULT: &str = include_str!("../../../packaging/common/authz.yaml");

    const SSH_DENYING: &str = "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny:\n    - \"Read(~/.ssh/**)\"\n";

    fn home() -> std::path::PathBuf {
        std::path::PathBuf::from("/home/operator")
    }

    // ---- grammar / contract-as-tests (pure, via parse_policy) ----

    const FORMER_SHIPPED_DENIES: [&str; 9] = [
        "~/.ssh/**",
        "~/.gnupg/**",
        "~/.aws/**",
        "~/.vault-token",
        "~/.netrc",
        "~/.git-credentials",
        "~/.kube/**",
        "~/.docker/config.json",
        "~/.maknae/**",
    ];

    #[test]
    fn shipped_default_validates_clean() {
        let policy = parse_policy(SHIPPED_DEFAULT).unwrap();
        assert_eq!(policy.allow.len(), 2);
        assert!(policy.deny.is_empty());
        assert!(matches!(policy.allow[0], Pattern::Read(_)));
        assert!(matches!(policy.allow[1], Pattern::Write(_)));
    }

    #[test]
    fn the_former_shipped_denies_are_sensitive_entries() {
        let sensitive =
            crate::SensitiveList::parse(include_str!("../../../packaging/common/sensitive.yaml"))
                .unwrap();
        let entries: Vec<&str> = sensitive.entries().collect();
        for e in FORMER_SHIPPED_DENIES {
            assert!(entries.contains(&e), "{e} is missing from sensitive.yaml");
        }
    }

    #[test]
    fn shipped_write_authority_is_limited_to_projects() {
        let policy = parse_policy(SHIPPED_DEFAULT).unwrap();
        assert_eq!(
            policy
                .evaluate3(
                    &Request::Write(&home().join("projects/code.rs")),
                    Some(&home()),
                    Fold::None
                )
                .unwrap(),
            Match3::AllowMatch {
                source: "Write(~/projects/**)".into()
            }
        );
        for relative in [
            "notes",
            "projects-other/code.rs",
            ".ssh/key",
            ".bashrc",
            ".maknae/config.yaml",
        ] {
            assert!(
                !matches!(
                    policy
                        .evaluate3(
                            &Request::Write(&home().join(relative)),
                            Some(&home()),
                            Fold::None
                        )
                        .unwrap(),
                    Match3::AllowMatch { .. }
                ),
                "{relative}"
            );
        }
        assert_eq!(
            policy
                .evaluate_write_subtree(&home().join("projects/repo"), Some(&home()), Fold::None)
                .unwrap(),
            Match3::AllowMatch {
                source: "Write(~/projects/**)".into()
            }
        );
    }

    #[test]
    fn unknown_schema_version_refused() {
        let yaml = "schema_version: 2\npermissions:\n  allow: []\n";
        assert!(matches!(
            parse_policy(yaml),
            Err(AuthzError::UnknownSchemaVersion(2))
        ));
    }

    #[test]
    fn schema_version_missing_is_unknown_schema_version() {
        let yaml = "permissions:\n  allow: []\n";
        assert!(matches!(
            parse_policy(yaml),
            Err(AuthzError::UnknownSchemaVersion(0))
        ));
    }

    #[test]
    fn schema_version_non_integer_is_unknown_schema_version() {
        let yaml = "schema_version: \"1\"\npermissions:\n  allow: []\n";
        assert!(matches!(
            parse_policy(yaml),
            Err(AuthzError::UnknownSchemaVersion(0))
        ));
    }

    #[test]
    fn unknown_key_refused_naming_key() {
        let yaml = "schema_version: 1\npermissions:\n  allow: []\n  denny: []\n";
        match parse_policy(yaml) {
            Err(AuthzError::Config(ConfigError::UnknownKey { key, .. })) => {
                assert_eq!(key, "denny")
            }
            other => panic!("expected UnknownKey(\"denny\"), got {other:?}"),
        }
    }

    #[test]
    fn unknown_top_level_key_refused() {
        let yaml = "schema_version: 1\nextra_top_key: 1\n";
        match parse_policy(yaml) {
            Err(AuthzError::Config(ConfigError::UnknownKey { key, .. })) => {
                assert_eq!(key, "extra_top_key")
            }
            other => panic!("expected UnknownKey(\"extra_top_key\"), got {other:?}"),
        }
    }

    #[test]
    fn unknown_capability_refused() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - \"WebSearch(x)\"\n";
        assert!(matches!(
            parse_policy(yaml),
            Err(AuthzError::BadPattern(p)) if p == "WebSearch(x)"
        ));
    }

    #[test]
    fn write_policy_is_a_distinct_filesystem_capability() {
        let policy =
            parse_policy("schema_version: 1\npermissions:\n  allow: [\"Write(~/projects/**)\"]\n")
                .expect("Write must be expressible without role action grants");
        assert_eq!(
            policy
                .evaluate3(
                    &Request::Read(&home().join("projects/sentinel")),
                    Some(&home()),
                    Fold::None
                )
                .unwrap(),
            Match3::NoMatch,
            "write authority must never imply read authority",
        );
    }

    #[test]
    fn recursive_write_requires_whole_subtree_authority() {
        for (allow, root, expected) in [
            (
                "Write(/h/u/projects/**)",
                "/h/u/projects/p",
                Match3::AllowMatch {
                    source: "Write(/h/u/projects/**)".into(),
                },
            ),
            (
                "Write(/h/u/projects/**)",
                "/h/u/projects",
                Match3::AllowMatch {
                    source: "Write(/h/u/projects/**)".into(),
                },
            ),
            ("Write(/h/u/projects/p)", "/h/u/projects/p", Match3::NoMatch),
            (
                "Write(/h/u/projects/p/*)",
                "/h/u/projects/p",
                Match3::NoMatch,
            ),
            (
                "Write(/h/u/projects/*/**)",
                "/h/u/projects/p",
                Match3::NoMatch,
            ),
            ("Write(/h/**/p/**)", "/h/u/projects/p", Match3::NoMatch),
            (
                "Write(/**)",
                "/",
                Match3::AllowMatch {
                    source: "Write(/**)".into(),
                },
            ),
            ("Read(/h/u/projects/**)", "/h/u/projects/p", Match3::NoMatch),
            (
                "Write(/h/u/projects/**)",
                "/h/u/projects-other",
                Match3::NoMatch,
            ),
            (
                "Write(/h/u/projects/p/**)",
                "/h/u/projects",
                Match3::NoMatch,
            ),
        ] {
            let yaml = format!("schema_version: 1\npermissions:\n  allow: [\"{allow}\"]\n");
            let policy = parse_policy(&yaml).unwrap();
            assert_eq!(
                policy
                    .evaluate_write_subtree(Path::new(root), None, Fold::None)
                    .unwrap(),
                expected,
                "{allow} on {root}"
            );
        }
    }

    #[test]
    fn recursive_write_denies_possible_descendants_with_original_provenance() {
        for (deny, intersects) in [
            ("Write(/h/u/projects/p/secret/**)", true),
            ("Write(/h/u/projects/p/secret)", true),
            ("Write(/h/u/projects/p)", true),
            ("Write(/h/u/projects/**)", true),
            ("Write(/h/u/**/.aws/**)", true),
            ("Write(/**/secret)", true),
            ("Write(/h/u/proj*/p/secret)", true),
            ("Write(/h/u/proj*/secret)", false),
            ("Write(/h/u/.ssh/**)", false),
            ("Write(/h/u/projects/private/**)", false),
            ("Write(/h/u/projects/p-other/**)", false),
            ("Read(/h/u/projects/p/secret/**)", false),
        ] {
            let yaml = format!("schema_version: 1\npermissions:\n  allow: [\"Write(/h/u/projects/**)\"]\n  deny: [\"{deny}\"]\n");
            let policy = parse_policy(&yaml).unwrap();
            let expected = if intersects {
                Match3::DenyMatch {
                    source: deny.into(),
                }
            } else {
                Match3::AllowMatch {
                    source: "Write(/h/u/projects/**)".into(),
                }
            };
            assert_eq!(
                policy
                    .evaluate_write_subtree(Path::new("/h/u/projects/p"), None, Fold::None)
                    .unwrap(),
                expected,
                "{deny}"
            );
        }
    }

    #[test]
    fn recursive_write_rejects_malformed_roots_and_absent_grants() {
        let policy =
            parse_policy("schema_version: 1\npermissions:\n  allow: [\"Write(/**)\"]\n").unwrap();
        for root in [
            "",
            "h/u",
            "/h//u",
            "/h/./u",
            "/h/../u",
            "/h/u/",
            "/h/u\0bad",
        ] {
            assert_eq!(
                policy
                    .evaluate_write_subtree(Path::new(root), None, Fold::None)
                    .unwrap(),
                Match3::NoMatch,
                "{root:?}"
            );
        }
        let empty = parse_policy("schema_version: 1\npermissions: {}\n").unwrap();
        assert_eq!(
            empty
                .evaluate_write_subtree(Path::new("/h/u"), None, Fold::None)
                .unwrap(),
            Match3::NoMatch
        );
        let deny_only =
            parse_policy("schema_version: 1\npermissions:\n  deny: [\"Write(/h/u/secret/**)\"]\n")
                .unwrap();
        assert_eq!(
            deny_only
                .evaluate_write_subtree(Path::new("/h/u"), None, Fold::None)
                .unwrap(),
            Match3::DenyMatch {
                source: "Write(/h/u/secret/**)".into()
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn recursive_write_never_normalizes_invalid_utf8_into_a_grant() {
        use std::os::unix::ffi::OsStrExt;
        let policy =
            parse_policy("schema_version: 1\npermissions:\n  allow: [\"Write(/**)\"]\n").unwrap();
        assert_eq!(
            policy
                .evaluate_write_subtree(
                    Path::new(std::ffi::OsStr::from_bytes(b"/h/\xff")),
                    None,
                    Fold::None
                )
                .unwrap(),
            Match3::NoMatch
        );
    }

    #[test]
    fn recursive_write_retains_denial_without_source_metadata() {
        let mut policy = parse_policy("schema_version: 1\npermissions:\n  allow: [\"Write(/**)\"]\n  deny: [\"Write(/h/u/secret/**)\"]\n").unwrap();
        policy.deny_sources.clear();
        assert_eq!(
            policy
                .evaluate_write_subtree(Path::new("/h/u"), None, Fold::None)
                .unwrap(),
            Match3::DenyMatch {
                source: "<unknown deny entry>".into()
            }
        );
    }

    #[test]
    fn a_star_deny_does_not_refuse_an_unrelated_recursive_delete() {
        let policy = parse_policy(
            "schema_version: 1\npermissions:\n  allow: [\"Write(~/**)\"]\n  deny: [\"Write(~/.*_history)\"]\n",
        )
        .unwrap();
        assert_eq!(
            policy
                .evaluate_write_subtree(&home().join("projects/build"), Some(&home()), Fold::None)
                .unwrap(),
            Match3::AllowMatch {
                source: "Write(~/**)".into()
            }
        );
        assert_eq!(
            policy
                .evaluate_write_subtree(&home(), Some(&home()), Fold::None)
                .unwrap(),
            Match3::DenyMatch {
                source: "Write(~/.*_history)".into()
            }
        );
    }

    #[test]
    fn a_subtree_deny_reaches_through_one_star_component_only() {
        for (deny, root, intersects) in [
            ("Write(/h/a/*/c)", "/h/a/b", true),
            ("Write(/h/a/*/c)", "/h/x/b", false),
            ("Write(/h/a/*/c)", "/h/a/b/c/d", false),
            ("Write(/h/a/*/c/**)", "/h/a/b/c/d", true),
            ("Write(/h/.ssh)", "/h/.ssh/x", false),
            ("Write(/h/.ssh/**)", "/h/.ssh/x", true),
            ("Write(/h/**/c)", "/h/x/y", true),
            ("Write(/h/a)", "/h", true),
        ] {
            let yaml = format!(
                "schema_version: 1\npermissions:\n  allow: [\"Write(/**)\"]\n  deny: [\"{deny}\"]\n"
            );
            let got = parse_policy(&yaml)
                .unwrap()
                .evaluate_write_subtree(Path::new(root), None, Fold::None)
                .unwrap();
            assert_eq!(
                matches!(got, Match3::DenyMatch { .. }),
                intersects,
                "{deny} on {root}"
            );
        }
    }

    #[test]
    fn write_matching_is_independent_and_preserves_deny_provenance() {
        let policy = parse_policy(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/read-only/**)\", \"Write(~/projects/**)\"]\n  deny: [\"Write(~/projects/private/**)\", \"Read(~/projects/opaque/**)\"]\n"
        ).unwrap();
        for (path, expected) in [
            ("read-only/notes", Match3::NoMatch),
            (
                "projects/source.rs",
                Match3::AllowMatch {
                    source: "Write(~/projects/**)".into(),
                },
            ),
            (
                "projects/opaque/output",
                Match3::AllowMatch {
                    source: "Write(~/projects/**)".into(),
                },
            ),
            (
                "projects/private/key",
                Match3::DenyMatch {
                    source: "Write(~/projects/private/**)".into(),
                },
            ),
            ("elsewhere/file", Match3::NoMatch),
        ] {
            let path = home().join(path);
            let request = Request::Write(&path);
            assert_eq!(
                policy
                    .evaluate3(&request, Some(&home()), Fold::None)
                    .unwrap(),
                expected,
                "{}",
                path.display()
            );
        }
        let read_policy = parse_policy(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/projects/**)\"]\n  deny: [\"Write(~/projects/**)\"]\n"
        ).unwrap();
        assert_eq!(
            read_policy
                .evaluate3(
                    &Request::Read(&home().join("projects/source.rs")),
                    Some(&home()),
                    Fold::None
                )
                .unwrap(),
            Match3::AllowMatch {
                source: "Read(~/projects/**)".into()
            }
        );
    }

    #[test]
    fn tilde_other_user_is_bad_pattern() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~alice/x)\"\n";
        assert!(matches!(parse_policy(yaml), Err(AuthzError::BadPattern(_))));
    }

    #[test]
    fn read_relative_pattern_without_tilde_or_slash_is_bad_pattern() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - \"Read(relative/x)\"\n";
        assert!(matches!(parse_policy(yaml), Err(AuthzError::BadPattern(_))));
    }

    #[test]
    fn read_absolute_pattern_parses() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/etc/passwd)\"\n";
        let policy = parse_policy(yaml).unwrap();
        // The parsed pattern must retain the requested capability.
        let Pattern::Read(glob) = &policy.allow[0] else {
            panic!("Read policy must retain its capability");
        };
        assert!(glob
            .matches(Path::new("/etc/passwd"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn pattern_missing_open_paren_is_bad_pattern() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - \"ReadNoParens\"\n";
        assert!(matches!(parse_policy(yaml), Err(AuthzError::BadPattern(_))));
    }

    #[test]
    fn pattern_missing_close_paren_is_bad_pattern() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/x\"\n";
        assert!(matches!(parse_policy(yaml), Err(AuthzError::BadPattern(_))));
    }

    /// `Bash` was RETIRED by #67 in favour of the `terminal.*` action class. A
    /// policy still carrying it is a fail-closed BOOT REFUSAL, not a silently
    /// ignored line — nothing shipped uses it, so the break costs nothing now
    /// and prevents a second execution-authority vocabulary later.
    #[test]
    fn the_retired_bash_capability_is_refused_at_parse() {
        for spec in ["Bash(ls)", "Bash(git status:*)", "Bash()"] {
            let yaml = format!("schema_version: 1\npermissions:\n  allow:\n    - \"{spec}\"\n");
            assert!(
                matches!(parse_policy(&yaml), Err(AuthzError::BadPattern(_))),
                "{spec} must be refused as an unknown capability"
            );
        }
    }

    #[test]
    fn permissions_not_a_map_is_yaml_error() {
        let yaml = "schema_version: 1\npermissions: 5\n";
        assert!(matches!(parse_policy(yaml), Err(AuthzError::Yaml(_))));
    }

    #[test]
    fn allow_not_a_sequence_is_yaml_error() {
        let yaml = "schema_version: 1\npermissions:\n  allow: 5\n";
        assert!(matches!(parse_policy(yaml), Err(AuthzError::Yaml(_))));
    }

    #[test]
    fn allow_entry_not_a_string_is_yaml_error() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - 5\n";
        assert!(matches!(parse_policy(yaml), Err(AuthzError::Yaml(_))));
    }

    #[test]
    fn root_not_a_map_is_yaml_error() {
        assert!(matches!(
            parse_policy("- 1\n- 2\n"),
            Err(AuthzError::Yaml(_))
        ));
    }

    #[test]
    fn malformed_yaml_is_yaml_error() {
        assert!(matches!(
            parse_policy("schema_version: [1\n"),
            Err(AuthzError::Yaml(_))
        ));
    }

    #[test]
    fn permissions_absent_is_empty_policy() {
        let policy = parse_policy("schema_version: 1\n").unwrap();
        assert!(policy.allow.is_empty());
        assert!(policy.deny.is_empty());
    }

    // ---- glob matching semantics (spec §7) ----

    fn read_glob(pattern: &str) -> PathGlob {
        let Pattern::Read(g) = parse_pattern(&format!("Read({pattern})")).unwrap() else {
            panic!("Read pattern must parse as Read");
        };
        g
    }

    #[test]
    fn double_star_matches_dotfiles() {
        let glob = read_glob("~/**");
        assert!(glob
            .matches(Path::new("/home/operator/.ssh/id_ed25519"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn literal_component_is_exact_not_prefix() {
        // A no-`*` component pattern must require EXACT component equality,
        // not merely a start-anchor with no end check — `component_matches`
        // splits on `*`, so a starless pattern is a single fragment where
        // `i == 0` and `i == last` coincide; the start/end anchor branches
        // must both apply to that one fragment (over-ALLOW otherwise).
        let glob = read_glob("/etc/passwd");
        assert!(glob
            .matches(Path::new("/etc/passwd"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(Path::new("/etc/passwdX"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(Path::new("/etc/passwd-backup"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn double_star_home_does_not_leak_prefix_sharing_user() {
        // `~` is /home/operator (see `home()`); a DIFFERENT user
        // whose name merely shares the "operator" prefix — /home/operatorbot
        // — must NOT match `Read(~/**)`. Each path component ("operator" vs
        // "operatorbot") must be compared for exact equality, not prefix.
        let glob = read_glob("~/**");
        assert!(glob
            .matches(Path::new("/home/operator/.ssh/id_ed25519"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(
                Path::new("/home/operatorbot/.ssh/id_ed25519"),
                Some(&home())
            )
            .unwrap());
    }

    #[test]
    fn double_star_matches_multiple_components_deep() {
        let glob = read_glob("~/**");
        assert!(glob
            .matches(
                Path::new("/home/operator/.ssh/nested/deep/file"),
                Some(&home())
            )
            .unwrap());
    }

    #[test]
    fn x_slash_doublestar_matches_x_itself() {
        let glob = read_glob("~/.ssh/**");
        assert!(glob
            .matches(Path::new("/home/operator/.ssh"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn matching_is_byte_case_sensitive() {
        let glob = read_glob("~/.ssh/**");
        assert!(!glob
            .matches(Path::new("/home/operator/.SSH"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(Path::new("/home/operator/.SSH/id_rsa"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn literal_star_matches_within_component_only() {
        let glob = read_glob("~/*.txt");
        assert!(glob
            .matches(Path::new("/home/operator/foo.txt"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(Path::new("/home/operator/sub/foo.txt"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn read_pattern_does_not_match_unrelated_path() {
        let glob = read_glob("~/.ssh/**");
        assert!(!glob
            .matches(
                Path::new("/home/operator/.gnupg/pubring.kbx"),
                Some(&home())
            )
            .unwrap());
    }

    #[test]
    fn non_utf8_candidate_path_never_matches() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let glob = read_glob("~/**");
        let bad = OsStr::from_bytes(&[0x66, 0xff, 0x6f]);
        assert!(!glob.matches(Path::new(bad), Some(&home())).unwrap());
    }

    #[test]
    fn a_non_utf8_home_is_unbound() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad_home = OsStr::from_bytes(&[0x2f, 0xff, 0x2f]);
        assert_eq!(
            read_glob("~/x").matches(Path::new("/x"), Some(Path::new(bad_home))),
            Err(HomeUnbound)
        );
    }

    // ---- evaluate3: deny-wins, default-deny (spec §7) ----

    #[test]
    fn deny_beats_allow_and_default_deny() {
        let yaml = "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny:\n    - \"Read(~/.ssh/**)\"\n";
        let policy = parse_policy(yaml).unwrap();

        // deny beats allow: inside ~ AND inside the denied ~/.ssh subtree.
        let denied = Request::Read(Path::new("/home/operator/.ssh/id_rsa"));
        assert_eq!(
            policy.evaluate3(&denied, Some(&home()), Fold::None),
            Ok(Match3::DenyMatch {
                source: "Read(~/.ssh/**)".into()
            })
        );

        // allowed: inside ~ but outside the deny list.
        let allowed = Request::Read(Path::new("/home/operator/docs/notes.txt"));
        assert_eq!(
            policy.evaluate3(&allowed, Some(&home()), Fold::None),
            Ok(Match3::AllowMatch {
                source: "Read(~/**)".into()
            })
        );

        // default-deny: matches neither list (outside the allow's ~ scope).
        let unmatched = Request::Read(Path::new("/etc/passwd"));
        assert_eq!(
            policy.evaluate3(&unmatched, Some(&home()), Fold::None),
            Ok(Match3::NoMatch)
        );
    }

    #[test]
    fn empty_policy_permits_nothing() {
        let policy = AuthzPolicy::default();
        let req = Request::Read(Path::new("/home/operator/anything"));
        assert_eq!(
            policy.evaluate3(&req, Some(&home()), Fold::None),
            Ok(Match3::NoMatch)
        );
    }

    // ---- AuthzError Display ----

    #[test]
    fn display_covers_every_variant() {
        let cases = vec![
            AuthzError::UnknownSchemaVersion(2),
            AuthzError::Config(ConfigError::UnknownKey {
                section: "authz.permissions".into(),
                key: "denny".into(),
            }),
            AuthzError::BadPattern("WebSearch(x)".into()),
            AuthzError::InsecurePermissions,
            AuthzError::Symlink,
            AuthzError::NotRootOwned,
            AuthzError::InsecureDirectory("/etc/maknae".into()),
            AuthzError::Io("boom".into()),
            AuthzError::Yaml("bad shape".into()),
        ];
        for e in &cases {
            let s = format!("{e}");
            assert!(!s.is_empty(), "empty Display for {e:?}");
            let _: &dyn std::error::Error = e;
        }
    }

    // ---- owner-check pure helper (no filesystem / root needed) ----

    #[test]
    fn root_policy_file_required_is_root_owned_and_masks_0o027() {
        assert_eq!(
            root_policy_file_required(),
            maknae_io::TargetRequired {
                owner: Some(0),
                mode_mask: Some(0o027),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: None
            }
        );
    }

    #[test]
    fn authz_mask_admits_shipped_0640_and_refuses_world_readable_modes() {
        // Shipped-mode compatibility (spec §4.6): `root:_maknae 0640` — group
        // READ is required so the daemon (`_maknae`) can read its own policy —
        // must still satisfy the mask, while every world-accessible and
        // group/other-writable mode must violate it. Pinned against the mask
        // itself because a root-owned fixture cannot be created unprivileged.
        let mask = root_policy_file_required().mode_mask.unwrap();
        assert_eq!(0o640 & mask, 0, "shipped 0640 must remain loadable");
        assert_eq!(0o600 & mask, 0, "0600 must remain loadable");
        for refused in [0o644, 0o604, 0o641, 0o660, 0o620, 0o666] {
            assert_ne!(refused & mask, 0, "mode {refused:o} must be refused");
        }
    }

    // ---- secure load (cfg(unix)): symlink / mode / owner / io ----

    fn tmp(name: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("maknae_authz_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir.join(name)
    }

    fn mine() -> maknae_io::TargetRequired {
        use std::os::unix::fs::MetadataExt;
        let dir = tmp("x").parent().unwrap().to_path_buf();
        let uid = std::fs::metadata(dir).unwrap().uid();
        maknae_io::TargetRequired {
            owner: Some(uid),
            ..root_policy_file_required()
        }
    }

    fn write_mode(path: &Path, body: &str, mode: u32) {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn symlink_authz_refused() {
        let target = tmp("sl_target");
        let link = tmp("sl_link");
        write_mode(&target, SHIPPED_DEFAULT, 0o640);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let got = security_load_required(&link, mine());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
        assert!(matches!(got, Err(AuthzError::Symlink)));
    }

    #[test]
    fn world_accessible_authz_refused() {
        let p = tmp("world");
        write_mode(&p, SHIPPED_DEFAULT, 0o666);
        let got = security_load_required(&p, mine());
        let _ = std::fs::remove_file(&p);
        assert!(matches!(got, Err(AuthzError::InsecurePermissions)));
    }

    #[test]
    fn non_root_owned_authz_refused() {
        let p = tmp("nonroot");
        write_mode(&p, SHIPPED_DEFAULT, 0o640);
        crate::tests::test_owner::hand_to_nobody_when_root(&[&p]);
        let got = load_authz(&p);
        let _ = std::fs::remove_file(&p);
        if mine().owner == Some(0) {
            assert_eq!(got, Err(AuthzError::NotRootOwned));
        } else {
            let dir = p.parent().unwrap().display().to_string();
            assert_eq!(got, Err(AuthzError::InsecureDirectory(dir)));
        }
    }

    fn in_dir(tag: &str, dir_mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("maknae_authz_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap();
        write_mode(&d.join("authz.yaml"), SHIPPED_DEFAULT, 0o640);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(dir_mode)).unwrap();
        d
    }

    #[test]
    fn a_writable_directory_is_refused_naming_the_directory() {
        for mode in [0o770, 0o757] {
            let d = in_dir(&format!("dir_{mode:o}"), mode);
            let got = security_load_required(&d.join("authz.yaml"), mine());
            let _ = std::fs::remove_dir_all(&d);
            let want = d.display().to_string();
            assert_eq!(
                got,
                Err(AuthzError::InsecureDirectory(want.clone())),
                "{mode:o}"
            );
            assert_eq!(
                got.unwrap_err().to_string(),
                format!("the directory {want} holding authz.yaml must be owned by root (uid 0) and not group- or other-writable")
            );
        }
    }

    #[test]
    fn a_directory_owned_by_another_uid_is_refused_naming_the_directory() {
        let d = in_dir("dir_owner", 0o750);
        let other = maknae_io::TargetRequired {
            owner: mine().owner.map(|u| u.wrapping_add(1)),
            ..mine()
        };
        let got = security_load_required(&d.join("authz.yaml"), other);
        let ok = security_load_required(&d.join("authz.yaml"), mine());
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(
            got,
            Err(AuthzError::InsecureDirectory(d.display().to_string()))
        );
        assert_eq!(ok.as_deref(), Ok(SHIPPED_DEFAULT));
    }

    #[test]
    fn policy_bytes_decode_as_utf8() {
        // The success arm of the real decoder — unreachable through
        // `security_load` without a root-owned fixture, so exercised here
        // directly rather than through a stand-in.
        assert_eq!(
            decode_policy_utf8(SHIPPED_DEFAULT.as_bytes()).unwrap(),
            SHIPPED_DEFAULT
        );
    }

    #[test]
    fn non_utf8_policy_bytes_are_io_error() {
        // A lone 0xFF is not valid UTF-8 in any position — a binary or
        // mis-encoded authz.yaml must be refused, not lossily decoded.
        assert!(matches!(
            decode_policy_utf8(&[0x73, 0xff, 0x3a]),
            Err(AuthzError::Io(_))
        ));
    }

    #[test]
    fn missing_authz_file_is_io() {
        let got = security_load_required(&tmp("nope_never_created"), mine());
        assert!(matches!(got, Err(AuthzError::Io(_))), "{got:?}");
    }

    #[test]
    fn shipped_0640_mode_passes_the_mask() {
        let p = tmp("shipped_0640");
        write_mode(&p, SHIPPED_DEFAULT, 0o640);
        let got = security_load_required(&p, mine());
        let _ = std::fs::remove_file(&p);
        assert_eq!(got.as_deref(), Ok(SHIPPED_DEFAULT));
    }

    #[test]
    fn group_writable_root_owned_authz_refused() {
        let p = tmp("group_writable");
        write_mode(&p, SHIPPED_DEFAULT, 0o660);
        let got = security_load_required(&p, mine());
        let _ = std::fs::remove_file(&p);
        assert!(matches!(got, Err(AuthzError::InsecurePermissions)));
    }

    #[test]
    fn world_readable_non_writable_authz_refused() {
        // Issue #129: 0644 is not group/other-writable, so a 0o022-only mask admits it.
        let p = tmp("world_readable");
        write_mode(&p, SHIPPED_DEFAULT, 0o644);
        let got = security_load_required(&p, mine());
        let _ = std::fs::remove_file(&p);
        assert!(
            matches!(got, Err(AuthzError::InsecurePermissions)),
            "0644 authz.yaml must be refused for insecure permissions, got {got:?}"
        );
    }

    // ---- glob matching: remaining state-machine edges ----

    #[test]
    fn double_star_mid_pattern_requires_a_trailing_component() {
        // `**` between two literals must still consume components until the
        // literal AFTER it is satisfied; running out of path before that
        // literal is found is a non-match (match_segs's DoubleStar `None`
        // arm — comps exhausted without ever matching `id_rsa`).
        let glob = read_glob("~/**/id_rsa");
        assert!(!glob
            .matches(Path::new("/home/operator"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(Path::new("/home/operator/.ssh"), Some(&home()))
            .unwrap());
        assert!(glob
            .matches(Path::new("/home/operator/id_rsa"), Some(&home()))
            .unwrap());
        assert!(glob
            .matches(Path::new("/home/operator/.ssh/id_rsa"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn component_trailing_star_matches_zero_or_more() {
        // A literal component ending in `*` (not the whole-segment `**`):
        // the last fragment is empty (nothing follows the trailing `*`), so
        // only the start-anchor check applies.
        let glob = read_glob("~/foo*");
        assert!(glob
            .matches(Path::new("/home/operator/foo"), Some(&home()))
            .unwrap());
        assert!(glob
            .matches(Path::new("/home/operator/foobar"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(Path::new("/home/operator/fo"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn component_start_anchor_rejects_literal_appearing_later() {
        // `a*c` (no leading `*`) requires text to START with `a` literally —
        // `a` merely APPEARING somewhere in the text is not enough. Pins the
        // `i == 0` / `!starts_with('*')` guard against both an `==`→`!=` (or
        // `delete !`) mutation, which would relax this to "found anywhere".
        let glob = read_glob("~/a*c");
        assert!(!glob
            .matches(Path::new("/home/operator/Xac"), Some(&home()))
            .unwrap());
        assert!(glob
            .matches(Path::new("/home/operator/aXc"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn component_end_anchor_rejects_literal_appearing_earlier() {
        // `a*c` (no trailing `*`) requires text to END with `c` literally —
        // `c` appearing mid-string is not enough. Pins the `i == last` /
        // `!ends_with('*')` guard the same way as the start-anchor test above.
        let glob = read_glob("~/a*c");
        assert!(!glob
            .matches(Path::new("/home/operator/acX"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn component_middle_fragment_requires_a_gap_anchored_neither_end() {
        // Three fragments (`abc` / `def` / `ghi`): pins `last = fragments.len()
        // - 1` (a 3-fragment pattern is the smallest case where `- 1` differs
        // observably from `+ 1` / `/ 1`), the `&&`-not-`||` composition of the
        // start/end anchor guards (a `||` would wrongly anchor the MIDDLE
        // fragment too), and the `pos += offset + frag.len()` bookkeeping the
        // middle (non-anchored) `find` branch depends on — chosen with a
        // real, non-trivial gap so `+`/`-`/`*` corruptions of that expression
        // land on a visibly different (or underflow-panicking) position.
        let glob = read_glob("~/abc*def*ghi");
        assert!(glob
            .matches(Path::new("/home/operator/abcZZdefWWWghi"), Some(&home()))
            .unwrap());
        assert!(!glob
            .matches(Path::new("/home/operator/abcZZdeXWWWghi"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn component_start_anchor_advance_prevents_decoy_middle_match() {
        // `abxy*xy*z`: the start-anchor fragment "abxy" itself CONTAINS "xy"
        // as a substring. If `pos` were not correctly advanced (`pos +=
        // frag.len()`) past the anchored prefix before searching for the
        // middle "xy" fragment, that search would spuriously match the
        // DECOY "xy" inside "abxy" instead of correctly failing to find
        // "xy" anywhere after it (there is none) — an end-anchor check on
        // its own can't pin this: whether text ends in "z" doesn't depend
        // on `pos`, only a downstream `find` being fooled does.
        let glob = read_glob("~/abxy*xy*z");
        assert!(!glob
            .matches(Path::new("/home/operator/abxyPPPz"), Some(&home()))
            .unwrap());
    }

    #[test]
    fn component_middle_offset_arithmetic_lands_exactly_at_the_final_fragment() {
        // `abc*xy*ghi` against a text engineered so the middle fragment's
        // offset (5) and length (2) diverge meaningfully under `+` vs `*`:
        // correct pos = 3 + (5 + 2) = 10, landing exactly at "ghi"; a `+`→`*`
        // corruption gives 3 + (5 * 2) = 13 == the text's length, overrunning
        // straight past "ghi" so the end-anchor check sees an empty slice
        // instead — pins `pos += offset + frag.len()` in the middle branch.
        let glob = read_glob("~/abc*xy*ghi");
        assert!(glob
            .matches(Path::new("/home/operator/abcZZZZZxyghi"), Some(&home()))
            .unwrap());
    }

    // ---- hermetic-test seam (#85 §6a.4): feature-gated, door unweakened ----

    #[cfg(all(unix, feature = "hermetic-test-seam"))]
    #[test]
    fn seam_loads_euid_owned_fixture_and_production_door_still_refuses_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("maknae_authz_seam_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let p = dir.join("authz.yaml");
        std::fs::write(&p, SHIPPED_DEFAULT).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        crate::tests::test_owner::hand_to_nobody_when_root(&[&dir, &p]);

        let relaxed = maknae_io::TargetRequired {
            owner: None,
            mode_mask: Some(0o022),
            nlink_exactly_one: false,
            regular_file: true,
            max_bytes: None,
        };
        let via_seam = load_authz_with_requirement(&p, relaxed);
        let via_door = load_authz(&p);
        let _ = std::fs::remove_dir_all(&dir);

        let policy = via_seam.expect("seam loads a fixture the current euid owns");
        assert_eq!(policy.allow.len(), 2);
        // The PRODUCTION door on the same fixture must still demand root
        // ownership — proves adding the seam weakened nothing.
        assert!(
            matches!(via_door, Err(AuthzError::InsecureDirectory(_))),
            "production load_authz must refuse a non-root fixture: {via_door:?}"
        );
    }

    // ---- evaluate3 (#85): three-valued with pattern provenance ----

    #[test]
    fn section_canonical_ignores_comments_whitespace_and_key_order_but_not_values() {
        let a = parse_authz("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.status\"]\n  user: {}\n").unwrap();
        let b = parse_authz("# comment\nschema_version: 1\n\nroles:\n  user: {}\n  admin:\n    allow:\n      - \"admin.status\"   # trailing\npermissions:\n  deny: []\n  allow:\n    - \"Read(~/**)\"\n").unwrap();
        assert_eq!(a.section_canonical("roles"), b.section_canonical("roles"));
        assert_eq!(
            a.section_canonical("permissions"),
            b.section_canonical("permissions")
        );
        assert_eq!(
            a.section_canonical("roles"),
            Some(r#"{"admin":{"allow":["admin.status"]},"user":{}}"#)
        );
        let c = parse_authz("schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.status\"]\n  user:\n    allow: [\"admin.status\"]\n").unwrap();
        assert_ne!(a.section_canonical("roles"), c.section_canonical("roles"));
        assert_eq!(a.section_canonical("destinations"), None);
        let empty =
            parse_authz("schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles: {}\n")
                .unwrap();
        assert_eq!(empty.section_canonical("roles"), Some("{}"));
        let keys: Vec<&str> = a.sections().map(|(k, _)| k).collect();
        assert_eq!(keys, ["permissions", "roles", "schema_version"]);
        let values: Vec<&str> = a.sections().map(|(_, v)| v).collect();
        assert_eq!(values[2], "1");
    }

    #[test]
    fn allow_match_names_its_entry() {
        let p = parse_authz("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Read(/opt/**)\"]\n  deny: []\n").unwrap();
        let home = Path::new("/home/x");
        assert_eq!(
            p.evaluate3(&Request::Read(Path::new("/opt/a")), Some(home), Fold::None)
                .unwrap(),
            Match3::AllowMatch {
                source: "Read(/opt/**)".into()
            }
        );
        assert_eq!(
            p.allow_sources(),
            &["Read(~/**)".to_string(), "Read(/opt/**)".to_string()]
        );
        assert!(p.deny_sources().is_empty());
    }

    #[test]
    fn write_subtree_allow_match_names_its_entry() {
        let p = parse_authz("schema_version: 1\npermissions:\n  allow: [\"Write(/srv/**)\", \"Write(/opt/**)\"]\n  deny: [\"Read(/x)\"]\n").unwrap();
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/opt/a"), None, Fold::None)
                .unwrap(),
            Match3::AllowMatch {
                source: "Write(/opt/**)".into()
            }
        );
        assert_eq!(p.deny_sources(), &["Read(/x)".to_string()]);
    }

    #[test]
    fn a_read_subtree_is_refused_by_any_read_deny_beneath_it_and_covered_only_by_a_read_allow() {
        let p = parse_authz("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/projects/**)\", \"Write(/srv/**)\"]\n  deny: [\"Read(~/projects/hidden-660/**)\", \"Write(~/notes/**)\"]\n").unwrap();
        let home = home();
        let read = |root: &str| {
            p.evaluate_read_subtree_floored(None, Path::new(root), Some(&home), Fold::None)
                .unwrap()
        };
        assert_eq!(
            read("/home/operator/projects"),
            Match3::DenyMatch {
                source: "Read(~/projects/hidden-660/**)".into()
            }
        );
        assert_eq!(
            read("/home/operator/notes"),
            Match3::AllowMatch {
                source: "Read(~/**)".into()
            }
        );
        assert_eq!(read("/srv/data"), Match3::NoMatch);
        assert_eq!(
            p.evaluate_write_subtree_floored(
                None,
                Path::new("/home/operator/projects"),
                Some(&home),
                Fold::None
            )
            .unwrap(),
            Match3::AllowMatch {
                source: "Write(~/projects/**)".into()
            }
        );
    }

    #[test]
    fn evaluate3_deny_match_carries_full_source_text() {
        let p = parse_authz(SSH_DENYING).unwrap();
        match p
            .evaluate3(
                &Request::Read(Path::new("/home/operator/.ssh/id_rsa")),
                Some(&home()),
                Fold::None,
            )
            .unwrap()
        {
            Match3::DenyMatch { source } => assert_eq!(source, "Read(~/.ssh/**)"),
            other => panic!("expected DenyMatch with source, got {other:?}"),
        }
    }

    #[test]
    fn evaluate3_allow_and_nomatch_are_distinct() {
        // The PDP backend needs the no-match/allow distinction (NoMatch → NotApplicable, spec
        // §4.4); since #181 it annotates that absence with WHY, audit-only.
        let p = parse_authz(SHIPPED_DEFAULT).unwrap();
        assert!(matches!(
            p.evaluate3(
                &Request::Read(Path::new("/home/operator/notes.txt")),
                Some(&home()),
                Fold::None
            )
            .unwrap(),
            Match3::AllowMatch { .. }
        ));
        assert!(matches!(
            p.evaluate3(
                &Request::Read(Path::new("/etc/hosts")),
                Some(&home()),
                Fold::None
            )
            .unwrap(),
            Match3::NoMatch
        ));
    }

    #[test]
    fn evaluate3_deny_overrides_allow() {
        // ~/.ssh/** is inside ~/** — both lists match; deny must win and
        // report ITS source.
        let p = parse_authz(SSH_DENYING).unwrap();
        let r = Request::Read(Path::new("/home/operator/.ssh/config"));
        assert_eq!(
            p.evaluate3(&r, Some(&home()), Fold::None),
            Ok(Match3::DenyMatch {
                source: "Read(~/.ssh/**)".into()
            })
        );
    }

    #[test]
    fn a_bindings_key_refuses_and_names_bindings_yaml() {
        for body in [
            "schema_version: 1\nbindings:\n  admin: [\"alex\"]\n",
            "schema_version: 1\nbindings: {}\n",
            "schema_version: 1\nbindings:\n",
            "schema_version: 1\nbindings: []\n",
            "schema_version: 1\npermissions:\n  allow: []\nbindings:\n  adversary: []\n",
        ] {
            let e = parse_authz(body).unwrap_err();
            assert_eq!(e, AuthzError::BindingsMoved, "{body:?}");
            assert!(e.to_string().contains("bindings.yaml"));
            assert!(e.to_string().contains("authz.yaml"));
        }
    }

    // ---- `roles:` action grants — STRUCTURAL parse only (#162) ----
    //
    // No term or role-name validation lives here. This crate owns grammar, not
    // decision: whether "admin" is a real role and whether "admin.status" is a
    // real term are `maknae-authz-basic`'s questions, and answering them here
    // would put policy semantics in the parser.

    const PREAMBLE: &str = "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n";

    #[test]
    fn roles_key_absent_is_empty_map() {
        // Plain map, NOT Option: absent and `roles: {}` are behaviourally
        // identical under the additivity ruling, so an Option would make the
        // None<->Some(empty) mutant undetectable by construction.
        let p = parse_authz(PREAMBLE).unwrap();
        assert!(p.action_grants.is_empty());
    }

    #[test]
    fn roles_parse_allow_and_deny_term_lists() {
        let body = format!(
            "{PREAMBLE}roles:\n  admin:\n    allow: [\"admin.status\"]\n    deny: [\"admin.config.show\"]\n"
        );
        let p = parse_authz(&body).unwrap();
        let g = p.action_grants.get("admin").expect("admin entry");
        assert_eq!(g.allow, vec![ActionPattern::Exact("admin.status".into())]);
        assert_eq!(
            g.deny,
            vec![ActionPattern::Exact("admin.config.show".into())]
        );
    }

    #[test]
    fn roles_entry_with_no_lists_parses_to_empty_lists() {
        // `admin: {}` is a MAP, so it is not the refused Null, and neither
        // `allow` nor `deny` is present. One shape, one arm -- flattening the
        // grammar collapsed what were two distinct paths to the same result.
        let body = format!("{PREAMBLE}roles:\n  admin: {{}}\n");
        let p = parse_authz(&body).unwrap();
        assert_eq!(
            p.action_grants.get("admin"),
            Some(&RawActionGrants::default())
        );
    }

    #[test]
    fn roles_unknown_key_under_role_refused() {
        let body = format!("{PREAMBLE}roles:\n  admin:\n    models:\n    allow: []\n");
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Config(ConfigError::UnknownKey { key, .. }) if key == "models"),
            "must name the offending key: {e:?}"
        );
    }

    #[test]
    fn roles_typod_allow_key_refused() {
        let body = format!("{PREAMBLE}roles:\n  admin:\n    allwo: [\"admin.status\"]\n");
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Config(ConfigError::UnknownKey { key, .. }) if key == "allwo"),
            "a typo'd allow must refuse, not parse to an empty grant: {e:?}"
        );
    }

    #[test]
    fn roles_non_string_term_refused_with_roles_message() {
        // NOT str_seq's "permissions list entries must be strings" — an
        // operator debugging a roles typo must not be sent to the wrong section.
        let body = format!("{PREAMBLE}roles:\n  admin:\n    allow: [1001]\n");
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Yaml(m) if m.contains("roles") && !m.contains("permissions list")),
            "error must name roles: {e:?}"
        );
    }

    #[test]
    fn roles_null_term_list_refused_with_roles_message() {
        // A bare `allow:` parses Null, not an empty sequence. Refuse; do not
        // silently treat as empty.
        let body = format!("{PREAMBLE}roles:\n  admin:\n    allow:\n");
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Yaml(m) if m.contains("roles")),
            "{e:?}"
        );
    }

    #[test]
    fn roles_null_role_body_refused_with_roles_message() {
        let body = format!("{PREAMBLE}roles:\n  admin:\n");
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Yaml(m) if m.contains("roles")),
            "{e:?}"
        );
    }

    #[test]
    fn roles_non_map_refused() {
        let body = format!("{PREAMBLE}roles: [admin]\n");
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Yaml(m) if m.contains("roles")),
            "{e:?}"
        );
    }

    #[test]
    fn roles_entry_that_is_a_sequence_refused() {
        let body = format!("{PREAMBLE}roles:\n  admin: [admin.status]\n");
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Yaml(m) if m.contains("roles")),
            "{e:?}"
        );
    }

    /// A duplicate role key REFUSES the document. Reading `parse_policy` alone
    /// this looks last-wins (`out.insert`), which would mean a first `admin:`
    /// block carrying an explicit `deny:` could be nullified by a later
    /// duplicate carrying an `allow:` -- a written denial silently becoming a
    /// permit. It cannot happen, because `crate::load_str` refuses duplicate
    /// keys before the map reaches this function.
    ///
    /// That defense lives in another module, so this pins it from here. An
    /// external reviewer raised exactly this fail-open against `out.insert`;
    /// the concern was sound and the mechanism it assumed was absent, and the
    /// gap it actually found was that nothing at this layer held the invariant.
    #[test]
    fn roles_duplicate_role_key_refused_by_the_loader() {
        let body = format!(
            "{PREAMBLE}roles:\n  admin:\n    deny: [\"admin.status\"]\n  admin:\n    allow: [\"admin.status\"]\n"
        );
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Yaml(m) if m.contains("duplicate")),
            "a second `admin:` block must refuse the document, not overwrite the first: {e:?}"
        );
    }

    /// The same invariant one level down: a duplicate `allow:` inside one
    /// role's block. `get()` returns the FIRST match, so last-wins
    /// is not even the failure here -- an operator's second list would be
    /// silently ignored.
    #[test]
    fn roles_duplicate_allow_key_refused_by_the_loader() {
        let body = format!(
            "{PREAMBLE}roles:\n  admin:\n    allow: [\"admin.status\"]\n    allow: [\"admin.config.show\"]\n"
        );
        let e = parse_authz(&body).unwrap_err();
        assert!(
            matches!(&e, AuthzError::Yaml(m) if m.contains("duplicate")),
            "{e:?}"
        );
    }

    #[test]
    fn roles_does_not_disturb_permissions() {
        let body = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.status\"]\n";
        let p = parse_authz(body).unwrap();
        assert_eq!(p.allow.len(), 1);
        assert_eq!(
            p.action_grants["admin"].allow,
            vec![ActionPattern::Exact("admin.status".into())]
        );
    }

    #[test]
    fn a_tilde_pattern_binds_to_the_home_it_is_given() {
        let g = read_glob("~/projects/**");
        let a = Path::new("/home/a");
        let b = Path::new("/home/b");
        assert_eq!(
            g.matches(Path::new("/home/a/projects/x"), Some(a)),
            Ok(true)
        );
        assert_eq!(
            g.matches(Path::new("/home/a/projects/x"), Some(b)),
            Ok(false)
        );
        assert_eq!(
            g.matches(Path::new("/home/b/projects/x"), Some(b)),
            Ok(true)
        );
    }

    #[test]
    fn a_tilde_pattern_with_no_home_is_unbound_not_a_miss() {
        let g = read_glob("~/**");
        assert_eq!(g.matches(Path::new("/home/a/x"), None), Err(HomeUnbound));
    }

    #[test]
    fn an_absolute_pattern_needs_no_home() {
        let g = read_glob("/etc/passwd");
        assert_eq!(g.matches(Path::new("/etc/passwd"), None), Ok(true));
    }

    #[test]
    fn a_home_is_a_literal_prefix_never_a_pattern() {
        let g = read_glob("~/**");
        let starred = Path::new("/home/a*");
        assert_eq!(g.matches(Path::new("/home/a*/x"), Some(starred)), Ok(true));
        assert_eq!(
            g.matches(Path::new("/home/abc/x"), Some(starred)),
            Ok(false)
        );
    }

    #[test]
    fn a_sibling_home_sharing_a_prefix_is_not_matched() {
        let g = read_glob("~/**");
        assert_eq!(
            g.matches(Path::new("/home/bob/x"), Some(Path::new("/home/b"))),
            Ok(false)
        );
    }

    #[test]
    fn trailing_and_doubled_slashes_in_the_home_bind_identically() {
        let g = read_glob("~/**");
        for h in ["/home/b", "/home/b/", "//home//b"] {
            assert_eq!(
                g.matches(Path::new("/home/b/x"), Some(Path::new(h))),
                Ok(true),
                "{h}"
            );
        }
    }

    #[test]
    fn a_home_that_is_not_canonical_and_absolute_is_unbound() {
        let g = read_glob("~/**");
        for h in ["/", "home/b", "/home/../b", "/home/./b"] {
            assert_eq!(
                g.matches(Path::new("/home/b/x"), Some(Path::new(h))),
                Err(HomeUnbound),
                "{h}"
            );
        }
    }

    #[test]
    fn tilde_other_user_is_still_a_bad_pattern() {
        assert!(matches!(
            parse_pattern("Read(~other/x)"),
            Err(AuthzError::BadPattern(_))
        ));
    }

    #[test]
    fn an_unbound_home_is_unbound_for_deny_rules_too() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/**)\"\n  deny:\n    - \"Read(~/.maknae/**)\"\n",
        )
        .unwrap();
        assert_eq!(
            p.evaluate3(
                &Request::Read(Path::new("/home/b/.maknae/token")),
                None,
                Fold::None
            ),
            Err(HomeUnbound)
        );
        assert_eq!(
            p.evaluate3(
                &Request::Read(Path::new("/home/b/.maknae/token")),
                Some(Path::new("/home/b")),
                Fold::None
            ),
            Ok(Match3::DenyMatch {
                source: "Read(~/.maknae/**)".into()
            })
        );
    }

    #[test]
    fn an_unbound_home_is_unbound_whatever_order_the_allows_are_in() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/srv/**)\"\n    - \"Read(~/**)\"\n  deny: []\n",
        )
        .unwrap();
        assert_eq!(
            p.evaluate3(&Request::Read(Path::new("/srv/x")), None, Fold::None),
            Err(HomeUnbound)
        );
    }

    #[test]
    fn an_invalid_home_is_unbound_whatever_order_the_allows_are_in() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/srv/**)\"\n    - \"Read(~/**)\"\n  deny: []\n",
        )
        .unwrap();
        for h in ["/", "home/b", "/home/../b"] {
            assert_eq!(
                p.evaluate3(
                    &Request::Read(Path::new("/srv/x")),
                    Some(Path::new(h)),
                    Fold::None
                ),
                Err(HomeUnbound),
                "{h}"
            );
        }
    }

    #[test]
    fn a_home_pattern_of_the_other_capability_does_not_need_a_home() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(/srv/**)\"\n    - \"Write(~/**)\"\n  deny: []\n",
        )
        .unwrap();
        assert_eq!(
            p.evaluate3(&Request::Read(Path::new("/srv/x")), None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Read(/srv/**)".into()
            })
        );
    }

    #[test]
    fn the_subtree_checks_honour_the_home() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Write(~/projects/**)\"\n  deny:\n    - \"Write(~/projects/keep/**)\"\n",
        )
        .unwrap();
        let b = Some(Path::new("/home/b"));
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/home/b/projects/repo"), b, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Write(~/projects/**)".into()
            })
        );
        assert!(matches!(
            p.evaluate_write_subtree(Path::new("/home/b/projects"), b, Fold::None),
            Ok(Match3::DenyMatch { .. })
        ));
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/home/a/projects/repo"), b, Fold::None),
            Ok(Match3::NoMatch)
        );
        assert!(matches!(
            p.evaluate_write_subtree(Path::new("/home"), b, Fold::None),
            Ok(Match3::DenyMatch { .. })
        ));
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/home/b/projects/repo"), None, Fold::None),
            Err(HomeUnbound)
        );
    }

    #[test]
    fn the_subtree_checks_consume_the_home_before_the_pattern() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Write(~/projects/**)\"\n  deny:\n    - \"Write(~/projects/keep/**)\"\n",
        )
        .unwrap();
        let b = Some(Path::new("/home/b"));
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/projects/repo"), b, Fold::None),
            Ok(Match3::NoMatch)
        );
        assert!(!matches!(
            p.evaluate_write_subtree(Path::new("/projects/keep/x"), b, Fold::None),
            Ok(Match3::DenyMatch { .. })
        ));
    }

    #[test]
    fn an_unbound_home_is_unbound_for_subtrees_whatever_order_the_allows_are_in() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Write(/srv/**)\"\n    - \"Write(~/**)\"\n  deny: []\n",
        )
        .unwrap();
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/srv/x"), None, Fold::None),
            Err(HomeUnbound)
        );
    }

    #[test]
    fn a_read_home_pattern_does_not_make_a_subtree_write_need_a_home() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Write(/srv/**)\"\n  deny:\n    - \"Read(~/**)\"\n",
        )
        .unwrap();
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/srv/x"), None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Write(/srv/**)".into()
            })
        );
    }

    #[test]
    fn a_policy_with_tilde_parses_with_no_home_at_all() {
        assert!(parse_authz(
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny: []\n"
        )
        .is_ok());
    }
    const SUBJ_BASE: &str = "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n";

    fn subj(extra: &str) -> Result<AuthzPolicy, AuthzError> {
        parse_authz(&format!("{SUBJ_BASE}{extra}"))
    }

    #[test]
    fn subjects_absent_means_empty() {
        assert!(subj("").unwrap().subjects.is_empty());
    }

    #[test]
    fn subjects_parse_each_key() {
        let p = subj(
            "subjects:\n  alice:\n    permissions:\n      allow: [\"Read(~/**)\"]\n      deny: [\"Write(~/x/**)\"]\n    actions:\n      allow: [\"fs.*\", \"session.prompt\"]\n    models:\n      allow: [\"openai/gpt-5.6-luna\", \"openrouter/meta/llama-3\"]\n  bob: {}\n",
        )
        .unwrap();
        let a = &p.subjects["alice"];
        let perms = a.permissions.as_ref().unwrap();
        assert_eq!(perms.allow.len(), 1);
        assert_eq!(perms.allow_sources(), ["Read(~/**)".to_string()]);
        assert_eq!(perms.deny_sources(), ["Write(~/x/**)".to_string()]);
        assert_eq!(
            a.actions,
            Some(SubjectActions {
                allow: vec![
                    ActionPattern::Family("fs".into()),
                    ActionPattern::Exact("session.prompt".into())
                ],
                deny: vec![],
            })
        );
        assert_eq!(
            a.models,
            Some(vec![
                ModelRef {
                    provider: "openai".into(),
                    model: "gpt-5.6-luna".into()
                },
                ModelRef {
                    provider: "openrouter".into(),
                    model: "meta/llama-3".into()
                },
            ])
        );
        assert_eq!(
            a.models.as_ref().unwrap()[1].as_resource(),
            "openrouter/meta/llama-3"
        );
        assert_eq!(p.subjects["bob"], SubjectPolicy::default());
    }

    #[test]
    fn subject_actions_parse_allow_and_deny() {
        let p = subj(
            "subjects:\n  alice:\n    actions:\n      allow: [\"fs.*\"]\n      deny: [\"fs.delete\", \"admin.*\"]\n  bob:\n    actions:\n      deny: [\"fs.write\"]\n  carol:\n    actions: {}\n",
        )
        .unwrap();
        assert_eq!(
            p.subjects["alice"].actions,
            Some(SubjectActions {
                allow: vec![ActionPattern::Family("fs".into())],
                deny: vec![
                    ActionPattern::Exact("fs.delete".into()),
                    ActionPattern::Family("admin".into())
                ],
            })
        );
        assert_eq!(
            p.subjects["bob"].actions,
            Some(SubjectActions {
                allow: vec![],
                deny: vec![ActionPattern::Exact("fs.write".into())],
            })
        );
        assert_eq!(p.subjects["carol"].actions, Some(SubjectActions::default()));
        assert!(matches!(
            subj("subjects:\n  alice:\n    actions:\n      deny: [\"fs.*.x\"]\n"),
            Err(AuthzError::BadPattern(_))
        ));
    }

    #[test]
    fn action_patterns_parse_exact_and_family() {
        assert_eq!(
            ActionPattern::parse("fs.*").unwrap(),
            ActionPattern::Family("fs".into())
        );
        assert_eq!(
            ActionPattern::parse("fs.read").unwrap(),
            ActionPattern::Exact("fs.read".into())
        );
        assert_eq!(ActionPattern::parse("fs.*").unwrap().source(), "fs.*");
        assert_eq!(ActionPattern::parse("fs.read").unwrap().source(), "fs.read");
        assert_eq!(
            ActionPattern::parse("mcp_2.tool_9").unwrap(),
            ActionPattern::Exact("mcp_2.tool_9".into())
        );
        assert_eq!(
            ActionPattern::parse("mcp_2.*").unwrap(),
            ActionPattern::Family("mcp_2".into())
        );
        for bad in [
            "*", "fs.*.x", "fs*", "FS.*", ".*", "fs.", "", "fs..read", "fs read", "admin", "fs",
        ] {
            assert!(
                matches!(ActionPattern::parse(bad), Err(AuthzError::BadPattern(ref p)) if p == bad),
                "{bad:?}"
            );
        }
        let p = subj("roles:\n  admin:\n    allow: [\"admin.*\"]\n").unwrap();
        assert_eq!(
            p.action_grants["admin"].allow,
            vec![ActionPattern::Family("admin".into())]
        );
        assert!(subj("roles:\n  admin:\n    allow: [\"*\"]\n").is_err());
    }

    #[test]
    fn subjects_refuse_unknown_keys_at_each_level() {
        for (body, section, key) in [
            (
                "subjects:\n  alice:\n    extra: {}\n",
                "authz.subjects.alice",
                "extra",
            ),
            (
                "subjects:\n  alice:\n    actions:\n      other: []\n",
                "authz.subjects.alice.actions",
                "other",
            ),
            (
                "subjects:\n  alice:\n    permissions:\n      other: []\n",
                "authz.subjects.alice.permissions",
                "other",
            ),
            (
                "subjects:\n  alice:\n    models:\n      deny: []\n",
                "authz.subjects.alice.models",
                "deny",
            ),
        ] {
            assert_eq!(
                subj(body),
                Err(AuthzError::Config(ConfigError::UnknownKey {
                    section: section.into(),
                    key: key.into()
                })),
                "{body}"
            );
        }
    }

    #[test]
    fn subjects_refuse_bad_values() {
        for m in ["openai", "/m", "Bad Provider/m", "openai/", "p/m m"] {
            let r = subj(&format!(
                "subjects:\n  alice:\n    models:\n      allow: [\"{m}\"]\n"
            ));
            assert_eq!(
                r,
                Err(AuthzError::Yaml(format!(
                    "subjects: model `{m}` is not `<provider>/<model>`"
                ))),
                "{m}"
            );
        }
        let r = subj("subjects:\n  alice:\n    permissions:\n      allow: [\"Read(rel)\"]\n");
        assert_eq!(r, Err(AuthzError::BadPattern("rel".into())));
        let r = subj("subjects:\n  alice:\n    permissions:\n      deny: [\"Exec(/x)\"]\n");
        assert_eq!(r, Err(AuthzError::BadPattern("Exec(/x)".into())));
        let r = subj("subjects:\n  alice:\n    actions:\n      allow: [\"fs.*.x\"]\n");
        assert_eq!(r, Err(AuthzError::BadPattern("fs.*.x".into())));
        for (body, part) in [
            ("subjects:\n  alice: [x]\n", "entry `alice` must be a map"),
            ("subjects:\n  alice:\n", "entry `alice` must be a map"),
            ("subjects: [alice]\n", "subjects section must be a map"),
            (
                "subjects:\n  alice:\n    actions: [fs.read]\n",
                "`actions` for `alice` must be a map",
            ),
            (
                "subjects:\n  alice:\n    models:\n      allow: x\n",
                "models must be a sequence",
            ),
            (
                "subjects:\n  alice:\n    models:\n      allow: [1]\n",
                "models entries must be strings",
            ),
            (
                "subjects:\n  alice:\n    permissions:\n      allow: x\n",
                "permissions must be a sequence",
            ),
        ] {
            let r = subj(body);
            assert!(
                matches!(&r, Err(AuthzError::Yaml(m)) if m.contains(part)),
                "{body}: {r:?}"
            );
        }
    }

    fn assert_subject_key_refused(key: &str, part: &str) {
        let r = subj(&format!("subjects:\n  {key}: {{}}\n"));
        assert!(
            matches!(&r, Err(AuthzError::Yaml(m)) if m.starts_with("subjects:") && m.contains(part)),
            "{key}: {r:?}"
        );
    }

    #[test]
    fn subjects_refuse_an_empty_account_name() {
        assert_subject_key_refused("\"\"", "empty");
    }

    #[test]
    fn subjects_refuse_an_account_name_with_a_colon() {
        assert_subject_key_refused("\"uid:7\"", "':'");
    }

    #[test]
    fn subjects_refuse_an_account_name_with_a_comma() {
        assert_subject_key_refused("\"a,b\"", "','");
    }

    #[test]
    fn subjects_refuse_an_account_name_with_a_control_character() {
        assert_subject_key_refused("\"a\\u001b[31m\"", "control");
    }

    #[test]
    fn the_floored_unbound_home_check_chains_over_the_consulted_lists() {
        let tilde = "Read(~/x/**)";
        let abs = "Read(/srv/**)";
        let req = Request::Read(Path::new("/srv/f"));
        for (site_allow, site_deny, sub_allow, sub_deny, want) in [
            (abs, abs, abs, tilde, Err(HomeUnbound)),
            (abs, abs, tilde, abs, Err(HomeUnbound)),
            (abs, tilde, abs, abs, Err(HomeUnbound)),
            (
                tilde,
                abs,
                abs,
                abs,
                Ok(Match3::DenyMatch { source: abs.into() }),
            ),
        ] {
            let p = parse_authz(&format!(
                "schema_version: 1\npermissions:\n  allow: [\"{site_allow}\"]\n  deny: [\"{site_deny}\"]\nsubjects:\n  alice:\n    permissions:\n      allow: [\"{sub_allow}\"]\n      deny: [\"{sub_deny}\"]\n"
            ))
            .unwrap();
            let s = p.subjects["alice"].permissions.as_ref();
            assert_eq!(
                p.evaluate3_floored(s, &req, None, Fold::None),
                want,
                "{site_allow} {site_deny} {sub_allow} {sub_deny}"
            );
        }
    }

    #[test]
    fn the_right_is_decided_after_the_site_deny_and_before_the_subject() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: []\n  deny: [\"Write(~/tasks/blocked/**)\"]\nsubjects:\n  right:\n    permissions:\n      allow: [\"Write(~/tasks/**)\"]\n  sub:\n    permissions:\n      deny: [\"Write(~/**)\"]\n",
        )
        .unwrap();
        let right = p.subjects["right"].permissions.as_ref().unwrap();
        let sub = p.subjects["sub"].permissions.as_ref();
        let home = Path::new("/h/a");
        let h = Some(home);
        let deny = |s: &str| AgentMatch::Floored(Match3::DenyMatch { source: s.into() });
        let granted = AgentMatch::Right {
            source: "Write(~/tasks/**)".into(),
        };
        let blocked = home.join("tasks/blocked/x");
        let ok = home.join("tasks/a/x");
        let notes = home.join("notes/x");
        assert_eq!(
            p.evaluate3_agent(right, sub, &Request::Write(&blocked), h, Fold::None),
            Ok(deny("Write(~/tasks/blocked/**)"))
        );
        assert_eq!(
            p.evaluate3_agent(right, sub, &Request::Write(&ok), h, Fold::None),
            Ok(granted.clone())
        );
        assert_eq!(
            p.evaluate3_agent(right, sub, &Request::Write(&notes), h, Fold::None),
            Ok(deny("Write(~/**)"))
        );
        assert_eq!(
            p.evaluate3_agent(right, sub, &Request::Read(&notes), h, Fold::None),
            Ok(AgentMatch::Floored(Match3::NoMatch))
        );

        let tasks_a = home.join("tasks/a");
        let tasks_blocked = home.join("tasks/blocked");
        assert_eq!(
            p.evaluate_write_subtree_agent(right, sub, &tasks_blocked, h, Fold::None),
            Ok(deny("Write(~/tasks/blocked/**)"))
        );
        assert_eq!(
            p.evaluate_write_subtree_agent(right, sub, &tasks_a, h, Fold::None),
            Ok(granted)
        );
        assert_eq!(
            p.evaluate_write_subtree_agent(right, sub, &home.join("notes"), h, Fold::None),
            Ok(deny("Write(~/**)"))
        );
        assert_eq!(
            p.evaluate_read_subtree_agent(right, sub, &home.join("notes"), h, Fold::None),
            Ok(AgentMatch::Floored(Match3::NoMatch))
        );
        let read_right = parse_authz(
            "schema_version: 1\npermissions:\n  allow: []\n  deny: [\"Read(~/tasks/blocked/**)\"]\nsubjects:\n  right:\n    permissions:\n      allow: [\"Read(~/tasks/**)\"]\n  sub:\n    permissions:\n      deny: [\"Read(~/**)\"]\n",
        )
        .unwrap();
        let r = read_right.subjects["right"].permissions.as_ref().unwrap();
        let s = read_right.subjects["sub"].permissions.as_ref();
        assert_eq!(
            read_right.evaluate_read_subtree_agent(r, s, &tasks_blocked, h, Fold::None),
            Ok(deny("Read(~/tasks/blocked/**)"))
        );
        assert_eq!(
            read_right.evaluate_read_subtree_agent(r, s, &tasks_a, h, Fold::None),
            Ok(AgentMatch::Right {
                source: "Read(~/tasks/**)".into()
            })
        );
        assert_eq!(
            read_right.evaluate_read_subtree_agent(r, s, &home.join("notes"), h, Fold::None),
            Ok(deny("Read(~/**)"))
        );
        assert_eq!(
            read_right.evaluate_write_subtree_agent(r, s, &home.join("notes"), h, Fold::None),
            Ok(AgentMatch::Floored(Match3::NoMatch))
        );
    }

    #[test]
    fn within_home_tasks_reads_the_parsed_glob() {
        for (spec, want) in [
            ("~/tasks", true),
            ("~/tasks/**", true),
            ("~//tasks/x", true),
            ("~/tasks/agents/x", true),
            ("~/taskslist/**", false),
            ("~/**", false),
            ("/var/tasks/**", false),
            ("/tasks/**", false),
            ("~/notes/tasks/**", false),
        ] {
            assert_eq!(
                PathGlob::parse(spec).unwrap().within_home_tasks(),
                want,
                "{spec}"
            );
        }
    }

    fn tool_call(entry: &str, program: &str, argv: &[&str]) -> ToolCall {
        ToolCall {
            entry: entry.into(),
            program: program.into(),
            argv: argv.iter().map(|a| (*a).into()).collect(),
            bound: Vec::new(),
            shape: None,
        }
    }

    #[test]
    fn tool_capability_parses() {
        let Pattern::Tool(t) = parse_pattern("Tool(cargo-test cargo test *)").unwrap() else {
            panic!("expected a Tool pattern");
        };
        assert_eq!(t.entry, "cargo-test");
        assert_eq!(t.program, "cargo");
        assert_eq!(
            t.target,
            ToolTarget::Args(ArgPattern::parse("test *").unwrap())
        );
    }

    #[test]
    fn tool_capability_needs_entry_program_and_pattern() {
        for bad in [
            "Tool()",
            "Tool(cargo-test)",
            "Tool(cargo-test cargo)",
            "Tool(cargo-test  cargo test)",
            "Tool( cargo test)",
            "Tool(Cargo cargo test)",
            "Tool(-x cargo test)",
            "Tool(a b/c test)",
            "Tool(a cargo  test)",
        ] {
            assert_eq!(
                parse_pattern(bad),
                Err(AuthzError::BadPattern(bad.into())),
                "{bad}"
            );
        }
    }

    fn lone() -> Pattern {
        parse_pattern("Tool(a cargo *)").unwrap()
    }

    fn lone_tool() -> ToolPattern {
        let Pattern::Tool(t) = lone() else {
            panic!("expected a Tool pattern");
        };
        t
    }

    #[test]
    fn lone_star_grant_loads_as_allow_and_deny() {
        let Pattern::Tool(t) = lone() else {
            panic!("expected a Tool pattern");
        };
        assert_eq!(t.entry, "a");
        assert_eq!(t.program, "cargo");
        assert!(matches!(t.target, ToolTarget::Args(ref a) if a.canonical() == "*"));
        let doc = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(a cargo *)\"]\n  deny: [\"Tool(a cargo *)\"]\n",
        );
        assert!(doc.is_ok(), "{doc:?}");
    }

    #[test]
    fn lone_star_grant_matches_empty_and_long_argv() {
        let p = lone_tool();
        let long: Vec<&str> = std::iter::repeat_n("x", 64).collect();
        for argv in [&[][..], &["build"], &long] {
            let call = tool_call("a", "cargo", argv);
            assert!(p.matches(&call, Side::Allow), "{argv:?}");
            assert!(p.matches(&call, Side::Deny), "{argv:?}");
        }
        assert!(!p.matches(&tool_call("b", "cargo", &["x"]), Side::Allow));
        assert!(!p.matches(&tool_call("a", "rustc", &["x"]), Side::Allow));
    }

    #[test]
    fn lone_star_grant_stays_bounded_by_a_positional_ceiling() {
        let tools = crate::ToolsCatalog::parse(
            "schema_version: 1\ntools:\n  a:\n    executes_workspace: false\n    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n    output_to_model: redacted\n    commands:\n      cargo: { subcommands: [\"build *\"] }\n",
        )
        .unwrap();
        let cmd = &tools.entry("a").unwrap().commands["cargo"];
        let crate::CommandForm::Positional(patterns) = &cmd.form else {
            panic!("{:?}", cmd.form);
        };
        let ok = ["build".to_string(), "x".to_string()];
        let bad = ["publish".to_string()];
        let b = crate::Bound::empty();
        assert!(patterns.iter().any(|p| p.matches(&ok, &b)));
        assert!(!patterns.iter().any(|p| p.matches(&bad, &b)));
    }

    fn shape_pattern(text: &str) -> ShapePattern {
        let Pattern::Tool(t) = parse_pattern(&format!("Tool(a gh:{text})")).unwrap() else {
            panic!("expected a Tool pattern");
        };
        let ToolTarget::Shape(p) = t.target else {
            panic!("expected a shape target");
        };
        p
    }

    fn shape_call(shape: &str) -> ToolCall {
        ToolCall {
            shape: Some(shape.into()),
            ..tool_call("a", "gh", &["issue", "close"])
        }
    }

    #[test]
    fn shape_form_parses_exact_prefix_and_star() {
        assert_eq!(
            shape_pattern("issue.close"),
            ShapePattern::Exact("issue.close".into())
        );
        assert_eq!(shape_pattern("pr"), ShapePattern::Exact("pr".into()));
        assert_eq!(
            shape_pattern("issue.*"),
            ShapePattern::Prefix("issue".into())
        );
        assert_eq!(
            shape_pattern("issue.edit.*"),
            ShapePattern::Prefix("issue.edit".into())
        );
        assert_eq!(shape_pattern("*"), ShapePattern::Prefix(String::new()));
        let Pattern::Tool(t) = parse_pattern("Tool(a gh:pr.*)").unwrap() else {
            panic!("expected a Tool pattern");
        };
        assert_eq!((t.entry.as_str(), t.program.as_str()), ("a", "gh"));
    }

    #[test]
    fn shape_form_rejects_a_third_token_and_bad_names() {
        for bad in [
            "Tool(a gh:issue.close extra)",
            "Tool(a gh:issue.close )",
            "Tool(a gh:*  *)",
            "Tool(a gh:)",
            "Tool(a :issue)",
            "Tool(a gh:issue*)",
            "Tool(a gh:issue.**)",
            "Tool(a gh:.*)",
            "Tool(a gh:issue..close)",
            "Tool(a gh:Issue.close)",
            "Tool(a gh:issue.close.)",
            "Tool(a gh:issue:close)",
            "Tool(a gh/x:issue)",
            "Tool(a gh:*.close)",
            "Tool(a gh:iss*.close)",
        ] {
            assert_eq!(
                parse_pattern(bad),
                Err(AuthzError::BadPattern(bad.into())),
                "{bad}"
            );
        }
    }

    #[test]
    fn prefix_matches_only_at_segment_boundary() {
        let p = shape_pattern("issue.*");
        for (shape, want) in [
            ("issue.edit.title", true),
            ("issue.close", true),
            ("issue", false),
            ("issues", false),
            ("issues.close", false),
            ("pr.issue.close", false),
        ] {
            assert_eq!(p.matches(shape), want, "{shape}");
        }
        let star = shape_pattern("*");
        assert!(star.matches("issue") && star.matches("pr.view"));
        let exact = shape_pattern("issue.close");
        assert!(exact.matches("issue.close"));
        assert!(!exact.matches("issue.close.x") && !exact.matches("issue"));
    }

    #[test]
    fn shape_pattern_never_matches_positional_call_and_args_deny_matches_rendered_argv() {
        let shape = parse_pattern("Tool(a gh:*)").unwrap();
        let positional = parse_pattern("Tool(a gh issue *)").unwrap();
        let unrelated = parse_pattern("Tool(a gh pr *)").unwrap();
        let pos_call = tool_call("a", "gh", &["issue", "close"]);
        let shp_call = shape_call("issue.close");
        for side in [Side::Allow, Side::Deny] {
            let hit = |p: &Pattern, c: &ToolCall| p.matches_req(&Request::Tool(c), None, side);
            assert_eq!(hit(&shape, &pos_call), Ok(false));
            assert_eq!(hit(&shape, &shp_call), Ok(true));
            assert_eq!(hit(&positional, &pos_call), Ok(true));
            assert_eq!(hit(&unrelated, &shp_call), Ok(false));
        }
        let hit = |side| positional.matches_req(&Request::Tool(&shp_call), None, side);
        assert_eq!(hit(Side::Allow), Ok(false));
        assert_eq!(hit(Side::Deny), Ok(true));
        let wrong = parse_pattern("Tool(b gh:*)").unwrap();
        let other = parse_pattern("Tool(a glab:*)").unwrap();
        for p in [wrong, other] {
            assert_eq!(
                p.matches_req(&Request::Tool(&shp_call), None, Side::Allow),
                Ok(false)
            );
        }
    }

    #[test]
    fn shape_overlaps_and_covers() {
        for (a, b, covers, overlaps) in [
            ("*", "issue.*", true, true),
            ("issue.*", "*", false, true),
            ("issue.*", "issue.close", true, true),
            ("issue.close", "issue.*", false, true),
            ("pr.*", "issue.*", false, false),
            ("issue.*", "issue.edit.*", true, true),
            ("issue.edit.*", "issue.*", false, true),
            ("issue.*", "issues.*", false, false),
            ("issue.close", "issue.close", true, true),
            ("issue.close", "issue.edit", false, false),
            ("issue", "issue.*", false, false),
            ("issue.*", "issue", false, false),
            ("*", "*", true, true),
        ] {
            let (pa, pb) = (shape_pattern(a), shape_pattern(b));
            assert_eq!(pa.covers(&pb), covers, "{a} covers {b}");
            assert_eq!(pa.overlaps(&pb), overlaps, "{a} overlaps {b}");
            assert_eq!(pb.overlaps(&pa), overlaps, "{b} overlaps {a}");
        }
    }

    #[test]
    fn tool_pattern_never_matches_a_path_request() {
        let p = parse_pattern("Tool(a prog run *)").unwrap();
        for req in [
            Request::Read(Path::new("/sentinel-674-p")),
            Request::Write(Path::new("/sentinel-674-p")),
        ] {
            for side in [Side::Allow, Side::Deny] {
                assert_eq!(p.matches_req(&req, None, side), Ok(false));
            }
        }
    }

    #[test]
    fn path_pattern_never_matches_a_tool_request() {
        let call = tool_call("a", "prog", &["x"]);
        for spec in ["Read(/**)", "Write(/**)"] {
            let p = parse_pattern(spec).unwrap();
            for side in [Side::Allow, Side::Deny] {
                assert_eq!(p.matches_req(&Request::Tool(&call), None, side), Ok(false));
            }
        }
    }

    #[test]
    fn tool_request_matches_on_entry_program_and_argv() {
        let p = parse_pattern("Tool(a prog build *)").unwrap();
        for side in [Side::Allow, Side::Deny] {
            let hit = |c: &ToolCall| p.matches_req(&Request::Tool(c), None, side).unwrap();
            assert!(hit(&tool_call("a", "prog", &["build", "x"])));
            assert!(!hit(&tool_call("b", "prog", &["build", "x"])));
            assert!(!hit(&tool_call("a", "other", &["build", "x"])));
            assert!(!hit(&tool_call("a", "prog", &["test", "x"])));
        }
    }

    #[test]
    fn tool_request_evaluates_without_a_home() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(a prog run *)\", \"Read(~/**)\"]\n",
        )
        .unwrap();
        let call = tool_call("a", "prog", &["run", "sentinel-674-x"]);
        assert_eq!(
            p.evaluate3(&Request::Tool(&call), None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Tool(a prog run *)".into()
            })
        );
    }

    #[test]
    fn effective_lists_are_the_lists_the_pdp_evaluates() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(e p a *)\"]\n  deny: [\"Tool(e p a b)\"]\nsubjects:\n  alice:\n    permissions:\n      allow: [\"Tool(e p c *)\"]\n      deny: [\"Tool(e p c d)\"]\nroles:\n  user:\n    permissions:\n      allow: [\"Tool(e p r *)\"]\n      deny: [\"Tool(e p r s)\"]\n",
        )
        .unwrap();
        let alice = p.subjects["alice"].permissions.as_ref().unwrap();
        let user = p.role_permissions("user").unwrap();
        let right = crate::tasks_right().unwrap();
        fn same(stage: &Stage<'_>, (deny, allow): (DenyLists<'_>, AllowLists<'_>)) -> bool {
            let slices = |l: &[Option<SourcedList<'_>>]| -> Vec<*const [Pattern]> {
                l.iter()
                    .flatten()
                    .map(|l| std::ptr::from_ref(l.patterns))
                    .collect()
            };
            let ptrs = |l: &[&[Pattern]]| -> Vec<*const [Pattern]> {
                l.iter().map(|p| std::ptr::from_ref(*p)).collect()
            };
            ptrs(&stage.deny) == slices(&deny) && ptrs(&stage.allow) == slices(&allow)
        }

        let site = p.effective_lists(None, None, None);
        assert!(site.right.is_none());
        assert!(same(&site.floored, p.lists(None, None)));
        assert_eq!(site.floored.allow, [p.allow.as_slice()]);
        assert_eq!(site.floored.deny, [p.deny.as_slice()]);

        let replacing = p.effective_lists(None, Some(alice), None);
        assert!(replacing.right.is_none());
        assert!(same(&replacing.floored, p.lists(Some(alice), None)));
        assert_eq!(replacing.floored.allow, [alice.allow.as_slice()]);
        assert_eq!(
            replacing.floored.deny,
            [p.deny.as_slice(), alice.deny.as_slice()]
        );

        let role = p.effective_lists(None, None, Some(user));
        assert!(same(&role.floored, p.lists(None, Some(user))));
        assert_eq!(
            role.floored.allow,
            [p.allow.as_slice(), user.allow.as_slice()]
        );
        assert_eq!(role.floored.deny, [p.deny.as_slice(), user.deny.as_slice()]);
        assert!(std::ptr::eq(role.floored.allow[1], user.allow.as_slice()));
        assert!(std::ptr::eq(role.floored.deny[1], user.deny.as_slice()));

        let both = p.effective_lists(None, Some(alice), Some(user));
        assert!(same(&both.floored, p.lists(Some(alice), Some(user))));
        assert_eq!(
            both.floored.allow,
            [alice.allow.as_slice(), user.allow.as_slice()]
        );
        assert_eq!(
            both.floored.deny,
            [
                p.deny.as_slice(),
                alice.deny.as_slice(),
                user.deny.as_slice()
            ]
        );

        let unlisted = p.effective_lists(None, None, p.role_permissions("admin"));
        assert_eq!(unlisted, site);

        let agent = p.effective_lists(Some(&right), Some(alice), None);
        let r = agent.right.as_ref().unwrap();
        assert!(same(r, p.right_lists(&right)));
        assert_eq!(r.allow, [right.allow.as_slice()]);
        assert_eq!(r.deny, [p.deny.as_slice()]);
        assert!(same(&agent.floored, p.lists(Some(alice), None)));
    }

    const ROLE_TOOLS: &str = "schema_version: 1\npermissions:\n  allow: [\"Tool(e p a *)\"]\n  deny: []\nroles:\n  user:\n    permissions:\n      allow: [\"Tool(e p r *)\"]\n      deny: [\"Tool(e p a b)\"]\n";

    #[test]
    fn role_permissions_accept_tool_only() {
        let p = parse_authz(ROLE_TOOLS).unwrap();
        let user = p.role_permissions("user").unwrap();
        assert_eq!(user.allow_sources(), ["Tool(e p r *)"]);
        assert_eq!(user.deny_sources(), ["Tool(e p a b)"]);
        assert!(matches!(user.allow[..], [Pattern::Tool(_)]));
        assert!(matches!(user.deny[..], [Pattern::Tool(_)]));
        assert_eq!(p.action_grants["user"].allow, []);
        assert_eq!(p.role_permissions("admin"), None);

        for (list, entry) in [("allow", "Read(~/**)"), ("deny", "Write(~/x/**)")] {
            let body = format!(
                "{PREAMBLE}roles:\n  user:\n    permissions:\n      {list}: [\"{entry}\"]\n"
            );
            let e = parse_authz(&body).unwrap_err();
            assert_eq!(
                e,
                AuthzError::Yaml(format!(
                    "roles.user.permissions: `{entry}` is not a Tool(...) grant"
                ))
            );
        }
        let typo = format!("{PREAMBLE}roles:\n  user:\n    permissions:\n      alow: []\n");
        assert!(matches!(
            parse_authz(&typo).unwrap_err(),
            AuthzError::Config(ConfigError::UnknownKey { key, .. }) if key == "alow"
        ));
        for (body, message) in [
            (
                "    permissions: [\"Tool(e p a)\"]\n",
                "roles.user.permissions must be a map of allow/deny",
            ),
            (
                "    permissions:\n      allow: \"Tool(e p a)\"\n",
                "roles.user.permissions.allow must be a sequence",
            ),
            (
                "    permissions:\n      deny: 7\n",
                "roles.user.permissions.deny must be a sequence",
            ),
            (
                "    permissions:\n      allow: [7]\n",
                "roles.user.permissions entries must be strings",
            ),
        ] {
            let e = parse_authz(&format!("{PREAMBLE}roles:\n  user:\n{body}")).unwrap_err();
            assert_eq!(e, AuthzError::Yaml(message.into()), "{body}");
        }
        let bad =
            format!("{PREAMBLE}roles:\n  user:\n    permissions:\n      allow: [\"Tool(e)\"]\n");
        assert!(matches!(
            parse_authz(&bad).unwrap_err(),
            AuthzError::BadPattern(_)
        ));
    }

    #[test]
    fn a_role_permission_edit_changes_the_roles_section() {
        let a = parse_authz(ROLE_TOOLS).unwrap();
        let b = parse_authz(&ROLE_TOOLS.replace("Tool(e p r *)", "Tool(e p r x)")).unwrap();
        assert_ne!(a.section_canonical("roles"), b.section_canonical("roles"));
        assert_eq!(
            a.section_canonical("permissions"),
            b.section_canonical("permissions")
        );
    }

    #[test]
    fn role_lists_join_the_allow_in_force_and_the_deny() {
        let p = parse_authz(&format!(
            "{ROLE_TOOLS}subjects:\n  alice:\n    permissions:\n      allow: [\"Tool(e p c *)\"]\n"
        ))
        .unwrap();
        let alice = p.subjects["alice"].permissions.as_ref();
        let eval = |subject, role: Option<&str>, argv: &[&str]| {
            p.evaluate_tool_floored(
                subject,
                role.and_then(|r| p.role_permissions(r)),
                &tool_call("e", "p", argv),
                Fold::None,
            )
            .unwrap()
        };
        let allow = |source: &str| Match3::AllowMatch {
            source: source.into(),
        };
        assert_eq!(
            eval(None, Some("user"), &["r", "1"]),
            allow("Tool(e p r *)")
        );
        assert_eq!(eval(None, None, &["r", "1"]), Match3::NoMatch);
        assert_eq!(eval(None, Some("admin"), &["r", "1"]), Match3::NoMatch);
        assert_eq!(
            eval(None, Some("user"), &["a", "1"]),
            allow("Tool(e p a *)")
        );
        assert_eq!(
            eval(None, Some("user"), &["a", "b"]),
            Match3::DenyMatch {
                source: "Tool(e p a b)".into()
            }
        );
        assert_eq!(eval(None, None, &["a", "b"]), allow("Tool(e p a *)"));
        assert_eq!(
            eval(alice, Some("user"), &["r", "1"]),
            allow("Tool(e p r *)")
        );
        assert_eq!(
            eval(alice, Some("user"), &["c", "1"]),
            allow("Tool(e p c *)")
        );
        assert_eq!(eval(alice, Some("user"), &["a", "1"]), Match3::NoMatch);
        let right = crate::tasks_right().unwrap();
        assert_eq!(
            p.evaluate3_agent(
                &right,
                None,
                &Request::Tool(&tool_call("e", "p", &["r", "1"])),
                None,
                Fold::None
            ),
            Ok(AgentMatch::Floored(Match3::NoMatch))
        );
    }

    #[test]
    fn tool_deny_beats_tool_allow_in_evaluate3_floored() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(a prog run *)\"]\n  deny: [\"Tool(a prog run build *)\"]\n",
        )
        .unwrap();
        let denied = tool_call("a", "prog", &["run", "build", "sentinel-674-x"]);
        let allowed = tool_call("a", "prog", &["run", "sentinel-674-x"]);
        assert_eq!(
            p.evaluate3_floored(None, &Request::Tool(&denied), None, Fold::None),
            Ok(Match3::DenyMatch {
                source: "Tool(a prog run build *)".into()
            })
        );
        assert_eq!(
            p.evaluate3_floored(None, &Request::Tool(&allowed), None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Tool(a prog run *)".into()
            })
        );
    }

    #[test]
    fn an_unresolved_bound_in_a_deny_fails_closed() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(e git checkout *)\"]\n  deny: [\"Tool(e git checkout {git.base})\"]\nsubjects:\n  s:\n    permissions:\n      allow: [\"Tool(e git checkout *)\"]\n      deny: [\"Tool(e git status {git.base})\"]\n",
        )
        .unwrap();
        let checkout = tool_call("e", "git", &["checkout", "sentinel-674-main"]);
        let denied = Ok(Match3::DenyMatch {
            source: "Tool(e git checkout {git.base})".into(),
        });
        assert_eq!(
            p.evaluate3_floored(None, &Request::Tool(&checkout), None, Fold::None),
            denied
        );
        let own = p.subjects["s"].permissions.as_ref().unwrap();
        assert_eq!(
            p.evaluate3_floored(Some(own), &Request::Tool(&checkout), None, Fold::None),
            denied
        );
        let status = tool_call("e", "git", &["status", "x"]);
        assert_eq!(
            p.evaluate3_floored(Some(own), &Request::Tool(&status), None, Fold::None),
            Ok(Match3::DenyMatch {
                source: "Tool(e git status {git.base})".into(),
            })
        );
        assert_eq!(
            p.evaluate3_agent(own, None, &Request::Tool(&checkout), None, Fold::None),
            Ok(AgentMatch::Floored(Match3::DenyMatch {
                source: "Tool(e git checkout {git.base})".into(),
            }))
        );
    }

    #[test]
    fn an_unresolved_bound_in_an_allow_never_matches() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(e git checkout {git.base})\"]\n",
        )
        .unwrap();
        let call = tool_call("e", "git", &["checkout", "sentinel-674-main"]);
        assert_eq!(
            p.evaluate3_floored(None, &Request::Tool(&call), None, Fold::None),
            Ok(Match3::NoMatch)
        );
        let mut bound = call.clone();
        let mut b = Bound::empty();
        b.insert("git.base", "sentinel-674-main");
        bound.bound = vec![b];
        assert_eq!(
            p.evaluate3_floored(None, &Request::Tool(&bound), None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Tool(e git checkout {git.base})".into(),
            })
        );
        let mut b = Bound::empty();
        b.insert("git.base", "other");
        bound.bound = vec![b];
        assert_eq!(
            p.evaluate3_floored(None, &Request::Tool(&bound), None, Fold::None),
            Ok(Match3::NoMatch)
        );
    }

    fn review_call(change: &str, base: &str) -> ToolCall {
        let mut call = tool_call("e", "gh", &["pr", "review", change, "-R", base]);
        call.bound = [("o/a", "1"), ("o/b", "2")]
            .iter()
            .map(|(base, change)| {
                let mut b = Bound::empty();
                b.insert("git.base", base);
                b.insert("git.change", change);
                b
            })
            .collect();
        call
    }

    #[test]
    fn a_tool_deny_with_placeholders_overrides_per_binding() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(e gh pr review *)\"]\n  deny: [\"Tool(e gh pr review {git.change} -R {git.base})\"]\n",
        )
        .unwrap();
        let eval = |change: &str, base: &str| {
            p.evaluate3(&Request::Tool(&review_call(change, base)), None, Fold::None)
                .unwrap()
        };
        let allowed = Match3::AllowMatch {
            source: "Tool(e gh pr review *)".into(),
        };
        let denied = Match3::DenyMatch {
            source: "Tool(e gh pr review {git.change} -R {git.base})".into(),
        };
        assert_eq!(eval("2", "o/a"), allowed);
        assert_eq!(eval("2", "o/b"), denied);
        assert_eq!(eval("1", "o/a"), denied);
        assert_eq!(eval("1", "o/b"), allowed);
        let mut unbound = review_call("2", "o/a");
        unbound.bound = Vec::new();
        assert_eq!(
            p.evaluate3(&Request::Tool(&unbound), None, Fold::None),
            Ok(denied)
        );
    }

    #[test]
    fn a_tool_allow_with_placeholders_matches_per_binding() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Tool(e gh pr review {git.change} -R {git.base})\"]\n",
        )
        .unwrap();
        let eval = |change: &str, base: &str| {
            p.evaluate3(&Request::Tool(&review_call(change, base)), None, Fold::None)
                .unwrap()
        };
        let allowed = Match3::AllowMatch {
            source: "Tool(e gh pr review {git.change} -R {git.base})".into(),
        };
        assert_eq!(eval("2", "o/a"), Match3::NoMatch);
        assert_eq!(eval("2", "o/b"), allowed);
        assert_eq!(eval("1", "o/a"), allowed);
        assert_eq!(eval("1", "o/b"), Match3::NoMatch);
    }

    #[test]
    fn tool_allow_in_agent_policy_matches_in_evaluate3_agent() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: []\nsubjects:\n  right:\n    permissions:\n      allow: [\"Tool(a prog run *)\"]\n",
        )
        .unwrap();
        let right = p.subjects["right"].permissions.as_ref().unwrap();
        let call = tool_call("a", "prog", &["run", "sentinel-674-x"]);
        assert_eq!(
            p.evaluate3_agent(right, None, &Request::Tool(&call), None, Fold::None),
            Ok(AgentMatch::Right {
                source: "Tool(a prog run *)".into()
            })
        );
    }

    #[test]
    fn the_site_deny_is_a_floor_under_a_subject_set() {
        let site = "permissions:\n  allow: [\"Read(~/**)\", \"Read(/srv/site/**)\"]\n  deny: [\"Read(~/.ssh/**)\"]\n";
        let p = parse_authz(&format!(
            "schema_version: 1\n{site}subjects:\n  alice:\n    permissions:\n      allow: [\"Read(~/**)\"]\n      deny: [\"Read(~/b/**)\"]\n"
        ))
        .unwrap();
        let s = p.subjects["alice"].permissions.as_ref();
        let home = Some(Path::new("/home/a"));
        let eval = |path: &str| {
            p.evaluate3_floored(s, &Request::Read(Path::new(path)), home, Fold::None)
                .unwrap()
        };
        assert_eq!(
            eval("/home/a/.ssh/k"),
            Match3::DenyMatch {
                source: "Read(~/.ssh/**)".into()
            }
        );
        assert_eq!(
            eval("/home/a/b/x"),
            Match3::DenyMatch {
                source: "Read(~/b/**)".into()
            }
        );
        assert_eq!(
            eval("/home/a/a"),
            Match3::AllowMatch {
                source: "Read(~/**)".into()
            }
        );
        assert_eq!(eval("/srv/site/f"), Match3::NoMatch);
        assert_eq!(
            p.evaluate3_floored(
                None,
                &Request::Read(Path::new("/srv/site/f")),
                home,
                Fold::None
            ),
            p.evaluate3(&Request::Read(Path::new("/srv/site/f")), home, Fold::None)
        );
        assert_eq!(
            p.evaluate3(&Request::Read(Path::new("/srv/site/f")), home, Fold::None)
                .unwrap(),
            Match3::AllowMatch {
                source: "Read(/srv/site/**)".into()
            }
        );
    }

    #[test]
    fn the_floored_subtree_and_unbound_home_follow_the_consulted_lists() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: [\"Write(~/**)\"]\n  deny: [\"Write(/etc/**)\"]\nsubjects:\n  alice:\n    permissions:\n      allow: [\"Write(/srv/a/**)\"]\n",
        )
        .unwrap();
        let s = p.subjects["alice"].permissions.as_ref();
        assert_eq!(
            p.evaluate_write_subtree_floored(s, Path::new("/srv/a/d"), None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Write(/srv/a/**)".into()
            })
        );
        assert_eq!(
            p.evaluate_write_subtree_floored(s, Path::new("/etc/x"), None, Fold::None),
            Ok(Match3::DenyMatch {
                source: "Write(/etc/**)".into()
            })
        );
        assert_eq!(
            p.evaluate_write_subtree_floored(None, Path::new("/srv/a/d"), None, Fold::None),
            Err(HomeUnbound)
        );
        assert_eq!(
            p.evaluate_write_subtree(Path::new("/srv/a/d"), None, Fold::None),
            Err(HomeUnbound)
        );
    }

    #[test]
    fn subjects_section_joins_the_canonical_hash() {
        let a = subj("subjects:\n  alice:\n    actions:\n      allow: [\"fs.read\"]\n    models:\n      allow: [\"openai/m\"]\n").unwrap();
        let b = subj("subjects:\n  alice:\n    models:\n      allow:   # c\n        - \"openai/m\"\n    actions:\n      allow: [\"fs.read\"]\n").unwrap();
        let c = subj("subjects:\n  alice:\n    actions:\n      allow: [\"fs.write\"]\n    models:\n      allow: [\"openai/m\"]\n").unwrap();
        assert!(a.section_canonical("subjects").is_some());
        assert_eq!(
            a.section_canonical("subjects"),
            b.section_canonical("subjects")
        );
        assert_ne!(
            a.section_canonical("subjects"),
            c.section_canonical("subjects")
        );
    }

    fn mount_policy(allow: &str, deny: &str) -> AuthzPolicy {
        parse_authz(&format!(
            "schema_version: 1\npermissions:\n  allow: [{allow}]\n  deny: [{deny}]\n"
        ))
        .unwrap()
    }

    #[test]
    fn mount_deny_beneath_is_not_a_refusal() {
        let p = mount_policy("\"Read(/w/**)\"", "\"Read(/w/secret/**)\"");
        let w = Path::new("/w");
        assert_eq!(
            p.evaluate_mount_floored(None, MountSide::Read, w, None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Read(/w/**)".into()
            })
        );
        assert_eq!(
            p.mount_masks(None, None, MountSide::Read, w, None, Fold::None),
            Ok(vec!["/w/secret/**".to_string()])
        );
    }

    #[test]
    fn mount_deny_on_root_refuses() {
        for (deny, root) in [("Read(/w)", "/w"), ("Read(/w/**)", "/w/x")] {
            let p = mount_policy("\"Read(/w/**)\"", &format!("\"{deny}\""));
            assert_eq!(
                p.evaluate_mount_floored(None, MountSide::Read, Path::new(root), None, Fold::None),
                Ok(Match3::DenyMatch {
                    source: deny.into()
                }),
                "{deny} {root}"
            );
        }
    }

    #[test]
    fn mount_needs_a_covering_allow() {
        let p = mount_policy("\"Read(/w/*.rs)\"", "");
        assert_eq!(
            p.evaluate_mount_floored(None, MountSide::Read, Path::new("/w"), None, Fold::None),
            Ok(Match3::NoMatch)
        );
    }

    #[test]
    fn mount_write_side_reads_write_patterns() {
        let p = mount_policy("\"Read(/w/**)\", \"Write(/w/**)\"", "\"Write(/w/out/**)\"");
        let w = Path::new("/w");
        assert_eq!(
            p.mount_masks(None, None, MountSide::Write, w, None, Fold::None),
            Ok(vec!["/w/out/**".to_string()])
        );
        assert_eq!(
            p.mount_masks(None, None, MountSide::Read, w, None, Fold::None),
            Ok(Vec::new())
        );
        assert_eq!(
            p.evaluate_mount_floored(None, MountSide::Write, w, None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Write(/w/**)".into()
            })
        );
        assert_eq!(
            p.evaluate_mount_floored(
                None,
                MountSide::Write,
                Path::new("/w/out"),
                None,
                Fold::None
            ),
            Ok(Match3::DenyMatch {
                source: "Write(/w/out/**)".into()
            })
        );
    }

    #[test]
    fn mount_masks_tilde_expands() {
        let p = mount_policy("\"Read(~/w/**)\"", "\"Read(~/w/.env)\"");
        assert_eq!(
            p.mount_masks(
                None,
                None,
                MountSide::Read,
                Path::new("/h/w"),
                Some(Path::new("/h")),
                Fold::None
            ),
            Ok(vec!["/h/w/.env".to_string()])
        );
    }

    #[test]
    fn mount_masks_unbound_home_is_an_error() {
        let p = mount_policy("\"Read(~/w/**)\"", "\"Read(~/w/.env)\"");
        assert_eq!(
            p.mount_masks(
                None,
                None,
                MountSide::Read,
                Path::new("/h/w"),
                None,
                Fold::None
            ),
            Err(HomeUnbound)
        );
        assert_eq!(
            p.evaluate_mount_floored(None, MountSide::Read, Path::new("/h/w"), None, Fold::None),
            Err(HomeUnbound)
        );
    }

    #[test]
    fn mount_masks_are_deduplicated_and_sorted() {
        let p = mount_policy(
            "\"Read(/w/**)\"",
            "\"Read(/w/z/**)\", \"Read(/w/a)\", \"Read(/w//z/**)\", \"Read(/other/**)\"",
        );
        assert_eq!(
            p.mount_masks(
                None,
                None,
                MountSide::Read,
                Path::new("/w"),
                None,
                Fold::None
            ),
            Ok(vec!["/w/a".to_string(), "/w/z/**".to_string()])
        );
    }

    #[test]
    fn mount_masks_right_keeps_the_floor() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: []\n  deny: [\"Read(/**/.env)\"]\nsubjects:\n  right:\n    permissions:\n      allow: [\"Read(/a/tasks/**)\"]\n  agent:\n    permissions:\n      allow: [\"Read(/a/**)\"]\n      deny: [\"Read(/a/tasks/users/u1/build/**)\"]\n",
        )
        .unwrap();
        let right = p.subjects["right"].permissions.as_ref().unwrap();
        let agent = p.subjects["agent"].permissions.as_ref();
        let root = Path::new("/a/tasks/users/u1");
        assert_eq!(
            p.evaluate_mount_agent(right, agent, MountSide::Read, root, None, Fold::None),
            Ok(AgentMatch::Right {
                source: "Read(/a/tasks/**)".into()
            })
        );
        assert_eq!(
            p.mount_masks(Some(right), agent, MountSide::Read, root, None, Fold::None),
            Ok(vec!["/**/.env".to_string()])
        );
        assert_eq!(
            p.mount_masks(None, agent, MountSide::Read, root, None, Fold::None),
            Ok(vec![
                "/**/.env".to_string(),
                "/a/tasks/users/u1/build/**".to_string()
            ])
        );
        let notes = Path::new("/a/notes");
        assert_eq!(
            p.evaluate_mount_agent(right, agent, MountSide::Read, notes, None, Fold::None),
            Ok(AgentMatch::Floored(Match3::AllowMatch {
                source: "Read(/a/**)".into()
            }))
        );
        assert_eq!(
            p.mount_masks(
                Some(right),
                agent,
                MountSide::Read,
                Path::new("/a/tasks/users/u1/build"),
                None,
                Fold::None
            ),
            Ok(vec!["/**/.env".to_string()])
        );
    }

    fn deny_at(p: &AuthzPolicy, path: &str, home: Option<&str>, fold: Fold) -> Match3 {
        p.evaluate3(&Request::Read(Path::new(path)), home.map(Path::new), fold)
            .unwrap()
    }

    fn denied(deny: &str) -> Match3 {
        Match3::DenyMatch {
            source: deny.into(),
        }
    }

    #[test]
    fn a_deny_matches_a_case_variant_through_the_folded_home() {
        let p = mount_policy("\"Read(/**)\"", "\"Read(~/.ssh/**)\"");
        let (home, path) = (Some("/Users/Alex"), "/users/alex/.SSH/id_rsa");
        assert_eq!(
            deny_at(&p, path, home, Fold::Case),
            denied("Read(~/.ssh/**)")
        );
        assert_eq!(
            deny_at(&p, path, home, Fold::None),
            Match3::AllowMatch {
                source: "Read(/**)".into()
            }
        );
    }

    #[test]
    fn a_deny_matches_the_firmlink_and_private_spellings() {
        let p = mount_policy("\"Read(/**)\"", "\"Read(/etc/shadow)\"");
        for path in [
            "/private/etc/shadow",
            "/System/Volumes/Data/private/etc/shadow",
        ] {
            assert_eq!(
                deny_at(&p, path, None, Fold::Case),
                denied("Read(/etc/shadow)"),
                "{path}"
            );
            assert_ne!(
                deny_at(&p, path, None, Fold::None),
                denied("Read(/etc/shadow)"),
                "{path}"
            );
        }
    }

    #[test]
    fn a_deny_matches_its_written_spelling_under_every_fold() {
        let p = mount_policy("\"Read(/**)\"", "\"Read(/srv/Re*)\"");
        let nfd = "/srv/Re\u{301}sume\u{301}";
        for fold in [Fold::None, Fold::Case] {
            assert_eq!(
                deny_at(&p, nfd, None, fold),
                denied("Read(/srv/Re*)"),
                "{fold:?}"
            );
        }
    }

    #[test]
    fn an_allow_does_not_fold() {
        let p = mount_policy("\"Read(/Users/me/proj/**)\"", "");
        assert_eq!(
            deny_at(&p, "/Users/me/PROJ/x", None, Fold::Case),
            Match3::NoMatch
        );
        assert_eq!(
            p.evaluate_mount_floored(
                None,
                MountSide::Read,
                Path::new("/Users/me/PROJ"),
                None,
                Fold::Case
            ),
            Ok(Match3::NoMatch)
        );
    }

    #[test]
    fn a_mount_mask_is_found_through_the_fold_and_keeps_its_spelling() {
        let p = mount_policy("\"Read(/users/me/**)\"", "\"Read(~/.SSH/**)\"");
        let (root, home) = (Path::new("/users/me"), Some(Path::new("/Users/Me")));
        assert_eq!(
            p.mount_masks(None, None, MountSide::Read, root, home, Fold::Case),
            Ok(vec!["/Users/Me/.SSH/**".to_string()])
        );
        assert_eq!(
            p.mount_masks(None, None, MountSide::Read, root, home, Fold::None),
            Ok(vec![])
        );
        assert_eq!(
            p.evaluate_mount_floored(
                None,
                MountSide::Read,
                Path::new("/users/me/.ssh"),
                home,
                Fold::Case
            ),
            Ok(denied("Read(~/.SSH/**)"))
        );
    }

    #[test]
    fn a_subtree_deny_intersects_through_the_mapped_roots() {
        let p = mount_policy("\"Write(/**)\"", "\"Write(/tmp/w/keep)\"");
        let root = Path::new("/private/tmp/w");
        assert_eq!(
            p.evaluate_write_subtree(root, None, Fold::Case),
            Ok(denied("Write(/tmp/w/keep)"))
        );
        assert_eq!(
            p.evaluate_write_subtree(root, None, Fold::None),
            Ok(Match3::AllowMatch {
                source: "Write(/**)".into()
            })
        );
    }

    #[test]
    fn a_non_utf8_path_never_matches_a_deny_under_either_fold() {
        use std::os::unix::ffi::OsStrExt;
        let p = mount_policy("", "\"Read(/**)\"");
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/x/\xff"));
        for fold in [Fold::None, Fold::Case] {
            assert_eq!(
                p.evaluate3(&Request::Read(path), None, fold),
                Ok(Match3::NoMatch)
            );
        }
    }

    #[test]
    fn a_subtree_spans_every_mapped_root_it_holds() {
        let p = mount_policy(
            "\"Read(/**)\", \"Write(/**)\"",
            "\"Write(/etc/x)\", \"Read(/etc/shadow)\"",
        );
        for root in ["/private", "/System/Volumes"] {
            let root = Path::new(root);
            assert_eq!(
                p.evaluate_write_subtree(root, None, Fold::Case),
                Ok(denied("Write(/etc/x)")),
                "{root:?}"
            );
            assert_eq!(
                p.evaluate_write_subtree(root, None, Fold::None),
                Ok(Match3::AllowMatch {
                    source: "Write(/**)".into()
                }),
                "{root:?}"
            );
        }
        let root = Path::new("/private");
        assert_eq!(
            p.mount_masks(None, None, MountSide::Read, root, None, Fold::Case),
            Ok(vec!["/etc/shadow".to_string()])
        );
        assert_eq!(
            p.mount_masks(None, None, MountSide::Read, root, None, Fold::None),
            Ok(vec![])
        );
    }

    #[test]
    fn the_agent_paths_carry_the_fold() {
        let p = parse_authz(
            "schema_version: 1\npermissions:\n  allow: []\n  deny: [\"Read(~/tasks/Blocked/**)\", \"Write(~/tasks/Blocked/**)\"]\nsubjects:\n  right:\n    permissions:\n      allow: [\"Read(~/tasks/**)\", \"Write(~/tasks/**)\"]\n  sub:\n    permissions:\n      allow: [\"Read(~/**)\", \"Write(~/**)\"]\n      deny: [\"Read(~/Notes/**)\", \"Write(~/Notes/**)\", \"Read(~/tasks/blocked/own)\"]\n",
        )
        .unwrap();
        let right = p.subjects["right"].permissions.as_ref().unwrap();
        let sub = p.subjects["sub"].permissions.as_ref();
        let h = Some(Path::new("/h/a"));
        let (blocked, notes) = (Path::new("/h/a/tasks/blocked"), Path::new("/h/a/notes"));
        let site = |s: &str| AgentMatch::Floored(denied(s));
        let by_right = |s: &str| AgentMatch::Right { source: s.into() };
        let floored_allow = |s: &str| AgentMatch::Floored(Match3::AllowMatch { source: s.into() });
        let cases: [(Fold, [AgentMatch; 4]); 2] = [
            (
                Fold::Case,
                [
                    site("Write(~/tasks/Blocked/**)"),
                    site("Read(~/tasks/Blocked/**)"),
                    AgentMatch::Floored(denied("Write(~/Notes/**)")),
                    AgentMatch::Floored(denied("Read(~/Notes/**)")),
                ],
            ),
            (
                Fold::None,
                [
                    by_right("Write(~/tasks/**)"),
                    by_right("Read(~/tasks/**)"),
                    floored_allow("Write(~/**)"),
                    floored_allow("Read(~/**)"),
                ],
            ),
        ];
        for (fold, [sub_blocked, mount_blocked, sub_notes, mount_notes]) in cases {
            assert_eq!(
                p.evaluate_write_subtree_agent(right, sub, blocked, h, fold),
                Ok(sub_blocked),
                "{fold:?}"
            );
            assert_eq!(
                p.evaluate_mount_agent(right, sub, MountSide::Read, blocked, h, fold),
                Ok(mount_blocked),
                "{fold:?}"
            );
            assert_eq!(
                p.evaluate_write_subtree_agent(right, sub, notes, h, fold),
                Ok(sub_notes),
                "{fold:?}"
            );
            assert_eq!(
                p.evaluate_mount_agent(right, sub, MountSide::Read, notes, h, fold),
                Ok(mount_notes),
                "{fold:?}"
            );
        }
        let masks = |fold| p.mount_masks(Some(right), sub, MountSide::Read, blocked, h, fold);
        assert!(masks(Fold::Case)
            .unwrap()
            .contains(&"/h/a/tasks/blocked/own".to_string()));
        assert!(!masks(Fold::None)
            .unwrap()
            .contains(&"/h/a/tasks/blocked/own".to_string()));
    }

    #[test]
    fn a_deny_meets_every_spelling_and_every_alias() {
        let p = mount_policy(
            "\"Read(/**)\"",
            "\"Read(/srv/Re*)\", \"Read(/System/Volumes/**)\"",
        );
        assert_eq!(
            deny_at(&p, "/srv/r\u{e9}sum\u{e9}", None, Fold::Case),
            denied("Read(/srv/Re*)")
        );
        assert_eq!(
            deny_at(&p, "/Users/a/secret", None, Fold::Case),
            denied("Read(/System/Volumes/**)")
        );
        assert_eq!(
            p.evaluate_mount_floored(
                None,
                MountSide::Read,
                Path::new("/Users/a"),
                None,
                Fold::Case
            ),
            Ok(denied("Read(/System/Volumes/**)"))
        );
    }
}
