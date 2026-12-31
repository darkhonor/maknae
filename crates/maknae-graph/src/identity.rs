use crate::baseline::{BaselineLayer, ATTR_MOVED_FROM, BASELINE_SOURCE_KEY, INSTANCE_KEY};
use crate::control::ControlLayer;
use crate::graph::{Graph, GraphBuilder, GraphError};
use crate::kernel::{
    agent_key, ADMIN, ADVERSARY, AGENT, ATTR_ALIASES, ATTR_BASE, ATTR_CONFLICTS, ATTR_LIVE,
    ATTR_NAME, ATTR_SHA384, ATTR_UID, ATTR_VALUE, BINDS, CLASSIFICATION_SYSTEM, CONFIG_SOURCE,
    CONTAINED, CONTAINMENT, DECLARED_BY, DECLARES, ENROLLS, INSTANCE, LEVEL, LEVEL_OF, PART_OF,
    ROLE, SCHEMA, SECTION, SUBJECT, SYNC_BASE, VOCABULARY_SOURCE_KEY,
};
use crate::record::{
    AttrValue, Attrs, EdgeId, EdgeKind, EdgeRecord, GraphSpace, NodeId, NodeKind, NodeRecord,
    Provenance, ProvenanceKind,
};
use crate::schema::CompiledSet;
use crate::sync::SyncBase;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectEntry {
    pub uid: u32,
    pub name: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdentityLayer {
    pub source: String,
    pub label: String,
    pub bindings_sha384: Option<[u8; 48]>,
    pub subjects: Vec<SubjectEntry>,
    /// Adversary names, with the contained uid each last resolved to, other than the
    /// name a contained subject carries itself.
    pub aliases: BTreeMap<String, u32>,
    pub agents: BTreeMap<String, u32>,
}

impl IdentityLayer {
    /// Every `adversary:` name with the uid it last resolved to.
    pub fn claims(&self) -> BTreeMap<String, u32> {
        let mut out = self.aliases.clone();
        for s in &self.subjects {
            if s.role == ADVERSARY && s.name != subject_key(s.uid) {
                out.entry(s.name.clone()).or_insert(s.uid);
            }
        }
        out
    }

    /// `self` holding exactly `claims`.
    pub fn with_claims(mut self, claims: BTreeMap<String, u32>) -> Self {
        self.aliases = claims
            .into_iter()
            .filter(|(n, u)| {
                !self
                    .subjects
                    .iter()
                    .any(|s| s.uid == *u && s.role == ADVERSARY && s.name == *n)
            })
            .collect();
        self
    }
}

/// The adversary names a contained subject node records: its own name, unless it is a
/// `uid:` entry, then its aliases.
pub fn claim_names(n: &NodeRecord) -> Vec<String> {
    let own = match n.attrs.get(ATTR_NAME) {
        Some(AttrValue::Str(s)) if *s != n.key => Some(s.clone()),
        _ => None,
    };
    let aliases = match n.attrs.get(ATTR_ALIASES) {
        Some(AttrValue::Str(s)) => s.split(',').map(str::to_string).collect(),
        _ => Vec::new(),
    };
    own.into_iter().chain(aliases).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    pub layer: IdentityLayer,
    pub vocabulary_sha384: Option<[u8; 48]>,
    pub unbound: Vec<u32>,
    pub baseline: Option<BaselineLayer>,
    pub sync: Option<SyncBase>,
    pub control: ControlLayer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    Graph(GraphError),
    BadAttr { node: u64, attr: &'static str },
    UnknownRole(String),
    Ambiguous { node: u64, what: &'static str },
    BaselineAttr { node: u64, attr: &'static str },
    BaselineAmbiguous { node: u64, what: &'static str },
    LabelMismatch(String),
    Alias(String),
    SyncAttr { node: u64, attr: &'static str },
    SyncAmbiguous { node: u64, what: &'static str },
    ControlAttr { node: u64, attr: &'static str },
    ControlAmbiguous { node: u64, what: &'static str },
    AgentAdmin(String),
    AgentUnbound(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Graph(e) => write!(f, "identity layer: {e}"),
            Self::BadAttr { node, attr } => write!(
                f,
                "identity layer: node {node} lacks a valid `{attr}` attribute"
            ),
            Self::BaselineAttr { node, attr } => {
                write!(f, "baseline: node {node} lacks a valid `{attr}` attribute")
            }
            Self::BaselineAmbiguous { node, what } => {
                write!(f, "baseline: node {node} is ambiguous: {what}")
            }
            Self::SyncAttr { node, attr } => {
                write!(f, "sync base: node {node} lacks a valid `{attr}` attribute")
            }
            Self::SyncAmbiguous { node, what } => {
                write!(f, "sync base: node {node} is ambiguous: {what}")
            }
            Self::ControlAttr { node, attr } => write!(
                f,
                "control layer: node {node} lacks a valid `{attr}` attribute"
            ),
            Self::ControlAmbiguous { node, what } => {
                write!(f, "control layer: node {node} is ambiguous: {what}")
            }
            Self::UnknownRole(r) => write!(f, "identity layer: role `{r}` is not compiled in"),
            Self::Ambiguous { node, what } => {
                write!(f, "identity layer: node {node} is ambiguous: {what}")
            }
            Self::LabelMismatch(key) => write!(
                f,
                "identity layer: compiled node `{key}` is labelled differently from the layer"
            ),
            Self::AgentAdmin(id) => write!(
                f,
                "identity layer: agent `{id}` is bound to admin; an agent never holds admin"
            ),
            Self::AgentUnbound(id) => {
                write!(f, "identity layer: agent `{id}` enrolls no bound subject")
            }
            Self::Alias(name) => write!(
                f,
                "identity layer: adversary name `{name}` does not name one contained subject"
            ),
        }
    }
}

impl std::error::Error for IdentityError {}

pub fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<[u8; 48]> {
    unhex_n(s)
}

pub(crate) fn unhex_n<const N: usize>(s: &str) -> Option<[u8; N]> {
    unhex_bytes(s)?.try_into().ok()
}

/// Whole bytes of lowercase hex, as `hex` writes them.
pub(crate) fn unhex_bytes(s: &str) -> Option<Vec<u8>> {
    let (pairs, odd) = s.as_bytes().as_chunks::<2>();
    if !odd.is_empty() || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(
        pairs
            .iter()
            .map(|[hi, lo]| (nibble(*hi) << 4) + nibble(*lo))
            .collect(),
    )
}

fn nibble(b: u8) -> u8 {
    match b {
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'0',
    }
}

pub fn subject_key(uid: u32) -> String {
    format!("uid:{uid}")
}

pub fn bindings_section_key(source: &str) -> String {
    format!("{source}#bindings")
}

fn containment_key(source: &str) -> String {
    format!("{source}#bindings.{ADVERSARY}")
}

pub(crate) struct Alloc {
    node: u64,
    edge: u64,
    revision: u64,
    prov: Provenance,
    label: String,
}

impl Alloc {
    pub(crate) fn node(&mut self, kind: NodeKind, key: String, attrs: Attrs) -> NodeRecord {
        self.node += 1;
        NodeRecord {
            id: NodeId(self.node),
            space: GraphSpace::Kernel,
            kind,
            key,
            label: self.label.clone(),
            provenance: self.prov,
            revision: self.revision,
            attrs,
        }
    }

    pub(crate) fn edge(&mut self, from: NodeId, kind: EdgeKind, to: NodeId) -> EdgeRecord {
        self.edge += 1;
        EdgeRecord {
            id: EdgeId(self.edge),
            space: GraphSpace::Kernel,
            from,
            to,
            kind,
            label: self.label.clone(),
            provenance: self.prov,
            revision: self.revision,
            attrs: Attrs::new(),
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "each layer of the graph is its own argument"
)]
pub fn build(
    layer: &IdentityLayer,
    baseline: Option<&BaselineLayer>,
    sync: Option<&SyncBase>,
    control: &ControlLayer,
    compiled: &CompiledSet,
    vocabulary_sha384: [u8; 48],
    revision: u64,
    initiator: ProvenanceKind,
) -> Result<Graph, IdentityError> {
    let mut a = Alloc {
        node: 0,
        edge: 0,
        revision,
        prov: Provenance {
            kind: initiator,
            transition: revision,
        },
        label: layer.label.clone(),
    };
    let mut b = GraphBuilder::new(GraphSpace::Kernel, revision);

    let source = a.node(CONFIG_SOURCE, layer.source.clone(), Attrs::new());
    let source_id = source.id;
    b = b.node(source);

    let mut vocab_attrs = Attrs::new();
    vocab_attrs.insert(ATTR_SHA384.into(), AttrValue::Str(hex(&vocabulary_sha384)));
    b = b.node(a.node(CONFIG_SOURCE, VOCABULARY_SOURCE_KEY.into(), vocab_attrs));

    let mut role_ids: BTreeMap<&str, NodeId> = BTreeMap::new();
    for c in compiled.iter() {
        let n = NodeRecord {
            label: c.label.clone(),
            provenance: Provenance {
                kind: ProvenanceKind::Compiled,
                transition: 0,
            },
            revision: 0,
            ..a.node(c.kind, c.key.clone(), c.attrs.clone())
        };
        if c.kind == ROLE {
            role_ids.insert(&c.key, n.id);
        }
        b = b.node(n);
    }

    let mut section_id = None;
    if let Some(d) = layer.bindings_sha384 {
        let mut attrs = Attrs::new();
        attrs.insert(ATTR_SHA384.into(), AttrValue::Str(hex(&d)));
        let s = a.node(SECTION, bindings_section_key(&layer.source), attrs);
        let id = s.id;
        b = b.node(s).edge(a.edge(id, PART_OF, source_id));
        section_id = Some(id);
    }

    let mut aliases: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    for (name, uid) in &layer.aliases {
        let contained = layer
            .subjects
            .iter()
            .any(|s| s.uid == *uid && s.role == ADVERSARY);
        let own = layer
            .subjects
            .iter()
            .any(|s| s.role == ADVERSARY && s.name == *name);
        if !contained || own || name.is_empty() || name.contains(',') {
            return Err(IdentityError::Alias(name.clone()));
        }
        aliases.entry(*uid).or_default().push(name);
    }

    let mut containment_id = None;
    let mut subject_ids: BTreeMap<u32, (NodeId, &str)> = BTreeMap::new();
    let mut subjects: Vec<&SubjectEntry> = layer.subjects.iter().collect();
    subjects.sort_by_key(|s| s.uid);
    for s in subjects {
        let role_id = *role_ids
            .get(s.role.as_str())
            .ok_or_else(|| IdentityError::UnknownRole(s.role.clone()))?;
        let mut attrs = Attrs::new();
        attrs.insert(ATTR_NAME.into(), AttrValue::Str(s.name.clone()));
        attrs.insert(ATTR_UID.into(), AttrValue::U64(u64::from(s.uid)));
        if let Some(a) = aliases.get(&s.uid).filter(|_| s.role == ADVERSARY) {
            attrs.insert(ATTR_ALIASES.into(), AttrValue::Str(a.join(",")));
        }
        let n = a.node(SUBJECT, subject_key(s.uid), attrs);
        let sid = n.id;
        subject_ids.insert(s.uid, (sid, s.role.as_str()));
        b = b.node(n);
        if s.role == ADVERSARY {
            let cid = match containment_id {
                Some(id) => id,
                None => {
                    let c = a.node(CONTAINMENT, containment_key(&layer.source), Attrs::new());
                    let id = c.id;
                    b = b.node(c);
                    if let Some(sec) = section_id {
                        b = b.edge(a.edge(id, DECLARED_BY, sec));
                    }
                    containment_id = Some(id);
                    id
                }
            };
            b = b.edge(a.edge(sid, CONTAINED, cid));
        } else {
            b = b.edge(a.edge(sid, BINDS, role_id));
        }
        if let Some(sec) = section_id {
            b = b.edge(a.edge(sid, DECLARED_BY, sec));
        }
    }
    for (id, &uid) in &layer.agents {
        let sid = match subject_ids.get(&uid) {
            None => return Err(IdentityError::AgentUnbound(id.clone())),
            Some(&(_, ADMIN)) => return Err(IdentityError::AgentAdmin(id.clone())),
            Some(&(sid, _)) => sid,
        };
        let mut attrs = Attrs::new();
        attrs.insert(ATTR_UID.into(), AttrValue::U64(u64::from(uid)));
        let n = a.node(AGENT, agent_key(id), attrs);
        let aid = n.id;
        b = b.node(n).edge(a.edge(aid, ENROLLS, sid));
    }
    if let Some(s) = sync {
        let mut attrs = Attrs::new();
        for (k, v) in [
            (ATTR_BASE, &s.base),
            (ATTR_LIVE, &s.live),
            (ATTR_CONFLICTS, &s.conflicts),
        ] {
            if v.is_empty() {
                return Err(IdentityError::SyncAttr {
                    node: source_id.0,
                    attr: k,
                });
            }
            attrs.insert(k.into(), AttrValue::Str(v.clone()));
        }
        let n = a.node(SYNC_BASE, crate::sync::sync_key(&layer.source), attrs);
        let id = n.id;
        b = b.node(n).edge(a.edge(id, PART_OF, source_id));
    }
    if let Some(bl) = baseline {
        b = build_baseline(b, &mut a, bl)?;
    }
    b = crate::control::build(b, &mut a, control)?;
    let g = b.build(&SCHEMA, compiled).map_err(IdentityError::Graph)?;
    if let Some(c) = compiled.iter().find(|c| c.label != layer.label) {
        return Err(IdentityError::LabelMismatch(c.key.clone()));
    }
    Ok(g)
}

fn build_baseline(
    mut b: GraphBuilder,
    a: &mut Alloc,
    bl: &BaselineLayer,
) -> Result<GraphBuilder, IdentityError> {
    let mut attrs = Attrs::new();
    attrs.insert(ATTR_SHA384.into(), AttrValue::Str(hex(&bl.sha384)));
    if let Some(from) = &bl.moved_from {
        attrs.insert(ATTR_MOVED_FROM.into(), AttrValue::Str(from.clone()));
    }
    let src = a.node(CONFIG_SOURCE, BASELINE_SOURCE_KEY.into(), attrs);
    let src_id = src.id;
    if bl.sections.is_empty() {
        return Err(IdentityError::BaselineAmbiguous {
            node: src_id.0,
            what: "baseline without a section",
        });
    }
    b = b.node(src);
    let mut core = None;
    for (name, value) in &bl.sections {
        let mut attrs = Attrs::new();
        attrs.insert(ATTR_VALUE.into(), AttrValue::Str(value.clone()));
        let s = a.node(SECTION, crate::baseline::section_key(name), attrs);
        let id = s.id;
        if name.is_empty() {
            return Err(IdentityError::BaselineAmbiguous {
                node: id.0,
                what: "baseline section without a name",
            });
        }
        b = b.node(s).edge(a.edge(id, PART_OF, src_id));
        if name == "core" {
            core = Some(id);
        }
    }
    let inst = a.node(INSTANCE, INSTANCE_KEY.into(), Attrs::new());
    let sys = a.node(CLASSIFICATION_SYSTEM, bl.system.clone(), Attrs::new());
    let lvl = a.node(
        LEVEL,
        crate::baseline::level_key(&bl.system, &bl.ceiling),
        Attrs::new(),
    );
    let (inst_id, sys_id, lvl_id) = (inst.id, sys.id, lvl.id);
    b = b
        .node(inst)
        .node(sys)
        .node(lvl)
        .edge(a.edge(inst_id, DECLARES, sys_id))
        .edge(a.edge(lvl_id, LEVEL_OF, sys_id));
    if let Some(core) = core {
        for id in [inst_id, sys_id, lvl_id] {
            b = b.edge(a.edge(id, DECLARED_BY, core));
        }
    }
    Ok(b)
}

fn str_attr<'a>(n: &'a NodeRecord, attr: &'static str) -> Result<&'a str, IdentityError> {
    match n.attrs.get(attr) {
        Some(AttrValue::Str(s)) => Ok(s),
        _ => Err(IdentityError::BadAttr { node: n.id.0, attr }),
    }
}

fn digest_attr(n: &NodeRecord) -> Result<[u8; 48], IdentityError> {
    unhex(str_attr(n, ATTR_SHA384)?).ok_or(IdentityError::BadAttr {
        node: n.id.0,
        attr: ATTR_SHA384,
    })
}

pub fn extract(g: &Graph) -> Result<Extracted, IdentityError> {
    let mut layer = IdentityLayer::default();
    let mut vocabulary_sha384 = None;
    let mut unbound = Vec::new();
    let mut source = None;
    for n in g.nodes().iter().filter(|n| n.kind == CONFIG_SOURCE) {
        if n.key == VOCABULARY_SOURCE_KEY {
            vocabulary_sha384 = Some(digest_attr(n)?);
        } else if n.key == BASELINE_SOURCE_KEY {
            continue;
        } else if source.is_some() {
            return Err(IdentityError::Ambiguous {
                node: n.id.0,
                what: "more than one policy source",
            });
        } else {
            source = Some(n);
            layer.source = n.key.clone();
            layer.label = n.label.clone();
        }
    }
    if let Some(sec) = g.lookup(SECTION, &bindings_section_key(&layer.source)) {
        layer.bindings_sha384 = Some(digest_attr(sec)?);
    }
    for n in g.nodes().iter().filter(|n| n.kind == SUBJECT) {
        let uid = match n.attrs.get(ATTR_UID) {
            Some(AttrValue::U64(u)) => u32::try_from(*u).ok(),
            _ => None,
        }
        .filter(|&u| n.key == subject_key(u))
        .ok_or(IdentityError::BadAttr {
            node: n.id.0,
            attr: ATTR_UID,
        })?;
        if source.is_none() {
            return Err(IdentityError::Ambiguous {
                node: n.id.0,
                what: "subject without a policy source",
            });
        }
        if g.out_edges(n.id, BINDS).nth(1).is_some() {
            return Err(IdentityError::Ambiguous {
                node: n.id.0,
                what: "more than one binds edge",
            });
        }
        let name = str_attr(n, ATTR_NAME)?.to_string();
        let contained = g.out_edges(n.id, CONTAINED).next().is_some();
        if n.attrs.contains_key(ATTR_ALIASES) {
            let names = str_attr(n, ATTR_ALIASES)?;
            if !contained {
                return Err(IdentityError::Ambiguous {
                    node: n.id.0,
                    what: "aliases on a subject that is not contained",
                });
            }
            for alias in names.split(',') {
                if alias.is_empty()
                    || alias == name
                    || layer.aliases.insert(alias.to_string(), uid).is_some()
                {
                    return Err(IdentityError::Alias(alias.to_string()));
                }
            }
        }
        let role = if contained {
            Some(ADVERSARY.to_string())
        } else {
            g.out_edges(n.id, BINDS)
                .next()
                .and_then(|e| g.node(e.to))
                .map(|r| r.key.clone())
        };
        match role {
            Some(role) => layer.subjects.push(SubjectEntry { uid, name, role }),
            None => unbound.push(uid),
        }
    }
    layer.subjects.sort_by_key(|s| s.uid);
    layer.agents = extract_agents(g, &layer.subjects)?;
    if let Some(s) = layer.subjects.iter().find(|s| {
        s.role == ADVERSARY && layer.aliases.contains_key(&s.name) && s.name != subject_key(s.uid)
    }) {
        return Err(IdentityError::Alias(s.name.clone()));
    }
    unbound.sort_unstable();
    Ok(Extracted {
        layer,
        vocabulary_sha384,
        unbound,
        baseline: crate::baseline::extract(g)?,
        sync: crate::sync::extract(g, source)?,
        control: crate::control::extract(g)?,
    })
}

fn extract_agents(
    g: &Graph,
    subjects: &[SubjectEntry],
) -> Result<BTreeMap<String, u32>, IdentityError> {
    let mut agents = BTreeMap::new();
    for n in g.nodes().iter().filter(|n| n.kind == AGENT) {
        let ambiguous = |what| IdentityError::Ambiguous { node: n.id.0, what };
        let id = n
            .key
            .strip_prefix(&agent_key(""))
            .filter(|id| !id.is_empty())
            .ok_or(ambiguous("agent key without an id"))?;
        let uid = match n.attrs.get(ATTR_UID) {
            Some(AttrValue::U64(u)) => u32::try_from(*u).ok(),
            _ => None,
        }
        .ok_or(IdentityError::BadAttr {
            node: n.id.0,
            attr: ATTR_UID,
        })?;
        let mut enrolls = g.out_edges(n.id, ENROLLS);
        let subject = enrolls
            .next()
            .and_then(|e| g.node(e.to))
            .ok_or_else(|| IdentityError::AgentUnbound(id.to_string()))?;
        if enrolls.next().is_some() {
            return Err(ambiguous("more than one enrolls edge"));
        }
        if subject.key != subject_key(uid) {
            return Err(ambiguous("enrolls a subject with another uid"));
        }
        match subjects.iter().find(|s| s.uid == uid) {
            None => return Err(IdentityError::AgentUnbound(id.to_string())),
            Some(s) if s.role == ADMIN => return Err(IdentityError::AgentAdmin(id.to_string())),
            Some(_) => {}
        }
        agents.insert(id.to_string(), uid);
    }
    Ok(agents)
}

pub const BINDINGS_MISSING: &str = "bindings.yaml is missing but the store holds explicit bindings; restore it, or run sudo maknae reseed to return to principal-as-admin";
pub const BINDINGS_KEY_DROPPED: &str = "bindings.yaml has no bindings: key but the store holds explicit bindings; restore the bindings: block, or run sudo maknae reseed to return to principal-as-admin";
const BINDINGS_YAML: &str = "bindings.yaml";
pub const BINDINGS_NOT_MOVED: &str = "the store holds explicit bindings from authz.yaml; paste the bindings: block into /etc/maknae/bindings.yaml";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    pub uid: u32,
    pub name: String,
    pub overrides: Vec<SubjectEntry>,
}

/// `file` plus every persisted adversary name in `unresolved_adversaries`, still
/// claiming its persisted uid: that uid is contained unless the file already contains
/// it, and any other file entry for it is replaced and returned in the first
/// `overrides` for that uid. Idempotent.
pub fn carry_forward(
    file: &IdentityLayer,
    unresolved_adversaries: &[String],
    persisted: &IdentityLayer,
) -> (IdentityLayer, Vec<Carried>) {
    let mut out = file.clone();
    let mut claims = file.claims();
    let mut carried = Vec::new();
    for (name, uid) in persisted
        .claims()
        .into_iter()
        .filter(|(n, _)| unresolved_adversaries.contains(n))
    {
        claims.insert(name.clone(), uid);
        let overrides = if out
            .subjects
            .iter()
            .any(|e| e.uid == uid && e.role == ADVERSARY)
        {
            Vec::new()
        } else {
            let (overrides, keep): (Vec<SubjectEntry>, Vec<SubjectEntry>) =
                out.subjects.drain(..).partition(|e| e.uid == uid);
            out.subjects = keep;
            out.subjects.push(SubjectEntry {
                uid,
                name: name.clone(),
                role: ADVERSARY.into(),
            });
            overrides
        };
        carried.push(Carried {
            uid,
            name,
            overrides,
        });
    }
    out.subjects.sort_by_key(|e| e.uid);
    (out.with_claims(claims), carried)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentChange {
    Enrolled { agent: String, uid: u32 },
    Removed { agent: String, uid: u32 },
}

/// Every enrollment `next` ends or begins relative to `persisted`, in agent order; a uid
/// change under one id is its removal followed by its enrollment.
pub fn agent_changes(persisted: &IdentityLayer, next: &IdentityLayer) -> Vec<AgentChange> {
    let ids: std::collections::BTreeSet<&String> =
        persisted.agents.keys().chain(next.agents.keys()).collect();
    let mut out = Vec::new();
    for id in ids {
        let (was, now) = (persisted.agents.get(id), next.agents.get(id));
        if was == now {
            continue;
        }
        if let Some(&uid) = was {
            out.push(AgentChange::Removed {
                agent: id.clone(),
                uid,
            });
        }
        if let Some(&uid) = now {
            out.push(AgentChange::Enrolled {
                agent: id.clone(),
                uid,
            });
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCause {
    NotListed,
    NameNowResolvesTo(u32),
    BoundAs(String),
    BindingsEmpty,
    /// A live edit by this initiator ended it.
    Live(ProvenanceKind),
}

impl fmt::Display for ReleaseCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotListed => f.write_str("bindings.yaml no longer lists it under adversary"),
            Self::NameNowResolvesTo(uid) => write!(f, "its name now resolves to uid {uid}"),
            Self::BoundAs(role) => write!(f, "it is now listed under {role}"),
            Self::BindingsEmpty => f.write_str("bindings.yaml now binds nobody"),
            Self::Live(ProvenanceKind::Kernel) => f.write_str("the kernel released it"),
            Self::Live(_) => f.write_str("an operator released it over the wire"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    pub uid: u32,
    pub name: String,
    pub cause: ReleaseCause,
}

/// Every subject contained in `persisted` and not contained in `next`, in uid order.
/// `file_lists_nobody`: the file's `bindings:` key lists no entry at all.
pub fn released(
    persisted: &IdentityLayer,
    next: &IdentityLayer,
    file_lists_nobody: bool,
) -> Vec<Released> {
    let contained = |uid: u32| {
        next.subjects
            .iter()
            .any(|e| e.uid == uid && e.role == ADVERSARY)
    };
    let (was, now) = (persisted.claims(), next.claims());
    let mut out: Vec<Released> = persisted
        .subjects
        .iter()
        .filter(|s| s.role == ADVERSARY && !contained(s.uid))
        .map(|s| {
            let moved = was
                .iter()
                .filter(|(_, u)| **u == s.uid)
                .find_map(|(n, _)| now.get(n).map(|u| (n, *u)));
            let mut name = s.name.clone();
            let cause = if file_lists_nobody {
                ReleaseCause::BindingsEmpty
            } else if let Some((n, uid)) = moved {
                name.clone_from(n);
                ReleaseCause::NameNowResolvesTo(uid)
            } else if let Some(bound) = next.subjects.iter().find(|e| e.uid == s.uid) {
                ReleaseCause::BoundAs(bound.role.clone())
            } else {
                ReleaseCause::NotListed
            };
            Released {
                uid: s.uid,
                name,
                cause,
            }
        })
        .collect();
    out.sort_by_key(|r| r.uid);
    out
}

/// The refusal, if `file` would drop explicit bindings that root has not written into
/// `bindings.yaml`: explicit bindings persisted from any other file, a vanished file, or
/// a file without a `bindings:` key.
pub fn drops_explicit_bindings(
    persisted: &IdentityLayer,
    file: &IdentityLayer,
    file_missing: bool,
) -> Option<&'static str> {
    persisted.bindings_sha384?;
    let from_bindings_yaml = std::path::Path::new(&persisted.source).file_name()
        == Some(std::ffi::OsStr::new(BINDINGS_YAML));
    if !from_bindings_yaml && file.bindings_sha384.is_none() {
        return Some(BINDINGS_NOT_MOVED);
    }
    if file_missing {
        return Some(BINDINGS_MISSING);
    }
    if file.bindings_sha384.is_none() {
        return Some(BINDINGS_KEY_DROPPED);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::GraphBuilder;
    use crate::kernel::{ADVERSARY, BINDS, CONTAINED, CONTAINMENT, DECLARED_BY, ROLE, SECTION};
    use crate::record::{AttrValue, EdgeId, EdgeRecord, GraphSpace, NodeId, ProvenanceKind};
    use crate::schema::CompiledSet;

    fn layer(bindings: Option<&str>, subjects: &[(u32, &str, &str)]) -> IdentityLayer {
        IdentityLayer {
            aliases: Default::default(),
            agents: Default::default(),
            source: "/etc/maknae/authz.yaml".into(),
            label: "UNCLASSIFIED".into(),
            bindings_sha384: bindings.map(|s| {
                let mut d = [0u8; 48];
                d[..s.len()].copy_from_slice(s.as_bytes());
                d
            }),
            subjects: subjects
                .iter()
                .map(|(u, n, r)| SubjectEntry {
                    uid: *u,
                    name: (*n).into(),
                    role: (*r).into(),
                })
                .collect(),
        }
    }

    fn roles() -> CompiledSet {
        crate::kernel::persisted_compiled_set("UNCLASSIFIED")
    }

    const VOCAB: [u8; 48] = [9; 48];

    fn rebuild(
        g: &Graph,
        keep: impl Fn(&EdgeRecord) -> bool,
        extra: Vec<EdgeRecord>,
        map_node: impl Fn(NodeRecord) -> NodeRecord,
    ) -> Result<Graph, GraphError> {
        let b = GraphBuilder::new(GraphSpace::Kernel, g.revision());
        let b = g
            .nodes()
            .iter()
            .cloned()
            .map(map_node)
            .fold(b, |b, n| b.node(n));
        let b = g
            .edges()
            .iter()
            .filter(|e| keep(e))
            .cloned()
            .chain(extra)
            .fold(b, |b, e| b.edge(e));
        b.build(&crate::kernel::SCHEMA, &roles())
    }

    #[test]
    fn build_then_extract_round_trips_every_layer_shape() {
        for l in [
            layer(None, &[]),
            layer(Some("e"), &[]),
            layer(
                Some("x"),
                &[
                    (1000, "alex", "admin"),
                    (1001, "ursula", "user"),
                    (1002, "gus", "guest"),
                    (666, "mallory", "adversary"),
                ],
            ),
        ] {
            let g = build(
                &l,
                None,
                None,
                &ControlLayer::default(),
                &roles(),
                VOCAB,
                7,
                ProvenanceKind::Seed,
            )
            .unwrap();
            let e = extract(&g).unwrap();
            let mut want = l.clone();
            want.subjects.sort_by_key(|s| s.uid);
            assert_eq!(e.layer, want);
            assert_eq!(e.vocabulary_sha384, Some(VOCAB));
            assert!(e.unbound.is_empty());
            assert_eq!(g.revision(), 7);
            assert!(g.nodes().iter().all(|n| n.label == l.label));
            assert!(g.edges().iter().all(|e| e.label == l.label));
        }
    }

    #[test]
    fn records_carry_the_initiator_revision_and_label() {
        let g = build(
            &layer(Some("x"), &[(1000, "alex", "admin")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            7,
            ProvenanceKind::RootFile,
        )
        .unwrap();
        for n in g.nodes() {
            assert_eq!(n.label, "UNCLASSIFIED");
            if n.kind == ROLE {
                assert_eq!(n.provenance.kind, ProvenanceKind::Compiled);
                assert_eq!((n.revision, n.provenance.transition), (0, 0));
            } else {
                assert_eq!(n.provenance.kind, ProvenanceKind::RootFile);
                assert_eq!((n.revision, n.provenance.transition), (7, 7));
            }
        }
        assert_eq!(g.edges().len(), 3);
        for e in g.edges() {
            assert_eq!(e.label, "UNCLASSIFIED");
            assert_eq!(e.provenance.kind, ProvenanceKind::RootFile);
            assert_eq!((e.revision, e.provenance.transition), (7, 7));
        }
        let s = g.lookup(crate::kernel::SUBJECT, "uid:1000").unwrap();
        assert_eq!(s.attrs.get(ATTR_NAME), Some(&AttrValue::Str("alex".into())));
        assert_eq!(s.attrs.get(ATTR_UID), Some(&AttrValue::U64(1000)));
        let v = g
            .lookup(crate::kernel::CONFIG_SOURCE, VOCABULARY_SOURCE_KEY)
            .unwrap();
        assert_eq!(v.attrs.get(ATTR_SHA384), Some(&AttrValue::Str(hex(&VOCAB))));
        let sec = g
            .lookup(SECTION, &bindings_section_key("/etc/maknae/authz.yaml"))
            .unwrap();
        assert_eq!(g.out_edges(sec.id, crate::kernel::PART_OF).count(), 1);
        assert_eq!(g.out_edges(s.id, DECLARED_BY).count(), 1);
        assert_eq!(subject_key(1000), "uid:1000");
    }

    #[test]
    fn adversary_is_a_contained_edge_never_a_binds_edge() {
        let g = build(
            &layer(Some("x"), &[(666, "mallory", "adversary")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let s = g.lookup(crate::kernel::SUBJECT, "uid:666").unwrap();
        assert_eq!(g.out_edges(s.id, BINDS).count(), 0);
        assert_eq!(g.out_edges(s.id, CONTAINED).count(), 1);
        let c = g
            .lookup(CONTAINMENT, "/etc/maknae/authz.yaml#bindings.adversary")
            .unwrap();
        assert_eq!(g.out_edges(c.id, DECLARED_BY).count(), 1);
    }

    #[test]
    fn two_adversaries_share_one_containment_node() {
        let g = build(
            &layer(
                Some("x"),
                &[(666, "mallory", "adversary"), (667, "eve", "adversary")],
            ),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        assert_eq!(
            g.nodes().iter().filter(|n| n.kind == CONTAINMENT).count(),
            1
        );
        let c = g
            .lookup(CONTAINMENT, "/etc/maknae/authz.yaml#bindings.adversary")
            .unwrap();
        assert_eq!(g.in_edges(c.id, CONTAINED).count(), 2);
    }

    #[test]
    fn contained_outranks_binds_on_extract() {
        let g = build(
            &layer(Some("x"), &[(666, "mallory", "adversary")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let s = g.lookup(crate::kernel::SUBJECT, "uid:666").unwrap().id;
        let admin = g.lookup(ROLE, "admin").unwrap().id;
        let mut extra = g.edges()[0].clone();
        extra.id = EdgeId(1000);
        extra.from = s;
        extra.to = admin;
        extra.kind = BINDS;
        let both = rebuild(&g, |_| true, vec![extra], |n| n).unwrap();
        assert_eq!(both.out_edges(s, BINDS).count(), 1);
        let e = extract(&both).unwrap();
        assert_eq!(e.layer.subjects[0].role, ADVERSARY);
    }

    #[test]
    fn absent_bindings_has_no_section_node_and_empty_bindings_has_one() {
        let none = build(
            &layer(None, &[]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        assert!(none
            .lookup(SECTION, "/etc/maknae/authz.yaml#bindings")
            .is_none());
        let empty = build(
            &layer(Some("e"), &[]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        assert!(empty
            .lookup(SECTION, "/etc/maknae/authz.yaml#bindings")
            .is_some());
        assert_eq!(extract(&none).unwrap().layer.bindings_sha384, None);
        assert!(extract(&empty).unwrap().layer.bindings_sha384.is_some());
    }

    #[test]
    fn subjects_without_a_bindings_section_declare_nothing() {
        let g = build(
            &layer(
                None,
                &[(1000, "alex", "admin"), (666, "mallory", "adversary")],
            ),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        assert_eq!(
            g.edges().iter().filter(|e| e.kind == DECLARED_BY).count(),
            0
        );
        assert_eq!(extract(&g).unwrap().layer.subjects.len(), 2);
    }

    #[test]
    fn a_role_outside_the_compiled_set_refuses_and_a_vanished_role_is_reported_on_extract() {
        let bad = build(
            &layer(Some("x"), &[(1, "a", "superadmin")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        );
        assert_eq!(bad, Err(IdentityError::UnknownRole("superadmin".into())));
        let adversary = build(
            &layer(Some("x"), &[(1, "a", "adversary")]),
            None,
            None,
            &ControlLayer::default(),
            &CompiledSet::default(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        );
        assert_eq!(
            adversary,
            Err(IdentityError::UnknownRole("adversary".into()))
        );
        let mut l = layer(Some("x"), &[(1000, "alex", "admin")]);
        let g = build(
            &l,
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let g2 = rebuild(&g, |e| e.kind != BINDS, vec![], |n| n).unwrap();
        let e = extract(&g2).unwrap();
        assert_eq!(e.unbound, vec![1000]);
        l.subjects.clear();
        assert_eq!(e.layer, l);
    }

    #[test]
    fn extract_reports_unbound_uids_sorted() {
        let g = build(
            &layer(
                Some("x"),
                &[
                    (1002, "c", "user"),
                    (1000, "a", "admin"),
                    (1001, "b", "guest"),
                ],
            ),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let g2 = rebuild(&g, |e| e.kind != BINDS, vec![], |n| n).unwrap();
        assert_eq!(extract(&g2).unwrap().unbound, vec![1000, 1001, 1002]);
    }

    #[test]
    fn extract_on_an_empty_graph_is_the_empty_layer_with_no_digest() {
        let g = GraphBuilder::new(GraphSpace::Kernel, 1)
            .build(&crate::kernel::SCHEMA, &CompiledSet::default())
            .unwrap();
        let e = extract(&g).unwrap();
        assert_eq!(
            e,
            Extracted {
                layer: IdentityLayer::default(),
                vocabulary_sha384: None,
                unbound: vec![],
                baseline: None,
                sync: None,
                control: ControlLayer::default(),
            }
        );
    }

    fn with_attr(g: &Graph, id: NodeId, attr: &str, v: Option<AttrValue>) -> Graph {
        rebuild(
            g,
            |_| true,
            vec![],
            |mut n| {
                if n.id == id {
                    match &v {
                        Some(v) => {
                            n.attrs.insert(attr.into(), v.clone());
                        }
                        None => {
                            n.attrs.remove(attr);
                        }
                    }
                }
                n
            },
        )
        .unwrap()
    }

    #[test]
    fn extract_refuses_a_malformed_attribute_naming_the_node() {
        let g = build(
            &layer(Some("x"), &[(1000, "alex", "admin")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let subject = g.lookup(crate::kernel::SUBJECT, "uid:1000").unwrap().id;
        let vocab = g
            .lookup(crate::kernel::CONFIG_SOURCE, VOCABULARY_SOURCE_KEY)
            .unwrap()
            .id;
        let section = g
            .lookup(SECTION, "/etc/maknae/authz.yaml#bindings")
            .unwrap()
            .id;
        let cases = [
            (vocab, ATTR_SHA384, None),
            (vocab, ATTR_SHA384, Some(AttrValue::Str("AB".repeat(48)))),
            (vocab, ATTR_SHA384, Some(AttrValue::U64(1))),
            (section, ATTR_SHA384, None),
            (section, ATTR_SHA384, Some(AttrValue::Str("zz".into()))),
            (subject, ATTR_UID, None),
            (subject, ATTR_UID, Some(AttrValue::Str("1000".into()))),
            (
                subject,
                ATTR_UID,
                Some(AttrValue::U64(u64::from(u32::MAX) + 1)),
            ),
            (subject, ATTR_UID, Some(AttrValue::U64(1001))),
            (subject, ATTR_NAME, None),
            (subject, ATTR_NAME, Some(AttrValue::U64(1))),
        ];
        for (id, attr, v) in cases {
            let bad = with_attr(&g, id, attr, v.clone());
            assert_eq!(
                extract(&bad),
                Err(IdentityError::BadAttr { node: id.0, attr }),
                "{attr} = {v:?}"
            );
        }
        let max = build(
            &layer(Some("x"), &[(u32::MAX, "max", "admin")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        assert_eq!(extract(&max).unwrap().layer.subjects[0].uid, u32::MAX);
    }

    #[test]
    fn an_extracted_digest_of_another_width_is_refused() {
        let g = build(
            &layer(Some("x"), &[(1000, "alex", "admin")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let vocab = g
            .lookup(crate::kernel::CONFIG_SOURCE, VOCABULARY_SOURCE_KEY)
            .unwrap()
            .id;
        let section = g
            .lookup(SECTION, "/etc/maknae/authz.yaml#bindings")
            .unwrap()
            .id;
        for id in [vocab, section] {
            for width in [32, 47, 49, 64] {
                let v = Some(AttrValue::Str("ab".repeat(width)));
                assert_eq!(
                    extract(&with_attr(&g, id, ATTR_SHA384, v)),
                    Err(IdentityError::BadAttr {
                        node: id.0,
                        attr: ATTR_SHA384
                    }),
                    "{width} bytes"
                );
            }
        }
    }

    fn regraph(
        g: &Graph,
        keep_node: impl Fn(&NodeRecord) -> bool,
        extra_nodes: Vec<NodeRecord>,
        extra_edges: Vec<EdgeRecord>,
    ) -> Graph {
        let nodes: Vec<NodeRecord> = g
            .nodes()
            .iter()
            .filter(|n| keep_node(n))
            .cloned()
            .chain(extra_nodes)
            .collect();
        let kept = |id: NodeId| nodes.iter().any(|n| n.id == id);
        let edges: Vec<EdgeRecord> = g
            .edges()
            .iter()
            .filter(|e| kept(e.from) && kept(e.to))
            .cloned()
            .chain(extra_edges)
            .collect();
        let b = GraphBuilder::new(GraphSpace::Kernel, g.revision());
        let b = nodes.into_iter().fold(b, |b, n| b.node(n));
        edges
            .into_iter()
            .fold(b, |b, e| b.edge(e))
            .build(&crate::kernel::SCHEMA, &roles())
            .unwrap()
    }

    fn one_admin() -> Graph {
        build(
            &layer(Some("x"), &[(1000, "alex", "admin")]),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap()
    }

    #[test]
    fn extract_refuses_a_second_policy_source() {
        let g = one_admin();
        let mut second = g
            .lookup(crate::kernel::CONFIG_SOURCE, "/etc/maknae/authz.yaml")
            .unwrap()
            .clone();
        second.id = NodeId(100);
        second.key = "/etc/maknae/other.yaml".into();
        let two = regraph(&g, |_| true, vec![second], vec![]);
        assert_eq!(
            extract(&two),
            Err(IdentityError::Ambiguous {
                node: 100,
                what: "more than one policy source"
            })
        );
    }

    #[test]
    fn extract_refuses_a_subject_with_two_binds_edges() {
        let g = one_admin();
        let s = g.lookup(crate::kernel::SUBJECT, "uid:1000").unwrap().id;
        let mut extra = g.edges()[0].clone();
        extra.id = EdgeId(100);
        extra.from = s;
        extra.to = g.lookup(ROLE, "user").unwrap().id;
        extra.kind = BINDS;
        let two = regraph(&g, |_| true, vec![], vec![extra]);
        assert_eq!(two.out_edges(s, BINDS).count(), 2);
        assert_eq!(
            extract(&two),
            Err(IdentityError::Ambiguous {
                node: s.0,
                what: "more than one binds edge"
            })
        );
    }

    #[test]
    fn extract_refuses_subjects_without_a_policy_source() {
        let g = one_admin();
        let s = g.lookup(crate::kernel::SUBJECT, "uid:1000").unwrap().id;
        let orphan = regraph(
            &g,
            |n| !(n.kind == crate::kernel::CONFIG_SOURCE && n.key != VOCABULARY_SOURCE_KEY),
            vec![],
            vec![],
        );
        assert_eq!(
            extract(&orphan),
            Err(IdentityError::Ambiguous {
                node: s.0,
                what: "subject without a policy source"
            })
        );
    }

    #[test]
    fn build_refuses_a_compiled_set_labelled_for_another_level() {
        let l = layer(Some("x"), &[(1000, "alex", "admin")]);
        assert_eq!(
            build(
                &l,
                None,
                None,
                &ControlLayer::default(),
                &crate::kernel::persisted_compiled_set("SECRET"),
                VOCAB,
                1,
                ProvenanceKind::Seed
            ),
            Err(IdentityError::LabelMismatch("admin".into()))
        );
    }

    #[test]
    fn hex_round_trips_and_refuses_uppercase_and_short() {
        let d = [0xab; 48];
        assert_eq!(hex(&d), "ab".repeat(48));
        assert_eq!(unhex(&hex(&d)), Some(d));
        assert_eq!(unhex(&"AB".repeat(48)), None);
        assert_eq!(unhex("ab"), None);
        let mut all = [0u8; 48];
        for (i, b) in all.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37);
        }
        assert_eq!(unhex(&hex(&all)), Some(all));
        assert_eq!(hex(&[0x0f; 48]), "0f".repeat(48));
        assert_eq!(
            unhex(&"0123456789abcdef".repeat(6)).unwrap()[..8],
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert_eq!(unhex(&format!("{}g", "a".repeat(95))), None);
        assert_eq!(unhex(&format!("{}/", "a".repeat(95))), None);
        assert_eq!(unhex(&format!("{}:", "a".repeat(95))), None);
        assert_eq!(unhex(&format!("{}`", "a".repeat(95))), None);
        assert_eq!(unhex(&"a".repeat(65)), None);
        assert_eq!(unhex(&"a".repeat(95)), None);
    }

    #[test]
    fn build_is_deterministic_across_subject_order() {
        let a = layer(Some("x"), &[(1, "a", "admin"), (2, "b", "user")]);
        let mut b = a.clone();
        b.subjects.reverse();
        let ga = crate::format::encode(
            &build(
                &a,
                None,
                None,
                &ControlLayer::default(),
                &roles(),
                VOCAB,
                1,
                ProvenanceKind::Seed,
            )
            .unwrap(),
        );
        let gb = crate::format::encode(
            &build(
                &b,
                None,
                None,
                &ControlLayer::default(),
                &roles(),
                VOCAB,
                1,
                ProvenanceKind::Seed,
            )
            .unwrap(),
        );
        assert_eq!(ga, gb);
    }

    #[test]
    fn build_refuses_an_empty_source_or_label_rather_than_emitting_an_empty_key() {
        assert!(matches!(
            build(
                &IdentityLayer::default(),
                None,
                None,
                &ControlLayer::default(),
                &roles(),
                [1; 48],
                1,
                ProvenanceKind::Seed
            ),
            Err(IdentityError::Graph(GraphError::EmptyKey(_)))
        ));
        let no_label = IdentityLayer {
            aliases: Default::default(),
            agents: Default::default(),
            source: "p".into(),
            label: String::new(),
            bindings_sha384: None,
            subjects: vec![],
        };
        assert!(matches!(
            build(
                &no_label,
                None,
                None,
                &ControlLayer::default(),
                &roles(),
                [1; 48],
                1,
                ProvenanceKind::Seed
            ),
            Err(IdentityError::Graph(GraphError::EmptyLabel))
        ));
    }

    fn entry(uid: u32, name: &str, role: &str) -> SubjectEntry {
        SubjectEntry {
            uid,
            name: name.into(),
            role: role.into(),
        }
    }

    fn at(source: &str, bindings: Option<&str>, subjects: &[(u32, &str, &str)]) -> IdentityLayer {
        IdentityLayer {
            source: source.into(),
            ..layer(bindings, subjects)
        }
    }

    #[test]
    fn a_contained_name_that_stops_resolving_stays_contained() {
        let persisted = layer(
            Some("x"),
            &[(1000, "alex", "admin"), (666, "mallory", "adversary")],
        );
        let file = layer(Some("y"), &[(1000, "alex", "admin")]);
        let (carried, which) = carry_forward(&file, &["mallory".into()], &persisted);
        assert_eq!(
            which,
            [Carried {
                uid: 666,
                name: "mallory".into(),
                overrides: vec![]
            }]
        );
        assert_eq!(
            carried.subjects,
            [
                entry(666, "mallory", "adversary"),
                entry(1000, "alex", "admin")
            ]
        );
        assert_eq!(
            carried.bindings_sha384, file.bindings_sha384,
            "only subjects are carried"
        );
        assert_eq!(
            carry_forward(&carried, &["mallory".into()], &persisted).0,
            carried,
            "idempotent"
        );
        assert!(released(&persisted, &carried, false).is_empty());
    }

    #[test]
    fn removing_the_name_releases_it_and_says_so() {
        let persisted = layer(
            Some("x"),
            &[(666, "mallory", "adversary"), (1000, "alex", "admin")],
        );
        let file = layer(Some("y"), &[(1000, "alex", "admin")]);
        assert_eq!(
            carry_forward(&file, &[], &persisted),
            (file.clone(), vec![])
        );
        assert_eq!(
            released(&persisted, &file, false),
            [Released {
                uid: 666,
                name: "mallory".into(),
                cause: ReleaseCause::NotListed
            }]
        );
    }

    #[test]
    fn a_typo_in_the_name_releases_and_is_recorded() {
        let persisted = layer(Some("x"), &[(666, "mallory", "adversary")]);
        let file = layer(Some("y"), &[]);
        let (next, carried) = carry_forward(&file, &["Mallory".into()], &persisted);
        assert!(carried.is_empty(), "a different name carries nothing");
        assert_eq!(
            released(&persisted, &next, false),
            [Released {
                uid: 666,
                name: "mallory".into(),
                cause: ReleaseCause::NotListed
            }],
            "the file lists a name, so it does not bind nobody"
        );
        let other = layer(Some("y"), &[(1, "a", "user")]);
        let (next, _) = carry_forward(&other, &["Mallory".into()], &persisted);
        assert_eq!(
            released(&persisted, &next, false),
            [Released {
                uid: 666,
                name: "mallory".into(),
                cause: ReleaseCause::NotListed
            }]
        );
    }

    #[test]
    fn every_release_cause_is_named() {
        let persisted = layer(Some("x"), &[(666, "mallory", "adversary")]);
        let cases = [
            (
                layer(
                    Some("y"),
                    &[(777, "mallory", "adversary"), (1, "a", "user")],
                ),
                ReleaseCause::NameNowResolvesTo(777),
            ),
            (
                layer(Some("y"), &[(666, "mallory", "user")]),
                ReleaseCause::BoundAs("user".into()),
            ),
            (layer(Some("y"), &[]), ReleaseCause::NotListed),
            (
                layer(Some("y"), &[(1, "a", "user")]),
                ReleaseCause::NotListed,
            ),
            (
                layer(Some("y"), &[(1, "mallory", "user")]),
                ReleaseCause::NotListed,
            ),
        ];
        assert_eq!(
            released(&persisted, &layer(Some("y"), &[]), true),
            [Released {
                uid: 666,
                name: "mallory".into(),
                cause: ReleaseCause::BindingsEmpty
            }]
        );
        for (next, cause) in cases {
            assert_eq!(
                released(&persisted, &next, false),
                [Released {
                    uid: 666,
                    name: "mallory".into(),
                    cause: cause.clone()
                }],
                "{cause:?}"
            );
        }
        let texts: Vec<String> = [
            ReleaseCause::NotListed,
            ReleaseCause::NameNowResolvesTo(777),
            ReleaseCause::BoundAs("user".into()),
            ReleaseCause::BindingsEmpty,
            ReleaseCause::Live(ProvenanceKind::Operator),
            ReleaseCause::Live(ProvenanceKind::Kernel),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            texts,
            [
                "bindings.yaml no longer lists it under adversary",
                "its name now resolves to uid 777",
                "it is now listed under user",
                "bindings.yaml now binds nobody",
                "an operator released it over the wire",
                "the kernel released it",
            ]
        );
    }

    #[test]
    fn only_contained_subjects_are_released_one_record_each_in_uid_order() {
        let persisted = layer(
            Some("x"),
            &[
                (700, "trudy", "adversary"),
                (1000, "alex", "admin"),
                (666, "mallory", "adversary"),
                (1001, "ursula", "user"),
            ],
        );
        let next = layer(Some("y"), &[(1000, "alex", "user")]);
        let r = released(&persisted, &next, false);
        assert_eq!(
            r.iter()
                .map(|r| (r.uid, r.name.as_str()))
                .collect::<Vec<_>>(),
            [(666, "mallory"), (700, "trudy")]
        );
        assert!(
            released(&persisted, &persisted, false).is_empty(),
            "unchanged"
        );
        let still = layer(
            Some("y"),
            &[(700, "trudy", "adversary"), (666, "renamed", "adversary")],
        );
        assert!(
            released(&persisted, &still, false).is_empty(),
            "a uid still contained is not released whatever its name"
        );
    }

    #[test]
    fn carry_forward_over_a_reused_uid_stays_contained_and_names_what_it_overrides() {
        let persisted = layer(Some("x"), &[(666, "mallory", "adversary")]);
        let file = layer(Some("y"), &[(666, "bob", "user"), (1000, "alex", "admin")]);
        let (next, carried) = carry_forward(&file, &["mallory".into()], &persisted);
        assert_eq!(
            next.subjects,
            [
                entry(666, "mallory", "adversary"),
                entry(1000, "alex", "admin")
            ],
            "fail closed"
        );
        assert_eq!(
            carried,
            [Carried {
                uid: 666,
                name: "mallory".into(),
                overrides: vec![entry(666, "bob", "user")]
            }]
        );
        assert_eq!(
            carry_forward(&next, &["mallory".into()], &persisted).0,
            next,
            "idempotent over an override"
        );
        let bound = layer(Some("x"), &[(666, "mallory", "user")]);
        assert!(
            carry_forward(&file, &["mallory".into()], &bound)
                .1
                .is_empty(),
            "bound, never contained"
        );
        let unlisted = layer(Some("x"), &[(666, "mallory", "adversary")]);
        assert_eq!(
            carry_forward(&file, &["eve".into()], &unlisted),
            (file.clone(), vec![]),
            "only the names that no longer resolve"
        );
    }

    #[test]
    fn the_guard_refuses_the_upgrade_without_the_block_and_a_vanished_file() {
        let a = "/etc/maknae/authz.yaml";
        let b = "/etc/maknae/bindings.yaml";
        let old_explicit = at(a, Some("x"), &[(666, "mallory", "adversary")]);
        let old_empty = at(a, Some("e"), &[]);
        let old_absent = at(a, None, &[]);
        let new_absent = at(b, None, &[]);
        let new_explicit = at(b, Some("x"), &[(666, "mallory", "adversary")]);
        let guard = |p: &IdentityLayer, f: &IdentityLayer, missing: bool| {
            drops_explicit_bindings(p, f, missing)
        };
        assert_eq!(
            guard(&old_explicit, &new_absent, false),
            Some(BINDINGS_NOT_MOVED)
        );
        assert_eq!(
            guard(&old_explicit, &new_absent, true),
            Some(BINDINGS_NOT_MOVED)
        );
        assert_eq!(
            guard(&old_empty, &new_absent, false),
            Some(BINDINGS_NOT_MOVED),
            "an explicit `bindings: {{}}` is explicit"
        );
        assert_eq!(
            guard(&old_absent, &new_absent, false),
            None,
            "the shipped default upgrades in one transition"
        );
        assert_eq!(
            guard(&old_absent, &new_absent, true),
            None,
            "nothing explicit to drop"
        );
        assert_eq!(
            guard(&old_explicit, &new_explicit, false),
            None,
            "the block was pasted"
        );
        let steady = at(b, Some("x"), &[]);
        assert_eq!(guard(&steady, &new_absent, true), Some(BINDINGS_MISSING));
        assert_eq!(
            guard(&steady, &new_absent, false),
            Some(BINDINGS_KEY_DROPPED),
            "a dropped bindings: key is not a reset"
        );
        assert_eq!(
            guard(&at(b, Some("e"), &[]), &new_absent, false),
            Some(BINDINGS_KEY_DROPPED),
            "an explicit `bindings: {{}}` is explicit"
        );
        assert_eq!(guard(&steady, &steady, false), None, "an unchanged reboot");
        assert_eq!(guard(&new_absent, &new_absent, true), None);
        assert_eq!(
            guard(&IdentityLayer::default(), &new_absent, true),
            None,
            "a store from before the identity layer"
        );
        for other in [
            "/private/etc/maknae/authz.yaml",
            "/etc//maknae/authz.yaml",
            "/opt/x/authz.yaml",
            "/etc/maknae/policy.yaml",
            "/etc/maknae/bindings.yaml.bak",
            "/etc/maknae/",
        ] {
            assert_eq!(
                guard(&at(other, Some("x"), &[]), &new_absent, false),
                Some(BINDINGS_NOT_MOVED),
                "{other}"
            );
            assert_eq!(
                guard(&at(other, Some("x"), &[]), &new_explicit, false),
                None,
                "{other}, pasted"
            );
        }
        for respelled in [
            "/private/etc/maknae/bindings.yaml",
            "/etc/maknae/./bindings.yaml",
        ] {
            let p = at(respelled, Some("x"), &[]);
            assert_eq!(
                guard(&p, &new_absent, false),
                Some(BINDINGS_KEY_DROPPED),
                "{respelled}"
            );
            assert_eq!(guard(&p, &new_explicit, false), None, "{respelled}");
            assert_eq!(
                guard(&p, &new_absent, true),
                Some(BINDINGS_MISSING),
                "{respelled}"
            );
        }
        assert!(BINDINGS_NOT_MOVED.contains("/etc/maknae/bindings.yaml"));
        for m in [BINDINGS_MISSING, BINDINGS_KEY_DROPPED] {
            assert!(m.contains("sudo maknae reseed"), "{m}");
        }
    }

    #[test]
    fn an_adversary_entry_on_the_carried_uid_is_kept_and_overrides_nothing() {
        let persisted = layer(Some("x"), &[(666, "mallory", "adversary")]);
        let file = layer(
            Some("y"),
            &[(666, "uid:666", "adversary"), (1000, "alex", "admin")],
        );
        let (next, carried) = carry_forward(&file, &["mallory".into()], &persisted);
        assert_eq!(
            next,
            aliased(file, &[("mallory", 666)]),
            "the file already contains the uid; the name keeps its claim"
        );
        assert_eq!(
            carried,
            [Carried {
                uid: 666,
                name: "mallory".into(),
                overrides: vec![]
            }]
        );
        assert!(released(&persisted, &next, false).is_empty());
    }

    #[test]
    fn identity_errors_name_their_cause() {
        let cases = [
            (
                IdentityError::Graph(GraphError::EmptyLabel),
                "identity layer: record has an empty label",
            ),
            (
                IdentityError::BadAttr {
                    node: 4,
                    attr: "uid",
                },
                "identity layer: node 4 lacks a valid `uid` attribute",
            ),
            (
                IdentityError::UnknownRole("x".into()),
                "identity layer: role `x` is not compiled in",
            ),
            (
                IdentityError::Ambiguous {
                    node: 3,
                    what: "more than one binds edge",
                },
                "identity layer: node 3 is ambiguous: more than one binds edge",
            ),
            (
                IdentityError::LabelMismatch("admin".into()),
                "identity layer: compiled node `admin` is labelled differently from the layer",
            ),
            (
                IdentityError::BaselineAttr {
                    node: 5,
                    attr: "value",
                },
                "baseline: node 5 lacks a valid `value` attribute",
            ),
            (
                IdentityError::BaselineAmbiguous {
                    node: 6,
                    what: "no level",
                },
                "baseline: node 6 is ambiguous: no level",
            ),
            (
                IdentityError::SyncAttr {
                    node: 7,
                    attr: "live",
                },
                "sync base: node 7 lacks a valid `live` attribute",
            ),
            (
                IdentityError::SyncAmbiguous {
                    node: 8,
                    what: "more than one sync base",
                },
                "sync base: node 8 is ambiguous: more than one sync base",
            ),
            (
                IdentityError::ControlAttr {
                    node: 9,
                    attr: "cause",
                },
                "control layer: node 9 lacks a valid `cause` attribute",
            ),
            (
                IdentityError::ControlAmbiguous {
                    node: 10,
                    what: "a cut keyed by no task id",
                },
                "control layer: node 10 is ambiguous: a cut keyed by no task id",
            ),
            (
                IdentityError::AgentAdmin("hobi".into()),
                "identity layer: agent `hobi` is bound to admin; an agent never holds admin",
            ),
            (
                IdentityError::AgentUnbound("hobi".into()),
                "identity layer: agent `hobi` enrolls no bound subject",
            ),
        ];
        for (e, want) in cases {
            assert_eq!(e.to_string(), want);
        }
        let _: &dyn std::error::Error = &IdentityError::UnknownRole("x".into());
    }

    fn aliased(mut l: IdentityLayer, aliases: &[(&str, u32)]) -> IdentityLayer {
        l.aliases = aliases.iter().map(|(n, u)| ((*n).into(), *u)).collect();
        l
    }

    #[test]
    fn every_adversary_name_round_trips_and_a_single_name_writes_no_aliases() {
        let one = layer(Some("x"), &[(666, "mallory", "adversary")]);
        let g = build(
            &one,
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let s = g.lookup(SUBJECT, "uid:666").unwrap();
        assert!(
            !s.attrs.contains_key(ATTR_ALIASES),
            "a store from the previous build is canonical"
        );
        assert_eq!(claim_names(s), ["mallory"]);
        let two = aliased(
            layer(
                Some("x"),
                &[(7, "uid:7", "adversary"), (666, "mallory", "adversary")],
            ),
            &[("mal", 666), ("eve", 7), ("trudy", 666)],
        );
        let g = build(
            &two,
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let s = g.lookup(SUBJECT, "uid:666").unwrap();
        assert_eq!(
            s.attrs.get(ATTR_ALIASES),
            Some(&AttrValue::Str("mal,trudy".into()))
        );
        assert_eq!(claim_names(s), ["mallory", "mal", "trudy"]);
        assert_eq!(claim_names(g.lookup(SUBJECT, "uid:7").unwrap()), ["eve"]);
        assert_eq!(extract(&g).unwrap().layer, two);
        assert_eq!(
            two.claims(),
            [("eve", 7), ("mal", 666), ("mallory", 666), ("trudy", 666)]
                .map(|(n, u)| (n.to_string(), u))
                .into()
        );
        assert_eq!(two.clone().with_claims(two.claims()), two);
    }

    #[test]
    fn an_alias_that_names_no_contained_subject_refuses_to_build_and_extract() {
        for bad in [
            aliased(
                layer(
                    Some("x"),
                    &[(1, "bob", "user"), (666, "mallory", "adversary")],
                ),
                &[("eve", 1)],
            ),
            aliased(
                layer(Some("x"), &[(666, "mallory", "adversary")]),
                &[("mallory", 666)],
            ),
            aliased(
                layer(
                    Some("x"),
                    &[(7, "uid:7", "adversary"), (666, "mallory", "adversary")],
                ),
                &[("mallory", 7)],
            ),
            aliased(
                layer(Some("x"), &[(666, "mallory", "adversary")]),
                &[("a,b", 666)],
            ),
            aliased(
                layer(Some("x"), &[(666, "mallory", "adversary")]),
                &[("", 666)],
            ),
        ] {
            assert!(matches!(
                build(
                    &bad,
                    None,
                    None,
                    &ControlLayer::default(),
                    &roles(),
                    VOCAB,
                    1,
                    ProvenanceKind::Seed
                ),
                Err(IdentityError::Alias(_))
            ));
        }
        let g = build(
            &layer(
                Some("x"),
                &[
                    (1, "bob", "user"),
                    (666, "mallory", "adversary"),
                    (7, "eve", "adversary"),
                ],
            ),
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            1,
            ProvenanceKind::Seed,
        )
        .unwrap();
        let with = |id: u64, v: &str| {
            rebuild(
                &g,
                |_| true,
                vec![],
                |mut n| {
                    if n.id.0 == id {
                        n.attrs
                            .insert(ATTR_ALIASES.into(), AttrValue::Str(v.into()));
                    }
                    n
                },
            )
            .unwrap()
        };
        let id = |key: &str| g.lookup(SUBJECT, key).unwrap().id.0;
        assert!(matches!(
            extract(&with(id("uid:1"), "eve2")),
            Err(IdentityError::Ambiguous { .. })
        ));
        for v in ["mallory", "a,,b", "eve", "x,x"] {
            assert!(
                matches!(
                    extract(&with(id("uid:666"), v)),
                    Err(IdentityError::Alias(_))
                ),
                "{v}"
            );
        }
        assert_eq!(
            IdentityError::Alias("eve".into()).to_string(),
            "identity layer: adversary name `eve` does not name one contained subject"
        );
    }

    #[test]
    fn each_unresolved_alias_is_carried_even_where_another_alias_contains_the_uid() {
        let persisted = aliased(
            layer(Some("x"), &[(1001, "alice", "adversary")]),
            &[("alicia", 1001)],
        );
        let file = layer(
            Some("y"),
            &[(1001, "operator", "admin"), (1002, "alice", "adversary")],
        );
        let (next, which) = carry_forward(&file, &["alicia".into()], &persisted);
        assert_eq!(
            which,
            [Carried {
                uid: 1001,
                name: "alicia".into(),
                overrides: vec![entry(1001, "operator", "admin")]
            }]
        );
        assert_eq!(
            next.subjects,
            [
                entry(1001, "alicia", "adversary"),
                entry(1002, "alice", "adversary")
            ]
        );
        assert!(next.aliases.is_empty());
        assert_eq!(carry_forward(&next, &["alicia".into()], &persisted).0, next);
        assert!(released(&persisted, &next, false).is_empty());

        let held = layer(Some("y"), &[(1001, "alice", "adversary")]);
        let (kept, which) = carry_forward(&held, &["alicia".into()], &persisted);
        assert_eq!(kept, aliased(held.clone(), &[("alicia", 1001)]));
        assert_eq!(which[0].overrides, vec![]);

        let both = layer(Some("y"), &[(1001, "operator", "admin")]);
        let (next, which) = carry_forward(&both, &["alice".into(), "alicia".into()], &persisted);
        assert_eq!(next.subjects, [entry(1001, "alice", "adversary")]);
        assert_eq!(next.aliases, [("alicia".to_string(), 1001)].into());
        assert_eq!(which.len(), 2);
        assert_eq!(which[0].overrides, vec![entry(1001, "operator", "admin")]);
        assert!(which[1].overrides.is_empty());
    }

    #[test]
    fn a_release_names_the_alias_that_moved() {
        let persisted = aliased(
            layer(Some("x"), &[(1001, "alice", "adversary")]),
            &[("alicia", 1001)],
        );
        let next = layer(Some("y"), &[(1003, "alicia", "adversary")]);
        assert_eq!(
            released(&persisted, &next, false),
            [Released {
                uid: 1001,
                name: "alicia".into(),
                cause: ReleaseCause::NameNowResolvesTo(1003)
            }]
        );
    }

    fn enrolled(mut l: IdentityLayer, agents: &[(&str, u32)]) -> IdentityLayer {
        l.agents = agents.iter().map(|(n, u)| ((*n).into(), *u)).collect();
        l
    }

    fn built(l: &IdentityLayer) -> Result<Graph, IdentityError> {
        build(
            l,
            None,
            None,
            &ControlLayer::default(),
            &roles(),
            VOCAB,
            3,
            ProvenanceKind::Seed,
        )
    }

    fn agent_node(g: &Graph, id: &str) -> NodeRecord {
        g.lookup(crate::kernel::AGENT, &crate::kernel::agent_key(id))
            .unwrap_or_else(|| panic!("no agent node for {id}"))
            .clone()
    }

    #[test]
    fn an_agent_round_trips_through_build_and_extract() {
        let l = enrolled(
            layer(
                Some("x"),
                &[
                    (1000, "alex", "admin"),
                    (2001, "hobi", "user"),
                    (2002, "suga", "guest"),
                ],
            ),
            &[("hobi", 2001), ("suga", 2002)],
        );
        let g = built(&l).unwrap();
        assert_eq!(
            g.nodes()
                .iter()
                .filter(|n| n.kind == crate::kernel::AGENT)
                .count(),
            2
        );
        for (id, uid) in [("hobi", 2001), ("suga", 2002)] {
            let n = agent_node(&g, id);
            assert_eq!(n.label, "UNCLASSIFIED");
            assert_eq!(
                n.attrs,
                [(ATTR_UID.to_string(), AttrValue::U64(u64::from(uid)))].into()
            );
            let to: Vec<String> = g
                .out_edges(n.id, crate::kernel::ENROLLS)
                .map(|e| g.node(e.to).unwrap().key.clone())
                .collect();
            assert_eq!(to, [subject_key(uid)]);
        }
        assert_eq!(extract(&g).unwrap().layer, l);
    }

    #[test]
    fn build_refuses_an_agent_bound_to_admin() {
        let l = enrolled(
            layer(
                Some("x"),
                &[(1000, "alex", "admin"), (2001, "hobi", "user")],
            ),
            &[("hobi", 2001), ("root-agent", 1000)],
        );
        assert_eq!(
            built(&l),
            Err(IdentityError::AgentAdmin("root-agent".into()))
        );
    }

    #[test]
    fn extract_refuses_an_agent_bound_to_admin() {
        let g = one_admin();
        let subject = g
            .lookup(crate::kernel::SUBJECT, "uid:1000")
            .unwrap()
            .clone();
        let agent = NodeRecord {
            id: NodeId(100),
            kind: crate::kernel::AGENT,
            key: crate::kernel::agent_key("alex"),
            attrs: [(ATTR_UID.to_string(), AttrValue::U64(1000))].into(),
            ..subject.clone()
        };
        let enrolls = EdgeRecord {
            id: EdgeId(100),
            from: NodeId(100),
            to: subject.id,
            kind: crate::kernel::ENROLLS,
            ..g.edges()[0].clone()
        };
        let stored = regraph(&g, |_| true, vec![agent], vec![enrolls]);
        assert_eq!(
            extract(&stored),
            Err(IdentityError::AgentAdmin("alex".into()))
        );
    }

    #[test]
    fn extract_refuses_an_agent_that_enrolls_no_subject_or_another_uid() {
        let l = enrolled(
            layer(Some("x"), &[(2001, "hobi", "user"), (2002, "suga", "user")]),
            &[("hobi", 2001)],
        );
        let g = built(&l).unwrap();
        let agent = agent_node(&g, "hobi");
        let unenrolled = rebuild(&g, |e| e.kind != crate::kernel::ENROLLS, vec![], |n| n).unwrap();
        assert_eq!(
            extract(&unenrolled),
            Err(IdentityError::AgentUnbound("hobi".into()))
        );
        let suga = g.lookup(crate::kernel::SUBJECT, "uid:2002").unwrap().id;
        let mismatched = rebuild(
            &g,
            |e| e.kind != crate::kernel::ENROLLS,
            vec![EdgeRecord {
                id: EdgeId(100),
                from: agent.id,
                to: suga,
                kind: crate::kernel::ENROLLS,
                ..g.edges()[0].clone()
            }],
            |n| n,
        )
        .unwrap();
        assert_eq!(
            extract(&mismatched),
            Err(IdentityError::Ambiguous {
                node: agent.id.0,
                what: "enrolls a subject with another uid"
            })
        );
        let two = rebuild(
            &g,
            |_| true,
            vec![EdgeRecord {
                id: EdgeId(101),
                from: agent.id,
                to: suga,
                kind: crate::kernel::ENROLLS,
                ..g.edges()[0].clone()
            }],
            |n| n,
        )
        .unwrap();
        assert_eq!(
            extract(&two),
            Err(IdentityError::Ambiguous {
                node: agent.id.0,
                what: "more than one enrolls edge"
            })
        );
        let with_agent = |key: &str, uid: Option<AttrValue>| {
            rebuild(
                &g,
                |_| true,
                vec![],
                |n| {
                    if n.id != agent.id {
                        return n;
                    }
                    NodeRecord {
                        key: key.into(),
                        attrs: uid
                            .clone()
                            .map(|v| (ATTR_UID.to_string(), v))
                            .into_iter()
                            .collect(),
                        ..n
                    }
                },
            )
            .unwrap()
        };
        let bad_uid = IdentityError::BadAttr {
            node: agent.id.0,
            attr: ATTR_UID,
        };
        for (key, uid, want) in [
            (
                crate::kernel::agent_key(""),
                Some(AttrValue::U64(2001)),
                IdentityError::Ambiguous {
                    node: agent.id.0,
                    what: "agent key without an id",
                },
            ),
            (crate::kernel::agent_key("hobi"), None, bad_uid.clone()),
            (
                crate::kernel::agent_key("hobi"),
                Some(AttrValue::Str("2001".into())),
                bad_uid.clone(),
            ),
            (
                crate::kernel::agent_key("hobi"),
                Some(AttrValue::U64(u64::from(u32::MAX) + 1)),
                bad_uid.clone(),
            ),
        ] {
            assert_eq!(extract(&with_agent(&key, uid)), Err(want), "{key}");
        }
        let hobi = g.lookup(crate::kernel::SUBJECT, "uid:2001").unwrap().id;
        let unbound = rebuild(&g, |e| !(e.kind == BINDS && e.from == hobi), vec![], |n| n).unwrap();
        assert_eq!(
            extract(&unbound),
            Err(IdentityError::AgentUnbound("hobi".into()))
        );
    }

    #[test]
    fn build_refuses_an_agent_with_no_subject() {
        let l = enrolled(
            layer(Some("x"), &[(1000, "alex", "admin")]),
            &[("hobi", 2001)],
        );
        assert_eq!(built(&l), Err(IdentityError::AgentUnbound("hobi".into())));
    }

    #[test]
    fn a_contained_agent_is_allowed() {
        let l = enrolled(
            layer(Some("x"), &[(2001, "hobi", ADVERSARY)]),
            &[("hobi", 2001)],
        );
        let g = built(&l).unwrap();
        let n = agent_node(&g, "hobi");
        let subject = g.lookup(crate::kernel::SUBJECT, "uid:2001").unwrap().id;
        assert_eq!(
            g.out_edges(n.id, crate::kernel::ENROLLS)
                .map(|e| e.to)
                .collect::<Vec<_>>(),
            [subject]
        );
        assert!(g.out_edges(subject, CONTAINED).next().is_some());
        assert_eq!(extract(&g).unwrap().layer, l);
    }

    #[test]
    fn agents_are_never_carried_forward() {
        let persisted = enrolled(
            layer(Some("x"), &[(2001, "hobi", "user"), (2002, "suga", "user")]),
            &[("hobi", 2001), ("suga", 2002)],
        );
        let file = layer(Some("y"), &[(2001, "hobi", "user"), (2002, "suga", "user")]);
        let (out, carried) = carry_forward(&file, &[], &persisted);
        assert!(out.agents.is_empty());
        assert!(carried.is_empty());
        let file = enrolled(file, &[("jin", 2002)]);
        assert_eq!(carry_forward(&file, &[], &persisted).0.agents, file.agents);
    }

    #[test]
    fn agent_changes_names_enrolled_and_removed() {
        let persisted = enrolled(layer(None, &[]), &[("hobi", 2001), ("jin", 2003)]);
        let next = enrolled(layer(None, &[]), &[("hobi", 2001), ("suga", 2002)]);
        assert_eq!(
            agent_changes(&persisted, &next),
            [
                AgentChange::Removed {
                    agent: "jin".into(),
                    uid: 2003
                },
                AgentChange::Enrolled {
                    agent: "suga".into(),
                    uid: 2002
                },
            ]
        );
        assert!(agent_changes(&next, &next).is_empty());
    }

    #[test]
    fn a_uid_change_is_removed_then_enrolled() {
        let persisted = enrolled(layer(None, &[]), &[("hobi", 2001)]);
        let next = enrolled(layer(None, &[]), &[("hobi", 2005)]);
        assert_eq!(
            agent_changes(&persisted, &next),
            [
                AgentChange::Removed {
                    agent: "hobi".into(),
                    uid: 2001
                },
                AgentChange::Enrolled {
                    agent: "hobi".into(),
                    uid: 2005
                },
            ]
        );
    }
}
