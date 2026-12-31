use crate::graph::{Graph, GraphBuilder};
use crate::identity::{hex, unhex, unhex_bytes, unhex_n, Alloc, IdentityError};
use crate::kernel::{
    ACKED, ATTR_NAME, ATTR_SHA256, BACKLOG, COMPONENT, CONTROL, CUT, INCIDENT, ISSUED, NOTICE,
    OWES, PERSON_STOP, PUBLISHES, REVOKED, STOP,
};
use crate::record::{AttrValue, Attrs, EdgeKind, NodeId, NodeRecord};
use std::collections::{BTreeMap, BTreeSet};

const CONTROL_KEY: &str = "control";
const ATTR_ORDINAL: &str = "ordinal";
const ATTR_GENERATION: &str = "generation";
const ATTR_SHARED: &str = "shared";
const ATTR_HELD: &str = "held";
const ATTR_RUN: &str = "run";
const ATTR_AGENT: &str = "agent";
const ATTR_CAUSE: &str = "cause";
const ATTR_THROUGH: &str = "through";
const ATTR_RETIRE_AT: &str = "retire_at";
const ATTR_TASKER: &str = "tasker";
const ATTR_STOPPED: &str = "stopped";
const ATTR_TASK: &str = "task";
const ATTR_OPENED: &str = "opened";
const ATTR_TRIGGER: &str = "trigger";
const ATTR_REFUSED: &str = "refused";
const ATTR_COMPONENT: &str = "component";
const ATTR_HELD_FOR: &str = "held_for";
const ATTR_CONTAINED_SINCE: &str = "contained_since";
const ATTR_ID: &str = "id";
const ATTR_SINCE: &str = "since";
const ATTR_SESSION: &str = "session";
const ATTR_SEQ: &str = "seq";
const ATTR_RECORDED: &str = "recorded";
const ATTR_UNTIL: &str = "until";
const ATTR_AT: &str = "at";
const SESSION_DOWN: &str = "down";

/// What ended a cut run, as the graph stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    CloseStopped,
    CloseDropped,
    CloseAgentGone,
    CloseAgentLost,
    CloseWithdrawn,
    CloseParentEnded,
    HoldTasker,
    HoldRoot,
    HoldAgent,
}

impl Cause {
    pub const ALL: [Cause; 9] = [
        Cause::CloseStopped,
        Cause::CloseDropped,
        Cause::CloseAgentGone,
        Cause::CloseAgentLost,
        Cause::CloseWithdrawn,
        Cause::CloseParentEnded,
        Cause::HoldTasker,
        Cause::HoldRoot,
        Cause::HoldAgent,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Cause::CloseStopped => "close.stopped",
            Cause::CloseDropped => "close.dropped",
            Cause::CloseAgentGone => "close.agent_gone",
            Cause::CloseAgentLost => "close.agent_lost",
            Cause::CloseWithdrawn => "close.withdrawn",
            Cause::CloseParentEnded => "close.parent_ended",
            Cause::HoldTasker => "hold.tasker",
            Cause::HoldRoot => "hold.root",
            Cause::HoldAgent => "hold.agent",
        }
    }

    pub fn parse(name: &str) -> Option<Cause> {
        Cause::ALL.into_iter().find(|c| c.name() == name)
    }
}

/// What showed that a stop or a containment was not obeyed, as the graph stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trigger {
    Acted,
    Unacknowledged,
    StillRunning,
}

impl Trigger {
    pub const ALL: [Trigger; 3] = [
        Trigger::Acted,
        Trigger::Unacknowledged,
        Trigger::StillRunning,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Trigger::Acted => "acted",
            Trigger::Unacknowledged => "unacknowledged",
            Trigger::StillRunning => "still-running",
        }
    }

    pub fn parse(name: &str) -> Option<Trigger> {
        Trigger::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// Who had tasked a run that was ordered stopped, and when, in unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub tasker: String,
    pub at: u64,
}

/// A component's generation, the shared count it was saved with, whether it is held,
/// and each entry of the content last published to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComponentState {
    pub generation: u64,
    pub shared: u64,
    pub held: bool,
    pub published: BTreeSet<String>,
    /// When the kernel first saw this component's agent contained, in unix seconds.
    pub contained_since: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutEntry {
    pub run: u64,
    pub ordinal: u64,
    pub agent: String,
    pub cause: Cause,
    pub owed: BTreeSet<String>,
    /// `None` when nobody ordered the run stopped.
    pub order: Option<Order>,
    /// Who is contained, `agent:<id>` or `uid:<n>`, when the cut is a hold.
    pub held_for: Option<String>,
}

/// A task run an agent acknowledged the stop of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckedEntry {
    pub run: u64,
    /// The agent's count of acknowledged runs when this one was taken; an agent's runs are
    /// forgotten lowest first.
    pub seq: u64,
    pub order: Option<Order>,
    /// The cause of the cut of that run, when the kernel held one.
    pub cause: Option<Cause>,
    pub held_for: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeEntry {
    pub task: [u8; 16],
    pub run: u64,
    pub agent: String,
    pub order: Order,
    pub opened: u64,
    pub trigger: Trigger,
    pub component: Option<String>,
    pub refused: u64,
    /// Its opening is in the audit trail.
    pub recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentEntry {
    pub id: u64,
    pub since: u64,
    pub trigger: Trigger,
    pub component: Option<String>,
    /// The task and run, when the activity cited one.
    pub task: Option<([u8; 16], u64)>,
    pub opened: u64,
    pub refused: u64,
    pub session_down: bool,
    /// Its opening is in the audit trail.
    pub recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonStop {
    pub through: u64,
    pub retire_at: u64,
    pub owed: BTreeSet<String>,
}

/// When a certificate serial was revoked, and the latest its certificate ends, in unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revoked {
    pub at: u64,
    pub until: u64,
}

/// The identity name an unexpired leaf was issued to, when it ends in unix seconds, and the
/// SHA-256 of the registered identity key that asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub name: String,
    pub until: u64,
    pub identity: [u8; 32],
}

/// Components are keyed by name; every name a cut, a backlog entry or a person stop is
/// owed by is one of them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlLayer {
    pub ordinal: u64,
    pub components: BTreeMap<String, ComponentState>,
    pub cuts: BTreeMap<[u8; 16], CutEntry>,
    /// Each `(component, agent)` folded to one entry.
    pub backlog: BTreeSet<(String, String)>,
    pub person_stops: BTreeMap<u32, PersonStop>,
    /// Keyed by `(agent, task)`.
    pub acked: BTreeMap<(String, [u8; 16]), AckedEntry>,
    /// Keyed by notice id.
    pub notices: BTreeMap<u64, NoticeEntry>,
    /// Keyed by `(acting agent, who is contained)`.
    pub incidents: BTreeMap<(String, String), IncidentEntry>,
    /// Keyed by certificate serial.
    pub revoked: BTreeMap<Vec<u8>, Revoked>,
    /// Keyed by certificate serial.
    pub issued: BTreeMap<Vec<u8>, Issued>,
}

fn attrs<const N: usize>(pairs: [(&str, AttrValue); N]) -> Attrs {
    pairs.into_iter().map(|(k, v)| (k.into(), v)).collect()
}

fn entry_key(component: &str, entry: &str) -> String {
    format!("{component}/{entry}")
}

fn with(mut attrs: Attrs, attr: &str, v: Option<AttrValue>) -> Attrs {
    if let Some(v) = v {
        attrs.insert(attr.into(), v);
    }
    attrs
}

fn text(v: &Option<String>) -> Option<AttrValue> {
    v.clone().map(AttrValue::Str)
}

fn with_order(mut attrs: Attrs, order: Option<&Order>) -> Attrs {
    if let Some(o) = order {
        attrs.insert(ATTR_TASKER.into(), AttrValue::Str(o.tasker.clone()));
        attrs.insert(ATTR_STOPPED.into(), AttrValue::U64(o.at));
    }
    attrs
}

/// An empty layer adds no node, so a store written before the layer existed is canonical.
pub(crate) fn build(
    mut b: GraphBuilder,
    a: &mut Alloc,
    c: &ControlLayer,
) -> Result<GraphBuilder, IdentityError> {
    if *c == ControlLayer::default() {
        return Ok(b);
    }
    b = b.node(a.node(
        CONTROL,
        CONTROL_KEY.into(),
        attrs([(ATTR_ORDINAL, AttrValue::U64(c.ordinal))]),
    ));
    let mut ids: BTreeMap<&str, NodeId> = BTreeMap::new();
    for (name, s) in &c.components {
        let fields = attrs([
            (ATTR_GENERATION, AttrValue::U64(s.generation)),
            (ATTR_SHARED, AttrValue::U64(s.shared)),
            (ATTR_HELD, AttrValue::U64(u64::from(s.held))),
        ]);
        let since = s.contained_since.map(AttrValue::U64);
        let n = a.node(
            COMPONENT,
            name.clone(),
            with(fields, ATTR_CONTAINED_SINCE, since),
        );
        let id = n.id;
        ids.insert(name, id);
        b = b.node(n);
        for entry in &s.published {
            let stop = a.node(STOP, entry_key(name, entry), Attrs::new());
            let to = stop.id;
            b = b.node(stop).edge(a.edge(id, PUBLISHES, to));
        }
    }
    let owing = |name: &str, node: NodeId| {
        ids.get(name)
            .copied()
            .ok_or(IdentityError::ControlAmbiguous {
                node: node.0,
                what: "owed by a component the control layer does not hold",
            })
    };
    for (task, cut) in &c.cuts {
        let fields = attrs([
            (ATTR_RUN, AttrValue::U64(cut.run)),
            (ATTR_ORDINAL, AttrValue::U64(cut.ordinal)),
            (ATTR_AGENT, AttrValue::Str(cut.agent.clone())),
            (ATTR_CAUSE, AttrValue::Str(cut.cause.name().into())),
        ]);
        let fields = with(fields, ATTR_HELD_FOR, text(&cut.held_for));
        let n = a.node(CUT, hex(task), with_order(fields, cut.order.as_ref()));
        let id = n.id;
        b = b.node(n);
        for o in &cut.owed {
            b = b.edge(a.edge(owing(o, id)?, OWES, id));
        }
    }
    for (component, agent) in &c.backlog {
        let n = a.node(BACKLOG, entry_key(component, agent), Attrs::new());
        let id = n.id;
        b = b.node(n).edge(a.edge(owing(component, id)?, OWES, id));
    }
    for (uid, p) in &c.person_stops {
        let n = a.node(
            PERSON_STOP,
            uid.to_string(),
            attrs([
                (ATTR_THROUGH, AttrValue::U64(p.through)),
                (ATTR_RETIRE_AT, AttrValue::U64(p.retire_at)),
            ]),
        );
        let id = n.id;
        b = b.node(n);
        for o in &p.owed {
            b = b.edge(a.edge(owing(o, id)?, OWES, id));
        }
    }
    for ((agent, task), acked) in &c.acked {
        let cause = acked.cause.map(|c| AttrValue::Str(c.name().into()));
        let fields = attrs([
            (ATTR_RUN, AttrValue::U64(acked.run)),
            (ATTR_SEQ, AttrValue::U64(acked.seq)),
        ]);
        let fields = with(fields, ATTR_CAUSE, cause);
        let fields = with(fields, ATTR_HELD_FOR, text(&acked.held_for));
        b = b.node(a.node(
            ACKED,
            entry_key(agent, &hex(task)),
            with_order(fields, acked.order.as_ref()),
        ));
    }
    for (id, notice) in &c.notices {
        let fields = attrs([
            (ATTR_TASK, AttrValue::Str(hex(&notice.task))),
            (ATTR_RUN, AttrValue::U64(notice.run)),
            (ATTR_AGENT, AttrValue::Str(notice.agent.clone())),
            (ATTR_OPENED, AttrValue::U64(notice.opened)),
            (ATTR_TRIGGER, AttrValue::Str(notice.trigger.name().into())),
            (ATTR_REFUSED, AttrValue::U64(notice.refused)),
            (ATTR_RECORDED, AttrValue::U64(u64::from(notice.recorded))),
        ]);
        let fields = with(fields, ATTR_COMPONENT, text(&notice.component));
        let fields = with_order(fields, Some(&notice.order));
        b = b.node(a.node(NOTICE, id.to_string(), fields));
    }
    for ((agent, contained), incident) in &c.incidents {
        let mut fields = attrs([
            (ATTR_ID, AttrValue::U64(incident.id)),
            (ATTR_SINCE, AttrValue::U64(incident.since)),
            (ATTR_OPENED, AttrValue::U64(incident.opened)),
            (ATTR_TRIGGER, AttrValue::Str(incident.trigger.name().into())),
            (ATTR_REFUSED, AttrValue::U64(incident.refused)),
            (ATTR_RECORDED, AttrValue::U64(u64::from(incident.recorded))),
        ]);
        if let Some((task, run)) = incident.task {
            fields.insert(ATTR_TASK.into(), AttrValue::Str(hex(&task)));
            fields.insert(ATTR_RUN.into(), AttrValue::U64(run));
        }
        let session = incident
            .session_down
            .then(|| AttrValue::Str(SESSION_DOWN.into()));
        let fields = with(fields, ATTR_SESSION, session);
        let fields = with(fields, ATTR_COMPONENT, text(&incident.component));
        b = b.node(a.node(INCIDENT, entry_key(agent, contained), fields));
    }
    for (serial, revoked) in &c.revoked {
        let fields = attrs([
            (ATTR_AT, AttrValue::U64(revoked.at)),
            (ATTR_UNTIL, AttrValue::U64(revoked.until)),
        ]);
        b = b.node(a.node(REVOKED, hex(serial), fields));
    }
    for (serial, issued) in &c.issued {
        let fields = attrs([
            (ATTR_NAME, AttrValue::Str(issued.name.clone())),
            (ATTR_UNTIL, AttrValue::U64(issued.until)),
            (ATTR_SHA256, AttrValue::Str(hex(&issued.identity))),
        ]);
        b = b.node(a.node(ISSUED, hex(serial), fields));
    }
    Ok(b)
}

fn ambiguous(n: &NodeRecord, what: &'static str) -> IdentityError {
    IdentityError::ControlAmbiguous { node: n.id.0, what }
}

fn u64_attr(n: &NodeRecord, attr: &'static str) -> Result<u64, IdentityError> {
    match n.attrs.get(attr) {
        Some(AttrValue::U64(v)) => Ok(*v),
        _ => Err(IdentityError::ControlAttr { node: n.id.0, attr }),
    }
}

fn flag_attr(n: &NodeRecord, attr: &'static str) -> Result<bool, IdentityError> {
    match u64_attr(n, attr)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(IdentityError::ControlAttr { node: n.id.0, attr }),
    }
}

fn str_attr<'a>(n: &'a NodeRecord, attr: &'static str) -> Result<&'a str, IdentityError> {
    match n.attrs.get(attr) {
        Some(AttrValue::Str(s)) => Ok(s),
        _ => Err(IdentityError::ControlAttr { node: n.id.0, attr }),
    }
}

fn parsed_attr<T>(
    n: &NodeRecord,
    attr: &'static str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T, IdentityError> {
    parse(str_attr(n, attr)?).ok_or(IdentityError::ControlAttr { node: n.id.0, attr })
}

fn order(n: &NodeRecord) -> Result<Order, IdentityError> {
    Ok(Order {
        tasker: str_attr(n, ATTR_TASKER)?.to_string(),
        at: u64_attr(n, ATTR_STOPPED)?,
    })
}

fn optional<T>(
    n: &NodeRecord,
    attr: &str,
    read: impl FnOnce() -> Result<T, IdentityError>,
) -> Result<Option<T>, IdentityError> {
    n.attrs.contains_key(attr).then(read).transpose()
}

fn text_if_any(n: &NodeRecord, attr: &'static str) -> Result<Option<String>, IdentityError> {
    optional(n, attr, || str_attr(n, attr).map(str::to_string))
}

/// Both attributes of a task run, or neither.
fn task_run_if_any(n: &NodeRecord) -> Result<Option<([u8; 16], u64)>, IdentityError> {
    [ATTR_TASK, ATTR_RUN]
        .iter()
        .any(|a| n.attrs.contains_key(*a))
        .then(|| {
            Ok((
                parsed_attr(n, ATTR_TASK, unhex_n::<16>)?,
                u64_attr(n, ATTR_RUN)?,
            ))
        })
        .transpose()
}

/// Both attributes of an order, or neither.
fn order_if_any(n: &NodeRecord) -> Result<Option<Order>, IdentityError> {
    [ATTR_TASKER, ATTR_STOPPED]
        .iter()
        .any(|a| n.attrs.contains_key(*a))
        .then(|| order(n))
        .transpose()
}

/// A number keyed only as `to_string` writes it.
fn decimal<T: std::str::FromStr + ToString>(key: &str) -> Option<T> {
    key.parse::<T>().ok().filter(|v| v.to_string() == key)
}

fn owed_by(g: &Graph, n: &NodeRecord) -> BTreeSet<String> {
    g.in_edges(n.id, OWES)
        .filter_map(|e| g.node(e.from))
        .map(|c| c.key.clone())
        .collect()
}

/// The component of `n`'s one `kind` edge, and the rest of `n`'s key after `<component>/`.
fn owned_entry<'g>(
    g: &'g Graph,
    n: &'g NodeRecord,
    kind: EdgeKind,
) -> Result<(&'g str, &'g str), IdentityError> {
    let mut from = g.in_edges(n.id, kind).filter_map(|e| g.node(e.from));
    let (Some(c), None) = (from.next(), from.next()) else {
        return Err(ambiguous(n, "an entry that is not one component's"));
    };
    n.key
        .strip_prefix(c.key.as_str())
        .and_then(|rest| rest.strip_prefix('/'))
        .map(|entry| (c.key.as_str(), entry))
        .ok_or(ambiguous(n, "an entry keyed for another component"))
}

pub(crate) fn extract(g: &Graph) -> Result<ControlLayer, IdentityError> {
    let mut control = None;
    for n in g.nodes().iter().filter(|n| n.kind == CONTROL) {
        if n.key != CONTROL_KEY {
            return Err(ambiguous(n, "a control node keyed otherwise"));
        }
        control = Some(n);
    }
    let Some(control) = control else {
        return match g.nodes().iter().find(|n| {
            [
                COMPONENT,
                STOP,
                CUT,
                BACKLOG,
                PERSON_STOP,
                NOTICE,
                ACKED,
                INCIDENT,
                REVOKED,
                ISSUED,
            ]
            .contains(&n.kind)
        }) {
            Some(n) => Err(ambiguous(n, "control state without the control node")),
            None => Ok(ControlLayer::default()),
        };
    };
    let mut layer = ControlLayer {
        ordinal: u64_attr(control, ATTR_ORDINAL)?,
        ..ControlLayer::default()
    };
    let mut published: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for n in g.nodes().iter().filter(|n| n.kind == STOP) {
        let (component, entry) = owned_entry(g, n, PUBLISHES)?;
        published
            .entry(component)
            .or_default()
            .insert(entry.to_string());
    }
    for n in g.nodes().iter().filter(|n| n.kind == COMPONENT) {
        let state = ComponentState {
            generation: u64_attr(n, ATTR_GENERATION)?,
            shared: u64_attr(n, ATTR_SHARED)?,
            held: flag_attr(n, ATTR_HELD)?,
            published: published.remove(n.key.as_str()).unwrap_or_default(),
            contained_since: optional(n, ATTR_CONTAINED_SINCE, || {
                u64_attr(n, ATTR_CONTAINED_SINCE)
            })?,
        };
        layer.components.insert(n.key.clone(), state);
    }
    for n in g.nodes().iter().filter(|n| n.kind == CUT) {
        let task = unhex_n::<16>(&n.key).ok_or(ambiguous(n, "a cut keyed by no task id"))?;
        let cause = parsed_attr(n, ATTR_CAUSE, Cause::parse)?;
        let cut = CutEntry {
            run: u64_attr(n, ATTR_RUN)?,
            ordinal: u64_attr(n, ATTR_ORDINAL)?,
            agent: str_attr(n, ATTR_AGENT)?.to_string(),
            cause,
            owed: owed_by(g, n),
            order: order_if_any(n)?,
            held_for: text_if_any(n, ATTR_HELD_FOR)?,
        };
        layer.cuts.insert(task, cut);
    }
    for n in g.nodes().iter().filter(|n| n.kind == BACKLOG) {
        let (component, agent) = owned_entry(g, n, OWES)?;
        layer
            .backlog
            .insert((component.to_string(), agent.to_string()));
    }
    for n in g.nodes().iter().filter(|n| n.kind == PERSON_STOP) {
        let uid = decimal::<u32>(&n.key).ok_or(ambiguous(n, "a person stop keyed by no uid"))?;
        let stop = PersonStop {
            through: u64_attr(n, ATTR_THROUGH)?,
            retire_at: u64_attr(n, ATTR_RETIRE_AT)?,
            owed: owed_by(g, n),
        };
        layer.person_stops.insert(uid, stop);
    }
    for n in g.nodes().iter().filter(|n| n.kind == ACKED) {
        let (agent, task) = n
            .key
            .rsplit_once('/')
            .and_then(|(agent, task)| Some((agent, unhex_n::<16>(task)?)))
            .ok_or(ambiguous(n, "an acknowledged run keyed by no task"))?;
        let acked = AckedEntry {
            run: u64_attr(n, ATTR_RUN)?,
            seq: u64_attr(n, ATTR_SEQ)?,
            order: order_if_any(n)?,
            cause: optional(n, ATTR_CAUSE, || parsed_attr(n, ATTR_CAUSE, Cause::parse))?,
            held_for: text_if_any(n, ATTR_HELD_FOR)?,
        };
        layer.acked.insert((agent.to_string(), task), acked);
    }
    for n in g.nodes().iter().filter(|n| n.kind == NOTICE) {
        let id = decimal::<u64>(&n.key).ok_or(ambiguous(n, "a notice keyed by no id"))?;
        let notice = NoticeEntry {
            task: parsed_attr(n, ATTR_TASK, unhex_n::<16>)?,
            run: u64_attr(n, ATTR_RUN)?,
            agent: str_attr(n, ATTR_AGENT)?.to_string(),
            order: order(n)?,
            opened: u64_attr(n, ATTR_OPENED)?,
            trigger: parsed_attr(n, ATTR_TRIGGER, Trigger::parse)?,
            component: text_if_any(n, ATTR_COMPONENT)?,
            refused: u64_attr(n, ATTR_REFUSED)?,
            recorded: flag_attr(n, ATTR_RECORDED)?,
        };
        layer.notices.insert(id, notice);
    }
    let mut incident_ids = BTreeSet::new();
    for n in g.nodes().iter().filter(|n| n.kind == INCIDENT) {
        let (agent, contained) = n
            .key
            .split_once('/')
            .ok_or(ambiguous(n, "an incident keyed by no pair"))?;
        let down = |v: &str| (v == SESSION_DOWN).then_some(());
        let incident = IncidentEntry {
            id: u64_attr(n, ATTR_ID)?,
            since: u64_attr(n, ATTR_SINCE)?,
            trigger: parsed_attr(n, ATTR_TRIGGER, Trigger::parse)?,
            component: text_if_any(n, ATTR_COMPONENT)?,
            task: task_run_if_any(n)?,
            opened: u64_attr(n, ATTR_OPENED)?,
            refused: u64_attr(n, ATTR_REFUSED)?,
            session_down: optional(n, ATTR_SESSION, || parsed_attr(n, ATTR_SESSION, down))?
                .is_some(),
            recorded: flag_attr(n, ATTR_RECORDED)?,
        };
        if !incident_ids.insert(incident.id) {
            return Err(ambiguous(n, "two incidents with one id"));
        }
        layer
            .incidents
            .insert((agent.to_string(), contained.to_string()), incident);
    }
    for n in g.nodes().iter().filter(|n| n.kind == REVOKED) {
        let serial =
            unhex_bytes(&n.key).ok_or(ambiguous(n, "a revoked serial keyed by no serial"))?;
        let revoked = Revoked {
            at: u64_attr(n, ATTR_AT)?,
            until: u64_attr(n, ATTR_UNTIL)?,
        };
        layer.revoked.insert(serial, revoked);
    }
    for n in g.nodes().iter().filter(|n| n.kind == ISSUED) {
        let serial =
            unhex_bytes(&n.key).ok_or(ambiguous(n, "an issued serial keyed by no serial"))?;
        let issued = Issued {
            name: str_attr(n, ATTR_NAME)?.to_string(),
            until: u64_attr(n, ATTR_UNTIL)?,
            identity: unhex(str_attr(n, ATTR_SHA256)?)
                .ok_or(ambiguous(n, "an issued serial naming no identity key"))?,
        };
        layer.issued.insert(serial, issued);
    }
    Ok(layer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{build as build_graph, extract as extract_graph, IdentityLayer};
    use crate::kernel::{persisted_compiled_set, SCHEMA};
    use crate::record::{EdgeRecord, GraphSpace, NodeKind, ProvenanceKind};

    const COMPONENTS: [&str; 7] = [
        "agent-hobi-2001",
        "helper-hobi-2001",
        "runner-people",
        "runner-agents",
        "person-1000",
        "egress",
        "proxy",
    ];

    fn names(of: &[&str]) -> BTreeSet<String> {
        of.iter().map(|s| (*s).to_string()).collect()
    }

    fn full() -> ControlLayer {
        let components = COMPONENTS
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let i = i as u64;
                let state = ComponentState {
                    generation: 10 + i,
                    shared: 100 + i,
                    held: i.is_multiple_of(2),
                    published: (0..i).map(|e| format!("task {e:032x} run {i}")).collect(),
                    contained_since: match i {
                        0 => Some(1_760_000_300),
                        1 => Some(u64::MAX),
                        _ => None,
                    },
                };
                ((*name).to_string(), state)
            })
            .collect();
        let cuts = Cause::ALL
            .iter()
            .enumerate()
            .map(|(i, cause)| {
                let mut task = [0u8; 16];
                task[0] = 0xa0 + i as u8;
                task[15] = i as u8;
                let cut = CutEntry {
                    run: 3 + i as u64,
                    ordinal: 40 + i as u64,
                    agent: format!("agent{i}"),
                    cause: *cause,
                    owed: names(&COMPONENTS[..i % COMPONENTS.len()]),
                    order: i.is_multiple_of(2).then(|| order(i as u64)),
                    held_for: match cause {
                        Cause::HoldTasker => Some("uid:1006".into()),
                        Cause::HoldRoot => Some("uid:1007".into()),
                        Cause::HoldAgent => Some("agent:agent8".into()),
                        _ => None,
                    },
                };
                (task, cut)
            })
            .collect();
        ControlLayer {
            ordinal: 77,
            components,
            cuts,
            backlog: [
                ("egress", "hobi"),
                ("agent-hobi-2001", "hobi"),
                ("proxy", "jin"),
            ]
            .map(|(c, a)| (c.to_string(), a.to_string()))
            .into(),
            person_stops: [
                (
                    1000,
                    PersonStop {
                        through: 76,
                        retire_at: 1_760_000_086_400_000,
                        owed: names(&["runner-people", "egress", "proxy", "person-1000"]),
                    },
                ),
                (
                    u32::MAX,
                    PersonStop {
                        through: 0,
                        retire_at: u64::MAX,
                        owed: BTreeSet::new(),
                    },
                ),
            ]
            .into(),
            acked: [
                (
                    ("hobi".to_string(), task(1)),
                    AckedEntry {
                        run: 4,
                        seq: 77,
                        order: Some(order(1)),
                        cause: Some(Cause::HoldRoot),
                        held_for: Some("uid:1001".into()),
                    },
                ),
                (
                    ("jin".to_string(), task(1)),
                    AckedEntry {
                        run: u64::MAX,
                        seq: u64::MAX,
                        order: None,
                        cause: None,
                        held_for: None,
                    },
                ),
            ]
            .into(),
            notices: Trigger::ALL
                .into_iter()
                .zip([1, 78, u64::MAX])
                .map(|(trigger, id)| {
                    let notice = NoticeEntry {
                        task: task(2),
                        run: 5,
                        agent: "hobi".into(),
                        order: order(2),
                        opened: 1_760_000_200,
                        trigger,
                        component: (trigger == Trigger::StillRunning).then(|| "egress".into()),
                        refused: id - 1,
                        recorded: trigger != Trigger::Acted,
                    };
                    (id, notice)
                })
                .collect(),
            incidents: [
                (
                    ("hobi", "uid:1002"),
                    IncidentEntry {
                        id: 2,
                        since: 1_760_000_002,
                        trigger: Trigger::StillRunning,
                        component: Some("egress".into()),
                        task: Some((task(2), 5)),
                        opened: 1_760_000_200,
                        refused: 0,
                        session_down: false,
                        recorded: true,
                    },
                ),
                (
                    ("hobi", "agent:hobi"),
                    IncidentEntry {
                        id: 79,
                        since: 1_760_000_300,
                        trigger: Trigger::Unacknowledged,
                        component: None,
                        task: None,
                        opened: 1_760_000_330,
                        refused: 1,
                        session_down: true,
                        recorded: false,
                    },
                ),
                (
                    ("jin", "agent:jin"),
                    IncidentEntry {
                        id: u64::MAX - 1,
                        since: u64::MAX,
                        trigger: Trigger::Acted,
                        component: None,
                        task: None,
                        opened: u64::MAX,
                        refused: u64::MAX,
                        session_down: false,
                        recorded: true,
                    },
                ),
            ]
            .map(|((agent, contained), i)| ((agent.to_string(), contained.to_string()), i))
            .into(),
            revoked: [
                (vec![0x0a, 0xff], listed(1_760_000_000, 1_760_259_200)),
                (vec![0x00], listed(u64::MAX - 1, u64::MAX)),
            ]
            .into(),
            issued: [(vec![0x0b, 0xff], issued())].into(),
        }
    }

    fn issued() -> Issued {
        Issued {
            name: "maknae-agent-hobi".into(),
            until: 1_760_003_600,
            identity: [0x5c; 32],
        }
    }

    fn listed(at: u64, until: u64) -> Revoked {
        Revoked { at, until }
    }

    fn order(i: u64) -> Order {
        Order {
            tasker: format!("uid:{}", 1000 + i),
            at: 1_760_000_000 + i,
        }
    }

    fn acked_key(agent: &str, i: u8) -> String {
        format!("{agent}/{}", hex(&task(i)))
    }

    fn identity() -> IdentityLayer {
        IdentityLayer {
            source: "/etc/maknae/bindings.yaml".into(),
            label: "UNCLASSIFIED".into(),
            ..IdentityLayer::default()
        }
    }

    fn graph(c: &ControlLayer) -> Result<Graph, IdentityError> {
        build_graph(
            &identity(),
            None,
            None,
            c,
            &persisted_compiled_set("UNCLASSIFIED"),
            [9; 32],
            5,
            ProvenanceKind::Kernel,
        )
    }

    #[test]
    fn a_control_layer_round_trips_through_the_graph() {
        let layer = full();
        let g = graph(&layer).unwrap();
        let e = extract_graph(&g).unwrap();
        assert_eq!(e.control, layer);
        assert_eq!(e.layer, identity());
        assert_eq!(graph(&e.control).unwrap(), g);
        for n in g.nodes().iter().filter(|n| n.key != "admin") {
            assert_eq!(n.label, "UNCLASSIFIED");
        }
        let c = g.lookup(CONTROL, CONTROL_KEY).unwrap();
        assert_eq!(c.attrs.get(ATTR_ORDINAL), Some(&AttrValue::U64(77)));
        assert_eq!(c.provenance.kind, ProvenanceKind::Kernel);
        assert_eq!((c.revision, c.provenance.transition), (5, 5));

        let text = |v: &str| AttrValue::Str(v.into());
        let stored = |kind, key: &str| node(&g, kind, key).attrs;
        assert_eq!(
            stored(NOTICE, "18446744073709551615"),
            attrs([
                ("task", text("a2000000000000000000000000000002")),
                ("run", AttrValue::U64(5)),
                ("agent", text("hobi")),
                ("tasker", text("uid:1002")),
                ("stopped", AttrValue::U64(1_760_000_002)),
                ("opened", AttrValue::U64(1_760_000_200)),
                ("trigger", text("still-running")),
                ("refused", AttrValue::U64(u64::MAX - 1)),
                ("recorded", AttrValue::U64(1)),
                ("component", text("egress")),
            ])
        );
        assert!(!stored(NOTICE, "1").contains_key("component"));
        assert_eq!(
            stored(NOTICE, "1").get("recorded"),
            Some(&AttrValue::U64(0))
        );
        assert_eq!(
            stored(ACKED, "hobi/a1000000000000000000000000000001"),
            attrs([
                ("run", AttrValue::U64(4)),
                ("seq", AttrValue::U64(77)),
                ("tasker", text("uid:1001")),
                ("stopped", AttrValue::U64(1_760_000_001)),
                ("cause", text("hold.root")),
                ("held_for", text("uid:1001")),
            ])
        );
        assert_eq!(
            stored(ACKED, &acked_key("jin", 1)),
            attrs([
                ("run", AttrValue::U64(u64::MAX)),
                ("seq", AttrValue::U64(u64::MAX)),
            ])
        );
        let ordered = stored(CUT, &hex(&task(0)));
        assert_eq!(ordered.get("tasker"), Some(&text("uid:1000")));
        assert_eq!(ordered.get("stopped"), Some(&AttrValue::U64(1_760_000_000)));
        let lapsed = stored(CUT, &hex(&task(1)));
        assert!(!lapsed.contains_key("tasker") && !lapsed.contains_key("stopped"));
        assert!(!lapsed.contains_key("held_for"));
        assert_eq!(
            stored(CUT, &hex(&task(7))).get("held_for"),
            Some(&text("uid:1007"))
        );

        assert_eq!(
            stored(INCIDENT, "hobi/uid:1002"),
            attrs([
                ("id", AttrValue::U64(2)),
                ("since", AttrValue::U64(1_760_000_002)),
                ("opened", AttrValue::U64(1_760_000_200)),
                ("trigger", text("still-running")),
                ("refused", AttrValue::U64(0)),
                ("recorded", AttrValue::U64(1)),
                ("component", text("egress")),
                ("task", text("a2000000000000000000000000000002")),
                ("run", AttrValue::U64(5)),
            ])
        );
        assert_eq!(
            stored(INCIDENT, "hobi/agent:hobi"),
            attrs([
                ("id", AttrValue::U64(79)),
                ("since", AttrValue::U64(1_760_000_300)),
                ("opened", AttrValue::U64(1_760_000_330)),
                ("trigger", text("unacknowledged")),
                ("refused", AttrValue::U64(1)),
                ("recorded", AttrValue::U64(0)),
                ("session", text("down")),
            ])
        );
        assert_eq!(
            stored(COMPONENT, "agent-hobi-2001").get("contained_since"),
            Some(&AttrValue::U64(1_760_000_300))
        );
        assert!(!stored(COMPONENT, "egress").contains_key("contained_since"));
    }

    #[test]
    fn revoked_serials_round_trip_through_the_graph() {
        let serial: Vec<u8> = (0x70..0x80).collect();
        let layer = ControlLayer {
            revoked: [
                (serial, listed(1_760_000_000, 1_760_259_200)),
                (vec![0x00, 0x0f], listed(0, u64::MAX)),
            ]
            .into(),
            ..ControlLayer::default()
        };
        let g = graph(&layer).unwrap();
        let e = extract_graph(&g).unwrap();
        assert_eq!(e.control, layer);
        assert_eq!(graph(&e.control).unwrap(), g);
        assert_eq!(
            node(&g, REVOKED, "707172737475767778797a7b7c7d7e7f").attrs,
            attrs([
                ("at", AttrValue::U64(1_760_000_000)),
                ("until", AttrValue::U64(1_760_259_200)),
            ])
        );
        assert_eq!(
            node(&g, REVOKED, "000f").attrs,
            attrs([
                ("at", AttrValue::U64(0)),
                ("until", AttrValue::U64(u64::MAX)),
            ])
        );
    }

    #[test]
    fn a_layer_with_no_revoked_serial_is_the_canonical_empty_layer() {
        let bare = graph(&ControlLayer::default()).unwrap();
        assert!(bare
            .nodes()
            .iter()
            .all(|n| n.kind != CONTROL && n.kind != REVOKED));
        assert!(extract_graph(&bare).unwrap().control.revoked.is_empty());

        let one = ControlLayer {
            revoked: [(vec![1], listed(1, 2))].into(),
            ..ControlLayer::default()
        };
        let g = graph(&one).unwrap();
        assert!(g.lookup(CONTROL, CONTROL_KEY).is_some());
        let mut emptied = extract_graph(&g).unwrap().control;
        assert_eq!(emptied, one);
        emptied.revoked.clear();
        assert_eq!(graph(&emptied).unwrap(), bare);
    }

    #[test]
    fn a_revoked_node_keyed_by_no_serial_or_holding_no_time_is_refused() {
        let layer = ControlLayer {
            revoked: [(vec![0xab, 0xcd], listed(3, 7))].into(),
            ..ControlLayer::default()
        };
        let g = graph(&layer).unwrap();
        for key in ["ABCD", "abc", "abcg", "ab cd"] {
            let bad = rekeyed(&g, REVOKED, "abcd", key);
            assert_eq!(
                extract_graph(&bad),
                Err(IdentityError::ControlAmbiguous {
                    node: node(&bad, REVOKED, key).id.0,
                    what: "a revoked serial keyed by no serial"
                }),
                "{key}"
            );
        }
        let id = node(&g, REVOKED, "abcd").id.0;
        for attr in ["at", "until"] {
            for v in [None, Some(AttrValue::Str("7".into()))] {
                assert_eq!(
                    extract_graph(&with_attr(&g, REVOKED, "abcd", attr, v.clone())),
                    Err(IdentityError::ControlAttr { node: id, attr }),
                    "{attr} {v:?}"
                );
            }
        }
    }

    #[test]
    fn an_issued_serial_round_trips_and_one_missing_a_field_is_refused() {
        let layer = ControlLayer {
            issued: [(vec![0xab, 0xcd], issued())].into(),
            ..ControlLayer::default()
        };
        let g = graph(&layer).unwrap();
        assert_eq!(extract_graph(&g).unwrap().control, layer);
        let bad = rekeyed(&g, ISSUED, "abcd", "abc");
        assert_eq!(
            extract_graph(&bad),
            Err(IdentityError::ControlAmbiguous {
                node: node(&bad, ISSUED, "abc").id.0,
                what: "an issued serial keyed by no serial"
            })
        );
        let id = node(&g, ISSUED, "abcd").id.0;
        for attr in ["name", "until", "sha256"] {
            assert_eq!(
                extract_graph(&with_attr(&g, ISSUED, "abcd", attr, None)),
                Err(IdentityError::ControlAttr { node: id, attr }),
                "{attr}"
            );
        }
        let short = Some(AttrValue::Str("5c".into()));
        assert_eq!(
            extract_graph(&with_attr(&g, ISSUED, "abcd", "sha256", short)),
            Err(IdentityError::ControlAmbiguous {
                node: id,
                what: "an issued serial naming no identity key"
            })
        );
    }

    #[test]
    fn each_trigger_is_stored_by_name_and_no_other_name_is_read() {
        assert_eq!(
            Trigger::ALL.map(Trigger::name),
            ["acted", "unacknowledged", "still-running"]
        );
        for trigger in Trigger::ALL {
            assert_eq!(Trigger::parse(trigger.name()), Some(trigger));
        }
        for bad in ["", "Acted", "acted ", "still_running"] {
            assert_eq!(Trigger::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_empty_control_layer_adds_no_node_and_extracts_empty() {
        let g = graph(&ControlLayer::default()).unwrap();
        let bare = build_graph(
            &identity(),
            None,
            None,
            &ControlLayer::default(),
            &persisted_compiled_set("UNCLASSIFIED"),
            [9; 32],
            5,
            ProvenanceKind::Kernel,
        )
        .unwrap();
        assert_eq!(g, bare);
        assert!(g.nodes().iter().all(|n| ![
            CONTROL,
            COMPONENT,
            STOP,
            CUT,
            BACKLOG,
            PERSON_STOP,
            NOTICE,
            ACKED,
            INCIDENT,
            REVOKED,
            ISSUED
        ]
        .contains(&n.kind)));
        assert_eq!(extract_graph(&g).unwrap().control, ControlLayer::default());
        let only_ordinal = ControlLayer {
            ordinal: 1,
            ..ControlLayer::default()
        };
        let g = graph(&only_ordinal).unwrap();
        assert_eq!(extract_graph(&g).unwrap().control, only_ordinal);
    }

    fn edited(
        g: &Graph,
        map_node: impl Fn(NodeRecord) -> Option<NodeRecord>,
        keep_edge: impl Fn(&EdgeRecord) -> bool,
        extra: Vec<EdgeRecord>,
    ) -> Graph {
        let nodes: Vec<NodeRecord> = g.nodes().iter().cloned().filter_map(map_node).collect();
        let kept = |id: NodeId| nodes.iter().any(|n| n.id == id);
        let edges: Vec<EdgeRecord> = g
            .edges()
            .iter()
            .filter(|e| kept(e.from) && kept(e.to) && keep_edge(e))
            .cloned()
            .chain(extra)
            .collect();
        let b = GraphBuilder::new(GraphSpace::Kernel, g.revision());
        let b = nodes.into_iter().fold(b, |b, n| b.node(n));
        edges
            .into_iter()
            .fold(b, |b, e| b.edge(e))
            .build(&SCHEMA, &persisted_compiled_set("UNCLASSIFIED"))
            .unwrap()
    }

    fn node(g: &Graph, kind: NodeKind, key: &str) -> NodeRecord {
        g.lookup(kind, key).unwrap().clone()
    }

    fn with_attr(g: &Graph, kind: NodeKind, key: &str, attr: &str, v: Option<AttrValue>) -> Graph {
        let id = node(g, kind, key).id;
        edited(
            g,
            |mut n| {
                if n.id == id {
                    match &v {
                        Some(v) => n.attrs.insert(attr.into(), v.clone()),
                        None => n.attrs.remove(attr),
                    };
                }
                Some(n)
            },
            |_| true,
            vec![],
        )
    }

    fn rekeyed(g: &Graph, kind: NodeKind, key: &str, to: &str) -> Graph {
        let id = node(g, kind, key).id;
        edited(
            g,
            |mut n| {
                if n.id == id {
                    n.key = to.into();
                }
                Some(n)
            },
            |_| true,
            vec![],
        )
    }

    fn task(i: u8) -> [u8; 16] {
        let mut t = [0u8; 16];
        t[0] = 0xa0 + i;
        t[15] = i;
        t
    }

    #[test]
    fn a_control_node_that_names_no_real_cause_or_an_owed_component_with_no_node_is_refused() {
        let g = graph(&full()).unwrap();
        let cut = hex(&task(1));
        let id = node(&g, CUT, &cut).id.0;
        for cause in [
            Some(AttrValue::Str("close.vanished".into())),
            Some(AttrValue::Str(String::new())),
            Some(AttrValue::U64(0)),
            None,
        ] {
            assert_eq!(
                extract_graph(&with_attr(&g, CUT, &cut, ATTR_CAUSE, cause.clone())),
                Err(IdentityError::ControlAttr {
                    node: id,
                    attr: ATTR_CAUSE
                }),
                "{cause:?}"
            );
        }
        let acked = acked_key("hobi", 1);
        let id = node(&g, ACKED, &acked).id.0;
        for cause in [
            AttrValue::Str("hold.vanished".into()),
            AttrValue::Str(String::new()),
            AttrValue::U64(0),
        ] {
            assert_eq!(
                extract_graph(&with_attr(
                    &g,
                    ACKED,
                    &acked,
                    ATTR_CAUSE,
                    Some(cause.clone())
                )),
                Err(IdentityError::ControlAttr {
                    node: id,
                    attr: ATTR_CAUSE
                }),
                "{cause:?}"
            );
        }
        let backlog = node(&g, BACKLOG, "egress/hobi");
        let unowed = edited(&g, Some, |e| e.to != backlog.id, vec![]);
        assert_eq!(
            extract_graph(&unowed),
            Err(IdentityError::ControlAmbiguous {
                node: backlog.id.0,
                what: "an entry that is not one component's"
            })
        );
        let without_egress = edited(
            &g,
            |n| (!(n.kind == COMPONENT && n.key == "egress")).then_some(n),
            |_| true,
            vec![],
        );
        assert!(matches!(
            extract_graph(&without_egress),
            Err(IdentityError::ControlAmbiguous {
                what: "an entry that is not one component's",
                ..
            })
        ));

        let ghost = |edit: &dyn Fn(&mut ControlLayer)| {
            let mut c = full();
            edit(&mut c);
            graph(&c)
        };
        let owed_by_ghost = Err(IdentityError::ControlAmbiguous {
            node: 0,
            what: "owed by a component the control layer does not hold",
        });
        let named = |r: Result<Graph, IdentityError>| match r {
            Err(IdentityError::ControlAmbiguous { what, .. }) => {
                Err(IdentityError::ControlAmbiguous { node: 0, what })
            }
            other => other,
        };
        let refusals: [&dyn Fn(&mut ControlLayer); 3] = [
            &|c| {
                c.cuts
                    .get_mut(&task(2))
                    .unwrap()
                    .owed
                    .insert("ghost".into());
            },
            &|c| {
                c.backlog.insert(("ghost".into(), "hobi".into()));
            },
            &|c| {
                c.person_stops
                    .get_mut(&1000)
                    .unwrap()
                    .owed
                    .insert("ghost".into());
            },
        ];
        for edit in refusals {
            assert_eq!(named(ghost(edit)), owed_by_ghost);
        }
        for cause in Cause::ALL {
            let mut c = full();
            c.cuts.get_mut(&task(0)).unwrap().cause = cause;
            let g = graph(&c).unwrap();
            let key = hex(&task(0));
            assert_eq!(
                node(&g, CUT, &key).attrs.get(ATTR_CAUSE),
                Some(&AttrValue::Str(cause.name().into()))
            );
            assert_eq!(extract_graph(&g).unwrap().control, c);
            assert_eq!(Cause::parse(cause.name()), Some(cause));
        }
        let names: BTreeSet<&str> = Cause::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(names.len(), Cause::ALL.len());
        for bad in ["hold.nobody", "", "Close.stopped", "close.stopped "] {
            assert_eq!(Cause::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn extract_refuses_a_malformed_control_node() {
        let g = graph(&full()).unwrap();
        let cut = hex(&task(1));
        let ordered = hex(&task(0));
        let acked = acked_key("hobi", 1);
        let incident = "hobi/uid:1002";
        let required = [
            (CONTROL, CONTROL_KEY, ATTR_ORDINAL),
            (COMPONENT, "egress", ATTR_GENERATION),
            (COMPONENT, "egress", ATTR_SHARED),
            (COMPONENT, "egress", ATTR_HELD),
            (CUT, cut.as_str(), ATTR_RUN),
            (CUT, cut.as_str(), ATTR_ORDINAL),
            (CUT, cut.as_str(), ATTR_AGENT),
            (PERSON_STOP, "1000", ATTR_THROUGH),
            (PERSON_STOP, "1000", ATTR_RETIRE_AT),
            (CUT, ordered.as_str(), ATTR_TASKER),
            (CUT, ordered.as_str(), ATTR_STOPPED),
            (ACKED, acked.as_str(), ATTR_RUN),
            (ACKED, acked.as_str(), ATTR_SEQ),
            (ACKED, acked.as_str(), ATTR_TASKER),
            (ACKED, acked.as_str(), ATTR_STOPPED),
            (NOTICE, "1", ATTR_TASK),
            (NOTICE, "1", ATTR_RUN),
            (NOTICE, "1", ATTR_AGENT),
            (NOTICE, "1", ATTR_TASKER),
            (NOTICE, "1", ATTR_STOPPED),
            (NOTICE, "1", ATTR_OPENED),
            (NOTICE, "1", ATTR_TRIGGER),
            (NOTICE, "1", ATTR_REFUSED),
            (NOTICE, "1", ATTR_RECORDED),
            (INCIDENT, incident, "id"),
            (INCIDENT, incident, "since"),
            (INCIDENT, incident, ATTR_OPENED),
            (INCIDENT, incident, ATTR_TRIGGER),
            (INCIDENT, incident, ATTR_REFUSED),
            (INCIDENT, incident, ATTR_RECORDED),
            (INCIDENT, incident, ATTR_TASK),
            (INCIDENT, incident, ATTR_RUN),
        ];
        for (kind, key, attr) in required {
            let id = node(&g, kind, key).id.0;
            let wrong = match attr {
                ATTR_AGENT | ATTR_TASKER | ATTR_TASK | ATTR_TRIGGER => AttrValue::U64(1),
                _ => AttrValue::Str("1".into()),
            };
            for v in [None, Some(wrong)] {
                assert_eq!(
                    extract_graph(&with_attr(&g, kind, key, attr, v.clone())),
                    Err(IdentityError::ControlAttr { node: id, attr }),
                    "{key} {attr} {v:?}"
                );
            }
        }
        let egress = node(&g, COMPONENT, "egress").id.0;
        assert_eq!(
            extract_graph(&with_attr(
                &g,
                COMPONENT,
                "egress",
                ATTR_HELD,
                Some(AttrValue::U64(2))
            )),
            Err(IdentityError::ControlAttr {
                node: egress,
                attr: ATTR_HELD
            })
        );
        for held in [0, 1] {
            let e = extract_graph(&with_attr(
                &g,
                COMPONENT,
                "egress",
                ATTR_HELD,
                Some(AttrValue::U64(held)),
            ))
            .unwrap();
            assert_eq!(e.control.components["egress"].held, held == 1);
        }

        let short = &hex(&task(2))[2..];
        let upper = hex(&task(2)).to_uppercase();
        let bad_values = [
            (NOTICE, "1", ATTR_TRIGGER, AttrValue::Str("vanished".into())),
            (NOTICE, "1", ATTR_TASK, AttrValue::Str(short.into())),
            (NOTICE, "1", ATTR_TASK, AttrValue::Str(upper)),
            (
                NOTICE,
                "18446744073709551615",
                ATTR_COMPONENT,
                AttrValue::U64(1),
            ),
            (CUT, cut.as_str(), "held_for", AttrValue::U64(1)),
            (ACKED, acked.as_str(), "held_for", AttrValue::U64(1)),
            (
                COMPONENT,
                "egress",
                "contained_since",
                AttrValue::Str("1".into()),
            ),
            (
                INCIDENT,
                incident,
                ATTR_TRIGGER,
                AttrValue::Str("vanished".into()),
            ),
            (INCIDENT, incident, ATTR_TASK, AttrValue::Str(short.into())),
            (INCIDENT, incident, ATTR_COMPONENT, AttrValue::U64(1)),
            (INCIDENT, incident, "session", AttrValue::Str("up".into())),
            (INCIDENT, incident, "session", AttrValue::U64(1)),
            (NOTICE, "1", ATTR_RECORDED, AttrValue::U64(2)),
            (INCIDENT, incident, ATTR_RECORDED, AttrValue::U64(2)),
        ];
        for (kind, key, attr, v) in bad_values {
            let id = node(&g, kind, key).id.0;
            assert_eq!(
                extract_graph(&with_attr(&g, kind, key, attr, Some(v.clone()))),
                Err(IdentityError::ControlAttr { node: id, attr }),
                "{key} {attr} {v:?}"
            );
        }
        let orderless = with_attr(&g, NOTICE, "1", ATTR_TASKER, None);
        let orderless = with_attr(&orderless, NOTICE, "1", ATTR_STOPPED, None);
        assert_eq!(
            extract_graph(&orderless),
            Err(IdentityError::ControlAttr {
                node: node(&g, NOTICE, "1").id.0,
                attr: ATTR_TASKER
            })
        );

        let ambiguous = |g: &Graph, kind, key: &str, what| {
            let id = node(g, kind, key).id.0;
            (
                g.clone(),
                Err(IdentityError::ControlAmbiguous { node: id, what }),
            )
        };
        let stop = format!("egress/task {:032x} run 5", 0);
        let control = node(&g, CONTROL, CONTROL_KEY);
        let proxy = node(&g, COMPONENT, "proxy").id;
        let backlog = node(&g, BACKLOG, "egress/hobi").id;
        let second_owner = EdgeRecord {
            id: crate::record::EdgeId(9_999),
            space: GraphSpace::Kernel,
            from: proxy,
            to: backlog,
            kind: OWES,
            label: "UNCLASSIFIED".into(),
            provenance: control.provenance,
            revision: control.revision,
            attrs: Attrs::new(),
        };
        let cases = [
            ambiguous(
                &rekeyed(&g, CONTROL, CONTROL_KEY, "controls"),
                CONTROL,
                "controls",
                "a control node keyed otherwise",
            ),
            ambiguous(
                &rekeyed(&g, STOP, &stop, "proxy/task 0 run 5"),
                STOP,
                "proxy/task 0 run 5",
                "an entry keyed for another component",
            ),
            ambiguous(
                &rekeyed(&g, STOP, &stop, "egresstask 0 run 5"),
                STOP,
                "egresstask 0 run 5",
                "an entry keyed for another component",
            ),
            ambiguous(
                &edited(&g, Some, |_| true, vec![second_owner]),
                BACKLOG,
                "egress/hobi",
                "an entry that is not one component's",
            ),
            ambiguous(
                &rekeyed(&g, CUT, &cut, &cut.to_uppercase()),
                CUT,
                &cut.to_uppercase(),
                "a cut keyed by no task id",
            ),
            ambiguous(
                &rekeyed(&g, CUT, &cut, &cut[2..]),
                CUT,
                &cut[2..],
                "a cut keyed by no task id",
            ),
            ambiguous(
                &rekeyed(&g, PERSON_STOP, "1000", "01000"),
                PERSON_STOP,
                "01000",
                "a person stop keyed by no uid",
            ),
            ambiguous(
                &rekeyed(&g, PERSON_STOP, "1000", "4294967296"),
                PERSON_STOP,
                "4294967296",
                "a person stop keyed by no uid",
            ),
        ];
        for (bad, want) in cases {
            assert_eq!(extract_graph(&bad), want);
        }

        for key in ["x", "01", "+1", "18446744073709551616"] {
            let (bad, want) = ambiguous(
                &rekeyed(&g, NOTICE, "1", key),
                NOTICE,
                key,
                "a notice keyed by no id",
            );
            assert_eq!(extract_graph(&bad), want, "{key}");
        }
        for key in ["hobi", "hobi:uid:1002"] {
            let (bad, want) = ambiguous(
                &rekeyed(&g, INCIDENT, incident, key),
                INCIDENT,
                key,
                "an incident keyed by no pair",
            );
            assert_eq!(extract_graph(&bad), want, "{key}");
        }
        let twice = with_attr(&g, INCIDENT, incident, "id", Some(AttrValue::U64(79)));
        assert!(matches!(
            extract_graph(&twice),
            Err(IdentityError::ControlAmbiguous {
                what: "two incidents with one id",
                ..
            })
        ));

        let id_of_task = hex(&task(1));
        for key in [
            "hobi".to_string(),
            id_of_task.clone(),
            "hobi/".to_string(),
            "hobi/x".to_string(),
            format!("hobi/{}", id_of_task.to_uppercase()),
            format!("hobi/{}", &id_of_task[2..]),
        ] {
            let (bad, want) = ambiguous(
                &rekeyed(&g, ACKED, &acked, &key),
                ACKED,
                &key,
                "an acknowledged run keyed by no task",
            );
            assert_eq!(extract_graph(&bad), want, "{key}");
        }

        let kinds = [
            COMPONENT,
            STOP,
            CUT,
            BACKLOG,
            PERSON_STOP,
            NOTICE,
            ACKED,
            INCIDENT,
            REVOKED,
            ISSUED,
        ];
        for kind in kinds {
            let lone = g.nodes().iter().find(|n| n.kind == kind).unwrap().id;
            let control_kind = |k| k == CONTROL || kinds.contains(&k);
            let headless = edited(
                &g,
                |n| (n.id == lone || !control_kind(n.kind)).then_some(n),
                |_| true,
                vec![],
            );
            assert_eq!(
                extract_graph(&headless),
                Err(IdentityError::ControlAmbiguous {
                    node: lone.0,
                    what: "control state without the control node"
                }),
                "{kind:?}"
            );
        }
    }
}
