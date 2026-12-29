use crate::graph::{Graph, GraphBuilder};
use crate::identity::{hex, unhex_n, Alloc, IdentityError};
use crate::kernel::{BACKLOG, COMPONENT, CONTROL, CUT, OWES, PERSON_STOP, PUBLISHES, STOP};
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

/// A component's generation, the shared count it was saved with, whether it is held,
/// and each entry of the content last published to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComponentState {
    pub generation: u64,
    pub shared: u64,
    pub held: bool,
    pub published: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutEntry {
    pub run: u64,
    pub ordinal: u64,
    pub agent: String,
    pub cause: Cause,
    pub owed: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonStop {
    pub through: u64,
    pub retire_at: u64,
    pub owed: BTreeSet<String>,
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
}

fn attrs<const N: usize>(pairs: [(&str, AttrValue); N]) -> Attrs {
    pairs.into_iter().map(|(k, v)| (k.into(), v)).collect()
}

fn entry_key(component: &str, entry: &str) -> String {
    format!("{component}/{entry}")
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
        let n = a.node(
            COMPONENT,
            name.clone(),
            attrs([
                (ATTR_GENERATION, AttrValue::U64(s.generation)),
                (ATTR_SHARED, AttrValue::U64(s.shared)),
                (ATTR_HELD, AttrValue::U64(u64::from(s.held))),
            ]),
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
        let n = a.node(
            CUT,
            hex(task),
            attrs([
                (ATTR_RUN, AttrValue::U64(cut.run)),
                (ATTR_ORDINAL, AttrValue::U64(cut.ordinal)),
                (ATTR_AGENT, AttrValue::Str(cut.agent.clone())),
                (ATTR_CAUSE, AttrValue::Str(cut.cause.name().into())),
            ]),
        );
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

fn str_attr<'a>(n: &'a NodeRecord, attr: &'static str) -> Result<&'a str, IdentityError> {
    match n.attrs.get(attr) {
        Some(AttrValue::Str(s)) => Ok(s),
        _ => Err(IdentityError::ControlAttr { node: n.id.0, attr }),
    }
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
        return match g
            .nodes()
            .iter()
            .find(|n| [COMPONENT, STOP, CUT, BACKLOG, PERSON_STOP].contains(&n.kind))
        {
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
        let held = match u64_attr(n, ATTR_HELD)? {
            0 => false,
            1 => true,
            _ => {
                return Err(IdentityError::ControlAttr {
                    node: n.id.0,
                    attr: ATTR_HELD,
                })
            }
        };
        let state = ComponentState {
            generation: u64_attr(n, ATTR_GENERATION)?,
            shared: u64_attr(n, ATTR_SHARED)?,
            held,
            published: published.remove(n.key.as_str()).unwrap_or_default(),
        };
        layer.components.insert(n.key.clone(), state);
    }
    for n in g.nodes().iter().filter(|n| n.kind == CUT) {
        let task = unhex_n::<16>(&n.key).ok_or(ambiguous(n, "a cut keyed by no task id"))?;
        let cause = Cause::parse(str_attr(n, ATTR_CAUSE)?).ok_or(IdentityError::ControlAttr {
            node: n.id.0,
            attr: ATTR_CAUSE,
        })?;
        let cut = CutEntry {
            run: u64_attr(n, ATTR_RUN)?,
            ordinal: u64_attr(n, ATTR_ORDINAL)?,
            agent: str_attr(n, ATTR_AGENT)?.to_string(),
            cause,
            owed: owed_by(g, n),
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
        let uid = n
            .key
            .parse::<u32>()
            .ok()
            .filter(|u| u.to_string() == n.key)
            .ok_or(ambiguous(n, "a person stop keyed by no uid"))?;
        let stop = PersonStop {
            through: u64_attr(n, ATTR_THROUGH)?,
            retire_at: u64_attr(n, ATTR_RETIRE_AT)?,
            owed: owed_by(g, n),
        };
        layer.person_stops.insert(uid, stop);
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
        }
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
        assert!(g
            .nodes()
            .iter()
            .all(|n| ![CONTROL, COMPONENT, STOP, CUT, BACKLOG, PERSON_STOP].contains(&n.kind)));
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
        let attrs = [
            (CONTROL, CONTROL_KEY, ATTR_ORDINAL),
            (COMPONENT, "egress", ATTR_GENERATION),
            (COMPONENT, "egress", ATTR_SHARED),
            (COMPONENT, "egress", ATTR_HELD),
            (CUT, cut.as_str(), ATTR_RUN),
            (CUT, cut.as_str(), ATTR_ORDINAL),
            (CUT, cut.as_str(), ATTR_AGENT),
            (PERSON_STOP, "1000", ATTR_THROUGH),
            (PERSON_STOP, "1000", ATTR_RETIRE_AT),
        ];
        for (kind, key, attr) in attrs {
            let id = node(&g, kind, key).id.0;
            let wrong = match attr {
                ATTR_AGENT => AttrValue::U64(1),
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

        let kinds = [COMPONENT, STOP, CUT, BACKLOG, PERSON_STOP];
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
