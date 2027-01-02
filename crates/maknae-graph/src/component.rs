//! A component's policy graph (ADR-0044 decision 2): the providers and tools one named
//! component may use, under one policy version.
use crate::format::FormatError;
use crate::graph::{Graph, GraphBuilder, GraphError};
use crate::identity::{hex, unhex};
use crate::record::{
    AttrValue, Attrs, EdgeId, EdgeKind, EdgeRecord, GraphSpace, NodeId, NodeKind, NodeRecord,
    Provenance, ProvenanceKind,
};
use crate::schema::{CompiledSet, Schema};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const SCHEMA_VERSION: u16 = 1;
pub const MAX_BYTES: usize = 1 << 20;

pub const GRAPH: NodeKind = NodeKind(1);
pub const PROVIDER: NodeKind = NodeKind(2);
pub const TOOL: NodeKind = NodeKind(3);
pub const PROGRAM: NodeKind = NodeKind(4);

pub const HOLDS: EdgeKind = EdgeKind(1);
pub const RUNS: EdgeKind = EdgeKind(2);

pub const GRAPH_KEY: &str = "graph";

pub const SPACE: GraphSpace = GraphSpace::Shared;
pub const REVISION: u64 = 0;
pub const PROVENANCE: Provenance = Provenance {
    kind: ProvenanceKind::Kernel,
    transition: 0,
};

/// Decode a component graph only through [`decode`], never `format::decode` with this schema.
pub static SCHEMA: Schema = Schema {
    version: SCHEMA_VERSION,
    node_kinds: &[
        (GRAPH, "Graph"),
        (PROVIDER, "Provider"),
        (TOOL, "Tool"),
        (PROGRAM, "Program"),
    ],
    edge_kinds: &[(HOLDS, "holds"), (RUNS, "runs")],
    triples: &[
        (GRAPH, HOLDS, PROVIDER),
        (GRAPH, HOLDS, TOOL),
        (TOOL, RUNS, PROGRAM),
    ],
    compiled_kinds: &[],
    forbidden_targets: &[],
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentGraph {
    pub component: String,
    pub host: String,
    pub policy: [u8; 48],
    pub providers: Vec<Provider>,
    pub tools: Vec<Tool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub name: String,
    pub endpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub limits: Limits,
    pub programs: Vec<Program>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub name: String,
    pub limits: Limits,
}

pub type Limits = BTreeMap<String, Limit>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Limit {
    Text(String),
    Flag(bool),
    Each(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentError {
    Graph(GraphError),
    TooLarge { bytes: usize },
}

impl fmt::Display for ComponentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Graph(e) => write!(f, "component graph: {e}"),
            Self::TooLarge { bytes } => write!(
                f,
                "component graph is {bytes} bytes, over the {MAX_BYTES}-byte cap"
            ),
        }
    }
}

impl std::error::Error for ComponentError {}

const ATTR_COMPONENT: &str = "component";
const ATTR_HOST: &str = "host";
const ATTR_POLICY: &str = "policy";
const ATTR_ENDPOINT: &str = "endpoint";
const TEXT: &str = "text";
const FLAG: &str = "flag";
const EACH: &str = "each";

fn item_key(name: &str, i: u64) -> String {
    format!("{EACH}/{name}/{i:06}")
}

type Key = (NodeKind, String);

#[derive(Default)]
struct Records {
    nodes: BTreeMap<Key, Attrs>,
    edges: BTreeSet<(Key, EdgeKind, Key)>,
}

impl Records {
    fn node(&mut self, kind: NodeKind, key: String, attrs: Attrs) -> Result<Key, GraphError> {
        match self.nodes.entry((kind, key)) {
            Entry::Vacant(v) => {
                let key = v.key().clone();
                v.insert(attrs);
                Ok(key)
            }
            Entry::Occupied(o) => Err(GraphError::DuplicateKey {
                kind,
                key: o.key().1.clone(),
            }),
        }
    }

    fn builder(self) -> GraphBuilder {
        let mut b = GraphBuilder::new(SPACE, REVISION);
        let mut ids: BTreeMap<&Key, NodeId> = BTreeMap::new();
        for (i, (key, attrs)) in self.nodes.iter().enumerate() {
            let id = NodeId(i as u64 + 1);
            ids.insert(key, id);
            b = b.node(NodeRecord {
                id,
                space: SPACE,
                kind: key.0,
                key: key.1.clone(),
                label: label(SCHEMA.node_kind_name(key.0)),
                provenance: PROVENANCE,
                revision: REVISION,
                attrs: attrs.clone(),
            });
        }
        for (i, (from, kind, to)) in self.edges.iter().enumerate() {
            b = b.edge(EdgeRecord {
                id: EdgeId(i as u64 + 1),
                space: SPACE,
                from: ids[from],
                to: ids[to],
                kind: *kind,
                label: label(SCHEMA.edge_kind_name(*kind)),
                provenance: PROVENANCE,
                revision: REVISION,
                attrs: Attrs::new(),
            });
        }
        b
    }
}

fn label(name: Option<&'static str>) -> String {
    name.expect("a component graph emits only kinds its schema names")
        .to_owned()
}

fn limit_attrs(kind: NodeKind, limits: &Limits) -> Result<Attrs, GraphError> {
    let mut attrs = Attrs::new();
    let mut put = |key: String, value| match attrs.entry(key) {
        Entry::Vacant(v) => {
            v.insert(value);
            Ok(())
        }
        Entry::Occupied(o) => Err(GraphError::DuplicateKey {
            kind,
            key: o.key().clone(),
        }),
    };
    for (name, limit) in limits {
        match limit {
            Limit::Text(s) => put(format!("{TEXT}/{name}"), AttrValue::Str(s.clone()))?,
            Limit::Flag(b) => put(format!("{FLAG}/{name}"), AttrValue::U64(u64::from(*b)))?,
            Limit::Each(items) => {
                put(format!("{EACH}/{name}"), AttrValue::U64(items.len() as u64))?;
                for (i, item) in items.iter().enumerate() {
                    put(item_key(name, i as u64), AttrValue::Str(item.clone()))?;
                }
            }
        }
    }
    Ok(attrs)
}

fn records(input: &ComponentGraph) -> Result<Records, GraphError> {
    let mut r = Records::default();
    let root = r.node(
        GRAPH,
        GRAPH_KEY.into(),
        Attrs::from([
            (
                ATTR_COMPONENT.into(),
                AttrValue::Str(input.component.clone()),
            ),
            (ATTR_HOST.into(), AttrValue::Str(input.host.clone())),
            (ATTR_POLICY.into(), AttrValue::Str(hex(&input.policy))),
        ]),
    )?;
    for p in &input.providers {
        let attrs = Attrs::from([(ATTR_ENDPOINT.into(), AttrValue::Str(p.endpoint.clone()))]);
        let provider = r.node(PROVIDER, p.name.clone(), attrs)?;
        r.edges.insert((root.clone(), HOLDS, provider));
    }
    for t in &input.tools {
        let tool = r.node(TOOL, t.name.clone(), limit_attrs(TOOL, &t.limits)?)?;
        r.edges.insert((root.clone(), HOLDS, tool.clone()));
        for p in &t.programs {
            let key = format!("{}/{}", t.name, p.name);
            let program = r.node(PROGRAM, key, limit_attrs(PROGRAM, &p.limits)?)?;
            r.edges.insert((tool.clone(), RUNS, program));
        }
    }
    Ok(r)
}

pub fn encode(input: &ComponentGraph) -> Result<Vec<u8>, ComponentError> {
    let (_, bytes) = records(input)
        .and_then(|r| r.builder().build_encoded(&SCHEMA, &CompiledSet::default()))
        .map_err(ComponentError::Graph)?;
    if bytes.len() > MAX_BYTES {
        return Err(ComponentError::TooLarge { bytes: bytes.len() });
    }
    Ok(bytes)
}

/// Accepts exactly the bytes `encode` produces for some graph, and returns it in name order.
pub fn decode(bytes: &[u8]) -> Result<ComponentGraph, FormatError> {
    if bytes.len() > MAX_BYTES {
        return Err(FormatError::NonCanonical);
    }
    let g = crate::format::decode(bytes, SPACE, &SCHEMA, &CompiledSet::default())?;
    read(&g)
        .filter(|input| encode(input).is_ok_and(|again| again == bytes))
        .ok_or(FormatError::NonCanonical)
}

fn str_of(v: Option<&AttrValue>) -> Option<&str> {
    match v {
        Some(AttrValue::Str(s)) => Some(s),
        _ => None,
    }
}

/// Anything `encode` would write differently is refused by `decode`'s comparison.
fn read(g: &Graph) -> Option<ComponentGraph> {
    let mut held = BTreeSet::new();
    if !g.edges().iter().all(|e| held.insert(e.to)) {
        return None;
    }
    let root = g.lookup(GRAPH, GRAPH_KEY)?;
    let mut input = ComponentGraph {
        component: str_of(root.attrs.get(ATTR_COMPONENT))?.to_owned(),
        host: str_of(root.attrs.get(ATTR_HOST))?.to_owned(),
        policy: unhex(str_of(root.attrs.get(ATTR_POLICY))?)?,
        providers: Vec::new(),
        tools: Vec::new(),
    };
    for held in g.out_edges(root.id, HOLDS) {
        let n = g.node(held.to)?;
        if n.kind == PROVIDER {
            input.providers.push(Provider {
                name: n.key.clone(),
                endpoint: str_of(n.attrs.get(ATTR_ENDPOINT))?.to_owned(),
            });
            continue;
        }
        let prefix = format!("{}/", n.key);
        let programs = g
            .out_edges(n.id, RUNS)
            .map(|run| {
                let p = g.node(run.to)?;
                Some(Program {
                    name: p.key.strip_prefix(&prefix)?.to_owned(),
                    limits: limits_of(&p.attrs)?,
                })
            })
            .collect::<Option<_>>()?;
        input.tools.push(Tool {
            name: n.key.clone(),
            limits: limits_of(&n.attrs)?,
            programs,
        });
    }
    Some(input)
}

fn limits_of(attrs: &Attrs) -> Option<Limits> {
    let mut limits = Limits::new();
    for (key, value) in attrs {
        let (name, limit) = match (key.split_once('/')?, value) {
            ((TEXT, name), AttrValue::Str(s)) => (name, Limit::Text(s.clone())),
            ((FLAG, name), AttrValue::U64(v)) => (name, Limit::Flag(*v != 0)),
            ((EACH, name), AttrValue::U64(count)) => {
                let items = (0..*count)
                    .map(|i| str_of(attrs.get(&item_key(name, i))).map(str::to_owned))
                    .collect::<Option<_>>()?;
                (name, Limit::Each(items))
            }
            ((EACH, _), AttrValue::Str(_)) => continue,
            _ => return None,
        };
        limits.insert(name.to_owned(), limit);
    }
    Some(limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::GraphBuilder;
    use crate::record::{AttrValue, Attrs, EdgeRecord, NodeId, NodeRecord};
    use crate::schema::CompiledSet;

    fn text(s: &str) -> Limit {
        Limit::Text(s.into())
    }

    fn each(items: &[&str]) -> Limit {
        Limit::Each(items.iter().map(|s| (*s).into()).collect())
    }

    fn limits<const N: usize>(pairs: [(&str, Limit); N]) -> Limits {
        pairs.into_iter().map(|(k, v)| (k.into(), v)).collect()
    }

    fn provider(name: &str, endpoint: &str) -> Provider {
        Provider {
            name: name.into(),
            endpoint: endpoint.into(),
        }
    }

    fn program(name: &str, limits: Limits) -> Program {
        Program {
            name: name.into(),
            limits,
        }
    }

    fn sample() -> ComponentGraph {
        ComponentGraph {
            component: "maknae-tool-run-people".into(),
            host: "sentinel-943.example".into(),
            policy: std::array::from_fn(|i| i as u8),
            providers: vec![
                provider("anthropic", "https://api.sentinel-943.example/v1"),
                provider("local", "http://127.0.0.1:8080"),
            ],
            tools: vec![
                Tool {
                    name: "github-read".into(),
                    limits: limits([
                        ("image.ref", text("registry.example/gh@sha256:00")),
                        ("executes_workspace", Limit::Flag(false)),
                        ("network.sites", each(&["api.github.com", "github.com"])),
                        ("volumes.name", each(&[])),
                    ]),
                    programs: vec![
                        program(
                            "gh",
                            limits([("mode", text("shape")), ("timeout", text("2m"))]),
                        ),
                        program("git", limits([("mode", text("argv"))])),
                    ],
                },
                Tool {
                    name: "plain".into(),
                    limits: limits([("executes_workspace", Limit::Flag(true))]),
                    programs: Vec::new(),
                },
            ],
        }
    }

    fn empty() -> ComponentGraph {
        ComponentGraph {
            providers: Vec::new(),
            tools: Vec::new(),
            ..sample()
        }
    }

    /// The sample's graph with its records changed, encoded without `encode`.
    fn rebuilt(change: impl FnOnce(&mut Vec<NodeRecord>, &mut Vec<EdgeRecord>)) -> Vec<u8> {
        let bytes = encode(&sample()).unwrap();
        let g = crate::format::decode(&bytes, SPACE, &SCHEMA, &CompiledSet::default()).unwrap();
        let (mut nodes, mut edges) = (g.nodes().to_vec(), g.edges().to_vec());
        change(&mut nodes, &mut edges);
        let b = nodes
            .into_iter()
            .fold(GraphBuilder::new(SPACE, REVISION), GraphBuilder::node);
        let b = edges.into_iter().fold(b, GraphBuilder::edge);
        b.build_encoded(&SCHEMA, &CompiledSet::default()).unwrap().1
    }

    fn attrs<'a>(nodes: &'a mut [NodeRecord], kind: NodeKind, key: &str) -> &'a mut Attrs {
        &mut nodes
            .iter_mut()
            .find(|n| n.kind == kind && n.key == key)
            .unwrap()
            .attrs
    }

    /// A graph whose encoding is `len` bytes, grown through one endpoint.
    fn sized(len: usize) -> ComponentGraph {
        let mut g = sample();
        g.providers[0].endpoint = "e".into();
        let base = encode(&g).unwrap().len();
        g.providers[0].endpoint = "e".repeat(1 + len - base);
        g
    }

    #[test]
    fn a_graph_comes_back_whole_from_its_bytes() {
        for x in [sample(), empty()] {
            assert_eq!(decode(&encode(&x).unwrap()), Ok(x));
        }
    }

    #[test]
    fn records_are_numbered_from_one_and_labelled_by_their_kind() {
        let bytes = encode(&sample()).unwrap();
        let g = crate::format::decode(&bytes, SPACE, &SCHEMA, &CompiledSet::default()).unwrap();
        let nodes: Vec<_> = g
            .nodes()
            .iter()
            .map(|n| (n.id.0, n.label.as_str()))
            .collect();
        assert_eq!(
            nodes,
            [
                (1, "Graph"),
                (2, "Provider"),
                (3, "Provider"),
                (4, "Tool"),
                (5, "Tool"),
                (6, "Program"),
                (7, "Program"),
            ]
        );
        let edges: Vec<_> = g
            .edges()
            .iter()
            .map(|e| (e.id.0, e.label.as_str()))
            .collect();
        assert_eq!(
            edges,
            [
                (1, "holds"),
                (2, "holds"),
                (3, "holds"),
                (4, "holds"),
                (5, "runs"),
                (6, "runs"),
            ]
        );
    }

    #[test]
    fn one_content_has_one_encoding_whatever_its_order() {
        let bytes = encode(&sample()).unwrap();
        let mut shuffled = sample();
        shuffled.providers.reverse();
        shuffled.tools.reverse();
        shuffled.tools[1].programs.reverse();
        assert_eq!(encode(&shuffled).unwrap(), bytes);

        let changes: [fn(&mut ComponentGraph); 9] = [
            |g| g.component.push('x'),
            |g| g.host.push('x'),
            |g| g.policy[47] ^= 1,
            |g| g.providers[1].endpoint.push('x'),
            |g| {
                g.tools[0]
                    .limits
                    .insert("image.ref".into(), text("registry.example/gh@sha256:01"));
            },
            |g| {
                g.tools[0]
                    .limits
                    .insert("executes_workspace".into(), Limit::Flag(true));
            },
            |g| {
                g.tools[0].limits.insert(
                    "network.sites".into(),
                    each(&["api.github.com", "gitlab.com"]),
                );
            },
            |g| {
                g.tools[0]
                    .limits
                    .insert("volumes.name".into(), each(&["cache"]));
            },
            |g| {
                g.tools[0].programs[0]
                    .limits
                    .insert("timeout".into(), text("3m"));
            },
        ];
        for (at, change) in changes.iter().enumerate() {
            let mut g = sample();
            change(&mut g);
            assert_ne!(encode(&g).unwrap(), bytes, "{at}");
        }
    }

    #[test]
    fn only_what_encode_produces_is_accepted() {
        let bytes = encode(&sample()).unwrap();
        assert_eq!(rebuilt(|_, _| ()), bytes);
        fn sites(n: &mut [NodeRecord]) -> &mut Attrs {
            attrs(n, TOOL, "github-read")
        }
        let policy = crate::identity::hex(&sample().policy);
        let refused = [
            rebuilt(|n, _| {
                sites(n).insert("each/network.sites".into(), AttrValue::U64(3));
            }),
            rebuilt(|n, _| {
                sites(n).insert("each/network.sites".into(), AttrValue::U64(1));
            }),
            rebuilt(|n, _| {
                let a = sites(n);
                let item = a.remove("each/network.sites/000001").unwrap();
                a.insert("each/network.sites/000002".into(), item);
            }),
            rebuilt(|n, _| {
                sites(n).insert("flag/executes_workspace".into(), AttrValue::U64(2));
            }),
            rebuilt(|n, _| {
                let upper = AttrValue::Str(policy.to_uppercase());
                attrs(n, GRAPH, GRAPH_KEY).insert("policy".into(), upper);
            }),
            rebuilt(|n, _| {
                let short = AttrValue::Str(policy[..95].into());
                attrs(n, GRAPH, GRAPH_KEY).insert("policy".into(), short);
            }),
            rebuilt(|n, _| {
                let mut second = n.iter().find(|n| n.kind == GRAPH).unwrap().clone();
                second.id = NodeId(99);
                second.key = "graph-2".into();
                n.push(second);
            }),
            rebuilt(|n, e| {
                let local = n.iter().find(|n| n.key == "local").unwrap().id;
                e.retain(|e| e.to != local);
            }),
        ];
        assert_ne!(policy, policy.to_uppercase());
        for (at, bytes) in refused.iter().enumerate() {
            assert_eq!(decode(bytes), Err(FormatError::NonCanonical), "{at}");
        }
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn a_graph_of_another_vocabulary_is_refused() {
        let palette = crate::ui::Palette {
            name: "sentinel-943".into(),
            ink: crate::ui::Ink::System,
        };
        let ui = crate::ui::encode(&palette).unwrap();
        let catalog = crate::catalog::encode(&crate::catalog::CatalogInput::default()).unwrap();
        assert_eq!(decode(&ui), Err(FormatError::NonCanonical));
        let newer = FormatError::UnsupportedSchemaVersion {
            found: crate::catalog::SCHEMA_VERSION,
            expected: SCHEMA_VERSION,
        };
        assert_eq!(decode(&catalog), Err(newer));
        for ours in [encode(&sample()).unwrap(), encode(&empty()).unwrap()] {
            assert!(crate::ui::decode(&ours).is_err());
            assert!(crate::catalog::decode(&ours).is_err());
        }
    }

    #[test]
    fn two_of_one_name_are_refused() {
        let mut providers = sample();
        providers.providers[1].name = "anthropic".into();
        let mut tools = sample();
        tools.tools[1].name = "github-read".into();
        let mut lists = sample();
        let item = each(&["a"]);
        lists.tools[0].limits = limits([("x", item), ("x/000000", each(&[]))]);
        let duplicate = |kind, key: &str| {
            Err(ComponentError::Graph(GraphError::DuplicateKey {
                kind,
                key: key.into(),
            }))
        };
        assert_eq!(encode(&providers), duplicate(PROVIDER, "anthropic"));
        assert_eq!(encode(&tools), duplicate(TOOL, "github-read"));
        assert_eq!(encode(&lists), duplicate(TOOL, "each/x/000000"));
        let mut same = sample();
        same.providers.push(same.providers[0].clone());
        assert_eq!(encode(&same), duplicate(PROVIDER, "anthropic"));
    }

    #[test]
    fn an_entry_held_twice_is_refused_before_it_is_copied() {
        let twice = rebuilt(|_, e| {
            let mut again = e[0].clone();
            again.id = EdgeId(99);
            e.push(again);
        });
        let g = crate::format::decode(&twice, SPACE, &SCHEMA, &CompiledSet::default()).unwrap();
        assert_eq!(read(&g), None);
        assert_eq!(decode(&twice), Err(FormatError::NonCanonical));
    }

    #[test]
    fn a_graph_over_the_cap_is_a_clear_error_and_never_decodes() {
        let at_cap = sized(MAX_BYTES);
        let bytes = encode(&at_cap).unwrap();
        assert_eq!(bytes.len(), MAX_BYTES);
        assert_eq!(decode(&bytes), Ok(at_cap));

        let over = sized(MAX_BYTES + 1);
        let err = encode(&over).unwrap_err();
        assert_eq!(
            err,
            ComponentError::TooLarge {
                bytes: MAX_BYTES + 1
            }
        );
        let shown = err.to_string();
        assert!(shown.contains(&(MAX_BYTES + 1).to_string()), "{shown}");
        assert!(shown.contains(&MAX_BYTES.to_string()), "{shown}");

        let beside = rebuilt(|n, _| {
            let grown = AttrValue::Str("e".repeat(MAX_BYTES));
            attrs(n, PROVIDER, "anthropic").insert("endpoint".into(), grown);
        });
        assert!(beside.len() > MAX_BYTES);
        assert_eq!(decode(&beside), Err(FormatError::NonCanonical));
        assert_eq!(
            decode(&vec![0; MAX_BYTES + 1]),
            Err(FormatError::NonCanonical)
        );
        assert_eq!(decode(&vec![0; MAX_BYTES]), Err(FormatError::BadMagic));
    }
}
