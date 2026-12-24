//! The control store at rest: one sealed blob per component, its generation and the
//! content last published to it, and one for the cuts, the backlog, the ordinal and the
//! components held.
use std::collections::{BTreeMap, BTreeSet};

use maknae_config::AgentId;
use maknae_proto::desired::{AgentResource, Resource, TaskRun};
use maknae_proto::TaskId;
use maknae_vault::Audience;
use serde::{Deserialize, Serialize};

use super::project::Projection;
use super::{Backlog, Component, Cut};
use crate::conversation::dir_store::Layout;
use crate::task::CutCause;
use crate::task_store::{encode, StoreError, TaskBlobs};

/// Every cut a component can owe, for every agent, fits.
pub const CONTROL_RECORD_MAX: u64 = 64 * 1024 * 1024;

pub const CONTROL: Layout = Layout {
    what: "control",
    suffix: ".control",
    max_bytes: CONTROL_RECORD_MAX,
};

pub(crate) const CUTS: &str = "cuts";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum StoredComponent {
    Agent(String, u32),
    Helper(String, u32),
    RunnerPeople,
    RunnerAgents,
    PersonHelper(u32),
    Egress,
    Proxy,
}

fn agent(raw: String) -> Result<AgentId, String> {
    AgentId::parse(&raw).map_err(|e| e.to_string())
}

impl StoredComponent {
    fn of(c: &Component) -> StoredComponent {
        match c {
            Component::Agent { agent, uid } => {
                StoredComponent::Agent(agent.as_str().to_owned(), *uid)
            }
            Component::Helper { agent, uid } => {
                StoredComponent::Helper(agent.as_str().to_owned(), *uid)
            }
            Component::Runner(Audience::People) => StoredComponent::RunnerPeople,
            Component::Runner(Audience::Agents) => StoredComponent::RunnerAgents,
            Component::PersonHelper(uid) => StoredComponent::PersonHelper(*uid),
            Component::Egress => StoredComponent::Egress,
            Component::Proxy => StoredComponent::Proxy,
        }
    }

    fn component(self) -> Result<Component, String> {
        Ok(match self {
            StoredComponent::Agent(a, uid) => Component::Agent {
                agent: agent(a)?,
                uid,
            },
            StoredComponent::Helper(a, uid) => Component::Helper {
                agent: agent(a)?,
                uid,
            },
            StoredComponent::RunnerPeople => Component::Runner(Audience::People),
            StoredComponent::RunnerAgents => Component::Runner(Audience::Agents),
            StoredComponent::PersonHelper(uid) => Component::PersonHelper(uid),
            StoredComponent::Egress => Component::Egress,
            StoredComponent::Proxy => Component::Proxy,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum StoredContent {
    Agent(Vec<AgentResource>),
    Member(Vec<Resource>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComponentRecord {
    component: StoredComponent,
    generation: u64,
    #[serde(default)]
    shared: u64,
    content: StoredContent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CutRecord {
    ordinal: u64,
    run: TaskRun,
    agent: String,
    cause: CutCause,
    owed: Vec<StoredComponent>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CutsRecord {
    ordinal: u64,
    cuts: Vec<CutRecord>,
    backlog: Vec<(StoredComponent, String)>,
    held: Vec<StoredComponent>,
}

/// A component's generation and the content last published to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) generation: u64,
    pub(crate) content: Projection,
}

/// Everything at rest, read once at open.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub(crate) components: BTreeMap<Component, Stored>,
    pub(crate) cuts: BTreeMap<TaskId, Cut>,
    pub(crate) backlog: Backlog,
    pub(crate) ordinal: u64,
    pub(crate) generations: u64,
    pub(crate) held: BTreeSet<Component>,
}

fn refused(name: &str, why: impl std::fmt::Display) -> StoreError {
    StoreError::Io(format!("control record {name} cannot be read: {why}"))
}

/// Every blob is read and decoded, or the open is refused.
pub(crate) fn load(blobs: &dyn TaskBlobs) -> Result<Loaded, StoreError> {
    let mut loaded = Loaded::default();
    for name in blobs.names()? {
        let plain = blobs.load(&name).map_err(|e| refused(&name, e))?;
        if name == CUTS {
            let rec: CutsRecord =
                ciborium::from_reader(plain.as_slice()).map_err(|e| refused(&name, e))?;
            decode_cuts(rec, &mut loaded).map_err(|e| refused(&name, e))?;
            continue;
        }
        let rec: ComponentRecord =
            ciborium::from_reader(plain.as_slice()).map_err(|e| refused(&name, e))?;
        let component = rec.component.component().map_err(|e| refused(&name, e))?;
        if component.name() != name {
            return Err(refused(&name, "it names another component"));
        }
        let content = match (&component, rec.content) {
            (Component::Agent { .. }, StoredContent::Agent(set)) => {
                Projection::Agent(set.into_iter().collect())
            }
            (
                Component::Helper { .. }
                | Component::Runner(_)
                | Component::PersonHelper(_)
                | Component::Egress
                | Component::Proxy,
                StoredContent::Member(set),
            ) => Projection::Member(set.into_iter().collect()),
            (_, StoredContent::Agent(_) | StoredContent::Member(_)) => {
                return Err(refused(&name, "its content is of another kind"))
            }
        };
        loaded.generations = loaded.generations.max(rec.shared);
        loaded.components.insert(
            component,
            Stored {
                generation: rec.generation,
                content,
            },
        );
    }
    Ok(loaded)
}

fn decode_cuts(rec: CutsRecord, into: &mut Loaded) -> Result<(), String> {
    into.ordinal = rec.ordinal;
    for c in rec.cuts {
        let owed = c
            .owed
            .into_iter()
            .map(StoredComponent::component)
            .collect::<Result<BTreeSet<_>, _>>()?;
        let cut = Cut {
            ordinal: c.ordinal,
            run: c.run,
            agent: agent(c.agent)?,
            cause: c.cause,
            owed,
        };
        if into.cuts.insert(cut.run.task, cut).is_some() {
            return Err("two cuts name one task".into());
        }
    }
    for (c, a) in rec.backlog {
        into.backlog.0.insert((c.component()?, agent(a)?));
    }
    for c in rec.held {
        into.held.insert(c.component()?);
    }
    Ok(())
}

pub(crate) fn encode_component(
    c: &Component,
    (generation, shared): (u64, u64),
    content: &Projection,
) -> Result<maknae_io::Zeroizing<Vec<u8>>, StoreError> {
    let content = match content {
        Projection::Agent(set) => StoredContent::Agent(set.iter().copied().collect()),
        Projection::Member(set) => StoredContent::Member(set.iter().cloned().collect()),
    };
    encode(&ComponentRecord {
        component: StoredComponent::of(c),
        generation,
        shared,
        content,
    })
}

pub(crate) fn encode_cuts(
    ordinal: u64,
    cuts: &BTreeMap<TaskId, Cut>,
    backlog: &Backlog,
    held: &BTreeSet<Component>,
) -> Result<maknae_io::Zeroizing<Vec<u8>>, StoreError> {
    encode(&CutsRecord {
        ordinal,
        cuts: cuts
            .values()
            .map(|c| CutRecord {
                ordinal: c.ordinal,
                run: c.run,
                agent: c.agent.as_str().to_owned(),
                cause: c.cause,
                owed: c.owed.iter().map(StoredComponent::of).collect(),
            })
            .collect(),
        backlog: backlog
            .0
            .iter()
            .map(|(c, a)| (StoredComponent::of(c), a.as_str().to_owned()))
            .collect(),
        held: held.iter().map(StoredComponent::of).collect(),
    })
}
