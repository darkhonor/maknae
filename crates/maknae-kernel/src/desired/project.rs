//! What one component holds stopped: the facts routed to it, the cuts it owes and its
//! backlog entries, coarsened past its wire cap and never truncated.
use std::collections::{BTreeMap, BTreeSet};

use maknae_config::AgentId;
use maknae_proto::desired::{
    AgentResource, Resource, TaskRun, WorkScope, AGENT_STOPPED_MAX, MEMBER_STOPPED_MAX,
};
use maknae_vault::Audience;

use super::{Backlog, Component, Cut};
use crate::task::StopFacts;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Projection {
    Agent(BTreeSet<AgentResource>),
    Member(BTreeSet<Resource>),
}

impl Projection {
    pub(crate) fn empty(to: &Component) -> Projection {
        match to {
            Component::Agent { .. } => Projection::Agent(BTreeSet::new()),
            Component::Helper { .. }
            | Component::Runner(_)
            | Component::PersonHelper(_)
            | Component::Egress
            | Component::Proxy => Projection::Member(BTreeSet::new()),
        }
    }

    /// As a member would hold it; an agent's own entry names the agent.
    pub(crate) fn resources(&self, to: &Component) -> Vec<Resource> {
        match (self, to) {
            (Projection::Agent(set), Component::Agent { agent, .. }) => {
                set.iter().map(|r| r.for_member(agent.as_str())).collect()
            }
            (Projection::Agent(set), _) => set.iter().map(|r| r.for_member("")).collect(),
            (Projection::Member(set), _) => set.iter().cloned().collect(),
        }
    }

    /// Whether a component holding this has cut `cut`'s run.
    pub(crate) fn covers(&self, cut: &Cut) -> bool {
        self.covering(&cut.agent, Some(cut.run))
    }

    /// Whether a component holding this has cut all of `agent`'s work.
    pub(crate) fn stops_agent(&self, agent: &AgentId) -> bool {
        self.covering(agent, None)
    }

    /// Whether a component holding this has cut the work `uid` began at or before `through`.
    pub(crate) fn stops_person(&self, uid: u32, through: u64) -> bool {
        let scope = WorkScope {
            uid,
            agent: None,
            task: None,
            since: through,
        };
        match self {
            Projection::Agent(_) => false,
            Projection::Member(set) => scope
                .covering(&set.iter().cloned().collect::<Vec<_>>())
                .is_some(),
        }
    }

    /// [`Self::covers`] for each cut it is handed, the entries built once for each agent.
    pub(crate) fn covers_each(&self) -> impl FnMut(&Cut) -> bool + '_ {
        let mut built: BTreeMap<AgentId, Vec<Resource>> = BTreeMap::new();
        move |cut| {
            let entries = built
                .entry(cut.agent.clone())
                .or_insert_with(|| self.entries(&cut.agent));
            covered(entries, &cut.agent, Some(cut.run))
        }
    }

    fn covering(&self, agent: &AgentId, task: Option<TaskRun>) -> bool {
        covered(&self.entries(agent), agent, task)
    }

    /// What a component holding this has stopped, as `agent`'s work is tested against it.
    fn entries(&self, agent: &AgentId) -> Vec<Resource> {
        match self {
            Projection::Agent(set) => set.iter().map(|r| r.for_member(agent.as_str())).collect(),
            Projection::Member(set) => set
                .iter()
                .filter(|r| match r {
                    Resource::User(_) | Resource::UserWork { .. } => false,
                    Resource::Task(_) | Resource::Agent(_) | Resource::Site => true,
                })
                .cloned()
                .collect(),
        }
    }
}

fn covered(entries: &[Resource], agent: &AgentId, task: Option<TaskRun>) -> bool {
    let scope = WorkScope {
        uid: 0,
        agent: Some(agent.as_str().to_owned()),
        task,
        since: 0,
    };
    scope.covering(entries).is_some()
}

/// Whether `to` is told of an agent's work: its own session, its helper, the agents'
/// runner, egress and the proxy.
pub(crate) fn routes_agent(to: &Component, agent: &AgentId) -> bool {
    match to {
        Component::Agent { agent: a, .. } | Component::Helper { agent: a, .. } => a == agent,
        Component::Runner(Audience::Agents) | Component::Egress | Component::Proxy => true,
        Component::Runner(Audience::People) | Component::PersonHelper(_) => false,
    }
}

/// Whether `to` is told of a person's work: the people's runner, that person's helper,
/// egress and the proxy.
pub(crate) fn routes_person(to: &Component, uid: u32) -> bool {
    match to {
        Component::PersonHelper(u) => *u == uid,
        Component::Runner(Audience::People) | Component::Egress | Component::Proxy => true,
        Component::Agent { .. }
        | Component::Helper { .. }
        | Component::Runner(Audience::Agents) => false,
    }
}

/// `work` is each person's stop held, by uid, at its `through`.
pub fn project(
    facts: &StopFacts,
    cuts: &[Cut],
    backlog: &Backlog,
    work: &BTreeMap<u32, u64>,
    to: &Component,
) -> Projection {
    match to {
        Component::Agent { agent, .. } => {
            Projection::Agent(agent_projection(facts, cuts, backlog, to, agent))
        }
        Component::Helper { .. }
        | Component::Runner(_)
        | Component::PersonHelper(_)
        | Component::Egress
        | Component::Proxy => Projection::Member(member_projection(facts, cuts, backlog, work, to)),
    }
}

fn agent_projection(
    facts: &StopFacts,
    cuts: &[Cut],
    backlog: &Backlog,
    to: &Component,
    agent: &AgentId,
) -> BTreeSet<AgentResource> {
    let mut set: BTreeSet<AgentResource> = facts
        .held
        .iter()
        .filter(|(_, h)| h.agent == *agent)
        .map(|(task, h)| {
            AgentResource::Task(TaskRun {
                task: *task,
                run: h.run,
            })
        })
        .chain(
            cuts.iter()
                .filter(|c| c.owed.contains(to))
                .map(|c| AgentResource::Task(c.run)),
        )
        .collect();
    let whole = facts.agents.contains(agent) || backlog.0.contains(&(to.clone(), agent.clone()));
    if whole {
        set.insert(AgentResource::Agent);
    }
    if facts.site {
        set.insert(AgentResource::Site);
    }
    if set.len() > AGENT_STOPPED_MAX {
        set.retain(|r| matches!(r, AgentResource::Site));
        set.insert(AgentResource::Agent);
    }
    set
}

fn member_projection(
    facts: &StopFacts,
    cuts: &[Cut],
    backlog: &Backlog,
    work: &BTreeMap<u32, u64>,
    to: &Component,
) -> BTreeSet<Resource> {
    let mut tasks: BTreeMap<AgentId, BTreeSet<TaskRun>> = BTreeMap::new();
    for (task, h) in facts
        .held
        .iter()
        .filter(|(_, h)| routes_agent(to, &h.agent))
    {
        tasks.entry(h.agent.clone()).or_default().insert(TaskRun {
            task: *task,
            run: h.run,
        });
    }
    for c in cuts.iter().filter(|c| c.owed.contains(to)) {
        tasks.entry(c.agent.clone()).or_default().insert(c.run);
    }
    let mut whole: BTreeSet<AgentId> = facts
        .agents
        .iter()
        .filter(|a| routes_agent(to, a))
        .cloned()
        .collect();
    whole.extend(
        backlog
            .0
            .iter()
            .filter(|(c, _)| c == to)
            .map(|(_, a)| a.clone()),
    );
    let people: Vec<u32> = facts
        .people
        .iter()
        .copied()
        .filter(|u| routes_person(to, *u))
        .collect();
    let stopped: Vec<Resource> = work
        .iter()
        .filter(|(uid, _)| routes_person(to, **uid))
        .map(|(uid, through)| Resource::UserWork {
            uid: *uid,
            through: *through,
        })
        .collect();
    let len = |tasks: &BTreeMap<AgentId, BTreeSet<TaskRun>>, whole: &BTreeSet<AgentId>| {
        tasks.values().map(BTreeSet::len).sum::<usize>()
            + whole.len()
            + people.len()
            + stopped.len()
            + usize::from(facts.site)
    };
    while len(&tasks, &whole) > MEMBER_STOPPED_MAX {
        let busiest = tasks
            .iter()
            .filter(|(_, runs)| !runs.is_empty())
            .max_by(|(a, x), (b, y)| x.len().cmp(&y.len()).then_with(|| b.cmp(a)))
            .map(|(agent, _)| agent.clone());
        let Some(busiest) = busiest else {
            break;
        };
        tasks.remove(&busiest);
        whole.insert(busiest);
    }
    if len(&tasks, &whole) > MEMBER_STOPPED_MAX {
        return [Resource::Site].into();
    }
    let mut set: BTreeSet<Resource> = tasks.into_values().flatten().map(Resource::Task).collect();
    set.extend(
        whole
            .into_iter()
            .map(|a| Resource::Agent(a.as_str().to_owned())),
    );
    set.extend(people.into_iter().map(Resource::User));
    set.extend(stopped);
    if facts.site {
        set.insert(Resource::Site);
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: u32 = 2001;
    use crate::task::HeldRun;
    use maknae_proto::TaskId;

    fn id(s: &str) -> AgentId {
        AgentId::parse(s).unwrap()
    }

    fn task(n: u32) -> TaskId {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&n.to_be_bytes());
        TaskId(b)
    }

    fn held(agent: &str, tasks: std::ops::Range<u32>) -> BTreeMap<TaskId, HeldRun> {
        tasks
            .map(|n| {
                (
                    task(n),
                    HeldRun {
                        agent: id(agent),
                        run: 1,
                    },
                )
            })
            .collect()
    }

    fn every_component() -> Vec<Component> {
        vec![
            Component::Agent {
                agent: id("hobi"),
                uid: UID,
            },
            Component::Helper {
                agent: id("hobi"),
                uid: UID,
            },
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents),
            Component::PersonHelper(1000),
            Component::Egress,
            Component::Proxy,
        ]
    }

    fn member(p: Projection) -> BTreeSet<Resource> {
        match p {
            Projection::Member(set) => set,
            Projection::Agent(set) => panic!("an agent's projection: {set:?}"),
        }
    }

    #[test]
    fn a_held_run_reaches_its_agent_its_helper_the_agents_runner_egress_and_the_proxy() {
        let facts = StopFacts {
            held: held("hobi", 1..2),
            ..StopFacts::default()
        };
        let run = TaskRun {
            task: task(1),
            run: 1,
        };
        for to in every_component() {
            let got = project(&facts, &[], &Backlog::default(), &BTreeMap::new(), &to);
            let told = match (&to, &got) {
                (Component::Agent { .. }, Projection::Agent(set)) => {
                    set.contains(&AgentResource::Task(run))
                }
                (_, Projection::Member(set)) => set.contains(&Resource::Task(run)),
                (_, Projection::Agent(_)) => panic!("{to:?} got an agent's projection"),
            };
            let want = matches!(
                to,
                Component::Agent { .. }
                    | Component::Helper { .. }
                    | Component::Runner(Audience::Agents)
                    | Component::Egress
                    | Component::Proxy
            );
            assert_eq!(told, want, "{to:?}");
        }
        let other = project(
            &facts,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Helper {
                agent: id("jin"),
                uid: UID,
            },
        );
        assert_eq!(member(other), BTreeSet::new(), "another agent's helper");
    }

    #[test]
    fn a_persons_stop_reaches_the_peoples_runner_their_helper_egress_and_the_proxy_and_no_agents_component(
    ) {
        let work = BTreeMap::from([(1000, 7)]);
        let entry = Resource::UserWork {
            uid: 1000,
            through: 7,
        };
        for to in every_component() {
            let got = project(&StopFacts::default(), &[], &Backlog::default(), &work, &to);
            let told = match &got {
                Projection::Member(set) => {
                    assert!(set.iter().all(|r| *r == entry), "{set:?}");
                    set.contains(&entry)
                }
                Projection::Agent(set) => {
                    assert!(set.is_empty(), "{set:?}");
                    false
                }
            };
            let want = matches!(
                to,
                Component::Runner(Audience::People)
                    | Component::PersonHelper(1000)
                    | Component::Egress
                    | Component::Proxy
            );
            assert_eq!(told, want, "{to:?}");
        }
        let other = project(
            &StopFacts::default(),
            &[],
            &Backlog::default(),
            &work,
            &Component::PersonHelper(1001),
        );
        assert_eq!(member(other), BTreeSet::new(), "another person's helper");
    }

    #[test]
    fn an_agent_is_not_covered_by_a_persons_stop_of_either_kind() {
        let held = Projection::Member(
            [0, 1000]
                .into_iter()
                .flat_map(|uid| {
                    [
                        Resource::User(uid),
                        Resource::UserWork {
                            uid,
                            through: u64::MAX,
                        },
                    ]
                })
                .collect(),
        );
        assert!(!held.stops_agent(&id("hobi")));
        let cut = Cut {
            ordinal: 0,
            run: TaskRun {
                task: task(1),
                run: 1,
            },
            agent: id("hobi"),
            cause: crate::task::CutCause::Close(maknae_proto::TaskClose::Stopped),
            owed: BTreeSet::new(),
            order: None,
            held_for: None,
            told: Default::default(),
        };
        assert!(!held.covers(&cut));
        assert!(held.stops_person(1000, u64::MAX));
    }

    #[test]
    fn a_projection_stops_a_persons_work_through_what_it_holds_for_them() {
        let work = |through| Projection::Member([Resource::UserWork { uid: 1000, through }].into());
        assert!(work(7).stops_person(1000, 7));
        assert!(work(8).stops_person(1000, 7));
        assert!(!work(6).stops_person(1000, 7), "an earlier stop");
        assert!(!work(7).stops_person(1001, 7), "another person");
        let contained = Projection::Member([Resource::User(1000)].into());
        assert!(contained.stops_person(1000, u64::MAX));
        assert!(Projection::Member([Resource::Site].into()).stops_person(1000, 7));
        assert!(!Projection::Member(BTreeSet::new()).stops_person(1000, 0));
        let agent = Projection::Agent([AgentResource::Site].into());
        assert!(
            !agent.stops_person(1000, 0),
            "an agent holds no person's stop"
        );
    }

    #[test]
    fn a_persons_stop_counts_toward_a_members_cap() {
        let facts = StopFacts {
            held: held("hobi", 0..MEMBER_STOPPED_MAX as u32 - 1),
            ..StopFacts::default()
        };
        let work = BTreeMap::from([(1000, 7)]);
        let got = member(project(
            &facts,
            &[],
            &Backlog::default(),
            &work,
            &Component::Egress,
        ));
        assert_eq!(got.len(), MEMBER_STOPPED_MAX);
        let two = BTreeMap::from([(1000, 7), (1001, 7)]);
        let got = member(project(
            &facts,
            &[],
            &Backlog::default(),
            &two,
            &Component::Egress,
        ));
        assert!(
            got.contains(&Resource::Agent("hobi".into())),
            "{}",
            got.len()
        );
    }

    #[test]
    fn a_contained_person_reaches_the_peoples_runner_their_helper_egress_and_the_proxy() {
        let facts = StopFacts {
            people: [1000].into(),
            ..StopFacts::default()
        };
        for to in every_component() {
            let got = project(&facts, &[], &Backlog::default(), &BTreeMap::new(), &to);
            let told = match &got {
                Projection::Member(set) => set.contains(&Resource::User(1000)),
                Projection::Agent(set) => {
                    assert!(set.is_empty(), "{set:?}");
                    false
                }
            };
            let want = matches!(
                to,
                Component::Runner(Audience::People)
                    | Component::PersonHelper(1000)
                    | Component::Egress
                    | Component::Proxy
            );
            assert_eq!(told, want, "{to:?}");
        }
        let other = project(
            &facts,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::PersonHelper(1001),
        );
        assert_eq!(member(other), BTreeSet::new(), "another person's helper");
    }

    #[test]
    fn a_contained_agent_is_its_own_whole_entry_and_each_members_agent_entry() {
        let facts = StopFacts {
            agents: [id("hobi")].into(),
            ..StopFacts::default()
        };
        let own = project(
            &facts,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Agent {
                agent: id("hobi"),
                uid: UID,
            },
        );
        assert_eq!(own, Projection::Agent([AgentResource::Agent].into()));
        let jin = project(
            &facts,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Agent {
                agent: id("jin"),
                uid: UID,
            },
        );
        assert_eq!(jin, Projection::Agent(BTreeSet::new()));
        for to in [
            Component::Helper {
                agent: id("hobi"),
                uid: UID,
            },
            Component::Runner(Audience::Agents),
            Component::Egress,
            Component::Proxy,
        ] {
            let got = member(project(
                &facts,
                &[],
                &Backlog::default(),
                &BTreeMap::new(),
                &to,
            ));
            assert_eq!(got, [Resource::Agent("hobi".into())].into(), "{to:?}");
        }
        for to in [
            Component::Runner(Audience::People),
            Component::PersonHelper(1000),
            Component::Helper {
                agent: id("jin"),
                uid: UID,
            },
        ] {
            assert_eq!(
                member(project(
                    &facts,
                    &[],
                    &Backlog::default(),
                    &BTreeMap::new(),
                    &to
                )),
                BTreeSet::new(),
                "{to:?}"
            );
        }
    }

    #[test]
    fn site_reaches_every_component() {
        let facts = StopFacts {
            site: true,
            ..StopFacts::default()
        };
        for to in every_component() {
            let want = match &to {
                Component::Agent { .. } => Projection::Agent([AgentResource::Site].into()),
                _ => Projection::Member([Resource::Site].into()),
            };
            assert_eq!(
                project(&facts, &[], &Backlog::default(), &BTreeMap::new(), &to),
                want,
                "{to:?}"
            );
        }
    }

    #[test]
    fn a_cut_reaches_only_the_components_that_owe_it() {
        let run = TaskRun {
            task: task(1),
            run: 3,
        };
        let cut = Cut {
            ordinal: 1,
            run,
            agent: id("hobi"),
            cause: crate::task::CutCause::Close(maknae_proto::TaskClose::Stopped),
            owed: [Component::Egress].into(),
            order: None,
            held_for: None,
            told: Default::default(),
        };
        let facts = StopFacts::default();
        let egress = member(project(
            &facts,
            std::slice::from_ref(&cut),
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(egress, [Resource::Task(run)].into());
        let proxy = member(project(
            &facts,
            &[cut],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Proxy,
        ));
        assert_eq!(proxy, BTreeSet::new());
    }

    #[test]
    fn a_backlog_entry_is_one_agent_entry_for_its_component_alone() {
        let backlog = Backlog(
            [
                (Component::Proxy, id("hobi")),
                (
                    Component::Agent {
                        agent: id("hobi"),
                        uid: UID,
                    },
                    id("hobi"),
                ),
            ]
            .into(),
        );
        let facts = StopFacts::default();
        let proxy = member(project(
            &facts,
            &[],
            &backlog,
            &BTreeMap::new(),
            &Component::Proxy,
        ));
        assert_eq!(proxy, [Resource::Agent("hobi".into())].into());
        let own = project(
            &facts,
            &[],
            &backlog,
            &BTreeMap::new(),
            &Component::Agent {
                agent: id("hobi"),
                uid: UID,
            },
        );
        assert_eq!(own, Projection::Agent([AgentResource::Agent].into()));
        let egress = member(project(
            &facts,
            &[],
            &backlog,
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(egress, BTreeSet::new());
    }

    #[test]
    fn an_agents_projection_past_its_cap_is_its_agent_entry_and_keeps_site() {
        let at_cap = StopFacts {
            held: held("hobi", 0..AGENT_STOPPED_MAX as u32),
            ..StopFacts::default()
        };
        let to = Component::Agent {
            agent: id("hobi"),
            uid: UID,
        };
        match project(&at_cap, &[], &Backlog::default(), &BTreeMap::new(), &to) {
            Projection::Agent(set) => assert_eq!(set.len(), AGENT_STOPPED_MAX),
            other => panic!("{other:?}"),
        }
        let past = StopFacts {
            held: held("hobi", 0..AGENT_STOPPED_MAX as u32 + 1),
            site: true,
            ..StopFacts::default()
        };
        assert_eq!(
            project(&past, &[], &Backlog::default(), &BTreeMap::new(), &to),
            Projection::Agent([AgentResource::Agent, AgentResource::Site].into())
        );
    }

    #[test]
    fn a_member_past_its_cap_stops_the_busiest_agent_and_never_the_site() {
        let mut held_runs = held("hobi", 0..3000);
        held_runs.extend(held("jin", 3000..4000));
        held_runs.extend(held("suga", 4000..4100));
        let facts = StopFacts {
            held: held_runs,
            ..StopFacts::default()
        };
        let got = member(project(
            &facts,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert!(
            got.contains(&Resource::Agent("hobi".into())),
            "the busiest agent"
        );
        assert!(!got.contains(&Resource::Site), "never the site");
        assert!(
            !got.contains(&Resource::Agent("jin".into())),
            "one agent was enough"
        );
        assert_eq!(got.len(), 1 + 1000 + 100);
        let kept: usize = got
            .iter()
            .filter(|r| matches!(r, Resource::Task(_)))
            .count();
        assert_eq!(kept, 1100, "every other agent's runs stay exact");
        let at_cap = StopFacts {
            held: held("hobi", 0..MEMBER_STOPPED_MAX as u32),
            ..StopFacts::default()
        };
        let exact = member(project(
            &at_cap,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(
            exact.len(),
            MEMBER_STOPPED_MAX,
            "at the cap nothing is coarsened"
        );
        assert!(!exact.contains(&Resource::Agent("hobi".into())));
    }

    fn agents(n: u32) -> Vec<AgentId> {
        (0..n).map(|i| id(&format!("agent{i}"))).collect()
    }

    #[test]
    fn a_member_still_past_its_cap_with_no_task_entries_left_holds_the_site() {
        let people = StopFacts {
            people: (0..=MEMBER_STOPPED_MAX as u32).collect(),
            ..StopFacts::default()
        };
        let got = member(project(
            &people,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(got, [Resource::Site].into());
        let mut mixed = StopFacts {
            people: (0..4000).collect(),
            ..StopFacts::default()
        };
        for (n, agent) in agents(100).into_iter().enumerate() {
            mixed.held.insert(task(n as u32), HeldRun { agent, run: 1 });
        }
        let got = member(project(
            &mixed,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(got, [Resource::Site].into());
        let fits = StopFacts {
            people: (0..MEMBER_STOPPED_MAX as u32).collect(),
            ..StopFacts::default()
        };
        let got = member(project(
            &fits,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(got.len(), MEMBER_STOPPED_MAX, "at the cap");
        assert!(!got.contains(&Resource::Site));
        let elsewhere = member(project(
            &people,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Helper {
                agent: id("hobi"),
                uid: UID,
            },
        ));
        assert!(
            elsewhere.is_empty(),
            "only the components the people route to"
        );
    }

    #[test]
    fn more_distinct_agents_than_the_cap_make_the_site() {
        let many = agents(MEMBER_STOPPED_MAX as u32 + 1);
        let mut facts = StopFacts::default();
        for (n, agent) in many.iter().enumerate() {
            facts.held.insert(
                task(n as u32),
                HeldRun {
                    agent: agent.clone(),
                    run: 1,
                },
            );
        }
        let got = member(project(
            &facts,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(got, [Resource::Site].into(), "from task entries");
        let backlog = Backlog(
            many.iter()
                .map(|a| (Component::Egress, a.clone()))
                .collect(),
        );
        let got = member(project(
            &StopFacts::default(),
            &[],
            &backlog,
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(got, [Resource::Site].into(), "from a backlog");
        let one_short = Backlog(
            many[1..]
                .iter()
                .map(|a| (Component::Egress, a.clone()))
                .collect(),
        );
        let got = member(project(
            &StopFacts::default(),
            &[],
            &one_short,
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert_eq!(got.len(), MEMBER_STOPPED_MAX);
        assert!(!got.contains(&Resource::Site));
    }

    #[test]
    fn of_two_agents_equally_busy_past_the_cap_the_first_by_id_is_coarsened() {
        let mut held_runs = held("hobi", 0..2100);
        held_runs.extend(held("jin", 2100..4200));
        let facts = StopFacts {
            held: held_runs,
            ..StopFacts::default()
        };
        let got = member(project(
            &facts,
            &[],
            &Backlog::default(),
            &BTreeMap::new(),
            &Component::Egress,
        ));
        assert!(
            got.contains(&Resource::Agent("hobi".into())),
            "{:?}",
            got.len()
        );
        assert!(!got.contains(&Resource::Agent("jin".into())));
    }

    #[test]
    fn coverage_follows_the_runs_and_the_entries_a_projection_holds() {
        let cut = |agent: &str, run: u64| Cut {
            ordinal: 0,
            run: TaskRun { task: task(1), run },
            agent: id(agent),
            cause: crate::task::CutCause::Close(maknae_proto::TaskClose::Stopped),
            owed: BTreeSet::new(),
            order: None,
            held_for: None,
            told: Default::default(),
        };
        let at = Projection::Member(
            [Resource::Task(TaskRun {
                task: task(1),
                run: 2,
            })]
            .into(),
        );
        assert!(at.covers(&cut("hobi", 2)) && at.covers(&cut("hobi", 1)));
        assert!(!at.covers(&cut("hobi", 3)), "a later run");
        let other = Projection::Member(
            [Resource::Task(TaskRun {
                task: task(2),
                run: 9,
            })]
            .into(),
        );
        assert!(!other.covers(&cut("hobi", 1)), "another task");
        let agent = Projection::Member([Resource::Agent("hobi".into())].into());
        assert!(agent.covers(&cut("hobi", 7)) && !agent.covers(&cut("jin", 7)));
        assert!(agent.stops_agent(&id("hobi")) && !agent.stops_agent(&id("jin")));
        let user = Projection::Member([Resource::User(2001)].into());
        assert!(!user.covers(&cut("hobi", 1)) && !user.stops_agent(&id("hobi")));
        for uid in [0, u32::MAX] {
            let user = Projection::Member([Resource::User(uid)].into());
            assert!(!user.covers(&cut("hobi", 1)) && !user.stops_agent(&id("hobi")));
        }
        let site = Projection::Member([Resource::Site].into());
        assert!(site.covers(&cut("jin", 1)) && site.stops_agent(&id("jin")));
        let own = Projection::Agent(
            [AgentResource::Task(TaskRun {
                task: task(1),
                run: 2,
            })]
            .into(),
        );
        assert!(own.covers(&cut("hobi", 2)) && !own.covers(&cut("hobi", 3)));
        assert!(!own.stops_agent(&id("hobi")));
        for whole in [AgentResource::Agent, AgentResource::Site] {
            let p = Projection::Agent([whole].into());
            assert!(
                p.covers(&cut("hobi", 5)) && p.stops_agent(&id("hobi")),
                "{whole:?}"
            );
        }
        let cuts = [cut("hobi", 1), cut("jin", 1), cut("hobi", 3), cut("jin", 7)];
        let whole = Projection::Agent([AgentResource::Agent].into());
        for p in [&at, &other, &agent, &user, &site, &own, &whole] {
            let mut covers = p.covers_each();
            let each: Vec<bool> = cuts.iter().map(&mut covers).collect();
            let one: Vec<bool> = cuts.iter().map(|c| p.covers(c)).collect();
            assert_eq!(each, one, "{p:?}");
        }
    }
}
