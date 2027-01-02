//! Desired state (#875): what a component holds stopped, and what it answers.
use crate::board::{bounded, AGENT_ID_MAX_BYTES};
use crate::launch_wire::Framed;
use crate::{Bytes, TaskId};
use serde::{de, Deserialize, Deserializer, Serialize};
use std::time::Duration;

pub const CONTROL_MISSED_MAX: u32 = 6;
pub const APPLY_LATE_AFTER: Duration = Duration::from_secs(30);
/// A member's own bound on a cut before it answers [`ApplyFailure::StillRunning`].
pub const APPLY_WITHIN: Duration = Duration::from_secs(30);
/// An agent's 256 live tasks, `Agent` and `Site`.
pub const AGENT_STOPPED_MAX: usize = 258;
pub const MEMBER_STOPPED_MAX: usize = 4096;
/// The widest entry of either list, a `Task`.
pub(crate) const STOPPED_ENTRY_MAX: usize = 42;
/// `StandingDown::State`'s CBOR around its entries.
const STANDING_DOWN_ENVELOPE: usize = 54;
pub const STANDING_DOWN_MAX: usize =
    MEMBER_STOPPED_MAX * STOPPED_ENTRY_MAX + STANDING_DOWN_ENVELOPE;
pub const STANDING_UP_MAX: usize = 135;
/// The most of the kernel's revocation list one [`CrlPart`] carries.
pub const CRL_PART_MAX: usize = 8 * 1024;
/// How long after a beat that named it a held graph stays valid.
pub const GRAPH_VALID_FOR: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GraphVersion(pub crate::wire::CatalogDigest);

impl From<[u8; 48]> for GraphVersion {
    fn from(digest: [u8; 48]) -> Self {
        GraphVersion(crate::wire::CatalogDigest(digest))
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<GraphVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<GraphVersion>,
}

fn checked_agent_id<E: de::Error>(id: String) -> Result<String, E> {
    match (1..=AGENT_ID_MAX_BYTES).contains(&id.len()) {
        true => Ok(id),
        false => Err(E::custom(format!(
            "agent id is not 1 to {AGENT_ID_MAX_BYTES} bytes"
        ))),
    }
}

fn agent_id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    checked_agent_id(String::deserialize(d)?)
}

fn scope_agent_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(checked_agent_id)
        .transpose()
}

/// One run of a task: `run` is the durable count of its starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRun {
    pub task: TaskId,
    pub run: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Resource {
    Task(TaskRun),
    Agent(#[serde(deserialize_with = "agent_id")] String),
    User(u32),
    /// The work of `uid` stamped at or before `through`.
    UserWork {
        uid: u32,
        through: u64,
    },
    Site,
}

/// What an agent may be told to stop. It has no `User`, so a person's state cannot reach one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AgentResource {
    Task(TaskRun),
    Agent,
    Site,
}

impl AgentResource {
    pub fn for_member(self, agent: &str) -> Resource {
        match self {
            AgentResource::Task(run) => Resource::Task(run),
            AgentResource::Agent => Resource::Agent(agent.to_owned()),
            AgentResource::Site => Resource::Site,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Task,
    Agent,
    User,
    Site,
}

impl ResourceKind {
    /// The kind's stable name, for audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            ResourceKind::Task => "task",
            ResourceKind::Agent => "agent",
            ResourceKind::User => "user",
            ResourceKind::Site => "site",
        }
    }
}

/// An entry type, and the most a [`State`] of it lists.
pub trait Capped {
    const LIST_MAX: usize;
}

impl Capped for Resource {
    const LIST_MAX: usize = MEMBER_STOPPED_MAX;
}

impl Capped for AgentResource {
    const LIST_MAX: usize = AGENT_STOPPED_MAX;
}

fn stopped_list<'de, D, R>(d: D) -> Result<Vec<R>, D::Error>
where
    D: Deserializer<'de>,
    R: Capped + Deserialize<'de>,
{
    bounded(d, R::LIST_MAX, |n| {
        format!("{n} stopped entries are too many")
    })
}

impl State<Resource> {
    pub(crate) fn over_bound(&self) -> Option<&'static str> {
        (self.stopped.len() > Resource::LIST_MAX).then_some("too many stopped entries")
    }
}

/// Everything a component holds stopped, at one generation of one kernel run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "R: Capped + Deserialize<'de>")
)]
pub struct State<R> {
    pub epoch: u64,
    pub generation: u64,
    #[serde(deserialize_with = "stopped_list")]
    pub stopped: Vec<R>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ApplyFailure {
    Undecodable,
    StillRunning,
}

impl ApplyFailure {
    /// The failure's stable name, for audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            ApplyFailure::Undecodable => "undecodable",
            ApplyFailure::StillRunning => "still-running",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Applied {
    Nothing,
    Through(u64),
    Failed {
        generation: u64,
        code: ApplyFailure,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task: Option<TaskRun>,
    },
}

/// A member's answer: the epoch it last read, the highest generation it has seen and what it
/// has applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub epoch: u64,
    pub received: u64,
    pub applied: Applied,
}

/// Who a unit of work is for, and which run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkScope {
    pub uid: u32,
    #[serde(deserialize_with = "scope_agent_id")]
    pub agent: Option<String>,
    // Without it serde reads an absent key as `None`, which no task stop covers.
    #[serde(deserialize_with = "Option::deserialize")]
    pub task: Option<TaskRun>,
    /// The kernel graph's revision the unit was stamped at.
    #[serde(default)]
    pub since: u64,
}

impl WorkScope {
    /// The only test of whether a stopped list covers a unit of work.
    pub fn covering(&self, stopped: &[Resource]) -> Option<ResourceKind> {
        stopped.iter().find_map(|entry| {
            let (covered, kind) = match entry {
                Resource::Task(e) => (
                    self.task
                        .is_some_and(|t| t.task == e.task && t.run <= e.run),
                    ResourceKind::Task,
                ),
                Resource::Agent(a) => (
                    self.agent.as_deref() == Some(a.as_str()),
                    ResourceKind::Agent,
                ),
                Resource::User(u) => (self.uid == *u, ResourceKind::User),
                Resource::UserWork { uid, through } => (
                    self.uid == *uid && self.since <= *through,
                    ResourceKind::User,
                ),
                Resource::Site => (true, ResourceKind::Site),
            };
            covered.then_some(kind)
        })
    }
}

fn part_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
    let bytes = Bytes::deserialize(d)?;
    match bytes.0.len() <= CRL_PART_MAX {
        true => Ok(bytes),
        false => Err(de::Error::custom(PART_OVER)),
    }
}

const PART_OVER: &str = "a part over its bound";

/// One part of the kernel's revocation list: parts 0 to the one marked `last`, in order, are the
/// whole list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrlPart {
    pub index: u32,
    pub last: bool,
    #[serde(deserialize_with = "part_bytes")]
    pub bytes: Bytes,
}

impl CrlPart {
    /// Part `index` of `list`, or `None` past its end.
    pub fn of(list: &[u8], index: u32) -> Option<Self> {
        let at = usize::try_from(index).ok()?.checked_mul(CRL_PART_MAX)?;
        let end = list.len().min(at.checked_add(CRL_PART_MAX)?);
        let bytes = list.get(at..end).filter(|b| !b.is_empty())?;
        Some(Self {
            index,
            last: end == list.len(),
            bytes: Bytes::new(bytes.to_vec().into()),
        })
    }

    pub(crate) fn over_bound(&self) -> Option<&'static str> {
        (self.bytes.0.len() > CRL_PART_MAX).then_some(PART_OVER)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StandingDown {
    State(State<Resource>),
    Beat {
        epoch: u64,
        generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        graph: Option<GraphVersion>,
    },
    CrlPart(CrlPart),
    GraphPart(CrlPart),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StandingUp {
    Ack(Ack),
    Graph(GraphReport),
}

impl Framed for StandingDown {
    const NAME: &'static str = "standing order";
    const MAX: usize = STANDING_DOWN_MAX;
    fn over_bound(&self) -> Option<&'static str> {
        match self {
            StandingDown::State(state) => state.over_bound(),
            StandingDown::Beat { .. } => None,
            StandingDown::CrlPart(part) | StandingDown::GraphPart(part) => part.over_bound(),
        }
    }
}

impl Framed for StandingUp {
    const NAME: &'static str = "standing reply";
    const MAX: usize = STANDING_UP_MAX;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::component::{ComponentReply, ComponentUp};
    use crate::launch_wire::{decode_frame, encode_frame, frame_len};
    use crate::{
        control_state_cap, decode_control_down, encode_control_down, ControlDown, ProtoCodecError,
        StateResponse, PROTOCOL_VERSION,
    };
    use ciborium::Value;

    const T: TaskId = TaskId([7; 16]);
    const OTHER: TaskId = TaskId([8; 16]);

    fn run(task: TaskId, run: u64) -> TaskRun {
        TaskRun { task, run }
    }

    fn scope(uid: u32, agent: Option<&str>, task: Option<TaskRun>) -> WorkScope {
        WorkScope {
            uid,
            agent: agent.map(str::to_owned),
            task,
            since: 0,
        }
    }

    fn worked() -> WorkScope {
        scope(1000, Some("hobi"), Some(run(T, 3)))
    }

    #[test]
    fn a_scope_is_covered_by_each_resource_kind_and_by_no_other() {
        let cases = [
            (Resource::Task(run(T, 3)), Some(ResourceKind::Task)),
            (Resource::Task(run(OTHER, 3)), None),
            (Resource::Agent("hobi".into()), Some(ResourceKind::Agent)),
            (Resource::Agent("hob".into()), None),
            (Resource::User(1000), Some(ResourceKind::User)),
            (Resource::User(1001), None),
            (Resource::Site, Some(ResourceKind::Site)),
        ];
        for (entry, want) in cases {
            assert_eq!(
                worked().covering(std::slice::from_ref(&entry)),
                want,
                "{entry:?}"
            );
        }
        assert_eq!(worked().covering(&[]), None);
        let behind = [
            Resource::User(1),
            Resource::Agent("other".into()),
            Resource::Task(run(T, 3)),
        ];
        assert_eq!(worked().covering(&behind), Some(ResourceKind::Task));
        let untasked = scope(1000, Some("hobi"), None);
        assert_eq!(untasked.covering(&[Resource::Task(run(T, u64::MAX))]), None);
    }

    #[test]
    fn a_task_entry_covers_its_run_and_every_earlier_one_and_no_later_one() {
        let entry = [Resource::Task(run(T, 3))];
        for (at, covered) in [(0, true), (2, true), (3, true), (4, false)] {
            let got = scope(1000, None, Some(run(T, at))).covering(&entry);
            assert_eq!(got.is_some(), covered, "run {at}");
        }
    }

    #[test]
    fn site_covers_every_scope() {
        for s in [
            worked(),
            scope(0, None, None),
            scope(u32::MAX, Some("x"), None),
            scope(5, None, Some(run(OTHER, u64::MAX))),
        ] {
            assert_eq!(s.covering(&[Resource::Site]), Some(ResourceKind::Site));
        }
    }

    #[test]
    fn a_user_stop_never_covers_another_uid() {
        let stop = [Resource::User(1000)];
        for uid in [0, 999, 1001, u32::MAX] {
            let s = scope(uid, Some("hobi"), Some(run(T, 3)));
            assert_eq!(s.covering(&stop), None, "{uid}");
        }
    }

    #[test]
    fn a_user_work_entry_covers_the_uids_work_at_or_before_its_revision_and_nothing_after_it_or_of_another_uid(
    ) {
        let stop = [Resource::UserWork {
            uid: 1000,
            through: 5,
        }];
        let at = |uid, since| WorkScope {
            since,
            ..scope(uid, Some("hobi"), Some(run(T, 3)))
        };
        for (s, want) in [
            (at(1000, 0), Some(ResourceKind::User)),
            (at(1000, 4), Some(ResourceKind::User)),
            (at(1000, 5), Some(ResourceKind::User)),
            (at(1000, 6), None),
            (at(1000, u64::MAX), None),
            (at(999, 5), None),
            (at(1001, 0), None),
        ] {
            assert_eq!(s.covering(&stop), want, "{s:?}");
        }
        let person = WorkScope {
            since: 5,
            ..scope(1000, None, None)
        };
        assert_eq!(person.covering(&stop), Some(ResourceKind::User));
    }

    #[test]
    fn the_widest_user_work_entry_fits_the_entry_bound() {
        let widest = Resource::UserWork {
            uid: u32::MAX,
            through: u64::MAX,
        };
        assert_eq!(encoded(&widest).len(), 37);
        assert!(encoded(&widest).len() <= STOPPED_ENTRY_MAX);
        let full = StandingDown::State(widest_state(widest, MEMBER_STOPPED_MAX));
        assert_eq!(
            decode_frame::<StandingDown>(&encode_frame(&full).unwrap()).unwrap(),
            full
        );
    }

    #[test]
    fn a_scope_without_since_decodes_as_zero() {
        let fields = vec![
            ("uid", Value::from(1000)),
            ("agent", Value::Null),
            ("task", Value::Null),
        ];
        let read: WorkScope = ciborium::from_reader(encoded(&map(fields)).as_slice()).unwrap();
        assert_eq!(read.since, 0);
        assert_eq!(read, scope(1000, None, None));
        let stamped = WorkScope {
            since: u64::MAX,
            ..scope(1000, None, None)
        };
        let back: WorkScope = ciborium::from_reader(encoded(&stamped).as_slice()).unwrap();
        assert_eq!(back, stamped);
    }

    #[test]
    fn an_agent_stop_never_covers_a_person() {
        let person = scope(1000, None, None);
        for name in ["hobi", ""] {
            assert_eq!(person.covering(&[Resource::Agent(name.into())]), None);
        }
    }

    #[test]
    fn an_agent_resource_has_three_variants_and_none_is_a_user() {
        for resource in [
            AgentResource::Task(run(T, 1)),
            AgentResource::Agent,
            AgentResource::Site,
        ] {
            match resource {
                AgentResource::Task(_) | AgentResource::Agent | AgentResource::Site => {}
            }
        }
    }

    #[test]
    fn an_agent_resource_for_a_member_names_that_agent() {
        assert_eq!(
            AgentResource::Task(run(T, 9)).for_member("hobi"),
            Resource::Task(run(T, 9))
        );
        assert_eq!(
            AgentResource::Agent.for_member("hobi"),
            Resource::Agent("hobi".into())
        );
        assert_eq!(AgentResource::Site.for_member("hobi"), Resource::Site);
    }

    #[test]
    fn the_bounds_and_the_names_are_pinned() {
        assert_eq!(CONTROL_MISSED_MAX, 6);
        assert_eq!(APPLY_LATE_AFTER, Duration::from_secs(30));
        assert_eq!(APPLY_WITHIN, Duration::from_secs(30));
        assert_eq!((AGENT_STOPPED_MAX, MEMBER_STOPPED_MAX), (258, 4096));
        assert_eq!((STANDING_DOWN_MAX, STANDING_UP_MAX), (172_086, 135));
        assert_eq!(GRAPH_VALID_FOR, Duration::from_secs(90));
        use ResourceKind::*;
        assert_eq!(
            [Task, Agent, User, Site].map(ResourceKind::as_str),
            ["task", "agent", "user", "site"]
        );
        assert_eq!(
            [ApplyFailure::Undecodable, ApplyFailure::StillRunning].map(ApplyFailure::as_str),
            ["undecodable", "still-running"]
        );
    }

    fn widest_run() -> TaskRun {
        run(TaskId([0xff; 16]), u64::MAX)
    }

    fn widest_state<R: Clone>(entry: R, len: usize) -> State<R> {
        State {
            epoch: u64::MAX,
            generation: u64::MAX,
            stopped: vec![entry; len],
        }
    }

    fn encoded(v: &impl Serialize) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    }

    fn agent_down(state: State<AgentResource>) -> ControlDown {
        ControlDown::State(StateResponse {
            protocol_version: PROTOCOL_VERSION,
            result: Ok(state),
        })
    }

    fn refused(e: Result<impl std::fmt::Debug, ProtoCodecError>, why: &str) {
        let e = e.unwrap_err().to_string();
        assert!(e.contains(why), "{e}");
    }

    #[test]
    fn a_full_agent_state_fits_its_cap() {
        let entry = AgentResource::Task(widest_run());
        for other in [AgentResource::Agent, AgentResource::Site] {
            assert!(encoded(&other).len() <= encoded(&entry).len());
        }
        assert_eq!(encoded(&entry).len(), STOPPED_ENTRY_MAX);
        let full = agent_down(widest_state(entry, AGENT_STOPPED_MAX));
        let body = encode_control_down(&full).unwrap();
        assert!(body.len() <= control_state_cap(), "{}", body.len());
        assert_eq!(decode_control_down(&body).unwrap(), full);

        for extra in [entry, AgentResource::Site] {
            let over = agent_down(widest_state(extra, AGENT_STOPPED_MAX + 1));
            refused(encode_control_down(&over), "too many stopped entries");
            refused(
                decode_control_down(&encoded(&over)),
                "259 stopped entries are too many",
            );
        }
    }

    #[test]
    fn a_full_member_state_fits_its_cap() {
        let entry = Resource::Task(widest_run());
        for other in [
            Resource::Agent("a".repeat(32)),
            Resource::User(u32::MAX),
            Resource::UserWork {
                uid: u32::MAX,
                through: u64::MAX,
            },
            Resource::Site,
        ] {
            assert!(encoded(&other).len() <= encoded(&entry).len(), "{other:?}");
        }
        assert_eq!(encoded(&entry).len(), STOPPED_ENTRY_MAX);
        let full = StandingDown::State(widest_state(entry.clone(), MEMBER_STOPPED_MAX));
        let frame = encode_frame(&full).unwrap();
        assert_eq!(frame.len() - 4, STANDING_DOWN_MAX);
        assert_eq!(decode_frame::<StandingDown>(&frame).unwrap(), full);

        let over = StandingDown::State(widest_state(entry, MEMBER_STOPPED_MAX + 1));
        assert!(encode_frame(&over).is_err());
        let past = u32::try_from(STANDING_DOWN_MAX + 1).unwrap().to_be_bytes();
        assert!(frame_len::<StandingDown>(past).is_err());

        let small = StandingDown::State(widest_state(Resource::Site, MEMBER_STOPPED_MAX + 1));
        let body = encoded(&small);
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend(body);
        refused(
            decode_frame::<StandingDown>(&frame),
            "4097 stopped entries are too many",
        );
    }

    fn part(len: usize) -> CrlPart {
        CrlPart {
            index: u32::MAX,
            last: true,
            bytes: Bytes::new(vec![0xa5; len].into()),
        }
    }

    #[test]
    fn a_list_is_cut_into_parts_at_the_bound_and_only_the_final_one_is_last() {
        for len in [
            1,
            CRL_PART_MAX - 1,
            CRL_PART_MAX,
            CRL_PART_MAX + 1,
            2 * CRL_PART_MAX,
        ] {
            let der: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let parts: Vec<CrlPart> = (0..).map_while(|i| CrlPart::of(&der, i)).collect();
            assert_eq!(parts.len(), len.div_ceil(CRL_PART_MAX), "{len}");
            let (last, rest) = parts.split_last().unwrap();
            assert!(last.last && rest.iter().all(|p| !p.last), "{len}");
            assert!(
                rest.iter().all(|p| p.bytes.0.len() == CRL_PART_MAX),
                "{len}"
            );
            for (i, p) in parts.iter().enumerate() {
                assert_eq!(p.index as usize, i);
            }
            let whole: Vec<u8> = parts
                .iter()
                .flat_map(|p| p.bytes.0.iter().copied())
                .collect();
            assert_eq!(whole, der, "{len}");
        }
        assert_eq!(CrlPart::of(&[], 0), None);
    }

    #[test]
    fn a_part_at_its_bound_fits_both_lanes_and_one_byte_over_is_refused() {
        assert_eq!(CRL_PART_MAX, 8 * 1024);
        let member = StandingDown::CrlPart(part(CRL_PART_MAX));
        let frame = encode_frame(&member).unwrap();
        assert!(frame.len() - 4 <= STANDING_DOWN_MAX);
        assert_eq!(decode_frame::<StandingDown>(&frame).unwrap(), member);
        let agent = ControlDown::CrlPart(part(CRL_PART_MAX));
        let body = encode_control_down(&agent).unwrap();
        assert!(body.len() <= control_state_cap(), "{}", body.len());
        assert_eq!(decode_control_down(&body).unwrap(), agent);

        let over = part(CRL_PART_MAX + 1);
        refused(
            encode_frame(&StandingDown::CrlPart(over.clone())),
            "a part over its bound",
        );
        refused(
            encode_control_down(&ControlDown::CrlPart(over.clone())),
            "a part over its bound",
        );
        let body = encoded(&StandingDown::CrlPart(over.clone()));
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend(body);
        refused(
            decode_frame::<StandingDown>(&frame),
            "a part over its bound",
        );
        refused(
            decode_control_down(&encoded(&ControlDown::CrlPart(over))),
            "a part over its bound",
        );
    }

    #[test]
    fn a_part_takes_no_other_field() {
        let fields = || {
            vec![
                ("index", Value::from(0)),
                ("last", Value::from(true)),
                ("bytes", Value::Bytes(vec![1, 2])),
            ]
        };
        let down = |v| map(vec![("CrlPart", v)]);
        assert!(reads::<StandingDown>(&down(map(fields()))));
        assert!(!reads::<StandingDown>(&down(with_stray(fields()))));
        assert!(reads::<ControlDown>(&down(map(fields()))));
        assert!(!reads::<ControlDown>(&down(with_stray(fields()))));
    }

    #[test]
    fn a_list_that_only_declares_more_than_its_cap_is_refused_before_it_is_read() {
        let mut body = encoded(&widest_state(Resource::Site, 0));
        assert_eq!(body.pop(), Some(0x80));
        body.push(0x9a);
        body.extend_from_slice(&u32::MAX.to_be_bytes());
        let e = ciborium::from_reader::<State<Resource>, _>(body.as_slice()).unwrap_err();
        assert!(
            e.to_string()
                .contains("4294967295 stopped entries are too many"),
            "{e}"
        );
    }

    #[test]
    fn an_agent_id_is_1_to_32_bytes_on_decode() {
        let entry = |n: usize| {
            ciborium::from_reader::<Resource, _>(
                encoded(&Resource::Agent("a".repeat(n))).as_slice(),
            )
        };
        let scoped = |n: usize| {
            ciborium::from_reader::<WorkScope, _>(
                encoded(&scope(1, Some(&"a".repeat(n)), None)).as_slice(),
            )
        };
        for n in [1, 32] {
            assert!(entry(n).is_ok() && scoped(n).is_ok(), "{n}");
        }
        for n in [0, 33] {
            for e in [entry(n).unwrap_err(), scoped(n).unwrap_err()] {
                assert!(
                    e.to_string().contains("agent id is not 1 to 32 bytes"),
                    "{e}"
                );
            }
        }
    }

    fn acks() -> Vec<Ack> {
        let mut applied = vec![Applied::Nothing, Applied::Through(u64::MAX)];
        for code in [ApplyFailure::Undecodable, ApplyFailure::StillRunning] {
            applied.push(Applied::Failed {
                generation: u64::MAX,
                code,
                task: None,
            });
        }
        applied.push(Applied::Failed {
            generation: u64::MAX,
            code: ApplyFailure::StillRunning,
            task: Some(widest_run()),
        });
        applied
            .into_iter()
            .map(|applied| Ack {
                epoch: u64::MAX,
                received: u64::MAX,
                applied,
            })
            .collect()
    }

    #[test]
    fn a_failed_answer_that_names_no_task_encodes_as_it_did() {
        let up = StandingUp::Ack(Ack {
            epoch: 1,
            received: 2,
            applied: Applied::Failed {
                generation: 3,
                code: ApplyFailure::StillRunning,
                task: None,
            },
        });
        let before: &[u8] = b"\xa1cAck\xa3eepoch\x01hreceived\x02gapplied\
            \xa1fFailed\xa2jgeneration\x03dcodelStillRunning";
        assert_eq!(encoded(&up), before);
        assert_eq!(ciborium::from_reader::<StandingUp, _>(before).unwrap(), up);
    }

    fn version() -> GraphVersion {
        GraphVersion::from([0xab; 48])
    }

    fn widest_report() -> GraphReport {
        GraphReport {
            received: Some(version()),
            applied: Some(version()),
        }
    }

    fn prefixed(body: Vec<u8>) -> Vec<u8> {
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend(body);
        frame
    }

    fn beat_fields() -> Vec<(&'static str, Value)> {
        vec![("epoch", 9.into()), ("generation", 4.into())]
    }

    #[test]
    fn a_beat_that_names_no_graph_encodes_as_it_did() {
        let beat = StandingDown::Beat {
            epoch: 9,
            generation: 4,
            graph: None,
        };
        let without = encoded(&map(vec![("Beat", map(beat_fields()))]));
        assert_eq!(encoded(&beat), without);
        assert_eq!(
            decode_frame::<StandingDown>(&prefixed(without)).unwrap(),
            beat
        );
    }

    #[test]
    fn a_beat_names_a_graph_version_and_takes_no_other_field() {
        let named = || {
            let mut fields = beat_fields();
            fields.push(("graph", Value::Bytes(vec![0xab; 48])));
            fields
        };
        let beat = |v| map(vec![("Beat", v)]);
        let member = StandingDown::Beat {
            epoch: 9,
            generation: 4,
            graph: Some(version()),
        };
        let component = ComponentReply::Beat {
            epoch: 9,
            generation: 4,
            graph: Some(version()),
        };
        assert_eq!(encoded(&member), encoded(&beat(map(named()))));
        assert_eq!(encoded(&component), encoded(&member));
        let frame = encode_frame(&member).unwrap();
        assert_eq!(decode_frame::<StandingDown>(&frame).unwrap(), member);
        let frame = encode_frame(&component).unwrap();
        assert_eq!(decode_frame::<ComponentReply>(&frame).unwrap(), component);

        assert!(!reads::<StandingDown>(&beat(with_stray(named()))));
        assert!(!reads::<ComponentReply>(&beat(with_stray(named()))));
        let mut short = beat_fields();
        short.push(("graph", Value::Bytes(vec![0xab; 47])));
        assert!(!reads::<StandingDown>(&beat(map(short))));
    }

    #[test]
    fn a_graph_part_at_its_bound_fits_both_lanes_and_one_byte_over_is_refused() {
        let member = StandingDown::GraphPart(part(CRL_PART_MAX));
        let frame = encode_frame(&member).unwrap();
        assert!(frame.len() - 4 <= STANDING_DOWN_MAX);
        assert_eq!(decode_frame::<StandingDown>(&frame).unwrap(), member);
        let component = ComponentReply::GraphPart(part(CRL_PART_MAX));
        let frame = encode_frame(&component).unwrap();
        assert!(frame.len() - 4 <= crate::component::COMPONENT_REPLY_MAX);
        assert_eq!(decode_frame::<ComponentReply>(&frame).unwrap(), component);

        let over = part(CRL_PART_MAX + 1);
        let member = StandingDown::GraphPart(over.clone());
        let component = ComponentReply::GraphPart(over);
        refused(encode_frame(&member), "a part over its bound");
        refused(encode_frame(&component), "a part over its bound");
        refused(
            decode_frame::<StandingDown>(&prefixed(encoded(&member))),
            "a part over its bound",
        );
        refused(
            decode_frame::<ComponentReply>(&prefixed(encoded(&component))),
            "a part over its bound",
        );
    }

    #[test]
    fn the_widest_graph_report_fits_both_up_caps() {
        let member = StandingUp::Graph(widest_report());
        let frame = encode_frame(&member).unwrap();
        assert!(frame.len() - 4 <= STANDING_UP_MAX, "{}", frame.len());
        assert_eq!(decode_frame::<StandingUp>(&frame).unwrap(), member);
        let component = ComponentUp::Graph(widest_report());
        let frame = encode_frame(&component).unwrap();
        assert!(frame.len() - 4 <= crate::component::COMPONENT_FRAME_MAX);
        assert_eq!(decode_frame::<ComponentUp>(&frame).unwrap(), component);

        let graph = |v| map(vec![("Graph", v)]);
        let bare = encoded(&graph(map(Vec::new())));
        let empty = GraphReport::default();
        assert_eq!(encoded(&StandingUp::Graph(empty)), bare);
        assert_eq!(encoded(&ComponentUp::Graph(empty)), bare);
        assert_eq!(
            decode_frame::<StandingUp>(&prefixed(bare)).unwrap(),
            StandingUp::Graph(empty)
        );
        assert!(!reads::<StandingUp>(&graph(with_stray(Vec::new()))));
    }

    #[test]
    fn every_standing_frame_round_trips_and_the_widest_answer_is_its_cap() {
        let mut longest = 0;
        for ack in acks() {
            let up = StandingUp::Ack(ack);
            let frame = encode_frame(&up).unwrap();
            longest = longest.max(frame.len() - 4);
            assert_eq!(decode_frame::<StandingUp>(&frame).unwrap(), up);
        }
        let report = StandingUp::Graph(widest_report());
        let frame = encode_frame(&report).unwrap();
        longest = longest.max(frame.len() - 4);
        assert_eq!(decode_frame::<StandingUp>(&frame).unwrap(), report);
        assert_eq!(longest, STANDING_UP_MAX);
        let past = u32::try_from(STANDING_UP_MAX + 1).unwrap().to_be_bytes();
        assert!(frame_len::<StandingUp>(past).is_err());

        for down in [
            StandingDown::Beat {
                epoch: u64::MAX,
                generation: 1,
                graph: None,
            },
            StandingDown::Beat {
                epoch: u64::MAX,
                generation: u64::MAX,
                graph: Some(version()),
            },
            StandingDown::GraphPart(part(CRL_PART_MAX)),
            StandingDown::State(State {
                epoch: 1,
                generation: 2,
                stopped: vec![
                    Resource::Task(run(T, 4)),
                    Resource::Agent("hobi".into()),
                    Resource::User(1000),
                    Resource::UserWork {
                        uid: 1000,
                        through: 9,
                    },
                    Resource::Site,
                ],
            }),
        ] {
            let frame = encode_frame(&down).unwrap();
            assert_eq!(decode_frame::<StandingDown>(&frame).unwrap(), down);
        }
    }

    fn map(entries: Vec<(&str, Value)>) -> Value {
        Value::Map(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    fn state_value(entry: Value) -> Vec<(&'static str, Value)> {
        vec![
            ("epoch", 1.into()),
            ("generation", 2.into()),
            ("stopped", Value::Array(vec![entry])),
        ]
    }

    fn ack_value() -> Vec<(&'static str, Value)> {
        vec![
            ("epoch", 1.into()),
            ("received", 2.into()),
            ("applied", "Nothing".into()),
        ]
    }

    fn reads<T: serde::de::DeserializeOwned>(v: &Value) -> bool {
        ciborium::from_reader::<T, _>(encoded(v).as_slice()).is_ok()
    }

    fn with_stray(mut entries: Vec<(&'static str, Value)>) -> Value {
        entries.push(("sentinel", 1.into()));
        map(entries)
    }

    #[test]
    fn an_unknown_resource_or_a_stray_field_does_not_decode() {
        let site = || Value::from("Site");
        let task = || vec![("task", Value::Bytes(vec![7; 16])), ("run", Value::from(1))];

        assert!(reads::<State<Resource>>(&map(state_value(site()))));
        assert!(reads::<State<AgentResource>>(&map(state_value(site()))));
        assert!(!reads::<State<Resource>>(&with_stray(state_value(site()))));
        assert!(!reads::<State<Resource>>(&map(state_value("Host".into()))));
        let user = map(vec![("User", 1.into())]);
        assert!(reads::<State<Resource>>(&map(state_value(user.clone()))));
        assert!(!reads::<State<AgentResource>>(&map(state_value(user))));
        let of = |run| map(state_value(map(vec![("Task", run)])));
        assert!(reads::<State<Resource>>(&of(map(task()))));
        assert!(!reads::<State<Resource>>(&of(with_stray(task()))));

        assert!(reads::<Ack>(&map(ack_value())));
        assert!(!reads::<Ack>(&with_stray(ack_value())));
        let failed = vec![
            ("generation", Value::from(1)),
            ("code", Value::from("StillRunning")),
        ];
        let applied = |fields| {
            let mut ack = ack_value();
            ack[2].1 = map(vec![("Failed", fields)]);
            map(ack)
        };
        assert!(reads::<Ack>(&applied(map(failed.clone()))));
        assert!(!reads::<Ack>(&applied(with_stray(failed))));

        let beat = vec![("epoch", Value::from(1)), ("generation", Value::from(2))];
        let down = |tag, v| map(vec![(tag, v)]);
        assert!(reads::<StandingDown>(&down("Beat", map(beat.clone()))));
        assert!(!reads::<StandingDown>(&down(
            "Beat",
            with_stray(beat.clone())
        )));
        assert!(!reads::<StandingDown>(&down("Stop", map(beat.clone()))));
        assert!(!reads::<StandingDown>(&with_stray(vec![(
            "Beat",
            map(beat)
        )])));

        assert!(reads::<StandingUp>(&down("Ack", map(ack_value()))));
        assert!(!reads::<StandingUp>(&down("Ack", with_stray(ack_value()))));
        assert!(!reads::<StandingUp>(&down("Report", map(ack_value()))));
    }

    #[test]
    fn a_scope_needs_every_key_and_takes_no_other() {
        let full = vec![
            ("uid", Value::from(1000)),
            ("agent", Value::from("hobi")),
            ("task", Value::Null),
        ];
        let read = |fields| {
            ciborium::from_reader::<WorkScope, _>(encoded(&map(fields)).as_slice())
                .map_err(|e| e.to_string())
        };
        assert_eq!(read(full.clone()), Ok(scope(1000, Some("hobi"), None)));
        for at in 0..full.len() {
            let mut fields = full.clone();
            let key = fields.remove(at).0;
            let got = read(fields);
            assert!(
                got.as_ref().is_err_and(|e| e.contains(key)),
                "without {key}: {got:?}"
            );
        }
        assert!(!reads::<WorkScope>(&with_stray(full)));
    }

    #[test]
    fn a_member_state_over_its_cap_is_not_written() {
        let down = |len| StandingDown::State(widest_state(Resource::Site, len));
        assert!(encode_frame(&down(MEMBER_STOPPED_MAX)).is_ok());
        refused(
            encode_frame(&down(MEMBER_STOPPED_MAX + 1)),
            "too many stopped entries",
        );
        let reply = ComponentReply::State(widest_state(Resource::Site, MEMBER_STOPPED_MAX + 1));
        refused(encode_frame(&reply), "too many stopped entries");
    }

    #[test]
    fn a_state_without_its_epoch_does_not_decode() {
        let mut state = state_value("Site".into());
        state.remove(0);
        let e = ciborium::from_reader::<State<Resource>, _>(encoded(&map(state)).as_slice())
            .unwrap_err();
        assert!(e.to_string().contains("epoch"), "{e}");
    }
}
