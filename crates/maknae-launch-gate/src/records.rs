//! The gate's two record files: the seen invocation ids and the stop records.
use maknae_config::AgentId;
use maknae_io::{Anchor, IoError, IoKind, Mode, TargetRequired};
use maknae_proto::launch::MAX_OBLIGATION_SPAN;
use maknae_proto::TaskId;
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) const SEEN_FILE: &str = "seen-ids";
pub(crate) const STOPS_FILE: &str = "stop-records";
const RECORD_MAX: u64 = 1 << 20;
const TASK_KEY: &str = "task:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileState {
    Held,
    Damaged,
    Gone,
}

/// Each stop's scope key, its helper time and whether it still holds what it covers.
pub(crate) type Stops = BTreeMap<String, (u64, bool)>;

pub(crate) type Seen = BTreeMap<[u8; 16], u64>;

/// A non-task stop that covers this helper's uid, held until its `Release`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Held {
    Agent(AgentId),
    User(u32),
    Site,
}

impl Held {
    pub(crate) fn key(&self) -> String {
        match self {
            Held::Agent(a) => format!("agent:{}", a.as_str()),
            Held::User(uid) => format!("user:{uid}"),
            Held::Site => "site".into(),
        }
    }
}

pub(crate) fn task_key(task: TaskId) -> String {
    format!("{TASK_KEY}{task}")
}

/// A record covers its task's obligations, and a non-task record covers every obligation here.
pub(crate) fn stopped(stops: &Stops, task: Option<TaskId>, issued: u64) -> bool {
    let own = task.map(task_key);
    stops.iter().any(|(key, (at, held))| {
        let covers = !key.starts_with(TASK_KEY) || own.as_ref() == Some(key);
        covers && (*held || issued <= *at)
    })
}

pub(crate) fn span_ms() -> u64 {
    u64::try_from(MAX_OBLIGATION_SPAN.as_millis()).unwrap_or(u64::MAX)
}

fn record_target() -> TargetRequired {
    TargetRequired {
        owner: None,
        mode_mask: Some(0o077),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(RECORD_MAX),
    }
}

/// One of the gate's record files: the seen ids or the stop records.
pub(crate) trait Records: Sized + Default {
    const FILE: &'static str;
    fn decode(bytes: &[u8]) -> Option<Self>;
    fn encode(&self) -> Option<Vec<u8>>;
}

impl Records for Seen {
    const FILE: &'static str = SEEN_FILE;
    fn decode(bytes: &[u8]) -> Option<Self> {
        ciborium::from_reader(bytes).ok()
    }
    fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes).ok()?;
        Some(bytes)
    }
}

impl Records for Stops {
    const FILE: &'static str = STOPS_FILE;
    fn decode(bytes: &[u8]) -> Option<Self> {
        ciborium::from_reader(bytes).ok()
    }
    fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes).ok()?;
        Some(bytes)
    }
}

/// `Ok(None)` when the file does not exist.
fn read_records<R: Records>(dir: &Anchor) -> Result<Option<R>, ()> {
    match dir.read(Path::new(R::FILE), None, record_target()) {
        Ok(out) => R::decode(out.value.as_slice()).map(Some).ok_or(()),
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => Ok(None),
        Err(_) => Err(()),
    }
}

pub(crate) fn publish<R: Records>(dir: &Anchor, records: &R) -> Result<(), ()> {
    let bytes = records.encode().ok_or(())?;
    dir.publish(Path::new(R::FILE), None, &bytes, Mode(0o600))
        .map(|_| ())
        .map_err(|_| ())
}

/// A file found at start is held; a missing one is created empty, a first run.
pub(crate) fn first_run<R: Records>(dir: &Anchor) -> FileState {
    match read_records::<R>(dir) {
        Ok(Some(_)) => FileState::Held,
        Ok(None) => match publish(dir, &R::default()) {
            Ok(()) => FileState::Held,
            Err(()) => FileState::Damaged,
        },
        Err(()) => FileState::Damaged,
    }
}

/// The file's records while it is held; a file gone after start, or one that cannot be read,
/// is `None` from then on.
pub(crate) fn held_file<R: Records>(dir: &Anchor, state: &mut FileState) -> Option<R> {
    match state {
        FileState::Held => {}
        FileState::Damaged | FileState::Gone => return None,
    }
    match read_records(dir) {
        Ok(Some(records)) => Some(records),
        Ok(None) => {
            *state = FileState::Gone;
            None
        }
        Err(()) => {
            *state = FileState::Damaged;
            None
        }
    }
}
