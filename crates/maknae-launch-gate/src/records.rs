//! The gate's record files, the seen invocation ids, the stop records and the stops waiting for
//! a readable clock, in a state directory owned by the helper's effective uid and private to it.
//! Each file is held by the identity it had when the gate last read or wrote it, so a file
//! removed or replaced after start refuses every later launch.
use maknae_config::AgentId;
use maknae_io::{
    Anchor, AnchorLock, AnchorRequired, EntryId, IoError, IoKind, Mode, StrategyPref,
    TargetRequired,
};
use maknae_proto::launch::MAX_OBLIGATION_SPAN;
use maknae_proto::TaskId;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

pub(crate) const SEEN_FILE: &str = "seen-ids";
pub(crate) const STOPS_FILE: &str = "stop-records";
pub(crate) const PENDING_FILE: &str = "pending-stops";
pub(crate) const RECORD_MAX: u64 = 1 << 20;
const TASK_KEY: &str = "task:";
pub(crate) const MERGED_KEY: &str = "merged";
/// The most stop records the file holds; past it, the oldest task records merge into one
/// helper-wide cutoff (ADR-0036 residual 17).
pub const STOP_RECORDS_MAX: usize = 1024;
const MERGE_BATCH: usize = STOP_RECORDS_MAX / 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileState {
    Held(EntryId),
    Damaged,
    Gone,
}

/// Each stop's scope key, its helper time and whether it still holds what it covers.
pub(crate) type Stops = BTreeMap<String, (u64, bool)>;

pub(crate) type Seen = BTreeMap<[u8; 16], u64>;

/// Each stop taken while the clock could not be read, by scope key, and whether it holds.
pub(crate) type Pending = BTreeMap<String, bool>;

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

/// Records a stop at `now`. Adding a task record to a full file first merges the oldest
/// `MERGE_BATCH` task records into the one helper-wide cutoff, which covers every obligation
/// issued at or before the latest of them; a held record is never merged.
pub(crate) fn add_stop(stops: &mut Stops, key: String, now: u64, hold: bool) {
    if key.starts_with(TASK_KEY) && !stops.contains_key(&key) && stops.len() >= STOP_RECORDS_MAX {
        merge_oldest(stops);
    }
    let record = stops.entry(key).or_insert((now, hold));
    record.0 = record.0.max(now);
    record.1 |= hold;
}

fn merge_oldest(stops: &mut Stops) {
    let mut tasks: Vec<(u64, String)> = stops
        .iter()
        .filter(|(key, _)| key.starts_with(TASK_KEY))
        .map(|(key, (at, _))| (*at, key.clone()))
        .collect();
    tasks.sort();
    let mut cutoff = stops.get(MERGED_KEY).map(|(at, _)| *at);
    for (at, key) in tasks.into_iter().take(MERGE_BATCH) {
        stops.remove(&key);
        cutoff = Some(cutoff.map_or(at, |c| c.max(at)));
    }
    if let Some(at) = cutoff {
        stops.insert(MERGED_KEY.into(), (at, false));
    }
}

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

impl Records for Pending {
    const FILE: &'static str = PENDING_FILE;
    fn decode(bytes: &[u8]) -> Option<Self> {
        ciborium::from_reader(bytes).ok()
    }
    fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes).ok()?;
        Some(bytes)
    }
}

enum Unreadable {
    Io(IoError),
    Undecodable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unpublished {
    /// Over the read cap: nothing was written and the file is still held.
    TooLarge,
    /// The write failed; the file is damaged.
    Failed,
}

pub(crate) struct StateDir {
    dir: Anchor,
    owner: u32,
    _lock: AnchorLock,
}

impl StateDir {
    /// Holds an exclusive lock on the directory for its life, so a second gate cannot open it.
    pub(crate) fn open(path: &Path) -> Result<Self, IoError> {
        let owner = maknae_io::effective_uid();
        let dir = maknae_io::open_anchor(
            path,
            AnchorRequired {
                owner: Some(owner),
                mode_mask: Some(0o077),
            },
            StrategyPref::Auto,
        )?;
        let lock = dir.try_lock_exclusive()?;
        Ok(Self {
            dir,
            owner,
            _lock: lock,
        })
    }

    fn target(&self) -> TargetRequired {
        TargetRequired {
            owner: Some(self.owner),
            mode_mask: Some(0o077),
            nlink_exactly_one: true,
            regular_file: true,
            max_bytes: Some(RECORD_MAX),
        }
    }

    /// `Ok(None)` when the file does not exist.
    fn read<R: Records>(&self) -> Result<Option<R>, Unreadable> {
        match self.dir.read(Path::new(R::FILE), None, self.target()) {
            Ok(out) => R::decode(out.value.as_slice())
                .map(Some)
                .ok_or(Unreadable::Undecodable),
            Err(IoError::Io {
                kind: IoKind::NotFound,
                ..
            }) => Ok(None),
            Err(e) => Err(Unreadable::Io(e)),
        }
    }

    fn identity<R: Records>(&self) -> Option<EntryId> {
        self.dir.entry_identity(OsStr::new(R::FILE)).ok().flatten()
    }

    /// The file is held by the identity it has once written; a write that fails, or whose
    /// result cannot be identified, damages it. Records over the read cap are not written.
    pub(crate) fn publish<R: Records>(
        &self,
        state: &mut FileState,
        records: &R,
    ) -> Result<(), Unpublished> {
        let bytes = records.encode();
        if bytes
            .as_ref()
            .is_some_and(|b| u64::try_from(b.len()).unwrap_or(u64::MAX) > RECORD_MAX)
        {
            return Err(Unpublished::TooLarge);
        }
        let written = bytes.is_some_and(|bytes| {
            self.dir
                .publish(Path::new(R::FILE), None, &bytes, Mode(0o600))
                .is_ok()
        });
        match self.identity::<R>().filter(|_| written) {
            Some(id) => {
                *state = FileState::Held(id);
                Ok(())
            }
            None => {
                *state = FileState::Damaged;
                Err(Unpublished::Failed)
            }
        }
    }

    /// As [`StateDir::publish`], but records over the read cap damage the file too.
    pub(crate) fn publish_or_damage<R: Records>(
        &self,
        state: &mut FileState,
        records: &R,
    ) -> Result<(), Unpublished> {
        let published = self.publish(state, records);
        if published == Err(Unpublished::TooLarge) {
            *state = FileState::Damaged;
        }
        published
    }

    /// A file found at start is held; a missing one is created empty, a first run; one that
    /// does not decode is damaged; one the owner and mode checks refuse refuses the start.
    pub(crate) fn first_run<R: Records>(&self) -> Result<FileState, IoError> {
        match self.read::<R>() {
            Ok(Some(_)) => Ok(self
                .identity::<R>()
                .map_or(FileState::Damaged, FileState::Held)),
            Ok(None) => {
                let mut state = FileState::Damaged;
                let _ = self.publish(&mut state, &R::default());
                Ok(state)
            }
            Err(Unreadable::Undecodable) => Ok(FileState::Damaged),
            Err(Unreadable::Io(e)) => Err(e),
        }
    }

    /// The file's records while it is still the file the gate holds. A file gone, replaced, or
    /// one that cannot be read is `None` from then on.
    pub(crate) fn held<R: Records>(&self, state: &mut FileState) -> Option<R> {
        let FileState::Held(id) = *state else {
            return None;
        };
        let read = match self.identity::<R>() {
            None => {
                *state = FileState::Gone;
                return None;
            }
            Some(_) => self.read::<R>().ok().flatten(),
        };
        match read.filter(|_| self.identity::<R>() == Some(id)) {
            Some(records) => Some(records),
            None => {
                *state = FileState::Damaged;
                None
            }
        }
    }
}
