//! The gate's record file, the seen invocation ids, in a state directory owned by the helper's
//! effective uid and private to it. The file is held by the identity it had when the gate last
//! read or wrote it, so a file removed or replaced after start refuses every later launch.
use maknae_io::{
    Anchor, AnchorLock, AnchorRequired, EntryId, IoError, IoKind, Mode, StrategyPref,
    TargetRequired,
};
use maknae_proto::launch::MAX_OBLIGATION_SPAN;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

pub(crate) const SEEN_FILE: &str = "seen-ids";
pub(crate) const RECORD_MAX: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileState {
    Held(EntryId),
    Damaged,
    Gone,
}

pub(crate) type Seen = BTreeMap<[u8; 16], u64>;

pub(crate) fn span_ms() -> u64 {
    u64::try_from(MAX_OBLIGATION_SPAN.as_millis()).unwrap_or(u64::MAX)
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
