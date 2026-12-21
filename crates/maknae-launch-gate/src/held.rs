//! What a kernel-ordered launch left for a kernel that did not take it (#874): its exit, its
//! screened output and its signed obligation, one private file per invocation, until the kernel
//! says `Delivered` or the obligation's deadline is past by [`HOLD_PAST_DEADLINE_MS`].
use crate::{Clock, ToolOutput};
use maknae_io::{Anchor, IoError, IoKind, Kind, Mode, TargetRequired};
use maknae_proto::launch_wire::WireExit;
use maknae_proto::{Bytes, InvocationId, WireObligation};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use zeroize::Zeroizing;

pub const HELD_PER_UID: usize = 8;
pub const HELD_PER_AUDIENCE: usize = 64;
pub const HOLD_PAST_DEADLINE_MS: u64 = 5 * 60_000;
const RECORD_MAX: u64 = 3 << 20;

pub type Say = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    uid: u32,
    at: u64,
    deadline: u64,
    exit: WireExit,
    obligation: WireObligation,
    stdout: Bytes,
    stderr: Bytes,
    cut: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Age {
    at: u64,
    invocation: InvocationId,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    uid: u32,
    age: Age,
    deadline: u64,
}

/// A held launch, as the kernel is given it on reattach.
#[derive(Debug)]
pub struct HeldLaunch {
    pub uid: u32,
    pub exit: WireExit,
    pub obligation: WireObligation,
    pub output: ToolOutput,
}

pub struct HeldStore {
    dir: Anchor,
    clock: Clock,
    say: Say,
    index: Mutex<BTreeMap<InvocationId, Entry>>,
}

fn target() -> TargetRequired {
    TargetRequired {
        owner: Some(maknae_io::effective_uid()),
        mode_mask: Some(0o077),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(RECORD_MAX),
    }
}

fn name(invocation: InvocationId) -> String {
    invocation.to_hex()
}

struct Count(usize);

impl std::io::Write for Count {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encoded(record: &Record) -> Option<Zeroizing<Vec<u8>>> {
    let mut count = Count(0);
    ciborium::into_writer(record, &mut count).ok()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(count.0));
    ciborium::into_writer(record, &mut *bytes).ok()?;
    Some(bytes)
}

impl HeldStore {
    /// `dir` must be the runner's own and private to it. Every record already there is indexed;
    /// one that cannot be read is removed and journalled.
    pub fn open(dir: Anchor, clock: Clock, say: Say) -> Result<HeldStore, IoError> {
        let listed = dir.enumerate(Path::new(""), None)?.value;
        let store = HeldStore {
            dir,
            clock,
            say,
            index: Mutex::default(),
        };
        let mut index = BTreeMap::new();
        for entry in listed
            .into_iter()
            .filter(|e| e.name != "." && e.name != "..")
        {
            let shown = entry.name.to_string_lossy().into_owned();
            let parsed = entry
                .name
                .to_str()
                .and_then(InvocationId::parse_hex)
                .filter(|_| entry.kind == Kind::File);
            let read = parsed.and_then(|id| store.read(id).map(|r| (id, r)));
            match read {
                Some((id, record)) => {
                    index.insert(
                        id,
                        Entry {
                            uid: record.uid,
                            age: Age {
                                at: record.at,
                                invocation: id,
                            },
                            deadline: record.deadline,
                        },
                    );
                }
                None => {
                    let _ = store.dir.remove(Path::new(&shown), None);
                    (store.say)(&format!(
                        "maknae-tool-run: held output {shown:?} cannot be read; removed"
                    ));
                }
            }
        }
        *store.lock() = index;
        Ok(store)
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<InvocationId, Entry>> {
        self.index.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn read(&self, invocation: InvocationId) -> Option<Record> {
        let out = self
            .dir
            .read(Path::new(&name(invocation)), None, target())
            .ok()?;
        ciborium::from_reader(out.value.as_slice()).ok()
    }

    fn evict(&self, index: &mut BTreeMap<InvocationId, Entry>, victim: InvocationId, why: &str) {
        if let Some(gone) = index.remove(&victim) {
            let _ = self.dir.remove(Path::new(&name(victim)), None);
            (self.say)(&format!(
                "maknae-tool-run: held output of launch {} for uid {} evicted: {why}",
                victim.to_hex(),
                gone.uid
            ));
        }
    }

    fn oldest(
        index: &BTreeMap<InvocationId, Entry>,
        of: impl Fn(&Entry) -> bool,
    ) -> Option<InvocationId> {
        index
            .values()
            .filter(|e| of(e))
            .map(|e| e.age)
            .min()
            .map(|age| age.invocation)
    }

    /// Keeps a launch that ended unstopped before the kernel took it. At [`HELD_PER_UID`] the
    /// uid's own oldest goes first; at [`HELD_PER_AUDIENCE`], the oldest of all.
    pub fn hold(
        &self,
        invocation: InvocationId,
        uid: u32,
        deadline: u64,
        exit: WireExit,
        obligation: &WireObligation,
        output: &ToolOutput,
    ) -> Result<(), IoError> {
        let at = (self.clock)().unwrap_or(0);
        let record = Record {
            uid,
            at,
            deadline,
            exit,
            obligation: obligation.clone(),
            stdout: Bytes::new(Zeroizing::new(output.stdout.to_vec())),
            stderr: Bytes::new(Zeroizing::new(output.stderr.to_vec())),
            cut: output.cut,
        };
        let bytes = encoded(&record).ok_or(IoError::Io {
            path: name(invocation).into(),
            kind: IoKind::Other { raw: 0 },
        })?;
        let mut index = self.lock();
        index.remove(&invocation);
        let mine = index.values().filter(|e| e.uid == uid).count();
        if mine >= HELD_PER_UID {
            if let Some(victim) = Self::oldest(&index, |e| e.uid == uid) {
                self.evict(&mut index, victim, "its uid holds the most it may");
            }
        } else if index.len() >= HELD_PER_AUDIENCE {
            if let Some(victim) = Self::oldest(&index, |_| true) {
                self.evict(&mut index, victim, "the audience holds the most it may");
            }
        }
        self.dir
            .publish(Path::new(&name(invocation)), None, &bytes, Mode(0o600))?;
        index.insert(
            invocation,
            Entry {
                uid,
                age: Age { at, invocation },
                deadline,
            },
        );
        Ok(())
    }

    pub fn get(&self, invocation: InvocationId) -> Option<HeldLaunch> {
        if !self.lock().contains_key(&invocation) {
            return None;
        }
        let record = self.read(invocation)?;
        Some(HeldLaunch {
            uid: record.uid,
            exit: record.exit,
            obligation: record.obligation,
            output: ToolOutput {
                stdout: record.stdout.0,
                stderr: record.stderr.0,
                cut: record.cut,
            },
        })
    }

    pub fn delivered(&self, invocation: InvocationId) {
        if self.lock().remove(&invocation).is_some() {
            let _ = self.dir.remove(Path::new(&name(invocation)), None);
        }
    }

    /// Removes every launch whose deadline is past by [`HOLD_PAST_DEADLINE_MS`].
    pub fn expire(&self) {
        let Some(now) = (self.clock)() else {
            return;
        };
        let mut index = self.lock();
        let past: Vec<InvocationId> = index
            .iter()
            .filter(|(_, e)| e.deadline.saturating_add(HOLD_PAST_DEADLINE_MS) < now)
            .map(|(id, _)| *id)
            .collect();
        for id in past {
            index.remove(&id);
            let _ = self.dir.remove(Path::new(&name(id)), None);
        }
    }

    pub fn held(&self) -> Vec<InvocationId> {
        self.lock().keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_io::{AnchorRequired, StrategyPref};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Rig {
        dir: tempfile::TempDir,
        now: Arc<AtomicU64>,
        said: Arc<Mutex<Vec<String>>>,
    }

    fn rig() -> Rig {
        Rig {
            dir: tempfile::Builder::new()
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir_in("/tmp")
                .unwrap(),
            now: Arc::new(AtomicU64::new(1_000_000)),
            said: Arc::default(),
        }
    }

    impl Rig {
        fn open(&self) -> HeldStore {
            let dir = maknae_io::open_anchor(
                self.dir.path(),
                AnchorRequired {
                    owner: Some(maknae_io::effective_uid()),
                    mode_mask: Some(0o077),
                },
                StrategyPref::Auto,
            )
            .unwrap();
            let now = Arc::clone(&self.now);
            let said = Arc::clone(&self.said);
            HeldStore::open(
                dir,
                Arc::new(move || Some(now.load(Ordering::SeqCst))),
                Arc::new(move |line: &str| said.lock().unwrap().push(line.to_owned())),
            )
            .unwrap()
        }

        fn tick(&self, ms: u64) {
            self.now.fetch_add(ms, Ordering::SeqCst);
        }

        fn said(&self) -> Vec<String> {
            self.said.lock().unwrap().clone()
        }
    }

    fn id(n: u8, uid: u8) -> InvocationId {
        let mut id = [n; 16];
        id[0] = uid;
        InvocationId(id)
    }

    fn output(text: &[u8]) -> ToolOutput {
        ToolOutput {
            stdout: Zeroizing::new(text.to_vec()),
            stderr: Zeroizing::new(b"err".to_vec()),
            cut: true,
        }
    }

    fn obligation(n: u8) -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::from([(
                "invocation.id".to_owned(),
                maknae_proto::WireAttr::Str(InvocationId([n; 16]).to_hex()),
            )]),
            signature: None,
        }
    }

    fn hold(r: &Rig, s: &HeldStore, n: u8, uid: u8) {
        s.hold(
            id(n, uid),
            u32::from(uid),
            2_000_000,
            WireExit::Code(i32::from(n)),
            &obligation(n),
            &output(b"sentinel-874-held"),
        )
        .unwrap();
        r.tick(1);
    }

    #[test]
    fn a_held_launch_keeps_its_exit_output_and_obligation_privately_across_a_restart() {
        let r = rig();
        let s = r.open();
        hold(&r, &s, 1, 7);
        let path = r.dir.path().join(id(1, 7).to_hex());
        let mode = std::fs::metadata(&path).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
            0o600
        );
        drop(s);
        let s = r.open();
        let held = s.get(id(1, 7)).unwrap();
        assert_eq!(held.uid, 7);
        assert_eq!(held.exit, WireExit::Code(1));
        assert_eq!(held.obligation, obligation(1));
        assert_eq!(held.output, output(b"sentinel-874-held"));
        assert!(s.get(id(2, 7)).is_none());
        s.delivered(id(1, 7));
        assert!(s.get(id(1, 7)).is_none());
        assert!(!path.exists());
        assert!(r.open().held().is_empty());
    }

    #[test]
    fn the_caps_and_the_hold_are_the_rulings_and_a_record_is_sized_once() {
        assert_eq!(
            (HELD_PER_UID, HELD_PER_AUDIENCE, HOLD_PAST_DEADLINE_MS),
            (8, 64, 300_000)
        );
        let record = Record {
            uid: 7,
            at: 1,
            deadline: 2,
            exit: WireExit::Code(0),
            obligation: obligation(1),
            stdout: Bytes::new(Zeroizing::new(vec![0x41; 4096])),
            stderr: Bytes::new(Zeroizing::new(b"sentinel-874".to_vec())),
            cut: false,
        };
        let bytes = encoded(&record).unwrap();
        assert_eq!(bytes.capacity(), bytes.len());
        let back: Record = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!((back.uid, &back.stderr.0[..]), (7, &b"sentinel-874"[..]));
    }

    #[test]
    fn the_held_store_evicts_the_oldest_at_its_cap() {
        let r = rig();
        let s = r.open();
        for n in 1..=HELD_PER_UID as u8 {
            hold(&r, &s, n, 3);
        }
        hold(&r, &s, 9, 3);
        let held = s.held();
        assert_eq!(held.len(), HELD_PER_UID);
        assert!(!held.contains(&id(1, 3)), "the uid's oldest went first");
        assert!(held.contains(&id(2, 3)) && held.contains(&id(9, 3)));
        assert!(r
            .said()
            .iter()
            .any(|l| l.contains(&id(1, 3).to_hex()) && l.contains("uid 3")));

        let r = rig();
        let s = r.open();
        for uid in 0..(HELD_PER_AUDIENCE / HELD_PER_UID) as u8 {
            for n in 0..HELD_PER_UID as u8 {
                hold(&r, &s, n + 1, uid + 10);
            }
        }
        assert_eq!(s.held().len(), HELD_PER_AUDIENCE);
        hold(&r, &s, 1, 99);
        let held = s.held();
        assert_eq!(held.len(), HELD_PER_AUDIENCE);
        assert!(!held.contains(&id(1, 10)), "the audience's oldest went");
        assert!(held.contains(&id(1, 99)) && held.contains(&id(2, 10)));
        assert!(r.said().iter().any(|l| l.contains("the audience")));
    }

    #[test]
    fn one_uid_cannot_evict_another_uids_held_output() {
        let r = rig();
        let s = r.open();
        hold(&r, &s, 1, 4);
        for n in 1..=(HELD_PER_UID as u8 + 3) {
            hold(&r, &s, n, 5);
        }
        let held = s.held();
        assert!(held.contains(&id(1, 4)));
        assert_eq!(held.len(), HELD_PER_UID + 1);
    }

    #[test]
    fn a_held_launch_is_removed_after_the_hold() {
        let r = rig();
        let s = r.open();
        hold(&r, &s, 1, 7);
        s.hold(
            id(2, 7),
            7,
            5_000_000,
            WireExit::Stopped,
            &obligation(2),
            &output(b""),
        )
        .unwrap();
        r.now
            .store(2_000_000 + HOLD_PAST_DEADLINE_MS, Ordering::SeqCst);
        s.expire();
        assert_eq!(s.held().len(), 2, "kept until the hold is past");
        r.tick(1);
        s.expire();
        assert_eq!(s.held(), [id(2, 7)]);
        assert!(!r.dir.path().join(id(1, 7).to_hex()).exists());
    }

    #[test]
    fn an_unreadable_record_is_removed_at_open_and_journalled() {
        let r = rig();
        let junk = r.dir.path().join(id(1, 1).to_hex());
        std::fs::write(&junk, b"not cbor").unwrap();
        std::fs::set_permissions(&junk, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let stray = r.dir.path().join("stray");
        std::fs::write(&stray, b"x").unwrap();
        let s = r.open();
        assert!(s.held().is_empty());
        assert!(!junk.exists() && !stray.exists());
        assert_eq!(r.said().len(), 2);
    }
}
