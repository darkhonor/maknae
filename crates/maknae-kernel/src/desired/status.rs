//! Which linked components still answer (#875): a component that has answered and then misses
//! `CONTROL_MISSED_MAX` exchanges is lost; when every one that has answered is lost, the kernel's
//! own channel is. Counts only reach `admin.status`; the records and the journal name the member.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use maknae_audit_append::{AuditEmit, ControlAudit, SessionIds};
use maknae_proto::desired::{Ack, Applied, CONTROL_MISSED_MAX};
use tokio::sync::{mpsc, Notify};

use super::{Change, Component, Desired};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Channel {
    /// No answer since this kernel started.
    Absent,
    Ok,
    Lost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    Lost(Component),
    Recovered(Component),
    Retired(Component),
    KernelLost,
    KernelRecovered,
}

impl Transition {
    fn parts(&self) -> (String, &'static str) {
        match self {
            Transition::Lost(c) => (c.name(), "lost"),
            Transition::Recovered(c) => (c.name(), "recovered"),
            Transition::Retired(c) => (c.name(), "retired"),
            Transition::KernelLost => ("kernel".into(), "lost"),
            Transition::KernelRecovered => ("kernel".into(), "recovered"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    answered: bool,
    heard: bool,
    misses: u32,
    lost: bool,
    /// Its loss was recorded under its own name, not as the kernel's channel.
    reported: bool,
    /// Kept only to deliver what it still owes: counted nowhere, judged by no verdict.
    retiring: bool,
}

impl Entry {
    fn channel(&self) -> Channel {
        match (self.answered, self.lost) {
            (false, _) => Channel::Absent,
            (true, false) => Channel::Ok,
            (true, true) => Channel::Lost,
        }
    }
}

#[derive(Default)]
struct Inner {
    entries: BTreeMap<Component, Entry>,
    kernel_lost: bool,
    pending: Vec<Transition>,
}

/// Each change is a few field stores under the lock, so a poisoned guard is still whole.
#[derive(Default)]
pub struct Status {
    inner: Mutex<Inner>,
    woken: Notify,
}

impl Status {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The components judged: `wanted` as members, `retiring` only for its miss count. One
    /// already judged keeps its standing; one no longer named is forgotten.
    pub(crate) fn track(&self, wanted: &BTreeSet<Component>, retiring: &BTreeSet<Component>) {
        let mut inner = self.lock();
        inner
            .entries
            .retain(|c, _| wanted.contains(c) || retiring.contains(c));
        for c in wanted.iter().chain(retiring) {
            let entry = inner.entries.entry(c.clone()).or_default();
            entry.retiring = !wanted.contains(c);
        }
    }

    /// An answer from `c`: an ack on its link, or an agent's poll.
    /// `c` is reached somewhere new: absent until its first answer there.
    pub(crate) fn reset(&self, c: &Component) {
        if let Some(entry) = self.lock().entries.get_mut(c) {
            *entry = Entry::default();
        }
    }

    pub fn exchanged(&self, c: &Component) {
        let mut inner = self.lock();
        let kernel_lost = inner.kernel_lost;
        let Some(entry) = inner.entries.get_mut(c) else {
            return;
        };
        let was = *entry;
        entry.answered = true;
        entry.heard = true;
        entry.misses = 0;
        entry.lost = false;
        entry.reported = false;
        if was.retiring {
            return;
        }
        let transition = match (kernel_lost, was.lost && was.reported) {
            (true, _) => {
                inner.kernel_lost = false;
                Transition::KernelRecovered
            }
            (false, true) => Transition::Recovered(c.clone()),
            (false, false) => return,
        };
        inner.pending.push(transition);
        drop(inner);
        self.woken.notify_one();
    }

    /// One `CONTROL_POLL_EVERY`: each component not heard since the last tick misses once.
    pub fn tick(&self) -> Vec<Transition> {
        let mut inner = self.lock();
        let mut lost = Vec::new();
        for (c, entry) in inner.entries.iter_mut() {
            if std::mem::take(&mut entry.heard) {
                continue;
            }
            entry.misses = entry.misses.saturating_add(1);
            if entry.answered && !entry.lost && entry.misses >= CONTROL_MISSED_MAX {
                entry.lost = true;
                if !entry.retiring {
                    lost.push(c.clone());
                }
            }
        }
        let judged = inner.entries.values().filter(|e| !e.retiring && e.answered);
        let all_lost = judged.clone().count() > 0 && judged.clone().all(|e| e.lost);
        let mut transitions = std::mem::take(&mut inner.pending);
        if all_lost && !inner.kernel_lost && !lost.is_empty() {
            inner.kernel_lost = true;
            transitions.push(Transition::KernelLost);
        } else {
            for c in &lost {
                if let Some(entry) = inner.entries.get_mut(c) {
                    entry.reported = true;
                }
            }
            transitions.extend(lost.into_iter().map(Transition::Lost));
        }
        transitions
    }

    /// Recoveries since the last call.
    pub(crate) fn drain(&self) -> Vec<Transition> {
        std::mem::take(&mut self.lock().pending)
    }

    pub(crate) async fn woken(&self) {
        self.woken.notified().await;
    }

    pub(crate) fn misses(&self, c: &Component) -> u32 {
        self.lock().entries.get(c).map_or(0, |e| e.misses)
    }

    #[cfg(test)]
    pub(crate) fn channel(&self, c: &Component) -> Option<Channel> {
        self.lock().entries.get(c).map(Entry::channel)
    }

    /// `admin.status`'s control lines; counts only.
    pub fn view(&self) -> Vec<String> {
        let inner = self.lock();
        let members = inner.entries.values().filter(|e| !e.retiring);
        let count = |want: Channel| members.clone().filter(|e| e.channel() == want).count();
        vec![
            format!("members={}", members.clone().count()),
            format!("absent={}", count(Channel::Absent)),
            format!("lost={}", count(Channel::Lost)),
            format!(
                "kernel_channel={}",
                if inner.kernel_lost { "lost" } else { "ok" }
            ),
        ]
    }
}

/// What the recorder writes, apart from the generations it reads from `Desired`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Note {
    Apply {
        component: Component,
        generation: u64,
        reason: String,
        code: Option<String>,
        claim: Option<(Ack, bool)>,
    },
    Channel(Transition),
}

/// Where the control records go: bounded, never awaited by a link.
#[derive(Clone)]
pub(crate) struct Notes(mpsc::Sender<Note>);

/// Notes a link may queue before the recorder has written them; past it a note is journaled.
pub(crate) const NOTES_MAX: usize = 1024;

impl Notes {
    pub(crate) fn channel() -> (Notes, mpsc::Receiver<Note>) {
        let (tx, rx) = mpsc::channel(NOTES_MAX);
        (Notes(tx), rx)
    }

    pub(crate) fn send(&self, note: Note) {
        if let Err(e) = self.0.try_send(note) {
            let note = match e {
                mpsc::error::TrySendError::Full(n) | mpsc::error::TrySendError::Closed(n) => n,
            };
            eprintln!("maknaed: control: not recorded, the recorder is behind: {note:?}");
        }
    }
}

/// Where control records are appended, and what they say of this kernel.
pub(crate) struct ControlTrail<E> {
    pub(crate) emit: Arc<E>,
    pub(crate) host: String,
    pub(crate) socket: String,
    pub(crate) euid: u32,
    pub(crate) au3_1: serde_json::Value,
    pub(crate) session_ids: Arc<SessionIds>,
    pub(crate) append_bound: Duration,
}

pub(crate) const STATE_ACTION: &str = "control.state";
pub(crate) const APPLY_ACTION: &str = "control.apply";
pub(crate) const CHANNEL_ACTION: &str = "control.channel";

/// The control block for `c` at `generation`: what `claim`'s acknowledgement says it received,
/// applied or failed to apply, and whether that claim was left untaken as stale.
pub(crate) fn claimed(
    c: &Component,
    generation: u64,
    claim: Option<(&Ack, bool)>,
    code: Option<&str>,
) -> ControlAudit {
    let (applied, failed) = match claim.map(|(ack, _)| ack.applied) {
        None | Some(Applied::Nothing) => (None, None),
        Some(Applied::Through(g)) => (Some(g), None),
        Some(Applied::Failed { generation, code }) => (None, Some((generation, code.as_str()))),
    };
    ControlAudit {
        component: c.name(),
        generation,
        received: claim.map(|(ack, _)| ack.received),
        applied,
        failed: failed.map(|(g, _)| g),
        failure: failed.map(|(_, c)| c.to_owned()),
        stale: claim.is_some_and(|(_, stale)| stale),
        added: Vec::new(),
        removed: Vec::new(),
        code: code.map(str::to_owned),
    }
}

fn names(resources: &[maknae_proto::desired::Resource]) -> Vec<String> {
    resources.iter().map(super::resource_name).collect()
}

impl<E: AuditEmit + Send + Sync> ControlTrail<E> {
    async fn write(&self, action: &str, reason: &str, control: ControlAudit) {
        let seq = maknae_audit_append::Seq::new();
        let mut rec = crate::run::make_record(
            "control",
            &self.host,
            &self.socket,
            self.euid,
            None,
            None,
            None,
            self.session_ids.next_session(),
            seq.next(),
            action,
            None,
            "recorded",
            reason,
            "recorded",
            &self.au3_1,
        );
        rec.control = Some(Box::new(control));
        if let Err(e) = self.emit.emit_within(&rec, self.append_bound).await {
            eprintln!("maknaed: AUDIT WRITE FAILED on {action} ({reason}): {e}");
        }
    }

    async fn state(&self, change: &Change) {
        let reason = format!(
            "{} generation {}",
            change.component.name(),
            change.generation
        );
        let control = ControlAudit {
            added: names(&change.added),
            removed: names(&change.removed),
            ..claimed(&change.component, change.generation, None, None)
        };
        self.write(STATE_ACTION, &reason, control).await;
    }

    async fn note(&self, note: &Note) {
        match note {
            Note::Apply {
                component,
                generation,
                reason,
                code,
                claim,
            } => {
                let claim = claim.as_ref().map(|(ack, stale)| (ack, *stale));
                let control = claimed(component, *generation, claim, code.as_deref());
                self.write(APPLY_ACTION, reason, control).await;
            }
            Note::Channel(t) => {
                let (name, what) = t.parts();
                eprintln!("maknaed: control: {name} {what}");
                let control = ControlAudit {
                    component: name,
                    generation: 0,
                    received: None,
                    applied: None,
                    failed: None,
                    failure: None,
                    stale: false,
                    added: Vec::new(),
                    removed: Vec::new(),
                    code: None,
                };
                self.write(CHANNEL_ACTION, what, control).await;
            }
        }
    }
}

/// Writes every generation published since the last pass (latest wins per component) and each
/// note, one at a time; the links and the refresher never wait on it.
pub(crate) async fn record<E: AuditEmit + Send + Sync>(
    desired: Arc<Desired>,
    trail: Arc<ControlTrail<E>>,
    mut notes: mpsc::Receiver<Note>,
) {
    loop {
        for change in desired.take_changes() {
            trail.state(&change).await;
        }
        tokio::select! {
            note = notes.recv() => match note {
                Some(note) => trail.note(&note).await,
                None => return,
            },
            () = desired.changed() => {}
        }
    }
}

#[cfg(test)]
mod tests;
