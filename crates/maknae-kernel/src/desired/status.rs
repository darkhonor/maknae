//! Which linked components still answer (#875): a component that misses `CONTROL_MISSED_MAX`
//! exchanges is lost; when every one is lost, the kernel's own channel is. Counts only reach
//! `admin.status`; the records and the journal name the member.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use maknae_audit_append::{AuditEmit, ControlAudit, SessionIds};
use maknae_graph::control::Trigger;
use maknae_proto::desired::{Ack, Applied, CONTROL_MISSED_MAX};
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

use super::notice::{Incident, Notice, Opening};
use super::{Change, Component, Desired};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    Lost(Component),
    Recovered(Component),
    KernelLost,
    KernelRecovered,
}

impl Transition {
    fn parts(&self) -> (String, &'static str) {
        match self {
            Transition::Lost(c) => (c.name(), "lost"),
            Transition::Recovered(c) => (c.name(), "recovered"),
            Transition::KernelLost => ("kernel".into(), "lost"),
            Transition::KernelRecovered => ("kernel".into(), "recovered"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    heard: bool,
    misses: u32,
    lost: bool,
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

    /// The members judged. One already judged keeps its standing; one no longer named is
    /// forgotten.
    pub(crate) fn track(&self, members: &BTreeSet<Component>) {
        let mut inner = self.lock();
        inner.entries.retain(|c, _| members.contains(c));
        for c in members {
            inner.entries.entry(c.clone()).or_default();
        }
        if inner.entries.is_empty() {
            inner.kernel_lost = false;
        }
    }

    /// An answer from `c`: an ack on its link, or an agent's poll.
    pub fn exchanged(&self, c: &Component) {
        let mut inner = self.lock();
        let kernel_lost = inner.kernel_lost;
        let Some(entry) = inner.entries.get_mut(c) else {
            return;
        };
        let was = *entry;
        *entry = Entry {
            heard: true,
            ..Entry::default()
        };
        if !kernel_lost && !was.lost {
            return;
        }
        if kernel_lost {
            inner.kernel_lost = false;
            inner.pending.push(Transition::KernelRecovered);
        }
        if was.lost {
            inner.pending.push(Transition::Recovered(c.clone()));
        }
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
            if !entry.lost && entry.misses >= CONTROL_MISSED_MAX {
                entry.lost = true;
                lost.push(c.clone());
            }
        }
        let all_lost = !inner.entries.is_empty() && inner.entries.values().all(|e| e.lost);
        let mut transitions = std::mem::take(&mut inner.pending);
        let kernel = all_lost && !inner.kernel_lost;
        transitions.extend(lost.into_iter().map(Transition::Lost));
        if kernel {
            inner.kernel_lost = true;
            transitions.push(Transition::KernelLost);
        }
        transitions
    }

    /// Recoveries since the last call.
    pub(crate) fn drain(&self) -> Vec<Transition> {
        std::mem::take(&mut self.lock().pending)
    }

    pub(crate) fn woken(&self) -> tokio::sync::futures::Notified<'_> {
        self.woken.notified()
    }

    pub(crate) fn lost(&self, c: &Component) -> Option<bool> {
        self.lock().entries.get(c).map(|e| e.lost)
    }

    /// The link counts among `admin.status`'s control lines.
    pub fn view(&self) -> Vec<String> {
        let inner = self.lock();
        vec![
            format!("members={}", inner.entries.len()),
            format!("lost={}", inner.entries.values().filter(|e| e.lost).count()),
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
pub(crate) const NOTICE_ACTION: &str = "control.notice";
pub(crate) const INCIDENT_ACTION: &str = "control.incident";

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
        Some(Applied::Failed {
            generation, code, ..
        }) => (None, Some((generation, code.as_str()))),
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

/// The control block of a record that names a component and no generation.
fn named(component: String) -> ControlAudit {
    ControlAudit {
        component,
        generation: 0,
        received: None,
        applied: None,
        failed: None,
        failure: None,
        stale: false,
        added: Vec::new(),
        removed: Vec::new(),
        code: None,
    }
}

/// The component a report's record names: `kernel` once the agent acted, else the component
/// whose answer opened it, if one did.
fn answered_by(trigger: Trigger, component: &Option<String>) -> String {
    match trigger {
        Trigger::Acted => "kernel".into(),
        Trigger::StillRunning | Trigger::Unacknowledged => {
            component.clone().unwrap_or_else(|| "kernel".into())
        }
    }
}

fn names(resources: &[maknae_proto::desired::Resource]) -> Vec<String> {
    resources.iter().map(super::resource_name).collect()
}

impl<E: AuditEmit + Send + Sync> ControlTrail<E> {
    async fn write(&self, action: &str, reason: &str, control: ControlAudit) {
        let rec = self.record(action, reason, control);
        self.append_within(&rec, action, reason).await;
    }

    fn record(
        &self,
        action: &str,
        reason: &str,
        control: ControlAudit,
    ) -> maknae_audit_append::AuditRecord {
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
        rec
    }

    async fn append_within(
        &self,
        rec: &maknae_audit_append::AuditRecord,
        action: &str,
        reason: &str,
    ) {
        if let Err(e) = self.emit.emit_within(rec, self.append_bound).await {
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
                self.write(CHANNEL_ACTION, what, named(name)).await;
            }
        }
    }

    fn notice(&self, n: &Notice) -> (String, maknae_audit_append::AuditRecord) {
        let code = n.trigger.name();
        let reason = format!("notice {} opened: {code}", n.id);
        let component = answered_by(n.trigger, &n.component);
        let control = ControlAudit {
            code: Some(code.to_owned()),
            ..named(component)
        };
        let mut rec = self.record(NOTICE_ACTION, &reason, control);
        rec.subject.agent = Some(n.agent.as_str().to_owned());
        rec.subject.task_id = Some(n.run.task.to_string());
        (reason, rec)
    }

    fn incident(&self, i: &Incident) -> (String, maknae_audit_append::AuditRecord) {
        let code = i.trigger.name();
        let reason = format!(
            "incident {} opened: {code}; contained {}",
            i.id, i.contained
        );
        let component = answered_by(i.trigger, &i.component);
        let control = ControlAudit {
            code: Some(code.to_owned()),
            ..named(component)
        };
        let mut rec = self.record(INCIDENT_ACTION, &reason, control);
        rec.subject.agent = Some(i.agent.as_str().to_owned());
        rec.subject.task_id = i.task.map(|r| r.task.to_string());
        (reason, rec)
    }

    /// Appends the record of `report`'s opening; what to journal when it was not appended.
    async fn opening(&self, report: &Opening) -> Result<(), String> {
        let (reason, rec) = match report {
            Opening::Notice(n) => self.notice(n),
            Opening::Incident(i) => self.incident(i),
        };
        self.emit
            .emit_within(&rec, self.append_bound)
            .await
            .map_err(|e| {
                format!(
                    "maknaed: AUDIT WRITE FAILED on {} ({reason}): {e}; retried with backoff",
                    rec.action
                )
            })
    }
}

/// Writes every generation published since the last pass (latest wins per component), then the
/// opening of one report not yet recorded, then a note, one at a time; the links and the
/// refresher never wait on it. A failed opening stays owed and is tried again after a backoff,
/// or at once when an acknowledgement asks for it.
pub(crate) async fn record<E: AuditEmit + Send + Sync>(
    desired: Arc<Desired>,
    trail: Arc<ControlTrail<E>>,
    mut notes: mpsc::Receiver<Note>,
) {
    let mut retry: Option<(Duration, Instant)> = None;
    loop {
        for change in desired.take_changes() {
            trail.state(&change).await;
        }
        let mut more = false;
        if retry.is_none_or(|(_, at)| at <= Instant::now()) {
            match desired.owed() {
                Some(report) => match trail.opening(&report).await {
                    Ok(()) => {
                        desired.mark_recorded(report.id());
                        (retry, more) = (None, true);
                    }
                    Err(failed) => {
                        if retry.is_none() {
                            crate::run::journal(failed);
                        }
                        let wait = super::retry_after(retry.map(|(wait, _)| wait));
                        retry = Some((wait, Instant::now() + wait));
                    }
                },
                None => retry = None,
            }
        }
        let at = retry.map(|(_, at)| at);
        tokio::select! {
            note = notes.recv() => match note {
                Some(note) => trail.note(&note).await,
                None => return,
            },
            () = desired.changed() => {}
            () = desired.asked() => {
                retry = retry.map(|(wait, _)| (wait, Instant::now()));
            }
            () = tokio::time::sleep_until(at.unwrap_or_else(Instant::now)), if at.is_some() => {}
            () = std::future::ready(()), if more => {}
        }
    }
}

#[cfg(test)]
mod tests;
