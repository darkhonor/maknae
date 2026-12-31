//! The one writer of the kernel graph store (ADR-0029): every transition, identity or
//! control, is committed under the commit lock over the revision that lock shows.
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use maknae_audit_append::{AuditEmit, Seq, SessionIds};
use maknae_graph::graph::Graph;
use maknae_graph::schema::CompiledSet;
use maknae_state::envelope::WrappingKey;
use maknae_state::store::{LiveInitiator, StateDir};
use tokio::sync::oneshot;

use crate::desired::{ControlSource, ControlStore, Initiator, Loaded};
use crate::run::{BootCtx, GraphBootAudit};
use crate::task_store::StoreError;

/// What a control transition's records are made of.
pub(crate) struct Trail<E> {
    pub(crate) sink: Arc<E>,
    pub(crate) append_bound: Duration,
    pub(crate) host: String,
    pub(crate) socket: String,
    pub(crate) euid: u32,
    pub(crate) session_ids: Arc<SessionIds>,
    pub(crate) au3_1: serde_json::Value,
}

/// Holds the state directory, so the one-maknaed state-dir lock, for its lifetime.
pub(crate) struct GraphWriter<E> {
    dir: StateDir,
    key: WrappingKey,
    /// The stored graph and its revision, replaced together by every commit.
    graph: RwLock<(Arc<Graph>, u64)>,
    revision: Arc<AtomicU64>,
    lock: tokio::sync::Mutex<()>,
    compiled: CompiledSet,
    vocabulary_sha384: [u8; 48],
    trail: Trail<E>,
    #[cfg(test)]
    in_save: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

/// The commit lock, held; nothing reaches the store without one.
pub(crate) struct Writing<'a, E> {
    _held: tokio::sync::MutexGuard<'a, ()>,
    writer: &'a GraphWriter<E>,
    graph: Arc<Graph>,
    revision: u64,
    proposed: Option<Arc<Graph>>,
}

impl<E> Writing<'_, E> {
    pub(crate) fn base(&self) -> (&Arc<Graph>, u64) {
        (&self.graph, self.revision)
    }

    pub(crate) fn dir(&self) -> &StateDir {
        &self.writer.dir
    }

    pub(crate) fn key(&self) -> &WrappingKey {
        &self.writer.key
    }

    /// `next` becomes the base when this guard ends if the store then holds its revision,
    /// so a commit abandoned after its persist still leaves the writer at the store's.
    pub(crate) fn proposing(&mut self, next: &Arc<Graph>) {
        self.proposed = Some(Arc::clone(next));
    }
}

impl<E> Drop for Writing<'_, E> {
    fn drop(&mut self) {
        let Some(next) = self.proposed.take() else {
            return;
        };
        let revision = next.revision();
        if self.writer.dir.store_revision() == revision {
            *self
                .writer
                .graph
                .write()
                .unwrap_or_else(PoisonError::into_inner) = (next, revision);
            self.writer.revision.store(revision, Ordering::Release);
        }
    }
}

type Reply = oneshot::Sender<Result<(), StoreError>>;
type Slot = Arc<Mutex<Option<Weak<dyn ControlSource>>>>;

fn answer(replies: Vec<Reply>, outcome: &Result<(), StoreError>) {
    for reply in replies {
        let _ = reply.send(outcome.clone());
    }
}

impl<E: AuditEmit + Send + Sync + 'static> GraphWriter<E> {
    pub(crate) fn new(
        dir: StateDir,
        key: WrappingKey,
        graph: Arc<Graph>,
        revision: Arc<AtomicU64>,
        vocabulary: &crate::vocabulary::Vocabulary,
        trail: Trail<E>,
    ) -> Arc<Self> {
        let at = revision.load(Ordering::Acquire);
        Arc::new(GraphWriter {
            dir,
            key,
            graph: RwLock::new((graph, at)),
            revision,
            lock: tokio::sync::Mutex::new(()),
            compiled: vocabulary.persisted.clone(),
            vocabulary_sha384: vocabulary.digest,
            trail,
            #[cfg(test)]
            in_save: Mutex::new(None),
        })
    }

    /// The stored graph and its revision as they are now; a writer that builds on them
    /// rebuilds under [`GraphWriter::locked`] if the revision has moved.
    pub(crate) fn base(&self) -> (Arc<Graph>, u64) {
        let (graph, revision) = &*self.graph.read().unwrap_or_else(PoisonError::into_inner);
        (Arc::clone(graph), *revision)
    }

    pub(crate) async fn locked(&self) -> Writing<'_, E> {
        let held = self.lock.lock().await;
        let (graph, revision) = self.base();
        Writing {
            _held: held,
            writer: self,
            graph,
            revision,
            proposed: None,
        }
    }

    pub(crate) fn mirror(
        &self,
        status: &crate::sync::SyncStatus,
        graph: &Graph,
        config_dir: &Path,
    ) -> Result<String, String> {
        crate::sync::publish_or_remove(&self.dir, status, graph, config_dir)
    }

    /// The control store over this writer and the committer that serves its commits.
    pub(crate) fn control(
        self: &Arc<Self>,
    ) -> (
        GraphControl<E>,
        impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let asks = Arc::new(Asks {
            waiting: Mutex::new(Some(Vec::new())),
            asked: tokio::sync::Notify::new(),
        });
        let source: Slot = Arc::default();
        let control = GraphControl {
            writer: Arc::downgrade(self),
            asks: Arc::clone(&asks),
            source: Arc::clone(&source),
        };
        let writer = Arc::downgrade(self);
        let open = Open(asks);
        let committer = async move {
            loop {
                open.0.asked.notified().await;
                let replies = open.0.take();
                if replies.is_empty() {
                    continue;
                }
                let Some(writer) = writer.upgrade() else {
                    answer(
                        replies,
                        &Err(StoreError::Io("the graph writer is gone".into())),
                    );
                    continue;
                };
                let (source, runtime) = (Arc::clone(&source), tokio::runtime::Handle::current());
                let committed = tokio::task::spawn_blocking(move || {
                    answer(replies, &runtime.block_on(writer.commit_control(&source)));
                });
                if let Err(e) = committed.await {
                    match e.try_into_panic() {
                        Ok(panic) => std::panic::resume_unwind(panic),
                        Err(_) => return,
                    }
                }
            }
        };
        (control, committer)
    }

    async fn commit_control(&self, source: &Slot) -> Result<(), StoreError> {
        let mut writing = self.locked().await;
        let source = source
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or_else(|| StoreError::Io("the control state is gone".into()))?;
        let Some(unsaved) = source.layer() else {
            return Ok(());
        };
        #[cfg(test)]
        {
            let gate = self
                .in_save
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some((entered, release)) = gate {
                entered.notify_one();
                release.notified().await;
            }
        }
        let refused = |e: String| StoreError::Io(format!("the control layer is not stored: {e}"));
        let (base, revision) = writing.base();
        let stored = maknae_graph::identity::extract(base).map_err(|e| refused(e.to_string()))?;
        let who = match unsaved.by {
            Initiator::Kernel => LiveInitiator::Kernel,
            Initiator::Person => LiveInitiator::Person,
        };
        let next = maknae_graph::identity::build(
            &stored.layer,
            stored.baseline.as_ref(),
            stored.sync.as_ref(),
            &unsaved.layer,
            &self.compiled,
            self.vocabulary_sha384,
            revision.saturating_add(1),
            who.provenance(),
        )
        .map_err(|e| refused(e.to_string()))?;
        let next = Arc::new(next);
        writing.proposing(&next);
        let seq = Seq::new();
        let ctx = BootCtx {
            event: "control",
            host: &self.trail.host,
            socket: &self.trail.socket,
            euid: self.trail.euid,
            session_id: self.trail.session_ids.next_session(),
            seq: &seq,
            au3_1: &self.trail.au3_1,
        };
        let mut audit = GraphBootAudit {
            sink: self.trail.sink.as_ref(),
            ctx: &ctx,
            scanned_bytes: 0,
            bound: self.trail.append_bound,
            drain: None,
        };
        let committed = maknae_state::store::commit_control(
            writing.dir(),
            writing.key(),
            &next,
            &mut audit,
            who,
        )
        .await;
        drop(writing);
        let committed = committed.map_err(|e| refused(e.to_string()))?;
        if let Some(e) = &committed.checkpoint_error {
            crate::run::journal(format!(
                "maknaed: control transition at revision {}: {e}",
                committed.revision
            ));
        }
        match committed.durability_error {
            Some(e) => Err(StoreError::NotDurable(format!(
                "the control layer may not survive a crash: {e}"
            ))),
            None => {
                source.saved(unsaved.version, committed.revision);
                Ok(())
            }
        }
    }
}

/// The commits waiting on the committer; `None` once it has stopped. One lock orders an
/// ask against the stop, so no ask outlives the committer unanswered.
struct Asks {
    waiting: Mutex<Option<Vec<Reply>>>,
    asked: tokio::sync::Notify,
}

impl Asks {
    fn take(&self) -> Vec<Reply> {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.as_mut().map(std::mem::take).unwrap_or_default()
    }
}

/// Owned by the committer: dropping it, polled or not, refuses every waiting commit.
struct Open(Arc<Asks>);

impl Drop for Open {
    fn drop(&mut self) {
        *self
            .0
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// The production control store: its layer is the stored graph's, and each commit is the
/// committer's. Neither keeps the writer, so the state directory, alive.
pub(crate) struct GraphControl<E> {
    writer: Weak<GraphWriter<E>>,
    asks: Arc<Asks>,
    source: Slot,
}

impl<E: AuditEmit + Send + Sync + 'static> ControlStore for GraphControl<E> {
    fn load(&self) -> Result<Loaded, StoreError> {
        let writer = self.writer.upgrade();
        let writer = writer.ok_or_else(|| StoreError::Io("the graph writer is gone".into()))?;
        let (graph, revision) = writer.base();
        let stored = maknae_graph::identity::extract(&graph)
            .map_err(|e| StoreError::Io(format!("the control layer cannot be read: {e}")))?;
        Ok(crate::desired::Loaded {
            revision,
            ..crate::desired::loaded(&stored.control)?
        })
    }

    fn serve(&self, source: Weak<dyn ControlSource>) {
        *self.source.lock().unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    /// Blocks: called only on a blocking thread.
    fn commit(&self) -> Result<(), StoreError> {
        let gone = || StoreError::Io("the control store's committer has stopped".into());
        let (reply, answer) = oneshot::channel();
        self.asks
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .ok_or_else(gone)?
            .push(reply);
        self.asks.asked.notify_one();
        answer.blocking_recv().map_err(|_| gone())?
    }
}

#[cfg(test)]
mod for_test {
    use super::*;

    impl<E> GraphWriter<E> {
        pub(crate) fn dir_for_test(&self) -> &StateDir {
            &self.dir
        }

        pub(crate) fn key_for_test(&self) -> &WrappingKey {
            &self.key
        }

        /// The base the next writer reads, without a commit.
        pub(crate) fn set_base_for_test(&self, graph: Arc<Graph>, revision: u64) {
            *self.graph.write().unwrap_or_else(PoisonError::into_inner) = (graph, revision);
            self.revision.store(revision, Ordering::Release);
        }

        /// Holds the next control commit after it reads its source, until `release` is notified.
        pub(crate) fn hold_next_save(
            &self,
            entered: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        ) {
            *self.in_save.lock().unwrap_or_else(PoisonError::into_inner) = Some((entered, release));
        }
    }

    impl<E> GraphControl<E> {
        pub(crate) fn waiting_for_test(&self) -> usize {
            let waiting = self
                .asks
                .waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            waiting.as_ref().map_or(0, Vec::len)
        }
    }
}
