//! The check every kernel start makes on an earlier decision (#875, D5): the cited run in the
//! task store, the containment of the unit's uid and its agent's enrollment, then the kernel's
//! own stopped set, named in that order so the cause never depends on which wake came first.
//! The set is taken before the view is read, so a removal finishing between them still trips.
use std::sync::Arc;
use std::time::Duration;

use maknae_config::AgentId;
use maknae_proto::desired::{Resource, ResourceKind, TaskRun, WorkScope};
use maknae_proto::TaskId;
use tokio::sync::watch;

use super::Desired;
use crate::enrollment::EnrollmentView;
use crate::handler::TaskStamp;
use crate::task::{RunNow, TaskStore};

/// How often a waiting guard reads again with no wake.
pub(crate) const TASK_TICK: Duration = Duration::from_secs(1);

/// What stopped a unit of work: its task's close, a stop of the kind named, or its person's stop
/// of the work they had begun, which is not a containment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tripped {
    Closed,
    Stopped(ResourceKind),
    StoppedWork,
}

impl Tripped {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Tripped::Closed => "task-closed",
            Tripped::Stopped(ResourceKind::Task) => "control-stop-task",
            Tripped::Stopped(ResourceKind::Agent) => "control-stop-agent",
            Tripped::Stopped(ResourceKind::User) => "control-stop-user",
            Tripped::Stopped(ResourceKind::Site) => "control-stop-site",
            Tripped::StoppedWork => "control-stop-user-work",
        }
    }
}

/// The kernel's desired state, task store and live enrollment view, from which every guard
/// is made.
#[derive(Clone)]
pub(crate) struct Guards {
    desired: Arc<Desired>,
    tasks: Arc<TaskStore>,
    view: Arc<dyn EnrollmentView>,
}

impl Guards {
    pub(crate) fn new(
        desired: Arc<Desired>,
        tasks: Arc<TaskStore>,
        view: Arc<dyn EnrollmentView>,
    ) -> Self {
        Self {
            desired,
            tasks,
            view,
        }
    }

    /// `since` is the unit's stamp, read where its connection was accepted.
    pub(crate) fn guard(
        &self,
        uid: u32,
        agent: Option<&AgentId>,
        task: Option<&TaskStamp>,
        since: u64,
    ) -> Guard {
        let scope = WorkScope {
            uid,
            agent: agent.map(|a| a.as_str().to_owned()),
            task: task.map(|t| TaskRun {
                task: t.id,
                run: t.run,
            }),
            since,
        };
        self.scoped(scope, task.map(|t| (t.id, t.start)))
    }

    /// Guards over an empty store, desired state and view, which trip only for an agent.
    #[cfg(test)]
    pub(crate) fn unstopped() -> Self {
        Self::unstopped_over(crate::enrollment::FixedEnrollment(Default::default()))
    }

    /// As `unstopped`, over `view`, so nothing trips for an agent it enrolls either.
    #[cfg(test)]
    pub(crate) fn unstopped_over(view: crate::enrollment::FixedEnrollment) -> Self {
        let desired = Desired::in_memory(1).expect("an empty control store opens");
        Self::new(desired, Arc::new(TaskStore::new()), Arc::new(view))
    }

    /// A guard for `scope`, reading `cited`'s run in the store only when one is given.
    pub(crate) fn scoped(&self, scope: WorkScope, cited: Option<(TaskId, u64)>) -> Guard {
        Guard {
            scope,
            cited,
            tasks: Arc::clone(&self.tasks),
            view: Arc::clone(&self.view),
            kernel: self.desired.kernel(),
            stops: self.tasks.stops(),
        }
    }
}

/// Made before a decision and read immediately before each effect it releases.
pub(crate) struct Guard {
    scope: WorkScope,
    cited: Option<(TaskId, u64)>,
    tasks: Arc<TaskStore>,
    view: Arc<dyn EnrollmentView>,
    kernel: watch::Receiver<Arc<Vec<Resource>>>,
    stops: watch::Receiver<u64>,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("scope", &self.scope)
            .field("cited", &self.cited)
            .finish_non_exhaustive()
    }
}

fn tripped_by(r: &Resource) -> Tripped {
    match r {
        Resource::Task(_) => Tripped::Stopped(ResourceKind::Task),
        Resource::Agent(_) => Tripped::Stopped(ResourceKind::Agent),
        Resource::User(_) => Tripped::Stopped(ResourceKind::User),
        Resource::UserWork { .. } => Tripped::StoppedWork,
        Resource::Site => Tripped::Stopped(ResourceKind::Site),
    }
}

const WIDEST_FIRST: [Tripped; 5] = [
    Tripped::Stopped(ResourceKind::Site),
    Tripped::Stopped(ResourceKind::User),
    Tripped::StoppedWork,
    Tripped::Stopped(ResourceKind::Agent),
    Tripped::Stopped(ResourceKind::Task),
];

impl Guard {
    pub(crate) fn scope(&self) -> &WorkScope {
        &self.scope
    }

    /// Work begun under an earlier stamp keeps it when a later connection takes it up.
    pub(crate) fn began(&mut self, since: u64) {
        self.scope.since = self.scope.since.min(since);
    }

    pub(crate) fn check(&mut self) -> Option<Tripped> {
        let run = self.cited.map(|(id, start)| self.tasks.run_now(&id, start));
        match run {
            Some(RunNow::Closed) => return Some(Tripped::Closed),
            Some(RunNow::Working | RunNow::Cut) | None => {}
        }
        let set = Arc::clone(&self.kernel.borrow_and_update());
        if self.view.contained(self.scope.uid) {
            return Some(Tripped::Stopped(match self.scope.agent {
                Some(_) => ResourceKind::Agent,
                None => ResourceKind::User,
            }));
        }
        if let Some(agent) = &self.scope.agent {
            let enrolled_at = AgentId::parse(agent)
                .ok()
                .and_then(|a| self.view.agent_uid(&a));
            if enrolled_at != Some(self.scope.uid) {
                return Some(Tripped::Stopped(ResourceKind::Agent));
            }
        }
        let scope = &self.scope;
        let covered = WIDEST_FIRST.into_iter().find(|tripped| {
            set.iter().any(|r| {
                tripped_by(r) == *tripped && scope.covering(std::slice::from_ref(r)).is_some()
            })
        });
        if covered.is_some() {
            return covered;
        }
        match run {
            Some(RunNow::Cut) => Some(Tripped::Stopped(ResourceKind::Task)),
            Some(RunNow::Working | RunNow::Closed) | None => None,
        }
    }

    /// Resolves once `check` trips, read again on every change of the kernel's set, every
    /// store stop and every `TASK_TICK`.
    pub(crate) async fn ended(&mut self) -> Tripped {
        loop {
            self.stops.borrow_and_update();
            if let Some(tripped) = self.check() {
                return tripped;
            }
            tokio::select! {
                Ok(()) = self.kernel.changed() => {}
                Ok(()) = self.stops.changed() => {}
                () = tokio::time::sleep(TASK_TICK) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
