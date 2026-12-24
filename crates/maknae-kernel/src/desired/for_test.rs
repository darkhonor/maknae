//! The control plane as boot wires it, over exactly the dials a test gives (#875): the
//! refresher, the recorder, the links and their status.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use maknae_audit_append::{AuditEmit, AuditError, AuditRecord, SessionIds};

use super::link::{self, Fixed, Links, StandingDial};
use super::status::{ControlTrail, Notes, Status};
use super::{Component, Desired};
use crate::enrollment::EnrollmentView;
use crate::task::TaskStore;

/// The records the control plane wrote, in order.
#[derive(Default)]
pub struct Kept(Mutex<Vec<AuditRecord>>);

impl Kept {
    pub fn records(&self) -> Vec<AuditRecord> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl AuditEmit for Kept {
    async fn emit(&self, rec: &AuditRecord) -> Result<(), AuditError> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(rec.clone());
        Ok(())
    }
}

pub struct ControlForTest {
    pub desired: Arc<Desired>,
    pub status: Arc<Status>,
    pub records: Arc<Kept>,
    links: Arc<Links>,
    _running: link::Running,
    _refresher: maknae_launch_gate::AbortOnDrop,
}

impl ControlForTest {
    /// Reconciles the links again, as a reload does.
    pub fn follow(&self) {
        self.links.follow();
    }
}

/// The links followed once over no dials: each enrolled agent's own session held, as boot
/// holds it.
pub fn follow_once(desired: &Arc<Desired>, tasks: &Arc<TaskStore>, view: Arc<dyn EnrollmentView>) {
    let (notes, _) = Notes::channel();
    Links::new(
        Arc::clone(desired),
        Arc::clone(tasks),
        view,
        Arc::new(Fixed(BTreeMap::new())),
        notes,
    )
    .follow();
}

/// `tasks` is already linked to `desired` (`TaskStore::with_cut_log`), as boot links them.
pub fn control_for_test(
    tasks: Arc<TaskStore>,
    view: Arc<dyn EnrollmentView>,
    desired: Arc<Desired>,
    dials: BTreeMap<Component, Arc<dyn StandingDial>>,
) -> ControlForTest {
    let records = Arc::new(Kept::default());
    let trail = Arc::new(ControlTrail {
        emit: Arc::clone(&records),
        host: "control-for-test".into(),
        socket: "control-for-test".into(),
        euid: 0,
        au3_1: serde_json::json!({}),
        session_ids: Arc::new(SessionIds::new()),
        append_bound: Duration::from_secs(5),
    });
    let (notes, rx) = Notes::channel();
    let fixed = Arc::new(Fixed(dials));
    let links = Arc::new(Links::new(
        Arc::clone(&desired),
        Arc::clone(&tasks),
        Arc::clone(&view),
        Arc::clone(&fixed) as _,
        notes,
    ));
    links.dial(fixed);
    links.follow();
    let running = link::run(&links, trail, rx);
    let refresher =
        maknae_launch_gate::AbortOnDrop::spawn(Arc::clone(&desired).run(Arc::clone(&tasks), view));
    ControlForTest {
        status: Arc::clone(desired.status()),
        desired,
        records,
        links,
        _running: running,
        _refresher: refresher,
    }
}
