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

/// The records the control plane wrote, in order; a record of an action set to fail is
/// refused, and one set to stall never finishes.
#[derive(Default)]
pub struct Kept {
    records: Mutex<Vec<AuditRecord>>,
    failing: Mutex<BTreeMap<String, Refusal>>,
    refusals: Mutex<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Fail,
    Stall,
}

impl Kept {
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// From now on, each record of an action in `actions` meets `refusal`; the rest are kept.
    pub fn refuse(&self, actions: &[&str], refusal: Refusal) {
        *self.failing.lock().unwrap_or_else(|p| p.into_inner()) =
            actions.iter().map(|a| ((*a).to_owned(), refusal)).collect();
    }

    /// The action of each record refused or stalled, in order.
    pub fn refusals(&self) -> Vec<String> {
        self.refusals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl AuditEmit for Kept {
    async fn emit(&self, rec: &AuditRecord) -> Result<(), AuditError> {
        let refusal = self
            .failing
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&rec.action)
            .copied();
        if refusal.is_some() {
            self.refusals
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(rec.action.clone());
        }
        match refusal {
            Some(Refusal::Fail) => Err(AuditError::WritePrimary("sentinel-775-refused".into())),
            Some(Refusal::Stall) => std::future::pending().await,
            None => {
                self.records
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(rec.clone());
                Ok(())
            }
        }
    }
}

pub struct ControlForTest {
    pub desired: Arc<Desired>,
    pub status: Arc<Status>,
    pub records: Arc<Kept>,
    pub(crate) links: Arc<Links>,
    _running: link::Running,
    _refresher: maknae_launch_gate::AbortOnDrop,
}

/// The socket's own peer uid, in a person's helper domain: under SELinux a test process is not.
fn helper_peer() -> crate::component_socket::PeerOf {
    let real = crate::component_socket::peer_of_socket();
    Arc::new(move |stream| {
        let (uid, _) = real(stream)?;
        let domain = crate::component_socket::HELPER_DOMAIN;
        Ok((uid, Ok(Some(format!("system_u:system_r:{domain}:s0")))))
    })
}

impl ControlForTest {
    /// Serves `listener` as the kernel's component socket over these links.
    pub fn serve_components(
        &self,
        listener: tokio::net::UnixListener,
    ) -> maknae_launch_gate::AbortOnDrop {
        maknae_launch_gate::AbortOnDrop::spawn(crate::component_socket::serve_component(
            listener,
            Arc::default(),
            helper_peer(),
            crate::component_socket::Bounds {
                idle: crate::component_socket::IDLE,
                io: Duration::from_secs(5),
            },
            16,
            Arc::clone(&self.links),
        ))
    }

    /// Serves `listener` as the kernel's proxy socket for `agents`, to a proxy at `proxy_uid`.
    pub fn serve_proxy<B: maknae_authz_basic::Baseline + Send + Sync + 'static>(
        &self,
        listener: tokio::net::UnixListener,
        authorizer: Arc<crate::composition::Composition<B>>,
        agents: &crate::run::AgentAdmission,
        proxy_uid: u32,
    ) -> maknae_launch_gate::AbortOnDrop {
        let channel = Arc::new(crate::proxy_socket::ProxyChannel::new(
            authorizer,
            Arc::clone(&agents.proxies),
            agents.web.clone(),
            crate::handler::AUTHZ_DECIDE_TIMEOUT,
            agents.guards(),
        ));
        let trail = Arc::new(crate::proxy_socket::ProxyTrail {
            emit: Arc::clone(&self.records),
            host: "control-for-test".into(),
            socket: "proxy-for-test".into(),
            proxy_uid,
            au3_1: serde_json::json!({}),
            session_ids: Arc::new(SessionIds::new()),
            append_bound: Duration::from_secs(5),
        });
        maknae_launch_gate::AbortOnDrop::spawn(crate::proxy_socket::serve_proxy(
            listener,
            channel,
            trail,
            Duration::from_secs(5),
            16,
        ))
    }

    /// What a reload does once it installs: the links follow the live facts.
    pub fn follow(&self) {
        self.links.follow();
    }

    /// Whether `c` is lost; `None` for one not counted.
    pub fn lost(&self, c: &Component) -> Option<bool> {
        self.status.lost(c)
    }

    /// The components that still owe the cut of `task`; `None` once it is retired.
    pub fn owed(
        &self,
        task: &maknae_proto::TaskId,
    ) -> Option<std::collections::BTreeSet<Component>> {
        self.desired.lock().cuts.get(task).map(|c| c.owed.clone())
    }

    /// Whether a session to `c` is open.
    pub fn linked(&self, c: &Component) -> bool {
        self.desired.is_open(c)
    }

    /// The generation published to `c` and the highest one its member has applied.
    pub fn applied(&self, c: &Component) -> Option<(u64, u64)> {
        let inner = self.desired.lock();
        inner.published.get(c).map(|p| (p.generation, p.applied))
    }
}

/// The kernel's own standing dial to a launch member's order endpoint.
pub fn order_endpoint(dial: Arc<dyn crate::launch_order::MemberDial>) -> Arc<dyn StandingDial> {
    Arc::new(link::OrderEndpoint(dial))
}

/// The kernel's own standing dial to a member's control socket at `path`.
pub fn plane_endpoint(
    end: maknae_vault::MemberEnd,
    path: std::path::PathBuf,
    client: Arc<maknae_vault::PlaneClient>,
    trust: Arc<maknae_vault::ControlTrust>,
) -> Arc<dyn StandingDial> {
    Arc::new(link::PlaneEndpoint {
        end,
        path,
        client,
        trust,
    })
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
        maknae_vault::Crl::none(),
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
        maknae_vault::Crl::none(),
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
