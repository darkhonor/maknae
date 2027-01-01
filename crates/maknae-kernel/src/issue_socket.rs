//! The kernel's issue socket: a component with no leaf asks here, presenting no certificate,
//! with a request its registered identity key proves on this one connection.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use maknae_audit_append::AuditEmit;
use maknae_proto::issue::{IssueReply, IssueUp};
use maknae_proto::launch_wire::Framed;
use maknae_vault::framed::{read_framed, write_framed};
use maknae_vault::{
    Audience, AuthenticatedStream, Plane, PlaneListener, PlaneSubject, RawAcceptError, BINDING_LEN,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::enrollment::EnrollmentView;
use crate::issuer::{IssueTrail, Request, Unreturned, Withheld, LEAVES_PER_NAME};
use crate::run::{WhereCtx, ATCAP_AUDIT_QUEUE_DEPTH};

const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
/// A public key's lowercase hex.
const REGISTRY_FILE_BYTES: u64 = 5_184;

/// The uid and SELinux domain the operating system must report for a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Expected {
    pub uid: u32,
    pub domain: &'static str,
}

/// What the operating system says of the peer: its uid and, where SELinux reports one, its
/// security context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OsPeer {
    pub uid: u32,
    pub context: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Request,
    UnknownName,
    NotEnrolled,
    NotRegistered,
    Peer,
    Proof,
    LeafLimit,
    Issuer,
    Stale,
}

impl Refusal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Refusal::Request => "request",
            Refusal::UnknownName => "unknown-name",
            Refusal::NotEnrolled => "not-enrolled",
            Refusal::NotRegistered => "not-registered",
            Refusal::Peer => "peer",
            Refusal::Proof => "proof",
            Refusal::LeafLimit => "leaf-limit",
            Refusal::Issuer => "issuer",
            Refusal::Stale => "stale",
        }
    }
}

/// The uids of the components named by account: the runners' (root's), the Egress Daemon's
/// and the proxy's, `None` for an account the host does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Accounts {
    pub runners: u32,
    pub egress: Option<u32>,
    pub proxy: Option<u32>,
}

/// Where `subject` must run; the kernel is never a name here.
pub(crate) fn expected(
    subject: &PlaneSubject,
    view: &dyn EnrollmentView,
    accounts: &Accounts,
) -> Result<Expected, Refusal> {
    let (uid, domain) = match subject {
        PlaneSubject::Fixed(Plane::Kernel) => return Err(Refusal::UnknownName),
        PlaneSubject::Fixed(Plane::Runner(Audience::People)) => {
            (Some(accounts.runners), "maknae_tool_run_people_t")
        }
        PlaneSubject::Fixed(Plane::Runner(Audience::Agents)) => {
            (Some(accounts.runners), "maknae_tool_run_agents_t")
        }
        PlaneSubject::Fixed(Plane::Egress) => (accounts.egress, "maknae_egress_t"),
        PlaneSubject::Fixed(Plane::Proxy) => (accounts.proxy, "maknae_proxy_t"),
        PlaneSubject::Agent(id) => (
            Some(view.agent_uid(id).ok_or(Refusal::NotEnrolled)?),
            "maknae_agentd_t",
        ),
        PlaneSubject::Helper(id) => (
            Some(view.agent_uid(id).ok_or(Refusal::NotEnrolled)?),
            "maknae_launch_t",
        ),
    };
    uid.map(|uid| Expected { uid, domain }).ok_or(Refusal::Peer)
}

/// Whether the operating system names the expected component: its uid and, where a context is
/// reported, its domain.
pub(crate) fn os_names(expected: &Expected, peer: &OsPeer) -> bool {
    peer.uid == expected.uid
        && peer
            .context
            .as_deref()
            .is_none_or(|context| context.split(':').nth(2) == Some(expected.domain))
}

/// What is registered for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Registered {
    Key(Vec<u8>),
    Absent,
    /// The registry, or its entry, could not be read or trusted.
    Unreadable,
}

/// Where a component's registered identity key is found.
pub(crate) trait Registry: Send + Sync {
    fn registered(&self, name: &str) -> Registered;

    fn public_key(&self, name: &str) -> Option<Vec<u8>> {
        match self.registered(name) {
            Registered::Key(key) => Some(key),
            Registered::Absent | Registered::Unreadable => None,
        }
    }
}

/// `<dir>/<name>.pub`, read at each request through `dir`: the directory and the file owned by
/// `owner` and writable by no one else, the file holding exactly the key's lowercase hex.
pub(crate) struct FileRegistry {
    dir: PathBuf,
    owner: u32,
}

impl FileRegistry {
    pub(crate) fn host(config_dir: &Path) -> Self {
        Self {
            dir: config_dir.join("identity"),
            owner: 0,
        }
    }
}

impl Registry for FileRegistry {
    fn registered(&self, name: &str) -> Registered {
        let target = maknae_io::TargetRequired {
            owner: Some(self.owner),
            mode_mask: Some(0o022),
            nlink_exactly_one: false,
            regular_file: true,
            max_bytes: Some(REGISTRY_FILE_BYTES),
        };
        let Ok(dir) = maknae_io::open_anchor(
            &self.dir,
            maknae_io::AnchorRequired {
                owner: Some(self.owner),
                mode_mask: Some(0o022),
            },
            maknae_io::StrategyPref::Auto,
        ) else {
            return Registered::Unreadable;
        };
        let read = match dir.read(Path::new(&format!("{name}.pub")), None, target) {
            Ok(read) => read,
            Err(maknae_io::IoError::Io {
                kind: maknae_io::IoKind::NotFound,
                ..
            }) => return Registered::Absent,
            Err(_) => return Registered::Unreadable,
        };
        std::str::from_utf8(&read.value)
            .ok()
            .and_then(|hex| maknae_vault::identity_public_from_hex(hex).ok())
            .map_or(Registered::Unreadable, Registered::Key)
    }
}

/// A registry that cannot be read.
#[cfg(test)]
pub(crate) struct NoKeys;

#[cfg(test)]
impl Registry for NoKeys {
    fn registered(&self, _: &str) -> Registered {
        Registered::Unreadable
    }
}

/// Who a proved request is for, the SHA-384 of the registered key that proved it, the key the
/// leaf is for, and the request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Proved {
    pub subject: PlaneSubject,
    pub identity: [u8; 48],
    pub public: Vec<u8>,
    pub csr: Vec<u8>,
}

/// What a request proves, when the request is within its bounds, names a
/// component other than the kernel, an agent named is enrolled, the registered key proves it on
/// this connection, the operating system names the same component, and the request's own
/// signature verifies.
pub(crate) fn decide(
    up: &IssueUp,
    binding: &[u8; BINDING_LEN],
    peer: &OsPeer,
    registry: &dyn Registry,
    view: &dyn EnrollmentView,
    accounts: &Accounts,
) -> Result<Proved, Refusal> {
    if up.over_bound().is_some() {
        return Err(Refusal::Request);
    }
    let IssueUp::Request { name, csr, proof } = up;
    let subject = PlaneSubject::from_identity_name(name).ok_or(Refusal::UnknownName)?;
    let expected = expected(&subject, view, accounts)?;
    let key = registry
        .public_key(&subject.identity_name())
        .ok_or(Refusal::NotRegistered)?;
    if !maknae_vault::verify_proof(&key, binding, name, &csr.0, &proof.0) {
        return Err(Refusal::Proof);
    }
    if !os_names(&expected, peer) {
        return Err(Refusal::Peer);
    }
    let public = maknae_crypto::ca::csr_public_key(&csr.0).map_err(|_| Refusal::Request)?;
    Ok(Proved {
        subject,
        identity: maknae_crypto::sha384(&key),
        public,
        csr: csr.0.to_vec(),
    })
}

/// Whether `subject` may be issued another leaf while it holds `held` unexpired ones.
pub(crate) fn within_bound(subject: &PlaneSubject, held: usize) -> bool {
    match subject {
        PlaneSubject::Agent(_) | PlaneSubject::Helper(_) => held < LEAVES_PER_NAME,
        PlaneSubject::Fixed(_) => true,
    }
}

/// Whether a connection from `uid` may reach the handshake: root, the Egress Daemon's or the
/// proxy's account, or an enrolled agent's.
pub(crate) fn component_uid(uid: u32, view: &dyn EnrollmentView, accounts: &Accounts) -> bool {
    uid == accounts.runners
        || accounts.egress == Some(uid)
        || accounts.proxy == Some(uid)
        || view.is_enrolled(uid)
}

/// The issue connections one uid may hold open at once: two components may share an account,
/// as both rootful runners do, and an agent and its launch helper.
pub(crate) const CONNECTIONS_PER_UID: usize = 2;

/// The issue connections open, by peer uid.
#[derive(Default)]
pub(crate) struct InFlight(Mutex<BTreeMap<u32, usize>>);

/// One of a uid's places in [`InFlight`], left when dropped.
pub(crate) struct Slot {
    of: Arc<InFlight>,
    uid: u32,
}

impl InFlight {
    pub(crate) fn enter(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        let mut uids = self.uids();
        let open = uids.entry(uid).or_default();
        (*open < CONNECTIONS_PER_UID).then(|| {
            *open += 1;
            Slot {
                of: Arc::clone(self),
                uid,
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn holds(&self, uid: u32) -> bool {
        self.uids().contains_key(&uid)
    }

    // Each change is one count's step or one remove, so a panic leaves the map whole.
    fn uids(&self) -> std::sync::MutexGuard<'_, BTreeMap<u32, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut uids = self.of.uids();
        if let Some(open) = uids.get_mut(&self.uid) {
            *open -= 1;
            if *open == 0 {
                uids.remove(&self.uid);
            }
        }
    }
}

/// What the operating system says of a connected peer.
pub(crate) type OsPeerOf = fn(&AuthenticatedStream) -> OsPeer;

pub(crate) fn os_peer_of(stream: &AuthenticatedStream) -> OsPeer {
    OsPeer {
        uid: stream.peer_creds().uid,
        context: stream.peer_context().map(str::to_owned),
    }
}

/// Everything the issue socket decides and records with.
pub(crate) struct Issuing<E> {
    pub(crate) revocation: Arc<crate::run::Revocation>,
    pub(crate) trail: Arc<IssueTrail<E>>,
    pub(crate) view: Arc<dyn EnrollmentView>,
    pub(crate) accounts: Accounts,
    pub(crate) in_flight: Arc<InFlight>,
    pub(crate) os_peer: OsPeerOf,
    pub(crate) handshake: Duration,
    pub(crate) io: Duration,
    /// How long a component waits for its answer once its connection is accepted.
    pub(crate) answer_within: Duration,
}

fn context_line(peer: &OsPeer) -> String {
    match &peer.context {
        Some(context) => format!("peer context {context}"),
        None => "no peer context".to_string(),
    }
}

/// Serves `listener` until the task is aborted. A connection is closed before its handshake
/// when its peer is at no component's uid or its uid has one open already; each such close is
/// a `connection` record on a bounded queue, so a flood costs the loop no audit write.
pub(crate) async fn serve_issue<E: AuditEmit + Send + Sync + 'static>(
    listener: PlaneListener,
    issuing: Arc<Issuing<E>>,
    stop: Arc<tokio::sync::Notify>,
) {
    let trail = &issuing.trail;
    let wctx = WhereCtx {
        host: trail.host.clone(),
        socket: trail.socket.clone(),
        au3_1: trail.au3_1.clone(),
    };
    let (tx, rx) = mpsc::channel(ATCAP_AUDIT_QUEUE_DEPTH);
    let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut drain = tokio::spawn(crate::run::drain_refusal_audit(
        rx,
        Arc::clone(&trail.emit),
        Arc::clone(&dropped),
        Arc::clone(&trail.session_ids),
        wctx.clone(),
    ));
    let refuse = |uid: u32, gid: Option<u32>, pid: Option<u32>, reason: &str| {
        let rec = crate::run::make_record(
            "connection",
            &wctx.host,
            &wctx.socket,
            uid,
            gid,
            pid,
            None,
            trail.session_ids.next_session(),
            1,
            "connect",
            None,
            "deny",
            reason,
            "unauthorized",
            &wctx.au3_1,
        );
        crate::run::offload_refusal(&tx, rec, &dropped);
    };
    let listener = Arc::new(listener);
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.notified() => break,
            accepted = listener.accept_raw() => accepted,
        };
        let answer_by = tokio::time::Instant::now() + issuing.answer_within;
        let (raw, creds) = match accepted {
            Ok(accepted) => accepted,
            Err(RawAcceptError::Accept(e)) => {
                eprintln!("maknaed: issue socket: accept failed (continuing): {e}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
            Err(RawAcceptError::PeerCreds(detail)) => {
                let why = format!("peer credentials not captured: {detail}");
                refuse(maknae_audit_append::NO_PEER_UID, None, None, &why);
                continue;
            }
            Err(RawAcceptError::PeerContext(detail)) => {
                let why = format!("peer security context not captured: {detail}");
                refuse(maknae_audit_append::NO_PEER_UID, None, None, &why);
                continue;
            }
        };
        let uid = creds.uid;
        if !component_uid(uid, &*issuing.view, &issuing.accounts) {
            drop(raw);
            refuse(
                uid,
                creds.gid,
                creds.pid,
                &format!("uid {uid} is no component's"),
            );
            continue;
        }
        let Some(slot) = issuing.in_flight.enter(uid) else {
            drop(raw);
            refuse(
                uid,
                creds.gid,
                creds.pid,
                &format!("uid {uid} already has {CONNECTIONS_PER_UID} issue connections open"),
            );
            continue;
        };
        let (listener, issuing) = (Arc::clone(&listener), Arc::clone(&issuing));
        tokio::spawn(async move {
            let _slot = slot;
            match listener
                .finish_handshake(raw, creds, issuing.handshake)
                .await
            {
                Ok(stream) => serve_connection(stream, &issuing, answer_by).await,
                Err(rejection) => {
                    let rec = crate::run::make_record(
                        "connection",
                        &issuing.trail.host,
                        &issuing.trail.socket,
                        uid,
                        creds.gid,
                        creds.pid,
                        None,
                        issuing.trail.session_ids.next_session(),
                        1,
                        "connect",
                        None,
                        "deny",
                        crate::run::reject_reason_str(&rejection.reason),
                        "unauthorized",
                        &issuing.trail.au3_1,
                    );
                    if let Err(e) = issuing.trail.record(&rec).await {
                        eprintln!("maknaed: issue socket: AUDIT WRITE FAILED on a handshake refusal for peer_uid={uid}: {e}");
                    }
                }
            }
        });
    }
    crate::run::finish_refusal_drain(tx, &mut drain, &dropped).await;
}

/// One request and one answer, each within the transport's read bound; every outcome is one
/// `cert.issue` record, and a leaf whose record is not appended is not sent.
async fn serve_connection<E: AuditEmit + Send + Sync>(
    mut stream: AuthenticatedStream,
    issuing: &Issuing<E>,
    answer_by: tokio::time::Instant,
) {
    let peer = (issuing.os_peer)(&stream);
    let read = tokio::time::timeout(issuing.io, read_framed::<IssueUp, _>(&mut stream)).await;
    let binding = stream.channel_binding();
    let (up, binding) = match (read, binding) {
        (Ok(Ok(up)), Ok(binding)) => (up, binding),
        (read, _) => {
            refuse(issuing, &peer, None, Refusal::Request).await;
            if matches!(read, Ok(Err(ref e)) if e.kind() != std::io::ErrorKind::UnexpectedEof) {
                answer(&mut stream, &IssueReply::Refused, issuing.io).await;
            }
            return;
        }
    };
    let IssueUp::Request { name, .. } = &up;
    let claimed = up.over_bound().is_none().then_some(name.as_str());
    let reply = match decide(
        &up,
        &binding,
        &peer,
        &*issuing.revocation.registry,
        &*issuing.view,
        &issuing.accounts,
    ) {
        Err(refusal) => {
            refuse(issuing, &peer, claimed, refusal).await;
            IssueReply::Refused
        }
        Ok(proved) => match issue(issuing, &peer, &proved, answer_by).await {
            Ok(leaf) => IssueReply::Issued {
                leaf: maknae_proto::Bytes::new(leaf.into()),
            },
            Err(Some(refusal)) => {
                refuse(issuing, &peer, claimed, refusal).await;
                IssueReply::Refused
            }
            Err(None) => IssueReply::Refused,
        },
    };
    answer(&mut stream, &reply, issuing.io).await;
}

/// The leaf `proved` asks for: signed, its agent still enrolled and its identity key still
/// registered once signed, stored in the graph when it is an agent's or a helper's, and
/// recorded. Every leaf of that agent and its helper asked for by a key no longer registered is
/// revoked first. `Err(None)` only when the leaf's own record could not be
/// appended.
async fn issue<E: AuditEmit + Send + Sync>(
    issuing: &Issuing<E>,
    peer: &OsPeer,
    proved: &Proved,
    answer_by: tokio::time::Instant,
) -> Result<Vec<u8>, Option<Refusal>> {
    let Proved {
        subject,
        identity,
        public,
        csr,
    } = proved;
    let (trail, revocation) = (&issuing.trail, &issuing.revocation);
    let now = crate::run::unix_now();
    let name = subject.identity_name();
    let stored = match subject {
        PlaneSubject::Agent(id) | PlaneSubject::Helper(id) => {
            if revocation.revoke_replaced(id) {
                trail.record_revocations(revocation).await;
            }
            Some(*identity)
        }
        PlaneSubject::Fixed(_) => None,
    };
    let unsigned = |why: &dyn std::fmt::Display| {
        eprintln!(
            "maknaed: issue socket: {name}'s leaf for uid {} could not be signed: {why}",
            peer.uid
        );
        Some(Refusal::Issuer)
    };
    let leaf = trail
        .issue_unless(
            &revocation.issuer,
            subject,
            (
                stored,
                &Request {
                    csr_der: csr,
                    public_key: public,
                    answer_by: Some(answer_by),
                },
            ),
            peer.uid,
            now,
            async || {
                let registered = revocation.registry.public_key(&name);
                let enrolled = expected(subject, &*issuing.view, &issuing.accounts)
                    .is_ok_and(|expected| os_names(&expected, peer))
                    && registered.is_some_and(|key| maknae_crypto::sha384(&key) == *identity);
                if enrolled && stored.is_some() {
                    let saved = revocation.save_leaves(trail.append_bound).await;
                    saved.map_err(Withheld::Unsaved)?;
                }
                Ok(enrolled)
            },
        )
        .await;
    let why = match leaf {
        Ok(leaf) => return Ok(leaf),
        Err(Unreturned::Withheld(why)) => why,
        Err(Unreturned::Dropped(why, leaf)) => {
            revocation.revoke_unissued(&name, &leaf, &unissued(&why));
            if let Err(e) = revocation.save_leaves(trail.append_bound).await {
                eprintln!(
                    "maknaed: issue socket: {name}'s unissued leaf {} is revoked and listed but not saved: {e}",
                    crate::run::lower_hex(&leaf.serial)
                );
            }
            trail.record_revocations(revocation).await;
            why
        }
    };
    match why {
        Withheld::Unkept => Err(Some(Refusal::NotEnrolled)),
        Withheld::Stale => Err(Some(Refusal::Stale)),
        Withheld::LeafLimit => Err(Some(Refusal::LeafLimit)),
        Withheld::Signing(e) => Err(unsigned(&e)),
        Withheld::Outside(why) => Err(unsigned(&why)),
        Withheld::Unsaved(why) => {
            eprintln!(
                "maknaed: issue socket: {name}'s leaf was not issued to uid {}: the kernel graph did not store it: {why}",
                peer.uid
            );
            Err(Some(Refusal::Issuer))
        }
        Withheld::Record(e) => {
            eprintln!(
                "maknaed: issue socket: {name}'s leaf was not issued to uid {}: {e}",
                peer.uid
            );
            Err(None)
        }
    }
}

/// Why a leaf signed for its component was not issued, as its revocation records it.
fn unissued(why: &Withheld) -> String {
    match why {
        Withheld::Unkept => "it was signed and its component was no longer the one asking".into(),
        Withheld::Unsaved(e) => format!("it was signed and the kernel graph did not store it: {e}"),
        Withheld::Record(e) => format!("it was signed and its record was not appended: {e}"),
        Withheld::Stale | Withheld::LeafLimit | Withheld::Signing(_) | Withheld::Outside(_) => {
            "it was signed and not issued".into()
        }
    }
}

async fn refuse<E: AuditEmit + Send + Sync>(
    issuing: &Issuing<E>,
    peer: &OsPeer,
    claimed: Option<&str>,
    refusal: Refusal,
) {
    let why = format!("{}; {}", refusal.as_str(), context_line(peer));
    let rec = issuing.trail.refused(peer.uid, claimed, &why);
    if let Err(e) = issuing.trail.record(&rec).await {
        eprintln!(
            "maknaed: issue socket: AUDIT WRITE FAILED on a refusal for peer_uid={}: {e}",
            peer.uid
        );
    }
}

async fn answer(stream: &mut AuthenticatedStream, reply: &IssueReply, io: Duration) {
    let _ = tokio::time::timeout(io, async {
        write_framed(stream, reply).await?;
        stream.shutdown().await
    })
    .await;
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::desired::{Desired, MemControl};
    use crate::enrollment::FixedEnrollment;
    use crate::issuer::outside_ca::{Answer, Gate, TestCa};
    use crate::issuer::{IssueTrail, KernelIssuer, KernelLeaves, ISSUE_ACTION};
    use maknae_audit_append::{AuditError, AuditRecord, SessionIds};
    use maknae_config::AgentId;
    use maknae_crypto::rustls;
    use maknae_crypto::rustls::client::danger::ServerCertVerifier;
    use maknae_crypto::rustls::pki_types::pem::PemObject;
    use maknae_crypto::rustls::pki_types::{
        CertificateDer, CertificateSigningRequestDer, ServerName, UnixTime,
    };
    use maknae_crypto::rustls::server::danger::ClientCertVerifier;
    use maknae_proto::issue::{IssueReply, IssueUp, ISSUE_CSR_MAX, ISSUE_NAME_MAX};
    use maknae_vault::framed::{read_framed, write_framed};
    use maknae_vault::test_pki::{public_key, serial, uri_sans, validity};
    use maknae_vault::{
        Audience, ControlTrust, IdentityKey, Plane, PlaneClient, PlaneConnector, PlaneSubject,
        SanRule, SocketIssuer, BINDING_LEN,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;

    const TD: &str = "dev-01";
    const HOBI_UID: u32 = 2001;
    const EGRESS_UID: u32 = 4300;
    const PROXY_UID: u32 = 4301;
    const NO_UID: u32 = u32::MAX;
    const BINDING: [u8; BINDING_LEN] = [7; BINDING_LEN];

    fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    fn egress() -> PlaneSubject {
        PlaneSubject::Fixed(Plane::Egress)
    }

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn context(domain: &str) -> Option<String> {
        Some(format!("system_u:system_r:{domain}:s0"))
    }

    fn peer(uid: u32, context: Option<String>) -> OsPeer {
        OsPeer { uid, context }
    }

    fn host() -> Accounts {
        Accounts {
            runners: 0,
            egress: Some(EGRESS_UID),
            proxy: Some(PROXY_UID),
        }
    }

    fn enrolled() -> FixedEnrollment {
        FixedEnrollment([(hobi(), HOBI_UID)].into())
    }

    fn nobody_enrolled() -> FixedEnrollment {
        FixedEnrollment(BTreeMap::new())
    }

    #[derive(Default)]
    struct Keys(Mutex<BTreeMap<String, Vec<u8>>>, Mutex<Option<usize>>);

    impl Keys {
        /// After `reads` more reads every name answers another key.
        fn replaced_after(&self, reads: usize) {
            *self.1.lock().unwrap() = Some(reads);
        }

        fn register(&self, subject: &PlaneSubject) -> IdentityKey {
            let key = IdentityKey::generate().unwrap();
            let public = maknae_vault::identity_public_from_hex(&key.public_hex()).unwrap();
            self.0
                .lock()
                .unwrap()
                .insert(subject.identity_name().into_owned(), public);
            key
        }
    }

    impl Registry for Keys {
        fn registered(&self, name: &str) -> Registered {
            let mut left = self.1.lock().unwrap();
            if *left == Some(0) {
                return Registered::Key(b"another key".to_vec());
            }
            *left = left.map(|n| n - 1);
            let key = self.0.lock().unwrap().get(name).cloned();
            key.map_or(Registered::Absent, Registered::Key)
        }
    }

    fn csr_for(subject: &PlaneSubject, domain: &str) -> Vec<u8> {
        maknae_crypto::init().unwrap();
        let (_, pem) = maknae_vault::generate_plane_csr(
            subject,
            domain,
            maknae_crypto::plane_key::PlaneKey::MlDsa87,
        )
        .unwrap();
        CertificateSigningRequestDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec()
    }

    fn request(name: &str, csr: &[u8], key: &IdentityKey, binding: &[u8; BINDING_LEN]) -> IssueUp {
        IssueUp::Request {
            name: name.into(),
            csr: maknae_proto::Bytes::new(csr.to_vec().into()),
            proof: maknae_proto::Bytes::new(key.prove(binding, name, csr).unwrap().into()),
        }
    }

    /// `subject`'s own request, proved by `key` on [`BINDING`].
    fn asks(subject: &PlaneSubject, key: &IdentityKey) -> IssueUp {
        request(
            &subject.identity_name(),
            &csr_for(subject, TD),
            key,
            &BINDING,
        )
    }

    fn decided(up: &IssueUp, peer: &OsPeer, keys: &Keys) -> Result<PlaneSubject, Refusal> {
        decide(up, &BINDING, peer, keys, &enrolled(), &host()).map(|p| p.subject)
    }

    #[test]
    fn a_proof_from_an_unregistered_key_is_refused() {
        let keys = Keys::default();
        let registered = keys.register(&egress());
        let at = peer(EGRESS_UID, None);
        let up = asks(&egress(), &registered);
        let IssueUp::Request { csr, .. } = &up;
        assert_eq!(
            decide(&up, &BINDING, &at, &keys, &enrolled(), &host()),
            Ok(Proved {
                subject: egress(),
                identity: maknae_crypto::sha384(&keys.public_key("maknae-egress").unwrap()),
                public: maknae_crypto::ca::csr_public_key(&csr.0).unwrap(),
                csr: csr.0.to_vec(),
            })
        );
        let stranger = IdentityKey::generate().unwrap();
        assert_eq!(
            decided(&asks(&egress(), &stranger), &at, &keys),
            Err(Refusal::Proof)
        );
        let elsewhere = request(
            "maknae-egress",
            &csr_for(&egress(), TD),
            &registered,
            &[8; BINDING_LEN],
        );
        assert_eq!(
            decided(&elsewhere, &at, &keys),
            Err(Refusal::Proof),
            "a proof bound to another connection"
        );
        let proxy = PlaneSubject::Fixed(Plane::Proxy);
        assert_eq!(
            decided(&asks(&proxy, &stranger), &peer(PROXY_UID, None), &keys),
            Err(Refusal::NotRegistered)
        );
    }

    #[test]
    fn a_registered_key_presented_from_another_uid_is_refused() {
        let keys = Keys::default();
        let up = asks(&egress(), &keys.register(&egress()));
        for uid in [PROXY_UID, HOBI_UID, 0, EGRESS_UID + 1] {
            assert_eq!(
                decided(&up, &peer(uid, None), &keys),
                Err(Refusal::Peer),
                "{uid}"
            );
        }
        assert_eq!(decided(&up, &peer(EGRESS_UID, None), &keys), Ok(egress()));
        let no_account = Accounts {
            egress: None,
            ..host()
        };
        assert_eq!(
            decide(
                &up,
                &BINDING,
                &peer(EGRESS_UID, None),
                &keys,
                &enrolled(),
                &no_account
            )
            .map(|p| p.subject),
            Err(Refusal::Peer)
        );
    }

    #[test]
    fn a_registered_key_presented_from_another_selinux_domain_is_refused_and_no_context_is_judged_by_uid(
    ) {
        let keys = Keys::default();
        let up = asks(&egress(), &keys.register(&egress()));
        for (ctx, want) in [
            (context("maknae_egress_t"), Ok(egress())),
            (None, Ok(egress())),
            (context("maknae_proxy_t"), Err(Refusal::Peer)),
            (context("unconfined_t"), Err(Refusal::Peer)),
            (Some("maknae_egress_t".to_string()), Err(Refusal::Peer)),
            (Some(String::new()), Err(Refusal::Peer)),
        ] {
            assert_eq!(
                decided(&up, &peer(EGRESS_UID, ctx.clone()), &keys),
                want,
                "{ctx:?}"
            );
        }
        assert_eq!(
            decided(&up, &peer(PROXY_UID, context("maknae_egress_t")), &keys),
            Err(Refusal::Peer)
        );
    }

    #[test]
    fn each_component_is_expected_at_its_own_uid_in_its_own_domain() {
        let jin = AgentId::parse("jin").unwrap();
        let at = |uid, domain| Ok(Expected { uid, domain });
        for (subject, want) in [
            (
                PlaneSubject::Fixed(Plane::Runner(Audience::People)),
                at(0, "maknae_tool_run_people_t"),
            ),
            (
                PlaneSubject::Fixed(Plane::Runner(Audience::Agents)),
                at(0, "maknae_tool_run_agents_t"),
            ),
            (egress(), at(EGRESS_UID, "maknae_egress_t")),
            (
                PlaneSubject::Fixed(Plane::Proxy),
                at(PROXY_UID, "maknae_proxy_t"),
            ),
            (PlaneSubject::Agent(hobi()), at(HOBI_UID, "maknae_agentd_t")),
            (
                PlaneSubject::Helper(hobi()),
                at(HOBI_UID, "maknae_launch_t"),
            ),
            (PlaneSubject::Agent(jin.clone()), Err(Refusal::NotEnrolled)),
            (PlaneSubject::Helper(jin), Err(Refusal::NotEnrolled)),
            (
                PlaneSubject::Fixed(Plane::Kernel),
                Err(Refusal::UnknownName),
            ),
        ] {
            assert_eq!(
                expected(&subject, &enrolled(), &host()),
                want,
                "{subject:?}"
            );
        }
        let elsewhere = Accounts {
            runners: 7,
            egress: None,
            proxy: None,
        };
        assert_eq!(
            expected(
                &PlaneSubject::Fixed(Plane::Runner(Audience::People)),
                &enrolled(),
                &elsewhere
            ),
            at(7, "maknae_tool_run_people_t")
        );
        for subject in [egress(), PlaneSubject::Fixed(Plane::Proxy)] {
            assert_eq!(
                expected(&subject, &enrolled(), &elsewhere),
                Err(Refusal::Peer),
                "{subject:?}"
            );
        }
    }

    #[test]
    fn an_unenrolled_agents_request_is_refused_though_its_key_is_still_registered() {
        let keys = Keys::default();
        let jin_id = AgentId::parse("jin").unwrap();
        let jin = PlaneSubject::Agent(jin_id.clone());
        let up = asks(&jin, &keys.register(&jin));
        assert_eq!(
            decided(&up, &peer(2002, context("maknae_agentd_t")), &keys),
            Err(Refusal::NotEnrolled)
        );
        let with_jin = FixedEnrollment([(hobi(), HOBI_UID), (jin_id, 2002)].into());
        assert_eq!(
            decide(&up, &BINDING, &peer(2002, None), &keys, &with_jin, &host()).map(|p| p.subject),
            Ok(jin)
        );
    }

    #[test]
    fn a_request_naming_the_kernel_is_refused() {
        let keys = Keys::default();
        let kernel = PlaneSubject::Fixed(Plane::Kernel);
        let key = keys.register(&kernel);
        for uid in [0, me()] {
            for ctx in [None, context("maknaed_t")] {
                assert_eq!(
                    decided(&asks(&kernel, &key), &peer(uid, ctx), &keys),
                    Err(Refusal::UnknownName)
                );
            }
        }
        for name in [
            "",
            "maknae-agent-",
            "maknae-kernels",
            "maknae-egress ",
            "kernel",
        ] {
            let up = request(name, &csr_for(&egress(), TD), &key, &BINDING);
            assert_eq!(
                decided(&up, &peer(EGRESS_UID, None), &keys),
                Err(Refusal::UnknownName),
                "{name:?}"
            );
        }
    }

    #[test]
    fn a_request_whose_csr_does_not_verify_is_refused() {
        let keys = Keys::default();
        let key = keys.register(&egress());
        let at = peer(EGRESS_UID, None);
        let mut csr = csr_for(&egress(), TD);
        let last = csr.len() - 1;
        csr[last] ^= 1;
        assert_eq!(
            decided(&request("maknae-egress", &csr, &key, &BINDING), &at, &keys),
            Err(Refusal::Request)
        );
        assert_eq!(
            decided(
                &request("maknae-egress", b"not a request", &key, &BINDING),
                &at,
                &keys
            ),
            Err(Refusal::Request)
        );
        assert_eq!(
            decided(
                &request("maknae-egress", &vec![0; ISSUE_CSR_MAX + 1], &key, &BINDING),
                &at,
                &keys
            ),
            Err(Refusal::Request)
        );
        let IssueUp::Request { name, csr, .. } = asks(&egress(), &key);
        let short = IssueUp::Request {
            name,
            csr,
            proof: maknae_proto::Bytes::new(vec![0; 10].into()),
        };
        assert_eq!(
            decided(&short, &at, &keys),
            Err(Refusal::Request),
            "a request over its bounds is refused before its proof is read"
        );
    }

    #[test]
    fn the_agents_helper_and_the_agent_are_told_apart_by_domain_and_not_without_one() {
        let keys = Keys::default();
        let agent = PlaneSubject::Agent(hobi());
        let helper = PlaneSubject::Helper(hobi());
        let agent_up = asks(&agent, &keys.register(&agent));
        let helper_up = asks(&helper, &keys.register(&helper));
        let (agentd, launch) = (context("maknae_agentd_t"), context("maknae_launch_t"));
        assert_eq!(
            decided(&agent_up, &peer(HOBI_UID, agentd.clone()), &keys),
            Ok(agent.clone())
        );
        assert_eq!(
            decided(&helper_up, &peer(HOBI_UID, launch.clone()), &keys),
            Ok(helper.clone())
        );
        assert_eq!(
            decided(&agent_up, &peer(HOBI_UID, launch), &keys),
            Err(Refusal::Peer)
        );
        assert_eq!(
            decided(&helper_up, &peer(HOBI_UID, agentd), &keys),
            Err(Refusal::Peer)
        );
        assert_eq!(
            decided(
                &helper_up,
                &peer(HOBI_UID, context("maknae_launch_user_t")),
                &keys
            ),
            Err(Refusal::Peer),
            "a person's helper is not an agent's"
        );
        assert_eq!(
            decided(&agent_up, &peer(HOBI_UID, None), &keys),
            Ok(agent),
            "with no context the uid alone cannot tell them apart"
        );
        assert_eq!(
            decided(&helper_up, &peer(HOBI_UID, None), &keys),
            Ok(helper)
        );
    }

    #[test]
    fn each_refusal_has_its_own_name() {
        let names: Vec<&str> = [
            Refusal::Request,
            Refusal::UnknownName,
            Refusal::NotEnrolled,
            Refusal::NotRegistered,
            Refusal::Peer,
            Refusal::Proof,
            Refusal::LeafLimit,
            Refusal::Issuer,
            Refusal::Stale,
        ]
        .into_iter()
        .map(Refusal::as_str)
        .collect();
        assert_eq!(
            names,
            [
                "request",
                "unknown-name",
                "not-enrolled",
                "not-registered",
                "peer",
                "proof",
                "leaf-limit",
                "issuer",
                "stale"
            ]
        );
    }

    #[test]
    fn a_uid_is_admitted_before_the_handshake_only_as_a_components() {
        let view = enrolled();
        for (uid, admitted) in [
            (0, true),
            (EGRESS_UID, true),
            (PROXY_UID, true),
            (HOBI_UID, true),
            (2002, false),
            (1000, false),
            (NO_UID, false),
        ] {
            assert_eq!(component_uid(uid, &view, &host()), admitted, "{uid}");
        }
        let unresolved = Accounts {
            runners: 0,
            egress: None,
            proxy: None,
        };
        assert!(!component_uid(EGRESS_UID, &view, &unresolved));
        assert!(!component_uid(PROXY_UID, &view, &unresolved));
    }

    #[test]
    fn a_uid_holds_two_slots_and_a_slot_frees_when_it_is_left() {
        assert_eq!(CONNECTIONS_PER_UID, 2);
        let in_flight = Arc::new(InFlight::default());
        let first = in_flight.enter(7).expect("a free uid enters");
        let second = in_flight
            .enter(7)
            .expect("a uid's second connection enters");
        assert!(in_flight.enter(7).is_none(), "a third is refused");
        let other = in_flight.enter(8).expect("another uid is apart");
        drop(first);
        assert!(in_flight.holds(7), "one is still open");
        let again = in_flight.enter(7).expect("the freed slot is taken again");
        assert!(in_flight.enter(7).is_none());
        drop((second, again));
        assert!(!in_flight.holds(7));
        assert!(in_flight.holds(8));
        drop(other);
        assert!(!in_flight.holds(8));
    }

    #[test]
    fn an_agent_or_its_helper_is_bounded_by_the_leaves_it_holds_and_a_member_is_not() {
        assert_eq!(LEAVES_PER_NAME, 256);
        for subject in [PlaneSubject::Agent(hobi()), PlaneSubject::Helper(hobi())] {
            assert!(within_bound(&subject, LEAVES_PER_NAME - 1), "{subject:?}");
            assert!(!within_bound(&subject, LEAVES_PER_NAME), "{subject:?}");
        }
        for plane in [
            Plane::Runner(Audience::People),
            Plane::Runner(Audience::Agents),
            Plane::Egress,
            Plane::Proxy,
            Plane::Kernel,
        ] {
            assert!(within_bound(&PlaneSubject::Fixed(plane), usize::MAX));
        }
    }

    #[test]
    fn the_registry_is_one_root_owned_file_per_name_holding_its_key_in_hex() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ours = FileRegistry {
            dir: dir.path().to_path_buf(),
            owner: me(),
        };
        let key = IdentityKey::generate().unwrap();
        let file = dir.path().join("maknae-egress.pub");
        let put = |body: &str, mode: u32| {
            std::fs::write(&file, body).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        put(&key.public_hex(), 0o644);
        assert_eq!(
            ours.public_key("maknae-egress"),
            Some(maknae_vault::identity_public_from_hex(&key.public_hex()).unwrap())
        );
        assert_eq!(ours.registered("maknae-proxy"), Registered::Absent);
        let someone_elses = FileRegistry {
            dir: dir.path().to_path_buf(),
            owner: me().wrapping_add(1),
        };
        assert_eq!(
            someone_elses.registered("maknae-egress"),
            Registered::Unreadable
        );
        put(&key.public_hex(), 0o664);
        assert_eq!(ours.public_key("maknae-egress"), None, "group-writable");
        put(&key.public_hex(), 0o646);
        assert_eq!(ours.public_key("maknae-egress"), None, "other-writable");
        put(&format!("{}\n", key.public_hex()), 0o644);
        assert_eq!(ours.public_key("maknae-egress"), None, "a trailing newline");
        put(&key.public_hex().to_uppercase(), 0o644);
        assert_eq!(ours.public_key("maknae-egress"), None, "upper case");
        std::fs::remove_file(&file).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, key.public_hex()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert_eq!(ours.public_key("maknae-egress"), None, "a symlink");
        std::fs::remove_file(&file).unwrap();
        put(&key.public_hex(), 0o644);
        assert!(ours.public_key("maknae-egress").is_some());
        for mode in [0o775, 0o757] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                ours.public_key("maknae-egress"),
                None,
                "a directory others may write, {mode:o}"
            );
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ours.public_key("maknae-egress").is_some());
        let host = FileRegistry::host(Path::new("/etc/maknae"));
        assert_eq!(
            (host.dir.as_path(), host.owner),
            (Path::new("/etc/maknae/identity"), 0)
        );
    }

    /// A trail that keeps what it is given; it refuses `cert.issue` records while `refuse_issue`
    /// is set, and holds each record `held` names until `release`, past any bound.
    struct Trail {
        recs: Mutex<Vec<AuditRecord>>,
        refuse_issue: AtomicBool,
        held: fn(&AuditRecord) -> bool,
        gate: tokio::sync::Semaphore,
        waiting: std::sync::atomic::AtomicUsize,
    }

    impl Trail {
        fn new() -> Arc<Self> {
            Self::holding(|_| false)
        }

        fn holding(held: fn(&AuditRecord) -> bool) -> Arc<Self> {
            Arc::new(Self {
                recs: Mutex::default(),
                refuse_issue: AtomicBool::new(false),
                held,
                gate: tokio::sync::Semaphore::new(0),
                waiting: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn release(&self) {
            self.gate.add_permits(1 << 20);
        }

        fn records(&self) -> Vec<AuditRecord> {
            self.recs.lock().unwrap().clone()
        }

        fn issues(&self) -> Vec<AuditRecord> {
            self.of(ISSUE_ACTION)
        }

        fn of(&self, action: &str) -> Vec<AuditRecord> {
            self.records()
                .into_iter()
                .filter(|r| r.action == action)
                .collect()
        }

        fn connections(&self) -> Vec<AuditRecord> {
            self.records()
                .into_iter()
                .filter(|r| r.event == "connection")
                .collect()
        }
    }

    impl AuditEmit for Trail {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
            let rec = rec.clone();
            async move {
                if (self.held)(&rec) {
                    self.waiting.fetch_add(1, Ordering::SeqCst);
                    drop(self.gate.acquire().await);
                }
                if self.refuse_issue.load(Ordering::SeqCst) && rec.action == ISSUE_ACTION {
                    return Err(AuditError::WritePrimary("sentinel-issue-refused".into()));
                }
                self.recs.lock().unwrap().push(rec);
                Ok(())
            }
        }

        fn emit_within(
            &self,
            rec: &AuditRecord,
            _bound: Duration,
        ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
            self.emit(rec)
        }
    }

    fn trail_over(emit: &Arc<Trail>, socket: &str) -> IssueTrail<Trail> {
        IssueTrail {
            emit: Arc::clone(emit),
            host: "h".into(),
            socket: socket.into(),
            euid: 0,
            au3_1: serde_json::Value::Null,
            session_ids: Arc::new(SessionIds::with_nonce(1)),
            append_bound: Duration::from_secs(5),
        }
    }

    fn uid_only(stream: &maknae_vault::AuthenticatedStream) -> OsPeer {
        OsPeer {
            uid: stream.peer_creds().uid,
            context: None,
        }
    }

    struct Served {
        path: PathBuf,
        trust: Arc<ControlTrust>,
        issuer: Arc<KernelIssuer>,
        revocation: Arc<crate::run::Revocation>,
        keys: Arc<Keys>,
        in_flight: Arc<InFlight>,
        stop: Arc<tokio::sync::Notify>,
        task: tokio::task::JoinHandle<()>,
        _kernel: (Arc<PlaneClient>, tempfile::TempDir),
    }

    impl Drop for Served {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn serving(
        accounts: Accounts,
        view: impl EnrollmentView + 'static,
        trail: &Arc<Trail>,
        os_peer: OsPeerOf,
    ) -> Served {
        serving_signing(accounts, view, trail, os_peer, None, &MemControl::default()).await
    }

    /// As [`serving`], over the control layer `control` holds, the socket signing with `signing`
    /// when given; the kernel's own leaf is always the test issuer's.
    async fn serving_signing(
        accounts: Accounts,
        view: impl EnrollmentView + 'static,
        trail: &Arc<Trail>,
        os_peer: OsPeerOf,
        signing: Option<Arc<KernelIssuer>>,
        control: &MemControl,
    ) -> Served {
        let signer = (signing, maknae_vault::ISSUE_WITHIN);
        serving_answering(accounts, view, trail, os_peer, signer, control).await
    }

    /// As [`serving_signing`], a request answered only when it is signed within `answer_within`
    /// of its acceptance.
    async fn serving_answering(
        accounts: Accounts,
        view: impl EnrollmentView + 'static,
        trail: &Arc<Trail>,
        os_peer: OsPeerOf,
        (signing, answer_within): (Option<Arc<KernelIssuer>>, Duration),
        control: &MemControl,
    ) -> Served {
        maknae_crypto::init().unwrap();
        let (cert, key) = crate::test_fixtures::issuer_material();
        let own_issuer = KernelIssuer::from_parts(cert, key, TD).unwrap();
        let desired = Desired::over(control, 1).unwrap();
        let issuer =
            signing.unwrap_or_else(|| KernelIssuer::over(cert, key, TD, desired.leaves()).unwrap());
        let own = KernelLeaves::new(own_issuer, trail_over(&Trail::new(), "own"));
        let kernel =
            PlaneClient::with_source(PlaneSubject::Fixed(Plane::Kernel), TD, Arc::new(own))
                .unwrap();
        kernel.mint().await.unwrap();
        let kernel = Arc::new(kernel);
        let trust = ControlTrust::from_pin(
            &maknae_vault::CaBundle {
                int_der: cert.to_vec(),
            },
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("issue.sock");
        let listener = maknae_vault::PlaneListener::bind(
            &path,
            maknae_vault::ServerIdentity::attach(&kernel).unwrap(),
            Arc::clone(&trust),
            &maknae_vault::PeerAuth::Certless,
            maknae_vault::SocketAccess::AnyLocalPeer,
        )
        .unwrap();
        let keys = Arc::new(Keys::default());
        let in_flight = Arc::new(InFlight::default());
        let revocation = crate::run::Revocation::new(
            maknae_vault::Crl::none(),
            Arc::clone(&issuer),
            desired,
            Arc::new(|| None),
            Arc::clone(&keys) as Arc<dyn Registry>,
        );
        let issuing = Arc::new(Issuing {
            revocation: Arc::clone(&revocation),
            trail: Arc::new(trail_over(trail, &path.display().to_string())),
            view: Arc::new(view),
            accounts,
            in_flight: Arc::clone(&in_flight),
            os_peer,
            handshake: Duration::from_secs(60),
            io: Duration::from_secs(60),
            answer_within,
        });
        let stop = Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn(serve_issue(listener, issuing, Arc::clone(&stop)));
        Served {
            path,
            trust,
            issuer,
            revocation,
            keys,
            in_flight,
            stop,
            task,
            _kernel: (kernel, dir),
        }
    }

    fn as_egress() -> Accounts {
        Accounts {
            runners: NO_UID,
            egress: Some(me()),
            proxy: None,
        }
    }

    fn at_no_component() -> Accounts {
        Accounts {
            runners: NO_UID,
            egress: None,
            proxy: None,
        }
    }

    fn component(s: &Served, subject: PlaneSubject, key: IdentityKey) -> PlaneClient {
        let source = SocketIssuer::new(
            s.path.clone(),
            subject.clone(),
            key,
            Arc::clone(&s.trust),
            TD,
        );
        PlaneClient::with_source(subject, TD, Arc::new(source)).unwrap()
    }

    fn kernel_san() -> SanRule {
        SanRule::for_plane(Plane::Kernel, TD)
    }

    /// Connects and reads until the kernel closes, sending nothing: a peer refused before the
    /// handshake reads end-of-file at once, and one admitted would wait on its handshake.
    async fn reads_end_of_file(path: &Path) -> bool {
        let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
        let mut got = Vec::new();
        matches!(
            tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut got)).await,
            Ok(Ok(0))
        )
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(tokio::time::Instant::now() < deadline, "not {what} in 30 s");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(60), f)
            .await
            .expect("no answer in 60 s")
    }

    fn usable_both_ways(anchor: &[u8], leaf: &[u8], san: &str) {
        #[derive(Debug)]
        struct Named(String);
        impl maknae_crypto::tls::PeerIdentity for Named {
            fn check(&self, leaf: &maknae_crypto::tls::PeerLeaf<'_>) -> Result<(), rustls::Error> {
                match leaf.uri_names()?.as_slice() {
                    [one] if *one == self.0 => Ok(()),
                    n => Err(rustls::Error::General(format!("names {n:?}"))),
                }
            }
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(anchor.to_vec())).unwrap();
        let roots = Arc::new(roots);
        let tls = &maknae_crypto::control_policy().unwrap().tls;
        let leaf = CertificateDer::from(leaf.to_vec());
        maknae_crypto::tls::server_cert_verifier_builder(Arc::clone(&roots), tls)
            .unwrap()
            .with_peer_identity(Arc::new(Named(san.to_string())))
            .build()
            .unwrap()
            .verify_server_cert(
                &leaf,
                &[],
                &ServerName::try_from("maknae.invalid").unwrap(),
                &[],
                UnixTime::now(),
            )
            .expect("a server leaf");
        maknae_crypto::tls::client_cert_verifier_builder(roots, tls)
            .unwrap()
            .build()
            .unwrap()
            .verify_client_cert(&leaf, &[], UnixTime::now())
            .expect("a client leaf");
    }

    #[tokio::test]
    async fn a_registered_component_at_its_own_uid_is_issued_a_leaf_with_the_kernels_name_usages_and_lifetime(
    ) {
        let trail = Trail::new();
        let s = serving(as_egress(), nobody_enrolled(), &trail, uid_only).await;
        let key = s.keys.register(&egress());
        let asked_for = csr_for(&PlaneSubject::Fixed(Plane::Proxy), "elsewhere");
        let mut stream = PlaneConnector::connect_certless(&s.path, &s.trust, kernel_san())
            .await
            .unwrap();
        let binding = stream.channel_binding().unwrap();
        let before = crate::run::unix_now();
        write_framed(
            &mut stream,
            &request("maknae-egress", &asked_for, &key, &binding),
        )
        .await
        .unwrap();
        let reply = read_framed::<IssueReply, _>(&mut stream).await.unwrap();
        let after = crate::run::unix_now();
        let IssueReply::Issued { leaf } = reply else {
            panic!("refused: {:?}", trail.issues());
        };
        let leaf = leaf.0.to_vec();
        let san = egress().san(TD);
        assert_eq!(uri_sans(&leaf), std::slice::from_ref(&san));
        assert_eq!(
            public_key(&leaf),
            maknae_crypto::ca::csr_public_key(&asked_for).unwrap()
        );
        let (from, to) = validity(&leaf);
        assert!((before..=after).contains(&(from + 30)), "{from} {before}");
        assert_eq!(to - from, 30 + 259_200);
        usable_both_ways(s.issuer.certificate_der().unwrap(), &leaf, &san);
        assert_eq!(
            s.issuer
                .held("maknae-egress", after)
                .into_iter()
                .map(|h| h.serial)
                .collect::<Vec<_>>(),
            [serial(&leaf)]
        );
    }

    #[tokio::test]
    async fn every_issue_and_every_refusal_is_one_audit_record() {
        let trail = Trail::new();
        let s = serving(as_egress(), nobody_enrolled(), &trail, uid_only).await;
        let issued = component(&s, egress(), s.keys.register(&egress()));
        let held = issued.mint().await.unwrap();
        let leaf = maknae_vault::test_pki::identity_leaf_der(&held);
        until("one record", || trail.issues().len() == 1).await;
        let stranger = component(&s, egress(), IdentityKey::generate().unwrap());
        assert!(stranger.mint().await.is_err());
        until("two records", || trail.issues().len() == 2).await;
        let mut garbled = PlaneConnector::connect_certless(&s.path, &s.trust, kernel_san())
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut garbled, &[0, 0, 0, 3, 1, 2, 3])
            .await
            .unwrap();
        let mut rest = Vec::new();
        let _ = garbled.read_to_end(&mut rest).await;
        until("three records", || trail.issues().len() == 3).await;
        let silent = PlaneConnector::connect_certless(&s.path, &s.trust, kernel_san())
            .await
            .unwrap();
        drop(silent);
        until("four records", || trail.issues().len() == 4).await;
        let mut long = PlaneConnector::connect_certless(&s.path, &s.trust, kernel_san())
            .await
            .unwrap();
        let over = IssueUp::Request {
            name: format!("maknae-egress{}", "x".repeat(ISSUE_NAME_MAX)),
            csr: maknae_proto::Bytes::new(csr_for(&egress(), TD).into()),
            proof: maknae_proto::Bytes::new(vec![0; 10].into()),
        };
        let mut body = Vec::new();
        ciborium::into_writer(&over, &mut body).unwrap();
        let frame = [&u32::try_from(body.len()).unwrap().to_be_bytes()[..], &body].concat();
        tokio::io::AsyncWriteExt::write_all(&mut long, &frame)
            .await
            .unwrap();
        assert_eq!(
            read_framed::<IssueReply, _>(&mut long).await.unwrap(),
            IssueReply::Refused
        );
        until("five records", || trail.issues().len() == 5).await;
        let (ending, ending_key) = crate::test_fixtures::issuer_ending_in(3_600);
        let ending = KernelIssuer::from_parts(&ending, &ending_key, TD).unwrap();
        let e = serving_signing(
            as_egress(),
            nobody_enrolled(),
            &trail,
            uid_only,
            Some(ending),
            &MemControl::default(),
        )
        .await;
        let unsignable = component(&e, egress(), e.keys.register(&egress()));
        assert!(unsignable.mint().await.is_err());
        until("six records", || trail.issues().len() == 6).await;
        assert!(e.issuer.names().is_empty());
        let recs = trail.issues();
        let facts: Vec<_> = recs
            .iter()
            .map(|r| {
                (
                    r.event.as_str(),
                    r.outcome.result.as_str(),
                    r.object.as_deref(),
                    r.source.uid,
                    r.outcome.reason.as_str(),
                )
            })
            .collect();
        let issued_reason = format!(
            "issued: serial {}, not after {}, by maknae",
            crate::run::lower_hex(&serial(&leaf)),
            validity(&leaf).1
        );
        assert_eq!(
            facts,
            [
                (
                    "cert",
                    "permit",
                    Some("maknae-egress"),
                    me(),
                    issued_reason.as_str()
                ),
                (
                    "cert",
                    "deny",
                    Some("maknae-egress"),
                    me(),
                    "refused: proof; no peer context"
                ),
                (
                    "cert",
                    "deny",
                    None,
                    me(),
                    "refused: request; no peer context"
                ),
                (
                    "cert",
                    "deny",
                    None,
                    me(),
                    "refused: request; no peer context"
                ),
                (
                    "cert",
                    "deny",
                    None,
                    me(),
                    "refused: request; no peer context"
                ),
                (
                    "cert",
                    "deny",
                    Some("maknae-egress"),
                    me(),
                    "refused: issuer; no peer context"
                ),
            ]
        );
        assert_eq!(
            recs[0].subject.plane_uri_san.as_deref(),
            Some(egress().san(TD).as_str())
        );
        assert!(trail.connections().is_empty());
    }

    #[tokio::test]
    async fn a_leaf_is_not_issued_when_its_record_cannot_be_appended() {
        let trail = Trail::new();
        trail.refuse_issue.store(true, Ordering::SeqCst);
        let s = serving(as_egress(), nobody_enrolled(), &trail, uid_only).await;
        let client = component(&s, egress(), s.keys.register(&egress()));
        assert!(client.mint().await.is_err());
        assert!(client.current_identity().is_none());
        assert!(trail.issues().is_empty());
        assert!(
            s.issuer.held("maknae-egress", 0).is_empty(),
            "a leaf never sent is never listed"
        );
        trail.refuse_issue.store(false, Ordering::SeqCst);
        until("the slot is left", || !s.in_flight.holds(me())).await;
        client.mint().await.unwrap();
        assert!(client.current_identity().is_some());
    }

    #[tokio::test]
    async fn a_peer_at_no_components_uid_is_dropped_before_the_handshake_and_recorded() {
        let trail = Trail::new();
        let s = serving(at_no_component(), enrolled(), &trail, uid_only).await;
        assert!(reads_end_of_file(&s.path).await);
        until("one record", || trail.connections().len() == 1).await;
        let rec = &trail.connections()[0];
        assert_eq!(
            (
                rec.action.as_str(),
                rec.outcome.result.as_str(),
                rec.source.uid,
                rec.outcome.reason.as_str()
            ),
            (
                "connect",
                "deny",
                me(),
                format!("uid {} is no component's", me()).as_str()
            )
        );
        let client = component(&s, egress(), s.keys.register(&egress()));
        assert!(client.mint().await.is_err());
        until("two records", || trail.connections().len() == 2).await;
        assert!(trail.issues().is_empty(), "no request is read");
    }

    #[tokio::test]
    async fn a_failed_handshake_is_one_connection_record_and_leaves_its_slot() {
        let trail = Trail::new();
        let s = serving(as_egress(), nobody_enrolled(), &trail, uid_only).await;
        let mut stream = tokio::net::UnixStream::connect(&s.path).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"GET / HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        until("one record", || trail.connections().len() == 1).await;
        let rec = &trail.connections()[0];
        assert_eq!(
            (
                rec.action.as_str(),
                rec.outcome.result.as_str(),
                rec.source.uid,
                rec.outcome.reason.as_str()
            ),
            ("connect", "deny", me(), "tls handshake failed")
        );
        until("the slot is left", || !s.in_flight.holds(me())).await;
        assert!(trail.issues().is_empty());
    }

    #[tokio::test]
    async fn a_uid_is_served_again_once_its_connection_ends_issued_or_refused() {
        let trail = Trail::new();
        let s = serving(as_egress(), nobody_enrolled(), &trail, uid_only).await;
        let key = s.keys.register(&egress());
        let stranger = component(&s, egress(), IdentityKey::generate().unwrap());
        assert!(stranger.mint().await.is_err());
        until("the slot is left", || !s.in_flight.holds(me())).await;
        let client = component(&s, egress(), key);
        client.mint().await.unwrap();
        until("the slot is left", || !s.in_flight.holds(me())).await;
        client.mint().await.unwrap();
        let results: Vec<String> = trail
            .issues()
            .into_iter()
            .map(|r| r.outcome.result)
            .collect();
        assert_eq!(results, ["deny", "permit", "permit"]);
        assert!(trail.connections().is_empty(), "nothing was dropped");
    }

    #[tokio::test]
    async fn two_runners_at_one_uid_are_served_at_once_and_a_third_connection_is_refused() {
        let trail = Trail::holding(|r| r.action == ISSUE_ACTION && r.outcome.result == "permit");
        let runners = Accounts {
            runners: me(),
            egress: None,
            proxy: None,
        };
        let s = serving(runners, nobody_enrolled(), &trail, uid_only).await;
        let people = PlaneSubject::Fixed(Plane::Runner(Audience::People));
        let agents = PlaneSubject::Fixed(Plane::Runner(Audience::Agents));
        let first = component(&s, people.clone(), s.keys.register(&people));
        let second = component(&s, agents.clone(), s.keys.register(&agents));
        let minting = |client: PlaneClient| {
            tokio::spawn(async move {
                client.mint().await.unwrap();
                client
            })
        };
        let (first, second) = (minting(first), minting(second));
        until("both are being issued at once", || {
            trail.waiting.load(Ordering::SeqCst) == 2
        })
        .await;
        assert!(reads_end_of_file(&s.path).await);
        until("one refusal", || trail.connections().len() == 1).await;
        assert_eq!(
            trail.connections()[0].outcome.reason,
            format!("uid {} already has 2 issue connections open", me())
        );
        trail.release();
        let (first, second) = (within(first).await.unwrap(), within(second).await.unwrap());
        for (client, subject) in [(&first, &people), (&second, &agents)] {
            assert_eq!(
                uri_sans(&maknae_vault::test_pki::identity_leaf_der(
                    &client.current_identity().unwrap()
                )),
                [subject.san(TD)]
            );
        }
        assert_eq!(trail.connections().len(), 1, "neither runner was refused");
        until("the slots are left", || !s.in_flight.holds(me())).await;
        first.mint().await.unwrap();
    }

    #[tokio::test]
    async fn drops_are_closed_while_the_audit_trail_is_blocked_and_the_overflow_is_counted() {
        let trail = Trail::holding(|_| true);
        let s = serving(at_no_component(), nobody_enrolled(), &trail, uid_only).await;
        let peers = crate::run::ATCAP_AUDIT_QUEUE_DEPTH + 40;
        for _ in 0..peers {
            assert!(reads_end_of_file(&s.path).await);
        }
        assert!(trail.records().is_empty(), "the trail is blocked");
        trail.release();
        let counted = |recs: &[AuditRecord]| {
            recs.iter().find_map(|r| {
                r.outcome
                    .reason
                    .strip_prefix("audit queue full: ")?
                    .strip_suffix(" connection-refusal records dropped")?
                    .parse::<usize>()
                    .ok()
            })
        };
        until("each refusal is recorded or counted", || {
            let recs = trail.connections();
            counted(&recs).is_some_and(|n| recs.len() - 1 + n == peers)
        })
        .await;
        let dropped = counted(&trail.connections()).unwrap();
        assert!(
            dropped + crate::run::ATCAP_AUDIT_QUEUE_DEPTH + 1 >= peers,
            "{dropped}"
        );
    }

    #[tokio::test]
    async fn a_request_the_outside_ca_cannot_sign_is_refused_as_issuer_and_recorded() {
        let trail = Trail::new();
        let ca = TestCa::at(crate::run::unix_now());
        ca.then(Answer::Away);
        let s = serving_signing(
            as_egress(),
            nobody_enrolled(),
            &trail,
            uid_only,
            Some(ca.issuer(TD)),
            &MemControl::default(),
        )
        .await;
        let client = component(&s, egress(), s.keys.register(&egress()));
        assert!(client.mint().await.is_err());
        until("one record", || trail.issues().len() == 1).await;
        let rec = &trail.issues()[0];
        assert_eq!(
            (
                rec.outcome.result.as_str(),
                rec.object.as_deref(),
                rec.outcome.reason.as_str()
            ),
            (
                "deny",
                Some("maknae-egress"),
                "refused: issuer; no peer context"
            )
        );
        assert_eq!(ca.asked.load(Ordering::SeqCst), 1);
        assert!(s.issuer.names().is_empty());
    }

    #[tokio::test]
    async fn a_request_no_longer_waited_for_is_refused_as_stale_and_never_reaches_the_ca() {
        let trail = Trail::new();
        let ca = TestCa::at(crate::run::unix_now());
        let s = serving_answering(
            as_egress(),
            nobody_enrolled(),
            &trail,
            uid_only,
            (Some(ca.issuer(TD)), Duration::ZERO),
            &MemControl::default(),
        )
        .await;
        let client = component(&s, egress(), s.keys.register(&egress()));
        assert!(client.mint().await.is_err());
        until("one record", || trail.issues().len() == 1).await;
        let rec = &trail.issues()[0];
        assert_eq!(
            (
                rec.outcome.result.as_str(),
                rec.object.as_deref(),
                rec.outcome.reason.as_str()
            ),
            (
                "deny",
                Some("maknae-egress"),
                "refused: stale; no peer context"
            )
        );
        assert_eq!(ca.asked.load(Ordering::SeqCst), 0);
        assert!(s.issuer.names().is_empty());
    }

    #[tokio::test]
    async fn a_stop_never_waits_on_an_outside_signing() {
        let trail = Trail::new();
        let ca = TestCa::at(crate::run::unix_now());
        let gate = Arc::new(Gate::default());
        ca.then(Answer::Waits(Arc::clone(&gate)));
        let mut s = serving_signing(
            as_egress(),
            nobody_enrolled(),
            &trail,
            uid_only,
            Some(ca.issuer(TD)),
            &MemControl::default(),
        )
        .await;
        let client = component(&s, egress(), s.keys.register(&egress()));
        let minting = tokio::spawn(async move { client.mint().await.map(drop) });
        within(gate.entered.notified()).await;
        s.stop.notify_one();
        within(&mut s.task).await.unwrap();
        assert!(
            trail.issues().is_empty(),
            "nothing is recorded while it signs"
        );
        assert!(s.issuer.names().is_empty());
        gate.release.notify_one();
        within(minting).await.unwrap().ok();
        until("the signed leaf's record", || trail.issues().len() == 1).await;
        assert_eq!(trail.issues()[0].outcome.result, "permit");
    }

    #[tokio::test]
    async fn queued_refusals_are_written_before_the_socket_stops() {
        let trail = Trail::holding(|_| true);
        let mut s = serving(at_no_component(), nobody_enrolled(), &trail, uid_only).await;
        for _ in 0..3 {
            assert!(reads_end_of_file(&s.path).await);
        }
        assert!(trail.records().is_empty(), "the trail is blocked");
        s.stop.notify_one();
        trail.release();
        within(&mut s.task).await.unwrap();
        assert_eq!(trail.connections().len(), 3);
    }

    #[tokio::test]
    async fn an_agent_holding_its_bound_of_leaves_is_refused_and_a_member_is_not() {
        let trail = Trail::new();
        let view = FixedEnrollment([(hobi(), me())].into());
        let accounts = Accounts {
            runners: NO_UID,
            egress: Some(me()),
            proxy: None,
        };
        let s = serving(accounts, view, &trail, uid_only).await;
        let agent = PlaneSubject::Agent(hobi());
        let now = crate::run::unix_now();
        let spare =
            maknae_vault::identity_public_from_hex(&IdentityKey::generate().unwrap().public_hex())
                .unwrap();
        for _ in 0..LEAVES_PER_NAME - 1 {
            s.issuer.sign(&agent, &spare, now).unwrap();
            s.issuer.sign(&egress(), &spare, now).unwrap();
        }
        let hobi_client = component(&s, agent.clone(), s.keys.register(&agent));
        hobi_client.mint().await.unwrap();
        until("the slot is left", || !s.in_flight.holds(me())).await;
        assert!(hobi_client.mint().await.is_err(), "the bound is reached");
        let last = trail.issues().pop().unwrap();
        assert_eq!(
            (last.outcome.result.as_str(), last.outcome.reason.as_str()),
            ("deny", "refused: leaf-limit; no peer context")
        );
        until("the slot is left", || !s.in_flight.holds(me())).await;
        s.issuer.sign(&egress(), &spare, now).unwrap();
        let member = component(&s, egress(), s.keys.register(&egress()));
        member.mint().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_requests_for_one_name_at_one_below_the_limit_give_one_leaf_and_one_leaf_limit() {
        let trail = Trail::new();
        let view = FixedEnrollment([(hobi(), me())].into());
        let accounts = Accounts {
            runners: NO_UID,
            egress: None,
            proxy: None,
        };
        let s = serving(accounts, view, &trail, uid_only).await;
        let agent = PlaneSubject::Agent(hobi());
        let now = crate::run::unix_now();
        let spare =
            maknae_vault::identity_public_from_hex(&IdentityKey::generate().unwrap().public_hex())
                .unwrap();
        for _ in 0..LEAVES_PER_NAME - 1 {
            s.issuer.sign(&agent, &spare, now).unwrap();
        }
        let key = s.keys.register(&agent);
        let twin = IdentityKey::from_pkcs8(&key.to_pkcs8().unwrap()).unwrap();
        let (one, other) = (
            component(&s, agent.clone(), key),
            component(&s, agent.clone(), twin),
        );
        s.issuer.hold_signings(2);
        let (one, other) = within(async { tokio::join!(one.mint(), other.mint()) }).await;
        assert_eq!(
            usize::from(one.is_ok()) + usize::from(other.is_ok()),
            1,
            "one leaf and one refusal"
        );
        assert_eq!(
            s.issuer.held(&agent.identity_name(), now).len(),
            LEAVES_PER_NAME
        );
        let outcomes: Vec<(String, String)> = trail
            .issues()
            .into_iter()
            .map(|r| (r.outcome.result, r.outcome.reason))
            .collect();
        assert_eq!(outcomes.len(), 2, "{outcomes:?}");
        assert!(
            outcomes.contains(&(
                "deny".to_string(),
                "refused: leaf-limit; no peer context".to_string()
            )),
            "{outcomes:?}"
        );
    }

    /// Enrolls hobi at `uid` for the first enrollment check of his name and for none after,
    /// as a reload that removes him between the request's decision and its leaf's signing.
    struct UnenrolledOnceDecided {
        uid: u32,
        asked: std::sync::atomic::AtomicUsize,
    }

    impl EnrollmentView for UnenrolledOnceDecided {
        fn agent_uid(&self, id: &AgentId) -> Option<u32> {
            (*id == hobi() && self.asked.fetch_add(1, Ordering::SeqCst) == 0).then_some(self.uid)
        }

        fn agents(&self) -> Vec<(AgentId, u32)> {
            Vec::new()
        }

        fn is_enrolled(&self, uid: u32) -> bool {
            uid == self.uid
        }

        fn contained(&self, _: u32) -> bool {
            false
        }

        fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
            std::collections::BTreeSet::new()
        }

        fn unresolved(&self, _: u32) -> bool {
            false
        }

        fn board(&self, _: &AgentId) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn an_agent_unenrolled_after_its_request_was_decided_is_refused_and_its_leaf_is_not_held()
    {
        let trail = Trail::new();
        let view = UnenrolledOnceDecided {
            uid: me(),
            asked: Default::default(),
        };
        let s = serving(at_no_component(), view, &trail, uid_only).await;
        let agent = PlaneSubject::Agent(hobi());
        let client = component(&s, agent.clone(), s.keys.register(&agent));
        assert!(client.mint().await.is_err());
        assert!(client.current_identity().is_none());
        assert!(s.issuer.held("maknae-agent-hobi", 0).is_empty());
        assert_eq!(s.issuer.picked("maknae-agent-hobi", |_| true), []);
        let recs = trail.issues();
        assert_eq!(
            recs.iter()
                .map(|r| r.outcome.reason.as_str())
                .collect::<Vec<_>>(),
            ["refused: not-enrolled; no peer context"]
        );
    }

    /// The serial of the first leaf a `TestCa` signs.
    fn first_outside_serial() -> Vec<u8> {
        [&[0x3c; 12][..], &0u64.to_be_bytes()].concat()
    }

    #[tokio::test]
    async fn an_outside_leaf_signed_for_an_agent_unenrolled_meanwhile_is_listed_until_its_end() {
        let trail = Trail::new();
        let at = crate::run::unix_now();
        let ca = TestCa::at(at);
        let view = UnenrolledOnceDecided {
            uid: me(),
            asked: Default::default(),
        };
        let control = MemControl::default();
        let issuer = Some(ca.issuer(TD));
        let s = serving_signing(at_no_component(), view, &trail, uid_only, issuer, &control).await;
        let agent = PlaneSubject::Agent(hobi());
        let client = component(&s, agent.clone(), s.keys.register(&agent));
        assert!(client.mint().await.is_err());
        until("the refusal", || trail.issues().len() == 1).await;
        let serial = first_outside_serial();
        assert!(s.revocation.crl.lists(&serial));
        assert_eq!(
            control.layer().revoked.get(&serial).map(|r| r.until),
            Some(at + 3_600)
        );
        assert_eq!(s.issuer.picked("maknae-agent-hobi", |_| true), []);
        let revokes: Vec<_> = trail
            .of(crate::issuer::REVOKE_ACTION)
            .into_iter()
            .map(|r| (r.object, r.outcome.reason))
            .collect();
        assert_eq!(
            revokes,
            [(
                Some("maknae-agent-hobi".to_string()),
                format!(
                    "revoked: serial {}, until {}; it was signed and its component was no longer the one asking",
                    crate::run::lower_hex(&serial),
                    at + 3_600
                )
            )]
        );
        assert_eq!(
            trail.issues()[0].outcome.reason,
            "refused: not-enrolled; no peer context"
        );
    }

    #[tokio::test]
    async fn an_outside_leaf_whose_record_cannot_be_appended_is_listed_until_its_end() {
        let trail = Trail::new();
        trail.refuse_issue.store(true, Ordering::SeqCst);
        let at = crate::run::unix_now();
        let ca = TestCa::at(at);
        let issuer = Some(ca.issuer(TD));
        let control = MemControl::default();
        let s = serving_signing(
            as_egress(),
            nobody_enrolled(),
            &trail,
            uid_only,
            issuer,
            &control,
        )
        .await;
        let client = component(&s, egress(), s.keys.register(&egress()));
        assert!(client.mint().await.is_err());
        until("the revocation's record", || {
            !trail.of(crate::issuer::REVOKE_ACTION).is_empty()
        })
        .await;
        let serial = first_outside_serial();
        assert!(s.revocation.crl.lists(&serial));
        let revokes = trail.of(crate::issuer::REVOKE_ACTION);
        let [revoke] = &revokes[..] else {
            panic!("{revokes:?}")
        };
        assert_eq!(revoke.object.as_deref(), Some("maknae-egress"));
        let until = at + crate::issuer::leaf_lifetime(&egress()).as_secs();
        assert!(
            revoke.outcome.reason.starts_with(&format!(
                "revoked: serial {}, until {until}; it was signed and its record was not appended: ",
                crate::run::lower_hex(&serial)
            )),
            "{}",
            revoke.outcome.reason
        );
        assert!(trail.issues().is_empty());
    }

    #[tokio::test]
    async fn a_new_enrollments_first_leaf_revokes_every_leaf_its_old_key_was_issued() {
        let trail = Trail::new();
        let control = MemControl::default();
        let view = || FixedEnrollment([(hobi(), me())].into());
        let (agent, helper) = (PlaneSubject::Agent(hobi()), PlaneSubject::Helper(hobi()));
        let issued = |c: &PlaneClient| c.leaf_serial().unwrap();
        let before =
            serving_signing(at_no_component(), view(), &trail, uid_only, None, &control).await;
        let first_key = before.keys.register(&agent);
        let old = component(&before, agent.clone(), first_key);
        old.mint().await.unwrap();
        let old_helper = component(&before, helper.clone(), before.keys.register(&helper));
        old_helper.mint().await.unwrap();
        assert!(control.layer().issued.contains_key(&issued(&old)));

        let s = serving_signing(at_no_component(), view(), &trail, uid_only, None, &control).await;
        s.keys.register(&helper);
        let new = component(&s, agent.clone(), s.keys.register(&agent));
        new.mint().await.unwrap();
        assert!(s.revocation.crl.lists(&issued(&old)));
        assert!(s.revocation.crl.lists(&issued(&old_helper)));
        assert!(!s.revocation.crl.lists(&issued(&new)));
        new.mint().await.unwrap();
        let layer = control.layer();
        assert_eq!(
            layer.revoked.into_keys().collect::<Vec<_>>(),
            std::collections::BTreeSet::from([issued(&old), issued(&old_helper)])
                .into_iter()
                .collect::<Vec<_>>(),
            "the same key's earlier leaf is not revoked"
        );
        assert_eq!(layer.issued.len(), 2);
        let revokes = trail.of(crate::issuer::REVOKE_ACTION);
        let objects: Vec<_> = revokes.iter().map(|r| r.object.as_deref()).collect();
        assert_eq!(
            objects,
            [Some("maknae-agent-hobi"), Some("maknae-helper-hobi")]
        );
        assert!(revokes.iter().all(|r| r
            .outcome
            .reason
            .ends_with("; its identity key was replaced")));
    }

    #[tokio::test]
    async fn an_agents_leaf_the_graph_did_not_store_is_not_issued_and_a_members_needs_no_store() {
        let trail = Trail::new();
        let control = MemControl::default();
        control.fail(Some(crate::task_store::StoreError::Io("full".into())));
        let accounts = Accounts {
            egress: Some(me()),
            ..at_no_component()
        };
        let view = FixedEnrollment([(hobi(), me())].into());
        let s = serving_signing(accounts, view, &trail, uid_only, None, &control).await;
        let agent = PlaneSubject::Agent(hobi());
        let client = component(&s, agent.clone(), s.keys.register(&agent));
        assert!(client.mint().await.is_err());
        assert!(s.issuer.names().is_empty());
        let member = component(&s, egress(), s.keys.register(&egress()));
        member.mint().await.unwrap();
        until("two records", || trail.issues().len() == 2).await;
        assert_eq!(
            trail.issues()[0].outcome.reason,
            "refused: issuer; no peer context"
        );
    }

    #[tokio::test]
    async fn an_agent_whose_key_was_replaced_after_its_request_was_decided_is_refused() {
        let trail = Trail::new();
        let view = FixedEnrollment([(hobi(), me())].into());
        let s = serving(at_no_component(), view, &trail, uid_only).await;
        let agent = PlaneSubject::Agent(hobi());
        let client = component(&s, agent.clone(), s.keys.register(&agent));
        s.keys.replaced_after(1);
        assert!(client.mint().await.is_err());
        assert!(s.issuer.names().is_empty());
        assert_eq!(
            trail.issues()[0].outcome.reason,
            "refused: not-enrolled; no peer context"
        );
    }

    #[tokio::test]
    async fn a_peer_is_judged_by_its_sockets_uid_and_security_context() {
        let trail = Trail::new();
        let s = serving(as_egress(), nobody_enrolled(), &trail, os_peer_of).await;
        let stranger = component(&s, egress(), IdentityKey::generate().unwrap());
        assert!(stranger.mint().await.is_err());
        until("one record", || trail.issues().len() == 1).await;
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let context = maknae_io::peer_identity::peer_security_context(&ours).unwrap();
        let rec = &trail.issues()[0];
        assert_eq!(rec.source.uid, me());
        assert_eq!(
            rec.outcome.reason,
            format!(
                "refused: not-registered; {}",
                match &context {
                    Some(c) => format!("peer context {c}"),
                    None => "no peer context".to_string(),
                }
            )
        );
    }
}
