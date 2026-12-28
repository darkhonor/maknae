//! The proxy channel (#566): `maknae-proxy` asks whether one connection may open and says when
//! an admitted one closed. One length-prefixed frame and one reply per connection, answered only
//! to the `_maknae-proxy` uid.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use maknae_audit_append::{AuditEmit, AuditError, ConnectionAudit, ConnectionStatus, SessionIds};
use maknae_config::{search_site, Site, SiteHost, ToolNetwork, ToolsCatalog, WebConfig};
use maknae_io::MAKNAE_PROXY_ACCOUNT;
use maknae_proto::{
    decode_proxy_frame, encode_proxy_reply, InvocationId, ProxyFrame, ProxyIdentityHex,
    ProxyMethod, ProxyReply, ScreenRule, PROXY_FRAME_MAX,
};
use maknae_security::{
    combine, finalize, Action, AttrValue, Attributes, Context, Decision, Request, Resource,
    RuleCitation,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::blocking_guard::{admit_blocking, BlockingBreaker};
use crate::desired::guard::{Guard, Guards};
use crate::handler::Stamp;
use crate::proxy_identity::{GrantOrigin, GrantStamp, ProxyGrant, ProxyIdentities, WebAction};
use crate::workspace::DecidesPinned;

const ACTION: &str = maknae_config::Action::NetConnect.as_str();
const FORBIDDEN: u16 = 403;
const UNAVAILABLE: u16 = 503;
const MALFORMED: u16 = 400;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
const TRAIL_TEXT_MAX: usize = 256;

/// `text` cut to at most [`TRAIL_TEXT_MAX`] bytes, on a character boundary.
fn capped(mut text: String) -> String {
    let end = (0..=TRAIL_TEXT_MAX.min(text.len()))
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    text.truncate(end);
    text
}

/// `host:port`, an IPv6 address host bracketed.
pub(crate) fn host_port(host: &str, port: u16) -> String {
    match host.parse::<Ipv6Addr>() {
        Ok(_) => format!("[{host}]:{port}"),
        Err(_) => format!("{host}:{port}"),
    }
}

fn peer_of(peer_uid: Option<u32>, run_as: u32) -> &'static str {
    match peer_uid {
        Some(uid) if uid == run_as => maknae_security::NET_PEER_MATCH,
        Some(_) => maknae_security::NET_PEER_MISMATCH,
        None => maknae_security::NET_PEER_UNKNOWN,
    }
}

fn peer_admitted(peer: &str) -> bool {
    peer == maknae_security::NET_PEER_MATCH
        || (peer == maknae_security::NET_PEER_UNKNOWN && !cfg!(target_os = "linux"))
}

fn method_name(method: ProxyMethod) -> &'static str {
    match method {
        ProxyMethod::Connect => "connect",
        ProxyMethod::Forward => "forward",
    }
}

/// The grant's sites that the installed configuration still names: for a tool, its `tools.yaml`
/// entry's sites; for a pull, its own while the entry still names its image; for a fetch, those
/// some `web.sites` entry allows; for a search, the backend.
pub(crate) fn installed_sites(
    tools: &ToolsCatalog,
    web: Option<&WebConfig>,
    origin: &GrantOrigin,
    granted: &[Site],
) -> Vec<Site> {
    let kept = |keep: &dyn Fn(&Site) -> bool| granted.iter().filter(|g| keep(g)).cloned().collect();
    match (origin, web) {
        (GrantOrigin::Tool(entry), _) => match tools.entry(entry).map(|e| &e.network) {
            Some(ToolNetwork::Proxy { sites }) => kept(&|g| sites.contains(g)),
            Some(ToolNetwork::None) | None => Vec::new(),
        },
        (GrantOrigin::Pull { entry, image_ref }, _) => {
            let installed = tools.entry(entry).and_then(|e| e.image.as_ref());
            match installed {
                Some(image) if image.reference == *image_ref => granted.to_vec(),
                Some(_) | None => Vec::new(),
            }
        }
        (GrantOrigin::Web(WebAction::Fetch), Some(web)) => kept(&|g| {
            g.port
                .is_some_and(|port| web.sites.iter().any(|s| s.allows(&site_host(g), port)))
        }),
        (GrantOrigin::Web(WebAction::Search), Some(web)) => match &web.search {
            Some(backend) => kept(&|g| *g == search_site(backend)),
            None => Vec::new(),
        },
        (GrantOrigin::Web(_), None) => Vec::new(),
    }
}

pub(crate) fn site_host(site: &Site) -> String {
    match &site.host {
        SiteHost::Name(name) => name.clone(),
        SiteHost::Addr(addr) => addr.to_string(),
        SiteHost::Any => "*".to_owned(),
    }
}

/// The `net.connect` request: the subject, stamp and lane of the invocation that holds the
/// grant, never anything the proxy says of itself.
pub(crate) fn connect_request(
    grant: &ProxyGrant,
    sites: &[Site],
    target: &str,
    method: ProxyMethod,
    peer: &str,
) -> Request {
    let stamp = match &grant.stamp {
        GrantStamp::Client => Stamp::Client,
        GrantStamp::Agent { agent, task } => Stamp::Agent {
            agent,
            task: task.as_ref(),
        },
    };
    let mut resource = Attributes::new();
    resource.insert(
        maknae_security::RESOURCE_NET_TARGET,
        AttrValue::Str(target.to_owned()),
    );
    resource.insert(
        maknae_security::RESOURCE_NET_SITES,
        AttrValue::Set(sites.iter().map(Site::canonical).collect()),
    );
    resource.insert(
        maknae_security::RESOURCE_NET_METHOD,
        AttrValue::Str(method_name(method).into()),
    );
    resource.insert(
        maknae_security::RESOURCE_NET_PEER,
        AttrValue::Str(peer.to_owned()),
    );
    resource.insert(
        maknae_security::RESOURCE_NET_GRANT_ACTION,
        AttrValue::Str(grant.origin.action().into()),
    );
    Request {
        subject: crate::handler::stamp_subject(grant.run_as_uid, None, &stamp),
        resource: Resource(resource),
        action: Action(ACTION.into()),
        context: Context(crate::handler::lane_context(grant.lane)),
    }
}

/// The first of the sites other than `*` that allows the target, else a `*` that does: a
/// literal address is screened to itself, a name or `*` by the engine's public-address screen.
pub(crate) fn screen_for(sites: &[Site], host: &str, port: u16) -> Option<ScreenRule> {
    let allowing = || sites.iter().filter(|s| s.allows(host, port));
    let site = allowing()
        .find(|s| s.host != SiteHost::Any)
        .or_else(|| allowing().next())?;
    Some(match site.host {
        SiteHost::Addr(addr) => ScreenRule::Literal(addr),
        SiteHost::Name(_) | SiteHost::Any => ScreenRule::Named,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Peer,
    Grant,
    Site,
    Policy,
    Stopped,
    Unavailable,
    Frame,
}

impl Stage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Stage::Peer => "peer",
            Stage::Grant => "grant",
            Stage::Site => "site",
            Stage::Policy => "policy",
            Stage::Stopped => "stopped",
            Stage::Unavailable => "unavailable",
            Stage::Frame => "frame",
        }
    }

    /// What the proxy may tell its client; the detail stays in the trail.
    fn shown(self) -> &'static str {
        match self {
            Stage::Unavailable => "unavailable",
            Stage::Peer
            | Stage::Grant
            | Stage::Site
            | Stage::Policy
            | Stage::Stopped
            | Stage::Frame => "not permitted",
        }
    }

    /// The stage a composition's refusal of `net.connect` names, read from its reason.
    pub(crate) fn denied_at(reason: &str) -> Self {
        if reason.starts_with("net.connect: ")
            && reason.ends_with(" is not one of the grant's sites")
        {
            Stage::Site
        } else if reason.ends_with(": no rule for tool.invoke")
            || reason.ends_with(": no rule for web.fetch")
            || reason.ends_with(": no rule for web.search")
            || reason.starts_with("denied by role grant ")
            || reason == "subject resolves to no role"
        {
            Stage::Grant
        } else {
            Stage::Policy
        }
    }
}

/// The role a decision resolved and the rule it cited.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Cited {
    pub(crate) role: Option<&'static str>,
    pub(crate) rule: Option<RuleCitation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ticket {
    invocation: InvocationId,
    uid: u32,
    origin: &'static str,
    cited: Cited,
    host: String,
    port: u16,
    expires_at: SystemTime,
}

impl Ticket {
    fn closed(&self, ticket: &str, reason: String, bytes: (u64, u64, u64)) -> Recorded {
        self.outcome(ConnectionStatus::Closed, ticket, reason, bytes)
    }

    fn outcome(
        &self,
        status: ConnectionStatus,
        ticket: &str,
        reason: String,
        bytes: (u64, u64, u64),
    ) -> Recorded {
        let (bytes_up, bytes_down, duration_ms) = bytes;
        Recorded {
            status,
            audit: ConnectionAudit {
                invocation: Some(self.invocation.to_hex()),
                ticket: Some(ticket.to_owned()),
                uid: Some(self.uid),
                origin: Some(self.origin.to_owned()),
                host: self.host.clone(),
                port: self.port,
                stage: None,
                reason: Some(reason),
                bytes_up,
                bytes_down,
                duration_ms,
            },
            posture: "authorized",
            cited: self.cited.clone(),
        }
    }
}

const EXPIRED_UNREPORTED: &str = "expired, not reported";
pub(crate) const UNOBSERVED_AT_STOP: &str = "outcome not observed: maknaed stopped";

fn unrecorded_line(unrecorded: usize) -> Option<String> {
    (unrecorded > 0).then(|| {
        format!("maknaed: AUDIT WRITE FAILED: {unrecorded} proxy connections not recorded closed at stop")
    })
}
pub(crate) const STOPPED: &str = "maknaed stopped";

fn set_aside_line(ticket: &str, n: u64) -> String {
    format!(
        "maknaed: AUDIT WRITE UNCONFIRMED on the proxy connection record of ticket {ticket}: set aside, not recorded again ({n} set aside)"
    )
}

/// The journal line for a proxy socket that is not bound.
pub(crate) fn not_bound(path: &std::path::Path, why: &str) -> String {
    format!("maknaed: {} is not bound: {why}", path.display())
}

/// One trail record a frame produced, appended before its reply is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub(crate) status: ConnectionStatus,
    pub(crate) audit: ConnectionAudit,
    pub(crate) posture: &'static str,
    pub(crate) cited: Cited,
}

#[derive(Debug)]
pub(crate) struct Answered {
    pub(crate) reply: ProxyReply,
    pub(crate) record: Option<Recorded>,
    admitted: Option<(String, Ticket, Guard)>,
    taken: Option<(String, Ticket)>,
    swept: Vec<(String, Ticket)>,
}

impl Answered {
    fn bare(reply: ProxyReply) -> Self {
        Self {
            reply,
            record: None,
            admitted: None,
            taken: None,
            swept: Vec::new(),
        }
    }
}

/// A frame refused before it names a grant: recorded with no host and no invocation.
fn frame_refusal(reason: &str, ticket: Option<String>) -> Answered {
    Answered {
        record: Some(Recorded {
            status: ConnectionStatus::Refused,
            audit: ConnectionAudit {
                invocation: None,
                ticket,
                uid: None,
                origin: None,
                host: String::new(),
                port: 0,
                stage: Some(Stage::Frame.as_str().into()),
                reason: Some(reason.to_owned()),
                bytes_up: 0,
                bytes_down: 0,
                duration_ms: 0,
            },
            posture: "unauthorized",
            cited: Cited::default(),
        }),
        ..Answered::bare(ProxyReply::Refuse {
            status: MALFORMED,
            reason: reason.to_owned(),
        })
    }
}

fn refused(
    grant: &ProxyGrant,
    (host, port): (&str, u16),
    stage: Stage,
    reason: String,
    cited: Cited,
) -> Answered {
    let status = match stage {
        Stage::Unavailable => UNAVAILABLE,
        Stage::Frame => MALFORMED,
        Stage::Peer | Stage::Grant | Stage::Site | Stage::Policy | Stage::Stopped => FORBIDDEN,
    };
    Answered {
        reply: ProxyReply::Refuse {
            status,
            reason: stage.shown().into(),
        },
        record: Some(Recorded {
            status: ConnectionStatus::Refused,
            audit: ConnectionAudit {
                invocation: Some(grant.invocation.to_hex()),
                ticket: None,
                uid: Some(grant.run_as_uid),
                origin: Some(grant.origin.label().to_owned()),
                host: capped(host.to_owned()),
                port,
                stage: Some(stage.as_str().into()),
                reason: Some(capped(reason)),
                bytes_up: 0,
                bytes_down: 0,
                duration_ms: 0,
            },
            posture: match stage {
                Stage::Unavailable => "unavailable",
                Stage::Peer
                | Stage::Grant
                | Stage::Site
                | Stage::Policy
                | Stage::Stopped
                | Stage::Frame => "unauthorized",
            },
            cited,
        }),
        admitted: None,
        taken: None,
        swept: Vec::new(),
    }
}

fn unix_ms(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn new_ticket() -> Option<String> {
    let mut raw = [0u8; 16];
    maknae_crypto::random::fill(&mut raw).ok()?;
    Some(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// The tickets are replaced entry by entry under one lock hold, so a holder that panicked
/// leaves the table valid and the lock is recovered.
pub(crate) struct ProxyChannel<P> {
    authorizer: Arc<P>,
    identities: Arc<ProxyIdentities>,
    web: Option<Arc<WebConfig>>,
    tickets: Mutex<HashMap<String, Ticket>>,
    stopped: AtomicBool,
    dropped_at_stop: AtomicUsize,
    set_aside: AtomicU64,
    challenged: AtomicU64,
    challenge_lines: maknae_launch_gate::throttle::PerUid,
    decide_timeout: Duration,
    deciding: Arc<tokio::sync::Mutex<BlockingBreaker>>,
    guards: Guards,
}

impl<P: DecidesPinned + Send + Sync + 'static> ProxyChannel<P> {
    pub(crate) fn new(
        authorizer: Arc<P>,
        identities: Arc<ProxyIdentities>,
        web: Option<Arc<WebConfig>>,
        decide_timeout: Duration,
        guards: Guards,
    ) -> Self {
        Self {
            authorizer,
            identities,
            web,
            guards,
            tickets: Mutex::default(),
            stopped: AtomicBool::new(false),
            dropped_at_stop: AtomicUsize::new(0),
            set_aside: AtomicU64::new(0),
            challenged: AtomicU64::new(0),
            challenge_lines: maknae_launch_gate::throttle::PerUid::default(),
            decide_timeout,
            deciding: Arc::default(),
        }
    }

    fn tickets(&self) -> std::sync::MutexGuard<'_, HashMap<String, Ticket>> {
        self.tickets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn challenged(&self) -> u64 {
        self.challenged.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_aside(&self) -> u64 {
        self.set_aside.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn tickets_held(&self) -> usize {
        self.tickets().len()
    }

    /// Records nothing: an unresolved identity names no invocation, and any local uid can send
    /// one. The count is journaled at each power of two.
    fn challenge(&self, peer_uid: Option<u32>) -> Answered {
        if let Some(line) = self.count_challenge(peer_uid) {
            eprintln!("{line}");
        }
        Answered::bare(ProxyReply::Challenge)
    }

    fn count_challenge(&self, peer_uid: Option<u32>) -> Option<String> {
        self.challenged.fetch_add(1, Ordering::Relaxed);
        let tally = self.challenge_lines.count(peer_uid)?;
        let what = "unresolved identities challenged";
        let line = maknae_launch_gate::throttle::line(tally, what, peer_uid);
        Some(format!("maknaed: proxy: {line}"))
    }

    pub(crate) async fn answer(&self, frame: ProxyFrame, now: SystemTime) -> Answered {
        match frame {
            ProxyFrame::Decide {
                identity,
                host,
                port,
                peer_uid,
                method,
            } => {
                let swept = self.sweep(now);
                let answered = self
                    .decide(identity, &host, port, peer_uid, method, now)
                    .await;
                Answered { swept, ..answered }
            }
            ProxyFrame::Closed {
                ticket,
                reason,
                bytes_up,
                bytes_down,
                duration_ms,
            } => match self.tickets().remove_entry(&ticket) {
                None => frame_refusal("no such ticket", Some(capped(ticket))),
                Some((key, held)) => Answered {
                    record: Some(held.closed(
                        &key,
                        capped(reason),
                        (bytes_up, bytes_down, duration_ms),
                    )),
                    taken: Some((key, held)),
                    ..Answered::bare(ProxyReply::Recorded)
                },
            },
        }
    }

    /// Records every held ticket's outcome as not observed, within one append bound, and returns
    /// the number it could not record, with those dropped since it began. A ticket admitted after
    /// this is closed as it is settled.
    pub(crate) async fn stop<E: AuditEmit + Send + Sync>(&self, trail: &ProxyTrail<E>) -> usize {
        let held: Vec<(String, Ticket)> = {
            let mut tickets = self.tickets();
            self.stopped.store(true, Ordering::Relaxed);
            tickets.drain().collect()
        };
        let mut recorded = 0;
        let _ = tokio::time::timeout(trail.append_bound, async {
            for (key, t) in &held {
                let unobserved = ConnectionStatus::Unobserved;
                if trail
                    .record(t.outcome(unobserved, key, UNOBSERVED_AT_STOP.into(), (0, 0, 0)))
                    .await
                    .is_ok()
                {
                    recorded += 1;
                }
            }
        })
        .await;
        let unrecorded = held.len() - recorded + self.dropped_at_stop.load(Ordering::Relaxed);
        if let Some(line) = unrecorded_line(unrecorded) {
            eprintln!("{line}");
        }
        unrecorded
    }

    fn sweep(&self, now: SystemTime) -> Vec<(String, Ticket)> {
        self.tickets()
            .extract_if(|_, t| t.expires_at <= now)
            .collect()
    }

    async fn decide(
        &self,
        identity: ProxyIdentityHex,
        host: &str,
        port: u16,
        peer_uid: Option<u32>,
        method: ProxyMethod,
        now: SystemTime,
    ) -> Answered {
        let Some(grant) = self.identities.resolve(&identity, now) else {
            return self.challenge(peer_uid);
        };
        drop(identity);
        let peer = peer_of(peer_uid, grant.run_as_uid);
        let target = (host, port);
        if !peer_admitted(peer) {
            let why = format!("the connecting uid is not the grant's ({peer})");
            return refused(&grant, target, Stage::Peer, why, Cited::default());
        }
        if grant.role.is_empty() {
            let why = "the grant names no role".to_owned();
            return refused(&grant, target, Stage::Grant, why, Cited::default());
        }
        let guard = match &grant.stamp {
            GrantStamp::Client => self.guards.guard(grant.run_as_uid, None, None, grant.since),
            GrantStamp::Agent { agent, task } => {
                self.guards
                    .guard(grant.run_as_uid, Some(agent), task.as_ref(), grant.since)
            }
        };
        let authorizer = Arc::clone(&self.authorizer);
        let web = self.web.clone();
        let (asked, net) = (grant.clone(), host_port(host, port));
        let decided = admit_blocking(
            &self.deciding,
            self.decide_timeout,
            "proxy decision",
            move || {
                authorizer.with_pinned(|pinned| {
                    let sites = installed_sites(
                        pinned.tools(),
                        web.as_deref(),
                        &asked.origin,
                        &asked.sites,
                    );
                    let req = connect_request(&asked, &sites, &net, method, peer);
                    (pinned.decide(&req), sites)
                })
            },
        )
        .await;
        let Ok((decided, sites)) = decided else {
            let why = "the decision could not be made".to_owned();
            return refused(&grant, target, Stage::Unavailable, why, Cited::default());
        };
        let cited = Cited {
            role: decided.role,
            rule: decided.rule,
        };
        let (stage, reason) = match finalize(combine(vec![decided.verdict])) {
            Decision::Deny { reason } => (Stage::denied_at(&reason), reason),
            Decision::Permit { obligations } => {
                match crate::handler::discharge_plan(&obligations) {
                    Ok(()) => return self.admit(&grant, &sites, target, cited, guard),
                    Err(u) => (Stage::Policy, format!("unhonorable obligation: {}", u.0)),
                }
            }
        };
        refused(&grant, target, stage, reason, cited)
    }

    fn admit(
        &self,
        grant: &ProxyGrant,
        sites: &[Site],
        (host, port): (&str, u16),
        cited: Cited,
        mut guard: Guard,
    ) -> Answered {
        let screen = match (&grant.origin, self.web.as_deref()) {
            (GrantOrigin::Web(WebAction::Fetch), Some(web)) => {
                screen_for(sites, host, port).and_then(|_| screen_for(&web.sites, host, port))
            }
            _ => screen_for(sites, host, port),
        };
        let Some(screen) = screen else {
            let why = format!("{} is not one of the grant's sites", host_port(host, port));
            return refused(grant, (host, port), Stage::Site, why, cited);
        };
        let Some(ticket) = new_ticket() else {
            let why = "no ticket could be drawn".to_owned();
            return refused(grant, (host, port), Stage::Unavailable, why, cited);
        };
        if let Some(tripped) = guard.check() {
            let why = format!("stopped ({})", tripped.name());
            return refused(grant, (host, port), Stage::Stopped, why, cited);
        }
        let held = Ticket {
            invocation: grant.invocation,
            uid: grant.run_as_uid,
            origin: grant.origin.label(),
            cited,
            host: host.to_owned(),
            port,
            expires_at: grant.expires_at,
        };
        let mut record = held.outcome(
            ConnectionStatus::Admitted,
            &ticket,
            String::new(),
            (0, 0, 0),
        );
        record.audit.reason = None;
        Answered {
            reply: ProxyReply::Admit {
                ticket: ticket.clone(),
                capacity_key: grant.subject.clone(),
                expires_at_unix_ms: unix_ms(grant.expires_at),
                screen,
                attribution: format!(
                    "subject={}; invocation={}",
                    grant.subject,
                    grant.invocation.to_hex()
                ),
                scope: guard.scope().clone(),
            },
            record: Some(record),
            admitted: Some((ticket, held, guard)),
            taken: None,
            swept: Vec::new(),
        }
    }

    /// Holds `held` again after its record failed; once stopped it is not held, and the journal
    /// line that counts it is returned.
    fn hold_again(&self, key: String, held: Ticket) -> Option<String> {
        let mut tickets = self.tickets();
        if self.stopped.load(Ordering::Relaxed) {
            self.dropped_at_stop.fetch_add(1, Ordering::Relaxed);
            return unrecorded_line(1);
        }
        tickets.insert(key, held);
        None
    }

    fn hold_again_or_journal(&self, key: String, held: Ticket) {
        if let Some(line) = self.hold_again(key, held) {
            eprintln!("{line}");
        }
    }

    /// Counts a record that may still land and returns its journal line; its ticket is not
    /// held again.
    fn set_aside_unconfirmed(&self, ticket: &str) -> String {
        let n = self.set_aside.fetch_add(1, Ordering::Relaxed) + 1;
        set_aside_line(ticket, n)
    }

    fn not_recorded(&self, key: String, held: Ticket, e: &AuditError) {
        if matches!(e, AuditError::Unconfirmed(_)) {
            eprintln!("{}", self.set_aside_unconfirmed(&key));
        } else {
            eprintln!("maknaed: AUDIT WRITE FAILED on a proxy connection record: {e}");
            self.hold_again_or_journal(key, held);
        }
    }

    /// Records each swept ticket within one append bound; one not attempted, or refused by the
    /// sink, is held again.
    pub(crate) async fn record_swept<E: AuditEmit + Send + Sync>(
        &self,
        swept: Vec<(String, Ticket)>,
        trail: &ProxyTrail<E>,
    ) {
        let deadline = std::time::Instant::now() + trail.append_bound;
        for (key, held) in swept {
            let bound = deadline.saturating_duration_since(std::time::Instant::now());
            if bound.is_zero() {
                self.hold_again_or_journal(key, held);
                continue;
            }
            let recorded = held.closed(&key, EXPIRED_UNREPORTED.into(), (0, 0, 0));
            if let Err(e) = trail.record_within(recorded, bound).await {
                self.not_recorded(key, held, &e);
            }
        }
    }

    /// Appends the record, then holds an admitted ticket; a record that is not durable turns
    /// the reply into a refusal and holds nothing. The swept tickets are left to
    /// [`Self::record_swept`].
    pub(crate) async fn settle<E: AuditEmit + Send + Sync>(
        &self,
        answered: Answered,
        trail: &ProxyTrail<E>,
    ) -> ProxyReply {
        let Answered {
            reply,
            record,
            admitted,
            taken,
            ..
        } = answered;
        if let Some(recorded) = record {
            if let Err(e) = trail.record(recorded).await {
                match taken {
                    Some((key, held)) => self.not_recorded(key, held, &e),
                    None => {
                        eprintln!("maknaed: AUDIT WRITE FAILED on a proxy connection record: {e}");
                    }
                }
                return ProxyReply::Refuse {
                    status: UNAVAILABLE,
                    reason: "the connection could not be recorded".into(),
                };
            }
        }
        if let Some((ticket, held, mut guard)) = admitted {
            if let Some(tripped) = guard.check() {
                let recorded =
                    held.closed(&ticket, format!("stopped ({})", tripped.name()), (0, 0, 0));
                if let Err(e) = trail.record(recorded).await {
                    self.dropped_at_stop.fetch_add(1, Ordering::Relaxed);
                    eprintln!("maknaed: AUDIT WRITE FAILED on a proxy connection record: {e}");
                }
                return ProxyReply::Refuse {
                    status: FORBIDDEN,
                    reason: Stage::Stopped.shown().into(),
                };
            }
            {
                let mut tickets = self.tickets();
                if !self.stopped.load(Ordering::Relaxed) {
                    tickets.insert(ticket, held);
                    return reply;
                }
            }
            let recorded = held.closed(&ticket, STOPPED.into(), (0, 0, 0));
            if let Err(e) = trail.record(recorded).await {
                self.dropped_at_stop.fetch_add(1, Ordering::Relaxed);
                eprintln!("maknaed: AUDIT WRITE FAILED on a proxy connection record: {e}");
            }
            return ProxyReply::Refuse {
                status: UNAVAILABLE,
                reason: STOPPED.into(),
            };
        }
        reply
    }
}

/// Where a proxy connection's records go, and what they say of the socket.
pub(crate) struct ProxyTrail<E> {
    pub(crate) emit: Arc<E>,
    pub(crate) host: String,
    pub(crate) socket: String,
    pub(crate) proxy_uid: u32,
    pub(crate) au3_1: serde_json::Value,
    pub(crate) session_ids: Arc<SessionIds>,
    pub(crate) append_bound: Duration,
}

impl<E: AuditEmit + Send + Sync> ProxyTrail<E> {
    async fn record(&self, recorded: Recorded) -> Result<(), AuditError> {
        self.record_within(recorded, self.append_bound).await
    }

    async fn record_within(&self, recorded: Recorded, bound: Duration) -> Result<(), AuditError> {
        let seq = maknae_audit_append::Seq::new();
        let facts = crate::run::ConnectionRecordFacts {
            host: &self.host,
            socket: &self.socket,
            peer_uid: self.proxy_uid,
            peer_user: Some(MAKNAE_PROXY_ACCOUNT),
            session_id: self.session_ids.next_session(),
            seq: seq.next(),
            au3_1: &self.au3_1,
        };
        let rec = crate::run::connection_record(&facts, &recorded);
        self.emit.emit_within(&rec, bound).await
    }
}

async fn read_frame<S: AsyncReadExt + Unpin>(
    stream: &mut S,
) -> Option<maknae_io::Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).await.ok()?;
    let n = usize::try_from(u32::from_be_bytes(len)).ok()?;
    if n > PROXY_FRAME_MAX {
        return None;
    }
    let mut body = maknae_io::Zeroizing::new(vec![0u8; n]);
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn write_reply<S: AsyncWriteExt + Unpin>(stream: &mut S, reply: &ProxyReply) -> Option<()> {
    let body = encode_proxy_reply(reply).ok()?;
    let len = u32::try_from(body.len()).ok()?.to_be_bytes();
    stream.write_all(&len).await.ok()?;
    stream.write_all(&body).await.ok()?;
    stream.flush().await.ok()
}

/// One connection: closed unread unless its peer is the proxy's uid, then one frame and one
/// reply, each within `io_bound`; the tickets its decide swept are recorded after the reply.
pub(crate) async fn serve_connection<P, E>(
    mut stream: tokio::net::UnixStream,
    channel: &ProxyChannel<P>,
    trail: &ProxyTrail<E>,
    io_bound: Duration,
) where
    P: DecidesPinned + Send + Sync + 'static,
    E: AuditEmit + Send + Sync,
{
    if !matches!(
        maknae_io::peer_identity::peer_uid_is(&stream, trail.proxy_uid),
        Ok(true)
    ) {
        return;
    }
    let Ok(Some(body)) = tokio::time::timeout(io_bound, read_frame(&mut stream)).await else {
        return;
    };
    let mut answered = match decode_proxy_frame(&body) {
        Ok(frame) => {
            drop(body);
            channel.answer(frame, SystemTime::now()).await
        }
        Err(_) => frame_refusal("malformed frame", None),
    };
    let swept = std::mem::take(&mut answered.swept);
    let reply = channel.settle(answered, trail).await;
    let _ = tokio::time::timeout(io_bound, write_reply(&mut stream, &reply)).await;
    drop(stream);
    channel.record_swept(swept, trail).await;
}

/// Serves `listener` until the task is aborted, at most `capacity` connections at once.
pub(crate) async fn serve_proxy<P, E>(
    listener: tokio::net::UnixListener,
    channel: Arc<ProxyChannel<P>>,
    trail: Arc<ProxyTrail<E>>,
    io_bound: Duration,
    capacity: usize,
) where
    P: DecidesPinned + Send + Sync + 'static,
    E: AuditEmit + Send + Sync + 'static,
{
    let permits = Arc::new(tokio::sync::Semaphore::new(capacity));
    loop {
        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_BACKOFF).await;
            continue;
        };
        let (channel, trail) = (Arc::clone(&channel), Arc::clone(&trail));
        tokio::spawn(async move {
            serve_connection(stream, &channel, &trail, io_bound).await;
            drop(permit);
        });
    }
}

/// The proxy socket's serve task, and the channel and trail its stop records through.
pub(crate) struct ProxyServing<P, E> {
    pub(crate) task: tokio::task::JoinHandle<()>,
    pub(crate) channel: Arc<ProxyChannel<P>>,
    pub(crate) trail: Arc<ProxyTrail<E>>,
}

impl<P, E> ProxyServing<P, E>
where
    P: DecidesPinned + Send + Sync + 'static,
    E: AuditEmit + Send + Sync,
{
    /// Records every held ticket's outcome as not observed, then stops serving.
    pub(crate) async fn stop(self) {
        self.channel.stop(&self.trail).await;
        self.task.abort();
    }
}

/// The listener's account, or why the socket is not bound.
pub(crate) fn proxy_account(
    lookup: impl FnOnce(&str) -> Result<Option<maknae_config::ReaderAccount>, String>,
) -> Result<maknae_config::ReaderAccount, String> {
    match lookup(MAKNAE_PROXY_ACCOUNT) {
        Ok(Some(account)) => Ok(account),
        Ok(None) => Err(format!(
            "the proxy's account '{MAKNAE_PROXY_ACCOUNT}' does not exist on this host"
        )),
        Err(e) => Err(format!("the proxy's account could not be resolved: {e}")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_fixtures::{shipped_composition_with, DirGuard};
    use maknae_audit_append::AuditRecord;
    use maknae_authz_basic::HermeticAuthorizer;
    use maknae_proto::desired::{Resource, WorkScope};
    use maknae_security::{guarded_decide_cited, Authorizer, Decided, Verdict};
    use std::time::UNIX_EPOCH;

    type Pdp = crate::composition::Composition<HermeticAuthorizer>;

    const SUBJECT: &str = "sentinel-566-proxy-subject";
    const ENTRY: &str = "sentinel-566-fetch";

    fn entry_yaml(name: &str, extra: &str) -> String {
        format!(
            "schema_version: 1\ntools:\n  {name}:\n    executes_workspace: false\n    image: {{ ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }}\n    output_to_model: redacted\n{extra}    commands:\n      echo: {{ subcommands: [\"hi *\"] }}\n"
        )
    }

    fn tools_yaml(sites: &[&str]) -> String {
        let listed: Vec<String> = sites.iter().map(|s| format!("\"{s}\"")).collect();
        let network = format!(
            "    network: {{ via: maknae-proxy, sites: [{}] }}\n",
            listed.join(", ")
        );
        entry_yaml(ENTRY, &network)
    }

    const GRANTED: [&str; 3] = ["example.com", "[2001:db8::1]", "192.0.2.7:8443"];

    fn catalog(sites: &[&str]) -> ToolsCatalog {
        ToolsCatalog::parse_with(&tools_yaml(sites), &maknae_config::GrammarSet::empty()).unwrap()
    }
    const USER_BINDINGS: &str = "schema_version: 1\nbindings:\n  user: [\"nobody\"]\n";

    fn nobody() -> u32 {
        nix::unistd::User::from_name("nobody")
            .unwrap()
            .expect("the nobody account exists on every supported host")
            .uid
            .as_raw()
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn now() -> SystemTime {
        at(1_000)
    }

    fn grant() -> ProxyGrant {
        ProxyGrant {
            invocation: InvocationId([0x56; 16]),
            origin: GrantOrigin::Tool(ENTRY.into()),
            subject: SUBJECT.into(),
            role: "user".into(),
            stamp: GrantStamp::Client,
            lane: maknae_security::Lane::Local,
            run_as_uid: nobody(),
            since: 0,
            sites: GRANTED.iter().map(|s| Site::parse(s).unwrap()).collect(),
            expires_at: at(2_000),
        }
    }

    struct Fixture {
        _guard: DirGuard,
        pdp: Arc<Pdp>,
        identities: Arc<ProxyIdentities>,
        channel: ProxyChannel<Pdp>,
        desired: Arc<crate::desired::Desired>,
        tasks: Arc<crate::task::TaskStore>,
        view: Arc<crate::test_fixtures::Swap>,
    }

    fn hobi() -> maknae_config::AgentId {
        maknae_config::AgentId::parse("hobi").unwrap()
    }

    fn enrolled() -> crate::enrollment::FixedEnrollment {
        crate::enrollment::FixedEnrollment([(hobi(), 2001)].into())
    }

    impl Fixture {
        /// A grant for hobi at uid 2001, citing a task working in the fixture's store.
        fn agents_grant(&self) -> (ProxyGrant, crate::task::CitedTask) {
            let cited = crate::test_fixtures::cited_task_in(&self.tasks, "hobi", 2001, Vec::new());
            let mut g = grant();
            g.run_as_uid = 2001;
            g.stamp = GrantStamp::Agent {
                agent: hobi(),
                task: Some(crate::handler::TaskStamp::of(&cited)),
            };
            (g, cited)
        }
    }

    fn install_tools(f: &Fixture, body: &str) {
        use maknae_authz_basic::Baseline;
        crate::test_fixtures::write_tools(&f._guard.0, body);
        let basic = f.pdp.baseline();
        basic.install(basic.compile_from_file().unwrap());
    }

    fn fixture(bindings: &str) -> Fixture {
        fixture_web(bindings, None)
    }

    fn fixture_web(bindings: &str, web: Option<WebConfig>) -> Fixture {
        let (guard, pdp) = shipped_composition_with("", Some(bindings));
        crate::test_fixtures::write_tools(&guard.0, &tools_yaml(&GRANTED));
        {
            use maknae_authz_basic::Baseline;
            let basic = pdp.baseline();
            basic.install(basic.compile_from_file().unwrap());
        }
        let pdp = Arc::new(pdp);
        let identities = Arc::new(ProxyIdentities::new(64, 64));
        let desired = crate::desired::Desired::in_memory(1).unwrap();
        let tasks = Arc::new(crate::task::TaskStore::new().with_cut_log(desired.clone()));
        let view = Arc::new(crate::test_fixtures::Swap::over(enrolled()));
        let channel = ProxyChannel::new(
            Arc::clone(&pdp),
            Arc::clone(&identities),
            web.map(Arc::new),
            Duration::from_secs(5),
            Guards::new(Arc::clone(&desired), Arc::clone(&tasks), view.clone()),
        );
        Fixture {
            _guard: guard,
            pdp,
            identities,
            channel,
            desired,
            tasks,
            view,
        }
    }

    fn decide(
        identity: &ProxyIdentityHex,
        host: &str,
        port: u16,
        peer_uid: Option<u32>,
        method: ProxyMethod,
    ) -> ProxyFrame {
        ProxyFrame::Decide {
            identity: identity.clone(),
            host: host.into(),
            port,
            peer_uid,
            method,
        }
    }

    fn connect(identity: &ProxyIdentityHex, host: &str, port: u16) -> ProxyFrame {
        decide(identity, host, port, Some(nobody()), ProxyMethod::Connect)
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<AuditRecord>>);

    impl AuditEmit for Recorder {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            self.0.lock().unwrap().push(rec.clone());
            async { Ok(()) }
        }
    }

    struct Refuses;

    impl AuditEmit for Refuses {
        async fn emit(&self, _: &AuditRecord) -> Result<(), maknae_audit_append::AuditError> {
            Err(maknae_audit_append::AuditError::WritePrimary("full".into()))
        }
    }

    fn trail<E>(emit: E, proxy_uid: u32) -> ProxyTrail<E> {
        ProxyTrail {
            emit: Arc::new(emit),
            host: "host-566".into(),
            socket: "/run/maknae/proxy.sock".into(),
            proxy_uid,
            au3_1: serde_json::json!({}),
            session_ids: Arc::new(SessionIds::new()),
            append_bound: Duration::from_secs(5),
        }
    }

    fn refusal(a: &Answered) -> (u16, &str, &str) {
        let ProxyReply::Refuse { status, reason } = &a.reply else {
            panic!("not a refusal: {a:?}");
        };
        let audit = &a.record.as_ref().expect("a refusal is recorded").audit;
        let shown = if *status == 503 {
            "unavailable"
        } else {
            "not permitted"
        };
        assert_eq!(reason, shown, "{a:?}");
        (
            *status,
            audit.stage.as_deref().unwrap(),
            audit.reason.as_deref().unwrap(),
        )
    }

    fn parsed(body: &str) -> ToolsCatalog {
        ToolsCatalog::parse_with(body, &maknae_config::GrammarSet::empty()).unwrap()
    }

    #[test]
    fn only_the_grants_sites_the_installed_entry_still_names_are_asked() {
        let granted = grant().sites;
        let asked = |c: &ToolsCatalog, entry: &str| -> Vec<String> {
            installed_sites(c, None, &GrantOrigin::Tool(entry.into()), &granted)
                .iter()
                .map(Site::canonical)
                .collect()
        };
        assert_eq!(asked(&catalog(&GRANTED), ENTRY), GRANTED);
        assert_eq!(
            asked(&catalog(&["EXAMPLE.com", "extra.example"]), ENTRY),
            ["example.com"]
        );
        assert!(asked(&catalog(&GRANTED), "sentinel-566-other").is_empty());
        let none = parsed(&entry_yaml(ENTRY, "    network: none\n"));
        assert!(none.entry(ENTRY).is_some());
        assert!(asked(&none, ENTRY).is_empty());
        let off = parsed(&entry_yaml(ENTRY, "    enabled: false\n"));
        assert!(off.entry(ENTRY).is_none());
        assert!(asked(&off, ENTRY).is_empty());
    }

    const REF: &str =
        "registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn pull_origin(entry: &str) -> GrantOrigin {
        GrantOrigin::Pull {
            entry: entry.into(),
            image_ref: REF.into(),
        }
    }

    fn pull_sites() -> Vec<Site> {
        ["*", "harbor.lab:5000"]
            .iter()
            .map(|s| Site::parse(s).unwrap())
            .collect()
    }

    fn pull_grant() -> ProxyGrant {
        ProxyGrant {
            origin: pull_origin(ENTRY),
            sites: pull_sites(),
            ..grant()
        }
    }

    #[test]
    fn installed_sites_for_a_pull_is_its_own_sites_while_the_entry_and_ref_are_unchanged() {
        let granted = pull_sites();
        let none = parsed(&entry_yaml(ENTRY, "    network: none\n"));
        for installed in [catalog(&GRANTED), catalog(&["elsewhere.example"]), none] {
            assert_eq!(
                installed_sites(&installed, None, &pull_origin(ENTRY), &granted),
                granted
            );
        }
    }

    #[test]
    fn installed_sites_for_a_pull_is_empty_once_the_ref_changes() {
        let moved = tools_yaml(&GRANTED).replace(
            REF,
            "registry.example/x@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        );
        assert!(
            installed_sites(&parsed(&moved), None, &pull_origin(ENTRY), &pull_sites()).is_empty()
        );
    }

    #[test]
    fn installed_sites_for_a_pull_is_empty_once_the_entry_is_removed() {
        for body in [
            entry_yaml("sentinel-808-other", ""),
            entry_yaml(ENTRY, "    enabled: false\n"),
        ] {
            let installed = parsed(&body);
            assert!(
                installed_sites(&installed, None, &pull_origin(ENTRY), &pull_sites()).is_empty()
            );
        }
    }

    #[tokio::test]
    async fn a_pull_connect_with_another_peer_uid_is_refused() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(pull_grant(), now()).unwrap();
        let ok = f
            .channel
            .answer(connect(&identity, "harbor.lab", 5000), now())
            .await;
        assert!(matches!(ok.reply, ProxyReply::Admit { .. }), "{ok:?}");
        let other = decide(
            &identity,
            "harbor.lab",
            5000,
            Some(nobody() + 1),
            ProxyMethod::Connect,
        );
        let a = f.channel.answer(other, now()).await;
        assert_eq!(
            refusal(&a),
            (
                403,
                Stage::Peer.as_str(),
                "the connecting uid is not the grant's (mismatch)"
            )
        );
    }

    #[tokio::test]
    async fn a_pull_grant_ends_when_its_entry_moves_to_another_ref() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(pull_grant(), now()).unwrap();
        install_tools(
            &f,
            &tools_yaml(&GRANTED).replace(
                REF,
                "registry.example/x@sha256:2222222222222222222222222222222222222222222222222222222222222222",
            ),
        );
        let a = f
            .channel
            .answer(connect(&identity, "cdn.example", 443), now())
            .await;
        assert_eq!(
            refusal(&a),
            (
                403,
                "site",
                "net.connect: cdn.example:443 is not one of the grant's sites"
            )
        );
    }

    #[tokio::test]
    async fn the_pull_audit_record_names_its_origin() {
        let f = fixture(USER_BINDINGS);
        let rec = trail(Recorder::default(), 4242);
        let pull = f.identities.mint(pull_grant(), now()).unwrap();
        let tool = f.identities.mint(grant(), now()).unwrap();
        for frame in [
            connect(&pull, "cdn.example", 443),
            connect(&pull, "harbor.lab", 5001),
            connect(&tool, "example.com", 443),
        ] {
            let a = f.channel.answer(frame, now()).await;
            f.channel.settle(a, &rec).await;
        }
        f.channel.stop(&rec).await;
        let records = rec.emit.0.lock().unwrap().clone();
        let mut shown: Vec<(&str, Option<&str>)> = records
            .iter()
            .map(|r| {
                (
                    r.action.as_str(),
                    r.connection.as_ref().unwrap().origin.as_deref(),
                )
            })
            .collect();
        shown[3..].sort();
        assert_eq!(
            shown,
            [
                ("proxy.connection.admitted", Some("pull")),
                ("proxy.connection.refused", Some("pull")),
                ("proxy.connection.admitted", Some("tool")),
                ("proxy.connection.unobserved", Some("pull")),
                ("proxy.connection.unobserved", Some("tool")),
            ]
        );
    }

    #[tokio::test]
    async fn a_site_or_entry_withdrawn_from_the_installed_tools_yaml_refuses_the_next_decide() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let ask = |host: &'static str| f.channel.answer(connect(&identity, host, 443), now());
        assert!(matches!(
            ask("example.com").await.reply,
            ProxyReply::Admit { .. }
        ));
        install_tools(&f, &tools_yaml(&["[2001:db8::1]", "192.0.2.7:8443"]));
        let a = ask("example.com").await;
        assert_eq!(
            refusal(&a),
            (
                403,
                "site",
                "net.connect: example.com:443 is not one of the grant's sites"
            )
        );
        assert!(matches!(
            ask("2001:db8::1").await.reply,
            ProxyReply::Admit { .. }
        ));
        for (tag, body) in [
            ("removed", entry_yaml("sentinel-566-other", "")),
            ("disabled", entry_yaml(ENTRY, "    enabled: false\n")),
            ("unrouted", entry_yaml(ENTRY, "    network: none\n")),
        ] {
            install_tools(&f, &body);
            let a = ask("2001:db8::1").await;
            assert_eq!(
                refusal(&a),
                (
                    403,
                    "site",
                    "net.connect: [2001:db8::1]:443 is not one of the grant's sites"
                ),
                "{tag}"
            );
        }
    }

    #[test]
    fn an_ipv6_host_is_bracketed_and_a_name_or_v4_is_not() {
        assert_eq!(host_port("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(host_port("example.com", 80), "example.com:80");
        assert_eq!(host_port("192.0.2.7", 8443), "192.0.2.7:8443");
    }

    #[test]
    fn the_screen_follows_the_first_site_that_allows_the_target() {
        let sites = grant().sites;
        assert_eq!(
            screen_for(&sites, "example.com", 443),
            Some(ScreenRule::Named)
        );
        assert_eq!(
            screen_for(&sites, "2001:db8::1", 443),
            Some(ScreenRule::Literal("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(
            screen_for(&sites, "192.0.2.7", 8443),
            Some(ScreenRule::Literal("192.0.2.7".parse().unwrap()))
        );
        assert_eq!(screen_for(&sites, "example.com", 8080), None);
    }

    #[test]
    fn a_star_site_screens_every_host_as_named() {
        let sites = [Site::parse("*").unwrap()];
        for host in [
            "example.com",
            "192.0.2.7",
            "2001:db8::1",
            "127.0.0.1",
            "169.254.169.254",
        ] {
            assert_eq!(
                screen_for(&sites, host, 443),
                Some(ScreenRule::Named),
                "{host}"
            );
        }
        assert_eq!(screen_for(&sites, "example.com", 8443), None);
    }

    #[test]
    fn a_specific_site_wins_over_star_in_either_order() {
        let sites =
            |list: &[&str]| -> Vec<Site> { list.iter().map(|t| Site::parse(t).unwrap()).collect() };
        let loopback = Some(ScreenRule::Literal("127.0.0.1".parse().unwrap()));
        for list in [["*", "127.0.0.1"], ["127.0.0.1", "*"]] {
            assert_eq!(
                screen_for(&sites(&list), "127.0.0.1", 443),
                loopback,
                "{list:?}"
            );
        }
        for list in [["*", "example.com"], ["example.com", "*"]] {
            assert_eq!(
                screen_for(&sites(&list), "192.0.2.7", 443),
                Some(ScreenRule::Named),
                "{list:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_web_fetch_under_star_screens_a_literal_url_host_as_named() {
        let web = |sites: &[&str]| WebConfig {
            proxy: "127.0.0.1:8899".parse().unwrap(),
            sites: sites.iter().map(|t| Site::parse(t).unwrap()).collect(),
            max_bytes: 1,
            timeout_ms: 1,
            search: None,
        };
        let fetch = |host: &str| {
            let mut g = grant();
            g.origin = GrantOrigin::Web(WebAction::Fetch);
            g.sites = vec![Site::parse(&format!("{host}:80")).unwrap()];
            g
        };
        let screen = |a: &Answered| match &a.reply {
            ProxyReply::Admit { screen, .. } => *screen,
            other => panic!("not admitted: {other:?}"),
        };
        let f = fixture_web(USER_BINDINGS, Some(web(&["*"])));
        for host in ["169.254.169.254", "127.0.0.1"] {
            let identity = f.identities.mint(fetch(host), now()).unwrap();
            let a = f.channel.answer(connect(&identity, host, 80), now()).await;
            assert_eq!(screen(&a), ScreenRule::Named, "{host}");
        }
        let f = fixture_web(USER_BINDINGS, Some(web(&["192.0.2.7"])));
        let identity = f.identities.mint(fetch("192.0.2.7"), now()).unwrap();
        let a = f
            .channel
            .answer(connect(&identity, "192.0.2.7", 80), now())
            .await;
        assert_eq!(
            screen(&a),
            ScreenRule::Literal("192.0.2.7".parse().unwrap())
        );
    }

    #[test]
    fn the_request_carries_the_grants_subject_and_the_stamped_bag() {
        let mut g = grant();
        g.lane = maknae_security::Lane::Remote;
        let r = connect_request(
            &g,
            &grant().sites,
            "[2001:db8::1]:443",
            ProxyMethod::Forward,
            "match",
        );
        assert_eq!(r.action.0, "net.connect");
        assert_eq!(
            r.subject.0.get("uid"),
            Some(&AttrValue::Int(i64::from(nobody())))
        );
        assert_eq!(
            r.subject.0.str(maknae_security::SUBJECT_CHANNEL),
            Some(maknae_security::CHANNEL_CLIENT)
        );
        let bag = &r.resource.0;
        assert_eq!(
            bag.str(maknae_security::RESOURCE_NET_TARGET),
            Some("[2001:db8::1]:443")
        );
        assert_eq!(
            bag.str(maknae_security::RESOURCE_NET_METHOD),
            Some("forward")
        );
        assert_eq!(bag.str(maknae_security::RESOURCE_NET_PEER), Some("match"));
        assert_eq!(
            bag.str(maknae_security::RESOURCE_NET_GRANT_ACTION),
            Some("tool.invoke")
        );
        for (web, action) in [
            (WebAction::Fetch, "web.fetch"),
            (WebAction::Search, "web.search"),
        ] {
            let mut g = grant();
            g.origin = GrantOrigin::Web(web);
            let r = connect_request(&g, &[], "a:1", ProxyMethod::Connect, "match");
            assert_eq!(
                r.resource.0.str(maknae_security::RESOURCE_NET_GRANT_ACTION),
                Some(action)
            );
        }
        let sites: Vec<&str> = bag
            .set_of(maknae_security::RESOURCE_NET_SITES)
            .unwrap()
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(sites, ["192.0.2.7:8443", "[2001:db8::1]", "example.com"]);
        assert_eq!(
            r.context.0.str(maknae_security::CONTEXT_DAC_LANE),
            Some("remote")
        );
        assert_eq!(
            connect_request(
                &grant(),
                &grant().sites,
                "a:1",
                ProxyMethod::Connect,
                "unknown"
            )
            .resource
            .0
            .str(maknae_security::RESOURCE_NET_METHOD),
            Some("connect")
        );
    }

    #[test]
    fn an_agents_grant_is_asked_on_the_agent_channel() {
        let agent = maknae_config::AgentId::parse("hobi").unwrap();
        let mut g = grant();
        g.stamp = GrantStamp::Agent { agent, task: None };
        let r = connect_request(
            &g,
            &grant().sites,
            "example.com:443",
            ProxyMethod::Connect,
            "match",
        );
        assert_eq!(
            r.subject.0.str(maknae_security::SUBJECT_CHANNEL),
            Some(maknae_security::CHANNEL_AGENT)
        );
        assert_eq!(
            r.subject.0.str(maknae_security::SUBJECT_AGENT),
            Some("hobi")
        );
    }

    #[test]
    fn the_peer_is_compared_with_the_grants_uid() {
        assert_eq!(peer_of(Some(7), 7), "match");
        assert_eq!(peer_of(Some(8), 7), "mismatch");
        assert_eq!(peer_of(None, 7), "unknown");
        assert!(peer_admitted("match"));
        assert!(!peer_admitted("mismatch"));
        assert_eq!(peer_admitted("unknown"), !cfg!(target_os = "linux"));
        assert!(!peer_admitted("matched"));
    }

    #[test]
    fn the_mandatory_operands_abstain_on_net_connect() {
        let f = fixture(USER_BINDINGS);
        let agent = maknae_config::AgentId::parse("hobi").unwrap();
        let task = crate::handler::TaskStamp {
            id: maknae_proto::TaskId([1; 16]),
            tasker: "users/1001".into(),
            root: "users/1001".into(),
            start: 0,
            run: 1,
        };
        let mut g = grant();
        g.run_as_uid = 2001;
        g.stamp = GrantStamp::Agent {
            agent,
            task: Some(task),
        };
        for r in [
            connect_request(
                &grant(),
                &grant().sites,
                "example.com:443",
                ProxyMethod::Connect,
                "match",
            ),
            connect_request(
                &g,
                &grant().sites,
                "example.com:443",
                ProxyMethod::Connect,
                "match",
            ),
        ] {
            let sensitive = f.pdp.sensitive_now();
            let operands: [&dyn Authorizer; 3] = [
                f.pdp.ceiling(),
                &crate::sensitive_authz::SensitiveAuthorizer::new(&sensitive),
                &crate::partition_authz::PartitionOperand,
            ];
            for op in operands {
                assert!(
                    matches!(op.decide(&r), Verdict::NotApplicable { .. }),
                    "{:?}",
                    op.decide(&r)
                );
            }
            assert!(matches!(
                finalize(combine(vec![guarded_decide_cited(&*f.pdp, &r).verdict])),
                Decision::Permit { .. }
            ));
        }
    }

    #[tokio::test]
    async fn an_unknown_or_expired_identity_is_challenged_counted_and_never_recorded() {
        let f = fixture(USER_BINDINGS);
        let live = f.identities.mint(grant(), now()).unwrap();
        let stranger = ProxyIdentities::new(64, 64).mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        for (identity, when) in [(&stranger, now()), (&live, at(2_000)), (&live, at(3_000))] {
            let answered = f
                .channel
                .answer(connect(identity, "example.com", 443), when)
                .await;
            assert_eq!(answered.reply, ProxyReply::Challenge);
            assert_eq!(answered.record, None);
            assert_eq!(
                f.channel.settle(answered, &rec).await,
                ProxyReply::Challenge
            );
        }
        assert_eq!(f.channel.challenged(), 3);
        assert!(rec.emit.0.lock().unwrap().is_empty());
        assert_eq!(f.channel.tickets_held(), 0);
    }

    #[tokio::test]
    async fn a_restarted_store_challenges_every_identity_it_did_not_mint() {
        let before = fixture(USER_BINDINGS);
        let identity = before.identities.mint(grant(), now()).unwrap();
        let after = fixture(USER_BINDINGS);
        assert_eq!(
            after
                .channel
                .answer(connect(&identity, "example.com", 443), now())
                .await
                .reply,
            ProxyReply::Challenge
        );
        assert_eq!(after.channel.challenged(), 1);
    }

    #[tokio::test]
    async fn a_connecting_uid_that_is_not_the_grants_is_refused_at_the_peer() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let other = decide(
            &identity,
            "example.com",
            443,
            Some(nobody() + 1),
            ProxyMethod::Connect,
        );
        let a = f.channel.answer(other, now()).await;
        assert_eq!(
            refusal(&a),
            (
                403,
                "peer",
                "the connecting uid is not the grant's (mismatch)"
            )
        );
        let none = decide(&identity, "example.com", 443, None, ProxyMethod::Connect);
        let a = f.channel.answer(none, now()).await;
        if cfg!(target_os = "linux") {
            assert_eq!(
                refusal(&a),
                (
                    403,
                    "peer",
                    "the connecting uid is not the grant's (unknown)"
                )
            );
        } else {
            assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
        }
    }

    #[tokio::test]
    async fn a_target_no_site_allows_is_refused_at_the_site() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        for (host, port) in [
            ("evil.example", 443),
            ("example.com", 8080),
            ("192.0.2.7", 443),
        ] {
            let a = f
                .channel
                .answer(connect(&identity, host, port), now())
                .await;
            let target = host_port(host, port);
            assert_eq!(
                refusal(&a),
                (
                    403,
                    "site",
                    format!("net.connect: {target} is not one of the grant's sites").as_str()
                ),
                "{target}"
            );
            assert_eq!(a.record.unwrap().posture, "unauthorized");
        }
    }

    async fn admitted_scope(f: &Fixture, g: ProxyGrant, peer: u32) -> WorkScope {
        let identity = f.identities.mint(g, now()).unwrap();
        let frame = decide(
            &identity,
            "example.com",
            443,
            Some(peer),
            ProxyMethod::Connect,
        );
        let a = f.channel.answer(frame, now()).await;
        let ProxyReply::Admit { scope, .. } = &a.reply else {
            panic!("not admitted: {a:?}");
        };
        scope.clone()
    }

    #[tokio::test]
    async fn an_admission_names_the_grants_uid_agent_task_and_run() {
        let f = fixture(USER_BINDINGS);
        let (g, cited) = f.agents_grant();
        assert_eq!(
            admitted_scope(&f, g, 2001).await,
            WorkScope {
                uid: 2001,
                agent: Some("hobi".into()),
                task: Some(maknae_proto::desired::TaskRun {
                    task: cited.signed.task.task_id,
                    run: cited.run,
                }),
                since: 0,
            }
        );
    }

    #[tokio::test]
    async fn a_proxy_connection_under_a_working_runs_grant_is_admitted() {
        let f = fixture(USER_BINDINGS);
        let (g, _cited) = f.agents_grant();
        let identity = f.identities.mint(g, now()).unwrap();
        let frame = decide(
            &identity,
            "example.com",
            443,
            Some(2001),
            ProxyMethod::Connect,
        );
        let a = f.channel.answer(frame, now()).await;
        assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
    }

    #[tokio::test]
    async fn a_proxy_connection_under_a_grant_whose_run_was_cut_and_retired_is_refused_at_stopped()
    {
        let f = fixture(USER_BINDINGS);
        let (g, cited) = f.agents_grant();
        let identity = f.identities.mint(g, now()).unwrap();
        f.tasks
            .stop(&cited.signed.task.task_id, &maknae_proto::Tasker::Uid(1000))
            .unwrap();
        f.desired.refresh(&f.tasks, &enrolled());
        assert!(
            f.desired.kernel().borrow().is_empty(),
            "the cut has retired"
        );
        let frame = decide(
            &identity,
            "example.com",
            443,
            Some(2001),
            ProxyMethod::Connect,
        );
        let a = f.channel.answer(frame, now()).await;
        assert_eq!(refusal(&a), (403, "stopped", "stopped (task-closed)"));
        assert_eq!(a.record.unwrap().posture, "unauthorized");
        assert!(a.admitted.is_none());
    }

    #[tokio::test]
    async fn a_proxy_connection_under_a_contained_persons_grant_is_refused() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        f.view
            .set(crate::enrollment::Containing(enrolled(), [nobody()].into()));
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert_eq!(refusal(&a), (403, "stopped", "stopped (control-stop-user)"));
        f.view.set(enrolled());
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
    }

    #[tokio::test]
    async fn a_connection_under_a_grant_minted_before_the_stop_is_refused_after_it() {
        let f = fixture(USER_BINDINGS);
        let mut before = grant();
        before.since = f.desired.since();
        let old = f.identities.mint(before, now()).unwrap();
        let stop = f.desired.stop_person(
            &f.tasks,
            &enrolled(),
            nobody(),
            &[],
            maknae_proto::launch::MAX_OBLIGATION_SPAN,
            crate::desired::Initiator::Person,
            &crate::desired::wall_ms,
        );
        f.desired.save().unwrap();
        f.desired.refresh(&f.tasks, &enrolled());
        let entry = Resource::UserWork {
            uid: nobody(),
            through: stop.through,
        };
        assert_eq!(*f.desired.kernel().borrow().as_ref(), [entry]);
        let a = f
            .channel
            .answer(connect(&old, "example.com", 443), now())
            .await;
        assert_eq!(
            refusal(&a),
            (403, "stopped", "stopped (control-stop-user-work)")
        );
        assert!(a.admitted.is_none());
        let mut after = grant();
        after.invocation = InvocationId([0x57; 16]);
        after.since = f.desired.since();
        assert!(after.since > stop.through);
        let new = f.identities.mint(after, now()).unwrap();
        let a = f
            .channel
            .answer(connect(&new, "example.com", 443), now())
            .await;
        assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
    }

    #[tokio::test]
    async fn every_connection_under_a_grant_is_stamped_with_the_grants_since() {
        let f = fixture(USER_BINDINGS);
        let (mut g, _cited) = f.agents_grant();
        g.since = 41;
        assert_eq!(admitted_scope(&f, g, 2001).await.since, 41);
    }

    #[test]
    fn each_proxy_stage_has_its_name() {
        let g = grant();
        for (stage, name, shown, status, posture) in [
            (
                Stage::Peer,
                "peer",
                "not permitted",
                FORBIDDEN,
                "unauthorized",
            ),
            (
                Stage::Grant,
                "grant",
                "not permitted",
                FORBIDDEN,
                "unauthorized",
            ),
            (
                Stage::Site,
                "site",
                "not permitted",
                FORBIDDEN,
                "unauthorized",
            ),
            (
                Stage::Policy,
                "policy",
                "not permitted",
                FORBIDDEN,
                "unauthorized",
            ),
            (
                Stage::Stopped,
                "stopped",
                "not permitted",
                FORBIDDEN,
                "unauthorized",
            ),
            (
                Stage::Unavailable,
                "unavailable",
                "unavailable",
                UNAVAILABLE,
                "unavailable",
            ),
            (
                Stage::Frame,
                "frame",
                "not permitted",
                MALFORMED,
                "unauthorized",
            ),
        ] {
            assert_eq!((stage.as_str(), stage.shown()), (name, shown));
            let a = refused(
                &g,
                ("example.com", 443),
                stage,
                String::new(),
                Cited::default(),
            );
            let ProxyReply::Refuse { status: got, .. } = a.reply else {
                panic!("not a refusal");
            };
            assert_eq!(
                (got, a.record.unwrap().posture),
                (status, posture),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_client_grants_admission_names_no_agent() {
        let f = fixture(USER_BINDINGS);
        assert_eq!(
            admitted_scope(&f, grant(), nobody()).await,
            WorkScope {
                uid: nobody(),
                agent: None,
                task: None,
                since: 0,
            }
        );
    }

    #[tokio::test]
    async fn an_admitted_connection_carries_its_ticket_key_expiry_and_screen() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        for (host, port, method, screen) in [
            ("example.com", 443, ProxyMethod::Connect, ScreenRule::Named),
            ("example.com", 80, ProxyMethod::Forward, ScreenRule::Named),
            (
                "2001:db8::1",
                443,
                ProxyMethod::Connect,
                ScreenRule::Literal("2001:db8::1".parse().unwrap()),
            ),
        ] {
            let a = f
                .channel
                .answer(decide(&identity, host, port, Some(nobody()), method), now())
                .await;
            let ProxyReply::Admit {
                ticket,
                capacity_key,
                expires_at_unix_ms,
                screen: got,
                ..
            } = &a.reply
            else {
                panic!("not admitted: {a:?}");
            };
            assert_eq!(ticket.len(), 32);
            assert_eq!(capacity_key, SUBJECT);
            assert_eq!(*expires_at_unix_ms, 2_000_000);
            assert_eq!(*got, screen);
            let recorded = a.record.clone().unwrap();
            assert_eq!(recorded.status, ConnectionStatus::Admitted);
            assert_eq!(recorded.posture, "authorized");
            assert_eq!(recorded.audit.invocation, Some(grant().invocation.to_hex()));
            assert_eq!(
                (recorded.audit.host.as_str(), recorded.audit.port),
                (host, port)
            );
            assert_eq!(a.admitted.as_ref().unwrap().0, *ticket);
        }
    }

    #[tokio::test]
    async fn an_agents_grant_is_admitted_on_its_own_channel() {
        let f = fixture(USER_BINDINGS);
        let mut g = grant();
        g.run_as_uid = 2001;
        g.stamp = GrantStamp::Agent {
            agent: maknae_config::AgentId::parse("hobi").unwrap(),
            task: None,
        };
        let identity = f.identities.mint(g, now()).unwrap();
        let a = f
            .channel
            .answer(
                decide(
                    &identity,
                    "example.com",
                    443,
                    Some(2001),
                    ProxyMethod::Connect,
                ),
                now(),
            )
            .await;
        assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
    }

    #[tokio::test]
    async fn an_admit_carries_the_subject_and_invocation_and_never_the_identity() {
        let f = fixture(USER_BINDINGS);
        let person = grant();
        let mut agent = grant();
        agent.invocation = InvocationId([0x57; 16]);
        agent.subject = "sentinel-566-agent-account".into();
        agent.run_as_uid = 2001;
        agent.stamp = GrantStamp::Agent {
            agent: maknae_config::AgentId::parse("hobi").unwrap(),
            task: None,
        };
        for (g, uid) in [(person, nobody()), (agent, 2001)] {
            let expected = format!(
                "subject={}; invocation={}",
                g.subject,
                g.invocation.to_hex()
            );
            let identity = f.identities.mint(g, now()).unwrap();
            let a = f
                .channel
                .answer(
                    decide(
                        &identity,
                        "example.com",
                        443,
                        Some(uid),
                        ProxyMethod::Connect,
                    ),
                    now(),
                )
                .await;
            let ProxyReply::Admit { attribution, .. } = &a.reply else {
                panic!("not admitted: {a:?}");
            };
            assert_eq!(*attribution, expected);
            assert!(!attribution.contains(identity.as_str()));
        }
    }

    #[tokio::test]
    async fn a_grant_with_no_role_never_permits() {
        let f = fixture(USER_BINDINGS);
        let mut g = grant();
        g.role = String::new();
        let identity = f.identities.mint(g, now()).unwrap();
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert_eq!(refusal(&a), (403, "grant", "the grant names no role"));
    }

    #[tokio::test]
    async fn the_policy_now_installed_decides_not_the_one_the_grant_was_minted_under() {
        use maknae_authz_basic::Baseline;
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let admitted = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert!(matches!(admitted.reply, ProxyReply::Admit { .. }));
        let shipped = include_str!("../../../packaging/common/authz.yaml");
        let line = "      - \"tool.invoke\"\n";
        let at = shipped.rfind(line).unwrap();
        let withdrawn = format!("{}{}", &shipped[..at], &shipped[at + line.len()..]);
        assert_eq!(withdrawn.matches(line).count(), 1);
        let denied = format!(
            "{}{line}    deny:\n      - \"tool.invoke\"\n{}",
            &shipped[..at],
            &shipped[at + line.len()..]
        );
        for (tag, policy, bindings, stage, reason) in [
            (
                "proxy-566-contained",
                shipped.to_owned(),
                "schema_version: 1\nbindings:\n  adversary: [\"nobody\"]\n",
                "policy",
                "subject contained: role=adversary",
            ),
            (
                "proxy-566-withdrawn",
                withdrawn,
                USER_BINDINGS,
                "grant",
                "role user: no rule for tool.invoke",
            ),
            (
                "proxy-566-denied",
                denied,
                USER_BINDINGS,
                "grant",
                "denied by role grant tool.invoke",
            ),
            (
                "proxy-566-limited",
                format!(
                    "{shipped}subjects:\n  nobody:\n    actions:\n      allow: [\"tool.invoke\"]\n"
                ),
                USER_BINDINGS,
                "policy",
                "subject nobody: net.connect is not in subjects.nobody.actions allow",
            ),
            (
                "proxy-566-unbound",
                shipped.to_owned(),
                "schema_version: 1\nbindings: {}\n",
                "grant",
                "subject resolves to no role",
            ),
        ] {
            let (_g, other) = crate::test_fixtures::fixture(tag, &policy, Some(bindings));
            other.install(other.compile_from_file().unwrap());
            f.pdp.baseline().install(other.snapshot());
            let a = f
                .channel
                .answer(connect(&identity, "example.com", 443), now())
                .await;
            assert_eq!(refusal(&a), (403, stage, reason), "{tag}");
        }
    }

    async fn admitted_ticket(
        f: &Fixture,
        identity: &ProxyIdentityHex,
        rec: &ProxyTrail<Recorder>,
    ) -> String {
        let a = f
            .channel
            .answer(connect(identity, "example.com", 443), now())
            .await;
        let ProxyReply::Admit { ticket, .. } = f.channel.settle(a, rec).await else {
            panic!("not admitted");
        };
        ticket
    }

    #[tokio::test]
    async fn a_ticket_past_its_expiry_is_recorded_once_on_the_next_decide_and_forgotten() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let mut later = grant();
        later.invocation = InvocationId([0x57; 16]);
        later.expires_at = at(5_000);
        let long = f.identities.mint(later, now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        admitted_ticket(&f, &identity, &rec).await;
        admitted_ticket(&f, &long, &rec).await;
        assert_eq!(f.channel.tickets_held(), 2);
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(1_999))
            .await;
        settled(&f.channel, a, &rec).await;
        assert_eq!(f.channel.tickets_held(), 3);
        for when in [at(2_000), at(2_001)] {
            let a = f
                .channel
                .answer(connect(&identity, "example.com", 443), when)
                .await;
            assert_eq!(settled(&f.channel, a, &rec).await, ProxyReply::Challenge);
        }
        assert_eq!(f.channel.tickets_held(), 1);
        let records = rec.emit.0.lock().unwrap().clone();
        let expired: Vec<&AuditRecord> = records
            .iter()
            .filter(|r| r.action == "proxy.connection.closed")
            .collect();
        assert_eq!(expired.len(), 2);
        for r in expired {
            let c = r.connection.clone().unwrap();
            assert_eq!(c.ticket.as_ref().map(String::len), Some(32));
            assert_eq!(c.reason.as_deref(), Some("expired, not reported"));
            assert_eq!(c.invocation, Some(grant().invocation.to_hex()));
            assert_eq!(r.outcome.result, "allow");
        }
    }

    #[tokio::test]
    async fn an_expired_ticket_whose_record_is_not_durable_is_kept_for_the_next_sweep() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        admitted_ticket(&f, &identity, &rec).await;
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(2_000))
            .await;
        settled(&f.channel, a, &trail(Refuses, 0)).await;
        assert_eq!(f.channel.tickets_held(), 1);
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(2_000))
            .await;
        settled(&f.channel, a, &rec).await;
        assert_eq!(f.channel.tickets_held(), 0);
        let closed = rec
            .emit
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.action == "proxy.connection.closed")
            .count();
        assert_eq!(closed, 1);
    }

    #[tokio::test]
    async fn a_closed_whose_record_failed_is_recorded_once_on_its_retry() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        let ticket = admitted_ticket(&f, &identity, &rec).await;
        let closed = || ProxyFrame::Closed {
            ticket: ticket.clone(),
            reason: "client-eof".into(),
            bytes_up: 1,
            bytes_down: 2,
            duration_ms: 3,
        };
        let a = f.channel.answer(closed(), now()).await;
        assert_eq!(
            f.channel.settle(a, &trail(Refuses, 0)).await,
            ProxyReply::Refuse {
                status: 503,
                reason: "the connection could not be recorded".into()
            }
        );
        assert_eq!(f.channel.tickets_held(), 1);
        let a = f.channel.answer(closed(), now()).await;
        assert_eq!(f.channel.settle(a, &rec).await, ProxyReply::Recorded);
        assert_eq!(f.channel.tickets_held(), 0);
        let actions: Vec<String> = rec
            .emit
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.action.clone())
            .collect();
        assert_eq!(
            actions,
            ["proxy.connection.admitted", "proxy.connection.closed"]
        );
    }

    #[tokio::test]
    async fn an_unknown_ticket_is_refused_and_recorded_at_the_frame() {
        let f = fixture(USER_BINDINGS);
        let rec = trail(Recorder::default(), 0);
        let a = f
            .channel
            .answer(
                ProxyFrame::Closed {
                    ticket: "no-such".into(),
                    reason: "client-eof".into(),
                    bytes_up: 0,
                    bytes_down: 0,
                    duration_ms: 0,
                },
                now(),
            )
            .await;
        assert_eq!(
            f.channel.settle(a, &rec).await,
            ProxyReply::Refuse {
                status: 400,
                reason: "no such ticket".into()
            }
        );
        let records = rec.emit.0.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].action, "proxy.connection.refused");
        assert_eq!(records[0].object, None);
        let c = records[0].connection.clone().unwrap();
        assert_eq!(c.stage.as_deref(), Some("frame"));
        assert_eq!(c.reason.as_deref(), Some("no such ticket"));
        assert_eq!(c.invocation, None);
        assert_eq!(c.ticket.as_deref(), Some("no-such"));
    }

    #[tokio::test]
    async fn closed_records_the_outcome_once_and_forgets_the_ticket() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 4242);
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        let ProxyReply::Admit { ticket, .. } = f.channel.settle(a, &rec).await else {
            panic!("not admitted");
        };
        assert_eq!(f.channel.tickets_held(), 1);
        let closed = || ProxyFrame::Closed {
            ticket: ticket.clone(),
            reason: "client-eof".into(),
            bytes_up: 11,
            bytes_down: 22,
            duration_ms: 33,
        };
        let a = f.channel.answer(closed(), now()).await;
        assert_eq!(f.channel.tickets_held(), 0);
        assert_eq!(f.channel.settle(a, &rec).await, ProxyReply::Recorded);
        let again = f.channel.answer(closed(), now()).await;
        assert_eq!(
            again.record.as_ref().unwrap().audit.stage.as_deref(),
            Some("frame")
        );
        assert_eq!(
            again.reply,
            ProxyReply::Refuse {
                status: 400,
                reason: "no such ticket".into()
            }
        );
        let records = rec.emit.0.lock().unwrap().clone();
        let actions: Vec<&str> = records.iter().map(|r| r.action.as_str()).collect();
        assert_eq!(
            actions,
            ["proxy.connection.admitted", "proxy.connection.closed"]
        );
        let closed = records[1].connection.clone().unwrap();
        assert_eq!(
            (closed.bytes_up, closed.bytes_down, closed.duration_ms),
            (11, 22, 33)
        );
        assert_eq!(closed.reason.as_deref(), Some("client-eof"));
        assert_eq!(closed.invocation, Some(grant().invocation.to_hex()));
        assert_eq!(records[1].object.as_deref(), Some("example.com:443"));
        for r in &records {
            assert_eq!(r.source.uid, 4242);
            assert_eq!(
                r.connection.as_ref().unwrap().ticket.as_deref(),
                Some(ticket.as_str())
            );
            let shown = serde_json::to_string(r).unwrap();
            assert!(!shown.contains(identity.as_str()), "{shown}");
        }
    }

    #[tokio::test]
    async fn stopping_records_every_held_ticket_once_without_claiming_it_closed() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        let first = admitted_ticket(&f, &identity, &rec).await;
        let second = admitted_ticket(&f, &identity, &rec).await;
        let late = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert_eq!(f.channel.stop(&rec).await, 0);
        assert_eq!(f.channel.tickets_held(), 0);
        let ProxyReply::Admit { ticket: third, .. } = &late.reply else {
            panic!("not admitted: {late:?}");
        };
        let third = third.clone();
        assert_eq!(
            f.channel.settle(late, &rec).await,
            ProxyReply::Refuse {
                status: 503,
                reason: STOPPED.into()
            }
        );
        assert_eq!(f.channel.tickets_held(), 0);
        let records = rec.emit.0.lock().unwrap().clone();
        let of = |action: &str| -> Vec<String> {
            let mut t: Vec<String> = records
                .iter()
                .filter(|r| r.action == action)
                .map(|r| r.connection.clone().unwrap().ticket.unwrap())
                .collect();
            t.sort();
            t
        };
        let mut held = vec![first, second];
        held.sort();
        let mut all = vec![held[0].clone(), held[1].clone(), third.clone()];
        all.sort();
        assert_eq!(of("proxy.connection.admitted"), all);
        assert_eq!(of("proxy.connection.unobserved"), held);
        assert_eq!(of("proxy.connection.closed"), [third]);
        for r in &records {
            let c = r.connection.clone().unwrap();
            let reason = match r.action.as_str() {
                "proxy.connection.unobserved" => Some(UNOBSERVED_AT_STOP),
                "proxy.connection.closed" => Some(STOPPED),
                _ => None,
            };
            assert_eq!(c.reason.as_deref(), reason, "{}", r.action);
            let shown = serde_json::to_string(r).unwrap();
            assert!(!shown.contains(identity.as_str()), "{shown}");
        }
    }

    #[test]
    fn no_stop_record_claims_a_closure() {
        assert!(!UNOBSERVED_AT_STOP.contains("closed"));
        assert_eq!(UNOBSERVED_AT_STOP, "outcome not observed: maknaed stopped");
    }

    #[test]
    fn only_an_unrecorded_close_at_stop_is_journaled() {
        assert_eq!(unrecorded_line(0), None);
        assert_eq!(
            unrecorded_line(1).as_deref(),
            Some("maknaed: AUDIT WRITE FAILED: 1 proxy connections not recorded closed at stop")
        );
    }

    #[test]
    fn a_web_origins_sites_are_kept_only_while_web_names_them() {
        let site = |t: &str| Site::parse(t).unwrap();
        let tools = catalog(&GRANTED);
        let web = WebConfig {
            proxy: "127.0.0.1:8899".parse().unwrap(),
            sites: vec![site("example.com"), site("[2001:db8::1]:8443")],
            max_bytes: 1,
            timeout_ms: 1,
            search: Some(maknae_config::SearchBackend::DuckDuckGo),
        };
        let fetch = GrantOrigin::Web(WebAction::Fetch);
        let search = GrantOrigin::Web(WebAction::Search);
        let granted = [
            site("example.com:443"),
            site("example.com:80"),
            site("example.com:8080"),
            site("example.com"),
            site("[2001:db8::1]:8443"),
            site("html.duckduckgo.com:443"),
        ];
        assert_eq!(
            installed_sites(&tools, Some(&web), &fetch, &granted),
            [
                site("example.com:443"),
                site("example.com:80"),
                site("[2001:db8::1]:8443")
            ]
        );
        assert_eq!(
            installed_sites(&tools, Some(&web), &search, &granted),
            [site("html.duckduckgo.com:443")]
        );
        for origin in [&fetch, &search] {
            assert!(installed_sites(&tools, None, origin, &granted).is_empty());
        }
        let unsearched = WebConfig {
            search: None,
            ..web.clone()
        };
        assert!(installed_sites(&tools, Some(&unsearched), &search, &granted).is_empty());
        assert_eq!(
            installed_sites(
                &tools,
                Some(&web),
                &GrantOrigin::Tool(ENTRY.into()),
                &granted
            ),
            [site("example.com")]
        );
    }

    #[test]
    fn a_refusal_names_the_stage_its_reason_reads_as() {
        for (reason, stage) in [
            (
                "net.connect: a:1 is not one of the grant's sites",
                Stage::Site,
            ),
            ("a:1 is not one of the grant's sites", Stage::Policy),
            (
                "net.connect: the connecting uid is not the grant's (mismatch)",
                Stage::Policy,
            ),
            ("role user: no rule for tool.invoke", Stage::Grant),
            ("role user: no rule for web.fetch", Stage::Grant),
            ("role user: no rule for web.search", Stage::Grant),
            ("role user: no rule for web.fetched", Stage::Policy),
            ("denied by role grant tool.*", Stage::Grant),
            ("subject resolves to no role", Stage::Grant),
            ("subject resolves to no role at all", Stage::Policy),
            ("indeterminate (fail-closed)", Stage::Policy),
        ] {
            assert_eq!(Stage::denied_at(reason), stage, "{reason}");
        }
    }

    struct Stalls;

    impl AuditEmit for Stalls {
        async fn emit(&self, _: &AuditRecord) -> Result<(), maknae_audit_append::AuditError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn stopping_is_bounded_by_the_append_bound() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        for _ in 0..3 {
            admitted_ticket(&f, &identity, &rec).await;
        }
        let mut stalled = trail(Stalls, 0);
        stalled.append_bound = Duration::from_millis(500);
        let started = std::time::Instant::now();
        assert_eq!(f.channel.stop(&stalled).await, 3);
        assert!(started.elapsed() < Duration::from_millis(1_200));
        assert_eq!(f.channel.tickets_held(), 0);
        assert_eq!(f.channel.stop(&rec).await, 0);
    }

    #[tokio::test]
    async fn a_sweep_is_bounded_once_by_the_append_bound() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        for _ in 0..3 {
            admitted_ticket(&f, &identity, &rec).await;
        }
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(2_000))
            .await;
        assert_eq!(a.swept.len(), 3);
        let mut stalled = trail(Stalls, 0);
        stalled.append_bound = Duration::from_millis(300);
        let started = std::time::Instant::now();
        settled(&f.channel, a, &stalled).await;
        assert!(started.elapsed() < Duration::from_millis(750));
        assert_eq!(f.channel.tickets_held(), 2);
        assert_eq!(f.channel.set_aside(), 1);
    }

    #[tokio::test]
    async fn a_ticket_whose_record_failed_after_stop_is_not_held_again() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        let first = admitted_ticket(&f, &identity, &rec).await;
        admitted_ticket(&f, &identity, &rec).await;
        let closed = ProxyFrame::Closed {
            ticket: first,
            reason: "done".into(),
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
        };
        let taken = f.channel.answer(closed, now()).await;
        let swept = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(2_000))
            .await;
        assert_eq!(swept.swept.len(), 1);
        assert_eq!(f.channel.stop(&rec).await, 0);
        f.channel.settle(taken, &trail(Refuses, 0)).await;
        settled(&f.channel, swept, &trail(Refuses, 0)).await;
        assert_eq!(f.channel.tickets_held(), 0);
    }

    #[tokio::test]
    async fn a_ticket_is_held_again_only_before_stop_and_journaled_after() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        let (key, held, _) = a.admitted.unwrap();
        assert_eq!(f.channel.hold_again(key.clone(), held.clone()), None);
        assert_eq!(f.channel.tickets_held(), 1);
        f.channel.stop(&trail(Recorder::default(), 0)).await;
        assert_eq!(f.channel.hold_again(key, held), unrecorded_line(1));
        assert_eq!(f.channel.tickets_held(), 0);
    }

    #[tokio::test]
    async fn every_connection_record_names_the_grants_uid_and_the_decided_role() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 4242);
        let ticket = admitted_ticket(&f, &identity, &rec).await;
        admitted_ticket(&f, &identity, &rec).await;
        for frame in [
            connect(&identity, "evil.example", 443),
            decide(
                &identity,
                "example.com",
                443,
                Some(nobody() + 1),
                ProxyMethod::Connect,
            ),
            ProxyFrame::Closed {
                ticket,
                reason: "done".into(),
                bytes_up: 1,
                bytes_down: 2,
                duration_ms: 3,
            },
        ] {
            let a = f.channel.answer(frame, now()).await;
            f.channel.settle(a, &rec).await;
        }
        f.channel.stop(&rec).await;
        let records = rec.emit.0.lock().unwrap().clone();
        let shown: Vec<(&str, Option<u32>, Option<&str>, u32)> = records
            .iter()
            .map(|r| {
                (
                    r.action.as_str(),
                    r.connection.as_ref().unwrap().uid,
                    r.subject.role.as_deref(),
                    r.source.uid,
                )
            })
            .collect();
        let me = Some(nobody());
        assert_eq!(
            shown,
            [
                ("proxy.connection.admitted", me, Some("user"), 4242),
                ("proxy.connection.admitted", me, Some("user"), 4242),
                ("proxy.connection.refused", me, Some("user"), 4242),
                ("proxy.connection.refused", me, None, 4242),
                ("proxy.connection.closed", me, Some("user"), 4242),
                ("proxy.connection.unobserved", me, Some("user"), 4242),
            ]
        );
        assert!(records[0].rule.is_some(), "{:?}", records[0]);
        assert_eq!(records[0].rule, records[4].rule);
    }

    #[test]
    fn a_trail_string_is_capped_on_a_character_boundary() {
        assert_eq!(capped("abc".into()), "abc");
        assert_eq!(capped("a".repeat(256)).len(), 256);
        assert_eq!(capped("a".repeat(257)), "a".repeat(256));
        assert_eq!(capped("é".repeat(129)), "é".repeat(128));
        assert_eq!(
            capped(format!("a{}", "é".repeat(128))),
            format!("a{}", "é".repeat(127))
        );
    }

    #[tokio::test]
    async fn the_proxys_strings_are_capped_in_the_trail() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        let ticket = admitted_ticket(&f, &identity, &rec).await;
        let long = "é".repeat(300);
        let a = f
            .channel
            .answer(connect(&identity, &long, 443), now())
            .await;
        let refused = &a.record.as_ref().unwrap().audit;
        assert_eq!(refused.host, "é".repeat(128));
        let why = refused.reason.as_deref().unwrap();
        assert!(why.len() <= 256, "{why}");
        assert!(why.starts_with("net.connect: é"), "{why}");
        let (stub_identities, stubbed) = stub(&["audit"], Duration::from_secs(5));
        let stub_identity = stub_identities.mint(grant(), now()).unwrap();
        let a = stubbed
            .answer(connect(&stub_identity, &long, 443), now())
            .await;
        let (_, stage, why) = refusal(&a);
        assert_eq!(stage, "site");
        assert_eq!(why, "é".repeat(128));
        for t in [long.clone(), ticket] {
            let a = f
                .channel
                .answer(
                    ProxyFrame::Closed {
                        ticket: t,
                        reason: long.clone(),
                        bytes_up: 0,
                        bytes_down: 0,
                        duration_ms: 0,
                    },
                    now(),
                )
                .await;
            let audit = a.record.unwrap().audit;
            let text = audit.reason.unwrap();
            let capped_ticket = audit.ticket.unwrap();
            assert!(capped_ticket.len() <= 256, "{capped_ticket}");
            if text == "no such ticket" {
                assert_eq!(capped_ticket, "é".repeat(128));
            } else {
                assert_eq!(text, "é".repeat(128));
            }
        }
    }

    #[tokio::test]
    async fn a_held_store_slot_for_the_grants_uid_does_not_delay_a_decide() {
        let f = fixture(USER_BINDINGS);
        let channel = ProxyChannel::new(
            Arc::clone(&f.pdp),
            Arc::clone(&f.identities),
            None,
            Duration::from_secs(2),
            Guards::unstopped(),
        );
        let identity = f.identities.mint(grant(), now()).unwrap();
        let (entered_tx, entered) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let holder = tokio::spawn(crate::mutation::blocking(
            nobody(),
            Duration::from_secs(30),
            move || {
                let _ = entered_tx.send(());
                let _ = released.recv();
            },
        ));
        entered.await.unwrap();
        let started = std::time::Instant::now();
        let a = channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        let elapsed = started.elapsed();
        release.send(()).unwrap();
        holder.await.unwrap().unwrap();
        assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    }

    #[tokio::test]
    async fn no_record_carries_the_identity() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        for frame in [
            connect(&identity, "example.com", 443),
            connect(&identity, "evil.example", 443),
            decide(&identity, "example.com", 443, Some(1), ProxyMethod::Forward),
        ] {
            let a = f.channel.answer(frame, now()).await;
            f.channel.settle(a, &rec).await;
        }
        let records = rec.emit.0.lock().unwrap();
        assert_eq!(records.len(), 3);
        for r in records.iter() {
            let shown = format!("{} {r:?}", serde_json::to_string(r).unwrap());
            assert!(!shown.contains(identity.as_str()), "{shown}");
        }
    }

    #[tokio::test]
    async fn a_record_that_is_not_durable_refuses_and_holds_no_ticket() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert!(matches!(a.reply, ProxyReply::Admit { .. }));
        assert_eq!(
            f.channel.settle(a, &trail(Refuses, 0)).await,
            ProxyReply::Refuse {
                status: 503,
                reason: "the connection could not be recorded".into()
            }
        );
        assert_eq!(f.channel.tickets_held(), 0);
    }

    #[test]
    fn the_not_bound_line_names_the_path_and_the_reason() {
        assert_eq!(
            not_bound(
                std::path::Path::new("/run/maknae/proxy.sock"),
                "deployment.mode is container"
            ),
            "maknaed: /run/maknae/proxy.sock is not bound: deployment.mode is container"
        );
    }

    #[test]
    fn the_proxy_account_names_why_the_socket_is_not_bound() {
        let account = maknae_config::ReaderAccount {
            name: MAKNAE_PROXY_ACCOUNT.into(),
            uid: 977,
            gid: 977,
            groups: Vec::new(),
        };
        let found = proxy_account(|name| {
            assert_eq!(name, "_maknae-proxy");
            Ok(Some(account.clone()))
        });
        assert_eq!(found, Ok(account));
        assert_eq!(
            proxy_account(|_| Ok(None)),
            Err("the proxy's account '_maknae-proxy' does not exist on this host".into())
        );
        assert_eq!(
            proxy_account(|_| Err("nss down".into())),
            Err("the proxy's account could not be resolved: nss down".into())
        );
    }

    fn socket_pair() -> (
        tempfile::TempDir,
        tokio::net::UnixListener,
        std::path::PathBuf,
    ) {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("proxy.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        (dir, listener, path)
    }

    async fn exchange(path: &std::path::Path, frame: &[u8]) -> Vec<u8> {
        let mut c = tokio::net::UnixStream::connect(path).await.unwrap();
        let _ = c
            .write_all(&u32::try_from(frame.len()).unwrap().to_be_bytes())
            .await;
        let _ = c.write_all(frame).await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
        out
    }

    fn reply_of(bytes: &[u8]) -> ProxyReply {
        let n = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        assert_eq!(bytes.len(), 4 + n);
        maknae_proto::decode_proxy_reply(&bytes[4..]).unwrap()
    }

    #[tokio::test]
    async fn a_peer_that_is_not_the_proxy_is_closed_before_its_frame_is_read() {
        let f = fixture(USER_BINDINGS);
        let me = nix::unistd::geteuid().as_raw();
        let (_dir, listener, path) = socket_pair();
        let stranger = f.identities.mint(grant(), now()).unwrap();
        let frame = maknae_proto::encode_proxy(&connect(&stranger, "example.com", 443)).unwrap();
        let rec = trail(Recorder::default(), me.wrapping_add(1));
        let serve = async {
            let (s, _) = listener.accept().await.unwrap();
            serve_connection(s, &f.channel, &rec, Duration::from_secs(5)).await;
        };
        let (out, ()) = tokio::join!(exchange(&path, &frame), serve);
        assert!(out.is_empty(), "{out:?}");
        assert!(rec.emit.0.lock().unwrap().is_empty());
        assert_eq!(f.channel.tickets_held(), 0);
        assert_eq!(f.channel.challenged(), 0);
    }

    struct Stubbed<A>(A);

    impl<A: Authorizer> DecidesPinned for Stubbed<A> {
        fn decide_all_pinned(
            &self,
            reqs: &[Request],
        ) -> (Vec<Decided>, Arc<maknae_config::SensitiveList>) {
            (
                self.0.decide_cited_all(reqs),
                Arc::new(maknae_config::SensitiveList::empty()),
            )
        }

        fn with_pinned<R>(&self, f: impl FnOnce(&dyn crate::workspace::PinnedPolicy) -> R) -> R {
            let tools = catalog(&GRANTED);
            f(&crate::test_fixtures::Unpinned(self, &tools))
        }
    }

    struct Permits(Vec<maknae_security::Obligation>);

    impl Authorizer for Permits {
        fn decide_cited_all(&self, reqs: &[Request]) -> Vec<maknae_security::Decided> {
            maknae_security::decide_each_cited(self, reqs)
        }

        fn decide(&self, _: &Request) -> Verdict {
            Verdict::Permit {
                obligations: self.0.clone(),
            }
        }
    }

    fn obligation(id: &str) -> maknae_security::Obligation {
        maknae_security::Obligation {
            id: id.into(),
            params: Attributes::new(),
        }
    }

    fn stub(
        obligations: &[&str],
        timeout: Duration,
    ) -> (Arc<ProxyIdentities>, ProxyChannel<Stubbed<Permits>>) {
        let identities = Arc::new(ProxyIdentities::new(64, 64));
        let pdp = Arc::new(Stubbed(Permits(
            obligations.iter().map(|o| obligation(o)).collect(),
        )));
        let channel = ProxyChannel::new(
            pdp,
            Arc::clone(&identities),
            None,
            timeout,
            Guards::unstopped(),
        );
        (identities, channel)
    }

    #[tokio::test]
    async fn a_permit_the_kernel_cannot_honour_or_place_is_refused() {
        let (identities, channel) = stub(&["audit", "launch"], Duration::from_secs(5));
        let identity = identities.mint(grant(), now()).unwrap();
        let a = channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert_eq!(
            refusal(&a),
            (403, "policy", "unhonorable obligation: launch")
        );
        let (identities, channel) = stub(&["audit"], Duration::from_secs(5));
        let identity = identities.mint(grant(), now()).unwrap();
        let a = channel
            .answer(connect(&identity, "evil.example", 443), now())
            .await;
        assert_eq!(
            refusal(&a),
            (
                403,
                "site",
                "evil.example:443 is not one of the grant's sites"
            )
        );
        let a = channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
    }

    struct Slow;

    impl Authorizer for Slow {
        fn decide_cited_all(&self, reqs: &[Request]) -> Vec<maknae_security::Decided> {
            maknae_security::decide_each_cited(self, reqs)
        }

        fn decide(&self, _: &Request) -> Verdict {
            std::thread::sleep(Duration::from_secs(2));
            Verdict::Permit {
                obligations: vec![obligation("audit")],
            }
        }
    }

    #[tokio::test]
    async fn a_decision_that_does_not_finish_in_time_is_unavailable() {
        let identities = Arc::new(ProxyIdentities::new(64, 64));
        let channel = ProxyChannel::new(
            Arc::new(Stubbed(Slow)),
            Arc::clone(&identities),
            None,
            Duration::from_millis(50),
            Guards::unstopped(),
        );
        let identity = identities.mint(grant(), now()).unwrap();
        let a = channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert_eq!(
            refusal(&a),
            (503, "unavailable", "the decision could not be made")
        );
        assert_eq!(a.record.unwrap().posture, "unavailable");
    }

    #[test]
    fn an_expiry_is_in_unix_milliseconds_and_a_pre_epoch_one_is_zero() {
        assert_eq!(unix_ms(at(2)), 2_000);
        assert_eq!(unix_ms(UNIX_EPOCH - Duration::from_secs(1)), 0);
    }

    #[test]
    fn the_challenge_count_is_journaled_at_each_power_of_its_uids_count() {
        let (_, channel) = stub(&["audit"], Duration::from_secs(5));
        let lines: Vec<Option<String>> = (0..5).map(|_| channel.count_challenge(Some(7))).collect();
        let line = |n: u64, uid: &str| {
            Some(format!(
                "maknaed: proxy: {n} unresolved identities challenged from uid {uid}"
            ))
        };
        assert_eq!(
            lines,
            [line(1, "7"), line(2, "7"), None, line(4, "7"), None]
        );
        assert_eq!(channel.count_challenge(Some(8)), line(1, "8"));
        assert_eq!(channel.count_challenge(None), line(1, "unknown"));
        assert_eq!(channel.challenged(), 7);
    }

    #[test]
    fn a_poisoned_ticket_table_is_recovered() {
        let (_, channel) = stub(&["audit"], Duration::from_secs(5));
        let poisoner = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = channel.tickets.lock().unwrap();
            panic!("poison");
        }));
        assert!(poisoner.is_err());
        assert_eq!(channel.tickets_held(), 0);
    }

    #[tokio::test]
    async fn a_served_socket_records_its_held_tickets_closed_when_it_stops() {
        let f = fixture(USER_BINDINGS);
        let me = nix::unistd::geteuid().as_raw();
        let (_dir, listener, path) = socket_pair();
        let mut live = grant();
        live.expires_at = SystemTime::now() + Duration::from_secs(3_600);
        let identity = f.identities.mint(live, SystemTime::now()).unwrap();
        let channel = Arc::new(f.channel);
        let rec = Arc::new(trail(Recorder::default(), me));
        let serving = ProxyServing {
            task: tokio::spawn(serve_proxy(
                listener,
                Arc::clone(&channel),
                Arc::clone(&rec),
                Duration::from_secs(5),
                2,
            )),
            channel: Arc::clone(&channel),
            trail: Arc::clone(&rec),
        };
        let frame = maknae_proto::encode_proxy(&connect(&identity, "example.com", 443)).unwrap();
        let ProxyReply::Admit { ticket, .. } = reply_of(&exchange(&path, &frame).await) else {
            panic!("not admitted");
        };
        serving.stop().await;
        assert_eq!(channel.tickets_held(), 0);
        let records = rec.emit.0.lock().unwrap().clone();
        let shown: Vec<(&str, Option<&str>, Option<&str>)> = records
            .iter()
            .map(|r| {
                let c = r.connection.as_ref().unwrap();
                (r.action.as_str(), c.ticket.as_deref(), c.reason.as_deref())
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("proxy.connection.admitted", Some(ticket.as_str()), None),
                (
                    "proxy.connection.unobserved",
                    Some(ticket.as_str()),
                    Some(UNOBSERVED_AT_STOP)
                ),
            ]
        );
    }

    #[derive(Default, Clone)]
    struct Shared(Arc<Mutex<Vec<AuditRecord>>>);

    impl AuditEmit for Shared {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            self.0.lock().unwrap().push(rec.clone());
            async { Ok(()) }
        }
    }

    impl Shared {
        fn closed(&self) -> usize {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.action == "proxy.connection.closed")
                .count()
        }
    }

    struct LandsLate(Shared);

    impl AuditEmit for LandsLate {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            let (into, rec) = (self.0.clone(), rec.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                into.0.lock().unwrap().push(rec);
            });
            std::future::pending()
        }
    }

    fn late(shared: &Shared) -> ProxyTrail<LandsLate> {
        let mut t = trail(LandsLate(shared.clone()), 0);
        t.append_bound = Duration::from_millis(100);
        t
    }

    async fn settled<E: AuditEmit + Send + Sync>(
        channel: &ProxyChannel<Pdp>,
        mut a: Answered,
        trail: &ProxyTrail<E>,
    ) -> ProxyReply {
        let swept = std::mem::take(&mut a.swept);
        let reply = channel.settle(a, trail).await;
        channel.record_swept(swept, trail).await;
        reply
    }

    #[tokio::test]
    async fn an_admission_whose_person_is_contained_before_its_ticket_is_held_is_refused() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let shared = Shared::default();
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        assert!(matches!(a.reply, ProxyReply::Admit { .. }), "{a:?}");
        f.view
            .set(crate::enrollment::Containing(enrolled(), [nobody()].into()));
        assert_eq!(
            settled(&f.channel, a, &trail(shared.clone(), 0)).await,
            ProxyReply::Refuse {
                status: FORBIDDEN,
                reason: "not permitted".into()
            }
        );
        assert_eq!(f.channel.tickets_held(), 0);
        let recorded: Vec<_> = shared
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                let reason = r.connection.as_ref().and_then(|c| c.reason.clone());
                (r.action.clone(), reason)
            })
            .collect();
        assert_eq!(
            recorded,
            [
                ("proxy.connection.admitted".to_owned(), None),
                (
                    "proxy.connection.closed".to_owned(),
                    Some("stopped (control-stop-user)".to_owned())
                )
            ]
        );
    }

    #[tokio::test]
    async fn an_unconfirmed_close_is_set_aside_and_its_late_record_is_the_only_one() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let shared = Shared::default();
        let rec = trail(shared.clone(), 0);
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        let ProxyReply::Admit { ticket, .. } = settled(&f.channel, a, &rec).await else {
            panic!("not admitted");
        };
        let closed = ProxyFrame::Closed {
            ticket,
            reason: "done".into(),
            bytes_up: 1,
            bytes_down: 2,
            duration_ms: 3,
        };
        let a = f.channel.answer(closed, now()).await;
        assert_eq!(
            settled(&f.channel, a, &late(&shared)).await,
            ProxyReply::Refuse {
                status: 503,
                reason: "the connection could not be recorded".into()
            }
        );
        assert_eq!(f.channel.tickets_held(), 0);
        assert_eq!(f.channel.set_aside(), 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(2_000))
            .await;
        assert!(a.swept.is_empty());
        settled(&f.channel, a, &rec).await;
        assert_eq!(shared.closed(), 1);
    }

    #[tokio::test]
    async fn an_unconfirmed_sweep_record_is_set_aside_and_its_late_record_is_the_only_one() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let shared = Shared::default();
        let rec = trail(shared.clone(), 0);
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        settled(&f.channel, a, &rec).await;
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(2_000))
            .await;
        assert_eq!(a.swept.len(), 1);
        settled(&f.channel, a, &late(&shared)).await;
        assert_eq!(f.channel.tickets_held(), 0);
        assert_eq!(f.channel.set_aside(), 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), at(2_000))
            .await;
        assert!(a.swept.is_empty());
        assert_eq!(shared.closed(), 1);
    }

    #[test]
    fn a_set_aside_record_is_journaled_with_its_ticket_and_the_count() {
        assert_eq!(
            set_aside_line("t-566", 3),
            "maknaed: AUDIT WRITE UNCONFIRMED on the proxy connection record of ticket t-566: set aside, not recorded again (3 set aside)"
        );
        let (_, channel) = stub(&["audit"], Duration::from_secs(5));
        assert_eq!(channel.set_aside_unconfirmed("a"), set_aside_line("a", 1));
        assert_eq!(channel.set_aside_unconfirmed("b"), set_aside_line("b", 2));
        assert_eq!(channel.set_aside(), 2);
    }

    async fn first_reply(path: &std::path::Path, frame: &[u8]) -> ProxyReply {
        let mut c = tokio::net::UnixStream::connect(path).await.unwrap();
        c.write_all(&u32::try_from(frame.len()).unwrap().to_be_bytes())
            .await
            .unwrap();
        c.write_all(frame).await.unwrap();
        let mut len = [0u8; 4];
        c.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut body).await.unwrap();
        maknae_proto::decode_proxy_reply(&body).unwrap()
    }

    #[tokio::test]
    async fn a_decide_is_answered_before_the_tickets_it_swept_are_recorded() {
        let f = fixture(USER_BINDINGS);
        let me = nix::unistd::geteuid().as_raw();
        let (_dir, listener, path) = socket_pair();
        let mut short = grant();
        short.expires_at = SystemTime::now() + Duration::from_millis(200);
        let identity = f.identities.mint(short, SystemTime::now()).unwrap();
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), SystemTime::now())
            .await;
        f.channel.settle(a, &trail(Recorder::default(), 0)).await;
        assert_eq!(f.channel.tickets_held(), 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut stalled = trail(Stalls, me);
        stalled.append_bound = Duration::from_secs(2);
        let frame = maknae_proto::encode_proxy(&connect(&identity, "example.com", 443)).unwrap();
        let serve = async {
            let (s, _) = listener.accept().await.unwrap();
            serve_connection(s, &f.channel, &stalled, Duration::from_secs(5)).await;
        };
        let ask = async {
            let started = std::time::Instant::now();
            let reply = first_reply(&path, &frame).await;
            (reply, started.elapsed())
        };
        let ((reply, elapsed), ()) = tokio::join!(ask, serve);
        assert_eq!(reply, ProxyReply::Challenge);
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    }

    struct Slowly;

    impl AuditEmit for Slowly {
        async fn emit(&self, _: &AuditRecord) -> Result<(), maknae_audit_append::AuditError> {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_ticket_dropped_while_stopping_is_counted_in_what_stop_returns() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let rec = trail(Recorder::default(), 0);
        admitted_ticket(&f, &identity, &rec).await;
        let a = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        let (key, held, _) = a.admitted.unwrap();
        let drop_one = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            f.channel.hold_again_or_journal(key, held);
        };
        let slowly = trail(Slowly, 0);
        let (unrecorded, ()) = tokio::join!(f.channel.stop(&slowly), drop_one);
        assert_eq!(unrecorded, 1);
        assert_eq!(f.channel.tickets_held(), 0);
    }

    struct RefusesClosed(Recorder);

    impl AuditEmit for RefusesClosed {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            let closed = rec.action == "proxy.connection.closed";
            let pushed = self.0.emit(rec);
            async move {
                pushed.await?;
                match closed {
                    true => Err(maknae_audit_append::AuditError::WritePrimary("full".into())),
                    false => Ok(()),
                }
            }
        }
    }

    #[tokio::test]
    async fn an_admit_settled_after_stop_whose_close_is_not_recorded_is_counted() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let late = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        let rec = trail(Recorder::default(), 0);
        assert_eq!(f.channel.stop(&rec).await, 0);
        let refusing = trail(RefusesClosed(Recorder::default()), 0);
        assert_eq!(
            f.channel.settle(late, &refusing).await,
            ProxyReply::Refuse {
                status: 503,
                reason: STOPPED.into()
            }
        );
        assert_eq!(f.channel.stop(&rec).await, 1);
    }

    #[tokio::test]
    async fn a_tripped_admit_whose_close_is_not_recorded_is_counted() {
        let f = fixture(USER_BINDINGS);
        let identity = f.identities.mint(grant(), now()).unwrap();
        let tripped = f
            .channel
            .answer(connect(&identity, "example.com", 443), now())
            .await;
        f.view
            .set(crate::enrollment::Containing(enrolled(), [nobody()].into()));
        let refusing = trail(RefusesClosed(Recorder::default()), 0);
        assert_eq!(
            f.channel.settle(tripped, &refusing).await,
            ProxyReply::Refuse {
                status: FORBIDDEN,
                reason: "not permitted".into()
            }
        );
        assert_eq!(f.channel.stop(&trail(Recorder::default(), 0)).await, 1);
    }

    #[tokio::test]
    async fn the_proxy_uid_is_answered_one_framed_reply() {
        let f = fixture(USER_BINDINGS);
        let me = nix::unistd::geteuid().as_raw();
        let (_dir, listener, path) = socket_pair();
        let mut live = grant();
        live.expires_at = SystemTime::now() + Duration::from_secs(3_600);
        let identity = f.identities.mint(live, SystemTime::now()).unwrap();
        let channel = Arc::new(f.channel);
        let rec = Arc::new(trail(Recorder::default(), me));
        let served = tokio::spawn(serve_proxy(
            listener,
            Arc::clone(&channel),
            Arc::clone(&rec),
            Duration::from_secs(5),
            2,
        ));
        let frame = maknae_proto::encode_proxy(&connect(&identity, "evil.example", 443)).unwrap();
        let ProxyReply::Refuse { status, .. } = reply_of(&exchange(&path, &frame).await) else {
            panic!("not refused");
        };
        assert_eq!(status, 403);
        assert_eq!(
            reply_of(&exchange(&path, &vec![0u8; PROXY_FRAME_MAX]).await),
            ProxyReply::Refuse {
                status: 400,
                reason: "malformed frame".into()
            }
        );
        assert_eq!(
            reply_of(&exchange(&path, b"\xff\xff").await),
            ProxyReply::Refuse {
                status: 400,
                reason: "malformed frame".into()
            }
        );
        let mut c = tokio::net::UnixStream::connect(&path).await.unwrap();
        let over = PROXY_FRAME_MAX + 1;
        c.write_all(&u32::try_from(over).unwrap().to_be_bytes())
            .await
            .unwrap();
        c.write_all(&vec![0u8; over]).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
        assert!(out.is_empty());
        drop(tokio::net::UnixStream::connect(&path).await.unwrap());
        let frame = maknae_proto::encode_proxy(&connect(&identity, "example.com", 80)).unwrap();
        assert!(matches!(
            reply_of(&exchange(&path, &frame).await),
            ProxyReply::Admit { .. }
        ));
        served.abort();
        let records = rec.emit.0.lock().unwrap();
        let shown: Vec<(&str, Option<&str>)> = records
            .iter()
            .map(|r| {
                (
                    r.action.as_str(),
                    r.connection.as_ref().and_then(|c| c.stage.as_deref()),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("proxy.connection.refused", Some("site")),
                ("proxy.connection.refused", Some("frame")),
                ("proxy.connection.refused", Some("frame")),
                ("proxy.connection.admitted", None),
            ]
        );
        assert_eq!(
            records[1].connection.as_ref().unwrap().reason.as_deref(),
            Some("malformed frame")
        );
        assert_eq!(records[1].connection.as_ref().unwrap().ticket, None);
        assert_eq!(records[0].connection.as_ref().unwrap().ticket, None);
        assert_eq!(records[0].source.uid, me);
        assert_eq!(
            records[0].subject.user.as_deref(),
            Some(MAKNAE_PROXY_ACCOUNT)
        );
    }

    mod web {
        use super::*;

        const SHIPPED: &str = include_str!("../../../packaging/common/authz.yaml");

        fn without(terms: &[&str]) -> String {
            let mut policy = SHIPPED.to_owned();
            for t in terms {
                let line = format!("      - \"{t}\"\n");
                assert!(policy.contains(&line), "{t}");
                policy = policy.replace(&line, "");
            }
            policy
        }

        fn composed(tag: &str, policy: &str, bindings: &str) -> (DirGuard, Pdp) {
            use maknae_authz_basic::Baseline;
            let (g, basic) = crate::test_fixtures::fixture(tag, policy, Some(bindings));
            basic.install(basic.compile_from_file().unwrap());
            (
                g,
                crate::composition::Composition::with_us_baseline_ceiling(basic),
            )
        }

        fn asked(uid: u32, action: &str, target: &str, sites: &[&str]) -> Request {
            let mut bag = Attributes::new();
            bag.insert(
                maknae_security::RESOURCE_WEB_TARGET,
                AttrValue::Str(target.into()),
            );
            bag.insert(
                maknae_security::RESOURCE_WEB_SITES,
                AttrValue::Set(sites.iter().map(|s| s.to_string()).collect()),
            );
            Request {
                subject: crate::handler::stamp_subject(uid, None, &Stamp::Client),
                resource: Resource(bag),
                action: Action(action.into()),
                context: Context(crate::handler::lane_context(maknae_security::Lane::Local)),
            }
        }

        fn riding(action: Option<AttrValue>) -> Request {
            let mut r = connect_request(
                &grant(),
                &grant().sites,
                "example.com:443",
                ProxyMethod::Connect,
                "match",
            );
            let mut bag = Attributes::new();
            for (k, v) in r
                .resource
                .0
                .iter()
                .filter(|(k, _)| *k != maknae_security::RESOURCE_NET_GRANT_ACTION)
            {
                bag.insert(k, v.clone());
            }
            if let Some(v) = action {
                bag.insert(maknae_security::RESOURCE_NET_GRANT_ACTION, v);
            }
            r.resource = Resource(bag);
            r
        }

        fn rides(action: &str) -> Request {
            riding(Some(AttrValue::Str(action.into())))
        }

        fn decided(pdp: &Pdp, r: &Request) -> Decision {
            finalize(combine(vec![guarded_decide_cited(pdp, r).verdict]))
        }

        fn permitted(d: &Decision) -> bool {
            matches!(d, Decision::Permit { .. })
        }

        fn denied(reason: &str) -> Decision {
            Decision::Deny {
                reason: reason.into(),
            }
        }

        #[test]
        fn web_fetch_permits_a_listed_site() {
            let (_g, pdp) = composed("web-566-listed", SHIPPED, USER_BINDINGS);
            for (target, sites) in [
                ("example.com:8443", &["other.net", "example.com:8443"][..]),
                ("[2001:db8::1]:443", &["[2001:db8::1]:443"][..]),
                ("192.0.2.7:80", &["192.0.2.7"][..]),
            ] {
                let d = decided(&pdp, &asked(nobody(), "web.fetch", target, sites));
                assert!(permitted(&d), "{target}: {d:?}");
            }
        }

        #[test]
        fn web_fetch_permits_a_portless_site_on_443() {
            let (_g, pdp) = composed("web-566-portless", SHIPPED, USER_BINDINGS);
            let at = |target| {
                decided(
                    &pdp,
                    &asked(nobody(), "web.fetch", target, &["example.com"]),
                )
            };
            assert!(permitted(&at("example.com:443")));
            assert_eq!(
                at("example.com:8443"),
                denied("web.fetch: example.com:8443 is not one of the web sites")
            );
        }

        #[test]
        fn web_fetch_denies_an_unlisted_site() {
            let (_g, pdp) = composed("web-566-unlisted", SHIPPED, USER_BINDINGS);
            for (target, sites) in [
                ("evil.example:443", &["example.com"][..]),
                ("example.com:443", &["example.com:8443"][..]),
                ("sub.example.com:443", &["example.com"][..]),
                ("example.com:443", &[][..]),
            ] {
                assert_eq!(
                    decided(&pdp, &asked(nobody(), "web.fetch", target, sites)),
                    denied(&format!("web.fetch: {target} is not one of the web sites")),
                    "{target} {sites:?}"
                );
            }
            let mut malformed = asked(nobody(), "web.fetch", "example.com", &["example.com"]);
            assert_eq!(
                decided(&pdp, &malformed),
                denied("indeterminate operand blocks (fail-closed)")
            );
            malformed.action = Action("web.search".into());
            assert_eq!(
                decided(&pdp, &malformed),
                denied("indeterminate operand blocks (fail-closed)")
            );
        }

        #[test]
        fn web_fetch_denies_a_role_without_the_grant() {
            let r = |uid| asked(uid, "web.fetch", "example.com:443", &["example.com"]);
            let (_w, withdrawn) =
                composed("web-566-withdrawn", &without(&["web.fetch"]), USER_BINDINGS);
            assert_eq!(
                decided(&withdrawn, &r(nobody())),
                denied("role user: no rule for web.fetch")
            );
            let refused = format!("{SHIPPED}    deny:\n      - \"web.fetch\"\n");
            let (_d, deny) = composed("web-566-denied", &refused, USER_BINDINGS);
            assert_eq!(
                decided(&deny, &r(nobody())),
                denied("denied by role grant web.fetch")
            );
            let guest = nix::unistd::User::from_name("daemon")
                .unwrap()
                .expect("the daemon system account exists on every supported host")
                .uid
                .as_raw();
            let (_q, guests) = composed(
                "web-566-guest",
                SHIPPED,
                "schema_version: 1\nbindings:\n  guest: [\"daemon\"]\n",
            );
            assert_eq!(
                decided(&guests, &r(guest)),
                denied("role guest: no rule for web.fetch")
            );
            let (_a, adversary) = composed(
                "web-566-adversary",
                SHIPPED,
                "schema_version: 1\nbindings:\n  adversary: [\"nobody\"]\n",
            );
            assert_eq!(
                decided(&adversary, &r(nobody())),
                denied("subject contained: role=adversary")
            );
        }

        #[test]
        fn web_search_needs_its_own_grant() {
            let search = |uid| asked(uid, "web.search", "search.example:443", &["search.example"]);
            let fetch = |uid| asked(uid, "web.fetch", "example.com:443", &["example.com"]);
            let (_s, no_search) = composed(
                "web-566-no-search",
                &without(&["web.search"]),
                USER_BINDINGS,
            );
            assert_eq!(
                decided(&no_search, &search(nobody())),
                denied("role user: no rule for web.search")
            );
            assert!(permitted(&decided(&no_search, &fetch(nobody()))));
            let (_f, no_fetch) =
                composed("web-566-no-fetch", &without(&["web.fetch"]), USER_BINDINGS);
            assert!(permitted(&decided(&no_fetch, &search(nobody()))));
            assert_eq!(
                decided(
                    &no_fetch,
                    &asked(
                        nobody(),
                        "web.search",
                        "elsewhere.example:443",
                        &["search.example"]
                    )
                ),
                denied("web.search: elsewhere.example:443 is not one of the web sites")
            );
        }

        #[test]
        fn net_connect_rides_the_grant_action() {
            let (_g, shipped) = composed("web-566-rides", SHIPPED, USER_BINDINGS);
            for action in ["tool.invoke", "web.fetch", "web.search"] {
                let d = decided(&shipped, &rides(action));
                assert!(permitted(&d), "{action}: {d:?}");
            }
            for action in ["web.fetch", "web.search"] {
                let (_w, withdrawn) = composed(
                    &format!("web-566-rides-{action}"),
                    &without(&[action]),
                    USER_BINDINGS,
                );
                assert_eq!(
                    decided(&withdrawn, &rides(action)),
                    denied(&format!("role user: no rule for {action}"))
                );
                assert!(permitted(&decided(&withdrawn, &rides("tool.invoke"))));
            }
            let refused = format!("{SHIPPED}    deny:\n      - \"web.search\"\n");
            let (_d, deny) = composed("web-566-rides-denied", &refused, USER_BINDINGS);
            assert_eq!(
                decided(&deny, &rides("web.search")),
                denied("denied by role grant web.search")
            );
            let mut off_site = rides("web.fetch");
            off_site.resource.0.insert(
                maknae_security::RESOURCE_NET_TARGET,
                AttrValue::Str("evil.example:443".into()),
            );
            assert_eq!(
                decided(&shipped, &off_site),
                denied("net.connect: evil.example:443 is not one of the grant's sites")
            );
        }

        #[test]
        fn net_connect_for_a_web_grant_does_not_need_tool_invoke() {
            let (_g, pdp) = composed("web-566-no-tool", &without(&["tool.invoke"]), USER_BINDINGS);
            assert_eq!(
                decided(&pdp, &rides("tool.invoke")),
                denied("role user: no rule for tool.invoke")
            );
            for action in ["web.fetch", "web.search"] {
                let d = decided(&pdp, &rides(action));
                assert!(permitted(&d), "{action}: {d:?}");
            }
        }

        #[test]
        fn net_connect_without_grant_action_is_indeterminate() {
            let (_g, pdp) = composed("web-566-no-action", SHIPPED, USER_BINDINGS);
            for v in [
                None,
                Some(AttrValue::Str("net.connect".into())),
                Some(AttrValue::Str("tool.catalog".into())),
                Some(AttrValue::Str("web.*".into())),
                Some(AttrValue::Str("".into())),
                Some(AttrValue::Bool(true)),
                Some(AttrValue::Set(["web.fetch".to_string()].into())),
            ] {
                assert_eq!(
                    decided(&pdp, &riding(v.clone())),
                    denied("indeterminate operand blocks (fail-closed)"),
                    "{v:?}"
                );
            }
        }

        #[test]
        fn mandatory_operands_abstain_on_web() {
            let (_g, pdp) = composed("web-566-abstain", SHIPPED, USER_BINDINGS);
            let agent = maknae_config::AgentId::parse("hobi").unwrap();
            let task = crate::handler::TaskStamp {
                id: maknae_proto::TaskId([1; 16]),
                tasker: "users/1001".into(),
                root: "users/1001".into(),
                start: 0,
                run: 1,
            };
            let on_agent = |action: &str| {
                let mut r = asked(2001, action, "example.com:443", &["example.com"]);
                r.subject = crate::handler::stamp_subject(
                    2001,
                    None,
                    &Stamp::Agent {
                        agent: &agent,
                        task: Some(&task),
                    },
                );
                r
            };
            let sensitive = pdp.sensitive_now();
            let operands: [&dyn Authorizer; 3] = [
                pdp.ceiling(),
                &crate::sensitive_authz::SensitiveAuthorizer::new(&sensitive),
                &crate::partition_authz::PartitionOperand,
            ];
            for action in ["web.fetch", "web.search"] {
                for r in [
                    asked(nobody(), action, "example.com:443", &["example.com"]),
                    on_agent(action),
                ] {
                    for op in operands {
                        assert!(
                            matches!(op.decide(&r), Verdict::NotApplicable { .. }),
                            "{action}: {:?}",
                            op.decide(&r)
                        );
                    }
                }
                let d = decided(
                    &pdp,
                    &asked(nobody(), action, "example.com:443", &["example.com"]),
                );
                assert!(permitted(&d), "{action}: {d:?}");
            }
        }

        #[test]
        fn the_shipped_authz_grants_web_to_user_and_admin() {
            let (_u, users) = composed("web-566-shipped-user", SHIPPED, USER_BINDINGS);
            let (_a, admins) = shipped_composition_with("", None);
            let admin = nix::unistd::geteuid().as_raw();
            for action in ["web.fetch", "web.search"] {
                for (pdp, uid) in [(&users, nobody()), (&admins, admin)] {
                    let d = decided(
                        pdp,
                        &asked(uid, action, "example.com:443", &["example.com"]),
                    );
                    assert!(permitted(&d), "{action} {uid}: {d:?}");
                }
                for role in ["admin", "user"] {
                    let block = SHIPPED
                        .split(&format!("\n  {role}:\n"))
                        .nth(1)
                        .unwrap()
                        .split("\n\n")
                        .next()
                        .unwrap();
                    assert!(
                        block.contains(&format!("      - \"{action}\"\n")),
                        "{role} {action}"
                    );
                }
            }
        }
    }
}
