//! The engine's policy seam: the identity from `Proxy-Authorization`, the connecting uid from
//! the host's socket table, and `maknaed`'s answer to both.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::StatusCode;
use maknae_config::ProxyUpstream;
use maknae_io::Zeroizing;
use maknae_proto::{ProxyFrame, ProxyIdentityHex, ProxyMethod, ProxyReply};
use microkosmos_proxy_engine::{
    Admission, BoxFuture, CapacityKey, Decision, PeerAddr, Policy, ProxyCredential, ProxyRequest,
    RequestKind, Route, Ticket, UpstreamId,
};

use crate::audit::{Journal, Outcome, Reporter};
use crate::kernel::{Kernel, UNAVAILABLE};
use crate::tickets::Tickets;

pub(crate) const USER: &str = maknae_io::credential::PROXY_USER;
pub(crate) const REALM: &str = "maknae";
pub(crate) const UNIDENTIFIED: &str = "the connecting process could not be identified";
pub(crate) const ABANDONED: &str = "abandoned: the decision timed out";
/// What a connection the stop state refuses is answered.
pub(crate) const STOPPED: &str = "stopped";

pub type PeerLookup = Arc<dyn Fn(SocketAddr, SocketAddr, usize) -> io::Result<u32> + Send + Sync>;

pub(crate) struct KernelPolicy {
    pub(crate) kernel: Arc<Kernel>,
    pub(crate) tickets: Arc<Tickets>,
    pub(crate) reporter: Arc<Reporter>,
    pub(crate) lookup: PeerLookup,
    pub(crate) proc_net_max_bytes: usize,
    pub(crate) route: Route,
}

pub(crate) fn route(upstream: Option<&ProxyUpstream>) -> Route {
    match upstream {
        Some(_) => Route::Chain(UpstreamId(0)),
        None => Route::Direct,
    }
}

fn challenge() -> Decision {
    Decision::Challenge {
        realm: REALM.into(),
    }
}

fn refuse(status: StatusCode, reason: &str) -> Decision {
    Decision::Refuse {
        status,
        reason: reason.into(),
    }
}

/// The identity, when the credential is user `maknae` and a well-formed identity.
pub(crate) fn identity_of(credential: Option<&ProxyCredential>) -> Option<ProxyIdentityHex> {
    let credential = credential.filter(|c| c.user == USER)?;
    let text = std::str::from_utf8(credential.password.expose()).ok()?;
    let mut held = Zeroizing::new(String::with_capacity(text.len()));
    held.push_str(text);
    ProxyIdentityHex::new(held).ok()
}

/// The connecting uid: `None` only where the host has no socket table to read (residual R1).
pub(crate) async fn peer_uid(
    lookup: &PeerLookup,
    peer: &PeerAddr,
    cap: usize,
) -> Result<Option<u32>, Decision> {
    let PeerAddr::Tcp { remote, local } = peer else {
        return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, UNIDENTIFIED));
    };
    let (lookup, remote, local) = (Arc::clone(lookup), *remote, *local);
    match tokio::task::spawn_blocking(move || lookup(remote, local, cap)).await {
        Ok(Ok(uid)) => Ok(Some(uid)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::Unsupported && !cfg!(target_os = "linux") => {
            Ok(None)
        }
        Ok(Err(_)) | Err(_) => Err(refuse(StatusCode::SERVICE_UNAVAILABLE, UNIDENTIFIED)),
    }
}

pub(crate) fn method_of(kind: RequestKind) -> Option<ProxyMethod> {
    match kind {
        RequestKind::Tunnel => Some(ProxyMethod::Connect),
        RequestKind::Forward => Some(ProxyMethod::Forward),
        _ => None,
    }
}

fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
}

/// `maknaed`'s answer as the engine's decision; an admitted ticket is held before it is
/// returned unless the stop state refuses its scope, and a challenge revokes every ticket the
/// identity still holds.
pub(crate) fn settle(
    reply: Result<ProxyReply, String>,
    digest: u64,
    tickets: &Arc<Tickets>,
    journal: &Journal,
    route: Route,
) -> Decision {
    let unavailable = |why: &str| {
        journal(format!("maknae-proxy: {UNAVAILABLE}: {why}"));
        refuse(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE)
    };
    match reply {
        Err(why) => unavailable(&why),
        Ok(ProxyReply::Admit {
            ticket,
            capacity_key,
            expires_at_unix_ms,
            screen,
            attribution,
            scope,
        }) => {
            let expires_in =
                Duration::from_millis(expires_at_unix_ms).saturating_sub(since_epoch());
            let held = tickets.admit(
                ticket.clone(),
                screen,
                digest,
                expires_in,
                attribution,
                scope,
            );
            match held {
                Ok(revocation) => Decision::Admit(Admission {
                    ticket: Ticket::new(ticket),
                    capacity_key: CapacityKey::new(capacity_key),
                    revocation,
                    route,
                }),
                Err(_) => refuse(StatusCode::FORBIDDEN, STOPPED),
            }
        }
        Ok(ProxyReply::Challenge) => {
            tickets.revoke_identity(digest);
            challenge()
        }
        Ok(ProxyReply::Refuse { status, reason }) => Decision::Refuse {
            status: StatusCode::from_u16(status)
                .ok()
                .filter(|s| s.is_client_error() || s.is_server_error())
                .unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
            reason,
        },
        Ok(ProxyReply::Recorded) => unavailable("answered out of turn"),
    }
}

fn abandon(decision: Decision, reporter: &Reporter) {
    if let Decision::Admit(admission) = decision {
        let outcome = Outcome {
            reason: ABANDONED.into(),
            bytes_up: 0,
            bytes_down: 0,
            duration: Duration::ZERO,
        };
        reporter.closed(admission.ticket.as_str(), outcome);
    }
}

impl Policy for KernelPolicy {
    fn decide<'a>(&'a self, req: &'a ProxyRequest) -> BoxFuture<'a, Decision> {
        Box::pin(async move {
            let Some(identity) = identity_of(req.credential.as_ref()) else {
                return challenge();
            };
            let peer_uid =
                match peer_uid(&self.lookup, req.peer.addr(), self.proc_net_max_bytes).await {
                    Ok(uid) => uid,
                    Err(refused) => return refused,
                };
            let Some(method) = method_of(req.kind) else {
                return refuse(StatusCode::BAD_REQUEST, "unsupported request kind");
            };
            let digest = self.tickets.digest(&identity);
            let frame = ProxyFrame::Decide {
                identity,
                host: req.host.clone(),
                port: req.port,
                peer_uid,
                method,
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            let kernel = Arc::clone(&self.kernel);
            let tickets = Arc::clone(&self.tickets);
            let reporter = Arc::clone(&self.reporter);
            let route = self.route.clone();
            tokio::spawn(async move {
                let reply = kernel.exchange(&frame).await;
                drop(frame);
                let decision = settle(reply, digest, &tickets, &reporter.journal, route);
                if let Err(unclaimed) = tx.send(decision) {
                    abandon(unclaimed, &reporter);
                }
            });
            rx.await
                .unwrap_or_else(|_| refuse(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use maknae_proto::ScreenRule;
    use microkosmos_proxy_engine::{Credential, RevokeReason};

    use super::*;
    use crate::test_fakes as capture;

    const SENTINEL: &str = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0566";

    fn cred(user: &str, password: &[u8]) -> ProxyCredential {
        ProxyCredential::new(user.into(), Credential::new(password.to_vec()))
    }

    #[test]
    fn only_user_maknae_with_a_well_formed_identity_is_an_identity() {
        let id = identity_of(Some(&cred("maknae", SENTINEL.as_bytes()))).unwrap();
        assert_eq!(id.as_str(), SENTINEL);
        assert!(identity_of(None).is_none());
        assert!(identity_of(Some(&cred("Maknae", SENTINEL.as_bytes()))).is_none());
        assert!(identity_of(Some(&cred("", SENTINEL.as_bytes()))).is_none());
        assert!(identity_of(Some(&cred("maknae", &SENTINEL.as_bytes()[1..]))).is_none());
        let upper = SENTINEL.to_uppercase();
        assert!(identity_of(Some(&cred("maknae", upper.as_bytes()))).is_none());
        let mut bad = SENTINEL.as_bytes().to_vec();
        bad[0] = 0xff;
        assert!(identity_of(Some(&cred("maknae", &bad))).is_none());
        let long = format!("{SENTINEL}0");
        assert!(identity_of(Some(&cred("maknae", long.as_bytes()))).is_none());
    }

    fn tcp() -> PeerAddr {
        PeerAddr::Tcp {
            local: "127.0.0.1:3128".parse().unwrap(),
            remote: "127.0.0.1:50000".parse().unwrap(),
        }
    }

    fn lookup(r: fn() -> io::Result<u32>) -> (PeerLookup, Arc<Mutex<Vec<String>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let f: PeerLookup = Arc::new(move |remote, local, cap| {
            seen.lock().unwrap().push(format!("{remote} {local} {cap}"));
            r()
        });
        (f, asked)
    }

    fn refusal(d: &Decision) -> Option<(StatusCode, String)> {
        match d {
            Decision::Refuse { status, reason } => Some((*status, reason.clone())),
            _ => None,
        }
    }

    #[tokio::test]
    async fn the_peer_uid_is_looked_up_client_first_under_the_cap() {
        let (f, asked) = lookup(|| Ok(501));
        assert_eq!(peer_uid(&f, &tcp(), 4096).await.ok(), Some(Some(501)));
        assert_eq!(
            *asked.lock().unwrap(),
            vec!["127.0.0.1:50000 127.0.0.1:3128 4096".to_owned()]
        );
    }

    #[tokio::test]
    async fn a_failed_lookup_refuses_503() {
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidData,
        ] {
            let f: PeerLookup = Arc::new(move |_, _, _| Err(kind.into()));
            let d = peer_uid(&f, &tcp(), 1).await.unwrap_err();
            assert_eq!(
                refusal(&d),
                Some((StatusCode::SERVICE_UNAVAILABLE, UNIDENTIFIED.into()))
            );
        }
    }

    #[tokio::test]
    async fn a_lookup_that_does_not_return_refuses_503() {
        let f: PeerLookup = Arc::new(|_, _, _| panic!("the socket table read failed"));
        let d = peer_uid(&f, &tcp(), 1).await.unwrap_err();
        assert_eq!(
            refusal(&d),
            Some((StatusCode::SERVICE_UNAVAILABLE, UNIDENTIFIED.into()))
        );
    }

    #[tokio::test]
    async fn no_socket_table_is_a_bearer_off_linux_and_a_refusal_on_linux() {
        let (f, _) = lookup(|| Err(io::ErrorKind::Unsupported.into()));
        let got = peer_uid(&f, &tcp(), 1).await.map_err(|d| refusal(&d));
        if cfg!(target_os = "linux") {
            assert_eq!(
                got,
                Err(Some((StatusCode::SERVICE_UNAVAILABLE, UNIDENTIFIED.into())))
            );
        } else {
            assert_eq!(got, Ok(None));
        }
    }

    #[test]
    fn a_tunnel_is_connect_and_a_forward_is_forward() {
        assert_eq!(method_of(RequestKind::Tunnel), Some(ProxyMethod::Connect));
        assert_eq!(method_of(RequestKind::Forward), Some(ProxyMethod::Forward));
    }

    fn admit(ticket: &str, expires_at_unix_ms: u64) -> ProxyReply {
        ProxyReply::Admit {
            ticket: ticket.into(),
            capacity_key: "subject-566".into(),
            expires_at_unix_ms,
            screen: ScreenRule::Literal("192.0.2.7".parse().unwrap()),
            attribution: format!("subject=sentinel-566; invocation={ticket}"),
            scope: maknae_proto::desired::WorkScope {
                uid: 1000,
                agent: None,
                task: None,
                since: 0,
            },
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    #[tokio::test]
    async fn an_admit_is_held_with_its_screen_and_routes_direct() {
        let t = Arc::new(Tickets::default());
        let (j, lines) = capture::journal();
        let d = settle(Ok(admit("t1", now_ms() + 60_000)), 1, &t, &j, Route::Direct);
        let Decision::Admit(a) = d else {
            panic!("not admitted")
        };
        assert_eq!(a.ticket.as_str(), "t1");
        assert_eq!(a.capacity_key.as_str(), "subject-566");
        assert!(matches!(a.route, Route::Direct));
        assert_eq!(
            t.screen_of("t1"),
            Some(ScreenRule::Literal("192.0.2.7".parse().unwrap()))
        );
        assert!(lines.lock().unwrap().is_empty());
        let mut r = a.revocation;
        let early = tokio::time::timeout(Duration::from_millis(100), r.fired()).await;
        assert!(early.is_err());
    }

    #[tokio::test]
    async fn an_admit_routes_direct_without_an_upstream_and_chain_with_one() {
        let upstream = ProxyUpstream {
            host: "proxy.corp.example".into(),
            port: 3128,
            attribution_header: None,
        };
        assert!(matches!(route(None), Route::Direct));
        assert!(matches!(
            route(Some(&upstream)),
            Route::Chain(UpstreamId(0))
        ));
        let t = Arc::new(Tickets::default());
        let (j, _) = capture::journal();
        for (ticket, routed) in [("t1", route(None)), ("t2", route(Some(&upstream)))] {
            let chained = matches!(routed, Route::Chain(_));
            let Decision::Admit(a) =
                settle(Ok(admit(ticket, now_ms() + 60_000)), 1, &t, &j, routed)
            else {
                panic!("not admitted")
            };
            assert_eq!(matches!(a.route, Route::Chain(UpstreamId(0))), chained);
            assert_eq!(matches!(a.route, Route::Direct), !chained);
            assert_eq!(
                t.attribution_of(ticket),
                Some(format!("subject=sentinel-566; invocation={ticket}"))
            );
        }
    }

    #[tokio::test]
    async fn an_admit_revokes_at_its_expiry() {
        let t = Arc::new(Tickets::default());
        let (j, _) = capture::journal();
        let Decision::Admit(a) = settle(Ok(admit("t1", now_ms() + 100)), 1, &t, &j, Route::Direct)
        else {
            panic!("not admitted")
        };
        let mut r = a.revocation;
        let fired = tokio::time::timeout(Duration::from_secs(5), r.fired()).await;
        assert_eq!(fired.ok(), Some(RevokeReason::Revoked));
    }

    #[tokio::test]
    async fn an_expiry_already_past_revokes_at_once() {
        let t = Arc::new(Tickets::default());
        let (j, _) = capture::journal();
        let Decision::Admit(a) = settle(Ok(admit("t1", 1)), 1, &t, &j, Route::Direct) else {
            panic!("not admitted")
        };
        let mut r = a.revocation;
        let fired = tokio::time::timeout(Duration::from_millis(500), r.fired()).await;
        assert_eq!(fired.ok(), Some(RevokeReason::Revoked));
    }

    #[tokio::test]
    async fn a_challenge_challenges_and_revokes_the_identitys_tickets() {
        let t = Arc::new(Tickets::default());
        let (j, _) = capture::journal();
        let Decision::Admit(a) =
            settle(Ok(admit("t1", now_ms() + 60_000)), 9, &t, &j, Route::Direct)
        else {
            panic!("not admitted")
        };
        let Decision::Admit(other) =
            settle(Ok(admit("t2", now_ms() + 60_000)), 8, &t, &j, Route::Direct)
        else {
            panic!("not admitted")
        };
        let d = settle(Ok(ProxyReply::Challenge), 9, &t, &j, Route::Direct);
        assert!(matches!(d, Decision::Challenge { realm } if realm == "maknae"));
        let mut r = a.revocation;
        let fired = tokio::time::timeout(Duration::from_secs(1), r.fired()).await;
        assert_eq!(fired.ok(), Some(RevokeReason::Revoked));
        let mut r = other.revocation;
        let fired = tokio::time::timeout(Duration::from_millis(100), r.fired()).await;
        assert!(fired.is_err());
    }

    #[tokio::test]
    async fn a_refusal_keeps_its_status_and_reason_and_a_failure_is_unavailable() {
        let t = Arc::new(Tickets::default());
        let (j, lines) = capture::journal();
        let refuse = |status| ProxyReply::Refuse {
            status,
            reason: "not permitted".into(),
        };
        assert_eq!(
            refusal(&settle(Ok(refuse(403)), 1, &t, &j, Route::Direct)),
            Some((StatusCode::FORBIDDEN, "not permitted".into()))
        );
        for (sent, kept) in [
            (7, StatusCode::SERVICE_UNAVAILABLE),
            (200, StatusCode::SERVICE_UNAVAILABLE),
            (302, StatusCode::SERVICE_UNAVAILABLE),
            (399, StatusCode::SERVICE_UNAVAILABLE),
            (600, StatusCode::SERVICE_UNAVAILABLE),
            (400, StatusCode::BAD_REQUEST),
            (499, StatusCode::from_u16(499).unwrap()),
            (500, StatusCode::INTERNAL_SERVER_ERROR),
            (599, StatusCode::from_u16(599).unwrap()),
        ] {
            assert_eq!(
                refusal(&settle(Ok(refuse(sent)), 1, &t, &j, Route::Direct)).map(|r| r.0),
                Some(kept),
                "{sent}"
            );
        }
        assert!(lines.lock().unwrap().is_empty());
        let unavailable = Some((StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE.to_owned()));
        assert_eq!(
            refusal(&settle(
                Err("connect: refused".into()),
                1,
                &t,
                &j,
                Route::Direct
            )),
            unavailable
        );
        assert_eq!(
            refusal(&settle(Ok(ProxyReply::Recorded), 1, &t, &j, Route::Direct)),
            unavailable
        );
        assert_eq!(
            *lines.lock().unwrap(),
            vec![
                "maknae-proxy: maknaed unavailable: connect: refused".to_owned(),
                "maknae-proxy: maknaed unavailable: answered out of turn".to_owned(),
            ]
        );
        assert_eq!(t.held(), 0);
    }

    #[tokio::test]
    async fn a_decision_the_engine_gave_up_on_is_reported_abandoned_and_forgotten() {
        use crate::test_fakes::{me, start};
        let fake = start(
            Duration::from_millis(300),
            Arc::new(|f| match f {
                ProxyFrame::Decide { .. } => Some(admit("late", now_ms() + 60_000)),
                ProxyFrame::Closed { .. } => Some(ProxyReply::Recorded),
            }),
        );
        let kernel = Arc::new(Kernel {
            path: fake.path(),
            expected_uid: me(),
            bound: Duration::from_secs(5),
        });
        let tickets = Arc::new(Tickets::default());
        let (journal, lines) = capture::journal();
        let reporter = Arc::new(Reporter {
            kernel: Arc::clone(&kernel),
            tickets: Arc::clone(&tickets),
            journal,
            runtime: tokio::runtime::Handle::current(),
            in_flight: Arc::default(),
            report_bound: Duration::from_secs(5),
            abandoned: Default::default(),
        });
        let policy = KernelPolicy {
            kernel,
            tickets: Arc::clone(&tickets),
            reporter,
            lookup: Arc::new(|_, _, _| Ok(7)),
            proc_net_max_bytes: 1,
            route: Route::Direct,
        };
        let req = ProxyRequest::new(
            RequestKind::Tunnel,
            "example.com".into(),
            443,
            http::Method::CONNECT,
            None,
            microkosmos_proxy_engine::Peer::new(tcp()),
            Some(cred("maknae", SENTINEL.as_bytes())),
        );
        let cut = tokio::time::timeout(Duration::from_millis(50), policy.decide(&req)).await;
        assert!(cut.is_err());
        tokio::time::sleep(Duration::from_millis(800)).await;
        let frames = fake.taken();
        assert_eq!(frames.len(), 2, "{frames:?}");
        assert_eq!(
            frames[1],
            ProxyFrame::Closed {
                ticket: "late".into(),
                reason: ABANDONED.into(),
                bytes_up: 0,
                bytes_down: 0,
                duration_ms: 0,
            }
        );
        assert_eq!(tickets.held(), 0);
        assert!(lines.lock().unwrap().is_empty());
    }

    fn policy_on(
        kernel: std::path::PathBuf,
        tickets: &Arc<Tickets>,
    ) -> (KernelPolicy, Arc<Mutex<Vec<String>>>) {
        let kernel = Arc::new(Kernel {
            path: kernel,
            expected_uid: capture::me(),
            bound: Duration::from_secs(5),
        });
        let (journal, lines) = capture::journal();
        let reporter = Arc::new(Reporter {
            kernel: Arc::clone(&kernel),
            tickets: Arc::clone(tickets),
            journal,
            runtime: tokio::runtime::Handle::current(),
            in_flight: Arc::default(),
            report_bound: Duration::from_secs(5),
            abandoned: Default::default(),
        });
        let policy = KernelPolicy {
            kernel,
            tickets: Arc::clone(tickets),
            reporter,
            lookup: Arc::new(|_, _, _| Ok(7)),
            proc_net_max_bytes: 1,
            route: Route::Direct,
        };
        (policy, lines)
    }

    fn tunnel() -> ProxyRequest {
        ProxyRequest::new(
            RequestKind::Tunnel,
            "example.com".into(),
            443,
            http::Method::CONNECT,
            None,
            microkosmos_proxy_engine::Peer::new(tcp()),
            Some(cred("maknae", SENTINEL.as_bytes())),
        )
    }

    #[tokio::test]
    async fn an_admission_without_a_scope_does_not_decode() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let bytes = maknae_proto::encode_proxy_reply(&admit("t1", now_ms() + 60_000)).unwrap();
        let mut v: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let ciborium::Value::Map(outer) = &mut v else {
            panic!("not a map: {v:?}");
        };
        let ciborium::Value::Map(fields) = &mut outer[0].1 else {
            panic!("not a map: {outer:?}");
        };
        fields.retain(|(k, _)| k.as_text() != Some("scope"));
        let mut without = Vec::new();
        ciborium::into_writer(&v, &mut without).unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("raw.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            s.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut body).await.unwrap();
            let _ = s.write_all(&(without.len() as u32).to_be_bytes()).await;
            let _ = s.write_all(&without).await;
        });
        let tickets = Arc::new(Tickets::default());
        let (policy, lines) = policy_on(path, &tickets);
        let d = policy.decide(&tunnel()).await;
        assert_eq!(
            refusal(&d),
            Some((StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE.into()))
        );
        assert_eq!(tickets.held(), 0);
        let lines = lines.lock().unwrap().clone();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("maknae-proxy: maknaed unavailable: decode: ")
                && lines[0].contains("scope"),
            "{lines:?}"
        );
    }

    #[tokio::test]
    async fn an_admit_the_stop_state_refuses_is_a_403_naming_stopped() {
        let t = Arc::new(Tickets::default());
        let (j, lines) = capture::journal();
        t.replace_stops(vec![maknae_proto::desired::Resource::User(1000)]);
        let d = settle(Ok(admit("t1", now_ms() + 60_000)), 1, &t, &j, Route::Direct);
        assert_eq!(refusal(&d), Some((StatusCode::FORBIDDEN, STOPPED.into())));
        assert_eq!(STOPPED, "stopped");
        assert_eq!(t.held(), 0);
        t.replace_stops(vec![maknae_proto::desired::Resource::User(1001)]);
        let Decision::Admit(_) =
            settle(Ok(admit("t2", now_ms() + 60_000)), 1, &t, &j, Route::Direct)
        else {
            panic!("another uid's stop refuses nothing")
        };
        assert!(lines.lock().unwrap().is_empty());
    }
}
