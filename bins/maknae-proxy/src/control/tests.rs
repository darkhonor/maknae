#![cfg(test)]
#![allow(clippy::disallowed_methods)]

use std::sync::Mutex;

use maknae_proto::desired::{Ack, Applied, GraphReport, Resource, StandingDown, TaskRun};
use maknae_proto::{ScreenRule, TaskId};
use microkosmos_proxy_engine::{Revocation, RevokeReason};
use tokio::io::AsyncWriteExt;

use super::*;
use crate::test_fakes::{a_person, state, unminted, Pki, Session, DOMAIN};
use maknae_crypto::plane_key::PlaneKey;
use maknae_vault::test_pki::{IssueAnswer, TestCa, TRUST_DOMAIN};
use maknae_vault::IdentityKey;

fn lines() -> (Journal, Arc<Mutex<Vec<String>>>) {
    crate::test_fakes::journal()
}

fn said(lines: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    lines.lock().unwrap().clone()
}

fn me() -> u32 {
    maknae_io::effective_uid()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The endpoint served on a fresh socket over `tickets`, admitting the kernel at `kernel_uid`.
struct Served {
    _dir: tempfile::TempDir,
    path: PathBuf,
    control: Arc<Control>,
    serving: tokio::task::JoinHandle<io::Error>,
}

fn served(pki: &Pki, kernel: KernelOnly, tickets: Arc<Tickets>, journal: Journal) -> Served {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = dir.path().join("control.sock");
    let listener = pki.listener(&path);
    let control = Arc::new(Control::over(
        (kernel, maknae_vault::Crl::none(), pki.graph()),
        tickets,
        journal,
    ));
    let serving = tokio::spawn(serve(listener, Arc::clone(&control)));
    Served {
        _dir: dir,
        path,
        control,
        serving,
    }
}

fn kernel_here() -> KernelOnly {
    KernelOnly::new(me(), false)
}

fn held(
    tickets: &Arc<Tickets>,
    ticket: &str,
    scope: maknae_proto::desired::WorkScope,
) -> Revocation {
    tickets
        .admit(
            ticket.into(),
            ScreenRule::Named,
            1,
            Duration::from_secs(600),
            String::new(),
            scope,
        )
        .unwrap()
}

async fn fired(mut r: Revocation, within: Duration) -> Option<RevokeReason> {
    tokio::time::timeout(within, r.fired()).await.ok()
}

fn sentinel_ack(generation: u64) -> Ack {
    Ack {
        epoch: 7,
        received: generation,
        applied: Applied::Through(generation),
    }
}

#[test]
fn the_control_endpoint_admits_only_the_kernel() {
    let pki = Pki::new();
    let (journal, seen) = lines();
    let rt = runtime();
    rt.block_on(async {
        let s = served(
            &pki,
            kernel_here(),
            Arc::new(Tickets::default()),
            Arc::clone(&journal),
        );
        let mut kernel = pki.dial(&s.path, pki.kernel()).await.unwrap();
        assert_eq!(
            kernel.applied(state(1, Vec::new())).await,
            Some(sentinel_ack(1))
        );
        for plane in [
            maknae_vault::Plane::Egress,
            maknae_vault::Plane::Proxy,
            maknae_vault::Plane::Runner(maknae_vault::Audience::People),
        ] {
            let refused = match pki.dial(&s.path, pki.as_plane(plane)).await {
                Err(_) => None,
                Ok(mut other) => {
                    other.0.write_all(&[0, 0, 0, 0]).await.ok();
                    other.ack().await
                }
            };
            assert_eq!(refused, None, "{plane:?}");
        }
        let mut again = pki.dial(&s.path, pki.kernel()).await.unwrap();
        assert_eq!(
            again.applied(state(2, Vec::new())).await,
            Some(sentinel_ack(2))
        );
        s.serving.abort();
    });

    let (journal, lines_elsewhere) = lines();
    rt.block_on(async {
        let s = served(
            &pki,
            KernelOnly::new(me() + 1, false),
            Arc::new(Tickets::default()),
            journal,
        );
        let answered = match pki.dial(&s.path, pki.kernel()).await {
            Err(_) => None,
            Ok(mut kernel) => {
                kernel
                    .send(&StandingDown::State(state(1, Vec::new())))
                    .await;
                kernel.ack().await
            }
        };
        assert_eq!(answered, None);
        s.serving.abort();
    });
    assert_eq!(
        said(&lines_elsewhere),
        [format!(
            "maknae-proxy: 1 control connections refused from uid {}; the latest: NotTheKernel",
            me()
        )]
    );
    let seen = said(&seen);
    assert!(
        seen.iter()
            .all(|l| l.starts_with("maknae-proxy: ") && !l.contains("NotTheKernel")),
        "{seen:?}"
    );
}

#[test]
fn a_peer_not_at_the_kernels_uid_is_refused_before_its_handshake_and_throttled() {
    let pki = Pki::new();
    let (journal, lines) = lines();
    runtime().block_on(async {
        let s = served(
            &pki,
            KernelOnly::new(me() + 1, false),
            Arc::new(Tickets::default()),
            journal,
        );
        for _ in 0..3 {
            assert!(pki.dial(&s.path, pki.kernel()).await.is_err());
        }
        s.serving.abort();
    });
    let uid = me();
    assert_eq!(
        said(&lines),
        [
            format!("maknae-proxy: 1 control connections refused from uid {uid}; the latest: NotTheKernel"),
            format!("maknae-proxy: 2 control connections refused from uid {uid}; the latest: NotTheKernel"),
        ]
    );
}

#[test]
fn a_kernel_leaf_outside_maknaed_t_is_refused_after_its_handshake() {
    let pki = Pki::new();
    let (journal, lines) = lines();
    runtime().block_on(async {
        let s = served(
            &pki,
            KernelOnly::new(me(), true),
            Arc::new(Tickets::default()),
            journal,
        );
        let mut kernel = pki.dial(&s.path, pki.kernel()).await.unwrap();
        let down = StandingDown::State(state(1, Vec::new()));
        let _ = maknae_vault::framed::write_framed(&mut kernel.0, &down).await;
        assert_eq!(kernel.ack().await, None);
        s.serving.abort();
    });
    let lines = said(&lines);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!(
            "maknae-proxy: 1 control connections refused from uid {}; the latest: ",
            me()
        )),
        "{lines:?}"
    );
}

#[test]
fn an_undecodable_state_closes_every_tunnel() {
    let pki = Pki::new();
    let (journal, lines) = lines();
    let tickets = Arc::new(Tickets::new(Duration::from_secs(600)));
    runtime().block_on(async {
        let agent = maknae_proto::desired::WorkScope {
            uid: 2000,
            agent: Some("hobi".into()),
            task: Some(TaskRun {
                task: TaskId([3; 16]),
                run: 1,
            }),
            since: 0,
        };
        let person = held(&tickets, "person", a_person());
        let task = held(&tickets, "task", agent.clone());
        let s = served(&pki, kernel_here(), Arc::clone(&tickets), journal);
        let mut kernel = pki.dial(&s.path, pki.kernel()).await.unwrap();
        assert_eq!(
            kernel.applied(state(1, Vec::new())).await,
            Some(sentinel_ack(1))
        );
        kernel
            .0
            .write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff])
            .await
            .unwrap();
        let within = Duration::from_secs(5);
        assert_eq!(fired(person, within).await, Some(RevokeReason::Revoked));
        assert_eq!(fired(task, within).await, Some(RevokeReason::Revoked));
        assert_eq!(tickets.release("person").map(|r| r.expired), Some(false));
        assert_eq!(tickets.release("task").map(|r| r.expired), Some(false));
        assert_eq!(
            kernel.ack().await,
            Some(Ack {
                epoch: 0,
                received: 1,
                applied: Applied::Failed {
                    generation: 1,
                    code: ApplyFailure::Undecodable,
                    task: None,
                },
            })
        );
        assert_eq!(kernel.ack().await, None, "the session ends");
        assert_eq!(
            tickets
                .admit(
                    "late".into(),
                    ScreenRule::Named,
                    2,
                    Duration::from_secs(600),
                    String::new(),
                    a_person(),
                )
                .err(),
            Some(maknae_proto::desired::ResourceKind::Site),
            "nothing is admitted until the next state"
        );
        let mut next = pki.dial(&s.path, pki.kernel()).await.unwrap();
        assert_eq!(
            next.applied(state(1, Vec::new())).await,
            Some(sentinel_ack(1))
        );
        let _admitted = held(&tickets, "lifted", agent);
        s.serving.abort();
    });
    assert!(
        said(&lines).contains(
            &"maknae-proxy: the kernel's standing session sent a frame it could not read; every tunnel is closed"
                .to_string()
        ),
        "{:?}",
        said(&lines)
    );
}

#[test]
fn a_lost_ack_is_answered_again_on_the_next_beat() {
    let pki = Pki::new();
    let (journal, _lines) = lines();
    runtime().block_on(async {
        let s = served(&pki, kernel_here(), Arc::new(Tickets::default()), journal);
        let mut kernel = pki.dial(&s.path, pki.kernel()).await.unwrap();
        kernel
            .send(&StandingDown::State(state(4, vec![Resource::Site])))
            .await;
        let mut answers = vec![kernel.ack().await, kernel.ack().await];
        kernel
            .send(&StandingDown::Beat {
                epoch: 7,
                generation: 4,
                graph: None,
            })
            .await;
        answers.push(kernel.ack().await);
        assert_eq!(
            answers,
            [
                Some(Ack {
                    epoch: 7,
                    received: 4,
                    applied: Applied::Nothing,
                }),
                Some(sentinel_ack(4)),
                Some(sentinel_ack(4)),
            ]
        );
        s.serving.abort();
    });
}

#[test]
fn the_stop_state_names_the_runs_of_the_tickets_it_covers() {
    let tickets = Arc::new(Tickets::new(Duration::from_secs(600)));
    runtime().block_on(async {
        let run = TaskRun {
            task: TaskId([3; 16]),
            run: 2,
        };
        let scope = maknae_proto::desired::WorkScope {
            task: Some(run),
            ..a_person()
        };
        let _r = held(&tickets, "covered", scope);
        let stops = Stops(Arc::clone(&tickets));
        tickets.replace_stops(vec![Resource::Site]);
        assert_eq!(stops.running(), [run]);
    });
}

#[test]
fn applied_waits_until_every_covered_ticket_is_released() {
    let pki = Pki::new();
    let (journal, _lines) = lines();
    let tickets = Arc::new(Tickets::new(Duration::from_secs(600)));
    runtime().block_on(async {
        let r = held(&tickets, "covered", a_person());
        let s = served(&pki, kernel_here(), Arc::clone(&tickets), journal);
        let mut kernel = pki.dial(&s.path, pki.kernel()).await.unwrap();
        kernel
            .send(&StandingDown::State(state(1, vec![Resource::User(1000)])))
            .await;
        assert_eq!(
            kernel.ack().await.map(|a| a.applied),
            Some(Applied::Nothing)
        );
        assert_eq!(
            fired(r, Duration::from_secs(5)).await,
            Some(RevokeReason::Revoked)
        );
        kernel
            .send(&StandingDown::Beat {
                epoch: 7,
                generation: 1,
                graph: None,
            })
            .await;
        assert_eq!(
            kernel.ack().await.map(|a| a.applied),
            Some(Applied::Nothing),
            "not applied while the ticket is held"
        );
        assert!(!s.control.stops.settled());
        assert!(tickets.release("covered").is_some());
        assert!(s.control.stops.settled());
        assert_eq!(kernel.ack().await, Some(sentinel_ack(1)));
        s.serving.abort();
    });
}

#[test]
fn a_newer_session_displaces_the_older_and_a_closed_one_is_journalled() {
    let pki = Pki::new();
    let (journal, lines) = lines();
    runtime().block_on(async {
        let s = served(&pki, kernel_here(), Arc::new(Tickets::default()), journal);
        let mut older = pki.dial(&s.path, pki.kernel()).await.unwrap();
        assert_eq!(
            older.applied(state(1, Vec::new())).await,
            Some(sentinel_ack(1))
        );
        let mut newer = pki.dial(&s.path, pki.kernel()).await.unwrap();
        assert_eq!(
            newer.applied(state(2, Vec::new())).await,
            Some(sentinel_ack(2))
        );
        assert_eq!(older.ack().await, None, "the older session ends");
        drop(newer);
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while !said(&lines)
            .contains(&"maknae-proxy: the kernel's standing session closed".to_string())
        {
            assert!(std::time::Instant::now() < until, "{:?}", said(&lines));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        s.serving.abort();
    });
    assert_eq!(
        said(&lines),
        ["maknae-proxy: the kernel's standing session closed"],
        "a displaced session ends silently"
    );
}

#[test]
fn a_connection_past_every_opening_slot_is_closed_unanswered() {
    let pki = Pki::new();
    let (journal, lines) = lines();
    runtime().block_on(async {
        let s = served(&pki, kernel_here(), Arc::new(Tickets::default()), journal);
        let mut silent = Vec::new();
        for _ in 0..OPENING {
            silent.push(tokio::net::UnixStream::connect(&s.path).await.unwrap());
        }
        let until = std::time::Instant::now() + Duration::from_secs(5);
        let mut refused = false;
        while !refused {
            assert!(std::time::Instant::now() < until, "{:?}", said(&lines));
            refused = pki.dial(&s.path, pki.kernel()).await.is_err();
        }
        drop(silent);
        let until = std::time::Instant::now() + Duration::from_secs(5);
        let mut kernel = loop {
            assert!(std::time::Instant::now() < until, "no slot came free");
            if let Ok(kernel) = pki.dial(&s.path, pki.kernel()).await {
                break kernel;
            }
        };
        assert_eq!(
            kernel.applied(state(1, Vec::new())).await,
            Some(sentinel_ack(1))
        );
        s.serving.abort();
    });
    assert!(
        said(&lines).iter().any(|l| l.starts_with(
            "maknae-proxy: 1 control connections closed unanswered, every opening slot busy, from uid "
        )),
        "{:?}",
        said(&lines)
    );
}

#[test]
fn a_fatal_accept_error_ends_the_endpoint() {
    let pki = Pki::new();
    let (journal, lines) = lines();
    let ended = runtime().block_on(async {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let listener = pki.listener(&dir.path().join("c.sock"));
        let control = Arc::new(Control::over(
            (kernel_here(), maknae_vault::Crl::none(), pki.graph()),
            Arc::new(Tickets::default()),
            journal,
        ));
        control.accept_errors.lock().unwrap().extend([
            RawAcceptError::Accept(io::Error::from(io::ErrorKind::Interrupted)),
            RawAcceptError::PeerCreds("sentinel-875-creds".into()),
            RawAcceptError::Accept(io::Error::from(io::ErrorKind::ConnectionAborted)),
            RawAcceptError::Accept(io::Error::from(io::ErrorKind::PermissionDenied)),
        ]);
        tokio::time::timeout(Duration::from_secs(10), serve(listener, control)).await
    });
    let e = ended.expect("a fatal accept error ends the endpoint");
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    assert_eq!(
        said(&lines),
        ["maknae-proxy: 1 control connections refused from uid unknown; the latest: peer credentials: sentinel-875-creds"]
    );
}

#[test]
fn the_control_socket_is_the_one_systemd_passed_or_the_one_macos_binds() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let group = nix::unistd::getegid();
    let bound = || std::os::unix::net::UnixListener::bind(dir.path().join("p.sock"));
    let named = |s: &ControlSocket| match s {
        ControlSocket::Inherited(fd) => {
            format!("inherited {}", std::os::fd::AsRawFd::as_raw_fd(fd) >= 0)
        }
        ControlSocket::Bound { path, group: g } => {
            format!("bound {} {}", path.display(), *g == group)
        }
    };
    let taken = control_socket(
        1,
        Some("control"),
        |n| {
            assert_eq!(n, 0);
            bound().map(Some)
        },
        None,
    )
    .unwrap();
    assert_eq!(named(&taken), "inherited true");
    let at = PathBuf::from("/run/x/control.sock");
    let own = control_socket(0, None, |_| unreachable!(), Some((at.clone(), group))).unwrap();
    assert_eq!(named(&own), "bound /run/x/control.sock true");
    let refused = |passed, names: Option<&str>, bind: Option<(PathBuf, nix::unistd::Gid)>| {
        control_socket(passed, names, |_| Ok(None), bind)
            .err()
            .unwrap()
    };
    assert_eq!(refused(0, None, None), "systemd passed no control socket");
    assert_eq!(
        refused(1, Some("control"), Some((at.clone(), group))),
        "1 sockets were passed, but this proxy binds its own control socket"
    );
    assert_eq!(
        refused(1, Some("control"), None),
        "no control socket was passed"
    );
    for (passed, names) in [
        (1, Some("egress")),
        (1, None),
        (2, Some("control")),
        (2, Some("control:control")),
    ] {
        assert_eq!(
            refused(passed, names, None),
            format!("systemd passed {passed} sockets named {names:?}, not one named \"control\"")
        );
    }
    let e = control_socket(
        1,
        Some("control"),
        |_| Err(io::Error::other("sentinel-875")),
        None,
    )
    .err()
    .unwrap();
    assert_eq!(e, "the control socket: sentinel-875");
}

#[test]
fn the_proxy_refuses_to_start_without_its_identity_key_or_its_issuer_pin() {
    use std::os::unix::fs::PermissionsExt;
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let creds = tempfile::tempdir().unwrap();
    let refused = |trust_domain: &str| {
        plane(
            trust_domain,
            dir.path(),
            me(),
            dir.path(),
            creds.path().to_str(),
            maknae_crypto::Internal::default(),
        )
        .err()
        .expect("no start")
    };
    let why = refused(DOMAIN);
    assert!(why.starts_with("the plane issuer pin: "), "{why}");
    let pin = dir.path().join(maknae_vault::INT_CA_FILE);
    std::fs::write(&pin, pki.int.pem()).unwrap();
    std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
    let why = refused(DOMAIN);
    assert!(why.starts_with("the identity key: "), "{why}");
    let key = IdentityKey::generate().unwrap();
    std::fs::write(
        creds
            .path()
            .join(maknae_vault::PROXY_IDENTITY_KEY_CRED_NAME),
        &*key.to_pkcs8().unwrap(),
    )
    .unwrap();
    #[cfg(target_os = "macos")]
    {
        let why = refused(DOMAIN);
        assert!(why.starts_with("the identity key: "), "{why}");
    }
    #[cfg(not(target_os = "macos"))]
    {
        let why = refused("not a trust domain");
        assert!(why.starts_with("the plane client: "), "{why}");
        let plane = plane(
            DOMAIN,
            dir.path(),
            me(),
            dir.path(),
            creds.path().to_str(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        assert_eq!(
            plane.kernel,
            SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN)
        );
        assert!(
            plane.client.current_identity().is_none(),
            "nothing is minted"
        );
        std::fs::remove_file(dir.path().join(maknae_vault::INT_CA_FILE)).unwrap();
        let why = refused(DOMAIN);
        assert!(why.starts_with("the plane issuer pin: "), "{why}");
    }
}

#[test]
fn the_proxy_refuses_by_name_an_issuer_pin_another_could_change() {
    use std::os::unix::fs::PermissionsExt;
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let pin = dir.path().join(maknae_vault::INT_CA_FILE);
    std::fs::write(&pin, pki.int.pem()).unwrap();
    let named = format!(
        "the plane issuer pin: the CA pin {} cannot be trusted: ",
        pin.display()
    );
    for (owner, mode) in [(me() + 1, 0o644), (me(), 0o664)] {
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(mode)).unwrap();
        let why = plane(
            DOMAIN,
            dir.path(),
            owner,
            dir.path(),
            None,
            maknae_crypto::Internal::default(),
        )
        .err()
        .expect("no start");
        assert!(why.starts_with(&named), "{why}");
    }
}

#[test]
fn the_proxy_anchors_under_the_setting_it_is_given() {
    maknae_crypto::init().unwrap();
    let anchor = TestCa::root_on(&maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384);
    let over = |internal| {
        plane_over(
            PathBuf::from("/nonexistent/issue.sock"),
            TRUST_DOMAIN,
            &anchor.pin(),
            IdentityKey::generate().unwrap(),
            internal,
        )
    };
    let outside = maknae_crypto::Internal {
        own_ca: false,
        ..maknae_crypto::Internal::default()
    };
    assert!(over(outside).is_ok());
    assert_eq!(
        over(maknae_crypto::Internal::default())
            .err()
            .expect("no start"),
        format!(
            "the plane issuer pin: {}",
            maknae_vault::VaultError::ControlAnchor("ecdsa-p384-sha384".into())
        )
    );
}

fn issuing_ca() -> TestCa {
    maknae_crypto::init().unwrap();
    TestCa::new(PlaneKey::MlDsa87)
}

#[tokio::test(start_paused = true)]
async fn the_proxy_refused_its_leaf_asks_again_and_listens_once_it_holds_one() {
    let ca = issuing_ca();
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let issue = dir.path().join("issue.sock");
    let _kernel = ca.serve_issue(
        &issue,
        ca.kernel(PlaneKey::MlDsa87, None),
        vec![IssueAnswer::Refuse, IssueAnswer::Issue],
    );
    let plane = plane_over(
        issue,
        TRUST_DOMAIN,
        &ca.pin(),
        IdentityKey::generate().unwrap(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let (journal, lines) = lines();
    let path = dir.path().join("control.sock");
    let socket = ControlSocket::Bound {
        path: path.clone(),
        group: nix::unistd::getegid(),
    };
    let listener = listening(&plane, socket, &journal).await.unwrap();
    tokio::time::resume();
    let seen = said(&lines);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(
        seen[0].starts_with("maknae-proxy: asking for the plane leaf failed (")
            && seen[0].ends_with("; asking again in 1s"),
        "{seen:?}"
    );
    assert!(plane.client.current_identity().is_some());

    let control = Arc::new(Control::over(
        (
            kernel_here(),
            Arc::clone(&plane.crl),
            Arc::clone(&plane.graph),
        ),
        Arc::new(Tickets::default()),
        journal,
    ));
    let _serving = tokio::spawn(serve(listener, control));
    let (chain, key) = ca.leaf_der(
        &maknae_vault::Plane::Kernel.uri_san(TRUST_DOMAIN),
        &maknae_crypto::rcgen::PKCS_ML_DSA_87,
    );
    let mut kernel = Session(
        maknae_vault::PlaneConnector::connect_control_as_for_test(
            &path,
            chain,
            key,
            &ca.trust(),
            SanRule::for_plane(maknae_vault::Plane::Proxy, TRUST_DOMAIN),
        )
        .await
        .expect("the kernel verifies the issued leaf against the issuer alone"),
    );
    assert_eq!(
        kernel.applied(state(1, Vec::new())).await,
        Some(sentinel_ack(1))
    );
}

#[tokio::test]
async fn the_proxy_holds_only_the_graph_named_for_it() {
    let ca = issuing_ca();
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let issue = dir.path().join("issue.sock");
    let _kernel = ca.serve_issue(
        &issue,
        ca.kernel(PlaneKey::MlDsa87, None),
        vec![IssueAnswer::Issue],
    );
    let plane = plane_over(
        issue,
        TRUST_DOMAIN,
        &ca.pin(),
        IdentityKey::generate().unwrap(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let (journal, _lines) = lines();
    let path = dir.path().join("control.sock");
    let socket = ControlSocket::Bound {
        path: path.clone(),
        group: nix::unistd::getegid(),
    };
    let listener = listening(&plane, socket, &journal).await.unwrap();
    let control = Arc::new(Control::over(
        (
            kernel_here(),
            Arc::clone(&plane.crl),
            Arc::clone(&plane.graph),
        ),
        Arc::new(Tickets::default()),
        journal,
    ));
    let _serving = tokio::spawn(serve(listener, control));
    let (chain, key) = ca.leaf_der(
        &maknae_vault::Plane::Kernel.uri_san(TRUST_DOMAIN),
        &maknae_crypto::rcgen::PKCS_ML_DSA_87,
    );
    let mut kernel = Session(
        maknae_vault::PlaneConnector::connect_control_as_for_test(
            &path,
            chain,
            key,
            &ca.trust(),
            SanRule::for_plane(maknae_vault::Plane::Proxy, TRUST_DOMAIN),
        )
        .await
        .unwrap(),
    );
    let (egress, theirs) = ca.kernel_graph("maknae-egress", TRUST_DOMAIN, 1, &[]);
    kernel.send_graph(&egress).await;
    let refused = GraphReport {
        received: Some(theirs),
        applied: None,
    };
    assert_eq!(kernel.report().await, Some(refused));
    let (proxy, own) = ca.kernel_graph("maknae-proxy", TRUST_DOMAIN, 1, &[]);
    kernel.send_graph(&proxy).await;
    let held = GraphReport {
        received: Some(own),
        applied: Some(own),
    };
    assert_eq!(kernel.report().await, Some(held));
    let beat = StandingDown::Beat {
        epoch: 7,
        generation: 0,
        graph: Some(own),
    };
    kernel.send(&beat).await;
    kernel.ack().await.unwrap();
    let component = plane.graph.valid().map(|g| g.component.clone());
    assert_eq!(component.as_deref(), Some("maknae-proxy"));
}

#[tokio::test(start_paused = true)]
async fn a_stop_while_the_proxy_waits_for_its_leaf_exits_zero_having_served_nothing() {
    let ca = issuing_ca();
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let issue = dir.path().join("issue.sock");
    let (asked, mut refused) = tokio::sync::mpsc::unbounded_channel();
    let _kernel = ca.serve_issue_with(&issue, ca.kernel(PlaneKey::MlDsa87, None), move |_, _| {
        let _ = asked.send(());
        maknae_proto::issue::IssueReply::Refused
    });
    let plane = plane_over(
        issue,
        TRUST_DOMAIN,
        &ca.pin(),
        IdentityKey::generate().unwrap(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let (journal, lines) = lines();
    let path = dir.path().join("control.sock");
    let socket = ControlSocket::Bound {
        path: path.clone(),
        group: nix::unistd::getegid(),
    };
    let stop = Box::pin(async move {
        refused.recv().await;
    });
    let code = start(
        &plane.client,
        listening(&plane, socket, &journal),
        stop,
        &journal,
    )
    .await
    .err()
    .expect("nothing listens");
    assert_eq!(code, 0);
    assert!(!path.exists(), "no control socket was bound");
    assert!(plane.client.current_identity().is_none());
    let seen = said(&lines);
    assert_eq!(
        seen.last().map(String::as_str),
        Some("maknae-proxy: stopped by SIGTERM or SIGINT"),
        "{seen:?}"
    );
}

#[test]
fn a_minted_leaf_listens_on_the_passed_or_the_bound_socket_and_the_start_keeps_it() {
    let pki = Pki::new();
    let sockets = tempfile::tempdir_in("/tmp").unwrap();
    let (journal, lines) = lines();
    let minted = || {
        let client = unminted(&pki, maknae_vault::Plane::Proxy);
        client.install_identity_for_test(pki.int.leaf(
            &maknae_vault::Plane::Proxy.uri_san(DOMAIN),
            PlaneKey::MlDsa87,
            None,
        ));
        Plane {
            client,
            trust: pki.trust(),
            kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
            crl: maknae_vault::Crl::none(),
            graph: pki.graph(),
        }
    };
    runtime().block_on(async {
        let plane = minted();
        let path = sockets.path().join("bound.sock");
        let bound = listen(
            &plane,
            ControlSocket::Bound {
                path: path.clone(),
                group: nix::unistd::getegid(),
            },
        );
        assert!(bound.is_ok(), "{:?}", bound.err());
        assert!(path.exists());
        let again = listen(
            &plane,
            ControlSocket::Bound {
                path: sockets.path().join("again.sock"),
                group: nix::unistd::getegid(),
            },
        );
        assert!(again
            .err()
            .is_some_and(|e| e.starts_with("the plane leaf: ")));

        let plane = minted();
        let path = sockets.path().join("passed.sock");
        let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let passed = listen(&plane, ControlSocket::Inherited(fd)).unwrap();
        let stop = Box::pin(std::future::pending::<()>());
        let started = start(&plane.client, async { Ok(passed) }, stop, &journal).await;
        assert!(started.is_ok());
        assert!(
            plane.client.current_identity().is_some(),
            "the leaf is kept"
        );

        let plane = minted();
        let file = sockets.path().join("not-a-socket");
        std::fs::write(&file, "").unwrap();
        let fd = OwnedFd::from(std::fs::File::open(&file).unwrap());
        assert!(listen(&plane, ControlSocket::Inherited(fd))
            .err()
            .is_some_and(|e| e.starts_with("the control socket: ")));
    });
    assert!(said(&lines).is_empty());
}

#[test]
fn a_refusal_or_a_stop_before_the_endpoint_listens_retires_the_leaf() {
    let pki = Pki::new();
    let rt = runtime();
    let ends = |refused: bool| {
        let client = unminted(&pki, maknae_vault::Plane::Proxy);
        client.install_identity_for_test(pki.int.leaf(
            &maknae_vault::Plane::Proxy.uri_san(DOMAIN),
            PlaneKey::MlDsa87,
            None,
        ));
        let (journal, lines) = lines();
        let started = async move {
            match refused {
                true => Err("sentinel-875-after-mint".to_string()),
                false => std::future::pending().await,
            }
        };
        let stop = Box::pin(async move {
            if refused {
                std::future::pending::<()>().await;
            }
        });
        let code = rt
            .block_on(start(&client, started, stop, &journal))
            .err()
            .expect("nothing listens");
        assert!(client.current_identity().is_none(), "the leaf is retired");
        (code, said(&lines))
    };
    assert_eq!(
        ends(true),
        (
            1,
            vec!["maknae-proxy: refusing to start: sentinel-875-after-mint".to_string()]
        )
    );
    assert_eq!(
        ends(false),
        (
            0,
            vec!["maknae-proxy: stopped by SIGTERM or SIGINT; the leaf is retired".to_string()]
        )
    );
}

#[test]
fn the_proxy_ends_on_a_stop_the_endpoints_failure_or_the_leafs_lapse() {
    let pki = Pki::new();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ended = |serving_fails: bool, stops: bool, holds_a_leaf: bool| {
        let client = unminted(&pki, maknae_vault::Plane::Proxy);
        if holds_a_leaf {
            client.install_identity_for_test(pki.int.leaf(
                &maknae_vault::Plane::Proxy.uri_san(DOMAIN),
                PlaneKey::MlDsa87,
                None,
            ));
        }
        let (journal, lines) = lines();
        let serving = async move {
            match serving_fails {
                true => "sentinel-875-serving".to_string(),
                false => std::future::pending().await,
            }
        };
        let stop = async move {
            if !stops {
                std::future::pending::<()>().await;
            }
        };
        let halted = Arc::clone(&journal);
        let halt = move || halted("halted".into());
        let code = rt.block_on(until_ended(
            Arc::clone(&client),
            serving,
            stop,
            halt,
            &journal,
        ));
        assert!(client.current_identity().is_none());
        (code, said(&lines))
    };
    let failed = || {
        (
            1,
            vec![
                "halted".to_string(),
                "maknae-proxy: sentinel-875-serving".to_string(),
            ],
        )
    };
    assert_eq!(
        ended(true, true, true),
        failed(),
        "a failure ready with a stop wins"
    );
    assert_eq!(ended(true, false, false), failed());
    let stopped = || {
        (
            0,
            vec!["maknae-proxy: stopped by SIGTERM or SIGINT; the leaf is retired".to_string()],
        )
    };
    assert_eq!(
        ended(false, true, true),
        stopped(),
        "a stop alone does not halt"
    );
    assert_eq!(ended(false, true, false), stopped());
    let (code, said) = ended(false, false, false);
    assert_eq!(code, 1);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[0], "halted");
    assert!(
        said[1].starts_with("maknae-proxy: the plane leaf can no longer be renewed: "),
        "{said:?}"
    );
}

#[test]
fn a_sigterm_or_a_sigint_is_a_stop() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for signal in [nix::sys::signal::SIGTERM, nix::sys::signal::SIGINT] {
        rt.block_on(async {
            let stop = stopped().unwrap();
            nix::sys::signal::raise(signal).unwrap();
            tokio::time::timeout(Duration::from_secs(5), stop)
                .await
                .unwrap_or_else(|_| panic!("{signal} stops the proxy"));
        });
    }
}

#[test]
fn a_member_given_a_crl_refuses_a_listed_kernel_leaf_at_its_next_handshake() {
    let pki = Pki::new();
    let (journal, _seen) = lines();
    let kernel = pki.kernel();
    let listed =
        maknae_vault::encode_list(
            [maknae_vault::test_pki::serial(kernel.0[0].as_ref()).as_slice()],
        );
    let rt = runtime();
    rt.block_on(async {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("control.sock");
        let crl = maknae_vault::Crl::none();
        let listener = pki.listener_over(&path, Arc::clone(&crl));
        let control = Arc::new(Control::over(
            (kernel_here(), Arc::clone(&crl), pki.graph()),
            Arc::new(Tickets::default()),
            journal,
        ));
        let _serving = tokio::spawn(serve(listener, control));
        let mut session = pki.dial(&path, kernel.clone()).await.unwrap();
        assert_eq!(
            session.applied(state(1, Vec::new())).await,
            Some(sentinel_ack(1))
        );
        for part in (0..).map_while(|i| maknae_proto::desired::CrlPart::of(&listed, i)) {
            session.send(&StandingDown::CrlPart(part)).await;
        }
        let mut byte = [0u8; 1];
        let ended = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::io::AsyncReadExt::read(&mut session.0, &mut byte),
        )
        .await
        .expect("the listed kernel's session is ended");
        assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
        let refused = match pki.dial(&path, kernel).await {
            Err(_) => None,
            Ok(mut again) => again.applied(state(2, Vec::new())).await,
        };
        assert_eq!(refused, None, "the listed leaf");
    });
}
