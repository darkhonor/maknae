#![cfg(test)]
#![allow(clippy::disallowed_methods)]
use super::*;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen::{self, PKCS_ML_DSA_87};
use maknae_launch_gate::suite::rig_in;
use maknae_proto::component::{ReportText, RuntimeStep};
use maknae_proto::run_order::NotStartedStep;
use maknae_vault::{Audience, Plane, PlaneConnector, SanRule};
use std::os::unix::fs::PermissionsExt;

const DOMAIN: &str = "sentinel-874-member";

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap()
}

fn anchor(dir: &Path) -> maknae_io::Anchor {
    maknae_io::open_anchor(
        dir,
        maknae_io::AnchorRequired {
            owner: Some(maknae_io::effective_uid()),
            mode_mask: Some(0o077),
        },
        maknae_io::StrategyPref::Auto,
    )
    .unwrap()
}

#[test]
fn the_sockets_are_taken_by_the_names_their_units_give_them() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let bind = |name: &str| std::os::unix::net::UnixListener::bind(dir.path().join(name));
    let (order, relay) = (bind("o").unwrap(), bind("r").unwrap());
    let held = std::sync::Mutex::new(vec![Some(order), Some(relay)]);
    let take = |n: usize| Ok(held.lock().unwrap()[n].take());
    let (order, relay) = inherited(Some("order:relay"), take).unwrap();
    let named = |fd: &OwnedFd| {
        std::os::unix::net::UnixListener::from(fd.try_clone().unwrap())
            .local_addr()
            .unwrap()
            .as_pathname()
            .unwrap()
            .to_path_buf()
    };
    assert_eq!(named(&order), dir.path().join("o"));
    assert_eq!(
        relay.local_addr().unwrap().as_pathname().unwrap(),
        dir.path().join("r")
    );
    let swapped = std::sync::Mutex::new(vec![Some(bind("r2").unwrap()), Some(bind("o2").unwrap())]);
    let (order, relay) = inherited(Some("relay:order"), |n| {
        Ok(swapped.lock().unwrap()[n].take())
    })
    .unwrap();
    assert_eq!(named(&order), dir.path().join("o2"));
    assert_eq!(
        relay.local_addr().unwrap().as_pathname().unwrap(),
        dir.path().join("r2")
    );
    for names in [
        None,
        Some("order"),
        Some("order:order"),
        Some("relay:relay"),
        Some("maknae-tool-run.socket:maknae-tool-run.socket"),
        Some("order:relay:extra"),
    ] {
        let err = inherited(names, |_| Ok(None)).unwrap_err();
        assert!(
            err.contains("not one \"order\" and one \"relay\""),
            "{names:?}: {err}"
        );
    }
    let err = inherited(Some("order:relay"), |_| Ok(None)).unwrap_err();
    assert_eq!(err, "no order socket was passed");
    let one = std::sync::Mutex::new(vec![Some(bind("p").unwrap()), None]);
    let err = inherited(Some("order:relay"), |n| Ok(one.lock().unwrap()[n].take())).unwrap_err();
    assert_eq!(err, "no relay socket was passed");
    let err = inherited(Some("order:relay"), |_| {
        Err(io::Error::other("sentinel-874"))
    })
    .unwrap_err();
    assert!(
        err.contains("order socket") && err.contains("sentinel-874"),
        "{err}"
    );
}

struct Nobody;

impl Orders for Nobody {
    fn subject(&self, _: &WireObligation) -> Result<Subject, LaunchRefusalCode> {
        Err(LaunchRefusalCode::NotMine)
    }

    fn serves(&self) -> Serves {
        Serves::People
    }
}

/// `serve` over a fresh order socket and a relay listener whose accept fails once its peer
/// writes, ticking `tick`.
fn serving(
    tick: Tick,
) -> (
    tokio::task::JoinHandle<String>,
    std::os::unix::net::UnixStream,
) {
    maknae_crypto::init().unwrap();
    let rig = rig_in(Path::new("/tmp"));
    let root = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
    let int = root.intermediate("maknae-int", &PKCS_ML_DSA_87);
    let (chain, key) = int.leaf_der(
        &Plane::Runner(Audience::People).uri_san(DOMAIN),
        &PKCS_ML_DSA_87,
    );
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let held_dir = private_dir();
    let say: Say = Arc::new(|_: &str| {});
    let held = HeldStore::open(anchor(held_dir.path()), rig.clock(), Arc::clone(&say)).unwrap();
    let server = OrderServer::new(
        Arc::new(Nobody),
        (
            maknae_vault::KernelOnly::new(maknae_io::effective_uid(), false),
            maknae_vault::Crl::none(),
        ),
        Arc::new(held),
        Arc::new(maknae_io::RamLocks::process().clone()),
        say,
        maknae_launch_gate::ordered::relay_peer(),
        Duration::from_secs(1),
    );
    let order =
        OwnedFd::from(std::os::unix::net::UnixListener::bind(dir.path().join("order")).unwrap());
    let order = PlaneListener::control_from_inherited(
        order,
        ServerIdentity::from_leaf_for_test(chain, key),
        ControlTrust::from_pin(&root.pin_over(&int), maknae_vault::Crl::none()).unwrap(),
        SanRule::for_plane(Plane::Kernel, DOMAIN),
    )
    .unwrap();
    let (end, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let relay = std::os::unix::net::UnixListener::from(OwnedFd::from(end));
    relay.set_nonblocking(true).unwrap();
    let relay = UnixListener::from_std(relay).unwrap();
    (tokio::spawn(serve(server, order, relay, tick)), peer)
}

fn counted() -> (Tick, Arc<std::sync::atomic::AtomicUsize>) {
    let ticked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ticks = Arc::clone(&ticked);
    let tick: Tick = Arc::new(move || {
        ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    (tick, ticked)
}

#[tokio::test]
async fn serving_stops_naming_the_socket_that_failed_and_ticks_meanwhile() {
    let (tick, ticked) = counted();
    let (serving, mut peer) = serving(tick);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        ticked.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the tick runs while serving"
    );
    std::io::Write::write_all(&mut peer, b"x").unwrap();
    let why = tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("serve stops when a socket fails")
        .unwrap();
    assert!(
        why.starts_with("the relay socket stopped accepting: "),
        "{why}"
    );
}

#[tokio::test]
async fn a_cancelled_serve_stops_its_tick() {
    let (tick, ticked) = counted();
    let (serving, _peer) = serving(tick);
    tokio::time::sleep(Duration::from_millis(200)).await;
    serving.abort();
    let _ = serving.await;
    let at_cancel = ticked.load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(
        ticked.load(std::sync::atomic::Ordering::SeqCst),
        at_cancel,
        "no tick runs once serving is cancelled"
    );
}

#[tokio::test]
async fn the_order_socket_serves_its_identity_to_the_kernel_alone() {
    maknae_crypto::init().unwrap();
    let root = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
    let int = root.intermediate("maknae-int", &PKCS_ML_DSA_87);
    let trust = ControlTrust::from_pin(&root.pin_over(&int), maknae_vault::Crl::none()).unwrap();
    let (chain, key) = int.leaf_der(
        &Plane::Runner(Audience::People).uri_san(DOMAIN),
        &PKCS_ML_DSA_87,
    );
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = dir.path().join("order");
    let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let listener = Arc::new(
        order_listener(
            fd,
            ServerIdentity::from_leaf_for_test(chain, key),
            Arc::clone(&trust),
            DOMAIN,
        )
        .unwrap(),
    );
    let served = tokio::spawn(async move {
        let mut admitted = Vec::new();
        for _ in 0..3 {
            let (raw, creds) = listener.accept_raw().await.unwrap();
            let done = listener
                .finish_handshake(raw, creds, Duration::from_secs(5))
                .await;
            admitted.push(done.is_ok());
        }
        admitted
    });
    let dial = |san: String, expect: Plane| {
        let (chain, key) = int.leaf_der(&san, &rcgen::PKCS_ML_DSA_87);
        PlaneConnector::connect_control_as_for_test(
            &path,
            chain,
            key,
            &trust,
            SanRule::for_plane(expect, DOMAIN),
        )
    };
    let people = Plane::Runner(Audience::People);
    let kernel = dial(Plane::Kernel.uri_san(DOMAIN), people).await;
    assert!(kernel.is_ok(), "the kernel is served the member's identity");
    let other = dial(Plane::Runner(Audience::Agents).uri_san(DOMAIN), people).await;
    let elsewhere = dial(
        Plane::Kernel.uri_san(DOMAIN),
        Plane::Runner(Audience::Agents),
    )
    .await;
    assert!(
        elsewhere.is_err(),
        "the identity served is the one attached"
    );
    let admitted = tokio::time::timeout(Duration::from_secs(10), served)
        .await
        .unwrap()
        .unwrap();
    drop(other);
    assert_eq!(
        admitted[..2],
        [true, false],
        "only the kernel's leaf is admitted"
    );
}

#[test]
fn the_order_sockets_one_peer_is_maknaeds_account() {
    assert_eq!(
        kernel_uid(|name| Ok((name == "_maknae").then_some(977))),
        Ok(977)
    );
    let absent = kernel_uid(|_| Ok(None)).unwrap_err();
    assert!(absent.contains("_maknae does not exist"), "{absent}");
    let failed = kernel_uid(|_| Err(io::Error::other("sentinel-874-nss"))).unwrap_err();
    assert!(failed.contains("sentinel-874-nss"), "{failed}");
}

#[test]
fn the_held_store_is_a_private_directory_in_its_root() {
    let root = private_dir();
    let say: Say = Arc::new(|_: &str| {});
    held_store(&anchor(root.path()), root.path(), &say).unwrap();
    let mode = std::fs::metadata(root.path().join(HELD_DIR))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(
        held_store(&anchor(root.path()), root.path(), &say).is_ok(),
        "an existing store reopens"
    );
    std::fs::set_permissions(
        root.path().join(HELD_DIR),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let refused = held_store(&anchor(root.path()), Path::new("/sentinel-874"), &say)
        .err()
        .unwrap();
    assert!(
        refused.starts_with("/sentinel-874/held cannot be "),
        "{refused}"
    );
}

#[test]
fn a_target_failure_keeps_its_code_and_cause() {
    assert_eq!(failure(TargetError::Stopped), LaunchFailure::Stopped);
    assert_eq!(
        failure(TargetError::Refused(LaunchRefusalCode::Unhardened)),
        LaunchFailure::NotStarted {
            code: LaunchRefusalCode::Unhardened,
            step: NotStartedStep::Other,
            said: ReportText::default()
        }
    );
    let stderr = ReportText::scrub(b"sentinel-874");
    assert_eq!(
        failure(TargetError::Runtime {
            step: RuntimeStep::Create,
            stderr: stderr.clone()
        }),
        LaunchFailure::NotStarted {
            code: LaunchRefusalCode::Runtime,
            step: NotStartedStep::Runtime(RuntimeStep::Create),
            said: stderr
        }
    );
}

struct NoLaunch;

impl Launch for NoLaunch {
    fn start<'a>(
        &'a self,
        _: OrderedRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Started>, LaunchFailure>> {
        Box::pin(async { Err(LaunchFailure::Stopped) })
    }
}

#[test]
fn a_helper_takes_orders_for_its_own_uid_alone() {
    let rig = rig_in(Path::new("/tmp"));
    let gate = Arc::new(rig.open_gate().unwrap());
    let launch: Arc<dyn Launch> = Arc::new(NoLaunch);
    let orders = HelperOrders {
        uid: rig.euid(),
        agent: "sentinel-875-hobi".into(),
        gate: Arc::clone(&gate),
        launch: Arc::clone(&launch),
    };
    assert_eq!(orders.serves(), Serves::Agent("sentinel-875-hobi".into()));
    let mine = orders.subject(&rig.signed(1, None)).ok().unwrap();
    assert_eq!(mine.uid, rig.euid());
    assert!(Arc::ptr_eq(&mine.gate, &gate));
    assert!(Arc::ptr_eq(&mine.launch, &launch));
    let mut theirs = rig.unsigned(2, None);
    theirs
        .params
        .insert(SUBJECT_UID.into(), WireAttr::Int(i64::from(rig.euid()) + 1));
    assert_eq!(
        orders.subject(&theirs).err(),
        Some(LaunchRefusalCode::NotMine)
    );
    let mut unnamed = rig.unsigned(3, None);
    unnamed.params.remove(SUBJECT_UID);
    assert_eq!(
        orders.subject(&unnamed).err(),
        Some(LaunchRefusalCode::Frame)
    );
    for bad in [
        WireAttr::Int(-1),
        WireAttr::Int(1 << 40),
        WireAttr::Str("7".into()),
    ] {
        let mut ob = rig.unsigned(4, None);
        ob.params.insert(SUBJECT_UID.into(), bad);
        assert_eq!(subject_uid(&ob), None);
    }
}

#[test]
fn the_kernel_only_admission_is_maknaeds_uid_in_its_domain() {
    let kernel = kernel_only(|name| Ok((name == "_maknae").then_some(977))).unwrap();
    let creds = |uid| maknae_vault::PeerCreds {
        uid,
        gid: None,
        pid: None,
    };
    let domain = Some("system_u:system_r:maknaed_t:s0");
    assert!(kernel.admit_local(&creds(977), domain).is_ok());
    assert!(kernel.admit_local(&creds(978), domain).is_err());
    let absent = kernel_only(|_| Ok(None)).err().unwrap();
    assert!(absent.contains("_maknae does not exist"), "{absent}");
}

#[test]
fn a_host_uid_is_the_accounts_own() {
    assert_eq!(host_uid("root").unwrap(), Some(0));
    assert_eq!(host_uid("sentinel-874-nobody").unwrap(), None);
}

#[test]
fn the_control_trust_is_the_pin_in_the_ca_dir() {
    let root = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
    let int = root.intermediate("maknae-int", &PKCS_ML_DSA_87);
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let missing = control_trust(dir.path(), &maknae_vault::Crl::none())
        .err()
        .unwrap();
    assert!(!missing.is_empty());
    std::fs::create_dir(dir.path().join("tls")).unwrap();
    std::fs::write(dir.path().join("tls/maknae-root-ca.crt"), root.pem()).unwrap();
    std::fs::write(dir.path().join("tls/maknae-int-ca.crt"), int.pem()).unwrap();
    assert!(control_trust(dir.path(), &maknae_vault::Crl::none()).is_ok());
}

#[tokio::test]
async fn the_leaf_is_retired_whatever_the_work_returns() {
    for work in [Err("refused".to_string()), Ok("served".to_string())] {
        let retired = std::sync::atomic::AtomicBool::new(false);
        let got = then_retire(async { work.clone() }, async {
            retired.store(true, std::sync::atomic::Ordering::SeqCst);
            "sentinel-874-revoked"
        })
        .await;
        assert_eq!(got, (work.clone(), "sentinel-874-revoked"));
        assert!(
            retired.load(std::sync::atomic::Ordering::SeqCst),
            "{work:?}"
        );
    }
}

const SIGNALLED_CHILD: &str = "MAKNAE_TEST_SIGNALLED_MEMBER";

/// A member's stop and retire, run as a child of the test below so its signal reaches no other
/// test.
#[test]
fn a_signalled_member_child() {
    if std::env::var_os(SIGNALLED_CHILD).is_none() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stop = stopped().unwrap();
        println!("sentinel-874-ready");
        let work = async {
            Ok(tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(30)) => Served::Ended("no signal came".into()),
                () = stop => Served::Stopped,
            })
        };
        let said: Say = Arc::new(|line: &str| println!("{line}"));
        let retire = async {
            println!("retired");
            Ok(())
        };
        let (served, revoked) = then_retire(work, retire).await;
        assert_eq!(ended(served, revoked, &said), Ok(()));
    });
}

#[test]
fn a_sigterm_or_sigint_stops_the_member_cleanly_and_its_leaf_is_retired() {
    use rustix::process::{kill_process, Pid, Signal};
    use std::io::BufRead;
    for signal in [Signal::TERM, Signal::INT] {
        let mut child = crate::fixture::Reaped::new(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ordered::tests::a_signalled_member_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SIGNALLED_CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.ends_with("sentinel-874-ready\n") {
            line.clear();
            assert_ne!(
                out.read_line(&mut line).unwrap(),
                0,
                "the child never got ready"
            );
        }
        kill_process(Pid::from_child(&child), signal).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                std::time::Instant::now() <= deadline,
                "{signal:?} did not stop the member"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut out, &mut rest).unwrap();
        assert!(status.success(), "{signal:?}: {status:?}\n{rest}");
        assert!(
            rest.contains("retired\nstopped by SIGTERM or SIGINT; the leaf is retired and its Vault token revoked\n"),
            "{signal:?}: {rest}"
        );
    }
}

#[test]
fn a_stop_is_a_clean_end_an_end_after_the_start_ends_serving_and_any_other_a_refusal() {
    let said: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let into = Arc::clone(&said);
    let say: Say = Arc::new(move |line: &str| into.lock().unwrap().push(line.to_owned()));
    assert_eq!(ended(Ok(Served::Stopped), Ok(()), &say), Ok(()));
    assert_eq!(
        ended(
            Ok(Served::Ended("sentinel-874-lapsed".into())),
            Ok(()),
            &say
        ),
        Err(End::Ended("sentinel-874-lapsed".into()))
    );
    assert_eq!(
        ended(Err("sentinel-874-refused".into()), Ok(()), &say),
        Err(End::Refused("sentinel-874-refused".into()))
    );
    assert_eq!(
        *said.lock().unwrap(),
        ["stopped by SIGTERM or SIGINT; the leaf is retired and its Vault token revoked"]
    );
}

#[test]
fn a_revoke_that_failed_is_journalled_as_a_token_left_to_its_ttl_and_never_as_revoked() {
    let said: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let into = Arc::clone(&said);
    let say: Say = Arc::new(move |line: &str| into.lock().unwrap().push(line.to_owned()));
    let refused = || Err(RevokeFailure::Refused("sentinel-874-vault-text".into()));
    assert_eq!(
        ended(Ok(Served::Stopped), Err(RevokeFailure::Busy), &say),
        Ok(())
    );
    assert_eq!(ended(Ok(Served::Stopped), refused(), &say), Ok(()));
    assert_eq!(
        ended(
            Ok(Served::Ended("sentinel-874-after-mint".into())),
            refused(),
            &say
        ),
        Err(End::Ended("sentinel-874-after-mint".into()))
    );
    assert_eq!(
        *said.lock().unwrap(),
        [
            "stopped by SIGTERM or SIGINT; the leaf is retired, but its Vault token was not revoked (its Vault client stayed busy) and may stay valid until its TTL",
            "stopped by SIGTERM or SIGINT; the leaf is retired, but its Vault token was not revoked (Vault refused the revoke or did not answer it) and may stay valid until its TTL",
            "its Vault token was not revoked (Vault refused the revoke or did not answer it) and may stay valid until its TTL",
        ]
    );
}

#[tokio::test]
async fn a_failure_ready_with_a_stop_is_the_exit_and_is_journalled() {
    let say: Say = Arc::new(|_: &str| {});
    for _ in 0..64 {
        let served = first_end(
            async { "sentinel-874-failed".to_string() },
            std::future::ready(Ok::<&str, &str>("sentinel-874-lapsed")),
            async {},
        )
        .await;
        assert_eq!(served, Served::Ended("sentinel-874-failed".into()));
        let mut err = Vec::new();
        let status = maknae_launch_gate::exit::status(
            "maknae-launch",
            ended(Ok(served), Ok(()), &say),
            &mut err,
        );
        assert_eq!(status, 1);
        assert_eq!(
            err,
            b"maknae-launch: stopped serving: sentinel-874-failed\n"
        );
    }
}

#[tokio::test]
async fn the_supervisor_or_a_stop_ends_serving_alone() {
    use std::future::{pending, ready};
    assert_eq!(
        first_end(
            pending(),
            ready(Ok::<_, &str>("sentinel-874-lapsed")),
            pending()
        )
        .await,
        Served::Ended("the member's Vault identity lapsed: sentinel-874-lapsed".into())
    );
    assert_eq!(
        first_end(
            pending(),
            ready(Err::<&str, _>("sentinel-874-panicked")),
            pending()
        )
        .await,
        Served::Ended("the member's Vault supervisor ended: sentinel-874-panicked".into())
    );
    assert_eq!(
        first_end(pending(), pending::<Result<&str, &str>>(), ready(())).await,
        Served::Stopped
    );
}

#[test]
fn a_held_store_entry_that_cannot_be_read_is_removed_and_journalled_to_the_member() {
    let root = private_dir();
    let said: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let into = Arc::clone(&said);
    let say: Say = Arc::new(move |line: &str| into.lock().unwrap().push(line.to_owned()));
    held_store(&anchor(root.path()), root.path(), &say).unwrap();
    let junk = root.path().join(HELD_DIR).join("sentinel-874-junk");
    std::fs::write(&junk, b"").unwrap();
    held_store(&anchor(root.path()), root.path(), &say).unwrap();
    assert_eq!(
        *said.lock().unwrap(),
        ["held output \"sentinel-874-junk\" cannot be read; removed"]
    );
    assert!(!junk.exists());
}

#[test]
fn an_order_socket_that_is_not_a_listening_unix_socket_is_refused() {
    maknae_crypto::init().unwrap();
    let root = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
    let int = root.intermediate("maknae-int", &PKCS_ML_DSA_87);
    let trust = ControlTrust::from_pin(&root.pin_over(&int), maknae_vault::Crl::none()).unwrap();
    let (chain, key) = int.leaf_der(
        &Plane::Runner(Audience::People).uri_san(DOMAIN),
        &PKCS_ML_DSA_87,
    );
    let file = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
    let refused = order_listener(
        file,
        ServerIdentity::from_leaf_for_test(chain, key),
        trust,
        DOMAIN,
    )
    .err()
    .unwrap();
    assert!(refused.contains("not a Unix socket"), "{refused}");
}

#[tokio::test]
async fn a_started_launch_is_killed_through_its_running_tool() {
    struct Tool(Arc<std::sync::atomic::AtomicUsize>);
    impl Running for Tool {
        fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>> {
            Box::pin(async { Ok(0) })
        }
        fn output(&mut self) -> ToolOutput {
            ToolOutput::empty()
        }
        fn kill(&mut self) -> BoxFuture<'_, ()> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {})
        }
    }
    let kills = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut started = OnRunning(Box::new(Tool(Arc::clone(&kills))));
    Started::kill(&mut started).await;
    assert_eq!(kills.load(std::sync::atomic::Ordering::SeqCst), 1);
}
