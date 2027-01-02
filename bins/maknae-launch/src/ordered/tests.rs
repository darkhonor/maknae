#![cfg(test)]
#![allow(clippy::disallowed_methods)]
use super::*;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen::{self, PKCS_ML_DSA_87};
use maknae_launch_gate::suite::rig_in;
use maknae_proto::component::{ReportText, RuntimeStep};
use maknae_proto::run_order::NotStartedStep;
use maknae_vault::agent_enroll::AgentId;
use maknae_vault::test_pki::{IssueAnswer, TestCa, TRUST_DOMAIN};
use maknae_vault::{Audience, IdentityKey, Plane, PlaneConnector, SanRule};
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
            GraphHold::new(int.trust(), DOMAIN, &people().identity_name()),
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
        ControlTrust::from_pin(
            &int.pin(),
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap(),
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
    let trust = ControlTrust::from_pin(
        &int.pin(),
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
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

const SIGNALLED_CHILD: &str = "MAKNAE_TEST_SIGNALLED_MEMBER";

/// A member's stop, run as a child of the test below so its signal reaches no other test.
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
        let served = tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(30)) => Served::Ended("no signal came".into()),
            () = stop => Served::Stopped,
        };
        let said: Say = Arc::new(|line: &str| println!("{line}"));
        assert_eq!(ended(Ok(served), &said), Ok(()));
    });
}

#[test]
fn a_sigterm_or_sigint_stops_the_member_cleanly() {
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
            rest.contains("stopped by SIGTERM or SIGINT\n"),
            "{signal:?}: {rest}"
        );
    }
}

#[test]
fn a_stop_is_a_clean_end_an_end_after_the_start_ends_serving_and_any_other_a_refusal() {
    let said: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let into = Arc::clone(&said);
    let say: Say = Arc::new(move |line: &str| into.lock().unwrap().push(line.to_owned()));
    assert_eq!(ended(Ok(Served::Stopped), &say), Ok(()));
    assert_eq!(
        ended(Ok(Served::Ended("sentinel-874-lapsed".into())), &say),
        Err(End::Ended("sentinel-874-lapsed".into()))
    );
    assert_eq!(
        ended(Err("sentinel-874-refused".into()), &say),
        Err(End::Refused("sentinel-874-refused".into()))
    );
    assert_eq!(*said.lock().unwrap(), ["stopped by SIGTERM or SIGINT"]);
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
        let status =
            maknae_launch_gate::exit::status("maknae-launch", ended(Ok(served), &say), &mut err);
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
        Served::Ended("the member's leaf lapsed: sentinel-874-lapsed".into())
    );
    assert_eq!(
        first_end(
            pending(),
            ready(Err::<&str, _>("sentinel-874-panicked")),
            pending()
        )
        .await,
        Served::Ended("the member's leaf supervisor ended: sentinel-874-panicked".into())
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
    let trust = ControlTrust::from_pin(
        &int.pin(),
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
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

const WAIT: Duration = Duration::from_secs(30);

fn people() -> PlaneSubject {
    PlaneSubject::Fixed(Plane::Runner(Audience::People))
}

fn kernel_here() -> KernelOnly {
    KernelOnly::new(maknae_io::effective_uid(), false)
}

/// A people runner's sockets in a fresh directory, its held store, and every line it says.
struct MemberRig {
    ca: TestCa,
    dir: tempfile::TempDir,
    held: tempfile::TempDir,
    said: Arc<std::sync::Mutex<Vec<String>>>,
}

impl MemberRig {
    fn new() -> Self {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        MemberRig {
            ca: TestCa::new(PlaneKey::MlDsa87),
            dir,
            held: private_dir(),
            said: Arc::default(),
        }
    }

    fn issue_socket(&self) -> PathBuf {
        self.dir.path().join("issue.sock")
    }

    fn order_socket(&self) -> PathBuf {
        self.dir.path().join("order")
    }

    /// The member, and each line it says as it says it.
    fn member(
        &self,
    ) -> (
        Member<'static>,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        let (heard, hearing) = tokio::sync::mpsc::unbounded_channel();
        let said = Arc::clone(&self.said);
        let say: Say = Arc::new(move |line: &str| {
            said.lock().unwrap().push(line.to_owned());
            let _ = heard.send(line.to_owned());
        });
        let held = HeldStore::open(
            anchor(self.held.path()),
            crate::boot::system_clock(),
            Arc::clone(&say),
        )
        .unwrap();
        let member = Member {
            orders: Arc::new(Nobody),
            held: Arc::new(held),
            say,
            control: self.ca.trust(),
            trust_domain: TRUST_DOMAIN,
            tick: Arc::new(|| {}),
        };
        (member, hearing)
    }

    fn sockets(&self) -> (OwnedFd, std::os::unix::net::UnixListener) {
        let order =
            OwnedFd::from(std::os::unix::net::UnixListener::bind(self.order_socket()).unwrap());
        let relay = std::os::unix::net::UnixListener::bind(self.dir.path().join("relay")).unwrap();
        (order, relay)
    }

    /// The kernel's issue socket, giving `answers` in order and then the last again.
    fn kernel_issuing(&self, answers: Vec<IssueAnswer>) -> tokio::task::JoinHandle<()> {
        self.ca.serve_issue(
            &self.issue_socket(),
            self.ca.kernel(PlaneKey::MlDsa87, None),
            answers,
        )
    }

    fn client(&self) -> Result<PlaneClient, String> {
        let source = SocketIssuer::new(
            self.issue_socket(),
            people(),
            IdentityKey::generate().unwrap(),
            self.ca.trust(),
            TRUST_DOMAIN,
        );
        PlaneClient::with_source(people(), TRUST_DOMAIN, Arc::new(source))
            .map_err(|e| e.to_string())
    }

    /// Whether the kernel's dial to the order socket finds the people runner's leaf under this
    /// CA.
    async fn kernel_is_served(&self) -> bool {
        let leaf = self
            .ca
            .leaf_der(&Plane::Kernel.uri_san(TRUST_DOMAIN), &PKCS_ML_DSA_87);
        self.dial(leaf).await.is_ok()
    }

    async fn dial(
        &self,
        (chain, key): (
            Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
            Vec<u8>,
        ),
    ) -> Result<maknae_vault::AuthenticatedStream, maknae_vault::VaultError> {
        PlaneConnector::connect_control_as_for_test(
            &self.order_socket(),
            chain,
            key,
            &self.ca.trust(),
            SanRule::for_plane(Plane::Runner(Audience::People), TRUST_DOMAIN),
        )
        .await
    }
}

async fn standing(stream: &mut maknae_vault::AuthenticatedStream) -> Result<(), String> {
    maknae_vault::framed::write_framed(stream, &maknae_proto::run_order::RunUp::Control)
        .await
        .map_err(|e| e.to_string())
}

/// Sends the kernel's state `generation` on a standing session and reads acks until it is
/// applied, or returns the error that ended the session.
async fn applied(
    stream: &mut maknae_vault::AuthenticatedStream,
    generation: u64,
) -> Result<(), String> {
    use maknae_proto::desired::{Applied, StandingDown, StandingUp, State};
    use maknae_vault::framed::{read_framed, write_framed};
    let state = StandingDown::State(State {
        epoch: 7,
        generation,
        stopped: Vec::new(),
    });
    write_framed(stream, &state)
        .await
        .map_err(|e| e.to_string())?;
    loop {
        let StandingUp::Ack(ack) = read_framed::<StandingUp, _>(stream)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Err("a graph report from a member sent no graph".into());
        };
        match ack.applied {
            Applied::Through(g) if g == generation => return Ok(()),
            Applied::Nothing | Applied::Through(_) => {}
            Applied::Failed { .. } => return Err(format!("{ack:?}")),
        }
    }
}

#[test]
fn a_members_holder_takes_only_its_own_subjects_graph() {
    let rig = MemberRig::new();
    let (member, _hearing) = rig.member();
    let helper = |id: &str| PlaneSubject::Helper(AgentId::parse(id).unwrap());
    let hobi = graph_hold(&member, &helper("hobi"));
    let runner = PlaneSubject::Fixed(Plane::Runner(Audience::Agents));
    for other in [helper("jin"), runner] {
        let (whole, v) = rig
            .ca
            .kernel_graph(&other.identity_name(), TRUST_DOMAIN, 1, &[]);
        let why = hobi.take(hobi.check(&whole));
        assert_eq!(why, Some("it is another component's graph"), "{other:?}");
        assert_eq!(hobi.report().received, Some(v));
        assert_eq!(hobi.report().applied, None);
    }
    let own = helper("hobi").identity_name();
    let (whole, v) = rig.ca.kernel_graph(&own, TRUST_DOMAIN, 1, &[]);
    assert_eq!(hobi.take(hobi.check(&whole)), None);
    assert_eq!(hobi.report().applied, Some(v));
}

#[tokio::test]
async fn a_member_with_no_identity_key_does_not_start() {
    let rig = MemberRig::new();
    let (member, _hearing) = rig.member();
    let graph = graph_hold(&member, &people());
    let credentials = private_dir();
    let control = rig.ca.trust();
    let client = || {
        issued_client(
            people(),
            Some(credentials.path()),
            rig.issue_socket(),
            &control,
            TRUST_DOMAIN,
        )
    };
    let told = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let telling = Arc::clone(&told);
    let refused = serve_member(
        member,
        kernel_here(),
        rig.sockets(),
        graph,
        client,
        move || {
            telling.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(true)
        },
        std::future::pending(),
    )
    .await
    .unwrap_err();
    assert!(
        refused.starts_with("the identity key of maknae-tool-run-people cannot be read: "),
        "{refused}"
    );
    assert!(!told.load(std::sync::atomic::Ordering::SeqCst));

    let file = credentials
        .path()
        .join(maknae_vault::runner_identity_key_credential(
            Audience::People,
        ));
    std::fs::write(
        &file,
        &*IdentityKey::generate().unwrap().to_pkcs8().unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        issued_client(
            people(),
            Some(credentials.path()),
            rig.issue_socket(),
            &control,
            TRUST_DOMAIN,
        )
        .is_ok(),
        "the key its unit's credential holds is read"
    );
}

#[tokio::test]
async fn a_member_serves_its_order_socket_on_the_leaf_it_was_issued() {
    let rig = MemberRig::new();
    let _kernel = rig.kernel_issuing(vec![IssueAnswer::Issue]);
    let (member, _hearing) = rig.member();
    let graph = graph_hold(&member, &people());
    let (told, was_told) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (served, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(
            serve_member(
                member,
                kernel_here(),
                rig.sockets(),
                graph,
                || rig.client(),
                move || {
                    let _ = told.send(());
                    Ok(true)
                },
                async {
                    let _ = stopped.await;
                },
            ),
            async {
                was_told
                    .await
                    .expect("the member tells systemd it is ready");
                assert!(
                    rig.kernel_is_served().await,
                    "the kernel is served the leaf the member was issued"
                );
                stop.send(()).unwrap();
            },
        )
    })
    .await
    .expect("the member is stopped");
    assert_eq!(served, Ok(Served::Stopped));
}

#[tokio::test(start_paused = true)]
async fn a_member_refused_its_leaf_asks_again_and_tells_systemd_it_is_ready_only_once_it_holds_one()
{
    let rig = MemberRig::new();
    let _kernel = rig.kernel_issuing(vec![IssueAnswer::Refuse, IssueAnswer::Issue]);
    let (member, _hearing) = rig.member();
    let graph = graph_hold(&member, &people());
    let said = Arc::clone(&rig.said);
    let (told, was_told) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (served, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(
            serve_member(
                member,
                kernel_here(),
                rig.sockets(),
                graph,
                || rig.client(),
                move || {
                    let _ = told.send(said.lock().unwrap().clone());
                    Ok(true)
                },
                async {
                    let _ = stopped.await;
                },
            ),
            async {
                let at_ready = was_told
                    .await
                    .expect("the member tells systemd it is ready");
                tokio::time::resume();
                assert_eq!(at_ready.len(), 1, "{at_ready:?}");
                assert!(
                    at_ready[0].starts_with("asking for the plane leaf failed (")
                        && at_ready[0].ends_with("; asking again in 1s"),
                    "{at_ready:?}"
                );
                assert!(rig.kernel_is_served().await);
                stop.send(()).unwrap();
            },
        )
    })
    .await
    .expect("the member is stopped");
    assert_eq!(served, Ok(Served::Stopped));
}

#[tokio::test]
async fn a_stop_while_a_member_waits_for_its_leaf_ends_it_cleanly() {
    let rig = MemberRig::new();
    let _kernel = rig.kernel_issuing(vec![IssueAnswer::Refuse]);
    let (member, mut hearing) = rig.member();
    let graph = graph_hold(&member, &people());
    let say = Arc::clone(&member.say);
    let told = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let telling = Arc::clone(&told);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (served, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(
            serve_member(
                member,
                kernel_here(),
                rig.sockets(),
                graph,
                || rig.client(),
                move || {
                    telling.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(true)
                },
                async {
                    let _ = stopped.await;
                },
            ),
            async {
                let refused = hearing.recv().await.unwrap();
                assert!(
                    refused.starts_with("asking for the plane leaf failed ("),
                    "{refused}"
                );
                stop.send(()).unwrap();
            },
        )
    })
    .await
    .expect("the stop ends the wait");
    assert_eq!(served, Ok(Served::Stopped));
    assert!(
        !told.load(std::sync::atomic::Ordering::SeqCst),
        "systemd is never told a member with no leaf is ready"
    );
    assert_eq!(ended(served, &say), Ok(()));
    assert_eq!(
        rig.said.lock().unwrap().last().map(String::as_str),
        Some("stopped by SIGTERM or SIGINT")
    );
}

#[tokio::test]
async fn a_kernel_leaf_the_kernel_lists_is_refused_at_the_members_order_socket() {
    use maknae_proto::desired::{CrlPart, StandingDown};
    use maknae_vault::framed::write_framed;
    let rig = MemberRig::new();
    let _kernel = rig.kernel_issuing(vec![IssueAnswer::Issue]);
    let (member, _hearing) = rig.member();
    let graph = graph_hold(&member, &people());
    let (told, was_told) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (served, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(
            serve_member(
                member,
                kernel_here(),
                rig.sockets(),
                graph,
                || rig.client(),
                move || {
                    let _ = told.send(());
                    Ok(true)
                },
                async {
                    let _ = stopped.await;
                },
            ),
            async {
                was_told
                    .await
                    .expect("the member tells systemd it is ready");
                let listed = rig
                    .ca
                    .leaf_der(&Plane::Kernel.uri_san(TRUST_DOMAIN), &PKCS_ML_DSA_87);
                let serial = maknae_vault::test_pki::serial(listed.0[0].as_ref());
                let mut session = rig.dial(listed.clone()).await.unwrap();
                standing(&mut session).await.unwrap();
                applied(&mut session, 1).await.unwrap();
                let list = maknae_vault::encode_list([serial.as_slice()]);
                for part in (0..).map_while(|i| CrlPart::of(&list, i)) {
                    write_framed(&mut session, &StandingDown::CrlPart(part))
                        .await
                        .unwrap();
                }
                let _ = applied(&mut session, 2).await;
                if let Ok(mut again) = rig.dial(listed).await {
                    let _ = standing(&mut again).await;
                    let refused = applied(&mut again, 3).await;
                    assert!(refused.is_err(), "the listed kernel leaf is served");
                }
                assert!(rig.kernel_is_served().await, "an unlisted kernel leaf is");
                stop.send(()).unwrap();
            },
        )
    })
    .await
    .expect("the member is stopped");
    assert_eq!(served, Ok(Served::Stopped));
}
