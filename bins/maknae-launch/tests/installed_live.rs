//! The installed helper end to end (#828): each case runs as the person, in their own user
//! manager, and launches through the packaged user unit's socket. Run it only through
//! `installed_live.sh`, on a test host.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

mod common;
mod rootful;

use maknae_io::credential::LaunchCredentials;
use maknae_io::{MaknaeSecretBytes, Zeroizing};
use maknae_launch::boot::{trust_inputs, TrustSource, LAUNCHES, LAUNCH_CGROUP};
use maknae_launch_gate::suite::{credentials, rig_in, rig_with, Rig};
use maknae_launch_gate::{person_helper_socket, LaunchExit, LaunchInputs, Launcher};
use maknae_loop::helper::HelperLauncher;
use maknae_proto::launch::{VIA_NONE, VIA_PROXY};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{
    decode_proxy_frame, encode_proxy_reply, InvocationId, ProxyFrame, ProxyReply, ScreenRule,
    WireAttr, WireObligation, PROXY_FRAME_MAX,
};
use maknae_security::tool_launch;
use maknae_vault::test_pki::{certificate_pem, TestCa};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MARKER: &str = ".installed-live-828";
const WAIT: Duration = Duration::from_secs(300);
const SPAN_MS: i64 = 600_000;
const TOOL_IDENTITY: &str = "8280abcd8280abcd8280abcd8280abcd8280abcd8280abcd8280abcd82800828";
const UNIT: &str = "maknae-launch.service";

fn input(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set; run this suite through installed_live.sh"))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn make_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The rig's trust domain as the person's client file, which the helper reads for a person.
fn write_person_trust(home: &Path, rig: &Rig) -> Result<(), String> {
    let trust_domain = rig.trust_domain();
    let dir = home.join(maknae_launch::boot::PERSON_CONFIG_DIR);
    if dir.exists() && !dir.join(MARKER).exists() {
        return Err(format!(
            "{} exists and this suite did not write it; it is never overwritten",
            dir.display()
        ));
    }
    make_private_dir(&dir)?;
    write_private(&dir.join(MARKER), b"")?;
    write_private(
        &dir.join("maknae.yaml"),
        format!(
            "core:\n  deployment_id: {trust_domain}\nvault:\n  addr: https://vault.installed-live.invalid:8200\ntransport: {{}}\nagent: {{}}\n"
        )
        .as_bytes(),
    )
}

/// The test CA `installed_live.sh up` put in place of the host's public issuer, with its key.
fn host_issuer() -> TestCa {
    let cert = maknae_vault::read_public_issuer().expect("the host's public issuer");
    let key = fs::read_to_string(input("MAKNAE_828_ISSUER_KEY")).unwrap();
    TestCa::root_from_pem(&certificate_pem(&cert.int_der), &key).unwrap()
}

struct Person {
    rig: Rig,
    uid: u32,
    home: PathBuf,
    socket: PathBuf,
    selinux_user: String,
}

fn helper_context() -> String {
    let out = Command::new("/usr/bin/systemctl")
        .args(["--user", "show", "-p", "MainPID", "--value", UNIT])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let pid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert_ne!(pid, "0", "{UNIT} has no main process");
    fs::read_to_string(format!("/proc/{pid}/attr/current"))
        .unwrap()
        .trim_end_matches(['\0', '\n'])
        .to_owned()
}

fn mount_context(line: &str) -> Option<&str> {
    let rest = line.split_once("context=")?.1;
    match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next(),
        None => rest.split([',', ' ', '\n']).next(),
    }
}

fn own_context() -> String {
    fs::read_to_string("/proc/self/attr/current")
        .unwrap()
        .trim_end_matches(['\0', '\n'])
        .to_owned()
}

fn person() -> &'static Person {
    static PERSON: OnceLock<Person> = OnceLock::new();
    PERSON.get_or_init(|| {
        let rig = rig_with(common::scratch(), host_issuer());
        let home = maknae_io::session_home().expect("the person has a home");
        write_person_trust(&home, &rig).unwrap();
        let out = Command::new("/usr/bin/systemctl")
            .args(["--user", "restart", UNIT])
            .output()
            .unwrap();
        assert!(out.status.success(), "{UNIT} did not start: {out:?}");
        let uid = maknae_io::effective_uid();
        let (user, domain) = (input("MAKNAE_828_SEUSER"), input("MAKNAE_828_DOMAIN"));
        let own = own_context();
        assert_eq!(
            own.split(':').next(),
            Some(user.as_str()),
            "the suite runs as {user}: {own}"
        );
        assert_eq!(type_of(&own), domain, "the suite runs in {domain}: {own}");
        let helper = helper_context();
        assert_eq!(
            helper.split(':').next(),
            Some(user.as_str()),
            "the helper runs as {user}: {helper}"
        );
        assert_eq!(type_of(&helper), "maknae_launch_user_t", "{helper}");
        let selinux_user = user;
        Person {
            rig,
            uid,
            home,
            socket: person_helper_socket(uid),
            selinux_user,
        }
    })
}

fn now_ms() -> i64 {
    maknae_io::now_since_epoch().unwrap().as_millis() as i64
}

fn fresh_id() -> [u8; 16] {
    static N: AtomicU8 = AtomicU8::new(0);
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&now_ms().to_be_bytes());
    id[8..12].copy_from_slice(&std::process::id().to_be_bytes());
    id[15] = N.fetch_add(1, Ordering::SeqCst);
    id
}

fn s(v: &str) -> WireAttr {
    WireAttr::Str(v.into())
}

fn l(v: &[&str]) -> WireAttr {
    WireAttr::List(v.iter().map(|t| (*t).to_string()).collect())
}

struct Launch {
    id: [u8; 16],
    ws: PathBuf,
    signed: WireObligation,
    credentials: LaunchCredentials,
}

impl Launch {
    fn new(image: &str, via: &str, script: &str) -> Launch {
        let p = person();
        let id = fresh_id();
        let hex = InvocationId(id).to_hex();
        let ws = p.home.join("installed-live-ws").join(&hex);
        make_private_dir(&ws).unwrap();
        let fd = maknae_io::open_directory_for_delegation(&ws).unwrap();
        let at = maknae_io::directory_identity(fd.as_fd()).unwrap();
        let mut ob = p.rig.unsigned(0, None);
        let now = now_ms();
        for (k, v) in [
            ("invocation.id", s(&hex)),
            ("issued", WireAttr::Int(now)),
            ("deadline", WireAttr::Int(now + SPAN_MS)),
            ("image.ref", s(image)),
            ("isolation", s("container")),
            ("network.via", s(via)),
            ("network.sites", WireAttr::Set(Vec::new())),
            ("workspace.mode", s("rw")),
            ("workspace.root", s(ws.to_str().unwrap())),
            ("workspace.mask", l(&[])),
            ("workspace.dev", WireAttr::Int(at.dev as i64)),
            ("workspace.ino", WireAttr::Int(at.ino as i64)),
            ("program", s("sh")),
            ("argv", l(&["-c", script])),
            ("volumes.name", l(&[])),
            ("volumes.access", l(&[])),
            ("volumes.scope", l(&[])),
            ("volumes.path", l(&[])),
            ("entry", s("installed-live-828")),
            ("mode", s("open")),
            (tool_launch::PROXY_ADDRESS, s(&input("MAKNAE_828_PROXY"))),
        ] {
            ob.params.insert(k.into(), v);
        }
        Launch {
            id,
            ws,
            signed: ob,
            credentials: credentials(id),
        }
    }

    fn plain(script: &str) -> Launch {
        Launch::new(&input("MAKNAE_828_IMAGE"), VIA_NONE, script)
    }

    async fn start(self) -> (HelperLauncher, maknae_launch_gate::Launched, Ran) {
        let p = person();
        let signed = p.rig.sign(self.signed);
        let fd = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
        let mut l = HelperLauncher::connect(&p.socket).await.unwrap();
        let launched = l
            .launch(signed, self.credentials, LaunchInputs::default(), Some(fd))
            .await
            .unwrap();
        (
            l,
            launched,
            Ran {
                id: self.id,
                ws: self.ws,
            },
        )
    }

    async fn run(self) -> (LaunchExit, Ran) {
        let (_l, launched, ran) = self.start().await;
        let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
            .await
            .expect("the launch ends within its bound")
            .expect("the launch has an exit");
        (exit, ran)
    }
}

struct Ran {
    id: [u8; 16],
    ws: PathBuf,
}

impl Ran {
    fn out(&self, name: &str) -> String {
        fs::read_to_string(self.ws.join(name)).unwrap_or_default()
    }

    async fn wait_for(&self, name: &str) {
        let until = Instant::now() + WAIT;
        while !self.ws.join(name).exists() {
            assert!(Instant::now() < until, "{name} never appeared");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn type_of(context: &str) -> &str {
    context.split(':').nth(2).unwrap_or("")
}

fn label_of(path: &Path) -> String {
    let out = Command::new("/usr/bin/stat")
        .args(["-c", "%C"])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn helper_cgroup() -> PathBuf {
    let out = Command::new("/usr/bin/systemctl")
        .args(["--user", "show", "-p", "ControlGroup", "--value", UNIT])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let group = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(!group.is_empty(), "{UNIT} has no control group");
    Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/'))
}

fn runtime_dir() -> PathBuf {
    let uid = person().uid;
    PathBuf::from(format!("/run/user/{uid}/maknae-launch"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed helper; run through installed_live.sh"]
async fn a_cold_store_pulls_and_verifies_the_signed_image() {
    let (exit, ran) = Launch::plain("echo pulled > out").run().await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert_eq!(ran.out("out"), "pulled\n");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed helper; run through installed_live.sh"]
async fn a_plain_launch_runs_as_maknae_tool_t_for_the_person() {
    let (exit, ran) = Launch::plain(
        "cat /proc/self/attr/current > ctx; grep -E '^[0-9]+ [0-9]+ [^ ]+ / / ' /proc/self/mountinfo > root; exit 3",
    )
    .run()
    .await;
    assert_eq!(exit, LaunchExit::Code(3));
    let user = person().selinux_user.as_str();
    let ctx = ran.out("ctx");
    let ctx = ctx.trim_end_matches(['\0', '\n']);
    assert_eq!(type_of(ctx), "maknae_tool_t", "{ctx}");
    assert_eq!(
        ctx.split(':').next(),
        Some(user),
        "the tool runs as {user}: {ctx}"
    );
    let root = ran.out("root");
    let label =
        mount_context(&root).unwrap_or_else(|| panic!("the root mount carries no context: {root}"));
    assert_eq!(
        label.split(':').next(),
        Some(user),
        "the mount label is {user}'s: {label}"
    );
    assert_eq!(type_of(label), "container_file_t", "{label}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed helper; run through installed_live.sh"]
async fn an_unsigned_image_is_refused() {
    let (exit, ran) = Launch::new(&input("MAKNAE_828_UNSIGNED"), VIA_NONE, "echo ran > out")
        .run()
        .await;
    assert_eq!(exit, LaunchExit::NotStarted(LaunchRefusalCode::Image));
    assert_eq!(ran.out("out"), "");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed helper; run through installed_live.sh"]
async fn a_launch_through_maknae_proxy_reaches_the_registry() {
    let registry = input("MAKNAE_828_REGISTRY");
    let (host, port) = registry.rsplit_once(':').unwrap();
    let script = format!(
        "curl -sS -k -i --http1.1 --max-time 30 -x \"$HTTPS_PROXY\" https://{registry}/v2/ > through 2> through.err; \
        echo $? > rc; curl -sv -o /dev/null --connect-timeout 3 --max-time 5 http://{host}:{port}/ < /dev/null 2> direct.err; echo $? > direct; exit 0"
    );
    let mut launch = Launch::new(&input("MAKNAE_828_IMAGE"), VIA_PROXY, &script);
    MaknaeSecretBytes::new(Zeroizing::new(TOOL_IDENTITY.as_bytes().to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_as_proxy_identity(&mut launch.credentials);
    let (exit, ran) = launch.run().await;
    assert_eq!(exit, LaunchExit::Code(0));
    let through = ran.out("through");
    let said = format!("{through}{}", ran.out("through.err"));
    assert_eq!(ran.out("rc"), "0\n", "{said}");
    let (_, registry_said) = through
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("no CONNECT reply: {said}"));
    assert!(registry_said.starts_with("HTTP/1.1 200 OK"), "{said}");
    assert!(
        registry_said
            .to_ascii_lowercase()
            .contains("docker-distribution-api-version"),
        "{said}"
    );
    let direct = ran.out("direct");
    assert!(
        !matches!(direct.trim(), "" | "0" | "126" | "127"),
        "the direct connection was not refused, or never tried: {direct:?}"
    );
    assert!(
        ran.out("direct.err").contains("Permission denied"),
        "{}",
        ran.out("direct.err")
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed helper; run through installed_live.sh"]
async fn the_workspace_is_mounted_read_write() {
    let (exit, ran) = Launch::plain("mkdir made && echo inner > made/f && echo top > top")
        .run()
        .await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert_eq!(ran.out("top"), "top\n");
    assert_eq!(ran.out("made/f"), "inner\n");
    for name in ["top", "made", "made/f"] {
        let path = ran.ws.join(name);
        assert_eq!(fs::metadata(&path).unwrap().uid(), person().uid, "{name}");
        let label = label_of(&path);
        assert_eq!(type_of(&label), "user_home_t", "{name}: {label}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "drives the installed helper; run through installed_live.sh"]
async fn a_stop_ends_the_launch_and_cleans_up() {
    let (mut l, launched, ran) = Launch::plain("touch running; exec sleep 600").start().await;
    ran.wait_for("running").await;
    let hex = InvocationId(ran.id).to_hex();
    let launch_dir = runtime_dir().join(LAUNCHES).join(&hex);
    let cgroup = helper_cgroup().join(format!("{LAUNCH_CGROUP}{hex}"));
    assert!(cgroup.exists(), "{} while it runs", cgroup.display());
    l.stop_all().await;
    let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit, LaunchExit::Stopped);
    assert!(!launch_dir.exists(), "{} is left", launch_dir.display());
    assert!(!cgroup.exists(), "{} is left", cgroup.display());
}

/// Writes a test CA's certificate and key into the directory the runner names, as `issuer.pem`
/// and `issuer.key`. It returns at once unless the runner names one.
#[test]
#[ignore = "the runner's test issuer"]
fn write_the_test_issuer() {
    let Some(dir) = std::env::var_os("MAKNAE_828_ISSUER_OUT") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let ca = rig_in(common::scratch()).ca().clone();
    write_private(&dir.join("issuer.key"), ca.key_pem().as_bytes()).unwrap();
    write_private(&dir.join("issuer.pem"), ca.pem().as_bytes()).unwrap();
}

/// Stands in for `maknaed` on the proxy's kernel socket: every connection is admitted to the
/// registry's address and every close recorded. It returns at once unless the runner names a
/// socket.
#[test]
#[ignore = "the runner's stand-in kernel"]
fn serve_the_stand_in_kernel() {
    let Some(path) = std::env::var_os("MAKNAE_828_KERNEL_SOCKET") else {
        return;
    };
    let registry: std::net::SocketAddr = input("MAKNAE_828_REGISTRY").parse().unwrap();
    let path = PathBuf::from(path);
    let _ = fs::remove_file(&path);
    let gid: u32 = input("MAKNAE_828_KERNEL_GID").parse().unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::os::unix::fs::chown(&path, None, Some(gid)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    eprintln!("stand-in kernel on {}", path.display());
    for (n, stream) in listener.incoming().enumerate() {
        let Ok(mut stream) = stream else { continue };
        std::thread::spawn(move || match answer(&mut stream, registry.ip(), n) {
            Ok(said) => eprintln!("{said}"),
            Err(e) => eprintln!("frame {n}: {e}"),
        });
    }
}

fn answer(
    stream: &mut std::os::unix::net::UnixStream,
    registry: std::net::IpAddr,
    n: usize,
) -> Result<String, String> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len) as usize;
    if len > PROXY_FRAME_MAX {
        return Err(format!("{len} bytes is over the cap"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    let (reply, said) = match decode_proxy_frame(&body).map_err(|e| e.to_string())? {
        ProxyFrame::Decide {
            identity,
            host,
            port,
            peer_uid,
            ..
        } => {
            if let Some(ms) = std::env::var("MAKNAE_845_HOLD_MS")
                .ok()
                .and_then(|v| v.parse().ok())
            {
                std::thread::sleep(Duration::from_millis(ms));
            }
            (
                ProxyReply::Admit {
                    ticket: format!("installed-live-828-{n}"),
                    capacity_key: "installed-live-828".into(),
                    expires_at_unix_ms: (now_ms() + SPAN_MS) as u64,
                    screen: ScreenRule::Literal(registry),
                    attribution: "installed-live-828".into(),
                    scope: maknae_proto::desired::WorkScope {
                        uid: peer_uid.unwrap_or_else(maknae_io::effective_uid),
                        agent: None,
                        task: None,
                        since: 0,
                    },
                },
                format!(
                    "admit {host}:{port} for uid {} identity {}",
                    peer_uid.map_or("none".into(), |u| u.to_string()),
                    &identity.as_str()[..8]
                ),
            )
        }
        ProxyFrame::Closed { ticket, reason, .. } => {
            (ProxyReply::Recorded, format!("closed {ticket}: {reason}"))
        }
    };
    let out = encode_proxy_reply(&reply).map_err(|e| e.to_string())?;
    stream
        .write_all(&(out.len() as u32).to_be_bytes())
        .and_then(|()| stream.write_all(&out))
        .map_err(|e| e.to_string())?;
    Ok(said)
}

fn guard_dirs() -> (Rig, tempfile::TempDir) {
    let parent = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let home = tempfile::Builder::new().tempdir_in(parent).unwrap();
    (rig_in(parent), home)
}

#[test]
fn a_mount_context_is_read_quoted_or_bare() {
    let quoted = "1 2 0:76 / / ro - overlay overlay rw,context=\"staff_u:object_r:container_file_t:s0:c1,c2\",lowerdir=/x";
    let bare = "1 2 0:76 / / ro - overlay overlay rw,context=user_u:object_r:container_file_t:s0,lowerdir=/x";
    let last = "1 2 0:76 / / ro - overlay overlay rw,context=user_u:object_r:container_file_t:s0\n";
    assert_eq!(
        mount_context(quoted),
        Some("staff_u:object_r:container_file_t:s0:c1,c2")
    );
    assert_eq!(
        mount_context(bare),
        Some("user_u:object_r:container_file_t:s0")
    );
    assert_eq!(
        mount_context(last),
        Some("user_u:object_r:container_file_t:s0")
    );
    assert_eq!(
        mount_context("1 2 0:76 / / ro - overlay overlay rw,lowerdir=/x"),
        None
    );
}

#[test]
fn a_client_config_this_suite_did_not_write_is_never_overwritten() {
    let (rig, home) = guard_dirs();
    let dir = home.path().join(".maknae");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("maknae.yaml"), "someone's own\n").unwrap();
    let refused = write_person_trust(home.path(), &rig).unwrap_err();
    assert!(refused.contains("never overwritten"), "{refused}");
    assert_eq!(
        fs::read_to_string(dir.join("maknae.yaml")).unwrap(),
        "someone's own\n"
    );
    fs::write(dir.join(MARKER), "").unwrap();
    write_person_trust(home.path(), &rig).unwrap();
    assert_ne!(
        fs::read_to_string(dir.join("maknae.yaml")).unwrap(),
        "someone's own\n"
    );
}

#[test]
fn the_written_trust_domain_is_what_the_helper_reads_for_a_person() {
    let (rig, home) = guard_dirs();
    write_person_trust(home.path(), &rig).unwrap();
    let source = TrustSource::Person(home.path().join(".maknae"));
    let inputs = trust_inputs(&source, Path::new("/etc/maknae"), |_, _| unreachable!()).unwrap();
    assert_eq!(inputs.trust_domain, rig.trust_domain());
}
