//! The installed helper end to end (#828): each case runs as the person, in their own user
//! manager, and launches through the packaged user unit's socket. Run it only through
//! `installed_live.sh`, on a test host.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

mod common;

use maknae_io::credential::LaunchCredentials;
use maknae_io::{MaknaeSecretBytes, Zeroizing};
use maknae_launch::boot::{trust_inputs, TrustSource, LAUNCHES, LAUNCH_CGROUP};
use maknae_launch_gate::suite::{credentials, rig_in, Rig};
use maknae_launch_gate::{person_helper_socket, LaunchExit, LaunchInputs, Launcher};
use maknae_loop::helper::HelperLauncher;
use maknae_proto::launch::{VIA_NONE, VIA_PROXY};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{
    decode_proxy_frame, encode_proxy_reply, InvocationId, ProxyFrame, ProxyReply, ScreenRule,
    WireAttr, WireObligation, PROXY_FRAME_MAX,
};
use maknae_security::tool_launch;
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

/// The rig's CA as the person's client trust, in the directory the helper reads for a person.
fn write_person_trust(home: &Path, rig: &Rig) -> Result<(), String> {
    write_person_trust_pem(home, rig.trust_domain(), rig.ca_pem())
}

fn write_person_trust_pem(home: &Path, trust_domain: &str, ca_pem: &str) -> Result<(), String> {
    let dir = home.join(maknae_launch::boot::PERSON_CONFIG_DIR);
    if dir.exists() && !dir.join(MARKER).exists() {
        return Err(format!(
            "{} exists and this suite did not write it; it is never overwritten",
            dir.display()
        ));
    }
    make_private_dir(&dir.join("tls"))?;
    make_private_dir(&dir)?;
    write_private(&dir.join(MARKER), b"")?;
    write_private(
        &dir.join("maknae.yaml"),
        format!(
            "core:\n  deployment_id: {trust_domain}\nvault:\n  addr: https://vault.installed-live.invalid:8200\ntransport: {{}}\nagent: {{}}\n"
        )
        .as_bytes(),
    )?;
    for name in ["maknae-root-ca.crt", "maknae-int-ca.crt"] {
        write_private(&dir.join("tls").join(name), ca_pem.as_bytes())?;
    }
    Ok(())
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
        let rig = rig_in(common::scratch());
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
fn the_written_trust_is_what_the_helper_reads_for_a_person() {
    let (rig, home) = guard_dirs();
    write_person_trust(home.path(), &rig).unwrap();
    let dir = home.path().join(".maknae");
    let inputs = trust_inputs(
        &TrustSource::Person(dir.clone()),
        Path::new("/etc/maknae"),
        |_, _| unreachable!(),
    )
    .unwrap();
    assert_eq!(inputs.trust_domain, rig.trust_domain());
    let ca = maknae_vault::load_ca_pin(&inputs.ca_dir).unwrap();
    let trust = maknae_vault::TrustBundle::from_pins(&[&ca]).unwrap();
    let signed = rig.signed(1, None);
    maknae_vault::launch_sig::verify_launch(
        &trust,
        rig.trust_domain(),
        &signed,
        Duration::from_millis(rig.now()),
    )
    .unwrap();
}

/// The rootful runner end to end (#845): each case runs as a person (`byeori`, through the user
/// unit's helper and `run.sock`) or as an agent (`hobi`, through `maknae-launch@<uid>` and
/// `agent.sock`), as `MAKNAE_845_AUDIENCE` says. Run it only through `installed_live.sh
/// rootful-run`, which also runs the root-side checks through its `observe` script.
mod rootful {
    use super::*;
    use maknae_launch_gate::agent_helper_socket;
    use maknae_launch_gate::suite::PULL_IDENTITY;
    use maknae_proto::launch::{LaunchSeq, LauncherId};
    use maknae_proto::launch_wire::{
        encode_frame, LaunchDown, LaunchInputsWire, LaunchOpen, WireExit, NO_WORKSPACE,
    };
    use maknae_proto::TaskId;
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixStream;

    const SIGNER: &str = "/run/installed-live-845/signer.sock";
    const NO_ONE: u32 = 4_000_000_000;
    const CA: &str = "/run/installed-live-845/ca.pem";
    const OBSERVE: &str = "/usr/local/libexec/installed-live-845/observe";
    const TRUST_DOMAIN: &str = "d";
    const ONE_SHOT: Duration = Duration::from_secs(120);

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Audience {
        People,
        Agents,
    }

    impl Audience {
        fn name(self) -> &'static str {
            match self {
                Audience::People => "people",
                Audience::Agents => "agents",
            }
        }
    }

    struct Caller {
        aud: Audience,
        uid: u32,
        gid: u32,
        home: PathBuf,
        socket: PathBuf,
        selinux: bool,
    }

    fn status_id(field: &str) -> u32 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status
            .lines()
            .find(|l| l.starts_with(field))
            .unwrap_or_else(|| panic!("no {field} in /proc/self/status"));
        line.split_whitespace().nth(2).unwrap().parse().unwrap()
    }

    fn caller() -> &'static Caller {
        static CALLER: OnceLock<Caller> = OnceLock::new();
        CALLER.get_or_init(|| {
            maknae_crypto::init().expect("the crypto profile installs");
            let aud = match input("MAKNAE_845_AUDIENCE").as_str() {
                "people" => Audience::People,
                "agents" => Audience::Agents,
                other => panic!("MAKNAE_845_AUDIENCE is {other:?}"),
            };
            let uid = maknae_io::effective_uid();
            let gid = status_id("Gid:");
            let home = maknae_io::session_home().expect("the caller has a home");
            let selinux = Path::new(maknae_io::SELINUX_ENFORCE).exists();
            let socket = match aud {
                Audience::People => {
                    let pem = fs::read_to_string(CA).unwrap();
                    write_person_trust_pem(&home, TRUST_DOMAIN, &pem).unwrap();
                    let out = Command::new("/usr/bin/systemctl")
                        .args(["--user", "restart", UNIT])
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{UNIT} did not start: {out:?}");
                    person_helper_socket(uid)
                }
                Audience::Agents => agent_helper_socket(uid),
            };
            Caller {
                aud,
                uid,
                gid,
                home,
                socket,
                selinux,
            }
        })
    }

    fn observe(args: &[&str]) -> String {
        let out = Command::new("/usr/bin/sudo")
            .arg("-n")
            .arg(OBSERVE)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "observe {args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    struct Witness {
        child: std::process::Child,
        said: std::io::BufReader<std::process::ChildStdout>,
        at: String,
    }

    impl Witness {
        fn line(&mut self) -> String {
            let mut line = String::new();
            std::io::BufRead::read_line(&mut self.said, &mut line).unwrap();
            line.trim().to_owned()
        }

        fn assert_alive(&mut self) {
            std::io::Write::write_all(self.child.stdin.as_mut().unwrap(), b"\n")
                .expect("the witness outlived the probes");
            assert_eq!(self.line(), "alive", "the witness outlived the probes");
        }
    }

    impl Drop for Witness {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.wait();
        }
    }

    fn witness() -> Witness {
        let mut child = Command::new("/usr/bin/sudo")
            .arg("-n")
            .arg(OBSERVE)
            .arg("witness")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let said = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut held = Witness {
            child,
            said,
            at: String::new(),
        };
        held.at = held.line();
        assert!(
            held.at.ends_with(":9798"),
            "root holds no witness: {:?}",
            held.at
        );
        held
    }

    fn try_sign(ob: WireObligation) -> Option<WireObligation> {
        let mut stream = UnixStream::connect(SIGNER).unwrap();
        stream.write_all(&encode_frame(&ob).unwrap()).unwrap();
        maknae_launch::serve::read_blocking::<WireObligation>(&mut stream)
    }

    fn sign(ob: WireObligation) -> WireObligation {
        try_sign(ob).expect("the signer answers with a signed obligation")
    }

    fn helper_context() -> String {
        let c = caller();
        let mut cmd = Command::new("/usr/bin/systemctl");
        match c.aud {
            Audience::People => cmd.args(["--user", "show", "-p", "MainPID", "--value", UNIT]),
            Audience::Agents => cmd.args([
                "show",
                "-p",
                "MainPID",
                "--value",
                &format!("maknae-launch@{}.service", c.uid),
            ]),
        };
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let pid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        assert_ne!(pid, "0", "the helper has no main process");
        fs::read_to_string(format!("/proc/{pid}/attr/current"))
            .unwrap()
            .trim_end_matches(['\0', '\n'])
            .to_owned()
    }

    fn task_id() -> TaskId {
        TaskId(fresh_id())
    }

    struct RLaunch {
        id: [u8; 16],
        ws: PathBuf,
        params: BTreeMap<String, WireAttr>,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
    }

    impl RLaunch {
        fn new(via: &str, script: &str) -> RLaunch {
            let c = caller();
            let id = fresh_id();
            let hex = InvocationId(id).to_hex();
            let base = c.home.join("installed-live-845");
            make_private_dir(&base).unwrap();
            let ws = base.join(&hex);
            make_private_dir(&ws).unwrap();
            let mut launch = RLaunch {
                id,
                ws: ws.clone(),
                params: BTreeMap::new(),
                credentials: pull_only(id),
                inputs: LaunchInputs::default(),
            };
            if via == VIA_PROXY {
                MaknaeSecretBytes::new(Zeroizing::new(TOOL_IDENTITY.as_bytes().to_vec()))
                    .unwrap()
                    .into_delivered()
                    .deliver_as_proxy_identity(&mut launch.credentials);
            }
            let now = now_ms();
            for (k, v) in [
                ("entry", s("installed-live-845")),
                ("mode", s("open")),
                ("invocation.id", s(&hex)),
                ("issued", WireAttr::Int(now)),
                ("deadline", WireAttr::Int(now + SPAN_MS)),
                ("subject.uid", WireAttr::Int(i64::from(c.uid))),
                ("executes_workspace", WireAttr::Bool(false)),
                ("image.ref", s(&input("MAKNAE_845_IMAGE"))),
                ("isolation", s("container")),
                ("network.via", s(via)),
                ("network.sites", WireAttr::Set(Vec::new())),
                ("workspace.mode", s("rw")),
                ("workspace.root", s(ws.to_str().unwrap())),
                ("workspace.mask", l(&[])),
                ("program", s("sh")),
                ("argv", l(&["-c", script])),
                ("volumes.name", l(&[])),
                ("volumes.access", l(&[])),
                ("volumes.scope", l(&[])),
                ("volumes.path", l(&[])),
                (tool_launch::PROXY_ADDRESS, s(&input("MAKNAE_845_PROXY"))),
            ] {
                launch.params.insert(k.into(), v);
            }
            launch.identify();
            launch
        }

        fn identify(&mut self) {
            let fd = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
            let at = maknae_io::directory_identity(fd.as_fd()).unwrap();
            self.params
                .insert("workspace.dev".into(), WireAttr::Int(at.dev as i64));
            self.params
                .insert("workspace.ino".into(), WireAttr::Int(at.ino as i64));
        }

        fn plain(script: &str) -> RLaunch {
            RLaunch::new(VIA_NONE, script)
        }

        fn with(mut self, k: &str, v: WireAttr) -> RLaunch {
            self.params.insert(k.into(), v);
            self
        }

        fn without_workspace(mut self) -> RLaunch {
            self.params.retain(|k, _| !k.starts_with("workspace."));
            self.params.insert("workspace.mode".into(), s("none"));
            self
        }

        fn obligation(&self) -> WireObligation {
            WireObligation {
                id: tool_launch::ID.into(),
                params: self.params.clone(),
                signature: None,
            }
        }

        fn signed(&self) -> WireObligation {
            sign(self.obligation())
        }

        fn ran(&self) -> Ran {
            Ran {
                id: self.id,
                ws: self.ws.clone(),
            }
        }

        async fn start(self) -> (HelperLauncher, maknae_launch_gate::Launched, Ran) {
            let signed = self.signed();
            let ran = self.ran();
            let fd = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
            let mut h = HelperLauncher::connect(&caller().socket).await.unwrap();
            let launched = h
                .launch(signed, self.credentials, self.inputs, Some(fd))
                .await
                .unwrap();
            (h, launched, ran)
        }

        async fn run(self) -> (LaunchExit, Ran) {
            let (_h, launched, ran) = self.start().await;
            (ended(launched).await, ran)
        }
    }

    async fn ended(launched: maknae_launch_gate::Launched) -> LaunchExit {
        tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
            .await
            .expect("the launch ends within its bound")
            .expect("the launch has an exit")
    }

    impl Ran {
        fn hex(&self) -> String {
            InvocationId(self.id).to_hex()
        }

        fn state(&self) -> BTreeMap<String, String> {
            let c = caller();
            observe(&["state", c.aud.name(), &c.uid.to_string(), &self.hex()])
                .lines()
                .filter_map(|l| l.split_once(' '))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect()
        }

        fn assert_gone(&self) {
            let state = self.state();
            for key in ["run-dir", "launch-root", "cgroup"] {
                assert_eq!(
                    state.get(key).map(String::as_str),
                    Some("absent"),
                    "{key} of {}: {state:?}",
                    self.hex()
                );
            }
            assert_eq!(
                state.get("processes").map(String::as_str),
                Some("none"),
                "{state:?}"
            );
        }

        fn launch_dir(&self) -> PathBuf {
            let c = caller();
            PathBuf::from(format!(
                "/run/maknae-tool-run/{}/{}/{}",
                c.aud.name(),
                c.uid,
                self.hex()
            ))
        }
    }

    /// The runner's own protocol, spoken as the caller: a fresh launcher, one launch, and the
    /// runner's first answer.
    fn pull_only(id: [u8; 16]) -> LaunchCredentials {
        let mut credentials = LaunchCredentials::new(id);
        MaknaeSecretBytes::new(Zeroizing::new(PULL_IDENTITY.to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_as_pull_identity(&mut credentials);
        credentials
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn decoded<T: maknae_proto::launch_wire::Framed>(bytes: &[u8]) -> T {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(bytes).unwrap();
        drop(a);
        maknae_launch::serve::read_blocking::<T>(&mut b).expect("a whole frame")
    }

    const DIRECT: &str = "/usr/local/libexec/installed-live-845/direct";

    /// The runner admits only a process in its caller's helper unit, so the direct client is a
    /// copy of this binary that root moves there; on an SELinux host it is labelled
    /// `maknae_launch_exec_t`, because the runner also admits only a helper's domain.
    fn to_runner(signed: &WireObligation, id: [u8; 16]) -> LaunchDown {
        direct(signed, id, true).0
    }

    /// As [`to_runner`], from a process of the caller outside its helper's unit: a person's own
    /// session, or on Debian an agent in `maknae-agentd`'s profile.
    fn to_runner_outside(signed: &WireObligation, id: [u8; 16]) -> (LaunchDown, String) {
        direct(signed, id, false)
    }

    /// The runner's answer, and the client's own MAC label.
    fn direct(signed: &WireObligation, id: [u8; 16], adopted: bool) -> (LaunchDown, String) {
        let c = caller();
        let ob = hex(&encode_frame(signed).unwrap());
        let said = match c.aud {
            Audience::People => {
                let mut cmd = Command::new(DIRECT);
                cmd.args(["--ignored", "--exact", "rootful::serve_the_direct_client"])
                    .args(["--nocapture", "--test-threads=1"])
                    .env("MAKNAE_845_DIRECT_OB", &ob)
                    .env("MAKNAE_845_DIRECT_ID", hex(&id))
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                if adopted {
                    cmd.env("MAKNAE_845_DIRECT_IN", person_helper_cgroup());
                }
                let child = cmd.spawn().unwrap();
                if adopted {
                    observe(&["adopt", "people", &child.id().to_string()]);
                }
                let out = child.wait_with_output().unwrap();
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
            }
            Audience::Agents => {
                observe(&[if adopted { "direct" } else { "outside" }, &ob, &hex(&id)])
            }
        };
        let line = said
            .lines()
            .find_map(|l| l.split_once("DIRECT ").map(|(_, rest)| rest))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("the direct client did not answer:\n{said}"));
        let label = said
            .lines()
            .find_map(|l| l.split_once("LABEL ").map(|(_, rest)| rest.to_owned()))
            .unwrap_or_default();
        (decoded(&unhex(line)), label)
    }

    fn person_helper_cgroup() -> String {
        let out = Command::new("/usr/bin/systemctl")
            .args(["--user", "show", "-p", "ControlGroup", "--value", UNIT])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// The direct client waits until root has moved it into its helper's unit.
    fn await_cgroup(want: &str) {
        let until = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let own = fs::read_to_string("/proc/self/cgroup").unwrap();
            if own.lines().any(|l| l.strip_prefix("0::") == Some(want)) {
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "never moved into {want}: {own}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn to_runner_here(
        aud: Audience,
        signed: &WireObligation,
        credentials: &LaunchCredentials,
    ) -> LaunchDown {
        let socket = match aud {
            Audience::People => maknae_proto::launch::RUNNER_SOCKET,
            Audience::Agents => maknae_proto::launch::RUNNER_AGENT_SOCKET,
        };
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.set_write_timeout(Some(ONE_SHOT)).unwrap();
        stream.set_read_timeout(Some(ONE_SHOT)).unwrap();
        let open = LaunchOpen {
            launcher: LauncherId(fresh_id()),
            seq: LaunchSeq(1),
        };
        let written = stream
            .write_all(&encode_frame(&open).unwrap())
            .and_then(|()| stream.write_all(&encode_frame(signed).unwrap()))
            .and_then(|()| credentials.send_ref(&mut stream))
            .and_then(|()| stream.write_all(&encode_frame(&LaunchInputsWire::default()).unwrap()))
            .and_then(|()| stream.write_all(&[NO_WORKSPACE]));
        if let Err(e) = written {
            eprintln!("the runner closed before every frame was written: {e}");
        }
        let first = maknae_launch::serve::read_blocking::<LaunchDown>(&mut stream)
            .expect("the runner answers");
        if matches!(first, LaunchDown::Accepted) {
            return maknae_launch::serve::read_blocking::<LaunchDown>(&mut stream)
                .expect("the runner reports the exit");
        }
        first
    }

    fn since() -> String {
        maknae_io::now_since_epoch().unwrap().as_secs().to_string()
    }

    fn runner_unit() -> &'static str {
        match caller().aud {
            Audience::People => "maknae-tool-run.service",
            Audience::Agents => "maknae-tool-run-agent.service",
        }
    }

    fn journal(unit: &str, from: &str) -> String {
        observe(&["journal", unit, from])
    }

    fn status_field<'a>(status: &'a str, field: &str) -> &'a str {
        status
            .lines()
            .find_map(|l| l.strip_prefix(field))
            .map(str::trim)
            .unwrap_or_else(|| panic!("no {field} in {status}"))
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn rootful_tool_runs_as_the_caller() {
        let c = caller();
        let (exit, ran) = RLaunch::plain(
            "id -u > uid; id -g > gid; cat /proc/self/status > status; \
             cat /proc/self/attr/current > ctx 2>/dev/null; exit 5",
        )
        .run()
        .await;
        assert_eq!(exit, LaunchExit::Code(5));
        assert_eq!(ran.out("uid").trim(), c.uid.to_string());
        assert_eq!(ran.out("gid").trim(), c.gid.to_string());
        let status = ran.out("status");
        assert_eq!(status_field(&status, "CapEff:"), "0000000000000000");
        assert_eq!(status_field(&status, "NoNewPrivs:"), "1");
        assert_eq!(status_field(&status, "Seccomp:"), "2");
        if c.selinux {
            let ctx = ran.out("ctx");
            let ctx = ctx.trim_end_matches(['\0', '\n']);
            let helper = helper_context();
            let tool: Vec<&str> = ctx.splitn(4, ':').collect();
            let own: Vec<&str> = helper.splitn(4, ':').collect();
            assert_eq!(tool[2], "maknae_tool_t", "{ctx}");
            assert_eq!(tool[0], own[0], "user: tool {ctx}, helper {helper}");
            assert_eq!(tool[1], own[1], "role: tool {ctx}, helper {helper}");
            let low = own[3].split('-').next().unwrap();
            let (sensitivity, pair) = tool[3].split_once(':').unwrap_or((tool[3], ""));
            assert_eq!(
                Some(sensitivity),
                low.split(':').next(),
                "sensitivity: tool {ctx}, helper {helper}"
            );
            let pair: Vec<&str> = pair.split(',').collect();
            assert!(
                pair.len() == 2 && pair[0] != pair[1] && pair.iter().all(|c| c.starts_with('c')),
                "the tool's categories are not a unique pair: {ctx}"
            );
        }
        ran.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn rootful_container_cannot_reach_a_host_listener() {
        let lan = input("MAKNAE_845_LAN");
        let registry = input("MAKNAE_845_REGISTRY");
        let (_, port) = registry.rsplit_once(':').unwrap();
        let mut held = witness();
        let witness = held.at.clone();
        for via in [VIA_NONE, VIA_PROXY] {
            let script = format!(
                "{CONNECTS}command -v curl > /dev/null || exit 9; \
                 for t in lan:{lan}:{port} ssh:{lan}:22 proxy:127.0.0.1:9797 witness:{witness}; do \
                 connects ${{t#*:}} && echo open > ${{t%%:*}}; done; exit 0",
                CONNECTS = common::CONNECTS,
            );
            let (exit, ran) = RLaunch::new(via, &script).run().await;
            assert_eq!(
                exit,
                LaunchExit::Code(0),
                "{via}: 9 means the image has no curl"
            );
            for name in ["lan", "ssh", "proxy", "witness"] {
                assert_eq!(
                    ran.out(name),
                    "",
                    "{via}: {name} is reachable from the container"
                );
            }
        }
        held.assert_alive();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn another_user_cannot_reach_the_callers_relay() {
        let c = caller();
        let launch = RLaunch::new(VIA_PROXY, "touch running; exec sleep 600");
        let (mut h, launched, ran) = launch.start().await;
        let uid = c.uid.to_string();
        let until = Instant::now() + WAIT;
        let port = loop {
            let found = observe(&["pull-port", &uid]);
            if let Some(port) = found.split_whitespace().next() {
                break port.to_owned();
            }
            assert!(
                Instant::now() < until,
                "no pull relay listened for uid {uid}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let said = observe(&["other-proxy", &port, &input("MAKNAE_845_REGISTRY")]);
        assert!(
            said.starts_with("HTTP/1.1 407"),
            "the pull's port, with no identity: {said}"
        );
        ran.wait_for("running").await;
        let socket = ran.launch_dir().join("proxy.sock");
        let said = observe(&["other-connect", socket.to_str().unwrap()]);
        assert!(
            said.contains("Permission denied") || said.contains("Errno 13"),
            "another account's connect to {}: {said}",
            socket.display()
        );
        h.stop_all().await;
        assert_eq!(ended(launched).await, LaunchExit::Stopped);
        ran.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn landlock_refuses_a_write_outside_the_allowed_paths() {
        if !common::landlock_or_skip("landlock_refuses_a_write_outside_the_allowed_paths") {
            return;
        }
        let (exit, ran) = RLaunch::plain(
            "stat -c %a:%u /proc/self/comm > comm; { echo sentinel845 > /proc/self/comm; } 2> outside.err; echo $? > outside; \
             { echo x > /tmp/sentinel-845; } 2> scratch.err; echo $? > scratch; \
             echo x > in-workspace; exit 0",
        )
        .run()
        .await;
        assert_eq!(exit, LaunchExit::Code(0));
        assert_eq!(
            ran.out("comm").trim(),
            format!("644:{}", caller().uid),
            "DAC would allow the write"
        );
        assert_ne!(ran.out("outside").trim(), "0");
        assert!(
            ran.out("outside.err").contains("Permission denied"),
            "{}",
            ran.out("outside.err")
        );
        assert_eq!(ran.out("scratch").trim(), "0", "{}", ran.out("scratch.err"));
        assert_eq!(ran.out("in-workspace"), "x\n");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_confine_refusal_ends_the_launch_not_started() {
        let (exit, _ran) = RLaunch::plain("exit 0")
            .with("program", s("sentinel-848-absent"))
            .run()
            .await;
        assert_eq!(exit, LaunchExit::NotStarted(LaunchRefusalCode::Confine));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn an_ordinary_shell_pipeline_runs_under_confine() {
        let (exit, ran) = RLaunch::plain(
            "echo sentinel-845-pipeline | tr a-z A-Z | sed s/PIPELINE/PIPE/ | tee piped | wc -c > count; \
             { echo sentinel845 > /proc/self/comm; } 2> outside.err; echo $? > outside; \
             grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status > status; exit 0",
        )
        .run()
        .await;
        assert_eq!(exit, LaunchExit::Code(0));
        assert_eq!(ran.out("piped"), "SENTINEL-845-PIPE\n");
        assert_eq!(ran.out("count").trim(), "18");
        assert_ne!(
            ran.out("outside").trim(),
            "0",
            "the pipeline wrote outside its ruleset"
        );
        assert!(
            ran.out("outside.err").contains("Permission denied"),
            "{}",
            ran.out("outside.err")
        );
        assert_eq!(ran.out("status"), "NoNewPrivs:\t1\nSeccomp:\t2\n");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_udp_socket_is_refused() {
        let (exit, ran) = RLaunch::new(
            VIA_PROXY,
            "nc -u -w 1 127.0.0.1 53 < /dev/null 2> nc.err; echo $? > nc; \
             nslookup example.com 127.0.0.1 > ns.out 2>&1; echo $? > ns; exit 0",
        )
        .run()
        .await;
        assert_eq!(exit, LaunchExit::Code(0));
        let said = format!("{}{}", ran.out("nc.err"), ran.out("ns.out"));
        assert_ne!(ran.out("nc").trim(), "0", "{said}");
        assert_ne!(ran.out("ns").trim(), "0", "{said}");
        assert!(
            said.contains("Operation not permitted") || said.contains("Permission denied"),
            "{said}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn the_signer_signs_only_for_its_caller() {
        let c = caller();
        let mine = RLaunch::plain("exit 0").without_workspace();
        assert!(try_sign(mine.obligation()).is_some());
        for uid in [0, c.uid + 1] {
            let theirs = RLaunch::plain("exit 0")
                .without_workspace()
                .with("subject.uid", WireAttr::Int(i64::from(uid)));
            assert!(
                try_sign(theirs.obligation()).is_none(),
                "signed for uid {uid}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_replayed_obligation_and_one_for_another_uid_are_refused_and_journalled() {
        let from = since();
        let launch = RLaunch::plain("exit 0").without_workspace();
        let signed = launch.signed();
        let first = to_runner(&signed, launch.id);
        assert_eq!(
            first,
            LaunchDown::Exit {
                exit: WireExit::Code(0)
            }
        );
        let replayed = to_runner(&signed, launch.id);
        assert_eq!(
            replayed,
            LaunchDown::Refused {
                code: LaunchRefusalCode::Replayed
            }
        );
        let other = RLaunch::plain("exit 0")
            .without_workspace()
            .with("subject.uid", WireAttr::Int(i64::from(NO_ONE)));
        let foreign = to_runner(&other.signed(), other.id);
        assert_eq!(
            foreign,
            LaunchDown::Refused {
                code: LaunchRefusalCode::NotMine
            }
        );
        let through_helper = RLaunch::plain("echo other > out")
            .with("subject.uid", WireAttr::Int(i64::from(NO_ONE)));
        let ran = through_helper.ran();
        let fd = maknae_io::open_directory_for_delegation(&through_helper.ws).unwrap();
        let mut h = HelperLauncher::connect(&caller().socket).await.unwrap();
        let refused = h
            .launch(
                through_helper.signed(),
                through_helper.credentials,
                through_helper.inputs,
                Some(fd),
            )
            .await;
        assert!(
            matches!(refused, Err(maknae_launch_gate::LaunchError::Refused)),
            "{refused:?}"
        );
        assert_eq!(ran.out("out"), "");
        tokio::time::sleep(Duration::from_secs(2)).await;
        let said = journal(runner_unit(), &from);
        for (hex, what) in [
            (launch.ran().hex(), "Replayed"),
            (other.ran().hex(), "NotMine"),
        ] {
            assert!(
                said.lines().any(|l| l.contains(&hex) && l.contains(what)),
                "the runner's journal does not name {hex} {what}:\n{said}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn stopping_a_launch_removes_the_container_before_the_helper_returns() {
        let (mut h, launched, ran) = RLaunch::plain("touch running; exec sleep 600")
            .start()
            .await;
        ran.wait_for("running").await;
        let running = ran.state();
        assert_eq!(
            running.get("cgroup").map(String::as_str),
            Some("present"),
            "{running:?}"
        );
        assert_eq!(
            running.get("run-dir").map(String::as_str),
            Some("present"),
            "{running:?}"
        );
        h.stop_all().await;
        assert_eq!(ended(launched).await, LaunchExit::Stopped);
        ran.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_proxied_tool_and_its_pull_reach_maknae_proxy_as_the_caller_uid() {
        let c = caller();
        let from = since();
        let registry = input("MAKNAE_845_REGISTRY");
        let script = format!(
            "curl -sS -k -i --http1.1 --max-time 30 -x \"$HTTPS_PROXY\" https://{registry}/v2/ > through 2> through.err; \
             echo $? > rc; exit 0"
        );
        let (exit, ran) = RLaunch::new(VIA_PROXY, &script).run().await;
        assert_eq!(exit, LaunchExit::Code(0));
        let through = ran.out("through");
        assert_eq!(ran.out("rc"), "0\n", "{through}{}", ran.out("through.err"));
        assert!(
            through.contains("HTTP/1.1 200 OK"),
            "{through}{}",
            ran.out("through.err")
        );
        ran.assert_gone();
        let left = observe(&["relays", &c.uid.to_string()]);
        assert_eq!(
            left.trim(),
            "none",
            "a forwarder or relay outlived its tool: {left}"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        let said = observe(&["kernel", &from]);
        let pull = std::str::from_utf8(&PULL_IDENTITY[..8]).unwrap();
        for identity in [&TOOL_IDENTITY[..8], pull] {
            let want = format!("admit {registry} for uid {} identity {identity}", c.uid);
            assert!(
                said.lines().any(|l| l.contains(&want)),
                "the proxy's decision for {identity} does not carry uid {}:\n{said}",
                c.uid
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_person_removed_from_maknae_is_refused_at_the_next_launch() {
        let c = caller();
        let (exit, _) = RLaunch::plain("exit 0").run().await;
        assert_eq!(exit, LaunchExit::Code(0));
        let group = match c.aud {
            Audience::People => "maknae",
            Audience::Agents => "maknae-agents",
        };
        let name = input("MAKNAE_845_ACCOUNT");
        observe(&["group", "del", &name, group]);
        let refused = RLaunch::plain("echo ran > out").run().await;
        observe(&["group", "add", &name, group]);
        let (exit, ran) = refused;
        assert_eq!(exit, LaunchExit::NotStarted(LaunchRefusalCode::NotMine));
        assert_eq!(ran.out("out"), "");
        let (exit, _) = RLaunch::plain("exit 0").run().await;
        assert_eq!(exit, LaunchExit::Code(0), "after {name} is back in {group}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_connection_from_outside_the_helpers_unit_is_refused_and_journalled() {
        let c = caller();
        let from = since();
        let launch = RLaunch::plain("echo ran > out").without_workspace();
        let (refused, label) = to_runner_outside(&launch.signed(), launch.id);
        let apparmor = fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .is_ok_and(|y| y.trim() == "Y");
        if c.aud == Audience::Agents && !c.selinux && apparmor {
            assert!(
                label.starts_with("maknae-agentd "),
                "the outside client is not in maknae-agentd's profile: {label:?}"
            );
        }
        assert_eq!(
            refused,
            LaunchDown::Refused {
                code: LaunchRefusalCode::NotMine
            }
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        let said = journal(runner_unit(), &from);
        let want = format!(
            "maknae-tool-run: {} connection refused: uid {}: its process is in ",
            c.aud.name(),
            c.uid
        );
        assert!(
            said.lines().any(|l| l.contains(&want)
                && l.contains(", not in ")
                && l.contains("maknae-launch")),
            "the runner's journal does not name the refusal:\n{said}"
        );
        let admitted = to_runner(&launch.signed(), launch.id);
        assert_eq!(
            admitted,
            LaunchDown::Exit {
                exit: WireExit::Code(0)
            },
            "the obligation was not spent by the refused connection"
        );
    }

    fn unit_facts() -> BTreeMap<String, String> {
        observe(&["unit", caller().aud.name()])
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    fn bounds(launch: Option<&Ran>) -> BTreeMap<String, String> {
        let c = caller();
        let uid = c.uid.to_string();
        let hex = launch.map(Ran::hex);
        let mut args = vec!["bounds", c.aud.name(), &uid];
        args.extend(hex.as_deref());
        observe(&args)
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    fn uid_events() -> BTreeMap<(String, String), String> {
        observe(&["uid-events"])
            .lines()
            .filter_map(|l| {
                let mut f = l.split(' ');
                Some((
                    (f.next()?.to_owned(), f.next()?.to_owned()),
                    f.next()?.to_owned(),
                ))
            })
            .collect()
    }

    fn count(events: &BTreeMap<(String, String), String>, cgroup: &str, field: &str) -> u64 {
        events
            .get(&(cgroup.to_owned(), field.to_owned()))
            .map_or(0, |v| v.parse().unwrap())
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn every_podman_and_cosign_the_runner_starts_runs_in_its_cgroup() {
        let c = caller();
        let (exit, _) = RLaunch::plain("exit 0").run().await;
        assert_eq!(exit, LaunchExit::Code(0), "the runner is up");
        let before = observe(&["execlog"]).lines().count();
        let (mut h, launched, ran) = RLaunch::new(VIA_PROXY, "touch running; exec sleep 600")
            .start()
            .await;
        ran.wait_for("running").await;
        h.stop_all().await;
        assert_eq!(ended(launched).await, LaunchExit::Stopped);
        let (exit, exited) = RLaunch::plain("exit 3").run().await;
        assert_eq!(exit, LaunchExit::Code(3));
        let log = observe(&["execlog"]);
        let rows: Vec<(&str, &str)> = log
            .lines()
            .skip(before)
            .map(|l| {
                l.split_once('\t')
                    .unwrap_or_else(|| panic!("not a row: {l:?}"))
            })
            .collect();
        eprintln!(
            "the runner's podman and cosign:\n{}",
            log.lines().skip(before).collect::<Vec<_>>().join("\n")
        );
        let (one, two) = (ran.hex(), exited.hex());
        let teardown =
            |cmd: &str| cmd.contains(" rm --force ") || cmd.contains(" {{.State.Status}} ");
        for (h, what) in [
            (&one, " rm --force "),
            (&two, " rm --force "),
            (&two, " {{.State.Status}} "),
            (&one, " pull "),
            (&one, " start --attach "),
        ] {
            assert!(
                rows.iter()
                    .any(|(_, cmd)| cmd.contains(h.as_str()) && cmd.contains(what)),
                "no podman{what}of launch {h} was logged"
            );
        }
        assert!(
            rows.iter().any(|(_, cmd)| cmd.starts_with("cosign ")),
            "no cosign was logged"
        );
        let uid = format!("/launches/{}/", c.uid);
        for (cg, cmd) in &rows {
            let inv = [&one, &two].into_iter().find(|h| cmd.contains(h.as_str()));
            let leaf = inv.and_then(|h| cg.split_once(&format!("{uid}{h}/")).map(|(_, l)| l));
            let want = match (cmd.split(' ').next(), inv) {
                (_, _) if teardown(cmd) => {
                    assert!(cg.ends_with("/runner"), "{cmd} runs in {cg}");
                    continue;
                }
                (Some("cosign"), _) => {
                    assert!(
                        cg.contains(&uid) && cg.ends_with("/pull"),
                        "{cmd} runs in {cg}"
                    );
                    continue;
                }
                (_, None) => {
                    assert!(cg.contains(&uid), "{cmd} runs in {cg}");
                    continue;
                }
                _ if cmd.contains(" pull ") => Some("pull"),
                _ if cmd.contains(" start --attach ") => Some("podman"),
                _ => None,
            };
            assert!(leaf.is_some(), "{cmd} runs in {cg}, outside its launch");
            if let Some(want) = want {
                assert_eq!(leaf, Some(want), "{cmd} runs in {cg}");
            }
        }
        ran.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn one_uids_concurrent_launches_share_one_bound() {
        let c = caller();
        let own = format!("{}/{}", c.aud.name(), c.uid);
        let (exit, _) = RLaunch::plain("exit 0").run().await;
        assert_eq!(exit, LaunchExit::Code(0), "the runner is up");
        let unit_before = unit_facts();
        for f in ["pids.max", "memory.max"] {
            assert_eq!(
                unit_before.get(f).map(String::as_str),
                Some("max"),
                "the runner's unit carries a {f} every uid shares: {unit_before:?}"
            );
        }
        assert_eq!(
            unit_before.get("memory.swap.max").map(String::as_str),
            Some("0"),
            "nothing the runner writes may swap: {unit_before:?}"
        );
        let before = uid_events();
        let hog = "touch running; (dd if=/dev/zero of=/dev/stdout bs=3072M count=1 \
                   iflag=fullblock 2>/dev/null; echo $? > rc) | sleep 20";
        let (_h1, first, one) = RLaunch::plain(hog).start().await;
        let (_h2, second, two) = RLaunch::plain(hog).start().await;
        one.wait_for("running").await;
        two.wait_for("running").await;
        let shared = bounds(None);
        assert_eq!(
            shared.get("memory.max").map(String::as_str),
            Some("4294967296"),
            "{shared:?}"
        );
        assert_eq!(ended(first).await, LaunchExit::Code(0));
        assert_eq!(ended(second).await, LaunchExit::Code(0));
        let rcs = [one.out("rc"), two.out("rc")];
        eprintln!("the two 3 GiB allocations under one 4 GiB bound ended {rcs:?}");
        let after = uid_events();
        eprintln!("uid cgroup events: before {before:?}, after {after:?}");
        assert!(
            count(&after, &own, "local_max") > count(&before, &own, "local_max"),
            "{own}'s own bound was never reached: {after:?}"
        );
        assert_eq!(
            after
                .get(&(own.clone(), "swap_max".to_owned()))
                .map(String::as_str),
            Some("0"),
            "{own} may not swap"
        );
        eprintln!(
            "the host's swap is {} kB",
            count(&after, "host", "swap_total")
        );
        assert!(
            rcs.iter().any(|rc| rc == "137\n"),
            "neither allocation was killed: {rcs:?}"
        );
        for field in ["local_oom", "oom_kill"] {
            assert!(
                count(&after, &own, field) > count(&before, &own, field),
                "{own}'s {field} did not rise: {after:?}"
            );
        }
        for (key, value) in after
            .iter()
            .filter(|((k, f), _)| *k != own && k != "host" && f != "swap_max")
        {
            assert_eq!(
                Some(value),
                before.get(key).or(Some(&"0".to_owned())),
                "{key:?} saw {own}'s bound"
            );
        }
        let unit_after = unit_facts();
        assert_eq!(
            unit_after.get("active").map(String::as_str),
            Some("active"),
            "{unit_after:?}"
        );
        assert_eq!(
            unit_after.get("pid"),
            unit_before.get("pid"),
            "{unit_after:?}"
        );
        assert_eq!(unit_after.get("restarts"), unit_before.get("restarts"));
        let (exit, _) = RLaunch::plain("exit 0").run().await;
        assert_eq!(
            exit,
            LaunchExit::Code(0),
            "a launch after the shared OOM kill"
        );
        one.assert_gone();
        two.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_launchs_oom_kill_leaves_the_runner_and_its_other_launches_running() {
        let before = unit_facts();
        let (mut h, launched, held) = RLaunch::plain("touch running; exec sleep 600")
            .start()
            .await;
        held.wait_for("running").await;
        for bounds in [bounds(Some(&held)), bounds(None)] {
            for (file, want) in [
                ("memory.max", "4294967296"),
                ("memory.swap.max", "0"),
                ("cpu.max", "200000 100000"),
                ("pids.max", "4096"),
            ] {
                assert_eq!(
                    bounds.get(file).map(String::as_str),
                    Some(want),
                    "{bounds:?}"
                );
            }
        }
        assert_eq!(
            observe(&["helper-swap", caller().aud.name()]).trim(),
            "0",
            "the helper's unit applied MemorySwapMax=0"
        );
        let (exit, hog) =
            RLaunch::plain("dd if=/dev/zero of=/dev/null bs=256M count=1; echo $? > rc")
                .with("resources.memory", s("64Mi"))
                .run()
                .await;
        assert_eq!(exit, LaunchExit::Code(0));
        assert_eq!(hog.out("rc"), "137\n", "the hog was not killed");
        let after = unit_facts();
        assert_eq!(
            after.get("active").map(String::as_str),
            Some("active"),
            "{after:?}"
        );
        assert_eq!(
            after.get("pid"),
            before.get("pid"),
            "the runner restarted: {after:?}"
        );
        assert_eq!(after.get("restarts"), before.get("restarts"), "{after:?}");
        let kills = |f: &BTreeMap<String, String>| f["oom_kill"].parse::<u64>().unwrap();
        assert!(
            kills(&after) > kills(&before),
            "the unit saw no OOM kill: {after:?}"
        );
        let state = held.state();
        assert_ne!(
            state.get("processes").map(String::as_str),
            Some("none"),
            "{state:?}"
        );
        let (exit, _) = RLaunch::plain("exit 0").run().await;
        assert_eq!(exit, LaunchExit::Code(0), "a launch after the OOM kill");
        h.stop_all().await;
        assert_eq!(ended(launched).await, LaunchExit::Stopped);
        held.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_workspace_swapped_to_another_users_directory_is_refused() {
        let target = input("MAKNAE_845_FOREIGN");
        let from = since();
        let launch = RLaunch::plain("echo ran > out; ls > listed");
        let ws = launch.ws.clone();
        let (_h, launched, ran) = launch.start().await;
        let c = caller();
        observe(&[
            "await-enabled",
            c.aud.name(),
            &c.uid.to_string(),
            &ran.hex(),
        ]);
        let aside = ws.with_extension("aside");
        fs::rename(&ws, &aside).unwrap();
        std::os::unix::fs::symlink(&target, &ws).unwrap();
        let exit = ended(launched).await;
        fs::remove_file(&ws).unwrap();
        fs::rename(&aside, &ws).unwrap();
        eprintln!("the swapped launch ended {exit:?}");
        let enforcing = matches!(
            fs::read_to_string("/sys/fs/selinux/enforce").as_deref(),
            Ok("1")
        );
        let refused_by = match enforcing {
            true => LaunchRefusalCode::Runtime,
            false => LaunchRefusalCode::Mount,
        };
        assert_eq!(exit, LaunchExit::NotStarted(refused_by));
        if enforcing {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let said = journal(runner_unit(), &from);
            let want = format!("cannot stat `{}`: Permission denied", ws.display());
            assert!(
                said.lines().any(|l| l.contains(&want)),
                "the runtime was not refused the planted link {}:\n{said}",
                ws.display()
            );
        }
        assert_eq!(ran.out("out"), "");
        let foreign = observe(&["foreign"]);
        assert_eq!(
            foreign.trim(),
            "sentinel-845-foreign",
            "the foreign directory changed"
        );
        ran.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_rootful_rw_volume_is_writable_by_the_tool() {
        let task = task_id().to_string();
        let volume = |script: &str| {
            RLaunch::plain(script)
                .with("task", s(&task))
                .with("volumes.name", l(&["sentinel-845-vol"]))
                .with("volumes.access", l(&["rw"]))
                .with("volumes.scope", l(&["task"]))
                .with("volumes.path", l(&["/vol"]))
        };
        let (exit, ran) = volume("echo kept > /vol/f 2> err; echo $? > rc; ls -ldn /vol > mode")
            .run()
            .await;
        assert_eq!(exit, LaunchExit::Code(0));
        assert_eq!(ran.out("rc").trim(), "0", "{}", ran.out("err"));
        let (exit, ran) = volume("cat /vol/f > back").run().await;
        assert_eq!(exit, LaunchExit::Code(0));
        assert_eq!(ran.out("back"), "kept\n");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn an_ephemeral_path_is_writable_under_confine() {
        if !common::landlock_or_skip("an_ephemeral_path_is_writable_under_confine") {
            return;
        }
        let (exit, ran) = RLaunch::plain(
            "echo eph > /opt/sentinel-845-eph/f 2> err; echo $? > rc; cat /opt/sentinel-845-eph/f > back; \
             echo no > /opt/sentinel-845-not 2> not.err; echo $? > not",
        )
        .with("ephemeral.path", l(&["/opt/sentinel-845-eph"]))
        .run()
        .await;
        assert_eq!(exit, LaunchExit::Code(0));
        assert_eq!(ran.out("rc").trim(), "0", "{}", ran.out("err"));
        assert_eq!(ran.out("back"), "eph\n");
        assert_ne!(ran.out("not").trim(), "0", "{}", ran.out("not.err"));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_runner_restart_leaves_no_container_behind() {
        let (_h, launched, ran) = RLaunch::plain("touch running; exec sleep 600")
            .start()
            .await;
        ran.wait_for("running").await;
        assert_eq!(
            ran.state().get("cgroup").map(String::as_str),
            Some("present")
        );
        let from = since();
        observe(&["restart", caller().aud.name()]);
        let exit = ended(launched).await;
        assert!(
            matches!(
                exit,
                LaunchExit::NotStarted(_) | LaunchExit::Stopped | LaunchExit::Code(_)
            ),
            "{exit:?}"
        );
        ran.assert_gone();
        let said = journal(runner_unit(), &from);
        let warned: Vec<&str> = said
            .lines()
            .filter(|l| l.contains("warning"))
            .filter(|l| {
                ![
                    "the image signature check is off",
                    "the image sbom check is off",
                    "swap.allow_unencrypted",
                    "does not report a release version",
                ]
                .iter()
                .any(|site| l.contains(site))
            })
            .collect();
        assert!(
            warned.is_empty(),
            "the sweep after the restart warned:\n{said}"
        );
        let (exit, _) = RLaunch::plain("exit 0").run().await;
        assert_eq!(exit, LaunchExit::Code(0), "a launch after the restart");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn an_env_credential_never_reaches_the_persistent_state_tree() {
        let c = caller();
        let (mut h, launched, ran) = with_env_credential(ENV_NEEDLE).await;
        let held = observe(&["holds", c.aud.name(), &c.uid.to_string(), ENV_NEEDLE]);
        let state = format!("/var/lib/maknae-tool-run/{}/{}/", c.aud.name(), c.uid);
        let on_disk: Vec<&str> = held.lines().filter(|l| l.starts_with(&state)).collect();
        assert!(
            held.lines().any(|l| l.starts_with("/run/maknae-tool-run/")),
            "the credential is not found even on tmpfs, so the search proves nothing: {held}"
        );
        assert!(
            on_disk.is_empty(),
            "the credential is on persistent disk: {on_disk:?}"
        );
        h.stop_all().await;
        assert_eq!(ended(launched).await, LaunchExit::Stopped);
        ran.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn an_env_credential_is_in_no_tree_once_the_restarted_runner_has_swept() {
        const NEEDLE: &str = "sentinel-845-env-restart";
        let c = caller();
        let (_h, launched, ran) = with_env_credential(NEEDLE).await;
        let held = observe(&["holds", c.aud.name(), &c.uid.to_string(), NEEDLE]);
        assert!(
            held.lines().any(|l| l.contains("/runroot/")),
            "the runroot holds no record of the credential, so the search proves nothing: {held}"
        );
        observe(&["restart", c.aud.name()]);
        let _ = ended(launched).await;
        ran.assert_gone();
        let left = observe(&["holds", c.aud.name(), &c.uid.to_string(), NEEDLE]);
        assert_eq!(left.trim(), "", "the credential outlived the sweep: {left}");
    }

    const ENV_NEEDLE: &str = "sentinel-845-env-credential";

    async fn with_env_credential(
        needle: &str,
    ) -> (HelperLauncher, maknae_launch_gate::Launched, Ran) {
        let mut launch = RLaunch::plain("printenv GH_TOKEN > env; touch running; exec sleep 600")
            .with(
                "credential.delivery",
                WireAttr::Set(vec!["env:GH_TOKEN".into()]),
            );
        MaknaeSecretBytes::new(Zeroizing::new(needle.as_bytes().to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(
                &mut launch.credentials,
                maknae_io::credential::CredentialSlot::env_var("GH_TOKEN").unwrap(),
            )
            .unwrap();
        let (h, launched, ran) = launch.start().await;
        ran.wait_for("running").await;
        assert_eq!(ran.out("env").trim(), needle, "the tool has its credential");
        (h, launched, ran)
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "drives the installed runner; run through installed_live.sh rootful-run"]
    async fn a_file_credential_and_an_input_are_the_callers_tools_alone() {
        let digest = maknae_crypto::sha256(b"sentinel-845-input");
        let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let mut launch = RLaunch::plain(
            "cat /run/maknae/credentials/git-credentials > cred 2> cred.err; cat /run/maknae/slots/body > body; \
             touch running; exec sleep 600",
        )
        .with(
            "credential.delivery",
            WireAttr::Set(vec!["git-credential-file".into()]),
        )
        .with("credential.server", s("github.com"))
        .with("files.path", l(&["/run/maknae/slots/body"]))
        .with("files.sha256", l(&[&digest]));
        MaknaeSecretBytes::new(Zeroizing::new(b"sentinel-845-token".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(
                &mut launch.credentials,
                maknae_io::credential::CredentialSlot::GitCredentialHelper,
            )
            .unwrap();
        launch.inputs.files.push((
            "/run/maknae/slots/body".into(),
            Zeroizing::new(b"sentinel-845-input".to_vec()),
        ));
        let (mut h, launched, ran) = launch.start().await;
        ran.wait_for("running").await;
        assert!(
            ran.out("cred").contains("sentinel-845-token"),
            "{}",
            ran.out("cred.err")
        );
        assert_eq!(ran.out("body"), "sentinel-845-input");
        let dir = ran.launch_dir();
        let listed = observe(&["ls", dir.to_str().unwrap()]);
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o711, "{listed}");
        assert!(
            fs::read_dir(&dir).is_err(),
            "the caller can list {}",
            dir.display()
        );
        let mut files = Vec::new();
        let mut under = dir.clone();
        for line in listed.lines() {
            if let Some(header) = line.strip_suffix(':') {
                under = PathBuf::from(header);
            } else if line.starts_with('-') {
                let cols: Vec<&str> = line.split_whitespace().collect();
                let name = under.join(cols[cols.len() - 1]);
                files.push((cols[0].to_owned(), cols[2].to_owned(), name));
            }
        }
        let owned: Vec<_> = files
            .iter()
            .filter(|(_, owner, _)| *owner == caller().uid.to_string())
            .collect();
        assert!(
            !owned.is_empty(),
            "no file in {} is the caller's: {listed}",
            dir.display()
        );
        for (mode, _, path) in &owned {
            assert_eq!(
                mode.trim_end_matches(['.', '+']),
                "-r--------",
                "{}: {listed}",
                path.display()
            );
            let said = observe(&["other-read", path.to_str().unwrap()]);
            assert!(
                said.contains("Permission denied"),
                "{}: {said}",
                path.display()
            );
        }
        h.stop_all().await;
        assert_eq!(ended(launched).await, LaunchExit::Stopped);
        ran.assert_gone();
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "holds MAKNAE_845_HOLD launches open, for timing the runner's start sweep"]
    async fn held_launches_for_the_sweep_timing() {
        let Ok(n) = std::env::var("MAKNAE_845_HOLD") else {
            return;
        };
        let mut held = Vec::new();
        for _ in 0..n.parse::<usize>().unwrap() {
            held.push(RLaunch::new(VIA_PROXY, "exec sleep 600").start().await);
        }
        println!("HELD {}", held.len());
        tokio::time::sleep(Duration::from_secs(600)).await;
    }

    #[test]
    #[ignore = "the direct runner client, run by to_runner in a helper's domain"]
    fn serve_the_direct_client() {
        let Ok(ob) = std::env::var("MAKNAE_845_DIRECT_OB") else {
            return;
        };
        let aud = match input("MAKNAE_845_AUDIENCE").as_str() {
            "people" => Audience::People,
            _ => Audience::Agents,
        };
        let id: [u8; 16] = unhex(&input("MAKNAE_845_DIRECT_ID")).try_into().unwrap();
        if let Ok(want) = std::env::var("MAKNAE_845_DIRECT_IN") {
            await_cgroup(&want);
        }
        let signed: WireObligation = decoded(&unhex(&ob));
        let down = to_runner_here(aud, &signed, &pull_only(id));
        println!("DIRECT {}", hex(&encode_frame(&down).unwrap()));
        if let Ok(held) = std::env::var("MAKNAE_845_DIRECT_HOLD") {
            await_cgroup(&held);
        }
    }

    /// Signs whatever it is sent with a test CA's kernel identity, for the run's callers and
    /// the runner's trust alike. It returns at once unless the runner names a socket.
    #[test]
    #[ignore = "the rootful runner's signer"]
    fn serve_the_rootful_signer() {
        let Some(path) = std::env::var_os("MAKNAE_845_SIGNER") else {
            return;
        };
        let rig = rig_in(Path::new(&input("MAKNAE_845_SIGNER_STATE")));
        assert_eq!(rig.trust_domain(), TRUST_DOMAIN);
        fs::write(input("MAKNAE_845_CA_OUT"), rig.ca_pem()).unwrap();
        let callers: Vec<u32> = input("MAKNAE_845_SIGNER_UIDS")
            .split_whitespace()
            .map(|u| u.parse().unwrap())
            .collect();
        assert!(!callers.is_empty() && !callers.contains(&0));
        let path = PathBuf::from(path);
        let _ = fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        eprintln!("signer on {} for uids {callers:?}", path.display());
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let Ok(peer) = maknae_io::peercred::capture(&stream) else {
                continue;
            };
            if !callers.contains(&peer.uid) {
                eprintln!("signer: refused uid {}: not a caller of the rig", peer.uid);
                continue;
            }
            let Some(ob) = maknae_launch::serve::read_blocking::<WireObligation>(&mut stream)
            else {
                continue;
            };
            let subject = match ob.params.get("subject.uid") {
                Some(WireAttr::Int(n)) => Some(*n),
                _ => None,
            };
            if subject != Some(i64::from(peer.uid)) && subject != Some(i64::from(NO_ONE)) {
                eprintln!(
                    "signer: refused uid {}: the obligation names {subject:?}",
                    peer.uid
                );
                continue;
            }
            let signed = rig.sign(ob);
            let _ = stream.write_all(&encode_frame(&signed).unwrap());
        }
    }
}
