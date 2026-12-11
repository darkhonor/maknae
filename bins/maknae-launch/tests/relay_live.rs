//! #808 end to end on an enrolled Linux host: each launch is a real `tool.invoke` the test
//! sends the packaged `maknaed` as the logged-in operator, so the obligation is the kernel's
//! signed one and both identities are the kernel's. The helper runs in process, from the
//! operator's own trust, against rootless Podman, and every pull and relayed connection goes
//! through the packaged `maknae-proxy`. See CONTRIBUTING.md (Launch helper live tests) for the
//! host's files, which are [`TOOLS_YAML`], [`GRAMMAR_YAML`] and [`LAUNCH_YAML`] with `@LAN@`
//! replaced by the host's address.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use maknae_config::{
    load_config, parse_launch_file, transport_from_section, LaunchFile, SectionSpec,
    TransportConfig, TRANSPORT_SECTION,
};
use maknae_io::cgroup::{CgroupOps, Cgroupfs};
use maknae_io::credential::{CredentialSlot, LaunchCredentials};
use maknae_io::program::{command_clean, Program};
use maknae_io::{AnchorRequired, MaknaeSecretBytes, RamLocks, StrategyPref, Zeroizing};
use maknae_launch::boot::{self, boot, GateInputs, CONTROLLERS, LAUNCHES, SOCKET};
use maknae_launch::podman::conf::{config_tree, spawn_env, ConfigEntry, Roots, SpawnDirs};
use maknae_launch::podman::exec::{HostExec, HostProc};
use maknae_launch::podman::render::Baseline;
use maknae_launch::podman::seam::{BoxFuture, Exec, ExecChild, ExecOutput, ExecSpec, Limited};
use maknae_launch::podman::target::{Places, Podman, Site as LaunchSite, Switches};
use maknae_launch::serve::{peer_uid, serve, ServeError};
use maknae_launch_gate::{invocation_of, LaunchExit, LaunchInputs, Launcher};
use maknae_loop::helper::HelperLauncher;
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{
    class_of, decode_response, encode_request_zeroizing, read_frame_of_class, write_frame,
    FrameCaps, FrameClass, Payload, ProxyIdentityHex, Request, RespResult, SecretText, SlotValue,
    ToolCall, Verb, WireObligation, ATTEMPT_REQUEST_MAX, CONTROL_REQUEST_MAX, PROTOCOL_VERSION,
};
use maknae_vault::{load_ca_pin, PlaneClient, PlaneConnector, TrustBundle, VAULT_SECTION};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

const CURL_INDEX: &str = "sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c";
const REGISTRY_IMAGE: &str =
    "docker.io/library/registry@sha256:46faa9a1ae6813194b53921a370f2f4f8c5e1aae228a89bceafef5847a6a3278";
const PROXIED: &str = "relay-live-proxied";
const PUBLIC: &str = "relay-live-public";
const PRIVATE: &str = "relay-live-private";
const LOGIN: &str = "relay-live-login";
const MIRROR_PORT: u16 = 5443;
const LOGIN_PORT: u16 = 5444;
const PROXY: &str = "127.0.0.1:9797";
const TRAIL: &str = "/var/log/maknae/audit.jsonl";
const LOGIN_USER: &str = "relaylive";
const SENTINEL: &[u8] = b"sentinel-808-login-7c3e";
const LOG_CONTROL: &str = "sentinel-808-log-control";
const WAIT: Duration = Duration::from_secs(300);
const LONG: Duration = Duration::from_secs(600);

/// `/etc/maknae/tools.yaml`, `root:_maknae 0640`.
pub const TOOLS_YAML: &str = r#"schema_version: 1
credential_classes:
  relay-live-pull:
    kind: github-machine-user
    source: stored
tools:
  relay-live-proxied:
    description: The #808 live suite's relayed tool.
    image: { ref: "quay.io/curl/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c" }
    isolation: container
    executes_workspace: false
    network: { via: maknae-proxy, sites: [example.com] }
    workspace: none
    output_to_model: redacted
    resources: { cpus: 1, memory: 256Mi }
    lifetime: { max: 5m }
    commands:
      sh: { grammar: sh, shapes: [run], timeout: 4m, output: 1MiB }
  relay-live-public:
    description: The #808 live suite's public registry image, unmirrored or mirrored by the helper's site file.
    image: { ref: "quay.io/curl/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c" }
    isolation: container
    executes_workspace: false
    network: none
    workspace: none
    output_to_model: redacted
    resources: { cpus: 1, memory: 256Mi }
    lifetime: { max: 5m }
    commands:
      sh: { grammar: sh, shapes: [run], timeout: 4m, output: 1MiB }
  relay-live-private:
    description: The #808 live suite's private registry on a non-default port.
    image: { ref: "@LAN@:5443/private/curl@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c" }
    isolation: container
    executes_workspace: false
    network: none
    workspace: none
    output_to_model: redacted
    resources: { cpus: 1, memory: 256Mi }
    lifetime: { max: 5m }
    commands:
      sh: { grammar: sh, shapes: [run], timeout: 4m, output: 1MiB }
  relay-live-login:
    description: The #808 live suite's registry that needs a login.
    image: { ref: "@LAN@:5444/login/curl@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c", credential: relay-live-pull }
    isolation: container
    executes_workspace: false
    network: none
    workspace: none
    output_to_model: redacted
    resources: { cpus: 1, memory: 256Mi }
    lifetime: { max: 5m }
    commands:
      sh: { grammar: sh, shapes: [run], timeout: 4m, output: 1MiB }
"#;

/// `/etc/maknae/grammars/sh.yaml`, `root:_maknae 0640`.
pub const GRAMMAR_YAML: &str = r#"schema_version: 1
program: sh
tested: { version: "BusyBox v1.38.0", date: 2026-12-12 }
shapes:
  run:
    description: Run the script on standard input.
    class: read
    argv: [-s]
    slots:
      script: { at: stdin, description: The script. }
"#;

/// `/etc/maknae-launch/launch.yaml`, `root:root 0644`: what `maknaed` reads for the pull
/// identity.
pub const LAUNCH_YAML: &str = r#"schema_version: 1
registries:
  disable_default_endpoint: true
  mirrors:
    quay.io:
      endpoint: ["https://@LAN@:5443"]
      rewrite:
        "^curl/(.*)": "mirror/curl/$1"
"#;

fn lan_ip() -> std::net::Ipv4Addr {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    match probe.local_addr().unwrap().ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip,
        other => panic!("no LAN IPv4 address: {other}"),
    }
}

fn ok(out: std::process::Output, what: &str) -> Vec<u8> {
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn label(path: &Path, label: &str) {
    if !Path::new("/sys/fs/selinux/enforce").exists() {
        return;
    }
    let out = Command::new("/usr/bin/chcon")
        .args(["-R", "-t", label])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

fn private() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(scratch())
        .unwrap()
}

fn scratch() -> &'static Path {
    static SCRATCH: OnceLock<PathBuf> = OnceLock::new();
    SCRATCH.get_or_init(|| {
        let dir = std::env::var_os("MAKNAE_LIVE_SCRATCH")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(&std::env::var_os("XDG_RUNTIME_DIR").expect(
                    "XDG_RUNTIME_DIR or MAKNAE_LIVE_SCRATCH names the live suite's scratch",
                ))
                .join("maknae-live")
            });
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir.canonicalize().unwrap()
    })
}

fn first_of(paths: &[&str]) -> PathBuf {
    paths
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("none of {paths:?} exists"))
}

fn runtime_paths() -> maknae_config::RuntimePaths {
    let (oci_runtime, oci_runtime_path) = match std::env::var("MAKNAE_LIVE_RUNTIME").as_deref() {
        Err(_) | Ok("crun") => ("crun", PathBuf::from("/usr/bin/crun")),
        Ok("runc") => ("runc", first_of(&["/usr/bin/runc", "/usr/sbin/runc"])),
        Ok(other) => panic!("MAKNAE_LIVE_RUNTIME is crun or runc, not {other:?}"),
    };
    maknae_config::RuntimePaths {
        oci_runtime: oci_runtime.into(),
        oci_runtime_path,
        helper_binaries: ["/usr/libexec/podman", "/usr/lib/podman"]
            .iter()
            .map(PathBuf::from)
            .find(|d| d.join("netavark").exists())
            .expect("netavark in /usr/libexec/podman or /usr/lib/podman"),
        ..maknae_config::RuntimePaths::default()
    }
}

fn fixture_cache() -> PathBuf {
    maknae_io::session_home()
        .unwrap()
        .join(".cache/maknae-live")
}

/// In the host's mount namespace, since a unit's `/usr` may be read-only.
fn as_root(args: &[&OsStr]) -> Result<(), String> {
    let out = Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/bin/nsenter", "-t", "1", "-m", "--"])
        .args(args)
        .output()
        .unwrap();
    match out.status.success() {
        true => Ok(()),
        false => Err(format!("{args:?}: {out:?}")),
    }
}

static TRUST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn trust_store() -> tokio::sync::MutexGuard<'static, ()> {
    TRUST.lock().await
}

struct TrustedCa {
    _held: tokio::sync::MutexGuard<'static, ()>,
    file: PathBuf,
    refresh: &'static [&'static str],
}

impl TrustedCa {
    async fn install() -> Self {
        let held = trust_store().await;
        let (dir, refresh) = match Path::new("/usr/sbin/update-ca-certificates").exists() {
            true => (
                "/usr/local/share/ca-certificates",
                &["/usr/sbin/update-ca-certificates", "--fresh"][..],
            ),
            false => (
                "/etc/pki/ca-trust/source/anchors",
                &["/usr/bin/update-ca-trust"][..],
            ),
        };
        let trusted = Self {
            _held: held,
            file: Path::new(dir).join(format!("maknae-relay-live-{}.crt", std::process::id())),
            refresh,
        };
        let ca = site().ca();
        for step in [
            &[
                OsStr::new("/usr/bin/install"),
                OsStr::new("-m"),
                OsStr::new("0644"),
                ca.as_os_str(),
                trusted.file.as_os_str(),
            ][..],
            &refresh.iter().map(OsStr::new).collect::<Vec<_>>(),
        ] {
            as_root(step).unwrap();
        }
        trusted
    }
}

impl Drop for TrustedCa {
    fn drop(&mut self) {
        let left: Vec<String> = [
            as_root(&[
                OsStr::new("/usr/bin/rm"),
                OsStr::new("-f"),
                self.file.as_os_str(),
            ]),
            as_root(&self.refresh.iter().map(OsStr::new).collect::<Vec<_>>()),
        ]
        .into_iter()
        .filter_map(Result::err)
        .collect();
        if !left.is_empty() && !std::thread::panicking() {
            panic!("the test CA was not removed from the host trust store: {left:?}");
        }
        for e in &left {
            eprintln!("the test CA was not removed from the host trust store: {e}");
        }
    }
}

fn anchor(dir: &Path) -> maknae_io::Anchor {
    maknae_io::open_anchor(
        dir,
        AnchorRequired {
            owner: Some(maknae_io::effective_uid()),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    )
    .unwrap()
}

/// The run's registries, their CA and the site key, set up once per process.
struct Site {
    cgroup: Arc<Cgroupfs>,
    base: PathBuf,
    lan: std::net::Ipv4Addr,
    keys: PathBuf,
    password: String,
}

impl Site {
    fn mirror(&self) -> String {
        format!("{}:{MIRROR_PORT}", self.lan)
    }

    fn login(&self) -> String {
        format!("{}:{LOGIN_PORT}", self.lan)
    }

    fn ca(&self) -> PathBuf {
        self.keys.join("ca.pem")
    }

    fn env(&self) -> Vec<(&'static str, std::ffi::OsString)> {
        spawn_env(&SpawnDirs {
            config: self.base.join("config"),
            runtime: self.base.join("xdg"),
            tmp: self.base.join("tmp"),
        })
    }

    fn cosign(&self, args: &[&str]) -> Vec<u8> {
        let home = self.base.join("config");
        let docker = self.base.join("docker");
        let env = [
            ("HOME", home.as_os_str()),
            ("DOCKER_CONFIG", docker.as_os_str()),
            ("PATH", OsStr::new("/usr/bin:/usr/sbin")),
            ("COSIGN_PASSWORD", OsStr::new("")),
        ];
        let mut cmd = command_clean(Program::Cosign, &env);
        cmd.current_dir(self.base.join("cosign")).args(args);
        ok(cmd.output().unwrap(), &format!("cosign {args:?}"))
    }

    /// Removes what the run's subuids own, as root of the user namespace.
    fn remove(&self, dir: &Path) {
        if !dir.exists() {
            return;
        }
        let env = self.env();
        let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
        let out = command_clean(Program::Podman, &env)
            .arg(format!("--root={}", self.base.join("reg").display()))
            .arg(format!("--runroot={}", self.base.join("regrr").display()))
            .args([
                "--cgroup-manager=cgroupfs",
                "--events-backend=none",
                "unshare",
            ])
            .args(["/usr/bin/rm", "-rf", "--"])
            .arg(dir)
            .output()
            .unwrap();
        drop(EndsPause(self.base.join("xdg/libpod/tmp/pause.pid")));
        ok(out, &format!("remove {}", dir.display()));
    }
}

fn curl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("/usr/bin/curl")
        .args(["-fsS", "--max-time", "120"])
        .args(args)
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .output()
        .unwrap();
    ok(out, &format!("curl {args:?}"))
}

fn sha256_of(bytes: &[u8]) -> String {
    let hex: String = maknae_crypto::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

struct Manifest {
    digest: String,
    media: String,
    file: PathBuf,
}

struct Fetched {
    index: Manifest,
    children: Vec<Manifest>,
    blobs: Vec<(String, PathBuf)>,
}

struct Quay {
    bearer: std::cell::OnceCell<String>,
}

impl Quay {
    fn bearer(&self) -> &str {
        self.bearer.get_or_init(|| {
            let token: serde_json::Value = serde_json::from_slice(&curl(&[
                "https://quay.io/v2/auth?service=quay.io&scope=repository:curl/curl:pull",
            ]))
            .unwrap();
            format!("Authorization: Bearer {}", token["token"].as_str().unwrap())
        })
    }

    fn cached(&self, digest: &str, kind: &str, accept: &[&str]) -> PathBuf {
        let dir = fixture_cache().join("blobs");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(digest.replace(':', "-"));
        if fs::read(&file).is_ok_and(|b| sha256_of(&b) == digest) {
            return file;
        }
        let part = dir.join(format!("{}.part", digest.replace(':', "-")));
        let url = format!("https://quay.io/v2/curl/curl/{kind}/{digest}");
        let mut args = vec!["-L", "-H", self.bearer()];
        let accept = format!("Accept: {}", accept.join(", "));
        if kind == "manifests" {
            args.extend(["-H", &accept]);
        }
        args.extend(["-o", part.to_str().unwrap(), &url]);
        curl(&args);
        assert_eq!(sha256_of(&fs::read(&part).unwrap()), digest, "{url}");
        fs::rename(&part, &file).unwrap();
        file
    }

    fn manifest(&self, digest: &str) -> Manifest {
        let file = self.cached(
            digest,
            "manifests",
            &[
                "application/vnd.docker.distribution.manifest.list.v2+json",
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
                "application/vnd.oci.image.manifest.v1+json",
            ],
        );
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        Manifest {
            digest: digest.to_owned(),
            media: doc["mediaType"].as_str().unwrap().to_owned(),
            file,
        }
    }
}

fn fetch_curl() -> Fetched {
    let quay = Quay {
        bearer: std::cell::OnceCell::new(),
    };
    let index = quay.manifest(CURL_INDEX);
    let listed: serde_json::Value =
        serde_json::from_slice(&fs::read(&index.file).unwrap()).unwrap();
    let mut children = Vec::new();
    let mut blobs: Vec<(String, PathBuf)> = Vec::new();
    for child in listed["manifests"].as_array().unwrap() {
        let child = quay.manifest(child["digest"].as_str().unwrap());
        let doc: serde_json::Value =
            serde_json::from_slice(&fs::read(&child.file).unwrap()).unwrap();
        let layers = doc["layers"].as_array().unwrap().iter();
        for blob in std::iter::once(&doc["config"]).chain(layers) {
            let digest = blob["digest"].as_str().unwrap().to_owned();
            if !blobs.iter().any(|(d, _)| *d == digest) {
                let file = quay.cached(&digest, "blobs", &[]);
                blobs.push((digest, file));
            }
        }
        children.push(child);
    }
    Fetched {
        index,
        children,
        blobs,
    }
}

/// Copies the curl image byte for byte, so the copy has its digest.
fn copy_curl(fetched: &Fetched, to: &str, repo: &str, ca: &Path, login: Option<&str>) {
    let ca = ca.to_str().unwrap();
    let mut auth: Vec<&str> = Vec::new();
    if let Some(login) = login {
        auth.extend(["-u", login]);
    }
    for (blob, file) in &fetched.blobs {
        let mut args = vec!["--cacert", ca, "-X", "POST", "-D", "-", "-o", "/dev/null"];
        args.extend(&auth);
        let start = format!("https://{to}/v2/{repo}/blobs/uploads/");
        args.push(&start);
        let head = String::from_utf8(curl(&args)).unwrap();
        let location = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("location")
                    .then(|| v.trim().to_owned())
            })
            .expect("an upload location");
        let location = match location.starts_with("http") {
            true => location,
            false => format!("https://{to}{location}"),
        };
        let sep = if location.contains('?') { '&' } else { '?' };
        let put = format!("{location}{sep}digest={blob}");
        let data = format!("@{}", file.display());
        let mut args = vec![
            "--cacert",
            ca,
            "-X",
            "PUT",
            "-H",
            "Content-Type: application/octet-stream",
            "--data-binary",
            &data,
        ];
        args.extend(&auth);
        args.push(&put);
        curl(&args);
    }
    for manifest in fetched.children.iter().chain([&fetched.index]) {
        let data = format!("@{}", manifest.file.display());
        let kind = format!("Content-Type: {}", manifest.media);
        let target = format!("https://{to}/v2/{repo}/manifests/{}", manifest.digest);
        let mut args = vec![
            "--cacert",
            ca,
            "-X",
            "PUT",
            "-H",
            &kind,
            "--data-binary",
            &data,
        ];
        args.extend(&auth);
        args.push(&target);
        curl(&args);
    }
}

fn wait_listening(addr: &str) {
    let until = Instant::now() + WAIT;
    while std::net::TcpStream::connect(addr).is_err() {
        assert!(Instant::now() < until, "{addr} never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct EndsPause(PathBuf);

impl Drop for EndsPause {
    fn drop(&mut self) {
        let _ = maknae_io::container::end_named(&self.0, "catatonit");
    }
}

/// The unit's processes move to a leaf so its cgroup can take the controllers.
fn site() -> &'static Site {
    static SITE: OnceLock<Site> = OnceLock::new();
    SITE.get_or_init(|| {
        RamLocks::process();
        maknae_crypto::init().unwrap();
        let own = Cgroupfs::own().expect("a unified cgroup");
        let dir = Path::new("/sys/fs/cgroup").join(own.relative().trim_start_matches('/'));
        let leaf = dir.join("tests");
        fs::create_dir_all(&leaf).expect("run in a systemd unit with Delegate=yes");
        for pid in fs::read_to_string(dir.join("cgroup.procs"))
            .unwrap()
            .lines()
        {
            let _ = fs::write(leaf.join("cgroup.procs"), pid);
        }
        own.enable_controllers(&CONTROLLERS).unwrap();

        let base = tempfile::Builder::new()
            .prefix("fixture-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(scratch())
            .unwrap()
            .keep();
        let at = |rel: &str| base.join(rel);
        let _pause = EndsPause(at("xdg/libpod/tmp/pause.pid"));
        for d in [
            "config", "xdg", "tmp", "reg", "regrr", "tls", "keys", "cosign", "docker",
        ] {
            fs::create_dir(at(d)).unwrap();
        }
        fs::set_permissions(at("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(at("keys"), fs::Permissions::from_mode(0o755)).unwrap();
        for entry in config_tree(
            &runtime_paths(),
            &Roots::within(&base),
            &BTreeMap::new(),
            None,
            &[],
        ) {
            match entry {
                ConfigEntry::Dir(rel) => fs::create_dir_all(at("config").join(rel)).unwrap(),
                ConfigEntry::File(rel, body) => fs::write(at("config").join(rel), body).unwrap(),
            }
        }
        let lan = lan_ip();
        let tls = at("tls");
        let openssl = |args: &[&str]| {
            let out = Command::new("/usr/bin/openssl")
                .current_dir(&tls)
                .args(args)
                .output()
                .unwrap();
            ok(out, &format!("openssl {args:?}"));
        };
        openssl(&[
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-days", "2", "-subj", "/CN=relay-live CA", "-keyout", "ca.key", "-out", "ca.pem",
        ]);
        fs::write(
            tls.join("san.cnf"),
            format!("subjectAltName=IP:{lan}\nbasicConstraints=CA:FALSE\n"),
        )
        .unwrap();
        openssl(&[
            "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj",
            "/CN=relay-live registry", "-keyout", "server.key", "-out", "server.csr",
        ]);
        openssl(&[
            "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "2", "-extfile", "san.cnf", "-out", "server.crt",
        ]);
        fs::set_permissions(tls.join("server.key"), fs::Permissions::from_mode(0o644)).unwrap();
        let salt: String = maknae_crypto::sha256(format!("{:?}", Instant::now()).as_bytes())
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
        let password = format!("{}-{salt}", std::str::from_utf8(SENTINEL).unwrap());
        let hash = Command::new("/usr/bin/python3")
            .args([
                "-c",
                "import sys\ntry:\n import bcrypt;h=bcrypt.hashpw(sys.argv[2].encode(),bcrypt.gensalt()).decode()\nexcept ImportError:\n import crypt;h=crypt.crypt(sys.argv[2],crypt.mksalt(crypt.METHOD_BLOWFISH))\nprint(sys.argv[1]+':'+h)",
                LOGIN_USER,
                &password,
            ])
            .output()
            .unwrap();
        fs::write(tls.join("htpasswd"), ok(hash, "htpasswd")).unwrap();
        label(&tls, "container_file_t");
        cache_registry(&base);
        let run = |name: &str, port: u16, extra: &[&str]| {
            let addr = format!("REGISTRY_HTTP_ADDR={lan}:{port}");
            let mount = format!("{}:/certs:ro", tls.display());
            let mut args = vec![
                "--runtime=/usr/bin/crun",
                "run",
                "--detach",
                "--quiet",
                "--network=host",
                "--cgroups=disabled",
                "--name",
                name,
                "-v",
                &mount,
                "--env",
                &addr,
                "--env",
                "REGISTRY_HTTP_TLS_CERTIFICATE=/certs/server.crt",
                "--env",
                "REGISTRY_HTTP_TLS_KEY=/certs/server.key",
            ];
            args.extend(extra);
            args.push(REGISTRY_IMAGE);
            podman_in(&base, &args);
            wait_listening(&format!("{lan}:{port}"));
        };
        run("relay-live-mirror", MIRROR_PORT, &[]);
        run(
            "relay-live-login",
            LOGIN_PORT,
            &[
                "--env",
                "REGISTRY_AUTH=htpasswd",
                "--env",
                "REGISTRY_AUTH_HTPASSWD_REALM=relay-live",
                "--env",
                "REGISTRY_AUTH_HTPASSWD_PATH=/certs/htpasswd",
            ],
        );
        fs::copy(tls.join("ca.pem"), at("keys/ca.pem")).unwrap();
        fs::set_permissions(at("keys/ca.pem"), fs::Permissions::from_mode(0o644)).unwrap();
        let site = Site {
            cgroup: Arc::new(own),
            base: base.clone(),
            lan,
            keys: at("keys"),
            password,
        };
        let fetched = fetch_curl();
        let ca = site.ca();
        copy_curl(&fetched, &site.mirror(), "mirror/curl/curl", &ca, None);
        copy_curl(&fetched, &site.mirror(), "private/curl", &ca, None);
        let login = format!("{LOGIN_USER}:{}", site.password);
        copy_curl(&fetched, &site.login(), "login/curl", &ca, Some(&login));
        let anonymous = Command::new("/usr/bin/curl")
            .args(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "--cacert"])
            .arg(&ca)
            .arg(format!("https://{}/v2/", site.login()))
            .output()
            .unwrap();
        assert_eq!(ok(anonymous, "anonymous /v2/"), b"401", "the login registry needs a login");
        {
            use base64::Engine;
            let encoded = base64::engine::general_purpose::STANDARD.encode(&login);
            fs::write(
                at("docker/config.json"),
                format!("{{\"auths\":{{\"{}\":{{\"auth\":\"{encoded}\"}}}}}}", site.login()),
            )
            .unwrap();
        }
        site.cosign(&["generate-key-pair", "--output-key-prefix=site"]);
        fs::write(at("cosign/sbom.spdx.json"), SPDX).unwrap();
        let cacert = format!("--registry-cacert={}", ca.display());
        let legacy = |verb: &str| {
            let help = String::from_utf8(site.cosign(&[verb, "--help"])).unwrap();
            let mut flags = vec!["--key=site.key", "--tlog-upload=false", "--yes", &cacert];
            for v3 in ["--use-signing-config=false", "--new-bundle-format=false"] {
                if help.contains(v3.split('=').next().unwrap()) {
                    flags.push(v3);
                }
            }
            flags
        };
        let (sign, attest) = (legacy("sign"), legacy("attest"));
        let signed = [
            (
                format!("{}/mirror/curl/curl@{CURL_INDEX}", site.mirror()),
                Some("quay.io/curl/curl"),
            ),
            (format!("{}/private/curl@{CURL_INDEX}", site.mirror()), None),
            (format!("{}/login/curl@{CURL_INDEX}", site.login()), None),
        ];
        for (image, identity) in &signed {
            let mut args = vec!["sign"];
            args.extend(&sign);
            let claimed = identity.map(|i| format!("--sign-container-identity={i}"));
            if let Some(claimed) = &claimed {
                args.push(claimed);
            }
            args.push(image);
            site.cosign(&args);
            let mut args = vec!["attest", "--type=spdxjson", "--predicate=sbom.spdx.json"];
            args.extend(&attest);
            args.push(image);
            site.cosign(&args);
        }
        fs::copy(at("cosign/site.pub"), at("keys/site.pub")).unwrap();
        fs::set_permissions(at("keys/site.pub"), fs::Permissions::from_mode(0o644)).unwrap();
        site
    })
}

fn podman_in(base: &Path, args: &[&str]) {
    let env = spawn_env(&SpawnDirs {
        config: base.join("config"),
        runtime: base.join("xdg"),
        tmp: base.join("tmp"),
    });
    let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let out = command_clean(Program::Podman, &env)
        .arg(format!("--root={}", base.join("reg").display()))
        .arg(format!("--runroot={}", base.join("regrr").display()))
        .arg(format!(
            "--storage-opt=additionalimagestore={}",
            fixture_cache().join("store").display()
        ))
        .args(["--cgroup-manager=cgroupfs", "--events-backend=none"])
        .args(args)
        .output()
        .unwrap();
    ok(out, &format!("podman {args:?}"));
}

fn cache_registry(base: &Path) {
    fs::create_dir_all(fixture_cache().join("store")).unwrap();
    let accept = base.join("accept.json");
    fs::write(
        &accept,
        "{\"default\":[{\"type\":\"insecureAcceptAnything\"}]}\n",
    )
    .unwrap();
    let env = spawn_env(&SpawnDirs {
        config: base.join("config"),
        runtime: base.join("xdg"),
        tmp: base.join("tmp"),
    });
    let run = FixtureRun::open();
    let held = run
        .podman(&env)
        .args(["image", "exists", REGISTRY_IMAGE])
        .output()
        .unwrap();
    if held.status.success() {
        return;
    }
    let out = run
        .podman(&env)
        .args(["pull", "--quiet"])
        .arg(format!("--signature-policy={}", accept.display()))
        .arg(REGISTRY_IMAGE)
        .output()
        .unwrap();
    ok(out, &format!("cache {REGISTRY_IMAGE}"));
}

struct FixtureRun(PathBuf);

impl FixtureRun {
    fn open() -> Self {
        let dir = fixture_cache().join("run");
        fs::create_dir_all(dir.join("xdg")).unwrap();
        fs::set_permissions(dir.join("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn podman(&self, env: &[(&'static str, std::ffi::OsString)]) -> std::process::Command {
        let xdg = self.0.join("xdg");
        let env: Vec<(&str, &OsStr)> = env
            .iter()
            .map(|(k, v)| match *k {
                "XDG_RUNTIME_DIR" => (*k, xdg.as_os_str()),
                _ => (*k, v.as_os_str()),
            })
            .collect();
        let mut cmd = command_clean(Program::Podman, &env);
        cmd.arg(format!(
            "--root={}",
            fixture_cache().join("store").display()
        ))
        .arg(format!("--runroot={}", self.0.join("runroot").display()))
        .arg(format!("--tmpdir={}", self.0.join("tmp").display()))
        .args(["--cgroup-manager=cgroupfs", "--events-backend=none"]);
        cmd
    }
}

impl Drop for FixtureRun {
    fn drop(&mut self) {
        let _ =
            maknae_io::container::end_named(&self.0.join("xdg/libpod/tmp/pause.pid"), "catatonit");
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("{} was not removed: {e}", self.0.display());
        }
    }
}

const SPDX: &str = "{\"spdxVersion\":\"SPDX-2.3\",\"dataLicense\":\"CC0-1.0\",\"SPDXID\":\"SPDXRef-DOCUMENT\",\"name\":\"sentinel-808\",\"documentNamespace\":\"https://example.invalid/sentinel-808\",\"creationInfo\":{\"created\":\"2026-12-11T00:00:00Z\",\"creators\":[\"Tool: sentinel-808\"]},\"packages\":[]}\n";

struct Permit {
    signed: WireObligation,
    identity: Option<ProxyIdentityHex>,
    pull: ProxyIdentityHex,
    script: Vec<u8>,
}

impl Permit {
    fn invocation(&self) -> String {
        invocation_of(&self.signed).unwrap().to_hex()
    }
}

/// A real `tool.invoke` from the operator, over the operator's own plane leaf.
async fn invoke(entry: &str, script: &str) -> Permit {
    let dir = maknae_io::session_home().unwrap().join(".maknae");
    let specs = [VAULT_SECTION, TRANSPORT_SECTION, "agent"].map(|name| SectionSpec {
        name: name.into(),
        required: name == VAULT_SECTION,
    });
    let doc = load_config(&dir, &specs).unwrap();
    let transport: TransportConfig =
        transport_from_section(doc.section(TRANSPORT_SECTION)).unwrap();
    let vault = maknae_vault::vault_config_from_document(&doc).unwrap();
    let now = maknae_io::now_unix().unwrap();
    let api =
        maknae_vault::VaultApi::new(&vault.addr, &dir.join("tls").join("vault-ca.crt")).unwrap();
    let token = maknae_vault::load_user_token(&dir, api.vault_addr(), now).unwrap();
    let client = PlaneClient::for_user(&doc, &dir, token).unwrap();
    client.mint().await.unwrap();
    let ca = load_ca_pin(&dir).unwrap();
    let trust = TrustBundle::from_pins(&[&ca]).unwrap();
    let mut stream = PlaneConnector::connect(&transport.socket_path, &client, &trust)
        .await
        .unwrap();
    let verb = Verb::ToolInvoke {
        call: ToolCall {
            entry: entry.into(),
            program: Some("sh".into()),
            shape: "run".into(),
            slots: BTreeMap::from([(
                "script".to_owned(),
                SlotValue::Text(SecretText::new(script)),
            )]),
        },
        conversation: None,
    };
    let class = class_of(&verb);
    let cap = match class {
        FrameClass::Control => CONTROL_REQUEST_MAX,
        FrameClass::Attempt | FrameClass::Prompt => ATTEMPT_REQUEST_MAX,
    };
    let body = encode_request_zeroizing(
        &Request {
            task: None,
            protocol_version: PROTOCOL_VERSION,
            verb,
        },
        cap,
    )
    .unwrap();
    write_frame(&mut stream, class, &body).await.unwrap();
    let caps = FrameCaps::responses(maknae_proto::prompt_response_cap(
        transport.prompt_max_bytes,
    ));
    let reply = tokio::time::timeout(
        Duration::from_secs(60),
        read_frame_of_class(&mut stream, class, &caps),
    )
    .await
    .unwrap()
    .unwrap();
    let response = decode_response(&reply).unwrap();
    let _ = client.shutdown().await;
    let mut signed = response
        .obligations
        .unwrap_or_default()
        .into_iter()
        .filter(|o| o.id == "tool.launch");
    let launch = signed.next().expect("a signed launch");
    assert!(signed.next().is_none(), "one signed launch");
    let (identity, pull) = match response.result {
        RespResult::Ok(Payload::ToolPermittedProxy { identity, pull }) => (Some(identity), pull),
        RespResult::Ok(Payload::ToolPermitted { pull: Some(pull) }) => (None, pull),
        other => panic!("{entry} was not permitted with a pull identity: {other:?}"),
    };
    Permit {
        signed: launch,
        identity,
        pull,
        script: script.as_bytes().to_vec(),
    }
}

struct Helper {
    socket: PathBuf,
    served: JoinHandle<Result<(), ServeError>>,
    runtime: tempfile::TempDir,
    state: tempfile::TempDir,
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.served.abort();
        for launch in fs::read_dir(self.runtime.path().join(LAUNCHES))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
        {
            let _ = maknae_io::container::end_named(
                &launch.path().join("xdg/libpod/tmp/pause.pid"),
                "catatonit",
            );
        }
        site().remove(self.state.path());
        site().remove(self.runtime.path());
    }
}

struct FromTree(Arc<dyn Exec>);

impl FromTree {
    fn rewritten(mut spec: ExecSpec) -> ExecSpec {
        for arg in spec.args.iter_mut() {
            if Path::new(arg.as_os_str()) == Program::MaknaeLaunch.path() {
                *arg = env!("CARGO_BIN_EXE_maknae-launch").into();
            }
        }
        spec
    }
}

impl Exec for FromTree {
    fn output(
        &self,
        spec: ExecSpec,
        limited: Limited,
    ) -> BoxFuture<'_, std::io::Result<ExecOutput>> {
        self.0.output(Self::rewritten(spec), limited)
    }

    fn spawn(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        self.0.spawn(Self::rewritten(spec))
    }

    fn spawn_reporting(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        self.0.spawn_reporting(Self::rewritten(spec))
    }
}

/// A key the file names under `/etc/maknae-launch/keys/` is read from the run's copy.
fn site_file(yaml: &str) -> LaunchFile {
    let site = site();
    let mut file = parse_launch_file(&yaml.replace("@LAN@", &site.lan.to_string())).unwrap();
    for key in &mut file.images.keys {
        key.path = site.keys.join(key.path.file_name().unwrap());
    }
    file.runtime = runtime_paths();
    file
}

const CHECKS_OFF: &str = "schema_version: 1
images: { signature: false, sbom: false, keys: [] }
";

const CHECKED: &str = "schema_version: 1
images:
  signature: true
  sbom: true
  keys: [{ path: /etc/maknae-launch/keys/site.pub, format: cosign }]
";

const MIRRORED: &str = "schema_version: 1
images:
  signature: true
  sbom: true
  keys: [{ path: /etc/maknae-launch/keys/site.pub, format: cosign }]
registries:
  disable_default_endpoint: true
  mirrors:
    quay.io:
      endpoint: [\"https://@LAN@:5443\"]
      rewrite:
        \"^curl/(.*)\": \"mirror/curl/$1\"
";

fn helper(file: LaunchFile) -> Helper {
    helper_with(file, Arc::new(HostExec))
}

#[derive(Default)]
struct Pulls(Mutex<Vec<(String, Option<i32>)>>, Mutex<usize>);

impl Pulls {
    fn pulls(&self) -> Vec<(String, Option<i32>)> {
        self.0.lock().unwrap().clone()
    }

    fn cosigns(&self) -> usize {
        *self.1.lock().unwrap()
    }
}

/// Each pull's signature policy is read when the pull starts, before the launch wipes it.
impl Exec for Pulls {
    fn output(
        &self,
        spec: ExecSpec,
        limited: Limited,
    ) -> BoxFuture<'_, std::io::Result<ExecOutput>> {
        if spec.program == Program::Cosign && spec.args.first().is_some_and(|a| a != "version") {
            *self.1.lock().unwrap() += 1;
        }
        let policy = spec
            .args
            .iter()
            .any(|a| a == "pull")
            .then(|| {
                spec.args.iter().find_map(|a| {
                    a.to_str()?
                        .strip_prefix("--signature-policy=")
                        .map(|p| fs::read_to_string(p).unwrap())
                })
            })
            .flatten();
        Box::pin(async move {
            let out = HostExec.output(spec, limited).await;
            if let Some(policy) = policy {
                let code = out.as_ref().ok().and_then(|o| o.code);
                self.0.lock().unwrap().push((policy, code));
            }
            out
        })
    }

    fn spawn(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        HostExec.spawn(spec)
    }

    fn spawn_reporting(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        HostExec.spawn_reporting(spec)
    }
}

fn helper_with(file: LaunchFile, exec: Arc<dyn Exec>) -> Helper {
    let site = site();
    let uid = maknae_io::effective_uid();
    let source =
        boot::trust_source(false, uid, &Ok(BTreeMap::new()), maknae_io::session_home()).unwrap();
    let inputs = boot::trust_inputs(
        &source,
        Path::new("/etc/maknae"),
        maknae_config::load_agent_client,
    )
    .unwrap();
    let ca = load_ca_pin(&inputs.ca_dir).unwrap();
    let runtime = private();
    let state = private();
    let booted = boot(
        runtime.path(),
        state.path(),
        &LaunchFile::default(),
        &[],
        true,
        GateInputs {
            trust: TrustBundle::from_pins(&[&ca]).unwrap(),
            trust_domain: inputs.trust_domain,
            uid,
            is_agent: false,
            agents: Ok(BTreeMap::new()),
            clock: boot::system_clock(),
        },
    )
    .unwrap();
    // pasta_t cannot search container_file_t, and from unconfined_service_t its rootless-netns
    // directory gets no ifconfig_var_run_t transition (#809).
    label(runtime.path(), "user_tmp_t");
    label(state.path(), "container_file_t");
    let runtime_path = runtime.path().canonicalize().unwrap();
    let state_path = state.path().canonicalize().unwrap();
    let places = Places::open(
        &anchor(&runtime_path),
        &runtime_path,
        &anchor(&state_path),
        &state_path,
    )
    .unwrap();
    let account = maknae_io::host_account(uid).unwrap().unwrap();
    let proxy_uid = maknae_io::user_by_name(maknae_io::MAKNAE_PROXY_ACCOUNT)
        .unwrap()
        .expect("the _maknae-proxy account")
        .uid
        .as_raw();
    let target = Arc::new(Podman {
        exec: Arc::new(FromTree(exec)),
        proc: Arc::new(HostProc),
        cgroup: Arc::clone(&site.cgroup) as Arc<dyn CgroupOps>,
        places,
        baseline: Baseline::for_helper(uid, account.primary_gid, false),
        site: LaunchSite::fixed(file),
        runtime: runtime_paths(),
        cosign: Default::default(),
        drop_ins: state_path.join("drop-ins"),
        root_owner: uid,
        keys_from: site.keys.clone(),
        proxy_uid,
        listener_owner: maknae_io::tcp_owner::listener_owner_uid,
        switches: Switches::default(),
    });
    booted.listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(booted.listener).unwrap();
    let served = tokio::spawn(serve(
        listener,
        booted.gate,
        target,
        Arc::new(RamLocks::process().clone()),
        peer_uid(),
        Some(LONG),
    ));
    Helper {
        socket: runtime.path().join(SOCKET),
        served,
        runtime,
        state,
    }
}

fn delivered(bytes: &[u8]) -> maknae_io::credential::DeliveredCredential {
    MaknaeSecretBytes::new(Zeroizing::new(bytes.to_vec()))
        .unwrap()
        .into_delivered()
}

impl Helper {
    async fn run(&self, permit: &Permit, image_login: Option<&[u8]>) -> LaunchExit {
        let id = invocation_of(&permit.signed).unwrap();
        let mut credentials = LaunchCredentials::new(id.0);
        if let Some(identity) = &permit.identity {
            delivered(identity.as_str().as_bytes()).deliver_as_proxy_identity(&mut credentials);
        }
        delivered(permit.pull.as_str().as_bytes()).deliver_as_pull_identity(&mut credentials);
        if let Some(login) = image_login {
            delivered(login)
                .deliver_to(&mut credentials, CredentialSlot::ImagePull)
                .unwrap();
        }
        let inputs = LaunchInputs {
            stdin: Some(Zeroizing::new(permit.script.clone())),
            files: Vec::new(),
        };
        let mut l = HelperLauncher::connect(&self.socket).await.unwrap();
        let launched = l
            .launch(permit.signed.clone(), credentials, inputs, None)
            .await
            .unwrap();
        tokio::time::timeout(WAIT, launched.exit())
            .await
            .unwrap()
            .unwrap()
    }

    fn launches_left(&self) -> Vec<PathBuf> {
        fs::read_dir(self.runtime.path().join(LAUNCHES))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect()
    }
}

/// The trail is `_maknae`'s; the operator reads it through `sudo`.
fn trail_len() -> u64 {
    let out = Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/bin/stat", "-c", "%s", TRAIL])
        .output()
        .unwrap();
    String::from_utf8(ok(out, "stat the trail"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[derive(Clone, Debug)]
struct Connection {
    action: String,
    host: String,
    port: u64,
    origin: Option<String>,
    uid: Option<u64>,
    stage: Option<String>,
    reason: Option<String>,
}

/// The trail written after `offset`, and its connection records for `invocation`, once
/// `done` holds for them or `bound` has passed.
fn trail_after(
    offset: u64,
    invocation: &str,
    done: impl Fn(&[Connection]) -> bool,
) -> (String, Vec<Connection>) {
    let start = Instant::now();
    loop {
        let out = Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "/usr/bin/tail",
                "-c",
                &format!("+{}", offset + 1),
                TRAIL,
            ])
            .output()
            .unwrap();
        let text = String::from_utf8(ok(out, "read the trail")).unwrap();
        let records: Vec<Connection> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| {
                let c = &v["connection"];
                (c["invocation"].as_str() == Some(invocation)).then(|| Connection {
                    action: v["action"].as_str().unwrap_or_default().to_owned(),
                    host: c["host"].as_str().unwrap_or_default().to_owned(),
                    port: c["port"].as_u64().unwrap_or(0),
                    origin: c["origin"].as_str().map(str::to_owned),
                    uid: c["uid"].as_u64(),
                    stage: c["stage"].as_str().map(str::to_owned),
                    reason: c["reason"].as_str().map(str::to_owned),
                })
            })
            .collect();
        if done(&records) || start.elapsed() > Duration::from_secs(30) {
            return (text, records);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn admitted<'a>(records: &'a [Connection], origin: &str) -> Vec<&'a Connection> {
    records
        .iter()
        .filter(|r| r.action == "proxy.connection.admitted" && r.origin.as_deref() == Some(origin))
        .collect()
}

fn assert_identities_absent(trail: &str, permit: &Permit) {
    for identity in permit.identity.iter().chain([&permit.pull]) {
        let hex = identity.as_str();
        assert!(!trail.contains(hex), "the trail carries an identity");
        let upper = Zeroizing::new(hex.to_ascii_uppercase());
        assert!(
            !trail.contains(upper.as_str()),
            "the trail carries an identity"
        );
    }
}

fn explain(exit: &LaunchExit, codes: &[(i32, &str)]) -> String {
    match exit {
        LaunchExit::Code(c) => codes
            .iter()
            .find(|(k, _)| k == c)
            .map(|(_, why)| format!("exit {c}: {why}"))
            .unwrap_or_else(|| format!("exit {c}")),
        other => format!("{other:?}"),
    }
}

/// The probe reads the relay's address and the tool identity from `HTTPS_PROXY`, as a tool's
/// HTTP client does, and speaks `CONNECT` by hand.
const TUNNEL: &str = r#"p=${HTTPS_PROXY#http://}; login=${p%@*}; gw=${p##*@}; host=${gw%:*}
auth=$(printf %s "$login" | base64 | tr -d '\n')
tunnel() { { printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n' "$1" "$1" "$auth"; printf "$2"; sleep 3; } | nc -w 10 "$host" 9798; }
"#;

const PAGE: &str = r"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";

fn allowed_probe() -> String {
    format!(
        "{{\n{TUNNEL}\
        [ \"$(env | grep -c -E '^(HTTPS_PROXY|https_proxy)=')\" = 2 ] || exit 9\n\
        tunnel example.com:443 '' | head -n 1 | grep -q '^HTTP/1.1 200' || exit 10\n\
        tunnel example.com:80 '{PAGE}' | grep -q 'Example Domain' || exit 11\n\
        tunnel example.org:443 '' | head -n 1 | grep -q '^HTTP/1.1 403' || exit 12\n\
        exit 0\n}}\n"
    )
}

const ALLOWED_CODES: &[(i32, &str)] = &[
    (9, "HTTPS_PROXY and https_proxy are not both set"),
    (10, "CONNECT example.com:443 was not admitted"),
    (11, "example.com's page did not come through the tunnel"),
    (12, "CONNECT example.org:443 was not refused with 403"),
];

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn a_tool_reaches_an_allowed_site_and_is_refused_another() {
    let h = helper(site_file(CHECKS_OFF));
    let offset = trail_len();
    let permit = invoke(PROXIED, &allowed_probe()).await;
    let exit = h.run(&permit, None).await;
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(&exit, ALLOWED_CODES)
    );
    let (trail, records) = trail_after(offset, &permit.invocation(), |r| {
        admitted(r, "tool").len() >= 2
            && r.iter()
                .any(|c| c.action == "proxy.connection.refused" && c.host == "example.org")
    });
    let tool: Vec<(&str, u64)> = admitted(&records, "tool")
        .iter()
        .map(|c| (c.host.as_str(), c.port))
        .collect();
    assert_eq!(
        tool,
        [("example.com", 443), ("example.com", 80)],
        "{records:#?}"
    );
    let refused: Vec<_> = records
        .iter()
        .filter(|c| c.action == "proxy.connection.refused")
        .map(|c| (c.host.as_str(), c.stage.as_deref()))
        .collect();
    assert_eq!(refused, [("example.org", Some("site"))], "{records:#?}");
    assert_identities_absent(&trail, &permit);
    assert!(h.launches_left().is_empty());
}

const UNREACHABLE_CODES: &[(i32, &str)] = &[
    (20, "a public address answered on 443"),
    (21, "a name resolved"),
    (22, "a resolver answered over UDP"),
    (23, "the container has a global IPv6 address"),
    (24, "an IPv6 address answered"),
    (25, "the container has a route out"),
];

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn direct_ip_dns_udp_and_ipv6_fail_from_the_container() {
    let h = helper(site_file(CHECKS_OFF));
    let query =
        r"\022\064\001\000\000\001\000\000\000\000\000\000\007example\003com\000\000\001\000\001";
    let script = format!(
        "{{\n\
        for a in 1.1.1.1 8.8.8.8 93.184.215.14; do nc -w 3 $a 443 </dev/null && exit 20; done\n\
        nslookup example.com </dev/null >/dev/null 2>&1 && exit 21\n\
        nslookup example.com 1.1.1.1 </dev/null >/dev/null 2>&1 && exit 21\n\
        for a in 1.1.1.1 8.8.8.8; do\n\
          n=$( {{ printf '{query}'; sleep 3; }} | nc -u -w 3 $a 53 | wc -c )\n\
          [ \"$n\" -eq 0 ] || exit 22\n\
        done\n\
        ip -6 addr show scope global </dev/null | grep -q inet6 && exit 23\n\
        nc -w 3 2606:4700:4700::1111 443 </dev/null && exit 24\n\
        ip route </dev/null | grep -q '^default' && exit 25\n\
        exit 0\n}}\n"
    );
    let permit = invoke(PROXIED, &script).await;
    let exit = h.run(&permit, None).await;
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(&exit, UNREACHABLE_CODES)
    );
    assert!(h.launches_left().is_empty());
}

/// `http_code http_connect` for one HTTPS GET through the proxy as `user`; the identity goes on
/// curl's standard input, never its argv.
fn curl_as(user: &str, identity: &ProxyIdentityHex) -> String {
    let mut child = Command::new("/usr/bin/sudo")
        .args(["-n", "-u", user, "/usr/bin/curl", "-sS", "-o", "/dev/null"])
        .args([
            "--max-time",
            "30",
            "-w",
            "%{http_code} %{http_connect}",
            "-K",
            "-",
        ])
        .arg("https://example.com/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    {
        let head = format!("proxy = \"http://{PROXY}\"\nproxy-user = \"maknae:");
        let len = head.len() + identity.as_str().len() + 2;
        let mut config = Zeroizing::new(String::with_capacity(len));
        config.push_str(&head);
        config.push_str(identity.as_str());
        config.push_str("\"\n");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(config.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn the_peer_check_holds_through_the_relay_and_another_uid_is_refused() {
    let h = helper(site_file(CHECKS_OFF));
    let offset = trail_len();
    let permit = invoke(PROXIED, &allowed_probe()).await;
    let exit = h.run(&permit, None).await;
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(&exit, ALLOWED_CODES)
    );
    let identity = permit.identity.as_ref().unwrap();
    assert_eq!(
        curl_as("nobody", identity),
        "000 403",
        "another uid is refused"
    );
    let (trail, records) = trail_after(offset, &permit.invocation(), |r| {
        r.iter().any(|c| c.stage.as_deref() == Some("peer"))
    });
    let me = maknae_io::effective_uid() as u64;
    let relayed = admitted(&records, "tool");
    assert!(!relayed.is_empty(), "{records:#?}");
    for c in &relayed {
        assert_eq!(
            c.uid,
            Some(me),
            "the relayed connection is attributed to the subject: {c:?}"
        );
    }
    let peer: Vec<_> = records
        .iter()
        .filter(|c| c.stage.as_deref() == Some("peer"))
        .collect();
    assert_eq!(peer.len(), 1, "{records:#?}");
    assert_eq!(peer[0].action, "proxy.connection.refused");
    assert_eq!(
        peer[0].reason.as_deref(),
        Some("the connecting uid is not the grant's (mismatch)"),
        "{:?}",
        peer[0]
    );
    assert_eq!(
        peer[0].uid,
        Some(me),
        "the grant is the subject's: {:?}",
        peer[0]
    );
    assert_identities_absent(&trail, &permit);
}

const PULLED: &str = "{\nenv </dev/null | grep -q -i proxy && exit 30\nexit 0\n}\n";
const PULLED_CODES: &[(i32, &str)] = &[(30, "a proxy variable reached the container")];

fn pull_hosts(records: &[Connection]) -> Vec<String> {
    let mut hosts: Vec<String> = admitted(records, "pull")
        .iter()
        .map(|c| format!("{}:{}", c.host, c.port))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn an_anonymous_public_registry_pull_goes_through_the_pull_identity() {
    let me = maknae_io::effective_uid() as u64;
    {
        let recorded = Arc::new(Pulls::default());
        let h = helper_with(site_file(CHECKED), Arc::clone(&recorded) as Arc<dyn Exec>);
        let offset = trail_len();
        let permit = invoke(PUBLIC, PULLED).await;
        let exit = h.run(&permit, None).await;
        assert_eq!(
            exit,
            LaunchExit::NotStarted(LaunchRefusalCode::Image),
            "quay.io's image carries no signature by the site's key"
        );
        let pulls = recorded.pulls();
        assert!(!pulls.is_empty(), "the image step pulled");
        for (policy, code) in &pulls {
            assert_ne!(*code, Some(0), "{policy}");
            assert!(
                policy.contains("sigstoreSigned") && !policy.contains("insecureAcceptAnything"),
                "every pull requires the site key: {policy}"
            );
        }
        assert_eq!(recorded.cosigns(), 0, "the refusal precedes the SBOM check");
        let (trail, records) = trail_after(offset, &permit.invocation(), |r| {
            pull_hosts(r).iter().any(|h| h == "quay.io:443")
        });
        assert!(
            pull_hosts(&records).iter().any(|h| h == "quay.io:443"),
            "{records:#?}"
        );
        assert!(admitted(&records, "tool").is_empty(), "{records:#?}");
        assert!(admitted(&records, "pull").iter().all(|c| c.uid == Some(me)));
        assert!(
            records
                .iter()
                .all(|c| c.action != "proxy.connection.refused"),
            "the proxy refused none of the pull's connections: {records:#?}"
        );
        assert_identities_absent(&trail, &permit);
    }
    let h = helper(site_file(CHECKS_OFF));
    let offset = trail_len();
    let permit = invoke(PUBLIC, PULLED).await;
    let exit = h.run(&permit, None).await;
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(&exit, PULLED_CODES)
    );
    let (trail, records) = trail_after(offset, &permit.invocation(), |r| {
        pull_hosts(r).iter().any(|h| h == "quay.io:443")
    });
    let hosts = pull_hosts(&records);
    assert!(hosts.iter().any(|h| h == "quay.io:443"), "{records:#?}");
    assert!(
        hosts.iter().all(|h| h.ends_with(":443")),
        "an anonymous public registry pull reaches only port 443: {hosts:?}"
    );
    assert!(admitted(&records, "pull").iter().all(|c| c.uid == Some(me)));
    assert_identities_absent(&trail, &permit);
    assert!(h.launches_left().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn a_public_ref_pulls_from_a_rewriting_mirror_with_the_default_disabled() {
    let _ca = TrustedCa::install().await;
    let h = helper(site_file(MIRRORED));
    let offset = trail_len();
    let permit = invoke(PUBLIC, PULLED).await;
    let exit = h.run(&permit, None).await;
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(&exit, PULLED_CODES)
    );
    let mirror = site().mirror();
    let (trail, records) = trail_after(offset, &permit.invocation(), |r| {
        pull_hosts(r).contains(&mirror)
    });
    assert_eq!(
        pull_hosts(&records),
        [mirror],
        "the pull and its verification reach only the mirror: {records:#?}"
    );
    assert_identities_absent(&trail, &permit);
    assert!(h.launches_left().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn an_unmirrored_private_registry_on_a_non_default_port_with_a_host_trusted_ca_pulls() {
    let registry = site().mirror();
    {
        let _untrusted = trust_store().await;
        let h = helper(site_file(CHECKED));
        let permit = invoke(PRIVATE, PULLED).await;
        assert_eq!(
            h.run(&permit, None).await,
            LaunchExit::NotStarted(LaunchRefusalCode::Image),
            "without the CA in the host trust store the registry's certificate is not trusted"
        );
    }
    let _ca = TrustedCa::install().await;
    let h = helper(site_file(CHECKED));
    let offset = trail_len();
    let permit = invoke(PRIVATE, PULLED).await;
    let exit = h.run(&permit, None).await;
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(&exit, PULLED_CODES)
    );
    let (trail, records) = trail_after(offset, &permit.invocation(), |r| {
        pull_hosts(r).contains(&registry)
    });
    assert_eq!(pull_hosts(&records), [registry], "{records:#?}");
    assert_identities_absent(&trail, &permit);
    assert!(h.launches_left().is_empty());
}

/// Read as root of the user namespace, so files Podman's subuids own are searched too.
fn found(paths: &[PathBuf]) -> Vec<String> {
    let site = site();
    let env = site.env();
    let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let out = command_clean(Program::Podman, &env)
        .arg(format!("--root={}", site.base.join("reg").display()))
        .arg(format!("--runroot={}", site.base.join("regrr").display()))
        .args([
            "--cgroup-manager=cgroupfs",
            "--events-backend=none",
            "unshare",
        ])
        .args(["/usr/bin/grep", "-r", "-l", "-a", "-s", "-F", "-e"])
        .arg(OsStr::from_bytes(SENTINEL))
        .arg("--")
        .args(paths.iter().filter(|p| p.exists()))
        .output()
        .unwrap();
    drop(EndsPause(site.base.join("xdg/libpod/tmp/pause.pid")));
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

struct Captured {
    saved: std::os::fd::OwnedFd,
}

impl Captured {
    fn start(file: &Path) -> Captured {
        let saved = rustix::io::dup(std::io::stderr()).unwrap();
        let log = fs::File::create(file).unwrap();
        rustix::stdio::dup2_stderr(&log).unwrap();
        Captured { saved }
    }
}

impl Drop for Captured {
    fn drop(&mut self) {
        let _ = rustix::stdio::dup2_stderr(&self.saved);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn a_fed_image_credential_leaves_no_trace() {
    let site = site();
    let mut login = Zeroizing::new(format!("{LOGIN_USER}:").into_bytes());
    login.extend_from_slice(site.password.as_bytes());
    let _ca = TrustedCa::install().await;
    let h = helper(site_file(CHECKED));
    let log = private();
    let captured = Captured::start(&log.path().join("stderr"));
    tokio::spawn(async { eprintln!("{LOG_CONTROL}") })
        .await
        .unwrap();
    let offset = trail_len();
    let half = SENTINEL.len() / 2;
    let script = format!(
        "{{\na='{}'; b='{}'\n\
        env </dev/null | grep -q -i proxy && exit 30\n\
        env </dev/null | grep -q \"$a$b\" && exit 40\n\
        grep -r -l -s -F \"$a$b\" /etc /run /tmp /root /home </dev/null && exit 41\n\
        exit 0\n}}\n",
        std::str::from_utf8(&SENTINEL[..half]).unwrap(),
        std::str::from_utf8(&SENTINEL[half..]).unwrap(),
    );
    let permit = invoke(LOGIN, &script).await;
    let exit = h.run(&permit, Some(&login)).await;
    drop(captured);
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(
            &exit,
            &[
                (30, "a proxy variable reached the container"),
                (40, "the credential is in the container's environment"),
                (41, "the credential is in a file in the container"),
            ]
        )
    );
    let registry = site.login();
    let (trail, records) = trail_after(offset, &permit.invocation(), |r| {
        pull_hosts(r).contains(&registry)
    });
    assert_eq!(
        pull_hosts(&records),
        std::slice::from_ref(&registry),
        "{records:#?}"
    );
    assert_identities_absent(&trail, &permit);
    let trees = [h.runtime.path().to_path_buf(), h.state.path().to_path_buf()];
    let leaks = found(&trees);
    assert!(leaks.is_empty(), "the login is left behind: {leaks:?}");
    let logged = fs::read(log.path().join("stderr")).unwrap();
    assert!(
        logged
            .windows(LOG_CONTROL.len())
            .any(|w| w == LOG_CONTROL.as_bytes()),
        "the capture never saw a line logged from the runtime: run with --nocapture"
    );
    assert!(
        !logged.windows(SENTINEL.len()).any(|w| w == SENTINEL),
        "the helper logged the login"
    );
    assert!(h.launches_left().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and the branch's maknaed and maknae-proxy (.58)"]
async fn the_container_cannot_reach_host_loopback_or_other_gateway_ports() {
    let site = site();
    let h = helper(site_file(CHECKS_OFF));
    let lan = site.lan;
    let script = format!(
        "{{\np=${{HTTPS_PROXY##*@}}; gw=${{p%:*}}\n\
        nc -w 3 \"$gw\" 9798 </dev/null || exit 80\n\
        for port in 22 53 80 443 3129 8200 9797; do nc -w 3 \"$gw\" $port </dev/null && exit 81; done\n\
        for a in 169.254.1.1 169.254.1.2 169.254.1.3; do for port in 22 53 8200 9797; do nc -w 3 $a $port </dev/null && exit 82; done; done\n\
        for port in 22 {MIRROR_PORT} {LOGIN_PORT}; do nc -w 3 {lan} $port </dev/null && exit 83; done\n\
        nc -w 3 127.0.0.1 9797 </dev/null && exit 84\n\
        exit 0\n}}\n"
    );
    let permit = invoke(PROXIED, &script).await;
    let exit = h.run(&permit, None).await;
    assert_eq!(
        exit,
        LaunchExit::Code(0),
        "{}",
        explain(
            &exit,
            &[
                (80, "the relay does not answer on the gateway's port 9798"),
                (81, "another gateway port answers"),
                (82, "a host-mapped link-local address answers"),
                (83, "the host's LAN address answers"),
                (84, "the container's own loopback has the proxy port"),
            ]
        )
    );
    assert!(h.launches_left().is_empty());
}
