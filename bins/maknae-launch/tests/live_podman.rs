//! The Podman target end to end: each launch goes from `HelperLauncher` through `serve` to a
//! real rootless container (#807). Run it alone, on a cgroup v2 host with `/usr/bin/cosign`, in a
//! system unit with `Delegate=yes` or a user unit where `user@.service` delegates `cpu`.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

mod common;

use common::{
    confine_in, cosign_format_flags, fixture_store, landlock_or_skip, private, private_named,
    require_controllers, runtime_paths, scratch, EndsPause, FromTree, RemovedAtEnd,
};
use maknae_config::{ImageChecks, KeyFormat, LaunchFile, SiteKey};
use maknae_io::cgroup::{CgroupOps, Cgroupfs};
use maknae_io::credential::{CredentialSlot, LaunchCredentials};
use maknae_io::placement::{private_dir, status_pipe};
use maknae_io::program::{command_clean, pass_descriptor_3, Program};
use maknae_io::{AnchorRequired, MaknaeSecretBytes, RamLocks, StrategyPref, Zeroizing};
use maknae_launch::boot::{
    boot, sweep, GateInputs, Host, CONTROLLERS, LAUNCHES, LAUNCH_CGROUP, SOCKET,
};
use maknae_launch::podman::conf::{
    config_tree, registries_conf_with_plain_http, spawn_env, ConfigEntry, Roots, SpawnDirs, POLICY,
    POLICY_COSIGN, POLICY_GPG, REGISTRIES_CONF,
};
use maknae_launch::podman::confine::compile;
use maknae_launch::podman::exec::{HostExec, HostProc};
use maknae_launch::podman::layout::RootlessLayout;
use maknae_launch::podman::network::PASTA_CGROUP;
use maknae_launch::podman::render::{Baseline, PIDS_LIMIT};
use maknae_launch::podman::runtime::{cosign_version, CosignFound, REGISTRY_DROP_INS};
use maknae_launch::podman::seam::{BoxFuture, Exec, ExecChild, ExecOutput, ExecSpec, Limited};
use maknae_launch::podman::target::{
    Places, Podman, Site, Step, Switches, PULL_TMP, STORAGE, STORE_TMP, VOLUMES,
};
use maknae_launch::serve::{peer_uid, serve, ServeError};
use maknae_launch_gate::suite::{rig_in, FakeKernel, Rig, MINUTE};
use maknae_launch_gate::{LaunchExit, LaunchInputs, Launched, Launcher, TOOL_OUTPUT_MAX};
use maknae_loop::helper::HelperLauncher;
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{InvocationId, WireAttr, WireObligation};
use maknae_security::tool_launch;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

const CURL: &str = "quay.io/curl/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c";
const BASE: &str =
    "docker.io/library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1";
const REGISTRY: &str =
    "docker.io/library/registry@sha256:46faa9a1ae6813194b53921a370f2f4f8c5e1aae228a89bceafef5847a6a3278";
const GIT: &str =
    "docker.io/alpine/git@sha256:ce087d67decd00fb9a8c9207b963500de6bd89f590104ea4eb58e0cd1fff07dc";
const UBI: &str = "registry.access.redhat.com/ubi9/ubi-micro@sha256:dbd325b96bcd432dd42816d31412bdf1dc0fb973b79ed310344bc23c76c068db";
const RED_HAT_KEY: &[u8] = include_bytes!("fixtures/redhat-release.gpg");
const OTHER_GPG_KEY: &[u8] = include_bytes!("fixtures/rocky-9.gpg");
const RED_HAT_LOOKASIDE: &str = "https://access.redhat.com/webassets/docker/content/sigstore";
const ALIAS: &str = "localhost/sentinel-807-alias:1";
const WAIT: Duration = Duration::from_secs(300);
const LONG: Duration = Duration::from_secs(600);
const TOKEN: &[u8] = b"sentinel-807-token";
const SPDX: &str = "{\"spdxVersion\":\"SPDX-2.3\",\"dataLicense\":\"CC0-1.0\",\"SPDXID\":\"SPDXRef-DOCUMENT\",\"name\":\"sentinel-807\",\"documentNamespace\":\"https://example.invalid/sentinel-807\",\"creationInfo\":{\"created\":\"2026-12-09T00:00:00Z\",\"creators\":[\"Tool: sentinel-807\"]},\"packages\":[]}\n";

/// Every image is in the run's own registry; `unsigned` has no signature, `nosbom` no SBOM.
struct Shared {
    cgroup: Arc<Cgroupfs>,
    base: PathBuf,
    store: PathBuf,
    store_runroot: PathBuf,
    store_tmp: PathBuf,
    keys: PathBuf,
    live: String,
    alias: String,
    unsigned: String,
    nosbom: String,
    git: String,
    alpine: String,
    confine: PathBuf,
}

fn label(path: &Path) {
    common::label(path, "container_file_t");
}

fn ok(out: std::process::Output, what: &str) -> String {
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn harness_env(base: &Path) -> Vec<(&'static str, std::ffi::OsString)> {
    let mut env = spawn_env(&SpawnDirs {
        config: base.join("config"),
        runtime: base.join("xdg"),
        tmp: base.join("tmp"),
    });
    env.extend(stand_in().env(SETUP));
    env
}

const SETUP: &str = "sentinel-808-setup";

/// What the stand-in for maknae-proxy saw: the authority asked for and the Basic login.
#[derive(Clone, Debug)]
struct Seen {
    authority: String,
    login: Option<(String, String)>,
    peer_uid: Option<u32>,
}

/// maknae-proxy's stand-in on loopback. The run's registry is named by a LAN address on which
/// nothing listens and is reached only through here, so a pull that bypasses the proxy fails.
struct StandIn {
    addr: std::net::SocketAddr,
    registry: String,
    registry_local: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl StandIn {
    fn env(&self, password: &str) -> Vec<(&'static str, std::ffi::OsString)> {
        let url = format!(
            "http://{}:{password}@{}",
            maknae_io::credential::PROXY_USER,
            self.addr
        );
        ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"]
            .into_iter()
            .map(|k| (k, url.clone().into()))
            .chain([("NO_PROXY", "".into()), ("no_proxy", "".into())])
            .collect()
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn assert_every_request_logged_in(&self) {
        for seen in self.seen() {
            let user = seen.login.as_ref().map(|(u, _)| u.as_str());
            assert_eq!(
                user,
                Some(maknae_io::credential::PROXY_USER),
                "{}: no Proxy-Authorization: Basic",
                seen.authority
            );
        }
    }
}

fn lan_ip() -> std::net::Ipv4Addr {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    match probe.local_addr().unwrap().ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip,
        other => panic!("no LAN IPv4 address for the run's registry: {other}"),
    }
}

fn stand_in() -> &'static StandIn {
    static STAND_IN: OnceLock<StandIn> = OnceLock::new();
    STAND_IN.get_or_init(|| {
        let lan = lan_ip();
        let unbound = std::net::TcpListener::bind((lan, 0)).unwrap();
        let registry = unbound.local_addr().unwrap().to_string();
        drop(unbound);
        let registry_local = std::net::SocketAddr::from(([127, 0, 0, 1], free_port()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (route, log) = ((registry.clone(), registry_local), Arc::clone(&seen));
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let (route, log) = (route.clone(), Arc::clone(&log));
                std::thread::spawn(move || proxied(client, &route, &log));
            }
        });
        StandIn {
            addr,
            registry,
            registry_local,
            seen,
        }
    })
}

fn basic_login(head: &str) -> Option<(String, String)> {
    use base64::Engine;
    let value = head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("proxy-authorization")
            .then(|| v.trim().strip_prefix("Basic ").map(str::to_owned))
            .flatten()
    })?;
    let plain = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    let (user, password) = std::str::from_utf8(&plain).ok()?.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

fn pipe(mut from: std::net::TcpStream, mut to: std::net::TcpStream) {
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.shutdown(std::net::Shutdown::Both);
    let _ = from.shutdown(std::net::Shutdown::Both);
}

/// One request per connection: a CONNECT tunnel, or an absolute-form request sent on with
/// `Connection: close`, so every request is seen.
fn proxied(
    mut client: std::net::TcpStream,
    route: &(String, std::net::SocketAddr),
    log: &Mutex<Vec<Seen>>,
) {
    use std::io::{Read, Write};
    let peer_uid = match (client.peer_addr(), client.local_addr()) {
        (Ok(peer), Ok(local)) => maknae_io::tcp_owner::tcp_owner_uid(peer, local, 1 << 20).ok(),
        _ => None,
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let rest = buf[end..].to_vec();
    let mut line = head.lines().next().unwrap_or("").split(' ');
    let (method, target) = (line.next().unwrap_or(""), line.next().unwrap_or(""));
    let (authority, path) = match method {
        "CONNECT" => (target.to_owned(), None),
        _ => {
            let Some(url) = url::Url::parse(target)
                .ok()
                .filter(|u| u.scheme() == "http")
            else {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                return;
            };
            let host = url.host_str().unwrap_or("").to_owned();
            let port = url.port_or_known_default().unwrap_or(80);
            let mut path = url.path().to_owned();
            if let Some(q) = url.query() {
                path.push('?');
                path.push_str(q);
            }
            (format!("{host}:{port}"), Some(path))
        }
    };
    let login = basic_login(&head);
    log.lock().unwrap().push(Seen {
        authority: authority.clone(),
        login: login.clone(),
        peer_uid,
    });
    if login.is_none() {
        let _ = client.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"maknae\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }
    let upstream = match authority == route.0 {
        true => std::net::TcpStream::connect(route.1),
        false => std::net::TcpStream::connect(authority.as_str()),
    };
    let Ok(mut upstream) = upstream else {
        let _ = client.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    };
    match path {
        None => {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .is_err()
            {
                return;
            }
        }
        Some(path) => {
            let mut sent = format!("{method} {path} HTTP/1.1\r\n");
            for l in head.lines().skip(1).filter(|l| !l.is_empty()) {
                let name = l.split(':').next().unwrap_or("").to_ascii_lowercase();
                if !matches!(
                    name.as_str(),
                    "proxy-authorization" | "proxy-connection" | "connection" | "keep-alive"
                ) {
                    sent.push_str(l);
                    sent.push_str("\r\n");
                }
            }
            sent.push_str("Connection: close\r\n\r\n");
            if upstream.write_all(sent.as_bytes()).is_err() {
                return;
            }
        }
    }
    if upstream.write_all(&rest).is_err() {
        return;
    }
    let (Ok(c2), Ok(u2)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    std::thread::spawn(move || pipe(c2, u2));
    pipe(upstream, client);
}

fn roots(base: &Path, root: &str, runroot: &str) -> Vec<String> {
    let mut args = vec![
        format!("--root={}", base.join(root).display()),
        format!("--runroot={}", base.join(runroot).display()),
    ];
    match root {
        "store" => args.push(format!("--tmpdir={}", base.join("store-tmp").display())),
        _ => args.push(format!(
            "--storage-opt=additionalimagestore={}",
            fixture_store().display()
        )),
    }
    args
}

fn cache(base: &Path, image: &str) {
    common::cache(&harness_env(base), &base.join("accept.json"), image);
}

fn podman_at(base: &Path, root: &str, runroot: &str, args: &[&OsStr]) -> std::process::Output {
    let env = harness_env(base);
    let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    command_clean(Program::Podman, &env)
        .args(roots(base, root, runroot))
        .args(["--cgroup-manager=cgroupfs", "--events-backend=none"])
        .args(args)
        .output()
        .unwrap()
}

/// `podman_at` from a case, in a runtime directory of its own whose pause process it ends.
fn podman_once(root: &str, runroot: &str, args: &[&OsStr]) -> std::process::Output {
    podman_with(root, runroot, args, None)
}

fn podman_with(
    root: &str,
    runroot: &str,
    args: &[&OsStr],
    at_3: Option<std::os::fd::OwnedFd>,
) -> std::process::Output {
    let base = &shared().base;
    let xdg = private();
    fs::create_dir_all(xdg.path().join("libpod/tmp")).unwrap();
    let mut env = harness_env(base);
    for (k, v) in env.iter_mut() {
        if *k == "XDG_RUNTIME_DIR" {
            *v = xdg.path().as_os_str().to_os_string();
        }
    }
    let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let mut cmd = command_clean(Program::Podman, &env);
    cmd.args(roots(base, root, runroot))
        .args(["--cgroup-manager=cgroupfs", "--events-backend=none"])
        .args(args);
    if let Some(fd) = at_3 {
        pass_descriptor_3(&mut cmd, fd);
    }
    let out = cmd.output().unwrap();
    let _ = maknae_io::container::end_named(&xdg.path().join("libpod/tmp/pause.pid"), "catatonit");
    out
}

fn cosign(base: &Path, args: &[&str]) -> String {
    let home = base.join("config");
    let proxy = stand_in().env(SETUP);
    let mut env = vec![
        ("HOME", home.as_os_str()),
        ("PATH", OsStr::new("/usr/bin:/usr/sbin")),
        ("COSIGN_PASSWORD", OsStr::new("")),
    ];
    env.extend(proxy.iter().map(|(k, v)| (*k, v.as_os_str())));
    let mut cmd = command_clean(Program::Cosign, &env);
    cmd.current_dir(base.join("cosign")).args(args);
    ok(cmd.output().unwrap(), &format!("cosign {args:?}"))
}

/// The unit's processes move to a leaf so its cgroup can take the controllers.
fn shared() -> &'static Shared {
    static SHARED: OnceLock<Shared> = OnceLock::new();
    SHARED.get_or_init(|| {
        RamLocks::process();
        let own = Cgroupfs::own().expect("a unified cgroup");
        let dir = Path::new("/sys/fs/cgroup").join(own.relative().trim_start_matches('/'));
        require_controllers(&dir);
        let leaf = dir.join("tests");
        fs::create_dir_all(&leaf).expect("run in a systemd unit with Delegate=yes");
        for pid in fs::read_to_string(dir.join("cgroup.procs"))
            .unwrap()
            .lines()
        {
            let _ = fs::write(leaf.join("cgroup.procs"), pid);
        }
        own.enable_controllers(&CONTROLLERS).unwrap();

        let base = private_named("fixture-").keep();
        let at = |rel: &str| base.join(rel);
        let mut globals: Vec<std::ffi::OsString> = roots(&base, "reg", "regrr")
            .into_iter()
            .map(Into::into)
            .collect();
        globals.extend(["--cgroup-manager=cgroupfs", "--events-backend=none"].map(Into::into));
        common::remove_at_exit(
            &base,
            &spawn_env(&SpawnDirs {
                config: at("config"),
                runtime: at("xdg"),
                tmp: at("tmp"),
            }),
            &globals,
            &["sentinel-807-registry"],
        );
        let _pause = EndsPause(at("xdg/libpod/tmp/pause.pid"));
        for d in [
            "config",
            "xdg",
            "tmp",
            "build",
            "brr",
            "store",
            "rr",
            "reg",
            "regrr",
            "alias",
            "keys",
            "cosign",
            "store-tmp",
            "libexec",
        ] {
            fs::create_dir(at(d)).unwrap();
        }
        fs::set_permissions(at("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(at("keys"), fs::Permissions::from_mode(0o755)).unwrap();
        let local = stand_in().registry_local;
        let registry = stand_in().registry.clone();
        let config = at("config");
        for entry in config_tree(
            &runtime_paths(),
            &Roots::within(&base),
            &BTreeMap::new(),
            None,
            &[],
        ) {
            match entry {
                ConfigEntry::Dir(rel) => fs::create_dir_all(config.join(rel)).unwrap(),
                ConfigEntry::File(rel, body) => fs::write(config.join(rel), body).unwrap(),
            }
        }
        fs::write(
            config.join(REGISTRIES_CONF),
            registries_conf_with_plain_http(&registry),
        )
        .unwrap();
        fs::write(
            at("accept.json"),
            "{\"default\":[{\"type\":\"insecureAcceptAnything\"}]}\n",
        )
        .unwrap();
        for image in [CURL, BASE, GIT, REGISTRY] {
            cache(&base, image);
        }
        let run = |root: &str, runroot: &str, v: &[&str]| {
            let args: Vec<&OsStr> = v.iter().map(OsStr::new).collect();
            ok(podman_at(&base, root, runroot, &args), &format!("{v:?}"))
        };
        let build = |v: &[&str]| run("build", "brr", v);
        let addr = format!("REGISTRY_HTTP_ADDR={local}");
        run(
            "reg",
            "regrr",
            &[
                "--runtime=/usr/bin/crun",
                "run",
                "--detach",
                "--quiet",
                "--name=sentinel-807-registry",
                "--network=host",
                "--cgroups=disabled",
                "--env",
                &addr,
                REGISTRY,
            ],
        );
        let until = Instant::now() + WAIT;
        while std::net::TcpStream::connect(local).is_err() {
            assert!(Instant::now() < until, "the registry never listened");
            std::thread::sleep(Duration::from_millis(100));
        }
        fs::write(
            at("alias/Containerfile"),
            format!("FROM {BASE}\nRUN mkdir -p /var/evil && ln -s /var/evil /run/maknae\n"),
        )
        .unwrap();
        build(&[
            "build",
            "--quiet",
            "--network=none",
            &format!("--tag={ALIAS}"),
            at("alias").to_str().unwrap(),
        ]);
        let push = |from: &str, name: &str| {
            let repo = format!("{registry}/sentinel-807/{name}");
            let digest = at(&format!("{name}.digest"));
            build(&[
                "push",
                "--quiet",
                "--tls-verify=false",
                &format!("--digestfile={}", digest.display()),
                from,
                &format!("docker://{repo}:1"),
            ]);
            format!("{repo}@{}", fs::read_to_string(digest).unwrap().trim())
        };
        let live = push(CURL, "live");
        let alias = push(ALIAS, "alias");
        let unsigned = push(CURL, "unsigned");
        let nosbom = push(CURL, "nosbom");
        let git = push(GIT, "git");
        let alpine = push(BASE, "alpine");
        cosign(&base, &["generate-key-pair", "--output-key-prefix=site"]);
        fs::write(at("cosign/sbom.spdx.json"), SPDX).unwrap();
        let version = cosign(&base, &["version", "--json"]);
        let mut sign = vec![
            "--key=site.key",
            "--allow-http-registry=true",
            "--allow-insecure-registry=true",
            "--yes",
        ];
        sign.extend(
            cosign_format_flags(&cosign_version(version.as_bytes()))
                .unwrap_or_else(|e| panic!("{e}")),
        );
        let attest = sign.clone();
        for image in [&live, &alias, &nosbom, &git, &alpine] {
            let mut args = vec!["sign"];
            args.extend(&sign);
            args.push(image);
            cosign(&base, &args);
        }
        for image in [&live, &alias, &git, &alpine] {
            let mut args = vec!["attest", "--type=spdxjson", "--predicate=sbom.spdx.json"];
            args.extend(&attest);
            args.push(image);
            cosign(&base, &args);
        }
        fs::copy(at("cosign/site.pub"), at("keys/site.pub")).unwrap();
        fs::write(at("keys/red-hat.gpg"), RED_HAT_KEY).unwrap();
        fs::write(at("keys/other.gpg"), OTHER_GPG_KEY).unwrap();
        for key in ["site.pub", "red-hat.gpg", "other.gpg"] {
            fs::set_permissions(at("keys").join(key), fs::Permissions::from_mode(0o644)).unwrap();
        }
        let accept = format!("--signature-policy={}", at("accept.json").display());
        run("store", "rr", &["pull", "--quiet", &accept, &live]);
        Shared {
            cgroup: Arc::new(own),
            base: base.clone(),
            store: at("store"),
            store_runroot: at("rr"),
            store_tmp: at("store-tmp"),
            keys: at("keys"),
            live,
            alias,
            unsigned,
            nosbom,
            git,
            alpine,
            confine: confine_in(&at("libexec")),
        }
    })
}

struct Live {
    rig: Rig,
    gate: Arc<maknae_launch_gate::Gate>,
    _kernel: FakeKernel,
    socket: PathBuf,
    switches: Switches,
    served: JoinHandle<Result<(), ServeError>>,
    runtime: tempfile::TempDir,
    _workspace: tempfile::TempDir,
    ws: PathBuf,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.served.abort();
        let unit =
            Path::new("/sys/fs/cgroup").join(shared().cgroup.relative().trim_start_matches('/'));
        for launch in fs::read_dir(self.runtime.path().join(LAUNCHES))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
        {
            if std::thread::panicking() {
                let name = launch.file_name();
                let cgroup = unit.join(format!("{LAUNCH_CGROUP}{}", name.to_string_lossy()));
                let _ = fs::write(cgroup.join("cgroup.kill"), "1");
            }
            let _ = maknae_io::container::end_named(
                &launch.path().join("xdg/libpod/tmp/pause.pid"),
                "catatonit",
            );
        }
        remove(&[
            self.runtime.path(),
            self._workspace.path(),
            &self.rig.state_dir(),
        ]);
    }
}

fn remove(paths: &[&Path]) {
    let mut args: Vec<&OsStr> = ["unshare", "/usr/bin/rm", "-rf", "--"]
        .map(OsStr::new)
        .to_vec();
    args.extend(paths.iter().map(|p| p.as_os_str()));
    let out = podman_once("build", "brr", &args);
    if !out.status.success() {
        eprintln!("{paths:?} were not removed: {out:?}");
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

fn site(signature: bool, sbom: bool, keys: &[&str]) -> LaunchFile {
    let keys = keys
        .iter()
        .map(|name| SiteKey {
            path: shared().keys.join(name),
            format: match name.ends_with(".gpg") {
                true => KeyFormat::Gpg,
                false => KeyFormat::Cosign,
            },
        })
        .collect();
    LaunchFile {
        images: ImageChecks {
            signature,
            sbom,
            keys,
            lookaside: BTreeMap::from([(
                "registry.access.redhat.com".to_owned(),
                url::Url::parse(RED_HAT_LOOKASIDE).unwrap(),
            )]),
        },
        runtime: runtime_paths(),
        ..LaunchFile::default()
    }
}

fn checked() -> LaunchFile {
    site(true, true, &["site.pub"])
}

fn live() -> Live {
    live_with(Arc::new(HostExec), checked())
}

static HOST: HostExec = HostExec;

#[derive(Default)]
struct Recorder(Mutex<Vec<ExecSpec>>);

impl Recorder {
    fn calls(&self) -> Vec<ExecSpec> {
        self.0.lock().unwrap().clone()
    }

    fn creates(&self) -> Vec<ExecSpec> {
        self.calls()
            .into_iter()
            .filter(|c| c.args.iter().any(|a| a == "create"))
            .collect()
    }

    fn pulls(&self) -> Vec<ExecSpec> {
        self.calls()
            .into_iter()
            .filter(|c| c.args.iter().any(|a| a == "pull"))
            .collect()
    }

    fn cosigns(&self) -> Vec<ExecSpec> {
        self.calls()
            .into_iter()
            .filter(|c| {
                c.program == Program::Cosign && c.args.first().is_some_and(|a| a != "version")
            })
            .collect()
    }

    fn cosign_probes(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| {
                c.program == Program::Cosign && c.args.first().is_some_and(|a| a == "version")
            })
            .count()
    }
}

impl Exec for Recorder {
    fn output(
        &self,
        spec: ExecSpec,
        limited: Limited,
    ) -> BoxFuture<'_, std::io::Result<ExecOutput>> {
        self.0.lock().unwrap().push(spec.clone());
        HOST.output(spec, limited)
    }

    fn output_passing(
        &self,
        spec: ExecSpec,
        pass: std::os::fd::OwnedFd,
        limited: Limited,
    ) -> BoxFuture<'_, std::io::Result<ExecOutput>> {
        self.0.lock().unwrap().push(spec.clone());
        HOST.output_passing(spec, pass, limited)
    }

    fn spawn(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        self.0.lock().unwrap().push(spec.clone());
        HOST.spawn(spec)
    }

    fn spawn_reporting(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        self.0.lock().unwrap().push(spec.clone());
        HOST.spawn_reporting(spec)
    }

    fn spawn_reporting_from(
        &self,
        spec: ExecSpec,
        stdin: std::os::fd::OwnedFd,
    ) -> std::io::Result<Box<dyn ExecChild>> {
        self.0.lock().unwrap().push(spec.clone());
        HOST.spawn_reporting_from(spec, stdin)
    }
}

/// After each `podman rm`, the container state dirs any OCI runtime left under `xdg`.
struct StateAfterRm(PathBuf, Mutex<Vec<PathBuf>>);

impl StateAfterRm {
    fn left(xdg: &Path) -> Vec<PathBuf> {
        let Ok(runtimes) = fs::read_dir(xdg) else {
            return Vec::new();
        };
        runtimes
            .flatten()
            .filter_map(|rt| fs::read_dir(rt.path()).ok())
            .flat_map(|d| d.flatten().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()))
            })
            .collect()
    }
}

impl Exec for StateAfterRm {
    fn output(
        &self,
        spec: ExecSpec,
        limited: Limited,
    ) -> BoxFuture<'_, std::io::Result<ExecOutput>> {
        Box::pin(async move {
            let rm = spec.args.iter().any(|a| a == "rm");
            let out = HOST.output(spec, limited).await;
            if rm {
                self.1
                    .lock()
                    .unwrap()
                    .extend(Self::left(&self.0.join("xdg")));
            }
            out
        })
    }

    fn output_passing(
        &self,
        spec: ExecSpec,
        pass: std::os::fd::OwnedFd,
        limited: Limited,
    ) -> BoxFuture<'_, std::io::Result<ExecOutput>> {
        HOST.output_passing(spec, pass, limited)
    }

    fn spawn(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        HOST.spawn(spec)
    }

    fn spawn_reporting(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        HOST.spawn_reporting(spec)
    }

    fn spawn_reporting_from(
        &self,
        spec: ExecSpec,
        stdin: std::os::fd::OwnedFd,
    ) -> std::io::Result<Box<dyn ExecChild>> {
        HOST.spawn_reporting_from(spec, stdin)
    }
}

fn live_with(exec: Arc<dyn Exec>, site: LaunchFile) -> Live {
    live_on(exec, site, false)
}

fn live_on(exec: Arc<dyn Exec>, site: LaunchFile, fresh_store: bool) -> Live {
    let shared = shared();
    let rig = rig_in(scratch());
    let runtime = private();
    let booted = boot(
        runtime.path(),
        runtime.path(),
        &rig.state_dir(),
        &LaunchFile::default(),
        &[],
        true,
        GateInputs {
            trust: rig.trust(),
            trust_domain: rig.trust_domain().into(),
            uid: rig.euid(),
            is_agent: false,
            agents: Ok(BTreeMap::new()),
            clock: rig.clock(),
        },
    )
    .unwrap();
    label(runtime.path());
    label(&rig.state_dir());
    let runtime_path = runtime.path().canonicalize().unwrap();
    let state = rig.state_dir();
    let places = match fresh_store {
        true => Places::open(
            &anchor(&runtime_path),
            &runtime_path,
            &anchor(&state),
            &state,
        )
        .unwrap(),
        false => Places {
            launches: Arc::new(private_dir(&anchor(&runtime_path), LAUNCHES).unwrap()),
            launches_path: runtime_path.join(LAUNCHES),
            image_store: shared.store.clone(),
            store_runroot: shared.store_runroot.clone(),
            store_tmp: shared.store_tmp.clone(),
            pull_tmp: {
                private_dir(&anchor(&state), PULL_TMP).unwrap();
                state.join(PULL_TMP)
            },
            volumes: private_dir(&anchor(&state), VOLUMES).unwrap(),
            volumes_path: state.join(VOLUMES),
        },
    };
    let workspace = private();
    let ws = workspace.path().canonicalize().unwrap().join("ws");
    fs::create_dir(&ws).unwrap();
    label(&ws);
    let gid = fs::metadata(&ws).unwrap().gid();
    let switches = Switches::default();
    switches.plain_http_registry(&stand_in().registry);
    let target = Arc::new(Podman {
        exec,
        proc: Arc::new(HostProc),
        cgroup: Arc::clone(&shared.cgroup) as Arc<dyn CgroupOps>,
        layout: RootlessLayout {
            places,
            baseline: Baseline::new(rig.euid(), gid),
        },
        site: Site::fixed(site),
        runtime: runtime_paths(),
        cosign: Default::default(),
        drop_ins: rig.state_dir().join("drop-ins"),
        root_owner: rig.euid(),
        keys_from: shared.keys.clone(),
        proxy_uid: maknae_io::effective_uid(),
        listener_owner: maknae_io::tcp_owner::listener_owner_uid,
        say: |line| eprintln!("{line}"),
        confine: shared.confine.clone(),
        landlock_abi: maknae_io::landlock_abi,
        switches: switches.clone(),
    });
    booted.listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(booted.listener).unwrap();
    let kernel = FakeKernel::nothing_stopped(booted.stops);
    let gate = Arc::clone(&booted.gate);
    let served = tokio::spawn(serve(
        listener,
        booted.gate,
        target,
        Arc::new(RamLocks::process().clone()),
        peer_uid(),
        Some(LONG),
    ));
    Live {
        socket: runtime.path().join(SOCKET),
        rig,
        gate,
        _kernel: kernel,
        switches,
        served,
        runtime,
        _workspace: workspace,
        ws,
    }
}

fn s(v: &str) -> WireAttr {
    WireAttr::Str(v.into())
}

fn l(v: &[&str]) -> WireAttr {
    WireAttr::List(v.iter().map(|t| (*t).to_string()).collect())
}

struct Launch {
    signed: WireObligation,
    credentials: LaunchCredentials,
}

impl Live {
    fn launch(&self, id: u8, script: &str, extra: &[(&str, WireAttr)]) -> Launch {
        let fd = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
        let at = maknae_io::directory_identity(fd.as_fd()).unwrap();
        let mut ob = self.rig.unsigned(id, None);
        let ws = self.ws.to_str().unwrap();
        for (k, v) in [
            ("image.ref", s(&shared().live)),
            ("isolation", s("container")),
            ("network.via", s("none")),
            ("network.sites", WireAttr::Set(Vec::new())),
            ("workspace.mode", s("rw")),
            ("workspace.root", s(ws)),
            ("workspace.mask", l(&[])),
            ("workspace.dev", WireAttr::Int(at.dev as i64)),
            ("workspace.ino", WireAttr::Int(at.ino as i64)),
            ("program", s("sh")),
            ("argv", l(&["-c", script])),
            ("volumes.name", l(&[])),
            ("volumes.access", l(&[])),
            ("volumes.scope", l(&[])),
            ("volumes.path", l(&[])),
            ("entry", s("sentinel-807-live")),
            ("mode", s("open")),
            (tool_launch::PROXY_ADDRESS, s(&stand_in().addr.to_string())),
        ] {
            ob.params.insert(k.into(), v);
        }
        for (k, v) in extra {
            ob.params.insert((*k).into(), v.clone());
        }
        Launch {
            signed: ob,
            credentials: maknae_launch_gate::suite::credentials([id; 16]),
        }
    }

    async fn run(&self, launch: Launch) -> LaunchExit {
        let (_l, launched) = self.started(launch).await;
        tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
            .await
            .unwrap()
            .unwrap()
    }

    async fn started(&self, launch: Launch) -> (HelperLauncher, Launched) {
        self.started_with(launch, LaunchInputs::default()).await
    }

    async fn started_with(
        &self,
        launch: Launch,
        inputs: LaunchInputs,
    ) -> (HelperLauncher, Launched) {
        let signed = self.rig.sign(launch.signed);
        let fd = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
        let mut l = HelperLauncher::connect(&self.socket).await.unwrap();
        let launched = l
            .launch(signed, launch.credentials, inputs, Some(fd))
            .await
            .unwrap();
        (l, launched)
    }

    fn out(&self, name: &str) -> String {
        fs::read_to_string(self.ws.join(name)).unwrap_or_default()
    }

    fn launches(&self) -> Vec<PathBuf> {
        fs::read_dir(self.runtime.path().join(LAUNCHES))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect()
    }

    fn hex(id: u8) -> String {
        InvocationId([id; 16]).to_hex()
    }

    fn cgroup_gone(&self, id: u8) -> bool {
        let unit =
            Path::new("/sys/fs/cgroup").join(shared().cgroup.relative().trim_start_matches('/'));
        !unit.join(format!("launch-{}", Self::hex(id))).exists()
    }

    async fn wait_for(&self, name: &str) {
        let until = Instant::now() + WAIT;
        while !self.ws.join(name).exists() {
            assert!(Instant::now() < until, "{name} never appeared");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn assert_clean(&self, id: u8) {
        assert!(self.launches().is_empty(), "{:?}", self.launches());
        assert!(self.cgroup_gone(id), "the launch cgroup is removed");
        stand_in().assert_every_request_logged_in();
    }
}

fn catatonits() -> usize {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "catatonit")
                && fs::metadata(e.path()).is_ok_and(|m| m.uid() == maknae_io::effective_uid())
        })
        .count()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_signed_obligation_runs_a_real_container() {
    let h = live();
    let pauses = catatonits();
    let exit = h
        .run(h.launch(1, "echo sentinel-807-ran > ran; pwd >> ran; exit 3", &[]))
        .await;
    assert_eq!(exit, LaunchExit::Code(3));
    assert_eq!(
        h.out("ran"),
        format!("sentinel-807-ran\n{}\n", h.ws.display())
    );
    h.assert_clean(1);
    assert_eq!(catatonits(), pauses, "the launch's pause process is ended");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_signed_stdin_reaches_the_tool() {
    let h = live();
    let mut body = b"sentinel-807-stdin\n\x00\xff".to_vec();
    body.extend((0..200_000u32).map(|i| (i % 251) as u8));
    let digest: String = maknae_crypto::sha256(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let launch = h.launch(61, "cat > got-stdin", &[("stdin.sha256", s(&digest))]);
    let inputs = LaunchInputs {
        stdin: Some(Zeroizing::new(body.clone())),
        files: Vec::new(),
    };
    let (_l, launched) = h.started_with(launch, inputs).await;
    let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit, LaunchExit::Code(0));
    assert_eq!(fs::read(h.ws.join("got-stdin")).unwrap(), body);
    h.assert_clean(61);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn the_tools_stdout_and_stderr_come_back_from_the_attach_pipes() {
    let h = live();
    let (_l, launched) = h
        .started(h.launch(
            76,
            "printf sentinel-767-out; printf sentinel-767-err >&2; exit 5",
            &[],
        ))
        .await;
    let end = tokio::time::timeout(WAIT, launched.end())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end.exit, LaunchExit::Code(5));
    assert_eq!(end.output.stdout.as_slice(), b"sentinel-767-out");
    assert_eq!(end.output.stderr.as_slice(), b"sentinel-767-err");
    assert!(!end.output.cut);
    h.assert_clean(76);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_tool_printing_past_a_mebibyte_is_cut_and_still_exits() {
    let h = live();
    let (_l, launched) = h
        .started(h.launch(
            77,
            "yes o | head -c 1100000; yes e | head -c 100000 >&2; exit 4",
            &[],
        ))
        .await;
    let end = tokio::time::timeout(WAIT, launched.end())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end.exit, LaunchExit::Code(4));
    let output = end.output;
    assert!(output.cut);
    assert_eq!(output.stdout.len() + output.stderr.len(), TOOL_OUTPUT_MAX);
    assert!(output.stdout.chunks(2).all(|c| c == b"o\n" || c == b"o"));
    assert!(output.stderr.chunks(2).all(|c| c == b"e\n" || c == b"e"));
    h.assert_clean(77);
}

/// In the host's mount namespace, since this unit's `/usr` is read-only. Not through
/// `systemd-run`: SELinux refuses this unit's bus connection.
fn as_root(args: &[&OsStr], stdin: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut child = std::process::Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/bin/nsenter", "-t", "1", "-m", "--"])
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{args:?}: {out:?}"))
    }
}

struct PlantedHook {
    file: PathBuf,
    made: Vec<PathBuf>,
}

impl PlantedHook {
    fn plant(json: &str) -> Self {
        let oci = Path::new("/usr/share/containers/oci");
        let dir = oci.join("hooks.d");
        let made = [oci, &dir]
            .into_iter()
            .filter(|d| !d.exists())
            .map(Path::to_path_buf)
            .collect();
        let file = dir.join(format!("sentinel-807-{}.json", std::process::id()));
        let hook = Self { file, made };
        as_root(
            &[
                OsStr::new("/usr/bin/install"),
                OsStr::new("-D"),
                OsStr::new("-m"),
                OsStr::new("0644"),
                OsStr::new("/dev/stdin"),
                hook.file.as_os_str(),
            ],
            json.as_bytes(),
        )
        .unwrap();
        hook
    }
}

impl Drop for PlantedHook {
    fn drop(&mut self) {
        let mut left = vec![as_root(
            &[
                OsStr::new("/usr/bin/rm"),
                OsStr::new("-f"),
                self.file.as_os_str(),
            ],
            b"",
        )];
        for dir in self.made.iter().rev() {
            left.push(as_root(
                &[OsStr::new("/usr/bin/rmdir"), dir.as_os_str()],
                b"",
            ));
        }
        let left: Vec<String> = left.into_iter().filter_map(Result::err).collect();
        if !left.is_empty() && !std::thread::panicking() {
            panic!("the planted hook was not removed: {left:?}");
        }
        for e in &left {
            eprintln!("the planted hook was not removed: {e}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman and sudo (.58)"]
async fn a_system_oci_hook_never_runs() {
    let h = live();
    let scratch = private();
    let marker = scratch.path().join("sentinel-807-hook-ran");
    let _hook = PlantedHook::plant(&format!(
        "{{\"version\":\"1.0.0\",\"hook\":{{\"path\":\"/usr/bin/touch\",\"args\":[\"touch\",\"{}\"]}},\"when\":{{\"always\":true}},\"stages\":[\"prestart\"]}}\n",
        marker.display()
    ));
    let exit = h.run(h.launch(63, "echo ran > ran", &[])).await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert_eq!(h.out("ran"), "ran\n");
    assert!(!marker.exists(), "a system OCI hook ran in the launch");
    h.assert_clean(63);
}

fn held_by_others(targets: &[PathBuf]) -> Vec<String> {
    let me = std::process::id().to_string();
    let mut held = Vec::new();
    for entry in fs::read_dir("/proc").unwrap().filter_map(Result::ok) {
        let pid = entry.file_name().to_string_lossy().into_owned();
        let owned = fs::metadata(entry.path()).is_ok_and(|m| m.uid() == maknae_io::effective_uid());
        if pid == me || !owned || !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.filter_map(Result::ok) {
            if let Ok(to) = fs::read_link(fd.path()) {
                if targets.contains(&to) {
                    let comm = fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
                    held.push(format!("{pid} {} -> {}", comm.trim(), to.display()));
                }
            }
        }
    }
    held
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn no_launch_process_inherits_the_helpers_directories() {
    let h = live();
    let mut holding = h.launch(
        64,
        "touch running-64; sleep 600",
        &[
            (
                "credential.delivery",
                WireAttr::Set(vec!["git-credential-file".into()]),
            ),
            ("credential.server", s("github.com")),
        ],
    );
    MaknaeSecretBytes::new(Zeroizing::new(TOKEN.to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_to(
            &mut holding.credentials,
            CredentialSlot::GitCredentialHelper,
        )
        .unwrap();
    let (mut first, held) = h.started(holding).await;
    h.wait_for("running-64").await;
    let (mut second, listed) = h
        .started(h.launch(
            65,
            "ls -1 /proc/self/fd > fds-65; touch running-65; sleep 600",
            &[],
        ))
        .await;
    h.wait_for("running-65").await;
    let tool: Vec<String> = h.out("fds-65").lines().map(str::to_owned).collect();
    let targets = [
        h.runtime.path().canonicalize().unwrap().join(LAUNCHES),
        Path::new("/sys/fs/cgroup").join(shared().cgroup.relative().trim_start_matches('/')),
    ];
    let others = held_by_others(&targets);
    first.stop_all().await;
    second.stop_all().await;
    assert_eq!(
        maknae_launch_gate::suite::exit_only(held, WAIT)
            .await
            .unwrap(),
        LaunchExit::Stopped
    );
    assert_eq!(
        maknae_launch_gate::suite::exit_only(listed, WAIT)
            .await
            .unwrap(),
        LaunchExit::Stopped
    );
    assert_eq!(tool, ["0", "1", "2", "3"], "the tool's descriptors");
    assert!(others.is_empty(), "{others:?}");
    h.assert_clean(64);
    h.assert_clean(65);
}

fn bytes_under(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => bytes_under(&e.path()),
            Ok(t) if t.is_file() => e.metadata().map(|m| m.len()).unwrap_or(0),
            _ => 0,
        })
        .sum()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_pull_stages_its_layers_off_the_runtime_tmpfs() {
    const BIG: &str = "localhost/sentinel-807-big:1";
    const LAYER: u64 = 64 << 20;
    let base = &shared().base;
    let ctx = base.join("big");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(
        ctx.join("Containerfile"),
        format!("FROM {BASE}\nRUN head -c {LAYER} /dev/urandom > /tmp/sentinel-807-big\n"),
    )
    .unwrap();
    let build = |args: &[&str]| {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        ok(podman_once("build", "brr", &args), &format!("{args:?}"))
    };
    build(&[
        "build",
        "--quiet",
        "--network=none",
        &format!("--tag={BIG}"),
        ctx.to_str().unwrap(),
    ]);
    let repo = format!("{}/sentinel-807/big", stand_in().registry);
    let digest = base.join("big.digest");
    build(&[
        "push",
        "--quiet",
        "--tls-verify=false",
        &format!("--digestfile={}", digest.display()),
        BIG,
        &format!("docker://{repo}:1"),
    ]);
    build(&["rmi", "--force", BIG]);
    let image = format!("{repo}@{}", fs::read_to_string(&digest).unwrap().trim());

    let h = live_on(Arc::new(HostExec), site(false, false, &[]), true);
    let launches = h.runtime.path().canonicalize().unwrap().join(LAUNCHES);
    let pull_tmp = h.rig.state_dir().join(PULL_TMP);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let done = Arc::clone(&done);
        let pull_tmp = pull_tmp.clone();
        std::thread::spawn(move || {
            let (mut on_tmpfs, mut staged) = (0, 0);
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let launch_tmp: u64 = fs::read_dir(&launches)
                    .map(|d| {
                        d.filter_map(Result::ok)
                            .map(|e| bytes_under(&e.path().join("tmp")))
                            .sum()
                    })
                    .unwrap_or(0);
                on_tmpfs = launch_tmp.max(on_tmpfs);
                staged = bytes_under(&pull_tmp).max(staged);
                std::thread::sleep(Duration::from_millis(5));
            }
            (on_tmpfs, staged)
        })
    };
    let exit = h
        .run(h.launch(62, "true", &[("image.ref", s(&image))]))
        .await;
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let (on_tmpfs, staged) = sampler.join().unwrap();
    assert_eq!(exit, LaunchExit::Code(0));
    h.assert_clean(62);
    assert!(
        on_tmpfs < 1 << 20,
        "{on_tmpfs} bytes staged in the launch's tmp/"
    );
    assert!(staged >= LAYER / 2, "the staging was seen: {staged} bytes");
    assert_eq!(fs::read_dir(&pull_tmp).unwrap().count(), 0);
    let store = h.rig.state_dir().join(STORAGE);
    let out = podman_once(
        "build",
        "brr",
        &[
            OsStr::new("unshare"),
            OsStr::new("rm"),
            OsStr::new("-rf"),
            store.as_os_str(),
        ],
    );
    assert!(out.status.success(), "{out:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn the_baseline_holds_in_the_running_container() {
    let h = live();
    let exec = h
        .run(h.launch(
            66,
            "cp /bin/busybox busybox && ./busybox true && echo yes > ws_exec",
            &[("executes_workspace", WireAttr::Bool(true))],
        ))
        .await;
    assert_eq!(exec, LaunchExit::Code(0));
    assert_eq!(
        h.out("ws_exec"),
        "yes\n",
        "the image's busybox runs from an exec workspace"
    );
    h.assert_clean(66);
    fs::remove_file(h.ws.join("ws_exec")).unwrap();
    let script = "grep -E '^(CapEff|NoNewPrivs|Seccomp):' /proc/self/status > status; \
        id -u > uid; \
        touch /rooted 2> root_err && echo yes > root_writable; \
        cp /bin/busybox /tmp/busybox && /tmp/busybox true 2> tmp_err && echo yes > tmp_exec; \
        ./busybox true 2> ws_err && echo yes > ws_exec; \
        touch \"$HOME/h\" && echo yes > home_writable; \
        cg=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup); \
        cat $cg/memory.max $cg/pids.max $cg/cpu.max > limits";
    let exit = h
        .run(h.launch(
            2,
            script,
            &[
                ("resources.cpus", s("1.5")),
                ("resources.memory", s("256Mi")),
            ],
        ))
        .await;
    assert_eq!(exit, LaunchExit::Code(0));
    let status = h.out("status");
    assert!(status.contains("CapEff:\t0000000000000000"), "{status}");
    assert!(status.contains("NoNewPrivs:\t1"), "{status}");
    assert!(status.contains("Seccomp:\t2"), "{status}");
    assert_eq!(h.out("uid").trim(), h.rig.euid().to_string());
    for (refused, err, why) in [
        ("root_writable", "root_err", "Read-only file system"),
        ("tmp_exec", "tmp_err", "Permission denied"),
        ("ws_exec", "ws_err", "Permission denied"),
    ] {
        assert_eq!(h.out(refused), "", "{refused}");
        assert!(h.out(err).contains(why), "{err}: {}", h.out(err));
    }
    assert_eq!(h.out("home_writable"), "yes\n");
    let limits: Vec<String> = h.out("limits").lines().map(str::to_owned).collect();
    assert_eq!(limits[0], (256 * 1024 * 1024).to_string());
    assert_eq!(limits[1], PIDS_LIMIT.to_string(), "{limits:?}");
    assert!(limits[2].starts_with("150000 100000"), "{limits:?}");
    h.assert_clean(2);
}

fn owned_processes(matching: impl Fn(&[u8]) -> bool) -> usize {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            fs::metadata(e.path()).is_ok_and(|m| m.uid() == maknae_io::effective_uid())
                && fs::read(e.path().join("cmdline")).is_ok_and(|c| matching(&c))
        })
        .count()
}

const TOOL_IDENTITY: &str = "7001abcd7001abcd7001abcd7001abcd7001abcd7001abcd7001abcd70010067";

fn relays() -> usize {
    owned_processes(|c| {
        let mut args = c.split(|b| *b == 0);
        args.next().is_some_and(|a| a.ends_with(b"maknae-launch")) && args.next() == Some(b"relay")
    })
}

fn is_pasta(cmdline: &[u8]) -> bool {
    cmdline.starts_with(b"/usr/bin/pasta") || cmdline.starts_with(b"pasta")
}

fn pastas() -> usize {
    owned_processes(is_pasta)
}

fn pasta_cgroups() -> Vec<String> {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            fs::metadata(e.path()).is_ok_and(|m| m.uid() == maknae_io::effective_uid())
                && fs::read(e.path().join("cmdline")).is_ok_and(|c| is_pasta(&c))
        })
        .filter_map(|e| fs::read_to_string(e.path().join("cgroup")).ok())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_proxied_launch_reaches_the_proxy_through_the_relay_as_the_subject() {
    let h = live_with(Arc::new(FromTree(Arc::new(HostExec))), checked());
    // pasta_t cannot search container_file_t, and from unconfined_service_t its rootless-netns
    // directory gets no ifconfig_var_run_t transition (#809).
    common::label_for_pasta(h.runtime.path());
    let (relays_before, pastas_before) = (relays(), pastas());
    let mut credentials = maknae_launch_gate::suite::credentials([67; 16]);
    MaknaeSecretBytes::new(Zeroizing::new(TOOL_IDENTITY.as_bytes().to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_as_proxy_identity(&mut credentials);
    let registry = &stand_in().registry;
    let port = stand_in().addr.port();
    let (_witness, witness) = common::host_witness();
    let script = format!(
        "{CONNECTS}env | grep -c -E '^(HTTPS_PROXY|https_proxy)=' > proxy_vars; \
        gw=${{HTTPS_PROXY##*@}}; echo \"$gw\" > relay_at; host=${{gw%:*}}; \
        curl -sS -i --max-time 20 --proxytunnel -x \"$HTTPS_PROXY\" http://{registry}/v2/ > through; \
        connects \"$gw\" || echo shut > relay_shut; \
        connects 169.254.1.3:{port} && echo open > loopback; \
        connects \"$host:3129\" && echo open > other_port; \
        connects {registry} && echo open > direct; \
        connects {witness} && echo open > witness; \
        touch probed; while [ ! -e go ]; do sleep 0.1; done; exit 0",
        CONNECTS = common::CONNECTS,
    );
    let mut launch = h.launch(67, &script, &[]);
    launch
        .signed
        .params
        .insert("network.via".into(), s(maknae_proto::launch::VIA_PROXY));
    launch.credentials = credentials;
    let seen_before = stand_in().seen().len();
    let (_l, launched) = h.started(launch).await;
    h.wait_for("probed").await;
    let leaf = format!("/{LAUNCH_CGROUP}{}/{PASTA_CGROUP}", Live::hex(67));
    let held: Vec<String> = pasta_cgroups();
    assert!(
        !held.is_empty() && held.iter().all(|c| c.trim_end().ends_with(&leaf)),
        "pasta is beneath the launch: {held:?}"
    );
    fs::write(h.ws.join("go"), b"").unwrap();
    let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
        .await
        .unwrap();
    assert_eq!(exit.unwrap(), LaunchExit::Code(0));
    assert_eq!(h.out("proxy_vars").trim(), "2");
    assert!(
        h.out("relay_at").trim().ends_with(":9798"),
        "{}",
        h.out("relay_at")
    );
    let through = h.out("through");
    assert!(
        through.starts_with("HTTP/1.1 200 Connection Established"),
        "{through}"
    );
    assert!(through.contains("HTTP/1.1 200 OK"), "{through}");
    let tool = Some((
        maknae_io::credential::PROXY_USER.to_owned(),
        TOOL_IDENTITY.to_owned(),
    ));
    let seen: Vec<Seen> = stand_in().seen()[seen_before..]
        .iter()
        .filter(|s| s.login == tool)
        .cloned()
        .collect();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(&seen[0].authority, registry);
    assert_eq!(
        seen[0].peer_uid,
        Some(h.rig.euid()),
        "the peer check reads the subject's uid through the relay"
    );
    assert_eq!(
        h.out("relay_shut"),
        "",
        "the relay did not accept a connection"
    );
    for refused in ["loopback", "other_port", "direct", "witness"] {
        assert_eq!(
            h.out(refused),
            "",
            "{refused} is reachable from the container"
        );
    }
    h.assert_clean(67);
    assert_eq!(relays(), relays_before, "the relay is gone");
    assert_eq!(pastas(), pastas_before, "pasta is gone");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_stop_terms_the_whole_subtree_then_kills_it() {
    let h = live();
    let script = "trap 'echo term > termed' TERM; \
        sh -c 'trap \"\" TERM; touch child; sleep 600' & \
        setsid sh -c 'trap \"\" TERM; touch grandchild; sleep 600' & \
        touch running; while :; do sleep 1; done";
    let (mut l, launched) = h.started(h.launch(3, script, &[])).await;
    h.wait_for("running").await;
    h.wait_for("child").await;
    h.wait_for("grandchild").await;
    let began = Instant::now();
    l.stop_all().await;
    assert_eq!(
        maknae_launch_gate::suite::exit_only(launched, WAIT)
            .await
            .unwrap(),
        LaunchExit::Stopped
    );
    assert_eq!(h.out("termed"), "term\n", "the shell had its TERM");
    assert!(
        began.elapsed() >= Duration::from_secs(9),
        "the TERM-ignoring child held the cgroup until the kill: {:?}",
        began.elapsed()
    );
    h.assert_clean(3);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_state_cut_kills_the_whole_subtree_at_once() {
    let h = live();
    let script = "trap 'echo term > termed' TERM; \
        sh -c 'trap \"\" TERM; touch child; sleep 600' & \
        touch running; while :; do sleep 1; done";
    let (_l, launched) = h.started(h.launch(13, script, &[])).await;
    h.wait_for("running").await;
    h.wait_for("child").await;
    let began = Instant::now();
    let euid = maknae_io::effective_uid();
    h.gate
        .replace_stops(vec![maknae_proto::desired::Resource::User(euid)]);
    assert_eq!(
        maknae_launch_gate::suite::exit_only(launched, WAIT)
            .await
            .unwrap(),
        LaunchExit::Stopped
    );
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "the cut waited out a grace: {:?}",
        began.elapsed()
    );
    assert_eq!(h.out("termed"), "", "a cut sends no TERM");
    h.assert_clean(13);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn the_deadline_kills_the_container() {
    let h = live();
    let (_l, launched) = h
        .started(h.launch(4, "touch running; sleep 600; touch finished", &[]))
        .await;
    h.wait_for("running").await;
    h.rig.advance(2 * MINUTE);
    let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
        .await
        .unwrap();
    assert_eq!(exit.unwrap(), LaunchExit::Stopped);
    assert_eq!(h.out("finished"), "");
    h.assert_clean(4);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_stop_during_the_pull_never_starts_the_tool() {
    let h = live();
    let pause = h.switches.pause_at(Step::Image);
    let (mut l, launched) = h.started(h.launch(5, "touch ran", &[])).await;
    let pause = tokio::task::spawn_blocking(move || {
        pause.reached.recv_timeout(WAIT).unwrap();
        pause
    })
    .await
    .unwrap();
    l.stop_all().await;
    pause.release.send(()).unwrap();
    assert_eq!(
        maknae_launch_gate::suite::exit_only(launched, WAIT)
            .await
            .unwrap(),
        LaunchExit::Stopped
    );
    assert_eq!(h.out("ran"), "");
    h.assert_clean(5);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_workspace_swapped_before_start_is_never_started() {
    let h = live();
    let pause = h.switches.pause_at(Step::Created);
    let (_l, launched) = h.started(h.launch(6, "touch ran", &[])).await;
    let pause = tokio::task::spawn_blocking(move || {
        pause.reached.recv_timeout(WAIT).unwrap();
        pause
    })
    .await
    .unwrap();
    let moved = h.rig.state_dir().join("ws.signed");
    h.rig.rename(&h.ws, &moved);
    fs::create_dir(&h.ws).unwrap();
    label(&h.ws);
    pause.release.send(()).unwrap();
    assert_eq!(
        maknae_launch_gate::suite::exit_only(launched, WAIT)
            .await
            .unwrap(),
        LaunchExit::NotStarted(LaunchRefusalCode::Mount)
    );
    assert!(!h.ws.join("ran").exists());
    assert!(!moved.join("ran").exists());
    h.assert_clean(6);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_mask_ancestor_swapped_before_start_is_never_started() {
    let h = live();
    fs::create_dir_all(h.ws.join("a/b")).unwrap();
    fs::write(h.ws.join("a/b/secret"), b"sentinel-807-secret").unwrap();
    label(&h.ws);
    let mask = format!("{}/a/b/secret", h.ws.display());
    let pause = h.switches.pause_at(Step::Created);
    let (_l, launched) = h
        .started(h.launch(
            13,
            "cat a/b/secret moved/b/secret > seen; touch ran",
            &[("workspace.mask", l(&[&mask]))],
        ))
        .await;
    let pause = tokio::task::spawn_blocking(move || {
        pause.reached.recv_timeout(WAIT).unwrap();
        pause
    })
    .await
    .unwrap();
    h.rig.rename(&h.ws.join("a"), &h.ws.join("moved"));
    fs::create_dir_all(h.ws.join("a/b")).unwrap();
    label(&h.ws);
    pause.release.send(()).unwrap();
    assert_eq!(
        maknae_launch_gate::suite::exit_only(launched, WAIT)
            .await
            .unwrap(),
        LaunchExit::NotStarted(LaunchRefusalCode::Mount)
    );
    assert!(!h.ws.join("ran").exists());
    assert_eq!(h.out("seen"), "");
    h.assert_clean(13);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn credentials_are_placed_where_the_delivery_says() {
    let h = live();
    let script = "printf %s \"$GH_TOKEN\" > env_token; \
        cat /run/maknae/credentials/git-credentials > git_file; \
        printf %s \"$GIT_CONFIG_VALUE_0\" > git_helper; \
        ls -A /run/maknae/credentials > listed";
    let mut launch = h.launch(
        7,
        script,
        &[
            (
                "credential.delivery",
                WireAttr::Set(vec!["env:GH_TOKEN".into(), "git-credential-file".into()]),
            ),
            ("credential.server", s("github.com")),
        ],
    );
    for slot in [
        CredentialSlot::env_var("GH_TOKEN").unwrap(),
        CredentialSlot::GitCredentialHelper,
    ] {
        MaknaeSecretBytes::new(Zeroizing::new(TOKEN.to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut launch.credentials, slot)
            .unwrap();
    }
    assert_eq!(h.run(launch).await, LaunchExit::Code(0));
    assert_eq!(h.out("env_token").as_bytes(), TOKEN);
    let git = h.out("git_file");
    assert!(git.contains("sentinel-807-token@github.com"), "{git}");
    assert_eq!(
        h.out("git_helper"),
        "store --file=/run/maknae/credentials/git-credentials"
    );
    assert_eq!(h.out("listed"), "git-credentials\n");
    h.assert_clean(7);

    let mut launch = h.launch(
        14,
        "printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill > filled",
        &[
            ("image.ref", s(&shared().git)),
            (
                "credential.delivery",
                WireAttr::Set(vec!["git-credential-file".into()]),
            ),
            ("credential.server", s("github.com")),
        ],
    );
    MaknaeSecretBytes::new(Zeroizing::new(TOKEN.to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_to(&mut launch.credentials, CredentialSlot::GitCredentialHelper)
        .unwrap();
    assert_eq!(h.run(launch).await, LaunchExit::Code(0));
    let filled = h.out("filled");
    assert!(
        filled.contains("password=sentinel-807-token\n"),
        "git reads the placed credential: {filled}"
    );
    assert!(filled.contains("username=x-access-token\n"), "{filled}");
    h.assert_clean(14);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn masked_paths_are_empty_in_the_container() {
    let h = live();
    fs::write(h.ws.join(".env"), b"SECRET=sentinel-807-masked").unwrap();
    fs::create_dir(h.ws.join("secrets")).unwrap();
    fs::write(h.ws.join("secrets/key"), b"sentinel-807-masked").unwrap();
    fs::write(h.ws.join("kept"), b"sentinel-807-kept").unwrap();
    let ws = h.ws.display().to_string();
    let script =
        "wc -c < .env > env_bytes; ls -A secrets | wc -l > secrets_listed; cat kept > seen";
    let exit = h
        .run(h.launch(
            8,
            script,
            &[(
                "workspace.mask",
                l(&[&format!("{ws}/.env"), &format!("{ws}/secrets")]),
            )],
        ))
        .await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert_eq!(h.out("env_bytes").trim(), "0");
    assert_eq!(h.out("secrets_listed").trim(), "0");
    assert_eq!(h.out("seen"), "sentinel-807-kept");
    assert_eq!(
        fs::read(h.ws.join(".env")).unwrap(),
        b"SECRET=sentinel-807-masked"
    );
    h.assert_clean(8);
}

fn plant_containers_conf(config: &Path, planted: &Path) {
    let dir = config.join("containers");
    fs::create_dir_all(dir.join("registries.conf.d")).unwrap();
    fs::write(
        dir.join("containers.conf"),
        format!(
            "[containers]\nvolumes = [\"{}:/planted:ro\"]\ndefault_capabilities = [\"SYS_ADMIN\"]\n",
            planted.display()
        ),
    )
    .unwrap();
    fs::write(
        dir.join("registries.conf.d/50-sentinel-807.conf"),
        "unqualified-search-registries = [\"docker.io\"]\n[aliases]\n\"sentinel-807\" = \"docker.io/library/alpine\"\n",
    )
    .unwrap();
}

fn without(spec: &ExecSpec, hex: &str) -> (Vec<String>, Vec<(String, String)>) {
    let clean = |s: &OsStr| s.to_string_lossy().replace(hex, "HEX");
    (
        spec.args.iter().map(|a| clean(a.as_os_str())).collect(),
        spec.env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), clean(v.as_os_str())))
            .collect(),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_file_name_that_is_not_utf8_under_a_mask_is_never_started() {
    use std::os::unix::ffi::OsStrExt;
    let h = live();
    let key = h.ws.join(OsStr::from_bytes(b"key\xff.pem"));
    fs::write(&key, b"sentinel-807-masked").unwrap();
    label(&h.ws);
    let ws = h.ws.display().to_string();
    let exit = h
        .run(h.launch(
            60,
            "cat key* > seen",
            &[("workspace.mask", l(&[&format!("{ws}/**/*.pem")]))],
        ))
        .await;
    assert_eq!(
        exit,
        LaunchExit::NotStarted(LaunchRefusalCode::Mask),
        "seen: {:?}",
        h.out("seen")
    );
    let names: Vec<_> = fs::read_dir(&h.ws)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        [key.file_name().unwrap()],
        "nothing is added to the workspace"
    );
    assert_eq!(fs::read(&key).unwrap(), b"sentinel-807-masked");
    h.assert_clean(60);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn the_subjects_container_config_changes_nothing() {
    let hostile = |var: &str| {
        let at = PathBuf::from(std::env::var_os(var).unwrap_or_else(|| {
            panic!("run with HOME, XDG_CONFIG_HOME, DOCKER_CONFIG and CONTAINER_HOST set")
        }));
        assert!(
            at.starts_with(scratch()),
            "{var} must be under {}: {at:?}",
            scratch().display()
        );
        at
    };
    let home = hostile("HOME");
    let config = hostile("XDG_CONFIG_HOME");
    let docker = hostile("DOCKER_CONFIG");
    assert!(std::env::var_os("CONTAINER_HOST").is_some());
    for at in [
        &config,
        &docker,
        &home.join(".config"),
        &home.join(".docker"),
    ] {
        assert!(
            !at.exists(),
            "{at:?} is planted by this test, so it starts absent"
        );
    }
    let _planted = RemovedAtEnd(match home.exists() {
        true => vec![
            config.clone(),
            docker.clone(),
            home.join(".config"),
            home.join(".docker"),
        ],
        false => vec![config.clone(), docker.clone(), home.clone()],
    });
    let recorder = Arc::new(Recorder::default());
    let h = live_with(Arc::clone(&recorder) as Arc<dyn Exec>, checked());
    let script = "ls -A / > root_listed; grep CapEff /proc/self/status > caps";
    let run = |id: u8| {
        let h = &h;
        async move {
            assert_eq!(h.run(h.launch(id, script, &[])).await, LaunchExit::Code(0));
            assert!(!h.out("root_listed").lines().any(|l| l == "planted"));
            assert_eq!(h.out("caps"), "CapEff:\t0000000000000000\n");
            h.assert_clean(id);
        }
    };
    run(9).await;
    let planted = h.rig.work_dir("planted");
    fs::write(planted.join("sentinel"), b"sentinel-807-planted").unwrap();
    label(&planted);
    for at in [config.clone(), home.join(".config")] {
        plant_containers_conf(&at, &planted);
    }
    fs::create_dir_all(&docker).unwrap();
    fs::write(
        docker.join("config.json"),
        format!(
            "{{\"credHelpers\":{{\"{}\":\"sentinel-807\"}}}}\n",
            stand_in().registry
        ),
    )
    .unwrap();
    fs::create_dir_all(home.join(".docker")).unwrap();
    fs::copy(docker.join("config.json"), home.join(".docker/config.json")).unwrap();
    run(12).await;
    for call in recorder.calls() {
        let named = call.env.iter().map(|(_, v)| v).chain(&call.args);
        for value in named {
            for at in [&home, &config, &docker] {
                assert!(
                    !Path::new(value).starts_with(at),
                    "{:?} reaches the subject's {at:?}: {value:?}",
                    call.program
                );
            }
        }
    }
    for (what, calls) in [
        ("create", recorder.creates()),
        ("pull", recorder.pulls()),
        ("cosign", recorder.cosigns()),
    ] {
        assert_eq!(calls.len(), 2, "{what}");
        assert_eq!(
            without(&calls[0], &Live::hex(9)),
            without(&calls[1], &Live::hex(12)),
            "the {what} argv and environment are the same with the subject's config planted"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn the_workspace_is_kept_after_a_stop() {
    let h = live();
    fs::write(h.ws.join("before"), b"sentinel-807-before").unwrap();
    let (mut l, launched) = h
        .started(h.launch(10, "echo during > during; touch running; sleep 600", &[]))
        .await;
    h.wait_for("running").await;
    l.stop_all().await;
    assert_eq!(
        maknae_launch_gate::suite::exit_only(launched, WAIT)
            .await
            .unwrap(),
        LaunchExit::Stopped
    );
    assert_eq!(h.out("before"), "sentinel-807-before");
    assert_eq!(h.out("during"), "during\n");
    h.assert_clean(10);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn an_image_aliasing_a_mount_destination_is_refused() {
    let h = live();
    let mut launch = h.launch(
        11,
        "touch ran",
        &[
            ("image.ref", s(&shared().alias)),
            (
                "credential.delivery",
                WireAttr::Set(vec!["git-credential-file".into()]),
            ),
            ("credential.server", s("github.com")),
        ],
    );
    MaknaeSecretBytes::new(Zeroizing::new(TOKEN.to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_to(&mut launch.credentials, CredentialSlot::GitCredentialHelper)
        .unwrap();
    assert_eq!(
        h.run(launch).await,
        LaunchExit::NotStarted(LaunchRefusalCode::Mount)
    );
    assert!(!h.ws.join("ran").exists());
    h.assert_clean(11);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_dead_helpers_launch_is_swept_at_boot() {
    let shared = shared();
    let h = live();
    let dir = h.runtime.path().canonicalize().unwrap();
    let launch = dir.join(LAUNCHES).join("0a1b");
    for d in ["xdg", "config", "tmp"] {
        fs::create_dir_all(launch.join(d)).unwrap();
    }
    fs::set_permissions(&launch, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(launch.join("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(launch.join("env"), b"GH_TOKEN=sentinel-807").unwrap();
    let theirs = SpawnDirs::within(&launch);
    for entry in config_tree(
        &runtime_paths(),
        &Roots::within(&launch),
        &BTreeMap::new(),
        None,
        &[],
    ) {
        match entry {
            ConfigEntry::Dir(rel) => fs::create_dir_all(theirs.config.join(rel)).unwrap(),
            ConfigEntry::File(rel, body) => fs::write(theirs.config.join(rel), body).unwrap(),
        }
    }
    let env = spawn_env(&theirs);
    let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let pauses = catatonits();
    ok(
        command_clean(Program::Podman, &env)
            .args(Roots::within(&launch).args())
            .arg(format!(
                "--storage-opt=additionalimagestore={}",
                shared.store.display()
            ))
            .args([
                "create",
                "--name=maknae-sweep-807",
                "--network=none",
                &shared.live,
                "true",
            ])
            .output()
            .unwrap(),
        "create from the store",
    );
    assert!(launch.join("xdg/libpod/tmp/pause.pid").exists());
    let probe = private();
    let made = maknae_launch::boot::probe_dir(&anchor(probe.path()), &runtime_paths()).unwrap();
    let probe_pause = EndsPause(made.dirs.runtime.join(common::PAUSE));
    let host = Host {
        exec: &HostExec,
        proc: &HostProc,
        own: &*shared.cgroup,
        root_owner: 0,
        keys_from: Path::new("/"),
        drop_ins: Path::new(REGISTRY_DROP_INS),
        image_store: &shared.store,
        pause: &maknae_launch::podman::runtime::CATATONIT.map(PathBuf::from),
        euid: maknae_io::effective_uid(),
        user_namespaces: Path::new(maknae_launch::podman::runtime::USER_NAMESPACES),
    };
    let warnings = sweep(&host, &dir, &made.dirs).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(!launch.exists());
    drop(probe_pause);
    assert_eq!(
        catatonits(),
        pauses,
        "the dead launch's pause process is ended"
    );
    made.held.wipe();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_dead_helpers_running_container_and_its_conmon_are_swept_at_boot() {
    let shared = shared();
    let h = live();
    let dir = h.runtime.path().canonicalize().unwrap();
    let hex = "0c0d";
    let launch = dir.join(LAUNCHES).join(hex);
    for d in ["xdg", "config", "tmp"] {
        fs::create_dir_all(launch.join(d)).unwrap();
    }
    fs::set_permissions(&launch, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(launch.join("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
    let theirs = SpawnDirs::within(&launch);
    for entry in config_tree(
        &runtime_paths(),
        &Roots::within(&launch),
        &BTreeMap::new(),
        None,
        &[],
    ) {
        match entry {
            ConfigEntry::Dir(rel) => fs::create_dir_all(theirs.config.join(rel)).unwrap(),
            ConfigEntry::File(rel, body) => fs::write(theirs.config.join(rel), body).unwrap(),
        }
    }
    let stray = shared
        .cgroup
        .child(&format!("{LAUNCH_CGROUP}{hex}"))
        .unwrap();
    stray.enable_controllers(&CONTROLLERS).unwrap();
    let env = spawn_env(&theirs);
    let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let pauses = catatonits();
    let podman = |args: &[&str], what: &str| {
        ok(
            command_clean(Program::Podman, &env)
                .args(Roots::within(&launch).args())
                .arg(format!(
                    "--storage-opt=additionalimagestore={}",
                    shared.store.display()
                ))
                .args(args)
                .output()
                .unwrap(),
            what,
        )
    };
    let pid_file = launch.join("conmon.pid");
    podman(
        &[
            "create",
            "--name=maknae-sweep-conmon-807",
            "--network=none",
            &format!("--cgroup-parent={}", stray.relative()),
            &format!("--conmon-pidfile={}", pid_file.display()),
            &shared.live,
            "sleep",
            "300",
        ],
        "create from the store",
    );
    podman(&["start", "maknae-sweep-conmon-807"], "start");
    let conmon: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    stray.child("conmon").unwrap().adopt(conmon).unwrap();
    assert!(stray.populated().unwrap());
    assert!(
        !StateAfterRm::left(&launch.join("xdg")).is_empty(),
        "the runtime keeps the running container's state under the launch"
    );
    let launch_pause = launch.join("xdg/libpod/tmp/pause.pid");
    assert!(maknae_io::container::end_named(&launch_pause, "catatonit").unwrap());
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while maknae_io::container::names_live(&launch_pause, &["catatonit"]).unwrap() {
        assert!(
            std::time::Instant::now() < until,
            "the dead helper's pause never ended"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let probe = private();
    let made = maknae_launch::boot::probe_dir(&anchor(probe.path()), &runtime_paths()).unwrap();
    let probe_pause = EndsPause(made.dirs.runtime.join(common::PAUSE));
    let probe_env = spawn_env(&made.dirs);
    let probe_env: Vec<(&str, &OsStr)> =
        probe_env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    ok(
        command_clean(Program::Podman, &probe_env)
            .args(made.roots.args())
            .args(["info", "--format", "json"])
            .output()
            .unwrap(),
        "the start-up probe's podman info",
    );
    let watched = StateAfterRm(launch.clone(), Mutex::default());
    let host = Host {
        exec: &watched,
        proc: &HostProc,
        own: &*shared.cgroup,
        root_owner: 0,
        keys_from: Path::new("/"),
        drop_ins: Path::new(REGISTRY_DROP_INS),
        image_store: &shared.store,
        pause: &maknae_launch::podman::runtime::CATATONIT.map(PathBuf::from),
        euid: maknae_io::effective_uid(),
        user_namespaces: Path::new(maknae_launch::podman::runtime::USER_NAMESPACES),
    };
    let warnings = sweep(&host, &dir, &made.dirs).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(
        watched.1.lock().unwrap().is_empty(),
        "the sweep's rm removes the runtime's state: {:?}",
        watched.1.lock().unwrap()
    );
    assert!(
        !launch.exists(),
        "{:?}",
        fs::read_dir(&launch).map(|d| d.count())
    );
    assert!(!Path::new("/proc").join(conmon.to_string()).exists());
    let unit = Path::new("/sys/fs/cgroup").join(shared.cgroup.relative().trim_start_matches('/'));
    assert!(!unit.join(format!("{LAUNCH_CGROUP}{hex}")).exists());
    drop(probe_pause);
    assert_eq!(
        catatonits(),
        pauses,
        "the dead launch's pause process is ended"
    );
    made.held.wipe();
}

fn policy_of(spec: &ExecSpec) -> String {
    spec.args
        .iter()
        .find_map(|a| a.to_str()?.strip_prefix("--signature-policy="))
        .map(|p| p.rsplit('/').next().unwrap().to_owned())
        .unwrap_or_default()
}

fn recorded(site: LaunchFile) -> (Arc<Recorder>, Live) {
    let recorder = Arc::new(Recorder::default());
    let h = live_with(Arc::clone(&recorder) as Arc<dyn Exec>, site);
    (recorder, h)
}

fn not_started_image() -> LaunchExit {
    LaunchExit::NotStarted(LaunchRefusalCode::Image)
}

const UBI_EXIT: LaunchExit = LaunchExit::Code(0);

fn policies_tried(recorder: &Recorder) -> Vec<String> {
    recorder.pulls().iter().map(policy_of).collect()
}

fn refused_by(recorder: &Recorder, policies: &[&str]) {
    assert_eq!(policies_tried(recorder), policies);
    assert!(recorder.cosigns().is_empty());
    assert!(recorder.creates().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_signed_image_passes_the_signature_check() {
    let (recorder, h) = recorded(site(true, false, &["site.pub"]));
    let exit = h.run(h.launch(20, "touch ran", &[])).await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert_eq!(
        recorder.cosign_probes(),
        1,
        "a cosign key runs the version gate"
    );
    assert!(h.ws.join("ran").exists());
    let pulls = recorder.pulls();
    assert_eq!(pulls.len(), 1);
    assert_eq!(policy_of(&pulls[0]), POLICY_COSIGN);
    assert!(recorder.cosigns().is_empty());
    h.assert_clean(20);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn red_hat_ubi_passes_with_the_red_hat_gpg_key() {
    let (recorder, h) = recorded(site(true, false, &["red-hat.gpg"]));
    let exit = h.run(h.launch(21, "true", &[("image.ref", s(UBI))])).await;
    assert_eq!(exit, UBI_EXIT);
    assert_eq!(policies_tried(&recorder), [POLICY_GPG]);
    assert_eq!(recorder.creates().len(), 1);
    h.assert_clean(21);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_gpg_signed_image_fails_against_another_gpg_key() {
    let (recorder, h) = recorded(site(true, false, &["other.gpg"]));
    let exit = h
        .run(h.launch(22, "touch ran", &[("image.ref", s(UBI))]))
        .await;
    assert_eq!(exit, not_started_image());
    refused_by(&recorder, &[POLICY_GPG]);
    assert!(!h.ws.join("ran").exists());
    h.assert_clean(22);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_site_with_both_key_formats_accepts_either() {
    let (recorder, h) = recorded(site(true, false, &["site.pub", "red-hat.gpg"]));
    let exit = h.run(h.launch(23, "touch ran", &[])).await;
    assert_eq!(exit, LaunchExit::Code(0));
    let exit = h.run(h.launch(24, "true", &[("image.ref", s(UBI))])).await;
    assert_eq!(exit, UBI_EXIT);
    assert_eq!(
        policies_tried(&recorder),
        [POLICY_COSIGN, POLICY_COSIGN, POLICY_GPG]
    );
    assert_eq!(recorder.creates().len(), 2);
    let exit = h
        .run(h.launch(
            25,
            "touch unsigned",
            &[("image.ref", s(&shared().unsigned))],
        ))
        .await;
    assert_eq!(exit, not_started_image());
    assert!(!h.ws.join("unsigned").exists());
    assert_eq!(
        policies_tried(&recorder),
        [
            POLICY_COSIGN,
            POLICY_COSIGN,
            POLICY_GPG,
            POLICY_COSIGN,
            POLICY_GPG
        ]
    );
    assert_eq!(recorder.creates().len(), 2);
    h.assert_clean(25);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn an_unsigned_image_is_refused_with_the_check_on() {
    let (recorder, h) = recorded(site(true, false, &["site.pub"]));
    let exit = h
        .run(h.launch(26, "touch ran", &[("image.ref", s(&shared().unsigned))]))
        .await;
    assert_eq!(exit, not_started_image());
    refused_by(&recorder, &[POLICY_COSIGN]);
    assert!(!h.ws.join("ran").exists());
    h.assert_clean(26);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn an_unsigned_image_already_in_the_store_is_refused_once_checks_are_on() {
    let unsigned = &shared().unsigned;
    let off = live_with(Arc::new(HostExec), site(false, false, &[]));
    let exit = off
        .run(off.launch(27, "touch ran", &[("image.ref", s(unsigned))]))
        .await;
    assert_eq!(exit, LaunchExit::Code(0), "the unchecked launch pulls it");
    off.assert_clean(27);
    let (recorder, on) = recorded(site(true, false, &["site.pub"]));
    let exit = on
        .run(on.launch(28, "touch ran", &[("image.ref", s(unsigned))]))
        .await;
    assert_eq!(exit, not_started_image());
    refused_by(&recorder, &[POLICY_COSIGN]);
    assert!(!on.ws.join("ran").exists());
    on.assert_clean(28);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_signed_sbom_passes_the_sbom_check() {
    let (recorder, h) = recorded(checked());
    let exit = h.run(h.launch(29, "touch ran", &[])).await;
    assert_eq!(exit, LaunchExit::Code(0));
    let cosigns = recorder.cosigns();
    assert_eq!(cosigns.len(), 1, "the SPDX attestation verifies first");
    assert!(cosigns[0].args.contains(&"spdxjson".into()));
    h.assert_clean(29);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_missing_sbom_is_refused() {
    let (recorder, h) = recorded(checked());
    let exit = h
        .run(h.launch(30, "touch ran", &[("image.ref", s(&shared().nosbom))]))
        .await;
    assert_eq!(exit, not_started_image());
    assert!(!h.ws.join("ran").exists());
    assert_eq!(recorder.pulls().len(), 1, "its signature passed");
    assert_eq!(recorder.cosigns().len(), 2, "SPDX, then CycloneDX");
    h.assert_clean(30);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn checks_turned_off_by_the_site_skip_verification() {
    let (recorder, h) = recorded(site(false, false, &[]));
    let exit = h
        .run(h.launch(31, "curl --version > version", &[("image.ref", s(CURL))]))
        .await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert!(
        h.out("version").starts_with("curl 8.24.0 "),
        "{}",
        h.out("version")
    );
    let pulls = recorder.pulls();
    assert_eq!(pulls.len(), 1);
    assert_eq!(policy_of(&pulls[0]), POLICY);
    assert!(recorder.cosigns().is_empty());
    h.assert_clean(31);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn mixed_requirements_on_one_repository_do_not_race() {
    let h = live_with(Arc::new(HostExec), site(false, false, &["site.pub"]));
    let unsigned = s(&shared().unsigned);
    for round in 0..20u8 {
        let (a, b) = (100 + round, 140 + round);
        let required = h.launch(
            a,
            &format!("touch required-{round}"),
            &[
                ("image.ref", unsigned.clone()),
                ("image.verify.signature", s("required")),
            ],
        );
        let open = h.launch(
            b,
            &format!("touch open-{round}"),
            &[("image.ref", unsigned.clone())],
        );
        let (required, open) = tokio::join!(h.run(required), h.run(open));
        assert_eq!(required, not_started_image(), "round {round}");
        assert_eq!(open, LaunchExit::Code(0), "round {round}");
        assert!(
            !h.ws.join(format!("required-{round}")).exists(),
            "round {round}"
        );
        h.assert_clean(a);
        h.assert_clean(b);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn pulls_in_sequence_and_concurrently_share_the_store() {
    let (recorder, h) = recorded(checked());
    let git = s(&shared().git);
    let launch = |id: u8| {
        h.launch(
            id,
            &format!("touch ran-{id}"),
            &[("image.ref", git.clone())],
        )
    };
    for id in [32, 33] {
        assert_eq!(h.run(launch(id)).await, LaunchExit::Code(0), "{id}");
    }
    let (a, b) = tokio::join!(h.run(launch(34)), h.run(launch(35)));
    assert_eq!((a, b), (LaunchExit::Code(0), LaunchExit::Code(0)));
    for id in 32..=35 {
        assert!(h.ws.join(format!("ran-{id}")).exists(), "{id}");
        h.assert_clean(id);
    }
    let store = format!("--root={}", shared().store.display());
    let runroot = format!("--runroot={}", shared().store_runroot.display());
    let tmpdir = format!("--tmpdir={}", shared().store_tmp.display());
    for pull in recorder.pulls() {
        assert!(pull.args.contains(&store.clone().into()));
        assert!(pull.args.contains(&runroot.clone().into()));
        assert!(pull.args.contains(&tmpdir.clone().into()));
    }
    let listed = ok(
        podman_once(
            "store",
            "rr",
            &[
                OsStr::new("images"),
                OsStr::new("--digests"),
                OsStr::new("--format={{.Repository}}@{{.Digest}}"),
            ],
        ),
        "images",
    );
    let (repo, digest) = shared().git.split_once('@').unwrap();
    let held = listed
        .lines()
        .filter(|l| *l == format!("{repo}@{digest}"))
        .count();
    assert_eq!(held, 1, "{listed}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_store_first_written_by_a_launch_leaves_no_launch_behind() {
    let recorder = Arc::new(Recorder::default());
    let h = live_on(Arc::clone(&recorder) as Arc<dyn Exec>, checked(), true);
    let store = h.rig.state_dir().join(STORAGE);
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
    for id in [36, 37] {
        let exit = h.run(h.launch(id, &format!("touch ran-{id}"), &[])).await;
        assert_eq!(exit, LaunchExit::Code(0), "{id}");
        h.assert_clean(id);
    }
    let (a, b) = tokio::join!(
        h.run(h.launch(38, "touch ran-38", &[])),
        h.run(h.launch(39, "touch ran-39", &[]))
    );
    assert_eq!((a, b), (LaunchExit::Code(0), LaunchExit::Code(0)));
    h.assert_clean(39);
    let tmp = h.runtime.path().canonicalize().unwrap().join(STORE_TMP);
    let tmpdir = format!("--tmpdir={}", tmp.display());
    let pulls = recorder.pulls();
    assert_eq!(pulls.len(), 4);
    for pull in pulls {
        assert!(
            pull.args.contains(&tmpdir.clone().into()),
            "{:?}",
            pull.args
        );
    }
    assert!(tmp.join("alive.lck").exists());
    let proxy = stand_in();
    proxy.assert_every_request_logged_in();
    let launched = proxy
        .seen()
        .into_iter()
        .filter(|s| s.authority == proxy.registry)
        .filter(|s| s.login.as_ref().is_some_and(|(_, p)| p != SETUP))
        .count();
    assert!(
        launched > 0,
        "no launch's pull reached the registry through the proxy"
    );
    let out = podman_once(
        "build",
        "brr",
        &[
            OsStr::new("unshare"),
            OsStr::new("rm"),
            OsStr::new("-rf"),
            store.as_os_str(),
        ],
    );
    assert!(out.status.success(), "{out:?}");
}

const END_SENTINEL: &[u8] = b"sentinel-807-endpaths-5d1c";
const LOG_CONTROL: &str = "sentinel-807-log-control";

/// Read as root of the user namespace, so files Podman's subuids own are searched too.
fn found(paths: &[PathBuf]) -> Vec<String> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "unshare".into(),
        "/usr/bin/grep".into(),
        "-r".into(),
        "-l".into(),
        "-a".into(),
        "-s".into(),
        "-F".into(),
        "-e".into(),
        OsStr::from_bytes(END_SENTINEL).to_os_string(),
        "--".into(),
    ];
    args.extend(
        paths
            .iter()
            .filter(|p| p.exists())
            .map(|p| p.clone().into_os_string()),
    );
    let refs: Vec<&OsStr> = args.iter().map(|a| a.as_os_str()).collect();
    let out = podman_once("build", "brr", &refs);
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

/// Until drop, the helper's log (this process's standard error) goes to a file.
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
#[ignore = "needs rootless podman (.58)"]
async fn a_sentinel_credential_survives_no_end_path_live() {
    let h = live();
    let log = h.rig.work_dir("log").join("stderr");
    let captured = Captured::start(&log);
    tokio::spawn(async { eprintln!("{LOG_CONTROL}") })
        .await
        .unwrap();
    let persistent = vec![
        h.rig.state_dir(),
        shared().store.clone(),
        h.rig.state_dir().join(VOLUMES),
    ];
    let launches = h.runtime.path().canonicalize().unwrap().join(LAUNCHES);
    let runtime = vec![
        h.runtime.path().canonicalize().unwrap(),
        shared().store_runroot.clone(),
        shared().store_tmp.clone(),
    ];
    let mut everywhere = persistent.clone();
    everywhere.extend(runtime.iter().cloned());
    let with_sentinel = |id: u8, script: &str, extra: &[(&str, WireAttr)]| {
        let mut launch = h.launch(
            id,
            script,
            &[
                &[
                    (
                        "credential.delivery",
                        WireAttr::Set(vec!["env:GH_TOKEN".into(), "git-credential-file".into()]),
                    ),
                    ("credential.server", s("github.com")),
                ][..],
                extra,
            ]
            .concat(),
        );
        for slot in [
            CredentialSlot::env_var("GH_TOKEN").unwrap(),
            CredentialSlot::GitCredentialHelper,
        ] {
            MaknaeSecretBytes::new(Zeroizing::new(END_SENTINEL.to_vec()))
                .unwrap()
                .into_delivered()
                .deliver_to(&mut launch.credentials, slot)
                .unwrap();
        }
        launch
    };
    let while_running = |id: u8| {
        assert!(
            found(&persistent).is_empty(),
            "{id}: {:?}",
            found(&persistent)
        );
        let own = launches.join(Live::hex(id));
        let hits = found(&runtime);
        assert!(
            !hits.is_empty(),
            "{id}: the placed credential is in the launch's tmpfs"
        );
        for hit in &hits {
            assert!(Path::new(hit).starts_with(&own), "{id}: {hit}");
        }
    };
    let after = |id: u8| {
        assert!(
            found(&everywhere).is_empty(),
            "{id}: {:?}",
            found(&everywhere)
        );
        h.assert_clean(id);
    };

    let held_at = |step: Step, id: u8, launch: Launch| {
        let h = &h;
        let pause = h.switches.pause_at(step);
        let while_running = &while_running;
        async move {
            let (l, launched) = h.started(launch).await;
            let pause = tokio::task::spawn_blocking(move || {
                pause.reached.recv_timeout(WAIT).unwrap();
                pause
            })
            .await
            .unwrap();
            while_running(id);
            pause.release.send(()).unwrap();
            let exit =
                tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
                    .await
                    .unwrap();
            drop(l);
            exit.unwrap()
        }
    };

    let exit = held_at(
        Step::Start,
        40,
        with_sentinel(40, "test \"$GH_TOKEN\" = sentinel-807-endpaths-5d1c", &[]),
    )
    .await;
    assert_eq!(exit, LaunchExit::Code(0), "exit");
    after(40);

    let (mut l, launched) = h
        .started(with_sentinel(41, "touch running-41; sleep 600", &[]))
        .await;
    h.wait_for("running-41").await;
    while_running(41);
    l.stop_all().await;
    assert_eq!(
        maknae_launch_gate::suite::exit_only(launched, WAIT)
            .await
            .unwrap(),
        LaunchExit::Stopped,
        "stop"
    );
    after(41);

    let (l, launched) = h
        .started(with_sentinel(42, "touch running-42; sleep 600", &[]))
        .await;
    h.wait_for("running-42").await;
    while_running(42);
    drop(l);
    let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
        .await
        .unwrap();
    assert_eq!(exit.unwrap(), LaunchExit::Stopped, "dead-man");
    after(42);

    let pause = h.switches.pause_at(Step::Image);
    let (l, launched) = h
        .started(with_sentinel(
            43,
            "touch ran-43",
            &[("image.ref", s(&shared().unsigned))],
        ))
        .await;
    let pause = tokio::task::spawn_blocking(move || {
        pause.reached.recv_timeout(WAIT).unwrap();
        pause
    })
    .await
    .unwrap();
    assert!(
        found(&everywhere).is_empty(),
        "nothing is placed before the image: {:?}",
        found(&everywhere)
    );
    pause.release.send(()).unwrap();
    let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
        .await
        .unwrap();
    drop(l);
    assert_eq!(exit.unwrap(), not_started_image(), "the image is refused");
    assert!(!h.ws.join("ran-43").exists());
    after(43);

    let exit = held_at(
        Step::Render,
        45,
        with_sentinel(45, "touch ran-45", &[("image.ref", s(&shared().alias))]),
    )
    .await;
    assert_eq!(
        exit,
        LaunchExit::NotStarted(LaunchRefusalCode::Mount),
        "a runtime refusal after placement"
    );
    assert!(!h.ws.join("ran-45").exists());
    after(45);

    let (_l, launched) = h
        .started(with_sentinel(44, "touch running-44; sleep 600", &[]))
        .await;
    h.wait_for("running-44").await;
    while_running(44);
    h.rig.advance(2 * MINUTE);
    let exit = tokio::time::timeout(WAIT, maknae_launch_gate::suite::exit_only(launched, WAIT))
        .await
        .unwrap();
    assert_eq!(exit.unwrap(), LaunchExit::Stopped, "deadline");
    after(44);

    drop(captured);
    let logged = fs::read(&log).unwrap();
    assert!(
        logged
            .windows(LOG_CONTROL.len())
            .any(|w| w == LOG_CONTROL.as_bytes()),
        "the capture never saw a line logged from the runtime: run with --nocapture"
    );
    assert!(
        !logged
            .windows(END_SENTINEL.len())
            .any(|w| w == END_SENTINEL),
        "the helper logged the credential"
    );
    assert!(fs::read_dir(&launches).unwrap().next().is_none());
}

#[test]
fn the_target_directory_holds_this_test() {
    let dir = common::target_directory().canonicalize().unwrap();
    let me = std::env::current_exe().unwrap().canonicalize().unwrap();
    assert!(
        me.starts_with(&dir),
        "{} is not under {}",
        me.display(),
        dir.display()
    );
}

#[test]
fn cosign_format_flags_follow_the_major_version() {
    for v in [(2, 5, 0), (2, 6, 1)] {
        assert_eq!(
            cosign_format_flags(&CosignFound::Version(v)).unwrap(),
            ["--tlog-upload=false"]
        );
    }
    for v in [(3, 0, 0), (3, 1, 6)] {
        assert_eq!(
            cosign_format_flags(&CosignFound::Version(v)).unwrap(),
            [
                "--tlog-upload=false",
                "--use-signing-config=false",
                "--new-bundle-format=false"
            ]
        );
    }
    for v in [(1, 13, 1), (2, 4, 1), (4, 0, 0)] {
        assert!(
            cosign_format_flags(&CosignFound::Version(v)).is_err(),
            "{v:?}"
        );
    }
    assert_eq!(
        cosign_format_flags(&CosignFound::Unreadable).unwrap(),
        ["--tlog-upload=false"]
    );
    assert!(cosign_format_flags(&CosignFound::Absent).is_err());
}

/// `podman run` of the shared store's `live` image as this uid, with `confine` as its entrypoint
/// or with the image's own; `binds` are `(host, container, options)`.
fn run_direct(
    confine: Option<&Path>,
    binds: &[(&Path, &str, &str)],
    script: &str,
) -> std::process::Output {
    let (uid, gid) = (
        maknae_io::effective_uid(),
        fs::metadata(scratch()).unwrap().gid(),
    );
    let mut args: Vec<std::ffi::OsString> = [
        "--runtime=/usr/bin/crun",
        "run",
        "--rm",
        "--cgroups=disabled",
        "--network=none",
        "--userns=keep-id",
        "--read-only",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--pull=never",
        "--log-driver=none",
    ]
    .map(Into::into)
    .to_vec();
    args.push(format!("--user={uid}:{gid}").into());
    for (host, at, opts) in binds {
        let mut v = std::ffi::OsString::from("--volume=");
        v.push(host.as_os_str());
        v.push(format!(":{at}:{opts}"));
        args.push(v);
    }
    match confine {
        Some(ruleset) => {
            args.push("--preserve-fds=1".into());
            args.push("--entrypoint=/.maknae/maknae-confine".into());
            let mut v = std::ffi::OsString::from("--volume=");
            v.push(shared().confine.as_os_str());
            v.push(":/.maknae/maknae-confine:ro");
            args.push(v);
            let mut v = std::ffi::OsString::from("--volume=");
            v.push(ruleset.as_os_str());
            v.push(":/.maknae/confine:ro");
            args.push(v);
            args.extend([shared().live.as_str(), "--"].map(Into::into));
        }
        None => args.extend(["--entrypoint=", shared().live.as_str()].map(Into::into)),
    }
    args.extend(["sh", "-c", script].map(Into::into));
    let args: Vec<&OsStr> = args.iter().map(|a| a.as_os_str()).collect();
    let pipe = confine.map(|_| status_pipe().unwrap());
    let (_read, write) = pipe.unzip();
    podman_with("store", "rr", &args, write)
}

/// The ruleset the helper would place for `launch`, written beside it as the container reads it.
fn ruleset_for(dir: &Path, launch: &Launch) -> PathBuf {
    let spec = compile(&launch.signed, Default::default(), false, None).unwrap();
    let at = dir.join("confine");
    fs::write(&at, maknae_confine::encode(&spec).unwrap()).unwrap();
    fs::set_permissions(&at, fs::Permissions::from_mode(0o400)).unwrap();
    label(dir);
    at
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn confine_refuses_a_write_outside_the_allowed_paths() {
    if !landlock_or_skip("confine_refuses_a_write_outside_the_allowed_paths") {
        return;
    }
    let h = live();
    let scratch = private();
    let out = scratch.path().join("out");
    fs::create_dir(&out).unwrap();
    let ruleset = ruleset_for(scratch.path(), &h.launch(91, "true", &[]));
    let ws = h.ws.to_str().unwrap().to_owned();
    let script = format!(
        "echo in > {ws}/sentinel-811-in; {{ echo out > /sentinel-811-out/f; }} 2> {ws}/sentinel-811-err; echo $? > {ws}/sentinel-811-rc"
    );
    let binds = [
        (out.as_path(), "/sentinel-811-out", "rw"),
        (h.ws.as_path(), ws.as_str(), "rw"),
    ];
    let confined = run_direct(Some(&ruleset), &binds, &script);
    assert!(confined.status.success(), "{confined:?}");
    assert_eq!(h.out("sentinel-811-in"), "in\n");
    assert!(!out.join("f").exists(), "confine let the write through");
    assert_ne!(h.out("sentinel-811-rc").trim(), "0");
    assert!(
        h.out("sentinel-811-err").contains("Permission denied"),
        "{}",
        h.out("sentinel-811-err")
    );
    let plain = run_direct(None, &binds, &script);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(fs::read_to_string(out.join("f")).unwrap(), "out\n");
    assert_eq!(h.out("sentinel-811-rc").trim(), "0");
    remove(&[scratch.path()]);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn an_ordinary_shell_pipeline_runs_under_confine() {
    let h = live();
    fs::create_dir(h.ws.join("w")).unwrap();
    let script = "set -e; ls / >/dev/null 2>&1; echo x >/dev/stderr; mkdir w/a w/b; touch w/a/f; mv w/a/f w/b/f; git --version > version";
    let exit = h
        .run(h.launch(92, script, &[("image.ref", s(&shared().git))]))
        .await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert!(h.ws.join("w/b/f").is_file());
    assert!(!h.ws.join("w/a/f").exists());
    assert!(
        h.out("version").starts_with("git version "),
        "{}",
        h.out("version")
    );
    h.assert_clean(92);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn confine_runs_in_an_alpine_image() {
    let h = live();
    let musl = format!("/lib/ld-musl-{}.so.1", std::env::consts::ARCH);
    let script = format!(
        "test -f /etc/alpine-release && test -e {musl} && ! test -e /lib64/ld-linux-x86-64.so.2 && ! test -e /lib/ld-linux-aarch64.so.1 && grep '^Seccomp_filters:' /proc/self/status > filters && echo ran > ran"
    );
    let exit = h
        .run(h.launch(93, &script, &[("image.ref", s(&shared().alpine))]))
        .await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert_eq!(h.out("ran"), "ran\n");
    assert_eq!(
        h.out("filters"),
        "Seccomp_filters:\t2\n",
        "podman's filter and confine's"
    );
    h.assert_clean(93);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman (.58)"]
async fn a_udp_socket_is_refused() {
    let h = live();
    let ws = h.ws.to_str().unwrap().to_owned();
    let script = format!("nc -u -w 1 127.0.0.1 9 < /dev/null 2> {ws}/sentinel-811-udp; echo $? > {ws}/sentinel-811-rc");
    let exit = h.run(h.launch(94, &script, &[])).await;
    assert_eq!(exit, LaunchExit::Code(0));
    assert_ne!(h.out("sentinel-811-rc").trim(), "0");
    assert!(
        h.out("sentinel-811-udp")
            .contains("Operation not permitted"),
        "{}",
        h.out("sentinel-811-udp")
    );
    h.assert_clean(94);
    let plain = run_direct(None, &[(h.ws.as_path(), ws.as_str(), "rw")], &script);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(
        h.out("sentinel-811-rc").trim(),
        "0",
        "{}",
        h.out("sentinel-811-udp")
    );
}
