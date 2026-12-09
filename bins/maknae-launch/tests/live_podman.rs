//! The Podman target end to end on .58: each launch goes from `HelperLauncher` through `serve`
//! to a real rootless container (#807). Run alone, in a unit with `Delegate=yes`.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use maknae_config::LaunchFile;
use maknae_io::cgroup::{CgroupOps, Cgroupfs};
use maknae_io::credential::{CredentialSlot, LaunchCredentials};
use maknae_io::placement::private_dir;
use maknae_io::program::{command_clean, Program};
use maknae_io::{AnchorRequired, MaknaeSecretBytes, RamLocks, StrategyPref, Zeroizing};
use maknae_launch::boot::{boot, sweep, GateInputs, Host, CONTROLLERS, LAUNCHES, SOCKET};
use maknae_launch::podman::conf::{config_tree, spawn_env, ConfigEntry, Roots, SpawnDirs};
use maknae_launch::podman::exec::{HostExec, HostProc};
use maknae_launch::podman::render::{Baseline, PIDS_LIMIT};
use maknae_launch::podman::runtime::REGISTRY_DROP_INS;
use maknae_launch::podman::seam::{BoxFuture, Exec, ExecChild, ExecOutput, ExecSpec, Limited};
use maknae_launch::podman::target::{Places, Podman, Proc, Step, Switches, VOLUMES};
use maknae_launch::serve::{peer_uid, serve, ServeError};
use maknae_launch_gate::suite::{rig, Rig, MINUTE};
use maknae_launch_gate::{LaunchExit, LaunchInputs, Launched, Launcher};
use maknae_loop::helper::HelperLauncher;
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{InvocationId, WireAttr, WireObligation};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

const BASE: &str =
    "docker.io/library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1";
const LIVE: &str = "localhost/sentinel-807-live:1";
const ALIAS: &str = "localhost/sentinel-807-alias:1";
const WAIT: Duration = Duration::from_secs(120);
const LONG: Duration = Duration::from_secs(600);
const TOKEN: &[u8] = b"sentinel-807-token";

struct Shared {
    cgroup: Arc<Cgroupfs>,
    store: PathBuf,
    live: String,
    alias: String,
}

fn label(path: &Path) {
    let out = std::process::Command::new("/usr/bin/chcon")
        .args(["-R", "-t", "container_file_t"])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

fn ok(out: std::process::Output, what: &str) -> String {
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The unit's processes move to a leaf so its cgroup can take the controllers; the image
/// store holds two images built once per run.
fn shared() -> &'static Shared {
    static SHARED: OnceLock<Shared> = OnceLock::new();
    SHARED.get_or_init(|| {
        RamLocks::process();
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
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
            .keep();
        let at = |rel: &str| base.join(rel);
        for d in ["config", "xdg", "tmp", "store", "rr", "ctx", "alias"] {
            fs::create_dir(at(d)).unwrap();
        }
        fs::set_permissions(at("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
        let dirs = SpawnDirs {
            config: at("config"),
            runtime: at("xdg"),
            tmp: at("tmp"),
        };
        for entry in config_tree(&Roots::within(&base), &BTreeMap::new(), &[]) {
            match entry {
                ConfigEntry::Dir(rel) => fs::create_dir_all(dirs.config.join(rel)).unwrap(),
                ConfigEntry::File(rel, body) => fs::write(dirs.config.join(rel), body).unwrap(),
            }
        }
        let env = spawn_env(&dirs);
        let store = |args: &[&OsStr]| {
            let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
            let mut cmd = command_clean(Program::Podman, &env);
            cmd.arg(format!("--root={}", at("store").display()))
                .arg(format!("--runroot={}", at("rr").display()))
                .args(args);
            ok(cmd.output().unwrap(), &format!("{args:?}"))
        };
        let os = |v: &[&str]| {
            v.iter()
                .map(OsStr::new)
                .map(OsStr::to_os_string)
                .collect::<Vec<_>>()
        };
        let run = |v: &[&str], path: Option<&Path>| {
            let mut args = os(v);
            if let Some(p) = path {
                args.push(p.as_os_str().to_os_string());
            }
            let refs: Vec<&OsStr> = args.iter().map(|a| a.as_os_str()).collect();
            store(&refs)
        };
        run(&["pull", "--quiet", BASE], None);
        fs::write(at("ctx/Containerfile"), format!("FROM {BASE}\n")).unwrap();
        fs::write(
            at("alias/Containerfile"),
            format!("FROM {BASE}\nRUN mkdir -p /var/evil && ln -s /var/evil /run/maknae\n"),
        )
        .unwrap();
        run(
            &[
                "build",
                "--quiet",
                "--network=none",
                &format!("--tag={LIVE}"),
            ],
            Some(&at("ctx")),
        );
        run(
            &[
                "build",
                "--quiet",
                "--network=none",
                &format!("--tag={ALIAS}"),
            ],
            Some(&at("alias")),
        );
        let digest = |tag: &str| {
            let d = run(&["image", "inspect", "--format={{.Digest}}", tag], None);
            format!("{}@{}", tag.trim_end_matches(":1"), d.trim())
        };
        let (live, alias) = (digest(LIVE), digest(ALIAS));
        maknae_io::container::end_named(&at("xdg/libpod/tmp/pause.pid"), "catatonit").unwrap();
        Shared {
            cgroup: Arc::new(own),
            store: at("store"),
            live,
            alias,
        }
    })
}

struct Live {
    rig: Rig,
    socket: PathBuf,
    switches: Switches,
    served: JoinHandle<Result<(), ServeError>>,
    runtime: tempfile::TempDir,
    ws: PathBuf,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.served.abort();
    }
}

fn private() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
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

fn live() -> Live {
    live_with(Arc::new(HostExec))
}

static HOST: HostExec = HostExec;

#[derive(Default)]
struct Recorder(Mutex<Vec<ExecSpec>>);

impl Recorder {
    fn creates(&self) -> Vec<ExecSpec> {
        let calls = self.0.lock().unwrap();
        calls
            .iter()
            .filter(|c| c.args.iter().any(|a| a == "create"))
            .cloned()
            .collect()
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

    fn spawn(&self, spec: ExecSpec) -> std::io::Result<Box<dyn ExecChild>> {
        self.0.lock().unwrap().push(spec.clone());
        HOST.spawn(spec)
    }
}

fn live_with(exec: Arc<dyn Exec>) -> Live {
    let shared = shared();
    let rig = rig();
    let runtime = private();
    let booted = boot(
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
    let places = Places {
        launches: private_dir(&anchor(&runtime_path), LAUNCHES).unwrap(),
        launches_path: runtime_path.join(LAUNCHES),
        image_store: shared.store.clone(),
        volumes: private_dir(&anchor(&state), VOLUMES).unwrap(),
        volumes_path: state.join(VOLUMES),
    };
    let ws = rig.work_dir("ws");
    label(&ws);
    let gid = fs::metadata(&ws).unwrap().gid();
    let switches = Switches::default();
    let target = Arc::new(Podman {
        exec,
        proc: Arc::new(HostProc),
        cgroup: Arc::clone(&shared.cgroup) as Arc<dyn CgroupOps>,
        places,
        baseline: Baseline::new(rig.euid(), gid, true),
        site: LaunchFile::default(),
        drop_ins: REGISTRY_DROP_INS.into(),
        root_owner: 0,
        switches: switches.clone(),
    });
    booted.listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(booted.listener).unwrap();
    let served = tokio::spawn(serve(
        listener,
        booted.gate,
        target,
        Arc::new(RamLocks::process().clone()),
        peer_uid(),
        LONG,
    ));
    Live {
        socket: runtime.path().join(SOCKET),
        rig,
        switches,
        served,
        runtime,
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
        ] {
            ob.params.insert(k.into(), v);
        }
        for (k, v) in extra {
            ob.params.insert((*k).into(), v.clone());
        }
        Launch {
            signed: ob,
            credentials: LaunchCredentials::new([id; 16]),
        }
    }

    async fn run(&self, launch: Launch) -> LaunchExit {
        let (_l, launched) = self.started(launch).await;
        tokio::time::timeout(WAIT, launched.exit())
            .await
            .unwrap()
            .unwrap()
    }

    async fn started(&self, launch: Launch) -> (HelperLauncher, Launched) {
        let signed = self.rig.sign(launch.signed);
        let fd = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
        let mut l = HelperLauncher::connect(&self.socket).await.unwrap();
        let inputs = LaunchInputs::default();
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
async fn the_baseline_holds_in_the_running_container() {
    let h = live();
    fs::copy("/usr/bin/true", h.ws.join("tool")).unwrap();
    let script = "grep -E '^(CapEff|NoNewPrivs|Seccomp):' /proc/self/status > status; \
        id -u > uid; \
        touch /rooted 2>/dev/null && echo yes > root_writable; \
        cp /bin/true /tmp/t && /tmp/t 2>/dev/null && echo yes > tmp_exec; \
        ./tool 2>/dev/null && echo yes > ws_exec; \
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
    for refused in ["root_writable", "tmp_exec", "ws_exec"] {
        assert_eq!(h.out(refused), "", "{refused}");
    }
    assert_eq!(h.out("home_writable"), "yes\n");
    let limits: Vec<String> = h.out("limits").lines().map(str::to_owned).collect();
    assert_eq!(limits[0], (256 * 1024 * 1024).to_string());
    assert_eq!(limits[1], PIDS_LIMIT.to_string(), "{limits:?}");
    assert!(limits[2].starts_with("150000 100000"), "{limits:?}");
    h.assert_clean(2);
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
    assert_eq!(launched.exit().await.unwrap(), LaunchExit::Stopped);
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
async fn the_deadline_kills_the_container() {
    let h = live();
    let (_l, launched) = h
        .started(h.launch(4, "touch running; sleep 600; touch finished", &[]))
        .await;
    h.wait_for("running").await;
    h.rig.advance(2 * MINUTE);
    let exit = tokio::time::timeout(WAIT, launched.exit()).await.unwrap();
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
    assert_eq!(launched.exit().await.unwrap(), LaunchExit::Stopped);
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
        launched.exit().await.unwrap(),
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
        launched.exit().await.unwrap(),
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
async fn the_subjects_container_config_changes_nothing() {
    let hostile = |var: &str| {
        let at = PathBuf::from(std::env::var_os(var).unwrap_or_else(|| {
            panic!("run with HOME, XDG_CONFIG_HOME, DOCKER_CONFIG and CONTAINER_HOST set")
        }));
        assert!(
            at.starts_with("/tmp/"),
            "{var} must be a scratch path: {at:?}"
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
    let recorder = Arc::new(Recorder::default());
    let h = live_with(Arc::clone(&recorder) as Arc<dyn Exec>);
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
        "{\"credHelpers\":{\"localhost\":\"sentinel-807\"}}\n",
    )
    .unwrap();
    fs::create_dir_all(home.join(".docker")).unwrap();
    fs::copy(docker.join("config.json"), home.join(".docker/config.json")).unwrap();
    run(12).await;
    let creates = recorder.creates();
    assert_eq!(creates.len(), 2);
    assert_eq!(
        without(&creates[0], &Live::hex(9)),
        without(&creates[1], &Live::hex(12)),
        "the create argv and environment are the same with the subject's config planted"
    );
    for at in [config, home.join(".config"), docker, home.join(".docker")] {
        fs::remove_dir_all(at).unwrap();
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
    assert_eq!(launched.exit().await.unwrap(), LaunchExit::Stopped);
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
    for entry in config_tree(&Roots::within(&launch), &BTreeMap::new(), &[]) {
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
    let made = maknae_launch::boot::probe_dir(&anchor(probe.path())).unwrap();
    let host = Host {
        exec: &HostExec,
        proc: &HostProc,
        own: &*shared.cgroup,
        root_owner: 0,
        keys_from: Path::new("/"),
        drop_ins: Path::new(REGISTRY_DROP_INS),
        image_store: &shared.store,
    };
    let warnings = sweep(&host, &dir, &made.dirs).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(!launch.exists());
    let _ = HostProc.end_pause(&made.dirs.runtime.join("libpod/tmp/pause.pid"));
    assert_eq!(
        catatonits(),
        pauses,
        "the dead launch's pause process is ended"
    );
    made.held.wipe();
}
