#![allow(dead_code)]

use maknae_io::program::{command_clean, Program};
use maknae_launch::podman::runtime::{CosignFound, COSIGN_FROM, COSIGN_MAJORS};
use maknae_launch::podman::seam::{BoxFuture, Exec, ExecChild, ExecOutput, ExecSpec, Limited};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

pub type Env = Vec<(&'static str, OsString)>;

pub const PAUSE: &str = "libpod/tmp/pause.pid";

/// Holds a listener on the host's default-route address at the one port Landlock lets a tool
/// connect to, so a container's failure to reach it is the network's refusal. The caller proves
/// the listener reachable from outside the container.
pub fn host_listener() -> (std::net::TcpListener, std::net::SocketAddr) {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    let ip = probe.local_addr().unwrap().ip();
    assert!(!ip.is_loopback(), "the host has no default route");
    let listener = std::net::TcpListener::bind((ip, 9798)).unwrap();
    let at = listener.local_addr().unwrap();
    (listener, at)
}

/// A `host_listener` this process reaches itself; a fenced caller proves it another way.
pub fn host_witness() -> (std::net::TcpListener, std::net::SocketAddr) {
    let (listener, at) = host_listener();
    std::net::TcpStream::connect_timeout(&at, std::time::Duration::from_secs(3))
        .expect("the host reaches its own witness");
    (listener, at)
}

/// Defines `connects`, which succeeds only if a TCP connection to `$1` completed, whatever curl
/// makes of the reply. Unlike `nc` it binds no port first, which Landlock refuses; Landlock also
/// refuses a connect to any port but 9798, so only a 9798 probe speaks for the network.
pub const CONNECTS: &str = "connects() { [ \"$(curl -s -o /dev/null --connect-timeout 3 --max-time 5 -w '%{time_connect}' \"http://$1/\" </dev/null)\" != 0.000000 ]; }\n";

pub fn scratch() -> &'static Path {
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

pub fn private() -> tempfile::TempDir {
    private_named(".tmp")
}

pub fn private_named(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(scratch())
        .unwrap()
}

pub fn first_of(paths: &[&str]) -> PathBuf {
    paths
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("none of {paths:?} exists"))
}

pub fn runtime_paths() -> maknae_config::RuntimePaths {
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

pub fn fixture_cache() -> PathBuf {
    maknae_io::session_home()
        .unwrap()
        .join(".local/share/containers/maknae-live")
}

pub fn cosign_format_flags(found: &CosignFound) -> Result<&'static [&'static str], String> {
    match found {
        CosignFound::Version(v) if *v < COSIGN_FROM || !COSIGN_MAJORS.contains(&v.0) => Err(
            format!("cosign {v:?} is outside what the helper accepts (from {COSIGN_FROM:?}, majors {COSIGN_MAJORS:?})"),
        ),
        CosignFound::Version((2, _, _)) | CosignFound::Unreadable => Ok(&["--tlog-upload=false"]),
        CosignFound::Version((3, _, _)) => Ok(&[
            "--tlog-upload=false",
            "--use-signing-config=false",
            "--new-bundle-format=false",
        ]),
        other => Err(format!("cosign version --json: {other:?}")),
    }
}

pub fn missing_controllers(available: &str, wanted: &[&'static str]) -> Vec<&'static str> {
    let have: Vec<&str> = available.split_ascii_whitespace().collect();
    wanted
        .iter()
        .copied()
        .filter(|c| !have.contains(c))
        .collect()
}

pub fn require_controllers(cgroup_dir: &Path) {
    let available = fs::read_to_string(cgroup_dir.join("cgroup.controllers"))
        .unwrap_or_else(|e| panic!("{}: {e}", cgroup_dir.display()));
    let missing = missing_controllers(&available, &maknae_launch::boot::CONTROLLERS);
    assert!(
        missing.is_empty(),
        "the suite's cgroup lacks {missing:?}: run it in a system unit with Delegate=yes, or with \
         systemd-run --user -p Delegate=yes on a host whose user@.service delegates them (the \
         maknae-launch package's user-delegate.conf)"
    );
}

pub fn fixture_store() -> PathBuf {
    fixture_cache().join("store")
}

/// The static `maknae-confine` the live suites bind into each container: `MAKNAE_CONFINE`, or
/// the musl release build in this workspace's target directory.
pub fn confine_built() -> PathBuf {
    let built = std::env::var_os("MAKNAE_CONFINE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            target_directory().join(format!(
                "{}-unknown-linux-musl/release/maknae-confine",
                std::env::consts::ARCH
            ))
        });
    assert!(
        built.is_file(),
        "{} is absent: build it with `cargo build --release --target {}-unknown-linux-musl -p maknae-confine`, or set MAKNAE_CONFINE",
        built.display(),
        std::env::consts::ARCH
    );
    built
}

/// The workspace's target directory, as `cargo metadata` names it.
pub fn target_directory() -> PathBuf {
    let out = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .arg("--manifest-path")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let dir = metadata["target_directory"]
        .as_str()
        .expect("cargo metadata names no target_directory");
    PathBuf::from(dir)
}

/// Whether this kernel has Landlock; a test that needs it skips, saying why, when it has not.
pub fn landlock_or_skip(test: &str) -> bool {
    let listed = fs::read_to_string("/sys/kernel/security/lsm")
        .map(|l| l.trim().split(',').any(|m| m == "landlock"))
        .unwrap_or(false);
    if !listed {
        eprintln!("skipping {test}: /sys/kernel/security/lsm does not list landlock");
    }
    listed
}

/// A copy of [`confine_built`] in `dir`, which a container may execute.
pub fn confine_in(dir: &Path) -> PathBuf {
    let at = dir.join("maknae-confine");
    fs::copy(confine_built(), &at).unwrap();
    fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
    label(&at, "container_file_t");
    at
}

pub fn label(path: &Path, label: &str) {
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

pub fn label_for_pasta(path: &Path) {
    if !Path::new("/sys/fs/selinux/enforce").exists() {
        return;
    }
    label(path, "user_tmp_t");
    let listed = Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/sbin/semodule", "-l"])
        .output()
        .unwrap();
    ok_or_rig(&listed, "semodule -l");
    if String::from_utf8_lossy(&listed.stdout)
        .lines()
        .any(|m| m == RIG_MODULE)
    {
        return;
    }
    let cil = path.join(format!("{RIG_MODULE}.cil"));
    fs::write(&cil, include_str!("../fixtures/maknae_live_rig.cil")).unwrap();
    let loaded = Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/sbin/semodule", "-i"])
        .arg(&cil)
        .output()
        .unwrap();
    fs::remove_file(&cil).unwrap();
    ok_or_rig(&loaded, "semodule -i");
}

const RIG_MODULE: &str = "maknae_live_rig";

fn ok_or_rig(out: &std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what}: {}; the rig loads tests/fixtures/{RIG_MODULE}.cil with passwordless sudo, so a \
         container can open the ruleset placed under a user_tmp_t runtime directory",
        String::from_utf8_lossy(&out.stderr).trim()
    );
}

fn ok(out: std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

pub struct EndsPause(pub PathBuf);

impl Drop for EndsPause {
    fn drop(&mut self) {
        let _ = maknae_io::container::end_named(&self.0, "catatonit");
    }
}

pub struct RemovedAtEnd(pub Vec<PathBuf>);

impl Drop for RemovedAtEnd {
    fn drop(&mut self) {
        for at in &self.0 {
            match fs::remove_dir_all(at) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    eprintln!("{} was not removed: {e}", at.display());
                }
                _ => {}
            }
        }
    }
}

/// A pull into the fixture store, with a run root of its own: libpod records the run root in
/// the store.
pub struct FixtureRun(PathBuf);

impl FixtureRun {
    pub fn open() -> Self {
        let dir = fixture_cache().join("run");
        fs::create_dir_all(dir.join("xdg")).unwrap();
        fs::set_permissions(dir.join("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    pub fn podman(&self, env: &Env) -> Command {
        let xdg = self.0.join("xdg");
        let env: Vec<(&str, &OsStr)> = env
            .iter()
            .map(|(k, v)| match *k {
                "XDG_RUNTIME_DIR" => (*k, xdg.as_os_str()),
                _ => (*k, v.as_os_str()),
            })
            .collect();
        let mut cmd = command_clean(Program::Podman, &env);
        cmd.arg(format!("--root={}", fixture_store().display()))
            .arg(format!("--runroot={}", self.0.join("runroot").display()))
            .arg(format!("--tmpdir={}", self.0.join("tmp").display()))
            .args(["--cgroup-manager=cgroupfs", "--events-backend=none"]);
        cmd
    }
}

impl Drop for FixtureRun {
    fn drop(&mut self) {
        let _ = maknae_io::container::end_named(&self.0.join("xdg").join(PAUSE), "catatonit");
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("{} was not removed: {e}", self.0.display());
        }
    }
}

pub fn store_label_problem(label: &str, store: &Path) -> Option<String> {
    let label = label.trim();
    if let Some("container_ro_file_t" | "container_file_t") = label.split(':').nth(2) {
        return None;
    }
    let storage = store
        .ancestors()
        .nth(2)
        .unwrap_or(Path::new("~/.local/share/containers"))
        .join("storage");
    Some(format!(
        "{}/overlay is {label:?}, not container storage, so no container can run from it; label \
         the store once, as root: semanage fcontext -a -e {} {} && restorecon -R {}",
        store.display(),
        storage.display(),
        store.display(),
        store.display()
    ))
}

pub fn stat_label_problem(stat: &std::process::Output, store: &Path) -> Option<String> {
    if stat.status.success() {
        return store_label_problem(&String::from_utf8_lossy(&stat.stdout), store);
    }
    let problem = store_label_problem("", store)?;
    Some(format!(
        "{problem} (stat: {})",
        String::from_utf8_lossy(&stat.stderr).trim()
    ))
}

pub fn require_store_label(store: &Path) {
    let enforcing = fs::read_to_string("/sys/fs/selinux/enforce").is_ok_and(|e| e.trim() == "1");
    if !enforcing {
        return;
    }
    let stat = Command::new("/usr/bin/stat")
        .args(["-c", "%C"])
        .arg(store.join("overlay"))
        .output()
        .unwrap();
    if let Some(problem) = stat_label_problem(&stat, store) {
        panic!("{problem}");
    }
}

pub fn cache(env: &Env, policy: &Path, image: &str) {
    fs::create_dir_all(fixture_store()).unwrap();
    let run = FixtureRun::open();
    let held = run
        .podman(env)
        .args(["image", "exists", image])
        .output()
        .unwrap();
    if !held.status.success() {
        let out = run
            .podman(env)
            .args(["pull", "--quiet"])
            .arg(format!("--signature-policy={}", policy.display()))
            .arg(image)
            .output()
            .unwrap();
        ok(out, &format!("cache {image}"));
    }
    require_store_label(&fixture_store());
}

/// Removes `base` once this process has exited, after removing `containers` from the store
/// `globals` name. The watcher reads its stdin, which only this process holds, so it wakes
/// at exit; it ignores the stop signal a unit sends to what is left in it.
pub fn remove_at_exit(base: &Path, env: &Env, globals: &[OsString], containers: &[&str]) {
    static HELD: Mutex<Vec<Child>> = Mutex::new(Vec::new());
    const WATCH: &str = include_str!("watch.sh");
    let mut cmd = Command::new("/bin/sh");
    cmd.env_clear()
        .envs(env.iter().map(|(k, v)| (*k, v)))
        .env("PATH", "/usr/bin:/bin")
        .args(["-c", WATCH, "watch"])
        .arg(Program::Podman.path())
        .arg(base)
        .arg(containers.len().to_string())
        .args(containers)
        .args(globals)
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    let child = cmd.spawn().unwrap();
    HELD.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(child);
}

pub struct FromTree(pub Arc<dyn Exec>);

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

    fn spawn_reporting_from(
        &self,
        spec: ExecSpec,
        stdin: std::os::fd::OwnedFd,
    ) -> std::io::Result<Box<dyn ExecChild>> {
        self.0.spawn_reporting_from(Self::rewritten(spec), stdin)
    }
}
