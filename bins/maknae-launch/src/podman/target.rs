//! The production target: each admitted launch as one rootless Podman container in its own
//! cgroup, its files in `<runtime>/launches/<invocation>` and every trace of it removed when
//! it ends (#807).
use super::conf::{
    auth_json, config_tree, cosign_auth_key, key_copies, pull_containers_conf, spawn_env,
    ConfigEntry, Roots, SpawnDirs, AUTH_FILE, CONFIG_DIR, COSIGN_AUTH_FILE, NO_AUTHS,
    PULL_CONTAINERS_CONF, TMP_DIR, XDG_DIR,
};
use super::confine::compile;
use super::image::{ensure, policies, Wanted};
use super::layout::{
    checked, mount_checked, LaunchDirs, LaunchLayout, Mounts, RootlessLayout, Route, PULL_CGROUP,
};
use super::network::{
    allocated, create_args, gateway_is, inspect_args, network_name, relay_args, remove_args,
    GATEWAY, PASTA_CGROUP, PASTA_COMMS, PASTA_PID, READY_WITHIN, RELAY_CGROUP, RELAY_PORT, SUBNET,
};
use super::probe::cosign_present;
use super::proxy::{check_listener, proxy_url, signed_proxy};
use super::render::{
    global_args, hardened, image_by_digest, render, volume_dirs, Layout, RULESET_FILE,
};
use super::runtime::{
    cosign_check, cosign_probed, launch_warnings, registry_drop_in, required, site_key, Checks,
    CosignFound, DropIns, RuntimeRefusal, SITE_FILE,
};
use super::seam::{
    confine_refused, output_passing_within, output_within, said, screened, Bounded, Exec,
    ExecChild, ExecOutput, ExecSpec, Pipe, Placing,
};
use crate::boot::{CONTROLLERS, LAUNCHES, RM_TIMEOUT};
use crate::relay::READY;
use crate::target::{BoxFuture, LaunchRequest, Running, Target, TargetError};
use maknae_config::{LaunchFile, PathGlob, Resolution, RuntimePaths, SiteKey};
use maknae_confine::{Applied, ConfineRefusal};
use maknae_io::cgroup::{CgroupOps, Signal};
use maknae_io::container::Reached;
use maknae_io::filter::ValueFilter;
use maknae_io::mask_walk::{MaskSet, MAX_WALK_ENTRIES};
use maknae_io::placement::{status_pipe, Placement, PlacementError};
use maknae_io::program::Program;
use maknae_io::{Anchor, IoError, IoKind, Zeroizing};
use maknae_launch_gate::{Cut, CutHandle, ToolOutput};
use maknae_proto::component::{ReportText, RuntimeStep};
use maknae_proto::launch::confine::{Forward, CONFINE_MISSING, CONFINE_SPEC, PROXY_SOCKET};
use maknae_proto::launch::{VIA_NONE, VIA_PROXY};
use maknae_proto::launch_wire::{LaunchRefusalCode, OutputStream};
use maknae_proto::{WireAttr, WireObligation};
use maknae_security::tool_launch;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::AsyncReadExt;

pub const STEP_TIMEOUT: Duration = Duration::from_secs(60);
pub const POPULATED_POLL: Duration = Duration::from_millis(100);
pub const GRACE_POLLS: u32 = 100;
/// A launch's cgroup still populated this many reads after its first kill is journalled once;
/// the kill is tried again on every [`KILL_POLLS`]th read until it empties.
pub const KILL_JOURNAL_POLLS: u64 = 100;
pub const KILL_POLLS: u64 = 10;
pub const EXIT_POLL: Duration = Duration::from_millis(100);
pub const EXIT_WINDOW: Duration = Duration::from_secs(10);
pub const UNKNOWN_EXIT: i32 = -1;
pub const EMPTY_FILE: &str = "empty";
pub const EMPTY_DIR: &str = "empty.d";
pub const PAUSE_PID: &str = "xdg/libpod/tmp/pause.pid";
/// With `--tmpdir` set, Podman writes `PAUSE_PID` but no longer creates its directory.
const PAUSE_DIRS: [&str; 2] = ["xdg/libpod", "xdg/libpod/tmp"];
pub const PAUSE_COMM: &str = "catatonit";
pub const CONMON_PID: &str = "conmon.pid";
pub const CONMON_CGROUP: &str = "conmon";
pub const PODMAN_CGROUP: &str = "podman";
pub const CONMON_COMMS: [&str; 1] = ["conmon"];
const STATE: &str = "{{.State.Status}} {{.State.StartedAt.IsZero}} {{.State.ExitCode}}";

pub trait Proc: Send + Sync {
    fn reach(&self, pid: u32, path: &Path) -> io::Result<Reached>;
    fn mount_devices(&self) -> io::Result<BTreeSet<u64>>;
    /// Whether descriptor 3 of `pid` is the pipe `pipe` is an end of.
    fn holds_at_3(&self, pid: u32, pipe: BorrowedFd<'_>) -> io::Result<bool>;
    fn end_pause(&self, pid_file: &Path) -> io::Result<bool>;
    fn pause_alive(&self, pid_file: &Path) -> io::Result<bool>;
    /// Moves the process `pid_file` names into `into`, if its `comm` is one of `comms`.
    fn adopt_named(
        &self,
        pid_file: &Path,
        comms: &[&str],
        into: &dyn CgroupOps,
    ) -> io::Result<bool>;
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::RecordingProc;

#[cfg(any(test, feature = "test-support"))]
mod fake {
    use super::*;
    use crate::podman::seam::recorded;
    use std::sync::{Mutex, PoisonError};

    type Respond = dyn Fn(u32, &Path) -> io::Result<Reached> + Send + Sync;

    pub struct RecordingProc {
        respond: Box<Respond>,
        reached: Mutex<Vec<(u32, PathBuf)>>,
        paused: Mutex<Vec<PathBuf>>,
        pause_fails: bool,
        adopted: Mutex<Vec<PathBuf>>,
        no_pasta: bool,
        no_conmon: bool,
        live_pause: bool,
        pause_checked: Mutex<Vec<PathBuf>>,
        devices: Mutex<Option<BTreeSet<u64>>>,
        at_3: Mutex<Option<bool>>,
        checked_3: Mutex<Vec<u32>>,
    }

    impl Default for RecordingProc {
        fn default() -> Self {
            Self::new(|_, _| Err(io::ErrorKind::NotFound.into()))
        }
    }

    impl RecordingProc {
        pub fn new(
            respond: impl Fn(u32, &Path) -> io::Result<Reached> + Send + Sync + 'static,
        ) -> Self {
            Self {
                respond: Box::new(respond),
                reached: Mutex::default(),
                paused: Mutex::default(),
                pause_fails: false,
                adopted: Mutex::default(),
                no_pasta: false,
                no_conmon: false,
                live_pause: false,
                pause_checked: Mutex::default(),
                devices: Mutex::new(Some(BTreeSet::new())),
                at_3: Mutex::new(Some(true)),
                checked_3: Mutex::default(),
            }
        }

        /// What [`Proc::holds_at_3`] answers: `None` fails the read.
        pub fn set_at_3(&self, held: Option<bool>) {
            *self.at_3.lock().unwrap_or_else(PoisonError::into_inner) = held;
        }

        pub fn checked_3(&self) -> Vec<u32> {
            self.checked_3
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub fn set_mount_devices(&self, devices: BTreeSet<u64>) {
            *self.devices.lock().unwrap_or_else(PoisonError::into_inner) = Some(devices);
        }

        pub fn fail_mount_devices(&self) {
            *self.devices.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }

        pub fn with_live_pause(mut self) -> Self {
            self.live_pause = true;
            self
        }

        pub fn pause_checked(&self) -> Vec<PathBuf> {
            self.pause_checked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub fn without_pasta(mut self) -> Self {
            self.no_pasta = true;
            self
        }

        pub fn without_conmon(mut self) -> Self {
            self.no_conmon = true;
            self
        }

        pub fn adopted(&self) -> Vec<PathBuf> {
            self.adopted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub fn failing_pause(mut self) -> Self {
            self.pause_fails = true;
            self
        }

        pub fn reached(&self) -> Vec<(u32, PathBuf)> {
            self.reached
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub fn paused(&self) -> Vec<PathBuf> {
            self.paused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl Proc for RecordingProc {
        fn reach(&self, pid: u32, path: &Path) -> io::Result<Reached> {
            recorded(&self.reached, (pid, path.to_path_buf()));
            (self.respond)(pid, path)
        }

        fn mount_devices(&self) -> io::Result<BTreeSet<u64>> {
            self.devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .ok_or_else(|| io::Error::other("sentinel-823-mountinfo"))
        }

        fn holds_at_3(&self, pid: u32, _: BorrowedFd<'_>) -> io::Result<bool> {
            recorded(&self.checked_3, pid);
            self.at_3
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .ok_or_else(|| io::Error::other("sentinel-881-fd3"))
        }

        fn pause_alive(&self, pid_file: &Path) -> io::Result<bool> {
            recorded(&self.pause_checked, pid_file.to_path_buf());
            Ok(self.live_pause)
        }

        fn end_pause(&self, pid_file: &Path) -> io::Result<bool> {
            recorded(&self.paused, pid_file.to_path_buf());
            match self.pause_fails {
                true => Err(io::Error::other("sentinel-807-pause")),
                false => Ok(true),
            }
        }

        fn adopt_named(
            &self,
            pid_file: &Path,
            comms: &[&str],
            into: &dyn CgroupOps,
        ) -> io::Result<bool> {
            recorded(&self.adopted, pid_file.to_path_buf());
            let pid = match comms {
                c if c.contains(&"pasta") && !self.no_pasta => FAKE_PASTA,
                c if c.contains(&"conmon") && !self.no_conmon => FAKE_CONMON,
                _ => return Ok(false),
            };
            into.adopt(pid)?;
            Ok(true)
        }
    }

    pub const FAKE_PASTA: u32 = 4343;
    pub const FAKE_CONMON: u32 = 4444;
}

pub const STORAGE: &str = "storage";
pub const STORE_RUNROOT: &str = "store-runroot";
pub const STORE_TMP: &str = "store-tmp";
pub const PULL_TMP: &str = "pull-tmp";
pub const VOLUMES: &str = "volumes";

/// `store_runroot` and `store_tmp` are the one run root and tmp dir every pull into
/// `image_store` uses: libpod records both in the store.
pub struct Places {
    pub launches: Arc<Anchor>,
    pub launches_path: PathBuf,
    pub image_store: PathBuf,
    pub store_runroot: PathBuf,
    pub store_tmp: PathBuf,
    pub pull_tmp: PathBuf,
    pub volumes: Anchor,
    pub volumes_path: PathBuf,
}

/// What wiping `placement` left, after a second try on what `again` adopts.
pub fn wiped(
    placement: Placement,
    again: impl FnOnce() -> Result<Placement, PlacementError>,
) -> Vec<PathBuf> {
    let left = placement.wipe().failed;
    if left.is_empty() {
        return left;
    }
    match again() {
        Ok(again) => again.wipe().failed,
        Err(_) => left,
    }
}

/// Kills `cgroup` until a read shows it empty; one that cannot be read is not empty.
async fn killed(cgroup: &dyn CgroupOps, say: fn(&str), name: &str) {
    let _ = cgroup.kill();
    for read in 1u64.. {
        if matches!(cgroup.populated(), Ok(false)) {
            return;
        }
        if read % KILL_POLLS == 0 {
            let _ = cgroup.kill();
        }
        if read == KILL_JOURNAL_POLLS {
            say(&format!(
                "maknae-launch: launch {}: its cgroup {} is not empty after a kill; it holds its place, and the kill is tried again",
                name.trim_start_matches("maknae-"),
                cgroup.relative()
            ));
        }
        tokio::time::sleep(POPULATED_POLL).await;
    }
}

pub async fn drained(killed: &[&dyn CgroupOps]) {
    for cgroup in killed {
        for _ in 0..GRACE_POLLS {
            if matches!(cgroup.populated(), Ok(false)) {
                break;
            }
            tokio::time::sleep(POPULATED_POLL).await;
        }
    }
}

/// After conmon is killed the first rm only records that, and exits non-zero, so a non-zero exit
/// is tried once more. With `filter`, what it printed is screened before its tail is cut.
pub async fn rm_retried(
    exec: &dyn Exec,
    rm: ExecSpec,
    filter: Option<&ValueFilter>,
) -> Result<(), String> {
    let out = match output_within(exec, rm.clone(), RM_TIMEOUT).await {
        Ok(out) if out.code.is_some_and(|code| code != 0) => {
            output_within(exec, rm, RM_TIMEOUT).await
        }
        first => first,
    };
    said(out.map(|mut out| {
        if let Some(filter) = filter {
            out.stderr = screened(filter, &out.stderr).into_bytes();
        }
        out
    }))
}

pub async fn ran_within(exec: &dyn Exec, spec: ExecSpec) -> Result<(), String> {
    said(output_within(exec, spec, RM_TIMEOUT).await)
}

fn left_behind_said(dir: &Path, left: &[PathBuf]) -> Option<String> {
    if left.is_empty() {
        return None;
    }
    Some(format!(
        "maknae-launch: error: {dir:?} was not wholly removed and is left to the next start's sweep; left: {}",
        crate::boot::listed(left)
    ))
}

pub fn left_behind(dir: PathBuf) -> PlacementError {
    PlacementError::Io(IoError::Io {
        path: dir,
        kind: IoKind::DirectoryNotEmpty,
    })
}

impl Places {
    pub fn open(
        runtime: &Anchor,
        runtime_path: &Path,
        state: &Anchor,
        state_path: &Path,
    ) -> Result<Places, PlacementError> {
        use maknae_io::placement::{adopt, private_dir};
        let launches = private_dir(runtime, LAUNCHES)?;
        private_dir(runtime, STORE_RUNROOT)?;
        private_dir(runtime, STORE_TMP)?;
        private_dir(state, STORAGE)?;
        if let Ok(stale) = adopt(state, PULL_TMP) {
            if !wiped(stale, || adopt(state, PULL_TMP)).is_empty() {
                return Err(left_behind(state_path.join(PULL_TMP)));
            }
        }
        private_dir(state, PULL_TMP)?;
        let volumes = private_dir(state, VOLUMES)?;
        Ok(Places {
            launches: Arc::new(launches),
            launches_path: runtime_path.join(LAUNCHES),
            image_store: state_path.join(STORAGE),
            store_runroot: runtime_path.join(STORE_RUNROOT),
            store_tmp: runtime_path.join(STORE_TMP),
            pull_tmp: state_path.join(PULL_TMP),
            volumes,
            volumes_path: state_path.join(VOLUMES),
        })
    }

    pub fn host_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = vec![
            self.launches_path.clone(),
            self.image_store.clone(),
            self.store_runroot.clone(),
            self.store_tmp.clone(),
            self.pull_tmp.clone(),
            self.volumes_path.clone(),
        ];
        dirs.extend(self.launches_path.parent().map(Path::to_path_buf));
        dirs.extend(self.pull_tmp.parent().map(Path::to_path_buf));
        dirs
    }
}

type LoadSite = dyn Fn() -> Result<LaunchFile, String> + Send + Sync;

pub struct Site(Box<LoadSite>);

impl Site {
    /// A file that existed when the helper started must exist at each launch.
    pub fn file(path: PathBuf, existed_at_start: bool) -> Self {
        Site(Box::new(
            move || match maknae_config::load_launch_file_if_present(&path) {
                Ok(Some(site)) => Ok(site),
                Ok(None) if !existed_at_start => Ok(LaunchFile::default()),
                Ok(None) => Err("it existed when the helper started and is now missing".into()),
                Err(e) => Err(e.to_string()),
            },
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn read(load: impl Fn() -> Result<LaunchFile, String> + Send + Sync + 'static) -> Self {
        Site(Box::new(load))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixed(site: LaunchFile) -> Self {
        Self::read(move || Ok(site.clone()))
    }

    fn load(&self) -> Result<LaunchFile, TargetError> {
        (self.0)().map_err(|e| {
            eprintln!("maknae-launch: launch refused: {SITE_FILE}: {e}");
            TargetError::Image
        })
    }
}

/// cosign's version, probed once per helper process by the first launch that needs it.
#[derive(Default)]
pub struct CosignVersion(Mutex<Option<CosignFound>>);

impl CosignVersion {
    #[cfg(any(test, feature = "test-support"))]
    pub fn probed(version: CosignFound) -> Self {
        CosignVersion(Mutex::new(Some(version)))
    }

    async fn get(&self, exec: &dyn Exec, dirs: &SpawnDirs) -> Result<CosignFound, TargetError> {
        if let Some(known) = *self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            return Ok(known);
        }
        let version = cosign_present(exec, dirs).await.map_err(|e| {
            eprintln!("maknae-launch: launch refused: {}", RuntimeRefusal::from(e));
            TargetError::Image
        })?;
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(version);
        Ok(version)
    }
}

pub struct Podman<L: LaunchLayout = RootlessLayout> {
    pub exec: Arc<dyn Exec>,
    pub proc: Arc<dyn Proc>,
    pub cgroup: Arc<dyn CgroupOps>,
    pub layout: L,
    pub site: Site,
    pub runtime: RuntimePaths,
    pub cosign: CosignVersion,
    pub drop_ins: PathBuf,
    pub root_owner: u32,
    pub keys_from: PathBuf,
    pub proxy_uid: u32,
    pub listener_owner: fn(SocketAddr) -> io::Result<u32>,
    pub say: fn(&str),
    pub confine: PathBuf,
    pub landlock_abi: fn() -> io::Result<u32>,
    #[cfg(feature = "test-support")]
    pub switches: Switches,
}

/// Everything a [`Podman`] target takes from its host, shared by every layout it serves.
#[derive(Clone)]
pub struct PodmanHost {
    pub exec: Arc<dyn Exec>,
    pub proc: Arc<dyn Proc>,
    pub cgroup: Arc<dyn CgroupOps>,
    pub runtime: RuntimePaths,
    pub drop_ins: PathBuf,
    pub root_owner: u32,
    pub keys_from: PathBuf,
    pub proxy_uid: u32,
    pub listener_owner: fn(SocketAddr) -> io::Result<u32>,
    pub say: fn(&str),
    pub confine: PathBuf,
    pub landlock_abi: fn() -> io::Result<u32>,
}

impl<L: LaunchLayout> Podman<L> {
    pub fn on(host: PodmanHost, layout: L, site: Site) -> Self {
        Podman {
            exec: host.exec,
            proc: host.proc,
            cgroup: host.cgroup,
            layout,
            site,
            runtime: host.runtime,
            cosign: CosignVersion::default(),
            drop_ins: host.drop_ins,
            root_owner: host.root_owner,
            keys_from: host.keys_from,
            proxy_uid: host.proxy_uid,
            listener_owner: host.listener_owner,
            say: host.say,
            confine: host.confine,
            landlock_abi: host.landlock_abi,
            #[cfg(feature = "test-support")]
            switches: Switches::default(),
        }
    }
}

struct Launch {
    cut: CutHandle,
    podman: Runner,
    proc: Arc<dyn Proc>,
    layout: Layout,
    say: fn(&str),
    dir: PathBuf,
    dirs: Option<LaunchDirs>,
    listener: Option<OwnedFd>,
    created: bool,
    cgroup: Option<Box<dyn CgroupOps>>,
    child: Option<Box<dyn ExecChild>>,
    network: Option<String>,
    relay: Option<Box<dyn ExecChild>>,
    status: Option<std::fs::File>,
}

fn not_cut(cut: &CutHandle) -> Result<(), TargetError> {
    match cut.now() {
        Some(_) => Err(TargetError::Stopped),
        None => Ok(()),
    }
}

pub(super) fn str_param<'a>(
    signed: &'a WireObligation,
    key: &str,
    wrong: TargetError,
) -> Result<Option<&'a str>, TargetError> {
    match signed.params.get(key) {
        None => Ok(None),
        Some(WireAttr::Str(s)) => Ok(Some(s)),
        Some(_) => Err(wrong),
    }
}

pub(super) fn int_param(signed: &WireObligation, key: &str) -> Option<u64> {
    match signed.params.get(key) {
        Some(WireAttr::Int(n)) => u64::try_from(*n).ok(),
        _ => None,
    }
}

fn list_param<'a>(
    signed: &'a WireObligation,
    key: &str,
    wrong: TargetError,
) -> Result<&'a [String], TargetError> {
    match signed.params.get(key) {
        None => Ok(&[]),
        Some(WireAttr::List(items)) => Ok(items),
        Some(_) => Err(wrong),
    }
}

fn pid_of(out: &ExecOutput) -> Result<u32, TargetError> {
    std::str::from_utf8(&out.stdout)
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .filter(|p| *p > 0)
        .ok_or(TargetError::runtime(RuntimeStep::Inspect))
}

fn exit_of(out: &ExecOutput) -> Result<i32, TargetError> {
    let text = std::str::from_utf8(&out.stdout).unwrap_or_default();
    match text.split_whitespace().collect::<Vec<_>>()[..] {
        [_, "true", _] => Err(TargetError::runtime(RuntimeStep::Start)),
        ["exited", "false", code] => Ok(code.parse().unwrap_or(UNKNOWN_EXIT)),
        _ => Ok(UNKNOWN_EXIT),
    }
}

struct Runner {
    exec: Arc<dyn Exec>,
    /// Root's work after the tool has ended, which the uid's bound must not starve.
    teardown: Arc<dyn Exec>,
    name: String,
    dirs: SpawnDirs,
    globals: Vec<OsString>,
    filter: ValueFilter,
}

impl Runner {
    fn spec(&self, args: &[&str]) -> ExecSpec {
        self.spec_of(args.iter().map(OsString::from))
    }

    fn spec_of(&self, args: impl IntoIterator<Item = impl Into<OsString>>) -> ExecSpec {
        let mut all = self.globals.clone();
        all.extend(args.into_iter().map(Into::into));
        ExecSpec {
            program: Program::Podman,
            args: all,
            env: spawn_env(&self.dirs),
            stdin: None,
            cgroup: None,
        }
    }

    async fn run(
        &self,
        cut: &CutHandle,
        step: RuntimeStep,
        spec: ExecSpec,
    ) -> Result<ExecOutput, TargetError> {
        self.ran(cut, step, output_within(&*self.exec, spec, STEP_TIMEOUT))
            .await
    }

    /// [`Runner::run`], with `pass` as the runtime's descriptor 3.
    async fn run_passing(
        &self,
        cut: &CutHandle,
        step: RuntimeStep,
        spec: ExecSpec,
        pass: OwnedFd,
    ) -> Result<ExecOutput, TargetError> {
        let run = output_passing_within(&*self.exec, spec, pass, STEP_TIMEOUT);
        self.ran(cut, step, run).await
    }

    async fn ran(
        &self,
        cut: &CutHandle,
        step: RuntimeStep,
        run: impl std::future::Future<Output = Result<ExecOutput, Bounded>>,
    ) -> Result<ExecOutput, TargetError> {
        tokio::select! {
            biased;
            _ = cut.wait() => Err(TargetError::Stopped),
            out = run => match out {
                Ok(out) if out.success() => Ok(out),
                Ok(out) => Err(TargetError::Runtime {
                    step,
                    stderr: ReportText::from_tail(screened(&self.filter, &out.stderr).as_bytes()),
                }),
                Err(_) => Err(TargetError::runtime(step)),
            },
        }
    }

    async fn pid(&self, cut: &CutHandle) -> Result<u32, TargetError> {
        let out = self
            .run(
                cut,
                RuntimeStep::Inspect,
                self.spec(&["inspect", "--format", "{{.State.Pid}}", &self.name]),
            )
            .await?;
        pid_of(&out)
    }

    /// `stopped` is the state between the runtime's exit and conmon's exit file, whose code
    /// Podman has not read yet.
    async fn exit(&self) -> Result<i32, TargetError> {
        let deadline = tokio::time::Instant::now() + EXIT_WINDOW;
        loop {
            let spec = self.spec(&["inspect", "--format", STATE, &self.name]);
            let read = output_within(&*self.teardown, spec, STEP_TIMEOUT);
            let out = match tokio::time::timeout_at(deadline, read).await {
                Ok(Ok(out)) if out.success() => out,
                _ => return Ok(UNKNOWN_EXIT),
            };
            if !out.stdout.starts_with(b"stopped false ") {
                return exit_of(&out);
            }
            if tokio::time::Instant::now() + EXIT_POLL >= deadline {
                return Ok(UNKNOWN_EXIT);
            }
            tokio::time::sleep(EXIT_POLL).await;
        }
    }
}

impl Launch {
    /// The class byte `maknae-confine` wrote to its status pipe, read without waiting, with
    /// confine's own text from `capture` journaled. Only `maknae-confine` holds the write end,
    /// so any byte is a refusal, whatever the exit; no byte leaves the exit as it is.
    fn confine_refusal(&mut self, capture: Option<&Capture>) -> Option<TargetError> {
        let mut byte = [0u8; 1];
        let read = self.status.as_mut().map(|p| io::Read::read(p, &mut byte));
        let class = match (read, byte[0]) {
            (Some(Ok(1)), CONFINE_SPEC) => "spec",
            (Some(Ok(1)), CONFINE_MISSING) => "missing",
            (Some(Ok(1)), _) => "unknown",
            _ => return None,
        };
        let held = capture.map(Capture::held);
        let (stderr, cut) = held
            .as_ref()
            .map_or((&[][..], false), |o| (o.stderr.as_slice(), o.cut));
        let hex = self.podman.name.trim_start_matches("maknae-");
        (self.say)(&confine_refused(
            hex,
            class,
            stderr,
            cut,
            &self.podman.filter,
        ));
        Some(TargetError::Confine {
            reason: ReportText::scrub(class.as_bytes()),
        })
    }

    /// Returns only once the launch's cgroup is empty. A [`Cut::Isolated`] launch, or one that
    /// becomes so during its grace, is killed with no grace.
    async fn end(&mut self) {
        if let Some(cgroup) = &self.cgroup {
            if self.cut.now() != Some(Cut::Isolated) {
                let _ = cgroup.signal_subtree(Signal::Term);
                let isolated = self.cut.isolated();
                tokio::pin!(isolated);
                for _ in 0..GRACE_POLLS {
                    if !matches!(cgroup.populated(), Ok(true)) {
                        break;
                    }
                    tokio::select! {
                        () = tokio::time::sleep(POPULATED_POLL) => {}
                        () = &mut isolated => break,
                    }
                }
            }
            killed(&**cgroup, self.say, &self.podman.name).await;
        }
        if let Some(mut relay) = self.relay.take() {
            if tokio::time::timeout(RM_TIMEOUT, relay.wait())
                .await
                .is_err()
            {
                ended(Some(relay), self.say, &self.dir).await;
            }
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait().await;
        }
        let p = &self.podman;
        let mut not_removed = None;
        if self.created {
            let rm = p.spec(&["rm", "--force", "--time=0", &p.name]);
            not_removed = rm_retried(&*p.teardown, rm, Some(&p.filter)).await.err();
            self.created = false;
        }
        if let Some(network) = self.network.take() {
            let rm = p.spec_of(remove_args(&network));
            let _ = output_within(&*p.teardown, rm, RM_TIMEOUT).await;
        }
        self.listener = None;
        let mut kept = false;
        if let Some(dirs) = self.dirs.take() {
            let _ = self.proc.end_pause(&self.dir.join(PAUSE_PID));
            let left = match not_removed {
                Some(_) => {
                    let (store, left) = dirs.keep_store();
                    kept = store;
                    left
                }
                None => dirs.wipe(),
            };
            if let Some(said) = left_behind_said(&self.dir, &left) {
                (self.say)(&said);
            }
        }
        if let Some(failed) = not_removed {
            let store = match kept {
                true => "; its store is kept for the runner's next start",
                false => "",
            };
            (self.say)(&self.podman.filter.redact_text(&format!(
                "maknae-launch: launch {}: the container was not removed: podman rm {failed}{store}",
                p.name.trim_start_matches("maknae-")
            )));
        }
        if let Some(cgroup) = self.cgroup.take() {
            let _ = cgroup.remove_subtree();
        }
    }
}

const CAPTURE_CHUNK: usize = 16_384;

/// Reads `pipe` to its end, keeping what still fits in `into`; a failed read cuts the capture.
async fn captured(mut pipe: Pipe, stream: OutputStream, into: Arc<Mutex<ToolOutput>>) {
    let mut chunk = Zeroizing::new([0u8; CAPTURE_CHUNK]);
    loop {
        let read = pipe.read(&mut chunk[..]).await;
        let mut output = into.lock().unwrap_or_else(PoisonError::into_inner);
        match read {
            Ok(0) => return,
            Ok(n) => output.append(stream, &chunk[..n]),
            Err(_) => {
                output.cut = true;
                return;
            }
        }
    }
}

/// The tool's two streams, read at once into one buffer of
/// [`maknae_launch_gate::TOOL_OUTPUT_MAX`] in all.
struct Capture {
    output: Arc<Mutex<ToolOutput>>,
    readers: Vec<tokio::task::JoinHandle<()>>,
}

impl Capture {
    fn of(child: &mut dyn ExecChild) -> Option<Self> {
        let (stdout, stderr) = child.pipes()?;
        Some(Self::reading(stdout, stderr))
    }

    fn reading(stdout: Pipe, stderr: Pipe) -> Self {
        let output = Arc::new(Mutex::new(ToolOutput::preallocated()));
        let readers = [
            (stdout, OutputStream::Stdout),
            (stderr, OutputStream::Stderr),
        ]
        .into_iter()
        .map(|(pipe, stream)| tokio::spawn(captured(pipe, stream, Arc::clone(&output))))
        .collect();
        Capture { output, readers }
    }

    /// Both readers share one [`EXIT_WINDOW`]; one still reading at its end is stopped and the
    /// capture is cut.
    async fn drained(&mut self) {
        let by = tokio::time::Instant::now() + EXIT_WINDOW;
        for reader in &mut self.readers {
            if tokio::time::timeout_at(by, &mut *reader).await.is_err() {
                reader.abort();
                self.output
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .cut = true;
            }
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, ToolOutput> {
        self.output.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn taken(&self) -> ToolOutput {
        std::mem::replace(
            &mut *self.output.lock().unwrap_or_else(PoisonError::into_inner),
            ToolOutput::empty(),
        )
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        for reader in &self.readers {
            reader.abort();
        }
    }
}

struct Started {
    launch: Launch,
    capture: Option<Capture>,
}

impl Running for Started {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>> {
        Box::pin(async move {
            if let Some(mut child) = self.launch.child.take() {
                let _ = child.wait().await;
            }
            if let Some(capture) = &mut self.capture {
                capture.drained().await;
            }
            let exit = self.launch.podman.exit().await;
            let exit = match self.launch.confine_refusal(self.capture.as_ref()) {
                Some(refused) => Err(refused),
                None => exit,
            };
            let exit = exit.map_err(|e| e.redacted(&self.launch.podman.filter));
            if exit.is_err() {
                self.capture = None;
            }
            self.launch.end().await;
            exit
        })
    }

    fn output(&mut self) -> ToolOutput {
        match self.capture.take() {
            Some(capture) => capture.taken(),
            None => ToolOutput::empty(),
        }
    }

    fn kill(&mut self) -> BoxFuture<'_, ()> {
        self.capture = None;
        Box::pin(self.launch.end())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    DropIn,
    Place,
    Configure,
    Image,
    Walk,
    Network,
    Inputs,
    Render,
    Volumes,
    Create,
    Created,
    Enable,
    Init,
    Relay,
    Pid,
    Start,
}

pub const STEPS: [Step; 16] = [
    Step::DropIn,
    Step::Place,
    Step::Configure,
    Step::Image,
    Step::Walk,
    Step::Network,
    Step::Inputs,
    Step::Render,
    Step::Volumes,
    Step::Create,
    Step::Created,
    Step::Enable,
    Step::Init,
    Step::Relay,
    Step::Pid,
    Step::Start,
];

#[cfg(feature = "test-support")]
pub use switches::Switches;

#[cfg(feature = "test-support")]
mod switches {
    use super::Step;
    use maknae_launch_gate::Pause;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    const PAUSE_MAX: Duration = Duration::from_secs(60);

    type Hook = (Step, Sender<()>, Receiver<()>);
    type Act = (Step, Box<dyn FnOnce() + Send>);

    #[derive(Clone, Default)]
    pub struct Switches {
        pause: Arc<Mutex<Option<Hook>>>,
        act: Arc<Mutex<Option<Act>>>,
        plain_http: Arc<Mutex<Option<String>>>,
    }

    impl Switches {
        pub fn plain_http_registry(&self, authority: &str) {
            *self
                .plain_http
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(authority.to_owned());
        }

        pub(super) fn plain_http(&self) -> Option<String> {
            self.plain_http
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub fn pause_at(&self, step: Step) -> Pause {
            let (reached, at_pause) = channel();
            let (release, released) = channel();
            *self.pause.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((step, reached, released));
            Pause {
                reached: at_pause,
                release,
            }
        }

        pub fn on(&self, step: Step, act: impl FnOnce() + Send + 'static) {
            *self.act.lock().unwrap_or_else(PoisonError::into_inner) = Some((step, Box::new(act)));
        }

        pub(super) async fn hold(&self, step: Step) {
            let act = {
                let mut held = self.act.lock().unwrap_or_else(PoisonError::into_inner);
                match held.as_ref() {
                    Some((at, _)) if *at == step => held.take(),
                    _ => None,
                }
            };
            if let Some((_, act)) = act {
                act();
            }
            let hook = {
                let mut held = self.pause.lock().unwrap_or_else(PoisonError::into_inner);
                match held.as_ref() {
                    Some((at, _, _)) if *at == step => held.take(),
                    _ => None,
                }
            };
            if let Some((_, reached, released)) = hook {
                let _ = reached.send(());
                let _ = tokio::task::spawn_blocking(move || released.recv_timeout(PAUSE_MAX)).await;
            }
        }
    }
}

struct Pulling<'a> {
    dir: &'a Path,
    cgroup: &'a mut Option<Box<dyn CgroupOps>>,
    hex: &'a str,
    filter: &'a ValueFilter,
}

async fn ready(relay: &mut Box<dyn ExecChild>, cut: &CutHandle) -> Result<(), TargetError> {
    tokio::select! {
        biased;
        _ = cut.wait() => Err(TargetError::Stopped),
        line = tokio::time::timeout(READY_WITHIN, relay.line()) => match line {
            Ok(Ok(line)) if line == READY => Ok(()),
            _ => Err(TargetError::runtime(RuntimeStep::Relay)),
        },
    }
}

async fn ended(relay: Option<Box<dyn ExecChild>>, say: fn(&str), dir: &Path) {
    if let Some(mut relay) = relay {
        if let Err(e) = relay.kill() {
            say(&format!(
                "maknae-launch: error: the relay of {dir:?} refused its kill: {e}"
            ));
        }
        let _ = tokio::time::timeout(RM_TIMEOUT, relay.wait()).await;
    }
}

impl<L: LaunchLayout> Podman<L> {
    fn launch(&self, req: &LaunchRequest<'_>, hex: &str) -> Result<Launch, TargetError> {
        let filter = req
            .credentials
            .credentials()
            .journal_filter()
            .map_err(|_| TargetError::Refused(LaunchRefusalCode::Credentials))?;
        let dir = self.layout.launch_dir(hex);
        let cgroup_parent = format!(
            "{}/{}",
            self.cgroup.relative().trim_end_matches('/'),
            self.layout.cgroup_leaf(hex)
        );
        let layout = self.layout.layout(hex, cgroup_parent, self.confine.clone());
        Ok(Launch {
            cut: req.admitted.cut.clone(),
            podman: Runner {
                exec: Arc::clone(&self.exec),
                teardown: Arc::clone(&self.exec),
                name: format!("maknae-{hex}"),
                dirs: SpawnDirs::within(&dir),
                globals: global_args(&layout).map_err(|_| TargetError::Render)?,
                filter,
            },
            proc: Arc::clone(&self.proc),
            layout,
            say: self.say,
            dir,
            dirs: None,
            listener: None,
            created: false,
            cgroup: None,
            child: None,
            network: None,
            relay: None,
            status: None,
        })
    }

    fn input_files<'r>(
        req: &'r LaunchRequest<'_>,
    ) -> Result<Vec<(&'r str, &'r [u8])>, TargetError> {
        let paths = list_param(req.signed, tool_launch::FILES_PATH, TargetError::Placement)?;
        let digests = list_param(
            req.signed,
            tool_launch::FILES_SHA256,
            TargetError::Placement,
        )?;
        let mut files = Vec::new();
        for (path, bytes) in &req.inputs.files {
            let i = paths
                .iter()
                .position(|p| p == path)
                .ok_or(TargetError::Placement)?;
            let digest = digests.get(i).ok_or(TargetError::Placement)?;
            files.push((digest.as_str(), bytes.as_slice()));
        }
        Ok(files)
    }

    fn place(&self, hex: &str, req: &LaunchRequest<'_>) -> Result<LaunchDirs, TargetError> {
        let files = Self::input_files(req)?;
        maknae_io::placement::check(
            req.credentials,
            str_param(
                req.signed,
                tool_launch::CREDENTIAL_SERVER,
                TargetError::Placement,
            )?,
            &files,
        )
        .map_err(|_| TargetError::Placement)?;
        self.layout.place(hex).map_err(|_| TargetError::Placement)
    }

    fn fill(
        placement: &mut Placement,
        req: &LaunchRequest<'_>,
        proxy: Option<&Zeroizing<String>>,
    ) -> Result<(), TargetError> {
        placement
            .fill(
                req.credentials,
                str_param(
                    req.signed,
                    tool_launch::CREDENTIAL_SERVER,
                    TargetError::Placement,
                )?,
                req.inputs.stdin.as_deref().map(Vec::as_slice),
                &Self::input_files(req)?,
                proxy,
            )
            .map_err(|_| TargetError::Placement)
    }

    async fn masks(&self, req: &LaunchRequest<'_>) -> Result<MaskSet, TargetError> {
        let Some(root) = str_param(req.signed, tool_launch::WORKSPACE_ROOT, TargetError::Mask)?
        else {
            return Ok(MaskSet::default());
        };
        let ws = req.workspace.ok_or(TargetError::Mask)?;
        let globs = list_param(req.signed, tool_launch::WORKSPACE_MASK, TargetError::Mask)?
            .iter()
            .map(|p| PathGlob::parse(p))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| TargetError::Mask)?;
        let root = PathBuf::from(root);
        let ws = ws.try_clone().map_err(|_| TargetError::Mask)?;
        let set = tokio::task::spawn_blocking(move || {
            let matches = |rel: &Path| {
                let at = root.join(rel);
                globs
                    .iter()
                    .any(|g| at.to_str().is_none() || g.matches(&at, None).unwrap_or(true))
            };
            maknae_io::mask_walk::walk(&ws, &matches, MAX_WALK_ENTRIES)
        })
        .await
        .map_err(|_| TargetError::Mask)?
        .map_err(|_| TargetError::Mask)?;
        let mut masked = set.dirs.iter().chain(&set.files).chain(&set.specials);
        match masked.all(|p| p.to_str().is_some()) {
            true => Ok(set),
            false => Err(TargetError::Mask),
        }
    }

    fn configure(
        &self,
        site: &LaunchFile,
        placement: &mut Placement,
        resolution: &Resolution,
        roots: &Roots,
    ) -> Result<(), TargetError> {
        let failed = |_| TargetError::runtime(RuntimeStep::Configure);
        for rel in [CONFIG_DIR, XDG_DIR, PAUSE_DIRS[0], PAUSE_DIRS[1], TMP_DIR] {
            placement.add_dir(Path::new(rel)).map_err(failed)?;
        }
        placement
            .add_visible_dir(Path::new(EMPTY_DIR))
            .map_err(failed)?;
        placement
            .add_visible_file(Path::new(EMPTY_FILE), b"")
            .map_err(failed)?;
        let config = Path::new(CONFIG_DIR);
        let tree = config_tree(
            &self.runtime,
            roots,
            &site.images.lookaside,
            Some(resolution),
            &[],
        );
        for entry in tree {
            match entry {
                ConfigEntry::Dir(rel) => placement
                    .add_dir(&config.join(rel))
                    .map(drop)
                    .map_err(failed)?,
                ConfigEntry::File(rel, body) => {
                    #[cfg(feature = "test-support")]
                    let body = match self.switches.plain_http() {
                        Some(authority) if rel == Path::new(super::conf::REGISTRIES_CONF) => {
                            super::conf::registries_conf_with_plain_http(&authority)
                        }
                        _ => body,
                    };
                    placement
                        .add_file(&config.join(rel), body.as_bytes())
                        .map(drop)
                        .map_err(failed)?
                }
            }
        }
        Ok(())
    }

    fn authorize(
        placement: &mut Placement,
        registry: &str,
        value: &[u8],
    ) -> Result<(), TargetError> {
        let config = Path::new(CONFIG_DIR);
        let failed = |_| TargetError::Image;
        placement
            .remove_file(&config.join(AUTH_FILE))
            .map_err(failed)?;
        let login = auth_json(registry, value).ok_or(TargetError::Image)?;
        placement
            .add_file(&config.join(AUTH_FILE), login.as_bytes())
            .map_err(failed)?;
        let cosign = auth_json(cosign_auth_key(registry), value).ok_or(TargetError::Image)?;
        placement
            .add_file(&config.join(COSIGN_AUTH_FILE), cosign.as_bytes())
            .map(drop)
            .map_err(failed)
    }

    /// Every step is attempted whatever an earlier one did.
    fn deauthorize(placement: &mut Placement) -> Result<(), TargetError> {
        let config = Path::new(CONFIG_DIR);
        let cosign = placement.remove_file(&config.join(COSIGN_AUTH_FILE));
        let auth = placement.remove_file(&config.join(AUTH_FILE));
        let empty = placement.add_file(&config.join(AUTH_FILE), NO_AUTHS.as_bytes());
        match (cosign, auth, empty) {
            (Ok(()), Ok(()), Ok(_)) => Ok(()),
            _ => Err(TargetError::Image),
        }
    }

    fn keys(
        &self,
        site: &LaunchFile,
        placement: &mut Placement,
        checks: Checks,
    ) -> Result<Vec<SiteKey>, TargetError> {
        if !checks.signature && !checks.sbom {
            return Ok(Vec::new());
        }
        let dir = placement.view().dir;
        let copies = key_copies(&SpawnDirs::within(&dir), &site.images.keys);
        for (key, copy) in site.images.keys.iter().zip(&copies) {
            let bytes =
                site_key(key, self.root_owner, &self.keys_from).map_err(|_| TargetError::Image)?;
            let rel = copy
                .path
                .strip_prefix(&dir)
                .map_err(|_| TargetError::Image)?;
            placement
                .add_file(rel, &bytes)
                .map_err(|_| TargetError::Image)?;
        }
        Ok(copies)
    }

    fn image_ref(signed: &WireObligation) -> Result<&str, TargetError> {
        let image_ref = str_param(signed, tool_launch::IMAGE_REF, TargetError::Render)?
            .ok_or(TargetError::Render)?;
        image_by_digest(image_ref).map_err(|_| TargetError::Render)
    }

    async fn image(
        &self,
        site: &LaunchFile,
        pulling: Pulling<'_>,
        placement: &mut Placement,
        req: &LaunchRequest<'_>,
        resolution: &Resolution,
    ) -> Result<(), TargetError> {
        Self::image_ref(req.signed)?;
        let proxy = signed_proxy(req.signed)?;
        check_listener(proxy, self.listener_owner, self.proxy_uid)?;
        let credentials = req.credentials.credentials();
        let identity = credentials.pull_identity().ok_or(TargetError::Placement)?;
        let cut = &req.admitted.cut;
        let Pulling {
            dir,
            cgroup,
            hex,
            filter,
        } = pulling;
        let _held = match self.layout.pull_lock() {
            Some(lock) => Some(tokio::select! {
                biased;
                _ = cut.wait() => return Err(TargetError::Stopped),
                held = lock.lock() => held,
            }),
            None => None,
        };
        let mut pull_leaf = || {
            let launch = match cgroup.take() {
                Some(made) => made,
                None => self.launch_cgroup(hex)?,
            };
            cgroup.insert(launch).child(PULL_CGROUP)
        };
        let mut pull = self
            .layout
            .pull_proxy(proxy, &mut pull_leaf)
            .map_err(|_| TargetError::runtime(RuntimeStep::Relay))?;
        let exec = self.placed(pull.cgroup.as_deref());
        let readied = match pull.relay.as_mut() {
            Some(relay) => ready(relay, cut).await,
            None => Ok(()),
        };
        let pulled = match readied {
            Ok(()) => {
                self.pull(
                    &*exec,
                    site,
                    dir,
                    placement,
                    req,
                    resolution,
                    &proxy_url(pull.addr, identity)?,
                    filter,
                )
                .await
            }
            Err(e) => Err(e),
        };
        if let Some(leaf) = &pull.cgroup {
            let _ = leaf.kill();
        }
        ended(pull.relay, self.say, dir).await;
        if let Some(leaf) = pull.cgroup {
            let _ = leaf.remove_subtree();
        }
        pulled
    }

    /// The exec whose every child joins `cgroup` before it execs, or the host's own without one.
    fn placed(&self, cgroup: Option<&dyn CgroupOps>) -> Arc<dyn Exec> {
        match cgroup {
            Some(cgroup) => Arc::new(Placing {
                exec: Arc::clone(&self.exec),
                cgroup: cgroup.relative().to_owned(),
            }),
            None => Arc::clone(&self.exec),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn pull(
        &self,
        exec: &dyn Exec,
        site: &LaunchFile,
        dir: &Path,
        placement: &mut Placement,
        req: &LaunchRequest<'_>,
        resolution: &Resolution,
        url: &Zeroizing<String>,
        filter: &ValueFilter,
    ) -> Result<(), TargetError> {
        let image_ref = Self::image_ref(req.signed)?;
        let credentials = req.credentials.credentials();
        if cosign_probed(&site.images) {
            let version = self.cosign.get(exec, &SpawnDirs::within(dir)).await?;
            let warned = cosign_check(&site.images, version).map_err(|refusal| {
                eprintln!("maknae-launch: launch refused: {refusal}");
                TargetError::Image
            })?;
            if let Some(warning) = warned {
                eprintln!("maknae-launch: warning: {warning}");
            }
        }
        let checks = required(&site.images, req.signed);
        let keys = self.keys(site, placement, checks)?;
        let wanted = Wanted {
            image_ref,
            resolution,
            proxy: url,
            checks,
            keys: &keys,
            filter,
            #[cfg(feature = "test-support")]
            plain_http: self.switches.plain_http().is_some(),
        };
        let config = Path::new(CONFIG_DIR);
        for policy in policies(&wanted) {
            placement
                .add_file(&config.join(policy.file), policy.json.as_bytes())
                .map_err(|_| TargetError::Image)?;
        }
        let store = self.layout.store();
        placement
            .add_file(
                &config.join(PULL_CONTAINERS_CONF),
                pull_containers_conf(&self.runtime, &store.pull_tmp).as_bytes(),
            )
            .map_err(|_| TargetError::Image)?;
        let login = credentials.image_pull_credential();
        let authorized = match login {
            Some(value) => Self::authorize(placement, &resolution.registry, value),
            None => Ok(()),
        };
        let cut = &req.admitted.cut;
        let mut said = Vec::new();
        let done = match authorized {
            Ok(()) => tokio::select! {
                biased;
                _ = cut.wait() => Err(TargetError::Stopped),
                done = ensure(exec, dir, &wanted, &store, &mut said) => {
                    done.map_err(|_| TargetError::Image)
                }
            },
            Err(e) => Err(e),
        };
        let hex = req.admitted.invocation.to_hex();
        for line in said {
            (self.say)(&filter.redact_text(&format!("maknae-launch: launch {hex}: {line}")));
        }
        let cleared = match login {
            Some(_) => Self::deauthorize(placement),
            None => Ok(()),
        };
        done.and(cleared)
    }

    /// The launch's ruleset, refused here when `maknae-confine` would refuse it on this kernel.
    fn ruleset(
        &self,
        site: &LaunchFile,
        signed: &WireObligation,
        hex: &str,
    ) -> Result<Vec<u8>, TargetError> {
        let proxied = Self::proxied(signed)?;
        let forward = (proxied && self.layout.route() == Route::Socket).then(|| Forward {
            listen_port: RELAY_PORT,
            socket: PROXY_SOCKET.into(),
        });
        let mut spec =
            compile(signed, site.landlock, proxied, forward).map_err(|_| TargetError::Render)?;
        let refused = |why: String| {
            (self.say)(&format!("maknae-launch: launch {hex} refused: {why}"));
            TargetError::runtime(RuntimeStep::Ruleset)
        };
        let abi = (self.landlock_abi)()
            .map_err(|e| refused(format!("the kernel's Landlock ABI cannot be read: {e}")))?;
        spec.abi_floor = abi;
        match maknae_confine::plan(&spec, abi) {
            Ok(Applied::Full) => {}
            Ok(Applied::Recorded { missing, abi }) => (self.say)(&format!(
                "maknae-launch: launch {hex}: runtime.landlock is recorded: this kernel's Landlock ABI {abi} lacks {missing}, so the tool runs without it and what follows it"
            )),
            Err(missing @ ConfineRefusal::Missing { .. }) => return Err(refused(missing.to_string())),
            Err(ConfineRefusal::Spec(why)) => {
                return Err(refused(format!(
                    "maknae-confine would not start the tool on this host: {why}"
                )))
            }
        }
        maknae_confine::encode(&spec).map_err(|e| refused(e.to_string()))
    }

    fn proxied(signed: &WireObligation) -> Result<bool, TargetError> {
        match str_param(signed, tool_launch::NETWORK_VIA, TargetError::Render)? {
            Some(VIA_PROXY) => Ok(true),
            Some(VIA_NONE) => Ok(false),
            _ => Err(TargetError::Render),
        }
    }

    /// The network is named on the launch before it is created, so `end` removes it whatever
    /// a create did.
    async fn network(
        podman: &Runner,
        held: &mut Option<String>,
        hex: &str,
        cut: &CutHandle,
    ) -> Result<Ipv4Addr, TargetError> {
        let name = held.insert(network_name(hex)).as_str();
        let step = RuntimeStep::Network;
        podman
            .run(cut, step, podman.spec_of(create_args(name, None)))
            .await?;
        let chosen = podman
            .run(cut, step, podman.spec_of(inspect_args(name, SUBNET)))
            .await?;
        let chosen = allocated(&chosen.stdout).ok_or(TargetError::runtime(step))?;
        podman
            .run(cut, step, podman.spec_of(remove_args(name)))
            .await?;
        podman
            .run(cut, step, podman.spec_of(create_args(name, Some(&chosen))))
            .await?;
        let gateway = podman
            .run(cut, step, podman.spec_of(inspect_args(name, GATEWAY)))
            .await?;
        match gateway_is(&gateway.stdout, chosen.gateway) {
            true => Ok(chosen.gateway),
            false => Err(TargetError::runtime(step)),
        }
    }

    /// conmon starts in the cgroup of the `podman init` that forks it and runs `podman container
    /// cleanup` when the container exits; in its own leaf, `end` waits for both before the wipe.
    fn conmon(&self, launch: &Launch) -> Result<(), TargetError> {
        let cgroup = launch
            .cgroup
            .as_ref()
            .ok_or(TargetError::runtime(RuntimeStep::Cgroup))?;
        let leaf = cgroup
            .child(CONMON_CGROUP)
            .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?;
        match self
            .proc
            .adopt_named(&launch.layout.conmon_pid, &CONMON_COMMS, &*leaf)
        {
            Ok(true) => Ok(()),
            _ => Err(TargetError::runtime(RuntimeStep::Cgroup)),
        }
    }

    /// pasta starts in the cgroup of whoever ran `podman init`; moving it beneath the launch's
    /// cgroup puts it under the launch's `cgroup.kill`.
    fn pasta(&self, launch: &Launch) -> Result<(), TargetError> {
        let cgroup = launch
            .cgroup
            .as_ref()
            .ok_or(TargetError::runtime(RuntimeStep::Cgroup))?;
        let leaf = cgroup
            .child(PASTA_CGROUP)
            .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?;
        let pid_file = launch.layout.runroot.join(PASTA_PID);
        match self.proc.adopt_named(&pid_file, &PASTA_COMMS, &*leaf) {
            Ok(true) => Ok(()),
            _ => Err(TargetError::runtime(RuntimeStep::Cgroup)),
        }
    }

    /// The relay joins a leaf beneath the launch's cgroup, so the launch's `cgroup.kill` ends
    /// it; its `podman unshare` parent is reaped in `end`.
    async fn relay(
        &self,
        launch: &mut Launch,
        gateway: Ipv4Addr,
        proxy_port: u16,
        cut: &CutHandle,
    ) -> Result<(), TargetError> {
        let cgroup = launch
            .cgroup
            .as_ref()
            .ok_or(TargetError::runtime(RuntimeStep::Cgroup))?;
        let leaf = cgroup
            .child(RELAY_CGROUP)
            .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?;
        let spec = launch
            .podman
            .spec_of(relay_args(gateway, proxy_port, leaf.relative()));
        let relay = launch.relay.insert(
            launch
                .podman
                .exec
                .spawn_reporting(spec)
                .map_err(|_| TargetError::runtime(RuntimeStep::Relay))?,
        );
        ready(relay, cut).await
    }

    async fn socket_relay(
        &self,
        launch: &mut Launch,
        upstream: SocketAddrV4,
        cut: &CutHandle,
    ) -> Result<(), TargetError> {
        let cgroup = launch
            .cgroup
            .as_ref()
            .ok_or(TargetError::runtime(RuntimeStep::Cgroup))?;
        let leaf = cgroup
            .child(RELAY_CGROUP)
            .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?;
        let listener = launch
            .listener
            .take()
            .ok_or(TargetError::runtime(RuntimeStep::Relay))?;
        let relay = launch.relay.insert(
            self.layout
                .tool_relay(listener, upstream, &*leaf)
                .map_err(|_| TargetError::runtime(RuntimeStep::Relay))?,
        );
        ready(relay, cut).await
    }

    /// A bounded launch's cgroup is made before anything runs for it, and every Podman process
    /// the launch starts joins its `podman` leaf before it execs.
    fn podman_leaf(&self, launch: &mut Launch, hex: &str) -> Result<(), TargetError> {
        if self.layout.launch_limits().is_none() {
            return Ok(());
        }
        let made = match launch.cgroup.take() {
            Some(made) => made,
            None => self
                .launch_cgroup(hex)
                .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?,
        };
        let leaf = launch
            .cgroup
            .insert(made)
            .child(PODMAN_CGROUP)
            .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?;
        launch.podman.exec = self.placed(Some(&*leaf));
        Ok(())
    }

    /// The launch's own cgroup, bounded by the layout's limits; one that cannot be bounded is
    /// removed.
    fn launch_cgroup(&self, hex: &str) -> io::Result<Box<dyn CgroupOps>> {
        let made = self.cgroup.child(&self.layout.cgroup_leaf(hex))?;
        let Some(limits) = self.layout.launch_limits() else {
            return Ok(made);
        };
        match made.limit(&limits) {
            Ok(()) => Ok(made),
            Err(e) => {
                let _ = made.remove_subtree();
                Err(e)
            }
        }
    }

    async fn at(&self, step: Step, cut: &CutHandle) -> Result<(), TargetError> {
        #[cfg(feature = "test-support")]
        self.switches.hold(step).await;
        #[cfg(not(feature = "test-support"))]
        let _ = step;
        not_cut(cut)
    }

    fn volume_dirs(&self, signed: &WireObligation) -> Result<(), TargetError> {
        for rel in volume_dirs(signed).map_err(|_| TargetError::Render)? {
            self.layout
                .make_volume(&rel)
                .map_err(|_| TargetError::runtime(RuntimeStep::Volumes))?;
        }
        Ok(())
    }

    fn workspace_held(&self, req: &LaunchRequest<'_>) -> Result<(), TargetError> {
        let Some(root) = str_param(req.signed, tool_launch::WORKSPACE_ROOT, TargetError::Render)?
        else {
            return Ok(());
        };
        let ws = req.workspace.ok_or(TargetError::Render)?;
        self.layout
            .workspace_check(Path::new(root), ws)
            .map_err(|_| TargetError::Render)
    }

    async fn steps(
        &self,
        launch: &mut Launch,
        hex: &str,
        req: &LaunchRequest<'_>,
    ) -> Result<Capture, TargetError> {
        let cut = &req.admitted.cut;
        let site = self.site.load()?;
        for warning in launch_warnings(&site) {
            eprintln!("maknae-launch: warning: {warning}");
        }
        let ruleset = self.ruleset(&site, req.signed, hex)?;
        self.at(Step::DropIn, cut).await?;
        let drop_ins = DropIns {
            dir: &self.drop_ins,
            owner: self.root_owner,
        };
        if registry_drop_in(&drop_ins).is_some() {
            return Err(TargetError::runtime(RuntimeStep::DropIn));
        }
        self.podman_leaf(launch, hex)?;
        self.at(Step::Place, cut).await?;
        let placement = &mut launch.dirs.insert(self.place(hex, req)?).run;
        self.at(Step::Configure, cut).await?;
        let image_ref = Self::image_ref(req.signed)?;
        let resolution = site
            .registries
            .resolve(image_ref)
            .map_err(|_| TargetError::Image)?;
        as_resolved(image_ref, &resolution)?;
        let roots = Roots {
            root: launch.layout.root.clone(),
            runroot: launch.layout.runroot.clone(),
        };
        self.configure(&site, placement, &resolution, &roots)?;
        self.at(Step::Image, cut).await?;
        let pulling = Pulling {
            dir: &launch.dir,
            cgroup: &mut launch.cgroup,
            hex,
            filter: &launch.podman.filter,
        };
        self.image(&site, pulling, placement, req, &resolution)
            .await?;
        self.at(Step::Walk, cut).await?;
        let masks = self.masks(req).await?;
        self.at(Step::Network, cut).await?;
        let credentials = req.credentials.credentials();
        let identity = match Self::proxied(req.signed)? {
            true => Some(credentials.proxy_identity().ok_or(TargetError::Placement)?),
            false => None,
        };
        let mut gateway = None;
        let mut tool_proxy = None;
        match (identity, self.layout.route()) {
            (Some(identity), Route::Pasta) => {
                let at = Self::network(&launch.podman, &mut launch.network, hex, cut).await?;
                tool_proxy = Some(proxy_url(SocketAddrV4::new(at, RELAY_PORT), identity)?);
                gateway = Some(at);
            }
            (Some(identity), Route::Socket) => {
                launch.listener = Some(self.layout.tool_listener(placement).map_err(|e| {
                    (self.say)(&format!(
                        "maknae-launch: launch {hex} refused: the proxy socket cannot be placed: {e}"
                    ));
                    TargetError::runtime(RuntimeStep::Proxy)
                })?);
                let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, RELAY_PORT);
                tool_proxy = Some(proxy_url(at, identity)?);
            }
            (None, _) => {}
        }
        self.at(Step::Inputs, cut).await?;
        Self::fill(placement, req, tool_proxy.as_ref())?;
        placement
            .add_read_only_file(Path::new(RULESET_FILE), &ruleset)
            .map_err(|_| TargetError::Placement)?;
        let view = placement.view();
        self.at(Step::Render, cut).await?;
        self.workspace_held(req)?;
        let create = render(
            req.signed,
            self.layout.baseline(),
            &launch.layout,
            &view,
            &masks,
            &launch.podman.name,
            launch.network.as_deref(),
        )
        .map_err(|_| TargetError::Render)?;
        if launch.layout.rootful.is_some() {
            if let Err(why) = hardened(&create) {
                (self.say)(&format!(
                    "maknae-launch: launch {hex} refused: its container would be unhardened: {why}"
                ));
                return Err(TargetError::Refused(LaunchRefusalCode::Unhardened));
            }
        }
        self.at(Step::Volumes, cut).await?;
        self.volume_dirs(req.signed)?;
        self.at(Step::Create, cut).await?;
        self.workspace_held(req)?;
        launch.created = true;
        let spec = ExecSpec {
            program: Program::Podman,
            args: create,
            env: spawn_env(&launch.podman.dirs),
            stdin: None,
            cgroup: None,
        };
        launch.podman.run(cut, RuntimeStep::Create, spec).await?;
        self.at(Step::Created, cut).await?;
        let made = match launch.cgroup.take() {
            Some(made) => made,
            None => self
                .launch_cgroup(hex)
                .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?,
        };
        let cgroup = launch.cgroup.insert(made);
        self.at(Step::Enable, cut).await?;
        cgroup
            .enable_controllers(&CONTROLLERS)
            .map_err(|_| TargetError::runtime(RuntimeStep::Cgroup))?;
        self.at(Step::Init, cut).await?;
        let (read, write) = status_pipe().map_err(|_| TargetError::runtime(RuntimeStep::Init))?;
        launch.status = Some(read.into());
        let podman = &launch.podman;
        let mut init = podman.spec(&["init", &podman.name]);
        init.env.push(("LISTEN_FDS", "1".into()));
        podman
            .run_passing(cut, RuntimeStep::Init, init, write)
            .await?;
        self.conmon(launch)?;
        self.at(Step::Relay, cut).await?;
        if let Some(gateway) = gateway {
            self.pasta(launch)?;
            let proxy = signed_proxy(req.signed)?;
            check_listener(proxy, self.listener_owner, self.proxy_uid)?;
            self.relay(launch, gateway, proxy.port(), cut).await?;
        }
        if launch.listener.is_some() {
            let proxy = signed_proxy(req.signed)?;
            check_listener(proxy, self.listener_owner, self.proxy_uid)?;
            self.socket_relay(launch, proxy, cut).await?;
        }
        self.at(Step::Pid, cut).await?;
        let pid = launch.podman.pid(cut).await?;
        self.status_at_3(launch, hex, pid)?;
        let host = self.proc.mount_devices().map_err(|e| {
            (self.say)(&format!(
                "maknae-launch: launch {hex} refused: the mount table cannot be read: {e}"
            ));
            TargetError::runtime(RuntimeStep::Inspect)
        })?;
        let inspected = Mounts {
            proc: &*self.proc,
            pid,
            signed: req.signed,
            masks: &masks,
            layout: &launch.layout,
            host: &host,
        };
        mount_checked(checked(&inspected, &view))?;
        self.layout.verify_own_mounts(&inspected)?;
        if launch.podman.pid(cut).await? != pid {
            return Err(TargetError::Mount);
        }
        self.at(Step::Start, cut).await?;
        let podman = &launch.podman;
        let mut start = match view.stdin {
            Some(_) => podman.spec(&["start", "--attach", "--interactive", &podman.name]),
            None => podman.spec(&["start", "--attach", &podman.name]),
        };
        start.stdin = view.stdin;
        let child = launch.child.insert(
            launch
                .podman
                .exec
                .spawn(start)
                .map_err(|_| TargetError::runtime(RuntimeStep::Start))?,
        );
        Capture::of(&mut **child).ok_or(TargetError::runtime(RuntimeStep::Start))
    }
}

impl<L: LaunchLayout> Podman<L> {
    /// Refuses at init unless the container's first process holds the launch's status pipe at
    /// descriptor 3, without which a confine refusal would read as the tool's own exit.
    fn status_at_3(&self, launch: &Launch, hex: &str, pid: u32) -> Result<(), TargetError> {
        let why = match launch
            .status
            .as_ref()
            .map(|s| self.proc.holds_at_3(pid, s.as_fd()))
        {
            Some(Ok(true)) => return Ok(()),
            Some(Ok(false)) => "is not its status pipe".to_owned(),
            Some(Err(e)) => format!("cannot be read: {e}"),
            None => "has no status pipe to hold".to_owned(),
        };
        (self.say)(&format!(
            "maknae-launch: launch {hex} refused: descriptor 3 of its first process {why}"
        ));
        Err(TargetError::runtime(RuntimeStep::Init))
    }
}

fn as_resolved(image_ref: &str, resolution: &Resolution) -> Result<(), TargetError> {
    match image_ref.split_once('/') {
        Some((registry, _)) if registry == resolution.registry => Ok(()),
        _ => Err(TargetError::Image),
    }
}

impl<L: LaunchLayout> Target for Podman<L> {
    fn start<'a>(
        &'a self,
        req: LaunchRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Running>, TargetError>> {
        Box::pin(async move {
            let hex = req.admitted.invocation.to_hex();
            let mut launch = self.launch(&req, &hex)?;
            match self.steps(&mut launch, &hex, &req).await {
                Ok(capture) => Ok(Box::new(Started {
                    launch,
                    capture: Some(capture),
                }) as Box<dyn Running>),
                Err(e) => {
                    launch.end().await;
                    Err(e.redacted(&launch.podman.filter))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::boot::LAUNCH_CGROUP;
    use crate::podman::layout::{
        abort_uncleared, AudienceTrees, Relays, RootfulLayout, SocketLabel, Uncleared,
        KEPT_CLEARED, LAUNCHES_CGROUP, LAUNCH_LIMITS, RELAY_SOCKET_TYPE, RUNNER_LEAF,
    };
    use crate::podman::network::{network_name, GATEWAY, READY_WITHIN, SUBNET};
    use crate::podman::render::{Baseline, CONTAINER_CREDENTIALS, CONTAINER_HOME};
    use crate::podman::seam::RecordingExec;
    use maknae_io::cgroup::{CgroupCall, CgroupOp, RecordingCgroup};
    use maknae_io::credential::{CredentialSlot, LockedCredentials};
    use maknae_io::placement::Owner;
    use maknae_io::{AnchorRequired, MaknaeSecretBytes, RamLocks, StrategyPref, Zeroizing};
    use maknae_launch_gate::suite::{rig, Rig};
    use maknae_launch_gate::LaunchExit;
    use maknae_launch_gate::{Admitted, Gate, LaunchInputs};
    use maknae_proto::launch::confine::{LandlockMode, RulesetSpec};
    use maknae_proto::launch::confine::{CONFINE_PATH, RULESET_PATH};
    use maknae_proto::launch::VIA_PROXY;
    use maknae_proto::launch_wire::LaunchRefusalCode;
    use maknae_proto::{InvocationId, LaunchSeq, LauncherId};
    use std::collections::BTreeMap;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::Mutex;

    const UNIT: &str = "/user.slice/maknae-launch@1000.service";
    const PID: &str = "4242\n";
    const LAUNCHER: LauncherId = LauncherId([9; 16]);
    const TOKEN: &[u8] = b"sentinel-807-token";
    const PROXY_UID: u32 = 977;
    const PROXY: &str = "127.0.0.1:9797";
    const IMAGE_PULL: &[u8] = b"robot:sentinel-808-image";
    const TOOL_IDENTITY: &[u8] =
        b"7001abcd7001abcd7001abcd7001abcd7001abcd7001abcd7001abcd70010001";

    type Overrides = Arc<Mutex<BTreeMap<PathBuf, PathBuf>>>;

    /// A launch admitted by a real gate, against a recorded runtime whose container sees each
    /// mount `podman create` names at its host source, unless the test overrides it.
    struct Bench<L: LaunchLayout = RootlessLayout> {
        rig: Rig,
        gate: Arc<Gate>,
        ws: PathBuf,
        runtime: PathBuf,
        exec: RecordingExec,
        proc: Arc<RecordingProc>,
        cgroup: RecordingCgroup,
        overrides: Overrides,
        pids: Arc<Mutex<Vec<&'static str>>>,
        fail: Arc<Mutex<Option<&'static str>>>,
        hang: Arc<Mutex<Option<&'static str>>>,
        seen_conf: Arc<Mutex<Vec<(bool, bool)>>>,
        placed_at_pull: Arc<Mutex<Vec<String>>>,
        auth_seen: Arc<Mutex<Vec<(String, String)>>>,
        state: Arc<Mutex<&'static str>>,
        stopped_for: Arc<Mutex<u32>>,
        state_at: Arc<Mutex<Option<usize>>>,
        keys: PathBuf,
        site: Arc<Mutex<LaunchFile>>,
        cosign_out: Arc<Mutex<&'static str>>,
        /// A verb's stdout and stderr in place of the bench's own answer.
        printed: Printed,
        /// The verb whose stderr is its own argv, as Podman's errors quote it.
        echo: Arc<Mutex<Option<&'static str>>>,
        id: u8,
        podman: Podman<L>,
        keep: Vec<tempfile::TempDir>,
    }

    type Printed = Arc<Mutex<Vec<(&'static str, Vec<u8>, Vec<u8>)>>>;

    fn rt(step: RuntimeStep) -> TargetError {
        TargetError::runtime(step)
    }

    const KEY: &[u8] = b"-----BEGIN PUBLIC KEY-----\nsentinel-807-key\n-----END PUBLIC KEY-----\n";

    fn private(dir: &Path) -> Anchor {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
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

    fn verb(spec: &ExecSpec) -> String {
        spec.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .find(|a| !a.starts_with("--"))
            .unwrap_or_default()
    }

    fn format_of(spec: &ExecSpec) -> String {
        spec.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .skip_while(|a| a != "--format")
            .nth(1)
            .unwrap_or_default()
    }

    fn mounts_of(create: &[OsString]) -> BTreeMap<PathBuf, PathBuf> {
        let mut seen = BTreeMap::new();
        for a in create {
            let a = a.to_string_lossy();
            if let Some(v) = a.strip_prefix("--volume=") {
                let mut parts = v.split(':');
                let (src, dst) = (parts.next().unwrap(), parts.next().unwrap());
                seen.insert(PathBuf::from(dst), PathBuf::from(src));
            }
            if let Some(v) = a.strip_prefix("--tmpfs=") {
                let dst = v.split(':').next().unwrap();
                let src = match dst {
                    "/tmp" => tmp_stand_in(),
                    _ => PathBuf::from("/dev/shm"),
                };
                seen.insert(PathBuf::from(dst), src);
            }
        }
        seen
    }

    static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn shm() -> u64 {
        std::fs::metadata("/dev/shm").unwrap().dev()
    }

    /// Another of the host's tmpfs mounts, which stands in for `/tmp`'s.
    fn tmp_stand_in() -> PathBuf {
        let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        table
            .lines()
            .filter_map(|line| {
                let (head, tail) = line.split_once(" - ")?;
                let at = head.split(' ').nth(4)?;
                (tail.split(' ').next()? == "tmpfs" && !at.contains('\\'))
                    .then(|| PathBuf::from(at))
            })
            .find(|at| std::fs::metadata(at).is_ok_and(|m| m.dev() != shm()))
            .expect("a tmpfs other than /dev/shm")
    }

    fn tmp() -> u64 {
        std::fs::metadata(tmp_stand_in()).unwrap().dev()
    }

    /// The bench stands `/dev/shm` and [`tmp_stand_in`] in for the tmpfs mounts `podman create`
    /// names, so both are taken out of the helper's mounts.
    fn stand_in_unmounted() -> BTreeSet<u64> {
        let mut devices = maknae_io::container::mount_devices().unwrap();
        assert!(devices.remove(&shm()));
        assert!(devices.remove(&tmp()));
        devices
    }

    fn bench() -> Bench {
        bench_with(Duration::ZERO)
    }

    fn bench_with(delay: Duration) -> Bench {
        let rig = rig();
        let gate = Arc::new(rig.open_gate().unwrap());
        let ws = rig.work_dir("ws");
        std::fs::write(ws.join(".env"), b"sentinel-807-env").unwrap();
        let runtime = rig.work_dir("runtime");
        let state = rig.work_dir("state");
        let places = Places::open(&private(&runtime), &runtime, &private(&state), &state).unwrap();
        let keys = rig.work_dir("keys");
        let confine = rig.work_dir("libexec").join("maknae-confine");
        std::fs::write(&confine, b"sentinel-811-confine").unwrap();
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(keys.join("site.pub"), KEY).unwrap();
        std::fs::set_permissions(
            keys.join("site.pub"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let overrides: Overrides = Arc::default();
        let created: Arc<Mutex<Vec<OsString>>> = Arc::default();
        let pids: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let fail: Arc<Mutex<Option<&'static str>>> = Arc::default();
        let hang: Arc<Mutex<Option<&'static str>>> = Arc::default();
        let seen_conf: Arc<Mutex<Vec<(bool, bool)>>> = Arc::default();
        let placed_at_pull: Arc<Mutex<Vec<String>>> = Arc::default();
        let auth_seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
        let state: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("exited false 7\n"));
        let state_at: Arc<Mutex<Option<usize>>> = Arc::default();
        let stopped_for: Arc<Mutex<u32>> = Arc::default();
        let cosign_out: Arc<Mutex<&'static str>> =
            Arc::new(Mutex::new(r#"{"gitVersion":"v3.1.6"}"#));
        let cgroup = RecordingCgroup::new(UNIT);
        let printed: Printed = Arc::default();
        let echo: Arc<Mutex<Option<&'static str>>> = Arc::default();
        let exec = {
            let printed = Arc::clone(&printed);
            let echo = Arc::clone(&echo);
            let (created, pids, fail, seen_conf) = (
                Arc::clone(&created),
                Arc::clone(&pids),
                Arc::clone(&fail),
                Arc::clone(&seen_conf),
            );
            let hang = Arc::clone(&hang);
            let (state, state_at, cgroup) =
                (Arc::clone(&state), Arc::clone(&state_at), cgroup.clone());
            let stopped_for = Arc::clone(&stopped_for);
            let placed_at_pull = Arc::clone(&placed_at_pull);
            let auth_seen = Arc::clone(&auth_seen);
            let cosign_out = Arc::clone(&cosign_out);
            RecordingExec::new(move |spec| {
                let verb = verb(spec);
                if verb == "pull" || verb == "verify-attestation" {
                    let home = spec.env.iter().find(|(k, _)| *k == "HOME").unwrap();
                    let file = match verb.as_str() {
                        "pull" => AUTH_FILE,
                        _ => COSIGN_AUTH_FILE,
                    };
                    let held = std::fs::read_to_string(PathBuf::from(&home.1).join(file));
                    auth_seen
                        .lock()
                        .unwrap()
                        .push((verb.clone(), held.unwrap_or_default()));
                }
                if verb == "pull" {
                    let config = spec.env.iter().find(|(k, _)| *k == "HOME").unwrap();
                    let dir = PathBuf::from(&config.1).parent().unwrap().to_path_buf();
                    let mut placed = placed_at_pull.lock().unwrap();
                    for name in ["env", "credentials", "netrc", "stdin", "inputs"] {
                        if dir.join(name).exists() {
                            placed.push(name.to_owned());
                        }
                    }
                }
                if verb == "create" {
                    *created.lock().unwrap() = spec.args.clone();
                    let home = spec.env.iter().find(|(k, _)| *k == "HOME").unwrap();
                    let containers = PathBuf::from(&home.1).join("containers");
                    seen_conf.lock().unwrap().push((
                        containers.join("storage.conf").is_file(),
                        containers.join("registries.conf.d").exists()
                            || PathBuf::from(&home.1)
                                .join(".config/containers/registries.conf.d")
                                .exists(),
                    ));
                }
                let failed = fail.lock().unwrap().is_some_and(|at| at == verb);
                if failed && verb == "start" {
                    return Err(io::Error::other("sentinel-807-spawn"));
                }
                let stdout = match format_of(spec).as_str() {
                    _ if verb == "unshare" && !failed => "ready\n",
                    _ if spec.program == Program::Cosign && verb == "version" => {
                        *cosign_out.lock().unwrap()
                    }
                    crate::podman::network::SUBNET => "10.89.0.0/24\n",
                    crate::podman::network::GATEWAY => "10.89.0.1\n",
                    "{{.State.Pid}}" => {
                        let mut pids = pids.lock().unwrap();
                        match pids.len() {
                            0 => PID,
                            _ => pids.remove(0),
                        }
                    }
                    STATE => {
                        *state_at.lock().unwrap() = Some(cgroup.calls().len());
                        let mut stopped = stopped_for.lock().unwrap();
                        match *stopped {
                            0 => *state.lock().unwrap(),
                            _ => {
                                *stopped -= 1;
                                "stopped false 0\n"
                            }
                        }
                    }
                    _ => "",
                };
                let hung = hang.lock().unwrap().is_some_and(|at| at == verb);
                let (stdout, stderr) = match printed.lock().unwrap().iter().find(|p| p.0 == verb) {
                    Some((_, out, err)) => (out.clone(), err.clone()),
                    None => (stdout.as_bytes().to_vec(), Vec::new()),
                };
                let stderr = match *echo.lock().unwrap() == Some(verb.as_str()) {
                    true => spec
                        .args
                        .join(std::ffi::OsStr::new(" "))
                        .into_encoded_bytes(),
                    false => stderr,
                };
                Ok(ExecOutput {
                    code: (!hung).then_some(if failed { 125 } else { 0 }),
                    stdout,
                    stderr,
                })
            })
            .delayed(delay)
        };
        let proc = {
            let (overrides, created) = (Arc::clone(&overrides), Arc::clone(&created));
            Arc::new(RecordingProc::new(move |pid, path| {
                let own = std::process::id();
                let host = match pid {
                    4242 => {
                        let over = overrides.lock().unwrap().get(path).cloned();
                        let mounted = mounts_of(&created.lock().unwrap()).get(path).cloned();
                        over.or(mounted).unwrap_or_else(|| path.to_path_buf())
                    }
                    p if p == own => path.to_path_buf(),
                    _ => return Err(io::ErrorKind::NotFound.into()),
                };
                maknae_io::container::reach(own, &host)
            }))
        };
        proc.set_mount_devices(stand_in_unmounted());
        let site = Arc::new(Mutex::new(LaunchFile {
            allow_unencrypted_swap: false,
            images: maknae_config::ImageChecks {
                keys: vec![SiteKey {
                    path: keys.join("site.pub"),
                    format: maknae_config::KeyFormat::Cosign,
                }],
                ..maknae_config::ImageChecks::default()
            },
            ..LaunchFile::default()
        }));
        let podman = Podman {
            exec: Arc::new(exec.clone()),
            proc: Arc::clone(&proc) as Arc<dyn Proc>,
            cgroup: Arc::new(cgroup.clone()),
            layout: RootlessLayout {
                places,
                baseline: Baseline::new(1000, 1001),
            },
            site: {
                let site = Arc::clone(&site);
                Site::read(move || Ok(site.lock().unwrap().clone()))
            },
            runtime: RuntimePaths {
                oci_runtime: "runc".into(),
                oci_runtime_path: "/usr/sbin/runc".into(),
                conmon: "/usr/lib/podman/conmon".into(),
                helper_binaries: "/usr/lib/podman".into(),
            },
            cosign: CosignVersion::probed(CosignFound::Version((3, 1, 6))),
            drop_ins: rig.state_dir().join("drop-ins"),
            root_owner: maknae_io::effective_uid(),
            keys_from: keys.clone(),
            proxy_uid: PROXY_UID,
            listener_owner: |_| Ok(PROXY_UID),
            say: |line| SAID.lock().unwrap().push(line.to_owned()),
            confine,
            landlock_abi: || Ok(6),
            #[cfg(feature = "test-support")]
            switches: Switches::default(),
        };
        Bench {
            rig,
            gate,
            ws,
            runtime,
            exec,
            proc,
            cgroup,
            overrides,
            pids,
            fail,
            hang,
            seen_conf,
            placed_at_pull,
            auth_seen,
            state,
            stopped_for,
            state_at,
            keys,
            site,
            cosign_out,
            printed,
            echo,
            id: 1,
            podman,
            keep: Vec::new(),
        }
    }

    fn s(v: &str) -> WireAttr {
        WireAttr::Str(v.into())
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn l(v: &[&str]) -> WireAttr {
        WireAttr::List(v.iter().map(|t| (*t).to_string()).collect())
    }

    struct Request {
        signed: WireObligation,
        credentials: LockedCredentials,
        inputs: LaunchInputs,
        workspace: OwnedFd,
        admitted: Admitted,
    }

    impl<L: LaunchLayout> Bench<L> {
        fn hex(&self) -> String {
            InvocationId([self.id; 16]).to_hex()
        }

        fn site(&self) -> std::sync::MutexGuard<'_, LaunchFile> {
            self.site.lock().unwrap()
        }

        fn dir(&self) -> PathBuf {
            self.podman.layout.launch_dir(&self.hex())
        }

        fn request(&self, extra: &[(&str, WireAttr)], creds: bool) -> Request {
            self.request_with(extra, creds, Vec::new())
        }

        fn request_with(
            &self,
            extra: &[(&str, WireAttr)],
            creds: bool,
            files: Vec<(String, Zeroizing<Vec<u8>>)>,
        ) -> Request {
            self.request_full(extra, creds, files, true)
        }

        fn request_full(
            &self,
            extra: &[(&str, WireAttr)],
            creds: bool,
            files: Vec<(String, Zeroizing<Vec<u8>>)>,
            stdin: bool,
        ) -> Request {
            let workspace = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
            let at = maknae_io::directory_identity(workspace.as_fd()).unwrap();
            let mut ob = self.rig.unsigned(self.id, None);
            let ws = self.ws.to_str().unwrap();
            let mask = format!("{ws}/.env");
            for (k, v) in [
                (
                    "image.ref",
                    s(&format!("reg.example/rust@sha256:{}", "a".repeat(64))),
                ),
                ("isolation", s("container")),
                ("network.via", s("none")),
                ("network.sites", WireAttr::Set(Vec::new())),
                ("workspace.mode", s("rw")),
                ("workspace.root", s(ws)),
                ("workspace.mask", l(&[&mask])),
                ("workspace.dev", WireAttr::Int(at.dev as i64)),
                ("workspace.ino", WireAttr::Int(at.ino as i64)),
                ("program", s("cargo")),
                ("argv", l(&["build"])),
                ("volumes.name", l(&["cargo_target"])),
                ("volumes.access", l(&["rw"])),
                ("volumes.scope", l(&["task"])),
                ("volumes.path", l(&["/var/cache/cargo-target"])),
                ("task", s("0a1b")),
                ("conversation", s("c0ffee")),
                ("entry", s("rust-build")),
                ("mode", s("open")),
                (tool_launch::PROXY_ADDRESS, s(PROXY)),
                (
                    "stdin.sha256",
                    s(&hex_of(&maknae_crypto::sha256(b"sentinel-807-stdin"))),
                ),
            ] {
                ob.params.insert(k.into(), v);
            }
            let mut lc = maknae_launch_gate::suite::credentials([self.id; 16]);
            if extra.iter().any(|(k, v)| {
                *k == tool_launch::NETWORK_VIA && *v == WireAttr::Str(VIA_PROXY.into())
            }) {
                MaknaeSecretBytes::new(Zeroizing::new(TOOL_IDENTITY.to_vec()))
                    .unwrap()
                    .into_delivered()
                    .deliver_as_proxy_identity(&mut lc);
            }
            if extra
                .iter()
                .any(|(k, _)| *k == tool_launch::IMAGE_CREDENTIAL)
            {
                MaknaeSecretBytes::new(Zeroizing::new(IMAGE_PULL.to_vec()))
                    .unwrap()
                    .into_delivered()
                    .deliver_to(&mut lc, CredentialSlot::ImagePull)
                    .unwrap();
            }
            if creds {
                ob.params.insert(
                    "credential.delivery".into(),
                    WireAttr::Set(vec!["git-credential-file".into()]),
                );
                ob.params
                    .insert("credential.server".into(), s("github.com"));
                MaknaeSecretBytes::new(Zeroizing::new(TOKEN.to_vec()))
                    .unwrap()
                    .into_delivered()
                    .deliver_to(&mut lc, CredentialSlot::GitCredentialHelper)
                    .unwrap();
            }
            for (k, v) in extra {
                ob.params.insert((*k).into(), v.clone());
            }
            if !stdin {
                ob.params.remove("stdin.sha256");
            }
            let signed = self.rig.sign(ob);
            let inputs = LaunchInputs {
                stdin: stdin.then(|| Zeroizing::new(b"sentinel-807-stdin".to_vec())),
                files,
            };
            let reg = self.gate.register(LAUNCHER, LaunchSeq(1)).unwrap();
            let admitted = self
                .gate
                .admit(&reg, &signed, &lc, &inputs, Some(&workspace))
                .unwrap();
            let credentials = lc.lock_in_ram(&RamLocks::traced(None).0).unwrap();
            Request {
                signed,
                credentials,
                inputs,
                workspace,
                admitted,
            }
        }

        async fn start(&self, r: &Request) -> Result<Box<dyn Running>, TargetError> {
            self.podman
                .start(LaunchRequest {
                    admitted: &r.admitted,
                    signed: &r.signed,
                    credentials: &r.credentials,
                    inputs: &r.inputs,
                    workspace: Some(&r.workspace),
                })
                .await
        }

        fn verbs(&self) -> Vec<String> {
            self.exec
                .calls()
                .iter()
                .map(|c| match format_of(c).as_str() {
                    "" => verb(c),
                    STATE => format!("{} state", verb(c)),
                    f => format!("{} {f}", verb(c)),
                })
                .collect()
        }

        fn call(&self, verb_is: &str) -> ExecSpec {
            self.exec
                .calls()
                .into_iter()
                .find(|c| verb(c) == verb_is)
                .unwrap()
        }

        fn launch_cgroup(&self) -> String {
            format!(
                "{}/{}",
                self.podman.cgroup.relative(),
                self.podman.layout.cgroup_leaf(&self.hex())
            )
        }

        fn assert_ended(&self) {
            assert!(!self.dir().exists(), "the launch directory is wiped");
            assert_eq!(self.proc.paused(), [self.dir().join(PAUSE_PID)]);
            assert!(self.verbs().iter().any(|v| v == "rm"));
            let rm = self
                .exec
                .calls()
                .into_iter()
                .find(|c| verb(c) == "rm")
                .unwrap();
            let name = format!("maknae-{}", self.hex());
            assert!(rm.args.ends_with(&[
                "rm".into(),
                "--force".into(),
                "--time=0".into(),
                name.into()
            ]));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_steps_run_in_order_with_the_clean_environment() {
        let b = bench();
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(
            b.verbs(),
            [
                "pull",
                "verify-attestation",
                "create",
                "init",
                "inspect {{.State.Pid}}",
                "inspect {{.State.Pid}}",
                "start"
            ]
        );
        let dirs = SpawnDirs::within(&b.dir());
        let roots = Roots::within(&b.dir());
        let store = format!(
            "--storage-opt=additionalimagestore={}",
            b.rig.state_dir().join("state/storage").display()
        );
        let mut pulled = Roots {
            root: b.rig.state_dir().join("state/storage"),
            runroot: b.runtime.join(STORE_RUNROOT),
        }
        .args();
        pulled.push(format!("--tmpdir={}", b.runtime.join(STORE_TMP).display()).into());
        let pull_tmp = b.rig.state_dir().join("state/pull-tmp");
        let pull_conf = dirs.config.join("containers/pull.conf");
        let mut pull_env = spawn_env(&dirs);
        for (k, v) in pull_env.iter_mut() {
            match *k {
                "TMPDIR" => *v = pull_tmp.clone().into_os_string(),
                "CONTAINERS_CONF" => *v = pull_conf.clone().into_os_string(),
                _ => {}
            }
        }
        let url = crate::podman::proxy::proxy_url(
            PROXY.parse().unwrap(),
            maknae_launch_gate::suite::PULL_IDENTITY,
        )
        .unwrap();
        for call in b.exec.calls() {
            match verb(&call).as_str() {
                "pull" => {
                    assert_eq!(call.env[..pull_env.len()], pull_env[..]);
                    assert_eq!(
                        call.env,
                        crate::podman::conf::pull_env(&dirs, &pull_tmp, &url)
                    );
                }
                "verify-attestation" => {
                    assert_eq!(call.env, crate::podman::conf::cosign_env(&dirs, &url))
                }
                "init" => {
                    let mut env = spawn_env(&dirs);
                    env.push(("LISTEN_FDS", "1".into()));
                    assert_eq!(call.env, env);
                }
                _ => assert_eq!(call.env, spawn_env(&dirs)),
            }
            match verb(&call).as_str() {
                "verify-attestation" => assert_eq!(call.program, Program::Cosign),
                "pull" => {
                    assert_eq!(call.program, Program::Podman);
                    assert!(call.args.starts_with(&pulled), "{:?}", call.args);
                    assert!(!call.args.contains(&store.clone().into()));
                }
                _ => {
                    assert_eq!(call.program, Program::Podman);
                    assert!(call.args.starts_with(&roots.args()), "{:?}", call.args);
                    assert!(call.args.contains(&store.clone().into()), "{:?}", call.args);
                    assert!(call.args.contains(&"--cgroup-manager=cgroupfs".into()));
                }
            }
        }
        let mode = std::fs::metadata(&pull_tmp).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let conf = std::fs::read_to_string(&pull_conf).unwrap();
        let want = format!("image_copy_tmp_dir = \"{}\"\n", pull_tmp.display());
        assert!(conf.contains(&want), "{conf}");
        assert_eq!(
            conf.replace(&want, ""),
            crate::podman::conf::containers_conf(&b.podman.runtime)
        );
        assert!(conf.contains("runc = [\"/usr/sbin/runc\"]"), "{conf}");
        assert!(
            b.placed_at_pull.lock().unwrap().is_empty(),
            "nothing of the subject's is placed before the pull: {:?}",
            b.placed_at_pull.lock().unwrap()
        );
        for placed in ["env", "credentials", "stdin"] {
            assert!(b.dir().join(placed).exists(), "{placed}");
        }
        let copy = dirs.config.join("keys/0.cosign");
        assert_eq!(std::fs::read(&copy).unwrap(), KEY);
        assert!(b.dir().join(PAUSE_PID).parent().unwrap().is_dir());
        let policy = dirs.config.join(crate::podman::conf::POLICY_COSIGN);
        let want = format!("--signature-policy={}", policy.display());
        assert!(b.call("pull").args.contains(&want.into()));
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&policy).unwrap()).unwrap();
        assert_eq!(
            written["transports"]["docker"]["reg.example/rust"][0]["keyPaths"],
            serde_json::json!([copy])
        );
        assert!(b
            .call("verify-attestation")
            .args
            .contains(&copy.clone().into_os_string()));
        let start = b.exec.calls().pop().unwrap();
        let name = format!("maknae-{}", b.hex());
        assert!(start.args.ends_with(&[
            "start".into(),
            "--attach".into(),
            "--interactive".into(),
            name.clone().into()
        ]));
        let stdin = start.stdin.clone().unwrap();
        assert!(stdin.starts_with(b.dir()));
        assert_eq!(std::fs::read(&stdin).unwrap(), b"sentinel-807-stdin");
        assert_eq!(*b.seen_conf.lock().unwrap(), [(true, false)]);
        let create = &b.call("create").args;
        assert!(create.contains(&format!("--name={name}").into()));
        assert!(create.contains(&format!("--cgroup-parent={}", b.launch_cgroup()).into()));
        let volume = b
            .rig
            .state_dir()
            .join("state/volumes/task-0a1b/cargo_target");
        let mode = std::fs::metadata(&volume).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "the volume exists before create");
        let mut reached: Vec<PathBuf> = b
            .proc
            .reached()
            .into_iter()
            .filter(|(pid, _)| *pid == 4242)
            .map(|(_, p)| p)
            .collect();
        reached.sort();
        let mut want = vec![
            PathBuf::from(CONTAINER_HOME),
            PathBuf::from(CONTAINER_CREDENTIALS),
            PathBuf::from(RULESET_PATH),
            PathBuf::from(CONFINE_PATH),
            PathBuf::from("/tmp"),
            b.ws.clone(),
            b.ws.join(".env"),
        ];
        want.sort();
        assert_eq!(reached, want);
        assert_eq!(
            b.cgroup.calls()[..2],
            [
                CgroupCall::Child(b.launch_cgroup()),
                CgroupCall::Enable(
                    b.launch_cgroup(),
                    CONTROLLERS.iter().map(|c| c.to_string()).collect()
                ),
            ]
        );
        assert!(b.dir().is_dir(), "the launch directory lives while it runs");

        assert_eq!(running.wait().await, Ok(7));
        let verbs = b.verbs();
        assert_eq!(verbs[7..], ["inspect state", "rm"]);
        b.assert_ended();
        let conmon = format!("{}/{CONMON_CGROUP}", b.launch_cgroup());
        assert_eq!(
            b.cgroup.calls()[2..],
            [
                CgroupCall::Child(conmon.clone()),
                CgroupCall::Adopt(conmon, super::fake::FAKE_CONMON),
                CgroupCall::Signal(b.launch_cgroup(), Signal::Term),
                CgroupCall::Populated(b.launch_cgroup()),
                CgroupCall::Kill(b.launch_cgroup()),
                CgroupCall::Populated(b.launch_cgroup()),
                CgroupCall::RemoveSubtree(b.launch_cgroup()),
            ]
        );
        running.kill().await;
        assert_eq!(b.verbs().len(), 9, "a second end does nothing more");
    }

    #[tokio::test(start_paused = true)]
    async fn a_kill_ends_the_launch_without_reading_an_exit() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        let before = tokio::time::Instant::now();
        running.kill().await;
        assert!(
            before.elapsed() < POPULATED_POLL,
            "an emptied cgroup is not waited on"
        );
        assert_eq!(b.verbs()[7..], ["rm"]);
        assert_eq!(b.exec.kills(), 1, "the attached start is killed");
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn the_attach_takes_stdin_only_when_one_is_placed() {
        let b = bench();
        let r = b.request_full(&[], false, Vec::new(), false);
        let _running = b.start(&r).await.unwrap();
        let start = b.exec.calls().pop().unwrap();
        let name = format!("maknae-{}", b.hex());
        assert!(start
            .args
            .ends_with(&["start".into(), "--attach".into(), name.into()]));
        assert_eq!(start.stdin, None);
        assert!(!b.call("create").args.contains(&"--interactive".into()));
    }

    #[tokio::test(start_paused = true)]
    async fn the_exit_code_is_taken_only_from_a_container_that_ran_and_exited() {
        let cases = [
            ("exited false 7\n", Ok(7)),
            ("exited false 0\n", Ok(0)),
            ("created true 0\n", Err(rt(RuntimeStep::Start))),
            ("exited true 0\n", Err(rt(RuntimeStep::Start))),
            ("running false 0\n", Ok(UNKNOWN_EXIT)),
            ("stopped true 0\n", Err(rt(RuntimeStep::Start))),
            ("exited false x\n", Ok(UNKNOWN_EXIT)),
            ("exited false\n", Ok(UNKNOWN_EXIT)),
            ("\n", Ok(UNKNOWN_EXIT)),
        ];
        for (state, want) in cases {
            let b = bench();
            let r = b.request(&[], false);
            let mut running = b.start(&r).await.unwrap();
            *b.state.lock().unwrap() = state;
            assert_eq!(running.wait().await, want, "{state:?}");
            b.assert_ended();
        }
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        *b.pids.lock().unwrap() = vec![];
        *b.fail.lock().unwrap() = Some("inspect");
        assert_eq!(running.wait().await, Ok(UNKNOWN_EXIT));
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn the_exit_code_waits_out_the_stopped_state() {
        let reads = (EXIT_WINDOW.as_millis() / EXIT_POLL.as_millis()) as u32;
        for (stopped, want) in [(1, Ok(7)), (reads - 1, Ok(7)), (reads, Ok(UNKNOWN_EXIT))] {
            let b = bench();
            let r = b.request(&[], false);
            let mut running = b.start(&r).await.unwrap();
            *b.stopped_for.lock().unwrap() = stopped;
            let before = tokio::time::Instant::now();
            assert_eq!(running.wait().await, want, "{stopped}");
            let took = before.elapsed();
            assert!(took >= EXIT_POLL * stopped.min(reads - 1), "{stopped}");
            assert!(took < EXIT_WINDOW, "{stopped}: {took:?}");
            let asked = b
                .exec
                .calls()
                .iter()
                .filter(|c| format_of(c) == STATE)
                .count();
            assert_eq!(asked as u32, stopped.min(reads - 1) + 1, "{stopped}");
            b.assert_ended();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_deadline_bounds_every_read_of_the_exit() {
        let mut b = bench();
        let read = Duration::from_secs(3);
        b.podman.exec = Arc::new(b.exec.clone().delayed(read));
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        *b.stopped_for.lock().unwrap() = u32::MAX;
        let kills = b.exec.kills();
        assert_eq!(running.wait().await, Ok(UNKNOWN_EXIT));
        let asked = b
            .exec
            .calls()
            .iter()
            .filter(|c| format_of(c) == STATE)
            .count();
        assert_eq!(
            asked, 3,
            "reads end at 3.1 s, 6.2 s and 9.3 s; the fourth is cut at 10 s"
        );
        assert_eq!(b.exec.kills(), kills + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attach_that_ends_first_reads_the_state_before_any_signal() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        *b.state.lock().unwrap() = "running false 0\n";
        b.cgroup.set_populated(true);
        assert_eq!(running.wait().await, Ok(UNKNOWN_EXIT));
        assert_eq!(
            *b.state_at.lock().unwrap(),
            Some(4),
            "{:?}",
            b.cgroup.calls()
        );
        assert_eq!(
            b.cgroup.calls()[4],
            CgroupCall::Signal(b.launch_cgroup(), Signal::Term)
        );
        assert!(b
            .cgroup
            .calls()
            .contains(&CgroupCall::Kill(b.launch_cgroup())));
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn a_still_populated_cgroup_is_killed_after_the_grace() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.set_populated(true);
        let before = tokio::time::Instant::now();
        running.kill().await;
        assert!(before.elapsed() >= POPULATED_POLL * GRACE_POLLS);
        let polls = b
            .cgroup
            .calls()
            .iter()
            .filter(|c| matches!(c, CgroupCall::Populated(_)))
            .count();
        assert_eq!(polls, 100 + 1, "the grace, then one read after the kill");
        assert!(before.elapsed() < POPULATED_POLL * (GRACE_POLLS + 2));
        assert!(b
            .cgroup
            .calls()
            .contains(&CgroupCall::Kill(b.launch_cgroup())));
    }

    async fn refused<L: LaunchLayout>(b: &Bench<L>, r: &Request) -> TargetError {
        match b.start(r).await {
            Ok(_) => panic!("the launch started"),
            Err(e) => e,
        }
    }

    fn made(step: Step) -> (bool, bool, bool) {
        let at = |s: Step| STEPS.iter().position(|t| *t == s).unwrap();
        let i = at(step);
        (
            i > at(Step::Place),
            i > at(Step::Create),
            i > at(Step::Created),
        )
    }

    impl<L: LaunchLayout> Bench<L> {
        fn assert_made(&self, what: &str, (placed, created, cgroup): (bool, bool, bool)) {
            let rms = self.verbs().iter().filter(|v| *v == "rm").count();
            assert_eq!(rms, usize::from(created), "{what}: rm {:?}", self.verbs());
            let paused = match placed {
                true => vec![self.dir().join(PAUSE_PID)],
                false => vec![],
            };
            assert_eq!(self.proc.paused(), paused, "{what}: pause");
            assert!(!self.dir().exists(), "{what}: the launch directory is gone");
            let removed = self
                .cgroup
                .calls()
                .contains(&CgroupCall::RemoveSubtree(self.launch_cgroup()));
            assert_eq!(removed, cgroup, "{what}: cgroup {:?}", self.cgroup.calls());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_before_each_step_stops_without_starting() {
        for step in STEPS {
            let b = bench();
            let r = b.request(&[], true);
            let gate = Arc::clone(&b.gate);
            b.podman.switches.on(step, move || {
                gate.stop_all(LAUNCHER, LaunchSeq(1));
            });
            assert_eq!(refused(&b, &r).await, TargetError::Stopped, "{step:?}");
            assert!(!b.verbs().iter().any(|v| v == "start"), "{step:?}");
            b.assert_made(&format!("{step:?}"), made(step));
        }
        let b = bench();
        let r = b.request(&[], false);
        b.gate.stop_all(LAUNCHER, LaunchSeq(1));
        assert_eq!(refused(&b, &r).await, TargetError::Stopped);
        assert!(b.exec.calls().is_empty());
        assert!(!b.dir().exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_mistyped_parameter_refuses_rather_than_reading_as_absent() {
        let mask = format!("{}/**/*.pem", bench().ws.display());
        let cases: [(&str, WireAttr, TargetError); 2] = [
            ("workspace.mask", s(&mask), TargetError::Mask),
            (
                "credential.server",
                l(&["github.com"]),
                TargetError::Placement,
            ),
        ];
        for (key, value, want) in cases {
            let b = bench();
            let r = b.request(&[(key, value)], false);
            assert_eq!(refused(&b, &r).await, want, "{key}");
            assert!(!b.verbs().iter().any(|v| v == "create"), "{key}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_masks_are_walked_after_the_image_is_checked() {
        let b = bench();
        let r = b.request(&[("workspace.mask", l(&["[unclosed"]))], true);
        assert_eq!(refused(&b, &r).await, TargetError::Mask);
        assert_eq!(b.verbs(), ["pull", "verify-attestation"]);
        let at = |s: Step| STEPS.iter().position(|t| *t == s).unwrap();
        assert_eq!(at(Step::Walk), at(Step::Image) + 1);
        assert_eq!(at(Step::Network), at(Step::Walk) + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_during_a_runtime_call_kills_it() {
        let cases: [(&str, u64, &[&str], Step); 3] = [
            ("pull", 5, &[], Step::Image),
            ("attestation", 15, &["pull"], Step::Image),
            (
                "create",
                25,
                &["pull", "verify-attestation", "rm"],
                Step::Created,
            ),
        ];
        for (what, at, verbs, step) in cases {
            let b = bench_with(Duration::from_secs(10));
            let r = b.request(&[], false);
            let gate = Arc::clone(&b.gate);
            let cut = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(at)).await;
                gate.stop_all(LAUNCHER, LaunchSeq(1));
            });
            assert_eq!(refused(&b, &r).await, TargetError::Stopped, "{what}");
            cut.await.unwrap();
            assert_eq!(b.exec.kills(), 1, "the running {what} is killed");
            assert_eq!(b.verbs(), verbs, "{what}");
            b.assert_made(what, made(step));
        }
    }

    type Setup = fn(&Bench) -> Request;

    #[tokio::test(start_paused = true)]
    async fn a_failed_create_carries_podmans_stderr_capped_and_scrubbed() {
        let b = bench();
        let mut said = vec![b'w'; 2000];
        said.extend_from_slice(b"Error: \x1b[1msentinel-831\x07 create failed\n");
        b.printed
            .lock()
            .unwrap()
            .push(("create", Vec::new(), said.clone()));
        *b.fail.lock().unwrap() = Some("create");
        let r = b.request(&[], true);
        let TargetError::Runtime { step, stderr } = refused(&b, &r).await else {
            panic!("not a runtime refusal");
        };
        assert_eq!(step, RuntimeStep::Create);
        assert_eq!(stderr, ReportText::from_tail(&said));
        assert_eq!(stderr.as_str().len(), 512);
        assert!(stderr
            .as_str()
            .ends_with("Error: \u{fffd}[1msentinel-831\u{fffd} create failed\u{fffd}"));
        assert!(!stderr.as_str().chars().any(char::is_control));
        b.assert_made("create", made(Step::Created));
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_text_keeps_the_last_512_bytes() {
        let b = bench();
        let mut said = vec![b'a'; 600];
        said.extend_from_slice(&[0x01; 20]);
        said.extend_from_slice(b"end");
        b.printed.lock().unwrap().push(("init", Vec::new(), said));
        *b.fail.lock().unwrap() = Some("init");
        let r = b.request(&[], true);
        let want = format!("{}{}end", "a".repeat(449), "\u{fffd}".repeat(20));
        assert_eq!(
            refused(&b, &r).await,
            TargetError::Runtime {
                step: RuntimeStep::Init,
                stderr: ReportText::from_tail(want.as_bytes()),
            }
        );
        assert_eq!(want.len(), 512);
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_text_is_screened_before_its_tail_is_cut() {
        use maknae_proto::component::REPORT_TEXT_MAX;
        let b = bench();
        let mut said = vec![b'b'; 100];
        said.extend_from_slice(TOKEN);
        said.extend_from_slice(&[b'y'; REPORT_TEXT_MAX - 4]);
        b.printed.lock().unwrap().push(("create", Vec::new(), said));
        *b.fail.lock().unwrap() = Some("create");
        let r = b.request(&[], true);
        let want = format!("ted>{}", "y".repeat(REPORT_TEXT_MAX - 4));
        assert!(!want.contains("oken"));
        assert_eq!(
            refused(&b, &r).await,
            TargetError::Runtime {
                step: RuntimeStep::Create,
                stderr: ReportText::from_tail(want.as_bytes()),
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_credential_in_a_placed_file_never_reaches_the_runtime_text() {
        let b = bench();
        *b.echo.lock().unwrap() = Some("create");
        *b.fail.lock().unwrap() = Some("create");
        let r = b.request(&[], true);
        let TargetError::Runtime { step, stderr } = refused(&b, &r).await else {
            panic!("not a runtime refusal");
        };
        assert_eq!(step, RuntimeStep::Create);
        let token = std::str::from_utf8(TOKEN).unwrap();
        assert!(stderr.as_str().contains("credentials"), "{stderr}");
        assert!(!stderr.as_str().contains(token), "{stderr}");
        let argv = b.call("create").args;
        assert!(argv.iter().all(|a| !a.to_string_lossy().contains(token)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_tools_output_is_read_from_both_pipes_and_kept_only_for_an_exit() {
        let b = bench();
        b.printed.lock().unwrap().push((
            "start",
            b"sentinel-767-out".to_vec(),
            b"sentinel-767-err".to_vec(),
        ));
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(running.wait().await, Ok(7));
        let output = running.output();
        assert_eq!(output.stdout.as_slice(), b"sentinel-767-out");
        assert_eq!(output.stderr.as_slice(), b"sentinel-767-err");
        assert!(!output.cut);
        assert_eq!(
            output.stdout.capacity(),
            maknae_launch_gate::TOOL_OUTPUT_MAX
        );
        assert_eq!(running.output(), ToolOutput::empty());

        let b = bench();
        b.printed
            .lock()
            .unwrap()
            .push(("start", b"sentinel-767-out".to_vec(), Vec::new()));
        *b.state.lock().unwrap() = "created true 0\n";
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(running.wait().await, Err(rt(RuntimeStep::Start)));
        assert_eq!(running.output(), ToolOutput::empty());

        let b = bench();
        b.printed
            .lock()
            .unwrap()
            .push(("start", b"sentinel-767-out".to_vec(), Vec::new()));
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        running.kill().await;
        assert_eq!(running.output(), ToolOutput::empty());
    }

    #[tokio::test(start_paused = true)]
    async fn readers_that_never_end_share_one_window_and_cut_the_capture() {
        let (stdout, _held_out) = tokio::io::duplex(64);
        let (stderr, _held_err) = tokio::io::duplex(64);
        let mut capture = Capture::reading(Box::new(stdout), Box::new(stderr));
        let at = tokio::time::Instant::now();
        capture.drained().await;
        assert!(at.elapsed() >= EXIT_WINDOW, "{:?}", at.elapsed());
        assert!(at.elapsed() < EXIT_WINDOW * 2, "{:?}", at.elapsed());
        assert!(capture.taken().cut);
        let mut ended = Capture::reading(
            Box::new(io::Cursor::new(b"sentinel-767-out".to_vec())),
            Box::new(io::Cursor::new(Vec::new())),
        );
        ended.drained().await;
        let output = ended.taken();
        assert!(!output.cut);
        assert_eq!(output.stdout.as_slice(), b"sentinel-767-out");
    }

    struct Failing;

    impl tokio::io::AsyncRead for Failing {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::Error::other("sentinel-767-read")))
        }
    }

    #[tokio::test]
    async fn a_capture_whose_read_fails_is_cut() {
        use tokio::io::AsyncReadExt;
        for failing_stdout in [true, false] {
            let partial = || io::Cursor::new(b"sentinel-767-part".to_vec()).chain(Failing);
            let whole = || io::Cursor::new(Vec::new());
            let mut capture = match failing_stdout {
                true => Capture::reading(Box::new(partial()), Box::new(whole())),
                false => Capture::reading(Box::new(whole()), Box::new(partial())),
            };
            capture.drained().await;
            let output = capture.taken();
            assert!(output.cut, "{failing_stdout}");
            let read = match failing_stdout {
                true => output.stdout.as_slice(),
                false => output.stderr.as_slice(),
            };
            assert_eq!(read, b"sentinel-767-part");
        }
    }

    #[tokio::test]
    async fn a_dropped_capture_stops_reading_and_frees_its_buffer() {
        let (stdout, _held_out) = tokio::io::duplex(64);
        let (stderr, _held_err) = tokio::io::duplex(64);
        let capture = Capture::reading(Box::new(stdout), Box::new(stderr));
        let output = Arc::downgrade(&capture.output);
        drop(capture);
        for _ in 0..100 {
            if output.upgrade().is_none() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("a reader still holds the capture");
    }

    #[tokio::test]
    async fn a_tool_that_fills_both_streams_is_cut_and_drained() {
        let b = bench();
        let flood = vec![b'f'; 2 << 20];
        b.printed
            .lock()
            .unwrap()
            .push(("start", flood.clone(), flood));
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(running.wait().await, Ok(7));
        let output = running.output();
        assert!(output.cut);
        assert_eq!(
            output.stdout.len() + output.stderr.len(),
            maknae_launch_gate::TOOL_OUTPUT_MAX
        );
        assert_eq!(
            output.stdout.capacity(),
            maknae_launch_gate::TOOL_OUTPUT_MAX
        );
        assert_eq!(
            output.stderr.capacity(),
            maknae_launch_gate::TOOL_OUTPUT_MAX
        );
    }

    #[tokio::test(start_paused = true)]
    async fn start_cleans_up_when_a_later_step_fails() {
        let cases: [(&str, Setup, TargetError, Step); 18] = [
            (
                "drop-in",
                |b| {
                    let drop_ins = b.rig.state_dir().join("drop-ins");
                    std::fs::create_dir(&drop_ins).unwrap();
                    std::fs::write(
                        drop_ins.join("50-search.conf"),
                        "unqualified-search-registries = [\"docker.io\"]\n",
                    )
                    .unwrap();
                    b.request(&[], true)
                },
                rt(RuntimeStep::DropIn),
                Step::DropIn,
            ),
            (
                "walk",
                |b| b.request(&[("workspace.mask", l(&["[unclosed"]))], true),
                TargetError::Mask,
                Step::Walk,
            ),
            (
                "configure",
                |b| {
                    let config = b.dir().join(CONFIG_DIR);
                    b.podman.switches.on(Step::Configure, move || {
                        std::fs::write(config, b"sentinel-807").unwrap();
                    });
                    b.request(&[], true)
                },
                rt(RuntimeStep::Configure),
                Step::Configure,
            ),
            (
                "key file",
                |b| {
                    std::fs::remove_file(b.keys.join("site.pub")).unwrap();
                    b.request(&[], true)
                },
                TargetError::Image,
                Step::Image,
            ),
            (
                "image ref",
                |b| b.request(&[("image.ref", s("reg.example/rust:latest"))], true),
                TargetError::Render,
                Step::Image,
            ),
            (
                "pull",
                |b| {
                    *b.fail.lock().unwrap() = Some("pull");
                    b.request(&[], true)
                },
                TargetError::Image,
                Step::Image,
            ),
            (
                "attestation",
                |b| {
                    *b.fail.lock().unwrap() = Some("verify-attestation");
                    b.request(&[], true)
                },
                TargetError::Image,
                Step::Image,
            ),
            (
                "inputs",
                |b| {
                    let stdin = b.dir().join("stdin");
                    b.podman.switches.on(Step::Inputs, move || {
                        std::fs::write(stdin, b"sentinel-807").unwrap();
                    });
                    b.request(&[], true)
                },
                TargetError::Placement,
                Step::Inputs,
            ),
            (
                "render",
                |b| b.request(&[("isolation", s("vm"))], true),
                TargetError::Render,
                Step::Render,
            ),
            (
                "volumes",
                |b| {
                    let volumes = b.rig.state_dir().join("state/volumes");
                    std::fs::write(volumes.join("task-0a1b"), b"sentinel-807").unwrap();
                    b.request(&[], true)
                },
                rt(RuntimeStep::Volumes),
                Step::Volumes,
            ),
            (
                "create",
                |b| {
                    *b.fail.lock().unwrap() = Some("create");
                    b.request(&[], true)
                },
                rt(RuntimeStep::Create),
                Step::Created,
            ),
            (
                "cgroup child",
                |b| {
                    b.cgroup.fail(CgroupOp::Child);
                    b.request(&[], true)
                },
                rt(RuntimeStep::Cgroup),
                Step::Created,
            ),
            (
                "enable controllers",
                |b| {
                    b.cgroup.fail(CgroupOp::Enable);
                    b.request(&[], true)
                },
                rt(RuntimeStep::Cgroup),
                Step::Enable,
            ),
            (
                "init",
                |b| {
                    *b.fail.lock().unwrap() = Some("init");
                    b.request(&[], true)
                },
                rt(RuntimeStep::Init),
                Step::Init,
            ),
            (
                "pid",
                |b| {
                    *b.fail.lock().unwrap() = Some("inspect");
                    b.request(&[], true)
                },
                rt(RuntimeStep::Inspect),
                Step::Pid,
            ),
            (
                "reach",
                |b| {
                    b.overrides
                        .lock()
                        .unwrap()
                        .insert(CONTAINER_HOME.into(), b.ws.join("absent"));
                    b.request(&[], true)
                },
                TargetError::Mount,
                Step::Pid,
            ),
            (
                "pid re-read",
                |b| {
                    *b.pids.lock().unwrap() = vec![PID, "4243\n"];
                    b.request(&[], true)
                },
                TargetError::Mount,
                Step::Pid,
            ),
            (
                "start",
                |b| {
                    *b.fail.lock().unwrap() = Some("start");
                    b.request(&[], true)
                },
                rt(RuntimeStep::Start),
                Step::Start,
            ),
        ];
        for (what, setup, error, at) in cases {
            let b = bench();
            let r = setup(&b);
            assert_eq!(refused(&b, &r).await, error, "{what}");
            b.assert_made(what, made(at));
        }
    }

    #[test]
    fn places_sweep_the_pull_staging_directory() {
        let rig = rig();
        let runtime = rig.work_dir("runtime");
        let state = rig.work_dir("state");
        let stale = state.join(PULL_TMP);
        std::fs::create_dir_all(stale.join("container_images_storage1")).unwrap();
        std::fs::write(
            stale.join("container_images_storage1/blob"),
            b"sentinel-807-layer",
        )
        .unwrap();
        let places = Places::open(&private(&runtime), &runtime, &private(&state), &state).unwrap();
        assert_eq!(places.pull_tmp, stale);
        assert_eq!(std::fs::read_dir(&stale).unwrap().count(), 0);
        let mode = std::fs::metadata(&stale).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn a_pull_staging_directory_that_cannot_be_wiped_refuses_the_start() {
        let rig = rig();
        let runtime = rig.work_dir("runtime");
        let state = rig.work_dir("state");
        let locked = state.join(PULL_TMP).join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("blob"), b"sentinel-807-layer").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        let opened = Places::open(&private(&runtime), &runtime, &private(&state), &state);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(
                &opened,
                Err(PlacementError::Io(IoError::Io { path, kind: IoKind::DirectoryNotEmpty }))
                    if *path == state.join(PULL_TMP)
            ),
            "{:?}",
            opened.map(drop)
        );
        assert!(locked.join("blob").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_spawn_that_fails_is_a_runtime_refusal() {
        let b = bench();
        let r = b.request(&[], false);
        *b.pids.lock().unwrap() = vec![PID, "x\n"];
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Inspect));
        b.assert_ended();
        let b = bench();
        let r = b.request(&[], false);
        *b.pids.lock().unwrap() = vec!["0\n"];
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Inspect));
    }

    #[tokio::test(start_paused = true)]
    async fn a_registry_drop_in_refuses_before_anything_is_placed() {
        let b = bench();
        let drop_ins = b.rig.state_dir().join("drop-ins");
        std::fs::create_dir(&drop_ins).unwrap();
        std::fs::write(
            drop_ins.join("50-search.conf"),
            "unqualified-search-registries = [\"docker.io\"]\n",
        )
        .unwrap();
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::DropIn));
        assert!(b.exec.calls().is_empty());
        assert!(!b.dir().exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_mount_mismatch_removes_the_container_and_refuses() {
        type Swap = fn(&Bench) -> (PathBuf, PathBuf);
        type Mounted = fn() -> BTreeSet<u64>;
        let unmounted: Mounted = stand_in_unmounted;
        let cases: [(&str, Swap, Mounted); 10] = [
            (
                "ruleset",
                |b| (RULESET_PATH.into(), b.ws.join(".env")),
                unmounted,
            ),
            (
                "confine",
                |b| (CONFINE_PATH.into(), b.ws.join(".env")),
                unmounted,
            ),
            (
                "workspace",
                |b| (b.ws.clone(), b.rig.work_dir("elsewhere")),
                unmounted,
            ),
            (
                "credentials",
                |b| (CONTAINER_CREDENTIALS.into(), b.ws.clone()),
                unmounted,
            ),
            ("home", |b| (CONTAINER_HOME.into(), b.ws.clone()), unmounted),
            ("tmp", |b| ("/tmp".into(), b.ws.clone()), unmounted),
            (
                "home not tmpfs",
                |_| (CONTAINER_HOME.into(), "/proc".into()),
                BTreeSet::new,
            ),
            (
                "tmp not tmpfs",
                |_| ("/tmp".into(), "/proc".into()),
                BTreeSet::new,
            ),
            (
                "a tmpfs the helper holds",
                |_| (CONTAINER_HOME.into(), "/dev/shm".into()),
                || [shm()].into(),
            ),
            (
                "one tmpfs at both",
                |_| ("/tmp".into(), "/dev/shm".into()),
                unmounted,
            ),
        ];
        for (what, swap, mounted) in cases {
            let b = bench();
            b.proc.set_mount_devices(mounted());
            let r = b.request(&[], true);
            let (at, to) = swap(&b);
            b.overrides.lock().unwrap().insert(at, to);
            assert_eq!(refused(&b, &r).await, TargetError::Mount, "{what}");
            assert!(!b.verbs().iter().any(|v| v == "start"), "{what}");
            b.assert_ended();
        }
    }

    fn said_for(hex: &str) -> Vec<String> {
        SAID.lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(hex) || l.contains("Landlock"))
            .cloned()
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn recorded_mode_is_journalled_by_the_helper() {
        let mut b = bench();
        b.id = 81;
        b.podman.landlock_abi = || Ok(0);
        b.site().landlock = LandlockMode::Recorded;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let line = format!(
            "maknae-launch: launch {}: runtime.landlock is recorded: this kernel's Landlock ABI 0 lacks landlock, so the tool runs without it and what follows it",
            b.hex()
        );
        assert!(
            said_for(&b.hex()).contains(&line),
            "{:?}",
            said_for(&b.hex())
        );
        let placed = std::fs::read(b.dir().join(RULESET_FILE)).unwrap();
        assert_eq!(
            maknae_confine::decode(&placed).unwrap().landlock,
            LandlockMode::Recorded
        );
        assert!(b.verbs().iter().any(|v| v == "start"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_kernel_with_every_feature_journals_nothing() {
        let mut b = bench();
        b.id = 82;
        b.site().landlock = LandlockMode::Recorded;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let hex = b.hex();
        assert!(
            !SAID.lock().unwrap().iter().any(|l| l.contains(&hex)),
            "{:?}",
            said_for(&hex)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_kernel_lacking_a_required_feature_refuses_before_anything_runs() {
        type Abi = fn() -> io::Result<u32>;
        let cases: [(Abi, u32, &str); 2] = [(|| Ok(0), 0, "landlock"), (|| Ok(5), 5, "scoping")];
        for (stub, abi, feature) in cases {
            let mut b = bench();
            b.id = 83;
            b.podman.landlock_abi = stub;
            let r = b.request(&[], true);
            assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Ruleset), "{abi}");
            assert_eq!(b.exec.calls(), [], "{abi}");
            assert!(!b.dir().exists(), "{abi}");
            let line = format!("maknae-launch: launch {} refused: this kernel's Landlock ABI {abi} lacks {feature}, which the ruleset requires", b.hex());
            assert!(SAID.lock().unwrap().contains(&line), "{line}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_landlock_abi_refuses() {
        let mut b = bench();
        b.id = 84;
        b.podman.landlock_abi = || Err(io::Error::other("sentinel-811-abi"));
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Ruleset));
        assert_eq!(b.exec.calls(), []);
        let line = format!(
            "maknae-launch: launch {} refused: the kernel's Landlock ABI cannot be read: sentinel-811-abi",
            b.hex()
        );
        assert!(SAID.lock().unwrap().contains(&line), "{line}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_ruleset_is_placed_read_only_and_bound_under_maknae() {
        for (proxied, ports) in [(false, vec![]), (true, vec![RELAY_PORT])] {
            let mut b = bench();
            b.id = 85;
            let via: &[(&str, WireAttr)] = match proxied {
                true => &[(tool_launch::NETWORK_VIA, WireAttr::Str(VIA_PROXY.into()))],
                false => &[],
            };
            let r = b.request(via, false);
            let _running = b.start(&r).await.unwrap();
            let at = b.dir().join(RULESET_FILE);
            assert_eq!(
                std::fs::metadata(&at).unwrap().permissions().mode() & 0o777,
                0o400
            );
            let placed = maknae_confine::decode(&std::fs::read(&at).unwrap()).unwrap();
            let want = RulesetSpec {
                abi_floor: 6,
                ..compile(&r.signed, LandlockMode::Required, proxied, None).unwrap()
            };
            assert_eq!(placed, want);
            assert_eq!(placed.tcp_connect, ports);
            let create = b.call("create").args;
            let mounts = mounts_of(&create);
            assert_eq!(mounts[Path::new(RULESET_PATH)], at);
            assert_eq!(mounts[Path::new(CONFINE_PATH)], b.podman.confine);
            assert!(create.contains(&OsString::from("--entrypoint=/.maknae/maknae-confine")));
        }
    }

    /// The descriptor the bench's `init` was passed, which a test writes as `maknae-confine`.
    fn status_writer(b: &Bench) -> std::fs::File {
        let mut passes = b.exec.passes();
        assert_eq!(passes.len(), 1);
        std::fs::File::from(passes.remove(0).1)
    }

    #[tokio::test(start_paused = true)]
    async fn init_is_given_the_write_end_and_listen_fds() {
        let mut b = bench();
        b.id = 88;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let passes = b.exec.passes();
        let passed: Vec<String> = passes.iter().map(|(spec, _)| verb(spec)).collect();
        assert_eq!(passed, ["init"]);
        let (init, write) = &passes[0];
        let listen: Vec<_> = init
            .env
            .iter()
            .filter(|(k, _)| k.starts_with("LISTEN_"))
            .collect();
        assert_eq!(listen, [&("LISTEN_FDS", OsString::from("1"))]);
        let fd = std::os::fd::AsRawFd::as_raw_fd(write);
        let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
        assert!(link.to_string_lossy().starts_with("pipe:"), "{link:?}");
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let flags = info.lines().find_map(|l| l.strip_prefix("flags:")).unwrap();
        assert_eq!(
            u32::from_str_radix(flags.trim(), 8).unwrap() & 0o3,
            0o1,
            "{info}"
        );
        for spec in b.exec.calls() {
            if verb(&spec) != "init" {
                assert!(
                    !spec.env.iter().any(|(k, _)| k.starts_with("LISTEN_")),
                    "{}",
                    verb(&spec)
                );
            }
        }
        let create = b.call("create").args;
        assert!(!create
            .iter()
            .any(|a| a.to_string_lossy().contains("/.maknae/status")));
    }

    #[tokio::test(start_paused = true)]
    async fn exit_122_with_a_class_byte_ends_not_started_confine() {
        for (id, byte, class) in [(92, CONFINE_SPEC, "spec"), (93, CONFINE_MISSING, "missing")] {
            let mut b = bench();
            b.id = id;
            b.printed.lock().unwrap().push((
                "start",
                Vec::new(),
                b"maknae-confine: sentinel-881-why sentinel-807-token\n".to_vec(),
            ));
            let r = b.request(&[], true);
            let mut running = b.start(&r).await.unwrap();
            io::Write::write_all(&mut status_writer(&b), &[byte]).unwrap();
            *b.state.lock().unwrap() = "exited false 122\n";
            let got = running.wait().await;
            assert_eq!(
                got,
                Err(TargetError::Confine {
                    reason: ReportText::scrub(class.as_bytes())
                }),
                "{class}"
            );
            assert_eq!(
                got.unwrap_err().exit(),
                LaunchExit::NotStarted(LaunchRefusalCode::Confine)
            );
            assert_eq!(running.output(), ToolOutput::empty());
            b.assert_ended();
            let hex = b.hex();
            let said: Vec<String> = SAID
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains(&hex))
                .cloned()
                .collect();
            assert_eq!(
                said,
                [format!(
                    "maknae-launch: launch {hex}: maknae-confine refused to start the tool ({class}): maknae-confine: sentinel-881-why <redacted>"
                )]
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_class_byte_is_a_refusal_whatever_the_exit_says() {
        for (id, state, fail) in [
            (94, "exited false 7\n", None),
            (95, "exited false 122\n", Some("inspect")),
            (96, "exited true 137\n", None),
        ] {
            let mut b = bench();
            b.id = id;
            let r = b.request(&[], false);
            let mut running = b.start(&r).await.unwrap();
            io::Write::write_all(&mut status_writer(&b), &[CONFINE_SPEC]).unwrap();
            *b.state.lock().unwrap() = state;
            if fail.is_some() {
                *b.pids.lock().unwrap() = vec![];
                *b.fail.lock().unwrap() = fail;
            }
            assert_eq!(
                running.wait().await,
                Err(TargetError::Confine {
                    reason: ReportText::scrub(b"spec")
                }),
                "{state:?} {fail:?}"
            );
            b.assert_ended();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn exit_122_with_an_empty_pipe_is_the_tools_own_exit() {
        let mut b = bench();
        b.id = 89;
        b.printed.lock().unwrap().push((
            "start",
            Vec::new(),
            b"sentinel-881-the-tools-own\n".to_vec(),
        ));
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        drop(status_writer(&b));
        *b.state.lock().unwrap() = "exited false 122\n";
        assert_eq!(running.wait().await, Ok(122));
        assert_eq!(
            running.output().stderr.as_slice(),
            b"sentinel-881-the-tools-own\n"
        );
        b.assert_ended();
        let hex = b.hex();
        assert!(!SAID.lock().unwrap().iter().any(|l| l.contains(&hex)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_byte_no_class_names_is_a_refusal_of_its_own_class() {
        let mut b = bench();
        b.id = 90;
        b.printed
            .lock()
            .unwrap()
            .push(("start", Vec::new(), b"sentinel-881-unnamed\n".to_vec()));
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        io::Write::write_all(&mut status_writer(&b), b"x").unwrap();
        *b.state.lock().unwrap() = "exited false 0\n";
        assert_eq!(
            running.wait().await,
            Err(TargetError::Confine {
                reason: ReportText::scrub(b"unknown")
            })
        );
        b.assert_ended();
        let hex = b.hex();
        let said: Vec<String> = SAID
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(&hex))
            .cloned()
            .collect();
        assert_eq!(
            said,
            [format!(
                "maknae-launch: launch {hex}: maknae-confine refused to start the tool (unknown): sentinel-881-unnamed"
            )]
        );
    }

    #[test]
    fn the_reader_returns_while_the_write_end_is_still_held() {
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut b = bench();
                b.id = 91;
                let r = b.request(&[], false);
                let mut running = b.start(&r).await.unwrap();
                let held = status_writer(&b);
                *b.state.lock().unwrap() = "exited false 122\n";
                tx.send(running.wait().await).unwrap();
                b.assert_ended();
                drop(held);
            });
        });
        let got = rx.recv_timeout(Duration::from_secs(30));
        assert_eq!(
            got,
            Ok(Ok(122)),
            "the read waited for the write end to close"
        );
        reader.join().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_placed_ruleset_carries_the_abi_the_helper_planned_on() {
        let mut b = bench();
        b.id = 86;
        b.podman.landlock_abi = || Ok(3);
        b.site().landlock = LandlockMode::Recorded;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let placed = maknae_confine::decode(&std::fs::read(b.dir().join(RULESET_FILE)).unwrap());
        assert_eq!(placed.unwrap().abi_floor, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn an_oversized_ruleset_refuses_before_anything_runs() {
        let mut b = bench();
        b.id = 87;
        let paths: Vec<String> = (0..1200)
            .map(|i| format!("/sentinel-811-eph-{i:04}-{}", "e".repeat(40)))
            .collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let r = b.request(&[(tool_launch::EPHEMERAL_PATH, l(&paths))], false);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Ruleset));
        assert_eq!(b.exec.calls(), []);
        assert!(!b.dir().exists());
        let prefix = format!("maknae-launch: launch {} refused: the ruleset is ", b.hex());
        let said = said_for(&b.hex());
        let line = said.iter().find(|l| l.starts_with(&prefix));
        assert!(
            line.is_some_and(|l| l.ends_with("bytes; the most is 65536")),
            "{said:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_mount_table_is_a_runtime_refusal() {
        let b = bench();
        b.proc.fail_mount_devices();
        let r = b.request(&[], true);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Inspect));
        assert!(!b.verbs().iter().any(|v| v == "start"));
        b.assert_ended();
        let line = format!(
            "maknae-launch: launch {} refused: the mount table cannot be read: sentinel-823-mountinfo",
            b.hex()
        );
        assert!(SAID.lock().unwrap().contains(&line), "{line}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_process_without_the_status_pipe_at_3_does_not_start() {
        let b = bench();
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(b.proc.checked_3(), [4242]);
        running.kill().await;
        b.assert_ended();
        for (held, why) in [
            (Some(false), "is not its status pipe"),
            (None, "cannot be read: sentinel-881-fd3"),
        ] {
            let b = bench();
            b.proc.set_at_3(held);
            let r = b.request(&[], true);
            assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Init));
            assert!(b.verbs().iter().any(|v| v == "init"));
            assert!(!b.verbs().iter().any(|v| v == "start"));
            b.assert_ended();
            let line = format!(
                "maknae-launch: launch {} refused: descriptor 3 of its first process {why}",
                b.hex()
            );
            assert!(SAID.lock().unwrap().contains(&line), "{line}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unmasked_target_after_init_refuses() {
        let b = bench();
        let r = b.request(&[], false);
        b.overrides
            .lock()
            .unwrap()
            .insert(b.ws.join(".env"), b.ws.join(".env"));
        assert_eq!(refused(&b, &r).await, TargetError::Mount);
        b.assert_ended();
        let b = bench();
        let r = b.request(&[], false);
        let dir = b.dir();
        b.overrides
            .lock()
            .unwrap()
            .insert(b.ws.join(".env"), dir.join(EMPTY_DIR));
        assert_eq!(
            refused(&b, &r).await,
            TargetError::Mount,
            "a file masked by a dir"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_mask_ancestor_replaced_after_the_walk_refuses() {
        for swapped in [true, false] {
            let b = bench();
            std::fs::create_dir_all(b.ws.join("a/b")).unwrap();
            std::fs::write(b.ws.join("a/b/secret"), b"sentinel-807-secret").unwrap();
            let mask = format!("{}/a/b/secret", b.ws.display());
            let r = b.request(&[("workspace.mask", l(&[&mask]))], false);
            if swapped {
                b.overrides
                    .lock()
                    .unwrap()
                    .insert(b.ws.join("a/b"), b.rig.work_dir("fresh"));
                assert_eq!(refused(&b, &r).await, TargetError::Mount);
                b.assert_ended();
            } else {
                b.start(&r).await.unwrap();
                let reached: Vec<PathBuf> = b.proc.reached().into_iter().map(|(_, p)| p).collect();
                for up in ["a", "a/b"] {
                    assert!(reached.contains(&b.ws.join(up)), "{up}");
                }
            }
        }
    }

    impl<L: LaunchLayout> Bench<L> {
        async fn masks_of(&self, pattern: &str) -> Result<MaskSet, TargetError> {
            let mask = format!("{}/{pattern}", self.ws.display());
            let r = self.request(&[("workspace.mask", l(&[&mask]))], false);
            self.podman
                .masks(&LaunchRequest {
                    admitted: &r.admitted,
                    signed: &r.signed,
                    credentials: &r.credentials,
                    inputs: &r.inputs,
                    workspace: Some(&r.workspace),
                })
                .await
        }
    }

    fn not_utf8(name: &[u8]) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(name))
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_name_that_is_not_utf8_under_a_mask_refuses() {
        let b = bench();
        let key = not_utf8(b"key\xff.pem");
        std::fs::write(b.ws.join(&key), b"sentinel-807-key").unwrap();
        std::fs::write(b.ws.join("plain.txt"), b"sentinel-807-plain").unwrap();
        assert_eq!(b.masks_of("**/*.pem").await, Err(TargetError::Mask));
        let b = bench();
        std::fs::write(b.ws.join(&key), b"sentinel-807-key").unwrap();
        assert_eq!(
            b.masks_of("**/*.txt").await,
            Err(TargetError::Mask),
            "a name no pattern can be evaluated against counts as a match"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_directory_name_that_is_not_utf8_refuses_the_launch() {
        let b = bench();
        let dir = not_utf8(b"d\xff");
        std::fs::create_dir_all(b.ws.join(&dir)).unwrap();
        std::fs::write(b.ws.join(&dir).join("key.pem"), b"sentinel-807-key").unwrap();
        let mask = format!("{}/**/*.pem", b.ws.display());
        let r = b.request(&[("workspace.mask", l(&[&mask]))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Mask);
        assert!(!b.verbs().iter().any(|v| v == "create"));
        assert!(!b.dir().exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_name_that_is_not_utf8_refuses_as_a_masked_link() {
        let b = bench();
        std::fs::write(b.ws.join("key.pem"), b"sentinel-807-key").unwrap();
        std::os::unix::fs::symlink("key.pem", b.ws.join(not_utf8(b"alias\xff.pem"))).unwrap();
        let mask = format!("{}/**/*.pem", b.ws.display());
        let r = b.request(&[("workspace.mask", l(&[&mask]))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Mask);
        assert!(!b.verbs().iter().any(|v| v == "create"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_signed_workspace_without_its_descriptor_is_refused() {
        let b = bench();
        let r = b.request(&[], false);
        let masks = b
            .podman
            .masks(&LaunchRequest {
                admitted: &r.admitted,
                signed: &r.signed,
                credentials: &r.credentials,
                inputs: &r.inputs,
                workspace: None,
            })
            .await;
        assert_eq!(masks, Err(TargetError::Mask));
    }

    #[test]
    fn a_rootless_workspace_check_refuses_a_signed_workspace_without_its_descriptor() {
        let b = bench();
        let r = b.request(&[], false);
        let mut unsigned = r.signed.clone();
        unsigned.params.remove(tool_launch::WORKSPACE_ROOT);
        let req = |signed, workspace| LaunchRequest {
            admitted: &r.admitted,
            signed,
            credentials: &r.credentials,
            inputs: &r.inputs,
            workspace,
        };
        assert_eq!(
            b.podman.workspace_held(&req(&r.signed, None)),
            Err(TargetError::Render)
        );
        assert_eq!(
            b.podman.workspace_held(&req(&r.signed, Some(&r.workspace))),
            Ok(())
        );
        assert_eq!(b.podman.workspace_held(&req(&unsigned, None)), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_signed_input_file_is_placed_under_its_digest() {
        let b = bench();
        let body = b"sentinel-807-input";
        let digest = hex_of(&maknae_crypto::sha256(body));
        let r = b.request_with(
            &[
                ("files.path", l(&["/run/maknae/slots/body"])),
                ("files.sha256", l(&[&digest])),
            ],
            false,
            vec![(
                "/run/maknae/slots/body".into(),
                Zeroizing::new(body.to_vec()),
            )],
        );
        let _running = b.start(&r).await.unwrap();
        let placed = b.dir().join("inputs").join(&digest);
        assert_eq!(std::fs::read(&placed).unwrap(), body);
        let want = format!(
            "--volume={}:/run/maknae/slots/body:ro,noexec,nosuid,nodev",
            placed.display()
        );
        assert!(b.call("create").args.contains(&want.into()));
    }

    #[tokio::test(start_paused = true)]
    async fn an_input_file_the_obligation_does_not_name_is_never_placed() {
        let b = bench();
        let r = b.request(&[], false);
        let body = || Zeroizing::new(b"sentinel-807-input".to_vec());
        let unnamed = LaunchInputs {
            stdin: None,
            files: vec![("/run/maknae/slots/other".into(), body())],
        };
        let mut undigested = r.signed.clone();
        undigested
            .params
            .insert("files.path".into(), l(&["/run/maknae/slots/body"]));
        let named = LaunchInputs {
            stdin: None,
            files: vec![("/run/maknae/slots/body".into(), body())],
        };
        let mut bad_digest = undigested.clone();
        bad_digest
            .params
            .insert("files.sha256".into(), l(&["NOT-SHA-256"]));
        for (signed, inputs) in [
            (&r.signed, &unnamed),
            (&undigested, &named),
            (&bad_digest, &named),
        ] {
            let placed = b.podman.place(
                &b.hex(),
                &LaunchRequest {
                    admitted: &r.admitted,
                    signed,
                    credentials: &r.credentials,
                    inputs,
                    workspace: None,
                },
            );
            assert!(matches!(placed, Err(TargetError::Placement)));
        }
        assert!(!b.dir().exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_test_pause_holds_the_launch_at_its_step_only() {
        for (step, done) in [(Step::Image, 0), (Step::Render, 2), (Step::Created, 3)] {
            let b = Arc::new(bench());
            let pause = b.podman.switches.pause_at(step);
            let started = {
                let b = Arc::clone(&b);
                tokio::spawn(async move {
                    let r = b.request(&[], false);
                    b.start(&r).await.map(drop)
                })
            };
            let pause = tokio::task::spawn_blocking(move || {
                pause.reached.recv_timeout(Duration::from_secs(5)).unwrap();
                pause
            })
            .await
            .unwrap();
            assert_eq!(b.exec.calls().len(), done, "{step:?}");
            pause.release.send(()).unwrap();
            assert_eq!(started.await.unwrap(), Ok(()));
            assert_eq!(b.verbs().len(), 7, "{step:?}: one pause, then the rest");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_pid_change_during_the_check_refuses() {
        let b = bench();
        let r = b.request(&[], false);
        *b.pids.lock().unwrap() = vec![PID, "4243\n"];
        assert_eq!(refused(&b, &r).await, TargetError::Mount);
        assert!(!b.verbs().iter().any(|v| v == "start"));
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_container_path_refuses() {
        let b = bench();
        let r = b.request(&[], false);
        b.overrides
            .lock()
            .unwrap()
            .insert(CONTAINER_HOME.into(), b.ws.join("absent"));
        assert_eq!(refused(&b, &r).await, TargetError::Mount);
    }

    #[test]
    fn the_helpers_directories_are_every_place_and_both_parents() {
        let rig = rig();
        let runtime = rig.work_dir("runtime");
        let state = rig.work_dir("state");
        let places = Places::open(&private(&runtime), &runtime, &private(&state), &state).unwrap();
        assert_eq!(
            places.host_dirs(),
            [
                runtime.join("launches"),
                state.join("storage"),
                runtime.join("store-runroot"),
                runtime.join("store-tmp"),
                state.join("pull-tmp"),
                state.join("volumes"),
                runtime.clone(),
                state.clone(),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_workspace_over_one_of_the_helpers_directories_is_never_created() {
        let mut b = bench();
        b.podman.layout.places.store_tmp = b.ws.clone();
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, TargetError::Render);
        assert!(!b.verbs().iter().any(|v| v == "create"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_step_before_create_refuses_as_itself() {
        let b = bench();
        let r = b.request(&[("workspace.mask", l(&["[unclosed"]))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Mask);
        assert!(!b.verbs().iter().any(|v| v == "create"));
        assert!(!b.dir().exists());
        let b = bench();
        std::os::unix::fs::symlink("/etc", b.ws.join("link")).unwrap();
        let link = format!("{}/link", b.ws.display());
        let r = b.request(&[("workspace.mask", l(&[&link]))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Mask, "a masked link");
        assert!(!b.verbs().iter().any(|v| v == "create"));
        let b = bench();
        let r = b.request(&[("isolation", s("vm"))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Render);
        assert_eq!(b.verbs(), ["pull", "verify-attestation"]);
        assert!(!b.dir().exists());
        let b = bench();
        let r = b.request(&[("image.ref", s("-reg.example/rust"))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Render);
        assert!(b.exec.calls().is_empty(), "nothing is pulled but by digest");
        let mut b = bench();
        b.podman.layout.places.image_store = b.rig.state_dir().join("a:b");
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, TargetError::Render);
        assert!(b.exec.calls().is_empty());
        assert!(!b.dir().exists());
        let b = bench();
        std::fs::create_dir(b.dir()).unwrap();
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, TargetError::Placement);
        assert!(
            b.dir().exists(),
            "a directory it did not place is not wiped"
        );
        assert!(b.proc.paused().is_empty(), "nor is its pause process ended");
    }

    #[tokio::test(start_paused = true)]
    async fn checks_on_with_no_keys_refuse_the_launch() {
        for keys in [vec![], vec![("gpg", maknae_config::KeyFormat::Gpg)]] {
            let b = bench();
            b.site().images.keys = keys
                .iter()
                .map(|(name, format)| SiteKey {
                    path: b.keys.join(name),
                    format: *format,
                })
                .collect();
            if !keys.is_empty() {
                std::fs::write(
                    b.keys.join("gpg"),
                    b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQACAQI=\n-----END PGP PUBLIC KEY BLOCK-----\n",
                )
                .unwrap();
            }
            let r = b.request(&[], true);
            assert_eq!(refused(&b, &r).await, TargetError::Image, "{keys:?}");
            assert!(b.exec.calls().is_empty(), "{keys:?}");
            b.assert_made("no keys", made(Step::Image));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn checks_follow_the_site_and_the_entry() {
        let b = bench();
        b.site().images.signature = false;
        b.site().images.sbom = false;
        std::fs::remove_file(b.keys.join("site.pub")).unwrap();
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        assert_eq!(b.verbs()[..2], ["pull", "create"]);
        let config = SpawnDirs::within(&b.dir()).config;
        assert!(config.join(crate::podman::conf::POLICY).is_file());
        assert_eq!(std::fs::read_dir(config.join("keys")).unwrap().count(), 0);

        let b = bench();
        b.site().images.signature = false;
        b.site().images.sbom = false;
        let r = b.request(&[("image.verify.sbom", s("required"))], false);
        let _running = b.start(&r).await.unwrap();
        assert_eq!(b.verbs()[..3], ["pull", "verify-attestation", "create"]);
        let pull = b.call("pull");
        let policy = SpawnDirs::within(&b.dir())
            .config
            .join(crate::podman::conf::POLICY);
        let want = format!("--signature-policy={}", policy.display());
        assert!(pull.args.contains(&want.into()));
        let written = std::fs::read_to_string(&policy).unwrap();
        assert!(written.contains("insecureAcceptAnything"), "{written}");
    }

    fn registries(text: &str) -> maknae_config::Registries {
        maknae_config::parse_launch_file(&format!("schema_version: 1\nregistries:\n{text}"))
            .unwrap()
            .registries
    }

    #[tokio::test(start_paused = true)]
    async fn the_auth_files_hold_only_the_refs_registry_and_are_wiped_before_create() {
        let b = bench();
        b.site().registries = registries(
            "  mirrors:\n    reg.example:\n      endpoint: [\"https://mirror.lab.example:5000\"]\n",
        );
        let config = SpawnDirs::within(&b.dir()).config;
        let after: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
        {
            let (config, after) = (config.clone(), Arc::clone(&after));
            b.podman.switches.on(Step::Walk, move || {
                after.lock().unwrap().push((
                    std::fs::read_to_string(config.join(AUTH_FILE)).unwrap(),
                    config.join(COSIGN_AUTH_FILE).exists(),
                ));
            });
        }
        let r = b.request(
            &[
                (tool_launch::IMAGE_CREDENTIAL, s("hub-robot")),
                (
                    tool_launch::IMAGE_CREDENTIAL_DELIVERY,
                    WireAttr::Set(vec![tool_launch::PULL.into()]),
                ),
            ],
            false,
        );
        let _running = b.start(&r).await.unwrap();
        let login = auth_json("reg.example", IMAGE_PULL).unwrap().to_string();
        let seen = b.auth_seen.lock().unwrap().clone();
        assert_eq!(seen[0], ("pull".to_owned(), login.clone()));
        assert!(seen.len() > 1);
        for (verb, held) in &seen[1..] {
            assert_eq!((verb.as_str(), held), ("verify-attestation", &login));
        }
        assert_eq!(*after.lock().unwrap(), [(NO_AUTHS.to_owned(), false)]);
        let created = b.call("create");
        let home = created.env.iter().find(|(k, _)| *k == "HOME").unwrap();
        assert_eq!(
            std::fs::read_to_string(PathBuf::from(&home.1).join(AUTH_FILE)).unwrap(),
            NO_AUTHS
        );

        let b = bench();
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let seen = b.auth_seen.lock().unwrap().clone();
        assert_eq!(seen[0], ("pull".to_owned(), NO_AUTHS.to_owned()));
        assert!(
            seen[1..].iter().all(|(_, held)| held.is_empty()),
            "{seen:?}"
        );

        for failing in ["pull", "verify-attestation"] {
            let b = bench();
            *b.fail.lock().unwrap() = Some(failing);
            let r = b.request(
                &[
                    (tool_launch::IMAGE_CREDENTIAL, s("hub-robot")),
                    (
                        tool_launch::IMAGE_CREDENTIAL_DELIVERY,
                        WireAttr::Set(vec![tool_launch::PULL.into()]),
                    ),
                ],
                false,
            );
            assert_eq!(refused(&b, &r).await, TargetError::Image, "{failing}");
            assert!(!b.dir().exists(), "{failing}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_foreign_proxy_listener_refuses_the_launch_before_any_pull() {
        let owners: [fn(SocketAddr) -> io::Result<u32>; 3] = [
            |_| Ok(1000),
            |_| Err(io::ErrorKind::NotFound.into()),
            |a| match a == SocketAddr::from(([127, 0, 0, 1], 9798)) {
                true => Ok(PROXY_UID),
                false => Ok(0),
            },
        ];
        for owner in owners {
            let mut b = bench();
            b.podman.listener_owner = owner;
            let r = b.request(&[], true);
            assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Proxy));
            assert!(b.exec.calls().is_empty(), "{:?}", b.verbs());
            b.assert_made("listener", made(Step::Image));
        }
        let b = bench();
        let r = b.request(&[(tool_launch::PROXY_ADDRESS, s("[::1]:9797"))], true);
        assert_eq!(refused(&b, &r).await, TargetError::Render);
        assert!(b.exec.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_plain_http_switch_reaches_the_launch_config_and_cosign() {
        for (authority, plain) in [(None, false), (Some("192.0.2.80:5807"), true)] {
            let b = bench();
            if let Some(authority) = authority {
                b.podman.switches.plain_http_registry(authority);
            }
            let r = b.request(&[], false);
            let _running = b.start(&r).await.unwrap();
            let conf = std::fs::read_to_string(
                SpawnDirs::within(&b.dir())
                    .config
                    .join(crate::podman::conf::REGISTRIES_CONF),
            )
            .unwrap();
            assert_eq!(conf.contains("192.0.2.80:5807"), plain, "{conf}");
            let config = SpawnDirs::within(&b.dir()).config;
            for entry in config_tree(
                &b.podman.runtime,
                &Roots::within(&b.dir()),
                &b.site().images.lookaside,
                None,
                &[],
            ) {
                if let ConfigEntry::File(rel, body) = entry {
                    if rel != Path::new(crate::podman::conf::REGISTRIES_CONF) {
                        assert_eq!(
                            std::fs::read_to_string(config.join(&rel)).unwrap(),
                            body,
                            "{rel:?}"
                        );
                    }
                }
            }
            let cosign = b.call("verify-attestation");
            assert_eq!(
                cosign.args.contains(&"--allow-http-registry=true".into()),
                plain
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn each_launch_reads_the_site_file_as_it_is_then() {
        let mirror = |host: &str| {
            registries(&format!(
                "  mirrors:\n    reg.example:\n      endpoint: [\"https://{host}:5000\"]\n"
            ))
        };
        let conf = |b: &Bench| {
            std::fs::read_to_string(
                SpawnDirs::within(&b.dir())
                    .config
                    .join(crate::podman::conf::REGISTRIES_CONF),
            )
            .unwrap()
        };
        let mut b = bench();
        let first = LaunchFile {
            registries: mirror("first-808.lab.example"),
            ..b.site().clone()
        };
        *b.site() = first;
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        assert!(conf(&b).contains("first-808.lab.example:5000"));
        running.kill().await;

        let edited = LaunchFile {
            registries: mirror("second-808.lab.example"),
            ..b.site().clone()
        };
        *b.site() = edited;
        b.id = 2;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let second = conf(&b);
        assert!(second.contains("second-808.lab.example:5000"), "{second}");
        assert!(!second.contains("first-808"), "{second}");

        let refused_site = Arc::new(Mutex::new(0));
        let b = {
            let mut b = bench();
            let count = Arc::clone(&refused_site);
            b.podman.site = Site::read(move || {
                *count.lock().unwrap() += 1;
                Err("sentinel-808-refused".into())
            });
            b
        };
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, TargetError::Image);
        assert_eq!(*refused_site.lock().unwrap(), 1);
        assert!(b.exec.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_file_that_turns_cosign_on_runs_the_cosign_gate_at_that_launch() {
        let mut b = bench();
        b.podman.cosign = CosignVersion::default();
        *b.cosign_out.lock().unwrap() = r#"{"gitVersion":"v2.4.9"}"#;
        {
            let mut site = b.site();
            site.images.signature = false;
            site.images.sbom = false;
            site.images.keys = Vec::new();
        }
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        assert!(!b.verbs().iter().any(|v| v == "version"), "{:?}", b.verbs());
        running.kill().await;

        let key = SiteKey {
            path: b.keys.join("site.pub"),
            format: maknae_config::KeyFormat::Cosign,
        };
        {
            let mut site = b.site();
            site.images.sbom = true;
            site.images.keys = vec![key];
        }
        b.id = 2;
        let pulls = b.verbs().iter().filter(|v| *v == "pull").count();
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, TargetError::Image);
        assert_eq!(b.verbs().iter().filter(|v| *v == "version").count(), 1);
        assert_eq!(
            b.verbs().iter().filter(|v| *v == "pull").count(),
            pulls,
            "the gate refuses before the pull"
        );

        let b = bench();
        b.podman.cosign.0.lock().unwrap().take();
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        assert_eq!(b.verbs().iter().filter(|v| *v == "version").count(), 1);
        let mut b = bench();
        b.podman.cosign = CosignVersion::default();
        *b.cosign_out.lock().unwrap() = r#"{"gitVersion":"devel"}"#;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        assert_eq!(b.verbs().iter().filter(|v| *v == "version").count(), 1);
        assert_eq!(
            *b.podman.cosign.0.lock().unwrap(),
            Some(CosignFound::Unreadable)
        );
        assert_eq!(
            cosign_check(&b.site().images, CosignFound::Unreadable),
            Ok(Some(crate::podman::runtime::Warning::CosignUnreadable))
        );
    }

    #[test]
    fn a_launch_file_gone_at_a_launch_refuses_it_only_if_it_existed_at_start() {
        let gone = std::env::temp_dir().join(format!("maknae_808_gone_{}", std::process::id()));
        let _ = std::fs::remove_file(&gone);
        assert_eq!(
            Site::file(gone.clone(), true).load(),
            Err(TargetError::Image)
        );
        assert_eq!(Site::file(gone, false).load(), Ok(LaunchFile::default()));
    }

    #[test]
    fn a_fixed_site_loads_what_it_was_given_at_every_launch() {
        let given = LaunchFile {
            allow_unencrypted_swap: true,
            ..LaunchFile::default()
        };
        let site = Site::fixed(given.clone());
        assert_eq!(site.load(), Ok(given.clone()));
        assert_eq!(site.load(), Ok(given));
    }

    #[test]
    fn a_launch_file_is_read_only_through_the_root_file_loader() {
        use std::os::unix::fs::MetadataExt;
        let at = std::env::temp_dir().join(format!("maknae_808_site_{}", std::process::id()));
        std::fs::write(&at, "schema_version: 1\n").unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o644)).unwrap();
        let root = std::fs::metadata(&at).unwrap().uid() == 0;
        let loaded = Site::file(at.clone(), true).load();
        std::fs::remove_file(&at).unwrap();
        match root {
            true => assert_eq!(loaded, Ok(LaunchFile::default())),
            false => assert_eq!(loaded, Err(TargetError::Image)),
        }
    }

    fn obligation(rig: &Rig, params: &[(&str, Option<WireAttr>)]) -> WireObligation {
        let mut ob = rig.unsigned(1, None);
        for (k, v) in params {
            match v {
                Some(v) => ob.params.insert((*k).into(), v.clone()),
                None => ob.params.remove(*k),
            };
        }
        ob
    }

    #[test]
    fn the_network_route_is_proxy_or_none_and_nothing_else() {
        let rig = rig();
        for (via, want) in [
            (Some(s(VIA_PROXY)), Ok(true)),
            (Some(s(VIA_NONE)), Ok(false)),
            (None, Err(TargetError::Render)),
            (Some(s("direct")), Err(TargetError::Render)),
            (Some(l(&[VIA_PROXY])), Err(TargetError::Render)),
        ] {
            let ob = obligation(&rig, &[(tool_launch::NETWORK_VIA, via.clone())]);
            assert_eq!(Podman::<RootlessLayout>::proxied(&ob), want, "{via:?}");
        }
    }

    #[test]
    fn the_signed_image_must_be_a_string_pinned_by_digest() {
        let rig = rig();
        let pinned = format!("reg.example/rust@sha256:{}", "a".repeat(64));
        let ob = obligation(&rig, &[(tool_launch::IMAGE_REF, Some(s(&pinned)))]);
        assert_eq!(
            Podman::<RootlessLayout>::image_ref(&ob),
            Ok(pinned.as_str())
        );
        for image in [
            None,
            Some(s("reg.example/rust:latest")),
            Some(l(&[&pinned])),
        ] {
            let ob = obligation(&rig, &[(tool_launch::IMAGE_REF, image.clone())]);
            assert_eq!(
                Podman::<RootlessLayout>::image_ref(&ob),
                Err(TargetError::Render),
                "{image:?}"
            );
        }
    }

    #[test]
    fn a_ref_not_spelled_as_its_resolution_is_refused_before_render() {
        let pinned = |name: &str| format!("{name}@sha256:{}", "a".repeat(64));
        let resolved = |registry: &str| Resolution {
            registry: registry.into(),
            repository: "a/b".into(),
            mirrors: Vec::new(),
            default: None,
        };
        for raw in [
            "quay.io:443/a/b",
            "Quay.io/a/b",
            "quay.io./a/b",
            "other.example/a/b",
        ] {
            assert_eq!(
                as_resolved(&pinned(raw), &resolved("quay.io")),
                Err(TargetError::Image),
                "{raw}"
            );
        }
        assert_eq!(
            as_resolved(&pinned("quay.io/a/b"), &resolved("quay.io")),
            Ok(())
        );
    }

    fn proxied() -> [(&'static str, WireAttr); 1] {
        [(tool_launch::NETWORK_VIA, s(VIA_PROXY))]
    }

    fn tail(spec: &ExecSpec) -> Vec<String> {
        spec.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .skip_while(|a| a.starts_with("--"))
            .collect()
    }

    impl<L: LaunchLayout> Bench<L> {
        fn network(&self) -> String {
            network_name(&self.hex())
        }

        fn network_removals(&self) -> usize {
            let want = ["network", "rm", "--force", &self.network()].map(String::from);
            self.exec.calls().iter().filter(|c| tail(c) == want).count()
        }

        fn relay_spawned(&self) -> bool {
            self.verbs().iter().any(|v| v == "unshare")
        }
    }

    const PROXIED_VERBS: [&str; 13] = [
        "pull",
        "verify-attestation",
        "network",
        "network {{(index .Subnets 0).Subnet}}",
        "network",
        "network",
        "network {{(index .Subnets 0).Gateway}}",
        "create",
        "init",
        "unshare",
        "inspect {{.State.Pid}}",
        "inspect {{.State.Pid}}",
        "start",
    ];

    #[tokio::test(start_paused = true)]
    async fn the_network_exists_before_inputs_and_the_relay_starts_after_init() {
        let at = |s: Step| STEPS.iter().position(|t| *t == s).unwrap();
        assert_eq!(at(Step::Network), at(Step::Walk) + 1);
        assert_eq!(at(Step::Inputs), at(Step::Network) + 1);
        assert_eq!(at(Step::Relay), at(Step::Init) + 1);
        assert_eq!(at(Step::Pid), at(Step::Relay) + 1);
        for (step, done) in [(Step::Inputs, 7), (Step::Relay, 9), (Step::Pid, 10)] {
            let b = bench();
            let seen: Arc<Mutex<Vec<String>>> = Arc::default();
            {
                let (seen, exec) = (Arc::clone(&seen), b.exec.clone());
                b.podman.switches.on(step, move || {
                    *seen.lock().unwrap() = exec
                        .calls()
                        .iter()
                        .map(|c| match format_of(c).as_str() {
                            "" => verb(c),
                            f => format!("{} {f}", verb(c)),
                        })
                        .collect();
                });
            }
            let r = b.request(&proxied(), false);
            let _running = b.start(&r).await.unwrap();
            assert_eq!(b.verbs(), PROXIED_VERBS, "{step:?}");
            assert_eq!(*seen.lock().unwrap(), PROXIED_VERBS[..done], "{step:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn network_and_relay_commands_use_the_launchs_runner_env() {
        let b = bench();
        let r = b.request(&proxied(), false);
        let _running = b.start(&r).await.unwrap();
        let dirs = SpawnDirs::within(&b.dir());
        let roots = Roots::within(&b.dir());
        let name = b.network();
        let ours: Vec<ExecSpec> = b
            .exec
            .calls()
            .into_iter()
            .filter(|c| matches!(verb(c).as_str(), "network" | "unshare"))
            .collect();
        assert_eq!(ours.len(), 6);
        for call in &ours {
            assert_eq!(call.program, Program::Podman);
            assert_eq!(call.env, spawn_env(&dirs));
            assert!(call.args.starts_with(&roots.args()), "{:?}", call.args);
            assert!(call.args.contains(&"--cgroup-manager=cgroupfs".into()));
            assert_eq!(call.stdin, None);
        }
        let tails: Vec<Vec<String>> = ours.iter().map(tail).collect();
        let want: [Vec<String>; 6] = [
            vec![
                "network",
                "create",
                "--internal",
                "--disable-dns",
                "--ipv6=false",
                &name,
            ],
            vec!["network", "inspect", "--format", SUBNET, &name],
            vec!["network", "rm", "--force", &name],
            vec![
                "network",
                "create",
                "--internal",
                "--disable-dns",
                "--ipv6=false",
                "--subnet=10.89.0.0/24",
                "--gateway=10.89.0.1",
                &name,
            ],
            vec!["network", "inspect", "--format", GATEWAY, &name],
            vec![
                "unshare",
                "--rootless-netns",
                "/usr/bin/maknae-launch",
                "relay",
                "--listen",
                "10.89.0.1:9798",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                &format!("{}/relay", b.launch_cgroup()),
            ],
        ]
        .map(|v| v.into_iter().map(String::from).collect());
        assert_eq!(tails, want);
        assert!(b
            .cgroup
            .calls()
            .contains(&CgroupCall::Child(format!("{}/relay", b.launch_cgroup()))));
        let create = &b.call("create").args;
        assert!(create.contains(&format!("--network={name}").into()));
        assert!(!create.contains(&"--network=none".into()));
        assert!(create.contains(&"--http-proxy=false".into()));
        let tool = std::str::from_utf8(TOOL_IDENTITY).unwrap();
        let env = std::fs::read_to_string(b.dir().join("env")).unwrap();
        assert_eq!(
            env,
            format!(
                "HTTPS_PROXY=http://maknae:{tool}@10.89.0.1:9798\n\
                 https_proxy=http://maknae:{tool}@10.89.0.1:9798\n"
            )
        );
        for call in b.exec.calls() {
            let shown = call
                .args
                .iter()
                .chain(call.env.iter().map(|(_, v)| v))
                .any(|a| a.to_string_lossy().contains(tool));
            assert!(
                !shown,
                "the tool identity reaches only the env file: {call:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn end_removes_the_relay_and_network_on_every_path() {
        let at = |s: Step| STEPS.iter().position(|t| *t == s).unwrap();
        for step in STEPS {
            let b = bench();
            let r = b.request(&proxied(), false);
            let gate = Arc::clone(&b.gate);
            b.podman.switches.on(step, move || {
                gate.stop_all(LAUNCHER, LaunchSeq(1));
            });
            assert_eq!(refused(&b, &r).await, TargetError::Stopped, "{step:?}");
            let network = at(step) > at(Step::Network);
            let relay = at(step) > at(Step::Relay);
            assert_eq!(b.network_removals(), 2 * usize::from(network), "{step:?}");
            assert_eq!(b.relay_spawned(), relay, "{step:?}");
            assert_eq!(b.exec.kills(), 0, "{step:?}: the relay exits on its own");
            b.assert_made(&format!("{step:?}"), made(step));
        }

        let b = bench();
        let r = b.request(&proxied(), false);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(running.wait().await, Ok(7));
        assert_eq!(b.verbs()[13..], ["inspect state", "rm", "network"]);
        assert_eq!(b.network_removals(), 2);
        assert_eq!(b.exec.kills(), 0, "the relay exits on its own");
        b.assert_ended();

        let b = bench();
        let r = b.request(&proxied(), false);
        let mut running = b.start(&r).await.unwrap();
        running.kill().await;
        assert_eq!(b.verbs()[13..], ["rm", "network"]);
        assert_eq!(b.exec.kills(), 1, "only the attached start");
        b.assert_ended();

        let b = bench();
        *b.hang.lock().unwrap() = Some("unshare");
        let r = b.request(&proxied(), false);
        let mut running = b.start(&r).await.unwrap();
        let before = tokio::time::Instant::now();
        running.kill().await;
        assert!(
            before.elapsed() >= RM_TIMEOUT,
            "the relay's parent had its time"
        );
        assert_eq!(b.exec.kills(), 2, "the hung relay and the attached start");
        b.assert_ended();

        type Fault = fn(&Bench);
        let faults: [(&str, Fault, Step, RuntimeStep); 2] = [
            (
                "silent relay",
                |b| *b.fail.lock().unwrap() = Some("unshare"),
                Step::Relay,
                RuntimeStep::Relay,
            ),
            (
                "network",
                |b| *b.fail.lock().unwrap() = Some("network"),
                Step::Network,
                RuntimeStep::Network,
            ),
        ];
        for (what, fault, step, failed) in faults {
            let b = bench();
            fault(&b);
            let r = b.request(&proxied(), false);
            let before = tokio::time::Instant::now();
            assert_eq!(refused(&b, &r).await, rt(failed), "{what}");
            assert!(!b.verbs().iter().any(|v| v == "start"), "{what}");
            assert!(b.network_removals() >= 1, "{what}");
            b.assert_made(what, made(step));
            if what == "silent relay" {
                assert!(before.elapsed() >= READY_WITHIN, "{what}");
                assert!(before.elapsed() < READY_WITHIN * 2, "{what}");
                assert_eq!(b.exec.kills(), 0, "{what}");
                assert_eq!(b.network_removals(), 2, "{what}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_none_launch_creates_no_network_or_relay() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        assert!(!b
            .verbs()
            .iter()
            .any(|v| v.starts_with("network") || v == "unshare"));
        assert!(b.call("create").args.contains(&"--network=none".into()));
        assert!(!b.dir().join("env").exists(), "no proxy line is placed");
        assert!(!b
            .cgroup
            .calls()
            .iter()
            .any(|c| matches!(c, CgroupCall::Child(n) if n.ends_with("/relay"))));
        running.kill().await;
        assert_eq!(b.network_removals(), 0);
        assert_eq!(b.exec.kills(), 1, "only the attached start");
    }

    #[tokio::test(start_paused = true)]
    async fn a_listener_owned_by_another_uid_refuses_before_the_network() {
        let mut b = bench();
        b.podman.listener_owner = |_| Ok(1000);
        let r = b.request(&proxied(), false);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Proxy));
        assert!(b.exec.calls().is_empty(), "{:?}", b.verbs());
        assert_eq!(b.network_removals(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn pasta_is_moved_beneath_the_launch_before_the_relay_starts() {
        let b = bench();
        let r = b.request(&proxied(), false);
        let mut running = b.start(&r).await.unwrap();
        let leaf = format!("{UNIT}/{LAUNCH_CGROUP}{}/{PASTA_CGROUP}", b.hex());
        let calls = b.cgroup.calls();
        assert!(
            calls.contains(&CgroupCall::Child(leaf.clone())),
            "{calls:?}"
        );
        assert!(calls.contains(&CgroupCall::Adopt(leaf, super::fake::FAKE_PASTA)));
        assert_eq!(
            b.proc.adopted(),
            [
                b.dir().join(CONMON_PID),
                b.dir().join(crate::podman::conf::RUNROOT).join(PASTA_PID)
            ]
        );
        running.kill().await;
        b.assert_ended();

        let mut b = bench();
        b.podman.proc = Arc::new(RecordingProc::default().without_pasta());
        let r = b.request(&proxied(), false);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Cgroup));
        assert!(b.verbs().iter().any(|v| v == "init"));
        assert!(
            !b.relay_spawned(),
            "no relay without pasta beneath the launch"
        );
        assert_eq!(b.network_removals(), 2);

        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(b.proc.adopted(), [b.dir().join(CONMON_PID)]);
        running.kill().await;
    }

    #[tokio::test(start_paused = true)]
    async fn conmon_is_moved_beneath_the_launch_at_init() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        let pid_file = b.dir().join(CONMON_PID);
        let mut pidfile_arg = std::ffi::OsString::from("--conmon-pidfile=");
        pidfile_arg.push(&pid_file);
        assert!(b.call("create").args.contains(&pidfile_arg));
        let leaf = format!("{}/{CONMON_CGROUP}", b.launch_cgroup());
        let calls = b.cgroup.calls();
        assert!(
            calls.contains(&CgroupCall::Adopt(leaf, super::fake::FAKE_CONMON)),
            "{calls:?}"
        );
        assert_eq!(b.proc.adopted(), [pid_file]);
        running.kill().await;
        b.assert_ended();

        let mut b = bench();
        b.podman.proc = Arc::new(RecordingProc::default().without_conmon());
        let r = b.request(&[], false);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Cgroup));
        assert!(b.verbs().iter().any(|v| v == "init"));
        assert!(!b.verbs().iter().any(|v| v == "start"));
        assert!(!b.dir().exists());
    }

    #[test]
    fn a_launch_left_behind_is_said_on_one_line() {
        let dir = Path::new("/run/l/0a");
        assert_eq!(left_behind_said(dir, &[]), None);
        let said = left_behind_said(dir, &[PathBuf::from("root/x\nmaknae-launch: forged")]);
        assert_eq!(
            said.as_deref(),
            Some(concat!(
                r#"maknae-launch: error: "/run/l/0a" was not wholly removed and is left to the next start's sweep; left: "#,
                r#""root/x\nmaknae-launch: forged""#
            ))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_rm_that_exits_without_a_code_is_not_tried_again() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        *b.hang.lock().unwrap() = Some("rm");
        running.kill().await;
        assert_eq!(b.verbs().iter().filter(|v| *v == "rm").count(), 1);
    }

    fn kills(b: &Bench) -> usize {
        let kill = CgroupCall::Kill(b.launch_cgroup());
        b.cgroup.calls().iter().filter(|c| **c == kill).count()
    }

    fn termed(b: &Bench) -> bool {
        b.cgroup
            .calls()
            .contains(&CgroupCall::Signal(b.launch_cgroup(), Signal::Term))
    }

    fn isolate_all(gate: &Gate) {
        let euid = maknae_io::effective_uid();
        gate.replace_stops(vec![maknae_proto::desired::Resource::User(euid)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_that_never_empties_holds_its_place_and_is_journalled() {
        let mut b = bench();
        b.id = 200;
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.set_populated(true);
        b.cgroup.set_populated_after_kill(usize::MAX);
        {
            let killing = running.kill();
            tokio::pin!(killing);
            let waited = Duration::from_secs(120);
            assert!(
                tokio::time::timeout(waited, &mut killing).await.is_err(),
                "a launch still populated has not ended"
            );
            let killing_for = waited - POPULATED_POLL * GRACE_POLLS;
            let reads = killing_for.as_millis() / POPULATED_POLL.as_millis();
            let retried = u128::try_from(kills(&b)).unwrap();
            let expected = 1 + reads / u128::from(KILL_POLLS);
            assert!(
                (expected - 1..=expected + 1).contains(&retried),
                "the kill is tried again every {KILL_POLLS} reads: {retried} of {expected}"
            );
            assert!(!b.verbs().iter().any(|v| v == "rm"), "{:?}", b.verbs());
            let journalled: Vec<String> = said_for(&b.hex())
                .into_iter()
                .filter(|l| l.contains("is not empty after a kill"))
                .collect();
            assert_eq!(journalled.len(), 1, "{journalled:?}");
            b.cgroup.set_populated(false);
            killing.await;
        }
        assert!(b.verbs().iter().any(|v| v == "rm"));
        assert!(!b.dir().exists());
    }

    #[tokio::test(start_paused = true)]
    async fn the_sweep_waits_out_its_bound_for_a_cgroup_it_cannot_read() {
        let empty = RecordingCgroup::new(UNIT);
        let unreadable = RecordingCgroup::new(UNIT);
        unreadable.fail(CgroupOp::Populated);
        let before = tokio::time::Instant::now();
        drained(&[&empty]).await;
        assert_eq!(before.elapsed(), Duration::ZERO);
        drained(&[&unreadable]).await;
        assert_eq!(before.elapsed(), POPULATED_POLL * GRACE_POLLS);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cgroup_that_cannot_be_read_is_not_ended() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.fail(CgroupOp::Populated);
        let waited = Duration::from_secs(60);
        assert!(tokio::time::timeout(waited, running.kill()).await.is_err());
        assert!(kills(&b) > 1);
        assert!(!b.verbs().iter().any(|v| v == "rm"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_cut_kills_a_term_ignoring_tool_at_once() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.set_populated(true);
        isolate_all(&b.gate);
        assert_eq!(r.admitted.cut.now(), Some(Cut::Isolated));
        let before = tokio::time::Instant::now();
        running.kill().await;
        assert!(before.elapsed() < POPULATED_POLL, "{:?}", before.elapsed());
        assert!(!termed(&b), "{:?}", b.cgroup.calls());
        assert_eq!(kills(&b), 1);
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn the_kernels_cut_order_kills_a_term_ignoring_tool_at_once() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.set_populated(true);
        b.gate.isolate(r.admitted.invocation);
        assert_eq!(r.admitted.cut.now(), Some(Cut::Isolated));
        let before = tokio::time::Instant::now();
        running.kill().await;
        assert!(before.elapsed() < POPULATED_POLL, "{:?}", before.elapsed());
        assert!(!termed(&b), "{:?}", b.cgroup.calls());
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_cut_during_a_stops_grace_kills_at_once() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.set_populated(true);
        b.gate.stop_all(LAUNCHER, LaunchSeq(1));
        assert_eq!(r.admitted.cut.now(), Some(Cut::Stopped));
        let before = tokio::time::Instant::now();
        {
            let killing = running.kill();
            tokio::pin!(killing);
            let into_grace = Duration::from_secs(1);
            assert!(tokio::time::timeout(into_grace, &mut killing)
                .await
                .is_err());
            assert!(termed(&b), "the ordinary stop sent its TERM");
            assert_eq!(kills(&b), 0, "and is in its grace");
            isolate_all(&b.gate);
            assert_eq!(r.admitted.cut.now(), Some(Cut::Isolated));
            killing.await;
        }
        let elapsed = before.elapsed();
        assert!(
            elapsed < Duration::from_secs(1) + POPULATED_POLL,
            "{elapsed:?}"
        );
        assert_eq!(kills(&b), 1);
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn an_ordinary_stop_terms_first_and_keeps_its_grace() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.set_populated(true);
        b.gate.stop_all(LAUNCHER, LaunchSeq(1));
        let before = tokio::time::Instant::now();
        running.kill().await;
        assert!(before.elapsed() >= POPULATED_POLL * GRACE_POLLS);
        let calls = b.cgroup.calls();
        let term = calls
            .iter()
            .position(|c| *c == CgroupCall::Signal(b.launch_cgroup(), Signal::Term));
        let kill = calls
            .iter()
            .position(|c| *c == CgroupCall::Kill(b.launch_cgroup()));
        assert!(term.is_some() && term < kill, "{calls:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_cut_in_a_start_step_kills_at_once() {
        let b = bench();
        let r = b.request(&[], true);
        b.cgroup.set_populated(true);
        let gate = Arc::clone(&b.gate);
        b.podman
            .switches
            .on(Step::Start, move || isolate_all(&gate));
        let before = tokio::time::Instant::now();
        assert_eq!(refused(&b, &r).await, TargetError::Stopped);
        assert!(before.elapsed() < POPULATED_POLL, "{:?}", before.elapsed());
        assert!(!termed(&b), "{:?}", b.cgroup.calls());
        b.assert_made("Start", made(Step::Start));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_directory_that_cannot_be_wiped_is_left_and_said_escaped() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        let locked = b.dir().join("root/x\nforged");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("f"), b"sentinel-807").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        running.kill().await;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(locked.join("f").exists());
        let dir = format!("{:?}", b.dir());
        let said: Vec<String> = SAID
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(&dir))
            .cloned()
            .collect();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains(r#""root/x\nforged/f""#), "{}", said[0]);
        assert!(!said[0].contains('\n'));
    }

    #[test]
    fn a_wipe_that_fails_once_is_tried_again() {
        let rig = rig();
        let parent = rig.work_dir("parent");
        let anchor = private(&parent);
        let held = maknae_io::placement::create(&anchor, "l").unwrap();
        let locked = parent.join("l/locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("f"), b"sentinel-807").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        let left = wiped(held, || {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
            maknae_io::placement::adopt(&anchor, "l")
        });
        assert_eq!(left, Vec::<PathBuf>::new());
        assert!(!parent.join("l").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_rm_is_tried_once_more() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        *b.fail.lock().unwrap() = Some("rm");
        running.kill().await;
        assert_eq!(b.verbs().iter().filter(|v| *v == "rm").count(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wipe_waits_until_the_killed_launch_is_empty() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        b.cgroup.set_populated(true);
        b.cgroup.set_populated_after_kill(5);
        running.kill().await;
        let calls = b.cgroup.calls();
        let kill = calls
            .iter()
            .position(|c| *c == CgroupCall::Kill(b.launch_cgroup()))
            .unwrap();
        let after = calls[kill..]
            .iter()
            .filter(|c| **c == CgroupCall::Populated(b.launch_cgroup()))
            .count();
        assert_eq!(after, 6, "{calls:?}");
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn a_listener_that_changes_owner_before_the_relay_is_refused() {
        thread_local! {
            static OWNER: std::cell::Cell<u32> = const { std::cell::Cell::new(PROXY_UID) };
        }
        let mut b = bench();
        b.podman.listener_owner = |_| Ok(OWNER.with(std::cell::Cell::get));
        b.podman
            .switches
            .on(Step::Relay, || OWNER.with(|o| o.set(PROXY_UID + 1)));
        let r = b.request(&proxied(), false);
        assert_eq!(refused(&b, &r).await, rt(RuntimeStep::Proxy));
        assert!(b.verbs().iter().any(|v| v == "init"));
        assert!(!b.relay_spawned());
        assert_eq!(b.network_removals(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxied_launch_without_a_tool_identity_is_refused_before_the_network() {
        let b = bench();
        let r = b.request(&proxied(), false);
        let lc = maknae_launch_gate::suite::credentials([1; 16]);
        let credentials = lc.lock_in_ram(&RamLocks::traced(None).0).unwrap();
        let refused = b
            .podman
            .start(LaunchRequest {
                admitted: &r.admitted,
                signed: &r.signed,
                credentials: &credentials,
                inputs: &r.inputs,
                workspace: Some(&r.workspace),
            })
            .await;
        assert!(matches!(refused, Err(TargetError::Placement)));
        assert!(
            !b.verbs().iter().any(|v| v.starts_with("network")),
            "{:?}",
            b.verbs()
        );
    }

    fn golden_of<L: LaunchLayout>(b: &Bench<L>) -> String {
        let rig = b.rig.state_dir().display().to_string();
        let mut out = String::new();
        for c in b.exec.calls() {
            out.push_str(&format!("{:?}", c.program));
            for a in &c.args {
                out.push(' ');
                out.push_str(&a.to_string_lossy());
            }
            out.push('\n');
            for (k, v) in &c.env {
                out.push_str(&format!("  {k}={}\n", v.to_string_lossy()));
            }
            if let Some(stdin) = &c.stdin {
                out.push_str(&format!("  stdin {}\n", stdin.display()));
            }
        }
        for c in b.cgroup.calls() {
            out.push_str(&format!("{c:?}\n"));
        }
        for p in b.proc.adopted() {
            out.push_str(&format!("adopted {}\n", p.display()));
        }
        for p in b.proc.paused() {
            out.push_str(&format!("paused {}\n", p.display()));
        }
        out.replace(&rig, "<rig>")
    }

    async fn golden_scenarios() -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        let b = bench();
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(running.wait().await, Ok(7));
        out.push(("plain", golden_of(&b)));
        let b = bench();
        let r = b.request(&[(tool_launch::NETWORK_VIA, s(VIA_PROXY))], true);
        let mut running = b.start(&r).await.unwrap();
        running.kill().await;
        out.push(("proxied", golden_of(&b)));
        let b = bench();
        let r = b.request(
            &[
                (tool_launch::IMAGE_CREDENTIAL, s("hub-robot")),
                (
                    tool_launch::IMAGE_CREDENTIAL_DELIVERY,
                    WireAttr::Set(vec![tool_launch::PULL.into()]),
                ),
            ],
            false,
        );
        let mut running = b.start(&r).await.unwrap();
        running.kill().await;
        out.push(("pull-credential", golden_of(&b)));
        out
    }

    #[tokio::test(start_paused = true)]
    async fn rootless_layout_runs_byte_for_byte_as_before() {
        let golden = [
            ("plain", include_str!("golden/pipeline-plain.txt")),
            ("proxied", include_str!("golden/pipeline-proxied.txt")),
            (
                "pull-credential",
                include_str!("golden/pipeline-pull-credential.txt"),
            ),
        ];
        let got = golden_scenarios().await;
        assert_eq!(got.len(), golden.len());
        for ((name, run), (want_name, want)) in got.into_iter().zip(golden) {
            assert_eq!(name, want_name);
            assert_eq!(run, want, "{name}");
        }
    }

    const PEOPLE_LABEL: &str = "--security-opt=label=type:maknae_tool_t";

    #[derive(Default)]
    struct Relayed {
        started: Mutex<Vec<(String, SocketAddrV4, String)>>,
        kills: Arc<std::sync::atomic::AtomicUsize>,
        refuse: std::sync::atomic::AtomicBool,
        watched: Mutex<Option<RecordingCgroup>>,
        killed_at: Arc<Mutex<Vec<usize>>>,
    }

    struct FakeRelays(Arc<Relayed>);

    struct ReadyChild {
        said: bool,
        killed: bool,
        refuse: bool,
        kills: Arc<std::sync::atomic::AtomicUsize>,
        watched: Option<(RecordingCgroup, Arc<Mutex<Vec<usize>>>)>,
    }

    impl ExecChild for ReadyChild {
        fn wait(&mut self) -> BoxFuture<'_, io::Result<Option<i32>>> {
            Box::pin(async move {
                if !self.killed {
                    std::future::pending::<()>().await;
                }
                Ok(None)
            })
        }

        fn kill(&mut self) -> io::Result<()> {
            self.kills.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some((cgroup, at)) = &self.watched {
                at.lock().unwrap().push(cgroup.calls().len());
            }
            if self.refuse {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.killed = true;
            Ok(())
        }

        fn pid(&self) -> Option<u32> {
            None
        }

        fn pipes(&mut self) -> Option<(Pipe, Pipe)> {
            None
        }

        fn line(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
            Box::pin(async move {
                if std::mem::replace(&mut self.said, true) {
                    std::future::pending::<()>().await;
                }
                Ok(READY.to_vec())
            })
        }
    }

    fn listening(listener: &OwnedFd) -> String {
        let tcp = std::net::TcpListener::from(listener.try_clone().unwrap());
        if let Ok(at) = tcp.local_addr() {
            std::net::TcpStream::connect(at).unwrap();
            return format!("tcp {at}");
        }
        let unix = std::os::unix::net::UnixListener::from(listener.try_clone().unwrap());
        let at = unix
            .local_addr()
            .unwrap()
            .as_pathname()
            .unwrap()
            .to_path_buf();
        std::os::unix::net::UnixStream::connect(&at).unwrap();
        let shown = match at.strip_prefix("/proc/self/fd") {
            Ok(rel) => {
                let mut parts = rel.iter();
                let fd = Path::new("/proc/self/fd").join(parts.next().unwrap());
                std::fs::read_link(fd).unwrap().join(parts.as_path())
            }
            Err(_) => at,
        };
        format!("unix {}", shown.display())
    }

    impl Relays for FakeRelays {
        fn start(
            &self,
            listener: OwnedFd,
            upstream: SocketAddrV4,
            into: &dyn CgroupOps,
        ) -> io::Result<Box<dyn ExecChild>> {
            self.0.started.lock().unwrap().push((
                listening(&listener),
                upstream,
                into.relative().to_owned(),
            ));
            Ok(Box::new(ReadyChild {
                said: false,
                killed: false,
                refuse: self.0.refuse.load(std::sync::atomic::Ordering::SeqCst),
                kills: Arc::clone(&self.0.kills),
                watched: self
                    .0
                    .watched
                    .lock()
                    .unwrap()
                    .clone()
                    .map(|c| (c, Arc::clone(&self.0.killed_at))),
            }))
        }
    }

    static SOCKCREATED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

    fn recorded_sockcreate(
        context: &str,
        make: &mut dyn FnMut() -> io::Result<OwnedFd>,
    ) -> Result<OwnedFd, maknae_io::SockCreateError> {
        let made = make().map_err(maknae_io::SockCreateError::Failed)?;
        let kind = listening(&made);
        SOCKCREATED.lock().unwrap().push((context.to_owned(), kind));
        Ok(made)
    }

    fn status_ids(key: &str) -> Vec<u32> {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap()
            .to_owned();
        line.split_whitespace()
            .map(|g| g.parse().unwrap())
            .collect()
    }

    fn tool_owner(beside: &Path) -> Owner {
        let euid = maknae_io::effective_uid();
        if euid == 0 {
            return Owner {
                uid: 4242,
                gid: 4343,
            };
        }
        let probe = beside.join("sentinel-845-probe");
        std::fs::write(&probe, b"").unwrap();
        let default = std::fs::metadata(&probe).unwrap().gid();
        std::fs::remove_file(&probe).unwrap();
        let gid = status_ids("Gid:")
            .into_iter()
            .chain(status_ids("Groups:"))
            .find(|g| *g != default)
            .expect("a group of this uid that a new file here does not get");
        Owner { uid: euid, gid }
    }

    fn given(p: &Path, owner: Owner) -> bool {
        let m = std::fs::symlink_metadata(p).unwrap();
        (m.uid(), m.gid()) == (owner.uid, owner.gid)
    }

    fn kept(p: &Path, owner: Owner) -> bool {
        let m = std::fs::symlink_metadata(p).unwrap();
        m.uid() == maknae_io::effective_uid() && m.gid() != owner.gid
    }

    fn mode_of(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    struct Rootful {
        b: Bench<RootfulLayout>,
        relayed: Arc<Relayed>,
        owner: Owner,
        state: PathBuf,
        run: PathBuf,
        context: String,
    }

    impl Rootful {
        fn uid_run(&self) -> PathBuf {
            self.run.join(self.owner.uid.to_string())
        }

        fn uid_state(&self) -> PathBuf {
            self.state.join(self.owner.uid.to_string())
        }

        fn state_dir(&self) -> PathBuf {
            self.uid_state().join(LAUNCHES).join(self.b.hex())
        }

        fn contexts(&self) -> Vec<String> {
            SOCKCREATED
                .lock()
                .unwrap()
                .iter()
                .filter(|(c, _)| *c == self.context)
                .map(|(_, kind)| kind.split(' ').next().unwrap().to_owned())
                .collect()
        }
    }

    fn rootful_bench(id: u8) -> Rootful {
        rootful_bench_labelled(id, vec![PEOPLE_LABEL.into()])
    }

    fn rootful_bench_labelled(id: u8, label: Vec<String>) -> Rootful {
        let mut b = bench();
        b.id = id;
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let base = t.path().canonicalize().unwrap();
        let (state, run) = (base.join("state"), base.join("run"));
        for d in [&state, &run] {
            std::fs::create_dir(d).unwrap();
        }
        let owner = tool_owner(&base);
        let relayed = Arc::new(Relayed::default());
        let context = format!("u:r:{RELAY_SOCKET_TYPE}:s0:c{id}");
        let mut layout = RootfulLayout::open(
            AudienceTrees {
                audience: "people",
                state: &private(&state),
                state_path: &state,
                run: &private(&run),
                run_path: &run,
            },
            owner,
            label,
            SocketLabel::Context(context.clone()),
            Arc::new(FakeRelays(Arc::clone(&relayed))),
            Arc::default(),
        )
        .unwrap();
        layout.sockcreate = recorded_sockcreate;
        let Bench {
            rig,
            gate,
            ws,
            runtime,
            exec,
            proc,
            cgroup,
            overrides,
            pids,
            fail,
            hang,
            seen_conf,
            placed_at_pull,
            auth_seen,
            state: exit_state,
            stopped_for,
            state_at,
            keys,
            site,
            cosign_out,
            printed,
            echo,
            id,
            podman,
            mut keep,
        } = b;
        let Podman {
            exec: run_exec,
            proc: run_proc,
            cgroup: unit,
            layout: _,
            site: run_site,
            runtime: paths,
            cosign,
            drop_ins,
            root_owner,
            keys_from,
            proxy_uid,
            listener_owner,
            say,
            confine,
            landlock_abi,
            #[cfg(feature = "test-support")]
            switches,
        } = podman;
        keep.push(t);
        let podman = Podman {
            exec: run_exec,
            proc: run_proc,
            cgroup: Arc::from(unit.child(LAUNCHES_CGROUP).unwrap()),
            layout,
            site: run_site,
            runtime: paths,
            cosign,
            drop_ins,
            root_owner,
            keys_from,
            proxy_uid,
            listener_owner,
            say,
            confine,
            landlock_abi,
            #[cfg(feature = "test-support")]
            switches,
        };
        let b = Bench {
            rig,
            gate,
            ws,
            runtime,
            exec,
            proc,
            cgroup,
            overrides,
            pids,
            fail,
            hang,
            seen_conf,
            placed_at_pull,
            auth_seen,
            state: exit_state,
            stopped_for,
            state_at,
            keys,
            site,
            cosign_out,
            printed,
            echo,
            id,
            podman,
            keep,
        };
        Rootful {
            b,
            relayed,
            owner,
            state,
            run,
            context,
        }
    }

    fn arg_of(spec: &ExecSpec, flag: &str) -> Vec<String> {
        spec.args
            .iter()
            .filter_map(|a| a.to_str().and_then(|a| a.strip_prefix(flag)))
            .map(str::to_owned)
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_launch_runs_in_its_uids_own_trees() {
        let f = rootful_bench(91);
        let b = &f.b;
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        let create = b.call("create");
        let hex = b.hex();
        let (run, state) = (f.uid_run(), f.uid_state());
        assert_eq!(b.dir(), run.join(&hex));
        assert_eq!(
            arg_of(&create, "--root="),
            [state
                .join(LAUNCHES)
                .join(&hex)
                .join("root")
                .display()
                .to_string()]
        );
        assert_eq!(
            arg_of(&create, "--runroot="),
            [run.join(&hex).join("runroot").display().to_string()]
        );
        assert_eq!(
            arg_of(&create, "--tmpdir="),
            [run.join(&hex).join("tmp").display().to_string()]
        );
        assert_eq!(
            arg_of(&create, "--storage-opt=additionalimagestore="),
            [state.join("images").display().to_string()]
        );
        assert_eq!(arg_of(&create, "--label="), ["maknae.tool-run=people"]);
        assert!(create.args.contains(&PEOPLE_LABEL.into()));
        assert!(create.args.contains(&"--network=none".into()));
        assert!(!create
            .args
            .iter()
            .any(|a| a.to_string_lossy().starts_with("--userns")));
        let user = format!("--user={}:{}", f.owner.uid, f.owner.gid);
        assert!(create.args.contains(&user.into()));
        for call in b.exec.calls() {
            if call.program != Program::Podman || verb(&call) == "pull" {
                continue;
            }
            for flag in ["--root=", "--runroot=", "--tmpdir="] {
                let at = arg_of(&call, flag);
                assert_eq!(at.len(), 1, "{flag} {call:?}");
                assert!(
                    at[0].contains(&format!("/{}/", f.owner.uid)),
                    "{flag} {at:?}"
                );
                assert!(at[0].contains(&hex), "{flag} {at:?}");
                assert!(!at[0].contains("/run/libpod"), "{flag} {at:?}");
            }
        }
        let pull = b.call("pull");
        for (flag, want) in [
            ("--root=", state.join("images")),
            ("--runroot=", run.join(STORE_RUNROOT)),
            ("--tmpdir=", run.join(STORE_TMP)),
        ] {
            assert_eq!(arg_of(&pull, flag), [want.display().to_string()], "{flag}");
        }
        assert_eq!(running.wait().await, Ok(7));
        assert!(!b.dir().exists() && !f.state_dir().exists());
    }

    #[tokio::test]
    async fn an_unhardened_rootful_render_is_refused_and_reported() {
        for (n, label) in [
            "--security-opt=label=disable",
            "--security-opt=seccomp=unconfined",
            "--security-opt=apparmor=unconfined",
        ]
        .into_iter()
        .enumerate()
        {
            let f = rootful_bench_labelled(140 + n as u8, vec![label.into()]);
            let b = &f.b;
            let r = b.request(&[], true);
            let got = b.start(&r).await.err();
            assert_eq!(
                got,
                Some(TargetError::Refused(LaunchRefusalCode::Unhardened)),
                "{label}"
            );
            assert!(
                !b.exec.calls().iter().any(|c| verb(c) == "create"),
                "{label}"
            );
            assert!(SAID
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("unhardened") && l.contains(label)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_runner_journals_a_recorded_landlock_outcome() {
        let mut f = rootful_bench(120);
        f.b.podman.landlock_abi = || Ok(0);
        f.b.site().landlock = LandlockMode::Recorded;
        let b = &f.b;
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        let line = format!(
            "maknae-launch: launch {}: runtime.landlock is recorded: this kernel's Landlock ABI 0 lacks landlock, so the tool runs without it and what follows it",
            b.hex()
        );
        assert!(
            said_for(&b.hex()).contains(&line),
            "{:?}",
            said_for(&b.hex())
        );
        let placed = std::fs::read(b.dir().join(RULESET_FILE)).unwrap();
        assert_eq!(
            maknae_confine::decode(&placed).unwrap().landlock,
            LandlockMode::Recorded
        );
        assert!(b.verbs().iter().any(|v| v == "start"));
        running.kill().await;
    }

    #[test]
    fn only_a_rootful_layout_serialises_its_pulls() {
        assert!(bench().podman.layout.pull_lock().is_none());
        let f = rootful_bench(123);
        let lock = f.b.podman.layout.pull_lock().unwrap();
        assert!(Arc::ptr_eq(lock, &f.b.podman.layout.pull_lock));
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_pulls_for_one_uid_are_serialised_by_the_per_uid_pull_lock() {
        let f = rootful_bench(121);
        let b = &f.b;
        let r = b.request(&[], false);
        let lock = Arc::clone(&b.podman.layout.pull_lock);
        let held = lock.lock().await;
        let started = b.start(&r);
        tokio::pin!(started);
        assert!(tokio::time::timeout(Duration::from_secs(600), &mut started)
            .await
            .is_err());
        assert!(!b.verbs().iter().any(|v| v == "pull"), "{:?}", b.verbs());
        assert_eq!(
            f.relayed.started.lock().unwrap().len(),
            0,
            "a launch queued on the pull lock holds no relay"
        );
        drop(held);
        let mut running = started.await.unwrap();
        assert!(b.verbs().iter().any(|v| v == "pull"));
        assert_eq!(f.relayed.started.lock().unwrap().len(), 1);
        running.kill().await;
        assert!(lock.try_lock().is_ok(), "the pull lock is released");
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_while_waiting_for_the_pull_lock_stops_the_launch() {
        let f = rootful_bench(122);
        let b = &f.b;
        let r = b.request(&[], false);
        let lock = Arc::clone(&b.podman.layout.pull_lock);
        let _held = lock.lock().await;
        let started = b.start(&r);
        tokio::pin!(started);
        assert!(tokio::time::timeout(Duration::from_secs(1), &mut started)
            .await
            .is_err());
        b.gate.drop_launcher(LAUNCHER);
        assert_eq!(started.await.err(), Some(TargetError::Stopped));
        assert!(!b.verbs().iter().any(|v| v == "pull"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_launchs_cgroup_is_beside_the_runners_own_leaf() {
        let f = rootful_bench(92);
        let b = &f.b;
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        let parent = format!("{UNIT}/{LAUNCHES_CGROUP}/{}", b.hex());
        assert_eq!(
            arg_of(&b.call("create"), "--cgroup-parent="),
            [parent.as_str()]
        );
        assert_eq!(b.launch_cgroup(), parent);
        assert!(!parent.starts_with(&format!("{UNIT}/{RUNNER_LEAF}/")));
        assert!(b
            .cgroup
            .calls()
            .iter()
            .any(|c| matches!(c, CgroupCall::Enable(at, _) if *at == parent)));
        running.kill().await;
        assert!(b
            .cgroup
            .calls()
            .contains(&CgroupCall::RemoveSubtree(parent)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_launchs_cgroup_is_bounded_before_anything_runs_in_it() {
        let f = rootful_bench(131);
        let b = &f.b;
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        let parent = format!("{UNIT}/{LAUNCHES_CGROUP}/{}", b.hex());
        let calls = b.cgroup.calls();
        let made = calls
            .iter()
            .position(|c| *c == CgroupCall::Child(parent.clone()))
            .unwrap();
        assert_eq!(
            calls[made + 1],
            CgroupCall::Limit(parent.clone(), LAUNCH_LIMITS)
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| matches!(c, CgroupCall::Limit(..)))
                .count(),
            1
        );
        running.kill().await;
    }

    #[tokio::test(start_paused = true)]
    async fn every_process_a_rootful_launch_starts_joins_its_launchs_cgroup_before_it_execs() {
        let f = rootful_bench(133);
        let b = &f.b;
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        running.kill().await;
        let parent = format!("{UNIT}/{LAUNCHES_CGROUP}/{}", b.hex());
        let pulling = Some(format!("{parent}/{PULL_CGROUP}"));
        let podman = Some(format!("{parent}/{PODMAN_CGROUP}"));
        let calls = b.exec.calls();
        assert!(calls.iter().any(|c| verb(c) == "pull"));
        for verb_is in ["create", "init", "start", "rm"] {
            assert!(calls.iter().any(|c| verb(c) == verb_is), "{verb_is}");
        }
        for call in &calls {
            let want = match (call.program, verb(call).as_str()) {
                (Program::Cosign, _) | (_, "pull") => &pulling,
                (_, "rm") => &None,
                _ => &podman,
            };
            assert_eq!(&call.cgroup, want, "{call:?}");
        }
        let made = b.cgroup.calls();
        let leaf = made
            .iter()
            .position(|c| *c == CgroupCall::Child(podman.clone().unwrap()))
            .expect("the podman leaf is made");
        let limited = made
            .iter()
            .position(|c| *c == CgroupCall::Limit(parent.clone(), LAUNCH_LIMITS))
            .unwrap();
        assert!(limited < leaf, "{made:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_launchs_teardown_runs_outside_the_uids_bound() {
        let f = rootful_bench(134);
        let b = &f.b;
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(running.wait().await, Ok(7));
        let calls = b.exec.calls();
        let exit = calls
            .iter()
            .filter(|c| format_of(c) == STATE)
            .collect::<Vec<_>>();
        let rm = calls.iter().filter(|c| verb(c) == "rm").collect::<Vec<_>>();
        assert!(!exit.is_empty() && !rm.is_empty(), "{calls:?}");
        for call in exit.into_iter().chain(rm) {
            assert_eq!(call.cgroup, None, "{call:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_teardown_rm_that_fails_is_said_and_keeps_only_the_store() {
        let f = rootful_bench(135);
        let b = &f.b;
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        let (state, run) = (f.state_dir(), f.uid_run().join(b.hex()));
        assert!(run.join("env").exists() && state.exists());
        std::fs::create_dir_all(run.join(CONFIG_DIR).join("docker")).unwrap();
        for login in [AUTH_FILE, COSIGN_AUTH_FILE] {
            std::fs::write(run.join(CONFIG_DIR).join(login), b"sentinel-845-login").unwrap();
        }
        *b.fail.lock().unwrap() = Some("rm");
        running.kill().await;
        let want = format!(
            "maknae-launch: launch {}: the container was not removed: podman rm exited 125; \
             its store is kept for the runner's next start",
            b.hex()
        );
        let said = said_for(&b.hex());
        assert!(said.iter().any(|l| l.starts_with(&want)), "{said:?}");
        assert!(state.exists());
        for cleared in KEPT_CLEARED {
            assert!(!run.join(cleared).exists(), "{cleared}");
        }
        assert!(run.join("config/containers/storage.conf").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootless_teardown_rm_that_fails_still_wipes_its_launch_dir() {
        let b = bench();
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        assert!(b.dir().join("env").exists());
        *b.fail.lock().unwrap() = Some("rm");
        running.kill().await;
        assert!(!b.dir().exists());
        let said = said_for(&b.hex());
        assert!(
            said.iter()
                .any(|l| l.ends_with("the container was not removed: podman rm exited 125")),
            "{said:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_credential_value_podman_quotes_is_redacted_in_the_journal() {
        for (verb, line) in [
            ("pull", ": podman pull with "),
            ("rm", ": the container was not removed: podman rm "),
        ] {
            let b = bench();
            let r = b.request(&[], true);
            b.printed.lock().unwrap().push((
                verb,
                Vec::new(),
                b"Error: sentinel-807-token refused\n".to_vec(),
            ));
            *b.fail.lock().unwrap() = Some(verb);
            match b.start(&r).await {
                Ok(mut running) => running.kill().await,
                Err(e) => assert_eq!(e, TargetError::Image, "{verb}"),
            }
            let said = said_for(&b.hex());
            assert!(
                said.iter()
                    .any(|l| l.contains(line)
                        && l.ends_with("exited 125: Error: <redacted> refused")),
                "{verb}: {said:?}"
            );
            assert!(
                !said.iter().any(|l| l.contains("sentinel-807-token")),
                "{verb}: {said:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_image_pull_login_podman_quotes_is_redacted_in_the_journal() {
        use base64::Engine;
        let b = bench();
        let r = b.request(
            &[
                (tool_launch::IMAGE_CREDENTIAL, s("hub-robot")),
                (
                    tool_launch::IMAGE_CREDENTIAL_DELIVERY,
                    WireAttr::Set(vec![tool_launch::PULL.into()]),
                ),
            ],
            false,
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(IMAGE_PULL);
        let quoted =
            format!("Error: auth {encoded} for robot:sentinel-808-image, sentinel-808-image\n");
        b.printed
            .lock()
            .unwrap()
            .push(("pull", Vec::new(), quoted.into_bytes()));
        *b.fail.lock().unwrap() = Some("pull");
        assert_eq!(b.start(&r).await.err(), Some(TargetError::Image));
        let said = said_for(&b.hex());
        assert!(
            said.iter()
                .any(|l| l.ends_with("Error: auth <redacted> for <redacted>, <redacted>")),
            "{said:?}"
        );
        assert!(
            !said
                .iter()
                .any(|l| l.contains("sentinel-808") || l.contains(&encoded[..16])),
            "{said:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_rm_is_screened_before_its_tail_is_cut() {
        use maknae_proto::component::REPORT_TEXT_MAX;
        let b = bench();
        let r = b.request(&[], true);
        let mut said = vec![b'b'; 100];
        said.extend_from_slice(TOKEN);
        said.extend_from_slice(&[b'y'; REPORT_TEXT_MAX - 4]);
        b.printed.lock().unwrap().push(("rm", Vec::new(), said));
        *b.fail.lock().unwrap() = Some("rm");
        let mut running = b.start(&r).await.unwrap();
        running.kill().await;
        let want = format!(
            ": the container was not removed: podman rm exited 125: ted>{}",
            "y".repeat(REPORT_TEXT_MAX - 4)
        );
        let said = said_for(&b.hex());
        assert!(said.iter().any(|l| l.ends_with(&want)), "{said:?}");
        assert!(!said.iter().any(|l| l.contains("oken")), "{said:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_credential_value_is_redacted_from_the_error_the_target_returns() {
        let b = bench();
        let r = b.request(&[], true);
        b.printed.lock().unwrap().push((
            "create",
            Vec::new(),
            b"Error: sentinel-807-token refused".to_vec(),
        ));
        *b.fail.lock().unwrap() = Some("create");
        assert_eq!(
            refused(&b, &r).await,
            TargetError::Runtime {
                step: RuntimeStep::Create,
                stderr: ReportText::scrub(b"Error: <redacted> refused"),
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_teardown_whose_rm_succeeds_removes_both_trees() {
        let f = rootful_bench(136);
        let b = &f.b;
        let r = b.request(&[], true);
        let mut running = b.start(&r).await.unwrap();
        let (state, run) = (f.state_dir(), f.uid_run().join(b.hex()));
        assert!(run.join("env").exists() && state.exists());
        running.kill().await;
        assert!(!state.exists() && !run.exists());
        assert!(!said_for(&b.hex()).iter().any(|l| l.contains("kept")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootless_launchs_processes_start_where_its_helper_runs() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        running.kill().await;
        let calls = b.exec.calls();
        assert!(!calls.is_empty());
        assert!(calls.iter().all(|c| c.cgroup.is_none()), "{calls:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_launch_whose_cgroup_cannot_be_bounded_never_pulls() {
        let f = rootful_bench(132);
        let b = &f.b;
        b.cgroup.fail(CgroupOp::Limit);
        let r = b.request(&[], false);
        assert_eq!(b.start(&r).await.err(), Some(rt(RuntimeStep::Cgroup)));
        let parent = format!("{UNIT}/{LAUNCHES_CGROUP}/{}", b.hex());
        assert!(b
            .cgroup
            .calls()
            .contains(&CgroupCall::RemoveSubtree(parent)));
        assert!(!b.verbs().iter().any(|v| v == "pull" || v == "create"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootless_launch_is_bounded_by_its_helpers_unit_alone() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        assert!(!b
            .cgroup
            .calls()
            .iter()
            .any(|c| matches!(c, CgroupCall::Limit(..))));
        running.kill().await;
    }

    #[test]
    fn the_rootful_launch_bound_is_the_helper_units() {
        let agent = include_str!("../../../../packaging/launch/maknae-launch@.service");
        let person = include_str!("../../../../packaging/launch/user/maknae-launch.service");
        for key in ["MemoryMax=", "MemorySwapMax=", "CPUQuota=", "TasksMax="] {
            let set = |unit: &str| -> Vec<String> {
                unit.lines()
                    .filter_map(|l| l.strip_prefix(key))
                    .map(str::to_owned)
                    .collect()
            };
            assert_eq!(set(agent), set(person), "{key}");
        }
        let key = |k: &str| {
            agent
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .unwrap_or_else(|| panic!("no {k}"))
        };
        assert_eq!(key("MemorySwapMax="), "0");
        assert_eq!(
            LAUNCH_LIMITS.files()[1],
            ("memory.swap.max", "0".to_owned())
        );
        assert_eq!(key("MemoryMax="), "4G");
        assert_eq!(LAUNCH_LIMITS.memory_bytes, 4 << 30);
        assert_eq!(key("CPUQuota="), "200%");
        assert_eq!(
            LAUNCH_LIMITS.cpu_quota_us * 100 / LAUNCH_LIMITS.cpu_period_us,
            200
        );
        assert_eq!(key("TasksMax="), "4096");
        assert_eq!(LAUNCH_LIMITS.pids, 4096);
    }

    #[tokio::test(start_paused = true)]
    async fn rootful_secret_placements_are_owned_by_the_signed_uid_mode_0400() {
        let f = rootful_bench(93);
        let b = &f.b;
        let body = Zeroizing::new(b"sentinel-845-input".to_vec());
        let digest = hex_of(&maknae_crypto::sha256(&body));
        let r = b.request_with(
            &[
                ("files.path", l(&["/run/maknae/slots/body"])),
                ("files.sha256", l(&[&digest])),
            ],
            true,
            vec![("/run/maknae/slots/body".into(), body)],
        );
        let _running = b.start(&r).await.unwrap();
        let dir = b.dir();
        let mut secrets = Vec::new();
        for sub in ["credentials", "inputs"] {
            assert!(kept(&dir.join(sub), f.owner), "{sub}");
            assert_eq!(mode_of(&dir.join(sub)), 0o711, "{sub}");
            for entry in std::fs::read_dir(dir.join(sub)).unwrap() {
                secrets.push(entry.unwrap().path());
            }
        }
        if dir.join("netrc").exists() {
            secrets.push(dir.join("netrc"));
        }
        assert!(secrets.len() >= 2, "{secrets:?}");
        for secret in &secrets {
            assert!(given(secret, f.owner), "{}", secret.display());
            assert_eq!(mode_of(secret), 0o400, "{}", secret.display());
        }
        assert!(kept(&dir.join("stdin"), f.owner));
        assert_eq!(mode_of(&dir.join("stdin")), 0o600);
    }

    #[tokio::test(start_paused = true)]
    async fn rootful_env_file_is_root_owned_0400_and_ruleset_the_callers_group_0440() {
        let f = rootful_bench(94);
        let b = &f.b;
        let r = b.request(&proxied(), false);
        let _running = b.start(&r).await.unwrap();
        let (env, ruleset) = (b.dir().join("env"), b.dir().join(RULESET_FILE));
        assert!(kept(&env, f.owner) && mode_of(&env) == 0o400);
        let held = std::fs::symlink_metadata(&ruleset).unwrap();
        assert_eq!(held.uid(), maknae_io::effective_uid());
        assert_eq!(held.gid(), f.owner.gid);
        assert_eq!(mode_of(&ruleset), 0o440);
        let identity = std::str::from_utf8(TOOL_IDENTITY).unwrap();
        let url = format!("http://maknae:{identity}@127.0.0.1:9798");
        assert_eq!(
            std::fs::read_to_string(&env).unwrap(),
            format!("HTTPS_PROXY={url}\nhttps_proxy={url}\n")
        );
        for call in b.exec.calls() {
            for arg in &call.args {
                assert!(!arg.to_string_lossy().contains(identity), "{arg:?}");
            }
        }
        for empty in [EMPTY_FILE, EMPTY_DIR] {
            assert!(kept(&b.dir().join(empty), f.owner), "{empty}");
        }
        assert_eq!(mode_of(&b.dir().join(EMPTY_FILE)), 0o444);
        assert_eq!(mode_of(&b.dir().join(EMPTY_DIR)), 0o555);
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxied_rootful_ruleset_forwards_the_relay_port_to_the_proxy_socket() {
        let f = rootful_bench(95);
        let r = f.b.request(&proxied(), false);
        let _running = f.b.start(&r).await.unwrap();
        let placed: RulesetSpec =
            maknae_confine::decode(&std::fs::read(f.b.dir().join(RULESET_FILE)).unwrap()).unwrap();
        assert!(placed.tcp_connect.contains(&RELAY_PORT));
        assert_eq!(
            placed.forward,
            Some(Forward {
                listen_port: RELAY_PORT,
                socket: PROXY_SOCKET.into(),
            })
        );
        let b = bench();
        let r = b.request(&proxied(), false);
        let _running = b.start(&r).await.unwrap();
        let placed = maknae_confine::decode(&std::fs::read(b.dir().join(RULESET_FILE)).unwrap());
        assert_eq!(placed.unwrap().forward, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_proxy_socket_path_is_owned_by_the_uid_mode_0600() {
        use std::os::unix::fs::FileTypeExt;
        let f = rootful_bench(96);
        let b = &f.b;
        let r = b.request(&proxied(), false);
        let _running = b.start(&r).await.unwrap();
        let socket = b.dir().join("proxy.sock");
        let at = std::fs::symlink_metadata(&socket).unwrap();
        assert!(at.file_type().is_socket());
        assert!(given(&socket, f.owner));
        assert_eq!(at.mode() & 0o7777, 0o600);
        let bind = format!(
            "--volume={}:{PROXY_SOCKET}:rw,noexec,nosuid,nodev",
            socket.display()
        );
        assert!(b.call("create").args.contains(&bind.into()));
        let verbs = b.verbs();
        assert!(
            !verbs.iter().any(|v| v == "network" || v == "unshare"),
            "{verbs:?}"
        );
        let started = f.relayed.started.lock().unwrap();
        assert_eq!(started.len(), 2);
        let relay_leaf = format!("{}/{RELAY_CGROUP}", b.launch_cgroup());
        assert_eq!(
            started[1],
            (
                format!("unix {}", socket.display()),
                PROXY.parse().unwrap(),
                relay_leaf
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn listeners_are_created_with_the_relay_socket_context() {
        let f = rootful_bench(97);
        let r = f.b.request(&proxied(), false);
        let mut running = f.b.start(&r).await.unwrap();
        assert_eq!(f.contexts(), ["tcp", "unix"]);
        running.kill().await;
        let g = rootful_bench(98);
        let r = g.b.request(&[], false);
        let _running = g.b.start(&r).await.unwrap();
        assert_eq!(g.contexts(), ["tcp"], "a pull listener whatever the route");
        assert_eq!(
            crate::podman::layout::relay_context("system_u:system_r:maknae_tool_run_people_t:s0\n")
                .as_deref(),
            Some("system_u:system_r:maknae_tool_relay_sock_t:s0")
        );
        assert_eq!(
            crate::podman::layout::relay_context("system_u:system_r:t:s0-s0:c0.c1023").as_deref(),
            Some("system_u:system_r:maknae_tool_relay_sock_t:s0-s0:c0.c1023")
        );
        for bad in ["", "u:r:t", "u::t:s0", ":r:t:s0", "u:r:t:"] {
            assert_eq!(crate::podman::layout::relay_context(bad), None, "{bad:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rootful_pull_listener_is_bound_by_root_before_the_relay_starts() {
        let f = rootful_bench(99);
        let b = &f.b;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let started = f.relayed.started.lock().unwrap();
        let (listener, upstream, into) = &started[0];
        let at = listener.strip_prefix("tcp ").unwrap();
        let at: SocketAddrV4 = at.parse().unwrap();
        assert_eq!(*at.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(at.port(), 0);
        assert_eq!(*upstream, PROXY.parse().unwrap());
        let pull_leaf = format!("{}/{PULL_CGROUP}", b.launch_cgroup());
        assert_eq!(*into, pull_leaf);
        let calls = b.cgroup.calls();
        let pos = |c: CgroupCall| calls.iter().position(|x| *x == c).unwrap();
        assert!(
            pos(CgroupCall::Child(pull_leaf.clone())) < pos(CgroupCall::Kill(pull_leaf.clone()))
        );
        assert!(
            pos(CgroupCall::RemoveSubtree(pull_leaf.clone()))
                < pos(CgroupCall::Enable(
                    b.launch_cgroup(),
                    CONTROLLERS.iter().map(|c| (*c).to_owned()).collect()
                )),
            "{calls:?}"
        );
        let pull = b.call("pull");
        let proxy = pull
            .env
            .iter()
            .find(|(k, _)| *k == "HTTPS_PROXY")
            .unwrap()
            .1
            .to_string_lossy()
            .into_owned();
        assert!(proxy.ends_with(&format!("@{at}")), "{proxy}");
        assert_eq!(
            f.relayed.kills.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the pull's relay ends with the pull"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_refuses_its_kill_is_journalled_and_does_not_hold_the_launch() {
        let f = rootful_bench(130);
        f.relayed
            .refuse
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *f.relayed.watched.lock().unwrap() = Some(f.b.cgroup.clone());
        let b = &f.b;
        let r = b.request(&proxied(), false);
        let started = tokio::time::timeout(Duration::from_secs(3600), b.start(&r)).await;
        let mut running = started.expect("the pull's relay held the launch").unwrap();
        let pull_leaf = format!("{}/{PULL_CGROUP}", b.launch_cgroup());
        let calls = b.cgroup.calls();
        let pos = |c: CgroupCall| calls.iter().position(|x| *x == c).unwrap();
        let pull_killed = pos(CgroupCall::Kill(pull_leaf.clone()));
        assert!(pull_killed < pos(CgroupCall::RemoveSubtree(pull_leaf)));
        let relay_killed = f.relayed.killed_at.lock().unwrap()[0];
        assert!(
            pull_killed < relay_killed,
            "the pull leaf is killed before its relay: {calls:?}"
        );
        let ended = tokio::time::timeout(Duration::from_secs(3600), running.kill()).await;
        assert!(ended.is_ok(), "the tool's relay held the end");
        let refused: Vec<String> = said_for(&b.hex())
            .into_iter()
            .filter(|l| l.contains("refused its kill"))
            .collect();
        assert_eq!(refused.len(), 2, "{:?}", said_for(&b.hex()));
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_pull_relay_that_never_readies_refuses_before_the_pull() {
        struct Silent;
        impl Relays for Silent {
            fn start(
                &self,
                _: OwnedFd,
                _: SocketAddrV4,
                _: &dyn CgroupOps,
            ) -> io::Result<Box<dyn ExecChild>> {
                Ok(Box::new(ReadyChild {
                    said: true,
                    killed: false,
                    refuse: false,
                    kills: Arc::default(),
                    watched: None,
                }))
            }
        }
        let mut f = rootful_bench(100);
        f.b.podman.layout.relays = Arc::new(Silent);
        let r = f.b.request(&[], false);
        assert_eq!(refused(&f.b, &r).await, rt(RuntimeStep::Relay));
        assert!(!f.b.verbs().iter().any(|v| v == "pull"));
        assert!(!f.b.dir().exists() && !f.state_dir().exists());
    }

    #[test]
    fn a_workspace_whose_inode_changed_is_refused() {
        let f = rootful_bench(101);
        let layout = &f.b.podman.layout;
        let ws = f.b.rig.work_dir("held");
        let fd = maknae_io::open_directory_for_delegation(&ws).unwrap();
        assert_eq!(layout.workspace_check(&ws, &fd), Ok(()));
        std::fs::rename(&ws, ws.with_extension("old")).unwrap();
        std::fs::create_dir(&ws).unwrap();
        assert_eq!(
            layout.workspace_check(&ws, &fd),
            Err(crate::podman::render::RenderRefusal::Workspace)
        );
        std::fs::remove_dir(&ws).unwrap();
        assert_eq!(
            layout.workspace_check(&ws, &fd),
            Err(crate::podman::render::RenderRefusal::Workspace)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_workspace_replaced_before_create_is_never_created() {
        for step in [Step::Render, Step::Create] {
            let f = rootful_bench(102);
            let b = &f.b;
            let r = b.request(&[], false);
            let ws = b.ws.clone();
            b.podman.switches.on(step, move || {
                std::fs::rename(&ws, ws.with_extension("old")).unwrap();
                std::fs::create_dir(&ws).unwrap();
            });
            assert_eq!(refused(b, &r).await, TargetError::Render, "{step:?}");
            assert!(!b.verbs().iter().any(|v| v == "create"), "{step:?}");
            assert!(!b.dir().exists(), "{step:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_rw_volume_is_owned_by_the_signed_uid_under_a_root_owned_parent() {
        let f = rootful_bench(103);
        let b = &f.b;
        let r = b.request(&[], false);
        let _running = b.start(&r).await.unwrap();
        let volumes = f.uid_state().join(VOLUMES);
        let rels = volume_dirs(&r.signed).unwrap();
        assert_eq!(rels.len(), 1);
        let leaf = volumes.join(&rels[0]);
        assert!(given(&leaf, f.owner));
        assert_eq!(mode_of(&leaf), 0o700);
        let mut at = leaf.parent().unwrap();
        loop {
            assert!(kept(at, f.owner), "{}", at.display());
            assert_eq!(mode_of(at), 0o711, "{}", at.display());
            if at == volumes {
                break;
            }
            at = at.parent().unwrap();
        }
        let bind = format!("--volume={}:/var/cache/cargo-target:", leaf.display());
        assert!(b
            .call("create")
            .args
            .iter()
            .any(|a| a.to_string_lossy().starts_with(&bind)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_post_init_mount_mismatch_ends_as_not_started_mount_in_both_layouts() {
        let b = bench();
        let r = b.request(&[], false);
        let elsewhere = b.rig.work_dir("elsewhere");
        b.overrides.lock().unwrap().insert(b.ws.clone(), elsewhere);
        assert_eq!(refused(&b, &r).await, TargetError::Mount);
        assert!(!b.verbs().iter().any(|v| v == "start"));
        b.assert_ended();
        type Swap = fn(&Rootful) -> (PathBuf, PathBuf);
        let swaps: [(&str, Swap, bool); 3] = [
            (
                "workspace",
                |f| (f.b.ws.clone(), f.b.rig.work_dir("elsewhere")),
                false,
            ),
            (
                "proxy socket",
                |f| (PROXY_SOCKET.into(), f.b.dir().join(EMPTY_FILE)),
                true,
            ),
            (
                "ruleset",
                |f| (RULESET_PATH.into(), f.b.dir().join(EMPTY_FILE)),
                false,
            ),
        ];
        for (what, swap, proxy) in swaps {
            let f = rootful_bench(104);
            let r = match proxy {
                true => f.b.request(&proxied(), false),
                false => f.b.request(&[], false),
            };
            let (at, to) = swap(&f);
            f.b.overrides.lock().unwrap().insert(at, to);
            assert_eq!(refused(&f.b, &r).await, TargetError::Mount, "{what}");
            assert!(!f.b.verbs().iter().any(|v| v == "start"), "{what}");
            f.b.assert_ended();
            assert!(!f.state_dir().exists(), "{what}");
        }
        assert_eq!(
            TargetError::Mount.exit(),
            LaunchExit::NotStarted(LaunchRefusalCode::Mount)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn every_launch_directory_on_roots_path_is_root_owned() {
        fn dirs_beneath(at: &Path, out: &mut Vec<PathBuf>) {
            out.push(at.to_path_buf());
            for entry in std::fs::read_dir(at).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    dirs_beneath(&entry.path(), out);
                }
            }
        }
        let f = rootful_bench(105);
        let b = &f.b;
        let r = b.request(&proxied(), true);
        let _running = b.start(&r).await.unwrap();
        let mut dirs = vec![f.uid_run(), f.uid_state(), f.uid_state().join(LAUNCHES)];
        dirs_beneath(&b.dir(), &mut dirs);
        dirs_beneath(&f.state_dir(), &mut dirs);
        assert!(dirs.len() > 8, "{dirs:?}");
        for dir in &dirs {
            assert!(kept(dir, f.owner), "{}", dir.display());
            assert_eq!(mode_of(dir) & 0o022, 0, "{}", dir.display());
        }
        for traversed in [f.uid_run(), f.uid_state(), b.dir()] {
            assert_eq!(mode_of(&traversed), 0o711, "{}", traversed.display());
        }
        assert_eq!(mode_of(&f.state_dir()), 0o700);
    }

    #[tokio::test(start_paused = true)]
    async fn the_sbom_walk_runs_in_both_layouts() {
        let rootless = bench();
        let rootful = rootful_bench(106);
        for site in [&rootless.site, &rootful.b.site] {
            let mut site = site.lock().unwrap();
            site.images.signature = false;
            site.images.sbom = true;
        }
        let r = rootless.request(&[], false);
        let _running = rootless.start(&r).await.unwrap();
        assert_eq!(
            rootless.verbs()[..3],
            ["pull", "verify-attestation", "create"]
        );
        let r = rootful.b.request(&[], false);
        let _running = rootful.b.start(&r).await.unwrap();
        assert_eq!(
            rootful.b.verbs()[..3],
            ["pull", "verify-attestation", "create"]
        );
        let attest = rootful.b.call("verify-attestation");
        let proxy = attest
            .env
            .iter()
            .find(|(k, _)| *k == "HTTPS_PROXY")
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap();
        let started = rootful.relayed.started.lock().unwrap();
        let at = started[0].0.strip_prefix("tcp ").unwrap();
        assert!(proxy.ends_with(&format!("@{at}")), "{proxy}");
    }

    fn unreachable() -> PathBuf {
        PathBuf::from("/sentinel-845-unreachable")
    }

    #[tokio::test(start_paused = true)]
    async fn a_container_path_that_cannot_be_reached_at_any_check_refuses() {
        type Swap = fn(&Bench) -> PathBuf;
        let cases: [(&str, Swap); 4] = [
            ("workspace", |b| b.ws.clone()),
            ("mask", |b| b.ws.join(".env")),
            ("ruleset", |_| RULESET_PATH.into()),
            ("confine", |_| CONFINE_PATH.into()),
        ];
        for (what, at) in cases {
            let b = bench();
            let r = b.request(&[], false);
            b.overrides.lock().unwrap().insert(at(&b), unreachable());
            assert_eq!(refused(&b, &r).await, TargetError::Mount, "{what}");
            b.assert_ended();
        }
        let b = bench();
        std::fs::create_dir_all(b.ws.join("a/b")).unwrap();
        std::fs::write(b.ws.join("a/b/secret"), b"sentinel-845-secret").unwrap();
        let mask = format!("{}/a/b/secret", b.ws.display());
        let r = b.request(&[("workspace.mask", l(&[&mask]))], false);
        b.overrides
            .lock()
            .unwrap()
            .insert(b.ws.join("a"), unreachable());
        assert_eq!(refused(&b, &r).await, TargetError::Mount, "ancestor");
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_whose_mask_stand_ins_are_gone_is_refused() {
        for gone in [EMPTY_FILE, EMPTY_DIR] {
            let b = bench();
            let r = b.request(&[], false);
            let at = b.dir().join(gone);
            b.podman.switches.on(Step::Pid, move || {
                let _ = std::fs::remove_file(&at);
                let _ = std::fs::remove_dir(&at);
            });
            assert_eq!(refused(&b, &r).await, TargetError::Mount, "{gone}");
            b.assert_ended();
        }
    }

    #[test]
    fn a_rootless_layout_has_no_socket_route() {
        let b = bench();
        let layout = &b.podman.layout;
        assert_eq!(layout.route(), Route::Pasta);
        let mut dirs = layout.place("sentinel-845-l").unwrap();
        let listener = layout.tool_listener(&mut dirs.run).unwrap_err();
        assert_eq!(listener.kind(), io::ErrorKind::Unsupported);
        let held: OwnedFd = std::net::TcpListener::bind("127.0.0.1:0").unwrap().into();
        let relay = layout
            .tool_relay(held, PROXY.parse().unwrap(), &b.cgroup)
            .err()
            .unwrap();
        assert_eq!(relay.kind(), io::ErrorKind::Unsupported);
        let pull = layout
            .pull_proxy(PROXY.parse().unwrap(), &mut || {
                panic!("a rootless pull has no relay to place")
            })
            .unwrap();
        assert_eq!(pull.addr, PROXY.parse().unwrap());
        assert!(pull.relay.is_none() && pull.cgroup.is_none());
        assert!(dirs.wipe().is_empty());
    }

    #[test]
    fn a_volume_path_that_is_not_a_name_is_refused_in_both_layouts() {
        use std::os::unix::ffi::OsStrExt;
        let rootless = bench();
        let rootful = rootful_bench(107);
        let bad = Path::new(std::ffi::OsStr::from_bytes(b"task-0a1b/\xff"));
        assert!(rootless.podman.layout.make_volume(bad).is_err());
        assert!(rootful.b.podman.layout.make_volume(bad).is_err());
        assert!(rootful.b.podman.layout.make_volume(Path::new("")).is_err());
        let volumes = rootful.uid_state().join(VOLUMES);
        std::fs::write(volumes.join("task-file"), b"").unwrap();
        assert!(rootful
            .b
            .podman
            .layout
            .make_volume(Path::new("task-file/cargo_target"))
            .is_err());
        assert!(!volumes.join("task-file").is_dir());
    }

    #[test]
    fn a_rootful_tree_another_may_write_is_refused() {
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let base = t.path().canonicalize().unwrap();
        let (state, run) = (base.join("state"), base.join("run"));
        for d in [&state, &run] {
            std::fs::create_dir(d).unwrap();
        }
        let owner = tool_owner(&base);
        let open = |state_anchor: &Anchor, run_anchor: &Anchor| {
            RootfulLayout::open(
                AudienceTrees {
                    audience: "people",
                    state: state_anchor,
                    state_path: &state,
                    run: run_anchor,
                    run_path: &run,
                },
                owner,
                Vec::new(),
                SocketLabel::Unlabeled,
                Arc::new(FakeRelays(Arc::default())),
                Arc::default(),
            )
        };
        let (state_anchor, run_anchor) = (private(&state), private(&run));
        let uid = owner.uid.to_string();
        std::fs::create_dir(run.join(&uid)).unwrap();
        std::fs::set_permissions(run.join(&uid), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open(&state_anchor, &run_anchor).is_err());
        std::fs::set_permissions(run.join(&uid), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(run.join(&uid).join(STORE_TMP), b"").unwrap();
        assert!(open(&state_anchor, &run_anchor).is_err());
        std::fs::remove_file(run.join(&uid).join(STORE_TMP)).unwrap();
        let opened = open(&state_anchor, &run_anchor).unwrap();
        assert_eq!(mode_of(&run.join(&uid)), 0o711);
        assert_eq!(opened.volumes_dir(), state.join(&uid).join(VOLUMES));
    }

    #[test]
    fn a_proxy_socket_already_there_is_refused() {
        let f = rootful_bench(108);
        let layout = &f.b.podman.layout;
        let mut dirs = layout.place("sentinel-845-l").unwrap();
        let first = layout.tool_listener(&mut dirs.run).unwrap();
        let again = layout.tool_listener(&mut dirs.run).unwrap_err().to_string();
        let placed = dirs
            .run
            .view()
            .dir
            .join(crate::podman::render::PROXY_SOCKET_FILE);
        assert!(again.contains(&placed.display().to_string()), "{again}");
        drop(first);
        assert!(dirs.wipe().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxy_socket_that_cannot_be_placed_is_refused_with_its_cause() {
        let f = rootful_bench(113);
        let at = f.b.dir().join(crate::podman::render::PROXY_SOCKET_FILE);
        let squat = at.clone();
        f.b.podman.switches.on(Step::Network, move || {
            std::fs::write(&squat, b"sentinel-845-squat").unwrap();
        });
        let r = f.b.request(&proxied(), false);
        assert_eq!(refused(&f.b, &r).await, rt(RuntimeStep::Proxy));
        let want = format!(
            "maknae-launch: launch {} refused: the proxy socket cannot be placed: ",
            f.b.hex()
        );
        let said = SAID.lock().unwrap();
        let line = said.iter().find(|l| l.starts_with(&want)).expect(&want);
        assert!(line.contains(&at.display().to_string()), "{line}");
        assert!(
            f.relayed.started.lock().unwrap().len() == 1,
            "only the pull's relay"
        );
    }

    #[test]
    fn a_listener_with_no_context_is_made_directly() {
        let mut f = rootful_bench(109);
        f.b.podman.layout.socket = SocketLabel::Unlabeled;
        let layout = &f.b.podman.layout;
        let pull = layout
            .pull_proxy(PROXY.parse().unwrap(), &mut || {
                f.b.cgroup.child("sentinel-845-pull")
            })
            .unwrap();
        assert_eq!(*pull.addr.ip(), Ipv4Addr::LOCALHOST);
        assert!(f.contexts().is_empty());
        let unplaced = layout.pull_proxy(PROXY.parse().unwrap(), &mut || {
            Err(io::Error::other("sentinel-845-leaf"))
        });
        assert_eq!(unplaced.err().unwrap().to_string(), "sentinel-845-leaf");
        assert_eq!(
            f.relayed.started.lock().unwrap().len(),
            1,
            "no relay without its cgroup"
        );
    }

    #[test]
    fn the_sockcreate_seam_labels_with_the_given_context() {
        let own = std::fs::read_to_string("/proc/thread-self/attr/current").unwrap_or_default();
        let own = own.trim_end_matches(['\n', '\0']).to_owned();
        let made = crate::podman::layout::with_sockcreate(&own, &mut || {
            std::net::TcpListener::bind("127.0.0.1:0").map(OwnedFd::from)
        });
        match std::path::Path::new(maknae_io::SELINUX_ENFORCE).exists() {
            true => assert!(made.is_ok(), "{made:?}"),
            false => assert!(made.is_err()),
        }
    }

    #[test]
    fn an_uncleared_socket_context_ends_the_process() {
        use maknae_io::SockCreateError;
        fn uncleared(
            _: &str,
            make: &mut dyn FnMut() -> io::Result<OwnedFd>,
        ) -> Result<OwnedFd, SockCreateError> {
            drop(make());
            Err(SockCreateError::Uncleared(io::Error::other(
                "sentinel-845-clear",
            )))
        }
        fn fatal(why: &SockCreateError) -> ! {
            panic!("fatal: {why}")
        }
        let mut f = rootful_bench(112);
        let default: Uncleared = abort_uncleared;
        assert_eq!(f.b.podman.layout.uncleared as usize, default as usize);
        f.b.podman.layout.sockcreate = uncleared;
        f.b.podman.layout.uncleared = fatal;
        let layout = &f.b.podman.layout;
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            layout.pull_proxy(PROXY.parse().unwrap(), &mut || {
                f.b.cgroup.child("sentinel-845-pull")
            })
        }));
        let why = ended.err().unwrap().downcast::<String>().unwrap();
        assert_eq!(
            *why,
            "fatal: the thread's socket context cannot be cleared: sentinel-845-clear"
        );
        assert!(f.relayed.started.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_rootful_pull_relay_or_listener_that_cannot_start_refuses_before_the_pull() {
        struct Refusing;
        impl Relays for Refusing {
            fn start(
                &self,
                _: OwnedFd,
                _: SocketAddrV4,
                _: &dyn CgroupOps,
            ) -> io::Result<Box<dyn ExecChild>> {
                Err(io::Error::other("sentinel-845-relay"))
            }
        }
        fn refusing_sockcreate(
            _: &str,
            _: &mut dyn FnMut() -> io::Result<OwnedFd>,
        ) -> Result<OwnedFd, maknae_io::SockCreateError> {
            Err(maknae_io::SockCreateError::Failed(io::Error::other(
                "sentinel-845-sockcreate",
            )))
        }
        for relay in [true, false] {
            let mut f = rootful_bench(110);
            match relay {
                true => f.b.podman.layout.relays = Arc::new(Refusing),
                false => f.b.podman.layout.sockcreate = refusing_sockcreate,
            }
            let r = f.b.request(&[], false);
            assert_eq!(refused(&f.b, &r).await, rt(RuntimeStep::Relay), "{relay}");
            assert!(!f.b.verbs().iter().any(|v| v == "pull"), "{relay}");
            assert!(!f.b.dir().exists() && !f.state_dir().exists(), "{relay}");
        }
    }
}
