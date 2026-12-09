//! The production target: each admitted launch as one rootless Podman container in its own
//! cgroup, its files in `<runtime>/launches/<invocation>` and every trace of it removed when
//! it ends (#807).
use super::conf::{
    config_tree, spawn_env, ConfigEntry, Roots, SpawnDirs, CONFIG_DIR, TMP_DIR, XDG_DIR,
};
use super::render::{
    global_args, render, volume_dirs, Baseline, Layout, CONTAINER_CREDENTIALS, CONTAINER_HOME,
    CONTAINER_NETRC,
};
use super::runtime::{registry_drop_in, DropIns};
use super::seam::{output_within, Exec, ExecChild, ExecOutput, ExecSpec};
use crate::boot::{CONTROLLERS, LAUNCHES, LAUNCH_CGROUP, RM_TIMEOUT};
use crate::target::{BoxFuture, LaunchRequest, Running, Target, TargetError};
use maknae_config::{LaunchFile, PathGlob};
use maknae_io::cgroup::{CgroupOps, Signal};
use maknae_io::container::Reached;
use maknae_io::mask_walk::{MaskSet, MAX_WALK_ENTRIES};
use maknae_io::placement::{Placement, PlacementView};
use maknae_io::program::Program;
use maknae_io::Anchor;
use maknae_launch_gate::CutHandle;
use maknae_proto::{WireAttr, WireObligation};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const STEP_TIMEOUT: Duration = Duration::from_secs(60);
pub const POPULATED_POLL: Duration = Duration::from_millis(100);
pub const GRACE_POLLS: u32 = 100;
pub const UNKNOWN_EXIT: i32 = -1;
pub const EMPTY_FILE: &str = "empty";
pub const EMPTY_DIR: &str = "empty.d";
pub const PAUSE_PID: &str = "xdg/libpod/tmp/pause.pid";
pub const PAUSE_COMM: &str = "catatonit";

/// What the target reads of the host's processes: a path reached inside a process's root, and
/// the end of the runtime's pause process.
pub trait Proc: Send + Sync {
    fn reach(&self, pid: u32, path: &Path) -> io::Result<Reached>;
    fn end_pause(&self, pid_file: &Path) -> io::Result<bool>;
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::RecordingProc;

#[cfg(any(test, feature = "test-support"))]
mod fake {
    use super::*;
    use std::sync::{Mutex, PoisonError};

    type Respond = dyn Fn(u32, &Path) -> io::Result<Reached> + Send + Sync;

    /// Answers each reach from `respond` and records it; every pause file asked for is
    /// recorded and ended.
    pub struct RecordingProc {
        respond: Box<Respond>,
        reached: Mutex<Vec<(u32, PathBuf)>>,
        paused: Mutex<Vec<PathBuf>>,
        pause_fails: bool,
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
            }
        }

        /// Every pause file asked for is recorded, then refused.
        pub fn failing_pause(self) -> Self {
            Self {
                pause_fails: true,
                ..self
            }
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
            self.reached
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((pid, path.to_path_buf()));
            (self.respond)(pid, path)
        }

        fn end_pause(&self, pid_file: &Path) -> io::Result<bool> {
            self.paused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(pid_file.to_path_buf());
            match self.pause_fails {
                true => Err(io::Error::other("sentinel-807-pause")),
                false => Ok(true),
            }
        }
    }
}

pub const STORAGE: &str = "storage";
pub const VOLUMES: &str = "volumes";

/// The helper's directories: launches under the runtime directory, the image store and the
/// volumes under the state directory. Each is owner-only, made when absent.
pub struct Places {
    pub launches: Anchor,
    pub launches_path: PathBuf,
    pub image_store: PathBuf,
    pub volumes: Anchor,
    pub volumes_path: PathBuf,
}

impl Places {
    pub fn open(
        runtime: &Anchor,
        runtime_path: &Path,
        state: &Anchor,
        state_path: &Path,
    ) -> Result<Places, maknae_io::placement::PlacementError> {
        use maknae_io::placement::private_dir;
        let launches = private_dir(runtime, LAUNCHES)?;
        private_dir(state, STORAGE)?;
        let volumes = private_dir(state, VOLUMES)?;
        Ok(Places {
            launches,
            launches_path: runtime_path.join(LAUNCHES),
            image_store: state_path.join(STORAGE),
            volumes,
            volumes_path: state_path.join(VOLUMES),
        })
    }
}

pub struct Podman {
    pub exec: Arc<dyn Exec>,
    pub proc: Arc<dyn Proc>,
    pub cgroup: Arc<dyn CgroupOps>,
    pub places: Places,
    pub baseline: Baseline,
    pub site: LaunchFile,
    pub drop_ins: PathBuf,
    pub root_owner: u32,
    #[cfg(feature = "test-support")]
    pub switches: Switches,
}

/// One launch's state; each part is released by [`Launch::end`], which every end path runs.
struct Launch {
    podman: Runner,
    proc: Arc<dyn Proc>,
    layout: Layout,
    dir: PathBuf,
    placement: Option<Placement>,
    created: bool,
    cgroup: Option<Box<dyn CgroupOps>>,
    child: Option<Box<dyn ExecChild>>,
}

fn not_cut(cut: &CutHandle) -> Result<(), TargetError> {
    match cut.now() {
        Some(_) => Err(TargetError::Stopped),
        None => Ok(()),
    }
}

fn str_param<'a>(signed: &'a WireObligation, key: &str) -> Option<&'a str> {
    match signed.params.get(key) {
        Some(WireAttr::Str(s)) => Some(s),
        _ => None,
    }
}

fn list_param<'a>(signed: &'a WireObligation, key: &str) -> &'a [String] {
    match signed.params.get(key) {
        Some(WireAttr::List(items)) => items,
        _ => &[],
    }
}

fn int_param(signed: &WireObligation, key: &str) -> Option<u64> {
    match signed.params.get(key) {
        Some(WireAttr::Int(n)) => u64::try_from(*n).ok(),
        _ => None,
    }
}

fn pid_of(out: &ExecOutput) -> Result<u32, TargetError> {
    std::str::from_utf8(&out.stdout)
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .filter(|p| *p > 0)
        .ok_or(TargetError::Runtime)
}

fn code_of(out: &ExecOutput) -> Option<i32> {
    std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok()
}

/// The container's podman invocations, each with the launch's own roots and environment.
struct Runner {
    exec: Arc<dyn Exec>,
    name: String,
    dirs: SpawnDirs,
    globals: Vec<OsString>,
}

impl Runner {
    fn spec(&self, args: &[&str]) -> ExecSpec {
        let mut all = self.globals.clone();
        all.extend(args.iter().map(OsString::from));
        ExecSpec {
            program: Program::Podman,
            args: all,
            env: spawn_env(&self.dirs),
            stdin: None,
        }
    }

    async fn run(&self, cut: &CutHandle, spec: ExecSpec) -> Result<ExecOutput, TargetError> {
        tokio::select! {
            biased;
            _ = cut.wait() => Err(TargetError::Stopped),
            out = output_within(&*self.exec, spec, STEP_TIMEOUT) => match out {
                Ok(out) if out.success() => Ok(out),
                _ => Err(TargetError::Runtime),
            },
        }
    }

    async fn pid(&self, cut: &CutHandle) -> Result<u32, TargetError> {
        let out = self
            .run(
                cut,
                self.spec(&["inspect", "--format", "{{.State.Pid}}", &self.name]),
            )
            .await?;
        pid_of(&out)
    }

    async fn exit_code(&self) -> Option<i32> {
        let spec = self.spec(&["inspect", "--format", "{{.State.ExitCode}}", &self.name]);
        match output_within(&*self.exec, spec, STEP_TIMEOUT).await {
            Ok(out) if out.success() => code_of(&out),
            _ => None,
        }
    }
}

impl Launch {
    /// Ends every process in the launch's cgroup, gently first, then removes the container,
    /// the pause process, the placed files and the cgroup. Each step runs whatever an earlier
    /// one did; the code is read for a normal exit only.
    async fn end(&mut self, normal: bool) -> Option<i32> {
        if let Some(cgroup) = &self.cgroup {
            let _ = cgroup.signal_subtree(Signal::Term);
            for _ in 0..GRACE_POLLS {
                if !cgroup.populated().unwrap_or(false) {
                    break;
                }
                tokio::time::sleep(POPULATED_POLL).await;
            }
            let _ = cgroup.kill();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait().await;
        }
        let code = match normal && self.created {
            true => self.podman.exit_code().await,
            false => None,
        };
        if self.created {
            let p = &self.podman;
            let rm = p.spec(&["rm", "--force", "--time=0", &p.name]);
            let _ = output_within(&*p.exec, rm, RM_TIMEOUT).await;
            self.created = false;
        }
        let _ = self.proc.end_pause(&self.dir.join(PAUSE_PID));
        if let Some(placement) = self.placement.take() {
            placement.wipe();
        }
        if let Some(cgroup) = self.cgroup.take() {
            let _ = cgroup.remove_subtree();
        }
        code
    }
}

struct Started {
    launch: Launch,
}

impl Running for Started {
    fn wait(&mut self) -> BoxFuture<'_, i32> {
        Box::pin(async move {
            if let Some(mut child) = self.launch.child.take() {
                let _ = child.wait().await;
            }
            self.launch.end(true).await.unwrap_or(UNKNOWN_EXIT)
        })
    }

    fn kill(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.launch.end(false).await;
        })
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Image,
    Created,
}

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

    #[derive(Clone, Default)]
    pub struct Switches {
        pause: Arc<Mutex<Option<Hook>>>,
    }

    impl Switches {
        /// The next launch to reach `step` waits there until the pause is released.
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

        pub(super) async fn hold(&self, step: Step) {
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

impl Podman {
    fn launch(&self, hex: &str) -> Result<Launch, TargetError> {
        let dir = self.places.launches_path.join(hex);
        let roots = Roots::within(&dir);
        let layout = Layout {
            root: roots.root,
            runroot: roots.runroot,
            image_store: self.places.image_store.clone(),
            cgroup_parent: format!(
                "{}/{LAUNCH_CGROUP}{hex}",
                self.cgroup.relative().trim_end_matches('/')
            ),
            volumes: self.places.volumes_path.clone(),
            empty_file: dir.join(EMPTY_FILE),
            empty_dir: dir.join(EMPTY_DIR),
        };
        Ok(Launch {
            podman: Runner {
                exec: Arc::clone(&self.exec),
                name: format!("maknae-{hex}"),
                dirs: SpawnDirs::within(&dir),
                globals: global_args(&layout).map_err(|_| TargetError::Render)?,
            },
            proc: Arc::clone(&self.proc),
            layout,
            dir,
            placement: None,
            created: false,
            cgroup: None,
            child: None,
        })
    }

    fn place(&self, hex: &str, req: &LaunchRequest<'_>) -> Result<Placement, TargetError> {
        let paths = list_param(req.signed, "files.path");
        let digests = list_param(req.signed, "files.sha256");
        let mut files = Vec::new();
        for (path, bytes) in &req.inputs.files {
            let i = paths
                .iter()
                .position(|p| p == path)
                .ok_or(TargetError::Placement)?;
            let digest = digests.get(i).ok_or(TargetError::Placement)?;
            files.push((digest.as_str(), bytes.as_slice()));
        }
        maknae_io::placement::place(
            &self.places.launches,
            hex,
            req.credentials,
            str_param(req.signed, "credential.server"),
            req.inputs.stdin.as_deref().map(Vec::as_slice),
            &files,
        )
        .map_err(|_| TargetError::Placement)
    }

    async fn masks(&self, req: &LaunchRequest<'_>) -> Result<MaskSet, TargetError> {
        let (Some(root), Some(ws)) = (str_param(req.signed, "workspace.root"), req.workspace)
        else {
            return Ok(MaskSet::default());
        };
        let globs = list_param(req.signed, "workspace.mask")
            .iter()
            .map(|p| PathGlob::parse(p))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| TargetError::Mask)?;
        let root = PathBuf::from(root);
        let ws = ws.try_clone().map_err(|_| TargetError::Mask)?;
        tokio::task::spawn_blocking(move || {
            let matches = |rel: &Path| {
                let at = root.join(rel);
                globs.iter().any(|g| g.matches(&at, None).unwrap_or(true))
            };
            maknae_io::mask_walk::walk(&ws, &matches, MAX_WALK_ENTRIES)
        })
        .await
        .map_err(|_| TargetError::Mask)?
        .map_err(|_| TargetError::Mask)
    }

    fn configure(&self, placement: &mut Placement) -> Result<(), TargetError> {
        let dir = placement.view().dir;
        let failed = |_| TargetError::Runtime;
        for rel in [CONFIG_DIR, XDG_DIR, TMP_DIR, EMPTY_DIR] {
            placement.add_dir(Path::new(rel)).map_err(failed)?;
        }
        placement
            .add_file(Path::new(EMPTY_FILE), b"")
            .map_err(failed)?;
        let config = Path::new(CONFIG_DIR);
        for entry in config_tree(&Roots::within(&dir), &self.site.images.lookaside, &[]) {
            match entry {
                ConfigEntry::Dir(rel) => placement.add_dir(&config.join(rel)).map(drop),
                ConfigEntry::File(rel, body) => placement
                    .add_file(&config.join(rel), body.as_bytes())
                    .map(drop),
            }
            .map_err(failed)?;
        }
        Ok(())
    }

    async fn pull_and_verify_image(&self) -> Result<(), TargetError> {
        #[cfg(feature = "test-support")]
        self.switches.hold(Step::Image).await;
        Ok(())
    }

    fn volume_dirs(&self, signed: &WireObligation) -> Result<(), TargetError> {
        for rel in volume_dirs(signed).map_err(|_| TargetError::Render)? {
            let mut at: Option<Anchor> = None;
            for part in rel.iter() {
                let part = part.to_str().ok_or(TargetError::Runtime)?;
                let parent = at.as_ref().unwrap_or(&self.places.volumes);
                at = Some(
                    maknae_io::placement::private_dir(parent, part)
                        .map_err(|_| TargetError::Runtime)?,
                );
            }
        }
        Ok(())
    }

    fn mounts(
        &self,
        pid: u32,
        signed: &WireObligation,
        view: &PlacementView,
        masks: &MaskSet,
        launch: &Launch,
    ) -> io::Result<bool> {
        let own = std::process::id();
        let proc = &*self.proc;
        let id = |pid: u32, path: &Path| proc.reach(pid, path).map(|r| r.id);
        if let Some(root) = str_param(signed, "workspace.root") {
            let signed_id =
                int_param(signed, "workspace.dev").zip(int_param(signed, "workspace.ino"));
            if Some(id(pid, Path::new(root))?) != signed_id {
                return Ok(false);
            }
            let empty_file = id(own, &launch.dir.join(EMPTY_FILE))?;
            let empty_dir = id(own, &launch.dir.join(EMPTY_DIR))?;
            let root = Path::new(root);
            for (rels, want) in [
                (&masks.dirs, empty_dir),
                (&masks.files, empty_file),
                (&masks.specials, empty_file),
            ] {
                for rel in rels {
                    if id(pid, &root.join(rel))? != want {
                        return Ok(false);
                    }
                }
            }
        }
        for (placed, at) in [
            (&view.credentials, CONTAINER_CREDENTIALS),
            (&view.netrc, CONTAINER_NETRC),
        ] {
            if let Some(placed) = placed {
                if id(pid, Path::new(at))? != id(own, placed)? {
                    return Ok(false);
                }
            }
        }
        for at in [CONTAINER_HOME, "/tmp"] {
            if !proc.reach(pid, Path::new(at))?.tmpfs {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn steps(
        &self,
        launch: &mut Launch,
        hex: &str,
        req: &LaunchRequest<'_>,
    ) -> Result<(), TargetError> {
        let cut = &req.admitted.cut;
        not_cut(cut)?;
        let drop_ins = DropIns {
            dir: &self.drop_ins,
            owner: self.root_owner,
        };
        if registry_drop_in(&drop_ins).is_some() {
            return Err(TargetError::Runtime);
        }
        not_cut(cut)?;
        let placement = launch.placement.insert(self.place(hex, req)?);
        not_cut(cut)?;
        let masks = self.masks(req).await?;
        not_cut(cut)?;
        self.configure(placement)?;
        let view = placement.view();
        not_cut(cut)?;
        self.pull_and_verify_image().await?;
        not_cut(cut)?;
        let create = render(
            req.signed,
            &self.baseline,
            &launch.layout,
            &view,
            &masks,
            &launch.podman.name,
        )
        .map_err(|_| TargetError::Render)?;
        self.volume_dirs(req.signed)?;
        not_cut(cut)?;
        launch.created = true;
        let spec = ExecSpec {
            program: Program::Podman,
            args: create,
            env: spawn_env(&launch.podman.dirs),
            stdin: None,
        };
        launch.podman.run(cut, spec).await?;
        #[cfg(feature = "test-support")]
        self.switches.hold(Step::Created).await;
        not_cut(cut)?;
        let cgroup = launch.cgroup.insert(
            self.cgroup
                .child(&format!("{LAUNCH_CGROUP}{hex}"))
                .map_err(|_| TargetError::Runtime)?,
        );
        cgroup
            .enable_controllers(&CONTROLLERS)
            .map_err(|_| TargetError::Runtime)?;
        not_cut(cut)?;
        let podman = &launch.podman;
        podman
            .run(cut, podman.spec(&["init", &podman.name]))
            .await?;
        not_cut(cut)?;
        let pid = podman.pid(cut).await?;
        if !self
            .mounts(pid, req.signed, &view, &masks, launch)
            .unwrap_or(false)
        {
            return Err(TargetError::Mount);
        }
        if launch.podman.pid(cut).await? != pid {
            return Err(TargetError::Mount);
        }
        not_cut(cut)?;
        let podman = &launch.podman;
        let mut start = podman.spec(&["start", "--attach", &podman.name]);
        start.stdin = view.stdin;
        launch.child = Some(self.exec.spawn(start).map_err(|_| TargetError::Runtime)?);
        Ok(())
    }
}

impl Target for Podman {
    fn start<'a>(
        &'a self,
        req: LaunchRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Running>, TargetError>> {
        Box::pin(async move {
            let hex = req.admitted.invocation.to_hex();
            let mut launch = self.launch(&hex)?;
            match self.steps(&mut launch, &hex, &req).await {
                Ok(()) => Ok(Box::new(Started { launch }) as Box<dyn Running>),
                Err(e) => {
                    launch.end(false).await;
                    Err(e)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::podman::seam::RecordingExec;
    use maknae_io::cgroup::{CgroupCall, RecordingCgroup};
    use maknae_io::credential::{CredentialSlot, LaunchCredentials, LockedCredentials};
    use maknae_io::{AnchorRequired, MaknaeSecretBytes, RamLocks, StrategyPref, Zeroizing};
    use maknae_launch_gate::suite::{rig, Rig};
    use maknae_launch_gate::{Admitted, Gate, LaunchInputs};
    use maknae_proto::{InvocationId, LaunchSeq, LauncherId};
    use std::collections::BTreeMap;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    const UNIT: &str = "/user.slice/maknae-launch@1000.service";
    const PID: &str = "4242\n";
    const LAUNCHER: LauncherId = LauncherId([9; 16]);
    const TOKEN: &[u8] = b"sentinel-807-token";

    type Overrides = Arc<Mutex<BTreeMap<PathBuf, PathBuf>>>;

    /// A launch admitted by a real gate, against a recorded runtime whose container sees each
    /// mount `podman create` names at its host source, unless the test overrides it.
    struct Bench {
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
        cut_at: Arc<Mutex<Option<&'static str>>>,
        seen_conf: Arc<Mutex<Vec<(bool, bool)>>>,
        podman: Podman,
    }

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
                seen.insert(PathBuf::from(dst), PathBuf::from("/dev/shm"));
            }
        }
        seen
    }

    fn bench() -> Bench {
        let rig = rig();
        let gate = Arc::new(rig.open_gate().unwrap());
        let ws = rig.work_dir("ws");
        std::fs::write(ws.join(".env"), b"sentinel-807-env").unwrap();
        let runtime = rig.work_dir("runtime");
        let state = rig.work_dir("state");
        let places = Places::open(&private(&runtime), &runtime, &private(&state), &state).unwrap();
        let overrides: Overrides = Arc::default();
        let created: Arc<Mutex<Vec<OsString>>> = Arc::default();
        let pids: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let fail: Arc<Mutex<Option<&'static str>>> = Arc::default();
        let cut_at: Arc<Mutex<Option<&'static str>>> = Arc::default();
        let seen_conf: Arc<Mutex<Vec<(bool, bool)>>> = Arc::default();
        let exec = {
            let (created, pids, fail, cut_at, seen_conf, gate) = (
                Arc::clone(&created),
                Arc::clone(&pids),
                Arc::clone(&fail),
                Arc::clone(&cut_at),
                Arc::clone(&seen_conf),
                Arc::clone(&gate),
            );
            RecordingExec::new(move |spec| {
                let verb = verb(spec);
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
                if cut_at.lock().unwrap().is_some_and(|at| at == verb) {
                    gate.stop_all(LAUNCHER, LaunchSeq(1));
                }
                let failed = fail.lock().unwrap().is_some_and(|at| at == verb);
                if failed && verb == "start" {
                    return Err(io::Error::other("sentinel-807-spawn"));
                }
                let stdout = match format_of(spec).as_str() {
                    "{{.State.Pid}}" => {
                        let mut pids = pids.lock().unwrap();
                        match pids.len() {
                            0 => PID,
                            _ => pids.remove(0),
                        }
                    }
                    "{{.State.ExitCode}}" => "7\n",
                    _ => "",
                };
                Ok(ExecOutput {
                    code: Some(if failed { 125 } else { 0 }),
                    stdout: stdout.as_bytes().to_vec(),
                })
            })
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
        let cgroup = RecordingCgroup::new(UNIT);
        let podman = Podman {
            exec: Arc::new(exec.clone()),
            proc: Arc::clone(&proc) as Arc<dyn Proc>,
            cgroup: Arc::new(cgroup.clone()),
            places,
            baseline: Baseline::new(1000, 1001, true),
            site: LaunchFile {
                allow_unencrypted_swap: false,
                images: maknae_config::ImageChecks::default(),
                rootful_acknowledged: false,
            },
            drop_ins: rig.state_dir().join("drop-ins"),
            root_owner: maknae_io::effective_uid(),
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
            cut_at,
            seen_conf,
            podman,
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

    impl Bench {
        fn hex(&self) -> String {
            InvocationId([1; 16]).to_hex()
        }

        fn dir(&self) -> PathBuf {
            self.runtime.join(LAUNCHES).join(self.hex())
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
            let workspace = maknae_io::open_directory_for_delegation(&self.ws).unwrap();
            let at = maknae_io::directory_identity(workspace.as_fd()).unwrap();
            let mut ob = self.rig.unsigned(1, None);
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
                (
                    "stdin.sha256",
                    s(&hex_of(&maknae_crypto::sha256(b"sentinel-807-stdin"))),
                ),
            ] {
                ob.params.insert(k.into(), v);
            }
            let mut lc = LaunchCredentials::new([1; 16]);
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
            let signed = self.rig.sign(ob);
            let inputs = LaunchInputs {
                stdin: Some(Zeroizing::new(b"sentinel-807-stdin".to_vec())),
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
                    f => format!("{} {f}", verb(c)),
                })
                .collect()
        }

        fn launch_cgroup(&self) -> String {
            format!("{UNIT}/{LAUNCH_CGROUP}{}", self.hex())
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
        for call in b.exec.calls() {
            assert_eq!(call.program, Program::Podman);
            assert_eq!(call.env, spawn_env(&dirs));
            assert!(call.args.starts_with(&roots.args()), "{:?}", call.args);
            assert!(call.args.contains(&store.clone().into()), "{:?}", call.args);
            assert!(call.args.contains(&"--cgroup-manager=cgroupfs".into()));
        }
        let start = b.exec.calls().pop().unwrap();
        let name = format!("maknae-{}", b.hex());
        assert!(start
            .args
            .ends_with(&["start".into(), "--attach".into(), name.clone().into()]));
        let stdin = start.stdin.clone().unwrap();
        assert!(stdin.starts_with(b.dir()));
        assert_eq!(std::fs::read(&stdin).unwrap(), b"sentinel-807-stdin");
        assert_eq!(*b.seen_conf.lock().unwrap(), [(true, false)]);
        let create = &b.exec.calls()[0].args;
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

        assert_eq!(running.wait().await, 7);
        let verbs = b.verbs();
        assert_eq!(verbs[5..], ["inspect {{.State.ExitCode}}", "rm"]);
        b.assert_ended();
        assert_eq!(
            b.cgroup.calls()[2..],
            [
                CgroupCall::Signal(b.launch_cgroup(), Signal::Term),
                CgroupCall::Populated(b.launch_cgroup()),
                CgroupCall::Kill(b.launch_cgroup()),
                CgroupCall::RemoveSubtree(b.launch_cgroup()),
            ]
        );
        running.kill().await;
        assert_eq!(b.verbs().len(), 7, "a second end does nothing more");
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
        assert_eq!(b.verbs()[5..], ["rm"]);
        assert_eq!(b.exec.kills(), 1, "the attached start is killed");
        b.assert_ended();
    }

    #[tokio::test(start_paused = true)]
    async fn the_exit_code_comes_from_inspect() {
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        assert_eq!(running.wait().await, 7);
        let b = bench();
        let r = b.request(&[], false);
        let mut running = b.start(&r).await.unwrap();
        *b.pids.lock().unwrap() = vec![];
        *b.fail.lock().unwrap() = Some("inspect");
        assert_eq!(running.wait().await, -1);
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
        assert_eq!(polls, 100);
        assert!(before.elapsed() < POPULATED_POLL * (GRACE_POLLS + 2));
        assert!(b
            .cgroup
            .calls()
            .contains(&CgroupCall::Kill(b.launch_cgroup())));
    }

    async fn refused(b: &Bench, r: &Request) -> TargetError {
        match b.start(r).await {
            Ok(_) => panic!("the launch started"),
            Err(e) => e,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_before_each_step_stops_without_starting() {
        for at in ["create", "init", "inspect"] {
            let b = bench();
            let r = b.request(&[], false);
            *b.cut_at.lock().unwrap() = Some(at);
            assert_eq!(refused(&b, &r).await, TargetError::Stopped, "{at}");
            assert!(!b.verbs().iter().any(|v| v == "start"), "{at}");
            b.assert_ended();
        }
        let b = bench();
        let r = b.request(&[], false);
        b.gate.stop_all(LAUNCHER, LaunchSeq(1));
        assert_eq!(refused(&b, &r).await, TargetError::Stopped);
        assert!(b.exec.calls().is_empty());
        assert!(!b.dir().exists());
    }

    #[tokio::test(start_paused = true)]
    async fn start_cleans_up_when_a_later_step_fails() {
        for (at, steps) in [("create", 1), ("init", 2), ("inspect", 3), ("start", 5)] {
            let b = bench();
            let r = b.request(&[], true);
            *b.fail.lock().unwrap() = Some(at);
            assert_eq!(refused(&b, &r).await, TargetError::Runtime, "{at}");
            assert_eq!(b.verbs().len(), steps + 1, "{at}: {:?}", b.verbs());
            assert_eq!(b.verbs().last().unwrap(), "rm", "{at}");
            b.assert_ended();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_spawn_that_fails_is_a_runtime_refusal() {
        let b = bench();
        let r = b.request(&[], false);
        *b.pids.lock().unwrap() = vec![PID, "x\n"];
        assert_eq!(refused(&b, &r).await, TargetError::Runtime);
        b.assert_ended();
        let b = bench();
        let r = b.request(&[], false);
        *b.pids.lock().unwrap() = vec!["0\n"];
        assert_eq!(refused(&b, &r).await, TargetError::Runtime);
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
        assert_eq!(refused(&b, &r).await, TargetError::Runtime);
        assert!(b.exec.calls().is_empty());
        assert!(!b.dir().exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_mount_mismatch_removes_the_container_and_refuses() {
        type Swap = fn(&Bench) -> (PathBuf, PathBuf);
        let cases: [(&str, Swap); 4] = [
            ("workspace", |b| (b.ws.clone(), b.rig.work_dir("elsewhere"))),
            ("credentials", |b| {
                (CONTAINER_CREDENTIALS.into(), b.ws.clone())
            }),
            ("home", |b| (CONTAINER_HOME.into(), b.ws.clone())),
            ("tmp", |b| ("/tmp".into(), b.ws.clone())),
        ];
        for (what, swap) in cases {
            let b = bench();
            let r = b.request(&[], true);
            let (at, to) = swap(&b);
            b.overrides.lock().unwrap().insert(at, to);
            assert_eq!(refused(&b, &r).await, TargetError::Mount, "{what}");
            assert!(!b.verbs().iter().any(|v| v == "start"), "{what}");
            b.assert_ended();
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
        assert!(b.exec.calls()[0].args.contains(&want.into()));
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
        for (signed, inputs) in [(&r.signed, &unnamed), (&undigested, &named)] {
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
        for (step, done) in [(Step::Image, 0), (Step::Created, 1)] {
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
            assert_eq!(b.verbs().len(), 5, "{step:?}: one pause, then the rest");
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

    #[tokio::test(start_paused = true)]
    async fn a_refused_step_before_create_refuses_as_itself() {
        let b = bench();
        let r = b.request(&[("workspace.mask", l(&["[unclosed"]))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Mask);
        assert!(b.exec.calls().is_empty());
        assert!(!b.dir().exists());
        let b = bench();
        std::os::unix::fs::symlink("/etc", b.ws.join("link")).unwrap();
        let link = format!("{}/link", b.ws.display());
        let r = b.request(&[("workspace.mask", l(&[&link]))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Mask, "a masked link");
        assert!(b.exec.calls().is_empty());
        let b = bench();
        let r = b.request(&[("isolation", s("vm"))], false);
        assert_eq!(refused(&b, &r).await, TargetError::Render);
        assert!(b.exec.calls().is_empty());
        assert!(!b.dir().exists());
        let mut b = bench();
        b.podman.places.image_store = b.rig.state_dir().join("a:b");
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
    }
}
