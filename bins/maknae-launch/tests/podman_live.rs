#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use maknae_io::mask_walk::MaskSet;
use maknae_io::placement::PlacementView;
use maknae_io::program::{command_clean, Program};
use maknae_launch::podman::conf::{config_tree, spawn_env, ConfigEntry, SpawnDirs};
use maknae_launch::podman::render::{render, Baseline, Layout};
use maknae_proto::{WireAttr, WireObligation};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const BASE_IMAGE: &str =
    "docker.io/library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1";
const NAME: &str = "maknae-live-807";
const ENTRY: &str = "sentinel.example/sentinel-807-entry:1";

const CONTAINERFILE: &str = "FROM docker.io/library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1\n\
ENTRYPOINT [\"/bin/echo\", \"sentinel-807-entrypoint\"]\n\
CMD [\"sentinel-807-cmd\"]\n";

struct Scratch {
    dir: tempfile::TempDir,
    global: Vec<OsString>,
    env: Vec<(&'static str, OsString)>,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let env: Vec<(&str, &std::ffi::OsStr)> =
            self.env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
        let _ = command_clean(Program::Podman, &env)
            .args(&self.global)
            .args(["rm", "--force", NAME])
            .output();
        let _ = FixtureRun::open()
            .podman(&self.env)
            .args(["rmi", "--force", ENTRY])
            .output();
        let kept = scratch().join(format!("pause-{}", std::process::id()));
        let _ = fs::copy(self.dir.path().join("xdg/libpod/tmp/pause.pid"), &kept);
        let _ = command_clean(Program::Podman, &env)
            .args(["unshare", "rm", "-rf"])
            .arg(self.dir.path())
            .output();
        let _ = maknae_io::container::end_named(&kept, "catatonit");
        let _ = fs::remove_file(&kept);
    }
}

fn scratch() -> PathBuf {
    let dir =
        std::env::var_os("MAKNAE_LIVE_SCRATCH")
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

fn fixture_store() -> PathBuf {
    fixture_cache().join("store")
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

fn delegated_cgroup() -> String {
    let own = fs::read_to_string("/proc/self/cgroup").unwrap();
    let own = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap()
        .to_string();
    let dir = Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
    let leaf = dir.join("leaf");
    fs::create_dir_all(&leaf).expect("run in a systemd unit with Delegate=yes");
    for pid in fs::read_to_string(dir.join("cgroup.procs"))
        .unwrap()
        .lines()
    {
        let _ = fs::write(leaf.join("cgroup.procs"), pid);
    }
    fs::write(dir.join("cgroup.subtree_control"), "+pids +memory +cpu")
        .expect("enable the delegated controllers");
    own
}

fn ok(out: std::process::Output, what: &str) -> String {
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
#[ignore = "needs rootless podman (.58)"]
fn the_signed_program_runs_and_the_image_entrypoint_never_does() {
    let cgroup = delegated_cgroup();
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(scratch())
        .unwrap();
    let b = dir.path().to_path_buf();
    let at = |rel: &str| -> PathBuf { b.join(rel) };
    for d in [
        "config", "xdg", "tmp", "root", "runroot", "volumes", "empty.d", "ctx",
    ] {
        fs::create_dir(at(d)).unwrap();
    }
    fs::set_permissions(at("xdg"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(at("empty"), b"").unwrap();
    fs::write(at("ctx/Containerfile"), CONTAINERFILE).unwrap();

    let layout = Layout {
        root: at("root"),
        runroot: at("runroot"),
        image_store: fixture_store(),
        cgroup_parent: format!("{cgroup}/launch-1"),
        volumes: at("volumes"),
        empty_file: at("empty"),
        empty_dir: at("empty.d"),
        host_dirs: vec![at("root"), at("runroot"), fixture_store(), at("volumes")],
    };
    let dirs = SpawnDirs {
        config: at("config"),
        runtime: at("xdg"),
        tmp: at("tmp"),
    };
    fs::create_dir_all(fixture_store()).unwrap();
    for entry in config_tree(
        &runtime_paths(),
        &layout.roots(),
        &BTreeMap::new(),
        None,
        &[],
    ) {
        match entry {
            ConfigEntry::Dir(rel) => fs::create_dir_all(dirs.config.join(rel)).unwrap(),
            ConfigEntry::File(rel, body) => fs::write(dirs.config.join(rel), body).unwrap(),
        }
    }
    let mut scratch = Scratch {
        dir,
        global: Vec::new(),
        env: spawn_env(&dirs),
    };

    let run = FixtureRun::open();
    let store = |sub: &[&str]| {
        let mut cmd = run.podman(&scratch.env);
        cmd.args(sub);
        cmd
    };
    if !store(&["image", "exists", BASE_IMAGE])
        .output()
        .unwrap()
        .status
        .success()
    {
        ok(
            store(&["pull", "--quiet", BASE_IMAGE]).output().unwrap(),
            "pull",
        );
    }
    let ctx = at("ctx");
    ok(
        store(&["build", "--quiet", &format!("--tag={ENTRY}")])
            .arg(&ctx)
            .output()
            .unwrap(),
        "build",
    );
    let digest = ok(
        store(&["image", "inspect", "--format={{.Digest}}", ENTRY])
            .output()
            .unwrap(),
        "inspect",
    );

    let params: BTreeMap<String, WireAttr> = [
        (
            "image.ref",
            WireAttr::Str(format!(
                "sentinel.example/sentinel-807-entry@{}",
                digest.trim()
            )),
        ),
        ("isolation", WireAttr::Str("container".into())),
        ("network.via", WireAttr::Str("none".into())),
        ("workspace.mode", WireAttr::Str("none".into())),
        ("program", WireAttr::Str("sh".into())),
        (
            "argv",
            WireAttr::List(vec!["-c".into(), "echo sentinel-807-signed; pwd".into()]),
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let signed = WireObligation {
        id: "tool.launch".into(),
        params,
        signature: None,
    };
    let meta = fs::metadata(&b).unwrap();
    let argv = render(
        &signed,
        &Baseline::new(meta.uid(), meta.gid(), true),
        &layout,
        &PlacementView::default(),
        &MaskSet::default(),
        NAME,
        None,
    )
    .unwrap();
    let create = argv.iter().position(|a| a == "create").unwrap();
    scratch.global = argv[..create].to_vec();
    let env: Vec<(&str, &std::ffi::OsStr)> = scratch
        .env
        .iter()
        .map(|(k, v)| (*k, v.as_os_str()))
        .collect();

    ok(
        command_clean(Program::Podman, &env)
            .args(&argv)
            .output()
            .unwrap(),
        "create",
    );
    let out = ok(
        command_clean(Program::Podman, &env)
            .args(&scratch.global)
            .args(["start", "--attach", NAME])
            .output()
            .unwrap(),
        "start",
    );
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        ["sentinel-807-signed", "/home/maknae"],
        "{out}"
    );
    assert!(!out.contains("sentinel-807-entrypoint"), "{out}");
    assert!(!out.contains("sentinel-807-cmd"), "{out}");
}
