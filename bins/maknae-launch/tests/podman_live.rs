#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

mod common;

use common::{
    confine_in, fixture_store, label, missing_controllers, private, require_controllers,
    require_store_label, runtime_paths, scratch, stat_label_problem, store_label_problem,
    FixtureRun, PAUSE,
};
use maknae_io::mask_walk::MaskSet;
use maknae_io::placement::{status_pipe, PlacementView};
use maknae_io::program::{command_clean, pass_descriptor_3, Program};
use maknae_launch::boot::CONTROLLERS;
use maknae_launch::podman::conf::{config_tree, spawn_env, ConfigEntry, SpawnDirs};
use maknae_launch::podman::confine::compile;
use maknae_launch::podman::render::{render, Baseline, Layout};
use maknae_proto::launch::confine::{RulesetSpec, CONFINE_SPEC};
use maknae_proto::{WireAttr, WireObligation};
use std::collections::BTreeMap;
use std::ffi::OsString;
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
        let _ = fs::copy(self.dir.path().join("xdg").join(PAUSE), &kept);
        let _ = command_clean(Program::Podman, &env)
            .args(["unshare", "rm", "-rf"])
            .arg(self.dir.path())
            .output();
        let _ = maknae_io::container::end_named(&kept, "catatonit");
        let _ = fs::remove_file(&kept);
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
    require_controllers(&dir);
    let leaf = dir.join("leaf");
    fs::create_dir_all(&leaf).expect("run in a systemd unit with Delegate=yes");
    for pid in fs::read_to_string(dir.join("cgroup.procs"))
        .unwrap()
        .lines()
    {
        let _ = fs::write(leaf.join("cgroup.procs"), pid);
    }
    let enable: Vec<String> = CONTROLLERS.iter().map(|c| format!("+{c}")).collect();
    fs::write(dir.join("cgroup.subtree_control"), enable.join(" "))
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
    let (started, status) = live(0);
    let out = ok(started, "start");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        ["sentinel-807-signed", "/home/maknae"],
        "{out}"
    );
    assert!(!out.contains("sentinel-807-entrypoint"), "{out}");
    assert!(!out.contains("sentinel-807-cmd"), "{out}");
    assert_eq!(status, b"");
}

#[test]
#[ignore = "needs rootless podman (.58)"]
fn a_confine_refusal_reaches_the_status_pipe() {
    let (started, status) = live(u32::MAX);
    assert_eq!(started.status.code(), Some(122), "{started:?}");
    assert!(!String::from_utf8_lossy(&started.stdout).contains("sentinel-807-signed"));
    assert_eq!(status, [CONFINE_SPEC]);
    let err = String::from_utf8_lossy(&started.stderr);
    assert!(
        err.contains("maknae-confine: this kernel's Landlock ABI ")
            && err.contains(&format!(
                " is below {}, the ABI the helper planned the launch on",
                u32::MAX
            )),
        "{err}"
    );
}

/// Creates, inits and starts the signed program's container under a ruleset planned on
/// `abi_floor`, `init` given a status pipe as `maknae-launch` gives it; the start's output and
/// what the pipe holds after it.
fn live(abi_floor: u32) -> (std::process::Output, Vec<u8>) {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    let cgroup = delegated_cgroup();
    let dir = private();
    let b = dir.path().to_path_buf();
    let at = |rel: &str| -> PathBuf { b.join(rel) };
    for d in [
        "config", "xdg", "tmp", "root", "runroot", "volumes", "empty.d", "ctx", "libexec", "placed",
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
        conmon_pid: at("conmon.pid"),
        host_dirs: vec![at("root"), at("runroot"), fixture_store(), at("volumes")],
        confine: confine_in(&at("libexec")),
        rootful: None,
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
    require_store_label(&fixture_store());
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
    let ruleset = at("placed/confine");
    let spec = RulesetSpec {
        abi_floor,
        ..compile(&signed, Default::default(), false, None).unwrap()
    };
    fs::write(&ruleset, maknae_confine::encode(&spec).unwrap()).unwrap();
    fs::set_permissions(&ruleset, fs::Permissions::from_mode(0o400)).unwrap();
    label(&at("placed"), "container_file_t");
    let placement = PlacementView {
        dir: at("placed"),
        ..PlacementView::default()
    };
    let meta = fs::metadata(&b).unwrap();
    let argv = render(
        &signed,
        &Baseline::new(meta.uid(), meta.gid()),
        &layout,
        &placement,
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
    let (read, write) = status_pipe().unwrap();
    let mut listen = env.clone();
    listen.push(("LISTEN_FDS", std::ffi::OsStr::new("1")));
    let mut init = command_clean(Program::Podman, &listen);
    init.args(&scratch.global).args(["init", NAME]);
    pass_descriptor_3(&mut init, write);
    ok(init.output().unwrap(), "init");
    drop(init);
    let started = command_clean(Program::Podman, &env)
        .args(&scratch.global)
        .args(["start", "--attach", NAME])
        .output()
        .unwrap();
    let mut held = Vec::new();
    let mut read = fs::File::from(read);
    match std::io::Read::read_to_end(&mut read, &mut held) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => panic!("the status pipe cannot be read: {e}"),
    }
    (started, held)
}

#[test]
fn missing_controllers_names_what_the_cgroup_lacks() {
    let want = ["cpu", "memory", "pids"];
    assert_eq!(missing_controllers("memory pids\n", &want), vec!["cpu"]);
    assert!(missing_controllers("cpuset cpu io memory pids\n", &want).is_empty());
    assert_eq!(
        missing_controllers("", &want),
        vec!["cpu", "memory", "pids"]
    );
    assert_eq!(
        missing_controllers("cpuset io memory\n", &want),
        vec!["cpu", "pids"]
    );
    assert_eq!(
        missing_controllers("memory pids\n", &CONTROLLERS),
        vec!["cpu"]
    );
}

#[test]
fn a_store_label_stat_cannot_read_is_refused() {
    use std::os::unix::process::ExitStatusExt;
    let store = Path::new("/home/u/.local/share/containers/maknae-live/store");
    let stat = |code: i32, stdout: &str, stderr: &str| std::process::Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: stdout.into(),
        stderr: stderr.into(),
    };
    let failed =
        stat_label_problem(&stat(1, "", "stat: No such file or directory"), store).unwrap();
    assert!(failed.contains("No such file or directory"), "{failed}");
    assert!(failed.contains("as root: semanage"), "{failed}");
    assert!(
        stat_label_problem(&stat(1, "system_u:object_r:container_file_t:s0", ""), store).is_some()
    );
    assert_eq!(
        stat_label_problem(
            &stat(0, "system_u:object_r:container_ro_file_t:s0\n", ""),
            store
        ),
        None
    );
}

#[test]
fn a_store_selinux_would_refuse_is_named_with_its_fix() {
    let store = Path::new("/home/u/.local/share/containers/maknae-live/store");
    assert_eq!(
        store_label_problem("system_u:object_r:container_ro_file_t:s0", store),
        None
    );
    for runnable in [
        "system_u:object_r:container_file_t:s0",
        "system_u:object_r:container_ro_file_t",
    ] {
        assert_eq!(store_label_problem(runnable, store), None, "{runnable}");
    }
    for unknown in [
        "",
        "?",
        "container_ro_file_t",
        "system_u:object_r",
        "system_u:object_r:container_ro_file_t_x:s0",
    ] {
        let named = store_label_problem(unknown, store).unwrap_or_else(|| panic!("{unknown:?}"));
        assert!(named.contains("as root: semanage"), "{named}");
    }
    assert!(store_label_problem("system_u:object_r:data_home_t:s0", Path::new("/")).is_some());
    let named = store_label_problem("system_u:object_r:data_home_t:s0", store).unwrap();
    assert!(named.contains("data_home_t"), "{named}");
    assert!(named.contains("as root: semanage"), "{named}");
    assert!(
        named.contains(
            "semanage fcontext -a -e /home/u/.local/share/containers/storage \
             /home/u/.local/share/containers/maknae-live/store"
        ),
        "{named}"
    );
}
