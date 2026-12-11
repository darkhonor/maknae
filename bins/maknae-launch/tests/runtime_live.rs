#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use maknae_io::cgroup::RecordingCgroup;
use maknae_io::program::Program;
use maknae_io::{Anchor, AnchorRequired, StrategyPref};
use maknae_launch::boot::{probe_dir, sweep, Host, LAUNCHES};
use maknae_launch::podman::conf::{spawn_env, Roots, SpawnDirs};
use maknae_launch::podman::exec::HostExec;
use maknae_launch::podman::exec::HostProc;
use maknae_launch::podman::probe::{podman, probe};
use maknae_launch::podman::runtime::{cosign_gate, DropIns, REGISTRY_DROP_INS, TESTED_FROM};
use maknae_launch::podman::seam::{output_within, Bounded, Exec, ExecSpec};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(60);

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn end_pause(dirs: &SpawnDirs) {
    maknae_io::container::end_named(&dirs.runtime.join("libpod/tmp/pause.pid"), "catatonit")
        .unwrap();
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
    private_dir(&dir);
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

fn runtime() -> (tempfile::TempDir, PathBuf, Anchor) {
    let t = tempfile::tempdir_in(scratch()).unwrap();
    let dir = t.path().canonicalize().unwrap();
    private_dir(&dir);
    let anchor = maknae_io::open_anchor(
        &dir,
        AnchorRequired {
            owner: Some(maknae_io::effective_uid()),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    )
    .unwrap();
    (t, dir, anchor)
}

#[tokio::test]
#[ignore = "needs rootless podman (.58)"]
async fn the_probe_reads_the_test_host() {
    let (_t, _dir, anchor) = runtime();
    let made = probe_dir(&anchor, &runtime_paths()).unwrap();
    let drop_ins = DropIns {
        dir: Path::new(REGISTRY_DROP_INS),
        owner: 0,
    };
    let shipped = fs::read_dir(REGISTRY_DROP_INS)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().as_encoded_bytes().ends_with(b".conf"))
        .count();
    assert!(shipped > 0, "the host ships a registries.conf.d drop-in");
    let facts = probe(&HostExec, &made.dirs, &made.roots, &drop_ins, true)
        .await
        .unwrap();
    assert!(TESTED_FROM <= facts.version, "{facts:?}");
    assert!(
        facts.rootless && facts.cgroup_v2 && facts.subordinate_ids,
        "{facts:?}"
    );
    assert_eq!(facts.euid, maknae_io::effective_uid());
    assert_eq!(
        cosign_gate(&maknae_config::ImageChecks::default(), facts.cosign),
        Ok(()),
        "{facts:?}"
    );
    assert_eq!(facts.registry_drop_in, None);
    let home = made
        .dirs
        .config
        .join(".config/containers/registries.conf.d");
    assert!(home.starts_with(&made.dirs.config) && !home.exists());
    private_dir(&home);
    fs::write(
        home.join("50-deny.conf"),
        "[[registry]]\nlocation = \"deny-807.example\"\nblocked = true\n",
    )
    .unwrap();
    let env = maknae_launch::podman::conf::spawn_env(&made.dirs);
    let env: Vec<(&str, &std::ffi::OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let pull = || {
        let out = maknae_io::program::command_clean(Program::Podman, &env)
            .args(made.roots.args())
            .args(["pull", "deny-807.example/x:latest"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    const BLOCKED: &str = "registry deny-807.example is blocked in ";
    let said = pull();
    assert!(said.contains(BLOCKED), "{said}");
    fs::remove_dir_all(&home).unwrap();
    let unblocked = pull();
    assert!(!unblocked.contains(BLOCKED), "the control: {unblocked}");
    end_pause(&made.dirs);
    let report = made.held.wipe();
    assert!(report.failed.is_empty(), "{report:?}");
}

#[tokio::test]
#[ignore = "needs rootless podman (.58)"]
async fn the_host_exec_feeds_stdin_and_kills() {
    let (_t, dir, anchor) = runtime();
    let made = probe_dir(&anchor, &runtime_paths()).unwrap();
    let input = dir.join("stdin");
    fs::write(&input, b"sentinel-807-stdin\n").unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
    let mut cat = podman(&made.dirs, &made.roots, &["unshare", "cat"]);
    cat.stdin = Some(input.clone());
    let out = output_within(&HostExec, cat.clone(), LIMIT).await.unwrap();
    assert!(out.success(), "{out:?}");
    assert_eq!(out.stdout, b"sentinel-807-stdin\n");

    let mut child = HostExec.spawn(cat.clone()).unwrap();
    assert_eq!(child.wait().await.unwrap(), Some(0));
    let mut sleeper = HostExec
        .spawn(podman(
            &made.dirs,
            &made.roots,
            &["unshare", "sleep", "300"],
        ))
        .unwrap();
    sleeper.kill().unwrap();
    assert_eq!(sleeper.wait().await.unwrap(), None);

    let flood = podman(
        &made.dirs,
        &made.roots,
        &["unshare", "head", "-c", "1048577", "/dev/zero"],
    );
    let got = output_within(&HostExec, flood, Duration::from_secs(30)).await;
    assert!(matches!(got, Err(Bounded::TooLarge)), "{got:?}");
    let exact = podman(
        &made.dirs,
        &made.roots,
        &["unshare", "head", "-c", "1048576", "/dev/zero"],
    );
    let got = output_within(&HostExec, exact, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(got.stdout.len(), 1 << 20);
    let hung = podman(&made.dirs, &made.roots, &["unshare", "sleep", "300"]);
    let started = std::time::Instant::now();
    let got = output_within(&HostExec, hung, Duration::from_millis(500)).await;
    assert!(matches!(got, Err(Bounded::TimedOut(_))), "{got:?}");
    assert!(started.elapsed() < Duration::from_secs(10));

    fs::set_permissions(&input, fs::Permissions::from_mode(0o644)).unwrap();
    let insecure = "insecure permissions 100644";
    let got = output_within(&HostExec, cat.clone(), LIMIT).await;
    assert!(
        matches!(&got, Err(Bounded::Io(e)) if e.to_string().contains(insecure)),
        "{got:?}"
    );
    let spawned = HostExec.spawn(cat).map(|_| ()).unwrap_err();
    assert!(spawned.to_string().contains(insecure), "{spawned}");
    let missing = ExecSpec {
        program: Program::Podman,
        args: vec!["version".into()],
        env: spawn_env(&made.dirs),
        stdin: Some(dir.join("missing")),
    };
    let got = output_within(&HostExec, missing, LIMIT).await;
    assert!(
        matches!(&got, Err(Bounded::Io(e)) if e.to_string().contains("NotFound")),
        "{got:?}"
    );
    end_pause(&made.dirs);
    made.held.wipe();
}

#[tokio::test]
#[ignore = "needs rootless podman (.58)"]
async fn a_dead_helpers_container_is_swept_from_the_test_host() {
    let (_t, dir, anchor) = runtime();
    let made = probe_dir(&anchor, &runtime_paths()).unwrap();
    let launch = dir.join(LAUNCHES).join("0a1b");
    private_dir(&dir.join(LAUNCHES));
    private_dir(&launch.join("xdg"));
    private_dir(&dir.join("rootfs"));
    fs::write(launch.join("env"), b"GH_TOKEN=sentinel-807").unwrap();
    let theirs = SpawnDirs {
        runtime: launch.join("xdg"),
        ..made.dirs.clone()
    };
    let roots = Roots::within(&launch);
    let rootfs = dir.join("rootfs").display().to_string();
    for args in [
        &[
            "create",
            "--name=maknae-sweep-807",
            "--network=none",
            "--rootfs",
            &rootfs,
            "/bin/true",
        ][..],
        &["volume", "create", "sentinel-807"],
    ] {
        let out = output_within(&HostExec, podman(&theirs, &roots, args), LIMIT)
            .await
            .unwrap();
        assert!(out.success(), "{args:?} {out:?}");
    }
    let listed = output_within(
        &HostExec,
        podman(&theirs, &roots, &["ps", "--all", "--quiet"]),
        LIMIT,
    )
    .await
    .unwrap();
    assert!(!listed.stdout.is_empty());

    let own = RecordingCgroup::new("/sentinel-807");
    private_dir(&dir.join("storage"));
    let host = Host {
        exec: &HostExec,
        proc: &HostProc,
        own: &own,
        root_owner: 0,
        keys_from: Path::new("/"),
        drop_ins: Path::new("/nonexistent"),
        image_store: &dir.join("storage"),
        pause: &maknae_launch::podman::runtime::CATATONIT.map(std::path::PathBuf::from),
    };
    let warnings = sweep(&host, &dir, &made.dirs).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(!launch.exists());
    assert!(dir.join(LAUNCHES).is_dir());
    end_pause(&made.dirs);
    let report = made.held.wipe();
    assert!(report.failed.is_empty(), "{report:?}");
}
