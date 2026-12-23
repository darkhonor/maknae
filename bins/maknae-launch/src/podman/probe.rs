//! Reads the host's container runtime through the clean environment, with explicit roots.
use super::conf::{spawn_env, Roots, SpawnDirs};
use super::runtime::{
    cosign_version, podman_info, podman_version, registry_drop_in, CosignFound, DropIns,
    RuntimeFacts, RuntimeRefusal,
};
use super::seam::{output_within, Bounded, Exec, ExecSpec};
use maknae_io::program::Program;
use std::ffi::OsString;
use std::io;
use std::time::Duration;

pub const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum RuntimeError {
    NoRuntime,
    Run(&'static str, Bounded),
    Failed(&'static str, Option<i32>, Vec<u8>),
    Unreadable(&'static str),
}

impl From<RuntimeError> for RuntimeRefusal {
    fn from(e: RuntimeError) -> Self {
        match e {
            RuntimeError::NoRuntime => RuntimeRefusal::NoRuntime,
            RuntimeError::Run(what, Bounded::Io(e)) => {
                RuntimeRefusal::Probe(format!("{what}: {e}"))
            }
            RuntimeError::Run(what, bound) => RuntimeRefusal::Probe(format!("{what} {bound}")),
            RuntimeError::Failed(what, code, stderr) => {
                let why = match code {
                    Some(code) => format!("{what} exited {code}"),
                    None => format!("{what} was killed by a signal"),
                };
                RuntimeRefusal::Probe(crate::podman::seam::with_stderr(why, &stderr))
            }
            RuntimeError::Unreadable(what) => {
                RuntimeRefusal::Probe(format!("{what} printed nothing this helper can read"))
            }
        }
    }
}

pub fn podman(dirs: &SpawnDirs, roots: &Roots, args: &[&str]) -> ExecSpec {
    podman_in(dirs, roots.args(), args)
}

fn podman_in(dirs: &SpawnDirs, mut all: Vec<OsString>, args: &[&str]) -> ExecSpec {
    all.extend(args.iter().map(OsString::from));
    ExecSpec {
        program: Program::Podman,
        args: all,
        env: spawn_env(dirs),
        stdin: None,
        cgroup: None,
    }
}

fn cosign(dirs: &SpawnDirs) -> ExecSpec {
    ExecSpec {
        program: Program::Cosign,
        args: vec!["version".into(), "--json".into()],
        env: spawn_env(dirs),
        stdin: None,
        cgroup: None,
    }
}

async fn run(exec: &dyn Exec, spec: ExecSpec, what: &'static str) -> Result<Vec<u8>, RuntimeError> {
    let out = output_within(exec, spec, PROBE_TIMEOUT)
        .await
        .map_err(|e| match e {
            Bounded::Io(e) if e.kind() == io::ErrorKind::NotFound => RuntimeError::NoRuntime,
            e => RuntimeError::Run(what, e),
        })?;
    match out.success() {
        true => Ok(out.stdout),
        false => Err(RuntimeError::Failed(what, out.code, out.stderr)),
    }
}

pub(crate) async fn cosign_present(
    exec: &dyn Exec,
    dirs: &SpawnDirs,
) -> Result<CosignFound, RuntimeError> {
    const WHAT: &str = "cosign version";
    let out = match output_within(exec, cosign(dirs), PROBE_TIMEOUT).await {
        Err(Bounded::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(CosignFound::Absent)
        }
        Err(e) => return Err(RuntimeError::Run(WHAT, e)),
        Ok(out) => out,
    };
    if !out.success() {
        return Err(RuntimeError::Failed(WHAT, out.code, out.stderr));
    }
    Ok(cosign_version(&out.stdout))
}

pub async fn probe(
    exec: &dyn Exec,
    dirs: &SpawnDirs,
    roots: &Roots,
    drop_ins: &DropIns<'_>,
    cosign: bool,
) -> Result<RuntimeFacts, RuntimeError> {
    probe_with(exec, dirs, roots.args(), drop_ins, cosign).await
}

/// [`probe`] for the rootful runner, which names its own `--tmpdir` so Podman never uses
/// `/run/libpod`.
pub async fn probe_rootful(
    exec: &dyn Exec,
    dirs: &SpawnDirs,
    roots: &Roots,
    tmpdir: &std::path::Path,
    drop_ins: &DropIns<'_>,
    cosign: bool,
) -> Result<RuntimeFacts, RuntimeError> {
    let mut globals = roots.args();
    let mut tmp = OsString::from("--tmpdir=");
    tmp.push(tmpdir);
    globals.push(tmp);
    probe_with(exec, dirs, globals, drop_ins, cosign).await
}

async fn probe_with(
    exec: &dyn Exec,
    dirs: &SpawnDirs,
    globals: Vec<OsString>,
    drop_ins: &DropIns<'_>,
    cosign: bool,
) -> Result<RuntimeFacts, RuntimeError> {
    let version = run(
        exec,
        podman_in(dirs, globals.clone(), &["version", "--format", "json"]),
        "podman version",
    )
    .await?;
    let (version, prerelease) =
        podman_version(&version).ok_or(RuntimeError::Unreadable("podman version"))?;
    let info = run(
        exec,
        podman_in(dirs, globals, &["info", "--format", "json"]),
        "podman info",
    )
    .await?;
    let info = podman_info(&info).ok_or(RuntimeError::Unreadable("podman info"))?;
    let cosign = match cosign {
        true => cosign_present(exec, dirs).await?,
        false => CosignFound::Absent,
    };
    Ok(RuntimeFacts {
        version,
        prerelease,
        rootless: info.rootless,
        euid: maknae_io::effective_uid(),
        cgroup_v2: info.cgroup_v2,
        subordinate_ids: info.subordinate_ids,
        confinement: info.confinement,
        cosign,
        registry_drop_in: registry_drop_in(drop_ins),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::podman::seam::{ExecOutput, RecordingExec};
    use std::path::Path;

    const VERSION: &[u8] = br#"{"Client":{"Version":"5.8.2"}}"#;
    const INFO: &[u8] = br#"{"host":{"cgroupVersion":"v2","security":{"rootless":true},"idMappings":{"uidmap":[{"container_id":0,"host_id":1001,"size":1},{"container_id":1,"host_id":165536,"size":65536}],"gidmap":[{"container_id":0,"host_id":1001,"size":1},{"container_id":1,"host_id":165536,"size":65536}]}}}"#;
    const COSIGN: &[u8] = br#"{"gitVersion":"v3.1.6"}"#;

    fn dirs() -> SpawnDirs {
        SpawnDirs {
            config: "/run/maknae-launch/1001/probe/config".into(),
            runtime: "/run/maknae-launch/1001/probe/xdg".into(),
            tmp: "/run/maknae-launch/1001/probe/tmp".into(),
        }
    }

    fn roots() -> Roots {
        Roots::within(Path::new("/run/maknae-launch/1001/probe"))
    }

    fn ok(stdout: &[u8]) -> io::Result<ExecOutput> {
        Ok(ExecOutput {
            code: Some(0),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        })
    }

    fn answer(spec: &ExecSpec) -> io::Result<ExecOutput> {
        match (spec.program, spec.args.last().and_then(|a| a.to_str())) {
            (Program::Cosign, _) => ok(COSIGN),
            (_, Some("json")) if spec.args.iter().any(|a| a == "info") => ok(INFO),
            _ => ok(VERSION),
        }
    }

    fn absent() -> DropIns<'static> {
        DropIns {
            dir: Path::new("/nonexistent-807/registries.conf.d"),
            owner: 0,
        }
    }

    #[tokio::test]
    async fn the_probe_spawns_with_the_clean_environment_and_explicit_roots() {
        let exec = RecordingExec::new(answer);
        let facts = probe(&exec, &dirs(), &roots(), &absent(), true)
            .await
            .unwrap();
        assert_eq!(
            facts,
            RuntimeFacts {
                version: (5, 8, 2),
                prerelease: false,
                rootless: true,
                euid: maknae_io::effective_uid(),
                cgroup_v2: true,
                subordinate_ids: true,
                confinement: Default::default(),
                cosign: CosignFound::Version((3, 1, 6)),
                registry_drop_in: None,
            }
        );
        let with_roots = |tail: &[&str]| -> Vec<OsString> {
            let mut a = vec![
                OsString::from("--root=/run/maknae-launch/1001/probe/root"),
                OsString::from("--runroot=/run/maknae-launch/1001/probe/runroot"),
            ];
            a.extend(tail.iter().map(OsString::from));
            a
        };
        let spec = |program, args| ExecSpec {
            program,
            args,
            env: spawn_env(&dirs()),
            stdin: None,
            cgroup: None,
        };
        assert_eq!(
            exec.calls(),
            [
                spec(
                    Program::Podman,
                    with_roots(&["version", "--format", "json"])
                ),
                spec(Program::Podman, with_roots(&["info", "--format", "json"])),
                spec(Program::Cosign, vec!["version".into(), "--json".into()]),
            ]
        );
    }

    #[tokio::test]
    async fn the_rootful_probe_names_its_own_tmpdir() {
        let exec = RecordingExec::new(answer);
        let tmp = Path::new("/run/maknae-tool-run/people/probe/tmp");
        probe_rootful(&exec, &dirs(), &roots(), tmp, &absent(), false)
            .await
            .unwrap();
        let globals: Vec<OsString> = vec![
            "--root=/run/maknae-launch/1001/probe/root".into(),
            "--runroot=/run/maknae-launch/1001/probe/runroot".into(),
            "--tmpdir=/run/maknae-tool-run/people/probe/tmp".into(),
        ];
        let calls = exec.calls();
        assert_eq!(calls.len(), 2);
        for (call, verb) in calls.iter().zip(["version", "info"]) {
            assert_eq!(call.args[..3], globals[..], "{verb}");
            assert_eq!(call.args[3], verb);
            assert_eq!(call.env, spawn_env(&dirs()));
        }
    }

    #[tokio::test]
    async fn cosign_is_asked_for_only_when_the_caller_needs_it() {
        let exec = RecordingExec::new(answer);
        let facts = probe(&exec, &dirs(), &roots(), &absent(), false)
            .await
            .unwrap();
        assert_eq!(facts.cosign, CosignFound::Absent);
        assert!(exec.calls().iter().all(|c| c.program == Program::Podman));
        assert_eq!(exec.calls().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_probe_that_hangs_or_floods_refuses() {
        let slow = RecordingExec::new(answer).delayed(PROBE_TIMEOUT + Duration::from_secs(1));
        let started = tokio::time::Instant::now();
        let got = RuntimeRefusal::from(
            probe(&slow, &dirs(), &roots(), &absent(), true)
                .await
                .unwrap_err(),
        );
        assert_eq!(got, probe_said("podman version timed out after 30s"));
        assert_eq!(slow.kills(), 1);
        assert!(started.elapsed() >= PROBE_TIMEOUT);
        assert_eq!(PROBE_TIMEOUT, Duration::from_secs(30));

        let flood = |s: &ExecSpec| match s.program {
            Program::Cosign => ok(&vec![b' '; crate::podman::seam::MAX_STDOUT + 1]),
            _ => answer(s),
        };
        assert_eq!(
            refused(flood).await,
            probe_said(&format!(
                "cosign version printed more than {} bytes",
                crate::podman::seam::MAX_STDOUT
            ))
        );
    }

    #[tokio::test]
    async fn no_podman_names_the_fix() {
        let exec = RecordingExec::new(|s| match s.program {
            Program::Podman => Err(io::Error::from(io::ErrorKind::NotFound)),
            _ => ok(COSIGN),
        });
        let refusal = RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent(), true)
                .await
                .unwrap_err(),
        );
        assert_eq!(refusal, RuntimeRefusal::NoRuntime);
        assert!(refusal
            .to_string()
            .ends_with("install rootless Podman; Docker and containerd are not supported"));
        assert_eq!(exec.calls().len(), 1);
    }

    #[tokio::test]
    async fn an_unreadable_cosign_version_is_reported_as_unreadable() {
        let exec = RecordingExec::new(|s| match s.program {
            Program::Cosign => ok(br#"{"gitVersion":"devel"}"#),
            _ => answer(s),
        });
        let facts = probe(&exec, &dirs(), &roots(), &absent(), true)
            .await
            .unwrap();
        assert_eq!(facts.cosign, CosignFound::Unreadable);
    }

    #[tokio::test]
    async fn no_cosign_is_reported_as_none() {
        let exec = RecordingExec::new(|s| match s.program {
            Program::Cosign => Err(io::Error::from(io::ErrorKind::NotFound)),
            _ => answer(s),
        });
        let facts = probe(&exec, &dirs(), &roots(), &absent(), true)
            .await
            .unwrap();
        assert_eq!(facts.cosign, CosignFound::Absent);
    }

    #[tokio::test]
    async fn the_probe_reads_the_drop_ins_it_is_given() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap().join("registries.conf.d");
        crate::fixture::dir(&dir);
        let drop_ins = DropIns {
            dir: &dir,
            owner: maknae_io::effective_uid(),
        };
        crate::fixture::file(dir.join("000-shortnames.conf"), "[aliases]\n");
        let exec = RecordingExec::new(answer);
        let facts = probe(&exec, &dirs(), &roots(), &drop_ins, true)
            .await
            .unwrap();
        assert_eq!(facts.registry_drop_in, None);
        crate::fixture::file(dir.join("10-x.conf"), "[[registry]]\n");
        let facts = probe(&exec, &dirs(), &roots(), &drop_ins, true)
            .await
            .unwrap();
        assert_eq!(
            facts.registry_drop_in,
            Some((
                dir.join("10-x.conf"),
                "it has the table [[registry]]".into()
            ))
        );
    }

    async fn refused(respond: fn(&ExecSpec) -> io::Result<ExecOutput>) -> RuntimeRefusal {
        let exec = RecordingExec::new(respond);
        RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent(), true)
                .await
                .unwrap_err(),
        )
    }

    fn probe_said(why: &str) -> RuntimeRefusal {
        RuntimeRefusal::Probe(why.into())
    }

    #[tokio::test]
    async fn a_runtime_that_fails_or_cannot_be_read_refuses() {
        let failing = |code| {
            move |s: &ExecSpec| match s.args.iter().any(|a| a == "info") {
                true => Ok(ExecOutput {
                    code,
                    stdout: INFO.to_vec(),
                    stderr: b"Error: sentinel-848-info\n".to_vec(),
                }),
                false => answer(s),
            }
        };
        let exec = RecordingExec::new(failing(Some(125)));
        let got = RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent(), true)
                .await
                .unwrap_err(),
        );
        assert_eq!(
            got,
            probe_said("podman info exited 125: Error: sentinel-848-info")
        );
        let exec = RecordingExec::new(failing(None));
        let got = RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent(), true)
                .await
                .unwrap_err(),
        );
        assert_eq!(
            got,
            probe_said("podman info was killed by a signal: Error: sentinel-848-info")
        );

        assert_eq!(
            refused(|s| match s.program {
                Program::Podman if !s.args.iter().any(|a| a == "info") => ok(b"{}"),
                _ => answer(s),
            })
            .await,
            probe_said("podman version printed nothing this helper can read")
        );
        assert_eq!(
            refused(|s| match s.args.iter().any(|a| a == "info") {
                true => ok(b"{}"),
                false => answer(s),
            })
            .await,
            probe_said("podman info printed nothing this helper can read")
        );
        assert_eq!(
            refused(|s| match s.program {
                Program::Cosign => Ok(ExecOutput {
                    code: Some(1),
                    stdout: COSIGN.to_vec(),
                    stderr: Vec::new(),
                }),
                _ => answer(s),
            })
            .await,
            probe_said("cosign version exited 1")
        );
        assert_eq!(
            refused(|s| match s.program {
                Program::Cosign => Err(io::Error::other("sentinel-807-cosign")),
                _ => answer(s),
            })
            .await,
            probe_said("cosign version: sentinel-807-cosign")
        );
        assert_eq!(
            refused(|_| Err(io::Error::other("sentinel-807-podman"))).await,
            probe_said("podman version: sentinel-807-podman")
        );
    }
}
