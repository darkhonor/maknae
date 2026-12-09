//! Reads the host's container runtime through the clean environment, with explicit roots.
use super::conf::{spawn_env, Roots, SpawnDirs};
use super::runtime::{
    cosign_version, has_drop_ins, podman_info, podman_version, RuntimeFacts, RuntimeRefusal,
    Version, REGISTRY_DROP_INS,
};
use super::seam::{Exec, ExecSpec};
use maknae_io::program::Program;
use std::ffi::OsString;
use std::io;
use std::path::Path;

#[derive(Debug)]
pub enum RuntimeError {
    NoRuntime,
    Spawn(&'static str, io::Error),
    Failed(&'static str, Option<i32>),
    Unreadable(&'static str),
    DropIns(maknae_io::IoError),
}

impl From<RuntimeError> for RuntimeRefusal {
    fn from(e: RuntimeError) -> Self {
        match e {
            RuntimeError::NoRuntime => RuntimeRefusal::NoRuntime,
            RuntimeError::Spawn(what, e) => RuntimeRefusal::Probe(format!("{what}: {e}")),
            RuntimeError::Failed(what, Some(code)) => {
                RuntimeRefusal::Probe(format!("{what} exited {code}"))
            }
            RuntimeError::Failed(what, None) => {
                RuntimeRefusal::Probe(format!("{what} was killed by a signal"))
            }
            RuntimeError::Unreadable(what) => {
                RuntimeRefusal::Probe(format!("{what} printed nothing this helper can read"))
            }
            RuntimeError::DropIns(e) => {
                RuntimeRefusal::Probe(format!("{REGISTRY_DROP_INS} cannot be read: {e}"))
            }
        }
    }
}

pub fn podman(dirs: &SpawnDirs, roots: &Roots, args: &[&str]) -> ExecSpec {
    let mut all = roots.args();
    all.extend(args.iter().map(OsString::from));
    ExecSpec {
        program: Program::Podman,
        args: all,
        env: spawn_env(dirs),
        stdin: None,
    }
}

fn cosign(dirs: &SpawnDirs) -> ExecSpec {
    ExecSpec {
        program: Program::Cosign,
        args: vec!["version".into(), "--json".into()],
        env: spawn_env(dirs),
        stdin: None,
    }
}

async fn run(exec: &dyn Exec, spec: ExecSpec, what: &'static str) -> Result<Vec<u8>, RuntimeError> {
    let out = exec.output(spec).await.map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => RuntimeError::NoRuntime,
        _ => RuntimeError::Spawn(what, e),
    })?;
    match out.success() {
        true => Ok(out.stdout),
        false => Err(RuntimeError::Failed(what, out.code)),
    }
}

async fn cosign_present(
    exec: &dyn Exec,
    dirs: &SpawnDirs,
) -> Result<Option<Version>, RuntimeError> {
    const WHAT: &str = "cosign version";
    let out = match exec.output(cosign(dirs)).await {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(RuntimeError::Spawn(WHAT, e)),
        Ok(out) => out,
    };
    if !out.success() {
        return Err(RuntimeError::Failed(WHAT, out.code));
    }
    cosign_version(&out.stdout)
        .map(Some)
        .ok_or(RuntimeError::Unreadable(WHAT))
}

pub async fn probe(
    exec: &dyn Exec,
    dirs: &SpawnDirs,
    roots: &Roots,
    drop_ins: &Path,
) -> Result<RuntimeFacts, RuntimeError> {
    let version = run(
        exec,
        podman(dirs, roots, &["version", "--format", "json"]),
        "podman version",
    )
    .await?;
    let version = podman_version(&version).ok_or(RuntimeError::Unreadable("podman version"))?;
    let info = run(
        exec,
        podman(dirs, roots, &["info", "--format", "json"]),
        "podman info",
    )
    .await?;
    let (rootless, cgroup_v2) =
        podman_info(&info).ok_or(RuntimeError::Unreadable("podman info"))?;
    let cosign = cosign_present(exec, dirs).await?;
    let registry_drop_ins = has_drop_ins(drop_ins).map_err(RuntimeError::DropIns)?;
    Ok(RuntimeFacts {
        version,
        rootless,
        euid: maknae_io::effective_uid(),
        cgroup_v2,
        cosign,
        registry_drop_ins,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::podman::seam::{ExecOutput, RecordingExec};

    const VERSION: &[u8] = br#"{"Client":{"Version":"5.8.2"}}"#;
    const INFO: &[u8] = br#"{"host":{"cgroupVersion":"v2","security":{"rootless":true}}}"#;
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
        })
    }

    fn answer(spec: &ExecSpec) -> io::Result<ExecOutput> {
        match (spec.program, spec.args.last().and_then(|a| a.to_str())) {
            (Program::Cosign, _) => ok(COSIGN),
            (_, Some("json")) if spec.args.iter().any(|a| a == "info") => ok(INFO),
            _ => ok(VERSION),
        }
    }

    fn absent() -> std::path::PathBuf {
        std::path::PathBuf::from("/nonexistent-807/registries.conf.d")
    }

    #[tokio::test]
    async fn the_probe_spawns_with_the_clean_environment_and_explicit_roots() {
        let exec = RecordingExec::new(answer);
        let facts = probe(&exec, &dirs(), &roots(), &absent()).await.unwrap();
        assert_eq!(
            facts,
            RuntimeFacts {
                version: (5, 8, 2),
                rootless: true,
                euid: maknae_io::effective_uid(),
                cgroup_v2: true,
                cosign: Some((3, 1, 6)),
                registry_drop_ins: false,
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
    async fn no_podman_names_the_fix() {
        let exec = RecordingExec::new(|s| match s.program {
            Program::Podman => Err(io::Error::from(io::ErrorKind::NotFound)),
            _ => ok(COSIGN),
        });
        let refusal = RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent())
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
    async fn no_cosign_is_reported_as_none() {
        let exec = RecordingExec::new(|s| match s.program {
            Program::Cosign => Err(io::Error::from(io::ErrorKind::NotFound)),
            _ => answer(s),
        });
        let facts = probe(&exec, &dirs(), &roots(), &absent()).await.unwrap();
        assert_eq!(facts.cosign, None);
    }

    #[tokio::test]
    async fn the_probe_reports_a_drop_in_and_refuses_an_unreadable_directory() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        std::fs::write(dir.join("000-shortnames.conf"), "[aliases]\n").unwrap();
        let exec = RecordingExec::new(answer);
        let facts = probe(&exec, &dirs(), &roots(), &dir).await.unwrap();
        assert!(facts.registry_drop_ins);
        let plain = dir.join("000-shortnames.conf");
        let refused = probe(&exec, &dirs(), &roots(), &plain).await.unwrap_err();
        assert!(matches!(refused, RuntimeError::DropIns(_)), "{refused:?}");
    }

    async fn refused(respond: fn(&ExecSpec) -> io::Result<ExecOutput>) -> RuntimeRefusal {
        let exec = RecordingExec::new(respond);
        RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent())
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
                }),
                false => answer(s),
            }
        };
        let exec = RecordingExec::new(failing(Some(125)));
        let got = RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent())
                .await
                .unwrap_err(),
        );
        assert_eq!(got, probe_said("podman info exited 125"));
        let exec = RecordingExec::new(failing(None));
        let got = RuntimeRefusal::from(
            probe(&exec, &dirs(), &roots(), &absent())
                .await
                .unwrap_err(),
        );
        assert_eq!(got, probe_said("podman info was killed by a signal"));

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
                Program::Cosign => ok(b"{}"),
                _ => answer(s),
            })
            .await,
            probe_said("cosign version printed nothing this helper can read")
        );
        assert_eq!(
            refused(|s| match s.program {
                Program::Cosign => Ok(ExecOutput {
                    code: Some(1),
                    stdout: COSIGN.to_vec(),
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
        let unreadable =
            RuntimeRefusal::from(RuntimeError::DropIns(maknae_io::IoError::RootAnchor));
        assert!(unreadable
            .to_string()
            .contains("/etc/containers/registries.conf.d cannot be read"));
    }
}
