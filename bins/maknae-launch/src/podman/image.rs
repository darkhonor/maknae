//! The launch's image: pulled into the helper's store under the launch's own signature policy
//! on every launch, then its SBOM attestation verified with the site's cosign keys (#807).
use super::conf::{policy_json, pull_env, spawn_env, Policy, Roots, SpawnDirs};
use super::runtime::{keys_for, repository, Checks, ImageRefusal};
use super::seam::{output_within, Exec, ExecSpec};
use maknae_config::{KeyFormat, SiteKey};
use maknae_io::program::Program;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PULL_TIMEOUT: Duration = Duration::from_secs(600);
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(240);
pub const SBOM_TYPES: [&str; 2] = ["spdxjson", "cyclonedx"];

/// libpod records a store's tmp dir in its database on first use and reuses it silently, so
/// every call into the store names the same helper-owned one.
pub struct Store {
    pub roots: Roots,
    pub tmpdir: PathBuf,
    pub pull_tmp: PathBuf,
}

impl Store {
    fn args(&self) -> Vec<OsString> {
        let mut args = self.roots.args();
        args.push(joined("--tmpdir=", &self.tmpdir));
        args
    }
}

/// `keys` are the launch's own copies of the site keys.
pub struct Wanted<'a> {
    pub image_ref: &'a str,
    pub checks: Checks,
    pub keys: &'a [SiteKey],
    #[cfg(feature = "test-support")]
    pub plain_http: bool,
}

pub fn policies(wanted: &Wanted<'_>) -> Vec<Policy> {
    policy_json(
        repository(wanted.image_ref),
        wanted.checks.signature,
        wanted.keys,
    )
}

fn joined(flag: &str, value: &Path) -> OsString {
    let mut arg = OsString::from(flag);
    arg.push(value);
    arg
}

async fn ran(exec: &dyn Exec, spec: ExecSpec, limit: Duration) -> bool {
    matches!(output_within(exec, spec, limit).await, Ok(out) if out.success())
}

fn pull(dirs: &SpawnDirs, store: &Store, policy: &Policy, image_ref: &str) -> ExecSpec {
    let mut args = store.args();
    args.extend([
        "--cgroup-manager=cgroupfs".into(),
        "--events-backend=none".into(),
        "pull".into(),
        "--quiet".into(),
        joined("--signature-policy=", &dirs.config.join(policy.file)),
        image_ref.into(),
    ]);
    ExecSpec {
        program: Program::Podman,
        args,
        env: pull_env(dirs, &store.pull_tmp),
        stdin: None,
    }
}

fn attestation(dirs: &SpawnDirs, wanted: &Wanted<'_>, key: &Path, kind: &str) -> ExecSpec {
    let mut args: Vec<OsString> = vec![
        "verify-attestation".into(),
        "--key".into(),
        key.into(),
        "--insecure-ignore-tlog=true".into(),
        "--type".into(),
        kind.into(),
        "--output-file=/dev/null".into(),
    ];
    #[cfg(feature = "test-support")]
    if wanted.plain_http {
        args.extend([
            "--allow-http-registry=true".into(),
            "--allow-insecure-registry=true".into(),
        ]);
    }
    args.push(wanted.image_ref.into());
    ExecSpec {
        program: Program::Cosign,
        args,
        env: spawn_env(dirs),
        stdin: None,
    }
}

pub async fn ensure(
    exec: &dyn Exec,
    launch_dir: &Path,
    wanted: &Wanted<'_>,
    store: &Store,
) -> Result<(), ImageRefusal> {
    keys_for(wanted.checks, wanted.keys)?;
    let dirs = SpawnDirs::within(launch_dir);
    let mut pulled = false;
    for policy in policies(wanted) {
        if ran(
            exec,
            pull(&dirs, store, &policy, wanted.image_ref),
            PULL_TIMEOUT,
        )
        .await
        {
            pulled = true;
            break;
        }
    }
    if !pulled {
        return Err(match wanted.checks.signature {
            true => ImageRefusal::Signature,
            false => ImageRefusal::Pull,
        });
    }
    if !wanted.checks.sbom {
        return Ok(());
    }
    for key in wanted.keys.iter().filter(|k| k.format == KeyFormat::Cosign) {
        for kind in SBOM_TYPES {
            if ran(
                exec,
                attestation(&dirs, wanted, &key.path, kind),
                VERIFY_TIMEOUT,
            )
            .await
            {
                return Ok(());
            }
        }
    }
    Err(ImageRefusal::Sbom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::podman::conf::{POLICY, POLICY_COSIGN, POLICY_GPG};
    use crate::podman::seam::{ExecOutput, RecordingExec};
    use std::io;
    use std::path::PathBuf;

    const LAUNCH: &str = "/run/maknae-launch/1000/launches/0a1b";
    const STORE: &str = "/var/lib/maknae-launch/1000/storage";
    const RUNROOT: &str = "/run/maknae-launch/1000/store-runroot";
    const TMPDIR: &str = "/run/maknae-launch/1000/store-tmp";
    const PULL_TMP: &str = "/var/lib/maknae-launch/1000/pull-tmp";

    fn image() -> String {
        format!("reg.example/team/tool:1@sha256:{}", "a".repeat(64))
    }

    fn store() -> Store {
        Store {
            roots: Roots {
                root: STORE.into(),
                runroot: RUNROOT.into(),
            },
            tmpdir: TMPDIR.into(),
            pull_tmp: PULL_TMP.into(),
        }
    }

    fn keys() -> Vec<SiteKey> {
        let at = |n: &str| PathBuf::from(LAUNCH).join("config/keys").join(n);
        vec![
            SiteKey {
                path: at("0.cosign"),
                format: KeyFormat::Cosign,
            },
            SiteKey {
                path: at("1.gpg"),
                format: KeyFormat::Gpg,
            },
            SiteKey {
                path: at("2.cosign"),
                format: KeyFormat::Cosign,
            },
        ]
    }

    fn checks(signature: bool, sbom: bool) -> Checks {
        Checks { signature, sbom }
    }

    fn text(spec: &ExecSpec) -> Vec<String> {
        spec.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn exec(fails: impl Fn(&[String]) -> bool + Send + Sync + 'static) -> RecordingExec {
        RecordingExec::new(move |spec| {
            Ok(ExecOutput {
                code: Some(if fails(&text(spec)) { 1 } else { 0 }),
                stdout: Vec::new(),
            })
        })
    }

    async fn go(exec: &RecordingExec, c: Checks, keys: &[SiteKey]) -> Result<(), ImageRefusal> {
        let image = image();
        let wanted = Wanted {
            image_ref: &image,
            checks: c,
            keys,
            #[cfg(feature = "test-support")]
            plain_http: false,
        };
        ensure(exec, Path::new(LAUNCH), &wanted, &store()).await
    }

    fn policy_of(args: &[String]) -> Option<String> {
        args.iter()
            .find_map(|a| a.strip_prefix("--signature-policy="))
            .map(str::to_owned)
    }

    fn key_of(args: &[String]) -> Option<(String, String)> {
        let at = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .map(|i| args[i + 1].clone())
        };
        at("--key").zip(at("--type"))
    }

    #[tokio::test]
    async fn the_policy_is_per_launch() {
        let e = exec(|_| false);
        assert_eq!(go(&e, checks(true, false), &keys()).await, Ok(()));
        let calls = e.calls();
        assert_eq!(
            calls.len(),
            1,
            "the first policy that admits it ends the pull"
        );
        let pull = &calls[0];
        assert_eq!(pull.program, Program::Podman);
        assert_eq!(
            pull.env,
            pull_env(&SpawnDirs::within(Path::new(LAUNCH)), Path::new(PULL_TMP))
        );
        assert_eq!(pull.stdin, None);
        let want: Vec<String> = [
            format!("--root={STORE}"),
            format!("--runroot={RUNROOT}"),
            format!("--tmpdir={TMPDIR}"),
            "--cgroup-manager=cgroupfs".into(),
            "--events-backend=none".into(),
            "pull".into(),
            "--quiet".into(),
            format!("--signature-policy={LAUNCH}/config/{POLICY_COSIGN}"),
            image(),
        ]
        .into();
        assert_eq!(text(pull), want);

        let other = "/run/maknae-launch/1000/launches/0c0d";
        let wanted = Wanted {
            image_ref: &image(),
            checks: checks(false, false),
            keys: &[],
            #[cfg(feature = "test-support")]
            plain_http: false,
        };
        let e = exec(|_| false);
        assert_eq!(
            ensure(&e, Path::new(other), &wanted, &store()).await,
            Ok(())
        );
        let args = text(&e.calls()[0]);
        assert_eq!(policy_of(&args), Some(format!("{other}/config/{POLICY}")));
        assert_eq!(
            e.calls()[0].env,
            pull_env(&SpawnDirs::within(Path::new(other)), Path::new(PULL_TMP))
        );
    }

    #[tokio::test]
    async fn the_pull_tries_each_key_format_in_turn() {
        let e = exec(|a| policy_of(a).is_some_and(|p| p.ends_with(POLICY_COSIGN)));
        assert_eq!(go(&e, checks(true, false), &keys()).await, Ok(()));
        let tried: Vec<_> = e.calls().iter().map(|c| policy_of(&text(c))).collect();
        assert_eq!(
            tried,
            [
                Some(format!("{LAUNCH}/config/{POLICY_COSIGN}")),
                Some(format!("{LAUNCH}/config/{POLICY_GPG}")),
            ]
        );
        let e = exec(|a| policy_of(a).is_some());
        assert_eq!(
            go(&e, checks(true, false), &keys()).await,
            Err(ImageRefusal::Signature)
        );
        assert_eq!(e.calls().len(), 2);
        let e = exec(|a| policy_of(a).is_some());
        assert_eq!(
            go(&e, checks(false, true), &keys()).await,
            Err(ImageRefusal::Pull)
        );
        assert_eq!(e.calls().len(), 1, "an unchecked pull has one policy");
    }

    #[tokio::test]
    async fn cosign_is_called_keys_only() {
        let e = exec(|a| a.iter().any(|x| x == "verify-attestation"));
        assert_eq!(
            go(&e, checks(false, true), &keys()).await,
            Err(ImageRefusal::Sbom)
        );
        let calls = e.calls();
        let verified: Vec<_> = calls[1..].iter().map(|c| key_of(&text(c))).collect();
        let at = |n: &str| format!("{LAUNCH}/config/keys/{n}");
        assert_eq!(
            verified,
            [
                Some((at("0.cosign"), "spdxjson".into())),
                Some((at("0.cosign"), "cyclonedx".into())),
                Some((at("2.cosign"), "spdxjson".into())),
                Some((at("2.cosign"), "cyclonedx".into())),
            ],
            "every cosign key with both types, never a gpg key"
        );
        for call in &calls[1..] {
            let args = text(call);
            assert_eq!(call.program, Program::Cosign);
            assert_eq!(call.env, spawn_env(&SpawnDirs::within(Path::new(LAUNCH))));
            assert_eq!(args[0], "verify-attestation");
            assert!(args.contains(&"--insecure-ignore-tlog=true".to_owned()));
            assert!(args.contains(&"--output-file=/dev/null".to_owned()));
            assert_eq!(args.last(), Some(&image()));
            assert!(
                !args.iter().any(|a| a.starts_with("--certificate")
                    || a.contains("rekor")
                    || a.contains("fulcio")
                    || a.contains("allow-")),
                "{args:?}"
            );
            assert_eq!(args.len(), 8, "{args:?}");
        }
    }

    #[tokio::test]
    async fn the_first_attestation_that_verifies_passes() {
        let at = |n: &str| format!("{LAUNCH}/config/keys/{n}");
        let pass = at("2.cosign");
        for (passing, tried) in [
            ((at("0.cosign"), "spdxjson"), 1),
            ((at("0.cosign"), "cyclonedx"), 2),
            ((pass.clone(), "spdxjson"), 3),
            ((pass.clone(), "cyclonedx"), 4),
        ] {
            let passing = (passing.0.clone(), passing.1.to_owned());
            let e = exec(move |a| match key_of(a) {
                Some(k) => k != passing,
                None => false,
            });
            assert_eq!(go(&e, checks(true, true), &keys()).await, Ok(()));
            assert_eq!(e.calls().len(), 1 + tried);
        }
    }

    #[tokio::test]
    async fn a_check_turned_off_runs_no_cosign() {
        let e = exec(|_| false);
        assert_eq!(go(&e, checks(true, false), &keys()).await, Ok(()));
        assert!(e.calls().iter().all(|c| c.program == Program::Podman));
        let e = exec(|_| false);
        assert_eq!(go(&e, checks(false, false), &[]).await, Ok(()));
        assert_eq!(e.calls().len(), 1);
    }

    #[tokio::test]
    async fn checks_on_with_no_keys_spawn_nothing() {
        let gpg_only: Vec<SiteKey> = keys()
            .into_iter()
            .filter(|k| k.format == KeyFormat::Gpg)
            .collect();
        for (c, k) in [
            (checks(true, false), &[][..]),
            (checks(false, true), &gpg_only[..]),
        ] {
            let e = exec(|_| false);
            assert_eq!(go(&e, c, k).await, Err(ImageRefusal::NoKeys), "{c:?}");
            assert!(e.calls().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_that_fails_to_finish_is_a_refusal() {
        let e = RecordingExec::new(|_| Err(io::Error::other("sentinel-807")));
        assert_eq!(
            go(&e, checks(false, false), &[]).await,
            Err(ImageRefusal::Pull)
        );
        let e = RecordingExec::new(|spec| {
            Ok(ExecOutput {
                code: Some(0),
                stdout: match spec.program {
                    Program::Cosign => vec![b'x'; crate::podman::seam::MAX_STDOUT + 1],
                    _ => Vec::new(),
                },
            })
        });
        assert_eq!(
            go(&e, checks(false, true), &keys()).await,
            Err(ImageRefusal::Sbom)
        );
        let e = exec(|_| false).delayed(PULL_TIMEOUT + Duration::from_secs(1));
        assert_eq!(
            go(&e, checks(false, false), &[]).await,
            Err(ImageRefusal::Pull)
        );
        assert_eq!(e.kills(), 1);
    }

    #[tokio::test]
    async fn only_the_test_switch_lets_cosign_use_plain_http() {
        let image = image();
        let keys = keys();
        let wanted = Wanted {
            image_ref: &image,
            checks: checks(false, true),
            keys: &keys,
            plain_http: true,
        };
        let e = exec(|_| false);
        assert_eq!(
            ensure(&e, Path::new(LAUNCH), &wanted, &store()).await,
            Ok(())
        );
        let args = text(&e.calls()[1]);
        assert_eq!(
            args[7..],
            [
                "--allow-http-registry=true".to_owned(),
                "--allow-insecure-registry=true".to_owned(),
                image
            ]
        );
    }
}
