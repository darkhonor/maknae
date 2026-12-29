//! The launch's image: pulled into the helper's store under the launch's own signature policy
//! on every launch, through maknae-proxy under the launch's pull identity, then its SBOM
//! attestation verified with the site's cosign keys at each resolved endpoint (#807, #808).
use super::conf::{cosign_env, policy_json, pull_env, Policy, Roots, SpawnDirs};
use super::runtime::{keys_for, repository, Checks, ImageRefusal};
use super::seam::{output_within, said, screened, Exec, ExecSpec};
use maknae_config::{Endpoint, KeyFormat, Resolution, Scheme, SiteKey};
use maknae_io::filter::ValueFilter;
use maknae_io::program::Program;
use maknae_io::Zeroizing;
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

/// `keys` are the launch's own copies of the site keys; `proxy` is the pull identity's URL.
pub struct Wanted<'a> {
    pub image_ref: &'a str,
    pub resolution: &'a Resolution,
    pub proxy: &'a Zeroizing<String>,
    pub checks: Checks,
    pub keys: &'a [SiteKey],
    pub filter: &'a ValueFilter,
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

/// Each resolved endpoint in the order containers/image tries it, with the digest-pinned
/// reference cosign verifies there; `None` when `image_ref` is not pinned by a sha256 digest.
pub fn cosign_refs<'r>(
    resolution: &'r Resolution,
    image_ref: &str,
) -> Option<Vec<(&'r Endpoint, String)>> {
    let (_, hex) = image_ref.rsplit_once("@sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(
        resolution
            .mirrors
            .iter()
            .chain(&resolution.default)
            .map(|e| {
                (
                    e,
                    format!("{}/{}@sha256:{hex}", e.host_port(), e.repository),
                )
            })
            .collect(),
    )
}

fn joined(flag: &str, value: &Path) -> OsString {
    let mut arg = OsString::from(flag);
    arg.push(value);
    arg
}

/// `Ok` when the run succeeded; otherwise how it failed, with the pull identity's secret and
/// every value `wanted.filter` holds removed from what it printed before its tail is cut.
async fn ran(
    exec: &dyn Exec,
    spec: ExecSpec,
    limit: Duration,
    wanted: &Wanted<'_>,
) -> Result<(), String> {
    let out = output_within(exec, spec, limit).await.map(|mut out| {
        let unidentified = without_identity(&out.stderr, wanted.proxy);
        out.stderr = screened(wanted.filter, &unidentified).into_bytes();
        out
    });
    said(out)
}

fn without_identity(stderr: &[u8], proxy: &str) -> Vec<u8> {
    let secret = proxy
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@'))
        .and_then(|(userinfo, _)| userinfo.split_once(':'))
        .map(|(_, secret)| secret)
        .filter(|secret| !secret.is_empty());
    match secret {
        None => stderr.to_vec(),
        Some(secret) => String::from_utf8_lossy(stderr)
            .replace(secret, "<pull identity>")
            .into_bytes(),
    }
}

fn pull(dirs: &SpawnDirs, store: &Store, policy: &Policy, wanted: &Wanted<'_>) -> ExecSpec {
    let mut args = store.args();
    args.extend([
        "--cgroup-manager=cgroupfs".into(),
        "--events-backend=none".into(),
        "pull".into(),
        "--quiet".into(),
        joined("--signature-policy=", &dirs.config.join(policy.file)),
        wanted.image_ref.into(),
    ]);
    ExecSpec {
        program: Program::Podman,
        args,
        env: pull_env(dirs, &store.pull_tmp, wanted.proxy),
        stdin: None,
        cgroup: None,
    }
}

struct Attestation<'a> {
    endpoint: &'a Endpoint,
    target: &'a str,
    key: &'a Path,
    kind: &'a str,
}

fn attestation(dirs: &SpawnDirs, wanted: &Wanted<'_>, at: &Attestation<'_>) -> ExecSpec {
    let mut args: Vec<OsString> = vec![
        "verify-attestation".into(),
        "--key".into(),
        at.key.into(),
        "--insecure-ignore-tlog=true".into(),
        "--type".into(),
        at.kind.into(),
        "--output-file=/dev/null".into(),
    ];
    #[cfg(feature = "test-support")]
    let plain_http = wanted.plain_http;
    #[cfg(not(feature = "test-support"))]
    let plain_http = false;
    if at.endpoint.scheme == Scheme::Http || plain_http {
        args.push("--allow-http-registry=true".into());
        args.push("--allow-insecure-registry=true".into());
    }
    args.push(at.target.into());
    ExecSpec {
        program: Program::Cosign,
        args,
        env: cosign_env(dirs, wanted.proxy),
        stdin: None,
        cgroup: None,
    }
}

pub async fn ensure(
    exec: &dyn Exec,
    launch_dir: &Path,
    wanted: &Wanted<'_>,
    store: &Store,
    said: &mut Vec<String>,
) -> Result<(), ImageRefusal> {
    keys_for(wanted.checks, wanted.keys)?;
    let refs = cosign_refs(wanted.resolution, wanted.image_ref).ok_or(ImageRefusal::Pull)?;
    let dirs = SpawnDirs::within(launch_dir);
    let mut pulled = false;
    let mut failed = Vec::new();
    for policy in policies(wanted) {
        match ran(
            exec,
            pull(&dirs, store, &policy, wanted),
            PULL_TIMEOUT,
            wanted,
        )
        .await
        {
            Ok(()) => {
                pulled = true;
                break;
            }
            Err(why) => failed.push(format!("podman pull with {} {why}", policy.file)),
        }
    }
    if !pulled {
        said.extend(failed);
        return Err(match wanted.checks.signature {
            true => ImageRefusal::Signature,
            false => ImageRefusal::Pull,
        });
    }
    if !wanted.checks.sbom {
        return Ok(());
    }
    for (endpoint, target) in &refs {
        for key in wanted.keys.iter().filter(|k| k.format == KeyFormat::Cosign) {
            for kind in SBOM_TYPES {
                let at = Attestation {
                    endpoint,
                    target,
                    key: &key.path,
                    kind,
                };
                match ran(
                    exec,
                    attestation(&dirs, wanted, &at),
                    VERIFY_TIMEOUT,
                    wanted,
                )
                .await
                {
                    Ok(()) => return Ok(()),
                    Err(why) => failed.push(format!(
                        "cosign verify-attestation --type {kind} of {target} with {} {why}",
                        key.path.display()
                    )),
                }
            }
        }
    }
    said.extend(failed);
    Err(ImageRefusal::Sbom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::podman::conf::{spawn_env, POLICY, POLICY_COSIGN, POLICY_GPG};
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

    fn cosign_ref() -> String {
        format!("reg.example/team/tool@sha256:{}", "a".repeat(64))
    }

    fn proxy() -> Zeroizing<String> {
        Zeroizing::new("http://maknae:sentinel-808-pull@127.0.0.1:9797".to_owned())
    }

    const CREDENTIAL: &[u8] = b"sentinel-881-pull-credential";

    fn filter() -> ValueFilter {
        use maknae_io::credential::{CredentialSlot, LaunchCredentials};
        use maknae_io::MaknaeSecretBytes;
        let mut credentials = LaunchCredentials::new([8; 16]);
        MaknaeSecretBytes::new(Zeroizing::new(CREDENTIAL.to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut credentials, CredentialSlot::env_var("T").unwrap())
            .unwrap();
        credentials.value_filter().unwrap()
    }

    const SITE: &str = concat!(
        "\n",
        "schema_version: 1\n",
        "registries:\n",
        "  mirrors:\n",
        "    reg.example:\n",
        "      endpoint:\n",
        "        - \"https://mirror.lab.example:5000\"\n",
        "        - \"http://cache.lab.example:8080\"\n",
        "      rewrite:\n",
        "        \"^team/(.*)\": \"proxied/team/$1\"\n",
    );

    fn resolution(site: &str) -> Resolution {
        maknae_config::parse_launch_file(site)
            .unwrap()
            .registries
            .resolve(&image())
            .unwrap()
    }

    fn plain() -> Resolution {
        resolution("schema_version: 1\n")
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
                stderr: Vec::new(),
            })
        })
    }

    async fn go(exec: &RecordingExec, c: Checks, keys: &[SiteKey]) -> Result<(), ImageRefusal> {
        go_at(exec, c, keys, &plain()).await
    }

    async fn go_at(
        exec: &RecordingExec,
        c: Checks,
        keys: &[SiteKey],
        resolution: &Resolution,
    ) -> Result<(), ImageRefusal> {
        go_said(exec, c, keys, resolution, &mut Vec::new()).await
    }

    async fn go_said(
        exec: &RecordingExec,
        c: Checks,
        keys: &[SiteKey],
        resolution: &Resolution,
        said: &mut Vec<String>,
    ) -> Result<(), ImageRefusal> {
        go_filtered(exec, c, keys, resolution, said, &filter()).await
    }

    async fn go_filtered(
        exec: &RecordingExec,
        c: Checks,
        keys: &[SiteKey],
        resolution: &Resolution,
        said: &mut Vec<String>,
        filter: &ValueFilter,
    ) -> Result<(), ImageRefusal> {
        let image = image();
        let wanted = Wanted {
            image_ref: &image,
            resolution,
            proxy: &proxy(),
            checks: c,
            keys,
            filter,
            #[cfg(feature = "test-support")]
            plain_http: false,
        };
        ensure(exec, Path::new(LAUNCH), &wanted, &store(), said).await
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

    fn target_of(args: &[String]) -> String {
        args.last().cloned().unwrap_or_default()
    }

    #[test]
    fn cosign_refs_follow_the_resolution_and_drop_the_tag() {
        let digest = format!("@sha256:{}", "a".repeat(64));
        let refs: Vec<String> = cosign_refs(&resolution(SITE), &image())
            .unwrap()
            .into_iter()
            .map(|(_, r)| r)
            .collect();
        assert_eq!(
            refs,
            [
                format!("mirror.lab.example:5000/proxied/team/tool{digest}"),
                format!("cache.lab.example:8080/proxied/team/tool{digest}"),
                format!("reg.example/team/tool{digest}"),
            ]
        );
        let off = SITE.replace(
            "registries:\n",
            "registries:\n  disable_default_endpoint: true\n",
        );
        assert_eq!(cosign_refs(&resolution(&off), &image()).unwrap().len(), 2);
        let res = resolution(SITE);
        let tagged = image().replace(&digest, ":1");
        let short = image().replace(&digest, &digest[..digest.len() - 1]);
        let upper = image().replace(&digest, &digest.to_uppercase().replace("SHA256", "sha256"));
        for bad in [tagged, short, upper, "reg.example/team/tool".to_owned()] {
            assert!(cosign_refs(&res, &bad).is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn cosign_tries_the_resolved_endpoints_in_order_and_stops_at_the_first_that_verifies() {
        let res = resolution(SITE);
        let e = exec(|a| a.iter().any(|x| x == "verify-attestation"));
        assert_eq!(
            go_at(&e, checks(false, true), &keys(), &res).await,
            Err(ImageRefusal::Sbom)
        );
        let tried: Vec<String> = e.calls()[1..].iter().map(|c| target_of(&text(c))).collect();
        let order: Vec<String> = cosign_refs(&res, &image())
            .unwrap()
            .into_iter()
            .flat_map(|(_, r)| std::iter::repeat_n(r, 4))
            .collect();
        assert_eq!(tried, order, "each endpoint, every cosign key and type");
        assert_eq!(e.calls().len(), 1 + 12);
        let second = cosign_refs(&res, &image()).unwrap()[1].1.clone();
        let e =
            exec(move |a| a.iter().any(|x| x == "verify-attestation") && target_of(a) != second);
        assert_eq!(go_at(&e, checks(false, true), &keys(), &res).await, Ok(()));
        assert_eq!(
            e.calls().len(),
            1 + 4 + 1,
            "stops at the first that verifies"
        );
        let first = cosign_refs(&res, &image()).unwrap()[0].1.clone();
        let e = exec(move |a| a.iter().any(|x| x == "verify-attestation") && target_of(a) != first);
        assert_eq!(go_at(&e, checks(false, true), &keys(), &res).await, Ok(()));
        assert_eq!(e.calls().len(), 2);
    }

    #[tokio::test]
    async fn cosign_allows_http_and_insecure_only_for_an_http_endpoint() {
        let res = resolution(SITE);
        let e = exec(|a| a.iter().any(|x| x == "verify-attestation"));
        let _ = go_at(&e, checks(false, true), &keys(), &res).await;
        let http = "--allow-http-registry=true".to_owned();
        let skip = "--allow-insecure-registry=true".to_owned();
        let mut seen = std::collections::BTreeSet::new();
        for call in &e.calls()[1..] {
            let args = text(call);
            let target = target_of(&args);
            let host = target.split('/').next().unwrap().to_owned();
            let want: &[&String] = match host.as_str() {
                "cache.lab.example:8080" => &[&http, &skip],
                _ => &[],
            };
            let got: Vec<&String> = args.iter().filter(|a| **a == http || **a == skip).collect();
            assert_eq!(got, want, "{args:?}");
            let allowed = got.len();
            seen.insert(host);
            assert!(
                !args.iter().any(|a| a.starts_with("--registry-")),
                "{args:?}"
            );
            assert_eq!(args.len(), 8 + allowed, "{args:?}");
        }
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            [
                "cache.lab.example:8080",
                "mirror.lab.example:5000",
                "reg.example"
            ]
        );
    }

    #[tokio::test]
    async fn a_pull_refused_at_the_proxy_is_image_refusal_pull() {
        let res = resolution(SITE);
        assert!(res.mirrors.iter().any(|m| m.port == Some(5000)));
        let refused = |a: &[String]| a.iter().any(|x| x == "pull");
        let e = exec(refused);
        assert_eq!(
            go_at(&e, checks(false, false), &[], &res).await,
            Err(ImageRefusal::Pull)
        );
        assert_eq!(e.calls().len(), 1);
        assert!(e.calls()[0]
            .env
            .iter()
            .any(|(k, v)| *k == "HTTPS_PROXY" && *v == *proxy().as_str()));
        let e = exec(refused);
        assert_eq!(
            go_at(&e, checks(true, false), &keys(), &res).await,
            Err(ImageRefusal::Signature)
        );
        assert!(e.calls().iter().all(|c| c.program == Program::Podman));
    }

    #[tokio::test]
    async fn a_failed_pull_or_verify_says_what_podman_or_cosign_printed() {
        let e = RecordingExec::new(|spec| {
            Ok(ExecOutput {
                code: Some(125),
                stdout: Vec::new(),
                stderr: match spec.program {
                    Program::Podman => b"Error: sentinel-848-pull\n".to_vec(),
                    _ => b"Error: sentinel-848-verify\n".to_vec(),
                },
            })
        });
        let mut said = Vec::new();
        assert_eq!(
            go_said(&e, checks(false, false), &[], &plain(), &mut said).await,
            Err(ImageRefusal::Pull)
        );
        assert_eq!(
            said,
            [format!(
                "podman pull with {POLICY} exited 125: Error: sentinel-848-pull"
            )]
        );
        let e = RecordingExec::new(|spec| {
            Ok(ExecOutput {
                code: Some(match spec.program {
                    Program::Podman => 0,
                    _ => 1,
                }),
                stdout: Vec::new(),
                stderr: b"Error: sentinel-848-verify\n".to_vec(),
            })
        });
        let mut said = Vec::new();
        assert_eq!(
            go_said(&e, checks(false, true), &keys(), &plain(), &mut said).await,
            Err(ImageRefusal::Sbom)
        );
        assert_eq!(said.len(), e.calls().len() - 1, "{said:?}");
        assert!(
            said.iter()
                .all(|l| l.starts_with("cosign verify-attestation ")
                    && l.ends_with(" exited 1: Error: sentinel-848-verify")),
            "{said:?}"
        );
        let e = RecordingExec::new(|spec| {
            let fails = spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().ends_with(POLICY_COSIGN));
            Ok(ExecOutput {
                code: Some(i32::from(fails)),
                stdout: Vec::new(),
                stderr: b"Error: sentinel-848-first\n".to_vec(),
            })
        });
        let mut said = Vec::new();
        assert_eq!(
            go_said(&e, checks(true, false), &keys(), &plain(), &mut said).await,
            Ok(())
        );
        assert!(
            said.is_empty(),
            "nothing is said when the image is in: {said:?}"
        );
        let e = RecordingExec::new(|_| {
            Ok(ExecOutput {
                code: Some(125),
                stdout: Vec::new(),
                stderr: format!("proxyconnect tcp: {} refused\n", *proxy()).into_bytes(),
            })
        });
        let mut said = Vec::new();
        assert_eq!(
            go_said(&e, checks(false, false), &[], &plain(), &mut said).await,
            Err(ImageRefusal::Pull)
        );
        assert_eq!(
            said,
            [format!(
                "podman pull with {POLICY} exited 125: proxyconnect tcp: http://maknae:<pull identity>@127.0.0.1:9797 refused"
            )]
        );
    }

    #[tokio::test]
    async fn a_failed_pull_is_screened_before_its_tail_is_cut() {
        use maknae_proto::component::REPORT_TEXT_MAX;
        let e = RecordingExec::new(|_| {
            let mut stderr = "b".repeat(100).into_bytes();
            stderr.extend_from_slice(CREDENTIAL);
            stderr.extend_from_slice("y".repeat(REPORT_TEXT_MAX - 4).as_bytes());
            Ok(ExecOutput {
                code: Some(125),
                stdout: Vec::new(),
                stderr,
            })
        });
        let mut said = Vec::new();
        assert_eq!(
            go_said(&e, checks(false, false), &[], &plain(), &mut said).await,
            Err(ImageRefusal::Pull)
        );
        assert_eq!(
            said,
            [format!(
                "podman pull with {POLICY} exited 125: ted>{}",
                "y".repeat(REPORT_TEXT_MAX - 4)
            )]
        );
    }

    #[tokio::test]
    async fn the_journal_filter_redacts_the_pull_login_and_identity_podman_quotes() {
        use base64::Engine;
        use maknae_io::credential::{CredentialSlot, LaunchCredentials, PROXY_USER};
        use maknae_io::MaknaeSecretBytes;
        const LOGIN: &[u8] = b"robot:sentinel-881-pull-passwd";
        const PULL: &[u8] = b"sentinel-881-pull-identity-value";
        let secret = |v: &[u8]| {
            MaknaeSecretBytes::new(Zeroizing::new(v.to_vec()))
                .unwrap()
                .into_delivered()
        };
        let mut credentials = LaunchCredentials::new([8; 16]);
        secret(LOGIN)
            .deliver_to(&mut credentials, CredentialSlot::ImagePull)
            .unwrap();
        secret(PULL).deliver_as_pull_identity(&mut credentials);
        let journal = credentials.journal_filter().unwrap();
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let basic = b64(&[PROXY_USER.as_bytes(), b":", PULL].concat());
        let quoted = format!("Error: {} {basic} sentinel-881-pull-passwd\n", b64(LOGIN));
        let e = RecordingExec::new(move |_| {
            Ok(ExecOutput {
                code: Some(125),
                stdout: Vec::new(),
                stderr: quoted.clone().into_bytes(),
            })
        });
        let mut said = Vec::new();
        assert_eq!(
            go_filtered(&e, checks(false, false), &[], &plain(), &mut said, &journal).await,
            Err(ImageRefusal::Pull)
        );
        assert_eq!(
            said,
            [format!(
                "podman pull with {POLICY} exited 125: Error: <redacted> <redacted> <redacted>"
            )]
        );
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
            pull_env(
                &SpawnDirs::within(Path::new(LAUNCH)),
                Path::new(PULL_TMP),
                &proxy()
            )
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
            resolution: &plain(),
            proxy: &proxy(),
            checks: checks(false, false),
            keys: &[],
            filter: &filter(),
            #[cfg(feature = "test-support")]
            plain_http: false,
        };
        let e = exec(|_| false);
        assert_eq!(
            ensure(&e, Path::new(other), &wanted, &store(), &mut Vec::new()).await,
            Ok(())
        );
        let args = text(&e.calls()[0]);
        assert_eq!(policy_of(&args), Some(format!("{other}/config/{POLICY}")));
        assert_eq!(
            e.calls()[0].env,
            pull_env(
                &SpawnDirs::within(Path::new(other)),
                Path::new(PULL_TMP),
                &proxy()
            )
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
            assert_eq!(
                call.env,
                cosign_env(&SpawnDirs::within(Path::new(LAUNCH)), &proxy())
            );
            assert_ne!(call.env, spawn_env(&SpawnDirs::within(Path::new(LAUNCH))));
            assert_eq!(args[0], "verify-attestation");
            assert!(args.contains(&"--insecure-ignore-tlog=true".to_owned()));
            assert!(args.contains(&"--output-file=/dev/null".to_owned()));
            assert_eq!(args.last(), Some(&cosign_ref()));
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
                stderr: Vec::new(),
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
            resolution: &plain(),
            proxy: &proxy(),
            checks: checks(false, true),
            keys: &keys,
            filter: &filter(),
            plain_http: true,
        };
        let e = exec(|_| false);
        assert_eq!(
            ensure(&e, Path::new(LAUNCH), &wanted, &store(), &mut Vec::new()).await,
            Ok(())
        );
        let args = text(&e.calls()[1]);
        assert_eq!(
            args[7..],
            [
                "--allow-http-registry=true".to_owned(),
                "--allow-insecure-registry=true".to_owned(),
                cosign_ref()
            ]
        );
    }
}
