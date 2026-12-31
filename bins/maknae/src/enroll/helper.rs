//! The hidden operator-context helper (`enroll-helper`, spec §4.1). `mod.rs`
//! re-execs this via `sudo -u $SUDO_USER` for the steps that must run AS the
//! operator: reading the CLI configuration file (`check`) and writing the CLI
//! configuration set (`provision`). Never invoked
//! directly by an operator — hidden from `--help` at the clap level (`cli.rs`).
//!
//! First act, always: self-verify the process actually landed in the
//! operator's identity (spec §4.1 — "the helper self-verifies its effective
//! uid/gid/supplementary groups against the operator before doing anything").
use super::{EnrollError, HelperArgs, HelperIdentityArgs, HelperVerb, ProvisionJob};
use crate::enroll::artifact_table;
use crate::enroll::artifact_write::{self, SelfOwnerResolver};
use crate::stderr::errln;
use std::io::Read;
use std::path::PathBuf;

pub async fn dispatch(args: HelperArgs) -> Result<(), EnrollError> {
    let (HelperVerb::Provision(id) | HelperVerb::Check(id)) = &args.verb;
    assert_operator_context(id)?;
    let mut payload = String::new();
    std::io::stdin()
        .read_to_string(&mut payload)
        .map_err(|e| EnrollError::Io {
            path: PathBuf::from("<stdin>"),
            source: e.to_string(),
        })?;
    let job = ProvisionJob::from_yaml(&payload)?;
    match args.verb {
        HelperVerb::Check(_) => check(&job),
        HelperVerb::Provision(id) => provision(job, id.verbose),
    }
}

/// The helper's mandatory first act (spec §4.1): prove it actually landed at
/// the operator's euid/egid, and that it does NOT still carry root's
/// supplementary groups — a helper that did would prove a capability the real
/// CLI never has.
fn assert_operator_context(id: &HelperIdentityArgs) -> Result<(), EnrollError> {
    let euid = nix::unistd::geteuid().as_raw();
    let egid = nix::unistd::getegid().as_raw();
    if euid != id.euid || egid != id.egid {
        return Err(EnrollError::HelperContextMismatch {
            expected_uid: id.euid,
            got_uid: euid,
            expected_gid: id.egid,
            got_gid: egid,
        });
    }
    if euid != 0 {
        let groups = supplementary_groups()?;
        if groups.contains(&0) {
            return Err(EnrollError::HelperStillPrivileged);
        }
    }
    Ok(())
}

// `nix` cfg-gates `getgroups` off Apple targets (round-1 C4) — shell out to
// `id -G` there instead. The platform delta is stated, not hidden.
#[cfg(target_os = "linux")]
fn supplementary_groups() -> Result<Vec<u32>, EnrollError> {
    nix::unistd::getgroups()
        .map(|gs| gs.into_iter().map(|g| g.as_raw()).collect())
        .map_err(|e| EnrollError::Command {
            program: "getgroups".to_string(),
            detail: e.to_string(),
        })
}

#[cfg(not(target_os = "linux"))]
fn supplementary_groups() -> Result<Vec<u32>, EnrollError> {
    let out = maknae_io::program::command(maknae_io::program::Program::Id)
        .arg("-G")
        .output()
        .map_err(|e| EnrollError::Command {
            program: maknae_io::program::Program::Id.to_string(),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(EnrollError::Command {
            program: maknae_io::program::Program::Id.to_string(),
            detail: String::from_utf8_lossy(&out.stderr).to_string(),
        });
    }
    parse_id_dash_g(&String::from_utf8_lossy(&out.stdout))
}

// Non-Linux only: parses `id -G` output for the fallback `supplementary_groups`
// impl above (Linux uses `nix::unistd::getgroups` directly and never calls this).
// Gated with its sole consumer so the Linux `-D warnings` gate sees no dead_code.
#[cfg(not(target_os = "linux"))]
fn parse_id_dash_g(text: &str) -> Result<Vec<u32>, EnrollError> {
    text.split_whitespace()
        .map(|s| {
            s.parse::<u32>().map_err(|e| EnrollError::Command {
                program: maknae_io::program::Program::Id.to_string(),
                detail: e.to_string(),
            })
        })
        .collect()
}

fn cli_file(job: &ProvisionJob) -> Result<String, EnrollError> {
    let path = job.cli_dir.join("maknae.yaml");
    let existing = super::read_config_file(&path, maknae_config::CONFIG_ARTIFACT)?;
    super::build_cli_yaml(
        existing.as_ref(),
        &job.deployment_id,
        &job.vault_url,
        job.userpass_mount.as_deref(),
        &job.kv_mount,
        &job.user_prefix,
        job.socket_path.as_deref(),
    )
    .map_err(|why| super::unusable(&path, &why))
    .and_then(|doc| super::checked_emit(&path, &doc))
}

fn cli_rows(job: &ProvisionJob) -> Vec<artifact_table::Artifact> {
    artifact_table::artifact_table(&job.cli_dir, job.macos)
        .into_iter()
        .filter(|a| a.path.starts_with(&job.cli_dir))
        .collect()
}

/// What `provision` would refuse for the person's directories and file, before the host changes.
fn check(job: &ProvisionJob) -> Result<(), EnrollError> {
    check_dirs(&cli_rows(job))?;
    cli_file(job).map(drop)
}

fn check_dirs(rows: &[artifact_table::Artifact]) -> Result<(), EnrollError> {
    let me = nix::unistd::geteuid().as_raw();
    rows.iter()
        .filter(|r| r.content == artifact_table::ContentKind::Dir)
        .try_for_each(|r| artifact_write::check_dir(&r.path, me))
}

fn provision(job: ProvisionJob, verbose: bool) -> Result<(), EnrollError> {
    let cli_rows = cli_rows(&job);
    let cli_yaml = cli_file(&job)?;

    let mut contents = std::collections::BTreeMap::new();
    contents.insert(job.cli_dir.join("maknae.yaml"), cli_yaml.into_bytes());
    contents.insert(
        job.cli_dir.join("tls/vault-ca.crt"),
        job.vault_ca_pem.as_bytes().to_vec(),
    );

    if verbose {
        errln!(
            "write: {} CLI artifacts under {}",
            cli_rows.len(),
            job.cli_dir.display()
        );
    }
    artifact_write::write_artifacts(&cli_rows, &contents, &SelfOwnerResolver)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_config::Value;

    fn job(cli_dir: &std::path::Path, socket_path: Option<&str>) -> ProvisionJob {
        ProvisionJob {
            cli_dir: cli_dir.to_path_buf(),
            macos: false,
            deployment_id: "dev-01".into(),
            vault_url: "https://v.example:8200".into(),
            userpass_mount: None,
            kv_mount: "host-kv".into(),
            user_prefix: "host/users".into(),
            socket_path: socket_path.map(str::to_string),
            vault_ca_pem: String::new(),
        }
    }

    fn written(job: &ProvisionJob) -> Value {
        maknae_config::load_str(&cli_file(job).unwrap()).unwrap()
    }

    fn get<'a>(doc: &'a Value, path: &[&str]) -> Option<&'a Value> {
        path.iter().try_fold(doc, |v, key| match v {
            Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        })
    }

    #[test]
    fn the_persons_file_keeps_what_the_host_does_not_set() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("maknae-helper-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("maknae.yaml");
        let text = "core:\n  deployment_id: old-site\n  locale: ko-KR\n\
                    vault:\n  url: https://old.example:8200\n  auth:\n    type: userpass\n    mount: site-userpass\n  kv_mount: old-kv\n  user_prefix: old/users\n\
                    transport:\n  socket_path: /run/old.sock\n  read_timeout_ms: 9000\n\
                    session:\n  theme: dark\n";
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = maknae_config::load_str(text).unwrap();
        let s = |v: &str| Value::Str(v.to_string());

        let after = written(&job(&d, Some("/run/site/maknaed.sock")));
        assert_eq!(get(&after, &["core", "deployment_id"]), Some(&s("dev-01")));
        assert_eq!(get(&after, &["core", "locale"]), Some(&s("ko-KR")));
        assert_eq!(
            get(&after, &["vault", "url"]),
            Some(&s("https://v.example:8200"))
        );
        assert_eq!(get(&after, &["vault", "kv_mount"]), Some(&s("host-kv")));
        assert_eq!(
            get(&after, &["vault", "user_prefix"]),
            Some(&s("host/users"))
        );
        assert_eq!(
            get(&after, &["vault", "auth"]),
            get(&before, &["vault", "auth"])
        );
        assert_eq!(
            get(&after, &["transport", "socket_path"]),
            Some(&s("/run/site/maknaed.sock"))
        );
        assert_eq!(
            get(&after, &["transport", "read_timeout_ms"]),
            Some(&Value::Int(9000))
        );
        assert_eq!(get(&after, &["session"]), get(&before, &["session"]));

        let after = written(&job(&d, None));
        assert_eq!(get(&after, &["transport"]), get(&before, &["transport"]));

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(written(&job(&d, None)), after);
        for (text, mode) in [
            ("vault: [unclosed\n", 0o600),
            ("session:\n  theme: \"++9\"\n", 0o600),
            ("session:\n  theme: dark\n", 0o604),
        ] {
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = cli_file(&job(&d, None)).unwrap_err().to_string();
            assert!(e.contains(&file.display().to_string()), "{text}: {e}");
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&file, "transport: /run/old.sock\n").unwrap();
        let e = cli_file(&job(&d, Some("/run/x.sock")))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&file.display().to_string()) && e.contains("`transport` is not a mapping"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn provision_writes_the_hosts_values_over_the_persons_file_and_keeps_theirs() {
        use std::os::unix::fs::PermissionsExt;
        let d =
            std::env::temp_dir().join(format!("maknae-helper-provision-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("maknae.yaml");
        std::fs::write(
            &file,
            "core:\n  deployment_id: old-site\n  locale: ko-KR\nvault:\n  kv_mount: old-kv\nsession:\n  theme: dark\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let job = ProvisionJob {
            vault_ca_pem: "pem\n".into(),
            ..job(&d, Some("/run/site/maknaed.sock"))
        };
        provision(job, false).unwrap();
        let after = maknae_config::load_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let s = |v: &str| Value::Str(v.to_string());
        assert_eq!(get(&after, &["core", "deployment_id"]), Some(&s("dev-01")));
        assert_eq!(get(&after, &["vault", "kv_mount"]), Some(&s("host-kv")));
        assert_eq!(
            get(&after, &["transport", "socket_path"]),
            Some(&s("/run/site/maknaed.sock"))
        );
        assert_eq!(get(&after, &["core", "locale"]), Some(&s("ko-KR")));
        assert_eq!(get(&after, &["session", "theme"]), Some(&s("dark")));
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&d), 0o700);
        assert_eq!(
            std::fs::read_to_string(d.join("tls/vault-ca.crt")).unwrap(),
            "pem\n"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("maknae-helper-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn relative_to_cwd(path: &std::path::Path) -> std::path::PathBuf {
        let up = std::env::current_dir().unwrap().components().count() - 1;
        let mut rel: std::path::PathBuf = std::iter::repeat_n("..", up).collect();
        rel.push(path.strip_prefix("/").unwrap());
        rel
    }

    #[test]
    fn provision_writes_through_a_symlinked_or_relative_cli_dir() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("provision-paths");
        let real = d.join("dotfiles/maknae");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("maknae.yaml"), "session:\n  theme: dark\n").unwrap();
        std::fs::set_permissions(
            real.join("maknae.yaml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let rel = relative_to_cwd(&d.join("relative"));
        assert!(rel.is_relative());
        for cli_dir in [link.clone(), rel] {
            let job = job(&cli_dir, None);
            check(&job).unwrap();
            provision(job, false).unwrap();
            let after = maknae_config::load_str(
                &std::fs::read_to_string(cli_dir.join("maknae.yaml")).unwrap(),
            )
            .unwrap();
            assert_eq!(
                get(&after, &["vault", "kv_mount"]),
                Some(&Value::Str("host-kv".into()))
            );
        }
        let after =
            maknae_config::load_str(&std::fs::read_to_string(real.join("maknae.yaml")).unwrap())
                .unwrap();
        assert_eq!(
            get(&after, &["session", "theme"]),
            Some(&Value::Str("dark".into()))
        );
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(d.join("relative/maknae.yaml").is_file());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn check_refuses_a_cli_dir_provision_could_not_write() {
        let d = scratch("check-dirs");
        std::fs::write(d.join("file"), "x").unwrap();
        for cli_dir in [std::path::PathBuf::from("/"), d.join("file")] {
            let job = job(&cli_dir, None);
            let e = check(&job).unwrap_err().to_string();
            assert!(e.contains(&cli_dir.display().to_string()), "{e}");
            assert!(provision(job, false).is_err());
        }
        assert!(check(&job(&d.join("absent"), None)).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn check_refuses_an_absent_cli_dir_that_provision_could_not_create() {
        use std::os::unix::fs::PermissionsExt;
        if maknae_io::effective_uid() == 0 {
            return;
        }
        let d = scratch("check-parent");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o555)).unwrap();
        let job = job(&d.join("absent/maknae"), None);
        let checked = check(&job);
        let provisioned = provision(job, false);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = checked.unwrap_err().to_string();
        assert!(e.contains(&d.display().to_string()), "{e}");
        assert!(provisioned.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn provision_replaces_a_vault_ca_copy_it_could_not_write_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("vault-ca-copy");
        let site = d.join("site-ca.pem");
        std::fs::write(&site, "sentinel-site-ca").unwrap();
        let place_read_only = |at: &std::path::Path| {
            std::fs::write(at, "old").unwrap();
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o400)).unwrap();
        };
        let place_link = |at: &std::path::Path| std::os::unix::fs::symlink(&site, at).unwrap();
        let place_dangling =
            |at: &std::path::Path| std::os::unix::fs::symlink(d.join("gone"), at).unwrap();
        let places: [(&str, &dyn Fn(&std::path::Path)); 3] = [
            ("read-only", &place_read_only),
            ("link", &place_link),
            ("dangling", &place_dangling),
        ];
        for (name, place) in places {
            let cli_dir = d.join(name);
            std::fs::create_dir_all(cli_dir.join("tls")).unwrap();
            let copy = cli_dir.join("tls/vault-ca.crt");
            place(&copy);
            let job = job(&cli_dir, None);
            let pem = job.vault_ca_pem.clone();
            check(&job).unwrap();
            provision(job, false).unwrap();
            assert!(
                std::fs::symlink_metadata(&copy).unwrap().is_file(),
                "{name}"
            );
            assert_eq!(std::fs::read_to_string(&copy).unwrap(), pem, "{name}");
        }
        assert_eq!(std::fs::read_to_string(&site).unwrap(), "sentinel-site-ca");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn parse_id_dash_g_parses_whitespace_separated_gids() {
        assert_eq!(
            parse_id_dash_g("20 12 61 79 80").unwrap(),
            vec![20, 12, 61, 79, 80]
        );
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn parse_id_dash_g_rejects_non_numeric() {
        assert!(parse_id_dash_g("20 abc").is_err());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn parse_id_dash_g_empty_is_empty_vec() {
        assert_eq!(parse_id_dash_g("").unwrap(), Vec::<u32>::new());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn parse_id_dash_g_single_gid() {
        assert_eq!(parse_id_dash_g("1000\n").unwrap(), vec![1000]);
    }

    #[test]
    fn assert_operator_context_detects_uid_mismatch() {
        let real_euid = nix::unistd::geteuid().as_raw();
        let id = HelperIdentityArgs {
            euid: real_euid.wrapping_add(1),
            egid: nix::unistd::getegid().as_raw(),
            verbose: false,
        };
        assert!(matches!(
            assert_operator_context(&id),
            Err(EnrollError::HelperContextMismatch { .. })
        ));
    }

    #[test]
    fn assert_operator_context_accepts_real_identity() {
        let id = HelperIdentityArgs {
            euid: nix::unistd::geteuid().as_raw(),
            egid: nix::unistd::getegid().as_raw(),
            verbose: false,
        };
        let result = assert_operator_context(&id);
        assert!(result.is_ok() || matches!(result, Err(EnrollError::HelperStillPrivileged)));
    }
}
