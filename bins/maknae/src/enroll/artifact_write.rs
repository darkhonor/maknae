//! Applies an [`artifact_table`] row set to disk (spec §4.6): creates
//! directories, writes files, and enforces ownership/mode — `nix::unistd::chown`
//! (needs the `fs` feature) + `chmod` via `std::fs::set_permissions`, with a
//! `restorecon` shell-out on SELinux hosts. YAML is emitted via
//! `yaml_rust2::YamlEmitter` (not `serde_yaml` — it trips `deny.toml`, matching
//! `maknae-config`'s own parser pin).
//!
//! Ownership is symbolic in [`Artifact`] (`Owner`); resolving it to a real
//! uid/gid is behind the [`OwnerResolver`] trait so callers running as different
//! identities (root writing the daemon's `/etc/maknae` set vs. the operator-
//! context helper writing its own `<cli_dir>`) supply the right resolution
//! strategy without this module caring which caller it is.
use super::EnrollError;
use crate::enroll::artifact_table::{Artifact, ContentKind, Owner};
use nix::unistd::{AccessFlags, Gid, Uid};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use yaml_rust2::yaml::Hash;
use yaml_rust2::{Yaml, YamlEmitter};

/// Resolves a symbolic [`Owner`] to a real `(uid, gid)` pair. `None` for
/// either half means "leave that half unchanged" (mirrors `nix::unistd::chown`'s
/// own `Option<Uid>`/`Option<Gid>` contract) — every resolver here always
/// returns both, but the trait stays honest about what `chown` actually allows.
pub trait OwnerResolver {
    fn resolve(&self, owner: Owner) -> Result<(Option<Uid>, Option<Gid>), EnrollError>;
}

/// The root-context resolver `mod.rs` uses for the daemon's `/etc/maknae` set:
/// `Operator` resolves to the already-known operator uid/gid (from preflight);
/// the root-owned rows resolve their group by name.
pub struct RealOwnerResolver {
    pub operator_uid: u32,
    pub operator_gid: u32,
}

impl OwnerResolver for RealOwnerResolver {
    fn resolve(&self, owner: Owner) -> Result<(Option<Uid>, Option<Gid>), EnrollError> {
        match owner {
            Owner::Operator => Ok((
                Some(Uid::from_raw(self.operator_uid)),
                Some(Gid::from_raw(self.operator_gid)),
            )),
            Owner::RootRoot => Ok((Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))),
            Owner::RootMaknaeGroup => Ok((Some(Uid::from_raw(0)), Some(group_gid("_maknae")?))),
            Owner::RootMaknaeEgressGroup => {
                Ok((Some(Uid::from_raw(0)), Some(group_gid("_maknae-egress")?)))
            }
            Owner::RootMaknaeProxyGroup => {
                Ok((Some(Uid::from_raw(0)), Some(group_gid("_maknae-proxy")?)))
            }
        }
    }
}

/// The operator-context resolver `helper.rs` uses for `<cli_dir>`: every row
/// there is `Owner::Operator`, and the helper already runs AS the operator
/// (self-verified, spec §4.1), so ownership is correct by construction — no
/// `chown` needed at all, only `chmod`. Any other `Owner` variant reaching this
/// resolver is a programming error (the CLI table only ever emits `Operator`
/// rows) — fail closed rather than silently chowning to the wrong identity.
pub struct SelfOwnerResolver;

impl OwnerResolver for SelfOwnerResolver {
    fn resolve(&self, owner: Owner) -> Result<(Option<Uid>, Option<Gid>), EnrollError> {
        match owner {
            Owner::Operator => Ok((None, None)),
            other => Err(EnrollError::Owner(format!(
                "operator-context helper cannot resolve non-operator owner {other:?}"
            ))),
        }
    }
}

fn group_gid(name: &str) -> Result<Gid, EnrollError> {
    maknae_io::group_by_name(name)
        .map_err(|e| EnrollError::Owner(format!("group {name}: {e}")))?
        .map(|g| g.gid)
        .ok_or_else(|| EnrollError::Owner(format!("no such group: {name}")))
}

fn io_err(path: &Path, e: std::io::Error) -> EnrollError {
    EnrollError::Io {
        path: path.to_path_buf(),
        source: e.to_string(),
    }
}

/// `restorecon` unless `enforce` is absent (spec §4.1 step 5); a probe error relabels.
/// Best-effort: a missing binary or a failed run does not fail enrollment.
pub struct Relabel<'a> {
    pub enforce: &'a str,
}

pub const RELABEL: Relabel<'static> = Relabel {
    enforce: maknae_io::SELINUX_ENFORCE,
};

impl Relabel<'_> {
    pub fn restorecon(&self, path: &Path) -> Option<std::io::Result<std::process::ExitStatus>> {
        crate::enroll::agent_unit::selinux_may_be_on(maknae_io::presence(Path::new(self.enforce)))
            .then(|| restorecon_command(path).status())
    }
}

fn restorecon_command(path: &Path) -> std::process::Command {
    let mut cmd = maknae_io::program::command(maknae_io::program::Program::Restorecon);
    cmd.arg(path);
    cmd
}

/// Apply `artifact.owner`/`artifact.mode` to an ALREADY-EXISTING path (a
/// directory just created, or a file a seal command just wrote) + `restorecon`
/// on SELinux hosts.
pub fn apply_ownership_and_mode(
    artifact: &Artifact,
    resolver: &dyn OwnerResolver,
) -> Result<(), EnrollError> {
    let (uid, gid) = resolver.resolve(artifact.owner)?;
    if uid.is_some() || gid.is_some() {
        nix::unistd::chown(&artifact.path, uid, gid)
            .map_err(|e| EnrollError::Owner(format!("chown {}: {e}", artifact.path.display())))?;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "enrollment is one privileged create/chmod/chown transaction; maknae-io has no chown-capable transaction contract"
    )]
    let set = std::fs::set_permissions(
        &artifact.path,
        std::fs::Permissions::from_mode(artifact.mode),
    );
    set.map_err(|e| io_err(&artifact.path, e))?;
    RELABEL.restorecon(&artifact.path);
    Ok(())
}

/// `mkdir -p` + apply ownership/mode.
pub fn ensure_dir(artifact: &Artifact, resolver: &dyn OwnerResolver) -> Result<(), EnrollError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "enrollment is one privileged create/chmod/chown transaction; maknae-io has no chown-capable transaction contract"
    )]
    let made = std::fs::create_dir_all(&artifact.path);
    made.map_err(|e| io_err(&artifact.path, e))?;
    apply_ownership_and_mode(artifact, resolver)
}

/// Write `bytes` to `artifact.path` (create/truncate) + apply ownership/mode, then flush the
/// file and its directory to the disk.
pub fn write_file(
    artifact: &Artifact,
    bytes: &[u8],
    resolver: &dyn OwnerResolver,
) -> Result<(), EnrollError> {
    use std::io::Write as _;
    #[expect(
        clippy::disallowed_methods,
        reason = "enrollment is one privileged create/chmod/chown transaction; maknae-io has no chown-capable transaction contract"
    )]
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&artifact.path);
    let mut file = opened.map_err(|e| io_err(&artifact.path, e))?;
    file.write_all(bytes)
        .map_err(|e| io_err(&artifact.path, e))?;
    apply_ownership_and_mode(artifact, resolver)?;
    sync_with_dir(&file, &artifact.path)
}

/// Replaces `artifact.path` by a temporary file renamed over it, its owner and mode set
/// before the rename, so the old content stays whole until the new content is complete.
pub fn publish_file(
    artifact: &Artifact,
    bytes: &[u8],
    resolver: &dyn OwnerResolver,
) -> Result<(), EnrollError> {
    let (uid, gid) = resolver.resolve(artifact.owner)?;
    let owner = maknae_io::FileOwner {
        uid: uid.unwrap_or_else(nix::unistd::geteuid).as_raw(),
        gid: gid.unwrap_or_else(nix::unistd::getegid).as_raw(),
    };
    let path = &artifact.path;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(EnrollError::State(format!(
            "{} names no file in a directory",
            path.display()
        )));
    };
    let io = |e: maknae_io::IoError| crate::enroll::agent::io_error(path, e);
    resolved_dir(dir, owner.uid, Some(0o022))?
        .publish_owned(
            Path::new(name),
            None,
            bytes,
            maknae_io::Mode(artifact.mode),
            owner,
        )
        .map_err(io)?;
    RELABEL.restorecon(path);
    Ok(())
}

/// Refuses an existing directory at `path` that applying a [`ContentKind::Dir`] row and
/// [`publish_file`] under it would refuse: one `owner` does not own, or not a directory. For
/// an absent one, the nearest existing directory above it must be one this process can write.
pub fn check_dir(path: &Path, owner: u32) -> Result<(), EnrollError> {
    let abs = std::path::absolute(path).map_err(|e| io_err(path, e))?;
    if !maknae_io::presence(&abs).map_err(|e| io_err(path, e))? {
        return match abs.ancestors().skip(1).find(|dir| dir.is_dir()) {
            Some(dir) => nix::unistd::access(dir, AccessFlags::W_OK | AccessFlags::X_OK)
                .map_err(|e| io_err(dir, e.into())),
            None => Ok(()),
        };
    }
    resolved_dir(path, owner, None).map(drop)
}

fn resolved_dir(
    dir: &Path,
    owner: u32,
    mode_mask: Option<u32>,
) -> Result<maknae_io::Anchor, EnrollError> {
    let abs = std::path::absolute(dir).map_err(|e| io_err(dir, e))?;
    maknae_io::open_anchor_resolved(
        &abs,
        maknae_io::AnchorRequired {
            owner: Some(owner),
            mode_mask,
        },
        maknae_io::StrategyPref::Auto,
    )
    .map_err(|e| crate::enroll::agent::io_error(dir, e))
}

/// Flushes the file at `path`, and the directory entry naming it, to the disk.
pub fn sync_to_disk(path: &Path) -> Result<(), EnrollError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "flushes a file this transaction just wrote; maknae-io has no flush of a file by path"
    )]
    let opened = std::fs::File::open(path);
    sync_with_dir(&opened.map_err(|e| io_err(path, e))?, path)
}

fn sync_with_dir(file: &std::fs::File, path: &Path) -> Result<(), EnrollError> {
    file.sync_all().map_err(|e| io_err(path, e))?;
    let dir = path.parent().unwrap_or(Path::new("/"));
    #[expect(
        clippy::disallowed_methods,
        reason = "flushes the directory entry of a file this transaction just wrote; maknae-io has no flush of a directory by path"
    )]
    let opened = std::fs::File::open(dir);
    opened
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, e))
}

/// Apply every row in `rows` (directories via [`ensure_dir`], files via
/// [`write_file`] with their content pulled from `contents` by path). Every
/// file-kind row MUST have a `contents` entry — an artifact-table row this
/// function is handed with no supplied bytes is a caller bug (a silently
/// unwritten config file is exactly the failure mode this refuses), so it
/// fails closed rather than skipping the row. Rows whose content is produced
/// by an external seal command or the macOS keychain write
/// (`SealedGraphKey`, `SealedKey`) are the caller's
/// responsibility to exclude from `rows` — they are written by that step,
/// then ownership-applied via [`apply_ownership_and_mode`] directly.
pub fn write_artifacts(
    rows: &[Artifact],
    contents: &BTreeMap<PathBuf, Vec<u8>>,
    resolver: &dyn OwnerResolver,
) -> Result<(), EnrollError> {
    for artifact in rows {
        match artifact.content {
            ContentKind::Dir => ensure_dir(artifact, resolver)?,
            _ => {
                let bytes = contents.get(&artifact.path).ok_or_else(|| {
                    EnrollError::State(format!(
                        "no content supplied for {}",
                        artifact.path.display()
                    ))
                })?;
                if replaced_by_rename(&artifact.content) {
                    publish_file(artifact, bytes, resolver)?;
                } else {
                    write_file(artifact, bytes, resolver)?;
                }
            }
        }
    }
    Ok(())
}

/// Whether the file is published whole: its old content holds settings the new content is
/// merged from, it is in the person's own directory, or a program may read it while it is
/// replaced. A file an agent is granted on by an access entry of its own is written in place,
/// since a rename drops the entry.
pub(crate) fn replaced_by_rename(kind: &ContentKind) -> bool {
    match kind {
        ContentKind::DaemonYaml
        | ContentKind::DaemonYamlWithTransport
        | ContentKind::EgressBounds
        | ContentKind::CliYaml
        | ContentKind::CliVaultCaCopy
        | ContentKind::PublicCaCertificate(_)
        | ContentKind::EgressIntCaCopy
        | ContentKind::ProxyIntCaCopy
        | ContentKind::TlsSettings => true,
        ContentKind::Dir
        | ContentKind::SealedKey(_)
        | ContentKind::CaCertificate(_)
        | ContentKind::VaultCaCopy
        | ContentKind::IntCaCopy
        | ContentKind::IdentityPublic(_)
        | ContentKind::SealedGraphKey
        | ContentKind::SealPub
        | ContentKind::EnrollState
        | ContentKind::Posture
        | ContentKind::MintRoleId
        | ContentKind::SealedEgressSecretId
        | ContentKind::SealedDaemonSecretId
        | ContentKind::DaemonEnrollState
        | ContentKind::AgentSealPub
        | ContentKind::SealedAgentSealKey
        | ContentKind::EgressVaultCaCopy
        | ContentKind::ProxyPlane => false,
        #[cfg(not(target_os = "macos"))]
        ContentKind::SealedAgentSecret => false,
    }
}

// ---- YAML building (yaml_rust2::YamlEmitter, spec §7 "YAML, never JSON") ---

/// Build a `Yaml::Hash` from ordered key/value pairs (insertion order preserved
/// — `yaml_rust2`'s `Hash` is a `LinkedHashMap`, so the emitted document reads
/// in the order the caller wrote it, not alphabetized).
pub fn yaml_map(pairs: Vec<(&str, Yaml)>) -> Yaml {
    let mut h = Hash::new();
    for (k, v) in pairs {
        h.insert(Yaml::String(k.to_string()), v);
    }
    Yaml::Hash(h)
}

pub fn yaml_of(value: &maknae_config::Value) -> Yaml {
    use maknae_config::Value;
    match value {
        Value::Null => Yaml::Null,
        Value::Bool(b) => Yaml::Boolean(*b),
        Value::Int(n) => Yaml::Integer(*n),
        Value::Float(f) => Yaml::Real(format!("{f:?}")),
        Value::Str(s) => Yaml::String(s.clone()),
        Value::Seq(items) => Yaml::Array(items.iter().map(yaml_of).collect()),
        Value::Map(entries) => Yaml::Hash(
            entries
                .iter()
                .map(|(k, v)| (Yaml::String(k.clone()), yaml_of(v)))
                .collect(),
        ),
    }
}

/// Emit a `Yaml` document to a `String` (trailing newline). `YamlEmitter::dump`
/// only fails on a `fmt::Write` error, which an in-memory `String` target never
/// produces — the `expect` is infallible in practice.
pub fn emit_yaml(doc: Yaml) -> String {
    let mut out = String::new();
    YamlEmitter::new(&mut out)
        .dump(&doc)
        .expect("in-memory String emit target cannot fail");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::enroll::artifact_table::{artifact_table, ContentKind};
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn a_file_that_is_not_there_cannot_be_flushed() {
        let missing = std::env::temp_dir().join(format!("maknae-unflushed-{}", std::process::id()));
        let e = sync_to_disk(&missing).unwrap_err().to_string();
        assert!(e.starts_with(&missing.display().to_string()), "{e}");
    }

    #[test]
    fn selinux_is_taken_as_on_unless_its_enforce_file_is_absent() {
        use crate::enroll::agent_unit::selinux_may_be_on;
        assert!(selinux_may_be_on(Ok(true)));
        assert!(!selinux_may_be_on(Ok(false)));
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
        ] {
            assert!(selinux_may_be_on(Err(kind.into())), "{kind:?}");
        }
    }

    #[test]
    fn restorecon_runs_unless_the_enforce_file_is_absent() {
        let t = TempDir::new("relabel");
        let target = t.0.join("artifact");
        std::fs::write(&target, b"").unwrap();
        let enforce = t.0.join("enforce");
        let probe = Relabel {
            enforce: enforce.to_str().unwrap(),
        };
        assert!(probe.restorecon(&target).is_none());
        std::fs::write(&enforce, b"1").unwrap();
        assert!(probe.restorecon(&target).is_some());
        let under_a_file = enforce.join("x");
        let unreadable = Relabel {
            enforce: under_a_file.to_str().unwrap(),
        };
        assert!(unreadable.restorecon(&target).is_some());
        assert_eq!(RELABEL.enforce, maknae_io::SELINUX_ENFORCE);
        let cmd = restorecon_command(&target);
        assert_eq!(cmd.get_program(), "/usr/sbin/restorecon");
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), [target.as_os_str()]);
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("maknae-enroll-write-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // A resolver that always leaves ownership untouched (`None, None`) — lets
    // these tests run unprivileged (no real chown to root/_maknae) while still
    // exercising mkdir/write/chmod/YAML-content shape for real.
    struct NoopOwnerResolver;
    impl OwnerResolver for NoopOwnerResolver {
        fn resolve(&self, _owner: Owner) -> Result<(Option<Uid>, Option<Gid>), EnrollError> {
            Ok((None, None))
        }
    }

    #[test]
    fn emit_yaml_round_trips_through_maknae_config_load_str() {
        let doc = yaml_map(vec![
            (
                "core",
                yaml_map(vec![("deployment_id", Yaml::String("dev-01".into()))]),
            ),
            (
                "vault",
                yaml_map(vec![("url", Yaml::String("https://v:8200".into()))]),
            ),
        ]);
        let text = emit_yaml(doc);
        let parsed = maknae_config::load_str(&text).expect("round-trips through the loader");
        match parsed {
            maknae_config::Value::Map(entries) => {
                assert!(entries.iter().any(|(k, _)| k == "core"));
                assert!(entries.iter().any(|(k, _)| k == "vault"));
            }
            other => panic!("expected a map, got {other:?}"),
        }
    }

    #[test]
    fn emit_yaml_preserves_key_order() {
        let doc = yaml_map(vec![
            ("z", Yaml::Integer(1)),
            ("a", Yaml::Integer(2)),
            ("m", Yaml::Integer(3)),
        ]);
        let text = emit_yaml(doc);
        let z = text.find("z:").unwrap();
        let a = text.find("a:").unwrap();
        let m = text.find("m:").unwrap();
        assert!(
            z < a && a < m,
            "expected insertion order z,a,m; got {text:?}"
        );
    }

    #[test]
    fn ensure_dir_creates_and_chmods() {
        let td = TempDir::new("dir");
        let target = td.0.join("nested/dir");
        let artifact = Artifact {
            path: target.clone(),
            owner: Owner::Operator,
            mode: 0o700,
            content: ContentKind::Dir,
        };
        ensure_dir(&artifact, &NoopOwnerResolver).unwrap();
        let meta = std::fs::metadata(&target).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.mode() & 0o777, 0o700);
    }

    #[test]
    fn a_seal_pub_directory_packaging_created_is_kept_and_an_absent_one_is_created() {
        let td = TempDir::new("seal-pub-dir");
        let present = td.0.join("present");
        std::fs::create_dir(&present).unwrap();
        std::fs::set_permissions(&present, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(present.join("other"), b"kept").unwrap();
        let absent = td.0.join("absent/pki");
        let mut rows = Vec::new();
        let mut contents = BTreeMap::new();
        for dir in [&present, &absent] {
            let file = dir.join("seal.pub");
            rows.push(Artifact {
                path: dir.clone(),
                owner: Owner::RootRoot,
                mode: 0o755,
                content: ContentKind::Dir,
            });
            rows.push(Artifact {
                path: file.clone(),
                owner: Owner::RootRoot,
                mode: 0o644,
                content: ContentKind::SealPub,
            });
            contents.insert(file, b"pem\n".to_vec());
        }
        write_artifacts(&rows, &contents, &NoopOwnerResolver).unwrap();
        for dir in [&present, &absent] {
            assert_eq!(std::fs::metadata(dir).unwrap().mode() & 0o777, 0o755);
            assert_eq!(
                std::fs::metadata(dir.join("seal.pub")).unwrap().mode() & 0o777,
                0o644
            );
            assert_eq!(std::fs::read(dir.join("seal.pub")).unwrap(), b"pem\n");
        }
        assert_eq!(std::fs::read(present.join("other")).unwrap(), b"kept");
    }

    fn acl_entry(path: &Path) -> Option<String> {
        let me = nix::unistd::geteuid().as_raw();
        if cfg!(target_os = "macos") {
            let name = nix::unistd::User::from_uid(nix::unistd::geteuid())
                .ok()??
                .name;
            let set = std::process::Command::new("/bin/chmod")
                .args(["+a", &format!("user:{name} allow read")])
                .arg(path)
                .status()
                .ok()?;
            set.success().then(|| format!("user:{name} allow read"))
        } else {
            let set = std::process::Command::new("/usr/bin/setfacl")
                .args(["-m", &format!("u:{me}:r")])
                .arg(path)
                .status()
                .ok()?;
            set.success().then(|| format!("user:{me}:r--"))
        }
    }

    fn acl_of(path: &Path) -> String {
        let out = if cfg!(target_os = "macos") {
            std::process::Command::new("/bin/ls")
                .arg("-le")
                .arg(path)
                .output()
        } else {
            std::process::Command::new("/usr/bin/getfacl")
                .args(["-n", "-p"])
                .arg(path)
                .output()
        };
        out.map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    }

    #[test]
    fn the_hosts_vault_ca_keeps_its_access_entries_when_written_again_and_the_persons_copy_is_replaced(
    ) {
        let td = TempDir::new("vault-ca-acl");
        let cli = td.0.join("cli");
        let table = artifact_table(&cli, false);
        let host = table
            .iter()
            .find(|a| a.path == Path::new("/etc/maknae/tls/vault-ca.crt"))
            .unwrap();
        let person = table
            .iter()
            .find(|a| a.path == cli.join("tls/vault-ca.crt"))
            .unwrap();
        for (row, kept) in [(host, true), (person, false)] {
            let path = td.0.join(if kept { "host.crt" } else { "person.crt" });
            std::fs::write(&path, b"old\n").unwrap();
            let entry = acl_entry(&path);
            let before = std::fs::metadata(&path).unwrap().ino();
            let row = Artifact {
                path: path.clone(),
                ..row.clone()
            };
            let contents = BTreeMap::from([(path.clone(), b"new\n".to_vec())]);
            write_artifacts(&[row], &contents, &NoopOwnerResolver).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"new\n");
            let after = std::fs::metadata(&path).unwrap().ino();
            assert_eq!(before == after, kept, "{}", path.display());
            if let (true, Some(entry)) = (kept, entry) {
                let acl = acl_of(&path);
                assert!(acl.contains(&entry), "{entry}: {acl}");
            }
        }
    }

    #[test]
    fn write_file_writes_bytes_and_chmods() {
        let td = TempDir::new("file");
        let target = td.0.join("x.yaml");
        let artifact = Artifact {
            path: target.clone(),
            owner: Owner::Operator,
            mode: 0o600,
            content: ContentKind::CliYaml,
        };
        write_file(
            &artifact,
            b"core:\n  deployment_id: dev\n",
            &NoopOwnerResolver,
        )
        .unwrap();
        let got = std::fs::read_to_string(&target).unwrap();
        assert_eq!(got, "core:\n  deployment_id: dev\n");
        let meta = std::fs::metadata(&target).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
    }

    #[test]
    fn a_kept_file_whose_replacement_fails_is_left_whole() {
        let td = TempDir::new("kept-whole");
        let target = td.0.join("maknae.yaml");
        let old = "core:\n  handling: kept\n";
        for kind in [
            ContentKind::DaemonYaml,
            ContentKind::DaemonYamlWithTransport,
            ContentKind::EgressBounds,
            ContentKind::CliYaml,
        ] {
            std::fs::write(&target, old).unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
            std::fs::set_permissions(&td.0, std::fs::Permissions::from_mode(0o555)).unwrap();
            let rows = [Artifact {
                path: target.clone(),
                owner: Owner::Operator,
                mode: 0o640,
                content: kind.clone(),
            }];
            let contents = BTreeMap::from([(target.clone(), b"core: {}\n".to_vec())]);
            let got = write_artifacts(&rows, &contents, &NoopOwnerResolver);
            std::fs::set_permissions(&td.0, std::fs::Permissions::from_mode(0o775)).unwrap();
            assert!(got.is_err(), "{kind:?}");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), old, "{kind:?}");
            let got = write_artifacts(&rows, &contents, &NoopOwnerResolver);
            std::fs::set_permissions(&td.0, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(got.is_err(), "{kind:?}");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), old, "{kind:?}");
            let rows = [Artifact {
                mode: 0o600,
                ..rows[0].clone()
            }];
            write_artifacts(&rows, &contents, &NoopOwnerResolver).unwrap();
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "core: {}\n");
            assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn write_artifacts_fails_closed_on_missing_content() {
        let td = TempDir::new("missing");
        let rows = vec![Artifact {
            path: td.0.join("maknae.yaml"),
            owner: Owner::Operator,
            mode: 0o600,
            content: ContentKind::CliYaml,
        }];
        let contents = BTreeMap::new();
        assert!(matches!(
            write_artifacts(&rows, &contents, &NoopOwnerResolver),
            Err(EnrollError::State(_))
        ));
    }

    #[test]
    fn write_artifacts_applies_every_row_of_a_real_table() {
        let td = TempDir::new("full-cli");
        let cli_dir = td.0.join("cli");
        let all = artifact_table(&cli_dir, false);
        let cli_rows: Vec<_> = all
            .into_iter()
            .filter(|a| a.path.starts_with(&cli_dir))
            .collect();
        let mut contents = BTreeMap::new();
        for row in &cli_rows {
            if row.content != ContentKind::Dir {
                contents.insert(row.path.clone(), b"placeholder\n".to_vec());
            }
        }
        write_artifacts(&cli_rows, &contents, &NoopOwnerResolver).expect("writes cleanly");
        assert!(cli_dir.is_dir());
        assert!(cli_dir.join("tls").is_dir());
        assert!(cli_dir.join("maknae.yaml").is_file());
        assert!(cli_dir.join("tls/vault-ca.crt").is_file());
        let meta = std::fs::metadata(&cli_dir).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);
        let file_meta = std::fs::metadata(cli_dir.join("maknae.yaml")).unwrap();
        assert_eq!(file_meta.mode() & 0o777, 0o600);
    }

    #[test]
    fn self_owner_resolver_accepts_operator_and_rejects_others() {
        assert_eq!(
            SelfOwnerResolver.resolve(Owner::Operator).unwrap(),
            (None, None)
        );
        assert!(SelfOwnerResolver.resolve(Owner::RootRoot).is_err());
        assert!(SelfOwnerResolver.resolve(Owner::RootMaknaeGroup).is_err());
        assert!(SelfOwnerResolver
            .resolve(Owner::RootMaknaeEgressGroup)
            .is_err());
        assert!(SelfOwnerResolver
            .resolve(Owner::RootMaknaeProxyGroup)
            .is_err());
    }

    #[test]
    fn real_owner_resolver_resolves_operator_without_lookup() {
        let r = RealOwnerResolver {
            operator_uid: 1000,
            operator_gid: 1000,
        };
        let (uid, gid) = r.resolve(Owner::Operator).unwrap();
        assert_eq!(uid, Some(Uid::from_raw(1000)));
        assert_eq!(gid, Some(Gid::from_raw(1000)));
    }

    #[test]
    fn real_owner_resolver_resolves_root_root_without_lookup() {
        let r = RealOwnerResolver {
            operator_uid: 1000,
            operator_gid: 1000,
        };
        let (uid, gid) = r.resolve(Owner::RootRoot).unwrap();
        assert_eq!(uid, Some(Uid::from_raw(0)));
        assert_eq!(gid, Some(Gid::from_raw(0)));
    }
}
