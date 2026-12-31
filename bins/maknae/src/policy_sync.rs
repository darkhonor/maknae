use crate::cli::terminal_safe;
use maknae_config::{
    check_roles, effective_loosenings, loosenings, parse_bindings, parse_mirror, plan_sync,
    BindingEntry, Bindings, Mirror, Section, SyncPlan, BINDINGS_FILE, MIRROR_FILE,
    MIRROR_MAX_BYTES, STATE_DIR,
};
use maknae_io::{
    open_anchor, open_anchor_resolved, Anchor, AnchorRequired, FileOwner, IoError, IoKind, Mode,
    StrategyPref, TargetRequired,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

pub(crate) const CONFIG_DIR: &str = "/etc/maknae";

const NO_MIRROR: &str = "maknaed has published no mirror (it replaces the mirror after each change; if this persists, see maknae status); nothing was installed";

const MIRROR_CHANGED: &str =
    "the mirror changed during the sync; nothing was installed; run sudo maknae policy sync again";

const MIRROR_POLL: Duration = Duration::from_millis(100);
const MIRROR_POLLS: u32 = 20;

#[cfg(target_os = "macos")]
pub(crate) const RELOAD: &str =
    "reload maknaed to adopt it: sudo launchctl kill SIGHUP system/io.maknae.maknaed";
#[cfg(not(target_os = "macos"))]
pub(crate) const RELOAD: &str = "reload maknaed to adopt it: sudo systemctl reload maknaed";

const ANSWER_MAX_BYTES: u64 = 64;

const NO_BINDINGS_KEY: &str =
    "the mirror has no bindings: key; it cannot replace bindings.yaml's bindings; nothing was installed";

const NO_KEY_RESTORE: &str = "bindings.yaml has no bindings: key; restoring it needs an administrator: run sudo maknae policy sync at a terminal";

const CHANGED_DURING: &str = "bindings.yaml changed during the sync; nothing was installed; reload maknaed so it merges, then sync again";

pub(crate) struct Owners {
    pub state_dir: u32,
    pub mirror: u32,
    pub config_dir: u32,
    pub bindings: u32,
    pub file: FileOwner,
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Installed,
    NothingToInstall,
    WouldInstall,
    NoMirror,
    NeedsAdministrator(Vec<BindingEntry>),
    RestoreNeedsAdministrator,
}

fn preflight(euid: u32) -> Result<(), String> {
    if euid == 0 {
        Ok(())
    } else {
        Err("maknae policy sync must run as root: run `sudo maknae policy sync`".into())
    }
}

fn say(out: &mut dyn Write, line: &str) -> Result<(), String> {
    writeln!(out, "{line}").map_err(|e| format!("cannot write to standard output: {e}"))
}

fn only_tightenings(entries: &[BindingEntry]) -> String {
    let names: Vec<String> = entries.iter().map(|e| terminal_safe(&e.render())).collect();
    format!(
        "an unattended sync installs only tightenings; these entries gain a role or leave adversary: {}",
        names.join(", ")
    )
}

fn unattended_loosenings(
    file: &Section,
    mirror: &Section,
    lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
) -> Result<Vec<BindingEntry>, String> {
    let mut uids = BTreeMap::new();
    for e in file.entries().into_iter().chain(mirror.entries()) {
        if let BindingEntry::Name(n) = e {
            if !uids.contains_key(n) {
                if let Some(u) = lookup(n)
                    .map_err(|err| format!("cannot look up '{n}': {err}; nothing was installed"))?
                {
                    uids.insert(n.clone(), u);
                }
            }
        }
    }
    let all: BTreeSet<BindingEntry> = loosenings(file, mirror)
        .into_iter()
        .chain(effective_loosenings(file, mirror, &uids))
        .collect();
    Ok(all.into_iter().collect())
}

pub(crate) fn read_mirror(
    state_dir: &Path,
    dir_owner: u32,
    owner: u32,
) -> Result<Option<Mirror>, String> {
    let at = state_dir.join(MIRROR_FILE);
    let anchor = match open_anchor(
        state_dir,
        AnchorRequired {
            owner: Some(dir_owner),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    ) {
        Ok(a) => a,
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot use the state directory {}: {e}",
                state_dir.display()
            ))
        }
    };
    let required = TargetRequired {
        owner: Some(owner),
        mode_mask: Some(0o077),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(MIRROR_MAX_BYTES),
    };
    let bytes = match anchor.read(Path::new(MIRROR_FILE), None, required) {
        Ok(o) => o.value,
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => return Ok(None),
        Err(e) => return Err(format!("cannot read the mirror {}: {e}", at.display())),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "the mirror is not valid: not UTF-8".to_string())?;
    parse_mirror(text)
        .map(Some)
        .map_err(|e| format!("the mirror is not valid: {e}"))
}

fn await_mirror(
    state_dir: &Path,
    owners: &Owners,
    terminal: bool,
    pause: &mut dyn FnMut(Duration),
) -> Result<Option<Mirror>, String> {
    let polls = if terminal { 0 } else { MIRROR_POLLS };
    for _ in 0..polls {
        if let Some(m) = read_mirror(state_dir, owners.state_dir, owners.mirror)? {
            return Ok(Some(m));
        }
        pause(MIRROR_POLL);
    }
    read_mirror(state_dir, owners.state_dir, owners.mirror)
}

pub(crate) fn read_bindings(
    etc: &Anchor,
    config_dir: &Path,
    owner: u32,
) -> Result<Bindings, String> {
    let required = TargetRequired {
        owner: Some(owner),
        mode_mask: Some(0o027),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(MIRROR_MAX_BYTES),
    };
    let bytes = match etc.read(Path::new(BINDINGS_FILE), None, required) {
        Ok(o) => o.value,
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => return Ok(Bindings::missing()),
        Err(e) => {
            return Err(format!(
                "cannot read {}: {e}",
                config_dir.join(BINDINGS_FILE).display()
            ))
        }
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "bindings.yaml is not valid: not UTF-8".to_string())?;
    let bindings = parse_bindings(text).map_err(|e| format!("bindings.yaml is not valid: {e}"))?;
    check_roles(&bindings).map_err(|e| format!("bindings.yaml is not valid: {e}"))?;
    Ok(bindings)
}

pub(crate) fn other_config_dir(found: &str) -> String {
    format!(
        "maknaed reads its configuration from {}, not {CONFIG_DIR}; policy sync installs only {CONFIG_DIR}/{BINDINGS_FILE}",
        terminal_safe(found)
    )
}

pub(crate) fn install(
    etc: &Anchor,
    config_dir: &Path,
    bytes: &[u8],
    owner: FileOwner,
) -> Result<(), String> {
    etc.publish_owned(Path::new(BINDINGS_FILE), None, bytes, Mode(0o640), owner)
        .map(|_| ())
        .map_err(|e| {
            format!(
                "cannot install {}: {e}",
                config_dir.join(BINDINGS_FILE).display()
            )
        })
}

struct Planned<'a> {
    etc: &'a Anchor,
    state_dir: &'a Path,
    config_dir: &'a Path,
    owners: &'a Owners,
    mirror: &'a Mirror,
    unattended: bool,
}

fn still_as_planned(p: &Planned<'_>, restore: bool) -> Result<(), String> {
    let (etc, config_dir, owner, mirror) = (p.etc, p.config_dir, p.owners.bindings, p.mirror);
    match read_mirror(p.state_dir, p.owners.state_dir, p.owners.mirror)? {
        Some(now) if now == *mirror => {}
        _ => return Err(MIRROR_CHANGED.into()),
    }
    let file = read_bindings(etc, config_dir, owner)?;
    match plan_sync(
        mirror,
        &Section::of(&file),
        maknae_crypto::sha256,
        CONFIG_DIR,
    ) {
        SyncPlan::Restore { .. }
            if restore && !(p.unattended && Section::of(&file) != Section::Missing) =>
        {
            Ok(())
        }
        SyncPlan::Install { .. } if !restore => Ok(()),
        _ => Err(CHANGED_DURING.into()),
    }
}

fn confirm(
    conflicts: usize,
    answer: &mut dyn BufRead,
    terminal: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    if !terminal {
        return Err(format!(
            "the mirror lists {conflicts} conflicts; run sudo maknae policy sync on a terminal to review them"
        ));
    }
    write!(
        out,
        "install bindings.yaml with these entries as the mirror holds them? [y/N] "
    )
    .and_then(|()| out.flush())
    .map_err(|e| format!("cannot write to standard output: {e}"))?;
    let mut line = String::new();
    answer
        .take(ANSWER_MAX_BYTES)
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the answer: {e}"))?;
    let line = line.trim();
    if line.eq_ignore_ascii_case("y") || line.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err("not installed: the conflicts were not accepted".into())
    }
}

pub(crate) struct Console<'a> {
    answer: &'a mut dyn BufRead,
    terminal: bool,
    out: &'a mut dyn Write,
    pause: &'a mut dyn FnMut(Duration),
    lookup: &'a dyn Fn(&str) -> Result<Option<u32>, String>,
}

pub(crate) fn sync(
    state_dir: &Path,
    config_dir: &Path,
    owners: Owners,
    check: bool,
    console: Console<'_>,
) -> Result<Outcome, String> {
    let Console {
        answer,
        terminal,
        out,
        pause,
        lookup,
    } = console;
    let Some(mirror) = await_mirror(state_dir, &owners, terminal, pause)? else {
        return Ok(Outcome::NoMirror);
    };
    if mirror.header.config_dir != CONFIG_DIR {
        return Err(other_config_dir(&mirror.header.config_dir));
    }
    let etc = open_anchor_resolved(
        config_dir,
        AnchorRequired {
            owner: Some(owners.config_dir),
            mode_mask: Some(0o022),
        },
        StrategyPref::Auto,
    )
    .map_err(|e| format!("cannot use {}: {e}", config_dir.display()))?;
    let file = read_bindings(&etc, config_dir, owners.bindings)?;
    let revision = mirror.header.revision;
    let planned = Planned {
        etc: &etc,
        state_dir,
        config_dir,
        owners: &owners,
        mirror: &mirror,
        unattended: !terminal,
    };
    match plan_sync(&mirror, &Section::of(&file), maknae_crypto::sha256, CONFIG_DIR) {
        SyncPlan::OtherConfigDir { found } => Err(other_config_dir(&found)),
        SyncPlan::NothingToInstall => {
            say(out, "bindings.yaml already holds the mirror; nothing to install")?;
            Ok(Outcome::NothingToInstall)
        }
        SyncPlan::NoBindingsKey => Err(NO_BINDINGS_KEY.into()),
        SyncPlan::BaseChanged { .. } => Err(
            "bindings.yaml changed since maknaed last loaded it; reload maknaed so it merges, then sync again"
                .into(),
        ),
        SyncPlan::Restore {
            diff,
            conflicts,
            bytes,
        } => {
            say(
                out,
                "restoring bindings.yaml, which is missing or has no bindings: key, from the bindings maknaed enforces",
            )?;
            for l in &diff {
                say(out, &terminal_safe(l))?;
            }
            for c in &conflicts {
                say(
                    out,
                    &format!(
                        "  conflict (installed as maknaed enforces it): {}",
                        terminal_safe(&c.render())
                    ),
                )?;
            }
            let keyless = !terminal && Section::of(&file) != Section::Missing;
            if check {
                if keyless {
                    say(out, &format!("an unattended sync would refuse: {NO_KEY_RESTORE}"))?;
                }
                return Ok(Outcome::WouldInstall);
            }
            if keyless {
                return Ok(Outcome::RestoreNeedsAdministrator);
            }
            still_as_planned(&planned, true)?;
            install(&etc, config_dir, bytes.as_bytes(), owners.file)?;
            let _ = writeln!(
                out,
                "restored {}/{BINDINGS_FILE} from the mirror at revision {revision}; {RELOAD}",
                config_dir.display()
            );
            Ok(Outcome::Installed)
        }
        SyncPlan::Install {
            diff,
            conflicts,
            bytes,
        } => {
            for l in &diff {
                say(out, &terminal_safe(l))?;
            }
            if !conflicts.is_empty() {
                say(
                    out,
                    "the mirror fails these entries closed (contained, or unbound when neither side contained them):",
                )?;
                for c in &conflicts {
                    say(out, &format!("  conflict: {}", terminal_safe(&c.render())))?;
                }
            }
            let loosened = if terminal {
                Vec::new()
            } else {
                unattended_loosenings(&Section::of(&file), &mirror.section, lookup)?
            };
            if check {
                if !loosened.is_empty() {
                    say(out, &only_tightenings(&loosened))?;
                }
                return Ok(Outcome::WouldInstall);
            }
            if !loosened.is_empty() {
                return Ok(Outcome::NeedsAdministrator(loosened));
            }
            if !conflicts.is_empty() {
                confirm(conflicts.len(), answer, terminal, out)?;
            }
            still_as_planned(&planned, false)?;
            install(&etc, config_dir, bytes.as_bytes(), owners.file)?;
            let _ = writeln!(
                out,
                "installed {}/{BINDINGS_FILE} from the mirror at revision {revision}; {RELOAD}",
                config_dir.display()
            );
            Ok(Outcome::Installed)
        }
    }
}

fn exit_code(r: &Result<Outcome, String>) -> u8 {
    match r {
        Ok(Outcome::Installed) => 0,
        Ok(Outcome::WouldInstall) => 1,
        Err(_) => 2,
        Ok(Outcome::NothingToInstall) => 3,
        Ok(Outcome::NoMirror) => 4,
        Ok(Outcome::NeedsAdministrator(_) | Outcome::RestoreNeedsAdministrator) => 5,
    }
}

pub(crate) fn kernel_gid() -> Result<u32, String> {
    maknae_io::group_by_name("_maknae")
        .map_err(|e| format!("group _maknae: {e}"))?
        .map(|g| g.gid.as_raw())
        .ok_or_else(|| "no such group: _maknae; is maknae installed?".to_string())
}

pub(crate) fn production_owners(kernel_uid: u32, kernel_gid: u32) -> Owners {
    Owners {
        state_dir: kernel_uid,
        mirror: kernel_uid,
        config_dir: 0,
        bindings: 0,
        file: FileOwner {
            uid: 0,
            gid: kernel_gid,
        },
    }
}

fn production(euid: u32, check: bool) -> Result<Outcome, String> {
    preflight(euid)?;
    let owners = production_owners(crate::reseed::kernel_uid()?, kernel_gid()?);
    let stdin = std::io::stdin();
    sync(
        Path::new(STATE_DIR),
        Path::new(CONFIG_DIR),
        owners,
        check,
        Console {
            answer: &mut stdin.lock(),
            terminal: crate::tty::stdin_is_terminal(),
            out: &mut std::io::stdout(),
            pause: &mut std::thread::sleep,
            lookup: &maknae_vault::account_uid,
        },
    )
}

fn finish(r: &Result<Outcome, String>, err: &mut dyn Write) -> u8 {
    match r {
        Err(e) => {
            let _ = writeln!(err, "maknae: {}", terminal_safe(e));
        }
        Ok(Outcome::NoMirror) => {
            let _ = writeln!(err, "maknae: {NO_MIRROR}");
        }
        Ok(Outcome::RestoreNeedsAdministrator) => {
            let _ = writeln!(err, "maknae: {NO_KEY_RESTORE}");
        }
        Ok(Outcome::NeedsAdministrator(entries)) => {
            let _ = writeln!(
                err,
                "maknae: {}; nothing was installed; run sudo maknae policy sync on a terminal to review the change",
                only_tightenings(entries)
            );
        }
        Ok(_) => {}
    }
    exit_code(r)
}

pub(crate) fn run(euid: u32, check: bool) -> ExitCode {
    ExitCode::from(finish(&production(euid, check), &mut std::io::stderr()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_config::{
        base_token, installable, parse_bindings, parse_mirror, render_mirror, BindingEntry,
        MirrorHeader, Section, MIRROR_FILE, MIRROR_MAX_BYTES,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BASE: &str = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
    const LIVE: &str =
        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [{uid: 4242}]\n";

    fn section(text: &str) -> Section {
        Section::of(&parse_bindings(text).unwrap())
    }

    fn mirror_in(config_dir: &str, base: &str, live: &str, conflicts: &[BindingEntry]) -> String {
        render_mirror(
            &MirrorHeader {
                revision: 7,
                config_dir: config_dir.into(),
                base: base_token(&section(base), maknae_crypto::sha256),
                conflicts: conflicts.iter().cloned().collect(),
            },
            &section(live),
        )
    }

    fn mirror_over(base: &str, live: &str, conflicts: &[BindingEntry]) -> String {
        mirror_in("/etc/maknae", base, live, conflicts)
    }

    fn own(uid: u32, gid: u32) -> Owners {
        Owners {
            state_dir: uid,
            mirror: uid,
            config_dir: uid,
            bindings: uid,
            file: FileOwner { uid, gid },
        }
    }

    fn me() -> Owners {
        own(
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        )
    }

    fn no_accounts(_: &str) -> Result<Option<u32>, String> {
        Ok(None)
    }

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Fx(PathBuf);

    impl Fx {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "maknae_cli_policy_sync_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            let fx = Fx(root);
            for (dir, mode) in [(fx.state_dir(), 0o700), (fx.config_dir(), 0o750)] {
                std::fs::create_dir(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            fx
        }

        fn state_dir(&self) -> PathBuf {
            self.0.join("state")
        }

        fn config_dir(&self) -> PathBuf {
            self.0.join("etc")
        }

        fn write(path: &Path, body: &str, mode: u32) {
            std::fs::write(path, body).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn config(&self, name: &str, body: &str) {
            Self::write(&self.config_dir().join(name), body, 0o640);
        }

        fn mirror(&self, body: &str) {
            Self::write(&self.state_dir().join(MIRROR_FILE), body, 0o600);
        }

        fn read_config(&self, name: &str) -> String {
            std::fs::read_to_string(self.config_dir().join(name)).unwrap()
        }

        fn sync_out(
            &self,
            check: bool,
            answer: &str,
            terminal: bool,
        ) -> (Result<Outcome, String>, String) {
            let mut out = Vec::new();
            let r = self.sync_with(me(), check, answer, terminal, &mut out);
            (r, String::from_utf8(out).unwrap())
        }

        fn sync_with(
            &self,
            owners: Owners,
            check: bool,
            answer: &str,
            terminal: bool,
            out: &mut dyn std::io::Write,
        ) -> Result<Outcome, String> {
            self.sync_looking_up(owners, check, answer, terminal, out, &no_accounts)
        }

        fn sync_looking_up(
            &self,
            owners: Owners,
            check: bool,
            answer: &str,
            terminal: bool,
            out: &mut dyn std::io::Write,
            lookup: &dyn Fn(&str) -> Result<Option<u32>, String>,
        ) -> Result<Outcome, String> {
            sync(
                &self.state_dir(),
                &self.config_dir(),
                owners,
                check,
                Console {
                    answer: &mut answer.as_bytes(),
                    terminal,
                    out,
                    pause: &mut |_| {},
                    lookup,
                },
            )
        }

        fn sync(&self, check: bool, answer: &str, terminal: bool) -> Result<Outcome, String> {
            self.sync_out(check, answer, terminal).0
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_missing_state_directory_is_no_mirror() {
        let fx = Fx::new();
        std::fs::remove_dir_all(fx.state_dir()).unwrap();
        assert!(matches!(fx.sync(false, "", true), Ok(Outcome::NoMirror)));
        assert_eq!(exit_code(&fx.sync(false, "", true)), 4);
    }

    #[test]
    fn the_installer_names_one_path_and_takes_none() {
        let src = include_str!("policy_sync.rs");
        let prod = &src[..src.find("\n#[cfg(test)]").unwrap()];
        assert_eq!(prod.matches("publish_owned(").count(), 1);
        assert!(
            prod.contains("publish_owned(\n        Path::new(BINDINGS_FILE),")
                || prod.contains("publish_owned(Path::new(BINDINGS_FILE),")
        );
        for other in [
            "authz.yaml",
            "maknae.yaml",
            "sensitive.yaml",
            "tools.yaml",
            "config.d",
            "AUTHZ",
            "SENSITIVE_FILE",
            "TOOLS_FILE",
            "publish(",
        ] {
            assert!(!prod.contains(other), "{other}");
        }
        use clap::Parser;
        for argv in [
            &["maknae", "policy", "sync", "/etc/maknae/authz.yaml"][..],
            &["maknae", "policy", "sync", "--path", "x"][..],
            &["maknae", "policy", "sync", "--target", "x"][..],
        ] {
            assert!(crate::cli::Cli::try_parse_from(argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn only_bindings_yaml_changes() {
        let fx = Fx::new();
        fx.config("authz.yaml", "schema_version: 1\n");
        fx.config("maknae.yaml", "core: {}\n");
        fx.config("sensitive.yaml", "schema_version: 1\nsensitive: []\n");
        fx.config("tools.yaml", "schema_version: 1\n");
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let ino = |n: &str| {
            std::fs::symlink_metadata(fx.config_dir().join(n))
                .unwrap()
                .ino()
        };
        let others = ["authz.yaml", "maknae.yaml", "sensitive.yaml", "tools.yaml"];
        let before: Vec<_> = others.iter().map(|n| ino(n)).collect();
        let b = ino("bindings.yaml");
        let (r, out) = fx.sync_out(false, "", true);
        assert!(matches!(r, Ok(Outcome::Installed)), "{r:?}");
        assert!(out.contains("adversary: +uid:4242"), "{out}");
        assert!(
            out.contains(&format!(
                "installed {}/bindings.yaml from the mirror at revision 7; {RELOAD}",
                fx.config_dir().display()
            )),
            "{out}"
        );
        assert_eq!(others.iter().map(|n| ino(n)).collect::<Vec<_>>(), before);
        assert_ne!(ino("bindings.yaml"), b);
        let md = std::fs::symlink_metadata(fx.config_dir().join("bindings.yaml")).unwrap();
        assert_eq!(md.permissions().mode() & 0o7777, 0o640);
        assert_eq!(
            parse_bindings(&fx.read_config("bindings.yaml"))
                .unwrap()
                .section_canonical(),
            Some(r#"{"admin":["root"],"adversary":[{"uid":4242}]}"#)
        );
        let names: Vec<_> = std::fs::read_dir(fx.config_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 5, "{names:?}");
    }

    #[test]
    fn a_mirror_that_fails_the_schema_is_refused_and_nothing_is_written() {
        for bad in [
            mirror_over(BASE, LIVE, &[]).replace("  adversary:", "  root:"),
            "garbage\n".to_string(),
            mirror_over(BASE, LIVE, &[]).replace("# revision: 7", "# revision: x"),
        ] {
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&bad);
            let e = fx.sync(false, "y\n", true).unwrap_err();
            assert!(e.starts_with("the mirror is not valid"), "{e}");
            assert_eq!(fx.read_config("bindings.yaml"), BASE);
        }
    }

    #[test]
    fn a_mirror_that_is_not_utf8_is_refused() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        std::fs::write(fx.state_dir().join(MIRROR_FILE), b"\xff\xfe\n").unwrap();
        std::fs::set_permissions(
            fx.state_dir().join(MIRROR_FILE),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(
            fx.sync(false, "y\n", true).unwrap_err(),
            "the mirror is not valid: not UTF-8"
        );
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    #[test]
    fn a_changed_bindings_yaml_is_refused_and_left_unchanged() {
        let fx = Fx::new();
        fx.config(
            "bindings.yaml",
            "schema_version: 1\nbindings:\n  admin: [\"someone\"]\n",
        );
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let e = fx.sync(false, "", true).unwrap_err();
        assert_eq!(
            e,
            "bindings.yaml changed since maknaed last loaded it; reload maknaed so it merges, then sync again"
        );
        assert!(fx.read_config("bindings.yaml").contains("someone"));
    }

    const ROOT_EDIT: &str =
        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [{uid: 5151}]\n";

    struct RootEdits<'a, T> {
        path: PathBuf,
        body: Option<String>,
        mode: u32,
        edited: bool,
        inner: &'a mut T,
    }

    impl<T> RootEdits<'_, T> {
        fn edit(&mut self) {
            if !std::mem::replace(&mut self.edited, true) {
                match &self.body {
                    Some(body) => Fx::write(&self.path, body, self.mode),
                    None => std::fs::remove_file(&self.path).unwrap(),
                }
            }
        }
    }

    impl<T: std::io::Read> std::io::Read for RootEdits<'_, T> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.edit();
            self.inner.read(buf)
        }
    }

    impl<T: BufRead> BufRead for RootEdits<'_, T> {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            self.edit();
            self.inner.fill_buf()
        }

        fn consume(&mut self, n: usize) {
            self.inner.consume(n)
        }
    }

    impl<T: Write> Write for RootEdits<'_, T> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.edit();
            self.inner.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    #[test]
    fn a_root_edit_while_the_prompt_waits_is_kept_and_nothing_is_installed() {
        for body in [Some(ROOT_EDIT), Some("schema_version: 1\n"), None] {
            let body = body.map(str::to_string);
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&mirror_over(BASE, LIVE, &[BindingEntry::Uid(4242)]));
            let mut answer: &[u8] = b"y\n";
            let mut prompt = RootEdits {
                path: fx.config_dir().join("bindings.yaml"),
                body: body.clone(),
                mode: 0o640,
                edited: false,
                inner: &mut answer,
            };
            let mut out = Vec::new();
            let r = sync(
                &fx.state_dir(),
                &fx.config_dir(),
                me(),
                false,
                Console {
                    answer: &mut prompt,
                    terminal: true,
                    out: &mut out,
                    pause: &mut |_| {},
                    lookup: &no_accounts,
                },
            );
            assert!(prompt.edited);
            assert_eq!(exit_code(&r), 2, "{body:?}");
            assert_eq!(r.unwrap_err(), CHANGED_DURING, "{body:?}");
            let kept = std::fs::read_to_string(fx.config_dir().join("bindings.yaml")).ok();
            assert_eq!(kept, body);
            assert!(!String::from_utf8(out).unwrap().contains("installed"));
        }
    }

    #[test]
    fn a_file_that_appears_during_a_restore_is_kept_and_nothing_is_restored() {
        for body in [ROOT_EDIT, BASE, SHIPPED] {
            let fx = Fx::new();
            fx.mirror(&mirror_over(BASE, LIVE, &[]));
            let mut sink = Vec::new();
            let mut out = RootEdits {
                path: fx.config_dir().join("bindings.yaml"),
                body: Some(body.into()),
                mode: 0o640,
                edited: false,
                inner: &mut sink,
            };
            let r = fx.sync_with(me(), false, "", false, &mut out);
            assert!(out.edited);
            assert_eq!(exit_code(&r), 2, "{body}");
            assert_eq!(r.unwrap_err(), CHANGED_DURING, "{body}");
            assert_eq!(fx.read_config("bindings.yaml"), body);
            assert!(!String::from_utf8(sink).unwrap().contains("restored"));
        }
    }

    #[test]
    fn an_unusable_bindings_yaml_is_refused_and_never_restored_over() {
        type Spoil = fn(&Fx, &Path);
        let cases: [(&str, Spoil, &str); 5] = [
            (
                "malformed",
                |fx, _| fx.config("bindings.yaml", "bindings: [\n"),
                "bindings.yaml is not valid: ",
            ),
            (
                "bad role",
                |fx, _| {
                    fx.config(
                        "bindings.yaml",
                        "schema_version: 1\nbindings:\n  admin: [{uid: 5}]\n",
                    )
                },
                "bindings.yaml is not valid: ",
            ),
            (
                "group writable",
                |fx, p| {
                    fx.config("bindings.yaml", BASE);
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o660)).unwrap();
                },
                "cannot read ",
            ),
            (
                "world readable",
                |fx, p| {
                    fx.config("bindings.yaml", BASE);
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
                },
                "cannot read ",
            ),
            (
                "symlink",
                |fx, p| {
                    fx.config("elsewhere", BASE);
                    std::os::unix::fs::symlink(fx.config_dir().join("elsewhere"), p).unwrap();
                },
                "cannot read ",
            ),
        ];
        for (what, spoil, want) in cases {
            let fx = Fx::new();
            let p = fx.config_dir().join("bindings.yaml");
            spoil(&fx, &p);
            let before = std::fs::symlink_metadata(&p).unwrap();
            fx.mirror(&mirror_over(BASE, LIVE, &[]));
            let e = fx.sync(false, "", false).unwrap_err();
            assert!(e.starts_with(want), "{what}: {e}");
            let after = std::fs::symlink_metadata(&p).unwrap();
            assert_eq!(
                (after.ino(), after.mode()),
                (before.ino(), before.mode()),
                "{what}"
            );
        }
        let fx = Fx::new();
        let p = fx.config_dir().join("bindings.yaml");
        fx.config("bindings.yaml", BASE);
        std::fs::hard_link(&p, fx.config_dir().join("second")).unwrap();
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let e = fx.sync(false, "", false).unwrap_err();
        assert!(
            e.starts_with(&format!("cannot read {}: ", p.display())),
            "{e}"
        );
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    #[test]
    fn the_configuration_directory_must_be_roots_and_not_writable_by_others() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        std::fs::set_permissions(fx.config_dir(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let e = fx.sync(false, "", false).unwrap_err();
        assert!(
            e.starts_with(&format!("cannot use {}: ", fx.config_dir().display())),
            "{e}"
        );
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    #[test]
    fn check_prints_the_diff_and_installs_nothing() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let (r, out) = fx.sync_out(true, "", false);
        assert!(matches!(r, Ok(Outcome::WouldInstall)), "{r:?}");
        assert!(out.contains("adversary: +uid:4242"), "{out}");
        assert!(!out.contains("installed"), "{out}");
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    #[test]
    fn check_lists_conflicts_without_asking() {
        let c = [BindingEntry::Uid(4242)];
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &c));
        let (r, out) = fx.sync_out(true, "y\n", false);
        assert!(matches!(r, Ok(Outcome::WouldInstall)), "{r:?}");
        assert!(out.contains("  conflict: uid:4242"), "{out}");
        assert!(!out.contains("[y/N]"), "{out}");
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    #[test]
    fn conflicts_are_asked_on_a_terminal_and_refused_without_one() {
        let c = [BindingEntry::Uid(4242)];
        for (answer, terminal, installed) in [
            ("y\n", true, true),
            ("YES\n", true, true),
            (" yes \n", true, true),
            ("n\n", true, false),
            ("yess\n", true, false),
            ("", true, false),
            ("y\n", false, false),
        ] {
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&mirror_over(BASE, LIVE, &c));
            let (r, out) = fx.sync_out(false, answer, terminal);
            assert_eq!(r.is_ok(), installed, "{answer:?} {terminal}: {r:?}");
            if terminal {
                assert!(
                    out.contains(
                        "the mirror fails these entries closed (contained, or unbound when neither side contained them):\n  conflict: uid:4242\n"
                    ),
                    "{out}"
                );
                assert!(
                    out.contains(
                        "install bindings.yaml with these entries as the mirror holds them? [y/N] "
                    ),
                    "{out}"
                );
                if !installed {
                    assert_eq!(
                        r.unwrap_err(),
                        "not installed: the conflicts were not accepted"
                    );
                }
            } else {
                assert!(!out.contains("[y/N]"), "{out}");
                assert_eq!(
                    r.unwrap_err(),
                    "the mirror lists 1 conflicts; run sudo maknae policy sync on a terminal to review them"
                );
            }
            assert_eq!(fx.read_config("bindings.yaml") == BASE, !installed);
        }
    }

    #[test]
    fn no_terminal_refuses_before_reading_the_answer() {
        let c = [BindingEntry::Uid(4242)];
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &c));
        let (uid, gid) = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        let mut answer: &[u8] = b"y\n";
        let r = sync(
            &fx.state_dir(),
            &fx.config_dir(),
            own(uid, gid),
            false,
            Console {
                answer: &mut answer,
                terminal: false,
                out: &mut Vec::new(),
                pause: &mut |_| {},
                lookup: &no_accounts,
            },
        );
        assert!(r.is_err());
        assert_eq!(answer, b"y\n");
    }

    #[test]
    fn a_lost_file_is_restored_without_a_prompt() {
        let c = [BindingEntry::Uid(4242)];
        for (lost, terminal) in [
            (None, true),
            (None, false),
            (Some("schema_version: 1\n"), true),
        ] {
            {
                let fx = Fx::new();
                if let Some(body) = lost {
                    fx.config("bindings.yaml", body);
                }
                fx.mirror(&mirror_over(BASE, LIVE, &c));
                let (r, out) = fx.sync_out(false, "", terminal);
                assert!(
                    matches!(r, Ok(Outcome::Installed)),
                    "{lost:?} {terminal}: {r:?}"
                );
                assert!(!out.contains("[y/N]"), "no prompt: {out}");
                assert!(out.contains("restoring bindings.yaml, which is missing or has no bindings: key, from the bindings maknaed enforces\n"), "{out}");
                assert!(out.contains("adversary: +uid:4242\n"), "{out}");
                assert!(
                    out.contains("  conflict (installed as maknaed enforces it): uid:4242\n"),
                    "{out}"
                );
                assert!(
                    out.contains(&format!(
                        "restored {}/bindings.yaml from the mirror at revision 7; {RELOAD}",
                        fx.config_dir().display()
                    )),
                    "{out}"
                );
                let md = std::fs::symlink_metadata(fx.config_dir().join("bindings.yaml")).unwrap();
                assert_eq!(md.permissions().mode() & 0o7777, 0o640);
                assert!(fx
                    .read_config("bindings.yaml")
                    .contains("    - uid: 4242\n"));
            }
        }
    }

    const SHIPPED: &str = include_str!("../../../packaging/common/bindings.yaml");

    #[test]
    fn an_unattended_sync_never_restores_a_file_without_the_key() {
        assert_eq!(section(SHIPPED), Section::Absent);
        for check in [false, true] {
            let fx = Fx::new();
            fx.config("bindings.yaml", SHIPPED);
            fx.mirror(&mirror_over(BASE, GRANT, &[]));
            let (r, out) = fx.sync_out(check, "", false);
            if check {
                assert_eq!(exit_code(&r), 1, "{r:?}");
                assert!(
                    out.contains(&format!(
                        "an unattended sync would refuse: {NO_KEY_RESTORE}\n"
                    )),
                    "{out}"
                );
            } else {
                assert!(matches!(r, Ok(Outcome::RestoreNeedsAdministrator)), "{r:?}");
                let (code, err) = refused(r);
                assert_eq!(code, 5);
                assert_eq!(err, format!("maknae: {NO_KEY_RESTORE}\n"));
                assert!(!out.contains("restored"), "{out}");
            }
            assert_eq!(fx.read_config("bindings.yaml"), SHIPPED);
        }
        assert_eq!(NO_KEY_RESTORE, "bindings.yaml has no bindings: key; restoring it needs an administrator: run sudo maknae policy sync at a terminal");
        let fx = Fx::new();
        fx.config("bindings.yaml", SHIPPED);
        fx.mirror(&mirror_over(BASE, GRANT, &[]));
        let (r, out) = fx.sync_out(true, "", true);
        assert_eq!(exit_code(&r), 1, "{r:?}");
        assert!(!out.contains("would refuse"), "{out}");
        let r = fx.sync(false, "", true);
        assert_eq!(exit_code(&r), 0, "{r:?}");
        assert_eq!(section(&fx.read_config("bindings.yaml")), section(GRANT));
    }

    #[test]
    fn check_on_a_lost_file_restores_nothing() {
        let fx = Fx::new();
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let (r, out) = fx.sync_out(true, "", false);
        assert!(matches!(r, Ok(Outcome::WouldInstall)), "{r:?}");
        assert!(out.contains("restoring bindings.yaml"), "{out}");
        assert!(!fx.config_dir().join("bindings.yaml").exists());
    }

    #[test]
    fn nothing_to_install_is_success_and_idempotent() {
        let fx = Fx::new();
        let mirror = mirror_over(BASE, LIVE, &[]);
        let installed = installable(&parse_mirror(&mirror).unwrap());
        fx.config("bindings.yaml", &installed);
        fx.mirror(&mirror);
        let ino = || {
            std::fs::symlink_metadata(fx.config_dir().join("bindings.yaml"))
                .unwrap()
                .ino()
        };
        let before = ino();
        for check in [false, true, false] {
            let (r, out) = fx.sync_out(check, "", true);
            assert!(matches!(r, Ok(Outcome::NothingToInstall)), "{r:?}");
            assert_eq!(
                out,
                "bindings.yaml already holds the mirror; nothing to install\n"
            );
            assert_eq!(fx.read_config("bindings.yaml"), installed);
            assert_eq!(ino(), before);
        }
    }

    #[test]
    fn a_daemon_on_another_configuration_directory_is_refused() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_in("/opt/maknae/etc", BASE, LIVE, &[]));
        let e = fx.sync(false, "", false).unwrap_err();
        assert_eq!(e, "maknaed reads its configuration from /opt/maknae/etc, not /etc/maknae; policy sync installs only /etc/maknae/bindings.yaml");
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    const GRANT: &str =
        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"x\", \"q\"]\n";
    const CONTAINED: &str =
        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"z\"]\n  adversary: [\"y\"]\n";

    fn refused(r: Result<Outcome, String>) -> (u8, String) {
        let mut err = Vec::new();
        let code = finish(&r, &mut err);
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn an_unattended_sync_refuses_a_grant_or_a_release_and_writes_nothing() {
        for (file, live, named) in [
            (BASE, GRANT, "q, x"),
            (CONTAINED, "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"z\"]\n", "y"),
            (CONTAINED, "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"z\", \"y\"]\n  adversary: [\"y\"]\n", "y"),
            (BASE, "schema_version: 1\nbindings:\n  user: [\"root\"]\n", "root"),
        ] {
            for conflicts in [&[][..], &[BindingEntry::Uid(4242)][..]] {
                let fx = Fx::new();
                fx.config("bindings.yaml", file);
                fx.mirror(&mirror_over(file, live, conflicts));
                let (r, out) = fx.sync_out(false, "y\n", false);
                assert!(!out.contains("[y/N]"), "{out}");
                let (code, err) = refused(r);
                assert_eq!(code, 5, "{live}: {err}");
                assert_eq!(
                    err,
                    format!("maknae: an unattended sync installs only tightenings; these entries gain a role or leave adversary: {named}; nothing was installed; run sudo maknae policy sync on a terminal to review the change\n")
                );
                assert_eq!(fx.read_config("bindings.yaml"), file);
            }
        }
    }

    #[test]
    fn a_refused_entry_is_printed_terminal_safe() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(
            BASE,
            "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"\\u00e9\"]\n",
            &[],
        ));
        let (code, err) = refused(fx.sync(false, "", false));
        assert_eq!(code, 5, "{err}");
        assert!(!err.contains('\u{e9}'), "{err:?}");
        assert!(err.contains("adversary: \\u{e9}; nothing"), "{err:?}");
    }

    #[test]
    fn a_keyless_mirror_never_replaces_bindings_and_so_never_opens_a_restore() {
        for (check, terminal) in [(false, false), (false, true), (true, false), (true, true)] {
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&mirror_over(BASE, "schema_version: 1\n", &[]));
            let (r, out) = fx.sync_out(check, "y\n", terminal);
            assert_eq!(exit_code(&r), 2, "{check} {terminal}: {r:?}");
            assert_eq!(r.unwrap_err(), NO_BINDINGS_KEY);
            assert!(!out.contains("installed"), "{out}");
            assert_eq!(fx.read_config("bindings.yaml"), BASE);

            fx.mirror(&mirror_over(BASE, GRANT, &[]));
            let (r, out) = fx.sync_out(false, "", false);
            assert!(!out.contains("restoring"), "{out}");
            assert_eq!(exit_code(&r), 5, "{r:?}");
            assert_eq!(fx.read_config("bindings.yaml"), BASE);
        }
    }

    fn accounts(name: &str) -> Result<Option<u32>, String> {
        Ok(match name {
            "alice" | "al" => Some(1000),
            "root" => Some(0),
            "broken" => return Err("account lookup failed (errno 5)".into()),
            _ => None,
        })
    }

    #[test]
    fn an_unattended_sync_refuses_a_removal_that_binds_a_subject() {
        for (file, named, unresolved) in [
            (
                "schema_version: 1\nbindings:\n  admin: [\"root\", \"alice\"]\n  user: [\"alice\"]\n",
                "alice",
                5,
            ),
            (
                "schema_version: 1\nbindings:\n  admin: [\"root\", \"alice\"]\n  user: [\"al\"]\n",
                "al, alice",
                0,
            ),
        ] {
            let live = "schema_version: 1\nbindings:\n  admin: [\"root\", \"alice\"]\n";
            for (terminal, lookup, code) in [
                (false, accounts as fn(&str) -> _, 5),
                (true, accounts, 0),
                (false, no_accounts, unresolved),
            ] {
                let fx = Fx::new();
                fx.config("bindings.yaml", file);
                fx.mirror(&mirror_over(file, live, &[]));
                let mut out = Vec::new();
                let r = fx.sync_looking_up(me(), false, "", terminal, &mut out, &lookup);
                let (got, err) = refused(r);
                assert_eq!(got, code, "{file} {terminal}: {err}");
                if code == 5 {
                    assert!(
                        err.contains(&format!("leave adversary: {named}; nothing")),
                        "{err}"
                    );
                    assert_eq!(fx.read_config("bindings.yaml"), file);
                } else {
                    assert_eq!(section(&fx.read_config("bindings.yaml")), section(live));
                }
            }
        }
    }

    #[test]
    fn an_unattended_sync_refuses_when_an_account_lookup_fails() {
        let file = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"broken\"]\n";
        let fx = Fx::new();
        fx.config("bindings.yaml", file);
        fx.mirror(&mirror_over(file, BASE, &[]));
        let r = fx.sync_looking_up(me(), false, "", false, &mut Vec::new(), &accounts);
        assert_eq!(exit_code(&r), 2, "{r:?}");
        assert_eq!(
            r.unwrap_err(),
            "cannot look up 'broken': account lookup failed (errno 5); nothing was installed"
        );
        assert_eq!(fx.read_config("bindings.yaml"), file);
    }

    #[test]
    fn an_unattended_restore_does_not_resolve_subjects() {
        let live = "schema_version: 1\nbindings:\n  admin: [\"alice\"]\n  user: [\"broken\"]\n";
        let fx = Fx::new();
        fx.mirror(&mirror_over(BASE, live, &[]));
        let r = fx.sync_looking_up(me(), false, "", false, &mut Vec::new(), &accounts);
        assert_eq!(exit_code(&r), 0, "{r:?}");
        assert_eq!(section(&fx.read_config("bindings.yaml")), section(live));
    }

    #[test]
    fn an_unattended_sync_installs_a_containment_or_a_removal() {
        for live in [
            "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"z\"]\n  adversary: [\"y\", \"w\"]\n",
            "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary: [\"y\"]\n",
            "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"z\"]\n  adversary: [\"y\", \"z\"]\n",
        ] {
            let fx = Fx::new();
            fx.config("bindings.yaml", CONTAINED);
            fx.mirror(&mirror_over(CONTAINED, live, &[]));
            let r = fx.sync(false, "", false);
            assert_eq!(exit_code(&r), 0, "{live}: {r:?}");
            assert_eq!(
                section(&fx.read_config("bindings.yaml")),
                section(live),
                "{live}"
            );
        }
    }

    #[test]
    fn a_grant_installs_from_a_terminal() {
        for (conflicts, answer) in [(&[][..], ""), (&[BindingEntry::Uid(4242)][..], "y\n")] {
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&mirror_over(BASE, GRANT, conflicts));
            let (r, out) = fx.sync_out(false, answer, true);
            assert_eq!(exit_code(&r), 0, "{r:?}");
            assert!(out.contains("user: +x\n"), "{out}");
            assert!(!out.contains("unattended"), "{out}");
            assert_eq!(section(&fx.read_config("bindings.yaml")), section(GRANT));
        }
    }

    #[test]
    fn check_says_an_unattended_sync_would_refuse_and_installs_nothing() {
        for terminal in [false, true] {
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&mirror_over(BASE, GRANT, &[]));
            let (r, out) = fx.sync_out(true, "", terminal);
            assert_eq!(exit_code(&r), 1, "{r:?}");
            assert_eq!(
                out.contains("an unattended sync installs only tightenings; these entries gain a role or leave adversary: q, x\n"),
                !terminal,
                "{out}"
            );
            assert_eq!(fx.read_config("bindings.yaml"), BASE);
        }
    }

    #[test]
    fn an_unattended_restore_of_a_lost_file_still_installs_grants() {
        let fx = Fx::new();
        fx.mirror(&mirror_over(BASE, GRANT, &[]));
        let r = fx.sync(false, "", false);
        assert_eq!(exit_code(&r), 0, "{r:?}");
        assert_eq!(section(&fx.read_config("bindings.yaml")), section(GRANT));
    }

    #[test]
    fn a_mirror_that_turns_into_a_grant_during_an_unattended_sync_is_refused() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let mut sink = Vec::new();
        let mut out = RootEdits {
            path: fx.state_dir().join(MIRROR_FILE),
            body: Some(mirror_over(BASE, GRANT, &[])),
            mode: 0o600,
            edited: false,
            inner: &mut sink,
        };
        let r = fx.sync_with(me(), false, "", false, &mut out);
        assert!(out.edited);
        assert_eq!(exit_code(&r), 2, "{r:?}");
        assert_eq!(r.unwrap_err(), MIRROR_CHANGED);
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    #[test]
    fn exit_codes_tell_an_install_from_nothing_to_do() {
        assert_eq!(exit_code(&Ok(Outcome::Installed)), 0);
        assert_eq!(exit_code(&Ok(Outcome::NothingToInstall)), 3);
        assert_eq!(exit_code(&Ok(Outcome::WouldInstall)), 1);
        assert_eq!(exit_code(&Ok(Outcome::NoMirror)), 4);
        assert_eq!(
            exit_code(&Ok(Outcome::NeedsAdministrator(vec![BindingEntry::Uid(1)]))),
            5
        );
        assert_eq!(exit_code(&Ok(Outcome::RestoreNeedsAdministrator)), 5);
        assert_eq!(exit_code(&Err("x".into())), 2);
    }

    #[test]
    fn no_mirror_is_its_own_outcome_even_when_the_file_is_lost() {
        assert_eq!(NO_MIRROR, "maknaed has published no mirror (it replaces the mirror after each change; if this persists, see maknae status); nothing was installed");
        for terminal in [true, false] {
            let fx = Fx::new();
            let r = fx.sync(false, "", terminal);
            assert!(matches!(r, Ok(Outcome::NoMirror)), "{r:?}");
            assert!(!fx.config_dir().join("bindings.yaml").exists());
        }
    }

    fn sync_pausing(
        fx: &Fx,
        terminal: bool,
        pause: &mut dyn FnMut(Duration),
    ) -> Result<Outcome, String> {
        sync(
            &fx.state_dir(),
            &fx.config_dir(),
            me(),
            false,
            Console {
                answer: &mut "".as_bytes(),
                terminal,
                out: &mut Vec::new(),
                pause,
                lookup: &no_accounts,
            },
        )
    }

    #[test]
    fn without_a_terminal_a_missing_mirror_is_awaited_for_two_seconds() {
        let fx = Fx::new();
        let mut paused = Vec::new();
        let r = sync_pausing(&fx, false, &mut |d| paused.push(d));
        assert!(matches!(r, Ok(Outcome::NoMirror)), "{r:?}");
        assert_eq!(paused, vec![Duration::from_millis(100); 20]);

        let mut paused = 0;
        let r = sync_pausing(&fx, true, &mut |_| paused += 1);
        assert!(matches!(r, Ok(Outcome::NoMirror)), "{r:?}");
        assert_eq!(paused, 0, "a terminal run does not wait");
    }

    #[test]
    fn a_mirror_published_during_the_wait_is_installed() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        let mut paused = 0;
        let r = sync_pausing(&fx, false, &mut |_| {
            paused += 1;
            if paused == 3 {
                fx.mirror(&mirror_over(BASE, LIVE, &[]));
            }
        });
        assert!(matches!(r, Ok(Outcome::Installed)), "{r:?}");
        assert_eq!(paused, 3);
        assert!(fx
            .read_config("bindings.yaml")
            .contains("    - uid: 4242\n"));
    }

    #[test]
    fn a_mirror_that_changes_while_the_prompt_waits_is_not_installed() {
        let next = mirror_over(BASE, LIVE, &[BindingEntry::Uid(4242)])
            .replace("# revision: 7", "# revision: 8");
        for body in [Some(next), None] {
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&mirror_over(BASE, LIVE, &[BindingEntry::Uid(4242)]));
            let mut answer: &[u8] = b"y\n";
            let mut prompt = RootEdits {
                path: fx.state_dir().join(MIRROR_FILE),
                body: body.clone(),
                mode: 0o600,
                edited: false,
                inner: &mut answer,
            };
            let r = sync(
                &fx.state_dir(),
                &fx.config_dir(),
                me(),
                false,
                Console {
                    answer: &mut prompt,
                    terminal: true,
                    out: &mut Vec::new(),
                    pause: &mut |_| {},
                    lookup: &no_accounts,
                },
            );
            assert!(prompt.edited);
            assert_eq!(exit_code(&r), 2, "{body:?}");
            assert_eq!(r.unwrap_err(), MIRROR_CHANGED, "{body:?}");
            assert_eq!(fx.read_config("bindings.yaml"), BASE);
        }
    }

    #[test]
    fn run_names_the_production_directories() {
        let src = include_str!("policy_sync.rs");
        let prod = &src[..src.find("\n#[cfg(test)]").unwrap()];
        assert!(
            prod.contains("sync(\n        Path::new(STATE_DIR),\n        Path::new(CONFIG_DIR),")
                || prod.contains("sync(Path::new(STATE_DIR), Path::new(CONFIG_DIR),")
        );
        assert!(prod.contains("pause: &mut std::thread::sleep,"));
        assert_eq!(
            (MIRROR_POLL, MIRROR_POLLS),
            (Duration::from_millis(100), 20)
        );
        assert_eq!(CONFIG_DIR, "/etc/maknae");
    }

    #[test]
    fn the_mirror_must_be_the_daemons_0600_single_link_file() {
        type Spoil = fn(&Fx, &Path);
        let cases: [(&str, Spoil); 3] = [
            ("mode 0644", |_, p| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap()
            }),
            ("hard link", |fx, p| {
                std::fs::hard_link(p, fx.state_dir().join("second")).unwrap()
            }),
            ("symlink", |fx, p| {
                std::fs::rename(p, fx.state_dir().join("real")).unwrap();
                std::os::unix::fs::symlink(fx.state_dir().join("real"), p).unwrap();
            }),
        ];
        for (what, spoil) in cases {
            let fx = Fx::new();
            fx.config("bindings.yaml", BASE);
            fx.mirror(&mirror_over(BASE, LIVE, &[]));
            let p = fx.state_dir().join(MIRROR_FILE);
            spoil(&fx, &p);
            let e = fx.sync(false, "", false).unwrap_err();
            assert!(
                e.starts_with(&format!("cannot read the mirror {}: ", p.display())),
                "{what}: {e}"
            );
            assert_eq!(fx.read_config("bindings.yaml"), BASE, "{what}");
        }
    }

    #[test]
    fn the_state_directory_must_be_the_daemons_and_private() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        std::fs::set_permissions(fx.state_dir(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let e = fx.sync(false, "", false).unwrap_err();
        assert!(
            e.starts_with(&format!(
                "cannot use the state directory {}: ",
                fx.state_dir().display()
            )),
            "{e}"
        );
        assert_eq!(fx.read_config("bindings.yaml"), BASE);
    }

    #[test]
    fn sync_refuses_unless_root() {
        assert_eq!(
            preflight(1000).unwrap_err(),
            "maknae policy sync must run as root: run `sudo maknae policy sync`"
        );
        assert!(preflight(0).is_ok());
    }

    #[test]
    fn run_as_a_non_root_caller_exits_refused() {
        assert_eq!(run(1000, false), ExitCode::from(2));
        assert_eq!(run(1000, true), ExitCode::from(2));
    }

    #[test]
    fn an_oversize_bindings_yaml_is_refused() {
        let fx = Fx::new();
        let mut big = String::from(BASE);
        big.push_str(&"#".repeat(MIRROR_MAX_BYTES as usize));
        big.push('\n');
        fx.config("bindings.yaml", &big);
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let e = fx.sync(false, "", false).unwrap_err();
        assert!(e.starts_with("cannot read "), "{e}");
        assert_eq!(fx.read_config("bindings.yaml"), big);
    }

    struct FailsOnceInstalled(PathBuf, Option<String>);

    impl std::io::Write for FailsOnceInstalled {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if std::fs::read_to_string(&self.0).ok() != self.1 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            Ok(b.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_closed_output_after_the_install_still_reports_it_installed() {
        for before in [Some(BASE), None] {
            let fx = Fx::new();
            if let Some(body) = before {
                fx.config("bindings.yaml", body);
            }
            fx.mirror(&mirror_over(BASE, LIVE, &[]));
            let mut out = FailsOnceInstalled(
                fx.config_dir().join("bindings.yaml"),
                before.map(str::to_string),
            );
            let r = fx.sync_with(me(), false, "", false, &mut out);
            assert_eq!(exit_code(&r), 0, "{before:?}: {r:?}");
            assert!(fx
                .read_config("bindings.yaml")
                .contains("    - uid: 4242\n"));
        }
    }

    #[test]
    fn every_owner_requirement_refuses_a_stranger() {
        type Pick = fn(&mut Owners, u32);
        type Expect = fn(&Fx) -> String;
        let cases: [(&str, Pick, Expect); 4] = [
            (
                "state_dir",
                |o, u| o.state_dir = u,
                |fx| {
                    format!(
                        "cannot use the state directory {}: ",
                        fx.state_dir().display()
                    )
                },
            ),
            (
                "mirror",
                |o, u| o.mirror = u,
                |fx| {
                    format!(
                        "cannot read the mirror {}: ",
                        fx.state_dir().join(MIRROR_FILE).display()
                    )
                },
            ),
            (
                "config_dir",
                |o, u| o.config_dir = u,
                |fx| format!("cannot use {}: ", fx.config_dir().display()),
            ),
            (
                "bindings",
                |o, u| o.bindings = u,
                |fx| {
                    format!(
                        "cannot read {}: ",
                        fx.config_dir().join("bindings.yaml").display()
                    )
                },
            ),
        ];
        for (what, pick, want) in cases {
            for present in [true, false] {
                if what == "bindings" && !present {
                    continue;
                }
                let fx = Fx::new();
                if present {
                    fx.config("bindings.yaml", BASE);
                }
                fx.mirror(&mirror_over(BASE, LIVE, &[]));
                let mut owners = me();
                pick(&mut owners, nix::unistd::geteuid().as_raw() + 1);
                let r = fx.sync_with(owners, false, "", false, &mut Vec::new());
                assert_eq!(exit_code(&r), 2, "{what} {present}: {r:?}");
                let e = r.unwrap_err();
                assert!(e.starts_with(&want(&fx)), "{what} {present}: {e}");
                let p = fx.config_dir().join("bindings.yaml");
                assert_eq!(p.exists(), present, "{what}");
                if present {
                    assert_eq!(fx.read_config("bindings.yaml"), BASE, "{what}");
                }
            }
        }
    }

    #[test]
    fn the_installed_file_takes_the_given_owner_and_group() {
        let (uid, egid) = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        let groups = std::process::Command::new("id").arg("-G").output().unwrap();
        let gid = String::from_utf8(groups.stdout)
            .unwrap()
            .split_whitespace()
            .filter_map(|g| g.parse::<u32>().ok())
            .find(|g| *g != egid && *g != uid);
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &[]));
        let mut owners = me();
        owners.file = FileOwner {
            uid,
            gid: gid.unwrap_or(egid),
        };
        let r = fx.sync_with(owners, false, "", false, &mut Vec::new());
        assert!(matches!(r, Ok(Outcome::Installed)), "{r:?}");
        let md = std::fs::symlink_metadata(fx.config_dir().join("bindings.yaml")).unwrap();
        assert_eq!(md.uid(), uid);
        match gid {
            Some(gid) => assert_eq!(md.gid(), gid),
            None => eprintln!(
                "skipped the gid leg: no supplementary group distinct from the egid and uid; the root run on the Linux hosts covers it"
            ),
        }
    }

    #[test]
    fn production_owns_the_state_side_by_maknae_and_the_config_side_by_root() {
        let o = production_owners(4101, 4202);
        assert_eq!(
            (o.state_dir, o.mirror, o.config_dir, o.bindings),
            (4101, 4101, 0, 0)
        );
        assert_eq!((o.file.uid, o.file.gid), (0, 4202));
    }

    #[test]
    fn errors_reach_the_terminal_escaped() {
        let fx = Fx::new();
        fx.config("bindings.yaml", BASE);
        fx.mirror(&mirror_over(BASE, LIVE, &[]).replace("  adversary:", "  \"x\\ey\":"));
        let r = fx.sync(false, "", false);
        assert!(r.as_ref().unwrap_err().contains('\u{1b}'), "{r:?}");
        let mut err = Vec::new();
        assert_eq!(finish(&r, &mut err), 2);
        let err = String::from_utf8(err).unwrap();
        assert!(
            err.starts_with("maknae: the mirror is not valid: "),
            "{err}"
        );
        assert!(err.contains("x\\u{1b}y"), "{err}");
        assert!(!err.contains('\u{1b}'), "{err}");
        assert_eq!(finish(&Ok(Outcome::Installed), &mut Vec::new()), 0);
        let mut quiet = Vec::new();
        finish(&Ok(Outcome::NothingToInstall), &mut quiet);
        assert!(quiet.is_empty());
        let mut said = Vec::new();
        assert_eq!(finish(&Ok(Outcome::NoMirror), &mut said), 4);
        assert_eq!(
            String::from_utf8(said).unwrap(),
            format!("maknae: {NO_MIRROR}\n")
        );
    }

    #[test]
    fn another_configuration_directory_is_refused_before_etc_is_opened() {
        let fx = Fx::new();
        std::fs::remove_dir(fx.config_dir()).unwrap();
        fx.mirror(&mirror_in("/opt/maknae/etc", BASE, LIVE, &[]));
        assert_eq!(
            fx.sync(false, "", false).unwrap_err(),
            "maknaed reads its configuration from /opt/maknae/etc, not /etc/maknae; policy sync installs only /etc/maknae/bindings.yaml"
        );
        assert!(!fx.config_dir().exists());
    }

    #[test]
    fn the_sync_units_ship_disabled() {
        let pkg = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging");
        let read = |p: &str| std::fs::read_to_string(format!("{pkg}/{p}")).unwrap();
        let spec = read("rpm/maknae.spec");
        let post = &spec[spec.find("\n%post\n").unwrap()..spec.find("\n%preun").unwrap()];
        assert!(
            !post.contains("maknae-policy-sync"),
            "%post never touches the sync units"
        );
        assert!(spec.contains("%systemd_preun maknaed.service maknae-egress.service maknae-egress.socket maknae-egress-control.socket maknae-proxy.service maknae-proxy-control.socket maknae-policy-sync.path maknae-policy-sync.service"));
        for f in [
            "deb/postinst",
            "rpm/maknae.spec",
            "macos/scripts/postinstall",
        ] {
            let t = read(f);
            for l in t.lines().filter(|l| l.contains("policy-sync")) {
                assert!(
                    !l.contains("systemctl enable")
                        && !l.contains("launchctl enable")
                        && !l.contains("bootstrap"),
                    "{f}: {l}"
                );
            }
        }
        assert!(
            !read("deb/postinst").contains("policy-sync"),
            "the deb postinst never names the sync units"
        );
        let scriptlet = |h: &str| {
            [
                "%pre",
                "%post",
                "%preun",
                "%postun",
                "%pretrans",
                "%posttrans",
                "%preuntrans",
                "%postuntrans",
            ]
            .contains(&h)
                || h.starts_with("%trigger")
                || h.starts_with("%filetrigger")
                || h.starts_with("%transfiletrigger")
        };
        let runner_sockets = [
            "if systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket; then",
            "echo \"maknae-launch: the runner sockets are not enabled: run systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket\" >&2",
            "if systemctl is-enabled --quiet \"$r.socket\" && ! systemctl is-enabled --quiet \"$r-relay.socket\"; then",
            "systemctl enable --now \"$r-relay.socket\" || echo \"maknae-launch: $r.socket is enabled but $r-relay.socket is not: run systemctl enable --now $r-relay.socket\" >&2",
        ];
        let runner_restore = "[ ! -e /var/lib/maknae-tool-run/sockets-enabled ] || systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket || echo \"maknae-launch: the runner sockets stay disabled: run systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket\" >&2";
        let mut section = "";
        let mut launch = false;
        for l in spec.lines() {
            let head = l.split_whitespace().next().unwrap_or("");
            if scriptlet(head) {
                launch = l.split_whitespace().eq([head, "-n", "maknae-launch"]);
            }
            if scriptlet(head)
                || [
                    "%description",
                    "%prep",
                    "%build",
                    "%install",
                    "%check",
                    "%files",
                    "%changelog",
                ]
                .contains(&head)
            {
                section = head;
            }
            if l.starts_with("%systemd_post ") {
                assert_eq!(
                    l, "%systemd_post maknae-first-start.service maknaed.service maknae-egress.service maknae-egress.socket maknae-proxy.service",
                    "maknae.spec {section}"
                );
            }
            let runner = launch
                && ((section == "%post" && runner_sockets.contains(&l.trim()))
                    || (section == "%preun" && l.trim() == runner_restore));
            if scriptlet(section) && !runner {
                assert!(
                    !(l.contains("systemctl") && (l.contains("enable") || l.contains("preset"))),
                    "maknae.spec {section}: {l}"
                );
            }
            if !l.contains("policy-sync") {
                continue;
            }
            let allowed = match section {
                "" => {
                    l.starts_with("Source1")
                        && l.as_bytes().get(7).is_some_and(|b| b.is_ascii_digit())
                        && l.as_bytes().get(8) == Some(&b':')
                }
                "%install" => l.starts_with("install "),
                "%files" => l.starts_with("%{_unitdir}/maknae-policy-sync."),
                "%preun" => l.starts_with("%systemd_preun "),
                "%postun" => l.starts_with("%systemd_postun "),
                _ => false,
            } && ![";", "&&", "||", "|", "`", "$("]
                .iter()
                .any(|c| l.contains(c));
            assert!(allowed, "maknae.spec {section}: {l}");
        }
        let postinstall = read("macos/scripts/postinstall");
        assert!(postinstall.contains("DISABLE_SYNC=false\n"));
        assert!(postinstall.contains(
            "SYNC_LABEL=\"io.maknae.policy-sync\"\nif [ \"$KIND\" = \"fresh\" ] || [ \"$SYNC_PLIST_EXISTED\" != \"true\" ]; then\n    DISABLE_SYNC=true\nfi\n"
        ));
        assert!(postinstall.contains(
            "SYNC_PLIST_EXISTED=\"$(sed -n 5p \"$KIND_FILE\" 2>/dev/null || echo false)\""
        ));
        assert!(postinstall
            .contains("[ \"$DISABLE_SYNC\" = false ] || launchctl disable \"system/$SYNC_LABEL\""));
        assert!(postinstall.contains(
            "[ \"$DISABLE_SYNC\" = false ] || verify \"launchctl disable $SYNC_LABEL\" disabled \"$(disabled_state \"$SYNC_LABEL\")\""
        ));
        let preinstall = read("macos/scripts/preinstall");
        assert!(preinstall.contains(
            "[ -e /Library/LaunchDaemons/io.maknae.policy-sync.plist ] && SYNC_PLIST_EXISTED=true"
        ));
        assert!(preinstall.contains(
            "\"$EGRESS_PLIST_EXISTED\" \"$SYNC_PLIST_EXISTED\" \"$PROXY_WAS_LOADED\" \"$PROXY_PLIST_EXISTED\" \\\n    > \"$RECEIPT_DIR/.install-kind\""
        ));
        let smoke = read("macos/smoke.sh");
        assert!(smoke.contains(
            "grep -A1 -xF 'if [ \"$KIND\" = \"fresh\" ] || [ \"$SYNC_PLIST_EXISTED\" != \"true\" ]; then'"
        ));
        assert!(read("deb/prerm")
            .contains("systemctl disable maknae-policy-sync.path maknae-policy-sync.service"));
        let unit = read("common/maknae-policy-sync.service");
        assert!(unit.contains("ExecStart=/bin/sh -c '/usr/bin/maknae policy sync; rc=$$?; case $$rc in 0) exec /usr/bin/systemctl reload maknaed.service ;; 3|4) exit 0 ;; *) exit $$rc ;; esac'"));
        assert!(!unit.contains("ExecStartPost"));
        assert!(read("macos/io.maknae.policy-sync.plist").contains("<string>/usr/local/bin/maknae policy sync; rc=$?; case $rc in 0) exec /bin/launchctl kill SIGHUP system/io.maknae.maknaed ;; 3|4) exit 0 ;; *) exit $rc ;; esac</string>"));
        assert_eq!(
            read("common/80-maknae.preset")
                .lines()
                .filter(|l| !l.starts_with('#') && !l.is_empty())
                .collect::<Vec<_>>(),
            [
                "enable maknae-first-start.service",
                "disable maknae-policy-sync.path",
                "disable maknae-policy-sync.service",
                "disable maknae-agent@.service",
                "disable maknae-agent-fence@.service",
            ]
        );
        let plist = read("macos/io.maknae.policy-sync.plist");
        assert!(plist.contains(
            "<key>StandardOutPath</key>\n  <string>/Library/Logs/maknae-policy-sync.log</string>"
        ));
        assert!(plist.contains(
            "<key>StandardErrorPath</key>\n  <string>/Library/Logs/maknae-policy-sync.log</string>"
        ));
        assert!(
            !plist.contains("/usr/local/var/log/"),
            "a root job writes no log where _maknae owns the directory"
        );
        for f in [
            "common/maknae-policy-sync.path",
            "common/maknae-policy-sync.service",
        ] {
            let t = read(f);
            assert!(
                !t.contains("StandardOutput=") && !t.contains("StandardError="),
                "{f}"
            );
        }
        assert!(read("deb/build-deb.sh").contains("usr/lib/systemd/system-preset/80-maknae.preset"));
        assert!(spec.contains("%{_presetdir}/80-maknae.preset"));
    }

    #[test]
    fn the_sync_units_reload_only_on_an_install_and_fail_on_a_refusal() {
        let pkg = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging");
        let read = |p: &str| std::fs::read_to_string(format!("{pkg}/{p}")).unwrap();
        let unit = read("common/maknae-policy-sync.service");
        let systemd = unit
            .lines()
            .find_map(|l| l.strip_prefix("ExecStart=/bin/sh -c '"))
            .unwrap()
            .strip_suffix('\'')
            .unwrap()
            .replace("$$", "$")
            .replace("/usr/bin/maknae policy sync", "(exit $RC)")
            .replace("exec /usr/bin/systemctl reload maknaed.service", "exit 99");
        let plist = read("macos/io.maknae.policy-sync.plist");
        let launchd = plist[plist.find("/usr/local/bin/maknae policy sync").unwrap()..]
            .split("</string>")
            .next()
            .unwrap()
            .replace("/usr/local/bin/maknae policy sync", "(exit $RC)")
            .replace(
                "exec /bin/launchctl kill SIGHUP system/io.maknae.maknaed",
                "exit 99",
            );
        for script in [systemd, launchd] {
            for (rc, want) in [(0, 99), (1, 1), (2, 2), (3, 0), (4, 0), (5, 5)] {
                let got = std::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg(&script)
                    .env("RC", rc.to_string())
                    .status()
                    .unwrap()
                    .code();
                assert_eq!(got, Some(want), "{script}: {rc}");
            }
        }
    }

    #[test]
    fn systemd_may_read_the_mirror_and_create_state_subdirectories_and_nothing_else_in_state() {
        let te = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/common/maknae.te"
        ))
        .unwrap();
        let init_on_state: Vec<_> = te
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#') && l.contains("init_t") && l.contains("maknae_state_t"))
            .collect();
        assert_eq!(
            init_on_state,
            [
                "allow init_t maknae_state_t:dir { write add_name create setattr };",
                "allow init_t maknae_state_t:file read;",
            ]
        );
        let unit = include_str!("../../../packaging/common/maknaed.service");
        let state: Vec<_> = unit
            .lines()
            .filter_map(|l| l.trim().strip_prefix("StateDirectory="))
            .collect();
        assert_eq!(state.len(), 1);
        let nested: Vec<_> = state[0]
            .split_whitespace()
            .filter(|d| d.contains('/'))
            .collect();
        assert!(!nested.is_empty());
        assert!(
            nested.iter().all(|d| d.starts_with("maknae/")),
            "{nested:?}"
        );
        let fc = include_str!("../../../packaging/common/maknae.fc");
        let state_fc: Vec<Vec<&str>> = fc
            .lines()
            .map(|l| l.split_whitespace().collect())
            .filter(|f: &Vec<&str>| f.first().is_some_and(|p| p.starts_with("/var/lib/maknae")))
            .collect();
        assert_eq!(
            state_fc,
            [
                vec![
                    "/var/lib/maknae(/.*)?",
                    "gen_context(system_u:object_r:maknae_state_t,s0)"
                ],
                vec![
                    "/var/lib/maknae-agents",
                    "-d",
                    "gen_context(system_u:object_r:maknae_agent_homes_root_t,s0)"
                ],
                vec![
                    "/var/lib/maknae-agents/.*",
                    "gen_context(system_u:object_r:maknae_agent_home_t,s0)"
                ],
            ]
        );
        assert!(te
            .lines()
            .any(|l| l == "neverallow maknae_egress_t maknae_state_t:{ dir file } *;"));
    }

    #[test]
    fn kernel_gid_is_the_maknae_daemon_group_or_a_refusal() {
        match nix::unistd::Group::from_name("_maknae").unwrap() {
            Some(g) => assert_eq!(kernel_gid(), Ok(g.gid.as_raw())),
            None => assert_eq!(
                kernel_gid(),
                Err("no such group: _maknae; is maknae installed?".to_string())
            ),
        }
    }
}
