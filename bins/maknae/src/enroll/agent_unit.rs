//! The Agent Daemon's systemd instance: the drop-in that binds `maknae-agent@<id>`
//! to its account, and the `systemctl` calls that start and stop it.
// Only Linux enrollment calls the systemd half; its tests run on both lanes.
#![cfg_attr(target_os = "macos", allow(dead_code))]
use super::agent::{io_error, is_not_found};
use super::agent_access::Run;
use super::agent_fence;
use super::artifact_table;
use super::EnrollError;
use maknae_config::FenceInputs;
use maknae_io::program::Program;
use maknae_vault::agent_enroll::AgentId;
use std::path::Path;

pub(crate) const UNIT_DIR: &str = "/etc/systemd/system";
pub(crate) const DROP_IN_FILE: &str = "account.conf";
pub(crate) const LAUNCH_TEMPLATE: &str = "/usr/lib/systemd/system/maknae-launch@.service";
pub(crate) const LAUNCH_DROP_IN_FILE: &str = "maknae-launch.conf";
pub(crate) const HELPER_DROP_IN_FILE: &str = "maknae-agent.conf";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServiceAccount {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// Only ever a value [`maknae_io::unit_safe_home`] returned.
    pub home: String,
}

pub(crate) fn unit_name(agent: &AgentId) -> String {
    format!("maknae-agent@{}.service", agent.as_str())
}

pub(crate) fn drop_in_dir(agent: &AgentId) -> String {
    format!("{}.d", unit_name(agent))
}

/// The name the agent's seal key is sealed under and its drop-in loads.
pub(crate) fn seal_key_cred_name(agent: &AgentId) -> String {
    format!("agent-{}-seal-key", agent.as_str())
}

/// The `LoadCredentialEncrypted=` line of `holder`'s sealed identity key.
fn identity_credential(holder: artifact_table::Component) -> String {
    let key = artifact_table::SealedKey::Identity(holder);
    format!(
        "LoadCredentialEncrypted={}:{}\n",
        key.cred_name(),
        key.credential_path().display()
    )
}

pub(crate) fn drop_in(agent: &AgentId, account: &ServiceAccount) -> String {
    let seal_key = artifact_table::agent_seal_rows(agent)
        .into_iter()
        .find(|a| a.content == artifact_table::ContentKind::SealedAgentSealKey)
        .expect("agent_seal_rows emits the custody row");
    format!(
        "[Service]\nUser={}\nGroup={}\nSupplementaryGroups={}\nReadWritePaths={}\nLoadCredentialEncrypted={}:{}\n{}",
        account.uid,
        account.gid,
        maknae_io::MAKNAE_AGENTS_GROUP,
        account.home,
        seal_key_cred_name(agent),
        seal_key.path.display(),
        identity_credential(artifact_table::Component::Agent(agent.clone()))
    )
}

pub(crate) fn launch_unit_name(uid: u32) -> String {
    format!("maknae-launch@{uid}.service")
}

pub(crate) fn launch_drop_in_dir(uid: u32) -> String {
    format!("{}.d", launch_unit_name(uid))
}

pub(crate) fn agent_wants_launch(uid: u32) -> String {
    let unit = launch_unit_name(uid);
    format!(
        "[Unit]\nWants={unit} maknae-launch-order@{uid}.socket maknae-launch-relay@{uid}.socket\nAfter={unit}\n"
    )
}

pub(crate) fn launch_binds_agent(agent: &AgentId, home: &str) -> String {
    let id = agent.as_str();
    format!(
        "[Unit]\nBindsTo={}\nRequires=maknae-agent-fence@{id}.service\nAfter=maknae-agent-fence@{id}.service\nStartLimitIntervalSec=600\nStartLimitBurst=5\n\n[Service]\nRestart=always\nRestartSec=10s\nReadWritePaths={home}\nEnvironment=\"MAKNAE_LAUNCH_FLAGS=--no-idle-exit --agent {id}\"\n{}",
        unit_name(agent),
        identity_credential(artifact_table::Component::Helper(agent.clone()))
    )
}

pub(crate) fn launch_installed(probe: std::io::Result<bool>) -> bool {
    !matches!(probe, Ok(false))
}

/// Whether an agent's launch helper runs: only in `runtime.mode: rootless`, where the kernel
/// orders it; in rootful mode the root runner launches and the helper unit is unbound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelperUnit {
    Absent,
    Rootful,
    Rootless,
}

pub(crate) fn helper_unit(installed: bool, mode: maknae_config::RuntimeMode) -> HelperUnit {
    match (installed, mode) {
        (false, _) => HelperUnit::Absent,
        (true, maknae_config::RuntimeMode::Rootful) => HelperUnit::Rootful,
        (true, maknae_config::RuntimeMode::Rootless) => HelperUnit::Rootless,
    }
}

/// The helper uids whose drop-ins were removed and whose units are to be stopped.
pub(crate) fn place_launch_drop_ins(
    units: &maknae_io::Anchor,
    root: u32,
    helper: HelperUnit,
    agent: &AgentId,
    uid: u32,
    home: &str,
    write: &mut dyn FnMut(&str, &str, &str) -> Result<(), EnrollError>,
) -> Result<Vec<u32>, EnrollError> {
    match helper {
        HelperUnit::Absent => {
            remove_launch_drop_ins(units, root, agent, Some(uid))?;
            return Ok(Vec::new());
        }
        HelperUnit::Rootful => {
            let bound = bound_uids(units, root, agent, Some(uid))?;
            remove_launch_drop_ins(units, root, agent, Some(uid))?;
            return Ok(bound);
        }
        HelperUnit::Rootless => {}
    }
    let stale: Vec<u32> = launch_uids(units, root, agent)?
        .into_iter()
        .filter(|u| *u != uid)
        .collect();
    for old in &stale {
        remove_helper_drop_in(units, *old)?;
    }
    write(
        &drop_in_dir(agent),
        LAUNCH_DROP_IN_FILE,
        &agent_wants_launch(uid),
    )?;
    write(
        &launch_drop_in_dir(uid),
        HELPER_DROP_IN_FILE,
        &launch_binds_agent(agent, home),
    )?;
    Ok(stale)
}

const HELPER_DROP_IN_MAX: u64 = 4096;

fn binds(
    units: &maknae_io::Anchor,
    root: u32,
    rel: &Path,
    agent: &AgentId,
) -> Result<bool, EnrollError> {
    let target = maknae_io::TargetRequired {
        owner: Some(root),
        mode_mask: Some(0o022),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(HELPER_DROP_IN_MAX),
    };
    let bytes = match units.read(rel, None, target) {
        Ok(o) => o.value,
        Err(e) if is_not_found(&e) => return Ok(false),
        Err(e) => return Err(io_error(&Path::new(UNIT_DIR).join(rel), e)),
    };
    let want = format!("BindsTo={}", unit_name(agent));
    Ok(String::from_utf8_lossy(&bytes).lines().any(|l| l == want))
}

pub(crate) fn launch_uids(
    units: &maknae_io::Anchor,
    root: u32,
    agent: &AgentId,
) -> Result<Vec<u32>, EnrollError> {
    let mut found = Vec::new();
    let entries = units
        .enumerate(Path::new(""), None)
        .map_err(|e| io_error(Path::new(UNIT_DIR), e))?
        .value;
    for e in entries {
        if e.kind != maknae_io::Kind::Dir {
            continue;
        }
        let Some(uid) = e
            .name
            .to_str()
            .and_then(|n| n.strip_prefix("maknae-launch@"))
            .and_then(|n| n.strip_suffix(".service.d"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if binds(
            units,
            root,
            &Path::new(&launch_drop_in_dir(uid)).join(HELPER_DROP_IN_FILE),
            agent,
        )? {
            found.push(uid);
        }
    }
    found.sort_unstable();
    Ok(found)
}

fn remove_present(units: &maknae_io::Anchor, rel: &Path) -> Result<(), EnrollError> {
    match units.remove(rel, None) {
        Ok(_) => Ok(()),
        Err(e) if is_not_found(&e) => Ok(()),
        Err(e) => Err(io_error(&Path::new(UNIT_DIR).join(rel), e)),
    }
}

pub(crate) fn remove_launch_drop_ins(
    units: &maknae_io::Anchor,
    root: u32,
    agent: &AgentId,
    uid: Option<u32>,
) -> Result<(), EnrollError> {
    remove_present(
        units,
        &Path::new(&drop_in_dir(agent)).join(LAUNCH_DROP_IN_FILE),
    )?;
    for uid in bound_uids(units, root, agent, uid)? {
        remove_helper_drop_in(units, uid)?;
    }
    Ok(())
}

fn bound_uids(
    units: &maknae_io::Anchor,
    root: u32,
    agent: &AgentId,
    known: Option<u32>,
) -> Result<Vec<u32>, EnrollError> {
    let mut uids = launch_uids(units, root, agent)?;
    uids.extend(known);
    uids.sort_unstable();
    uids.dedup();
    Ok(uids)
}

fn remove_helper_drop_in(units: &maknae_io::Anchor, uid: u32) -> Result<(), EnrollError> {
    let dir = launch_drop_in_dir(uid);
    remove_present(units, &Path::new(&dir).join(HELPER_DROP_IN_FILE))?;
    remove_if_empty(units, &dir)
}

fn remove_if_empty(units: &maknae_io::Anchor, dir: &str) -> Result<(), EnrollError> {
    units
        .remove_empty_dir(std::ffi::OsStr::new(dir))
        .map(drop)
        .map_err(|e| io_error(&Path::new(UNIT_DIR).join(dir), e))
}

pub(crate) fn remove_drop_in(
    units: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<(), EnrollError> {
    let rel = Path::new(&drop_in_dir(agent)).join(DROP_IN_FILE);
    match units.remove(&rel, None) {
        Ok(_) => Ok(()),
        Err(e) if is_not_found(&e) => Ok(()),
        Err(e) => Err(io_error(&Path::new(UNIT_DIR).join(&rel), e)),
    }
}

pub(crate) fn systemctl(r: &dyn Run, args: &[&str]) -> Result<(), EnrollError> {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let program = format!("{} {}", Program::Systemctl, args.join(" "));
    match r.run(Program::Systemctl, &args) {
        Ok(out) if out.ok => Ok(()),
        Ok(out) => Err(EnrollError::Command {
            program,
            detail: out.stderr,
        }),
        Err(detail) => Err(EnrollError::Command { program, detail }),
    }
}

pub(crate) fn start(
    r: &dyn Run,
    agent: &AgentId,
    fence: &FenceInputs,
    helper: Option<u32>,
    write: impl FnOnce() -> Result<Vec<u32>, EnrollError>,
) -> Result<(), EnrollError> {
    let unit = unit_name(agent);
    let stale = write()?;
    systemctl(r, &["daemon-reload"])?;
    if !stale.is_empty() {
        let stale: Vec<String> = stale.into_iter().map(launch_unit_name).collect();
        let mut stop = vec!["stop"];
        stop.extend(stale.iter().map(String::as_str));
        systemctl(r, &stop)?;
    }
    agent_fence::place(r, fence)?;
    systemctl(r, &["enable", &unit])?;
    let helper = helper.map(launch_unit_name);
    let mut reset = vec!["reset-failed", unit.as_str()];
    reset.extend(helper.as_deref());
    systemctl(r, &reset)?;
    systemctl(r, &["restart", &unit])
}

pub(crate) const UNENROLLED_ACCOUNT: &str = "maknae-agent-unenrolled";

/// The template's `User=`: an account of that name would let an instance with no
/// drop-in start as it.
pub(crate) fn require_no_unenrolled_account(exists: bool) -> Result<(), EnrollError> {
    if !exists {
        return Ok(());
    }
    Err(EnrollError::State(format!(
        "an account named {UNENROLLED_ACCOUNT} exists, so an Agent Daemon instance without its drop-in would run as it; delete that account and enroll again"
    )))
}

pub(crate) use maknae_io::SELINUX_ENFORCE;

pub(crate) fn selinux_may_be_on(enforce: std::io::Result<bool>) -> bool {
    !matches!(enforce, Ok(false))
}
pub(crate) const SELINUX_POLICY_PACKAGE: &str =
    "/usr/share/selinux/packages/targeted/maknae.pp.bz2";
pub(crate) const AGENT_HOME_TYPE: &str = "maknae_agent_home_t";

/// A host that ships the Maknae policy but does not enforce it would run the
/// agent unconfined.
pub(crate) fn require_selinux_enforcing(
    policy_host: bool,
    enforce: Option<&str>,
) -> Result<(), EnrollError> {
    if !policy_host || enforce.map(str::trim) == Some("1") {
        return Ok(());
    }
    Err(EnrollError::State(format!(
        "SELinux is not enforcing ({SELINUX_ENFORCE} does not read 1), so the Agent Daemon would run unconfined; run setenforce 1, set SELINUX=enforcing in /etc/selinux/config, and enroll again"
    )))
}

/// `maknae_agentd_t` writes files only in `maknae_agent_home_t`; a home of another type
/// would leave an instance that starts and cannot write.
pub(crate) fn selinux_home_check(
    r: &dyn Run,
    account: &str,
    home: &str,
) -> Result<(), EnrollError> {
    let args = vec!["--format=%C".to_string(), home.to_string()];
    let program = format!("{} --format=%C {home}", Program::Stat);
    let label = match r.run(Program::Stat, &args) {
        Ok(out) if out.ok => out.stdout,
        Ok(out) => {
            return Err(EnrollError::Command {
                program,
                detail: out.stderr,
            })
        }
        Err(detail) => return Err(EnrollError::Command { program, detail }),
    };
    let label = label.trim();
    if label.split(':').nth(2) == Some(AGENT_HOME_TYPE) {
        return Ok(());
    }
    Err(EnrollError::Owner(format!(
        "account {account}: its home {home:?} is labelled {label:?}, not {AGENT_HOME_TYPE}, so the Agent Daemon could not write it; put the home under /var/lib/maknae-agents and run restorecon -RF {home}"
    )))
}

pub(crate) fn stop(
    r: &dyn Run,
    agent: &AgentId,
    helpers: &[u32],
    remove: impl FnOnce() -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    let unit = unit_name(agent);
    let helpers: Vec<String> = helpers.iter().copied().map(launch_unit_name).collect();
    let mut units = vec!["stop", unit.as_str()];
    units.extend(helpers.iter().map(String::as_str));
    systemctl(r, &units)?;
    systemctl(r, &["disable", &unit])?;
    remove()?;
    systemctl(r, &["daemon-reload"])
}

pub(crate) fn remove_instance(
    r: &dyn Run,
    units: &maknae_io::Anchor,
    root: u32,
    agent: &AgentId,
    owner: Option<u32>,
    installed: bool,
    withdraw: impl FnOnce() -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    let uids = bound_uids(units, root, agent, owner)?;
    let helpers = if installed { uids.as_slice() } else { &[] };
    stop(r, agent, helpers, || {
        remove_drop_in(units, agent)?;
        remove_launch_drop_ins(units, root, agent, owner)?;
        remove_if_empty(units, &drop_in_dir(agent))?;
        withdraw()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::super::agent_access::Ran;
    use super::*;
    use std::cell::RefCell;

    const UNIT: &str = include_str!("../../../../packaging/common/maknae-agent@.service");
    const FENCE: &str = include_str!("../../../../packaging/common/maknae-agent-fence@.service");
    const CONTROL: &str = include_str!("../../../../packaging/deb/control");
    const PRESET: &str = include_str!("../../../../packaging/common/80-maknae.preset");

    fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    #[derive(Default)]
    struct Recorder {
        log: RefCell<Vec<String>>,
        refuse: Option<&'static str>,
    }

    impl Run for Recorder {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            let line = format!("{program} {}", args.join(" "));
            self.log.borrow_mut().push(line.clone());
            let ok = self.refuse != Some(args[0].as_str());
            Ok(Ran {
                ok,
                code: Some(if ok { 0 } else { 1 }),
                stdout: String::new(),
                stderr: if ok {
                    String::new()
                } else {
                    format!("{line} refused")
                },
            })
        }
    }

    fn service_lines() -> Vec<&'static str> {
        let mut in_service = false;
        let mut out = Vec::new();
        for l in UNIT.lines().map(str::trim) {
            if l.starts_with('[') {
                in_service = l == "[Service]";
            } else if in_service && !l.is_empty() && !l.starts_with('#') {
                out.push(l);
            }
        }
        out
    }

    fn section_lines(section: &str) -> Vec<&'static str> {
        let mut inside = false;
        let mut out = Vec::new();
        for l in UNIT.lines().map(str::trim) {
            if l.starts_with('[') {
                inside = l == section;
            } else if inside && !l.is_empty() && !l.starts_with('#') {
                out.push(l);
            }
        }
        out
    }

    fn the_one(lines: &[&'static str], key: &str) -> &'static str {
        let found: Vec<&str> = lines
            .iter()
            .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .collect();
        assert_eq!(found.len(), 1, "{key}= appears {} times", found.len());
        found[0]
    }

    const UNENROLLED: &str = UNENROLLED_ACCOUNT;

    #[test]
    fn the_unit_runs_the_agent_daemon_on_its_own_sealed_credential() {
        let lines = service_lines();
        for (key, want) in [
            ("ExecStart", "/usr/bin/maknae-agentd %i"),
            ("User", UNENROLLED),
            (
                "LoadCredentialEncrypted",
                "maknae-agent-secret-id:/etc/maknae/private/agent-%i-secret-id.cred",
            ),
            ("PrivateTmp", "yes"),
            ("ProtectHome", "read-only"),
            ("ProtectSystem", "strict"),
            ("NoNewPrivileges", "yes"),
            ("LimitCORE", "0"),
            ("CapabilityBoundingSet", ""),
            ("Restart", "on-failure"),
            ("RestartPreventExitStatus", "2"),
            (
                "RestrictAddressFamilies",
                "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            ),
        ] {
            assert_eq!(the_one(&lines, key), want, "{key}");
        }
        the_one(&lines, "TimeoutStopSec");
        for owned_by_the_drop_in in ["Group=", "SupplementaryGroups=", "ReadWritePaths="] {
            assert!(
                !lines.iter().any(|l| l.starts_with(owned_by_the_drop_in)),
                "{owned_by_the_drop_in} belongs to the drop-in"
            );
        }
    }

    /// systemd fails an instance whose `User=` does not resolve (217/USER) before
    /// exec, so an instance without its drop-in never runs as root.
    #[test]
    fn no_package_creates_the_unenrolled_sentinel_account() {
        for (name, text) in [
            (
                "maknae.sysusers",
                include_str!("../../../../packaging/common/maknae.sysusers"),
            ),
            (
                "maknae.spec",
                include_str!("../../../../packaging/rpm/maknae.spec"),
            ),
            (
                "postinst",
                include_str!("../../../../packaging/deb/postinst"),
            ),
            (
                "build-deb.sh",
                include_str!("../../../../packaging/deb/build-deb.sh"),
            ),
        ] {
            assert!(!text.contains(UNENROLLED), "{name} names {UNENROLLED}");
        }
        assert!(!drop_in(&hobi(), &account()).contains(UNENROLLED));
        assert!(drop_in(&hobi(), &account()).contains("\nUser=990\n"));
    }

    #[test]
    fn repeated_failures_stop_the_instance_within_minutes() {
        let unit = section_lines("[Unit]");
        let interval: u64 = the_one(&unit, "StartLimitIntervalSec").parse().unwrap();
        let burst: u64 = the_one(&unit, "StartLimitBurst").parse().unwrap();
        let restart_sec: u64 = the_one(&service_lines(), "RestartSec")
            .trim_end_matches('s')
            .parse()
            .unwrap();
        assert_eq!((interval, burst), (300, 10));
        assert!(burst * restart_sec < interval, "the limit never trips");
        for key in ["StartLimitIntervalSec=", "StartLimitBurst="] {
            assert!(!service_lines().iter().any(|l| l.starts_with(key)), "{key}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_units_credential_is_the_file_enroll_seals() {
        let line = service_lines()
            .into_iter()
            .find_map(|l| l.strip_prefix("LoadCredentialEncrypted="))
            .unwrap();
        let (name, path) = line.split_once(':').unwrap();
        assert_eq!(name, maknae_vault::agent_enroll::AGENT_CREDENTIAL_NAME);
        assert_eq!(
            Path::new(&path.replace("%i", "hobi")),
            super::super::agent::cred_path(&hobi())
        );
    }

    fn lines_of(text: &'static str, section: &str, key: &str) -> Vec<&'static str> {
        let mut inside = false;
        let mut out = Vec::new();
        for l in text.lines().map(str::trim) {
            if l.starts_with('[') {
                inside = l == section;
            } else if inside {
                if let Some(v) = l.strip_prefix(key).and_then(|v| v.strip_prefix('=')) {
                    out.push(v);
                }
            }
        }
        out
    }

    #[test]
    fn the_fence_template_fails_without_its_drop_in() {
        assert_eq!(
            lines_of(FENCE, "[Service]", "ExecStart"),
            ["/usr/bin/false"]
        );
        assert_eq!(lines_of(FENCE, "[Service]", "Type"), ["oneshot"]);
        assert_eq!(lines_of(FENCE, "[Service]", "RemainAfterExit"), ["yes"]);
        assert!(!FENCE.contains("%I"));
    }

    #[test]
    fn the_fence_has_no_exec_stop() {
        for key in ["ExecStop", "ExecStopPost"] {
            assert!(lines_of(FENCE, "[Service]", key).is_empty(), "{key}");
        }
    }

    #[test]
    fn the_fence_follows_nftables_stop_restart_and_reload() {
        assert_eq!(
            lines_of(FENCE, "[Unit]", "After"),
            ["nftables.service firewalld.service"]
        );
        assert_eq!(
            lines_of(FENCE, "[Unit]", "Before"),
            ["maknae-agent@%i.service"]
        );
        assert_eq!(lines_of(FENCE, "[Unit]", "PartOf"), ["nftables.service"]);
        assert_eq!(
            lines_of(FENCE, "[Unit]", "ReloadPropagatedFrom"),
            ["nftables.service"]
        );
        assert_eq!(
            lines_of(FENCE, "[Install]", "WantedBy"),
            ["multi-user.target nftables.service"]
        );
        assert!(!FENCE.contains("PartOf=nftables.service firewalld"));
        assert_eq!(FENCE.matches("firewalld").count(), 1);
    }

    #[test]
    fn the_agent_unit_requires_and_follows_its_fence() {
        assert_eq!(
            lines_of(UNIT, "[Unit]", "Requires"),
            ["maknae-first-start.service maknae-agent-fence@%i.service"]
        );
        let after = lines_of(UNIT, "[Unit]", "After");
        assert_eq!(after.len(), 1);
        for unit in [
            "maknae-first-start.service",
            "maknae-agent-fence@%i.service",
        ] {
            assert!(after[0].split(' ').any(|u| u == unit), "{unit}");
        }
    }

    #[test]
    fn the_package_enables_no_fence_instance_and_both_packages_need_nftables_and_pgrep() {
        assert!(PRESET
            .lines()
            .any(|l| l.trim() == "disable maknae-agent-fence@.service"));
        for need in ["nftables", "procps-ng"] {
            assert!(
                SPEC.lines()
                    .any(|l| l.trim() == format!("Requires:       {need}")),
                "{need}"
            );
        }
        let depends = CONTROL
            .lines()
            .find_map(|l| l.strip_prefix("Depends: "))
            .unwrap();
        for need in ["nftables", "procps"] {
            assert!(depends.split(", ").any(|d| d == need), "{need}");
        }
    }

    #[test]
    fn the_package_enables_no_agent_instance() {
        let install: Vec<&str> = UNIT
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != "[Install]")
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        assert_eq!(install, ["[Install]", "WantedBy=multi-user.target"]);
        for l in PRESET.lines().map(str::trim) {
            assert!(
                !(l.starts_with("enable") && l.contains("maknae-agent")),
                "the preset enables an agent: {l}"
            );
        }
        assert!(PRESET
            .lines()
            .any(|l| l.trim() == "disable maknae-agent@.service"));
    }

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    const HOME: &str = "/home/hobi-svc";

    fn account() -> ServiceAccount {
        ServiceAccount {
            name: "hobi-svc".into(),
            uid: 990,
            gid: 991,
            home: "/home/hobi-svc".into(),
        }
    }

    #[test]
    fn the_drop_in_binds_the_instance_to_the_enrolled_uid_and_its_home() {
        assert_eq!(
            drop_in(&hobi(), &account()),
            "[Service]\nUser=990\nGroup=991\nSupplementaryGroups=maknae-agents\nReadWritePaths=/home/hobi-svc\nLoadCredentialEncrypted=agent-hobi-seal-key:/etc/maknae/private/agent-hobi-seal-key.cred\nLoadCredentialEncrypted=maknae-agent-identity-key:/etc/maknae/private/agent-hobi-identity-key.cred\n"
        );
        assert_eq!(unit_name(&hobi()), "maknae-agent@hobi.service");
        assert_eq!(drop_in_dir(&hobi()), "maknae-agent@hobi.service.d");
    }

    use super::super::agent_fence::tests::{inputs, listing, Nft};

    fn fenced() -> Nft {
        Nft::serving(listing(&inputs()))
    }

    #[test]
    fn enroll_loads_and_reads_back_the_fence_before_starting_the_agent() {
        let r = fenced();
        start(&r, &hobi(), &inputs(), None, || {
            r.log.borrow_mut().push("write".into());
            Ok(vec![])
        })
        .unwrap();
        assert_eq!(
            *r.log.borrow(),
            [
                "write",
                "/usr/bin/systemctl daemon-reload",
                "/usr/bin/systemctl enable maknae-agent-fence@hobi.service",
                "/usr/bin/systemctl reload-or-restart maknae-agent-fence@hobi.service",
                "/usr/sbin/nft -nn list table inet maknae_agent_990",
                "/usr/bin/systemctl enable maknae-agent@hobi.service",
                "/usr/bin/systemctl reset-failed maknae-agent@hobi.service",
                "/usr/bin/systemctl restart maknae-agent@hobi.service",
            ]
        );
    }

    #[test]
    fn enroll_reloads_the_fence_and_never_restarts_it() {
        let r = fenced();
        start(&r, &hobi(), &inputs(), None, || Ok(vec![])).unwrap();
        let fence: Vec<String> = r
            .log
            .borrow()
            .iter()
            .filter(|l| l.contains("maknae-agent-fence@"))
            .cloned()
            .collect();
        assert_eq!(
            fence,
            [
                "/usr/bin/systemctl enable maknae-agent-fence@hobi.service",
                "/usr/bin/systemctl reload-or-restart maknae-agent-fence@hobi.service",
            ]
        );
    }

    fn agent_started(r: &Nft) -> bool {
        r.log
            .borrow()
            .iter()
            .any(|l| l.contains("maknae-agent@hobi.service"))
    }

    #[test]
    fn a_fence_that_fails_to_load_never_starts_the_agent() {
        let r = Nft {
            refuse: Some("/usr/bin/systemctl reload-or-restart"),
            ..fenced()
        };
        let e = start(&r, &hobi(), &inputs(), None, || Ok(vec![])).unwrap_err();
        assert!(
            matches!(&e, EnrollError::Command { program, .. }
                if program == "/usr/bin/systemctl reload-or-restart maknae-agent-fence@hobi.service"),
            "{e:?}"
        );
        assert!(!agent_started(&r));
        assert!(!r.log.borrow().iter().any(|l| l.contains("nft")));
    }

    #[test]
    fn a_read_back_without_the_drop_rule_refuses() {
        let r = Nft::serving(
            listing(&inputs())
                .lines()
                .filter(|l| !l.contains("drop"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        let e = start(&r, &hobi(), &inputs(), None, || Ok(vec![])).unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m) if m.contains("maknae_agent_990")),
            "{e:?}"
        );
        assert!(!agent_started(&r));
    }

    #[test]
    fn a_failed_write_or_call_stops_the_start_there() {
        let r = fenced();
        let e = start(&r, &hobi(), &inputs(), None, || {
            Err(EnrollError::State("write failed".into()))
        })
        .unwrap_err();
        assert!(matches!(e, EnrollError::State(m) if m == "write failed"));
        assert!(r.log.borrow().is_empty());

        let r = Nft {
            refuse: Some("/usr/bin/systemctl enable maknae-agent@"),
            ..fenced()
        };
        let e = start(&r, &hobi(), &inputs(), None, || Ok(vec![])).unwrap_err();
        assert!(
            matches!(&e, EnrollError::Command { program, detail }
                if program == "/usr/bin/systemctl enable maknae-agent@hobi.service"
                    && detail.contains("refused")),
            "{e:?}"
        );
        assert_eq!(r.log.borrow().len(), 5);
    }

    #[test]
    fn stop_disables_the_instance_before_removing_its_drop_in_and_leaves_the_fence() {
        let r = Recorder::default();
        stop(&r, &hobi(), &[], || {
            r.log.borrow_mut().push("remove".into());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            *r.log.borrow(),
            [
                "/usr/bin/systemctl stop maknae-agent@hobi.service",
                "/usr/bin/systemctl disable maknae-agent@hobi.service",
                "remove",
                "/usr/bin/systemctl daemon-reload",
            ]
        );
    }

    #[test]
    fn the_agent_wants_its_helper() {
        assert_eq!(
            agent_wants_launch(990),
            "[Unit]\nWants=maknae-launch@990.service maknae-launch-order@990.socket maknae-launch-relay@990.socket\nAfter=maknae-launch@990.service\n"
        );
        assert_eq!(launch_unit_name(990), "maknae-launch@990.service");
        assert_eq!(LAUNCH_DROP_IN_FILE, "maknae-launch.conf");
        assert_eq!(HELPER_DROP_IN_FILE, "maknae-agent.conf");
        assert_eq!(
            LAUNCH_TEMPLATE,
            "/usr/lib/systemd/system/maknae-launch@.service"
        );
    }

    #[test]
    fn the_helper_is_bound_to_the_agent_after_its_fence_and_never_idles_out() {
        let d = launch_binds_agent(&hobi(), "/home/hobi-svc");
        for line in [
            "BindsTo=maknae-agent@hobi.service",
            "Requires=maknae-agent-fence@hobi.service",
            "After=maknae-agent-fence@hobi.service",
            "Restart=always",
            "StartLimitBurst=5",
            "Environment=\"MAKNAE_LAUNCH_FLAGS=--no-idle-exit --agent hobi\"",
            "LoadCredentialEncrypted=maknae-helper-identity-key:/etc/maknae/private/helper-hobi-identity-key.cred",
        ] {
            assert!(d.contains(line), "{line}");
        }
        assert_eq!(
            d,
            "[Unit]\nBindsTo=maknae-agent@hobi.service\nRequires=maknae-agent-fence@hobi.service\nAfter=maknae-agent-fence@hobi.service\nStartLimitIntervalSec=600\nStartLimitBurst=5\n\n[Service]\nRestart=always\nRestartSec=10s\nReadWritePaths=/home/hobi-svc\nEnvironment=\"MAKNAE_LAUNCH_FLAGS=--no-idle-exit --agent hobi\"\nLoadCredentialEncrypted=maknae-helper-identity-key:/etc/maknae/private/helper-hobi-identity-key.cred\n"
        );
    }

    #[test]
    fn an_environment_value_with_a_space_is_one_quoted_assignment() {
        let rendered = launch_binds_agent(&hobi(), "/home/hobi-svc");
        for text in [
            rendered.as_str(),
            LAUNCH_UNIT,
            DEB_RUNTIME,
            DEB_RUNTIME_UNIT,
        ] {
            for value in text.lines().filter_map(|l| l.strip_prefix("Environment=")) {
                if value.contains(char::is_whitespace) {
                    let inner = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
                    assert!(
                        inner.is_some_and(|v| !v.contains('"')),
                        "systemd splits {value:?} into several assignments"
                    );
                }
            }
        }
    }

    const LAUNCH_UNIT: &str = include_str!("../../../../packaging/launch/maknae-launch@.service");
    const DEB_RUNTIME: &str =
        include_str!("../../../../packaging/launch/deb/maknae-launch-runtime.conf");
    const DEB_RUNTIME_UNIT: &str =
        include_str!("../../../../packaging/launch/deb/maknae-launch-runtime@.service");

    fn keyed(text: &'static str, key: &str) -> Vec<&'static str> {
        text.lines()
            .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .collect()
    }

    #[test]
    fn only_the_package_unit_composes_the_helpers_command_line() {
        assert_eq!(
            keyed(LAUNCH_UNIT, "ExecStart"),
            ["/usr/bin/maknae-launch --runtime-dir ${MAKNAE_LAUNCH_RUNTIME_DIR} --state-dir /var/lib/maknae-launch/%i $MAKNAE_LAUNCH_FLAGS"]
        );
        assert_eq!(
            keyed(LAUNCH_UNIT, "Environment"),
            ["MAKNAE_LAUNCH_RUNTIME_DIR=/run/maknae-launch/%i"]
        );
        assert!(keyed(DEB_RUNTIME, "ExecStart").is_empty());
        let d = launch_binds_agent(&hobi(), "/home/hobi-svc");
        assert!(!d.contains("ExecStart"), "{d}");
    }

    const PERSON_UNIT: &str =
        include_str!("../../../../packaging/launch/user/maknae-launch.service");

    #[test]
    fn a_persons_helper_runs_in_their_own_user_manager_with_an_agents_bounds() {
        assert_eq!(
            keyed(PERSON_UNIT, "ExecStart"),
            ["/usr/bin/maknae-launch --runtime-dir %t/maknae-launch --state-dir %S/maknae-launch"]
        );
        for key in [
            "Type",
            "Delegate",
            "OOMPolicy",
            "MemoryMax",
            "CPUQuota",
            "TasksMax",
            "LimitCORE",
        ] {
            assert_eq!(keyed(PERSON_UNIT, key), keyed(LAUNCH_UNIT, key), "{key}");
            assert_eq!(keyed(PERSON_UNIT, key).len(), 1, "{key}");
        }
        assert_eq!(keyed(PERSON_UNIT, "RuntimeDirectoryPreserve"), ["yes"]);
        assert_eq!(keyed(PERSON_UNIT, "UMask"), ["0077"]);
        assert_eq!(keyed(PERSON_UNIT, "KeyringMode"), ["private"]);
        for key in [
            "User",
            "Group",
            "DynamicUser",
            "NoNewPrivileges",
            "PrivateUsers",
            "PrivateTmp",
            "ProtectSystem",
            "ProtectHome",
        ] {
            assert!(keyed(PERSON_UNIT, key).is_empty(), "{key}");
        }
        assert!(!PERSON_UNIT.contains("ExecStart=+") && !PERSON_UNIT.contains("ExecStart=!"));
    }

    #[test]
    fn a_debian_helper_keeps_podman_under_the_users_runtime_dir() {
        assert_eq!(
            keyed(DEB_RUNTIME, "Requires"),
            ["maknae-launch-runtime@%i.service"]
        );
        assert_eq!(
            keyed(DEB_RUNTIME, "After"),
            ["maknae-launch-runtime@%i.service"]
        );
        assert_eq!(
            keyed(DEB_RUNTIME, "Environment"),
            ["MAKNAE_LAUNCH_RUNTIME_DIR=/run/user/%i/maknae-launch"]
        );
        assert!(keyed(DEB_RUNTIME, "ReadWritePaths").is_empty());
        assert_eq!(
            keyed(DEB_RUNTIME, "ExecStartPre"),
            ["/usr/bin/mkdir -p -m 0700 /run/user/%i/maknae-launch"]
        );
        assert!(keyed(DEB_RUNTIME, "ExecStopPost").is_empty());
        assert!(!LAUNCH_UNIT.contains("/run/user"));
    }

    #[test]
    fn a_debian_helpers_runtime_folder_is_removed_as_its_uid_after_every_process_has_exited() {
        assert_eq!(
            keyed(DEB_RUNTIME_UNIT, "Requires"),
            ["user-runtime-dir@%i.service"]
        );
        assert_eq!(
            keyed(DEB_RUNTIME_UNIT, "After"),
            ["user-runtime-dir@%i.service"]
        );
        assert_eq!(keyed(DEB_RUNTIME_UNIT, "StopWhenUnneeded"), ["yes"]);
        assert_eq!(keyed(DEB_RUNTIME_UNIT, "RemainAfterExit"), ["yes"]);
        assert_eq!(keyed(DEB_RUNTIME_UNIT, "User"), ["%i"]);
        assert_eq!(
            keyed(DEB_RUNTIME_UNIT, "ExecStop"),
            ["/usr/bin/podman unshare /usr/bin/rm -rf --one-file-system /run/user/%i/maknae-launch"]
        );
    }

    #[test]
    fn the_agent_helper_may_write_the_agent_home_under_the_read_only_system() {
        let template = include_str!("../../../../packaging/launch/maknae-launch@.service");
        assert!(template.lines().any(|l| l == "ProtectSystem=strict"));
        let d = launch_binds_agent(&hobi(), "/var/lib/maknae-agents/hobi");
        let service = d.split_once("[Service]\n").unwrap().1;
        assert_eq!(
            service
                .lines()
                .filter(|l| l.starts_with("ReadWritePaths="))
                .collect::<Vec<_>>(),
            ["ReadWritePaths=/var/lib/maknae-agents/hobi"]
        );
    }

    #[test]
    fn only_an_absent_launch_template_counts_as_not_installed() {
        assert!(launch_installed(Ok(true)));
        assert!(!launch_installed(Ok(false)));
        assert!(launch_installed(Err(
            std::io::ErrorKind::PermissionDenied.into()
        )));
    }

    fn write_in(root: &Path, dir: &str, file: &str, text: &str) -> Result<(), EnrollError> {
        std::fs::create_dir_all(root.join(dir)).unwrap();
        std::fs::write(root.join(dir).join(file), text).unwrap();
        Ok(())
    }

    fn agent_launch_conf(root: &Path) -> std::path::PathBuf {
        root.join(drop_in_dir(&hobi())).join(LAUNCH_DROP_IN_FILE)
    }

    fn helper_conf(root: &Path, uid: u32) -> std::path::PathBuf {
        root.join(launch_drop_in_dir(uid)).join(HELPER_DROP_IN_FILE)
    }

    fn seed_launch_drop_ins(root: &Path, agent: &AgentId, uid: u32) {
        write_in(
            root,
            &drop_in_dir(agent),
            LAUNCH_DROP_IN_FILE,
            &agent_wants_launch(uid),
        )
        .unwrap();
        write_in(
            root,
            &launch_drop_in_dir(uid),
            HELPER_DROP_IN_FILE,
            &launch_binds_agent(agent, HOME),
        )
        .unwrap();
    }

    #[test]
    fn enrollment_writes_both_launch_drop_ins_before_daemon_reload() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-write");
        let r = fenced();
        start(&r, &hobi(), &inputs(), None, || {
            place_launch_drop_ins(
                &units,
                me(),
                HelperUnit::Rootless,
                &hobi(),
                990,
                HOME,
                &mut |d, f, t| {
                    r.log.borrow_mut().push(format!("write {d}/{f}"));
                    write_in(&dir, d, f, t)
                },
            )
        })
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(agent_launch_conf(&dir)).unwrap(),
            agent_wants_launch(990)
        );
        assert_eq!(
            std::fs::read_to_string(helper_conf(&dir, 990)).unwrap(),
            launch_binds_agent(&hobi(), HOME)
        );
        assert_eq!(
            r.log.borrow()[..3],
            [
                "write maknae-agent@hobi.service.d/maknae-launch.conf",
                "write maknae-launch@990.service.d/maknae-agent.conf",
                "/usr/bin/systemctl daemon-reload",
            ]
        );
    }

    #[test]
    fn without_the_launch_unit_both_launch_drop_ins_are_removed() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-absent");
        seed_launch_drop_ins(&dir, &hobi(), 990);
        write_in(
            &dir,
            &drop_in_dir(&hobi()),
            DROP_IN_FILE,
            &drop_in(&hobi(), &account()),
        )
        .unwrap();
        place_launch_drop_ins(
            &units,
            me(),
            HelperUnit::Absent,
            &hobi(),
            990,
            HOME,
            &mut |_, _, _| panic!("nothing is written without the template"),
        )
        .unwrap();
        assert!(!agent_launch_conf(&dir).exists());
        assert!(!helper_conf(&dir, 990).exists());
        assert!(!dir.join(launch_drop_in_dir(990)).exists());
        assert_eq!(
            std::fs::read_to_string(dir.join(drop_in_dir(&hobi())).join(DROP_IN_FILE)).unwrap(),
            drop_in(&hobi(), &account())
        );
        place_launch_drop_ins(
            &units,
            me(),
            HelperUnit::Absent,
            &hobi(),
            990,
            HOME,
            &mut |_, _, _| panic!("nothing is written without the template"),
        )
        .unwrap();
    }

    fn removal_log(r: &Recorder) -> Vec<String> {
        r.log.borrow().clone()
    }

    #[test]
    fn removing_an_agent_stops_both_units_in_one_call_then_removes_both_drop_ins() {
        for owner in [Some(990), None] {
            let (dir, units) = super::super::agent::tests::scratch_anchor("launch-remove");
            seed_launch_drop_ins(&dir, &hobi(), 990);
            seed_launch_drop_ins(&dir, &AgentId::parse("dal").unwrap(), 991);
            let r = Recorder::default();
            remove_instance(&r, &units, me(), &hobi(), owner, true, || {
                r.log.borrow_mut().push("withdraw".into());
                Ok(())
            })
            .unwrap();
            assert_eq!(
                removal_log(&r),
                [
                    "/usr/bin/systemctl stop maknae-agent@hobi.service maknae-launch@990.service",
                    "/usr/bin/systemctl disable maknae-agent@hobi.service",
                    "withdraw",
                    "/usr/bin/systemctl daemon-reload",
                ],
                "{owner:?}"
            );
            assert!(!agent_launch_conf(&dir).exists(), "{owner:?}");
            assert!(!helper_conf(&dir, 990).exists(), "{owner:?}");
            assert!(helper_conf(&dir, 991).exists(), "{owner:?}");
        }
    }

    #[test]
    fn removal_stops_no_helper_the_host_cannot_run_or_never_bound() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-uninstalled");
        seed_launch_drop_ins(&dir, &hobi(), 990);
        let r = Recorder::default();
        remove_instance(&r, &units, me(), &hobi(), Some(990), false, || Ok(())).unwrap();
        assert_eq!(
            removal_log(&r)[0],
            "/usr/bin/systemctl stop maknae-agent@hobi.service"
        );
        assert!(!agent_launch_conf(&dir).exists());
        assert!(!helper_conf(&dir, 990).exists());

        let (_dir, units) = super::super::agent::tests::scratch_anchor("launch-unbound");
        let r = Recorder::default();
        remove_instance(&r, &units, me(), &hobi(), None, true, || Ok(())).unwrap();
        assert_eq!(
            removal_log(&r)[0],
            "/usr/bin/systemctl stop maknae-agent@hobi.service"
        );
    }

    #[test]
    fn the_helper_scan_names_only_the_uid_whose_drop_in_binds_this_agent() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-scan");
        assert!(launch_uids(&units, me(), &hobi()).unwrap().is_empty());
        seed_launch_drop_ins(&dir, &AgentId::parse("hobi2").unwrap(), 989);
        std::fs::create_dir(dir.join("maknae-launch@x.service.d")).unwrap();
        std::fs::write(
            dir.join("maknae-launch@x.service.d")
                .join(HELPER_DROP_IN_FILE),
            launch_binds_agent(&hobi(), HOME),
        )
        .unwrap();
        std::fs::write(dir.join("maknae-launch@7.service.d"), "").unwrap();
        std::fs::create_dir(dir.join("maknae-launch@8.service.d")).unwrap();
        assert!(launch_uids(&units, me(), &hobi()).unwrap().is_empty());
        seed_launch_drop_ins(&dir, &hobi(), 990);
        assert_eq!(launch_uids(&units, me(), &hobi()).unwrap(), [990]);
        remove_launch_drop_ins(&units, me(), &hobi(), None).unwrap();
        assert!(!helper_conf(&dir, 990).exists());
        assert!(helper_conf(&dir, 989).exists());
        remove_launch_drop_ins(&units, me(), &hobi(), None).unwrap();
        remove_launch_drop_ins(&units, me(), &hobi(), Some(990)).unwrap();
    }

    #[test]
    fn a_helper_drop_in_not_owned_by_the_unit_directorys_owner_refuses() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-owner");
        seed_launch_drop_ins(&dir, &hobi(), 990);
        assert_eq!(launch_uids(&units, me(), &hobi()).unwrap(), [990]);
        assert!(matches!(
            launch_uids(&units, me() + 1, &hobi()),
            Err(EnrollError::Io { .. })
        ));
    }

    #[test]
    fn a_helper_drop_in_others_may_write_or_a_drop_in_that_is_a_directory_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-refuse");
        seed_launch_drop_ins(&dir, &hobi(), 990);
        std::fs::set_permissions(
            helper_conf(&dir, 990),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert!(matches!(
            launch_uids(&units, me(), &hobi()),
            Err(EnrollError::Io { .. })
        ));

        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-refuse-dir");
        std::fs::create_dir_all(agent_launch_conf(&dir)).unwrap();
        assert!(matches!(
            remove_launch_drop_ins(&units, me(), &hobi(), Some(990)),
            Err(EnrollError::Io { .. })
        ));
    }

    #[test]
    fn a_start_with_the_launch_package_clears_the_helpers_start_limit_with_the_agents() {
        let r = fenced();
        start(&r, &hobi(), &inputs(), Some(990), || Ok(vec![])).unwrap();
        let resets: Vec<String> = r
            .log
            .borrow()
            .iter()
            .filter(|l| l.contains("reset-failed"))
            .cloned()
            .collect();
        assert_eq!(
            resets,
            ["/usr/bin/systemctl reset-failed maknae-agent@hobi.service maknae-launch@990.service"]
        );
        assert_eq!(
            r.log.borrow().last().map(String::as_str),
            Some("/usr/bin/systemctl restart maknae-agent@hobi.service")
        );
        assert!(
            !r.log.borrow().iter().any(|l| l.contains(" stop")),
            "{:?}",
            r.log.borrow()
        );
    }

    #[test]
    fn a_reenroll_under_a_new_uid_stops_the_old_helper_after_daemon_reload() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-stop-stale");
        seed_launch_drop_ins(&dir, &hobi(), 980);
        let r = fenced();
        start(&r, &hobi(), &inputs(), Some(990), || {
            place_launch_drop_ins(
                &units,
                me(),
                HelperUnit::Rootless,
                &hobi(),
                990,
                HOME,
                &mut |d, f, t| write_in(&dir, d, f, t),
            )
        })
        .unwrap();
        let log = r.log.borrow().clone();
        let stops: Vec<&String> = log.iter().filter(|l| l.contains(" stop ")).collect();
        assert_eq!(stops, ["/usr/bin/systemctl stop maknae-launch@980.service"]);
        let reload = log
            .iter()
            .position(|l| l == "/usr/bin/systemctl daemon-reload")
            .unwrap();
        let stop = log.iter().position(|l| l.contains(" stop ")).unwrap();
        assert_eq!(stop, reload + 1, "{log:?}");
    }

    #[test]
    fn a_start_with_no_helper_still_stops_the_helpers_it_unbound() {
        let r = fenced();
        start(&r, &hobi(), &inputs(), None, || Ok(vec![980])).unwrap();
        let log = r.log.borrow().clone();
        let stops: Vec<&String> = log.iter().filter(|l| l.contains(" stop ")).collect();
        assert_eq!(stops, ["/usr/bin/systemctl stop maknae-launch@980.service"]);
        assert!(
            log.contains(&"/usr/bin/systemctl reset-failed maknae-agent@hobi.service".to_string())
        );
    }

    #[test]
    fn a_rootful_host_unbinds_and_stops_every_helper_of_the_agent() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-rootful");
        seed_launch_drop_ins(&dir, &hobi(), 980);
        seed_launch_drop_ins(&dir, &hobi(), 990);
        let stopped = place_launch_drop_ins(
            &units,
            me(),
            HelperUnit::Rootful,
            &hobi(),
            990,
            HOME,
            &mut |_, _, _| panic!("a rootful host writes no launch drop-in"),
        )
        .unwrap();
        assert_eq!(stopped, [980, 990]);
        assert!(!agent_launch_conf(&dir).exists());
        assert!(!dir.join(launch_drop_in_dir(980)).exists());
        assert!(!dir.join(launch_drop_in_dir(990)).exists());
    }

    #[test]
    fn only_a_rootless_host_with_the_template_runs_an_agents_helper() {
        use maknae_config::RuntimeMode::{Rootful, Rootless};
        assert_eq!(helper_unit(false, Rootless), HelperUnit::Absent);
        assert_eq!(helper_unit(false, Rootful), HelperUnit::Absent);
        assert_eq!(helper_unit(true, Rootful), HelperUnit::Rootful);
        assert_eq!(helper_unit(true, Rootless), HelperUnit::Rootless);
    }

    #[test]
    fn every_helper_drop_in_that_binds_the_agent_is_found_and_removed() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-many");
        seed_launch_drop_ins(&dir, &hobi(), 980);
        seed_launch_drop_ins(&dir, &hobi(), 990);
        seed_launch_drop_ins(&dir, &AgentId::parse("dal").unwrap(), 991);
        assert_eq!(launch_uids(&units, me(), &hobi()).unwrap(), [980, 990]);
        remove_launch_drop_ins(&units, me(), &hobi(), None).unwrap();
        assert!(!helper_conf(&dir, 980).exists());
        assert!(!helper_conf(&dir, 990).exists());
        assert!(helper_conf(&dir, 991).exists());
    }

    #[test]
    fn enrolling_under_a_new_uid_unbinds_the_helper_of_the_old_one() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-moved");
        seed_launch_drop_ins(&dir, &hobi(), 980);
        place_launch_drop_ins(
            &units,
            me(),
            HelperUnit::Rootless,
            &hobi(),
            990,
            HOME,
            &mut |d, f, t| write_in(&dir, d, f, t),
        )
        .unwrap();
        assert!(!helper_conf(&dir, 980).exists());
        assert!(!dir.join(launch_drop_in_dir(980)).exists());
        assert_eq!(
            std::fs::read_to_string(helper_conf(&dir, 990)).unwrap(),
            launch_binds_agent(&hobi(), HOME)
        );
        assert_eq!(
            std::fs::read_to_string(agent_launch_conf(&dir)).unwrap(),
            agent_wants_launch(990)
        );
    }

    #[test]
    fn removal_stops_every_helper_bound_to_the_agent() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-stop-many");
        seed_launch_drop_ins(&dir, &hobi(), 980);
        seed_launch_drop_ins(&dir, &hobi(), 990);
        let r = Recorder::default();
        remove_instance(&r, &units, me(), &hobi(), Some(990), true, || Ok(())).unwrap();
        assert_eq!(
            removal_log(&r)[0],
            "/usr/bin/systemctl stop maknae-agent@hobi.service maknae-launch@980.service maknae-launch@990.service"
        );
        assert!(!helper_conf(&dir, 980).exists());
        assert!(!helper_conf(&dir, 990).exists());
    }

    #[test]
    fn removal_leaves_no_empty_agent_drop_in_directory_and_keeps_an_operators() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-agent-dir");
        seed_launch_drop_ins(&dir, &hobi(), 990);
        write_in(&dir, &drop_in_dir(&hobi()), DROP_IN_FILE, "").unwrap();
        remove_instance(
            &Recorder::default(),
            &units,
            me(),
            &hobi(),
            Some(990),
            true,
            || Ok(()),
        )
        .unwrap();
        assert!(!dir.join(drop_in_dir(&hobi())).exists());

        seed_launch_drop_ins(&dir, &hobi(), 990);
        write_in(&dir, &drop_in_dir(&hobi()), "operator.conf", "").unwrap();
        remove_instance(
            &Recorder::default(),
            &units,
            me(),
            &hobi(),
            Some(990),
            true,
            || Ok(()),
        )
        .unwrap();
        assert!(dir
            .join(drop_in_dir(&hobi()))
            .join("operator.conf")
            .exists());
        assert!(!agent_launch_conf(&dir).exists());
    }

    #[test]
    fn a_helper_directory_holding_an_operator_drop_in_is_kept() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("launch-keep");
        seed_launch_drop_ins(&dir, &hobi(), 990);
        std::fs::write(dir.join(launch_drop_in_dir(990)).join("operator.conf"), "").unwrap();
        remove_launch_drop_ins(&units, me(), &hobi(), Some(990)).unwrap();
        assert!(!helper_conf(&dir, 990).exists());
        assert!(dir
            .join(launch_drop_in_dir(990))
            .join("operator.conf")
            .exists());
    }

    #[test]
    fn removing_the_drop_in_unlinks_it_and_a_missing_one_is_already_removed() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("drop-in");
        remove_drop_in(&units, &hobi()).unwrap();
        let d = dir.join(drop_in_dir(&hobi()));
        std::fs::create_dir(&d).unwrap();
        remove_drop_in(&units, &hobi()).unwrap();
        std::fs::write(d.join(DROP_IN_FILE), drop_in(&hobi(), &account())).unwrap();
        std::fs::write(d.join("operator.conf"), "").unwrap();
        remove_drop_in(&units, &hobi()).unwrap();
        assert!(!d.join(DROP_IN_FILE).exists());
        assert!(d.join("operator.conf").exists());
    }

    const TE: &str = include_str!("../../../../packaging/common/maknae.te");
    const FC: &str = include_str!("../../../../packaging/common/maknae.fc");
    const SPEC: &str = include_str!("../../../../packaging/rpm/maknae.spec");

    /// The rules that start with `head`, or for a bare type, mention it.
    fn te_rules(head: &str) -> Vec<&'static str> {
        TE.lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .filter(|l| {
                if head.contains(' ') {
                    l.starts_with(head)
                } else {
                    l.contains(head)
                }
            })
            .collect()
    }

    /// Every interface or macro call whose first argument names the domain; a
    /// call added or removed changes what the domain may do.
    #[test]
    fn the_agent_daemon_calls_exactly_these_interfaces() {
        let mut calls: Vec<&str> = TE
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .filter(|l| {
                let Some((name, rest)) = l.split_once('(') else {
                    return false;
                };
                let first = rest.split([',', ')']).next().unwrap_or("");
                !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && first
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .any(|w| w == "maknae_agentd_t")
            })
            .collect();
        calls.sort_unstable();
        let mut want = vec![
            "auth_use_nsswitch(maknae_agentd_t)",
            "corenet_tcp_sendrecv_generic_node(maknae_agentd_t)",
            "dev_read_urand(maknae_agentd_t)",
            "files_search_var_lib(maknae_agentd_t)",
            "init_daemon_domain(maknae_agentd_t, maknae_agentd_exec_t)",
            "kernel_read_network_state(maknae_agentd_t)",
            "kernel_read_system_state(maknae_agentd_t)",
            "manage_dirs_pattern(maknae_agentd_t, maknae_agent_home_t, maknae_agent_home_t)",
            "manage_files_pattern(maknae_agentd_t, maknae_agent_home_t, maknae_agent_home_t)",
            "miscfiles_read_generic_certs(maknae_agentd_t)",
            "miscfiles_read_localization(maknae_agentd_t)",
            "read_lnk_files_pattern(maknae_agentd_t, maknae_agent_home_t, maknae_agent_home_t)",
            "sysnet_dns_name_resolve(maknae_agentd_t)",
        ];
        want.sort_unstable();
        assert_eq!(calls, want);
    }

    #[test]
    fn the_agent_daemon_runs_in_its_own_domain_from_its_own_entrypoint() {
        for line in [
            "type maknae_agentd_t;",
            "type maknae_agentd_exec_t;",
            "init_daemon_domain(maknae_agentd_t, maknae_agentd_exec_t)",
            "allow init_t maknae_agentd_t:process2 { nnp_transition nosuid_transition };",
        ] {
            assert!(TE.lines().any(|l| l == line), "{line}");
        }
        assert!(FC.lines().any(|l| l.split_whitespace().collect::<Vec<_>>()
            == [
                "/usr/bin/maknae-agentd",
                "--",
                "gen_context(system_u:object_r:maknae_agentd_exec_t,s0)"
            ]));
        for want in [
            [
                "/var/lib/maknae-agents",
                "-d",
                "gen_context(system_u:object_r:maknae_agent_homes_root_t,s0)",
            ]
            .as_slice(),
            &[
                "/var/lib/maknae-agents/.*",
                "gen_context(system_u:object_r:maknae_agent_home_t,s0)",
            ],
            &[
                "/etc/maknae/agents(/.*)?",
                "gen_context(system_u:object_r:maknae_agent_etc_t,s0)",
            ],
            &[
                "/etc/maknae/tls(/.*)?",
                "gen_context(system_u:object_r:maknae_tls_t,s0)",
            ],
        ] {
            assert!(
                FC.lines()
                    .any(|l| l.split_whitespace().collect::<Vec<_>>() == want),
                "{want:?}"
            );
        }
        assert!(!TE.contains("policy_module(maknae, 1.0.3)"));
    }

    /// A connect is `write` on the socket file and `connectto` on the listener's domain.
    #[test]
    fn the_agent_daemon_reaches_maknaed_only_on_its_socket_and_tcp_only_on_the_vault_and_proxy_ports(
    ) {
        let rules = te_rules("allow maknae_agentd_t");
        for want in [
            "allow maknae_agentd_t maknae_runtime_t:sock_file write;",
            "allow maknae_agentd_t maknaed_t:unix_stream_socket connectto;",
        ] {
            assert!(rules.contains(&want), "{want}");
        }
        let connectto: Vec<_> = rules.iter().filter(|l| l.contains("connectto")).collect();
        assert_eq!(connectto.len(), 1, "{connectto:?}");
        let ports: Vec<_> = rules
            .iter()
            .filter(|l| l.contains("name_connect"))
            .collect();
        assert_eq!(
            ports,
            [
                &"allow maknae_agentd_t maknae_vault_port_t:tcp_socket name_connect;",
                &"allow maknae_agentd_t maknae_proxy_port_t:tcp_socket name_connect;",
            ]
        );
        assert!(!TE.contains("corenet_tcp_connect_http_port(maknae_agentd_t)"));
        assert!(TE
            .lines()
            .any(|l| l == "allow maknaed_t maknae_agentd_t:fd use;"));
    }

    #[test]
    fn the_agent_daemon_is_granted_nothing_on_the_kernels_secrets_state_or_audit() {
        let rules = te_rules("allow maknae_agentd_t");
        for forbidden in [
            "maknae_private_t",
            "maknae_secret_t",
            "maknae_state_t",
            "maknae_audit_t",
            "maknae_egress_etc_t",
            "maknae_egress_bounds_t",
            "mail_spool_t",
            "tty_device_t",
            "devpts_t",
            "bin_t",
            "shell_exec_t",
        ] {
            assert!(
                !rules.iter().any(|l| l.contains(forbidden)),
                "maknae_agentd_t is granted {forbidden}"
            );
        }
        let exec: Vec<_> = rules.iter().filter(|l| l.contains("execute")).collect();
        assert_eq!(
            exec,
            [&"allow maknae_agentd_t maknae_agentd_exec_t:file { read execute execute_no_trans open getattr };"]
        );
        for line in [
            "neverallow maknae_agentd_t { maknae_private_t maknae_secret_t maknae_egress_etc_t maknae_egress_bounds_t }:file { read open };",
            "neverallow maknae_agentd_t { maknae_state_t maknae_audit_t }:{ dir file } *;",
            "neverallow maknae_agentd_t mail_spool_t:{ dir file } *;",
            "neverallow maknae_agentd_t { tty_device_t devpts_t user_tty_device_t user_devpts_t console_device_t ptmx_t }:chr_file { write append };",
        ] {
            assert!(TE.lines().any(|l| l == line), "{line}");
        }
    }

    #[test]
    fn the_agent_daemon_cannot_raise_a_journal_message_to_wall() {
        for reach in [
            "logging_send_syslog_msg(maknae_agentd_t)",
            "logging_send_audit_msgs(maknae_agentd_t)",
            "devlog_t",
            "syslogd_var_run_t",
            "syslogd_t",
            "kernel_t:unix_dgram_socket",
            "unix_dgram_socket",
        ] {
            assert!(
                !te_rules("maknae_agentd_t")
                    .iter()
                    .any(|l| !l.starts_with("neverallow") && l.contains(reach)),
                "{reach}"
            );
        }
        assert_eq!(the_one(&service_lines(), "SyslogLevelPrefix"), "no");
        assert!(!service_lines()
            .iter()
            .any(|l| l.starts_with("LogLevelMax=")));
    }

    #[test]
    fn the_agent_daemon_reads_its_configuration_types_and_only_lists_the_rest_of_etc() {
        let on_etc: Vec<_> = te_rules("allow maknae_agentd_t")
            .into_iter()
            .filter(|l| l.contains("maknae_etc_t"))
            .collect();
        assert_eq!(
            on_etc,
            ["allow maknae_agentd_t maknae_etc_t:dir { open read search getattr };"]
        );
        for who in ["maknaed_t", "maknae_agentd_t"] {
            for class in [
                "dir { open read search getattr };",
                "file { read open getattr };",
            ] {
                let line = format!("allow {who} {{ maknae_agent_etc_t maknae_tls_t }}:{class}");
                assert!(TE.lines().any(|l| l == line), "{line}");
            }
        }
    }

    #[test]
    fn maknaed_only_stats_and_receives_in_agent_homes() {
        let on_homes: Vec<_> = te_rules("maknaed_t")
            .into_iter()
            .filter(|l| l.contains("maknae_agent_home"))
            .collect();
        assert_eq!(
            on_homes,
            [
                "allow maknaed_t maknae_agent_homes_root_t:dir { search getattr };",
                "allow maknaed_t maknae_agent_home_t:dir { getattr ioctl };",
                "allow maknaed_t maknae_agent_home_t:file { getattr ioctl };",
                "allowxperm maknaed_t maknae_agent_home_t:dir ioctl 0x0000;",
                "allowxperm maknaed_t maknae_agent_home_t:file ioctl 0x0000;",
            ]
        );
        assert!(TE
            .lines()
            .any(|l| l == "allow maknaed_t maknae_agentd_t:fd use;"));
    }

    #[test]
    fn the_agent_daemon_writes_only_agent_homes() {
        let writes: Vec<_> = te_rules("maknae_agentd_t")
            .into_iter()
            .filter(|l| {
                l.starts_with("manage_")
                    || (l.starts_with("allow maknae_agentd_t")
                        && [" write", " create", " add_name", " unlink", " rename"]
                            .iter()
                            .any(|p| l.contains(p))
                        && !l.contains("_socket")
                        && !l.contains("sock_file write;"))
            })
            .collect();
        assert_eq!(
            writes,
            [
                "manage_dirs_pattern(maknae_agentd_t, maknae_agent_home_t, maknae_agent_home_t)",
                "manage_files_pattern(maknae_agentd_t, maknae_agent_home_t, maknae_agent_home_t)",
            ]
        );
    }

    #[test]
    fn the_rpm_labels_the_agent_daemon_and_the_agent_home_root() {
        let restorecon = SPEC
            .lines()
            .find(|l| l.starts_with("restorecon -Rv "))
            .unwrap();
        for path in [
            "%{_bindir}/maknae-agentd",
            "%{_localstatedir}/lib/maknae-agents",
        ] {
            assert!(restorecon.split_whitespace().any(|w| w == path), "{path}");
        }
        assert!(SPEC
            .lines()
            .any(|l| l == "%dir %attr(0755,root,root) %{_localstatedir}/lib/maknae-agents"));
    }

    struct Labelled(&'static str, bool);

    impl Run for Labelled {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            assert_eq!(program, Program::Stat);
            assert_eq!(args, ["--format=%C", "/var/lib/maknae-agents/hobi"]);
            Ok(Ran {
                ok: self.1,
                code: Some(i32::from(!self.1)),
                stdout: self.0.to_string(),
                stderr: if self.1 {
                    String::new()
                } else {
                    "stat: cannot stat".into()
                },
            })
        }
    }

    #[test]
    fn an_selinux_host_admits_only_a_home_labelled_for_the_agent_domain() {
        let home = "/var/lib/maknae-agents/hobi";
        selinux_home_check(
            &Labelled("system_u:object_r:maknae_agent_home_t:s0\n", true),
            "hobi",
            home,
        )
        .unwrap();
        for label in [
            "system_u:object_r:maknae_agent_homes_root_t:s0\n",
            "unconfined_u:object_r:user_home_dir_t:s0\n",
            "system_u:object_r:var_lib_t:s0\n",
            "?\n",
            "",
        ] {
            let e = selinux_home_check(&Labelled(label, true), "hobi", home).unwrap_err();
            assert!(
                matches!(&e, EnrollError::Owner(m) if m.contains("restorecon -RF /var/lib/maknae-agents/hobi")),
                "{label:?}: {e:?}"
            );
        }
        let e = selinux_home_check(&Labelled("", false), "hobi", home).unwrap_err();
        assert!(
            matches!(&e, EnrollError::Command { program, detail }
                if program == "/usr/bin/stat --format=%C /var/lib/maknae-agents/hobi"
                    && detail == "stat: cannot stat"),
            "{e:?}"
        );
    }

    #[test]
    fn the_unenrolled_sentinel_is_the_templates_user_and_must_not_exist() {
        assert_eq!(UNENROLLED_ACCOUNT, "maknae-agent-unenrolled");
        require_no_unenrolled_account(false).unwrap();
        let e = require_no_unenrolled_account(true).unwrap_err();
        assert!(
            matches!(&e, EnrollError::State(m)
                if m.contains("maknae-agent-unenrolled") && m.contains("delete")),
            "{e:?}"
        );
    }

    #[test]
    fn a_host_with_the_maknae_policy_enrolls_only_while_selinux_enforces() {
        require_selinux_enforcing(false, None).unwrap();
        require_selinux_enforcing(false, Some("0")).unwrap();
        require_selinux_enforcing(true, Some("1")).unwrap();
        require_selinux_enforcing(true, Some("1\n")).unwrap();
        for enforce in [
            None,
            Some("0"),
            Some("0\n"),
            Some(""),
            Some("10"),
            Some("Y"),
        ] {
            let e = require_selinux_enforcing(true, enforce).unwrap_err();
            assert!(
                matches!(&e, EnrollError::State(m)
                    if m.contains(SELINUX_ENFORCE) && m.contains("setenforce 1")),
                "{enforce:?}: {e:?}"
            );
        }
    }

    #[test]
    fn the_policy_package_path_is_where_the_rpm_installs_the_module() {
        let spec = include_str!("../../../../packaging/rpm/maknae.spec");
        assert!(spec.contains("%global selinuxtype targeted\n"));
        let rendered = "%{_datadir}/selinux/packages/%{selinuxtype}/maknae.pp.bz2"
            .replace("%{_datadir}", "/usr/share")
            .replace("%{selinuxtype}", "targeted");
        assert_eq!(rendered, SELINUX_POLICY_PACKAGE);
        assert!(spec.contains("\n%{_datadir}/selinux/packages/%{selinuxtype}/maknae.pp.bz2\n"));
    }

    #[test]
    fn a_refused_stop_leaves_the_drop_in() {
        let r = Recorder {
            refuse: Some("disable"),
            ..Recorder::default()
        };
        let removed = std::cell::Cell::new(false);
        let e = stop(&r, &hobi(), &[990], || {
            removed.set(true);
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(e, EnrollError::Command { .. }), "{e:?}");
        assert!(!removed.get());

        let r = Recorder {
            refuse: Some("stop"),
            ..Recorder::default()
        };
        let e = stop(&r, &hobi(), &[990], || {
            removed.set(true);
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(e, EnrollError::Command { .. }), "{e:?}");
        assert!(!removed.get());
        assert_eq!(r.log.borrow().len(), 1);
    }
}
