#![cfg_attr(target_os = "macos", allow(dead_code))]
use super::agent::{io_error, is_not_found};
use super::agent_access::Run;
use super::agent_unit::{systemctl, UNIT_DIR};
use super::EnrollError;
use maknae_config::{expected_listing, normalize_listing, table_name, FenceInputs};
use maknae_io::program::Program;
use maknae_vault::agent_enroll::AgentId;
use maknae_vault::{vault_host_port, VaultHost};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::ops::RangeInclusive;
use std::path::Path;

pub(crate) const RULES_FILE: &str = "rules.conf";

#[cfg(not(target_os = "macos"))]
pub(crate) type Fence = FenceInputs;
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub(crate) struct Fence;

pub(crate) fn unit_name(agent: &AgentId) -> String {
    format!("maknae-agent-fence@{}.service", agent.as_str())
}

pub(crate) fn drop_in_dir(agent: &AgentId) -> String {
    format!("{}.d", unit_name(agent))
}

pub(crate) fn user_drop_in_dir(uid: u32) -> String {
    format!("user@{uid}.service.d")
}

pub(crate) fn user_drop_in_file(agent: &AgentId) -> String {
    format!("maknae-fence-{}.conf", agent.as_str())
}

fn refused(what: &'static str, detail: impl ToString) -> EnrollError {
    EnrollError::FenceInput {
        what,
        detail: detail.to_string(),
    }
}

pub(crate) trait HostFacts {
    fn proxy_listen(&self) -> Result<Vec<SocketAddr>, EnrollError>;
    fn subuids(&self, account: &str, uid: u32) -> Result<Vec<RangeInclusive<u32>>, EnrollError>;
    fn resolvers(&self) -> Result<Vec<IpAddr>, EnrollError>;
    fn resolve(&self, host: &VaultHost, port: u16) -> Result<Vec<SocketAddr>, EnrollError>;
}

pub(crate) struct RealHostFacts;

impl HostFacts for RealHostFacts {
    fn proxy_listen(&self) -> Result<Vec<SocketAddr>, EnrollError> {
        maknae_config::load_proxy_file(Path::new(maknae_config::PROXY_PATH))
            .map(|p| p.listen)
            .map_err(|e| refused("proxy", format!("{}: {e}", maknae_config::PROXY_PATH)))
    }

    fn subuids(&self, account: &str, uid: u32) -> Result<Vec<RangeInclusive<u32>>, EnrollError> {
        maknae_io::subordinate_uids(account, uid).map_err(|e| refused("subordinate uids", e))
    }

    fn resolvers(&self) -> Result<Vec<IpAddr>, EnrollError> {
        maknae_io::host_resolvers().map_err(|e| refused("resolvers", e))
    }

    fn resolve(&self, host: &VaultHost, port: u16) -> Result<Vec<SocketAddr>, EnrollError> {
        match host {
            VaultHost::Ip(ip) => Ok(vec![SocketAddr::new(*ip, port)]),
            VaultHost::Name(name) => (name.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect)
                .map_err(|e| refused("vault", e)),
        }
    }
}

pub(crate) fn gather(
    facts: &dyn HostFacts,
    agent: &AgentId,
    account: &str,
    uid: u32,
    vault_addr: &str,
) -> Result<FenceInputs, EnrollError> {
    let proxy = facts.proxy_listen()?;
    let (host, port) = vault_host_port(vault_addr).map_err(|e| refused("vault", e))?;
    let vault = match &host {
        VaultHost::Ip(ip) => vec![SocketAddr::new(*ip, port)],
        VaultHost::Name(_) => facts.resolve(&host, port)?,
    };
    if vault.is_empty() {
        return Err(refused(
            "vault",
            format!("{vault_addr} resolves to no address"),
        ));
    }
    Ok(FenceInputs {
        agent: agent.clone(),
        uid,
        subuids: facts.subuids(account, uid)?,
        proxy,
        vault,
        resolvers: facts.resolvers()?,
    })
}

pub(crate) fn place(r: &dyn Run, f: &FenceInputs) -> Result<(), EnrollError> {
    let unit = unit_name(&f.agent);
    systemctl(r, &["enable", &unit])?;
    systemctl(r, &["reload-or-restart", &unit])?;
    let table = table_name(f.uid);
    let args: Vec<String> = ["-nn", "list", "table", "inet", &table]
        .map(String::from)
        .to_vec();
    let program = format!("{} {}", Program::Nft, args.join(" "));
    let listing = match r.run(Program::Nft, &args) {
        Ok(out) if out.ok => out.stdout,
        Ok(out) => {
            return Err(EnrollError::Command {
                program,
                detail: out.stderr,
            })
        }
        Err(detail) => return Err(EnrollError::Command { program, detail }),
    };
    if normalize_listing(&listing) != expected_listing(f) {
        return Err(EnrollError::State(format!(
            "agent {}: table inet {table} does not read back as rendered, so the Agent Daemon was not (re)started; run `maknae enroll agent {} --refresh-access`",
            f.agent.as_str(),
            f.agent.as_str()
        )));
    }
    Ok(())
}

fn remove_if_present(units: &maknae_io::Anchor, rel: &Path) -> Result<bool, EnrollError> {
    match units.remove(rel, None) {
        Ok(out) => Ok(out.value),
        Err(e) if is_not_found(&e) => Ok(false),
        Err(e) => Err(io_error(&Path::new(UNIT_DIR).join(rel), e)),
    }
}

fn remove_if_empty(units: &maknae_io::Anchor, dir: &str) -> Result<(), EnrollError> {
    units
        .remove_empty_dir(std::ffi::OsStr::new(dir))
        .map(|_| ())
        .map_err(|e| io_error(&Path::new(UNIT_DIR).join(dir), e))
}

pub(crate) fn remove_drop_ins(
    units: &maknae_io::Anchor,
    agent: &AgentId,
) -> Result<(), EnrollError> {
    let rules = drop_in_dir(agent);
    remove_if_present(units, &Path::new(&rules).join(RULES_FILE))?;
    remove_if_empty(units, &rules)?;
    remove_user_drop_ins(units, agent, None)
}

/// Removes the agent's drop-in from every user manager but `keep`'s.
pub(crate) fn remove_user_drop_ins(
    units: &maknae_io::Anchor,
    agent: &AgentId,
    keep: Option<u32>,
) -> Result<(), EnrollError> {
    let kept = keep.map(user_drop_in_dir);
    let entries = units
        .enumerate(Path::new(""), None)
        .map_err(|e| io_error(Path::new(UNIT_DIR), e))?
        .value;
    let file = user_drop_in_file(agent);
    for e in entries {
        let Some(name) = e.name.to_str() else {
            continue;
        };
        if e.kind == maknae_io::Kind::Dir
            && kept.as_deref() != Some(name)
            && name.starts_with("user@")
            && name.ends_with(".service.d")
            && remove_if_present(units, &Path::new(name).join(&file))?
        {
            remove_if_empty(units, name)?;
        }
    }
    Ok(())
}

pub(crate) fn remove(
    r: &dyn Run,
    agent: &AgentId,
    uid: Option<u32>,
    drop_ins: impl FnOnce() -> Result<(), EnrollError>,
) -> Result<(), EnrollError> {
    let left = |e: EnrollError| EnrollError::AgentFenceLeft {
        agent: agent.as_str().to_string(),
        uid,
        detail: e.to_string(),
    };
    let unit = unit_name(agent);
    match systemctl(r, &["disable", "--now", &unit]) {
        Err(EnrollError::Command { detail, .. })
            if detail.contains(&format!("Unit file {unit} does not exist")) => {}
        other => other.map_err(left)?,
    }
    drop_ins().map_err(left)?;
    systemctl(r, &["daemon-reload"]).map_err(left)?;
    match uid {
        Some(uid) => delete_table(r, agent, uid),
        None => Err(EnrollError::AgentFenceUidUnknown {
            agent: agent.as_str().to_string(),
        }),
    }
}

const NO_SUCH_TABLE: &str = "No such file or directory";

fn quiesce(r: &dyn Run, uid: u32) -> Result<(), String> {
    systemctl(r, &["stop", &format!("user@{uid}.service")]).map_err(|e| e.to_string())?;
    let args = vec!["-u".to_string(), uid.to_string()];
    match r.run(Program::Pgrep, &args)? {
        out if out.code == Some(1) => Ok(()),
        out if out.ok => Err(format!(
            "processes {} still run as uid {uid}",
            out.stdout.split_whitespace().collect::<Vec<_>>().join(", ")
        )),
        out => Err(format!(
            "{} {}: {}",
            Program::Pgrep,
            args.join(" "),
            out.stderr.trim()
        )),
    }
}

pub(crate) fn delete_table(r: &dyn Run, agent: &AgentId, uid: u32) -> Result<(), EnrollError> {
    let left = |detail: String| EnrollError::AgentFenceLeft {
        agent: agent.as_str().to_string(),
        uid: Some(uid),
        detail,
    };
    quiesce(r, uid).map_err(left)?;
    let table = table_name(uid);
    let list: Vec<String> = ["list", "table", "inet", &table].map(String::from).to_vec();
    let listed = r.run(Program::Nft, &list).map_err(left)?;
    if !listed.ok {
        if listed.stderr.contains(NO_SUCH_TABLE) {
            return Ok(());
        }
        return Err(left(listed.stderr));
    }
    let delete: Vec<String> = ["delete", "table", "inet", &table]
        .map(String::from)
        .to_vec();
    match r.run(Program::Nft, &delete).map_err(left)? {
        out if out.ok => Ok(()),
        out => Err(left(out.stderr)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::super::agent_access::Ran;
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn the_real_host_reads_the_proxy_file_by_its_absolute_path() {
        match RealHostFacts.proxy_listen() {
            Ok(_) => {}
            Err(EnrollError::FenceInput { what, detail }) => {
                assert_eq!(what, "proxy");
                assert!(detail.contains("/etc/maknae/proxy.yaml"), "{detail}");
            }
            Err(e) => panic!("{e}"),
        }
    }

    pub(crate) fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    pub(crate) struct FakeFacts {
        pub(crate) proxy: Result<Vec<SocketAddr>, &'static str>,
        pub(crate) names: Vec<(String, Vec<SocketAddr>)>,
        pub(crate) resolved: RefCell<Vec<String>>,
    }

    impl Default for FakeFacts {
        fn default() -> Self {
            FakeFacts {
                proxy: Ok(vec!["127.0.0.1:9797".parse().unwrap()]),
                names: vec![(
                    "vault.example".into(),
                    vec!["192.0.2.10:8200".parse().unwrap()],
                )],
                resolved: RefCell::new(Vec::new()),
            }
        }
    }

    impl HostFacts for FakeFacts {
        fn proxy_listen(&self) -> Result<Vec<SocketAddr>, EnrollError> {
            self.proxy.clone().map_err(|e| refused("proxy", e))
        }

        fn subuids(
            &self,
            _account: &str,
            _uid: u32,
        ) -> Result<Vec<RangeInclusive<u32>>, EnrollError> {
            Ok(std::iter::once(100000..=165535).collect())
        }

        fn resolvers(&self) -> Result<Vec<IpAddr>, EnrollError> {
            Ok(vec!["127.0.0.53".parse().unwrap()])
        }

        fn resolve(&self, host: &VaultHost, port: u16) -> Result<Vec<SocketAddr>, EnrollError> {
            let VaultHost::Name(name) = host else {
                panic!("an address literal reached the resolver: {host:?}");
            };
            self.resolved.borrow_mut().push(format!("{name}:{port}"));
            Ok(self
                .names
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, a)| a.iter().map(|s| SocketAddr::new(s.ip(), port)).collect())
                .unwrap_or_default())
        }
    }

    pub(crate) fn inputs() -> FenceInputs {
        gather(
            &FakeFacts::default(),
            &hobi(),
            "hobi-svc",
            990,
            "https://vault.example:8200",
        )
        .unwrap()
    }

    pub(crate) fn listing(f: &FenceInputs) -> String {
        expected_listing(f)
            .into_iter()
            .map(|l| {
                if l == "counter drop" {
                    "\t\tcounter packets 7 bytes 420 drop".to_string()
                } else {
                    format!("\t{l}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub(crate) struct Nft {
        pub(crate) log: RefCell<Vec<String>>,
        pub(crate) listing: String,
        pub(crate) refuse: Option<&'static str>,
        pub(crate) why: &'static str,
        pub(crate) pgrep: Result<(Option<i32>, &'static str), &'static str>,
    }

    impl Nft {
        pub(crate) fn serving(listing: String) -> Self {
            Nft {
                log: RefCell::new(Vec::new()),
                listing,
                refuse: None,
                why: "refused",
                pgrep: Ok((Some(1), "")),
            }
        }
    }

    impl Run for std::rc::Rc<Nft> {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            (**self).run(program, args)
        }
    }

    impl Run for Nft {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            let line = format!("{program} {}", args.join(" "));
            self.log.borrow_mut().push(line.clone());
            if program == Program::Pgrep {
                let (code, text) = self.pgrep.map_err(String::from)?;
                return Ok(Ran {
                    ok: code == Some(0),
                    code,
                    stdout: if code == Some(0) { text } else { "" }.into(),
                    stderr: if code == Some(0) { "" } else { text }.into(),
                });
            }
            let ok = self.refuse.is_none_or(|r| !line.starts_with(r));
            Ok(Ran {
                ok,
                code: Some(i32::from(!ok)),
                stdout: if ok && program == Program::Nft && args[0] == "-nn" {
                    self.listing.clone()
                } else {
                    String::new()
                },
                stderr: if ok {
                    String::new()
                } else {
                    format!("{line} {}", self.why)
                },
            })
        }
    }

    #[test]
    fn the_unit_and_drop_in_names_carry_the_id_and_the_uid() {
        assert_eq!(unit_name(&hobi()), "maknae-agent-fence@hobi.service");
        assert_eq!(drop_in_dir(&hobi()), "maknae-agent-fence@hobi.service.d");
        assert_eq!(user_drop_in_dir(990), "user@990.service.d");
        assert_eq!(user_drop_in_file(&hobi()), "maknae-fence-hobi.conf");
    }

    #[test]
    fn gather_reads_every_input() {
        let facts = FakeFacts::default();
        let f = gather(
            &facts,
            &hobi(),
            "hobi-svc",
            990,
            "https://vault.example:8200",
        )
        .unwrap();
        assert_eq!(f.agent, hobi());
        assert_eq!(f.uid, 990);
        assert_eq!(
            f.subuids,
            FakeFacts::default().subuids("hobi-svc", 990).unwrap()
        );
        assert_eq!(f.subuids.first(), Some(&(100000..=165535)));
        assert_eq!(
            f.proxy,
            vec!["127.0.0.1:9797".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            f.vault,
            vec!["192.0.2.10:8200".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(f.resolvers, vec!["127.0.0.53".parse::<IpAddr>().unwrap()]);
        assert_eq!(*facts.resolved.borrow(), ["vault.example:8200"]);
    }

    #[test]
    fn a_bracketed_ipv6_vault_resolves_without_dns() {
        let facts = FakeFacts::default();
        let f = gather(
            &facts,
            &hobi(),
            "hobi-svc",
            990,
            "https://[2001:db8::1]:8200",
        )
        .unwrap();
        assert_eq!(
            f.vault,
            vec!["[2001:db8::1]:8200".parse::<SocketAddr>().unwrap()]
        );
        assert!(facts.resolved.borrow().is_empty());
    }

    #[test]
    fn vault_without_a_port_uses_443() {
        let facts = FakeFacts::default();
        let f = gather(&facts, &hobi(), "hobi-svc", 990, "https://vault.example").unwrap();
        assert_eq!(
            f.vault,
            vec!["192.0.2.10:443".parse::<SocketAddr>().unwrap()]
        );
        let f = gather(&facts, &hobi(), "hobi-svc", 990, "https://192.0.2.11").unwrap();
        assert_eq!(
            f.vault,
            vec!["192.0.2.11:443".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn a_name_with_no_address_or_a_bad_vault_address_refuses() {
        let facts = FakeFacts::default();
        let e = gather(&facts, &hobi(), "hobi-svc", 990, "https://nowhere.example").unwrap_err();
        assert!(
            matches!(&e, EnrollError::FenceInput { what: "vault", detail }
                if detail.contains("https://nowhere.example")),
            "{e:?}"
        );
        let e = gather(&facts, &hobi(), "hobi-svc", 990, "http://vault.example").unwrap_err();
        assert!(
            matches!(&e, EnrollError::FenceInput { what: "vault", .. }),
            "{e:?}"
        );
    }

    #[test]
    fn a_missing_proxy_file_refuses_gathering() {
        let facts = FakeFacts {
            proxy: Err("/etc/maknae/proxy.yaml: not found"),
            ..FakeFacts::default()
        };
        let e = gather(&facts, &hobi(), "hobi-svc", 990, "https://vault.example").unwrap_err();
        assert!(
            matches!(&e, EnrollError::FenceInput { what: "proxy", .. }),
            "{e:?}"
        );
        assert!(facts.resolved.borrow().is_empty());
    }

    #[test]
    fn the_real_resolver_answers_an_address_literal_without_dns() {
        assert_eq!(
            RealHostFacts
                .resolve(&VaultHost::Ip("192.0.2.10".parse().unwrap()), 8200)
                .unwrap(),
            vec!["192.0.2.10:8200".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn place_enables_reloads_and_reads_back() {
        let f = inputs();
        let r = Nft::serving(listing(&f));
        place(&r, &f).unwrap();
        assert_eq!(
            *r.log.borrow(),
            [
                "/usr/bin/systemctl enable maknae-agent-fence@hobi.service",
                "/usr/bin/systemctl reload-or-restart maknae-agent-fence@hobi.service",
                "/usr/sbin/nft -nn list table inet maknae_agent_990",
            ]
        );
    }

    #[test]
    fn a_read_back_that_differs_in_any_line_refuses() {
        let f = inputs();
        for (from, to) in [
            ("\t\tcounter packets 7 bytes 420 drop", ""),
            ("127.0.0.1", "127.0.0.2"),
            ("100000-165535", "100000-165534"),
            ("policy accept", "policy drop"),
        ] {
            let r = Nft::serving(listing(&f).replacen(from, to, 1));
            let e = place(&r, &f).unwrap_err();
            assert!(
                matches!(&e, EnrollError::State(m)
                    if m.contains("maknae_agent_990")
                        && m.contains("was not (re)started")
                        && m.contains("--refresh-access")),
                "{from}: {e:?}"
            );
        }
    }

    #[test]
    fn a_failed_listing_refuses_with_its_stderr() {
        let f = inputs();
        let r = Nft {
            refuse: Some("/usr/sbin/nft"),
            ..Nft::serving(listing(&f))
        };
        let e = place(&r, &f).unwrap_err();
        assert!(
            matches!(&e, EnrollError::Command { program, detail }
                if program == "/usr/sbin/nft -nn list table inet maknae_agent_990"
                    && detail.contains("refused")),
            "{e:?}"
        );
    }

    struct Broken;

    impl Run for Broken {
        fn run(&self, program: Program, args: &[String]) -> Result<Ran, String> {
            match program {
                Program::Nft => Err("no such file".into()),
                _ => Nft::serving(String::new()).run(program, args),
            }
        }
    }

    fn left(e: &EnrollError, detail: &str) -> bool {
        matches!(e, EnrollError::AgentFenceLeft { agent, uid: Some(990), detail: d }
            if agent == "hobi" && d.contains(detail))
    }

    #[test]
    fn an_nft_that_cannot_run_leaves_the_fence_named() {
        let e = delete_table(&Broken, &hobi(), 990).unwrap_err();
        assert!(left(&e, "no such file"), "{e:?}");
    }

    #[test]
    fn delete_table_deletes_a_listed_table() {
        let r = Nft::serving(String::new());
        delete_table(&r, &hobi(), 990).unwrap();
        assert_eq!(
            *r.log.borrow(),
            [
                "/usr/bin/systemctl stop user@990.service",
                "/usr/bin/pgrep -u 990",
                "/usr/sbin/nft list table inet maknae_agent_990",
                "/usr/sbin/nft delete table inet maknae_agent_990",
            ]
        );
    }

    #[test]
    fn only_a_table_nft_says_does_not_exist_counts_as_gone() {
        let r = Nft {
            refuse: Some("/usr/sbin/nft list"),
            why: "Error: No such file or directory",
            ..Nft::serving(String::new())
        };
        delete_table(&r, &hobi(), 990).unwrap();
        assert_eq!(
            r.log.borrow().last().map(String::as_str),
            Some("/usr/sbin/nft list table inet maknae_agent_990")
        );
        for why in [
            "Error: Operation not permitted",
            "netlink: Error: Could not process rule",
        ] {
            let r = Nft {
                refuse: Some("/usr/sbin/nft list"),
                why,
                ..Nft::serving(String::new())
            };
            let e = delete_table(&r, &hobi(), 990).unwrap_err();
            assert!(left(&e, why), "{why}: {e:?}");
            assert!(!r.log.borrow().iter().any(|l| l.contains("nft delete")));
        }
    }

    fn kept(r: &Nft) -> bool {
        !r.log.borrow().iter().any(|l| l.contains("/usr/sbin/nft"))
    }

    #[test]
    fn a_user_manager_that_will_not_stop_keeps_the_table() {
        let r = Nft {
            refuse: Some("/usr/bin/systemctl stop user@990.service"),
            ..Nft::serving(String::new())
        };
        let e = delete_table(&r, &hobi(), 990).unwrap_err();
        assert!(left(&e, "user@990.service refused"), "{e:?}");
        assert_eq!(
            *r.log.borrow(),
            ["/usr/bin/systemctl stop user@990.service"]
        );
    }

    #[test]
    fn a_process_still_running_as_the_uid_keeps_the_table_and_is_named() {
        let r = Nft {
            pgrep: Ok((Some(0), "4242\n4243\n")),
            ..Nft::serving(String::new())
        };
        let e = delete_table(&r, &hobi(), 990).unwrap_err();
        assert!(
            left(&e, "processes 4242, 4243 still run as uid 990"),
            "{e:?}"
        );
        assert!(kept(&r), "{:?}", r.log.borrow());
    }

    #[test]
    fn a_pgrep_that_cannot_answer_keeps_the_table() {
        for (pgrep, detail) in [
            (
                Ok((Some(2), "pgrep: invalid user name")),
                "invalid user name",
            ),
            (Ok((None, "")), "/usr/bin/pgrep -u 990"),
            (Err("no such file"), "no such file"),
        ] {
            let r = Nft {
                pgrep,
                ..Nft::serving(String::new())
            };
            let e = delete_table(&r, &hobi(), 990).unwrap_err();
            assert!(left(&e, detail), "{detail}: {e:?}");
            assert!(kept(&r), "{:?}", r.log.borrow());
        }
    }

    #[test]
    fn a_failed_delete_leaves_the_fence_named() {
        let r = Nft {
            refuse: Some("/usr/sbin/nft delete"),
            ..Nft::serving(String::new())
        };
        let e = delete_table(&r, &hobi(), 990).unwrap_err();
        assert!(left(&e, "refused"), "{e:?}");
    }

    #[test]
    fn a_fence_left_behind_says_the_rest_was_removed_and_names_every_step() {
        let e = EnrollError::AgentFenceLeft {
            agent: "hobi".into(),
            uid: Some(990),
            detail: "Error: Operation not permitted".into(),
        };
        assert_eq!(
            e.to_string(),
            "agent hobi was removed except for its network fence (Error: Operation not permitted); remove it by hand: `systemctl disable --now maknae-agent-fence@hobi.service`, delete /etc/systemd/system/maknae-agent-fence@hobi.service.d/rules.conf and /etc/systemd/system/user@990.service.d/maknae-fence-hobi.conf, run `systemctl daemon-reload` and `systemctl stop user@990.service`, stop every process `pgrep -u 990` lists, then run `nft delete table inet maknae_agent_990`"
        );
        let e = EnrollError::AgentFenceLeft {
            agent: "hobi".into(),
            uid: None,
            detail: "Access denied".into(),
        };
        assert_eq!(
            e.to_string(),
            "agent hobi was removed except for its network fence (Access denied); remove it by hand: `systemctl disable --now maknae-agent-fence@hobi.service`, delete /etc/systemd/system/maknae-agent-fence@hobi.service.d/rules.conf and any /etc/systemd/system/user@*.service.d/maknae-fence-hobi.conf, then run `systemctl daemon-reload`"
        );
    }

    #[test]
    fn a_fence_with_no_recorded_uid_says_how_to_find_its_table() {
        let e = EnrollError::AgentFenceUidUnknown {
            agent: "hobi".into(),
        };
        assert_eq!(
            e.to_string(),
            "agent hobi was removed, but neither enrollment.yaml nor the state file recorded its account's uid, so its nftables table may remain: find the `inet maknae_agent_<uid>` table whose comment is \"maknae agent hobi\" in `nft list ruleset` and delete it with `nft delete table inet maknae_agent_<uid>`"
        );
    }

    fn removed(r: &Nft, uid: Option<u32>) -> Result<(), EnrollError> {
        remove(r, &hobi(), uid, || {
            r.log.borrow_mut().push("drop-ins".into());
            Ok(())
        })
    }

    #[test]
    fn remove_disables_the_fence_removes_its_drop_ins_then_deletes_the_table() {
        let r = Nft::serving(String::new());
        removed(&r, Some(990)).unwrap();
        assert_eq!(
            *r.log.borrow(),
            [
                "/usr/bin/systemctl disable --now maknae-agent-fence@hobi.service",
                "drop-ins",
                "/usr/bin/systemctl daemon-reload",
                "/usr/bin/systemctl stop user@990.service",
                "/usr/bin/pgrep -u 990",
                "/usr/sbin/nft list table inet maknae_agent_990",
                "/usr/sbin/nft delete table inet maknae_agent_990",
            ]
        );
    }

    #[test]
    fn remove_without_a_uid_tears_the_rest_down_then_names_the_table_left() {
        let r = Nft::serving(String::new());
        let e = removed(&r, None).unwrap_err();
        assert!(
            matches!(&e, EnrollError::AgentFenceUidUnknown { agent } if agent == "hobi"),
            "{e:?}"
        );
        assert_eq!(
            *r.log.borrow(),
            [
                "/usr/bin/systemctl disable --now maknae-agent-fence@hobi.service",
                "drop-ins",
                "/usr/bin/systemctl daemon-reload",
            ]
        );
    }

    #[test]
    fn remove_tolerates_only_a_fence_template_that_is_not_installed() {
        let r = Nft {
            refuse: Some("/usr/bin/systemctl disable --now maknae-agent-fence@"),
            why:
                "Failed to disable unit: Unit file maknae-agent-fence@hobi.service does not exist.",
            ..Nft::serving(String::new())
        };
        removed(&r, Some(990)).unwrap();
        assert_eq!(
            r.log.borrow().last().map(String::as_str),
            Some("/usr/sbin/nft delete table inet maknae_agent_990")
        );

        for why in [
            "Failed to disable unit: Access denied",
            "Failed to disable unit: Unit file maknae-agent@hobi.service does not exist.",
        ] {
            let r = Nft {
                refuse: Some("/usr/bin/systemctl disable --now maknae-agent-fence@"),
                why,
                ..Nft::serving(String::new())
            };
            let e = removed(&r, Some(990)).unwrap_err();
            assert!(left(&e, why), "{why}: {e:?}");
            assert_eq!(r.log.borrow().len(), 1, "{why}");
        }
    }

    #[test]
    fn a_failure_anywhere_in_remove_leaves_the_fence_named_and_stops_there() {
        let r = Nft::serving(String::new());
        let e = remove(&r, &hobi(), Some(990), || {
            Err(EnrollError::State("drop-ins refused".into()))
        })
        .unwrap_err();
        assert!(left(&e, "drop-ins refused"), "{e:?}");
        assert_eq!(r.log.borrow().len(), 1);

        let r = Nft {
            refuse: Some("/usr/bin/systemctl daemon-reload"),
            ..Nft::serving(String::new())
        };
        let e = removed(&r, Some(990)).unwrap_err();
        assert!(left(&e, "daemon-reload refused"), "{e:?}");
        assert!(!r.log.borrow().iter().any(|l| l.contains("nft")));

        let r = Nft {
            refuse: Some("/usr/sbin/nft delete"),
            ..Nft::serving(String::new())
        };
        let e = removed(&r, Some(990)).unwrap_err();
        assert!(left(&e, "refused"), "{e:?}");
        let r = Nft {
            pgrep: Ok((Some(0), "4242\n")),
            ..Nft::serving(String::new())
        };
        let e = removed(&r, Some(990)).unwrap_err();
        assert!(left(&e, "processes 4242 still run"), "{e:?}");
        assert!(kept(&r), "{:?}", r.log.borrow());

        let r = Nft {
            refuse: Some("/usr/sbin/nft delete"),
            ..Nft::serving(String::new())
        };
        let e = removed(&r, Some(990)).unwrap_err();
        assert!(!matches!(
            &e,
            EnrollError::AgentFenceLeft { detail, .. } if detail.contains("network fence")
        ));
    }

    #[test]
    fn remove_without_a_record_removes_the_user_manager_drop_in_by_id() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("fence-drop-ins");
        remove_drop_ins(&units, &hobi()).unwrap();
        let rules = dir.join(drop_in_dir(&hobi()));
        std::fs::create_dir(&rules).unwrap();
        std::fs::write(rules.join(RULES_FILE), "").unwrap();
        std::fs::write(rules.join("operator.conf"), "").unwrap();
        for uid in [990, 991] {
            let d = dir.join(user_drop_in_dir(uid));
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join("maknae-fence-other.conf"), "").unwrap();
        }
        let ours = dir
            .join(user_drop_in_dir(990))
            .join(user_drop_in_file(&hobi()));
        std::fs::write(&ours, "").unwrap();
        let elsewhere = dir.join("other@990.service.d");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join(user_drop_in_file(&hobi())), "").unwrap();
        std::fs::write(dir.join("user@992.service.d"), "").unwrap();

        remove_drop_ins(&units, &hobi()).unwrap();
        assert!(!rules.join(RULES_FILE).exists());
        assert!(rules.join("operator.conf").exists());
        assert!(dir.join(user_drop_in_dir(990)).is_dir());
        assert!(!ours.exists());
        for uid in [990, 991] {
            assert!(dir
                .join(user_drop_in_dir(uid))
                .join("maknae-fence-other.conf")
                .exists());
        }
        assert!(elsewhere.join(user_drop_in_file(&hobi())).exists());
        remove_drop_ins(&units, &hobi()).unwrap();
    }

    #[test]
    fn a_start_keeps_only_the_current_uids_user_manager_drop_in() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("fence-keep-current");
        for uid in [610, 614] {
            let d = dir.join(user_drop_in_dir(uid));
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join(user_drop_in_file(&hobi())), "").unwrap();
        }
        let jin = dir.join(user_drop_in_dir(609));
        std::fs::create_dir(&jin).unwrap();
        std::fs::write(jin.join("maknae-fence-jin.conf"), "").unwrap();
        remove_user_drop_ins(&units, &hobi(), Some(614)).unwrap();
        assert!(!dir.join(user_drop_in_dir(610)).exists());
        assert!(dir
            .join(user_drop_in_dir(614))
            .join(user_drop_in_file(&hobi()))
            .exists());
        assert!(jin.join("maknae-fence-jin.conf").exists());
    }

    #[test]
    fn remove_drop_ins_removes_the_directories_it_empties_and_no_other() {
        let (dir, units) = super::super::agent::tests::scratch_anchor("fence-drop-in-dirs");
        let rules = dir.join(drop_in_dir(&hobi()));
        std::fs::create_dir(&rules).unwrap();
        std::fs::write(rules.join(RULES_FILE), "").unwrap();
        let ours = dir.join(user_drop_in_dir(990));
        std::fs::create_dir(&ours).unwrap();
        std::fs::write(ours.join(user_drop_in_file(&hobi())), "").unwrap();
        let empty = dir.join(user_drop_in_dir(991));
        std::fs::create_dir(&empty).unwrap();
        let target = dir.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join(user_drop_in_file(&hobi())), "").unwrap();
        let linked = dir.join(user_drop_in_dir(993));
        std::os::unix::fs::symlink(&target, &linked).unwrap();

        remove_drop_ins(&units, &hobi()).unwrap();
        assert!(std::fs::symlink_metadata(&rules).is_err());
        assert!(std::fs::symlink_metadata(&ours).is_err());
        assert!(empty.is_dir());
        assert!(std::fs::symlink_metadata(&linked)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(target.join(user_drop_in_file(&hobi())).exists());
        remove_drop_ins(&units, &hobi()).unwrap();
    }
}
