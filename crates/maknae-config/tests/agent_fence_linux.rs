//! #566: the agent uid fence on a live Linux host, as root. Each test creates a throwaway
//! system account with a subordinate uid range and removes it, with every table, unit and
//! drop-in it made, on the way out:
//!
//! `sudo target/debug/deps/agent_fence_linux-<hash> --ignored --nocapture`
//!
//! The lifecycle test drives `nftables.service` where firewalld is inactive, and firewalld
//! where it is active. The `nftables.service` path refuses to run on a host with nft tables
//! of its own, because stopping that unit flushes the whole ruleset.
#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)]

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::ops::RangeInclusive;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use maknae_config::{
    expected_listing, normalize_listing, table_name, transaction, unit_drop_in, AgentId,
    FenceInputs,
};

const NFT: &str = "/usr/sbin/nft";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const FIREWALL_CMD: &str = "/usr/bin/firewall-cmd";
const UNIT_DIR: &str = "/etc/systemd/system";
const FENCE_TEMPLATE: &str = include_str!("../../../packaging/common/maknae-agent-fence@.service");
const AGENT_TEMPLATE: &str = include_str!("../../../packaging/common/maknae-agent@.service");
const RESOLVER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const VAULT_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
const TIMED_OUT: i32 = 124;

static SERIAL: Mutex<()> = Mutex::new(());

fn run(program: &str, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{program} {args:?}: {e}"))
}

fn ok(program: &str, args: &[&str]) -> String {
    let out = run(program, args);
    assert!(
        out.status.success(),
        "{program} {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn step(program: &str, args: &[&str]) {
    ok(program, args);
    let deadline = Instant::now() + Duration::from_secs(15);
    while ok(SYSTEMCTL, &["list-jobs", "--no-legend"])
        .lines()
        .any(|l| {
            ["maknae-agent", "nftables", "firewalld"]
                .iter()
                .any(|u| l.contains(u))
        })
    {
        assert!(
            Instant::now() < deadline,
            "jobs still queued after {args:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn quiet(program: &str, args: &[&str]) {
    let _ = run(program, args);
}

fn assert_root() {
    assert_eq!(ok("/usr/bin/id", &["-u"]).trim(), "0", "run through sudo");
    assert_eq!(ok("/usr/sbin/getenforce", &[]).trim(), "Enforcing");
}

fn audit_since() -> (String, String) {
    (
        ok("/usr/bin/date", &["+%x"]).trim().to_owned(),
        ok("/usr/bin/date", &["+%H:%M:%S"]).trim().to_owned(),
    )
}

fn ausearch(kind: &str, since: &(String, String)) -> String {
    let out = run(
        "/usr/sbin/ausearch",
        &["-i", "-m", kind, "-ts", &since.0, &since.1],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let records = out.status.success() && stdout.lines().any(|l| l.starts_with("type="));
    assert!(
        records || stderr.contains("<no matches>"),
        "ausearch -m {kind} -ts {} {} did not search: {stderr}",
        since.0,
        since.1
    );
    stdout
}

fn assert_no_denials(since: &(String, String)) {
    for kind in ["AVC,USER_AVC", "FANOTIFY"] {
        for line in ausearch(kind, since).lines() {
            assert!(
                !line.contains("nft") && !line.contains("iptables_t"),
                "{kind} denial: {line}"
            );
        }
    }
}

fn assert_a_rejected_window_fails() {
    let bad = ("13/45/2026".to_owned(), "25:61:61".to_owned());
    let refused = std::panic::catch_unwind(|| ausearch("AVC", &bad));
    assert!(refused.is_err(), "a rejected -ts passed as a search");
}

struct Account {
    name: String,
    uid: u32,
    gid: u32,
    range: Option<RangeInclusive<u32>>,
}

impl Account {
    fn create(name: &str, range: Option<RangeInclusive<u32>>) -> Self {
        let subuid = std::fs::read_to_string("/etc/subuid").unwrap_or_default();
        for line in subuid.lines().filter(|_| range.is_some()) {
            let f: Vec<&str> = line.split(':').collect();
            let (Some(lo), Some(n)) = (
                f.get(1).and_then(|s| s.parse::<u64>().ok()),
                f.get(2).and_then(|s| s.parse::<u64>().ok()),
            ) else {
                continue;
            };
            let r = range.as_ref().unwrap();
            assert!(
                lo + n <= u64::from(*r.start()) || lo > u64::from(*r.end()),
                "{r:?} overlaps /etc/subuid line {line:?}"
            );
        }
        ok(
            "/usr/sbin/useradd",
            &[
                "-r",
                "-M",
                "-s",
                "/usr/sbin/nologin",
                "-c",
                "maknae fence test",
                name,
            ],
        );
        let account = Self {
            name: name.to_owned(),
            uid: ok("/usr/bin/id", &["-u", name]).trim().parse().unwrap(),
            gid: ok("/usr/bin/id", &["-g", name]).trim().parse().unwrap(),
            range,
        };
        if let Some(range) = account.range_arg() {
            ok("/usr/sbin/usermod", &["--add-subuids", &range, name]);
        }
        account
    }

    fn range_arg(&self) -> Option<String> {
        self.range
            .as_ref()
            .map(|r| format!("{}-{}", r.start(), r.end()))
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        if let Some(range) = self.range_arg() {
            quiet("/usr/sbin/usermod", &["--del-subuids", &range, &self.name]);
        }
        quiet("/usr/sbin/userdel", &[&self.name]);
    }
}

struct Table(u32);

impl Table {
    fn load(f: &FenceInputs) -> Self {
        let mut child = Command::new(NFT)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(transaction(f).as_bytes())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "nft -f - refused the transaction"
        );
        Self(f.uid)
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        delete_table(self.0);
    }
}

fn delete_table(uid: u32) {
    let t = table_name(uid);
    if run(NFT, &["list", "table", "inet", &t]).status.success() {
        quiet(NFT, &["delete", "table", "inet", &t]);
    }
}

fn listing(uid: u32) -> Option<Vec<String>> {
    let out = run(NFT, &["-nn", "list", "table", "inet", &table_name(uid)]);
    out.status
        .success()
        .then(|| normalize_listing(&String::from_utf8_lossy(&out.stdout)))
}

fn drops(uid: u32) -> u64 {
    let chain = ok(
        NFT,
        &["-nn", "list", "chain", "inet", &table_name(uid), "agent"],
    );
    let words: Vec<&str> = chain.split_whitespace().collect();
    let at = words
        .windows(2)
        .position(|w| w == ["counter", "packets"])
        .expect("the agent chain has a counter");
    words[at + 2].parse().unwrap()
}

fn as_ids(ids: Option<(u32, u32)>, script: &str) -> (i32, Duration) {
    let mut args: Vec<String> = vec!["2".into()];
    if let Some((uid, gid)) = ids {
        args.extend([
            "/usr/bin/setpriv".into(),
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            "--clear-groups".into(),
        ]);
    }
    args.extend(["/usr/bin/bash".into(), "-c".into(), script.into()]);
    let start = Instant::now();
    let status = Command::new("/usr/bin/timeout")
        .args(&args)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    (status.code().unwrap_or(-1), start.elapsed())
}

fn connect(ids: Option<(u32, u32)>, to: SocketAddr) -> i32 {
    as_ids(ids, &format!("exec 3<>/dev/tcp/{}/{}", to.ip(), to.port())).0
}

fn udp_reaches(ids: Option<(u32, u32)>, socket: &UdpSocket) -> bool {
    let to = socket.local_addr().unwrap();
    as_ids(
        ids,
        &format!(
            "exec 3<>/dev/udp/{}/{}; printf ping >&3",
            to.ip(),
            to.port()
        ),
    );
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut buf = [0u8; 16];
    matches!(socket.recv(&mut buf), Ok(4) if &buf[..4] == b"ping")
}

fn answers_on_loopback(ids: (u32, u32), client: Option<(u32, u32)>) -> bool {
    let mut server = Command::new("/usr/bin/setpriv")
        .args([
            format!("--reuid={}", ids.0),
            format!("--regid={}", ids.1),
            "--clear-groups".into(),
            "/usr/bin/python3".into(),
            "-c".into(),
            "import socket\ns = socket.socket()\ns.bind(('127.0.0.1', 0))\ns.listen()\nprint(s.getsockname()[1], flush=True)\nc, _ = s.accept()\nc.sendall(b'pong')\nc.close()".into(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut port = String::new();
    let read = std::io::BufRead::read_line(
        &mut std::io::BufReader::new(server.stdout.take().unwrap()),
        &mut port,
    );
    let mut got = Vec::new();
    if let (Ok(_), Ok(port)) = (read, port.trim().parse::<u16>()) {
        match client {
            None => {
                let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                if let Ok(mut stream) =
                    std::net::TcpStream::connect_timeout(&to, Duration::from_secs(2))
                {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = std::io::Read::read_to_end(&mut stream, &mut got);
                }
            }
            Some((uid, gid)) => {
                let out = Command::new("/usr/bin/timeout")
                    .args([
                        "3".to_string(),
                        "/usr/bin/setpriv".into(),
                        format!("--reuid={uid}"),
                        format!("--regid={gid}"),
                        "--clear-groups".into(),
                        "/usr/bin/bash".into(),
                        "-c".into(),
                        format!("exec 3<>/dev/tcp/127.0.0.1/{port} && cat <&3"),
                    ])
                    .stderr(Stdio::null())
                    .output()
                    .unwrap();
                got = out.stdout;
            }
        }
    }
    let _ = server.kill();
    let _ = server.wait();
    got == b"pong"
}

fn host_address() -> IpAddr {
    let out = ok(
        "/usr/sbin/ip",
        &["-4", "-o", "addr", "show", "scope", "global"],
    );
    let words: Vec<&str> = out.split_whitespace().collect();
    let at = words
        .iter()
        .position(|w| *w == "inet")
        .expect("a global IPv4 address");
    words[at + 1].split('/').next().unwrap().parse().unwrap()
}

fn bind(ip: IpAddr) -> TcpListener {
    TcpListener::bind(SocketAddr::new(ip, 0)).unwrap()
}

fn addr(l: &TcpListener) -> SocketAddr {
    l.local_addr().unwrap()
}

fn fence_inputs(
    id: &str,
    account: &Account,
    proxy: Vec<SocketAddr>,
    vault: Vec<SocketAddr>,
) -> FenceInputs {
    let mut resolvers = maknae_io::host_resolvers().unwrap();
    resolvers.push(IpAddr::V4(RESOLVER));
    let subuids = maknae_io::subordinate_uids(&account.name, account.uid).unwrap();
    assert_eq!(subuids, account.range.iter().cloned().collect::<Vec<_>>());
    FenceInputs {
        agent: AgentId::parse(id).unwrap(),
        uid: account.uid,
        subuids,
        proxy,
        vault,
        resolvers,
    }
}

#[test]
#[ignore = "root on a Linux host; see the file header"]
fn the_fence_admits_proxy_vault_and_dns_and_drops_the_rest() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_root();
    let since = audit_since();
    let account = Account::create("mkfence566a", Some(1_500_000_000..=1_500_065_535));
    let agent = Some((account.uid, account.gid));
    let first = *account.range.as_ref().unwrap().start();
    let subordinate = Some((first + 5, first + 5));
    let nobody = Some((65534, 65534));

    let proxy4 = bind(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let proxy6 = bind("::1".parse().unwrap());
    let vault = bind(IpAddr::V4(VAULT_IP));
    let other = bind(host_address());
    let other_port = bind(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let vault_other_port = bind(IpAddr::V4(VAULT_IP));
    let resolver_other_port = bind(IpAddr::V4(RESOLVER));
    let dns_tcp = TcpListener::bind(SocketAddr::new(IpAddr::V4(RESOLVER), 53)).unwrap();
    let dns_udp = UdpSocket::bind(SocketAddr::new(IpAddr::V4(RESOLVER), 53)).unwrap();
    let off_dns_udp = UdpSocket::bind(SocketAddr::new(IpAddr::V4(RESOLVER), 0)).unwrap();
    let closed = addr(&bind(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let inputs = fence_inputs(
        "fence566a",
        &account,
        vec![addr(&proxy4), addr(&proxy6)],
        vec![addr(&vault)],
    );
    let table = Table::load(&inputs);
    assert_eq!(listing(table.0), Some(expected_listing(&inputs)));

    let before = drops(account.uid);
    assert_eq!(connect(agent, addr(&proxy4)), 0, "agent to the proxy (v4)");
    assert_eq!(connect(agent, addr(&proxy6)), 0, "agent to the proxy (v6)");
    assert_eq!(connect(agent, addr(&vault)), 0, "agent to Vault");
    assert_eq!(
        connect(agent, addr(&dns_tcp)),
        0,
        "agent to the resolver over TCP"
    );
    assert!(
        udp_reaches(agent, &dns_udp),
        "agent to the resolver over UDP"
    );
    assert_eq!(
        connect(subordinate, addr(&proxy4)),
        0,
        "subordinate uid to the proxy"
    );
    assert!(
        answers_on_loopback((account.uid, account.gid), None),
        "the agent answers root's local connection to its socket"
    );
    assert_eq!(
        before,
        drops(account.uid),
        "nothing admitted was counted as dropped"
    );

    assert_eq!(
        connect(agent, addr(&other)),
        TIMED_OUT,
        "agent to another address"
    );
    assert_eq!(
        connect(agent, addr(&other_port)),
        TIMED_OUT,
        "agent to another port"
    );
    assert_eq!(
        connect(agent, addr(&vault_other_port)),
        TIMED_OUT,
        "agent to the Vault address on another port"
    );
    assert_eq!(
        connect(agent, addr(&resolver_other_port)),
        TIMED_OUT,
        "agent to the resolver over TCP on another port"
    );
    assert!(
        !udp_reaches(agent, &off_dns_udp),
        "agent to UDP off port 53"
    );
    assert_eq!(
        connect(subordinate, addr(&other)),
        TIMED_OUT,
        "subordinate uid elsewhere"
    );
    assert!(
        !answers_on_loopback((account.uid, account.gid), nobody),
        "the agent answered another uid's local connection"
    );
    let after = drops(account.uid);
    assert!(after >= before + 7, "drop counter {before} -> {after}");

    assert_eq!(connect(None, addr(&other)), 0, "root is not fenced");
    assert_eq!(
        connect(nobody, addr(&other)),
        0,
        "another uid is not fenced"
    );
    assert!(
        udp_reaches(nobody, &off_dns_udp),
        "another uid's UDP is not fenced"
    );
    let (code, took) = as_ids(
        None,
        &format!("exec 3<>/dev/tcp/{}/{}", closed.ip(), closed.port()),
    );
    assert_eq!(code, 1, "a closed port is refused");
    assert!(
        took < Duration::from_secs(1),
        "refused in {took:?}: the kernel's RST passed"
    );
    let (code, took) = as_ids(
        agent,
        &format!("exec 3<>/dev/tcp/127.0.0.1/{}", addr(&proxy4).port()),
    );
    assert_eq!(code, 0);
    assert!(took < Duration::from_secs(1));

    drop(table);
    assert_eq!(listing(account.uid), None);
    assert_no_denials(&since);
}

struct Units {
    id: String,
    uid: u32,
    firewalld: bool,
    nftables: bool,
}

impl Units {
    fn fence(&self) -> String {
        format!("maknae-agent-fence@{}.service", self.id)
    }

    fn agent(&self) -> String {
        format!("maknae-agent@{}.service", self.id)
    }

    fn install(f: &FenceInputs, account: &Account, firewalld: bool, nftables: bool) -> Self {
        let units = Self {
            id: f.agent.as_str().to_owned(),
            uid: f.uid,
            firewalld,
            nftables,
        };
        let dir = Path::new(UNIT_DIR);
        for unit in [units.fence(), units.agent()] {
            assert!(!dir.join(&unit).exists(), "{unit} already exists");
            assert!(
                !dir.join(format!("{unit}.d")).exists(),
                "{unit}.d already exists"
            );
        }
        std::fs::write(dir.join(units.fence()), FENCE_TEMPLATE).unwrap();
        std::fs::write(dir.join(units.agent()), AGENT_TEMPLATE).unwrap();
        std::fs::create_dir(dir.join(format!("{}.d", units.fence()))).unwrap();
        std::fs::write(
            dir.join(format!("{}.d/rules.conf", units.fence())),
            unit_drop_in(f),
        )
        .unwrap();
        std::fs::create_dir(dir.join(format!("{}.d", units.agent()))).unwrap();
        std::fs::write(
            dir.join(format!("{}.d/test.conf", units.agent())),
            format!(
                "[Service]\nExecStart=\nExecStart=/usr/bin/sleep infinity\nLoadCredentialEncrypted=\nUser={0}\nGroup={0}\n",
                account.name
            ),
        )
        .unwrap();
        for unit in [units.fence(), units.agent()] {
            ok(
                "/usr/sbin/restorecon",
                &[
                    "-R",
                    &format!("{UNIT_DIR}/{unit}"),
                    &format!("{UNIT_DIR}/{unit}.d"),
                ],
            );
        }
        ok(SYSTEMCTL, &["daemon-reload"]);
        ok(SYSTEMCTL, &["enable", &units.fence()]);
        assert!(dir
            .join("nftables.service.wants")
            .join(units.fence())
            .exists());
        units
    }

    fn state(&self, unit: &str) -> String {
        String::from_utf8_lossy(&run(SYSTEMCTL, &["is-active", unit]).stdout)
            .trim()
            .to_owned()
    }

    fn invocation(&self) -> String {
        ok(
            SYSTEMCTL,
            &["show", "-p", "InvocationID", "--value", &self.agent()],
        )
        .trim()
        .to_owned()
    }
}

impl Drop for Units {
    fn drop(&mut self) {
        quiet(SYSTEMCTL, &["stop", &self.agent()]);
        quiet(SYSTEMCTL, &["disable", "--now", &self.fence()]);
        for unit in [self.fence(), self.agent()] {
            let _ = std::fs::remove_dir_all(format!("{UNIT_DIR}/{unit}.d"));
            let _ = std::fs::remove_file(format!("{UNIT_DIR}/{unit}"));
        }
        quiet(SYSTEMCTL, &["daemon-reload"]);
        quiet(SYSTEMCTL, &["reset-failed", &self.agent(), &self.fence()]);
        for (unit, was) in [("nftables", self.nftables), ("firewalld", self.firewalld)] {
            let now = self.state(unit) == "active";
            if now && !was {
                quiet(SYSTEMCTL, &["stop", unit]);
            } else if was && !now {
                quiet(SYSTEMCTL, &["start", unit]);
            }
        }
        delete_table(self.uid);
    }
}

fn firewalld_view() -> Vec<String> {
    let zone = ok(FIREWALL_CMD, &["--get-default-zone"]);
    vec![
        ok("/usr/bin/rpm", &["-q", "firewalld"]),
        ok(SYSTEMCTL, &["is-active", "firewalld"]),
        ok(FIREWALL_CMD, &["--state"]),
        ok(FIREWALL_CMD, &["--get-active-zones"]),
        ok(
            FIREWALL_CMD,
            &["--list-all", &format!("--zone={}", zone.trim())],
        ),
        ok(
            "/usr/bin/grep",
            &["^FirewallBackend", "/etc/firewalld/firewalld.conf"],
        ),
        ok(FIREWALL_CMD, &["--list-all-zones"]),
        String::from_utf8_lossy(&run(SYSTEMCTL, &["is-enabled", "nftables"]).stdout).into_owned(),
    ]
}

fn settled_firewalld_view(want: &[String]) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let view = firewalld_view();
        if view == want || Instant::now() > deadline {
            return view;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
#[ignore = "root on a Linux host; see the file header"]
fn the_fence_survives_the_nftables_lifecycle() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_root();
    assert_a_rejected_window_fails();
    let since = audit_since();
    let firewalld = run(SYSTEMCTL, &["is-active", "--quiet", "firewalld"])
        .status
        .success();
    let nftables = run(SYSTEMCTL, &["is-active", "--quiet", "nftables"])
        .status
        .success();
    let account = Account::create("mkfence566b", None);
    let agent_ids = Some((account.uid, account.gid));
    let proxy = bind(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let vault = bind(IpAddr::V4(VAULT_IP));
    let other = bind(host_address());
    let inputs = fence_inputs(
        "fence566b",
        &account,
        vec![addr(&proxy)],
        vec![addr(&vault)],
    );
    let expected = Some(expected_listing(&inputs));
    assert!(expected
        .iter()
        .flatten()
        .any(|l| *l == format!("meta skuid {} jump agent", account.uid)));
    let reaches = || {
        assert_eq!(connect(agent_ids, addr(&proxy)), 0, "agent to the proxy");
        assert_eq!(connect(agent_ids, addr(&vault)), 0, "agent to Vault");
        assert_eq!(
            connect(agent_ids, addr(&other)),
            TIMED_OUT,
            "agent elsewhere"
        );
    };

    if firewalld {
        assert!(!nftables, "firewalld and nftables.service both active");
        let before = firewalld_view();
        let units = Units::install(&inputs, &account, firewalld, nftables);
        step(SYSTEMCTL, &["start", &units.agent()]);
        assert_eq!(units.state(&units.fence()), "active");
        assert_eq!(units.state(&units.agent()), "active");
        assert_eq!(listing(account.uid), expected);
        let invocation = units.invocation();
        reaches();
        assert_eq!(
            firewalld_view(),
            before,
            "loading the fence changed firewalld"
        );

        let steps: [&[&str]; 5] = [
            &[FIREWALL_CMD, "--reload"],
            &[FIREWALL_CMD, "--complete-reload"],
            &[SYSTEMCTL, "restart", "firewalld"],
            &[SYSTEMCTL, "stop", "firewalld"],
            &[SYSTEMCTL, "start", "firewalld"],
        ];
        for transition in steps {
            step(transition[0], &transition[1..]);
            assert_eq!(listing(account.uid), expected, "table after {transition:?}");
            assert_eq!(
                units.state(&units.fence()),
                "active",
                "fence after {transition:?}"
            );
            assert_eq!(
                units.state(&units.agent()),
                "active",
                "agent after {transition:?}"
            );
            assert_eq!(
                units.invocation(),
                invocation,
                "agent untouched by {transition:?}"
            );
            reaches();
        }
        assert_eq!(
            settled_firewalld_view(&before),
            before,
            "firewalld after the cycle"
        );
        drop(units);
    } else {
        assert!(!nftables, "nftables.service is already active");
        assert_eq!(
            ok(NFT, &["list", "tables"]),
            "",
            "stopping nftables.service would flush this host's tables"
        );
        let units = Units::install(&inputs, &account, firewalld, nftables);
        step(SYSTEMCTL, &["start", "nftables"]);
        assert_eq!(
            units.state(&units.fence()),
            "active",
            "nftables pulls the fence in"
        );
        assert_eq!(listing(account.uid), expected);
        step(SYSTEMCTL, &["start", &units.agent()]);
        let first = units.invocation();
        reaches();

        step(SYSTEMCTL, &["restart", "nftables"]);
        assert_eq!(listing(account.uid), expected, "table after restart");
        assert_eq!(units.state(&units.fence()), "active");
        assert_eq!(units.state(&units.agent()), "active");
        let second = units.invocation();
        assert_ne!(second, first, "restart restarts the agent");
        reaches();

        step(SYSTEMCTL, &["reload", "nftables"]);
        assert_eq!(listing(account.uid), expected, "table after reload");
        assert_eq!(units.state(&units.fence()), "active");
        assert_eq!(units.state(&units.agent()), "active");
        assert_eq!(units.invocation(), second, "reload leaves the agent alone");
        reaches();

        step(SYSTEMCTL, &["stop", "nftables"]);
        assert_eq!(
            units.state(&units.fence()),
            "inactive",
            "stop stops the fence"
        );
        assert_eq!(
            units.state(&units.agent()),
            "inactive",
            "and the agent with it"
        );
        assert_eq!(listing(account.uid), None, "stop flushed the ruleset");

        step(SYSTEMCTL, &["start", "nftables"]);
        assert_eq!(listing(account.uid), expected, "table after start");
        assert_eq!(units.state(&units.fence()), "active");
        assert_eq!(
            units.state(&units.agent()),
            "inactive",
            "start leaves the agent stopped"
        );
        drop(units);
    }
    assert_eq!(listing(account.uid), None);
    assert!(!Path::new(UNIT_DIR)
        .join("maknae-agent-fence@fence566b.service")
        .exists());
    assert_no_denials(&since);
}
