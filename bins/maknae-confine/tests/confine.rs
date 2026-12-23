#![allow(clippy::disallowed_methods)]

use maknae_confine::{
    decode, encode, forward, forwarder_ruleset, invocation, plan, read_spec, Applied,
    ConfineRefusal, Invocation, MAX_FORWARDS, MAX_RULESET_BYTES, READY, READY_WAIT, REFUSED,
};
use maknae_proto::launch::confine::{
    Forward, LandlockMode, RulesetSpec, CONFINE_PATH, PROXY_SOCKET,
};
use std::ffi::{CString, OsString};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

type Test = (&'static str, fn());

const PORTABLE: &[Test] = &[
    (
        "missing_landlock_refuses_when_required",
        missing_landlock_refuses_when_required,
    ),
    (
        "abi_five_refuses_when_required",
        abi_five_refuses_when_required,
    ),
    (
        "missing_landlock_records_when_recorded",
        missing_landlock_records_when_recorded,
    ),
    (
        "every_abi_below_six_names_its_first_missing_feature",
        every_abi_below_six_names_its_first_missing_feature,
    ),
    (
        "a_refusal_names_the_feature_and_the_abi",
        a_refusal_names_the_feature_and_the_abi,
    ),
    (
        "an_unreadable_ruleset_path_is_escaped_in_the_refusal",
        an_unreadable_ruleset_path_is_escaped_in_the_refusal,
    ),
    (
        "a_forward_plans_once_its_port_and_socket_are_checked",
        a_forward_plans_once_its_port_and_socket_are_checked,
    ),
    (
        "the_forward_only_mode_takes_a_port_and_an_absolute_socket",
        the_forward_only_mode_takes_a_port_and_an_absolute_socket,
    ),
    (
        "the_forwarder_reads_only_under_maknae_and_writes_nothing",
        the_forwarder_reads_only_under_maknae_and_writes_nothing,
    ),
    (
        "the_forwarder_is_started_from_the_mounted_confine",
        the_forwarder_is_started_from_the_mounted_confine,
    ),
    (
        "forward_copies_both_ways_until_the_socket_refuses",
        forward_copies_both_ways_until_the_socket_refuses,
    ),
    ("forward_caps_its_connections", forward_caps_its_connections),
    (
        "forward_drops_a_connection_it_cannot_connect_and_continues",
        forward_drops_a_connection_it_cannot_connect_and_continues,
    ),
    (
        "forward_ends_when_the_socket_refuses",
        forward_ends_when_the_socket_refuses,
    ),
    ("a_relative_path_refuses", a_relative_path_refuses),
    (
        "a_dot_or_dot_dot_path_refuses",
        a_dot_or_dot_dot_path_refuses,
    ),
    (
        "an_oversized_or_malformed_spec_refuses",
        an_oversized_or_malformed_spec_refuses,
    ),
    (
        "the_tool_argv_follows_the_separator",
        the_tool_argv_follows_the_separator,
    ),
    (
        "an_encoded_ruleset_decodes_to_itself",
        an_encoded_ruleset_decodes_to_itself,
    ),
    (
        "an_oversized_ruleset_does_not_encode",
        an_oversized_ruleset_does_not_encode,
    ),
    (
        "a_kernel_below_the_planned_abi_refuses_in_both_modes",
        a_kernel_below_the_planned_abi_refuses_in_both_modes,
    ),
    (
        "the_refusal_code_is_none_of_podmans",
        the_refusal_code_is_none_of_podmans,
    ),
];

#[cfg(not(target_os = "linux"))]
const ELSEWHERE: &[Test] = &[("the_binary_refuses_off_linux", the_binary_refuses_off_linux)];

#[cfg(not(target_os = "linux"))]
fn the_binary_refuses_off_linux() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_maknae-confine"))
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(i32::from(REFUSED)), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "maknae-confine: tool confinement is not built on macOS (#478)\n"
    );
    assert!(out.stdout.is_empty(), "{out:?}");
}

fn main() {
    #[cfg(target_os = "linux")]
    linux::stage();
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_child_subreaper(true).unwrap();
    #[cfg(target_os = "linux")]
    let tests = [PORTABLE, linux::TESTS].concat();
    #[cfg(not(target_os = "linux"))]
    let tests = [PORTABLE, ELSEWHERE].concat();
    std::process::exit(harness(&tests));
}

/// Kills and reaps every child of this harness when dropped, the forwarders it adopted as
/// their parents ended included.
struct Reaper;

impl Drop for Reaper {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        linux::reap_children();
    }
}

/// Unset, the harness stops at the first failure, so a mutant fails within cargo-mutants' timeout.
const RUN_EVERY: &str = "SENTINEL_CONFINE_RUN_EVERY";

fn harness(tests: &[Test]) -> i32 {
    let mut args = std::env::args().skip(1);
    let (mut filters, mut skips, mut exact, mut list) = (Vec::new(), Vec::new(), false, false);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--list" => list = true,
            "--exact" => exact = true,
            "--skip" => skips.extend(args.next()),
            "--test-threads" | "--format" | "--color" | "-Z" | "--logfile" => {
                args.next();
            }
            _ if a.starts_with('-') => {}
            _ => filters.push(a),
        }
    }
    let matches = |name: &str, f: &String| {
        if exact {
            name == f
        } else {
            name.contains(f.as_str())
        }
    };
    let selected = |name: &str| {
        (filters.is_empty() || filters.iter().any(|f| matches(name, f)))
            && !skips.iter().any(|f| matches(name, f))
    };
    if list {
        for (name, _) in tests.iter().filter(|(n, _)| selected(n)) {
            println!("{name}: test");
        }
        return 0;
    }
    let (mut passed, mut failed) = (0, Vec::new());
    let every = std::env::var_os(RUN_EVERY).is_some();
    for (name, test) in tests.iter().filter(|(n, _)| selected(n)) {
        let reaper = Reaper;
        let ran = std::panic::catch_unwind(*test);
        drop(reaper);
        if ran.is_ok() {
            println!("test {name} ... ok");
            passed += 1;
        } else {
            println!("test {name} ... FAILED");
            failed.push(*name);
            if !every {
                break;
            }
        }
    }
    let verdict = if failed.is_empty() { "ok" } else { "FAILED" };
    println!(
        "\ntest result: {verdict}. {passed} passed; {} failed",
        failed.len()
    );
    for name in &failed {
        println!("    {name}");
    }
    if failed.is_empty() {
        0
    } else {
        101
    }
}

fn spec(landlock: LandlockMode) -> RulesetSpec {
    RulesetSpec {
        read_exec: vec!["/".into()],
        write: Vec::new(),
        read: Vec::new(),
        devices: Vec::new(),
        tcp_connect: Vec::new(),
        landlock,
        forward: None,
        abi_floor: 0,
        status: false,
    }
}

fn cbor(spec: &RulesetSpec) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(spec, &mut bytes).unwrap();
    bytes
}

struct Scratch(PathBuf);

impl Scratch {
    fn at(dir: PathBuf) -> Scratch {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

fn scratch(test: &str) -> Scratch {
    Scratch::at(std::env::temp_dir().join(format!("sentinel-811-{test}-{}", std::process::id())))
}

fn place(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn spec_reason(r: Result<impl std::fmt::Debug, ConfineRefusal>) -> String {
    match r {
        Err(ConfineRefusal::Spec(why)) => why,
        other => panic!("expected a Spec refusal, got {other:?}"),
    }
}

fn missing_landlock_refuses_when_required() {
    assert_eq!(
        plan(&spec(LandlockMode::Required), 0),
        Err(ConfineRefusal::Missing {
            feature: "landlock",
            abi: 0
        })
    );
}

fn abi_five_refuses_when_required() {
    assert_eq!(
        plan(&spec(LandlockMode::Required), 5),
        Err(ConfineRefusal::Missing {
            feature: "scoping",
            abi: 5
        })
    );
}

fn missing_landlock_records_when_recorded() {
    assert_eq!(
        plan(&spec(LandlockMode::Recorded), 0),
        Ok(Applied::Recorded {
            missing: "landlock",
            abi: 0
        })
    );
}

fn every_abi_below_six_names_its_first_missing_feature() {
    let rows = [
        (0, "landlock"),
        (1, "refer"),
        (2, "truncate"),
        (3, "tcp"),
        (4, "ioctl_dev"),
        (5, "scoping"),
    ];
    for (abi, feature) in rows {
        assert_eq!(
            plan(&spec(LandlockMode::Required), abi),
            Err(ConfineRefusal::Missing { feature, abi }),
            "required at ABI {abi}"
        );
        assert_eq!(
            plan(&spec(LandlockMode::Recorded), abi),
            Ok(Applied::Recorded {
                missing: feature,
                abi
            }),
            "recorded at ABI {abi}"
        );
    }
    for abi in [6, 7, u32::MAX] {
        for mode in [LandlockMode::Required, LandlockMode::Recorded] {
            assert_eq!(
                plan(&spec(mode), abi),
                Ok(Applied::Full),
                "{mode:?} at ABI {abi}"
            );
        }
    }
}

fn a_refusal_names_the_feature_and_the_abi() {
    let shown = ConfineRefusal::Missing {
        feature: "scoping",
        abi: 5,
    }
    .to_string();
    assert_eq!(
        shown,
        "this kernel's Landlock ABI 5 lacks scoping, which the ruleset requires"
    );
    assert_eq!(
        ConfineRefusal::Spec("sentinel-811-why".into()).to_string(),
        "sentinel-811-why"
    );
}

fn forwarded_spec(mode: LandlockMode, listen_port: u16, socket: &str) -> RulesetSpec {
    RulesetSpec {
        forward: Some(Forward {
            listen_port,
            socket: socket.into(),
        }),
        ..spec(mode)
    }
}

fn an_unreadable_ruleset_path_is_escaped_in_the_refusal() {
    let why = spec_reason(read_spec(Path::new("/sentinel-811-absent\nruleset")));
    assert!(
        !why.contains('\n') && why.contains("absent\\nruleset"),
        "{why}"
    );
}

fn a_forward_plans_once_its_port_and_socket_are_checked() {
    for mode in [LandlockMode::Required, LandlockMode::Recorded] {
        assert_eq!(
            plan(&forwarded_spec(mode, 9798, PROXY_SOCKET), 6),
            Ok(Applied::Full)
        );
        assert_eq!(
            spec_reason(plan(&forwarded_spec(mode, 0, PROXY_SOCKET), 6)),
            "the proxy forwarder's port is 0"
        );
        let shown = spec_reason(plan(&forwarded_spec(mode, 9798, "a\nb"), 6));
        assert!(!shown.contains('\n') && shown.contains("a\\nb"), "{shown}");
        assert_eq!(
            spec_reason(plan(&forwarded_spec(mode, 9798, "sentinel-845.sock"), 6)),
            "the ruleset path \"sentinel-845.sock\" is not absolute"
        );
        assert_eq!(
            spec_reason(plan(
                &forwarded_spec(mode, 9798, "/.maknae/../sentinel-845"),
                6
            )),
            "the ruleset path \"/.maknae/../sentinel-845\" has a `.` or `..` component"
        );
    }
}

fn forward_of(args: &[&str]) -> Result<Forward, ConfineRefusal> {
    match invocation(os(args))? {
        Invocation::Forward(f) => Ok(f),
        Invocation::Tool(argv) => panic!("a tool argv {argv:?}"),
    }
}

fn the_forward_only_mode_takes_a_port_and_an_absolute_socket() {
    assert_eq!(
        forward_of(&["--forward-only", "9798", PROXY_SOCKET]),
        Ok(Forward {
            listen_port: 9798,
            socket: PROXY_SOCKET.into()
        })
    );
    let usage = "usage: maknae-confine -- <argv...> | --forward-only <port> <socket>";
    for args in [
        &["--forward-only"][..],
        &["--forward-only", "9798"],
        &["--forward-only", "9798", PROXY_SOCKET, "sentinel-845-extra"],
    ] {
        assert_eq!(spec_reason(forward_of(args)), usage, "{args:?}");
    }
    for port in ["sentinel-845", "65536", "-1", ""] {
        assert_eq!(
            spec_reason(forward_of(&["--forward-only", port, PROXY_SOCKET])),
            format!("--forward-only: {port:?} is not a port")
        );
    }
    assert_eq!(
        spec_reason(forward_of(&["--forward-only", "0", PROXY_SOCKET])),
        "the proxy forwarder's port is 0"
    );
    assert_eq!(
        spec_reason(forward_of(&["--forward-only", "9798", "sentinel-845.sock"])),
        "the ruleset path \"sentinel-845.sock\" is not absolute"
    );
    assert_eq!(
        spec_reason(forward_of(&[
            "--forward-only",
            "9798",
            "/.maknae/./proxy.sock"
        ])),
        "the ruleset path \"/.maknae/./proxy.sock\" has a `.` or `..` component"
    );
}

fn the_forwarder_reads_only_under_maknae_and_writes_nothing() {
    assert_eq!(
        forwarder_ruleset(),
        RulesetSpec {
            read_exec: Vec::new(),
            write: Vec::new(),
            read: vec![PathBuf::from("/.maknae")],
            devices: Vec::new(),
            tcp_connect: Vec::new(),
            landlock: LandlockMode::Recorded,
            forward: None,
            abi_floor: 0,
            status: false,
        }
    );
    assert_eq!(READY, b"ready\n");
    assert_eq!(READY_WAIT, Duration::from_secs(2));
}

fn the_forwarder_is_started_from_the_mounted_confine() {
    assert_eq!(
        maknae_io::program::Program::ConfineInContainer.path(),
        Path::new(CONFINE_PATH)
    );
}

struct Upstream {
    dir: Scratch,
    sock: PathBuf,
    accepted: Arc<AtomicUsize>,
    done: std::thread::JoinHandle<()>,
}

/// A Unix listener under `/tmp` that answers each of `conns` connections with what it read,
/// reversed, then removes its socket.
fn upstream(test: &str, conns: usize) -> Upstream {
    let dir =
        Scratch::at(Path::new("/tmp").join(format!("sentinel-845-{test}-{}", std::process::id())));
    let sock = dir.join("proxy.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let (seen, path) = (Arc::clone(&accepted), sock.clone());
    let done = std::thread::spawn(move || {
        let mut answering = Vec::new();
        for _ in 0..conns {
            let (mut s, _) = listener.accept().unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            answering.push(std::thread::spawn(move || {
                let mut got = Vec::new();
                s.read_to_end(&mut got).unwrap();
                got.reverse();
                s.write_all(&got).unwrap();
            }));
        }
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        for a in answering {
            a.join().unwrap();
        }
    });
    Upstream {
        dir,
        sock,
        accepted,
        done,
    }
}

fn reversed(sent: &[u8]) -> Vec<u8> {
    let mut want = sent.to_vec();
    want.reverse();
    want
}

fn round_trip(port: u16, sent: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(sent).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    c.read_to_end(&mut back).unwrap();
    back
}

fn loopback() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn ended<T>(t: std::thread::JoinHandle<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !t.is_finished() {
        assert!(Instant::now() < deadline, "the forwarder did not end");
        std::thread::sleep(Duration::from_millis(10));
    }
    t.join().unwrap()
}

fn forward_copies_both_ways_until_the_socket_refuses() {
    let up = upstream("forward_copies", 2);
    let (listener, port) = loopback();
    let sock = up.sock.clone();
    let forwarding = std::thread::spawn(move || forward(&listener, &sock, MAX_FORWARDS));
    assert_eq!(
        round_trip(port, b"sentinel-845-forward"),
        reversed(b"sentinel-845-forward")
    );
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(round_trip(port, &big), reversed(&big));
    up.done.join().unwrap();
    let mut gone = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let ended = ended(forwarding);
    assert_eq!(ended.kind(), std::io::ErrorKind::NotFound, "{ended}");
    let mut back = Vec::new();
    let _ = gone.read_to_end(&mut back);
    assert!(back.is_empty());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    std::fs::remove_dir_all(&up.dir).unwrap();
}

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    let probe = std::env::temp_dir().join(format!("sentinel-845-uid-{}", std::process::id()));
    std::fs::write(&probe, b"").unwrap();
    let uid = std::fs::metadata(&probe).unwrap().uid();
    std::fs::remove_file(&probe).unwrap();
    uid == 0
}

fn forward_drops_a_connection_it_cannot_connect_and_continues() {
    if running_as_root() {
        eprintln!("skipping: root connects through a mode-0 directory");
        return;
    }
    let up = upstream("forward_drops", 1);
    let (listener, port) = loopback();
    let sock = up.sock.clone();
    let forwarding = std::thread::spawn(move || forward(&listener, &sock, MAX_FORWARDS));
    std::fs::set_permissions(&up.dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut dropped = TcpStream::connect(("127.0.0.1", port)).unwrap();
    dropped
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut back = Vec::new();
    let _ = dropped.read_to_end(&mut back);
    assert!(back.is_empty());
    assert_eq!(up.accepted.load(Ordering::SeqCst), 0);
    assert!(
        !forwarding.is_finished(),
        "a permission error ends one connection only"
    );
    std::fs::set_permissions(&up.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        round_trip(port, b"sentinel-845-after"),
        reversed(b"sentinel-845-after")
    );
    up.done.join().unwrap();
    drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
    assert_eq!(ended(forwarding).kind(), std::io::ErrorKind::NotFound);
    std::fs::remove_dir_all(&up.dir).unwrap();
}

fn forward_ends_when_the_socket_refuses() {
    let dir =
        Scratch::at(Path::new("/tmp").join(format!("sentinel-845-refuses-{}", std::process::id())));
    let sock = dir.join("proxy.sock");
    drop(UnixListener::bind(&sock).unwrap());
    let (listener, port) = loopback();
    let target = sock.clone();
    let forwarding = std::thread::spawn(move || forward(&listener, &target, MAX_FORWARDS));
    drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
    assert_eq!(
        ended(forwarding).kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

fn forward_caps_its_connections() {
    let up = upstream("forward_caps", 3);
    let (listener, port) = loopback();
    let sock = up.sock.clone();
    let forwarding = std::thread::spawn(move || forward(&listener, &sock, 1));
    let mut held = TcpStream::connect(("127.0.0.1", port)).unwrap();
    held.write_all(b"x").unwrap();
    until("the first connection reaches the socket", || {
        up.accepted.load(Ordering::SeqCst) == 1
    });
    let second = std::thread::spawn(move || round_trip(port, b"second"));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(up.accepted.load(Ordering::SeqCst), 1, "the second waits");
    assert!(!second.is_finished());
    held.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    held.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"x");
    drop(held);
    assert_eq!(second.join().unwrap(), b"dnoces");
    assert_eq!(up.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(round_trip(port, b""), b"");
    up.done.join().unwrap();
    drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
    ended(forwarding);
    std::fs::remove_dir_all(&up.dir).unwrap();
}

fn a_relative_path_refuses() {
    let rel = PathBuf::from("sentinel-811-relative");
    let base = spec(LandlockMode::Required);
    let shapes = [
        RulesetSpec {
            read_exec: vec!["/".into(), rel.clone()],
            ..base.clone()
        },
        RulesetSpec {
            write: vec![rel.clone()],
            ..base.clone()
        },
        RulesetSpec {
            read: vec![rel.clone()],
            ..base.clone()
        },
        RulesetSpec {
            devices: vec![rel.clone()],
            ..base.clone()
        },
    ];
    for shape in shapes {
        let why = spec_reason(plan(&shape, 6));
        assert!(why.contains("sentinel-811-relative"), "{why}");
    }
    assert_eq!(plan(&base, 6), Ok(Applied::Full));
}

fn a_dot_or_dot_dot_path_refuses() {
    let base = spec(LandlockMode::Required);
    for path in [
        "/sentinel-811/../etc",
        "/sentinel-811/..",
        "/sentinel-811/.",
        "/sentinel-811/./etc",
        "/./sentinel-811",
    ] {
        for shape in [
            RulesetSpec {
                read_exec: vec![path.into()],
                ..base.clone()
            },
            RulesetSpec {
                write: vec![path.into()],
                ..base.clone()
            },
            RulesetSpec {
                read: vec![path.into()],
                ..base.clone()
            },
            RulesetSpec {
                devices: vec![path.into()],
                ..base.clone()
            },
        ] {
            let why = spec_reason(plan(&shape, 6));
            assert_eq!(
                why,
                format!("the ruleset path {path:?} has a `.` or `..` component")
            );
        }
    }
    let dotted = RulesetSpec {
        read: vec!["/sentinel-811/.hidden/..x".into()],
        ..base
    };
    assert_eq!(plan(&dotted, 6), Ok(Applied::Full));
}

fn exactly(len: usize) -> RulesetSpec {
    let mut s = spec(LandlockMode::Required);
    s.read.push(PathBuf::from("/"));
    let base = cbor(&s).len();
    let mut pad = len - base - 3;
    loop {
        s.read[0] = PathBuf::from(format!("/{}", "s".repeat(pad)));
        let got = cbor(&s).len();
        if got == len {
            return s;
        }
        assert!(got < len, "cannot encode a ruleset of exactly {len} bytes");
        pad += len - got;
    }
}

fn an_encoded_ruleset_decodes_to_itself() {
    for mode in [LandlockMode::Required, LandlockMode::Recorded] {
        let good = spec(mode);
        let bytes = encode(&good).unwrap();
        assert_eq!(bytes, cbor(&good));
        assert_eq!(decode(&bytes), Ok(good));
    }
}

fn an_oversized_ruleset_does_not_encode() {
    let at = exactly(MAX_RULESET_BYTES);
    assert_eq!(encode(&at), Ok(cbor(&at)));
    let why = spec_reason(encode(&exactly(MAX_RULESET_BYTES + 1)));
    assert!(why.contains("65537") && why.contains("65536"), "{why}");
}

fn a_kernel_below_the_planned_abi_refuses_in_both_modes() {
    for mode in [LandlockMode::Required, LandlockMode::Recorded] {
        let mut s = spec(mode);
        s.abi_floor = 3;
        let why = spec_reason(plan(&s, 2));
        assert_eq!(
            why,
            "this kernel's Landlock ABI 2 is below 3, the ABI the helper planned the launch on",
            "{mode:?}"
        );
        spec_reason(plan(&s, 0));
        let at = plan(&s, 3);
        match mode {
            LandlockMode::Required => assert_eq!(
                at,
                Err(ConfineRefusal::Missing {
                    feature: "tcp",
                    abi: 3
                })
            ),
            LandlockMode::Recorded => assert_eq!(
                at,
                Ok(Applied::Recorded {
                    missing: "tcp",
                    abi: 3
                })
            ),
        }
        s.abi_floor = 6;
        assert_eq!(plan(&s, 6), Ok(Applied::Full), "{mode:?}");
        assert_eq!(plan(&s, 7), Ok(Applied::Full), "{mode:?}");
        spec_reason(plan(&s, 5));
    }
}

fn the_refusal_code_is_none_of_podmans() {
    assert!(!(125..=127).contains(&REFUSED), "{REFUSED}");
    assert_ne!(REFUSED, 0);
}

fn an_oversized_or_malformed_spec_refuses() {
    let good = spec(LandlockMode::Recorded);
    assert_eq!(decode(&cbor(&good)), Ok(good.clone()));

    let at = exactly(MAX_RULESET_BYTES);
    assert_eq!(decode(&cbor(&at)), Ok(at.clone()));
    let over = exactly(MAX_RULESET_BYTES + 1);
    let why = spec_reason(decode(&cbor(&over)));
    assert!(why.contains("65536"), "{why}");

    spec_reason(decode(b""));
    spec_reason(decode(b"\xffsentinel-811-garbage"));
    let mut trailing = cbor(&good);
    trailing.push(0);
    let why = spec_reason(decode(&trailing));
    assert!(why.contains("trailing"), "{why}");

    let dir = scratch("oversized");
    let path = place(&dir, "ruleset", &cbor(&good), 0o444);
    assert_eq!(read_spec(&path), Ok(good.clone()));
    let path = place(&dir, "at", &cbor(&at), 0o444);
    assert_eq!(read_spec(&path), Ok(at));
    let path = place(&dir, "over", &cbor(&over), 0o444);
    spec_reason(read_spec(&path));
    let path = place(&dir, "writable", &cbor(&good), 0o644);
    let why = spec_reason(read_spec(&path));
    assert!(why.contains("insecure permissions"), "{why}");
    let path = place(&dir, "malformed", b"\xffsentinel-811-garbage", 0o444);
    spec_reason(read_spec(&path));
    spec_reason(read_spec(&dir.join("sentinel-811-absent")));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

fn tool_argv(args: Vec<OsString>) -> Result<Vec<CString>, ConfineRefusal> {
    match invocation(args)? {
        Invocation::Tool(argv) => Ok(argv),
        Invocation::Forward(f) => panic!("a forward {f:?}"),
    }
}

fn the_tool_argv_follows_the_separator() {
    let c = |s: &str| CString::new(s).unwrap();
    assert_eq!(
        tool_argv(os(&["--", "sh", "-c", "sentinel-811"])),
        Ok(vec![c("sh"), c("-c"), c("sentinel-811")])
    );
    assert_eq!(tool_argv(os(&["--", "--"])), Ok(vec![c("--")]));
    spec_reason(tool_argv(os(&["--"])));
    let why = spec_reason(tool_argv(os(&["sh", "-c", "x"])));
    assert!(why.starts_with("usage: maknae-confine -- "), "{why}");
    let why = spec_reason(tool_argv(os(&[])));
    assert!(why.starts_with("usage: maknae-confine -- "), "{why}");
    let why = spec_reason(tool_argv(os(&["--", "sentinel\0811"])));
    assert!(why.contains("NUL"), "{why}");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use maknae_confine::{rules, Forwarder};
    use maknae_sys::confine::*;
    use std::os::unix::ffi::OsStringExt;
    use std::process::{Command, Output, Stdio};

    pub const TESTS: &[Test] = &[
        (
            "the_landlock_expectation_turns_a_skip_into_a_failure",
            the_landlock_expectation_turns_a_skip_into_a_failure,
        ),
        (
            "the_forwarder_copies_bytes_to_the_socket",
            the_forwarder_copies_bytes_to_the_socket,
        ),
        (
            "the_forwarder_is_ready_before_the_tool_runs",
            the_forwarder_is_ready_before_the_tool_runs,
        ),
        (
            "a_forwarder_not_ready_within_two_seconds_refuses",
            a_forwarder_not_ready_within_two_seconds_refuses,
        ),
        (
            "a_forwarder_that_says_other_than_ready_refuses",
            a_forwarder_that_says_other_than_ready_refuses,
        ),
        (
            "a_forwarder_that_ends_before_ready_refuses",
            a_forwarder_that_ends_before_ready_refuses,
        ),
        (
            "a_ready_line_in_two_reads_is_ready",
            a_ready_line_in_two_reads_is_ready,
        ),
        (
            "a_forwarder_that_cannot_start_refuses",
            a_forwarder_that_cannot_start_refuses,
        ),
        (
            "a_forwarder_that_cannot_listen_refuses",
            a_forwarder_that_cannot_listen_refuses,
        ),
        (
            "a_refusal_after_the_start_ends_the_forwarder",
            a_refusal_after_the_start_ends_the_forwarder,
        ),
        (
            "the_forwarder_runs_under_seccomp_and_no_new_privileges",
            the_forwarder_runs_under_seccomp_and_no_new_privileges,
        ),
        (
            "the_forwarder_can_read_nothing_outside_maknae_and_write_nothing",
            the_forwarder_can_read_nothing_outside_maknae_and_write_nothing,
        ),
        (
            "the_in_container_forwarder_starts_with_a_clean_environment",
            the_in_container_forwarder_starts_with_a_clean_environment,
        ),
        (
            "a_malformed_invocation_refuses_before_reading_the_ruleset",
            a_malformed_invocation_refuses_before_reading_the_ruleset,
        ),
        (
            "the_binary_reports_on_stderr_without_its_status_file",
            the_binary_reports_on_stderr_without_its_status_file,
        ),
        (
            "each_abi_handles_only_what_it_knows",
            each_abi_handles_only_what_it_knows,
        ),
        (
            "a_rule_carries_the_access_of_its_list",
            a_rule_carries_the_access_of_its_list,
        ),
        ("a_missing_path_is_skipped", a_missing_path_is_skipped),
        ("an_unreachable_path_refuses", an_unreachable_path_refuses),
        (
            "a_symlinked_ruleset_path_refuses",
            a_symlinked_ruleset_path_refuses,
        ),
        (
            "a_symlinked_write_path_leaves_its_target_unwritable",
            a_symlinked_write_path_leaves_its_target_unwritable,
        ),
        (
            "a_confined_tool_cannot_write_outside_its_rules",
            a_confined_tool_cannot_write_outside_its_rules,
        ),
        (
            "a_confined_tool_can_write_dev_null_and_stderr",
            a_confined_tool_can_write_dev_null_and_stderr,
        ),
        (
            "a_confined_tool_gets_eperm_on_udp",
            a_confined_tool_gets_eperm_on_udp,
        ),
        (
            "a_confined_tool_connects_only_to_its_ports",
            a_confined_tool_connects_only_to_its_ports,
        ),
        (
            "a_threaded_process_refuses_to_confine",
            a_threaded_process_refuses_to_confine,
        ),
        ("a_missing_tool_refuses", a_missing_tool_refuses),
        (
            "linux_refusals_escape_a_planted_newline",
            linux_refusals_escape_a_planted_newline,
        ),
        (
            "a_confined_tool_gets_the_default_sigpipe",
            a_confined_tool_gets_the_default_sigpipe,
        ),
        (
            "a_refusal_writes_its_reason_to_the_status_file",
            a_refusal_writes_its_reason_to_the_status_file,
        ),
        (
            "eloop_on_the_ruleset_is_reported_in_the_status_file",
            eloop_on_the_ruleset_is_reported_in_the_status_file,
        ),
        (
            "an_unreadable_ruleset_is_reported_in_the_status_file",
            an_unreadable_ruleset_is_reported_in_the_status_file,
        ),
        (
            "the_tool_cannot_write_the_status_file_under_landlock",
            the_tool_cannot_write_the_status_file_under_landlock,
        ),
        (
            "a_status_file_that_cannot_be_opened_stops_the_tool_unless_the_channel_is_off",
            a_status_file_that_cannot_be_opened_stops_the_tool_unless_the_channel_is_off,
        ),
        (
            "with_the_channel_off_a_tool_that_cannot_run_refuses_on_stderr",
            with_the_channel_off_a_tool_that_cannot_run_refuses_on_stderr,
        ),
        (
            "the_forwarder_refuses_on_stderr_and_never_writes_the_status_file",
            the_forwarder_refuses_on_stderr_and_never_writes_the_status_file,
        ),
        (
            "run_reads_the_ruleset_the_container_mounts",
            run_reads_the_ruleset_the_container_mounts,
        ),
    ];

    const PROBE: &str = "sentinel-811-probe:";
    const REFUSAL: &str = "sentinel-811-refusal:";
    const DEVICES: [&str; 5] = [
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/tty",
        "/dev/pts",
    ];
    const FS_V1: u64 = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    const READ: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    const WRITE: u64 = READ
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_SYM
        | LANDLOCK_ACCESS_FS_REFER
        | LANDLOCK_ACCESS_FS_TRUNCATE;
    const DEVICE: u64 = LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_TRUNCATE
        | LANDLOCK_ACCESS_FS_IOCTL_DEV;

    /// Runs a child stage when this binary was started as one, and exits; otherwise returns.
    pub fn stage() {
        let args: Vec<OsString> = std::env::args_os().collect();
        let Some(mode) = args.get(1).and_then(|a| a.to_str()) else {
            return;
        };
        match mode {
            "--confine-child" | "--confine-child-threaded" => {
                let parked = (mode == "--confine-child-threaded").then(|| {
                    let (tx, rx) = std::sync::mpsc::channel::<()>();
                    std::thread::spawn(move || rx.recv());
                    tx
                });
                let refusal = maknae_confine::run_with(
                    Path::new(&args[2]),
                    stage_forwarder(),
                    args[3..].to_vec(),
                );
                drop(parked);
                eprintln!("{REFUSAL}{refusal}");
                std::process::exit(i32::from(maknae_confine::REFUSED));
            }
            "--forward-probe-stage" => {
                let bare = Forwarder {
                    command: Command::new("/sentinel-845-unused"),
                    ruleset: forwarder_ruleset(),
                };
                let refusal = maknae_confine::run_with(
                    Path::new("/sentinel-845-unused"),
                    bare,
                    args[4..].to_vec(),
                );
                let read = errno(std::fs::read(&args[2]));
                let write = errno(std::fs::write(&args[3], b"sentinel-845"));
                let mut out = std::io::stdout().lock();
                writeln!(out, "{PROBE}read {read} write {write}").unwrap();
                out.flush().unwrap();
                eprintln!("{REFUSAL}{refusal}");
                std::process::exit(i32::from(maknae_confine::REFUSED));
            }
            "--forward-stage" => {
                let refusal = maknae_confine::run_with(
                    Path::new("/sentinel-845-unused"),
                    stage_forwarder(),
                    args[2..].to_vec(),
                );
                eprintln!("{REFUSAL}{refusal}");
                std::process::exit(i32::from(maknae_confine::REFUSED));
            }
            "--status-child" => {
                let code = maknae_confine::start_with(
                    Path::new(&args[2]),
                    Path::new(&args[3]),
                    stage_forwarder(),
                    args[4..].to_vec(),
                );
                std::process::exit(i32::from(code));
            }
            "--probe" => {
                let answer = probe(&args[2..]);
                let mut out = std::io::stdout().lock();
                writeln!(out, "{PROBE}{answer}").unwrap();
                out.flush().unwrap();
                std::process::exit(0);
            }
            _ => {}
        }
    }

    fn errno(r: std::io::Result<impl Sized>) -> String {
        match r {
            Ok(_) => "ok".into(),
            Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(-1)),
        }
    }

    fn probe(args: &[OsString]) -> String {
        let arg = |i: usize| args[i].to_str().unwrap();
        match arg(0) {
            "write" => errno(
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(arg(1))
                    .and_then(|mut f| f.write_all(b"sentinel-811")),
            ),
            "status" => {
                let opened = errno(std::fs::OpenOptions::new().append(true).open(arg(1)));
                let held = std::fs::read_dir("/proc/self/fd")
                    .unwrap()
                    .filter_map(|e| std::fs::read_link(e.unwrap().path()).ok())
                    .filter(|l| l == Path::new(arg(1)))
                    .count();
                format!("open {opened} held {held}")
            }
            "udp" => errno(std::net::UdpSocket::bind("127.0.0.1:0")),
            "connect" => errno(std::net::TcpStream::connect((
                "127.0.0.1",
                arg(1).parse::<u16>().unwrap(),
            ))),
            "relay" => {
                String::from_utf8(round_trip(arg(1).parse().unwrap(), b"sentinel-845-relayed"))
                    .unwrap()
            }
            other => panic!("no probe {other}"),
        }
    }

    /// Set to an ABI, a host that cannot run a test needing at most that ABI fails it instead of
    /// skipping it.
    const EXPECT_LANDLOCK: &str = "MAKNAE_EXPECT_LANDLOCK";

    fn landlock_or_skip(test: &str, min_abi: u32) -> bool {
        let listed = std::fs::read_to_string("/sys/kernel/security/lsm")
            .map(|l| l.trim().split(',').any(|m| m == "landlock"))
            .unwrap_or(false);
        let abi = match listed {
            true => landlock_abi().unwrap(),
            false => 0,
        };
        assert!(
            !listed || abi >= 1,
            "landlock is listed but its ABI is {abi}"
        );
        let expect = std::env::var(EXPECT_LANDLOCK).ok();
        match landlock_verdict(abi, min_abi, expect.as_deref()) {
            Ok(true) => true,
            Ok(false) => {
                eprintln!("skipping {test}: this host's Landlock ABI is {abi}, not {min_abi}");
                false
            }
            Err(why) => panic!("{test}: {why}"),
        }
    }

    /// `abi` is 0 where `/sys/kernel/security/lsm` does not list landlock.
    fn landlock_verdict(abi: u32, min_abi: u32, expect: Option<&str>) -> Result<bool, String> {
        let expected = match expect {
            None => 0,
            Some(v) => v
                .parse::<u32>()
                .map_err(|_| format!("{EXPECT_LANDLOCK}={v:?} is not an ABI"))?,
        };
        match (abi >= min_abi, min_abi <= expected) {
            (true, _) => Ok(true),
            (false, false) => Ok(false),
            (false, true) => Err(format!(
                "{EXPECT_LANDLOCK}={expected} but this host's Landlock ABI is {abi}"
            )),
        }
    }

    fn the_landlock_expectation_turns_a_skip_into_a_failure() {
        assert_eq!(landlock_verdict(3, 1, None), Ok(true));
        assert_eq!(landlock_verdict(0, 1, None), Ok(false));
        assert_eq!(landlock_verdict(5, 6, None), Ok(false));
        assert_eq!(landlock_verdict(3, 1, Some("1")), Ok(true));
        assert_eq!(landlock_verdict(6, 6, Some("6")), Ok(true));
        assert_eq!(landlock_verdict(5, 6, Some("1")), Ok(false));
        assert_eq!(
            landlock_verdict(0, 1, Some("1")),
            Err(format!(
                "{EXPECT_LANDLOCK}=1 but this host's Landlock ABI is 0"
            ))
        );
        assert_eq!(
            landlock_verdict(5, 6, Some("6")),
            Err(format!(
                "{EXPECT_LANDLOCK}=6 but this host's Landlock ABI is 5"
            ))
        );
        assert_eq!(
            landlock_verdict(3, 1, Some("yes")),
            Err(format!("{EXPECT_LANDLOCK}=\"yes\" is not an ABI"))
        );
    }

    fn me() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    fn children() -> Vec<nix::unistd::Pid> {
        let mut pids = Vec::new();
        for task in std::fs::read_dir("/proc/self/task").unwrap() {
            let listed = std::fs::read_to_string(task.unwrap().path().join("children"));
            pids.extend(
                listed
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(|p| nix::unistd::Pid::from_raw(p.parse().unwrap())),
            );
        }
        pids
    }

    pub fn reap_children() {
        for _ in 0..16 {
            let pids = children();
            if pids.is_empty() {
                return;
            }
            for pid in pids {
                let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
                let _ = nix::sys::wait::waitpid(pid, None);
            }
        }
        panic!("children were still being born after 16 rounds of reaping");
    }

    const FORWARDER: &str = "SENTINEL_845_FORWARDER";

    /// The forwarder a `--confine-child` starts, as [`FORWARDER`] names it: by default this
    /// binary's `--forward-stage`, whose ruleset also lets it write its coverage profile.
    fn stage_forwarder() -> Forwarder {
        let mut ruleset = forwarder_ruleset();
        ruleset.write.extend(profile_dir());
        let sh = |script: &str| {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", script, "sh"]);
            c
        };
        let command = match std::env::var(FORWARDER).as_deref() {
            Ok("silent") => sh("exec sleep 5"),
            Ok("liar") => sh("printf rexdy; exec sleep 5"),
            Ok("quits") => sh("exit 0"),
            Ok("split") => sh("printf re; sleep 0.2; printf 'ady\\n'; exec sleep 5"),
            Ok("absent") => Command::new("/sentinel-845-absent-forwarder"),
            _ => {
                let mut c = Command::new(me());
                c.arg("--forward-stage");
                c
            }
        };
        Forwarder { command, ruleset }
    }

    struct Forwarded {
        out: Output,
        stderr: PathBuf,
        dir: Scratch,
        took: Duration,
    }

    impl Forwarded {
        fn stderr(&self) -> String {
            std::fs::read_to_string(&self.stderr).unwrap()
        }
    }

    /// [`confined`] with `kind` as the forwarder, and standard error in a file, because a
    /// forwarder that outlives the tool holds it open.
    fn forwarded(test: &str, ruleset: RulesetSpec, kind: &str, tool: &[OsString]) -> Forwarded {
        forwarded_in("--confine-child", test, ruleset, kind, tool)
    }

    fn forwarded_in(
        mode: &str,
        test: &str,
        mut ruleset: RulesetSpec,
        kind: &str,
        tool: &[OsString],
    ) -> Forwarded {
        ruleset.write.extend(profile_dir());
        let dir = scratch(&format!("{test}-ruleset"));
        let path = place(&dir, "ruleset", &cbor(&ruleset), 0o444);
        let stderr = dir.join("stderr");
        let started = Instant::now();
        let stdout = dir.join("stdout");
        let mut child = Command::new(me())
            .arg(mode)
            .arg(&path)
            .arg("--")
            .args(tool)
            .env(FORWARDER, kind)
            .stdout(std::fs::File::create(&stdout).unwrap())
            .stderr(std::fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        let deadline = started + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{test}: the confined process did not end within 10 s");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let out = Output {
            status,
            stdout: std::fs::read(&stdout).unwrap(),
            stderr: Vec::new(),
        };
        Forwarded {
            out,
            stderr,
            dir,
            took: started.elapsed(),
        }
    }

    fn relay_probe(port: u16) -> Vec<OsString> {
        vec![
            me().into_os_string(),
            "--probe".into(),
            "relay".into(),
            port.to_string().into(),
        ]
    }

    fn forwarded_refusal(test: &str, kind: &str) -> String {
        let (_, port) = loopback();
        let s = RulesetSpec {
            tcp_connect: vec![port],
            ..forwarded_spec(LandlockMode::Recorded, port, "/sentinel-845-absent.sock")
        };
        let run = forwarded(test, s, kind, &relay_probe(port));
        assert_eq!(
            run.out.status.code(),
            Some(i32::from(maknae_confine::REFUSED)),
            "{}",
            run.stderr()
        );
        assert!(!String::from_utf8_lossy(&run.out.stdout).contains(PROBE));
        let err = run.stderr();
        std::fs::remove_dir_all(&run.dir).unwrap();
        err
    }

    fn profile_dir() -> Option<PathBuf> {
        let file = std::env::var_os("LLVM_PROFILE_FILE")?;
        Path::new(&file).parent().map(Path::to_path_buf)
    }

    fn confined(test: &str, mut ruleset: RulesetSpec, mode: &str, tool: &[OsString]) -> Output {
        ruleset.write.extend(profile_dir());
        let dir = scratch(&format!("{test}-ruleset"));
        let path = place(&dir, "ruleset", &cbor(&ruleset), 0o444);
        let out = Command::new(me())
            .arg(mode)
            .arg(&path)
            .arg("--")
            .args(tool)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        out
    }

    fn probed(test: &str, ruleset: RulesetSpec, probe: &[&str]) -> String {
        let mut tool = vec![me().into_os_string(), "--probe".into()];
        tool.extend(probe.iter().map(OsString::from));
        let out = confined(test, ruleset, "--confine-child", &tool);
        answer(&out)
    }

    fn unconfined(probe: &[&str]) -> String {
        answer(
            &Command::new(me())
                .arg("--probe")
                .args(probe)
                .output()
                .unwrap(),
        )
    }

    fn answer(out: &Output) -> String {
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{}\n{stdout}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(PROBE))
            .unwrap_or_else(|| panic!("no probe answer:\n{stdout}"))
            .to_owned()
    }

    fn refused(out: &Output) -> String {
        assert_eq!(
            out.status.code(),
            Some(i32::from(maknae_confine::REFUSED)),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn the_forwarder_copies_bytes_to_the_socket() {
        let up = upstream("the_forwarder_copies_bytes_to_the_socket", 1);
        let (free, port) = loopback();
        drop(free);
        let mut forwarder = Command::new(env!("CARGO_BIN_EXE_maknae-confine"))
            .arg("--forward-only")
            .arg(port.to_string())
            .arg(&up.sock)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0u8; 6];
        forwarder
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, READY);
        assert_eq!(
            round_trip(port, b"sentinel-845-shipped"),
            reversed(b"sentinel-845-shipped")
        );
        up.done.join().unwrap();
        drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
        let out = exited(forwarder);
        let err = refused(&out);
        assert!(
            err.contains(&format!(
                "maknae-confine: cannot reach the proxy socket {:?}: ",
                up.sock
            )),
            "{err}"
        );
        std::fs::remove_dir_all(&up.dir).unwrap();
    }

    fn the_forwarder_is_ready_before_the_tool_runs() {
        let test = "the_forwarder_is_ready_before_the_tool_runs";
        let up = upstream(test, 1);
        let (free, port) = loopback();
        drop(free);
        let s = RulesetSpec {
            tcp_connect: vec![port],
            ..forwarded_spec(LandlockMode::Recorded, port, up.sock.to_str().unwrap())
        };
        let run = forwarded(test, s, "stage", &relay_probe(port));
        assert_eq!(answer(&run.out), "deyaler-548-lenitnes", "{}", run.stderr());
        up.done.join().unwrap();
        drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
        let ended = format!("{REFUSAL}cannot reach the proxy socket {:?}: ", up.sock);
        until("the forwarder ends once the socket refuses", || {
            run.stderr().contains(&ended)
        });
        until("the forwarder stops listening", || {
            TcpStream::connect(("127.0.0.1", port)).is_err()
        });
        std::fs::remove_dir_all(&run.dir).unwrap();
        std::fs::remove_dir_all(&up.dir).unwrap();
    }

    fn a_forwarder_not_ready_within_two_seconds_refuses() {
        let test = "a_forwarder_not_ready_within_two_seconds_refuses";
        let (_, port) = loopback();
        let s = RulesetSpec {
            tcp_connect: vec![port],
            ..forwarded_spec(LandlockMode::Recorded, port, "/sentinel-845-absent.sock")
        };
        let run = forwarded(test, s, "silent", &relay_probe(port));
        let err = run.stderr();
        assert_eq!(
            err,
            format!("{REFUSAL}the proxy forwarder was not ready within 2 s\n")
        );
        assert!(
            run.took >= READY_WAIT && run.took < Duration::from_millis(4500),
            "{:?}",
            run.took
        );
        assert!(!String::from_utf8_lossy(&run.out.stdout).contains(PROBE));
        std::fs::remove_dir_all(&run.dir).unwrap();
    }

    fn a_forwarder_that_says_other_than_ready_refuses() {
        let err = forwarded_refusal("a_forwarder_that_says_other_than_ready_refuses", "liar");
        assert_eq!(
            err,
            format!("{REFUSAL}the proxy forwarder said \"rexdy\", not ready\n")
        );
    }

    fn a_ready_line_in_two_reads_is_ready() {
        let test = "a_ready_line_in_two_reads_is_ready";
        let (_, port) = loopback();
        let s = forwarded_spec(LandlockMode::Recorded, port, "/sentinel-845-absent.sock");
        let tool = os(&["sh", "-c", "echo sentinel-845-ran"]);
        let run = forwarded(test, s, "split", &tool);
        assert!(run.out.status.success(), "{}", run.stderr());
        assert_eq!(
            String::from_utf8_lossy(&run.out.stdout),
            "sentinel-845-ran\n"
        );
        std::fs::remove_dir_all(&run.dir).unwrap();
    }

    fn a_forwarder_that_ends_before_ready_refuses() {
        let err = forwarded_refusal("a_forwarder_that_ends_before_ready_refuses", "quits");
        assert_eq!(
            err,
            format!("{REFUSAL}the proxy forwarder ended before it was ready\n")
        );
    }

    fn a_forwarder_that_cannot_start_refuses() {
        let err = forwarded_refusal("a_forwarder_that_cannot_start_refuses", "absent");
        assert!(
            err.starts_with(&format!(
                "{REFUSAL}cannot start the proxy forwarder: No such file"
            )),
            "{err}"
        );
    }

    fn a_forwarder_that_cannot_listen_refuses() {
        let test = "a_forwarder_that_cannot_listen_refuses";
        let (held, port) = loopback();
        let s = RulesetSpec {
            tcp_connect: vec![port],
            ..forwarded_spec(LandlockMode::Recorded, port, "/sentinel-845-absent.sock")
        };
        let run = forwarded(test, s, "stage", &relay_probe(port));
        assert_eq!(
            run.out.status.code(),
            Some(i32::from(maknae_confine::REFUSED))
        );
        let err = run.stderr();
        assert!(
            err.contains(&format!("{REFUSAL}cannot listen on 127.0.0.1:{port}: ")),
            "{err}"
        );
        assert!(
            err.ends_with(&format!(
                "{REFUSAL}the proxy forwarder ended before it was ready\n"
            )),
            "{err}"
        );
        drop(held);
        std::fs::remove_dir_all(&run.dir).unwrap();
    }

    fn a_malformed_invocation_refuses_before_reading_the_ruleset() {
        let out = Command::new(me())
            .args([
                "--confine-child",
                "/sentinel-845-absent-ruleset",
                "sentinel-845",
            ])
            .output()
            .unwrap();
        let err = refused(&out);
        assert_eq!(
            err,
            format!(
                "{REFUSAL}usage: maknae-confine -- <argv...> | --forward-only <port> <socket>\n"
            )
        );
    }

    fn a_refusal_after_the_start_ends_the_forwarder() {
        let test = "a_refusal_after_the_start_ends_the_forwarder";
        let (free, port) = loopback();
        drop(free);
        let s = RulesetSpec {
            tcp_connect: vec![port],
            ..forwarded_spec(LandlockMode::Recorded, port, "/sentinel-845-absent.sock")
        };
        let run = forwarded_in(
            "--confine-child-threaded",
            test,
            s,
            "stage",
            &relay_probe(port),
        );
        let err = run.stderr();
        assert!(err.contains(&format!("{REFUSAL}2 threads")), "{err}");
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_err(),
            "the forwarder still listens after the refusal"
        );
        std::fs::remove_dir_all(&run.dir).unwrap();
    }

    /// A child that is killed and reaped when dropped, so a test that fails first leaves none.
    struct Reaped(Option<std::process::Child>);

    impl Drop for Reaped {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// The output of `child` once it exits; it is killed, and the test fails, after 5 s.
    fn exited(mut child: std::process::Child) -> Output {
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the forwarder did not end within 5 s");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    }

    fn status_line(pid: u32, key: &str) -> String {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .unwrap()
            .lines()
            .find(|l| l.starts_with(key))
            .unwrap_or_else(|| panic!("no {key} in the status of {pid}"))
            .to_owned()
    }

    fn the_forwarder_runs_under_seccomp_and_no_new_privileges() {
        let test = "the_forwarder_runs_under_seccomp_and_no_new_privileges";
        if !landlock_or_skip(test, 1) {
            return;
        }
        let (free, port) = loopback();
        drop(free);
        let mut forwarder = Command::new(env!("CARGO_BIN_EXE_maknae-confine"))
            .args([
                "--forward-only",
                &port.to_string(),
                "/sentinel-845-absent.sock",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0u8; 6];
        forwarder
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, READY);
        let pid = forwarder.id();
        assert_eq!(status_line(pid, "Seccomp:"), "Seccomp:\t2");
        assert_eq!(status_line(pid, "NoNewPrivs:"), "NoNewPrivs:\t1");
        drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
        refused(&exited(forwarder));
    }

    fn the_forwarder_can_read_nothing_outside_maknae_and_write_nothing() {
        let test = "the_forwarder_can_read_nothing_outside_maknae_and_write_nothing";
        if !landlock_or_skip(test, 1) {
            return;
        }
        let dir = scratch(test);
        let readable = place(&dir, "readable", b"sentinel-845", 0o644);
        let written = dir.join("written");
        assert_eq!(std::fs::read(&readable).unwrap(), b"sentinel-845");
        let (free, port) = loopback();
        drop(free);
        let mut forwarder = Reaped(Some(
            Command::new(me())
                .arg("--forward-probe-stage")
                .arg(&readable)
                .arg(&written)
                .args([
                    "--forward-only",
                    &port.to_string(),
                    "/sentinel-845-absent.sock",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        ));
        let mut out = forwarder.0.as_mut().unwrap().stdout.take().unwrap();
        let mut ready = [0u8; 6];
        out.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, READY);
        drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
        let mut rest = String::new();
        exited(forwarder.0.take().unwrap());
        out.read_to_string(&mut rest).unwrap();
        let denied = format!("errno {}", nix::libc::EACCES);
        assert_eq!(
            rest.lines().find_map(|l| l.strip_prefix(PROBE)),
            Some(format!("read {denied} write {denied}").as_str()),
            "{rest}"
        );
        assert!(!written.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn the_in_container_forwarder_starts_with_a_clean_environment() {
        let f = Forwarder::in_container();
        assert_eq!(f.command.get_program(), Path::new(CONFINE_PATH).as_os_str());
        assert_eq!(f.ruleset, forwarder_ruleset());
        let envs: Vec<_> = f.command.get_envs().collect();
        let profile = std::env::var_os("LLVM_PROFILE_FILE");
        match &profile {
            Some(p) => assert_eq!(
                envs,
                [(
                    std::ffi::OsStr::new("LLVM_PROFILE_FILE"),
                    Some(p.as_os_str())
                )]
            ),
            None => assert!(envs.is_empty(), "{envs:?}"),
        }
    }

    fn the_binary_reports_on_stderr_without_its_status_file() {
        let out = Command::new(env!("CARGO_BIN_EXE_maknae-confine"))
            .args(["--", "/bin/true"])
            .output()
            .unwrap();
        let err = refused(&out);
        assert!(
            err.starts_with("maknae-confine: ")
                && err.contains("; the status file \"/.maknae/status\" cannot be opened: "),
            "{err}"
        );
    }

    struct Reported {
        out: Output,
        status: String,
    }

    fn reported(test: &str, ruleset: Option<RulesetSpec>, tool: &[OsString]) -> Reported {
        let dir = scratch(&format!("{test}-status"));
        let status = place(&dir, "status", b"", 0o600);
        let path = match ruleset {
            Some(mut ruleset) => {
                ruleset.write.extend(profile_dir());
                ruleset.status = true;
                place(&dir, "ruleset", &cbor(&ruleset), 0o444)
            }
            None => dir.join("sentinel-848-absent-ruleset"),
        };
        let out = Command::new(me())
            .arg("--status-child")
            .arg(&status)
            .arg(&path)
            .args(tool)
            .output()
            .unwrap();
        Reported {
            out,
            status: std::fs::read_to_string(&status).unwrap(),
        }
    }

    fn line(reason: &str) -> String {
        format!(
            "{}\n",
            maknae_proto::component::ReportText::scrub(reason.as_bytes()).as_str()
        )
    }

    fn refused_silently(r: &Reported) {
        assert_eq!(
            r.out.status.code(),
            Some(i32::from(maknae_confine::REFUSED)),
            "{}",
            String::from_utf8_lossy(&r.out.stderr)
        );
        assert!(r.out.stderr.is_empty(), "{:?}", r.out);
        assert!(!String::from_utf8_lossy(&r.out.stdout).contains(PROBE));
    }

    fn a_refusal_writes_its_reason_to_the_status_file() {
        let test = "a_refusal_writes_its_reason_to_the_status_file";
        let abi = landlock_abi().unwrap();
        let s = RulesetSpec {
            abi_floor: u32::MAX,
            ..spec(LandlockMode::Recorded)
        };
        let r = reported(test, Some(s), &os(&["--", "/bin/true"]));
        refused_silently(&r);
        assert_eq!(
            r.status,
            line(&format!(
                "this kernel's Landlock ABI {abi} is below {}, the ABI the helper planned the launch on",
                u32::MAX
            ))
        );
        let r = reported(
            test,
            Some(spec(LandlockMode::Recorded)),
            &os(&["sentinel-848"]),
        );
        refused_silently(&r);
        assert_eq!(
            r.status,
            line("usage: maknae-confine -- <argv...> | --forward-only <port> <socket>")
        );
        let long = format!("/sentinel-848{}", "/l".repeat(300));
        let r = reported(
            test,
            Some(spec(LandlockMode::Recorded)),
            &os(&["--", &long]),
        );
        refused_silently(&r);
        assert_eq!(
            r.status,
            line(&format!(
                "cannot exec {:?}: ENOENT: No such file or directory",
                CString::new(long.as_bytes()).unwrap()
            ))
        );
        assert_eq!(r.status.len(), 513);
    }

    fn eloop_on_the_ruleset_is_reported_in_the_status_file() {
        let test = "eloop_on_the_ruleset_is_reported_in_the_status_file";
        if !landlock_or_skip(test, 1) {
            return;
        }
        let (_dir, _target, link) = linked(test);
        let s = RulesetSpec {
            write: vec![link.clone()],
            ..spec(LandlockMode::Recorded)
        };
        let r = reported(test, Some(s), &os(&["--", "/bin/true"]));
        refused_silently(&r);
        assert_eq!(
            r.status,
            line(&format!(
                "the ruleset path {link:?} is or passes through a symbolic link"
            ))
        );
    }

    fn an_unreadable_ruleset_is_reported_in_the_status_file() {
        let test = "an_unreadable_ruleset_is_reported_in_the_status_file";
        let r = reported(test, None, &os(&["--", "/bin/true"]));
        refused_silently(&r);
        assert!(
            r.status.starts_with("cannot read the ruleset \""),
            "{:?}",
            r.status
        );
        assert!(
            r.status.contains("sentinel-848-absent-ruleset"),
            "{:?}",
            r.status
        );
        assert!(r.status.ends_with('\n') && r.status.lines().count() == 1);
    }

    fn the_tool_cannot_write_the_status_file_under_landlock() {
        let test = "the_tool_cannot_write_the_status_file_under_landlock";
        if !landlock_or_skip(test, 1) {
            return;
        }
        let dir = scratch(test);
        let status = place(&dir, "status", b"", 0o600);
        let mut ruleset = spec(LandlockMode::Recorded);
        ruleset.write.extend(profile_dir());
        ruleset.status = true;
        let path = place(&dir, "ruleset", &cbor(&ruleset), 0o444);
        let out = Command::new(me())
            .arg("--status-child")
            .arg(&status)
            .arg(&path)
            .arg("--")
            .arg(me())
            .arg("--probe")
            .arg("status")
            .arg(&status)
            .output()
            .unwrap();
        assert_eq!(
            answer(&out),
            format!("open errno {} held 0", nix::libc::EACCES)
        );
        assert_eq!(std::fs::read(&status).unwrap(), b"");
        assert_eq!(
            unconfined(&["status", status.to_str().unwrap()]),
            "open ok held 0"
        );
    }

    fn a_status_file_that_cannot_be_opened_stops_the_tool_unless_the_channel_is_off() {
        let test = "a_status_file_that_cannot_be_opened_stops_the_tool_unless_the_channel_is_off";
        let dir = scratch(test);
        let real = place(&dir, "real", b"", 0o600);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let absent = dir.join("absent");
        for status in [&absent, &link] {
            let out = Command::new(me())
                .arg("--status-child")
                .arg(status)
                .arg("/sentinel-848-unread")
                .args(["--", "/bin/true"])
                .output()
                .unwrap();
            let err = refused(&out);
            assert!(
                err.starts_with("maknae-confine: cannot read the ruleset ")
                    && err.contains(&format!("; the status file {status:?} cannot be opened: ")),
                "{err}"
            );
            assert!(err.ends_with('\n') && err.lines().count() == 1, "{err}");
        }
        assert!(!absent.exists());
        assert_eq!(std::fs::read(&real).unwrap(), b"");
        let marker = dir.join("sentinel-848-ran");
        let ruleset = |on: bool| {
            let mut ruleset = spec(LandlockMode::Recorded);
            ruleset.write.extend(profile_dir());
            ruleset.write.push(dir.to_path_buf());
            ruleset.status = on;
            place(&dir, &format!("ruleset-{on}"), &cbor(&ruleset), 0o444)
        };
        let (on, off) = (ruleset(true), ruleset(false));
        let touch = |status: &Path, ruleset: &Path| {
            Command::new(me())
                .arg("--status-child")
                .arg(status)
                .arg(ruleset)
                .arg("--")
                .arg("/bin/touch")
                .arg(&marker)
                .output()
                .unwrap()
        };
        for status in [&absent, &link] {
            let err = refused(&touch(status, &on));
            assert_eq!(err.lines().count(), 1, "{err}");
            assert!(
                err.starts_with(&format!(
                    "maknae-confine: cannot open the status file {status:?}: "
                )),
                "{err}"
            );
            assert!(!marker.exists(), "the tool ran without its status file");
        }
        let out = touch(&absent, &off);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(marker.exists());
        assert!(!absent.exists());
        assert_eq!(std::fs::read(&real).unwrap(), b"");
    }

    fn with_the_channel_off_a_tool_that_cannot_run_refuses_on_stderr() {
        let test = "with_the_channel_off_a_tool_that_cannot_run_refuses_on_stderr";
        let dir = scratch(test);
        let absent = dir.join("absent");
        let mut ruleset = spec(LandlockMode::Recorded);
        ruleset.write.extend(profile_dir());
        let off = place(&dir, "ruleset", &cbor(&ruleset), 0o444);
        let out = Command::new(me())
            .arg("--status-child")
            .arg(&absent)
            .arg(&off)
            .args(["--", "/sentinel-848-absent-tool"])
            .output()
            .unwrap();
        assert_eq!(
            refused(&out),
            "maknae-confine: cannot exec \"/sentinel-848-absent-tool\": ENOENT: No such file or directory\n"
        );
        assert!(!absent.exists());
    }

    fn the_forwarder_refuses_on_stderr_and_never_writes_the_status_file() {
        let test = "the_forwarder_refuses_on_stderr_and_never_writes_the_status_file";
        let dir = scratch(test);
        let status = place(&dir, "status", b"", 0o600);
        let out = Command::new(me())
            .arg("--status-child")
            .arg(&status)
            .arg("/sentinel-848-unread")
            .args([maknae_confine::FORWARD_ONLY, "sentinel-848"])
            .output()
            .unwrap();
        assert_eq!(
            refused(&out),
            "maknae-confine: usage: maknae-confine -- <argv...> | --forward-only <port> <socket>\n"
        );
        assert_eq!(std::fs::read(&status).unwrap(), b"");
    }

    fn run_reads_the_ruleset_the_container_mounts() {
        let refusal = maknae_confine::run(os(&["--", "/bin/true"])).to_string();
        assert!(
            refusal.starts_with(&format!(
                "cannot read the ruleset {:?}",
                maknae_proto::launch::confine::RULESET_PATH
            )),
            "{refusal}"
        );
        assert_eq!(
            maknae_confine::run(os(&["sentinel-848"])).to_string(),
            "usage: maknae-confine -- <argv...> | --forward-only <port> <socket>"
        );
    }

    fn each_abi_handles_only_what_it_knows() {
        let mut s = spec(LandlockMode::Recorded);
        s.tcp_connect = vec![9798];
        assert!(rules(&s, 0).unwrap().is_none());
        let net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
        let scope = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
        let refer = FS_V1 | LANDLOCK_ACCESS_FS_REFER;
        let truncate = refer | LANDLOCK_ACCESS_FS_TRUNCATE;
        let ioctl = truncate | LANDLOCK_ACCESS_FS_IOCTL_DEV;
        let rows: [(u32, u64, u64, u64, &[u16]); 7] = [
            (1, FS_V1, 0, 0, &[]),
            (2, refer, 0, 0, &[]),
            (3, truncate, 0, 0, &[]),
            (4, truncate, net, 0, &[9798]),
            (5, ioctl, net, 0, &[9798]),
            (6, ioctl, net, scope, &[9798]),
            (7, ioctl, net, scope, &[9798]),
        ];
        for (abi, fs, handled_net, scoped, ports) in rows {
            let r = rules(&s, abi).unwrap().expect("a ruleset");
            assert_eq!(r.handled_fs, fs, "ABI {abi}");
            assert_eq!(r.handled_net, handled_net, "ABI {abi}");
            assert_eq!(r.scoped, scoped, "ABI {abi}");
            assert_eq!(r.tcp_connect, ports, "ABI {abi}");
        }
    }

    fn access(r: &LandlockRules) -> Vec<u64> {
        r.paths.iter().map(|(_, a)| *a).collect()
    }

    fn a_rule_carries_the_access_of_its_list() {
        let dir = scratch("access");
        std::fs::create_dir_all(dir.join("ro")).unwrap();
        std::fs::create_dir_all(dir.join("rw")).unwrap();
        let file = place(&dir, "file", b"sentinel-811", 0o644);
        let s = RulesetSpec {
            read_exec: vec!["/".into()],
            read: vec![dir.join("ro"), file.clone()],
            write: vec![dir.join("rw"), file],
            devices: vec!["/dev/null".into(), "/dev/pts".into()],
            ..spec(LandlockMode::Recorded)
        };
        let exec = READ | LANDLOCK_ACCESS_FS_EXECUTE;
        let file_write = LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_TRUNCATE;
        assert_eq!(
            access(&rules(&s, 6).unwrap().unwrap()),
            [
                exec,
                READ,
                LANDLOCK_ACCESS_FS_READ_FILE,
                WRITE,
                file_write,
                DEVICE,
                DEVICE
            ]
        );
        let v1_write = WRITE & FS_V1;
        let v1_device = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
        assert_eq!(
            access(&rules(&s, 1).unwrap().unwrap()),
            [
                exec,
                READ,
                LANDLOCK_ACCESS_FS_READ_FILE,
                v1_write,
                v1_device,
                v1_device,
                v1_device
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn a_missing_path_is_skipped() {
        let s = RulesetSpec {
            write: vec!["/sentinel-811-absent".into()],
            read: vec!["/sentinel-811-absent/below".into()],
            devices: vec!["/dev/sentinel-811-absent".into()],
            ..spec(LandlockMode::Required)
        };
        let r = rules(&s, 6).unwrap().unwrap();
        assert_eq!(access(&r), [READ | LANDLOCK_ACCESS_FS_EXECUTE]);
    }

    fn an_unreachable_path_refuses() {
        let dir = scratch("unreachable");
        let locked = dir.join("locked");
        std::fs::create_dir_all(locked.join("sentinel-811-inside")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let inside = locked.join("sentinel-811-inside");
        if std::fs::metadata(&inside).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            eprintln!(
                "skipping an_unreachable_path_refuses: this user searches a mode 000 directory"
            );
            return;
        }
        let s = RulesetSpec {
            write: vec![inside.clone()],
            ..spec(LandlockMode::Recorded)
        };
        let why = spec_reason(rules(&s, 6).map(|_| ()));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let open = format!("cannot open {inside:?}: ");
        let eacces = format!("(os error {})", nix::libc::EACCES);
        assert!(
            why.starts_with(&open) && why.ends_with(&eacces),
            "the unreachable path was not refused as unopenable"
        );
    }

    fn linked(test: &str) -> (Scratch, PathBuf, PathBuf) {
        let dir = scratch(test);
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        (dir, target, link)
    }

    fn a_symlinked_ruleset_path_refuses() {
        let (dir, target, link) = linked("symlinked");
        let base = spec(LandlockMode::Recorded);
        let shapes = [
            RulesetSpec {
                read_exec: vec!["/".into(), link.clone()],
                ..base.clone()
            },
            RulesetSpec {
                read: vec![link.clone()],
                ..base.clone()
            },
            RulesetSpec {
                write: vec![link.clone()],
                ..base.clone()
            },
            RulesetSpec {
                devices: vec![link.clone()],
                ..base.clone()
            },
        ];
        for shape in shapes {
            for abi in [1, 6] {
                let why = spec_reason(rules(&shape, abi).map(|_| ()));
                assert_eq!(
                    why,
                    format!("the ruleset path {link:?} is or passes through a symbolic link")
                );
            }
        }
        let below = RulesetSpec {
            write: vec![link.join("sentinel-811-below")],
            ..base.clone()
        };
        std::fs::create_dir_all(target.join("sentinel-811-below")).unwrap();
        let why = spec_reason(rules(&below, 6).map(|_| ()));
        assert_eq!(
            why,
            format!(
                "the ruleset path {:?} is or passes through a symbolic link",
                link.join("sentinel-811-below")
            )
        );
        let plain = RulesetSpec {
            write: vec![target],
            ..base
        };
        assert_eq!(rules(&plain, 6).unwrap().unwrap().paths.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn a_symlinked_write_path_leaves_its_target_unwritable() {
        let test = "a_symlinked_write_path_leaves_its_target_unwritable";
        if !landlock_or_skip(test, 6) {
            return;
        }
        let (dir, target, link) = linked(test);
        let file = target.join("sentinel-811-file");
        let tool = [
            me().into_os_string(),
            "--probe".into(),
            "write".into(),
            file.clone().into_os_string(),
        ];
        for mode in [LandlockMode::Recorded, LandlockMode::Required] {
            let s = RulesetSpec {
                write: vec![link.clone()],
                ..spec(mode)
            };
            let err = refused(&confined(test, s, "--confine-child", &tool));
            assert!(
                err.contains(&format!(
                    "{REFUSAL}the ruleset path {link:?} is or passes through a symbolic link"
                )),
                "{mode:?}: {err}"
            );
            assert!(!file.exists(), "{mode:?}: the tool ran");
        }
        let s = RulesetSpec {
            write: vec![dir.join("elsewhere")],
            ..spec(LandlockMode::Required)
        };
        std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
        assert_eq!(
            probed(test, s, &["write", file.to_str().unwrap()]),
            format!("errno {}", nix::libc::EACCES)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn a_confined_tool_cannot_write_outside_its_rules() {
        let test = "a_confined_tool_cannot_write_outside_its_rules";
        if !landlock_or_skip(test, 6) {
            return;
        }
        let dir = scratch(test);
        std::fs::create_dir_all(dir.join("allowed")).unwrap();
        std::fs::create_dir_all(dir.join("denied")).unwrap();
        let s = RulesetSpec {
            write: vec![dir.join("allowed")],
            ..spec(LandlockMode::Required)
        };
        let denied = dir.join("denied/sentinel-811-file");
        let allowed = dir.join("allowed/sentinel-811-file");
        assert_eq!(
            probed(test, s.clone(), &["write", denied.to_str().unwrap()]),
            format!("errno {}", nix::libc::EACCES)
        );
        assert_eq!(probed(test, s, &["write", allowed.to_str().unwrap()]), "ok");
        assert_eq!(unconfined(&["write", denied.to_str().unwrap()]), "ok");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn a_confined_tool_can_write_dev_null_and_stderr() {
        let test = "a_confined_tool_can_write_dev_null_and_stderr";
        if !landlock_or_skip(test, 6) {
            return;
        }
        let s = RulesetSpec {
            devices: DEVICES.iter().map(PathBuf::from).collect(),
            ..spec(LandlockMode::Required)
        };
        assert_eq!(probed(test, s.clone(), &["write", "/dev/null"]), "ok");
        assert_eq!(probed(test, s.clone(), &["write", "/dev/stderr"]), "ok");
        let bare = spec(LandlockMode::Required);
        assert_eq!(
            probed(test, bare, &["write", "/dev/null"]),
            format!("errno {}", nix::libc::EACCES)
        );
    }

    fn a_confined_tool_gets_eperm_on_udp() {
        let test = "a_confined_tool_gets_eperm_on_udp";
        assert_eq!(unconfined(&["udp"]), "ok");
        assert_eq!(
            probed(test, spec(LandlockMode::Recorded), &["udp"]),
            "errno 1"
        );
    }

    fn a_confined_tool_connects_only_to_its_ports() {
        let test = "a_confined_tool_connects_only_to_its_ports";
        if !landlock_or_skip(test, 6) {
            return;
        }
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let shut = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (open_port, shut_port) = (
            open.local_addr().unwrap().port(),
            shut.local_addr().unwrap().port(),
        );
        let s = RulesetSpec {
            tcp_connect: vec![open_port],
            ..spec(LandlockMode::Required)
        };
        assert_eq!(
            probed(test, s.clone(), &["connect", &open_port.to_string()]),
            "ok"
        );
        assert_eq!(
            probed(test, s, &["connect", &shut_port.to_string()]),
            format!("errno {}", nix::libc::EACCES)
        );
        assert_eq!(unconfined(&["connect", &shut_port.to_string()]), "ok");
    }

    fn a_threaded_process_refuses_to_confine() {
        let test = "a_threaded_process_refuses_to_confine";
        let tool = [OsString::from("/bin/true")];
        let out = confined(
            test,
            spec(LandlockMode::Recorded),
            "--confine-child-threaded",
            &tool,
        );
        let err = refused(&out);
        assert!(err.contains(&format!("{REFUSAL}2 threads")), "{err}");
        let out = confined(test, spec(LandlockMode::Recorded), "--confine-child", &tool);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn linux_refusals_escape_a_planted_newline() {
        let escaped = |why: &str, name: &str| {
            assert!(
                !why.trim_end().contains('\n') && why.contains(name),
                "{why}"
            );
        };

        let unopenable = PathBuf::from(OsString::from_vec(b"/sentinel-811-open\n\0x".to_vec()));
        let s = RulesetSpec {
            write: vec![unopenable],
            ..spec(LandlockMode::Recorded)
        };
        let why = spec_reason(rules(&s, 6).map(|_| ()));
        assert!(why.starts_with("cannot open "), "{why}");
        escaped(&why, "sentinel-811-open\\n");

        let (dir, _target, _link) = linked("newline-link");
        let newline_link = dir.join("ln\nk");
        std::os::unix::fs::symlink(dir.join("target"), &newline_link).unwrap();
        let s = RulesetSpec {
            write: vec![newline_link],
            ..spec(LandlockMode::Recorded)
        };
        let why = spec_reason(rules(&s, 6).map(|_| ()));
        escaped(&why, "ln\\nk");
        std::fs::remove_dir_all(&dir).unwrap();

        let tool = [OsString::from("/sentinel-811-absent\ntool")];
        let out = confined(
            "newline-exec",
            spec(LandlockMode::Recorded),
            "--confine-child",
            &tool,
        );
        escaped(&refused(&out), "sentinel-811-absent\\ntool");

        let (free, port) = loopback();
        drop(free);
        let mut forwarder = Command::new(env!("CARGO_BIN_EXE_maknae-confine"))
            .arg("--forward-only")
            .arg(port.to_string())
            .arg("/sentinel-845-absent\nsocket")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0u8; 6];
        forwarder
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, READY);
        drop(TcpStream::connect(("127.0.0.1", port)).unwrap());
        // A coverage build's forwarder cannot write its profile under its own ruleset.
        let err: Vec<_> = refused(&exited(forwarder))
            .lines()
            .filter(|l| !l.starts_with("LLVM Profile Error"))
            .map(str::to_owned)
            .collect();
        escaped(&err.join("\n"), "sentinel-845-absent\\nsocket");
    }

    fn a_missing_tool_refuses() {
        let test = "a_missing_tool_refuses";
        let tool = [OsString::from("/sentinel-811-absent-tool")];
        let out = confined(test, spec(LandlockMode::Recorded), "--confine-child", &tool);
        let err = refused(&out);
        assert!(
            err.contains("cannot exec \"/sentinel-811-absent-tool\""),
            "{err}"
        );
    }

    fn sigpipe_ignored(status: &str) -> bool {
        let mask = status
            .lines()
            .find_map(|l| l.strip_prefix("SigIgn:"))
            .unwrap();
        u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << 12) != 0
    }

    fn a_confined_tool_gets_the_default_sigpipe() {
        let test = "a_confined_tool_gets_the_default_sigpipe";
        assert!(sigpipe_ignored(
            &std::fs::read_to_string("/proc/self/status").unwrap()
        ));
        let tool = os(&["grep", "SigIgn", "/proc/self/status"]);
        let out = confined(test, spec(LandlockMode::Recorded), "--confine-child", &tool);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!sigpipe_ignored(&String::from_utf8_lossy(&out.stdout)));
    }
}
