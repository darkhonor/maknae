//! `maknae-launch relay`: copies bytes between a launch's network gateway and maknae-proxy, and
//! decides nothing (#808). With `--listen-stdin` it accepts on the listening socket, Unix or TCP,
//! it is given as standard input (#845).
use std::future::Future;
use std::io::{self, Write};
use std::net::SocketAddrV4;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const SUBCOMMAND: &str = "relay";
pub const LISTEN: &str = "--listen";
pub const LISTEN_STDIN: &str = "--listen-stdin";
pub const UPSTREAM: &str = "--upstream";
pub const CGROUP: &str = "--cgroup";
pub const READY: &[u8] = b"ready\n";
pub const MAX_CONNECTIONS: usize = 256;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listen {
    Tcp(SocketAddrV4),
    Stdin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayArgs {
    pub listen: Listen,
    pub upstream: SocketAddrV4,
    pub cgroup: Option<String>,
}

pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<RelayArgs, String> {
    let (mut listen, mut upstream, mut cgroup) = (None, None, None);
    let mut args = args.into_iter();
    let listen_twice = || format!("only one {LISTEN} or {LISTEN_STDIN} may be given");
    while let Some(flag) = args.next() {
        if flag == LISTEN_STDIN {
            if listen.replace(Listen::Stdin).is_some() {
                return Err(listen_twice());
            }
            continue;
        }
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let addr = |v: &str| {
            v.parse::<SocketAddrV4>()
                .map_err(|_| format!("{flag} is not an IPv4 address and port"))
        };
        let slot_filled = match flag.as_str() {
            LISTEN => {
                if listen.replace(Listen::Tcp(addr(&value)?)).is_some() {
                    return Err(listen_twice());
                }
                false
            }
            UPSTREAM => upstream.replace(addr(&value)?).is_some(),
            CGROUP if !value.is_empty() => cgroup.replace(value).is_some(),
            _ => return Err(format!("unexpected argument {flag}")),
        };
        if slot_filled {
            return Err(format!("{flag} is given twice"));
        }
    }
    match (listen, upstream, cgroup) {
        (Some(Listen::Tcp(_)), Some(_), None) => Err(format!("{LISTEN} needs {CGROUP}")),
        (Some(listen), Some(upstream), cgroup) => Ok(RelayArgs {
            listen,
            upstream,
            cgroup,
        }),
        _ => Err(format!(
            "{UPSTREAM} and one of {LISTEN} and {LISTEN_STDIN} are required"
        )),
    }
}

pub fn start(
    args: impl IntoIterator<Item = String>,
    join: impl FnOnce(&str) -> io::Result<()>,
) -> Result<(), String> {
    maknae_io::deny_core_dumps().map_err(|e| format!("core dumps cannot be denied: {e}"))?;
    run(parse_args(args)?, join)
}

/// Joins its cgroup, when it is given one, before anything else, so the launch's end kills it.
pub fn run(args: RelayArgs, join: impl FnOnce(&str) -> io::Result<()>) -> Result<(), String> {
    if let Some(cgroup) = &args.cgroup {
        join(cgroup).map_err(|e| format!("cannot join {cgroup}: {e}"))?;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|rt| rt.block_on(serve_relay(args.listen, args.upstream)))
        .map_err(|e| e.to_string())
}

pub fn terminated() -> io::Result<impl Future<Output = ()>> {
    let mut term = signal(SignalKind::terminate())?;
    Ok(async move {
        term.recv().await;
    })
}

pub enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

impl Listener {
    /// The listening stream socket `fd`, Unix or IPv4; any other descriptor refuses.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        use rustix::net::{getsockname, sockopt::socket_type, AddressFamily, SocketType};
        let refuse = |what: &str| Err(io::Error::other(format!("the listener is {what}")));
        if socket_type(&fd)? != SocketType::STREAM {
            return refuse("not a stream socket");
        }
        if !maknae_io::peer_identity::socket_listening(&fd).unwrap_or(false) {
            return refuse("not listening");
        }
        match getsockname(&fd)?.address_family() {
            AddressFamily::UNIX => {
                let std = std::os::unix::net::UnixListener::from(fd);
                std.set_nonblocking(true)?;
                Ok(Self::Unix(UnixListener::from_std(std)?))
            }
            AddressFamily::INET => {
                let std = std::net::TcpListener::from(fd);
                std.set_nonblocking(true)?;
                Ok(Self::Tcp(TcpListener::from_std(std)?))
            }
            _ => refuse("neither a Unix nor an IPv4 socket"),
        }
    }

    async fn accept(&self) -> io::Result<Accepted> {
        match self {
            Self::Tcp(l) => l.accept().await.map(|(s, _)| Accepted::Tcp(s)),
            Self::Unix(l) => l.accept().await.map(|(s, _)| Accepted::Unix(s)),
        }
    }
}

enum Accepted {
    Tcp(TcpStream),
    Unix(UnixStream),
}

/// [`READY`] on standard output once bound.
pub async fn serve_relay(listen: Listen, upstream: SocketAddrV4) -> io::Result<()> {
    let stop = terminated()?;
    let listener = match listen {
        Listen::Tcp(at) => Listener::Tcp(TcpListener::bind(at).await?),
        Listen::Stdin => Listener::from_fd(io::stdin().as_fd().try_clone_to_owned()?)?,
    };
    {
        let mut out = io::stdout().lock();
        out.write_all(READY)?;
        out.flush()?;
    }
    relay(listener, upstream, MAX_CONNECTIONS, stop).await
}

/// Connections past `cap` wait in the listen backlog. Returning drops every copy in flight.
pub async fn relay(
    listener: Listener,
    upstream: SocketAddrV4,
    cap: usize,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let permits = Arc::new(Semaphore::new(cap));
    let mut copies = JoinSet::new();
    tokio::pin!(stop);
    loop {
        let permit = tokio::select! {
            () = &mut stop => return Ok(()),
            permit = Arc::clone(&permits).acquire_owned() => permit.map_err(io::Error::other)?,
        };
        let accepted = tokio::select! {
            () = &mut stop => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        while copies.try_join_next().is_some() {}
        match accepted {
            Ok(client) => {
                copies.spawn(async move {
                    let _permit = permit;
                    match client {
                        Accepted::Tcp(c) => copy(c, upstream).await,
                        Accepted::Unix(c) => copy(c, upstream).await,
                    }
                });
            }
            Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
        }
    }
}

async fn copy(mut client: impl AsyncRead + AsyncWrite + Unpin, upstream: SocketAddrV4) {
    if let Ok(mut up) = TcpStream::connect(upstream).await {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::fixture::{bounded, Reaped};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;

    const WAIT: Duration = Duration::from_secs(5);

    fn v4(addr: std::net::SocketAddr) -> SocketAddrV4 {
        match addr {
            std::net::SocketAddr::V4(a) => a,
            std::net::SocketAddr::V6(_) => panic!("{addr}"),
        }
    }

    async fn loopback() -> TcpListener {
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap()
    }

    /// Reads to the end, then answers with what it read, reversed, and closes.
    async fn reverser() -> (SocketAddrV4, Arc<AtomicUsize>) {
        let up = loopback().await;
        let at = v4(up.local_addr().unwrap());
        let accepted = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let (mut s, _) = up.accept().await.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    s.read_to_end(&mut got).await.unwrap();
                    got.reverse();
                    s.write_all(&got).await.unwrap();
                    s.shutdown().await.unwrap();
                });
            }
        });
        (at, accepted)
    }

    struct Relayed {
        at: SocketAddrV4,
        stop: Option<oneshot::Sender<()>>,
        done: tokio::task::JoinHandle<io::Result<()>>,
    }

    async fn relayed(upstream: SocketAddrV4, cap: usize) -> Relayed {
        let listener = loopback().await;
        let at = v4(listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel::<()>();
        let done = tokio::spawn(relay(Listener::Tcp(listener), upstream, cap, async move {
            let _ = stopped.await;
        }));
        Relayed {
            at,
            stop: Some(stop),
            done,
        }
    }

    async fn round_trip(at: SocketAddrV4, sent: &[u8]) -> Vec<u8> {
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(sent).await.unwrap();
        c.shutdown().await.unwrap();
        let mut back = Vec::new();
        tokio::time::timeout(WAIT, c.read_to_end(&mut back))
            .await
            .unwrap()
            .unwrap();
        back
    }

    #[tokio::test]
    async fn the_relay_copies_both_ways_and_propagates_half_close() {
        let (up, _) = reverser().await;
        let r = relayed(up, MAX_CONNECTIONS).await;
        assert_eq!(round_trip(r.at, b"sentinel-808").await, b"808-lenitnes");
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut want = big.clone();
        want.reverse();
        assert_eq!(round_trip(r.at, &big).await, want);
    }

    #[tokio::test]
    async fn the_relay_carries_no_parsing() {
        let (up, _) = reverser().await;
        let r = relayed(up, MAX_CONNECTIONS).await;
        let mut odd: Vec<u8> = (0..=255u8).collect();
        odd.extend_from_slice(
            b"CONNECT evil.example:443 HTTP/1.1\r\nProxy-Authorization: x\r\n\r\n",
        );
        odd.extend_from_slice(b"\x16\x03\x01\x00\x00GET / HTTP/1.1\r\n\r\n\0\0");
        let mut want = odd.clone();
        want.reverse();
        assert_eq!(round_trip(r.at, &odd).await, want);
        assert_eq!(round_trip(r.at, b"").await, b"");
    }

    #[tokio::test]
    async fn a_relay_told_to_stop_stops_listening() {
        let mut answered = Vec::new();
        for _ in 0..3 {
            let (up, _) = reverser().await;
            let mut r = relayed(up, MAX_CONNECTIONS).await;
            assert_eq!(round_trip(r.at, b"ab").await, b"ba");
            r.stop.take().unwrap().send(()).unwrap();
            tokio::time::timeout(WAIT, r.done)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if TcpStream::connect(r.at).await.is_err() {
                return;
            }
            answered.push(r.at);
        }
        panic!("each stopped relay's port still answered: {answered:?}");
    }

    const TCP_RELAY: &str = "MAKNAE_TEST_RELAY_TCP";
    const CHILD_BOUND: Duration = Duration::from_secs(30);

    /// The relay the SIGTERM test starts as a child of its own, so the signal reaches no other
    /// test.
    #[test]
    fn a_tcp_relay_child() {
        let Ok(addrs) = std::env::var(TCP_RELAY) else {
            return;
        };
        bounded(CHILD_BOUND);
        let (listen, upstream) = addrs.split_once(' ').unwrap();
        let args = RelayArgs {
            listen: Listen::Tcp(listen.parse().unwrap()),
            upstream: upstream.parse().unwrap(),
            cgroup: Some("/maknae-808/relay".into()),
        };
        assert_eq!(run(args, |_| Ok(())), Ok(()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_relay_ends_on_sigterm() {
        let (up, _) = reverser().await;
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen = v4(free.local_addr().unwrap());
        drop(free);
        let mut child = Reaped::new(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "relay::tests::a_tcp_relay_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(TCP_RELAY, format!("{listen} {up}"))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = tokio::time::Instant::now() + WAIT;
        while TcpStream::connect(listen).await.is_err() {
            assert!(tokio::time::Instant::now() < deadline, "the relay listens");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(round_trip(listen, b"ab").await, b"ba");
        let pid = rustix::process::Pid::from_child(&child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        let deadline = tokio::time::Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                tokio::time::Instant::now() <= deadline,
                "SIGTERM did not end the relay"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(status.success(), "{status:?}");
        assert!(TcpStream::connect(listen).await.is_err());
    }

    #[test]
    fn the_relay_refuses_to_run_outside_its_cgroup() {
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen = v4(free.local_addr().unwrap());
        drop(free);
        let args = RelayArgs {
            listen: Listen::Tcp(listen),
            upstream: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
            cgroup: Some("/maknae-808/relay".into()),
        };
        let mut asked = None;
        let refused = run(args, |at| {
            asked = Some(at.to_owned());
            Err(io::ErrorKind::PermissionDenied.into())
        });
        assert!(refused.is_err());
        assert_eq!(asked.as_deref(), Some("/maknae-808/relay"));
        assert!(
            std::net::TcpStream::connect(listen).is_err(),
            "nothing listens"
        );
    }

    #[test]
    fn a_relay_that_cannot_bind_reports_it() {
        let taken = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let args = RelayArgs {
            listen: Listen::Tcp(v4(taken.local_addr().unwrap())),
            upstream: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
            cgroup: Some("/maknae-808/relay".into()),
        };
        assert!(run(args, |_| Ok(())).is_err());
    }

    #[tokio::test]
    async fn a_client_is_closed_when_the_upstream_refuses() {
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gone = v4(free.local_addr().unwrap());
        drop(free);
        let r = relayed(gone, 1).await;
        for _ in 0..2 {
            let mut c = TcpStream::connect(r.at).await.unwrap();
            let mut back = Vec::new();
            tokio::time::timeout(WAIT, c.read_to_end(&mut back))
                .await
                .unwrap()
                .unwrap();
            assert!(back.is_empty());
        }
    }

    #[tokio::test]
    async fn a_relay_at_its_cap_still_stops() {
        let (up, accepted) = reverser().await;
        let mut r = relayed(up, 1).await;
        let mut held = TcpStream::connect(r.at).await.unwrap();
        held.write_all(b"x").await.unwrap();
        let deadline = tokio::time::Instant::now() + WAIT;
        while accepted.load(Ordering::SeqCst) < 1 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        r.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(WAIT, r.done)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn the_relay_caps_concurrent_connections() {
        let (up, accepted) = reverser().await;
        let r = relayed(up, 2).await;
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut c = TcpStream::connect(r.at).await.unwrap();
            c.write_all(b"x").await.unwrap();
            held.push(c);
        }
        let deadline = tokio::time::Instant::now() + WAIT;
        while accepted.load(Ordering::SeqCst) < 2 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let third = tokio::spawn(round_trip(r.at, b"third"));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 2, "the third waits");
        assert!(!third.is_finished());
        let mut first = held.remove(0);
        first.shutdown().await.unwrap();
        let mut back = Vec::new();
        first.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"x");
        drop(first);
        let back = tokio::time::timeout(WAIT, third).await.unwrap().unwrap();
        assert_eq!(back, b"driht");
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn the_arguments_are_exactly_the_three_flags() {
        let a = |v: &[&str]| parse_args(v.iter().map(|s| (*s).to_owned()));
        let want = RelayArgs {
            listen: Listen::Tcp("10.89.0.1:9798".parse().unwrap()),
            upstream: "169.254.1.3:9797".parse().unwrap(),
            cgroup: Some("/user.slice/maknae-l-01/relay".into()),
        };
        let good = [
            "--listen",
            "10.89.0.1:9798",
            "--upstream",
            "169.254.1.3:9797",
            "--cgroup",
            "/user.slice/maknae-l-01/relay",
        ];
        assert_eq!(a(&good), Ok(want));
        for bad in [
            &good[..4],
            &good[..5],
            &[
                "--listen",
                "10.89.0.1:9798",
                "--listen",
                "10.89.0.1:9798",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
            ][..],
            &[
                "--listen",
                "[::1]:9798",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
            ],
            &[
                "--listen",
                "10.89.0.1:9798",
                "--upstream",
                "169.254.1.3",
                "--cgroup",
                "/x",
            ],
            &[
                "--listen",
                "10.89.0.1",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
            ],
            &[
                "--listen",
                "10.89.0.1:9798",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
                "--extra",
            ],
            &[
                "--listen",
                "10.89.0.1:9798",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "",
            ],
        ] {
            assert!(a(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn listen_stdin_and_listen_are_mutually_exclusive() {
        let a = |v: &[&str]| parse_args(v.iter().map(|s| (*s).to_owned()));
        let once = Err("only one --listen or --listen-stdin may be given".to_owned());
        for listens in [
            &["--listen-stdin", "--listen", "10.89.0.1:9798"][..],
            &["--listen", "10.89.0.1:9798", "--listen-stdin"],
            &["--listen-stdin", "--listen-stdin"],
            &["--listen", "10.89.0.1:9798", "--listen", "10.89.0.1:9798"],
        ] {
            let args = [
                listens,
                &["--upstream", "169.254.1.3:9797", "--cgroup", "/x"],
            ]
            .concat();
            assert_eq!(a(&args), once, "{args:?}");
        }
        assert_eq!(
            a(&[
                "--listen-stdin",
                "--upstream",
                "169.254.1.3:9797",
                "--upstream",
                "169.254.1.3:9797"
            ]),
            Err("--upstream is given twice".to_owned())
        );
        assert_eq!(
            a(&[
                "--listen-stdin",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
                "--cgroup",
                "/x"
            ]),
            Err("--cgroup is given twice".to_owned())
        );
    }

    #[test]
    fn listen_requires_cgroup_and_listen_stdin_does_not() {
        let a = |v: &[&str]| parse_args(v.iter().map(|s| (*s).to_owned()));
        let upstream: SocketAddrV4 = "169.254.1.3:9797".parse().unwrap();
        assert_eq!(
            a(&[
                "--listen",
                "10.89.0.1:9798",
                "--upstream",
                "169.254.1.3:9797"
            ]),
            Err("--listen needs --cgroup".to_owned())
        );
        assert_eq!(
            a(&["--listen-stdin", "--upstream", "169.254.1.3:9797"]),
            Ok(RelayArgs {
                listen: Listen::Stdin,
                upstream,
                cgroup: None,
            })
        );
        assert_eq!(
            a(&[
                "--upstream",
                "169.254.1.3:9797",
                "--listen-stdin",
                "--cgroup",
                "/sentinel-845/relay"
            ]),
            Ok(RelayArgs {
                listen: Listen::Stdin,
                upstream,
                cgroup: Some("/sentinel-845/relay".into()),
            })
        );
        let required =
            Err("--upstream and one of --listen and --listen-stdin are required".to_owned());
        assert_eq!(a(&["--listen-stdin"]), required);
        assert_eq!(a(&["--upstream", "169.254.1.3:9797"]), required);
        assert_eq!(
            a(&["--upstream", "169.254.1.3:9797", "--cgroup", "/x"]),
            required
        );
    }

    const STDIN_UPSTREAM: &str = "MAKNAE_TEST_RELAY_STDIN_UPSTREAM";

    /// The relay a stdin test starts as a child of its own, with the listener as stdin.
    #[test]
    fn a_stdin_relay_child() {
        let Ok(upstream) = std::env::var(STDIN_UPSTREAM) else {
            return;
        };
        bounded(CHILD_BOUND);
        let args = RelayArgs {
            listen: Listen::Stdin,
            upstream: upstream.parse().unwrap(),
            cgroup: None,
        };
        assert_eq!(run(args, |_| panic!("sentinel-845-no-cgroup")), Ok(()));
    }

    fn stdin_relay(stdin: std::process::Stdio, upstream: SocketAddrV4) -> Reaped {
        use std::process::Stdio;
        Reaped::new(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "relay::tests::a_stdin_relay_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(STDIN_UPSTREAM, upstream.to_string())
                .stdin(stdin)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    async fn round_trip_on(mut c: impl AsyncRead + AsyncWrite + Unpin, sent: &[u8]) -> Vec<u8> {
        c.write_all(sent).await.unwrap();
        c.shutdown().await.unwrap();
        let mut back = Vec::new();
        tokio::time::timeout(WAIT, c.read_to_end(&mut back))
            .await
            .unwrap()
            .unwrap();
        back
    }

    fn terminate(child: Reaped) -> std::process::Output {
        let pid = rustix::process::Pid::from_child(&child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        child.into_inner().wait_with_output().unwrap()
    }

    fn ended_cleanly(out: &std::process::Output) {
        assert!(
            out.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("ready\n"),
            "{out:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_on_a_stdin_unix_listener_copies_to_the_upstream() {
        let (up, accepted) = reverser().await;
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let at = dir.path().join("sentinel-845-proxy.sock");
        let listener = std::os::unix::net::UnixListener::bind(&at).unwrap();
        let child = stdin_relay(OwnedFd::from(listener).into(), up);
        for sent in [&b"sentinel-845-unix"[..], b"ab"] {
            let c = UnixStream::connect(&at).await.unwrap();
            let mut want = sent.to_vec();
            want.reverse();
            assert_eq!(round_trip_on(c, sent).await, want);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        ended_cleanly(
            &tokio::task::spawn_blocking(move || terminate(child))
                .await
                .unwrap(),
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_on_a_stdin_tcp_listener_copies_to_the_upstream() {
        let (up, accepted) = reverser().await;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let at = v4(listener.local_addr().unwrap());
        let child = stdin_relay(OwnedFd::from(listener).into(), up);
        let c = TcpStream::connect(at).await.unwrap();
        assert_eq!(
            round_trip_on(c, b"sentinel-845-tcp").await,
            b"pct-548-lenitnes"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        ended_cleanly(
            &tokio::task::spawn_blocking(move || terminate(child))
                .await
                .unwrap(),
        );
    }

    #[test]
    fn a_stdin_that_is_not_a_socket_refuses() {
        let out = stdin_relay(
            std::process::Stdio::null(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
        )
        .into_inner()
        .wait_with_output()
        .unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("ready\n"));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Socket operation on non-socket"),
            "{out:?}"
        );
    }

    #[test]
    fn a_listener_that_is_not_a_unix_or_ipv4_stream_refuses() {
        let refused = |fd: OwnedFd| match Listener::from_fd(fd) {
            Ok(_) => panic!("admitted"),
            Err(e) => e.to_string(),
        };
        let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_eq!(refused(udp.into()), "the listener is not a stream socket");
        let (dgram, _) = std::os::unix::net::UnixDatagram::pair().unwrap();
        assert_eq!(refused(dgram.into()), "the listener is not a stream socket");
        let (connected, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(refused(connected.into()), "the listener is not listening");
        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        assert_eq!(refused(client.into()), "the listener is not listening");
        if let Ok(v6) = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)) {
            assert_eq!(
                refused(v6.into()),
                "the listener is neither a Unix nor an IPv4 socket"
            );
        }
    }
}
