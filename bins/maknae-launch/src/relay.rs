//! `maknae-launch relay`: copies bytes between a launch's network gateway and maknae-proxy, and
//! decides nothing (#808).
use std::future::Future;
use std::io::{self, Write};
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const SUBCOMMAND: &str = "relay";
pub const LISTEN: &str = "--listen";
pub const UPSTREAM: &str = "--upstream";
pub const CGROUP: &str = "--cgroup";
pub const READY: &[u8] = b"ready\n";
pub const MAX_CONNECTIONS: usize = 256;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayArgs {
    pub listen: SocketAddrV4,
    pub upstream: SocketAddrV4,
    pub cgroup: String,
}

pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<RelayArgs, String> {
    let (mut listen, mut upstream, mut cgroup) = (None, None, None);
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let addr = |v: &str| {
            v.parse::<SocketAddrV4>()
                .map_err(|_| format!("{flag} is not an IPv4 address and port"))
        };
        let slot_filled = match flag.as_str() {
            LISTEN => listen.replace(addr(&value)?).is_some(),
            UPSTREAM => upstream.replace(addr(&value)?).is_some(),
            CGROUP if !value.is_empty() => cgroup.replace(value).is_some(),
            _ => return Err(format!("unexpected argument {flag}")),
        };
        if slot_filled {
            return Err(format!("{flag} is given twice"));
        }
    }
    match (listen, upstream, cgroup) {
        (Some(listen), Some(upstream), Some(cgroup)) => Ok(RelayArgs {
            listen,
            upstream,
            cgroup,
        }),
        _ => Err(format!(
            "{LISTEN}, {UPSTREAM} and {CGROUP} are each required"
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

/// Joins its cgroup before anything else, so the launch's end kills it.
pub fn run(args: RelayArgs, join: impl FnOnce(&str) -> io::Result<()>) -> Result<(), String> {
    join(&args.cgroup).map_err(|e| format!("cannot join {}: {e}", args.cgroup))?;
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

/// [`READY`] on standard output once bound.
pub async fn serve_relay(listen: SocketAddrV4, upstream: SocketAddrV4) -> io::Result<()> {
    let stop = terminated()?;
    let listener = TcpListener::bind(listen).await?;
    {
        let mut out = io::stdout().lock();
        out.write_all(READY)?;
        out.flush()?;
    }
    relay(listener, upstream, MAX_CONNECTIONS, stop).await
}

/// Connections past `cap` wait in the listen backlog. Returning drops every copy in flight.
pub async fn relay(
    listener: TcpListener,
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
            Ok((client, _)) => {
                copies.spawn(async move {
                    let _permit = permit;
                    copy(client, upstream).await;
                });
            }
            Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
        }
    }
}

async fn copy(mut client: TcpStream, upstream: SocketAddrV4) {
    if let Ok(mut up) = TcpStream::connect(upstream).await {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let done = tokio::spawn(relay(listener, upstream, cap, async move {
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
        let (up, _) = reverser().await;
        let mut r = relayed(up, MAX_CONNECTIONS).await;
        assert_eq!(round_trip(r.at, b"ab").await, b"ba");
        r.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(WAIT, r.done)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(TcpStream::connect(r.at).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_relay_ends_on_sigterm() {
        let (up, _) = reverser().await;
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen = v4(free.local_addr().unwrap());
        drop(free);
        let args = RelayArgs {
            listen,
            upstream: up,
            cgroup: "/maknae-808/relay".into(),
        };
        let served = std::thread::spawn(move || run(args, |_| Ok(())));
        let deadline = tokio::time::Instant::now() + WAIT;
        while TcpStream::connect(listen).await.is_err() {
            assert!(tokio::time::Instant::now() < deadline, "the relay listens");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(round_trip(listen, b"ab").await, b"ba");
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
            .unwrap();
        let ended = tokio::task::spawn_blocking(move || served.join().unwrap());
        assert_eq!(
            tokio::time::timeout(WAIT, ended).await.unwrap().unwrap(),
            Ok(())
        );
        assert!(TcpStream::connect(listen).await.is_err());
    }

    #[test]
    fn the_relay_refuses_to_run_outside_its_cgroup() {
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen = v4(free.local_addr().unwrap());
        drop(free);
        let args = RelayArgs {
            listen,
            upstream: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
            cgroup: "/maknae-808/relay".into(),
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
            listen: v4(taken.local_addr().unwrap()),
            upstream: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
            cgroup: "/maknae-808/relay".into(),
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
            listen: "10.89.0.1:3128".parse().unwrap(),
            upstream: "169.254.1.3:9797".parse().unwrap(),
            cgroup: "/user.slice/maknae-l-01/relay".into(),
        };
        let good = [
            "--listen",
            "10.89.0.1:3128",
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
                "10.89.0.1:3128",
                "--listen",
                "10.89.0.1:3128",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
            ][..],
            &[
                "--listen",
                "[::1]:3128",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
            ],
            &[
                "--listen",
                "10.89.0.1:3128",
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
                "10.89.0.1:3128",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "/x",
                "--extra",
            ],
            &[
                "--listen",
                "10.89.0.1:3128",
                "--upstream",
                "169.254.1.3:9797",
                "--cgroup",
                "",
            ],
        ] {
            assert!(a(bad).is_err(), "{bad:?}");
        }
    }
}
