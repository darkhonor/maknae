//! `proxy.yaml` into a running engine: bounds and capacity mapped field for field, the seams
//! that ask `maknaed`, and the engine served beside the control endpoint.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use maknae_config::{ProxyBounds, ProxyCapacity, ProxyFile, ProxyUpstream, PROXY_FILE};
use microkosmos_proxy_engine::{
    Bounds, ConfigError, CountingCapacity, CountingCaps, Engine, EngineConfig, Resolver, Seams,
    SystemResolver, TcpAcceptor, UpstreamProxy,
};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::task::JoinSet;

use crate::audit::{Journal, Outcome, ProxyAudit, Reporter, STOPPED};
use crate::control;
use crate::hop::ProxyHop;
use crate::kernel::Kernel;
use crate::policy::{route, KernelPolicy, PeerLookup};
use crate::screen::TicketScreen;
use crate::tickets::Tickets;

/// The account `maknaed` runs as; the proxy socket's listener must be it or root.
pub const KERNEL_USER: &str = "_maknae";

const DURATIONS: [&str; 11] = [
    "head_read",
    "decide",
    "resolve",
    "connect",
    "chain",
    "upstream_head",
    "idle",
    "stall",
    "lifetime",
    "drain",
    "linger",
];

pub(crate) fn bounds(b: &ProxyBounds) -> Bounds {
    let ms = Duration::from_millis;
    Bounds {
        head_read: ms(b.head_read_ms),
        head_max_bytes: b.head_max_bytes,
        head_max_count: b.head_max_count,
        decide: ms(b.decide_ms),
        challenges: b.challenges,
        resolve: ms(b.resolve_ms),
        connect: ms(b.connect_ms),
        chain: ms(b.chain_ms),
        upstream_head: ms(b.upstream_head_ms),
        idle: ms(b.idle_ms),
        stall: ms(b.stall_ms),
        lifetime: ms(b.lifetime_ms),
        drain: ms(b.drain_ms),
        copy_buffer: b.copy_buffer,
        linger: ms(b.linger_ms),
        lingering: b.lingering,
    }
}

/// The `proxy.yaml` key an engine bound came from.
fn key_of(field: &str) -> String {
    if DURATIONS.contains(&field) {
        format!("bounds.{field}_ms")
    } else {
        format!("bounds.{field}")
    }
}

fn refusal(e: &ConfigError) -> String {
    let key = match e {
        ConfigError::Zero { field }
        | ConfigError::TooLarge { field }
        | ConfigError::TooMany { field, .. } => Some(key_of(field)),
        ConfigError::HeadMaxTooSmall { .. } => Some(key_of("head_max_bytes")),
        ConfigError::ReservedAttribution { .. } => Some("upstream.attribution_header".into()),
        _ => None,
    };
    match key {
        Some(key) => format!("{PROXY_FILE}: '{key}': {e}"),
        None => format!("{PROXY_FILE}: {e}"),
    }
}

pub(crate) fn engine_config(
    b: &ProxyBounds,
    upstream: Option<&ProxyUpstream>,
) -> Result<EngineConfig, String> {
    let upstreams = upstream
        .map(|u| UpstreamProxy {
            host: u.host.clone(),
            port: u.port,
            basic: None,
        })
        .into_iter()
        .collect();
    EngineConfig::new(bounds(b), upstreams, Vec::new()).map_err(|e| refusal(&e))
}

pub(crate) fn caps(c: &ProxyCapacity) -> CountingCaps {
    CountingCaps {
        peer_total: c.peer_total as u64,
        per_peer_ip: Some(c.per_peer_ip as u64),
        total: c.total as u64,
        per_key: c.per_subject as u64,
    }
}

pub struct Proxy {
    pub(crate) engine: Engine,
    pub(crate) tickets: Arc<Tickets>,
    reporter: Arc<Reporter>,
    drain: Duration,
}

/// The engine over `file`; called on the runtime that will serve it.
pub fn proxy(
    file: &ProxyFile,
    kernel_uid: u32,
    lookup: PeerLookup,
    journal: Journal,
) -> Result<Proxy, String> {
    proxy_resolving(file, kernel_uid, lookup, journal, Arc::new(SystemResolver))
}

fn proxy_resolving(
    file: &ProxyFile,
    kernel_uid: u32,
    lookup: PeerLookup,
    journal: Journal,
    resolver: Arc<dyn Resolver>,
) -> Result<Proxy, String> {
    let config = engine_config(&file.bounds, file.upstream.as_ref())?;
    let kernel = Arc::new(Kernel {
        path: file.kernel_socket.clone(),
        expected_uid: kernel_uid,
        bound: config.bounds().decide,
    });
    let drain = config.bounds().drain;
    let tickets = Arc::new(Tickets::new(abandon_after(config.bounds())));
    let reporter = Arc::new(Reporter {
        kernel: Arc::clone(&kernel),
        tickets: Arc::clone(&tickets),
        journal,
        runtime: Handle::current(),
        in_flight: Arc::default(),
        report_bound: drain,
        abandoned: Default::default(),
    });
    let weak = Arc::downgrade(&reporter);
    tickets.on_abandon(Box::new(move |ticket| {
        if let Some(reporter) = weak.upgrade() {
            reporter.abandoned(ticket);
        }
    }));
    let weak = Arc::downgrade(&reporter);
    tickets.on_refused(Box::new(move |ticket| {
        if let Some(reporter) = weak.upgrade() {
            reporter.report(ticket, unopened(STOPPED));
        }
    }));
    let seams = Seams {
        policy: Arc::new(KernelPolicy {
            kernel,
            tickets: Arc::clone(&tickets),
            reporter: Arc::clone(&reporter),
            lookup,
            proc_net_max_bytes: file.proc_net_max_bytes,
            route: route(file.upstream.as_ref()),
        }),
        capacity: CountingCapacity::new(caps(&file.capacity)),
        resolver,
        screen: Arc::new(TicketScreen {
            tickets: Arc::clone(&tickets),
        }),
        audit: Arc::new(ProxyAudit {
            reporter: Arc::clone(&reporter),
        }),
        hop: Arc::new(ProxyHop::new(
            Arc::clone(&tickets),
            file.upstream
                .as_ref()
                .and_then(|u| u.attribution_header.as_deref()),
        )?),
    };
    let engine = Engine::new(config, seams).map_err(|e| refusal(&e))?;
    Ok(Proxy {
        engine,
        tickets,
        reporter,
        drain,
    })
}

/// What the engine may take past its connect and chain bounds to report a ticket.
const ABANDON_MARGIN: Duration = Duration::from_secs(1);

/// How long a revoked ticket the engine has not reported is held before it is abandoned. The
/// engine's connect bound covers its resolve.
fn abandon_after(b: &Bounds) -> Duration {
    b.connect
        .saturating_add(b.chain)
        .saturating_add(ABANDON_MARGIN)
        .max(b.drain)
}

fn unopened(reason: &str) -> Outcome {
    Outcome {
        reason: reason.into(),
        bytes_up: 0,
        bytes_down: 0,
        duration: Duration::ZERO,
    }
}

/// Serves every listener until `stop`, then drains: the engine's relays, every ticket still
/// held reported abandoned, and the reports in flight, each within `drain`.
async fn serve_until(
    proxy: &Proxy,
    listeners: Vec<TcpListener>,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    let mut serving = JoinSet::new();
    for listener in listeners {
        let engine = proxy.engine.clone();
        serving.spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
    }
    tokio::select! {
        () = stop => {}
        Some(ended) = serving.join_next() => {
            return Err(format!("a listener stopped: {ended:?}"));
        }
    }
    proxy.engine.shutdown();
    while serving.join_next().await.is_some() {}
    proxy.tickets.abandon_all();
    if !proxy.reporter.in_flight.settled(proxy.drain).await {
        (proxy.reporter.journal)("maknae-proxy: outcomes still unreported at shutdown".into());
    }
    Ok(())
}

/// A future [`run`] hands to `ended`.
pub type Ending<T> = std::pin::Pin<Box<dyn Future<Output = T> + Send>>;

/// What [`run`] hands to `ended` to end the work at once: it stops everything held and halts
/// the engine.
pub type Halt = Box<dyn FnOnce() + Send>;

/// Serves the engine beside `control` until `ended` returns. `ended` is given the first failure
/// of a listener or the control endpoint, the stop, which halts the engine as it fires, and the
/// [`Halt`]; the engine is drained before `run` returns. The exit code is `ended`'s.
pub async fn run<E: Future<Output = i32>>(
    proxy: Proxy,
    listeners: Vec<TcpListener>,
    control: impl Future<Output = std::io::Error> + Send + 'static,
    stop: impl Future<Output = ()> + Send + 'static,
    ended: impl FnOnce(Ending<String>, Ending<()>, Halt) -> E,
) -> i32 {
    let halt = Arc::new(tokio::sync::watch::channel(false).0);
    let mut halted = halt.subscribe();
    let tickets = Arc::clone(&proxy.tickets);
    let (failed, failure) = tokio::sync::oneshot::channel::<String>();
    let engine = tokio::spawn(async move {
        let stopped = async move {
            let _ = halted.wait_for(|halt| *halt).await;
        };
        if let Err(why) = serve_until(&proxy, listeners, stopped).await {
            let _ = failed.send(why);
        }
    });
    let serving = Box::pin(async move {
        tokio::select! {
            e = control => format!("the control endpoint failed: {e}"),
            Ok(why) = failure => why,
        }
    });
    let halting = Arc::clone(&halt);
    let stop = Box::pin(async move {
        stop.await;
        halting.send_replace(true);
    });
    let halting = Arc::clone(&halt);
    let now: Halt = Box::new(move || {
        tickets.stop_everything();
        halting.send_replace(true);
    });
    let code = ended(serving, stop, now).await;
    halt.send_replace(true);
    let _ = engine.await;
    code
}

/// What [`serve_for_test`] runs; dropping it stops both.
#[cfg(feature = "test-support")]
pub struct Served(Vec<tokio::task::AbortHandle>);

#[cfg(feature = "test-support")]
impl Drop for Served {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// The real engine, policy and tickets on `listen`, asking the `maknaed` at `kernel`, and the
/// real control endpoint on `control`, admitting the kernel at `kernel_uid`; `lookup` names
/// each connection's owner.
#[cfg(feature = "test-support")]
pub fn serve_for_test(
    listen: TcpListener,
    kernel: std::path::PathBuf,
    control: maknae_vault::PlaneListener,
    kernel_uid: u32,
    lookup: PeerLookup,
) -> Result<Served, String> {
    let file = ProxyFile {
        listen: Vec::new(),
        kernel_socket: kernel,
        bounds: ProxyBounds {
            head_read_ms: 5_000,
            head_max_bytes: 16_384,
            head_max_count: 64,
            decide_ms: 5_000,
            challenges: 2,
            resolve_ms: 1_000,
            connect_ms: 2_000,
            chain_ms: 1_000,
            upstream_head_ms: 2_000,
            idle_ms: 10_000,
            stall_ms: 10_000,
            lifetime_ms: 60_000,
            drain_ms: 1_000,
            copy_buffer: 16_384,
            linger_ms: 100,
            lingering: 4,
        },
        capacity: ProxyCapacity {
            peer_total: 64,
            per_peer_ip: 64,
            total: 64,
            per_subject: 64,
        },
        proc_net_max_bytes: 1 << 20,
        upstream: None,
    };
    let journal: Journal = Arc::new(|line| eprintln!("{line}"));
    let p = proxy(&file, kernel_uid, lookup, Arc::clone(&journal))?;
    let ctl = Arc::new(control::Control::new(
        maknae_vault::KernelOnly::new(kernel_uid, false),
        &p,
        journal,
    ));
    let served = tokio::spawn(async move {
        let _ = serve_until(&p, vec![listen], std::future::pending()).await;
    });
    let endpoint = tokio::spawn(control::serve(control, ctl));
    Ok(Served(vec![served.abort_handle(), endpoint.abort_handle()]))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::{Instant, SystemTime};

    use base64::Engine as _;
    use maknae_config::ProxyFile;
    use maknae_io::Zeroizing;
    use maknae_proto::{ProxyFrame, ProxyIdentityHex, ProxyMethod, ProxyReply, ScreenRule};
    use microkosmos_proxy_engine::{BoxFuture, TcpAcceptor};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::policy::UNIDENTIFIED;
    use crate::test_fakes as capture;
    use crate::test_fakes::{me, start, FakeKernel};

    const SENTINEL: &str = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0566";
    const PEER_UID: u32 = 4242;

    fn test_bounds(decide_ms: u64) -> ProxyBounds {
        ProxyBounds {
            head_read_ms: 5_000,
            head_max_bytes: 16_384,
            head_max_count: 64,
            decide_ms,
            challenges: 2,
            resolve_ms: 1_000,
            connect_ms: 2_000,
            chain_ms: 1_000,
            upstream_head_ms: 2_000,
            idle_ms: 10_000,
            stall_ms: 10_000,
            lifetime_ms: 60_000,
            drain_ms: 500,
            copy_buffer: 16_384,
            linger_ms: 100,
            lingering: 4,
        }
    }

    fn file(kernel_socket: std::path::PathBuf, decide_ms: u64) -> ProxyFile {
        ProxyFile {
            listen: vec!["127.0.0.1:3128".parse().unwrap()],
            kernel_socket,
            bounds: test_bounds(decide_ms),
            capacity: ProxyCapacity {
                peer_total: 64,
                per_peer_ip: 64,
                total: 64,
                per_subject: 64,
            },
            proc_net_max_bytes: 1 << 20,
            upstream: None,
        }
    }

    /// Resolves nothing, and counts the lookups the engine has dropped.
    #[derive(Clone, Default)]
    struct NeverResolves {
        asked: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicUsize>,
    }

    struct CountsItsDrop(Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for CountsItsDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Resolver for NeverResolves {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, std::io::Result<Vec<std::net::IpAddr>>> {
            let counted = CountsItsDrop(Arc::clone(&self.dropped));
            let asked = Arc::clone(&self.asked);
            Box::pin(async move {
                let _counted = counted;
                asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::pending().await
            })
        }
    }

    struct SlowLoopback;

    impl Resolver for SlowLoopback {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, std::io::Result<Vec<std::net::IpAddr>>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                Ok(vec!["127.0.0.1".parse().unwrap()])
            })
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    fn admitting(screen: ScreenRule, expires_in_ms: u64) -> FakeKernel {
        let n = Arc::new(Mutex::new(0u32));
        start(
            Duration::ZERO,
            Arc::new(move |f| match f {
                ProxyFrame::Decide { .. } => {
                    let mut n = n.lock().unwrap();
                    *n += 1;
                    Some(ProxyReply::Admit {
                        ticket: format!("ticket-{n}"),
                        capacity_key: "subject-566".into(),
                        expires_at_unix_ms: now_ms() + expires_in_ms,
                        screen,
                        attribution: attribution(*n),
                        scope: maknae_proto::desired::WorkScope {
                            uid: PEER_UID,
                            agent: None,
                            task: None,
                        },
                    })
                }
                ProxyFrame::Closed { .. } => Some(ProxyReply::Recorded),
            }),
        )
    }

    fn attribution(n: u32) -> String {
        if n == 3 {
            format!("subject=sentinel-566\nX-Injected: 1; invocation={n}")
        } else {
            format!("subject=sentinel-566; invocation={n}")
        }
    }

    fn answering(reply: fn() -> ProxyReply) -> FakeKernel {
        start(Duration::ZERO, Arc::new(move |_| Some(reply())))
    }

    struct Running {
        addr: SocketAddr,
        tickets: Arc<Tickets>,
        lines: Arc<Mutex<Vec<String>>>,
    }

    async fn run_with(f: ProxyFile, lookup: PeerLookup) -> Running {
        let (journal, lines) = capture::journal();
        let p = proxy(&f, me(), lookup, journal).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let engine = p.engine.clone();
        tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
        Running {
            addr,
            tickets: p.tickets,
            lines,
        }
    }

    async fn run(fake: &FakeKernel) -> Running {
        run_with(file(fake.path(), 2_000), Arc::new(|_, _, _| Ok(PEER_UID))).await
    }

    async fn echo() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    fn basic(identity: &str) -> String {
        let b = base64::engine::general_purpose::STANDARD.encode(format!("maknae:{identity}"));
        format!("Proxy-Authorization: Basic {b}\r\n")
    }

    async fn head(s: &mut TcpStream) -> String {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        while !out.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).await.unwrap() == 0 {
                break;
            }
            out.push(b[0]);
        }
        String::from_utf8(out).unwrap()
    }

    async fn ask(proxy: SocketAddr, request: String) -> (TcpStream, String) {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let h = head(&mut s).await;
        (s, h)
    }

    fn connect(target: SocketAddr, auth: &str) -> String {
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n")
    }

    async fn body(s: &mut TcpStream) -> String {
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
        out
    }

    async fn eventually(what: &str, check: impl Fn() -> bool) {
        let until = Instant::now() + Duration::from_secs(15);
        while !check() {
            assert!(Instant::now() < until, "{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn identity() -> ProxyIdentityHex {
        ProxyIdentityHex::new(Zeroizing::new(SENTINEL.into())).unwrap()
    }

    fn closes(fake: &FakeKernel) -> Vec<ProxyFrame> {
        fake.taken()
            .into_iter()
            .filter(|f| matches!(f, ProxyFrame::Closed { .. }))
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_identity_opens_a_tunnel_and_its_close_is_reported() {
        let fake = admitting(ScreenRule::Literal("127.0.0.1".parse().unwrap()), 60_000);
        let p = run(&fake).await;
        let target = echo().await;
        let (mut s, h) = ask(p.addr, connect(target, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        s.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        assert_eq!(p.tickets.held(), 1);
        assert_eq!(
            fake.taken(),
            vec![ProxyFrame::Decide {
                identity: identity(),
                host: "127.0.0.1".into(),
                port: target.port(),
                peer_uid: Some(PEER_UID),
                method: ProxyMethod::Connect,
            }]
        );
        drop(s);
        eventually("the close is reported", || fake.frames().len() == 1).await;
        let frames = fake.taken();
        let ProxyFrame::Closed {
            ticket,
            bytes_up,
            bytes_down,
            ..
        } = &frames[0]
        else {
            panic!("{frames:?}")
        };
        assert_eq!(
            (ticket.as_str(), *bytes_up, *bytes_down),
            ("ticket-1", 4, 4)
        );
        eventually("the ticket is forgotten", || p.tickets.held() == 0).await;
        assert!(!p.lines.lock().unwrap().iter().any(|l| l.contains(SENTINEL)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_credential_is_challenged_without_asking_maknaed() {
        let fake = admitting(ScreenRule::Named, 60_000);
        let p = run(&fake).await;
        let target = echo().await;
        for auth in [
            String::new(),
            "Proxy-Authorization: Basic bm9ib2R5Om5vcGU=\r\n".to_owned(),
        ] {
            let (_s, h) = ask(p.addr, connect(target, &auth)).await;
            assert!(h.starts_with("HTTP/1.1 407"), "{h}");
            assert!(
                h.to_ascii_lowercase()
                    .contains("proxy-authenticate: basic realm=\"maknae\"\r\n"),
                "{h}"
            );
        }
        assert!(fake.frames().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_kernel_challenge_is_a_407_with_the_realm() {
        let fake = answering(|| ProxyReply::Challenge);
        let p = run(&fake).await;
        let (_s, h) = ask(p.addr, connect(echo().await, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 407"), "{h}");
        assert!(
            h.to_ascii_lowercase()
                .contains("proxy-authenticate: basic realm=\"maknae\"\r\n"),
            "{h}"
        );
        assert_eq!(p.tickets.held(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_kernel_refusal_keeps_its_status_and_reason() {
        let fake = answering(|| ProxyReply::Refuse {
            status: 403,
            reason: "127.0.0.1:1 is not one of the grant's sites".into(),
        });
        let p = run(&fake).await;
        let (mut s, h) = ask(p.addr, connect(echo().await, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 403"), "{h}");
        assert!(body(&mut s)
            .await
            .contains("is not one of the grant's sites"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_absent_kernel_socket_is_a_503_naming_maknaed_unavailable() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let p = run_with(
            file(dir.path().join("absent.sock"), 2_000),
            Arc::new(|_, _, _| Ok(PEER_UID)),
        )
        .await;
        let started = Instant::now();
        let (mut s, h) = ask(p.addr, connect(echo().await, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 503"), "{h}");
        assert_eq!(body(&mut s).await, "maknaed unavailable");
        assert!(started.elapsed() < Duration::from_secs(2));
        let lines = p.lines.lock().unwrap().clone();
        assert!(lines
            .iter()
            .any(|l| l.starts_with("maknae-proxy: maknaed unavailable: connect: ")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_kernel_is_a_503_within_decide() {
        let fake = start(
            Duration::from_secs(10),
            Arc::new(|_| Some(ProxyReply::Challenge)),
        );
        let p = run_with(file(fake.path(), 300), Arc::new(|_, _, _| Ok(PEER_UID))).await;
        let started = Instant::now();
        let (_s, h) = ask(p.addr, connect(echo().await, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 503"), "{h}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_peer_lookup_is_a_503_without_asking_maknaed() {
        let fake = admitting(ScreenRule::Named, 60_000);
        let p = run_with(
            file(fake.path(), 2_000),
            Arc::new(|_, _, _| Err(std::io::ErrorKind::NotFound.into())),
        )
        .await;
        let (mut s, h) = ask(p.addr, connect(echo().await, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 503"), "{h}");
        assert_eq!(body(&mut s).await, UNIDENTIFIED);
        assert!(fake.frames().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_screen_refusal_after_admit_reports_one_close_and_forgets_the_ticket() {
        let fake = admitting(ScreenRule::Named, 60_000);
        let p = run(&fake).await;
        let (_s, h) = ask(p.addr, connect(echo().await, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 403"), "{h}");
        eventually("the refusal is reported", || fake.frames().len() == 2).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            closes(&fake),
            vec![ProxyFrame::Closed {
                ticket: "ticket-1".into(),
                reason: "refused: screen".into(),
                bytes_up: 0,
                bytes_down: 0,
                duration_ms: 0,
            }]
        );
        assert_eq!(p.tickets.held(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_star_grant_to_a_loopback_or_link_local_literal_is_refused_at_the_screen() {
        let fake = admitting(ScreenRule::Named, 60_000);
        let p = run(&fake).await;
        let port = echo().await.port();
        for host in ["127.0.0.1", "169.254.169.254"] {
            let target: SocketAddr = format!("{host}:{port}").parse().unwrap();
            let (_s, h) = ask(p.addr, connect(target, &basic(SENTINEL))).await;
            assert!(h.starts_with("HTTP/1.1 403"), "{host}: {h}");
        }
        eventually("both refusals are reported", || fake.frames().len() == 4).await;
        let reasons: Vec<String> = closes(&fake)
            .into_iter()
            .filter_map(|f| match f {
                ProxyFrame::Closed { reason, .. } => Some(reason),
                ProxyFrame::Decide { .. } => None,
            })
            .collect();
        assert_eq!(reasons, ["refused: screen", "refused: screen"]);
        assert_eq!(p.tickets.held(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn expiry_closes_every_tunnel_of_the_identity() {
        let fake = admitting(ScreenRule::Literal("127.0.0.1".parse().unwrap()), 600);
        let p = run(&fake).await;
        let target = echo().await;
        let (mut a, ha) = ask(p.addr, connect(target, &basic(SENTINEL))).await;
        let (mut b, hb) = ask(p.addr, connect(target, &basic(SENTINEL))).await;
        assert!(ha.starts_with("HTTP/1.1 200") && hb.starts_with("HTTP/1.1 200"));
        let started = Instant::now();
        assert_eq!(body(&mut a).await, "");
        assert_eq!(body(&mut b).await, "");
        assert!(started.elapsed() < Duration::from_secs(3));
        eventually("both closes are reported", || fake.frames().len() == 4).await;
        let mut reasons: Vec<(String, String)> = closes(&fake)
            .into_iter()
            .map(|f| match f {
                ProxyFrame::Closed { ticket, reason, .. } => (ticket, reason),
                ProxyFrame::Decide { .. } => unreachable!(),
            })
            .collect();
        reasons.sort();
        assert_eq!(
            reasons,
            vec![
                ("ticket-1".to_owned(), "expired".to_owned()),
                ("ticket-2".to_owned(), "expired".to_owned()),
            ]
        );
        eventually("the tickets are forgotten", || p.tickets.held() == 0).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_absolute_form_get_is_forwarded_with_via_and_without_the_credential() {
        let fake = admitting(ScreenRule::Literal("127.0.0.1".parse().unwrap()), 60_000);
        let p = run(&fake).await;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = origin.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let h = head(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            h
        });
        let request = format!(
            "GET http://{at}/x HTTP/1.1\r\nHost: {at}\r\n{}Connection: close\r\n\r\n",
            basic(SENTINEL)
        );
        let (mut s, h) = ask(p.addr, request).await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        assert_eq!(body(&mut s).await, "ok");
        let origin_head = seen.await.unwrap().to_ascii_lowercase();
        assert!(origin_head.starts_with("get /x http/1.1"), "{origin_head}");
        assert!(
            origin_head.contains("via: 1.1 maknae-proxy\r\n"),
            "{origin_head}"
        );
        assert!(
            !origin_head.contains("proxy-authorization"),
            "{origin_head}"
        );
        let frames = fake.frames();
        assert!(frames[0].contains("method: Forward"), "{frames:?}");
        assert_eq!(
            fake.taken()[0],
            ProxyFrame::Decide {
                identity: identity(),
                host: "127.0.0.1".into(),
                port: at.port(),
                peer_uid: Some(PEER_UID),
                method: ProxyMethod::Forward,
            }
        );
        eventually("the ticket is forgotten", || p.tickets.held() == 0).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_ticket_stalled_in_resolve_is_held_past_the_drain_and_abandoned_once_after_expiry() {
        let fake = admitting(ScreenRule::Named, 300);
        let mut f = file(fake.path(), 2_000);
        f.bounds.resolve_ms = 1_500;
        f.bounds.connect_ms = 500;
        f.bounds.chain_ms = 500;
        f.bounds.drain_ms = 300;
        let (journal, _lines) = capture::journal();
        let lookup: PeerLookup = Arc::new(|_, _, _| Ok(PEER_UID));
        let p = proxy_resolving(
            &f,
            me(),
            lookup,
            journal,
            Arc::new(NeverResolves::default()),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let engine = p.engine.clone();
        tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
        let mut s = TcpStream::connect(addr).await.unwrap();
        let request = "CONNECT stalled.example:443 HTTP/1.1\r\nHost: stalled.example:443\r\n";
        s.write_all(format!("{request}{}\r\n", basic(SENTINEL)).as_bytes())
            .await
            .unwrap();
        eventually("the ticket is admitted", || p.tickets.held() == 1).await;
        let admitted = Instant::now();
        drop(s);
        eventually("the ticket is abandoned", || p.tickets.held() == 0).await;
        assert!(
            admitted.elapsed() >= Duration::from_millis(900),
            "held past its expiry and the drain"
        );
        tokio::time::sleep(Duration::from_millis(2_000)).await;
        assert_eq!(
            closes(&fake),
            vec![ProxyFrame::Closed {
                ticket: "ticket-1".into(),
                reason: "abandoned".into(),
                bytes_up: 0,
                bytes_down: 0,
                duration_ms: 0,
            }]
        );
        assert_eq!(p.tickets.held(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_resolved_after_its_identitys_expiry_opens_no_upstream_connection() {
        let fake = admitting(ScreenRule::Literal("127.0.0.1".parse().unwrap()), 100);
        let mut f = file(fake.path(), 2_000);
        f.bounds.resolve_ms = 2_000;
        f.bounds.drain_ms = 3_000;
        let (journal, _lines) = capture::journal();
        let lookup: PeerLookup = Arc::new(|_, _, _| Ok(PEER_UID));
        let p = proxy_resolving(&f, me(), lookup, journal, Arc::new(SlowLoopback)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let engine = p.engine.clone();
        tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((s, _)) = origin.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(s);
            }
        });
        let target = format!("slow.example:{port}");
        let request = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{}\r\n",
            basic(SENTINEL)
        );
        let (_s, h) = ask(addr, request).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!h.starts_with("HTTP/1.1 200"), "{h}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_shutdown_delivers_the_closes_of_open_tunnels_before_it_returns() {
        let fake = start(
            Duration::from_millis(200),
            Arc::new(|f| match f {
                ProxyFrame::Decide { .. } => Some(ProxyReply::Admit {
                    ticket: "ticket-1".into(),
                    capacity_key: "subject-566".into(),
                    expires_at_unix_ms: now_ms() + 60_000,
                    screen: ScreenRule::Literal("127.0.0.1".parse().unwrap()),
                    attribution: attribution(1),
                    scope: maknae_proto::desired::WorkScope {
                        uid: PEER_UID,
                        agent: None,
                        task: None,
                    },
                }),
                ProxyFrame::Closed { .. } => Some(ProxyReply::Recorded),
            }),
        );
        let (journal, _lines) = capture::journal();
        let mut f = file(fake.path(), 2_000);
        f.bounds.drain_ms = 1_000;
        let p = proxy(&f, me(), Arc::new(|_, _, _| Ok(PEER_UID)), journal).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let tickets = Arc::clone(&p.tickets);
        let served = tokio::spawn(async move {
            serve_until(&p, vec![listener], async {
                let _ = stopped.await;
            })
            .await
        });
        let (mut s, h) = ask(addr, connect(echo().await, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        s.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        s.read_exact(&mut one).await.unwrap();
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let reported = closes(&fake);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert!(
            matches!(
                &reported[0],
                ProxyFrame::Closed { ticket, reason, bytes_up: 1, bytes_down: 1, .. }
                    if ticket == "ticket-1" && reason != "abandoned"
            ),
            "{reported:?}"
        );
        assert_eq!(tickets.held(), 0);
        drop(s);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_shutdown_journals_outcomes_still_unreported_after_the_drain() {
        let fake = start(
            Duration::from_secs(5),
            Arc::new(|_| Some(ProxyReply::Recorded)),
        );
        let (journal, lines) = capture::journal();
        let mut f = file(fake.path(), 2_000);
        f.bounds.drain_ms = 2_000;
        let mut p = proxy(&f, me(), Arc::new(|_, _, _| Ok(PEER_UID)), journal).unwrap();
        p.drain = Duration::from_millis(100);
        let _ = p
            .tickets
            .admit(
                "held".into(),
                ScreenRule::Named,
                7,
                Duration::from_secs(60),
                String::new(),
                crate::test_fakes::a_person(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(10),
            serve_until(&p, vec![listener], async {}),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            *lines.lock().unwrap(),
            vec!["maknae-proxy: outcomes still unreported at shutdown".to_owned()]
        );
        assert_eq!(p.tickets.held(), 0);
    }

    #[test]
    fn the_shipped_proxy_yaml_parses_and_builds_an_engine_config() {
        let text = include_str!("../../../packaging/common/proxy.yaml");
        let file = maknae_config::proxy_file_from_document(&maknae_config::load_str(text).unwrap())
            .unwrap();
        assert_eq!(file.listen.len(), 2);
        assert_eq!(file.capacity.per_peer_ip, file.capacity.peer_total);
        assert_eq!(file.capacity.per_subject, 64);
        assert!(file.bounds.decide_ms > 10_000, "{}", file.bounds.decide_ms);
        assert_eq!(file.upstream, None);
        engine_config(&file.bounds, None).unwrap();
    }

    fn upstream(port: u16, header: Option<&str>) -> ProxyUpstream {
        ProxyUpstream {
            host: "127.0.0.1".into(),
            port,
            attribution_header: header.map(Into::into),
        }
    }

    #[test]
    fn the_engine_gets_one_upstream_when_configured() {
        let none = engine_config(&test_bounds(1_000), None).unwrap();
        assert!(none.upstreams().is_empty());
        let up = upstream(3129, Some("X-Maknae-Attribution"));
        let one = engine_config(&test_bounds(1_000), Some(&up)).unwrap();
        let got: Vec<_> = one
            .upstreams()
            .iter()
            .map(|u| (u.host.as_str(), u.port, u.basic.is_none()))
            .collect();
        assert_eq!(got, [("127.0.0.1", 3129, true)]);
    }

    #[tokio::test]
    async fn a_reserved_or_malformed_attribution_header_fails_boot() {
        let key = "proxy.yaml: 'upstream.attribution_header'";
        for (name, why) in [
            (
                "Host",
                format!("{key}: attribution header host is reserved"),
            ),
            (
                "Proxy-Authorization",
                format!("{key}: attribution header proxy-authorization is reserved"),
            ),
            ("Via", format!("{key}: attribution header via is reserved")),
            ("X Maknae", format!("{key} 'X Maknae' is not a header name")),
        ] {
            let mut f = file("/run/x/proxy.sock".into(), 1_000);
            f.upstream = Some(upstream(3129, Some(name)));
            let (journal, _) = capture::journal();
            let got = proxy(&f, me(), Arc::new(|_, _, _| Ok(PEER_UID)), journal).map(|_| ());
            assert_eq!(got, Err(why), "{name}");
        }
    }

    async fn fake_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&heads);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let h = head(&mut s).await;
                    let tunnel = h.starts_with("CONNECT ");
                    seen.lock().unwrap().push(h);
                    if tunnel {
                        s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await
                            .unwrap();
                        let (mut r, mut w) = s.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    } else {
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .unwrap();
                    }
                });
            }
        });
        (addr, heads)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_chained_connect_and_forward_reach_the_upstream_with_the_attribution() {
        let fake = admitting(ScreenRule::Named, 60_000);
        let (up, heads) = fake_upstream().await;
        let mut f = file(fake.path(), 2_000);
        f.upstream = Some(upstream(up.port(), Some("X-Maknae-Attribution")));
        let p = run_with(f, Arc::new(|_, _, _| Ok(PEER_UID))).await;
        let forged = "X-Maknae-Attribution: forged\r\n";
        let tunnel = format!(
            "CONNECT origin.example:443 HTTP/1.1\r\nHost: origin.example:443\r\n{forged}{}\r\n",
            basic(SENTINEL)
        );
        let (mut s, h) = ask(p.addr, tunnel.clone()).await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        s.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        let request = format!(
            "GET http://origin.example/x HTTP/1.1\r\nHost: origin.example\r\n{forged}{}Connection: close\r\n\r\n",
            basic(SENTINEL)
        );
        let (mut g, h) = ask(p.addr, request).await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        assert_eq!(body(&mut g).await, "ok");
        let (_bad, h) = ask(p.addr, tunnel).await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        eventually("the upstream saw three heads", || {
            heads.lock().unwrap().len() == 3
        })
        .await;
        let heads: Vec<String> = heads
            .lock()
            .unwrap()
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        assert!(
            heads[0].starts_with("connect origin.example:443 http/1.1\r\n"),
            "{}",
            heads[0]
        );
        assert!(
            heads[1].starts_with("get http://origin.example/x http/1.1\r\n"),
            "{}",
            heads[1]
        );
        for (h, n) in [(&heads[0], 1), (&heads[1], 2)] {
            let line = format!("x-maknae-attribution: subject=sentinel-566; invocation={n}\r\n");
            assert_eq!(h.matches("x-maknae-attribution").count(), 1, "{h}");
            assert!(h.contains(&line), "{h}");
            assert!(!h.contains("proxy-authorization"), "{h}");
        }
        assert!(
            heads[2].starts_with("connect origin.example:443"),
            "{}",
            heads[2]
        );
        assert!(!heads[2].contains("x-maknae-attribution"), "{}", heads[2]);
        assert!(!heads[2].contains("x-injected"), "{}", heads[2]);
    }

    #[test]
    fn every_bound_maps_to_its_engine_field() {
        let b = bounds(&ProxyBounds {
            head_read_ms: 1,
            head_max_bytes: 2,
            head_max_count: 3,
            decide_ms: 4,
            challenges: 5,
            resolve_ms: 6,
            connect_ms: 7,
            chain_ms: 8,
            upstream_head_ms: 9,
            idle_ms: 10,
            stall_ms: 11,
            lifetime_ms: 12,
            drain_ms: 13,
            copy_buffer: 14,
            linger_ms: 15,
            lingering: 16,
        });
        let ms = Duration::from_millis;
        assert_eq!(
            format!("{b:?}"),
            format!(
                "{:?}",
                Bounds {
                    head_read: ms(1),
                    head_max_bytes: 2,
                    head_max_count: 3,
                    decide: ms(4),
                    challenges: 5,
                    resolve: ms(6),
                    connect: ms(7),
                    chain: ms(8),
                    upstream_head: ms(9),
                    idle: ms(10),
                    stall: ms(11),
                    lifetime: ms(12),
                    drain: ms(13),
                    copy_buffer: 14,
                    linger: ms(15),
                    lingering: 16,
                }
            )
        );
    }

    #[test]
    fn the_engines_limits_are_refused_by_their_proxy_yaml_key() {
        let century_ms = 100 * 365 * 24 * 60 * 60 * 1000;
        type Set = fn(&mut ProxyBounds);
        let rows: [(Set, &str); 6] = [
            (
                |b| b.head_max_bytes = 8_191,
                "'bounds.head_max_bytes': head_max_bytes 8191 is below the minimum 8192",
            ),
            (
                |b| b.head_max_count = 6_401,
                "'bounds.head_max_count': bound head_max_count 6401 is above the maximum 6400",
            ),
            (
                |b| b.decide_ms = u64::MAX,
                "'bounds.decide_ms': bound decide exceeds 100 years",
            ),
            (
                |b| b.linger_ms = 100 * 365 * 24 * 60 * 60 * 1000 + 1,
                "'bounds.linger_ms': bound linger exceeds 100 years",
            ),
            (
                |b| b.head_read_ms = 0,
                "'bounds.head_read_ms': bound head_read must not be zero",
            ),
            (
                |b| b.lingering = 0,
                "'bounds.lingering': bound lingering must not be zero",
            ),
        ];
        for (set, why) in rows {
            let mut b = test_bounds(1_000);
            set(&mut b);
            assert_eq!(
                engine_config(&b, None).map(|_| ()),
                Err(format!("proxy.yaml: {why}"))
            );
        }
        let mut b = test_bounds(1_000);
        b.head_max_bytes = 8_192;
        b.head_max_count = 6_400;
        b.lifetime_ms = century_ms;
        assert!(engine_config(&b, None).is_ok());
    }

    #[test]
    fn a_reserved_attribution_header_is_refused_by_its_proxy_yaml_key() {
        let e = ConfigError::ReservedAttribution {
            name: http::header::HOST,
        };
        assert_eq!(
            refusal(&e),
            "proxy.yaml: 'upstream.attribution_header': attribution header host is reserved"
        );
        assert_eq!(key_of("copy_buffer"), "bounds.copy_buffer");
        assert_eq!(key_of("upstream_head"), "bounds.upstream_head_ms");
    }

    #[test]
    fn capacity_counts_per_subject() {
        let c = caps(&ProxyCapacity {
            peer_total: 1,
            per_peer_ip: 2,
            total: 3,
            per_subject: 4,
        });
        assert_eq!(
            c,
            CountingCaps {
                peer_total: 1,
                per_peer_ip: Some(2),
                total: 3,
                per_key: 4,
            }
        );
    }

    const OTHER: &str = "0566cafe0566cafe0566cafe0566cafe0566cafe0566cafe0566cafe0566cafe";

    fn run_of(presented: &ProxyIdentityHex) -> maknae_proto::desired::TaskRun {
        let task = if *presented == identity() { 1 } else { 2 };
        maknae_proto::desired::TaskRun {
            task: maknae_proto::TaskId([task; 16]),
            run: 1,
        }
    }

    /// A kernel admitting each identity as its own task's agent, `hobi` running both.
    fn admitting_tasks() -> FakeKernel {
        let n = Arc::new(Mutex::new(0u32));
        start(
            Duration::ZERO,
            Arc::new(move |f| match f {
                ProxyFrame::Decide { identity, .. } => {
                    let mut n = n.lock().unwrap();
                    *n += 1;
                    Some(ProxyReply::Admit {
                        ticket: format!("ticket-{n}"),
                        capacity_key: "subject-875".into(),
                        expires_at_unix_ms: now_ms() + 600_000,
                        screen: ScreenRule::Literal("127.0.0.1".parse().unwrap()),
                        attribution: format!("subject=sentinel-875; invocation={n}"),
                        scope: maknae_proto::desired::WorkScope {
                            uid: PEER_UID,
                            agent: Some("hobi".into()),
                            task: Some(run_of(identity)),
                        },
                    })
                }
                ProxyFrame::Closed { .. } => Some(ProxyReply::Recorded),
            }),
        )
    }

    /// The engine and the control endpoint over `fake`, and the kernel's standing session to it.
    struct Controlled {
        running: Running,
        session: capture::Session,
        _dir: tempfile::TempDir,
    }

    async fn controlled(fake: &FakeKernel) -> Controlled {
        controlled_resolving(file(fake.path(), 2_000), Arc::new(SystemResolver)).await
    }

    async fn controlled_resolving(f: ProxyFile, resolver: Arc<dyn Resolver>) -> Controlled {
        let pki = capture::Pki::new();
        let (journal, lines) = capture::journal();
        let lookup: PeerLookup = Arc::new(|_, _, _| Ok(PEER_UID));
        let p = proxy_resolving(&f, me(), lookup, Arc::clone(&journal), resolver).unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("control.sock");
        let ctl = Arc::new(control::Control::new(
            maknae_vault::KernelOnly::new(me(), false),
            &p,
            journal,
        ));
        tokio::spawn(control::serve(pki.listener(&path), ctl));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tickets = Arc::clone(&p.tickets);
        tokio::spawn(async move { serve_until(&p, vec![listener], std::future::pending()).await });
        let session = pki.dial(&path, pki.kernel()).await.unwrap();
        Controlled {
            running: Running {
                addr,
                tickets,
                lines,
            },
            session,
            _dir: dir,
        }
    }

    async fn tunnel(addr: SocketAddr, target: SocketAddr, identity: &str) -> TcpStream {
        let (mut s, h) = ask(addr, connect(target, &basic(identity))).await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
        s.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        s
    }

    fn closes_seen(fake: &FakeKernel) -> usize {
        fake.frames
            .lock()
            .unwrap()
            .iter()
            .filter(|f| matches!(f, ProxyFrame::Closed { .. }))
            .count()
    }

    fn closed_with(fake: &FakeKernel) -> Vec<(String, String)> {
        let mut got: Vec<_> = closes(fake)
            .into_iter()
            .map(|f| match f {
                ProxyFrame::Closed { ticket, reason, .. } => (ticket, reason),
                ProxyFrame::Decide { .. } => unreachable!(),
            })
            .collect();
        got.sort();
        got
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_closes_an_open_tunnel_and_the_peer_sees_the_close() {
        let fake = admitting_tasks();
        let mut c = controlled(&fake).await;
        let target = echo().await;
        let mut s = tunnel(c.running.addr, target, SENTINEL).await;
        let stopped = vec![maknae_proto::desired::Resource::Task(run_of(&identity()))];
        let started = Instant::now();
        let ack = c.session.applied(capture::state(1, stopped)).await;
        assert!(ack.is_some(), "the stop is applied");
        assert!(
            closed_within(&mut s, Duration::from_secs(3)).await,
            "the peer sees the close"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        eventually("the close is reported", || closes_seen(&fake) == 1).await;
        assert_eq!(
            closed_with(&fake),
            [("ticket-1".to_owned(), "revoked".to_owned())]
        );
        let (mut refused, h) = ask(c.running.addr, connect(target, &basic(SENTINEL))).await;
        assert!(h.starts_with("HTTP/1.1 403"), "{h}");
        assert!(body(&mut refused).await.contains("stopped"));
        eventually("the refusal is reported", || closes_seen(&fake) == 1).await;
        assert_eq!(
            closed_with(&fake),
            [("ticket-2".to_owned(), "refused: stopped".to_owned())]
        );
        assert_eq!(c.running.tickets.held(), 0);
        assert_eq!(
            *c.running.lines.lock().unwrap(),
            [format!(
                "maknae-proxy: refused {target} at policy: 403 stopped"
            )]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_for_one_task_leaves_another_tasks_tunnel_open() {
        let fake = admitting_tasks();
        let mut c = controlled(&fake).await;
        let target = echo().await;
        let mut stopped_tunnel = tunnel(c.running.addr, target, SENTINEL).await;
        let mut kept = tunnel(c.running.addr, target, OTHER).await;
        let stopped = vec![maknae_proto::desired::Resource::Task(run_of(&identity()))];
        assert!(c
            .session
            .applied(capture::state(1, stopped))
            .await
            .is_some());
        assert!(
            closed_within(&mut stopped_tunnel, Duration::from_secs(3)).await,
            "the tunnel is closed"
        );
        kept.write_all(b"pong").await.unwrap();
        let mut got = [0u8; 4];
        kept.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");
        assert_eq!(c.running.tickets.held(), 1);
        let _again = tunnel(c.running.addr, target, OTHER).await;
        assert_eq!(c.running.tickets.held(), 2);
    }

    /// Bounds under which a revoked ticket the engine never reports is abandoned 2 s after.
    fn abandoning_soon(f: &mut ProxyFile) {
        f.bounds.resolve_ms = 1_500;
        f.bounds.connect_ms = 500;
        f.bounds.chain_ms = 500;
        f.bounds.drain_ms = 200;
    }

    /// A CONNECT for a name that never resolves, whose client then goes away; the engine never
    /// reports it.
    async fn deserted(addr: SocketAddr, identity: &str, resolver: &NeverResolves) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let request = "CONNECT stalled.example:443 HTTP/1.1\r\nHost: stalled.example:443\r\n";
        s.write_all(format!("{request}{}\r\n", basic(identity)).as_bytes())
            .await
            .unwrap();
        eventually("the engine asked for the name", || {
            resolver.asked.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        drop(s);
        eventually("the engine dropped the lookup", || {
            resolver.dropped.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn applied_follows_the_last_covered_tunnels_close() {
        let fake = admitting_tasks();
        let mut f = file(fake.path(), 2_000);
        abandoning_soon(&mut f);
        let resolver = NeverResolves::default();
        let mut c = controlled_resolving(f, Arc::new(resolver.clone())).await;
        let target = echo().await;
        let mut open = tunnel(c.running.addr, target, SENTINEL).await;
        deserted(c.running.addr, OTHER, &resolver).await;
        assert_eq!(c.running.tickets.held(), 2);
        let hobi = vec![maknae_proto::desired::Resource::Agent("hobi".into())];
        c.session
            .send(&maknae_proto::desired::StandingDown::State(capture::state(
                3, hobi,
            )))
            .await;
        assert_eq!(
            c.session.ack().await.map(|a| a.applied),
            Some(maknae_proto::desired::Applied::Nothing)
        );
        assert!(
            closed_within(&mut open, Duration::from_secs(3)).await,
            "the open tunnel closes at once"
        );
        eventually("its close is released", || c.running.tickets.held() == 1).await;
        let early = tokio::time::timeout(Duration::from_millis(500), c.session.ack()).await;
        assert!(
            early.is_err(),
            "applied while a covered ticket is held: {early:?}"
        );
        assert_eq!(
            c.session.ack().await.map(|a| a.applied),
            Some(maknae_proto::desired::Applied::Through(3)),
            "applied once the unreported ticket is abandoned"
        );
        assert_eq!(c.running.tickets.held(), 0);
        eventually("both closes are reported", || closes_seen(&fake) == 2).await;
        assert_eq!(
            closed_with(&fake),
            [
                ("ticket-1".to_owned(), "revoked".to_owned()),
                ("ticket-2".to_owned(), "abandoned".to_owned()),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_test_support_server_is_the_real_engine_and_control_endpoint_until_dropped() {
        let fake = admitting_tasks();
        let pki = capture::Pki::new();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("control.sock");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = crate::test_support::serve(
            listener,
            fake.path(),
            pki.listener(&path),
            me(),
            Arc::new(|_, _, _| Ok(me())),
        )
        .unwrap();
        let target = echo().await;
        let mut s = tunnel(addr, target, SENTINEL).await;
        assert!(matches!(
            &fake.taken()[..],
            [ProxyFrame::Decide { peer_uid: Some(uid), .. }] if *uid == me()
        ));
        let mut session = pki.dial(&path, pki.kernel()).await.unwrap();
        let site = vec![maknae_proto::desired::Resource::Site];
        assert!(session.applied(capture::state(1, site)).await.is_some());
        assert!(
            closed_within(&mut s, Duration::from_secs(3)).await,
            "the tunnel is closed"
        );
        drop(session);
        drop(served);
        eventually("the engine is gone", || {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err()
        })
        .await;
        eventually("the endpoint is gone", || {
            std::os::unix::net::UnixStream::connect(&path).is_err()
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_or_the_endpoints_failure_drains_the_engine() {
        for fails in [false, true] {
            let fake = admitting_tasks();
            let (journal, lines) = capture::journal();
            let lookup: PeerLookup = Arc::new(|_, _, _| Ok(PEER_UID));
            let p = proxy(
                &file(fake.path(), 2_000),
                me(),
                lookup,
                Arc::clone(&journal),
            )
            .unwrap();
            let tickets = Arc::clone(&p.tickets);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let (fail, failed) = tokio::sync::oneshot::channel::<()>();
            let control = async move {
                let _ = failed.await;
                std::io::Error::other("sentinel-875-endpoint")
            };
            let stop_on = async move {
                let _ = stopped.await;
            };
            let ran = tokio::spawn(async move {
                super::run(
                    p,
                    vec![listener],
                    control,
                    stop_on,
                    |serving, stop, halt| async move {
                        tokio::select! {
                            why = serving => {
                                halt();
                                journal(format!("maknae-proxy: {why}"));
                                1
                            }
                            () = stop => 0,
                        }
                    },
                )
                .await
            });
            let target = echo().await;
            let mut s = tunnel(addr, target, SENTINEL).await;
            assert_eq!(tickets.held(), 1);
            match fails {
                true => fail.send(()).unwrap(),
                false => stop.send(()).unwrap(),
            }
            let code = tokio::time::timeout(Duration::from_secs(10), ran)
                .await
                .expect("run ends")
                .unwrap();
            assert_eq!(code, i32::from(fails));
            assert!(
                closed_within(&mut s, Duration::from_secs(3)).await,
                "the engine drained the tunnel"
            );
            assert_eq!(tickets.held(), 0);
            assert!(TcpStream::connect(addr).await.is_err(), "nothing listens");
            let lines = lines.lock().unwrap().clone();
            let said: &[&str] = match fails {
                true => &["maknae-proxy: the control endpoint failed: sentinel-875-endpoint"],
                false => &[],
            };
            assert_eq!(lines, said);
        }
    }

    async fn closed_within(s: &mut TcpStream, within: Duration) -> bool {
        let mut b = [0u8; 64];
        matches!(
            tokio::time::timeout(within, s.read(&mut b)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_ticket_the_engine_never_reports_is_held_past_the_drain_until_the_grace() {
        let fake = admitting_tasks();
        let mut f = file(fake.path(), 2_000);
        abandoning_soon(&mut f);
        let (journal, _lines) = capture::journal();
        let lookup: PeerLookup = Arc::new(|_, _, _| Ok(PEER_UID));
        let resolver = NeverResolves::default();
        let p = proxy_resolving(&f, me(), lookup, journal, Arc::new(resolver.clone())).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let engine = p.engine.clone();
        tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
        deserted(addr, SENTINEL, &resolver).await;
        assert_eq!(p.tickets.held(), 1);
        let hobi = vec![maknae_proto::desired::Resource::Agent("hobi".into())];
        let stopped = Instant::now();
        assert_eq!(p.tickets.replace_stops(hobi), 1);
        eventually("the ticket is abandoned", || p.tickets.held() == 0).await;
        assert!(
            stopped.elapsed() >= Duration::from_millis(800),
            "held past the drain while the engine may still act for it"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            closed_with(&fake),
            [("ticket-1".to_owned(), "abandoned".to_owned())]
        );
    }

    #[test]
    fn a_ticket_is_abandoned_only_after_every_engine_step_could_have_ended() {
        let ms = Duration::from_millis;
        let mut b = test_bounds(1_000);
        b.drain_ms = 10_000;
        b.resolve_ms = 5_000;
        b.connect_ms = 10_000;
        b.chain_ms = 15_000;
        assert_eq!(abandon_after(&bounds(&b)), ms(26_000));
        b.drain_ms = 26_001;
        assert_eq!(abandon_after(&bounds(&b)), ms(26_001));
        b.drain_ms = 25_999;
        assert_eq!(abandon_after(&bounds(&b)), ms(26_000));
        let mut most = bounds(&b);
        most.resolve = Duration::MAX;
        assert_eq!(
            abandon_after(&most),
            ms(26_000),
            "the connect bound covers the resolve"
        );
        most.connect = Duration::MAX;
        assert_eq!(abandon_after(&most), Duration::MAX);
        let shipped = include_str!("../../../packaging/common/proxy.yaml");
        let shipped =
            maknae_config::proxy_file_from_document(&maknae_config::load_str(shipped).unwrap())
                .unwrap();
        let grace = abandon_after(&bounds(&shipped.bounds));
        assert!(
            grace < maknae_proto::desired::APPLY_WITHIN,
            "a stop whose ticket the engine never reports is still applied within its bound: {grace:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_endpoint_failure_cuts_every_tunnel_and_halts_the_engine_before_the_leaf_is_retired()
    {
        let fake = admitting_tasks();
        let (journal, _lines) = capture::journal();
        let lookup: PeerLookup = Arc::new(|_, _, _| Ok(PEER_UID));
        let mut f = file(fake.path(), 2_000);
        f.bounds.drain_ms = 5_000;
        let p = proxy(&f, me(), lookup, journal).unwrap();
        let tickets = Arc::clone(&p.tickets);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (fail, failed) = tokio::sync::oneshot::channel::<()>();
        let (retire, retiring) = tokio::sync::oneshot::channel::<()>();
        let control = async move {
            let _ = failed.await;
            std::io::Error::other("sentinel-875-endpoint")
        };
        let ran = tokio::spawn(async move {
            super::run(
                p,
                vec![listener],
                control,
                std::future::pending(),
                |serving, _stop, halt| async move {
                    let _ = serving.await;
                    halt();
                    let _ = retiring.await;
                    1
                },
            )
            .await
        });
        let target = echo().await;
        let mut s = tunnel(addr, target, SENTINEL).await;
        fail.send(()).unwrap();
        assert!(
            closed_within(&mut s, Duration::from_secs(2)).await,
            "the tunnel is cut while the leaf is retired"
        );
        eventually("nothing listens", || {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err()
        })
        .await;
        eventually("the cut is reported", || closes_seen(&fake) == 1).await;
        assert_eq!(
            closed_with(&fake),
            [("ticket-1".to_owned(), "revoked".to_owned())]
        );
        assert!(!ran.is_finished());
        retire.send(()).unwrap();
        assert_eq!(ran.await.unwrap(), 1);
        assert_eq!(tickets.held(), 0);
    }

    /// A listener whose accept queue is full, so a connect to it waits for a retransmitted SYN,
    /// and the connections that fill it.
    fn jammed() -> (std::net::TcpListener, SocketAddr, Vec<std::net::TcpStream>) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap().into_std().unwrap();
        let addr = listener.local_addr().unwrap();
        let mut filled = Vec::new();
        while let Ok(s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
            filled.push(s);
            assert!(filled.len() < 16, "the accept queue never filled");
        }
        (listener, addr, filled)
    }

    /// Accepts every connection on `listener` and counts the bytes each sends.
    fn counting(listener: std::net::TcpListener) -> Arc<std::sync::atomic::AtomicUsize> {
        let got = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&got);
        listener.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(listener).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 {
                            break;
                        }
                        seen.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
        });
        got
    }

    /// A forward whose connect the stop lands in; the bytes the next hop then received.
    async fn stopped_in_the_connect(chained: bool) -> usize {
        let fake = admitting_tasks();
        let (listener, hop, _filled) = jammed();
        let mut f = file(fake.path(), 2_000);
        f.bounds.connect_ms = 5_000;
        let target = match chained {
            true => {
                f.upstream = Some(upstream(hop.port(), None));
                "origin.example".to_owned()
            }
            false => hop.to_string(),
        };
        let p = run_with(f, Arc::new(|_, _, _| Ok(PEER_UID))).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        let request = format!(
            "GET http://{target}/x HTTP/1.1\r\nHost: {target}\r\n{}Connection: close\r\n\r\n",
            basic(SENTINEL)
        );
        s.write_all(request.as_bytes()).await.unwrap();
        eventually("the ticket is admitted", || p.tickets.held() == 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let hobi = vec![maknae_proto::desired::Resource::Agent("hobi".into())];
        assert_eq!(p.tickets.replace_stops(hobi), 1);
        let got = counting(listener);
        tokio::time::sleep(Duration::from_millis(3_000)).await;
        got.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_during_the_connect_leaves_the_origin_with_zero_bytes() {
        if !cfg!(target_os = "linux") {
            return;
        }
        assert_eq!(stopped_in_the_connect(false).await, 0, "direct");
        assert_eq!(stopped_in_the_connect(true).await, 0, "chained");
    }

    /// An upstream proxy that reads a CONNECT head and never answers it; the heads it read.
    async fn silent_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&heads);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let h = head(&mut s).await;
                    seen.lock().unwrap().push(h);
                    let mut rest = Vec::new();
                    let _ = s.read_to_end(&mut rest).await;
                });
            }
        });
        (addr, heads)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_during_the_connect_is_applied_at_once_and_reported_revoked_once() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let fake = admitting_tasks();
        let (listener, origin, _filled) = jammed();
        let mut f = file(fake.path(), 2_000);
        f.bounds.connect_ms = 5_000;
        let mut c = controlled_resolving(f, Arc::new(SystemResolver)).await;
        let mut s = TcpStream::connect(c.running.addr).await.unwrap();
        let request = format!(
            "GET http://{origin}/x HTTP/1.1\r\nHost: {origin}\r\n{}Connection: close\r\n\r\n",
            basic(SENTINEL)
        );
        s.write_all(request.as_bytes()).await.unwrap();
        eventually("the ticket is admitted", || c.running.tickets.held() == 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        let hobi = vec![maknae_proto::desired::Resource::Agent("hobi".into())];
        let ack = c.session.applied(capture::state(1, hobi)).await;
        let took = started.elapsed();
        assert!(ack.is_some(), "applied");
        assert!(
            took < Duration::from_secs(4),
            "applied in {took:?}, well inside the grace"
        );
        assert_eq!(c.running.tickets.held(), 0);
        let h = head(&mut s).await;
        assert!(h.starts_with("HTTP/1.1 403"), "{h}");
        let got = counting(listener);
        tokio::time::sleep(Duration::from_millis(2_000)).await;
        assert_eq!(
            got.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the origin got nothing"
        );
        assert_eq!(
            closed_with(&fake),
            [("ticket-1".to_owned(), "revoked at connect".to_owned())],
            "one outcome"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_chained_tunnel_stopped_awaiting_the_upstream_says_its_head_may_have_gone() {
        let fake = admitting_tasks();
        let (up, heads) = silent_upstream().await;
        let mut f = file(fake.path(), 2_000);
        f.bounds.chain_ms = 5_000;
        f.upstream = Some(upstream(up.port(), None));
        let mut c = controlled_resolving(f, Arc::new(SystemResolver)).await;
        let mut s = TcpStream::connect(c.running.addr).await.unwrap();
        let request = format!(
            "CONNECT origin.example:443 HTTP/1.1\r\nHost: origin.example:443\r\n{}\r\nping",
            basic(SENTINEL)
        );
        s.write_all(request.as_bytes()).await.unwrap();
        eventually("the upstream has the head", || {
            heads.lock().unwrap().len() == 1
        })
        .await;
        let started = Instant::now();
        let hobi = vec![maknae_proto::desired::Resource::Agent("hobi".into())];
        assert!(c.session.applied(capture::state(1, hobi)).await.is_some());
        assert!(started.elapsed() < Duration::from_secs(4));
        let h = head(&mut s).await;
        assert!(h.starts_with("HTTP/1.1 403"), "{h}");
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        assert_eq!(
            closed_with(&fake),
            [(
                "ticket-1".to_owned(),
                "revoked at chain; the CONNECT head may have been sent".to_owned()
            )]
        );
    }
}
