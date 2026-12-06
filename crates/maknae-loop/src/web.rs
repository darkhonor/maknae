//! A permitted web call, carried through maknae-proxy under the identity the kernel minted.
use maknae_agent::web::{self, Fetched};
use maknae_io::credential::LaunchCredentials;
use maknae_io::{MaknaeSecret, ValueFilter};
use maknae_proto::{ProxyIdentityHex, SecretText};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

pub const PROXY_ACCOUNT: &str = "_maknae-proxy";
const STOP_POLL: Duration = Duration::from_millis(50);

/// `Payload::WebPermitted`'s fields.
pub struct WebPermitted {
    pub identity: ProxyIdentityHex,
    pub proxy: SocketAddr,
    pub url: SecretText,
    pub max_bytes: u64,
    pub deadline_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebKind {
    Fetch,
    Search,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    ContentType(String),
    Stopped,
    Transport(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::ContentType(t) => write!(f, "the content type {t:?} is not accepted"),
            FetchError::Stopped => f.write_str("stopped"),
            FetchError::Transport(why) => f.write_str(why),
        }
    }
}

/// Whose listener the identity may be sent to. Off Linux there is no check.
#[derive(Clone, Copy)]
pub struct ListenerCheck {
    pub linux: bool,
    pub owner: fn(SocketAddr) -> std::io::Result<u32>,
    pub expected: fn() -> Result<u32, String>,
}

pub fn proxy_uid() -> Result<u32, String> {
    match maknae_io::user_by_name(PROXY_ACCOUNT) {
        Ok(Some(user)) => Ok(user.uid.as_raw()),
        Ok(None) => Err(format!("the account {PROXY_ACCOUNT} does not exist")),
        Err(e) => Err(format!(
            "the account {PROXY_ACCOUNT} could not be looked up: {e}"
        )),
    }
}

impl ListenerCheck {
    pub const HOST: ListenerCheck = ListenerCheck {
        linux: cfg!(target_os = "linux"),
        owner: maknae_io::tcp_owner::listener_owner_uid,
        expected: proxy_uid,
    };

    pub fn check(&self, proxy: SocketAddr) -> Result<(), String> {
        if !self.linux {
            return Ok(());
        }
        let expected = (self.expected)()?;
        let owner = (self.owner)(proxy)
            .map_err(|e| format!("the proxy listener at {proxy} could not be attributed: {e}"))?;
        if owner != expected {
            return Err(format!(
                "the proxy listener at {proxy} is uid {owner}'s, not {PROXY_ACCOUNT}'s"
            ));
        }
        Ok(())
    }
}

/// Indexes the identity and its `maknae:<identity>` Basic form.
pub fn identity_filter(identity: &ProxyIdentityHex) -> Result<ValueFilter, String> {
    let mut copy = Zeroizing::new(String::with_capacity(identity.as_str().len()));
    copy.push_str(identity.as_str());
    let secret = MaknaeSecret::new(copy).map_err(|e| e.to_string())?;
    let mut held = LaunchCredentials::new([0; 16]);
    secret.into_delivered().deliver_as_proxy_identity(&mut held);
    held.value_filter().map_err(|e| e.to_string())
}

fn transport(e: reqwest::Error) -> FetchError {
    FetchError::Transport(e.without_url().to_string())
}

fn header(resp: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
}

/// Appends what fits in `buf`'s spare capacity, so it never reallocates, and says whether
/// `buf` is now full.
fn fill(buf: &mut Vec<u8>, chunk: &[u8]) -> bool {
    let take = chunk.len().min(buf.capacity() - buf.len());
    buf.extend_from_slice(&chunk[..take]);
    buf.len() == buf.capacity()
}

async fn read(permit: &WebPermitted, filter: &ValueFilter) -> Result<Fetched, FetchError> {
    maknae_crypto::assert_fips_provider()
        .map_err(|e| FetchError::Transport(format!("refusing to fetch: {e}")))?;
    let proxy = reqwest::Proxy::all(format!("http://{}", permit.proxy))
        .map_err(transport)?
        .basic_auth("maknae", permit.identity.as_str());
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(permit.deadline_ms))
        .redirect(reqwest::redirect::Policy::none())
        .proxy(proxy)
        .build()
        .map_err(transport)?;
    let mut resp = client
        .get(permit.url.expose())
        .send()
        .await
        .map_err(transport)?;
    let status = resp.status();
    let content_type = header(&resp, reqwest::header::CONTENT_TYPE).unwrap_or_default();
    if status.is_redirection() {
        return Ok(Fetched {
            status: status.as_u16(),
            content_type,
            body: String::new(),
            truncated: false,
            location: header(&resp, reqwest::header::LOCATION).filter(|l| !l.is_empty()),
        });
    }
    if web::media_type(&content_type).is_none() {
        return Err(FetchError::ContentType(content_type));
    }
    let max = usize::try_from(permit.max_bytes).unwrap_or(usize::MAX);
    let cap = max.saturating_add(filter.longest_form()).saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(cap)
        .map_err(|_| FetchError::Transport(format!("cannot hold a {cap}-byte body")))?;
    while let Some(chunk) = resp.chunk().await.map_err(transport)? {
        if fill(&mut buf, &chunk) {
            break;
        }
    }
    drop(resp);
    filter.mask_in_place(&mut buf);
    let truncated = buf.len() > max;
    let cut = if truncated {
        web::char_cut(&buf, max)
    } else {
        buf.len()
    };
    buf.truncate(cut);
    Ok(Fetched {
        status: status.as_u16(),
        content_type,
        body: String::from_utf8_lossy(&buf).into_owned(),
        truncated,
        location: None,
    })
}

/// One request through the proxy: no redirect followed, at most `max_bytes` of body read
/// before the connection is dropped, the raw body masked. Setting `stop` ends it.
pub async fn fetch(
    permit: &WebPermitted,
    filter: &ValueFilter,
    stop: &AtomicBool,
) -> Result<Fetched, FetchError> {
    let stopped = async {
        while !stop.load(Ordering::Acquire) {
            tokio::time::sleep(STOP_POLL).await;
        }
    };
    tokio::select! {
        got = read(permit, filter) => got,
        () = stopped => Err(FetchError::Stopped),
    }
}

/// The text a model is shown for a permitted call, masked after every decoding step.
pub async fn answer(
    permit: WebPermitted,
    kind: WebKind,
    check: &ListenerCheck,
    stop: &AtomicBool,
) -> Result<Zeroizing<String>, String> {
    let filter = identity_filter(&permit.identity)?;
    check.check(permit.proxy)?;
    let host = web::host_of(permit.url.expose()).ok_or("the permitted URL has no host")?;
    let fetched = fetch(&permit, &filter, stop)
        .await
        .map_err(|e| filter.redact_text(&e.to_string()))?;
    let text = match kind {
        WebKind::Fetch => web::page_text(&host, &fetched),
        WebKind::Search => web::search_text(&host, &fetched)?,
    };
    Ok(Zeroizing::new(filter.redact_text(&text)))
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(crate) const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    pub(crate) fn crypto() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| maknae_crypto::init().unwrap());
    }

    pub(crate) fn identity() -> ProxyIdentityHex {
        ProxyIdentityHex::new(Zeroizing::new(ID.into())).unwrap()
    }

    pub(crate) fn permit(proxy: SocketAddr, url: &str, max_bytes: u64) -> WebPermitted {
        WebPermitted {
            identity: identity(),
            proxy,
            url: SecretText::new(url),
            max_bytes,
            deadline_ms: 10_000,
        }
    }

    pub(crate) fn base64(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(A[(n >> (18 - 6 * i)) as usize & 63] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// Answers each connection with `reply` after reading its request head, which it keeps.
    pub(crate) struct FakeProxy {
        pub(crate) addr: SocketAddr,
        pub(crate) heads: Arc<Mutex<Vec<String>>>,
        pub(crate) wrote: Arc<Mutex<Vec<std::io::Result<()>>>>,
    }

    pub(crate) async fn serve(reply: Vec<u8>) -> FakeProxy {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let wrote = Arc::new(Mutex::new(Vec::new()));
        let (h, w) = (Arc::clone(&heads), Arc::clone(&wrote));
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let (h, w, reply) = (Arc::clone(&h), Arc::clone(&w), reply.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if conn.read(&mut byte).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    h.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&head).into_owned());
                    let written = conn.write_all(&reply).await;
                    w.lock().unwrap().push(written);
                });
            }
        });
        FakeProxy { addr, heads, wrote }
    }

    pub(crate) fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n", body.len());
        for (k, v) in headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        let mut out = out.into_bytes();
        out.extend_from_slice(body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::sync::Arc;

    fn filter() -> ValueFilter {
        identity_filter(&identity()).unwrap()
    }

    const NO_CHECK: ListenerCheck = ListenerCheck {
        linux: false,
        owner: |_| panic!("no listener lookup off Linux"),
        expected: || panic!("no account lookup off Linux"),
    };

    #[tokio::test]
    async fn fetch_follows_no_redirect() {
        crypto();
        let fake = serve(response(
            "302 Found",
            &[
                ("location", "http://elsewhere.example/next"),
                ("content-type", "image/png"),
            ],
            b"moved",
        ))
        .await;
        let got = fetch(
            &permit(fake.addr, "http://site.example:8080/start", 1024),
            &filter(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert_eq!(got.status, 302);
        assert_eq!(
            got.location.as_deref(),
            Some("http://elsewhere.example/next")
        );
        assert_eq!(got.body, "");
        assert!(!got.truncated);
        let heads = fake.heads.lock().unwrap().clone();
        assert_eq!(heads.len(), 1, "{heads:?}");
        assert!(
            heads[0].starts_with("GET http://site.example:8080/start HTTP/1.1\r\n"),
            "{heads:?}"
        );
    }

    #[test]
    fn a_body_buffer_never_grows_past_its_preallocation() {
        let mut buf = Vec::with_capacity(5);
        let (cap, at) = (buf.capacity(), buf.as_ptr());
        assert!(!fill(&mut buf, b"ab"));
        assert!(!fill(&mut buf, b""));
        assert!(fill(&mut buf, &b"cdefghijkl"[..cap]));
        assert!(fill(&mut buf, b"more"));
        assert_eq!(buf.len(), cap);
        assert_eq!((buf.capacity(), buf.as_ptr()), (cap, at));
        let mut unreserved = Vec::new();
        assert!(fill(&mut unreserved, b"x"));
        assert_eq!((unreserved.len(), unreserved.capacity()), (0, 0));
    }

    #[tokio::test]
    async fn read_holds_the_body_only_in_what_it_reserved() {
        crypto();
        let body = vec![b'z'; 3000];
        let fake = serve(response("200 OK", &[("content-type", "text/plain")], &body)).await;
        let got = fetch(
            &permit(fake.addr, "http://site.example:8080/", 2000),
            &filter(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert_eq!((got.body.len(), got.truncated), (2000, true));
        let small = serve(response("200 OK", &[("content-type", "text/plain")], b"ok")).await;
        let got = fetch(
            &permit(small.addr, "http://site.example:8080/", 2000),
            &filter(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert_eq!((got.body.as_str(), got.truncated), ("ok", false));
    }

    #[tokio::test]
    async fn a_max_bytes_too_large_to_hold_is_refused_before_reading() {
        crypto();
        let fake = serve(response("200 OK", &[("content-type", "text/plain")], b"x")).await;
        let got = fetch(
            &permit(fake.addr, "http://site.example:8080/", u64::MAX),
            &filter(),
            &AtomicBool::new(false),
        )
        .await;
        assert!(matches!(got, Err(FetchError::Transport(_))), "{got:?}");
    }

    #[tokio::test]
    async fn a_redirect_with_no_location_carries_no_target() {
        crypto();
        for headers in [&[][..], &[("location", "")][..]] {
            let fake = serve(response("301 Moved Permanently", headers, b"")).await;
            let got = fetch(
                &permit(fake.addr, "http://site.example:8080/", 1024),
                &filter(),
                &AtomicBool::new(false),
            )
            .await
            .unwrap();
            assert_eq!((got.status, got.location), (301, None));
        }
    }

    #[tokio::test]
    async fn fetch_stops_at_max_bytes_on_a_char_boundary() {
        crypto();
        let fake = serve(response(
            "200 OK",
            &[("content-type", "text/plain")],
            "abcé".as_bytes(),
        ))
        .await;
        let p = permit(fake.addr, "http://site.example:8080/", 4);
        let got = fetch(&p, &filter(), &AtomicBool::new(false)).await.unwrap();
        assert_eq!((got.body.as_str(), got.truncated), ("abc", true));
        let whole = fetch(
            &permit(fake.addr, "http://site.example:8080/", 5),
            &filter(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert_eq!((whole.body.as_str(), whole.truncated), ("abcé", false));

        let huge = vec![b'x'; 64 << 20];
        let fake = serve(response("200 OK", &[("content-type", "text/plain")], &huge)).await;
        let got = fetch(
            &permit(fake.addr, "http://site.example:8080/", 1000),
            &filter(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert_eq!((got.body.len(), got.truncated), (1000, true));
        for _ in 0..200 {
            if !fake.wrote.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let wrote = fake.wrote.lock().unwrap();
        assert!(
            matches!(wrote.as_slice(), [Err(_)]),
            "the connection was dropped before the body was sent: {wrote:?}"
        );
    }

    #[tokio::test]
    async fn an_identity_straddling_the_cut_leaves_no_unmasked_prefix() {
        crypto();
        let hex: String = ID.bytes().map(|b| format!("{b:02x}")).collect();
        let basic = base64(format!("maknae:{ID}").as_bytes());
        for form in [ID.to_string(), hex, basic] {
            for before in [8, 20, form.len() - 8] {
                let body = format!("{}{form}{}", "x".repeat(100), "y".repeat(400));
                let fake = serve(response(
                    "200 OK",
                    &[("content-type", "text/plain")],
                    body.as_bytes(),
                ))
                .await;
                let max = 100 + before as u64;
                let got = fetch(
                    &permit(fake.addr, "http://site.example:8080/", max),
                    &filter(),
                    &AtomicBool::new(false),
                )
                .await
                .unwrap();
                assert!(got.truncated);
                assert_eq!(got.body.len(), 100 + before);
                assert!(!got.body.contains(&form[..8]), "{before}: {}", got.body);
            }
        }
    }

    #[tokio::test]
    async fn fetch_refuses_a_binary_content_type() {
        crypto();
        for headers in [&[("content-type", "application/octet-stream")][..], &[]] {
            let fake = serve(response("200 OK", headers, b"\x00\x01")).await;
            let got = fetch(
                &permit(fake.addr, "http://site.example:8080/", 1024),
                &filter(),
                &AtomicBool::new(false),
            )
            .await;
            assert!(matches!(got, Err(FetchError::ContentType(_))), "{got:?}");
        }
        let fake = serve(response(
            "404 Not Found",
            &[("content-type", "text/html")],
            b"<p>gone</p>",
        ))
        .await;
        let got = fetch(
            &permit(fake.addr, "http://site.example:8080/", 1024),
            &filter(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert_eq!(
            (got.status, got.body.as_str(), got.content_type.as_str()),
            (404, "<p>gone</p>", "text/html")
        );
    }

    #[tokio::test]
    async fn fetch_sends_basic_maknae_identity() {
        crypto();
        let fake = serve(response("200 OK", &[("content-type", "text/plain")], b"ok")).await;
        let want = format!(
            "proxy-authorization: Basic {}\r\n",
            base64(format!("maknae:{ID}").as_bytes())
        );
        fetch(
            &permit(fake.addr, "http://site.example:8080/", 1024),
            &filter(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        let _ = fetch(
            &permit(fake.addr, "https://site.example/", 1024),
            &filter(),
            &AtomicBool::new(false),
        )
        .await;
        let heads = fake.heads.lock().unwrap().clone();
        assert_eq!(heads.len(), 2, "{heads:?}");
        assert!(
            heads[1].starts_with("CONNECT site.example:443 HTTP/1.1\r\n"),
            "{heads:?}"
        );
        for head in heads {
            assert!(
                head.to_ascii_lowercase()
                    .contains(&want.to_ascii_lowercase()),
                "{head}"
            );
        }
    }

    #[tokio::test]
    async fn a_stop_ends_a_fetch_the_proxy_never_answers() {
        crypto();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let held = tokio::spawn(async move { listener.accept().await });
        let stop = Arc::new(AtomicBool::new(false));
        let setter = Arc::clone(&stop);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            setter.store(true, Ordering::Release);
        });
        let started = std::time::Instant::now();
        let got = fetch(
            &permit(addr, "http://site.example:8080/", 1024),
            &filter(),
            &stop,
        )
        .await;
        assert_eq!(got.unwrap_err(), FetchError::Stopped);
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(held);
    }

    #[tokio::test]
    async fn an_echoed_identity_reaches_the_model_masked() {
        crypto();
        let entities: String = ID.bytes().map(|b| format!("&#x{b:x};")).collect();
        let escaped: String = ID.bytes().map(|b| format!("\\u{b:04x}")).collect();
        let basic = base64(format!("maknae:{ID}").as_bytes());
        for (kind, content_type, body) in [
            (
                WebKind::Fetch,
                "text/plain",
                format!("echo {ID} and {basic}"),
            ),
            (
                WebKind::Fetch,
                "text/html",
                format!("<p>echo {entities}</p>"),
            ),
            (
                WebKind::Search,
                "application/json",
                format!(
                    r#"{{"results":[{{"title":"{escaped}","url":"https://u.example/","content":"x"}}]}}"#
                ),
            ),
        ] {
            let fake = serve(response(
                "200 OK",
                &[("content-type", content_type)],
                body.as_bytes(),
            ))
            .await;
            let text = answer(
                permit(fake.addr, "http://site.example:8080/", 1 << 16),
                kind,
                &NO_CHECK,
                &AtomicBool::new(false),
            )
            .await
            .unwrap();
            assert!(
                !text.contains(&ID[..16]),
                "{content_type}: {}",
                text.as_str()
            );
            assert!(
                !text.contains(&basic[..16]),
                "{content_type}: {}",
                text.as_str()
            );
            assert!(
                text.contains("<redacted>") || text.contains(&"*".repeat(64)),
                "{content_type}: {}",
                text.as_str()
            );
            assert!(
                text.starts_with("<untrusted-web-content host=\"site.example\">"),
                "{}",
                text.as_str()
            );
        }
        let fake = serve(response(
            "301 Moved",
            &[("location", &format!("http://x.example/?k={ID}"))],
            b"",
        ))
        .await;
        let text = answer(
            permit(fake.addr, "http://site.example:8080/", 1024),
            WebKind::Fetch,
            &NO_CHECK,
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert!(!text.contains(&ID[..16]), "{}", text.as_str());
        assert!(
            text.contains("http://x.example/?k=<redacted>"),
            "{}",
            text.as_str()
        );
    }

    #[tokio::test]
    async fn a_proxy_listener_owned_by_another_uid_is_refused() {
        crypto();
        let fake = serve(response("200 OK", &[("content-type", "text/plain")], b"ok")).await;
        let run = |check: ListenerCheck| {
            let addr = fake.addr;
            async move {
                answer(
                    permit(addr, "http://site.example:8080/", 1024),
                    WebKind::Fetch,
                    &check,
                    &AtomicBool::new(false),
                )
                .await
            }
        };
        let other = ListenerCheck {
            linux: true,
            owner: |_| Ok(1001),
            expected: || Ok(996),
        };
        let e = run(other).await.unwrap_err();
        assert!(e.contains("uid 1001's, not _maknae-proxy's"), "{e}");
        let unknown = ListenerCheck {
            expected: || Err("sentinel-566-no-account".into()),
            ..other
        };
        assert_eq!(run(unknown).await.unwrap_err(), "sentinel-566-no-account");
        let unattributed = ListenerCheck {
            owner: |_| Err(std::io::ErrorKind::NotFound.into()),
            expected: || Ok(1001),
            ..other
        };
        assert!(run(unattributed)
            .await
            .unwrap_err()
            .contains("could not be attributed"));
        assert!(fake.heads.lock().unwrap().is_empty(), "no request was sent");
        let ours = ListenerCheck {
            expected: || Ok(1001),
            ..other
        };
        assert!(run(ours).await.is_ok());
        assert_eq!(fake.heads.lock().unwrap().len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_host_check_reads_the_real_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mine = ListenerCheck {
            expected: || Ok(nix::unistd::getuid().as_raw()),
            ..ListenerCheck::HOST
        };
        assert_eq!(mine.check(addr), Ok(()));
        let theirs = ListenerCheck {
            expected: || Ok(nix::unistd::getuid().as_raw() + 1),
            ..ListenerCheck::HOST
        };
        assert!(theirs.check(addr).is_err());
    }

    #[test]
    fn the_host_check_runs_on_linux_only_and_asks_for_the_proxy_account() {
        assert_eq!(ListenerCheck::HOST.linux, cfg!(target_os = "linux"));
        let e = proxy_uid();
        if let Err(e) = e {
            assert!(e.contains("_maknae-proxy"), "{e}");
        }
    }

    fn url_origin_call(text: &str) -> Option<&'static str> {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let mut tokens = Vec::new();
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            let len = if ident(c) {
                rest.find(|c: char| !ident(c)).unwrap_or(rest.len())
            } else {
                c.len_utf8()
            };
            if !c.is_whitespace() {
                tokens.push(&rest[..len]);
            }
            rest = &rest[len..];
        }
        let has = |seq: &[&str]| tokens.windows(seq.len()).any(|w| w == seq);
        let origin = concat!("orig", "in");
        let module = concat!("quir", "ks");
        let names_url = has(&["url", ":", ":"]) || has(&["Url"]);
        if has(&["Url", ":", ":", origin]) || has(&["Url", ">", ":", ":", origin]) {
            Some(concat!("Url::orig", "in"))
        } else if has(&[module, ":", ":", origin]) || (names_url && has(&[module])) {
            Some(concat!("url::quir", "ks"))
        } else if names_url && has(&[".", origin, "("]) {
            Some(concat!(".orig", "in() in a file that names url"))
        } else {
            None
        }
    }

    #[test]
    fn the_url_origin_scan_finds_the_calls_and_only_them() {
        let o = concat!("orig", "in");
        let q = concat!("quir", "ks");
        for hit in [
            format!("use url::Url;\nfn f(u: &Url) {{ u.{o}(); }}"),
            format!("use url::Url;\nfn f(u: &Url) {{ u . {o} (); }}"),
            format!("fn f(u: &url::Url) {{ url::Url::{o}(u); }}"),
            format!("fn f(u: &url::Url) {{ <url::Url> :: {o}(u); }}"),
            format!("fn f(u: &url::Url) {{ url::{q}::{o}(u); }}"),
            format!("use url::{q}::{{self, {o}}};"),
            format!("use url::{{{q}, Url}};"),
        ] {
            assert!(url_origin_call(&hit).is_some(), "missed: {hit}");
        }
        for miss in [
            format!("fn f(g: &Grant) {{ g.{o}(); }}"),
            format!("use url::Url;\nfn f(g: &Grant) {{ g.{o}; }}"),
            format!("use url::Url;\nfn f(g: &Grant) {{ g.{o}_site(); }}"),
            "fn f() { GrantOrigin::Web; }".to_string(),
        ] {
            assert_eq!(url_origin_call(&miss), None, "{miss}");
        }
    }

    #[test]
    fn no_code_calls_url_origin() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut stack = vec![root.join("crates"), root.join("bins")];
        let mut seen = 0;
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name() != Some("target".as_ref()) {
                        stack.push(path);
                    }
                } else if path.extension() == Some("rs".as_ref()) {
                    seen += 1;
                    let text = std::fs::read_to_string(&path).unwrap();
                    if let Some(n) = url_origin_call(&text) {
                        panic!("{} calls {n}", path.display());
                    }
                }
            }
        }
        assert!(seen > 100, "only {seen} files were read");
    }
}
