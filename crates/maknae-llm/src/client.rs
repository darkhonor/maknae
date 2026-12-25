//! The chat-completions call (#240b) — the I/O half of `wire`.
//!
//! Split from `wire.rs` for the reason this crate's siblings split
//! (`secret_io`/`secret_source`): the MAPPING is a decision worth
//! mutation-testing, and this is a network call that no unit test should stand
//! in for. It is exercised by a hermetic OpenAI-compatible stub server, which
//! is what #240's scope specifies.
//!
//! **No `https_only` here, unlike the Vault leg** (`maknae-vault`'s hardened
//! client): `provider.endpoint` admits `http://` to loopback only, for a
//! hermetic stub, and refuses it anywhere else by name (`maknae-config`'s
//! `endpoint_is_acceptable`) — the scheme decision is the kernel's, over
//! root-owned configuration, before the request reaches this client.
//!
//! **TLS provider selection is the process's, never this crate's.** `reqwest`
//! is pinned with `rustls-no-provider` precisely so nothing here installs a
//! default; the deputy's `.fips()`-asserted provider is the one used. Building
//! a client that installed its own would be the failure the pin prevents.

use crate::{take_capped, to_prompt_reply, ChatRequest, Completion, ReplyError};
use maknae_io::MaknaeSecret;
use std::future::Future;
use std::time::Duration;
use zeroize::Zeroizing;

/// Why a call did not produce a usable reply. Distinct from [`ReplyError`]:
/// that is about the CONTENT of an answer, this is about getting one.
pub enum CallError {
    /// The request never completed — connect, TLS, timeout, truncated read.
    Transport(String),
    /// The provider answered with a non-2xx status. The body is untrusted
    /// content: neither `Display` nor `Debug` renders it, and it goes only to
    /// the deputy's journal, with the key redacted, bounded and escaped (#372).
    Status {
        code: u16,
        body: Zeroizing<Vec<u8>>,
        truncated: bool,
    },
    /// The answer arrived and is unusable.
    Reply {
        error: ReplyError,
        usage: Option<maknae_proto::Usage>,
    },
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Transport(m) => write!(f, "provider call failed: {m}"),
            CallError::Status { code, .. } => write!(f, "provider answered {code}"),
            CallError::Reply { error, .. } => {
                write!(f, "provider reply unusable: {}", error.defect().name())
            }
        }
    }
}

impl std::fmt::Debug for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Transport(m) => f.debug_tuple("Transport").field(m).finish(),
            CallError::Status { code, body, .. } => {
                write!(f, "Status {{ {code}, <{} bytes> }}", body.len())
            }
            CallError::Reply { error, usage } => {
                write!(f, "Reply {{ {}, {usage:?} }}", error.defect().name())
            }
        }
    }
}

/// How much of a provider's error body is kept for the journal.
pub const ERROR_BODY_MAX_BYTES: usize = 4096;
/// How long a refusal may wait on its own body before it is reported.
pub const ERROR_BODY_WAIT: Duration = Duration::from_secs(2);

/// One non-streaming chat completion.
///
/// `api_key` is a `MaknaeSecret` and is used only as a bearer header — it is never
/// logged, never rendered by `Debug`, and never returned in an error. A
/// `Status` carries at most [`ERROR_BODY_MAX_BYTES`] of the error body, read
/// for at most [`ERROR_BODY_WAIT`], for the caller to journal.
pub async fn chat_completion(
    endpoint: &str,
    api_key: &MaknaeSecret,
    req: &ChatRequest<'_>,
    offered: &[crate::OfferedTool],
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<Completion, CallError> {
    call(
        reqwest::Client::builder(),
        endpoint,
        api_key,
        req,
        offered,
        timeout,
        max_body_bytes,
    )
    .await
}

async fn call(
    builder: reqwest::ClientBuilder,
    endpoint: &str,
    api_key: &MaknaeSecret,
    req: &ChatRequest<'_>,
    offered: &[crate::OfferedTool],
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<Completion, CallError> {
    // THE FIPS GATE, and it is not decorative. `rustls-no-provider` means
    // reqwest installs NO crypto provider of its own — building a client with
    // none configured panics, which is exactly the pin's purpose: the process
    // must have installed one deliberately. Asserting `.fips()` here turns
    // "the deputy probably installed the FIPS provider" into a refusal the
    // caller sees, at the only place that matters — immediately before a
    // credential rides a TLS connection.
    maknae_crypto::assert_fips_provider()
        .map_err(|e| CallError::Transport(format!("refusing to call a provider: {e}")))?;

    let client = builder
        .timeout(timeout)
        // No redirect following: a redirect is a new destination, and the
        // destination is what the PDP decided on. Following one silently would
        // move the egress to somewhere the verdict never covered.
        .redirect(reqwest::redirect::Policy::none())
        // No ambient proxy, for the same reason: reqwest honours
        // HTTPS_PROXY/ALL_PROXY by default, and an inherited one would move
        // the egress somewhere the verdict never covered — with the bearer key
        // in cleartext if the endpoint is a loopback `http://` stub. The deputy
        // also scrubs those variables at start; this is the client's own half.
        .no_proxy()
        .build()
        .map_err(|e| CallError::Transport(e.to_string()))?;

    let request = client
        .post(endpoint)
        .bearer_auth(api_key.expose())
        .json(req)
        .build()
        .map_err(|e| CallError::Transport(e.to_string()))?;
    let body = on_own_runtime(exchange(client, request, max_body_bytes)).await?;

    let parsed = serde_json::from_slice(&body).map_err(|e| CallError::Reply {
        error: ReplyError::Malformed(e.to_string()),
        usage: None,
    })?;
    let usage = crate::usage_of(&parsed);
    to_prompt_reply(parsed, offered).map_err(|error| CallError::Reply { error, usage })
}

async fn exchange(
    client: reqwest::Client,
    request: reqwest::Request,
    max_body_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CallError> {
    let resp = client
        .execute(request)
        .await
        .map_err(|e| CallError::Transport(e.to_string()))?;

    let status = resp.status();
    if !status.is_success() {
        let mut resp = resp;
        let mut body = Zeroizing::new(Vec::with_capacity(ERROR_BODY_MAX_BYTES));
        let mut truncated = false;
        let read = async {
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if take_capped(&mut body, &chunk, ERROR_BODY_MAX_BYTES) {
                            truncated = true;
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        truncated = true;
                        break;
                    }
                }
            }
        };
        if tokio::time::timeout(ERROR_BODY_WAIT, read).await.is_err() {
            truncated = true;
        }
        return Err(CallError::Status {
            code: status.as_u16(),
            body,
            truncated,
        });
    }

    // BOUNDED before it is a String. `Content-Length` is the provider's claim,
    // so it is checked first as a cheap refusal, and the accumulated body is
    // checked again as it arrives — a provider that lies about its length, or
    // sends none, must not be able to grow this without limit.
    if let Some(len) = resp.content_length() {
        if len as usize > max_body_bytes {
            return Err(CallError::Reply {
                error: ReplyError::Unacceptable(format!(
                    "provider declared a {len}-byte body over the {max_body_bytes}-byte cap"
                )),
                usage: None,
            });
        }
    }
    let mut resp = resp;
    let mut body = Zeroizing::new(Vec::with_capacity(max_body_bytes));
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CallError::Transport(e.to_string()))?
    {
        if take_capped(&mut body, &chunk, max_body_bytes) {
            return Err(CallError::Reply {
                error: ReplyError::Unacceptable(format!(
                    "provider body exceeded the {max_body_bytes}-byte cap"
                )),
                usage: None,
            });
        }
    }
    Ok(body)
}

/// Runs `call` on a runtime of its own, on a thread of its own. The runtime, and with it every
/// connection the call opened, is shut down before this returns or its drop completes.
async fn on_own_runtime<T: Send + 'static>(
    call: impl Future<Output = Result<T, CallError>> + Send + 'static,
) -> Result<T, CallError> {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (answer, answered) = tokio::sync::oneshot::channel();
    let thread = std::thread::Builder::new()
        .name("maknae-llm-call".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = answer.send(Err(CallError::Transport(e.to_string())));
                    return;
                }
            };
            let out = rt.block_on(async {
                tokio::select! {
                    biased;
                    _ = stopped => None,
                    out = call => Some(out),
                }
            });
            rt.shutdown_background();
            if let Some(out) = out {
                let _ = answer.send(out);
            }
        })
        .map_err(|e| CallError::Transport(e.to_string()))?;
    let owned = Owned {
        stop: Some(stop),
        thread: Some(thread),
    };
    let out = answered.await.unwrap_or_else(|_| {
        Err(CallError::Transport(
            "the provider call ended without an answer".into(),
        ))
    });
    drop(owned);
    out
}

struct Owned {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Owned {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::rcgen;
    use maknae_crypto::rustls;
    use std::io::{ErrorKind, Read};
    use std::net::TcpListener;
    use std::sync::{mpsc, Arc};

    const PROMPT_BYTES: usize = 12 * 1024 * 1024;

    #[derive(Debug)]
    struct Upload {
        content_length: usize,
        before_cut: usize,
        after_cut: usize,
        closed: bool,
        open_before_cut: Option<usize>,
        open_after_cut: Option<usize>,
    }

    enum Cut {
        Dropped,
        TimedOut,
    }

    struct Provider {
        url: String,
        port: u16,
        builder: reqwest::ClientBuilder,
        started: mpsc::Receiver<()>,
        go: mpsc::Sender<()>,
        upload: std::thread::JoinHandle<Upload>,
    }

    fn tls_pair() -> (Arc<rustls::ServerConfig>, reqwest::Certificate) {
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec![]).unwrap();
        leaf_params.subject_alt_names = vec![rcgen::SanType::IpAddress(
            std::net::Ipv4Addr::LOCALHOST.into(),
        )];
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf = leaf_params
            .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
            .unwrap();
        let cfg = maknae_crypto::tls::server_builder(&maknae_crypto::policy().unwrap().tls)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), ca.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let root = reqwest::Certificate::from_der(ca.der()).unwrap();
        (Arc::new(cfg), root)
    }

    fn provider(tls: bool) -> Provider {
        maknae_crypto::init().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (server, builder, scheme) = if tls {
            let (cfg, root) = tls_pair();
            let builder = reqwest::Client::builder().tls_certs_only([root]);
            (Some(cfg), builder, "https")
        } else {
            (None, reqwest::Client::builder(), "http")
        };
        let (started_tx, started) = mpsc::channel();
        let (go, go_rx) = mpsc::channel();
        let upload = std::thread::spawn(move || {
            let (tcp, _) = l.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut stream: Box<dyn Read> = match server {
                Some(cfg) => Box::new(rustls::StreamOwned::new(
                    rustls::ServerConnection::new(cfg).unwrap(),
                    tcp,
                )),
                None => Box::new(tcp),
            };
            read_cut_upload(&mut *stream, started_tx, go_rx)
        });
        Provider {
            url: format!("{scheme}://{addr}/v1/chat/completions"),
            port: addr.port(),
            builder,
            started,
            go,
            upload,
        }
    }

    fn read_cut_upload(
        s: &mut dyn Read,
        started: mpsc::Sender<()>,
        go: mpsc::Receiver<()>,
    ) -> Upload {
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        let (head_end, content_length) = loop {
            let n = s.read(&mut buf[..1024]).unwrap();
            assert_ne!(n, 0, "the client closed before sending its head");
            seen.extend_from_slice(&buf[..n]);
            if let Some(brk) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&seen[..brk]).to_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .expect("a content-length");
                break (brk + 4, len);
            }
        };
        while seen.len() < head_end + 1024 {
            let n = s.read(&mut buf[..1024]).unwrap();
            seen.extend_from_slice(&buf[..n]);
        }
        let before_cut = seen.len() - head_end;
        started.send(()).unwrap();
        go.recv_timeout(Duration::from_secs(60)).unwrap();
        let mut after_cut = 0;
        let closed = loop {
            if before_cut + after_cut >= content_length {
                break false;
            }
            match s.read(&mut buf) {
                Ok(0) => break true,
                Ok(n) => after_cut += n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    break false
                }
                Err(_) => break true,
            }
        };
        Upload {
            content_length,
            before_cut,
            after_cut,
            closed,
            open_before_cut: None,
            open_after_cut: None,
        }
    }

    fn big_request(content: &str) -> ChatRequest<'_> {
        ChatRequest {
            model: "m",
            messages: vec![crate::ChatMessage::user(maknae_proto::SecretText::from(
                Zeroizing::new(content.to_string()),
            ))],
            tools: vec![],
            tool_choice: None,
            reasoning_effort: None,
            max_completion_tokens: None,
            max_tokens: None,
            stream: false,
        }
    }

    static ONE_CALL_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Sockets in this process whose remote end is `port`; one already closed has no inode.
    #[cfg(target_os = "linux")]
    fn open_to(port: u16) -> usize {
        let port = format!(":{port:04X}");
        std::fs::read_to_string("/proc/self/net/tcp")
            .unwrap()
            .lines()
            .skip(1)
            .map(|row| row.split_whitespace().collect::<Vec<_>>())
            .filter(|cols| cols[2].ends_with(&port) && cols[9] != "0")
            .count()
    }

    #[cfg(target_os = "macos")]
    fn open_to(port: u16) -> usize {
        let out = std::process::Command::new("/usr/sbin/lsof")
            .args(["-a", "-nP", "-Fn", "-p", &std::process::id().to_string()])
            .arg(format!("-iTCP:{port}"))
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter(|l| l.ends_with(&format!("->127.0.0.1:{port}")))
            .count()
    }

    /// `sockets`, where the platform can count them, reports the sockets open to the provider.
    async fn cut_mid_upload(tls: bool, cut: Cut, sockets: Option<fn(u16) -> usize>) -> Upload {
        let _one = ONE_CALL_AT_A_TIME.lock().await;
        let p = provider(tls);
        let key = MaknaeSecret::new(Zeroizing::new("sk-test".to_string())).unwrap();
        let content = "x".repeat(PROMPT_BYTES);
        let req = big_request(&content);
        let started = p.started;
        let mut open_before_cut = None;
        match cut {
            Cut::Dropped => {
                let started = tokio::task::spawn_blocking(move || {
                    started.recv_timeout(Duration::from_secs(20))
                });
                let mut call = Box::pin(call(
                    p.builder,
                    &p.url,
                    &key,
                    &req,
                    &[],
                    Duration::from_secs(60),
                    1024,
                ));
                tokio::select! {
                    biased;
                    r = started => r.unwrap().expect("the provider read the start of the body"),
                    r = &mut call => panic!("the call ended before it was cut: {r:?}"),
                }
                open_before_cut = sockets.map(|count| count(p.port));
                let cutting = std::time::Instant::now();
                drop(call);
                assert!(
                    cutting.elapsed() < Duration::from_secs(5),
                    "the cut waited on the call"
                );
            }
            Cut::TimedOut => {
                let r = call(
                    p.builder,
                    &p.url,
                    &key,
                    &req,
                    &[],
                    Duration::from_secs(2),
                    1024,
                )
                .await;
                assert!(matches!(r, Err(CallError::Transport(_))), "{r:?}");
            }
        }
        let open_after_cut = sockets.map(|count| count(p.port));
        p.go.send(()).unwrap();
        let upload = p.upload;
        let mut upload = tokio::task::spawn_blocking(move || upload.join().unwrap())
            .await
            .unwrap();
        upload.open_before_cut = open_before_cut;
        upload.open_after_cut = open_after_cut;
        eprintln!(
            "tls={tls}: content-length {}, {} body bytes before the cut, {} after, closed={}, \
             sockets open before/after the cut {:?}/{:?}",
            upload.content_length,
            upload.before_cut,
            upload.after_cut,
            upload.closed,
            upload.open_before_cut,
            upload.open_after_cut
        );
        upload
    }

    /// macOS can leave the provider without a FIN for a socket closed with bytes unsent, so there
    /// only the count of this process's own sockets shows the close.
    fn assert_stopped(u: &Upload) {
        if cfg!(target_os = "linux") {
            assert!(u.closed, "the connection outlived its call: {u:?}");
        }
        assert!(
            u.before_cut + u.after_cut < u.content_length,
            "the whole body went after the cut: {u:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_call_closes_its_connection_before_the_rest_of_the_body_goes() {
        assert_stopped(&cut_mid_upload(false, Cut::Dropped, None).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_tls_call_closes_its_connection_before_the_rest_of_the_body_goes() {
        assert_stopped(&cut_mid_upload(true, Cut::Dropped, None).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_timed_out_call_closes_its_connection_before_the_rest_of_the_body_goes() {
        assert_stopped(&cut_mid_upload(false, Cut::TimedOut, None).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_timed_out_tls_call_closes_its_connection_before_the_rest_of_the_body_goes() {
        assert_stopped(&cut_mid_upload(true, Cut::TimedOut, None).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cut_or_timed_out_call_holds_no_socket_to_its_provider_when_it_ends() {
        for tls in [false, true] {
            let dropped = cut_mid_upload(tls, Cut::Dropped, Some(open_to)).await;
            assert_stopped(&dropped);
            assert_eq!(
                dropped.open_before_cut,
                Some(1),
                "the call held its connection until cut"
            );
            assert_eq!(
                dropped.open_after_cut,
                Some(0),
                "the dropped call's connection outlived it"
            );
            let timed_out = cut_mid_upload(tls, Cut::TimedOut, Some(open_to)).await;
            assert_stopped(&timed_out);
            assert_eq!(
                timed_out.open_after_cut,
                Some(0),
                "the timed-out call's connection outlived it"
            );
        }
    }
}
