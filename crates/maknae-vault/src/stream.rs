//! PlaneListener / PlaneConnector / AuthenticatedStream (Layer 2 + Layer 1 glue, T3). The
//! transport REPORTS the authenticated channel peer + captured peer-creds; it does NOT
//! decide uid policy or emit audit (Boundary A — those are the Stage-3 daemon's).
use crate::peer_auth::{decide, PeerAuthRefusal};
use crate::resolver::PlaneCertResolver;
use crate::{
    socket, tls, ChannelPeer, ControlTrust, Crl, PeerAuth, PlaneClient, SanRule, VaultError,
};
use maknae_io::peercred::{self, PeerCreds};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Why `PlaneListener::accept()` refused a connection — carries the SAME captured
/// `PeerCreds` the transport would have attached on success, so the (non-privileged)
/// transport can REPORT a rejection with identity attached without itself auditing it
/// (Boundary A — the Stage-3 daemon decides what to do with this).
#[derive(Debug, PartialEq, Eq)]
pub enum RejectReason {
    /// The TLS handshake failed for a reason not further distinguished below.
    Handshake,
    /// The handshake did not complete within the configured bound.
    HandshakeTimeout,
    /// The peer's leaf carried a plane URI-SAN other than the one expected (the T1
    /// `verify_uri_san` check — this crate's own decision, not rustls').
    WrongPlane,
    /// The peer's leaf was expired / not yet valid.
    ExpiredOrInvalidCert,
    /// The peer's chain did not validate against the anchored issuing CA (unknown issuer, bad
    /// signature, revoked).
    ChainOrCa,
    /// The peer presented a certificate on a channel class that requests none.
    UnexpectedClientCert,
    /// Kernel peer-credential capture failed — the connection is refused before any
    /// identity is known (fail-closed; mirrors `VaultError::PeerCred`).
    PeerCredCapture,
    /// The raw accept on the listening socket itself failed (no peer connected yet, so no
    /// creds exist to capture).
    Io,
    /// Bytes arrived from a process other than the one that connected (Linux
    /// `SCM_CREDENTIALS` disagreed with `SO_PEERCRED`, or were absent).
    SenderMismatch,
    /// A certificate in the peer's verified chain is outside the listener's profile, or the
    /// peer's leaf key is not ML-DSA-87.
    PeerCertificate,
    /// A member admits only the kernel: the leaf, the uid or the SELinux domain was not its.
    NotTheKernel,
    /// The kernel admits a member's server end only by role, uid and root-owned socket path.
    NotTheMember,
}

/// A refused `accept()` — carries whatever `PeerCreds` were captured before the failure
/// (`Some` in the common case: creds are captured before the TLS handshake even starts) so
/// the daemon can audit WHO was rejected and WHY. The transport reports; it never audits.
#[derive(Debug)]
pub struct AcceptRejection {
    pub peer_creds: Option<PeerCreds>,
    pub reason: RejectReason,
}

/// Classify a failed `TlsAcceptor::accept()` outcome. tokio-rustls wraps the underlying
/// `maknae_crypto::rustls::Error` as the io::Error's source (`io::Error::new(InvalidData, rustls_err)`), so
/// downcast to it when present. `maknae_crypto::rustls::Error` and `CertificateError` are `#[non_exhaustive]`
/// — an unmatched variant falls back to `Handshake` per the brief (WrongPlane is preserved
/// exactly because that's OUR OWN `SanIdentity` rejection, tagged by `PLANE_URI_SAN_PREFIX`).
fn classify_handshake_error(e: &std::io::Error) -> RejectReason {
    let Some(rustls_err) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<maknae_crypto::rustls::Error>())
    else {
        return RejectReason::Handshake;
    };
    match rustls_err {
        maknae_crypto::rustls::Error::General(msg)
            if msg.starts_with(crate::peer_auth::PLANE_URI_SAN_PREFIX) =>
        {
            RejectReason::WrongPlane
        }
        err if peer_certificate_refusal(err).is_some() => RejectReason::PeerCertificate,
        maknae_crypto::rustls::Error::InvalidCertificate(cert_err) => match cert_err {
            maknae_crypto::rustls::CertificateError::Expired
            | maknae_crypto::rustls::CertificateError::ExpiredContext { .. }
            | maknae_crypto::rustls::CertificateError::NotValidYet
            | maknae_crypto::rustls::CertificateError::NotValidYetContext { .. } => {
                RejectReason::ExpiredOrInvalidCert
            }
            maknae_crypto::rustls::CertificateError::UnknownIssuer
            | maknae_crypto::rustls::CertificateError::BadSignature
            | maknae_crypto::rustls::CertificateError::Revoked
            | maknae_crypto::rustls::CertificateError::UnknownRevocationStatus
            | maknae_crypto::rustls::CertificateError::ExpiredRevocationList
            | maknae_crypto::rustls::CertificateError::ExpiredRevocationListContext { .. } => {
                RejectReason::ChainOrCa
            }
            _ => RejectReason::Handshake,
        },
        _ => RejectReason::Handshake,
    }
}

fn peer_certificate_refusal(e: &maknae_crypto::rustls::Error) -> Option<String> {
    match e {
        maknae_crypto::rustls::Error::InvalidCertificate(
            maknae_crypto::rustls::CertificateError::Other(other),
        ) => other
            .0
            .downcast_ref::<maknae_crypto::TlsError>()
            .filter(|t| matches!(t, maknae_crypto::TlsError::PeerCertificate { .. }))
            .map(ToString::to_string),
        maknae_crypto::rustls::Error::General(msg)
            if msg.starts_with(crate::peer_auth::PLANE_LEAF_KEY_PREFIX) =>
        {
            Some(msg.clone())
        }
        _ => None,
    }
}

fn connect_error(e: std::io::Error) -> VaultError {
    let refusal = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<maknae_crypto::rustls::Error>())
        .and_then(peer_certificate_refusal);
    match refusal {
        Some(t) => VaultError::PeerCertificate(t),
        None => VaultError::Handshake(e.to_string()),
    }
}

pub(crate) async fn connect_tls<IO>(
    cfg: Arc<maknae_crypto::rustls::ClientConfig>,
    io: IO,
) -> Result<tokio_rustls::client::TlsStream<IO>, VaultError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let name = maknae_crypto::rustls::pki_types::ServerName::try_from("maknae.invalid")
        .map_err(|e| VaultError::Handshake(format!("placeholder server name: {e}")))?;
    TlsConnector::from(cfg)
        .connect(name, io)
        .await
        .map_err(connect_error)
}

enum TlsStream {
    Server(tokio_rustls::server::TlsStream<maknae_plane::FdCollector>),
    Client(tokio_rustls::client::TlsStream<maknae_plane::FdSender>),
}

/// A raw-accepted plane connection: the bare UDS stream plus the `PeerCreds` captured
/// (fast syscalls) BEFORE any TLS handshake. Produced by [`PlaneListener::accept_raw`],
/// consumed by [`PlaneListener::finish_handshake`]. This split lets the daemon's accept
/// loop take the socket promptly and run the bounded TLS handshake per-connection under
/// its concurrency semaphore — so a client that stalls the handshake cannot serialize
/// acceptance and starve the loop (anti-DoS, spec §6a/§10). Opaque on purpose: the raw
/// `tokio::net::UnixStream` never crosses into the kernel crate (which does not link
/// tokio's `net` feature); the kernel only names this wrapper.
pub struct RawPlaneConn(tokio::net::UnixStream, Option<String>);

impl RawPlaneConn {
    #[cfg(test)]
    pub(crate) fn context(&self) -> Option<&str> {
        self.1.as_deref()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn stream(&self) -> &tokio::net::UnixStream {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn with_context_for_test(mut self, context: Option<String>) -> Self {
        self.1 = context;
        self
    }
}

type CrlChange = Pin<Box<dyn Future<Output = watch::Receiver<u64>> + Send + Sync>>;

fn next_change(mut changed: watch::Receiver<u64>) -> CrlChange {
    Box::pin(async move {
        let _ = changed.changed().await;
        changed
    })
}

fn wake_on(change: &mut CrlChange, cx: &mut Context<'_>) {
    while let Poll::Ready(changed) = change.as_mut().poll(cx) {
        *change = next_change(changed);
    }
}

struct Revocation {
    crl: Arc<Crl>,
    read: CrlChange,
    write: CrlChange,
    refused: bool,
}

impl Revocation {
    fn of(crl: Arc<Crl>) -> Self {
        let (read, write) = (next_change(crl.changed()), next_change(crl.changed()));
        Self {
            crl,
            read,
            write,
            refused: false,
        }
    }

    /// Latches when the stream first sees the list name its peer.
    fn refuses(&mut self, peer: &ChannelPeer) -> bool {
        self.refused |= leaf_serial(peer).is_some_and(|serial| self.crl.lists(serial));
        self.refused
    }
}

fn leaf_serial(peer: &ChannelPeer) -> Option<&[u8]> {
    match peer {
        ChannelPeer::Certless => None,
        ChannelPeer::Certified { serial, .. } | ChannelPeer::Agent { serial, .. } => Some(serial),
    }
}

fn aborted() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "the CRL lists the peer's leaf",
    )
}

/// A connected plane channel, authenticated as its channel class requires. Once the trust's CRL
/// lists the peer's leaf, every read, write and flush fails with `ConnectionAborted`.
pub struct AuthenticatedStream {
    inner: TlsStream,
    peer: ChannelPeer,
    revocation: Revocation,
    peer_creds: PeerCreds,
    peer_context: Option<String>,
    delegated: maknae_io::DelegatedFds,
    sender_verdict: maknae_plane::SenderVerdict,
    /// Present only on a CLIENT stream: the handle for arming the descriptor the next
    /// request carries. `None` server-side — delegation is one-directional.
    armer: Option<maknae_plane::FdArmer>,
}

impl AuthenticatedStream {
    pub fn peer(&self) -> &ChannelPeer {
        &self.peer
    }
    /// Kernel-captured peer credentials — the daemon polices `uid`.
    pub fn peer_creds(&self) -> &PeerCreds {
        &self.peer_creds
    }

    /// The peer's SELinux context; `None` where SELinux is absent.
    pub fn peer_context(&self) -> Option<&str> {
        self.peer_context.as_deref()
    }

    /// Descriptors this peer delegated over `SCM_RIGHTS`, collected BENEATH the TLS
    /// layer (ADR-0009). Empty on a client-side stream: delegation is one-directional.
    pub fn delegated(&self) -> maknae_io::DelegatedFds {
        self.delegated.clone()
    }

    /// Arm the descriptor the next request will carry (ADR-0009, client side).
    ///
    /// Available only on a connected CLIENT stream, and only AFTER the handshake —
    /// which is exactly when this is reachable, since the handshake produces the
    /// stream. Arming earlier would have let the handshake's own writes consume it.
    pub fn armer(&self) -> Option<maknae_plane::FdArmer> {
        self.armer.clone()
    }

    /// Whether a read on this connection was refused for its sender.
    pub fn sender_verdict(&self) -> maknae_plane::SenderVerdict {
        self.sender_verdict.clone()
    }

    /// This connection's RFC 8446 exporter value under the issue label: the same on both ends,
    /// and on no other connection.
    pub fn channel_binding(&self) -> Result<[u8; crate::BINDING_LEN], VaultError> {
        let out = [0u8; crate::BINDING_LEN];
        let exported = match &self.inner {
            TlsStream::Server(s) => {
                s.get_ref()
                    .1
                    .export_keying_material(out, crate::issue::BINDING_LABEL, None)
            }
            TlsStream::Client(s) => {
                s.get_ref()
                    .1
                    .export_keying_material(out, crate::issue::BINDING_LABEL, None)
            }
        };
        exported.map_err(|e| VaultError::Handshake(format!("channel binding: {e}")))
    }

    #[cfg(test)]
    pub(crate) fn negotiated_for_test(
        &self,
    ) -> (
        Option<maknae_crypto::rustls::NamedGroup>,
        Option<maknae_crypto::rustls::CipherSuite>,
    ) {
        let (group, suite) = match &self.inner {
            TlsStream::Server(s) => (
                s.get_ref().1.negotiated_key_exchange_group(),
                s.get_ref().1.negotiated_cipher_suite(),
            ),
            TlsStream::Client(s) => (
                s.get_ref().1.negotiated_key_exchange_group(),
                s.get_ref().1.negotiated_cipher_suite(),
            ),
        };
        (group.map(|g| g.name()), suite.map(|s| s.suite()))
    }

    fn read_refused(&mut self, cx: &mut Context<'_>) -> bool {
        wake_on(&mut self.revocation.read, cx);
        self.revocation.refuses(&self.peer)
    }

    fn write_refused(&mut self, cx: &mut Context<'_>) -> bool {
        wake_on(&mut self.revocation.write, cx);
        self.revocation.refuses(&self.peer)
    }
}

impl AsyncRead for AuthenticatedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_refused(cx) {
            return Poll::Ready(Err(aborted()));
        }
        match &mut self.inner {
            TlsStream::Server(s) => Pin::new(s).poll_read(cx, buf),
            TlsStream::Client(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for AuthenticatedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_refused(cx) {
            return Poll::Ready(Err(aborted()));
        }
        match &mut self.inner {
            TlsStream::Server(s) => Pin::new(s).poll_write(cx, b),
            TlsStream::Client(s) => Pin::new(s).poll_write(cx, b),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.write_refused(cx) {
            return Poll::Ready(Err(aborted()));
        }
        match &mut self.inner {
            TlsStream::Server(s) => Pin::new(s).poll_flush(cx),
            TlsStream::Client(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.inner {
            TlsStream::Server(s) => Pin::new(s).poll_shutdown(cx),
            TlsStream::Client(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// The one cert sink a `PlaneClient` backs, shared by every listener built over it.
pub struct ServerIdentity {
    resolver: Arc<PlaneCertResolver>,
    _sink_guard: crate::client::CertSinkGuard,
}

#[cfg(any(test, feature = "test-support"))]
impl ServerIdentity {
    pub(crate) fn over_resolver_for_test(resolver: Arc<PlaneCertResolver>) -> Arc<Self> {
        let sink_guard = crate::client::CertSinkGuard::detached(resolver.slot());
        Arc::new(Self {
            resolver,
            _sink_guard: sink_guard,
        })
    }

    /// A server identity over a test leaf, `TestCa::leaf_der`'s chain and PKCS#8 key.
    pub fn from_leaf_for_test(
        chain: Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
        key: Vec<u8>,
    ) -> Arc<Self> {
        let key = maknae_crypto::tls::load_private_key(
            &maknae_crypto::control_policy()
                .expect("the crypto policy")
                .tls,
            maknae_crypto::rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
        )
        .expect("a test key");
        let resolver = Arc::new(PlaneCertResolver::new_empty());
        resolver.slot().store(Some(Arc::new(
            maknae_crypto::rustls::sign::CertifiedKey::new(chain, key),
        )));
        Self::over_resolver_for_test(resolver)
    }
}

impl ServerIdentity {
    /// Attach this client's live leaf as the server certificate. A `PlaneClient` backs at
    /// most one `ServerIdentity`; a second attach returns `VaultError::SocketBind`.
    pub fn attach(client: &PlaneClient) -> Result<Arc<Self>, VaultError> {
        let resolver = Arc::new(PlaneCertResolver::new_empty());
        let sink_guard = client.attach_cert_sink(resolver.slot())?;
        Ok(Arc::new(Self {
            resolver,
            _sink_guard: sink_guard,
        }))
    }

    pub(crate) fn acceptor(
        &self,
        trust: &ControlTrust,
        auth: &PeerAuth,
    ) -> Result<TlsAcceptor, VaultError> {
        acceptor_over(&self.resolver, trust, auth)
    }
}

fn acceptor_over(
    resolver: &Arc<PlaneCertResolver>,
    trust: &ControlTrust,
    auth: &PeerAuth,
) -> Result<TlsAcceptor, VaultError> {
    tls::server_config(trust, auth, Arc::clone(resolver)).map(TlsAcceptor::from)
}

/// Daemon (server) side.
pub struct PlaneListener {
    listener: tokio::net::UnixListener,
    trust: Arc<ControlTrust>,
    auth: PeerAuth,
    /// The bound pathname socket, unlinked on drop; `None` for a socket the init system owns.
    path: Option<std::path::PathBuf>,
    identity: Arc<ServerIdentity>,
}

impl Drop for PlaneListener {
    fn drop(&mut self) {
        // Remove the pathname socket so a retired listener leaves no stale endpoint behind
        // (best-effort — bind_listener's stale-socket detection would also reclaim it).
        if let Some(path) = &self.path {
            #[expect(
                clippy::disallowed_methods,
                reason = "Unix-domain socket lifecycle belongs to transport (#66), not storage I/O"
            )]
            let _ = std::fs::remove_file(path);
        }
    }
}

impl PlaneListener {
    /// Bind a listener open to `access`, presenting `identity`'s live leaf and authenticating
    /// the peer as `auth` requires, under `trust`'s internal setting and anchored on its issuer.
    ///
    /// `SocketAccess::Group(Some(gid))` group-owns the bound socket's pathname (codex round-7
    /// P1) so the 0660 mode actually gates on that group rather than the daemon process's
    /// PRIMARY group — see `socket::bind_listener`. The caller is expected to resolve the
    /// `maknae` gid and fail closed if it can't; `Group(None)` skips group-owning.
    ///
    /// **Must be called from within a Tokio runtime** (it binds a `UnixListener`, which
    /// registers with the reactor and panics otherwise).
    pub fn bind(
        path: &Path,
        identity: Arc<ServerIdentity>,
        trust: Arc<ControlTrust>,
        auth: &PeerAuth,
        access: socket::SocketAccess,
    ) -> Result<Self, VaultError> {
        identity.acceptor(&trust, auth)?;
        let listener = socket::bind_listener(path, access)?;
        Ok(Self {
            listener,
            trust,
            auth: auth.clone(),
            path: Some(path.to_path_buf()),
            identity,
        })
    }

    /// The control plane's listener over a socket the init system created and passed (`LISTEN_FDS`):
    /// the pathname stays systemd's, so dropping this unlinks nothing. Refuses a descriptor that is
    /// not a listening Unix stream socket. Must be called from within a Tokio runtime.
    pub fn control_from_inherited(
        fd: std::os::fd::OwnedFd,
        identity: Arc<ServerIdentity>,
        trust: Arc<ControlTrust>,
        accept: SanRule,
    ) -> Result<Self, VaultError> {
        let refuse = |why: String| VaultError::SocketBind(format!("inherited socket: {why}"));
        let std_listener = std::os::unix::net::UnixListener::from(fd);
        std_listener
            .local_addr()
            .map_err(|_| refuse("not a Unix socket".into()))?;
        if !maknae_io::peer_identity::socket_is_stream(&std_listener)
            .map_err(|e| refuse(e.to_string()))?
        {
            return Err(refuse("not a stream socket".into()));
        }
        if !maknae_io::peer_identity::socket_listening(&std_listener)
            .map_err(|e| refuse(e.to_string()))?
        {
            return Err(refuse("not listening".into()));
        }
        #[cfg(target_os = "linux")]
        nix::sys::socket::setsockopt(&std_listener, nix::sys::socket::sockopt::PassCred, &true)
            .map_err(|e| refuse(format!("SO_PASSCRED: {e}")))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| refuse(e.to_string()))?;
        let listener =
            tokio::net::UnixListener::from_std(std_listener).map_err(|e| refuse(e.to_string()))?;
        let auth = PeerAuth::PlaneLeaf { accept };
        identity.acceptor(&trust, &auth)?;
        Ok(Self {
            listener,
            trust,
            auth,
            path: None,
            identity,
        })
    }

    /// Prompt half of accept (anti-DoS): do ONLY the `UnixListener::accept()` +
    /// `SO_PEERCRED`/`LOCAL_PEERCRED` capture — both fast syscalls — and return the raw
    /// stream with its peer-creds. NO TLS handshake happens here, so this cannot be stalled
    /// by a slow peer: the daemon's accept loop stays free to accept the next connection
    /// while the (bounded) handshake runs elsewhere, under the concurrency semaphore. Never
    /// `?` in the loop: see [`RawAcceptError`].
    pub async fn accept_raw(&self) -> Result<(RawPlaneConn, PeerCreds), RawAcceptError> {
        accept_raw_on(&self.listener).await
    }

    pub fn peer_auth(&self) -> &PeerAuth {
        &self.auth
    }

    /// Bounded half of accept (anti-DoS): complete the TLS server handshake within
    /// `handshake_timeout`, authenticate the peer as the listener's `PeerAuth` requires,
    /// and report it.
    /// Fail-closed on any error — but the returned `AcceptRejection` carries the `PeerCreds`
    /// captured by `accept_raw` (before the handshake started) so the daemon can audit WHO
    /// was rejected and WHY; a timeout is `HandshakeTimeout`. The transport only REPORTS
    /// this; it never audits (Boundary A). Run this per-connection under the accept loop's
    /// semaphore: a stalled handshake then occupies ONE permit for at most
    /// `handshake_timeout`, never the accept loop itself.
    pub async fn finish_handshake(
        &self,
        raw: RawPlaneConn,
        peer_creds: PeerCreds,
        handshake_timeout: Duration,
    ) -> Result<AuthenticatedStream, AcceptRejection> {
        finish_handshake_on(
            &self.identity.resolver,
            &self.trust,
            &self.auth,
            raw,
            peer_creds,
            handshake_timeout,
        )
        .await
    }
}

/// The prompt raw-accept, factored out of the `PlaneListener` method so tests can drive it
/// against a bare `UnixListener` (peer-creds need a real socket; `PlaneListener` itself
/// additionally requires a live `PlaneClient` cert-sink attachment not needed here). A
/// peer we cannot identify cannot be policed: the socket is dropped.
pub(crate) async fn accept_raw_on(
    listener: &tokio::net::UnixListener,
) -> Result<(RawPlaneConn, PeerCreds), RawAcceptError> {
    accept_raw_with(listener, |raw| {
        maknae_io::peer_identity::peer_security_context(raw)
    })
    .await
}

pub(crate) async fn accept_raw_with(
    listener: &tokio::net::UnixListener,
    read_context: impl FnOnce(&tokio::net::UnixStream) -> std::io::Result<Option<String>>,
) -> Result<(RawPlaneConn, PeerCreds), RawAcceptError> {
    let (raw, _addr) = listener.accept().await.map_err(RawAcceptError::Accept)?;
    // Capture peer-creds BEFORE the handshake — so they're available to report even on a
    // handshake/SAN failure (the whole point of `AcceptRejection`).
    let peer_creds =
        peercred::capture(&raw).map_err(|e| RawAcceptError::PeerCreds(e.to_string()))?;
    let context = read_context(&raw).map_err(|e| RawAcceptError::PeerContext(e.to_string()))?;
    Ok((RawPlaneConn(raw, context), peer_creds))
}

/// Why a raw accept produced no connection: the syscall itself, or a peer
/// whose credentials could not be captured (#265 A4 — the second is audited).
#[derive(Debug)]
pub enum RawAcceptError {
    Accept(std::io::Error),
    PeerCreds(String),
    PeerContext(String),
}

impl std::fmt::Display for RawAcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RawAcceptError::Accept(e) => write!(f, "accept: {e}"),
            RawAcceptError::PeerCreds(e) => write!(f, "peer credentials: {e}"),
            RawAcceptError::PeerContext(e) => write!(f, "peer security context: {e}"),
        }
    }
}

/// The bounded handshake half, factored out for the same testability reason as
/// `accept_raw_on`. Consumes the raw stream + its captured creds and produces the
/// authenticated stream (or an `AcceptRejection` carrying those creds).
pub(crate) async fn finish_handshake_on(
    resolver: &Arc<PlaneCertResolver>,
    trust: &Arc<ControlTrust>,
    auth: &PeerAuth,
    raw: RawPlaneConn,
    peer_creds: PeerCreds,
    handshake_timeout: Duration,
) -> Result<AuthenticatedStream, AcceptRejection> {
    let refuse = |peer_creds, reason| AcceptRejection {
        peer_creds: Some(peer_creds),
        reason,
    };
    let Ok(acceptor) = acceptor_over(resolver, trust, auth) else {
        return Err(refuse(peer_creds, RejectReason::Handshake));
    };
    let Ok(expected) = expected_sender(&peer_creds) else {
        return Err(refuse(peer_creds, RejectReason::PeerCredCapture));
    };
    // Interposed BEFORE the acceptor: rustls reads through this, and tokio's own
    // `read(2)` path would destroy every attached descriptor with no error at all.
    let RawPlaneConn(raw, peer_context) = raw;
    let collector =
        maknae_plane::FdCollector::new(raw, maknae_io::DELEGATED_FDS_PER_CONNECTION, expected);
    let delegated = collector.delegated();
    let sender_verdict = collector.sender_verdict();
    let failed = |reason| {
        if sender_verdict.mismatched() {
            RejectReason::SenderMismatch
        } else {
            reason
        }
    };
    let tls = match tokio::time::timeout(handshake_timeout, acceptor.accept(collector)).await {
        Err(_elapsed) => return Err(refuse(peer_creds, failed(RejectReason::HandshakeTimeout))),
        Ok(Err(e)) => return Err(refuse(peer_creds, failed(classify_handshake_error(&e)))),
        Ok(Ok(tls)) => tls,
    };
    let reason = match decide(auth, tls.get_ref().1.peer_certificates()) {
        Ok(peer) => {
            return Ok(AuthenticatedStream {
                inner: TlsStream::Server(tls),
                peer,
                revocation: Revocation::of(trust.crl()),
                peer_creds,
                peer_context,
                delegated,
                sender_verdict,
                // Server-side: nothing to arm. The daemon never delegates outward.
                armer: None,
            });
        }
        Err(PeerAuthRefusal::UnexpectedClientCert) => RejectReason::UnexpectedClientCert,
        Err(PeerAuthRefusal::NoClientCert) => RejectReason::Handshake,
        Err(PeerAuthRefusal::San(_)) => RejectReason::WrongPlane,
    };
    Err(refuse(peer_creds, reason))
}

/// The sender every read on a server connection must come from. Linux binds the
/// connecting pid and uid; a connection with no pid is refused (`Err`). Other
/// platforms carry no per-message credentials.
#[cfg(target_os = "linux")]
fn expected_sender(creds: &PeerCreds) -> Result<Option<maknae_plane::ExpectedSender>, ()> {
    let pid = creds.pid.and_then(|p| i32::try_from(p).ok()).ok_or(())?;
    Ok(Some(maknae_plane::ExpectedSender {
        pid,
        uid: creds.uid,
    }))
}

#[cfg(not(target_os = "linux"))]
fn expected_sender(_creds: &PeerCreds) -> Result<Option<maknae_plane::ExpectedSender>, ()> {
    Ok(None)
}

/// Client side.
pub struct PlaneConnector;

impl PlaneConnector {
    /// Connect presenting no certificate, under `trust`'s internal setting: the server's leaf
    /// verified against `trust`'s issuer alone and its plane SAN against `expect`.
    pub async fn connect_certless(
        path: &Path,
        trust: &Arc<ControlTrust>,
        expect: SanRule,
    ) -> Result<AuthenticatedStream, VaultError> {
        let cfg = tls::certless_client_config(trust, expect.clone())?;
        Self::connect_over(path, cfg, expect, trust.crl(), |_| Ok(None)).await
    }

    /// Connect presenting `client`'s leaf, under `trust`'s internal setting: the server's leaf
    /// verified against `trust`'s issuer alone and its plane SAN against `expect`.
    pub async fn connect_control(
        path: &Path,
        client: &PlaneClient,
        trust: &Arc<ControlTrust>,
        expect: SanRule,
    ) -> Result<AuthenticatedStream, VaultError> {
        let cfg = tls::control_client_config(client, trust, expect.clone())?;
        Self::connect_over(path, cfg, expect, trust.crl(), read_peer_context).await
    }

    /// [`Self::connect_control`] presenting a test leaf, `TestCa::leaf_der`'s chain and key.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn connect_control_as_for_test(
        path: &Path,
        chain: Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
        key: Vec<u8>,
        trust: &Arc<ControlTrust>,
        expect: SanRule,
    ) -> Result<AuthenticatedStream, VaultError> {
        let key = maknae_crypto::rustls::pki_types::PrivateKeyDer::Pkcs8(key.into());
        let cfg = tls::control_client_config_with(trust, expect.clone(), chain, key)?;
        Self::connect_over(path, cfg, expect, trust.crl(), read_peer_context).await
    }

    pub(crate) async fn connect_over(
        path: &Path,
        cfg: Arc<maknae_crypto::rustls::ClientConfig>,
        accept: SanRule,
        crl: Arc<Crl>,
        read_context: impl FnOnce(&tokio::net::UnixStream) -> std::io::Result<Option<String>>,
    ) -> Result<AuthenticatedStream, VaultError> {
        let server = PeerAuth::PlaneLeaf { accept };
        let raw = socket::connect(path).await?;
        let peer_creds =
            peercred::capture(&raw).map_err(|e| VaultError::PeerCred(e.to_string()))?;
        let peer_context = read_context(&raw).map_err(|e| VaultError::PeerCred(e.to_string()))?;
        // Interposed BEFORE the connector, for the same reason the collector sits
        // beneath the acceptor: SCM_RIGHTS is ancillary data on the raw socket and
        // rustls can neither carry it nor see it.
        let sender = maknae_plane::FdSender::new(raw);
        let armer = sender.armer();
        let tls = connect_tls(cfg, sender).await?;
        let peer = decide(&server, tls.get_ref().1.peer_certificates()).map_err(|r| match r {
            PeerAuthRefusal::San(e) => VaultError::PeerIdentity(e),
            PeerAuthRefusal::NoClientCert | PeerAuthRefusal::UnexpectedClientCert => {
                VaultError::Handshake("daemon presented no plane leaf".into())
            }
        })?;
        Ok(AuthenticatedStream {
            inner: TlsStream::Client(tls),
            peer,
            revocation: Revocation::of(crl),
            peer_creds,
            peer_context,
            // Cap 0, not merely empty: delegation is one-directional (subject to
            // daemon), so a CLIENT-side stream can never legitimately receive a
            // descriptor. A queue that cannot hold one says so structurally.
            delegated: maknae_io::DelegatedFds::new(0),
            sender_verdict: maknae_plane::SenderVerdict::default(),
            armer: Some(armer),
        })
    }
}

pub(crate) fn read_peer_context(raw: &tokio::net::UnixStream) -> std::io::Result<Option<String>> {
    maknae_io::peer_identity::peer_security_context(raw)
}

/// Compose the two halves into a single accept, for the in-crate transport tests. A raw-accept or
/// peer-cred failure maps to `RejectReason::Io` (no creds captured yet).
#[cfg(test)]
pub(crate) async fn accept_on(
    listener: &tokio::net::UnixListener,
    resolver: &Arc<PlaneCertResolver>,
    trust: &Arc<ControlTrust>,
    auth: &PeerAuth,
    handshake_timeout: Duration,
) -> Result<AuthenticatedStream, AcceptRejection> {
    let (raw, peer_creds) = accept_raw_on(listener).await.map_err(|_| AcceptRejection {
        peer_creds: None,
        reason: RejectReason::Io,
    })?;
    finish_handshake_on(resolver, trust, auth, raw, peer_creds, handshake_timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_crypto::rustls::Error;

    fn wrapped(e: Error) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    }

    #[test]
    fn a_general_error_without_the_leaf_key_prefix_is_no_peer_certificate_refusal() {
        let other = || Error::General("sentinel-general-refusal".into());
        assert_eq!(peer_certificate_refusal(&other()), None);
        assert_eq!(
            classify_handshake_error(&wrapped(other())),
            RejectReason::Handshake
        );
        assert!(matches!(
            connect_error(wrapped(other())),
            VaultError::Handshake(m) if m.contains("sentinel-general-refusal")
        ));
        let keyed = format!(
            "{}: sentinel-leaf-key",
            crate::peer_auth::PLANE_LEAF_KEY_PREFIX
        );
        assert_eq!(
            peer_certificate_refusal(&Error::General(keyed.clone())),
            Some(keyed)
        );
    }
}
