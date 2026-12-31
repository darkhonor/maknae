use maknae_crypto::rcgen;
use maknae_crypto::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub type Seen = (String, String);
type Logs = (
    Arc<Mutex<Vec<Seen>>>,
    Arc<Mutex<Vec<Seen>>>,
    Arc<Mutex<Vec<Received>>>,
);
type Route = dyn Fn(&str, &str) -> (u16, Vec<u8>) + Send + Sync;

pub struct StubVault {
    pub url: String,
    pub ca_pem: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    tokens: Arc<Mutex<Vec<Seen>>>,
    received: Arc<Mutex<Vec<Received>>>,
}

/// One request as the stub read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    pub method: String,
    pub path: String,
    /// Its `X-Vault-Namespace`, when it carried one.
    pub namespace: Option<String>,
    pub body: Vec<u8>,
}

fn preferred() -> maknae_crypto::tls::Policy {
    maknae_crypto::resolve_external(maknae_crypto::External::default())
        .unwrap()
        .tls
}

impl StubVault {
    /// Starts the server on its own thread. `route` maps a request to `(status, json body)`.
    pub fn start(route: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static) -> Self {
        Self::start_bytes(move |method, path| {
            let (status, body) = route(method, path);
            (status, body.into_bytes())
        })
    }

    /// As [`Self::start`], with a body of any bytes.
    pub fn start_bytes(
        route: impl Fn(&str, &str) -> (u16, Vec<u8>) + Send + Sync + 'static,
    ) -> Self {
        Self::serve(&rcgen::PKCS_ECDSA_P384_SHA384, preferred(), route)
    }

    /// As [`Self::start`], speaking TLS 1.2 and nothing later.
    pub fn start_tls12(
        route: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    ) -> Self {
        let mut tls12 = maknae_crypto::resolve_external(maknae_crypto::External {
            profile: maknae_crypto::ExternalProfile::Fips1403,
            refuse_256_bit_curves: false,
        })
        .unwrap()
        .tls;
        tls12.versions = vec![maknae_crypto::TlsVersion::Tls12];
        Self::serve(
            &rcgen::PKCS_ECDSA_P384_SHA384,
            tls12,
            move |method, path| {
                let (status, body) = route(method, path);
                (status, body.into_bytes())
            },
        )
    }

    /// As [`Self::start`], presenting a leaf whose key is `alg`'s.
    pub fn start_with_leaf(
        alg: &'static rcgen::SignatureAlgorithm,
        route: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    ) -> Self {
        Self::serve(alg, preferred(), move |method, path| {
            let (status, body) = route(method, path);
            (status, body.into_bytes())
        })
    }

    fn serve(
        leaf_alg: &'static rcgen::SignatureAlgorithm,
        server: maknae_crypto::tls::Policy,
        route: impl Fn(&str, &str) -> (u16, Vec<u8>) + Send + Sync + 'static,
    ) -> Self {
        maknae_crypto::init().expect("the FIPS provider installs");
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec![]).unwrap();
        leaf_params.subject_alt_names = vec![rcgen::SanType::IpAddress(
            std::net::Ipv4Addr::LOCALHOST.into(),
        )];
        let leaf_key = rcgen::KeyPair::generate_for(leaf_alg).unwrap();
        let leaf = leaf_params
            .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
            .unwrap();
        let cfg = maknae_crypto::tls::server_builder(&server)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(leaf.der().to_vec()),
                    CertificateDer::from(ca.der().to_vec()),
                ],
                PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = (
            Arc::clone(&seen),
            Arc::clone(&tokens),
            Arc::clone(&received),
        );
        let route = Arc::new(route);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let (acceptor, log, route) =
                        (acceptor.clone(), log.clone(), Arc::clone(&route));
                    tokio::spawn(async move {
                        let _ = serve(acceptor, tcp, &log, &*route).await;
                    });
                }
            });
        });
        Self {
            url,
            ca_pem: ca.pem(),
            seen,
            tokens,
            received,
        }
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// `(path, X-Vault-Token)` of each request that carried a token.
    pub fn tokens_seen(&self) -> Vec<Seen> {
        self.tokens.lock().unwrap().clone()
    }

    /// Every request, in the order the stub read them.
    pub fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

async fn serve(
    acceptor: tokio_rustls::TlsAcceptor,
    tcp: tokio::net::TcpStream,
    log: &Logs,
    route: &Route,
) -> std::io::Result<()> {
    let mut tls = acceptor.accept(tcp).await?;
    let mut req = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = tls.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        req.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&req[..head_end]).to_string();
    let wanted: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap_or(0))
        })
        .unwrap_or(0);
    while req.len() < head_end + wanted {
        let n = tls.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        req.extend_from_slice(&buf[..n]);
    }
    let mut first = head.lines().next().unwrap_or("").split(' ');
    let (method, path) = (
        first.next().unwrap_or("").to_string(),
        first.next().unwrap_or("").to_string(),
    );
    let header = |name: &str| {
        head.lines().find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_string())
        })
    };
    if let Some(token) = header("x-vault-token") {
        log.1.lock().unwrap().push((path.clone(), token));
    }
    log.2.lock().unwrap().push(Received {
        method: method.clone(),
        path: path.clone(),
        namespace: header("x-vault-namespace"),
        body: req[head_end..].to_vec(),
    });
    log.0.lock().unwrap().push((method.clone(), path.clone()));
    let (status, body) = route(&method, &path);
    let head = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(&[head.into_bytes(), body].concat()).await?;
    tls.shutdown().await
}
