use crate::web::WebPermitted;
use maknae_proto::{ProxyIdentityHex, SecretText};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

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
