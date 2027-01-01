//! The HTTP client every Vault client in this crate sends through (#240b).
//!
//! vaultrs 0.8.0 builds its own reqwest client from `VaultClientSettings` and
//! keeps reqwest's DEFAULTS where they matter most: redirects are followed
//! (ten of them), `https_only` is unset, and so is `no_proxy`. An HTTPS-to-HTTP
//! 307/308 from Vault or a reverse proxy in front of it — an HA node
//! advertising an `http://` `api_addr` is the ordinary case — would therefore
//! be followed, and a POST body resent: the AppRole login, SecretID included,
//! in plaintext. Found by codex review of #240b on the deputy's client; the
//! daemon's and enroll's clients had the same shape, so all three are built
//! here. `VaultClient.http` is a public field, and rustify rebuilds it from
//! any `reqwest::Client`, which is how the hardened one is installed.
//!
//! What this client states, rather than inherits: **no redirects** at all (a
//! redirect is a new destination), **HTTPS only** end to end, **no ambient
//! proxy**, the deployment's Vault CA as the ONLY trust anchor (a pin — the
//! system store is not consulted on this leg), the same hard timeout the three
//! constructors already applied, and no client identity.
//!
//! T3: constructs a network client. The two refusals it makes at construction
//! (a missing or malformed CA; a plaintext URL) are unit-tested; that a
//! redirect is not followed is stated by construction (`Policy::none()`),
//! since proving it needs a TLS server and reqwest exposes no getter.

use crate::VaultError;
use rustify::clients::reqwest::Client as HTTPClient;
use std::path::Path;
use std::time::Duration;
use vaultrs::client::VaultClient;

/// Build the hardened reqwest client. The CA file is read and parsed HERE, so
/// a missing or malformed anchor is a construction-time refusal that names the
/// path.
pub(crate) fn hardened_http_client(
    vault_ca: &Path,
    timeout: Duration,
) -> Result<reqwest::Client, VaultError> {
    hardened_http_client_from(vault_ca, &crate::read_storage(vault_ca)?, timeout)
}

/// [`hardened_http_client`] trusting `pem`, the bytes read from `vault_ca`.
pub(crate) fn hardened_http_client_from(
    vault_ca: &Path,
    pem: &[u8],
    timeout: Duration,
) -> Result<reqwest::Client, VaultError> {
    let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|e| VaultError::Io {
        path: vault_ca.to_path_buf(),
        source: std::io::Error::other(format!("Vault CA bundle did not parse: {e}")),
    })?;
    if certs.is_empty() {
        return Err(VaultError::Io {
            path: vault_ca.to_path_buf(),
            source: std::io::Error::other("no CERTIFICATE in the Vault CA bundle"),
        });
    }
    reqwest::Client::builder()
        .tls_backend_rustls()
        // PINNED: the deployment's Vault CA is the ONLY trust anchor for the
        // Vault leg. `maknae enroll` copies exactly that anchor for each plane,
        // so a certificate for the Vault hostname issued by any other CA —
        // public, corporate MITM, anything in the system store — is refused.
        // Round 7 of self-review: this was `tls_certs_merge` (system store plus
        // the CA) with a comment calling a pin "not expressible"; it is one
        // method call, and this is the deputy's most sensitive leg.
        .tls_certs_only(certs)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|e| VaultError::HttpClient(crate::error_chain(&e)))
}

/// Install the hardened client into a vaultrs `VaultClient` built from its
/// settings, keeping vaultrs's endpoint middleware (token, API version).
pub(crate) fn harden(
    client: &mut VaultClient,
    address: &str,
    vault_ca: &Path,
    timeout: Duration,
) -> Result<(), VaultError> {
    client.http = HTTPClient::new(address, hardened_http_client(vault_ca, timeout)?);
    Ok(())
}

/// [`harden`] trusting `pem`, the bytes read from `vault_ca`.
pub(crate) fn harden_from(
    client: &mut VaultClient,
    address: &str,
    vault_ca: &Path,
    pem: &[u8],
    timeout: Duration,
) -> Result<(), VaultError> {
    client.http = HTTPClient::new(address, hardened_http_client_from(vault_ca, pem, timeout)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_crypto::rcgen;

    fn tmp(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mv-http-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn self_signed_pem() -> String {
        let params = rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    /// A missing or malformed CA is refused at construction, naming the path.
    #[test]
    fn a_missing_or_malformed_ca_is_refused_at_construction() {
        maknae_crypto::init().unwrap();
        let d = tmp("ca");
        let absent = d.join("absent.crt");
        match hardened_http_client(&absent, std::time::Duration::from_secs(1)) {
            Err(e) => assert!(e.to_string().contains("absent.crt"), "{e}"),
            Ok(_) => panic!("an absent CA must refuse"),
        }
        let bad = d.join("bad.crt");
        std::fs::write(&bad, "not a pem").unwrap();
        assert!(hardened_http_client(&bad, std::time::Duration::from_secs(1)).is_err());
    }

    /// HTTPS only: a plaintext URL is refused by the CLIENT, before any
    /// connection — so a redirect chain that leaves HTTPS cannot be followed
    /// even in principle. (Redirects are also disabled outright; that half is
    /// asserted by construction — `Policy::none()` — since proving it needs a
    /// TLS server, and reqwest exposes no getter.)
    /// The four hardening calls, pinned at the source: this file is T3 and
    /// mutation-excluded, so nothing else holds `tls_certs_only` (once
    /// `tls_certs_merge`, the regression the comment above records),
    /// `redirect(none)`, `https_only(true)` and `no_proxy()` in place on the
    /// leg that carries the AppRole SecretID. Patterns composed at runtime so
    /// this test does not match itself.
    #[test]
    fn the_four_hardening_calls_are_present_and_the_merge_is_not() {
        let src = include_str!("http.rs");
        for call in [
            format!(".{}(certs)", "tls_certs_only"),
            format!(".{}(reqwest::redirect::Policy::none())", "redirect"),
            format!(".{}(true)", "https_only"),
            format!(".{}()", "no_proxy"),
        ] {
            assert!(src.contains(&call), "hardening call missing: {call}");
        }
        assert!(!src.contains(&format!(".{}(", "tls_certs_merge")));
    }

    #[test]
    fn a_plaintext_url_is_refused_by_the_client_itself() {
        maknae_crypto::init().unwrap();
        let d = tmp("https");
        let ca = d.join("ca.crt");
        std::fs::write(&ca, self_signed_pem()).unwrap();
        let c = hardened_http_client(&ca, std::time::Duration::from_secs(1)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let e = rt
            .block_on(c.get("http://127.0.0.1:1/v1/sys/health").send())
            .expect_err("http:// must be refused");
        // reqwest refuses an https_only violation as a BUILDER error before any
        // connection is attempted; a connect failure to the closed port would
        // be a different kind. The scheme text sits one level down the chain.
        assert!(
            e.is_builder() && !e.is_connect(),
            "not a scheme refusal: {e}"
        );
        let chain = {
            let mut src: Option<&dyn std::error::Error> = Some(&e);
            let mut out = String::new();
            while let Some(s) = src {
                out.push_str(&s.to_string().to_lowercase());
                src = s.source();
            }
            out
        };
        assert!(chain.contains("scheme"), "{chain}");
    }

    fn tls12_only() -> maknae_crypto::tls::Policy {
        use maknae_crypto::{CipherSuite as C, KxGroup as K, TlsSignatureScheme as S};
        let mut p = maknae_crypto::tls::Policy::default();
        p.versions = vec![maknae_crypto::TlsVersion::Tls12];
        p.cipher_suites = vec![
            C::Tls12EcdheEcdsaAes256GcmSha384,
            C::Tls12EcdheEcdsaAes128GcmSha256,
        ];
        p.kx_groups = vec![K::Secp384r1, K::Secp256r1];
        p.signature_schemes = vec![S::EcdsaNistp384Sha384, S::EcdsaNistp256Sha256];
        p.peer_certificate_rule = None;
        p
    }

    /// One HTTPS GET from the hardened client to an in-process server on `server`.
    /// Returns the client's result and the server's.
    fn get_against(
        name: &str,
        server: &maknae_crypto::tls::Policy,
    ) -> (Result<String, reqwest::Error>, Result<(), std::io::Error>) {
        use maknae_crypto::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        maknae_crypto::init().unwrap();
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

        let d = tmp(name);
        let ca_file = d.join("ca.crt");
        std::fs::write(&ca_file, ca.pem()).unwrap();
        let cfg = maknae_crypto::tls::server_builder(server)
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
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg));
        let client = hardened_http_client(&ca_file, Duration::from_secs(5)).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let served = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await?;
                let mut tls = acceptor.accept(tcp).await?;
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                tls.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                )
                .await?;
                tls.shutdown().await
            });
            let got = async {
                client
                    .get(format!("https://127.0.0.1:{port}/v1/sys/health"))
                    .send()
                    .await?
                    .text()
                    .await
            }
            .await;
            (got, served.await.unwrap())
        })
    }

    /// The external leg runs on the process default built from `preferred`: a
    /// server on that policy is reached, and a TLS 1.2-only server is refused
    /// in the handshake (ADR-0031 decision 4).
    #[test]
    fn the_hardened_client_speaks_tls13_only() {
        let (got, served) = get_against("tls13", &maknae_crypto::policy().unwrap().tls);
        assert_eq!(got.unwrap(), "ok");
        served.unwrap();

        let (got, served) = get_against("tls12", &tls12_only());
        let e = got.expect_err("a TLS 1.2-only server must be refused");
        assert!(e.is_connect(), "not a handshake failure: {e:?}");
        let server_err = served.expect_err("the server's TLS 1.2 handshake must fail");
        assert!(
            server_err
                .get_ref()
                .is_some_and(|i| i.is::<maknae_crypto::rustls::Error>()),
            "not a TLS-layer refusal: {server_err:?}"
        );
    }
}
