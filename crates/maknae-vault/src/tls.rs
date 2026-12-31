//! The plane's rustls configurations: under the internal setting the `ControlTrust` carries,
//! anchored on the internal side's issuing CA alone, with no resumption. The private key never
//! leaves the crate: the `CertifiedKey` is built here from the `pub(crate)` key accessor.
use crate::peer_auth::SanIdentity;
use crate::resolver::PlaneCertResolver;
use crate::{ControlTrust, Crl, PeerAuth, PlaneClient, PlaneIdentity, SanRule, VaultError};
use maknae_crypto::assert_fips_provider;
use maknae_crypto::rustls::client::Resumption;
use maknae_crypto::rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
};
use maknae_crypto::rustls::server::NoServerSessionStorage;
use maknae_crypto::rustls::sign::CertifiedKey;
use maknae_crypto::rustls::{client, server, ClientConfig, ConfigBuilder, ServerConfig};
use maknae_crypto::tls::{
    client_cert_verifier_builder, server_cert_verifier_builder, ClientVerifierHandle, Policy,
    ServerVerifierBuilder, ServerVerifierHandle,
};
use std::sync::Arc;

pub(crate) fn pem_chain_to_der(
    id: &PlaneIdentity,
) -> Result<Vec<CertificateDer<'static>>, VaultError> {
    // leaf first, then the (single) issuing intermediate — presented chain [leaf, int].
    let mut out = Vec::new();
    for pem in std::iter::once(id.leaf_pem()).chain(id.chain_pem().iter().map(|s| s.as_str())) {
        let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .map_err(|_| VaultError::Pem("tls: malformed PEM in identity chain"))?;
        out.push(CertificateDer::from(parsed.contents));
        if out.len() == 2 {
            break; // leaf + one intermediate
        }
    }
    Ok(out)
}

fn revocation_list(crl: &Crl) -> Option<CertificateRevocationListDer<'static>> {
    crl.der()
        .map(|der| CertificateRevocationListDer::from(der.to_vec()))
}

fn server_verifier_over(
    builder: ServerVerifierBuilder,
    crl: &Crl,
    rule: SanRule,
) -> Result<Arc<ServerVerifierHandle>, VaultError> {
    builder
        .with_crls(revocation_list(crl))
        .with_peer_identity(Arc::new(SanIdentity(rule)))
        .build()
        .map_err(|e| VaultError::Handshake(format!("server verifier: {e}")))
}

pub(crate) fn certified_key_from_identity(
    id: &PlaneIdentity,
) -> Result<Arc<CertifiedKey>, VaultError> {
    let chain = pem_chain_to_der(id)?;
    let key = maknae_crypto::tls::load_private_key(
        &maknae_crypto::control_policy()?.tls,
        PrivateKeyDer::Pkcs8(id.key_der().to_vec().into()),
    )
    .map_err(|e| VaultError::Handshake(format!("load leaf key: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(chain, key)))
}

/// The server end of every plane socket: a `Certless` listener requests a certificate and admits
/// a client that presents none, so `peer_auth::decide` refuses one that does.
pub(crate) fn server_config(
    trust: &ControlTrust,
    auth: &PeerAuth,
    resolver: Arc<PlaneCertResolver>,
) -> Result<Arc<ServerConfig>, VaultError> {
    assert_fips_provider()?;
    let verifier = match auth {
        PeerAuth::Certless => client_verifier(trust, None)?,
        PeerAuth::PlaneLeaf { accept } => control_client_verifier(trust, accept.clone())?,
    };
    Ok(Arc::new(without_resumption(
        server_end(&trust.policy().tls, verifier)?.with_cert_resolver(resolver),
    )))
}

/// The verifier a listener checks a client's leaf with: `rule`'s name under `trust`.
pub(crate) fn control_client_verifier(
    trust: &ControlTrust,
    rule: SanRule,
) -> Result<Arc<ClientVerifierHandle>, VaultError> {
    client_verifier(trust, Some(rule))
}

fn client_verifier(
    trust: &ControlTrust,
    rule: Option<SanRule>,
) -> Result<Arc<ClientVerifierHandle>, VaultError> {
    let builder = client_cert_verifier_builder(trust.roots(), &trust.policy().tls)?
        .with_crls(revocation_list(&trust.crl()));
    let builder = match rule {
        None => builder.allow_unauthenticated(),
        Some(rule) => builder.with_peer_identity(Arc::new(SanIdentity(rule))),
    };
    builder
        .build()
        .map_err(|e| VaultError::Handshake(format!("client verifier: {e}")))
}

fn server_end(
    p: &Policy,
    verifier: Arc<ClientVerifierHandle>,
) -> Result<ConfigBuilder<ServerConfig, server::WantsServerCert>, VaultError> {
    Ok(match p.peer_certificate_rule {
        Some(_) => maknae_crypto::tls::strict_server_builder(p, verifier)?,
        None => maknae_crypto::tls::server_builder(p)?.with_client_cert_verifier(verifier),
    })
}

fn client_end(
    p: &Policy,
    verifier: Arc<ServerVerifierHandle>,
) -> Result<ConfigBuilder<ClientConfig, client::WantsClientCert>, VaultError> {
    Ok(match p.peer_certificate_rule {
        Some(_) => maknae_crypto::tls::strict_client_builder(p, verifier)?,
        None => maknae_crypto::tls::client_builder(p)?
            .dangerous()
            .with_custom_certificate_verifier(verifier),
    })
}

pub(crate) fn control_client_config(
    client: &PlaneClient,
    trust: &ControlTrust,
    accept: SanRule,
) -> Result<Arc<ClientConfig>, VaultError> {
    let id = client
        .current_identity()
        .ok_or_else(|| VaultError::Handshake("no minted identity".into()))?;
    let chain = pem_chain_to_der(&id)?;
    let key = PrivateKeyDer::Pkcs8(id.key_der().to_vec().into());
    control_client_config_with(trust, accept, chain, key)
}

pub(crate) fn control_client_config_with(
    trust: &ControlTrust,
    accept: SanRule,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, VaultError> {
    client_config_over(trust, accept, Some((chain, key)))
}

/// A dial that presents no certificate and verifies the server's leaf as `accept` names.
pub(crate) fn certless_client_config(
    trust: &ControlTrust,
    accept: SanRule,
) -> Result<Arc<ClientConfig>, VaultError> {
    client_config_over(trust, accept, None)
}

fn client_config_over(
    trust: &ControlTrust,
    accept: SanRule,
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>, VaultError> {
    assert_fips_provider()?;
    let builder = client_end(&trust.policy().tls, control_server_verifier(trust, accept)?)?;
    let mut config = match client_auth {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| VaultError::Handshake(format!("client auth cert: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    config.resumption = Resumption::disabled();
    config.kx_selector = maknae_crypto::tls::KEY_SHARES;
    Ok(Arc::new(config))
}

pub(crate) fn control_server_verifier(
    trust: &ControlTrust,
    accept: SanRule,
) -> Result<Arc<ServerVerifierHandle>, VaultError> {
    let builder = server_cert_verifier_builder(trust.roots(), &trust.policy().tls)?;
    server_verifier_over(builder, &trust.crl(), accept)
}

fn without_resumption(mut config: ServerConfig) -> ServerConfig {
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config
}
