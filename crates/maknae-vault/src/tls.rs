//! FIPS-pinned rustls config builders (Layer 1, T3). `server_config` and `client_config`
//! assert the aws-lc-rs FIPS provider first (fail-closed); every builder starts from
//! `maknae_crypto::tls`, so no ambient `CryptoProvider` default is relied on. TLS 1.3
//! only. The private key never leaves the crate — the `CertifiedKey` is built here from
//! the `pub(crate)` key accessor.
use crate::peer_auth::SanIdentity;
use crate::resolver::PlaneCertResolver;
use crate::{
    ControlTrust, Crl, PeerAuth, PlaneClient, PlaneIdentity, SanRule, TrustBundle, VaultError,
};
use maknae_crypto::assert_fips_provider;
use maknae_crypto::rustls::client::danger::ServerCertVerifier;
use maknae_crypto::rustls::client::Resumption;
use maknae_crypto::rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
};
use maknae_crypto::rustls::server::danger::ClientCertVerifier;
use maknae_crypto::rustls::server::NoServerSessionStorage;
use maknae_crypto::rustls::sign::CertifiedKey;
use maknae_crypto::rustls::{ClientConfig, ServerConfig};
use maknae_crypto::tls::{
    client_cert_verifier_builder, server_cert_verifier_builder, ClientVerifierBuilder,
    ClientVerifierHandle, ServerVerifierBuilder, ServerVerifierHandle,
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

pub(crate) fn client_verifier(
    trust: &TrustBundle,
    rule: SanRule,
) -> Result<Arc<ClientVerifierHandle>, VaultError> {
    let builder = client_cert_verifier_builder(trust.roots(), &maknae_crypto::policy()?.tls)?
        .only_check_end_entity_revocation();
    client_verifier_over(builder, &trust.crl(), rule)
}

pub(crate) fn server_verifier(
    trust: &TrustBundle,
    rule: SanRule,
) -> Result<Arc<ServerVerifierHandle>, VaultError> {
    let builder = server_cert_verifier_builder(trust.roots(), &maknae_crypto::policy()?.tls)?
        .only_check_end_entity_revocation();
    server_verifier_over(builder, &trust.crl(), rule)
}

fn revocation_list(crl: &Crl) -> Option<CertificateRevocationListDer<'static>> {
    crl.der()
        .map(|der| CertificateRevocationListDer::from(der.to_vec()))
}

fn client_verifier_over(
    builder: ClientVerifierBuilder,
    crl: &Crl,
    rule: SanRule,
) -> Result<Arc<ClientVerifierHandle>, VaultError> {
    builder
        .with_crls(revocation_list(crl))
        .with_peer_identity(Arc::new(SanIdentity(rule)))
        .build()
        .map_err(|e| VaultError::Handshake(format!("client verifier: {e}")))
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
        &maknae_crypto::policy()?.tls,
        PrivateKeyDer::Pkcs8(id.key_der().to_vec().into()),
    )
    .map_err(|e| VaultError::Handshake(format!("load leaf key: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(chain, key)))
}

/// Server config: dynamic resolver (fail-closed when empty); client auth per `auth`.
pub(crate) fn server_config(
    trust: &TrustBundle,
    auth: &PeerAuth,
    resolver: Arc<PlaneCertResolver>,
) -> Result<Arc<ServerConfig>, VaultError> {
    assert_fips_provider()?;
    let config = match auth {
        PeerAuth::Certless => without_resumption(
            maknae_crypto::tls::server_builder(&maknae_crypto::policy()?.tls)
                .map_err(|e| VaultError::Handshake(format!("server tls13: {e}")))?
                .with_no_client_auth()
                .with_cert_resolver(resolver),
        ),
        PeerAuth::PlaneLeaf { accept } => {
            plane_server_config(client_verifier(trust, accept.clone())?, resolver)?
        }
    };
    Ok(Arc::new(config))
}

/// Client config. The CLI still configures its static leaf (removed by #116); the client
/// channel never requests it, so only the machine class sends it.
pub(crate) fn client_config(
    client: &PlaneClient,
    trust: &TrustBundle,
    accept: SanRule,
) -> Result<Arc<ClientConfig>, VaultError> {
    assert_fips_provider()?;
    let verifier = server_verifier(trust, accept)?;
    let id = client
        .current_identity()
        .ok_or_else(|| VaultError::Handshake("no minted identity".into()))?;
    let chain = pem_chain_to_der(&id)?;
    let key = PrivateKeyDer::Pkcs8(id.key_der().to_vec().into());
    Ok(Arc::new(plane_client_config(verifier, Some((chain, key)))?))
}

/// The control plane's server config: `cnsa2`, chain rule enforced, anchored at the
/// Maknae intermediate alone (#772).
pub(crate) fn control_server_config(
    trust: &ControlTrust,
    accept: SanRule,
    resolver: Arc<PlaneCertResolver>,
) -> Result<Arc<ServerConfig>, VaultError> {
    assert_fips_provider()?;
    let p = &maknae_crypto::control_policy()?.tls;
    let builder = client_cert_verifier_builder(trust.roots(), p)?;
    let verifier = client_verifier_over(builder, &trust.crl(), accept)?;
    Ok(Arc::new(without_resumption(
        maknae_crypto::tls::strict_server_builder(p, verifier)?.with_cert_resolver(resolver),
    )))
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
    assert_fips_provider()?;
    let p = &maknae_crypto::control_policy()?.tls;
    let verifier = control_server_verifier(trust, accept)?;
    let mut config = maknae_crypto::tls::strict_client_builder(p, verifier)?
        .with_client_auth_cert(chain, key)
        .map_err(|e| VaultError::Handshake(format!("client auth cert: {e}")))?;
    config.resumption = Resumption::disabled();
    config.kx_selector = maknae_crypto::tls::KEY_SHARES;
    Ok(Arc::new(config))
}

pub(crate) fn control_server_verifier(
    trust: &ControlTrust,
    accept: SanRule,
) -> Result<Arc<ServerVerifierHandle>, VaultError> {
    let builder =
        server_cert_verifier_builder(trust.roots(), &maknae_crypto::control_policy()?.tls)?;
    server_verifier_over(builder, &trust.crl(), accept)
}

fn without_resumption(mut config: ServerConfig) -> ServerConfig {
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config
}

pub(crate) fn plane_server_config(
    verifier: Arc<dyn ClientCertVerifier>,
    resolver: Arc<PlaneCertResolver>,
) -> Result<ServerConfig, VaultError> {
    Ok(without_resumption(
        maknae_crypto::tls::server_builder(&maknae_crypto::policy()?.tls)
            .map_err(|e| VaultError::Handshake(format!("server tls13: {e}")))?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver),
    ))
}

pub(crate) fn plane_client_config(
    verifier: Arc<dyn ServerCertVerifier>,
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, VaultError> {
    let builder = maknae_crypto::tls::client_builder(&maknae_crypto::policy()?.tls)
        .map_err(|e| VaultError::Handshake(format!("client tls13: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = match client_auth {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| VaultError::Handshake(format!("client auth cert: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    config.resumption = Resumption::disabled();
    config.kx_selector = maknae_crypto::tls::KEY_SHARES;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    const _: fn() = || {
        fn _sig(client: &PlaneClient, trust: &TrustBundle, auth: &PeerAuth) {
            let _s: Result<Arc<maknae_crypto::rustls::ServerConfig>, VaultError> = server_config(
                trust,
                auth,
                Arc::new(crate::resolver::PlaneCertResolver::new_empty()),
            );
            let _c: Result<Arc<maknae_crypto::rustls::ClientConfig>, VaultError> =
                client_config(client, trust, SanRule::Exact(String::new()));
        }
    };
}
