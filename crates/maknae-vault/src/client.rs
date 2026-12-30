//! `PlaneClient`: a component's plane leaf, asked of a [`LeafSource`] for a key and request it
//! makes itself and held in memory only. The identity is Arc-backed (cheap snapshot; key wiped
//! on drop). The leaf supervisor (`spawn_supervisor`, `supervisor_run.rs`) runs on a shared
//! handle so serving and leaf rotation proceed concurrently (ADR-0018 Decision 3).
use crate::error::secret_error;
use crate::{
    generate_plane_csr, peer_auth::SanRule, validate_deployment_id, verify::verify_uri_san,
    LeafSource, PlaneSubject, VaultError,
};
use arc_swap::ArcSwapOption;
use maknae_crypto::assert_fips_provider;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rustls::sign::CertifiedKey;
use maknae_io::MaknaeSecretBytes;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

struct IdentityInner {
    plane_key: PlaneKey,
    leaf_pem: String,
    key_der: MaknaeSecretBytes,
    chain_pem: Vec<String>,
}

/// A minted plane identity — cheaply cloneable (Arc), private key wiped on drop.
#[derive(Clone)]
pub struct PlaneIdentity(Arc<IdentityInner>);

impl PlaneIdentity {
    /// The signed leaf certificate (PEM).
    pub fn leaf_pem(&self) -> &str {
        &self.0.leaf_pem
    }
    /// The issuing CA chain (PEM); empty for a leaf the kernel issued.
    pub fn chain_pem(&self) -> &[String] {
        &self.0.chain_pem
    }
    /// The private key in DER (crate-internal only — used to build the rustls
    /// `CertifiedKey` in `tls.rs`; never handed to a caller).
    pub(crate) fn key_der(&self) -> &[u8] {
        self.0.key_der.expose()
    }
    pub(crate) fn plane_key(&self) -> PlaneKey {
        self.0.plane_key
    }
    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, VaultError> {
        let key = maknae_crypto::signature::KeyPair::from_pkcs8_der(
            maknae_crypto::admitted(),
            self.0.plane_key.into(),
            self.key_der(),
        )?;
        Ok(key.sign(msg)?)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_parts_for_test(
        plane_key: PlaneKey,
        leaf_pem: String,
        chain_pem: Vec<String>,
        key_der: MaknaeSecretBytes,
    ) -> Self {
        PlaneIdentity(Arc::new(IdentityInner {
            plane_key,
            leaf_pem,
            key_der,
            chain_pem,
        }))
    }
}

/// Detaches a listener's cert sink from its `PlaneClient` when the listener is dropped, so
/// the client can back a replacement listener afterward. Held by `PlaneListener`.
pub(crate) struct CertSinkGuard {
    cert_sink: Arc<RwLock<Option<Arc<ArcSwapOption<CertifiedKey>>>>>,
    slot: Arc<ArcSwapOption<CertifiedKey>>,
}

#[cfg(any(test, feature = "test-support"))]
impl CertSinkGuard {
    pub(crate) fn detached(slot: Arc<ArcSwapOption<CertifiedKey>>) -> Self {
        Self {
            cert_sink: Arc::new(RwLock::new(None)),
            slot,
        }
    }
}

impl Drop for CertSinkGuard {
    fn drop(&mut self) {
        let mut guard = self.cert_sink.write().expect("cert_sink lock poisoned");
        // Only detach if the registered slot is still OURS (defensive; a second active bind
        // is rejected, so it always is). Clear the slot (stop serving) then deregister so a
        // fresh bind can succeed.
        if guard
            .as_ref()
            .map(|s| Arc::ptr_eq(s, &self.slot))
            .unwrap_or(false)
        {
            self.slot.store(None);
            *guard = None;
        }
    }
}

/// A component's plane-leaf client.
pub struct PlaneClient {
    subject: PlaneSubject,
    deployment_id: String,
    plane_key: PlaneKey,
    source: Arc<dyn LeafSource>,
    identity: Arc<RwLock<Option<PlaneIdentity>>>,
    /// The server resolver's cert slot (set only when a PlaneListener is bound). Stored/cleared
    /// IN THE SAME critical section as the identity write so the resolver never lags the identity.
    cert_sink: Arc<RwLock<Option<Arc<ArcSwapOption<CertifiedKey>>>>>,
    /// The current leaf's `NotBefore`, unix seconds (0 until first mint) — feeds the
    /// leaf-rotation loop's `leaf_age_secs` off the ACTUAL issued validity window.
    leaf_issued_at: Arc<AtomicU64>,
    /// The current leaf's TTL in seconds (`NotAfter - NotBefore`), 0 until first mint.
    leaf_ttl_secs: Arc<AtomicU64>,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, VaultError> {
    pem_der(pem, "CERTIFICATE")
}

fn pem_der(pem: &str, label: &str) -> Result<Vec<u8>, VaultError> {
    match x509_parser::pem::parse_x509_pem(pem.as_bytes()) {
        Ok((_, parsed)) if parsed.label == label => Ok(parsed.contents),
        _ => Err(VaultError::Pem("not the PEM block expected")),
    }
}

fn leaf_public_key(der: &[u8]) -> Result<Vec<u8>, VaultError> {
    let cert = crate::verify::whole_certificate(der)
        .ok_or_else(|| VaultError::Issue("the leaf is not a certificate".into()))?;
    Ok(cert
        .tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .to_vec())
}

/// The leaf's issued validity window (unix seconds), `(NotBefore, NotAfter - NotBefore)`.
fn leaf_validity_der(der: &[u8]) -> Result<(u64, u64), VaultError> {
    let cert = crate::verify::whole_certificate(der).ok_or(VaultError::Pem(
        "signed leaf: malformed certificate (validity)",
    ))?;
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp();
    let not_after = validity.not_after.timestamp();
    if not_before < 0 || not_after <= not_before {
        return Err(VaultError::Pem("signed leaf: invalid validity window"));
    }
    Ok((not_before as u64, (not_after - not_before) as u64))
}

impl PlaneClient {
    /// A client that asks `source` for each leaf. It holds an empty chain, and its
    /// supervisor rotates the leaf.
    pub fn with_source(
        subject: PlaneSubject,
        deployment_id: &str,
        source: Arc<dyn LeafSource>,
    ) -> Result<Self, VaultError> {
        assert_fips_provider()?;
        validate_deployment_id(deployment_id)?;
        Ok(Self {
            subject,
            deployment_id: deployment_id.to_string(),
            plane_key: PlaneKey::MlDsa87,
            source,
            identity: Arc::new(RwLock::new(None)),
            cert_sink: Arc::new(RwLock::new(None)),
            leaf_issued_at: Arc::new(AtomicU64::new(0)),
            leaf_ttl_secs: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Attach the server resolver's cert slot AND seed it from the current identity, both
    /// under the identity READ lock. Expiry takes the identity WRITE lock, so holding the
    /// read lock here excludes it: the seed cannot race an expiry that would otherwise
    /// clear the slot and leave this call restoring a retired cert. After this,
    /// `mint()`/expiry keep the slot in lock-step with the identity.
    pub(crate) fn attach_cert_sink(
        &self,
        slot: Arc<ArcSwapOption<CertifiedKey>>,
    ) -> Result<CertSinkGuard, VaultError> {
        let id_guard = self.identity.read().expect("identity lock poisoned");
        let mut sink_guard = self.cert_sink.write().expect("cert_sink lock poisoned");
        // ONE client backs at most ONE ACTIVE listener. Reject a second concurrent bind
        // rather than orphaning the first listener's sink — an orphan would keep serving a
        // stale cert that mint/expiry/retire no longer update (codex r5). The returned
        // CertSinkGuard deregisters this slot when the listener drops, so a *replacement*
        // listener can bind afterward (codex r6). Held across the is_some check + set so two
        // concurrent binds can't both win.
        if sink_guard.is_some() {
            return Err(VaultError::SocketBind(
                "this PlaneClient already backs a listener (one client backs one listener)".into(),
            ));
        }
        // Build + seed the new slot BEFORE registering it, so a build failure returns Err
        // without ever registering a half-initialized sink.
        if let Some(id) = id_guard.as_ref() {
            let ck = crate::tls::certified_key_from_identity(id)?;
            slot.store(Some(ck));
        }
        *sink_guard = Some(Arc::clone(&slot));
        Ok(CertSinkGuard {
            cert_sink: Arc::clone(&self.cert_sink),
            slot,
        })
    }

    /// A new key and request, a leaf for them from the source, held memory-only. Stores
    /// a snapshot and returns a clone.
    pub async fn mint(&self) -> Result<PlaneIdentity, VaultError> {
        self.supervisor_ctx().issue().await
    }

    /// The deployment id: the trust domain every plane URI-SAN is minted under.
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }
    /// The key algorithm this plane mints its identity with.
    pub fn plane_key(&self) -> PlaneKey {
        self.plane_key
    }

    pub fn subject(&self) -> &PlaneSubject {
        &self.subject
    }

    #[cfg(test)]
    pub(crate) fn leaf_not_after_secs(&self) -> Option<u64> {
        let issued = self.leaf_issued_at.load(Ordering::Relaxed);
        let ttl = self.leaf_ttl_secs.load(Ordering::Relaxed);
        (ttl > 0).then(|| issued.saturating_add(ttl))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn install_identity_for_test(&self, identity: PlaneIdentity) {
        *self.identity.write().expect("identity lock poisoned") = Some(identity);
    }

    /// The serial of the leaf this client presents, `None` while it holds none.
    pub fn leaf_serial(&self) -> Option<Vec<u8>> {
        let identity = self.current_identity()?;
        crate::verify::leaf_serial(&pem_to_der(identity.leaf_pem()).ok()?).ok()
    }

    /// Non-blocking snapshot of the current identity (for the Stage-2 transport).
    pub fn current_identity(&self) -> Option<PlaneIdentity> {
        self.identity
            .read()
            .expect("identity lock poisoned")
            .clone()
    }

    /// A cheap, `'static`-safe handle to this client's shareable pieces, for
    /// `spawn_supervisor`'s background task, which must outlive the `&self` borrow it is
    /// called with.
    pub(crate) fn supervisor_ctx(&self) -> SupervisorCtx {
        SupervisorCtx {
            identity: Arc::clone(&self.identity),
            cert_sink: Arc::clone(&self.cert_sink),
            leaf_issued_at: Arc::clone(&self.leaf_issued_at),
            leaf_ttl_secs: Arc::clone(&self.leaf_ttl_secs),
            subject: self.subject.clone(),
            deployment_id: self.deployment_id.clone(),
            plane_key: self.plane_key,
            source: Arc::clone(&self.source),
        }
    }

    /// Asks the source for a fresh leaf and installs it (ADR-0018 Decision 3's rotation
    /// mutator); on failure the current leaf stays.
    pub async fn rotate_leaf(&self) -> Result<(), VaultError> {
        self.supervisor_ctx().issue().await.map(drop)
    }

    /// Retires the leaf: a bound listener stops presenting it and the client holds none.
    pub fn retire(&self) {
        let _ = self.supervisor_ctx().expire_now();
    }
}

/// A cheap, `'static`-safe handle to a `PlaneClient`'s shareable pieces (built by
/// `PlaneClient::supervisor_ctx`) — the leaf supervisor's I/O surface
/// (`supervisor_run.rs`). Every method here keeps the lock discipline of the identity and
/// the cert slot.
pub(crate) struct SupervisorCtx {
    identity: Arc<RwLock<Option<PlaneIdentity>>>,
    cert_sink: Arc<RwLock<Option<Arc<ArcSwapOption<CertifiedKey>>>>>,
    leaf_issued_at: Arc<AtomicU64>,
    leaf_ttl_secs: Arc<AtomicU64>,
    subject: PlaneSubject,
    deployment_id: String,
    plane_key: PlaneKey,
    source: Arc<dyn LeafSource>,
}

impl SupervisorCtx {
    /// `(leaf_age_secs, leaf_ttl_secs)` off the ACTUAL issued validity window —
    /// `rotate_now`'s two inputs.
    pub(crate) fn leaf_age_and_ttl_secs(&self) -> (u64, u64) {
        let issued = self.leaf_issued_at.load(Ordering::Relaxed);
        let ttl = self.leaf_ttl_secs.load(Ordering::Relaxed);
        let now = maknae_io::now_unix().unwrap_or(0);
        (now.saturating_sub(issued), ttl)
    }

    /// Fail-closed retirement: clear the resolver slot (if bound) THEN the identity,
    /// under a single identity WRITE lock so a racing mint (which also takes
    /// `identity.write()`) cannot interleave into a torn state. Used when the leaf cannot
    /// be rotated before it expires, and by [`PlaneClient::retire`].
    pub(crate) fn expire_now(&self) -> VaultError {
        let mut guard = self.identity.write().expect("identity lock poisoned");
        if let Some(slot) = self
            .cert_sink
            .read()
            .expect("cert_sink lock poisoned")
            .as_ref()
        {
            slot.store(None);
        }
        *guard = None;
        VaultError::RenewalExpired
    }

    fn install(&self, id: PlaneIdentity, issued_at: u64, ttl_secs: u64) -> Result<(), VaultError> {
        // Commit under the identity WRITE lock — synchronous only, NO `.await`
        // inside. identity-then-slot order.
        {
            let mut guard = self.identity.write().expect("identity lock poisoned");
            let sink = self
                .cert_sink
                .read()
                .expect("cert_sink lock poisoned")
                .clone();
            match sink {
                Some(slot) => {
                    // A build failure commits nothing: the old leaf stays live.
                    let ck = crate::tls::certified_key_from_identity(&id)?;
                    *guard = Some(id);
                    slot.store(Some(ck));
                }
                None => {
                    *guard = Some(id);
                }
            }
        }
        self.leaf_issued_at.store(issued_at, Ordering::Relaxed);
        self.leaf_ttl_secs.store(ttl_secs, Ordering::Relaxed);
        Ok(())
    }

    /// A new key and request, then a leaf from the source checked against both. The
    /// source is asked with no identity lock held.
    pub(crate) async fn issue(&self) -> Result<PlaneIdentity, VaultError> {
        let (key_der, csr_pem) =
            generate_plane_csr(&self.subject, &self.deployment_id, self.plane_key)?;
        let key_der = MaknaeSecretBytes::new(key_der).map_err(|e| secret_error("plane key", e))?;
        let csr_der = pem_der(&csr_pem, "CERTIFICATE REQUEST")?;
        let asked = maknae_crypto::ca::csr_public_key(&csr_der)
            .map_err(|e| VaultError::CsrGen(e.to_string()))?;
        let leaf = self.source.issue(&csr_der).await?;
        verify_uri_san(
            &leaf,
            &SanRule::for_subject(&self.subject, &self.deployment_id),
        )
        .map_err(|e| VaultError::Issue(format!("the leaf does not name this component: {e:?}")))?;
        if leaf_public_key(&leaf)? != asked {
            return Err(VaultError::Issue(
                "the leaf is not for the key this component made".into(),
            ));
        }
        let (issued_at, ttl_secs) = leaf_validity_der(&leaf)?;
        let id = PlaneIdentity(Arc::new(IdentityInner {
            plane_key: self.plane_key,
            leaf_pem: crate::ca::certificate_pem(&leaf),
            key_der,
            chain_pem: Vec::new(),
        }));
        self.install(id.clone(), issued_at, ttl_secs)?;
        Ok(id)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::test_pki::{IssueAnswer, TestCa, TRUST_DOMAIN};
    use crate::{IdentityKey, Plane, SocketIssuer};

    fn egress() -> PlaneSubject {
        PlaneSubject::Fixed(Plane::Egress)
    }

    fn unminted() -> PlaneClient {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let source = SocketIssuer::new(
            "/nonexistent/issue.sock".into(),
            egress(),
            IdentityKey::generate().unwrap(),
            ca.trust(),
            TRUST_DOMAIN,
        );
        PlaneClient::with_source(egress(), TRUST_DOMAIN, Arc::new(source)).unwrap()
    }

    #[test]
    fn the_leaf_age_is_measured_against_the_wall_clock() {
        let client = unminted();
        let read = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        let issued = read() - 100;
        client.leaf_issued_at.store(issued, Ordering::Relaxed);
        client.leaf_ttl_secs.store(300, Ordering::Relaxed);
        let before = read();
        let (age, ttl) = client.supervisor_ctx().leaf_age_and_ttl_secs();
        let after = read();
        assert!((before - issued..=after - issued).contains(&age), "{age}");
        assert_eq!(ttl, 300);
    }

    #[tokio::test]
    async fn a_retired_client_holds_no_leaf_and_its_listener_presents_none() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let path = sockets.path().join("issue.sock");
        let _server = ca.serve_issue(
            &path,
            ca.kernel(PlaneKey::MlDsa87, None),
            vec![IssueAnswer::Issue],
        );
        let source = SocketIssuer::new(
            path,
            egress(),
            IdentityKey::generate().unwrap(),
            ca.trust(),
            TRUST_DOMAIN,
        );
        let client = PlaneClient::with_source(egress(), TRUST_DOMAIN, Arc::new(source)).unwrap();
        client.mint().await.unwrap();
        let slot = Arc::new(ArcSwapOption::<CertifiedKey>::empty());
        let _guard = client.attach_cert_sink(Arc::clone(&slot)).unwrap();
        assert!(slot.load().is_some(), "a held leaf is presented");
        client.retire();
        assert!(client.current_identity().is_none());
        assert!(slot.load().is_none(), "the listener presents no leaf");
        assert!(client.leaf_serial().is_none());
    }

    #[test]
    fn a_leaf_with_bytes_after_it_gives_no_key_and_no_validity() {
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let key = IdentityKey::generate().unwrap();
        let public = crate::identity_public_from_hex(&key.public_hex()).unwrap();
        let leaf = ca.leaf_for_key(&public, "spiffe://dev-01/plane/egress", Some((2000, 2030)));
        assert_eq!(leaf_public_key(&leaf).unwrap(), public);
        assert!(leaf_validity_der(&leaf).is_ok());
        let mut trailing = leaf;
        trailing.push(0);
        assert!(matches!(
            leaf_public_key(&trailing),
            Err(VaultError::Issue(_))
        ));
        assert!(matches!(
            leaf_validity_der(&trailing),
            Err(VaultError::Pem(_))
        ));
    }
}
