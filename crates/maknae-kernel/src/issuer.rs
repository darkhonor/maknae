//! The kernel's own issuer: it signs every component's leaf and the revocation list.
use maknae_audit_append::{AuditEmit, AuditRecord, SessionIds};
use maknae_crypto::ca::{CaError, Issuer, Leaf, RevocationList, Signed, Validity};
use maknae_graph::control::Issued;
use maknae_vault::standing::BoxFuture;
use maknae_vault::{IssuerKeySource, LeafSource, Plane, PlaneSubject, VaultError};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

pub(crate) const ISSUE_ACTION: &str = "cert.issue";
pub(crate) const REVOKE_ACTION: &str = "cert.revoke";
const AGENT_LEAF: Duration = Duration::from_secs(3_600);
const MEMBER_LEAF: Duration = Duration::from_secs(259_200);
/// How long a revocation list is good for: the longest a leaf lives.
pub(crate) const LIST_LIFETIME: u64 = 259_200;
/// How long a leaf is kept past its end, the margin a stored revocation is kept by.
const HELD_PAST_END: u64 = crate::desired::REVOKED_KEPT_SECS;
/// The most leaves held under one name, the newest kept; an agent or its helper holding this
/// many unexpired is refused another.
pub(crate) const LEAVES_PER_NAME: usize = 256;

/// Why a leaf was not issued: its name holds its bound of unexpired leaves, it could not be
/// signed, the graph did not store it, or its record was not appended.
#[derive(Debug)]
pub(crate) enum Withheld {
    LeafLimit,
    Signing(CaError),
    Unsaved(String),
    Record(VaultError),
}

/// An unexpired leaf the kernel issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    pub serial: Vec<u8>,
    pub not_after: u64,
    /// The SHA-256 of the registered identity key that asked for it: an agent's or a helper's.
    pub identity: Option<[u8; 32]>,
}

/// The leaves the kernel issued, oldest first under each name.
#[derive(Debug, Default)]
pub(crate) struct Leaves(Mutex<BTreeMap<String, Vec<Held>>>);

impl Leaves {
    pub(crate) fn stored(issued: BTreeMap<Vec<u8>, Issued>) -> Self {
        let mut leaves: BTreeMap<String, Vec<Held>> = BTreeMap::new();
        for (serial, issued) in issued {
            leaves.entry(issued.name).or_default().push(Held {
                serial,
                not_after: issued.until,
                identity: Some(issued.identity),
            });
        }
        for held in leaves.values_mut() {
            held.sort_by_key(|leaf| leaf.not_after);
        }
        Self(Mutex::new(leaves))
    }

    /// Every leaf an identity key is known for, by serial.
    pub(crate) fn issued(&self) -> BTreeMap<Vec<u8>, Issued> {
        let leaves = self.lock();
        let each = leaves
            .iter()
            .flat_map(|(name, held)| held.iter().map(move |leaf| (name, leaf)));
        each.filter_map(|(name, leaf)| {
            let issued = Issued {
                name: name.clone(),
                until: leaf.not_after,
                identity: leaf.identity?,
            };
            Some((leaf.serial.clone(), issued))
        })
        .collect()
    }

    // The map is changed by whole-entry pushes, retains and removes, so a panic in between
    // leaves no entry half made.
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<Held>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct KernelIssuer {
    issuer: Issuer,
    deployment_id: String,
    held: Arc<Leaves>,
    #[cfg(test)]
    holding: Mutex<Option<(Arc<tokio::sync::Barrier>, usize)>>,
}

impl KernelIssuer {
    /// The issuer whose certificate is `config_dir/tls/maknae-int-ca.crt`, `owner`'s from `from`
    /// down, with its key from `source`, holding its leaves in `held`.
    pub(crate) fn open(
        source: &IssuerKeySource,
        config_dir: &Path,
        owner: u32,
        from: &Path,
        deployment_id: &str,
        held: Arc<Leaves>,
    ) -> Result<Arc<Self>, String> {
        let pin = maknae_vault::load_owned_ca_pin_in(&config_dir.join("tls"), owner, from)
            .map_err(|e| format!("the internal issuer certificate: {e}"))?;
        let key = maknae_vault::read_issuer_key(source)
            .map_err(|e| format!("the internal issuer key: {e}"))?;
        Self::over(&pin.int_der, &key, deployment_id, held)
    }

    #[cfg(test)]
    pub(crate) fn from_parts(
        certificate_der: &[u8],
        key_pkcs8: &[u8],
        deployment_id: &str,
    ) -> Result<Arc<Self>, String> {
        Self::over(certificate_der, key_pkcs8, deployment_id, Arc::default())
    }

    /// The issuer holding its leaves in `held`.
    pub(crate) fn over(
        certificate_der: &[u8],
        key_pkcs8: &[u8],
        deployment_id: &str,
        held: Arc<Leaves>,
    ) -> Result<Arc<Self>, String> {
        let issuer = Issuer::load(certificate_der, key_pkcs8).map_err(|e| match e {
            CaError::Key => {
                "the internal issuer key cannot be read or is not the certificate's".to_string()
            }
            e => format!("the internal issuer certificate: {e}"),
        })?;
        Ok(Arc::new(Self {
            issuer,
            deployment_id: deployment_id.to_string(),
            held,
            #[cfg(test)]
            holding: Mutex::new(None),
        }))
    }

    pub(crate) fn certificate_der(&self) -> &[u8] {
        self.issuer.certificate_der()
    }

    /// The next `calls` issues wait for each other just before they sign.
    #[cfg(test)]
    pub(crate) fn hold_signings(&self, calls: usize) {
        *self.holding.lock().unwrap() = Some((Arc::new(tokio::sync::Barrier::new(calls)), calls));
    }

    #[cfg(test)]
    fn held_signing(&self) -> Option<Arc<tokio::sync::Barrier>> {
        let mut holding = self.holding.lock().unwrap();
        let barrier = holding.as_ref().map(|(barrier, _)| Arc::clone(barrier));
        if let Some((_, left)) = holding.as_mut() {
            *left -= 1;
            if *left == 0 {
                *holding = None;
            }
        }
        barrier
    }

    #[cfg(test)]
    pub(crate) fn sign(
        &self,
        subject: &PlaneSubject,
        public_key: &[u8],
        now: u64,
    ) -> Result<Signed, Withheld> {
        self.sign_for(subject, None, public_key, now)
    }

    /// `subject`'s leaf for `public_key`, asked for by the registered key `identity` hashes,
    /// signed at `now` for its lifetime, and held; counted against its name's bound in the same
    /// step. Room past the bound is made from the oldest ended leaves first, so an agent's or
    /// helper's unexpired leaf is never dropped.
    pub(crate) fn sign_for(
        &self,
        subject: &PlaneSubject,
        identity: Option<[u8; 32]>,
        public_key: &[u8],
        now: u64,
    ) -> Result<Signed, Withheld> {
        let validity = Validity::from_now(now, leaf_lifetime(subject).as_secs());
        let mut held = self.leaves();
        held.retain(|_, leaves| {
            leaves.retain(|leaf| leaf.not_after.saturating_add(HELD_PAST_END) >= now);
            !leaves.is_empty()
        });
        let name = subject.identity_name();
        let unexpired = held.get(&*name).map_or(0, |leaves| {
            leaves.iter().filter(|l| l.not_after >= now).count()
        });
        if !crate::issue_socket::within_bound(subject, unexpired) {
            return Err(Withheld::LeafLimit);
        }
        let signed = self
            .issuer
            .sign_leaf(&Leaf {
                public_key,
                uri: &subject.san(&self.deployment_id),
                validity,
            })
            .map_err(Withheld::Signing)?;
        let leaves = held.entry(name.into_owned()).or_default();
        leaves.push(Held {
            serial: signed.serial.clone(),
            not_after: validity.not_after,
            identity,
        });
        let mut over = leaves.len().saturating_sub(LEAVES_PER_NAME);
        leaves.retain(|leaf| {
            let ended = over > 0 && leaf.not_after < now;
            over -= usize::from(ended);
            !ended
        });
        leaves.drain(..over);
        Ok(signed)
    }

    /// The leaves held for `name` that have not ended by `now`, oldest first.
    #[cfg(test)]
    pub(crate) fn held(&self, name: &str, now: u64) -> Vec<Held> {
        self.leaves()
            .get(name)
            .into_iter()
            .flatten()
            .filter(|leaf| leaf.not_after >= now)
            .cloned()
            .collect()
    }

    /// The name the leaf `serial` was issued to and when it ends, if the kernel holds it.
    pub(crate) fn held_as(&self, serial: &[u8]) -> Option<(String, u64)> {
        self.leaves().iter().find_map(|(name, leaves)| {
            leaves
                .iter()
                .find(|leaf| leaf.serial == serial)
                .map(|leaf| (name.clone(), leaf.not_after))
        })
    }

    /// Every name a leaf is held for.
    pub(crate) fn names(&self) -> Vec<String> {
        self.leaves().keys().cloned().collect()
    }

    /// The leaf `serial` of `name` is held no longer; true when it was until now.
    pub(crate) fn discard(&self, name: &str, serial: &[u8]) -> bool {
        let mut held = self.leaves();
        let Some(leaves) = held.get_mut(name) else {
            return false;
        };
        let before = leaves.len();
        leaves.retain(|leaf| leaf.serial != serial);
        let discarded = leaves.len() < before;
        if leaves.is_empty() {
            held.remove(name);
        }
        discarded
    }

    /// The leaves held for `name` that `which` picks, still held.
    pub(crate) fn picked(&self, name: &str, which: impl Fn(&Held) -> bool) -> Vec<Held> {
        let leaves = self.leaves();
        let held = leaves.get(name).into_iter().flatten();
        held.filter(|leaf| which(leaf)).cloned().collect()
    }

    /// A list naming each serial in `revoked` at the time it was revoked, signed at `now`.
    pub(crate) fn list(&self, revoked: &[(Vec<u8>, u64)], now: u64) -> Result<Vec<u8>, CaError> {
        let entries: Vec<(&[u8], u64)> = revoked
            .iter()
            .map(|(serial, at)| (serial.as_slice(), *at))
            .collect();
        self.issuer.sign_crl(&RevocationList {
            this_update: now,
            next_update: now.saturating_add(LIST_LIFETIME),
            revoked: &entries,
        })
    }

    fn leaves(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<Held>>> {
        self.held.lock()
    }
}

pub(crate) fn leaf_lifetime(subject: &PlaneSubject) -> Duration {
    match subject {
        PlaneSubject::Agent(_) | PlaneSubject::Helper(_) => AGENT_LEAF,
        PlaneSubject::Fixed(Plane::Kernel | Plane::Runner(_) | Plane::Egress | Plane::Proxy) => {
            MEMBER_LEAF
        }
    }
}

/// Where `cert.issue` records are appended.
pub(crate) struct IssueTrail<E> {
    pub(crate) emit: Arc<E>,
    pub(crate) host: String,
    pub(crate) socket: String,
    pub(crate) euid: u32,
    pub(crate) au3_1: serde_json::Value,
    pub(crate) session_ids: Arc<SessionIds>,
    pub(crate) append_bound: Duration,
}

impl<E: AuditEmit + Send + Sync> IssueTrail<E> {
    fn cert_record(
        &self,
        uid: u32,
        uri: Option<&str>,
        object: Option<&str>,
        (action, result, reason, posture): (&str, &str, &str, &str),
    ) -> AuditRecord {
        let seq = maknae_audit_append::Seq::new();
        crate::run::make_record(
            "cert",
            &self.host,
            &self.socket,
            uid,
            None,
            None,
            uri,
            self.session_ids.next_session(),
            seq.next(),
            action,
            object,
            result,
            reason,
            posture,
            &self.au3_1,
        )
    }

    /// The record of `subject`'s leaf `signed`, issued to `uid`, which ends at `not_after`.
    pub(crate) fn issued(
        &self,
        uid: u32,
        subject: &PlaneSubject,
        uri: &str,
        signed: &Signed,
        not_after: u64,
    ) -> AuditRecord {
        let reason = format!(
            "issued: serial {}, not after {not_after}",
            crate::run::lower_hex(&signed.serial)
        );
        self.cert_record(
            uid,
            Some(uri),
            Some(&subject.identity_name()),
            (ISSUE_ACTION, "permit", &reason, "authorized"),
        )
    }

    /// The record of a request from `uid`, for `claimed`'s leaf when it named one, refused for
    /// `why`.
    pub(crate) fn refused(&self, uid: u32, claimed: Option<&str>, why: &str) -> AuditRecord {
        self.cert_record(
            uid,
            None,
            claimed,
            (
                ISSUE_ACTION,
                "deny",
                &format!("refused: {why}"),
                "unauthorized",
            ),
        )
    }

    /// Appends each `cert.revoke` record `revocation` has waiting.
    pub(crate) async fn record_revocations(&self, revocation: &crate::run::Revocation) {
        let seq = maknae_audit_append::Seq::new();
        let ctx = crate::run::BootCtx {
            event: "cert",
            host: &self.host,
            socket: &self.socket,
            euid: self.euid,
            session_id: self.session_ids.next_session(),
            seq: &seq,
            au3_1: &self.au3_1,
        };
        revocation
            .record_revocations(&*self.emit, &ctx, self.append_bound)
            .await;
    }

    pub(crate) async fn record(&self, rec: &AuditRecord) -> Result<(), VaultError> {
        self.emit
            .emit_within(rec, self.append_bound)
            .await
            .map_err(|e| VaultError::Issue(format!("the cert.issue record was not appended: {e}")))
    }

    /// `subject`'s leaf for `public_key`, asked for by the registered key `identity` hashes,
    /// signed at `now` and recorded as issued to `uid`, or `None` when `keep`, asked once the
    /// leaf is held, does not keep it. A leaf not returned is not held, and nothing is recorded
    /// for it.
    pub(crate) async fn issue_unless(
        &self,
        issuer: &KernelIssuer,
        subject: &PlaneSubject,
        (identity, public_key): (Option<[u8; 32]>, &[u8]),
        uid: u32,
        now: u64,
        keep: impl AsyncFnOnce() -> Result<bool, Withheld>,
    ) -> Result<Option<Vec<u8>>, Withheld> {
        #[cfg(test)]
        if let Some(barrier) = issuer.held_signing() {
            barrier.wait().await;
        }
        let signed = issuer.sign_for(subject, identity, public_key, now)?;
        let name = subject.identity_name();
        let kept = keep().await;
        if !matches!(kept, Ok(true)) {
            issuer.discard(&name, &signed.serial);
            return kept.map(|_| None);
        }
        let not_after = Validity::from_now(now, leaf_lifetime(subject).as_secs()).not_after;
        let uri = subject.san(&issuer.deployment_id);
        if let Err(e) = self
            .record(&self.issued(uid, subject, &uri, &signed, not_after))
            .await
        {
            issuer.discard(&name, &signed.serial);
            return Err(Withheld::Record(e));
        }
        Ok(Some(signed.certificate_der))
    }
}

/// The kernel's own leaves, signed by its issuer and recorded.
pub(crate) struct KernelLeaves<E> {
    issuer: Arc<KernelIssuer>,
    trail: IssueTrail<E>,
}

impl<E> KernelLeaves<E> {
    pub(crate) fn new(issuer: Arc<KernelIssuer>, trail: IssueTrail<E>) -> Self {
        Self { issuer, trail }
    }
}

impl<E: AuditEmit + Send + Sync + 'static> LeafSource for KernelLeaves<E> {
    fn issue<'a>(&'a self, csr_der: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, VaultError>> {
        Box::pin(async move {
            let key = maknae_crypto::ca::csr_public_key(csr_der)
                .map_err(|e| VaultError::Issue(e.to_string()))?;
            self.trail
                .issue_unless(
                    &self.issuer,
                    &PlaneSubject::Fixed(Plane::Kernel),
                    (None, &key),
                    self.trail.euid,
                    crate::run::unix_now(),
                    async || Ok(true),
                )
                .await
                .map_err(|withheld| match withheld {
                    Withheld::LeafLimit => {
                        VaultError::Issue("the kernel's own leaves are at their bound".into())
                    }
                    Withheld::Signing(e) => VaultError::Issue(e.to_string()),
                    Withheld::Unsaved(why) => VaultError::Issue(why),
                    Withheld::Record(e) => e,
                })?
                .ok_or_else(|| VaultError::Issue("the kernel's own leaf was withdrawn".into()))
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_fixtures::{issuer_material, other_issuer_material};
    use maknae_audit_append::{AuditEmit, AuditError, AuditRecord};
    use maknae_config::AgentId;
    use maknae_crypto::rustls;
    use maknae_crypto::rustls::client::danger::ServerCertVerifier;
    use maknae_crypto::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use maknae_vault::test_pki::{listed, uri_sans, validity, Listed};
    use maknae_vault::{Audience, Plane, PlaneSubject};

    const TD: &str = "dev-01";

    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<AuditRecord>>, bool);

    impl Recorder {
        fn failing() -> Self {
            Self(Default::default(), true)
        }

        fn records(&self) -> Vec<AuditRecord> {
            self.0.lock().unwrap().clone()
        }
    }

    impl AuditEmit for Recorder {
        fn emit(
            &self,
            rec: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
            let r = if self.1 {
                Err(AuditError::WritePrimary("sentinel-issue-refused".into()))
            } else {
                self.0.lock().unwrap().push(rec.clone());
                Ok(())
            };
            async move { r }
        }
    }

    fn trail(recorder: &Arc<Recorder>) -> IssueTrail<Recorder> {
        IssueTrail {
            emit: Arc::clone(recorder),
            host: "h".into(),
            socket: "s".into(),
            euid: 0,
            au3_1: serde_json::Value::Null,
            session_ids: Arc::new(maknae_audit_append::SessionIds::with_nonce(1)),
            append_bound: Duration::from_secs(5),
        }
    }

    fn issuer() -> Arc<KernelIssuer> {
        let (cert, key) = issuer_material();
        KernelIssuer::from_parts(cert, key, TD).unwrap()
    }

    fn identity_key() -> Vec<u8> {
        let key = maknae_vault::IdentityKey::generate().unwrap();
        maknae_vault::identity_public_from_hex(&key.public_hex()).unwrap()
    }

    #[derive(Debug)]
    struct Kernel;

    impl maknae_crypto::tls::PeerIdentity for Kernel {
        fn check(&self, leaf: &maknae_crypto::tls::PeerLeaf<'_>) -> Result<(), rustls::Error> {
            match leaf.uri_names()?.as_slice() {
                [one] if *one == "spiffe://dev-01/plane/kernel" => Ok(()),
                n => Err(rustls::Error::General(format!("names {n:?}"))),
            }
        }
    }

    fn verifies_on(anchor: &[u8], leaf: &[u8]) -> Result<(), rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(anchor.to_vec())).unwrap();
        maknae_crypto::tls::server_cert_verifier_builder(
            Arc::new(roots),
            &maknae_crypto::control_policy().unwrap().tls,
        )
        .unwrap()
        .with_peer_identity(Arc::new(Kernel))
        .build()
        .unwrap()
        .verify_server_cert(
            &CertificateDer::from(leaf.to_vec()),
            &[],
            &ServerName::try_from("maknae.invalid").unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(drop)
    }

    #[tokio::test]
    async fn the_kernel_signs_its_own_leaf_at_start_and_it_verifies_anchored_on_the_issuer() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let recorder = Arc::new(Recorder::default());
        let leaves = KernelLeaves::new(Arc::clone(&issuer), trail(&recorder));
        let client = maknae_vault::PlaneClient::with_source(
            PlaneSubject::Fixed(Plane::Kernel),
            TD,
            Arc::new(leaves),
        )
        .unwrap();
        let minted = client.mint().await.unwrap();
        let leaf = maknae_vault::test_pki::identity_leaf_der(&minted);
        verifies_on(issuer.certificate_der(), &leaf).unwrap();
        let (other, _) = other_issuer_material();
        assert!(verifies_on(other, &leaf).is_err());

        let serial = maknae_vault::test_pki::serial(&leaf);
        let held = issuer.held("maknae-kernel", crate::run::unix_now());
        assert_eq!(
            held.iter().map(|h| h.serial.clone()).collect::<Vec<_>>(),
            std::slice::from_ref(&serial)
        );
        let recs = recorder.records();
        assert_eq!(recs.len(), 1, "{recs:?}");
        let rec = &recs[0];
        assert_eq!(
            (
                rec.event.as_str(),
                rec.action.as_str(),
                rec.outcome.result.as_str(),
                rec.outcome.posture.as_str(),
            ),
            ("cert", ISSUE_ACTION, "permit", "authorized")
        );
        assert_eq!(rec.object.as_deref(), Some("maknae-kernel"));
        assert_eq!(
            rec.subject.plane_uri_san.as_deref(),
            Some("spiffe://dev-01/plane/kernel")
        );
        assert_eq!(
            rec.outcome.reason,
            format!(
                "issued: serial {}, not after {}",
                crate::run::lower_hex(&serial),
                validity(&leaf).1
            )
        );
    }

    #[tokio::test]
    async fn a_leaf_whose_record_cannot_be_appended_is_not_issued() {
        maknae_crypto::init().unwrap();
        let recorder = Arc::new(Recorder::failing());
        let leaves = KernelLeaves::new(issuer(), trail(&recorder));
        let client = maknae_vault::PlaneClient::with_source(
            PlaneSubject::Fixed(Plane::Kernel),
            TD,
            Arc::new(leaves),
        )
        .unwrap();
        assert!(client.mint().await.is_err());
        assert!(client.current_identity().is_none());
    }

    #[test]
    fn an_agents_leaf_ends_one_hour_after_it_is_signed_and_a_runners_seventy_two() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        let hobi = AgentId::parse("hobi").unwrap();
        for (subject, lifetime) in [
            (PlaneSubject::Agent(hobi.clone()), 3_600),
            (PlaneSubject::Helper(hobi), 3_600),
            (
                PlaneSubject::Fixed(Plane::Runner(Audience::People)),
                259_200,
            ),
            (
                PlaneSubject::Fixed(Plane::Runner(Audience::Agents)),
                259_200,
            ),
            (PlaneSubject::Fixed(Plane::Egress), 259_200),
            (PlaneSubject::Fixed(Plane::Proxy), 259_200),
            (PlaneSubject::Fixed(Plane::Kernel), 259_200),
        ] {
            assert_eq!(leaf_lifetime(&subject), Duration::from_secs(lifetime));
            let signed = issuer.sign(&subject, &identity_key(), now).unwrap();
            assert_eq!(
                validity(&signed.certificate_der),
                (now - 30, now + lifetime),
                "{subject:?}"
            );
            assert_eq!(uri_sans(&signed.certificate_der), [subject.san(TD)]);
        }
    }

    #[test]
    fn a_signed_leaf_is_held_until_it_expires_and_kept_72_hours_past_and_a_forgotten_name_holds_none(
    ) {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        let hobi = PlaneSubject::Agent(AgentId::parse("hobi").unwrap());
        let jin = PlaneSubject::Agent(AgentId::parse("jin").unwrap());
        let first = issuer.sign(&hobi, &identity_key(), now).unwrap();
        let second = issuer.sign(&hobi, &identity_key(), now + 2_400).unwrap();
        let other = issuer.sign(&jin, &identity_key(), now).unwrap();
        let held = |name: &str, at: u64| {
            issuer
                .held(name, at)
                .into_iter()
                .map(|h| (h.serial, h.not_after))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            held("maknae-agent-hobi", now + 3_600),
            [
                (first.serial.clone(), now + 3_600),
                (second.serial.clone(), now + 6_000)
            ]
        );
        assert_eq!(
            held("maknae-agent-hobi", now + 3_601),
            [(second.serial.clone(), now + 6_000)],
            "a leaf past its end is held no longer"
        );
        assert_eq!(
            held("maknae-agent-jin", now),
            [(other.serial.clone(), now + 3_600)]
        );
        assert!(held("maknae-agent-namjoon", now).is_empty());

        let forgotten: Vec<Vec<u8>> = issuer
            .picked("maknae-agent-hobi", |_| true)
            .into_iter()
            .map(|h| h.serial)
            .collect();
        assert_eq!(forgotten, [first.serial, second.serial]);
        for serial in &forgotten {
            issuer.discard("maknae-agent-hobi", serial);
        }
        assert!(held("maknae-agent-hobi", now).is_empty());
        assert!(issuer.picked("maknae-agent-hobi", |_| true).is_empty());
        assert_eq!(
            held("maknae-agent-jin", now).len(),
            1,
            "another name is kept"
        );

        issuer
            .sign(&hobi, &identity_key(), now + 3_600 + 259_200)
            .unwrap();
        assert!(
            held("maknae-agent-jin", now + 3_601).is_empty(),
            "a leaf past its end is held no longer"
        );
        assert_eq!(
            issuer
                .picked("maknae-agent-jin", |_| true)
                .into_iter()
                .map(|h| h.serial)
                .collect::<Vec<_>>(),
            [other.serial],
            "a leaf ended no more than 72 hours ago is still kept to be listed"
        );
        issuer.sign(&jin, &identity_key(), now).unwrap();
        issuer
            .sign(&hobi, &identity_key(), now + 3_601 + 259_200)
            .unwrap();
        assert_eq!(
            issuer.picked("maknae-agent-jin", |_| true),
            [],
            "a leaf ended more than 72 hours ago is dropped at the next signing"
        );
    }

    #[tokio::test]
    async fn a_leaf_is_held_before_its_enrollment_is_checked_again_and_dropped_when_it_fails() {
        maknae_crypto::init().unwrap();
        let recorder = Arc::new(Recorder(Default::default(), false));
        let trail = trail(&recorder);
        let issuer = issuer();
        let hobi = PlaneSubject::Agent(AgentId::parse("hobi").unwrap());
        let now = crate::run::unix_now();
        let checked = std::sync::atomic::AtomicBool::new(false);
        let issued = trail
            .issue_unless(
                &issuer,
                &hobi,
                (None, &identity_key()),
                2001,
                now,
                async || {
                    assert_eq!(
                        issuer.held("maknae-agent-hobi", now).len(),
                        1,
                        "the leaf is held when the enrollment is checked"
                    );
                    checked.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(false)
                },
            )
            .await;
        assert!(matches!(issued, Ok(None)));
        assert!(checked.load(std::sync::atomic::Ordering::SeqCst));
        assert!(issuer.names().is_empty());
        assert!(recorder.records().is_empty(), "the refusal is the caller's");
    }

    #[test]
    fn each_name_keeps_only_its_newest_leaves() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        let egress = PlaneSubject::Fixed(Plane::Egress);
        let hobi = PlaneSubject::Agent(AgentId::parse("hobi").unwrap());
        let key = identity_key();
        let kept = issuer.sign(&hobi, &key, now).unwrap().serial;
        let serials: Vec<Vec<u8>> = (0..=LEAVES_PER_NAME)
            .map(|_| issuer.sign(&egress, &key, now).unwrap().serial)
            .collect();
        let held: Vec<Vec<u8>> = issuer
            .held("maknae-egress", now)
            .into_iter()
            .map(|h| h.serial)
            .collect();
        assert_eq!(held, serials[1..], "the oldest is dropped");
        assert_eq!(
            issuer
                .held("maknae-agent-hobi", now)
                .into_iter()
                .map(|h| h.serial)
                .collect::<Vec<_>>(),
            [kept]
        );
    }

    #[test]
    fn an_unexpired_agent_leaf_is_never_dropped_for_the_bound_and_an_ended_one_goes_first() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        let hobi = PlaneSubject::Agent(AgentId::parse("hobi").unwrap());
        let key = identity_key();
        let live = issuer.sign(&hobi, &key, now).unwrap().serial;
        let ended = issuer.sign(&hobi, &key, now - 10).unwrap().serial;
        let at = now + 3_595;
        for _ in 0..LEAVES_PER_NAME - 2 {
            issuer.sign(&hobi, &key, at).unwrap();
        }
        assert_eq!(
            issuer.held("maknae-agent-hobi", at).len(),
            LEAVES_PER_NAME - 1
        );
        let last = issuer.sign(&hobi, &key, at).unwrap().serial;
        assert_eq!(
            issuer.held_as(&live),
            Some(("maknae-agent-hobi".to_string(), now + 3_600)),
            "an unexpired leaf is still known"
        );
        assert_eq!(issuer.held_as(&ended), None, "the ended leaf made the room");
        assert!(issuer.held_as(&last).is_some());
        assert_eq!(issuer.held("maknae-agent-hobi", at).len(), LEAVES_PER_NAME);
    }

    #[test]
    fn a_leaf_discarded_unsent_is_held_no_longer_and_its_siblings_are_kept() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        let hobi = PlaneSubject::Agent(AgentId::parse("hobi").unwrap());
        let first = issuer.sign(&hobi, &identity_key(), now).unwrap();
        let unsent = issuer.sign(&hobi, &identity_key(), now).unwrap();
        assert!(issuer.discard("maknae-agent-hobi", &unsent.serial));
        assert!(!issuer.discard("maknae-agent-hobi", &unsent.serial));
        issuer.discard("maknae-agent-jin", &first.serial);
        assert_eq!(
            issuer
                .held("maknae-agent-hobi", now)
                .into_iter()
                .map(|h| h.serial)
                .collect::<Vec<_>>(),
            std::slice::from_ref(&first.serial)
        );
        issuer.discard("maknae-agent-hobi", &first.serial);
        assert_eq!(issuer.names(), Vec::<String>::new());
    }

    #[test]
    fn every_name_a_leaf_is_held_for_is_named_once() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        for name in ["hobi", "jin", "hobi"] {
            let id = AgentId::parse(name).unwrap();
            issuer
                .sign(&PlaneSubject::Agent(id.clone()), &identity_key(), now)
                .unwrap();
            issuer
                .sign(&PlaneSubject::Helper(id), &identity_key(), now)
                .unwrap();
        }
        assert_eq!(
            issuer.names(),
            [
                "maknae-agent-hobi",
                "maknae-agent-jin",
                "maknae-helper-hobi",
                "maknae-helper-jin"
            ]
        );
    }

    #[test]
    fn the_kernel_refuses_to_start_on_an_issuer_key_that_is_not_the_certificates() {
        maknae_crypto::init().unwrap();
        let (cert, key) = issuer_material();
        let (_, other_key) = other_issuer_material();
        assert!(KernelIssuer::from_parts(cert, key, TD).is_ok());
        let refused = KernelIssuer::from_parts(cert, other_key, TD).err().unwrap();
        assert!(refused.contains("is not the certificate's"), "{refused}");
        let refused = KernelIssuer::from_parts(cert, &[], TD).err().unwrap();
        assert!(refused.contains("is not the certificate's"), "{refused}");
    }

    #[test]
    fn the_kernel_opens_its_issuer_from_the_tls_directory_and_its_key_source() {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let source = crate::test_fixtures::write_issuer(dir.path(), issuer_material());
        let me = maknae_io::effective_uid();
        let opened =
            KernelIssuer::open(&source, dir.path(), me, dir.path(), TD, Arc::default()).unwrap();
        assert_eq!(opened.certificate_der(), issuer_material().0);
        crate::test_fixtures::write_issuer(dir.path(), other_issuer_material());
        let (cert, _) = issuer_material();
        std::fs::write(
            dir.path().join("tls").join(maknae_vault::INT_CA_FILE),
            maknae_vault::test_pki::certificate_pem(cert),
        )
        .unwrap();
        let refused = KernelIssuer::open(&source, dir.path(), me, dir.path(), TD, Arc::default())
            .err()
            .unwrap();
        assert!(refused.contains("is not the certificate's"), "{refused}");
        let missing = maknae_vault::IssuerKeySource::CredentialsDirectory(
            dir.path().join("no-such-credential"),
        );
        let refused = KernelIssuer::open(&missing, dir.path(), me, dir.path(), TD, Arc::default())
            .err()
            .unwrap();
        assert!(refused.starts_with("the internal issuer key"), "{refused}");
    }

    #[test]
    fn the_kernel_refuses_an_issuer_certificate_that_is_not_its_owners() {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let source = crate::test_fixtures::write_issuer(dir.path(), issuer_material());
        let me = maknae_io::effective_uid();
        let refused =
            KernelIssuer::open(&source, dir.path(), me + 1, dir.path(), TD, Arc::default())
                .err()
                .unwrap();
        let pin = dir.path().join("tls").join(maknae_vault::INT_CA_FILE);
        assert!(
            refused.starts_with(&format!(
                "the internal issuer certificate: the CA pin {} cannot be trusted",
                pin.display()
            )),
            "{refused}"
        );
    }

    #[test]
    fn the_list_names_every_serial_given_with_its_time_and_is_due_in_seventy_two_hours() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        let der = issuer
            .list(&[(vec![0x11; 16], 1_000), (vec![0x22; 16], now)], now)
            .unwrap();
        assert_eq!(
            listed(&der),
            Listed {
                this_update: now as i64,
                next_update: Some(now as i64 + 259_200),
                revoked: vec![(vec![0x11; 16], 1_000), (vec![0x22; 16], now as i64)],
            }
        );
        assert!(listed(&issuer.list(&[], now).unwrap()).revoked.is_empty());
        let held = maknae_vault::Crl::none();
        held.install(&der).unwrap();
        assert!(held.lists(&[0x11; 16]) && held.lists(&[0x22; 16]));
    }
}
