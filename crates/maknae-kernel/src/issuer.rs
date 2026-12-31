//! The kernel's own issuer: it has every component's leaf signed, by Maknae's own CA or by an
//! outside one.
use maknae_audit_append::{AuditEmit, AuditRecord, SessionIds};
use maknae_crypto::ca::{CaError, Issuer, Leaf, Validity};
use maknae_graph::control::Issued;
use maknae_vault::standing::BoxFuture;
use maknae_vault::{
    ControlTrust, IssuerKeySource, LeafSource, Plane, PlaneSubject, VaultError,
    VAULT_CLOCK_ALLOWANCE,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

pub(crate) const ISSUE_ACTION: &str = "cert.issue";
pub(crate) const REVOKE_ACTION: &str = "cert.revoke";
const AGENT_LEAF: Duration = Duration::from_secs(3_600);
const MEMBER_LEAF: Duration = Duration::from_secs(259_200);
/// How long a serial the kernel does not hold stays revoked: the longest a leaf lives.
pub(crate) const LIST_LIFETIME: u64 = 259_200;
/// How long a leaf is kept past its end, the margin a stored revocation is kept by.
const HELD_PAST_END: u64 = crate::desired::REVOKED_KEPT_SECS;
/// The most leaves held under one name, the newest kept; an agent or its helper holding this
/// many unexpired is refused another.
pub(crate) const LEAVES_PER_NAME: usize = 256;

/// Why a leaf was not issued: its component stopped waiting before its turn to be signed, its
/// name holds its bound of unexpired leaves, it could not be signed, the outside CA did not sign
/// it or signed one its check refuses, its component was no longer the one asking once it was
/// signed, the graph did not store it, or its record was not appended.
#[derive(Debug)]
pub(crate) enum Withheld {
    Stale,
    LeafLimit,
    Signing(CaError),
    Outside(String),
    Unkept,
    Unsaved(String),
    Record(VaultError),
}

/// Why `issue_unless` returned no leaf.
#[derive(Debug)]
pub(crate) enum Unreturned {
    /// None was signed, or Maknae's own CA signed one, which is gone with it.
    Withheld(Withheld),
    /// The outside CA signed a leaf that passed its check, and it was not returned; it stays
    /// valid until it is revoked or ends.
    Dropped(Withheld, Dropped),
}

/// An outside CA's leaf that was signed and not returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dropped {
    pub serial: Vec<u8>,
    pub not_after: u64,
}

/// A CA outside Maknae that signs a component's request.
pub(crate) trait OutsideCa: Send + Sync {
    /// `csr_der` signed for `san` alone, asked to last `lifetime`, unchecked.
    fn sign<'a>(
        &'a self,
        csr_der: &'a [u8],
        san: &'a str,
        lifetime: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, VaultError>>;
    /// What the `cert.issue` record names as the signer.
    fn name(&self) -> String;
}

impl OutsideCa for maknae_vault::VaultCa {
    fn sign<'a>(
        &'a self,
        csr_der: &'a [u8],
        san: &'a str,
        lifetime: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, VaultError>> {
        Box::pin(maknae_vault::VaultCa::sign(self, csr_der, san, lifetime))
    }

    fn name(&self) -> String {
        maknae_vault::VaultCa::name(self)
    }
}

/// A component's request: the CSR, the raw ML-DSA-87 key its own signature verified under, and
/// the latest its component still waits for the answer; none for the kernel's own.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Request<'a> {
    pub csr_der: &'a [u8],
    pub public_key: &'a [u8],
    pub answer_by: Option<tokio::time::Instant>,
}

/// A leaf signed and held: its serial in `maknae_proto::cert_serial`'s form, and its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IssuedLeaf {
    pub certificate_der: Vec<u8>,
    pub serial: Vec<u8>,
    pub not_after: u64,
}

/// An unexpired leaf the kernel issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    pub serial: Vec<u8>,
    pub not_after: u64,
    /// The SHA-384 of the registered identity key that asked for it: an agent's or a helper's.
    pub identity: Option<[u8; 48]>,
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

/// Unix seconds now.
pub(crate) type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

enum Signer {
    Here(Box<Issuer>),
    Outside {
        ca: Arc<dyn OutsideCa>,
        trust: Arc<ControlTrust>,
        clock: Clock,
    },
}

pub(crate) struct KernelIssuer {
    signer: Signer,
    deployment_id: String,
    held: Arc<Leaves>,
    signing: tokio::sync::Mutex<()>,
    #[cfg(test)]
    holding: Mutex<Option<(Arc<tokio::sync::Barrier>, usize)>>,
}

impl KernelIssuer {
    /// The issuer whose certificate is `config_dir/tls/maknae-internal-issuer.crt`, `owner`'s
    /// from `from` down, with its key from `source`, holding its leaves in `held`.
    pub(crate) fn open(
        source: &IssuerKeySource,
        config_dir: &Path,
        owner: u32,
        from: &Path,
        deployment_id: &str,
        held: Arc<Leaves>,
    ) -> Result<Arc<Self>, String> {
        let certificate = maknae_vault::load_owned_certificate(
            &config_dir.join("tls").join(maknae_vault::OWN_ISSUER_FILE),
            owner,
            from,
        )
        .map_err(|e| format!("the internal issuer certificate: {e}"))?;
        let key = maknae_vault::read_issuer_key(source)
            .map_err(|e| format!("the internal issuer key: {e}"))?;
        Self::over(&certificate, &key, deployment_id, held)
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
        Ok(Self::with(
            Signer::Here(Box::new(issuer)),
            deployment_id,
            held,
        ))
    }

    /// The issuer that has `ca` sign each leaf and accepts what returns only as [`check_returned`]
    /// does under `trust`, holding its leaves in `held`.
    ///
    /// [`check_returned`]: maknae_vault::check_returned
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "maknaed's start with an outside internal CA calls it"
        )
    )]
    pub(crate) fn outside(
        ca: Arc<dyn OutsideCa>,
        trust: Arc<ControlTrust>,
        deployment_id: &str,
        held: Arc<Leaves>,
    ) -> Arc<Self> {
        Self::outside_at(
            ca,
            trust,
            deployment_id,
            held,
            Box::new(crate::run::unix_now),
        )
    }

    /// [`Self::outside`], reading the time from `clock`.
    pub(crate) fn outside_at(
        ca: Arc<dyn OutsideCa>,
        trust: Arc<ControlTrust>,
        deployment_id: &str,
        held: Arc<Leaves>,
        clock: Clock,
    ) -> Arc<Self> {
        Self::with(Signer::Outside { ca, trust, clock }, deployment_id, held)
    }

    fn with(signer: Signer, deployment_id: &str, held: Arc<Leaves>) -> Arc<Self> {
        Arc::new(Self {
            signer,
            deployment_id: deployment_id.to_string(),
            held,
            signing: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            holding: Mutex::new(None),
        })
    }

    /// Maknae's own issuer certificate, when it is Maknae's CA that signs.
    pub(crate) fn certificate_der(&self) -> Option<&[u8]> {
        match &self.signer {
            Signer::Here(issuer) => Some(issuer.certificate_der()),
            Signer::Outside { .. } => None,
        }
    }

    /// What a `cert.issue` record names as the signer.
    pub(crate) fn signed_by(&self) -> String {
        match &self.signer {
            Signer::Here(_) => "maknae".to_string(),
            Signer::Outside { ca, .. } => ca.name(),
        }
    }

    /// Whether a CA outside Maknae signs, so a leaf it signed lives on outside the kernel.
    fn signs_outside(&self) -> bool {
        match &self.signer {
            Signer::Here(_) => false,
            Signer::Outside { .. } => true,
        }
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
    ) -> Result<IssuedLeaf, Withheld> {
        self.sign_as(subject, None, public_key, now)
    }

    /// [`Self::sign_for`] by Maknae's own CA, which waits on nothing but another signing.
    #[cfg(test)]
    pub(crate) fn sign_as(
        &self,
        subject: &PlaneSubject,
        identity: Option<[u8; 48]>,
        public_key: &[u8],
        now: u64,
    ) -> Result<IssuedLeaf, Withheld> {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};
        let request = Request {
            csr_der: &[],
            public_key,
            answer_by: None,
        };
        let signing = tokio::task::unconstrained(self.sign_for(subject, identity, &request, now));
        let polled = std::pin::pin!(signing).poll(&mut Context::from_waker(Waker::noop()));
        match polled {
            Poll::Ready(signed) => signed,
            Poll::Pending => panic!("a signing is already under way"),
        }
    }

    /// `subject`'s leaf for `request`, asked for by the registered key `identity` hashes, signed
    /// at `now` for its lifetime, and held; counted against its name's bound in the same step,
    /// one signing at a time. Room past the bound is made from the oldest ended leaves first, so
    /// an agent's or helper's unexpired leaf is never dropped.
    pub(crate) async fn sign_for(
        &self,
        subject: &PlaneSubject,
        identity: Option<[u8; 48]>,
        request: &Request<'_>,
        now: u64,
    ) -> Result<IssuedLeaf, Withheld> {
        let _one = self.signing.lock().await;
        if request
            .answer_by
            .is_some_and(|by| tokio::time::Instant::now() >= by)
        {
            return Err(Withheld::Stale);
        }
        self.room_for(subject, now)?;
        let issued = match &self.signer {
            Signer::Here(issuer) => self.signed_here(issuer, subject, request.public_key, now)?,
            Signer::Outside { ca, trust, clock } => {
                self.signed_outside(&**ca, trust, clock, subject, request)
                    .await?
            }
        };
        self.hold(subject, identity, &issued, now);
        Ok(issued)
    }

    fn room_for(&self, subject: &PlaneSubject, now: u64) -> Result<(), Withheld> {
        let mut held = self.leaves();
        held.retain(|_, leaves| {
            leaves.retain(|leaf| leaf.not_after.saturating_add(HELD_PAST_END) >= now);
            !leaves.is_empty()
        });
        let unexpired = held.get(&*subject.identity_name()).map_or(0, |leaves| {
            leaves.iter().filter(|l| l.not_after >= now).count()
        });
        if crate::issue_socket::within_bound(subject, unexpired) {
            Ok(())
        } else {
            Err(Withheld::LeafLimit)
        }
    }

    fn signed_here(
        &self,
        issuer: &Issuer,
        subject: &PlaneSubject,
        public_key: &[u8],
        now: u64,
    ) -> Result<IssuedLeaf, Withheld> {
        let validity = Validity::from_now(now, leaf_lifetime(subject).as_secs());
        let signed = issuer
            .sign_leaf(&Leaf {
                public_key,
                uri: &subject.san(&self.deployment_id),
                validity,
            })
            .map_err(Withheld::Signing)?;
        Ok(IssuedLeaf {
            certificate_der: signed.certificate_der,
            serial: signed.serial,
            not_after: validity.not_after,
        })
    }

    async fn signed_outside(
        &self,
        ca: &dyn OutsideCa,
        trust: &ControlTrust,
        clock: &Clock,
        subject: &PlaneSubject,
        request: &Request<'_>,
    ) -> Result<IssuedLeaf, Withheld> {
        let lifetime = leaf_lifetime(subject);
        let san = subject.san(&self.deployment_id);
        let refused =
            |why: &dyn std::fmt::Display| Withheld::Outside(format!("{}: {why}", ca.name()));
        let der = ca
            .sign(request.csr_der, &san, lifetime)
            .await
            .map_err(|e| refused(&e))?;
        let after = clock();
        let asked = maknae_vault::Asked {
            public_key: request.public_key,
            san: &san,
            ends_by: after
                .saturating_add(lifetime.as_secs())
                .saturating_add(VAULT_CLOCK_ALLOWANCE.as_secs()),
        };
        let returned =
            maknae_vault::check_returned(trust, &asked, &der, Duration::from_secs(after)).map_err(
                |e| match maknae_vault::leaf_serial(&der) {
                    Ok(serial) => refused(&format!(
                        "{e}; the leaf it sent has serial {}",
                        crate::run::lower_hex(&serial)
                    )),
                    Err(_) => refused(&e),
                },
            )?;
        Ok(IssuedLeaf {
            certificate_der: der,
            serial: returned.serial,
            not_after: returned.not_after,
        })
    }

    fn hold(
        &self,
        subject: &PlaneSubject,
        identity: Option<[u8; 48]>,
        issued: &IssuedLeaf,
        now: u64,
    ) {
        let mut held = self.leaves();
        let leaves = held
            .entry(subject.identity_name().into_owned())
            .or_default();
        leaves.push(Held {
            serial: issued.serial.clone(),
            not_after: issued.not_after,
            identity,
        });
        let mut over = leaves.len().saturating_sub(LEAVES_PER_NAME);
        leaves.retain(|leaf| {
            let ended = over > 0 && leaf.not_after < now;
            over -= usize::from(ended);
            !ended
        });
        leaves.drain(..over);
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

    /// The record of `subject`'s leaf `issued`, signed by `by` and issued to `uid`.
    pub(crate) fn issued(
        &self,
        uid: u32,
        subject: &PlaneSubject,
        uri: &str,
        issued: &IssuedLeaf,
        by: &str,
    ) -> AuditRecord {
        let reason = format!(
            "issued: serial {}, not after {}, by {by}",
            crate::run::lower_hex(&issued.serial),
            issued.not_after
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

    /// `subject`'s leaf for `request`, asked for by the registered key `identity` hashes,
    /// signed at `now` and recorded as issued to `uid`, or `None` when `keep`, asked once the
    /// leaf is held, does not keep it. A leaf not returned, whether refused, unrecorded or
    /// dropped with this call, is held no longer, and nothing is recorded for it.
    pub(crate) async fn issue_unless(
        &self,
        issuer: &KernelIssuer,
        subject: &PlaneSubject,
        (identity, request): (Option<[u8; 48]>, &Request<'_>),
        uid: u32,
        now: u64,
        keep: impl AsyncFnOnce() -> Result<bool, Withheld>,
    ) -> Result<Vec<u8>, Unreturned> {
        #[cfg(test)]
        if let Some(barrier) = issuer.held_signing() {
            barrier.wait().await;
        }
        let issued = issuer
            .sign_for(subject, identity, request, now)
            .await
            .map_err(Unreturned::Withheld)?;
        let name = subject.identity_name();
        let unsent = Unsent {
            issuer,
            name: &name,
            leaf: &issued,
            sent: false,
        };
        match keep().await {
            Ok(true) => {}
            Ok(false) => return Err(unsent.withdrawn(Withheld::Unkept)),
            Err(why) => return Err(unsent.withdrawn(why)),
        }
        let uri = subject.san(&issuer.deployment_id);
        let record = self.issued(uid, subject, &uri, &issued, &issuer.signed_by());
        if let Err(e) = self.record(&record).await {
            return Err(unsent.withdrawn(Withheld::Record(e)));
        }
        unsent.sent();
        Ok(issued.certificate_der)
    }
}

/// A held leaf not yet returned; dropped unsent, it is held no longer.
struct Unsent<'a> {
    issuer: &'a KernelIssuer,
    name: &'a str,
    leaf: &'a IssuedLeaf,
    sent: bool,
}

impl Unsent<'_> {
    fn sent(mut self) {
        self.sent = true;
    }

    /// Holds the leaf no longer, and why it was not returned, with the leaf when an outside CA
    /// signed it.
    fn withdrawn(mut self, why: Withheld) -> Unreturned {
        self.sent = true;
        self.issuer.discard(self.name, &self.leaf.serial);
        match self.issuer.signs_outside() {
            true => Unreturned::Dropped(
                why,
                Dropped {
                    serial: self.leaf.serial.clone(),
                    not_after: self.leaf.not_after,
                },
            ),
            false => Unreturned::Withheld(why),
        }
    }
}

impl Drop for Unsent<'_> {
    fn drop(&mut self) {
        if self.sent {
            return;
        }
        self.issuer.discard(self.name, &self.leaf.serial);
        if self.issuer.signs_outside() {
            crate::run::journal(format!(
                "maknaed: the leaf {} signed for {}, serial {}, was not issued and stays valid until {}",
                self.issuer.signed_by(),
                self.name,
                crate::run::lower_hex(&self.leaf.serial),
                self.leaf.not_after
            ));
        }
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
            let request = Request {
                csr_der,
                public_key: &key,
                answer_by: None,
            };
            let issued = self
                .trail
                .issue_unless(
                    &self.issuer,
                    &PlaneSubject::Fixed(Plane::Kernel),
                    (None, &request),
                    self.trail.euid,
                    crate::run::unix_now(),
                    async || Ok(true),
                )
                .await;
            let why = match issued {
                Ok(leaf) => return Ok(leaf),
                Err(Unreturned::Withheld(why) | Unreturned::Dropped(why, _)) => why,
            };
            let why = match why {
                Withheld::Unkept => {
                    return Err(VaultError::Issue(
                        "the kernel's own leaf was withdrawn".into(),
                    ))
                }
                Withheld::Record(e) => {
                    crate::run::journal(format!(
                        "maknaed: the kernel's own leaf was not issued: {e}"
                    ));
                    return Err(e);
                }
                Withheld::Stale => "its request was no longer waited for".to_string(),
                Withheld::LeafLimit => "the kernel's own leaves are at their bound".to_string(),
                Withheld::Signing(e) => e.to_string(),
                Withheld::Outside(why) | Withheld::Unsaved(why) => why,
            };
            crate::run::journal(format!(
                "maknaed: the kernel's own leaf could not be signed: {why}"
            ));
            let rec = self.trail.refused(
                self.trail.euid,
                Some(&PlaneSubject::Fixed(Plane::Kernel).identity_name()),
                "issuer; the kernel's own leaf",
            );
            if let Err(e) = self.trail.record(&rec).await {
                crate::run::journal(format!(
                    "maknaed: AUDIT WRITE FAILED on the refusal of the kernel's own leaf: {e}"
                ));
            }
            Err(VaultError::Issue(why))
        })
    }
}

/// A CA outside Maknae for tests: a classical issuer that signs as the site's Vault does.
#[cfg(test)]
pub(crate) mod outside_ca {
    use super::{Clock, KernelIssuer, Leaves, OutsideCa};
    use maknae_crypto::rcgen::{self, KeyPair};
    use maknae_vault::standing::BoxFuture;
    use maknae_vault::{ControlTrust, VaultError};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// What the CA does with the next request; once none is queued it signs.
    pub(crate) enum Answer {
        Signs,
        /// Signs, with this serial.
        Serial(Vec<u8>),
        /// Signs another key.
        OtherKey,
        /// Signs for another name.
        OtherName,
        /// Signs a leaf that ends this many seconds after its lifetime.
        EndsLate(u64),
        /// The clock moves this many seconds while it signs.
        Takes(u64),
        /// Answers as an unreachable Vault does.
        Away,
        /// Says it has the request, then answers once released.
        Waits(Arc<Gate>),
    }

    pub(crate) struct TestCa {
        params: rcgen::CertificateParams,
        key: KeyPair,
        der: Vec<u8>,
        pub(crate) now: Arc<AtomicU64>,
        answers: Mutex<VecDeque<Answer>>,
        pub(crate) asked: AtomicUsize,
    }

    #[derive(Default)]
    pub(crate) struct Gate {
        pub(crate) entered: tokio::sync::Notify,
        pub(crate) release: tokio::sync::Notify,
    }

    pub(crate) const NAME: &str = "vault https://vault.test:8200/pki-int";

    struct Raw<'a>(&'a [u8]);

    impl rcgen::PublicKeyData for Raw<'_> {
        fn der_bytes(&self) -> &[u8] {
            self.0
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ML_DSA_87
        }
    }

    impl TestCa {
        /// A CA whose clock reads `now`.
        pub(crate) fn at(now: u64) -> Arc<Self> {
            maknae_crypto::init().unwrap();
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "vault issuing ca");
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2200, 1, 1);
            let der = params.self_signed(&key).unwrap().der().to_vec();
            Arc::new(Self {
                params,
                key,
                der,
                now: Arc::new(AtomicU64::new(now)),
                answers: Mutex::default(),
                asked: AtomicUsize::new(0),
            })
        }

        pub(crate) fn then(&self, answer: Answer) {
            self.answers.lock().unwrap().push_back(answer);
        }

        pub(crate) fn trust(&self) -> Arc<ControlTrust> {
            let outside = maknae_crypto::Internal {
                own_ca: false,
                ..maknae_crypto::Internal::default()
            };
            let pin = maknae_vault::CaBundle {
                int_der: self.der.clone(),
            };
            ControlTrust::from_pin(&pin, maknae_vault::Crl::none(), outside).unwrap()
        }

        pub(crate) fn clock(&self) -> Clock {
            let now = Arc::clone(&self.now);
            Box::new(move || now.load(Ordering::SeqCst))
        }

        /// The kernel's issuer, signing through `self` and reading `self`'s clock.
        pub(crate) fn issuer(self: &Arc<Self>, deployment_id: &str) -> Arc<KernelIssuer> {
            self.issuer_over(deployment_id, Arc::default())
        }

        pub(crate) fn issuer_over(
            self: &Arc<Self>,
            deployment_id: &str,
            held: Arc<Leaves>,
        ) -> Arc<KernelIssuer> {
            KernelIssuer::outside_at(
                Arc::clone(self) as Arc<dyn OutsideCa>,
                self.trust(),
                deployment_id,
                held,
                self.clock(),
            )
        }

        fn leaf(&self, csr_der: &[u8], san: &str, lifetime: Duration, answer: &Answer) -> Vec<u8> {
            let now = self.now.load(Ordering::SeqCst);
            let asked = maknae_crypto::ca::csr_public_key(csr_der).unwrap();
            let other = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
            let key = match answer {
                Answer::OtherKey => other.public_key_raw().to_vec(),
                _ => asked,
            };
            let name = match answer {
                Answer::OtherName => format!("{san}-other"),
                _ => san.to_string(),
            };
            let late = match answer {
                Answer::EndsLate(by) => *by,
                _ => 0,
            };
            let n = self.asked.load(Ordering::SeqCst);
            let serial = match answer {
                Answer::Serial(serial) => serial.clone(),
                _ => [&[0x3c; 12][..], &u64::try_from(n).unwrap().to_be_bytes()].concat(),
            };
            let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.subject_alt_names = vec![rcgen::SanType::URI(name.as_str().try_into().unwrap())];
            p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            p.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
            p.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now - 60);
            p.not_after = rcgen::date_time_ymd(1970, 1, 1)
                + Duration::from_secs(now + lifetime.as_secs() + late);
            p.signed_by(
                &Raw(&key),
                &rcgen::Issuer::from_params(&self.params, &self.key),
            )
            .unwrap()
            .der()
            .to_vec()
        }
    }

    impl OutsideCa for TestCa {
        fn sign<'a>(
            &'a self,
            csr_der: &'a [u8],
            san: &'a str,
            lifetime: Duration,
        ) -> BoxFuture<'a, Result<Vec<u8>, VaultError>> {
            Box::pin(async move {
                let answer = self.answers.lock().unwrap().pop_front();
                let answer = answer.unwrap_or(Answer::Signs);
                tokio::task::yield_now().await;
                match &answer {
                    Answer::Away => {
                        self.asked.fetch_add(1, Ordering::SeqCst);
                        return Err(VaultError::VaultTransport {
                            op: "PKI sign",
                            detail: "connection refused".into(),
                        });
                    }
                    Answer::Waits(gate) => {
                        gate.entered.notify_one();
                        gate.release.notified().await;
                    }
                    Answer::Takes(secs) => {
                        self.now.fetch_add(*secs, Ordering::SeqCst);
                    }
                    _ => {}
                }
                let leaf = self.leaf(csr_der, san, lifetime, &answer);
                self.asked.fetch_add(1, Ordering::SeqCst);
                Ok(leaf)
            })
        }

        fn name(&self) -> String {
            NAME.to_string()
        }
    }

    /// A request for an ML-DSA-87 key: its CSR, and the key.
    pub(crate) fn request() -> (Vec<u8>, Vec<u8>) {
        use maknae_crypto::rustls::pki_types::pem::PemObject;
        use maknae_crypto::rustls::pki_types::CertificateSigningRequestDer;
        maknae_crypto::init().unwrap();
        let (_, pem) = maknae_vault::generate_plane_csr(
            &maknae_vault::PlaneSubject::Fixed(maknae_vault::Plane::Egress),
            "elsewhere",
            maknae_crypto::plane_key::PlaneKey::MlDsa87,
        )
        .unwrap();
        let csr = CertificateSigningRequestDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec();
        let key = maknae_crypto::ca::csr_public_key(&csr).unwrap();
        (csr, key)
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
    use maknae_vault::test_pki::{uri_sans, validity};
    use maknae_vault::{Audience, Plane, PlaneSubject};
    use outside_ca::{Answer, TestCa};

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
        verifies_on(issuer.certificate_der().unwrap(), &leaf).unwrap();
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
                "issued: serial {}, not after {}, by maknae",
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
                (
                    None,
                    &Request {
                        csr_der: &[],
                        public_key: &identity_key(),
                        answer_by: None,
                    },
                ),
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
        assert!(matches!(
            issued,
            Err(Unreturned::Withheld(Withheld::Unkept))
        ));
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
        assert_eq!(opened.certificate_der(), Some(issuer_material().0));
        crate::test_fixtures::write_issuer(dir.path(), other_issuer_material());
        let (cert, _) = issuer_material();
        std::fs::write(
            dir.path().join("tls").join(maknae_vault::OWN_ISSUER_FILE),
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
        let pin = dir.path().join("tls").join(maknae_vault::OWN_ISSUER_FILE);
        assert!(
            refused.starts_with(&format!(
                "the internal issuer certificate: the CA pin {} cannot be trusted",
                pin.display()
            )),
            "{refused}"
        );
    }

    const AT: u64 = 1_893_456_000;

    fn hobi() -> PlaneSubject {
        PlaneSubject::Agent(AgentId::parse("hobi").unwrap())
    }

    /// `subject`'s leaf for `asked` through `issuer` at `now`, kept and recorded by `trail`.
    async fn issued_at(
        trail: &IssueTrail<Recorder>,
        issuer: &KernelIssuer,
        subject: &PlaneSubject,
        (csr, key): &(Vec<u8>, Vec<u8>),
        now: u64,
    ) -> Result<Vec<u8>, Withheld> {
        let request = Request {
            csr_der: csr,
            public_key: key,
            answer_by: None,
        };
        let issued = trail
            .issue_unless(
                issuer,
                subject,
                (Some([7; 48]), &request),
                2001,
                now,
                async || Ok(true),
            )
            .await;
        issued.map_err(withheld)
    }

    fn withheld(unreturned: Unreturned) -> Withheld {
        match unreturned {
            Unreturned::Withheld(why) => why,
            Unreturned::Dropped(why, leaf) => panic!("{why:?} dropped {leaf:?}"),
        }
    }

    async fn issued(
        trail: &IssueTrail<Recorder>,
        issuer: &KernelIssuer,
        asked: &(Vec<u8>, Vec<u8>),
    ) -> Result<Vec<u8>, Withheld> {
        issued_at(trail, issuer, &hobi(), asked, AT).await
    }

    fn outside_refusal(issued: Result<Vec<u8>, Withheld>) -> String {
        match issued {
            Err(Withheld::Outside(why)) => why,
            other => panic!("not refused by the outside CA: {other:?}"),
        }
    }

    fn reasons(recorder: &Recorder) -> Vec<String> {
        recorder
            .records()
            .into_iter()
            .map(|r| r.outcome.reason)
            .collect()
    }

    #[tokio::test]
    async fn a_leaf_signed_outside_is_held_and_counted_like_one_signed_here() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        let asked = outside_ca::request();
        let leaf = issued(&trail, &issuer, &asked).await.unwrap();
        assert_eq!(maknae_vault::test_pki::public_key(&leaf), asked.1);
        assert_eq!(uri_sans(&leaf), [hobi().san(TD)]);
        let serial = maknae_vault::test_pki::serial(&leaf);
        assert_eq!(
            issuer.held("maknae-agent-hobi", AT),
            [Held {
                serial: serial.clone(),
                not_after: AT + 3_600,
                identity: Some([7; 48]),
            }]
        );
        assert_eq!(
            issuer.held.issued().keys().collect::<Vec<_>>(),
            [&serial],
            "stored for the graph"
        );
        assert_eq!(recorder.records().len(), 1);
        for _ in 1..LEAVES_PER_NAME {
            issued(&trail, &issuer, &asked).await.unwrap();
        }
        assert!(matches!(
            issued(&trail, &issuer, &asked).await,
            Err(Withheld::LeafLimit)
        ));
        assert_eq!(
            ca.asked.load(std::sync::atomic::Ordering::SeqCst),
            LEAVES_PER_NAME,
            "a request past the bound is not sent to the CA"
        );
        assert_eq!(recorder.records().len(), LEAVES_PER_NAME);
        let ended = AT + 3_601;
        ca.now.store(ended, std::sync::atomic::Ordering::SeqCst);
        issued_at(&trail, &issuer, &hobi(), &asked, ended)
            .await
            .unwrap();
        assert_eq!(issuer.held("maknae-agent-hobi", ended).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_bound_holds_across_concurrent_outside_signings() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = Arc::new(trail(&recorder));
        let asked = Arc::new(outside_ca::request());
        let calls = LEAVES_PER_NAME + 1;
        issuer.hold_signings(calls);
        let signings: Vec<_> = (0..calls)
            .map(|_| {
                let (trail, issuer, asked) =
                    (Arc::clone(&trail), Arc::clone(&issuer), Arc::clone(&asked));
                tokio::spawn(async move { issued(&trail, &issuer, &asked).await.map(drop) })
            })
            .collect();
        let mut outcomes = (0, 0);
        for signing in signings {
            match signing.await.unwrap() {
                Ok(()) => outcomes.0 += 1,
                Err(Withheld::LeafLimit) => outcomes.1 += 1,
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!(outcomes, (LEAVES_PER_NAME, 1));
        assert_eq!(issuer.held("maknae-agent-hobi", AT).len(), LEAVES_PER_NAME);
        assert_eq!(recorder.records().len(), LEAVES_PER_NAME);
    }

    #[tokio::test]
    async fn an_outside_leaf_that_fails_its_check_is_neither_held_nor_recorded() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        let asked = outside_ca::request();
        let refused = format!("{}: Vault PKI sign response refused: ", outside_ca::NAME);
        let sent = |n: u64| {
            let serial = [&[0x3c; 12][..], &n.to_be_bytes()].concat();
            format!(
                "; the leaf it sent has serial {}",
                crate::run::lower_hex(&serial)
            )
        };
        for (answer, says) in [
            (
                Answer::OtherKey,
                format!("not for the key asked for{}", sent(0)),
            ),
            (
                Answer::OtherName,
                format!("does not name {} alone{}", hobi().san(TD), sent(1)),
            ),
            (
                Answer::EndsLate(61),
                format!("ends at {}, after {}{}", AT + 3_661, AT + 3_660, sent(2)),
            ),
            (
                Answer::Serial(vec![0]),
                "the certificate's serial number is zero or over 20 bytes".to_string(),
            ),
        ] {
            ca.then(answer);
            let why = outside_refusal(issued(&trail, &issuer, &asked).await);
            assert!(why.starts_with(&refused) && why.ends_with(&says), "{why}");
        }
        assert!(issuer.names().is_empty());
        assert!(recorder.records().is_empty());
        ca.then(Answer::EndsLate(60));
        issued(&trail, &issuer, &asked).await.unwrap();
        assert_eq!(
            issuer.held_as(&issuer.picked("maknae-agent-hobi", |_| true)[0].serial),
            Some(("maknae-agent-hobi".to_string(), AT + 3_660)),
            "a leaf ending within the allowance is held with its own end"
        );
    }

    #[tokio::test]
    async fn an_outside_leaf_may_end_by_the_clock_after_its_signing() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        ca.then(Answer::Takes(90));
        issued(&trail, &issuer, &outside_ca::request())
            .await
            .unwrap();
        let held = issuer.picked("maknae-agent-hobi", |_| true);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].not_after, AT + 90 + 3_600);
    }

    #[tokio::test]
    async fn an_outside_ca_that_is_away_withholds_and_the_next_request_is_signed() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        let asked = outside_ca::request();
        ca.then(Answer::Away);
        assert_eq!(
            outside_refusal(issued(&trail, &issuer, &asked).await),
            format!(
                "{}: Vault PKI sign failed: connection refused",
                outside_ca::NAME
            )
        );
        assert!(issuer.names().is_empty());
        assert!(recorder.records().is_empty());
        issued(&trail, &issuer, &asked).await.unwrap();
        assert_eq!(issuer.held("maknae-agent-hobi", AT).len(), 1);
        assert_eq!(recorder.records().len(), 1);
    }

    #[tokio::test]
    async fn the_cert_issue_record_names_the_ca_that_signed() {
        let now = crate::run::unix_now();
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        let asked = outside_ca::request();
        let egress = PlaneSubject::Fixed(Plane::Egress);
        let here = issued_at(&trail, &issuer(), &egress, &asked, now)
            .await
            .unwrap();
        let ca = TestCa::at(now);
        let outside = issued_at(&trail, &ca.issuer(TD), &egress, &asked, now)
            .await
            .unwrap();
        let said = |leaf: &[u8], by: &str| {
            format!(
                "issued: serial {}, not after {}, by {by}",
                crate::run::lower_hex(&maknae_vault::test_pki::serial(leaf)),
                validity(leaf).1
            )
        };
        assert_eq!(
            reasons(&recorder),
            [said(&here, "maknae"), said(&outside, outside_ca::NAME)]
        );
        for rec in recorder.records() {
            assert_eq!(rec.object.as_deref(), Some("maknae-egress"));
            assert_eq!(
                rec.subject.plane_uri_san.as_deref(),
                Some(egress.san(TD).as_str())
            );
        }
    }

    #[tokio::test]
    async fn an_outside_leaf_whose_der_serial_begins_00_is_held_and_recorded_without_the_zero() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        ca.then(Answer::Serial(vec![0xc3; 20]));
        let leaf = issued(&trail, &issuer, &outside_ca::request())
            .await
            .unwrap();
        let der_serial = [&[0x02, 21, 0x00][..], &[0xc3; 20]].concat();
        assert!(leaf.windows(der_serial.len()).any(|w| w == der_serial));
        let printed = reasons(&recorder)[0]
            .strip_prefix("issued: serial ")
            .and_then(|rest| rest.split(',').next())
            .unwrap()
            .to_string();
        assert_eq!(printed, "c3".repeat(20));
        let serial: Vec<u8> = (0..printed.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&printed[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(
            issuer.held_as(&serial),
            Some(("maknae-agent-hobi".to_string(), AT + 3_600))
        );
        assert!(issuer.discard("maknae-agent-hobi", &serial));
    }

    #[tokio::test]
    async fn the_kernels_own_leaf_comes_from_the_outside_ca() {
        let ca = TestCa::at(crate::run::unix_now());
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let leaves = KernelLeaves::new(Arc::clone(&issuer), trail(&recorder));
        let client = maknae_vault::PlaneClient::with_source(
            PlaneSubject::Fixed(Plane::Kernel),
            TD,
            Arc::new(leaves),
        )
        .unwrap();
        let leaf = maknae_vault::test_pki::identity_leaf_der(&client.mint().await.unwrap());
        assert_eq!(ca.asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(uri_sans(&leaf), ["spiffe://dev-01/plane/kernel"]);
        let serial = maknae_vault::test_pki::serial(&leaf);
        assert_eq!(
            issuer.held_as(&serial).map(|(name, _)| name).as_deref(),
            Some("maknae-kernel")
        );
        assert!(reasons(&recorder)[0].ends_with(&format!(", by {}", outside_ca::NAME)));
        ca.then(Answer::Away);
        let from = crate::run::journal_capture::since(0, "").1;
        let why = client.rotate_leaf().await.err().unwrap().to_string();
        let failed = format!(
            "{}: Vault PKI sign failed: connection refused",
            outside_ca::NAME
        );
        assert!(why.contains(&failed), "{why}");
        let recs = recorder.records();
        assert_eq!(recs.len(), 2);
        assert_eq!(
            (
                recs[1].action.as_str(),
                recs[1].outcome.result.as_str(),
                recs[1].object.as_deref(),
                recs[1].outcome.reason.as_str(),
            ),
            (
                ISSUE_ACTION,
                "deny",
                Some("maknae-kernel"),
                "refused: issuer; the kernel's own leaf"
            )
        );
        assert_eq!(
            crate::run::journal_capture::on_this_thread(from, "the kernel's own leaf"),
            [format!(
                "maknaed: the kernel's own leaf could not be signed: {failed}"
            )]
        );
    }

    async fn answered_by(
        trail: &IssueTrail<Recorder>,
        issuer: &KernelIssuer,
        (csr, key): &(Vec<u8>, Vec<u8>),
        answer_by: Option<tokio::time::Instant>,
    ) -> Result<Vec<u8>, Withheld> {
        let request = Request {
            csr_der: csr,
            public_key: key,
            answer_by,
        };
        let issued = trail
            .issue_unless(
                issuer,
                &hobi(),
                (Some([7; 48]), &request),
                2001,
                AT,
                async || Ok(true),
            )
            .await;
        issued.map_err(withheld)
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_no_longer_waited_for_is_withheld_before_the_ca_is_asked() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = Arc::new(trail(&recorder));
        let asked = Arc::new(outside_ca::request());
        let gate = Arc::new(outside_ca::Gate::default());
        ca.then(Answer::Waits(Arc::clone(&gate)));
        let by = tokio::time::Instant::now() + maknae_vault::ISSUE_WITHIN;
        let ask = |answer_by| {
            let (trail, issuer, asked) =
                (Arc::clone(&trail), Arc::clone(&issuer), Arc::clone(&asked));
            tokio::spawn(async move { answered_by(&trail, &issuer, &asked, answer_by).await })
        };
        let first = ask(Some(by));
        gate.entered.notified().await;
        let on_time = ask(Some(by));
        let late = ask(Some(by - Duration::from_secs(1)));
        let own = ask(None);
        tokio::task::yield_now().await;
        tokio::time::advance(maknae_vault::ISSUE_WITHIN - Duration::from_secs(1)).await;
        gate.release.notify_one();
        first.await.unwrap().unwrap();
        on_time.await.unwrap().unwrap();
        assert!(matches!(late.await.unwrap(), Err(Withheld::Stale)));
        own.await.unwrap().unwrap();
        assert_eq!(ca.asked.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(issuer.held("maknae-agent-hobi", AT).len(), 3);
        assert_eq!(recorder.records().len(), 3);
    }

    /// Why `issuer` returned no leaf for hobi when its keep answers `kept`, and what it held
    /// while it asked.
    async fn unreturned(
        on: &IssueTrail<Recorder>,
        issuer: &KernelIssuer,
        kept: Result<bool, Withheld>,
        now: u64,
    ) -> (Unreturned, Vec<Held>) {
        let (csr, key) = outside_ca::request();
        let request = Request {
            csr_der: &csr,
            public_key: &key,
            answer_by: None,
        };
        let held = std::sync::Mutex::new(Vec::new());
        let subject = hobi();
        let unreturned = on
            .issue_unless(
                issuer,
                &subject,
                (Some([7; 48]), &request),
                2001,
                now,
                async || {
                    *held.lock().unwrap() = issuer.picked("maknae-agent-hobi", |_| true);
                    kept
                },
            )
            .await
            .unwrap_err();
        (unreturned, held.into_inner().unwrap())
    }

    #[tokio::test]
    async fn an_outside_leaf_not_returned_is_handed_back_with_its_serial_and_end() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let failing = Arc::new(Recorder(Default::default(), true));
        for (on, kept) in [
            (&recorder, Ok(false)),
            (&recorder, Err(Withheld::Unsaved("the disk is full".into()))),
            (&failing, Ok(true)),
        ] {
            let (unreturned, held) = unreturned(&trail(on), &issuer, kept, AT).await;
            let [held] = &held[..] else {
                panic!("{held:?}")
            };
            let Unreturned::Dropped(why, leaf) = unreturned else {
                panic!("{unreturned:?}")
            };
            assert!(
                matches!(
                    why,
                    Withheld::Unkept | Withheld::Unsaved(_) | Withheld::Record(_)
                ),
                "{why:?}"
            );
            assert_eq!(
                leaf,
                Dropped {
                    serial: held.serial.clone(),
                    not_after: held.not_after,
                }
            );
            assert!(issuer.names().is_empty());
        }
        assert!(recorder.records().is_empty());
    }

    #[tokio::test]
    async fn a_leaf_maknaes_own_ca_signed_and_did_not_return_carries_nothing() {
        maknae_crypto::init().unwrap();
        let issuer = issuer();
        let now = crate::run::unix_now();
        let recorder = Arc::new(Recorder::default());
        let failing = Arc::new(Recorder(Default::default(), true));
        let (unkept, _) = unreturned(&trail(&recorder), &issuer, Ok(false), now).await;
        assert!(
            matches!(unkept, Unreturned::Withheld(Withheld::Unkept)),
            "{unkept:?}"
        );
        let (unrecorded, _) = unreturned(&trail(&failing), &issuer, Ok(true), now).await;
        assert!(
            matches!(unrecorded, Unreturned::Withheld(Withheld::Record(_))),
            "{unrecorded:?}"
        );
        assert!(issuer.names().is_empty());
    }

    #[tokio::test]
    async fn an_outside_leaf_dropped_before_it_is_returned_is_journaled_with_its_serial_and_end() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::at(AT);
        for (issuer, now) in [(ca.issuer(TD), AT), (issuer(), crate::run::unix_now())] {
            let recorder = Arc::new(Recorder::default());
            let trail = trail(&recorder);
            let (csr, key) = outside_ca::request();
            let request = Request {
                csr_der: &csr,
                public_key: &key,
                answer_by: None,
            };
            let reached = tokio::sync::Notify::new();
            let subject = hobi();
            let mut issuing = Box::pin(trail.issue_unless(
                &issuer,
                &subject,
                (Some([7; 48]), &request),
                2001,
                now,
                async || {
                    reached.notify_one();
                    std::future::pending::<Result<bool, Withheld>>().await
                },
            ));
            tokio::select! {
                _ = &mut issuing => unreachable!("its enrollment is never confirmed"),
                () = reached.notified() => {}
            }
            let [held] = &issuer.picked("maknae-agent-hobi", |_| true)[..] else {
                panic!("one leaf is held")
            };
            let held = held.clone();
            let from = crate::run::journal_capture::since(0, "").1;
            drop(issuing);
            assert!(issuer.names().is_empty());
            let lines = crate::run::journal_capture::on_this_thread(from, "was not issued and");
            if issuer.signed_by() == outside_ca::NAME {
                assert_eq!(
                    lines,
                    [format!(
                        "maknaed: the leaf {} signed for maknae-agent-hobi, serial {}, was not issued and stays valid until {}",
                        outside_ca::NAME,
                        crate::run::lower_hex(&held.serial),
                        held.not_after
                    )]
                );
            } else {
                assert_eq!(lines, Vec::<String>::new());
            }
        }
    }

    #[tokio::test]
    async fn a_leaf_whose_issue_is_dropped_before_its_record_is_not_held() {
        let ca = TestCa::at(AT);
        let issuer = ca.issuer(TD);
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        let (csr, key) = outside_ca::request();
        let request = Request {
            csr_der: &csr,
            public_key: &key,
            answer_by: None,
        };
        let reached = tokio::sync::Notify::new();
        let subject = hobi();
        let mut issuing = Box::pin(trail.issue_unless(
            &issuer,
            &subject,
            (Some([7; 48]), &request),
            2001,
            AT,
            async || {
                reached.notify_one();
                std::future::pending::<Result<bool, Withheld>>().await
            },
        ));
        tokio::select! {
            _ = &mut issuing => unreachable!("its enrollment is never confirmed"),
            () = reached.notified() => {}
        }
        assert_eq!(issuer.names(), ["maknae-agent-hobi"]);
        drop(issuing);
        assert!(issuer.names().is_empty());
        assert!(recorder.records().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revocation_never_waits_on_an_outside_signing() {
        let ca = TestCa::at(AT);
        let desired = crate::desired::Desired::in_memory(1).unwrap();
        let issuer = ca.issuer_over(TD, desired.leaves());
        let recorder = Arc::new(Recorder::default());
        let trail = Arc::new(trail(&recorder));
        let asked = Arc::new(outside_ca::request());
        let leaf = issued(&trail, &issuer, &asked).await.unwrap();
        let serial = maknae_vault::test_pki::serial(&leaf);
        let gate = Arc::new(outside_ca::Gate::default());
        ca.then(Answer::Waits(Arc::clone(&gate)));
        let signing = tokio::spawn({
            let (trail, issuer, asked) =
                (Arc::clone(&trail), Arc::clone(&issuer), Arc::clone(&asked));
            async move { issued(&trail, &issuer, &asked).await.map(drop) }
        });
        gate.entered.notified().await;
        let revocation = crate::run::Revocation::new(
            maknae_vault::Crl::none(),
            Arc::clone(&issuer),
            desired,
            Arc::new(|| None),
            Arc::new(crate::issue_socket::NoKeys),
        );
        let (seq, au3) = (maknae_audit_append::Seq::new(), serde_json::json!({}));
        let ctx = crate::run::BootCtx {
            event: "cert",
            host: "h",
            socket: "s",
            euid: 0,
            session_id: 1,
            seq: &seq,
            au3_1: &au3,
        };
        let answer = revocation
            .revoke_by_admin(
                &serial,
                0,
                &*recorder,
                &ctx,
                (Duration::from_secs(60), Duration::from_secs(60)),
            )
            .await;
        assert_eq!(answer.until, AT + 3_600);
        assert!(revocation.crl.lists(&serial));
        assert_eq!(
            issuer.held_as(&serial).map(|(name, _)| name).as_deref(),
            Some("maknae-agent-hobi")
        );
        assert!(!signing.is_finished(), "the signing is still under way");
        gate.release.notify_one();
        signing.await.unwrap().unwrap();
        assert_eq!(issuer.picked("maknae-agent-hobi", |_| true).len(), 2);
    }

    fn login_json(token: &str) -> String {
        format!(
            r#"{{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"auth":{{"client_token":"{token}","accessor":"a","policies":["maknaed"],"metadata":{{"role_name":"maknaed"}},"lease_duration":1200,"renewable":true,"entity_id":"e","token_type":"service","orphan":true}}}}"#
        )
    }

    #[tokio::test]
    async fn a_vault_failure_names_what_failed_and_never_the_token_the_secret_id_or_the_body() {
        let ca = TestCa::at(AT);
        let logins = std::sync::atomic::AtomicUsize::new(0);
        let stub = maknae_vault::stub_vault::StubVault::start(move |_, path| match path {
            "/v1/auth/approle/login" => {
                match logins.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                    0 => (503, r#"{"errors":["SENTINEL-LOGIN-BODY"]}"#.to_string()),
                    _ => (200, login_json("hvs.SENTINEL-TOKEN")),
                }
            }
            "/v1/pki-int/sign/maknae" => (500, r#"{"errors":["SENTINEL-SIGN-BODY"]}"#.to_string()),
            _ => (404, "{}".to_string()),
        });
        let dir = tempfile::tempdir().unwrap();
        let ca_file = dir.path().join("vault-ca.crt");
        std::fs::write(&ca_file, &stub.ca_pem).unwrap();
        let config = maknae_vault::VaultCaConfig {
            url: stub.url.clone(),
            ca_file,
            namespace: None,
            auth: maknae_vault::VaultCaAuth::AppRole {
                mount: "approle".into(),
                role_id: "role-1".into(),
            },
            pki_mount: "pki-int".into(),
            pki_role: "maknae".into(),
        };
        let secret_id =
            maknae_io::MaknaeSecret::new(maknae_io::Zeroizing::new("SENTINEL-SECRETID".into()))
                .unwrap();
        let vault =
            maknae_vault::VaultCa::new(&config, secret_id, Box::new(std::time::Instant::now))
                .unwrap();
        let issuer = KernelIssuer::outside(Arc::new(vault), ca.trust(), TD, Arc::default());
        let recorder = Arc::new(Recorder::default());
        let trail = trail(&recorder);
        let asked = outside_ca::request();
        let named = format!("vault {}/pki-int: ", stub.url.trim_end_matches('/'));
        let login = outside_refusal(issued(&trail, &issuer, &asked).await);
        let sign = outside_refusal(issued(&trail, &issuer, &asked).await);
        for (why, failed) in [(&login, "AppRole login"), (&sign, "PKI sign")] {
            assert!(
                why.starts_with(&named) && why.contains(failed),
                "{why} does not name {failed}"
            );
            assert!(!why.contains("SENTINEL"), "{why}");
        }
        assert!(login.contains("503"), "{login}");
        assert!(sign.contains("500"), "{sign}");
        assert!(issuer.names().is_empty());
        assert!(recorder.records().is_empty());
    }
}
