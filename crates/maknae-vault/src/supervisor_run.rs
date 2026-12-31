//! Credential supervisor driver (T3, ADR-0018 Decision 3). The scheduling decisions —
//! `retry_action` (renewal-retry-within-window), `rotate_now`/`leaf_rotate_deadline`
//! (leaf rotation), `next_wake` (earliest-deadline sleep) and `retry_deadline`
//! (RetryAction → next single-attempt deadline) — live in `supervisor.rs` (T1, pure,
//! mutation-tested to 0-missed); this module is the I/O loop that consults them and
//! calls back into `SupervisorCtx` (a `PlaneClient`'s leaf) or a `SecretsLogin` (a Vault
//! token) for the actual work. Excluded
//! from mutation testing (`.cargo/mutants.toml`) — it is a driver, not a decision; the
//! decisions it drives ARE mutation-tested.
//!
//! **Token renewal and leaf rotation are INDEPENDENTLY scheduled, single-attempt-per-
//! wake, on one shared loop (codex round-4 P1).** On each wake the loop attempts at
//! most ONE `rotate_leaf` (if its deadline is due) and at most ONE `renew_token_once`
//! (if ITS deadline is due). Neither operation retries inline; a failure just re-arms
//! that operation's own deadline (via `retry_deadline`) to a sooner wake, and
//! `next_wake` mins over both. So a persistently-failing rotation can NEVER block a due
//! token renewal from being attempted — the self-inflicted outage ADR-0018's periodic-
//! token design exists to avoid. A token Vault will no longer renew (its max TTL, a
//! refusal, a lapse) is replaced by a fresh AppRole login, and the token it replaced is
//! revoked, retried until Vault confirms it. Fail-closed (`expire_now`) fires when the
//! leaf cannot be rotated before it expires, or when Vault denies the login once the
//! token has lapsed.
use crate::auth::LoginRefusal;
use crate::client::{PlaneClient, SupervisorCtx};
use crate::error::VaultError;
use crate::secrets_login::SecretsLogin;
use crate::supervisor::{
    leaf_rotate_deadline, next_wake, retry_action, retry_deadline, rotate_now, sleep_secs,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// Renew at ~2/3 of the token's ACTUAL lease — always STRICTLY below the lease so even
/// a sub-60s TTL renews before it expires (`.max(1)` guarantees forward progress on a
/// tiny lease). Pulled out so the outer loop and the deadline recompute after a renewal
/// use the identical cadence.
fn token_renew_after(lease_secs: u64) -> u64 {
    (lease_secs * 2 / 3).max(1)
}

impl PlaneClient {
    /// Spawn the background leaf supervisor on a SHARED handle (not `&mut self`, so
    /// serving and rotation proceed concurrently). **MUST be called after a successful
    /// `mint()`**: with no leaf held it fails closed at once.
    ///
    /// The leaf's age is tracked off its ACTUAL issued validity window
    /// (`SupervisorCtx::leaf_age_and_ttl_secs`); once `leaf_rotate_deadline` is due,
    /// `rotate_leaf()` is attempted ONCE. A failure re-arms the rotation deadline through
    /// `retry_action` → `retry_deadline`; sustained failure past the leaf's own remaining
    /// validity fails closed.
    ///
    /// The handle resolves to `RenewalExpired` when the leaf cannot be kept; at that
    /// point the shared identity is CLEARED (`SupervisorCtx::expire_now`) so
    /// `current_identity()` returns `None` (fail closed) whether or not the caller
    /// observes the handle.
    pub fn spawn_supervisor(&self) -> tokio::task::JoinHandle<VaultError> {
        let ctx = self.supervisor_ctx();
        tokio::spawn(async move { supervisor_loop(ctx).await })
    }
}

impl SecretsLogin {
    /// Spawn the background token supervisor. **MUST be called after a successful
    /// `log_in()`**: with no lease it fails closed at once.
    ///
    /// When its deadline (~2/3 of the current lease) is due, `renew_self` is attempted
    /// ONCE. On success the lease and next deadline recompute from the fresh lease; on a
    /// transient failure `retry_action` → `retry_deadline` re-arms the renewal to a
    /// sooner wake. A renewal capped below the previous lease, a zero lease, or an
    /// exhausted budget logs in again with the standing SecretID, and the token it
    /// replaced is revoked, retried until Vault confirms it. The handle resolves to
    /// `RenewalExpired` when Vault denies the login once the token has lapsed.
    pub fn spawn_supervisor(self: &Arc<Self>) -> tokio::task::JoinHandle<VaultError> {
        let login = Arc::clone(self);
        tokio::spawn(async move { supervisor_loop(login).await })
    }
}

/// Seam so the FULL supervisor loop (both token renewal AND leaf rotation) is
/// unit-testable without a live Vault. A `PlaneClient` keeps a leaf and a `SecretsLogin`
/// a token, so each real driver answers for one side alone; tests substitute a fake that
/// drives both and tracks call counts — letting a test drive a persistently-failing
/// rotation and assert a due token renewal is STILL attempted on its own deadline.
trait SupervisorDriver {
    /// False for a driver with no token: only its leaf is kept.
    fn renews_a_token(&self) -> bool;
    /// The last-known token lease (seconds); 0 before the first login.
    fn current_lease_secs(&self) -> u64;
    /// `(leaf_age_secs, leaf_ttl_secs)` off the current leaf's ACTUAL issued
    /// validity window — `rotate_now`/`leaf_rotate_deadline`'s inputs; `(0, 0)` with no
    /// leaf to keep.
    fn leaf_age_and_ttl_secs(&self) -> (u64, u64);
    /// One token-renewal attempt on the current token; returns the fresh lease.
    async fn renew_token_once(&self) -> Result<u64, VaultError>;
    /// A fresh leaf.
    async fn rotate_leaf(&self) -> Result<(), VaultError>;
    /// A fresh AppRole login; returns its lease.
    async fn log_in_again(&self) -> Result<u64, LoginRefusal>;
    /// Revokes the tokens logins replaced; true once none is left.
    async fn revoke_superseded(&self) -> bool;
    /// Fail-closed retirement of what the driver keeps.
    fn expire_now(&self) -> VaultError;
}

fn no_token() -> VaultError {
    VaultError::Renew("a plane client holds no Vault token".into())
}

impl SupervisorDriver for SupervisorCtx {
    fn renews_a_token(&self) -> bool {
        false
    }
    fn current_lease_secs(&self) -> u64 {
        0
    }
    fn leaf_age_and_ttl_secs(&self) -> (u64, u64) {
        SupervisorCtx::leaf_age_and_ttl_secs(self)
    }
    async fn renew_token_once(&self) -> Result<u64, VaultError> {
        Err(no_token())
    }
    async fn rotate_leaf(&self) -> Result<(), VaultError> {
        self.issue().await.map(drop)
    }
    async fn log_in_again(&self) -> Result<u64, LoginRefusal> {
        Err(LoginRefusal::Refused(no_token()))
    }
    async fn revoke_superseded(&self) -> bool {
        true
    }
    fn expire_now(&self) -> VaultError {
        SupervisorCtx::expire_now(self)
    }
}

impl SupervisorDriver for Arc<SecretsLogin> {
    fn renews_a_token(&self) -> bool {
        true
    }
    fn current_lease_secs(&self) -> u64 {
        SecretsLogin::current_lease_secs(self)
    }
    fn leaf_age_and_ttl_secs(&self) -> (u64, u64) {
        (0, 0)
    }
    async fn renew_token_once(&self) -> Result<u64, VaultError> {
        SecretsLogin::renew_token_once(self).await
    }
    async fn rotate_leaf(&self) -> Result<(), VaultError> {
        Err(VaultError::Issue("a Vault login holds no leaf".into()))
    }
    async fn log_in_again(&self) -> Result<u64, LoginRefusal> {
        SecretsLogin::log_in_again(self).await
    }
    async fn revoke_superseded(&self) -> bool {
        SecretsLogin::revoke_superseded(self).await
    }
    fn expire_now(&self) -> VaultError {
        VaultError::RenewalExpired
    }
}

/// The loop body, split out from `spawn_supervisor` so it's a plain `async fn` (no
/// `tokio::spawn` boilerplate) and GENERIC over the [`SupervisorDriver`] seam, so tests
/// drive the whole loop against a fake (no live Vault).
///
/// Token renewal and leaf rotation are INDEPENDENTLY scheduled, single-attempt-per-wake
/// (codex round-4 P1). Each holds its own deadline; a failed single
/// attempt re-arms only THAT operation's deadline (via `retry_deadline`) to a sooner
/// wake — it never loops inline, so the other operation's due attempt is never blocked.
/// The loop sleeps toward the earliest of the two deadlines (each already folding in
/// any pending retry-backoff deadline), at most `LONGEST_SLEEP_SECS` at a time.
async fn supervisor_loop<D: SupervisorDriver>(ctx: D) -> VaultError {
    // Fail closed if spawned before mint() — no token to renew, and we must never
    // guess an interval that could outlast a short lease. A client with no token is held
    // to its leaf instead.
    let renews = ctx.renews_a_token();
    let mut lease = ctx.current_lease_secs();
    let minted = match renews {
        true => lease > 0,
        false => ctx.leaf_age_and_ttl_secs().1 > 0,
    };
    if !minted {
        return ctx.expire_now();
    }
    let clock = Instant::now();
    let now = || clock.elapsed().as_secs();

    // Token-renewal schedule, in seconds-since-start:
    // - `token_deadline`  : when to attempt the next renewal (~2/3 of the lease; on a
    //   transient failure re-armed sooner by `retry_deadline`).
    // - `token_expires_at`: the token's hard expiry — the retry budget `retry_action`
    //   reasons about (recomputed from each successful renewal's fresh lease, which
    //   Vault may shorten near token_max_ttl).
    let (mut token_deadline, mut token_expires_at) = match renews {
        true => (
            now().saturating_add(token_renew_after(lease)),
            now().saturating_add(lease),
        ),
        false => (u64::MAX, u64::MAX),
    };
    let mut token_attempt: u32 = 0;
    // Leaf-rotation schedule: `leaf_backoff_until` is `Some` only while backing off a
    // failed rotation (so the loop waits the backoff instead of busy-retrying an
    // already-past natural rotation deadline); otherwise the natural
    // `leaf_rotate_deadline` (constant until a rotation issues a fresh leaf) governs.
    let mut leaf_backoff_until: Option<u64> = None;
    let mut leaf_attempt: u32 = 0;
    let mut superseded_at: Option<u64> = renews.then_some(0);
    let mut superseded_attempt: u32 = 0;

    loop {
        // Wake at the EARLIER of the token-renewal deadline and the leaf-rotation
        // deadline (each already folding in any pending retry-backoff). A leaf shorter
        // than ~1/3 of the token period would otherwise expire during a single 2/3-of-
        // token sleep (P1-C); an independent retry-backoff deadline likewise pulls the
        // wake sooner without blocking the other operation (P1 round-4).
        let t = now();
        let (leaf_age, leaf_ttl) = ctx.leaf_age_and_ttl_secs();
        // The leaf's effective wake deadline: while backing off a failed rotation, that
        // backoff deadline; otherwise the natural 2/3-TTL rotation point.
        let leaf_deadline =
            leaf_backoff_until.unwrap_or_else(|| leaf_rotate_deadline(t, leaf_age, leaf_ttl));
        let wake =
            next_wake(t, token_deadline, leaf_deadline).min(superseded_at.unwrap_or(u64::MAX));
        tokio::time::sleep(Duration::from_secs(sleep_secs(t, wake))).await;

        // --- Leaf rotation: at most ONE attempt when it is due. --------------------
        // Due = rotation is warranted (`rotate_now`, the mutation-tested T1 decision)
        // AND we are past any retry-backoff. Gating on both means waking early for the
        // TOKEN (while a rotation backoff is still pending) does NOT trigger a premature
        // rotation. A failure re-arms `leaf_backoff_until` and returns to the loop — it
        // does NOT retry inline, so a due token renewal below is still attempted.
        let (leaf_age, leaf_ttl) = ctx.leaf_age_and_ttl_secs();
        let backoff_elapsed = leaf_backoff_until.is_none_or(|d| now() >= d);
        if backoff_elapsed && rotate_now(leaf_age, leaf_ttl) {
            match ctx.rotate_leaf().await {
                Ok(()) => {
                    // Fresh leaf: clear any backoff and let the natural deadline (far in
                    // the future now) govern again.
                    leaf_backoff_until = None;
                    leaf_attempt = 0;
                }
                Err(_) => {
                    leaf_attempt += 1;
                    // Budget = the leaf's own remaining validity (ttl - age), recomputed
                    // from the live clock so it shrinks as real time passes.
                    let (age_now, ttl_now) = ctx.leaf_age_and_ttl_secs();
                    let remaining = ttl_now.saturating_sub(age_now);
                    match retry_deadline(now(), &retry_action(remaining, 0, leaf_attempt)) {
                        Some(d) => leaf_backoff_until = Some(d),
                        // Leaf genuinely un-rotatable before it expires → fail closed.
                        None => return ctx.expire_now(),
                    }
                }
            }
        }

        // --- Token renewal: at most ONE attempt when ITS deadline is due. ----------
        // A renewal Vault caps below the lease before it means the token nears its max
        // TTL; that, a zero lease, a lapsed token or an exhausted renewal budget each
        // log in again instead. A login Vault refuses once the token has lapsed expires
        // the identity; any other failed login retries on the capped backoff.
        if now() >= token_deadline {
            let mut log_in = now() >= token_expires_at;
            if !log_in {
                match ctx.renew_token_once().await {
                    Ok(fresh) if fresh > 0 && fresh >= lease => {
                        lease = fresh;
                        token_attempt = 0;
                        let n = now();
                        token_deadline = n.saturating_add(token_renew_after(lease));
                        token_expires_at = n.saturating_add(lease);
                    }
                    Ok(capped) => {
                        token_expires_at = now().saturating_add(capped);
                        log_in = true;
                    }
                    Err(_) => {
                        token_attempt += 1;
                        let remaining = token_expires_at.saturating_sub(now());
                        match retry_deadline(now(), &retry_action(remaining, 0, token_attempt)) {
                            Some(d) => token_deadline = d,
                            None => log_in = true,
                        }
                    }
                }
            }
            if log_in {
                let answer = ctx.log_in_again().await;
                if answer.is_ok() {
                    superseded_at = Some(now());
                }
                match answer {
                    Ok(fresh) if fresh > 0 => {
                        lease = fresh;
                        token_attempt = 0;
                        let n = now();
                        token_deadline = n.saturating_add(token_renew_after(lease));
                        token_expires_at = n.saturating_add(lease);
                    }
                    Err(LoginRefusal::Denied(_)) if now() >= token_expires_at => {
                        return ctx.expire_now();
                    }
                    _ => {
                        token_attempt = token_attempt.saturating_add(1);
                        token_deadline =
                            retry_deadline(now(), &retry_action(u64::MAX, 0, token_attempt))
                                .unwrap_or(u64::MAX);
                    }
                }
            }
        }

        // A superseded revoke is cut off when the next renewal or rotation falls due; its
        // tokens stay held and the retry backs off.
        if superseded_at.is_some_and(|d| now() >= d) {
            let t = now();
            let (age, ttl) = ctx.leaf_age_and_ttl_secs();
            let leaf_due = leaf_backoff_until.unwrap_or_else(|| leaf_rotate_deadline(t, age, ttl));
            let budget =
                Duration::from_secs(next_wake(t, token_deadline, leaf_due).saturating_sub(t));
            let revoked = tokio::time::timeout(budget, ctx.revoke_superseded())
                .await
                .unwrap_or(false);
            if revoked {
                superseded_at = None;
                superseded_attempt = 0;
            } else {
                superseded_attempt = superseded_attempt.saturating_add(1);
                superseded_at =
                    retry_deadline(now(), &retry_action(u64::MAX, 0, superseded_attempt));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::LONGEST_SLEEP_SECS;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    /// The fake Vault behind [`FakeDriver`]: leaf age and token age run on the paused
    /// tokio clock, a renewal is capped at the token's `token_max`, and a login issues a
    /// fresh token with the full `lease`.
    #[derive(Clone)]
    struct Shared {
        lease: Arc<AtomicU64>,
        leaf_age: Arc<AtomicU64>,
        leaf_issued: Arc<Mutex<Instant>>,
        leaf_ttl: Arc<AtomicU64>,
        token_max: Arc<AtomicU64>,
        token_born: Arc<Mutex<Instant>>,
        renew_calls: Arc<AtomicU32>,
        rotate_calls: Arc<AtomicU32>,
        login_calls: Arc<AtomicU32>,
        renew_ok_budget: Arc<AtomicU32>,
        renew_zero_lease: Arc<AtomicBool>,
        rotate_fail_first: Arc<AtomicU32>,
        login_fail_first: Arc<AtomicU32>,
        used_past_max: Arc<AtomicBool>,
        expired: Arc<AtomicBool>,
        probes: Arc<AtomicU32>,
        login_denied: Arc<AtomicBool>,
        superseded: Arc<AtomicU32>,
        revoke_calls: Arc<AtomicU32>,
        revoke_fail_first: Arc<AtomicU32>,
        revoke_takes: Arc<AtomicU64>,
        login_lease_zero: Arc<AtomicBool>,
        renews: Arc<AtomicBool>,
    }

    /// A driver probed this often is busy-spinning without advancing virtual time.
    const STUCK_LOOP_PROBE_LIMIT: u32 = 100_000;

    impl Shared {
        fn new(lease: u64, leaf_age: u64, leaf_ttl: u64) -> Self {
            Self {
                lease: Arc::new(AtomicU64::new(lease)),
                leaf_age: Arc::new(AtomicU64::new(leaf_age)),
                leaf_issued: Arc::new(Mutex::new(Instant::now())),
                leaf_ttl: Arc::new(AtomicU64::new(leaf_ttl)),
                token_max: Arc::new(AtomicU64::new(u64::MAX)),
                token_born: Arc::new(Mutex::new(Instant::now())),
                renew_calls: Arc::new(AtomicU32::new(0)),
                rotate_calls: Arc::new(AtomicU32::new(0)),
                login_calls: Arc::new(AtomicU32::new(0)),
                renew_ok_budget: Arc::new(AtomicU32::new(u32::MAX)),
                renew_zero_lease: Arc::new(AtomicBool::new(false)),
                rotate_fail_first: Arc::new(AtomicU32::new(0)),
                login_fail_first: Arc::new(AtomicU32::new(0)),
                used_past_max: Arc::new(AtomicBool::new(false)),
                expired: Arc::new(AtomicBool::new(false)),
                probes: Arc::new(AtomicU32::new(0)),
                login_denied: Arc::new(AtomicBool::new(false)),
                superseded: Arc::new(AtomicU32::new(0)),
                revoke_calls: Arc::new(AtomicU32::new(0)),
                revoke_fail_first: Arc::new(AtomicU32::new(0)),
                revoke_takes: Arc::new(AtomicU64::new(0)),
                login_lease_zero: Arc::new(AtomicBool::new(false)),
                renews: Arc::new(AtomicBool::new(true)),
            }
        }

        fn token_age(&self) -> u64 {
            self.token_born.lock().unwrap().elapsed().as_secs()
        }

        fn count(counter: &AtomicU32) -> u32 {
            counter.load(Ordering::Relaxed)
        }
    }

    struct FakeDriver(Shared);

    impl SupervisorDriver for FakeDriver {
        fn renews_a_token(&self) -> bool {
            self.0.renews.load(Ordering::Relaxed)
        }
        fn current_lease_secs(&self) -> u64 {
            self.0.lease.load(Ordering::Relaxed)
        }
        fn leaf_age_and_ttl_secs(&self) -> (u64, u64) {
            let probes = self.0.probes.fetch_add(1, Ordering::Relaxed) + 1;
            assert!(
                probes <= STUCK_LOOP_PROBE_LIMIT,
                "supervisor_loop appears stuck (>{STUCK_LOOP_PROBE_LIMIT} driver probes)"
            );
            let aged = self.0.leaf_issued.lock().unwrap().elapsed().as_secs();
            (
                self.0.leaf_age.load(Ordering::Relaxed).saturating_add(aged),
                self.0.leaf_ttl.load(Ordering::Relaxed),
            )
        }
        async fn renew_token_once(&self) -> Result<u64, VaultError> {
            let n = self.0.renew_calls.fetch_add(1, Ordering::Relaxed) + 1;
            let max = self.0.token_max.load(Ordering::Relaxed);
            let age = self.0.token_age();
            if age >= max {
                self.0.used_past_max.store(true, Ordering::Relaxed);
            }
            if n > self.0.renew_ok_budget.load(Ordering::Relaxed) {
                return Err(VaultError::Renew("fake renew failure".into()));
            }
            if self.0.renew_zero_lease.load(Ordering::Relaxed) {
                return Ok(0);
            }
            Ok(self
                .0
                .lease
                .load(Ordering::Relaxed)
                .min(max.saturating_sub(age)))
        }
        async fn rotate_leaf(&self) -> Result<(), VaultError> {
            let n = self.0.rotate_calls.fetch_add(1, Ordering::Relaxed) + 1;
            if n <= self.0.rotate_fail_first.load(Ordering::Relaxed) {
                return Err(VaultError::Issue("fake rotate_leaf failure".into()));
            }
            self.0.leaf_age.store(0, Ordering::Relaxed);
            *self.0.leaf_issued.lock().unwrap() = Instant::now();
            Ok(())
        }
        async fn log_in_again(&self) -> Result<u64, LoginRefusal> {
            let n = self.0.login_calls.fetch_add(1, Ordering::Relaxed) + 1;
            if self.0.login_denied.load(Ordering::Relaxed) {
                return Err(LoginRefusal::Denied(VaultError::Auth("fake denial".into())));
            }
            if n <= self.0.login_fail_first.load(Ordering::Relaxed) {
                return Err(LoginRefusal::Unknown(VaultError::Auth(
                    "fake login failure".into(),
                )));
            }
            *self.0.token_born.lock().unwrap() = Instant::now();
            self.0.superseded.fetch_add(1, Ordering::Relaxed);
            if self.0.login_lease_zero.load(Ordering::Relaxed) {
                return Ok(0);
            }
            Ok(self.0.lease.load(Ordering::Relaxed))
        }
        async fn revoke_superseded(&self) -> bool {
            self.0.revoke_calls.fetch_add(1, Ordering::Relaxed);
            let takes = self.0.revoke_takes.load(Ordering::Relaxed);
            if takes > 0 {
                tokio::time::sleep(Duration::from_secs(takes)).await;
            }
            if self.0.revoke_fail_first.load(Ordering::Relaxed)
                >= Shared::count(&self.0.revoke_calls)
            {
                return false;
            }
            self.0.superseded.store(0, Ordering::Relaxed);
            true
        }
        fn expire_now(&self) -> VaultError {
            self.0.expired.store(true, Ordering::Relaxed);
            VaultError::RenewalExpired
        }
    }

    async fn run_loop_bounded(driver: FakeDriver) -> VaultError {
        tokio::time::timeout(Duration::from_secs(10_000_000), supervisor_loop(driver))
            .await
            .expect("supervisor_loop must terminate (endless-sleep mutant?)")
    }

    /// `None` when the loop is still serving after `secs` of virtual time.
    async fn run_for(driver: FakeDriver, secs: u64) -> Option<VaultError> {
        tokio::time::timeout(Duration::from_secs(secs), supervisor_loop(driver))
            .await
            .ok()
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_with_no_token_only_rotates_its_leaf() {
        let shared = Shared::new(0, 0, 3_000);
        shared.renews.store(false, Ordering::Relaxed);
        assert!(run_for(FakeDriver(shared.clone()), 100_000).await.is_none());
        assert!(Shared::count(&shared.rotate_calls) >= 40);
        assert_eq!(Shared::count(&shared.renew_calls), 0);
        assert_eq!(Shared::count(&shared.login_calls), 0);
        assert_eq!(Shared::count(&shared.revoke_calls), 0);
        assert!(!shared.expired.load(Ordering::Relaxed));
    }

    fn a_leaf_only_driver(leaf_ttl: u64) -> Shared {
        let shared = Shared::new(0, 0, leaf_ttl);
        shared.renews.store(false, Ordering::Relaxed);
        shared
    }

    const PAST_THE_CAP: Duration = Duration::from_secs(LONGEST_SLEEP_SECS + 1);

    #[tokio::test(start_paused = true)]
    async fn a_wall_clock_jump_past_the_rotation_point_rotates_within_the_cap() {
        let shared = a_leaf_only_driver(72 * 3600);
        let supervisor = tokio::spawn(supervisor_loop(FakeDriver(shared.clone())));
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(Shared::count(&shared.rotate_calls), 0);

        shared.leaf_age.fetch_add(60 * 3600, Ordering::Relaxed);
        tokio::time::sleep(PAST_THE_CAP).await;
        assert_eq!(Shared::count(&shared.rotate_calls), 1);
        assert!(!shared.expired.load(Ordering::Relaxed));
        assert!(!supervisor.is_finished());
        supervisor.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_leaf_found_expired_after_a_jump_is_rotated_and_kept() {
        let shared = a_leaf_only_driver(72 * 3600);
        let supervisor = tokio::spawn(supervisor_loop(FakeDriver(shared.clone())));
        tokio::time::sleep(Duration::from_secs(3600)).await;

        shared.leaf_age.fetch_add(100 * 3600, Ordering::Relaxed);
        tokio::time::sleep(PAST_THE_CAP).await;
        assert_eq!(Shared::count(&shared.rotate_calls), 1);
        assert!(!shared.expired.load(Ordering::Relaxed));
        assert!(!supervisor.is_finished());
        supervisor.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_capped_wakes_call_nothing_on_the_driver() {
        let shared = Shared::new(1_000_000, 0, 1_000_000);
        let probe = shared.clone();
        let hours = 10;

        assert!(run_for(FakeDriver(shared), hours * 3600).await.is_none());
        let wakes = hours * 3600 / LONGEST_SLEEP_SECS;
        assert!(
            u64::from(Shared::count(&probe.probes)) >= 2 * wakes,
            "{} probes in {hours} hours",
            Shared::count(&probe.probes)
        );
        assert_eq!(Shared::count(&probe.rotate_calls), 0);
        assert_eq!(Shared::count(&probe.renew_calls), 0);
        assert_eq!(Shared::count(&probe.login_calls), 0);
        assert_eq!(
            Shared::count(&probe.revoke_calls),
            1,
            "only the start's revoke"
        );
        assert!(!probe.expired.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_with_no_token_and_no_leaf_fails_closed() {
        let shared = Shared::new(1_000, 0, 0);
        shared.renews.store(false, Ordering::Relaxed);
        assert!(matches!(
            run_loop_bounded(FakeDriver(shared.clone())).await,
            VaultError::RenewalExpired
        ));
        assert_eq!(Shared::count(&shared.rotate_calls), 0);
    }

    struct CountingSource {
        ca: crate::test_pki::TestCa,
        issued: AtomicU32,
    }

    impl crate::LeafSource for CountingSource {
        fn issue<'a>(
            &'a self,
            csr_der: &'a [u8],
        ) -> crate::standing::BoxFuture<'a, Result<Vec<u8>, VaultError>> {
            Box::pin(async move {
                let first = self.issued.fetch_add(1, Ordering::Relaxed) == 0;
                let key = maknae_crypto::ca::csr_public_key(csr_der).unwrap();
                let uri = egress().san(crate::test_pki::TRUST_DOMAIN);
                Ok(self
                    .ca
                    .leaf_for_key(&key, &uri, first.then_some((2000, 2030))))
            })
        }
    }

    fn egress() -> crate::PlaneSubject {
        crate::PlaneSubject::Fixed(crate::Plane::Egress)
    }

    fn sourced() -> (Arc<CountingSource>, PlaneClient) {
        maknae_crypto::init().unwrap();
        let source = Arc::new(CountingSource {
            ca: crate::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87),
            issued: AtomicU32::new(0),
        });
        let client = PlaneClient::with_source(
            egress(),
            crate::test_pki::TRUST_DOMAIN,
            Arc::clone(&source) as Arc<dyn crate::LeafSource>,
        )
        .unwrap();
        (source, client)
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_with_a_leaf_source_rotates_its_leaf_and_renews_no_token() {
        let (source, client) = sourced();
        let first = client.mint().await.unwrap().leaf_pem().to_string();
        let supervisor = client.spawn_supervisor();
        tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        assert!(
            !supervisor.is_finished(),
            "the supervisor still keeps the leaf"
        );
        assert_eq!(Shared::count(&source.issued), 2);
        let now = client.current_identity().expect("a leaf is held");
        assert_ne!(now.leaf_pem(), first, "the rotated leaf is the one held");
        supervisor.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_leaf_source_client_supervised_before_it_holds_a_leaf_fails_closed() {
        let (source, client) = sourced();
        let ended = tokio::time::timeout(Duration::from_secs(60), client.spawn_supervisor())
            .await
            .expect("the supervisor ends")
            .unwrap();
        assert!(matches!(ended, VaultError::RenewalExpired));
        assert_eq!(Shared::count(&source.issued), 0);
        assert!(client.current_identity().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn spawn_before_mint_fails_closed() {
        let shared = Shared::new(0, 48 * 3600, 72 * 3600);
        let probe = shared.clone();
        let err = run_loop_bounded(FakeDriver(shared)).await;
        assert!(matches!(err, VaultError::RenewalExpired));
        assert!(probe.expired.load(Ordering::Relaxed));
        assert_eq!(Shared::count(&probe.renew_calls), 0);
        assert_eq!(Shared::count(&probe.rotate_calls), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn failing_rotation_does_not_starve_token_renewal() {
        let shared = Shared::new(100, 48 * 3600, 72 * 3600);
        shared.rotate_fail_first.store(u32::MAX, Ordering::Relaxed);
        shared.renew_ok_budget.store(1, Ordering::Relaxed);
        shared.login_fail_first.store(u32::MAX, Ordering::Relaxed);
        let probe = shared.clone();

        let err = run_loop_bounded(FakeDriver(shared)).await;
        assert!(matches!(err, VaultError::RenewalExpired));
        assert!(probe.expired.load(Ordering::Relaxed));
        assert!(Shared::count(&probe.renew_calls) >= 2);
        assert!(Shared::count(&probe.rotate_calls) >= 2);
    }

    #[tokio::test(start_paused = true)]
    async fn sustained_rotation_failure_fails_closed_independently() {
        let shared = Shared::new(1_000_000, 95, 100);
        shared.rotate_fail_first.store(u32::MAX, Ordering::Relaxed);
        let probe = shared.clone();

        let err = run_loop_bounded(FakeDriver(shared)).await;
        assert!(matches!(err, VaultError::RenewalExpired));
        assert!(probe.expired.load(Ordering::Relaxed));
        assert!(Shared::count(&probe.rotate_calls) >= 1);
        assert_eq!(Shared::count(&probe.renew_calls), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_token_retries_its_login_without_expiring_a_valid_leaf() {
        let shared = Shared::new(6, 48 * 3600, 72 * 3600);
        shared.renew_ok_budget.store(0, Ordering::Relaxed);
        shared.login_fail_first.store(u32::MAX, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 1000).await.is_none());
        assert!(!probe.expired.load(Ordering::Relaxed));
        assert_eq!(
            Shared::count(&probe.rotate_calls),
            1,
            "a successful rotation must not be retried or busy-looped"
        );
        assert!(Shared::count(&probe.renew_calls) >= 1);
        assert!(Shared::count(&probe.login_calls) >= 10);
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_lease_renewal_logs_in_again() {
        let shared = Shared::new(6, 0, u64::MAX);
        shared.renew_zero_lease.store(true, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 1000).await.is_none());
        assert!(!probe.expired.load(Ordering::Relaxed));
        let renews = Shared::count(&probe.renew_calls);
        assert!(renews >= 10);
        assert_eq!(Shared::count(&probe.login_calls), renews);
        assert_eq!(Shared::count(&probe.rotate_calls), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_driven_past_its_max_is_replaced_and_the_client_keeps_serving() {
        let shared = Shared::new(100, 0, u64::MAX);
        shared.token_max.store(300, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 10_000).await.is_none());
        assert!(!probe.expired.load(Ordering::Relaxed));
        let (logins, renews) = (
            Shared::count(&probe.login_calls),
            Shared::count(&probe.renew_calls),
        );
        assert!(logins >= 30);
        assert!(
            renews <= 5 * logins,
            "a renewal Vault capped below the lease must log in again, not keep renewing \
             the tail ({renews} renewals, {logins} logins)"
        );
        assert!(
            !probe.used_past_max.load(Ordering::Relaxed),
            "a token was renewed after its max TTL"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_vault_cannot_answer_is_retried_until_one_succeeds() {
        let shared = Shared::new(100, 0, u64::MAX);
        shared.token_max.store(150, Ordering::Relaxed);
        shared.login_fail_first.store(3, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 2000).await.is_none());
        assert!(!probe.expired.load(Ordering::Relaxed));
        assert!(Shared::count(&probe.login_calls) >= 6);
    }

    #[tokio::test(start_paused = true)]
    async fn a_renewal_refused_past_its_budget_logs_in_again() {
        let shared = Shared::new(100, 0, u64::MAX);
        shared.renew_ok_budget.store(0, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 1000).await.is_none());
        assert!(!probe.expired.load(Ordering::Relaxed));
        let logins = Shared::count(&probe.login_calls);
        assert!(
            (5..=20).contains(&logins),
            "{logins} logins in 1000s of a 100s lease"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_vault_denies_expires_the_identity_once_the_token_has_lapsed() {
        let shared = Shared::new(100, 0, u64::MAX);
        shared.token_max.store(150, Ordering::Relaxed);
        shared.login_denied.store(true, Ordering::Relaxed);
        let probe = shared.clone();
        let started = Instant::now();

        let err = run_loop_bounded(FakeDriver(shared)).await;
        assert!(matches!(err, VaultError::RenewalExpired));
        assert!(probe.expired.load(Ordering::Relaxed));
        assert!(Shared::count(&probe.login_calls) >= 2);
        assert!(started.elapsed() >= Duration::from_secs(150));
    }

    #[tokio::test(start_paused = true)]
    async fn a_superseded_token_whose_revoke_fails_is_retried_until_revoked() {
        let shared = Shared::new(100, 0, u64::MAX);
        shared.token_max.store(150, Ordering::Relaxed);
        shared.revoke_fail_first.store(3, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 300).await.is_none());
        let (logins, revokes) = (
            Shared::count(&probe.login_calls),
            Shared::count(&probe.revoke_calls),
        );
        assert!(
            logins >= 1 && revokes >= logins + 3,
            "{logins} logins, {revokes} revokes"
        );
        assert_eq!(Shared::count(&probe.superseded), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_superseded_before_the_loop_starts_is_revoked() {
        let shared = Shared::new(100, 0, u64::MAX);
        shared.superseded.store(1, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 10).await.is_none());
        assert_eq!(Shared::count(&probe.login_calls), 0);
        assert_eq!(Shared::count(&probe.superseded), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_lease_login_still_revokes_what_it_superseded() {
        let shared = Shared::new(100, 0, u64::MAX);
        shared.renew_ok_budget.store(0, Ordering::Relaxed);
        shared.login_lease_zero.store(true, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 500).await.is_none());
        assert!(Shared::count(&probe.login_calls) >= 2);
        assert_eq!(Shared::count(&probe.superseded), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_superseded_revoke_never_delays_a_due_renewal() {
        let shared = Shared::new(30, 0, u64::MAX);
        shared.superseded.store(1, Ordering::Relaxed);
        shared.revoke_takes.store(1000, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 201).await.is_none());
        let renews = Shared::count(&probe.renew_calls);
        assert!(renews >= 10, "{renews} renewals in 201s of a 20s schedule");
        assert!(Shared::count(&probe.revoke_calls) >= 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_superseded_revoke_never_delays_a_due_rotation() {
        let shared = Shared::new(100_000, 0, 30);
        shared.superseded.store(1, Ordering::Relaxed);
        shared.revoke_takes.store(1000, Ordering::Relaxed);
        let probe = shared.clone();

        assert!(run_for(FakeDriver(shared), 201).await.is_none());
        assert!(!probe.expired.load(Ordering::Relaxed));
        let rotations = Shared::count(&probe.rotate_calls);
        assert!(
            rotations >= 9,
            "{rotations} rotations in 201s of a 30s leaf"
        );
    }
}
