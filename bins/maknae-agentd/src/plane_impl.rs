//! The production [`TaskPlane`](maknae_agent::task_driver::TaskPlane): the agent's
//! loop plane over the kernel's agent socket, under the leaf the kernel issues it; the
//! agent's own secrets are read under its separate Vault login.
use maknae_agent::budget::ContextBudget;
use maknae_agent::drive::{Budget, LoopEvent};
use maknae_agent::task_driver::{self, DriverConfig, DriverEvent};
use maknae_config::{AgentClientConfig, AgentId, TransportConfig};
use maknae_loop::agent::{AgentPlane, PersonaFiles, TaskTrust};
use maknae_loop::control::ControlLink;
use maknae_loop::keys::AgentKeys;
use maknae_loop::plane::{LoopPlane, PlaneDial};
use maknae_vault::{ControlTrust, PlaneClient, SecretsLogin, VaultError};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

pub const MAX_STEPS: u32 = 8;
pub const MAX_TOOL_CALLS_PER_STEP: u32 = 4;

pub type Plane = AgentPlane<AgentKeys, PersonaFiles, PlaneDial>;

pub fn persona_mode(mode: maknae_config::PersonaMode) -> task_driver::PersonaMode {
    match mode {
        maknae_config::PersonaMode::Admin => task_driver::PersonaMode::Admin,
        maknae_config::PersonaMode::SelfAuthored => task_driver::PersonaMode::Own,
    }
}

pub fn driver_config(cfg: &AgentClientConfig, home: &str) -> Result<DriverConfig, String> {
    let context = ContextBudget::new(cfg.provider.context_tokens, cfg.provider.output_tokens)
        .map_err(|e| format!("agent.yaml: provider: {e}"))?;
    Ok(DriverConfig {
        home: home.to_string(),
        persona: persona_mode(cfg.persona),
        budget: Budget {
            max_steps: MAX_STEPS,
            max_tool_calls_per_step: MAX_TOOL_CALLS_PER_STEP,
        },
        context,
    })
}

/// One line per event, naming no task text.
pub fn describe(event: &DriverEvent) -> Option<String> {
    match event {
        DriverEvent::Ended { task, ending } => Some(match task {
            Some(id) => format!("task {id} ended: {ending:?}"),
            None => format!("a delivered task ended: {ending:?}"),
        }),
        DriverEvent::CloseFailed(e) => Some(format!("closing a task's conversation failed: {e:?}")),
        DriverEvent::AddendumRefused { task, class } => Some(format!(
            "task {task}: an addendum did not verify ({}); its bindings were not taken",
            class.as_str()
        )),
        DriverEvent::Loop(LoopEvent::Diagnostic(d)) => Some(d.clone()),
        DriverEvent::Loop(LoopEvent::Stopped(reason)) => {
            Some(format!("a step stopped: {reason:?}"))
        }
        DriverEvent::Loop(_) => None,
    }
}

pub fn task_trust(cfg: &AgentClientConfig, trust: Arc<ControlTrust>) -> TaskTrust {
    TaskTrust {
        trust,
        trust_domain: cfg.trust_domain.clone(),
        agent: cfg.agent.clone(),
    }
}

pub struct Connected {
    pub plane: Plane,
    pub control: ControlLink<PlaneDial>,
}

pub struct Assembly<'a> {
    pub config_dir: &'a Path,
    pub cfg: &'a AgentClientConfig,
    pub client: Arc<PlaneClient>,
    pub login: Arc<SecretsLogin>,
    pub trust: Arc<ControlTrust>,
    /// The kernel's revocation list the trust checks against, which its control session fills.
    pub crl: Arc<maknae_vault::Crl>,
    pub seal_key: maknae_seal::SealPublicKey,
    pub home: PathBuf,
    pub owner: u32,
}

/// The host's transport section is not read: its defaults, with what enrollment copied.
pub fn agent_transport(cfg: &AgentClientConfig) -> Result<TransportConfig, String> {
    if maknae_config::control_socket_path(&cfg.agent_socket_path) == cfg.agent_socket_path {
        return Err(format!(
            "agent.yaml: agent_socket_path must not be named {}",
            maknae_config::CONTROL_SOCKET_NAME
        ));
    }
    let mut transport = maknae_config::transport_from_section(None).map_err(|e| e.to_string())?;
    transport.agent_socket_path = cfg.agent_socket_path.clone();
    transport.prompt_max_bytes = cfg.prompt_max_bytes;
    Ok(transport)
}

/// The agent's provider keys, read under its own Vault login.
pub fn agent_keys(
    cfg: &AgentClientConfig,
    login: Arc<SecretsLogin>,
    seal_key: maknae_seal::SealPublicKey,
) -> AgentKeys {
    AgentKeys::new(
        login,
        cfg.provider.clone(),
        cfg.kv_mount.clone(),
        cfg.agent_prefix.clone(),
        cfg.agent.clone(),
        seal_key,
    )
}

pub fn connect(a: Assembly<'_>) -> Result<Connected, String> {
    let cfg = a.cfg;
    let transport = agent_transport(cfg)?;
    let write_max = transport.prompt_max_bytes;
    let keys = agent_keys(cfg, a.login, a.seal_key);
    let output_tokens = cfg.provider.output_tokens;
    let control = ControlLink::new(
        PlaneDial::new(
            maknae_config::control_socket_path(&transport.agent_socket_path),
            Arc::clone(&a.client),
            Arc::clone(&a.trust),
        ),
        transport.clone(),
        Arc::clone(&a.crl),
    );
    let plane = LoopPlane::for_agent(
        transport,
        Arc::clone(&a.trust),
        output_tokens,
        write_max,
        keys,
        a.client,
    )?;
    let trust = task_trust(cfg, a.trust);
    let personas = PersonaFiles {
        config_dir: a.config_dir.to_path_buf(),
        agent: cfg.agent.clone(),
        home: a.home,
        owner: a.owner,
    };
    let note = Box::new(|event: DriverEvent| {
        if let Some(line) = describe(&event) {
            eprintln!("maknae-agentd: {line}");
        }
    });
    Ok(Connected {
        plane: AgentPlane::new(plane, trust, personas, note),
        control,
    })
}

/// A supervisor holds its credential across at most one request to the kernel or Vault.
pub const LEAF_STOP_WAIT: Duration =
    match maknae_vault::ISSUE_WITHIN.as_nanos() >= maknae_vault::PLANE_HTTP_TIMEOUT.as_nanos() {
        true => maknae_vault::ISSUE_WITHIN,
        false => maknae_vault::PLANE_HTTP_TIMEOUT,
    };

/// Something the daemon holds and keeps current: its plane leaf, or its Vault login.
pub trait Credential: Send + Sync + 'static {
    /// What the journal calls it.
    const WHAT: &'static str;
    fn obtain(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// Keeps it current; resolves only when it gives up.
    fn supervise(self: &Arc<Self>) -> tokio::task::JoinHandle<VaultError>;
    fn release(&self) -> impl Future<Output = Result<(), String>> + Send;
}

impl Credential for PlaneClient {
    const WHAT: &'static str = "the plane leaf";
    async fn obtain(&self) -> Result<(), String> {
        self.mint().await.map(drop).map_err(|e| e.to_string())
    }
    fn supervise(self: &Arc<Self>) -> tokio::task::JoinHandle<VaultError> {
        self.spawn_supervisor()
    }
    async fn release(&self) -> Result<(), String> {
        self.retire();
        Ok(())
    }
}

impl Credential for SecretsLogin {
    const WHAT: &'static str = "the Vault login";
    async fn obtain(&self) -> Result<(), String> {
        self.log_in().await.map_err(|e| e.to_string())
    }
    fn supervise(self: &Arc<Self>) -> tokio::task::JoinHandle<VaultError> {
        self.spawn_supervisor()
    }
    async fn release(&self) -> Result<(), String> {
        self.shutdown().await.map_err(|e| e.to_string())
    }
}

/// Obtains `cred` until it is held, waiting `LEAF_WAIT_FIRST` and doubling to
/// `LEAF_WAIT_MAX` between attempts; `false` when `stop` came first.
pub async fn hold<C: Credential>(cred: &C, stop: &watch::Receiver<bool>) -> bool {
    let mut wait = maknae_vault::LEAF_WAIT_FIRST;
    loop {
        if *stop.borrow() {
            return false;
        }
        match cred.obtain().await {
            Ok(()) => return true,
            Err(e) => eprintln!(
                "maknae-agentd: {} could not be obtained ({e}); retrying in {}s",
                C::WHAT,
                wait.as_secs()
            ),
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = crate::shutdown::stopped(stop.clone()) => return false,
        }
        wait = maknae_vault::next_leaf_wait(wait);
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<VaultError>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Keeps `cred` current: obtains it unless `held`, supervises it, and obtains it again
/// whenever its supervisor gives up. On `done` the supervisor is aborted and reaped
/// before this returns.
async fn keep<C: Credential>(cred: Arc<C>, done: watch::Receiver<bool>, held: bool) {
    if !held && !hold(&*cred, &done).await {
        return;
    }
    loop {
        let mut supervisor = AbortOnDrop(cred.supervise());
        let gave_up = tokio::select! {
            r = &mut supervisor.0 => r,
            () = crate::shutdown::stopped(done.clone()) => {
                supervisor.0.abort();
                let _ = (&mut supervisor.0).await;
                return;
            }
        };
        match gave_up {
            Ok(e) => eprintln!(
                "maknae-agentd: {} lapsed ({e}); obtaining it again",
                C::WHAT
            ),
            Err(e) => eprintln!(
                "maknae-agentd: the supervisor of {} ended ({e}); obtaining it again",
                C::WHAT
            ),
        }
        if !hold(&*cred, &done).await {
            return;
        }
    }
}

async fn reap(keeper: &mut tokio::task::JoinHandle<()>) {
    if tokio::time::timeout(LEAF_STOP_WAIT, &mut *keeper)
        .await
        .is_err()
    {
        keeper.abort();
        let _ = keeper.await;
    }
}

/// Keeps the Vault login from the start, independently of the leaf. Once the leaf is
/// held, keeps it and runs `serve`; nothing is served before. A stop before the start
/// obtains nothing; one before the leaf is held ends the wait. Then, whatever `serve` returned, reaps both supervisors,
/// retires the leaf and revokes the login within `PLANE_SHUTDOWN_BOUND`.
pub async fn run_held<L, S, F>(
    leaf: Arc<L>,
    login: Arc<S>,
    stop: &watch::Receiver<bool>,
    serve: F,
) -> Result<(), String>
where
    L: Credential,
    S: Credential,
    F: Future<Output = Result<(), String>>,
{
    if *stop.borrow() {
        return Ok(());
    }
    let (done, rx) = watch::channel(false);
    let mut secrets = tokio::spawn(keep(Arc::clone(&login), rx.clone(), false));
    let mut leaves = None;
    let result = match hold(&*leaf, stop).await {
        true => {
            leaves = Some(tokio::spawn(keep(Arc::clone(&leaf), rx, true)));
            serve.await
        }
        false => Ok(()),
    };
    let _ = done.send(true);
    match leaves.as_mut() {
        Some(leaves) => {
            tokio::join!(reap(&mut secrets), reap(leaves));
        }
        None => reap(&mut secrets).await,
    }
    let retired = leaf
        .release()
        .await
        .map_err(|e| format!("retiring {} failed: {e}", L::WHAT));
    let revoked =
        match tokio::time::timeout(maknae_vault::PLANE_SHUTDOWN_BOUND, login.release()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("revoking {} failed: {e}", S::WHAT)),
            Err(_elapsed) => Err(format!(
                "revoking {} did not finish within {}s; the token may stay valid until its TTL",
                S::WHAT,
                maknae_vault::PLANE_SHUTDOWN_BOUND.as_secs()
            )),
        };
    let failures: Vec<String> = [result, retired, revoked]
        .into_iter()
        .filter_map(Result::err)
        .collect();
    match failures.is_empty() {
        true => Ok(()),
        false => Err(failures.join("; and ")),
    }
}

/// The trust anchored on the internal issuer under `config_dir`, its file `owner`'s from `from`
/// down, and the revocation list that trust checks against.
pub fn issuer_trust(
    config_dir: &Path,
    owner: u32,
    from: &Path,
    internal: maknae_crypto::Internal,
) -> Result<(Arc<ControlTrust>, Arc<maknae_vault::Crl>), String> {
    let ca = maknae_vault::load_owned_ca_pin_in(&config_dir.join("tls"), owner, from)
        .map_err(|e| e.to_string())?;
    let crl = maknae_vault::Crl::none();
    let trust =
        ControlTrust::from_pin(&ca, Arc::clone(&crl), internal).map_err(|e| e.to_string())?;
    Ok((trust, crl))
}

pub fn agent_id(args: &[String]) -> Result<AgentId, String> {
    match args {
        [id] => AgentId::parse(id).map_err(|e| format!("{id:?} is not an agent id: {}", e.0)),
        _ => Err("usage: maknae-agentd <agent-id>".into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_agent::task_driver::{Ending, VerifyClass};
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_proto::TaskId;

    fn cfg() -> AgentClientConfig {
        AgentClientConfig {
            agent: AgentId::parse("hobi").unwrap(),
            vault_url: "https://vault.example:8200".into(),
            approle_mount: "maknae-agent-approle".into(),
            role_id: "role-uuid-1".into(),
            kv_mount: "maknae-kv".into(),
            agent_prefix: "maknae/agents".into(),
            trust_domain: "maknae.example".into(),
            agent_socket_path: PathBuf::from("/run/maknae-agent/maknaed.sock"),
            prompt_max_bytes: 262_144,
            provider: maknae_config::AgentProvider {
                provider: "openai".into(),
                model: "gpt-5.6".into(),
                key_subpath: "openai/hobi".into(),
                key_field: "api_key".into(),
                context_tokens: 128_000,
                output_tokens: Some(16_000),
            },
            persona: maknae_config::PersonaMode::SelfAuthored,
        }
    }

    #[test]
    fn the_transport_takes_the_socket_and_prompt_bound_enrollment_copied() {
        let t = agent_transport(&cfg()).unwrap();
        assert_eq!(
            t.agent_socket_path,
            PathBuf::from("/run/maknae-agent/maknaed.sock")
        );
        assert_eq!(t.prompt_max_bytes, 262_144);
    }

    #[test]
    fn the_control_socket_is_beside_the_agent_socket_and_never_is_it() {
        let t = agent_transport(&cfg()).unwrap();
        assert_eq!(
            maknae_config::control_socket_path(&t.agent_socket_path),
            PathBuf::from("/run/maknae-agent/control.sock")
        );
        let mut named = cfg();
        named.agent_socket_path = PathBuf::from("/run/maknae-agent/control.sock");
        let err = agent_transport(&named).unwrap_err();
        assert!(err.contains("agent_socket_path"), "{err}");
    }

    #[test]
    fn the_driver_runs_in_the_agents_home_with_its_persona_mode_and_context() {
        let got = driver_config(&cfg(), "/var/lib/hobi").unwrap();
        assert_eq!(got.home, "/var/lib/hobi");
        assert_eq!(got.persona, task_driver::PersonaMode::Own);
        assert_eq!(
            (got.budget.max_steps, got.budget.max_tool_calls_per_step),
            (MAX_STEPS, MAX_TOOL_CALLS_PER_STEP)
        );
        assert_eq!(
            got.context,
            ContextBudget::new(128_000, Some(16_000)).unwrap()
        );
        assert_eq!(
            persona_mode(maknae_config::PersonaMode::Admin),
            task_driver::PersonaMode::Admin
        );
        let mut huge = cfg();
        huge.provider.context_tokens = u64::MAX;
        assert!(driver_config(&huge, "/var/lib/hobi").is_err());
    }

    #[test]
    fn an_event_line_names_the_task_and_its_ending_and_nothing_else() {
        let id = TaskId([0x29; 16]);
        let line = describe(&DriverEvent::Ended {
            task: Some(id),
            ending: Ending::Unverified(VerifyClass::NotKernel),
        })
        .unwrap();
        assert!(line.contains(&id.to_string()), "{line}");
        assert!(line.contains("Unverified(NotKernel)"), "{line}");
        assert_eq!(
            describe(&DriverEvent::Ended {
                task: None,
                ending: Ending::Undecodable
            }),
            Some("a delivered task ended: Undecodable".into())
        );
        assert_eq!(describe(&DriverEvent::Loop(LoopEvent::Answered)), None);
        assert_eq!(
            describe(&DriverEvent::AddendumRefused {
                task: id,
                class: VerifyClass::Task,
            }),
            Some(format!(
                "task {id}: an addendum did not verify (task); its bindings were not taken"
            ))
        );
    }

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A credential that records what the lifecycle did to it. `LEAF` names which side
    /// it stands for.
    #[derive(Default)]
    struct Fake<const LEAF: bool> {
        obtain_fails: bool,
        obtained: AtomicUsize,
        gives_up_once: AtomicBool,
        release_hangs: bool,
        release_fails: bool,
        /// Supervisors running across every fake that shares it.
        running: Arc<AtomicUsize>,
        released_with_running: std::sync::Mutex<Vec<usize>>,
    }

    type FakeLeaf = Fake<true>;
    type FakeLogin = Fake<false>;

    struct Running(Arc<AtomicUsize>);
    impl Drop for Running {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl<const LEAF: bool> Credential for Fake<LEAF> {
        const WHAT: &'static str = match LEAF {
            true => "the fake leaf",
            false => "the fake login",
        };
        async fn obtain(&self) -> Result<(), String> {
            self.obtained.fetch_add(1, Ordering::SeqCst);
            match self.obtain_fails {
                true => Err("sentinel-629-vault-down".into()),
                false => Ok(()),
            }
        }
        fn supervise(self: &Arc<Self>) -> tokio::task::JoinHandle<VaultError> {
            let running = Arc::clone(&self.running);
            running.fetch_add(1, Ordering::SeqCst);
            let gives_up = self.gives_up_once.swap(false, Ordering::SeqCst);
            tokio::spawn(async move {
                let _running = Running(running);
                if !gives_up {
                    std::future::pending::<()>().await;
                }
                VaultError::RenewalExpired
            })
        }
        async fn release(&self) -> Result<(), String> {
            self.released_with_running
                .lock()
                .unwrap()
                .push(self.running.load(Ordering::SeqCst));
            if self.release_hangs {
                std::future::pending::<()>().await;
            }
            match self.release_fails {
                true => Err("sentinel-629-revoke-refused".into()),
                false => Ok(()),
            }
        }
    }

    fn sharing<const LEAF: bool>(running: &Arc<AtomicUsize>, fake: Fake<LEAF>) -> Arc<Fake<LEAF>> {
        Arc::new(Fake {
            running: Arc::clone(running),
            ..fake
        })
    }

    fn pair() -> (Arc<FakeLeaf>, Arc<FakeLogin>) {
        let running = Arc::new(AtomicUsize::new(0));
        (
            sharing(&running, FakeLeaf::default()),
            sharing(&running, FakeLogin::default()),
        )
    }

    fn running_stop() -> watch::Receiver<bool> {
        let (tx, rx) = crate::shutdown::stop_signal();
        std::mem::forget(tx);
        rx
    }

    #[tokio::test(start_paused = true)]
    async fn both_supervisors_are_reaped_before_the_leaf_is_retired_and_the_login_revoked() {
        let (leaf, login) = pair();
        let ran = run_held(
            Arc::clone(&leaf),
            Arc::clone(&login),
            &running_stop(),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            },
        )
        .await;
        assert_eq!(ran, Ok(()));
        assert_eq!(*leaf.released_with_running.lock().unwrap(), [0]);
        assert_eq!(*login.released_with_running.lock().unwrap(), [0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_after_the_leaf_is_held_still_reaps_and_revokes() {
        let (leaf, login) = pair();
        let ran = run_held(
            Arc::clone(&leaf),
            Arc::clone(&login),
            &running_stop(),
            async {
                tokio::task::yield_now().await;
                Err("sentinel-629-connect-failed".to_string())
            },
        )
        .await;
        assert_eq!(ran, Err("sentinel-629-connect-failed".to_string()));
        assert_eq!(*leaf.released_with_running.lock().unwrap(), [0]);
        assert_eq!(*login.released_with_running.lock().unwrap(), [0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoke_that_hangs_ends_at_the_shutdown_bound() {
        let running = Arc::new(AtomicUsize::new(0));
        let leaf = sharing(&running, FakeLeaf::default());
        let login = sharing(
            &running,
            FakeLogin {
                release_hangs: true,
                ..Default::default()
            },
        );
        let start = tokio::time::Instant::now();
        let ran = run_held(leaf, Arc::clone(&login), &running_stop(), async { Ok(()) }).await;
        let err = ran.unwrap_err();
        assert!(
            err.contains("revoking the fake login did not finish"),
            "{err}"
        );
        assert!(err.contains("may stay valid until its TTL"), "{err}");
        assert_eq!(start.elapsed(), maknae_vault::PLANE_SHUTDOWN_BOUND);
        assert_eq!(login.released_with_running.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoke_that_fails_is_a_failed_exit() {
        let running = Arc::new(AtomicUsize::new(0));
        let login = sharing(
            &running,
            FakeLogin {
                release_fails: true,
                ..Default::default()
            },
        );
        let leaf = sharing(&running, FakeLeaf::default());
        let err = run_held(leaf, login, &running_stop(), async { Ok(()) })
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "revoking the fake login failed: sentinel-629-revoke-refused"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_serve_a_failed_retire_and_a_failed_revoke_are_all_reported() {
        let running = Arc::new(AtomicUsize::new(0));
        let err = run_held(
            sharing(
                &running,
                FakeLeaf {
                    release_fails: true,
                    ..Default::default()
                },
            ),
            sharing(
                &running,
                FakeLogin {
                    release_fails: true,
                    ..Default::default()
                },
            ),
            &running_stop(),
            async { Err("sentinel-629-serve-down".to_string()) },
        )
        .await
        .unwrap_err();
        assert_eq!(
            err,
            "sentinel-629-serve-down; and retiring the fake leaf failed: \
             sentinel-629-revoke-refused; and revoking the fake login failed: \
             sentinel-629-revoke-refused"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_release_that_completes_leaves_a_clean_exit_clean() {
        let (leaf, login) = pair();
        assert_eq!(
            run_held(leaf, login, &running_stop(), async { Ok(()) }).await,
            Ok(())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_stop_signal_ends_the_wait_for_a_credential() {
        let login = FakeLogin {
            obtain_fails: true,
            ..Default::default()
        };
        let (tx, rx) = crate::shutdown::stop_signal();
        let start = tokio::time::Instant::now();
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(20)).await;
            tx.send(true).unwrap();
        });
        assert!(!hold(&login, &rx).await);
        stopper.await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(20));
        assert_eq!(
            login.obtained.load(Ordering::SeqCst),
            5,
            "1+2+4+8 s of backoff, then the stop"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_before_the_leaf_is_held_serves_nothing_and_still_revokes_the_login() {
        let running = Arc::new(AtomicUsize::new(0));
        let leaf = sharing(
            &running,
            FakeLeaf {
                obtain_fails: true,
                ..Default::default()
            },
        );
        let login = sharing(&running, FakeLogin::default());
        let (tx, rx) = crate::shutdown::stop_signal();
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(20)).await;
            tx.send(true).unwrap();
        });
        let mut served = false;
        let ran = run_held(Arc::clone(&leaf), Arc::clone(&login), &rx, async {
            served = true;
            Ok(())
        })
        .await;
        stopper.await.unwrap();
        assert_eq!(ran, Ok(()));
        assert!(!served, "nothing is served before a leaf is held");
        assert_eq!(login.obtained.load(Ordering::SeqCst), 1);
        assert_eq!(*leaf.released_with_running.lock().unwrap(), [0]);
        assert_eq!(*login.released_with_running.lock().unwrap(), [0]);
    }

    #[test]
    fn a_supervisor_is_waited_for_across_its_longest_request() {
        assert!(LEAF_STOP_WAIT >= maknae_vault::ISSUE_WITHIN);
        assert!(LEAF_STOP_WAIT >= maknae_vault::PLANE_HTTP_TIMEOUT);
        assert!(
            LEAF_STOP_WAIT == maknae_vault::ISSUE_WITHIN
                || LEAF_STOP_WAIT == maknae_vault::PLANE_HTTP_TIMEOUT
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_before_the_start_obtains_and_releases_nothing() {
        let (leaf, login) = pair();
        let (tx, rx) = crate::shutdown::stop_signal();
        tx.send(true).unwrap();
        let mut served = false;
        let ran = run_held(Arc::clone(&leaf), Arc::clone(&login), &rx, async {
            served = true;
            Ok(())
        })
        .await;
        assert_eq!(ran, Ok(()));
        assert!(!served);
        assert_eq!(login.obtained.load(Ordering::SeqCst), 0);
        assert_eq!(leaf.obtained.load(Ordering::SeqCst), 0);
        assert!(login.released_with_running.lock().unwrap().is_empty());
        assert!(leaf.released_with_running.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_credential_whose_supervisor_gives_up_is_obtained_again() {
        let (leaf, login) = pair();
        leaf.gives_up_once.store(true, Ordering::SeqCst);
        login.gives_up_once.store(true, Ordering::SeqCst);
        let ran = run_held(
            Arc::clone(&leaf),
            Arc::clone(&login),
            &running_stop(),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                assert_eq!(leaf.running.load(Ordering::SeqCst), 2);
                Ok(())
            },
        )
        .await;
        assert_eq!(ran, Ok(()));
        assert_eq!(leaf.obtained.load(Ordering::SeqCst), 2);
        assert_eq!(login.obtained.load(Ordering::SeqCst), 2);
    }

    const AUTH_REPLY: &str = r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.sentinel-629-agent","accessor":"a","policies":[],"token_policies":[],"metadata":null,"lease_duration":3600,"renewable":true,"entity_id":"","token_type":"service","orphan":true}}"#;

    fn wrap_reply(creation_path: &str) -> String {
        format!(
            r#"{{"request_id":"","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":{{"token":"hvs.WRAP","accessor":"x","ttl":60,"creation_time":"2026-10-01T00:00:00Z","creation_path":"{creation_path}"}},"warnings":null,"auth":null}}"#
        )
    }

    /// The agent's real Vault login against `vault`, trusting its CA alone.
    fn secrets_login(
        vault: &maknae_vault::stub_vault::StubVault,
    ) -> (tempfile::TempDir, Arc<SecretsLogin>) {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("tls")).unwrap();
        std::fs::write(dir.path().join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
        let mut cfg = cfg();
        cfg.vault_url = vault.url.clone();
        let secret =
            maknae_io::MaknaeSecret::new(maknae_io::Zeroizing::new("sentinel-629-sid".into()))
                .unwrap();
        let login = SecretsLogin::for_agent(
            &maknae_vault::AgentLogin::from_client(dir.path(), &cfg),
            secret,
        )
        .unwrap();
        (dir, Arc::new(login))
    }

    /// The agent's real plane client, asking the issue socket at `socket`.
    fn agent_leaf(ca: &maknae_vault::test_pki::TestCa, socket: PathBuf) -> Arc<PlaneClient> {
        let subject = maknae_vault::PlaneSubject::Agent(AgentId::parse("hobi").unwrap());
        let issuer = maknae_vault::SocketIssuer::new(
            socket,
            subject.clone(),
            maknae_vault::IdentityKey::generate().unwrap(),
            ca.trust(),
            maknae_vault::test_pki::TRUST_DOMAIN,
        );
        Arc::new(
            PlaneClient::with_source(
                subject,
                maknae_vault::test_pki::TRUST_DOMAIN,
                Arc::new(issuer),
            )
            .unwrap(),
        )
    }

    fn signal() -> (
        std::sync::Mutex<std::sync::mpsc::Sender<()>>,
        std::sync::mpsc::Receiver<()>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        (std::sync::Mutex::new(tx), rx)
    }

    async fn signalled(rx: std::sync::mpsc::Receiver<()>, what: &'static str) {
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(30)))
            .await
            .unwrap()
            .unwrap_or_else(|_| panic!("{what}"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_holds_a_leaf_while_its_secrets_login_is_down() {
        maknae_crypto::init().unwrap();
        let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let socket = sockets.path().join("issue.sock");
        let _kernel = ca.serve_issue(
            &socket,
            ca.kernel(PlaneKey::MlDsa87, None),
            vec![maknae_vault::test_pki::IssueAnswer::Issue],
        );
        let leaf = agent_leaf(&ca, socket);
        let (stop_tx, stop) = crate::shutdown::stop_signal();
        let (tried, logins) = signal();
        let attempts = AtomicUsize::new(0);
        let vault = maknae_vault::stub_vault::StubVault::start(move |_, path| {
            if path.ends_with("/login") {
                let _ = tried.lock().unwrap().send(());
                if attempts.fetch_add(1, Ordering::SeqCst) == 1 {
                    let _ = stop_tx.send(true);
                }
                (403, r#"{"errors":["permission denied"]}"#.into())
            } else {
                (500, r#"{"errors":["sentinel-629-other"]}"#.into())
            }
        });
        let (_dir, login) = secrets_login(&vault);
        let mut seen = None;
        let ran = run_held(Arc::clone(&leaf), Arc::clone(&login), &stop, async {
            signalled(logins, "the agent tries its Vault login").await;
            let read = login
                .read_wrapped_as_self(
                    "maknae-kv",
                    "maknae/agents/hobi/openai/hobi",
                    maknae_vault::USER_KEY_WRAP_TTL,
                )
                .await;
            seen = Some((leaf.current_identity().is_some(), read));
            Ok(())
        })
        .await;
        assert_eq!(ran, Ok(()));
        let (held, read) = seen.expect("the agent serves with its login down");
        assert!(held, "the leaf is held while the Vault login is refused");
        assert!(
            matches!(
                read,
                Err(VaultError::InvalidSecret {
                    what: "user token",
                    ..
                })
            ),
            "{read:?}"
        );
        assert!(
            leaf.current_identity().is_none(),
            "the leaf is retired at the end"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agents_keys_are_read_while_the_kernel_is_down() {
        maknae_crypto::init().unwrap();
        let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let leaf = agent_leaf(&ca, sockets.path().join("no-kernel.sock"));
        let cfg = cfg();
        let secret_path =
            maknae_config::agent_key_path(&cfg.agent_prefix, &cfg.agent, &cfg.provider.key_subpath)
                .unwrap();
        let creation_path = format!("{}/data/{secret_path}", cfg.kv_mount);
        let (answered, logged_in) = signal();
        let wrapped = creation_path.clone();
        let vault = maknae_vault::stub_vault::StubVault::start(move |_, path| {
            if path.ends_with("/login") {
                let _ = answered.lock().unwrap().send(());
                (200, AUTH_REPLY.into())
            } else if path == format!("/v1/{wrapped}") {
                (200, wrap_reply(&wrapped))
            } else if path.ends_with("/revoke-self") {
                (204, String::new())
            } else {
                (500, r#"{"errors":["sentinel-629-other"]}"#.into())
            }
        });
        let (_dir, login) = secrets_login(&vault);
        let (stop_tx, stop) = crate::shutdown::stop_signal();
        let seal = maknae_seal::SealPrivateKey::generate().unwrap();
        let reader = Arc::clone(&login);
        let read = async move {
            signalled(logged_in, "the agent logs in to Vault").await;
            use maknae_loop::keys::KeySupply;
            let mut keys = agent_keys(&cfg, reader, seal.public_key().clone());
            let chosen = keys.choice("sentinel-629-conversation", 0).await;
            let _ = stop_tx.send(true);
            chosen
        };
        let mut served = false;
        let (ran, chosen) = tokio::join!(
            run_held(Arc::clone(&leaf), Arc::clone(&login), &stop, async {
                served = true;
                Ok(())
            }),
            read
        );
        let chosen = chosen.expect("the provider key is read with no leaf held");
        assert_eq!(chosen.model, "gpt-5.6");
        assert_eq!(ran, Ok(()));
        assert!(!served, "nothing is served without a leaf");
        assert!(vault
            .seen()
            .iter()
            .any(|(_, p)| p.ends_with("/revoke-self")));
    }

    #[test]
    fn the_task_trust_is_the_agents_own_id_and_trust_domain() {
        let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
        let trust = task_trust(&cfg(), ca.trust());
        assert_eq!(trust.agent.as_str(), "hobi");
        assert_eq!(trust.trust_domain, "maknae.example");
    }

    #[test]
    fn the_daemon_takes_exactly_one_agent_id() {
        let arg = |s: &str| s.to_string();
        assert_eq!(agent_id(&[arg("hobi")]).unwrap().as_str(), "hobi");
        assert!(agent_id(&[]).unwrap_err().contains("usage"));
        assert!(agent_id(&[arg("hobi"), arg("suga")])
            .unwrap_err()
            .contains("usage"));
        assert!(agent_id(&[arg("../etc")]).is_err());
    }

    #[test]
    fn the_agentd_anchors_under_the_setting_it_is_given() {
        use std::os::unix::fs::PermissionsExt;
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let tls = dir.path().join("tls");
        std::fs::create_dir(&tls).unwrap();
        std::fs::set_permissions(&tls, std::fs::Permissions::from_mode(0o755)).unwrap();
        let anchor =
            maknae_vault::test_pki::TestCa::root_on(&maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384);
        let pin = tls.join(maknae_vault::INT_CA_FILE);
        std::fs::write(&pin, anchor.pem()).unwrap();
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
        let me = maknae_io::effective_uid();
        let outside = maknae_crypto::Internal {
            own_ca: false,
            ..maknae_crypto::Internal::default()
        };
        assert!(issuer_trust(dir.path(), me, dir.path(), outside).is_ok());
        assert_eq!(
            issuer_trust(
                dir.path(),
                me,
                dir.path(),
                maknae_crypto::Internal::default()
            )
            .err()
            .unwrap(),
            maknae_vault::VaultError::ControlAnchor("ecdsa-p384-sha384".into()).to_string()
        );
    }

    #[test]
    fn the_issuer_is_trusted_only_when_its_owners_from_the_root_given_down() {
        use std::os::unix::fs::PermissionsExt;
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let tls = dir.path().join("tls");
        std::fs::create_dir(&tls).unwrap();
        std::fs::set_permissions(&tls, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
        let pin = tls.join(maknae_vault::INT_CA_FILE);
        std::fs::write(&pin, ca.pem()).unwrap();
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
        let me = maknae_io::effective_uid();
        let default = maknae_crypto::Internal::default();
        assert!(issuer_trust(dir.path(), me, dir.path(), default).is_ok());
        let refused = issuer_trust(dir.path(), me + 1, dir.path(), default)
            .err()
            .unwrap();
        assert!(
            refused.starts_with(&format!("the CA pin {} cannot be trusted", pin.display())),
            "{refused}"
        );
    }
}
