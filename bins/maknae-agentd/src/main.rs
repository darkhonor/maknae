//! `maknae-agentd <id>` (#629): the enrolled agent's daemon. It asks the kernel for
//! its plane leaf, logs in to Vault as the agent for its own secrets, and runs the
//! task driver against the kernel's agent socket until SIGTERM. Untrusted, as the CLI
//! is: the kernel decides every request it makes.
mod plane_impl;
mod shutdown;

use maknae_agent::notice::poll_state;
use maknae_agent::task_driver::TaskDriver;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

const CONFIG_DIR: &str = "/etc/maknae";
const USAGE_EXIT: u8 = 2;

fn main() -> ExitCode {
    // Before any thread exists: `remove_var` is only sound single-threaded.
    maknae_vault::scrub_with(|k| std::env::remove_var(k));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let id = match plane_impl::agent_id(&args) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("maknae-agentd: {e}");
            return ExitCode::from(USAGE_EXIT);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("maknae-agentd: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(id));
    runtime.shutdown_timeout(shutdown::RUNTIME_SHUTDOWN_TIMEOUT);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("maknae-agentd: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(id: maknae_config::AgentId) -> Result<(), String> {
    use tokio::signal::unix::{signal, SignalKind};
    let (stop_tx, stop_rx) = shutdown::stop_signal();
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let serve_stop = stop_tx.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        let _ = stop_tx.send(true);
    });

    maknae_crypto::init().map_err(|e| maknae_vault::crypto_refusal_message(&e))?;
    let config_dir = PathBuf::from(CONFIG_DIR);
    let cfg = maknae_config::load_agent_client(&config_dir, &id).map_err(|e| e.to_string())?;
    let enrollment =
        maknae_config::load_agent_enrollment(&config_dir, &id).map_err(|e| e.to_string())?;
    let euid = nix::unistd::geteuid().as_raw();
    if euid != enrollment.uid {
        return Err(format!(
            "agent {} is enrolled as uid {}; this process runs as uid {euid}",
            id.as_str(),
            enrollment.uid
        ));
    }
    let home = maknae_io::session_home()
        .ok_or("the agent account has no usable home directory in its passwd record")?;
    let home_text = home
        .to_str()
        .ok_or("the agent's home is not UTF-8")?
        .to_string();
    let driver_config = plane_impl::driver_config(&cfg, &home_text)?;
    let secret = maknae_vault::read_agent_secret(&id, enrollment.uid).map_err(|e| e.to_string())?;
    let login = Arc::new(
        maknae_vault::SecretsLogin::for_agent(
            &maknae_vault::AgentLogin::from_client(&config_dir, &cfg),
            secret,
        )
        .map_err(|e| e.to_string())?,
    );
    let ca = maknae_vault::load_ca_pin(&config_dir).map_err(|e| e.to_string())?;
    let crl = maknae_vault::Crl::none();
    let trust =
        maknae_vault::ControlTrust::from_pin(&ca, Arc::clone(&crl)).map_err(|e| e.to_string())?;
    let key = maknae_vault::read_agent_identity_key(&id, enrollment.uid)
        .map_err(|e| format!("the agent's identity key: {e}"))?;
    let subject = maknae_vault::PlaneSubject::Agent(id.clone());
    let issuer = maknae_vault::SocketIssuer::new(
        PathBuf::from(maknae_config::ISSUE_SOCKET),
        subject.clone(),
        key,
        Arc::clone(&trust),
        &cfg.trust_domain,
    );
    let client = Arc::new(
        maknae_vault::PlaneClient::with_source(subject, &cfg.trust_domain, Arc::new(issuer))
            .map_err(|e| format!("the plane client: {e}"))?,
    );
    let seal_key = maknae_seal::SealPublicKey::from_pem(
        &maknae_vault::read_seal_pub_pem().map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("the Egress Daemon public key on this host is not usable: {e}"))?;
    let assembly = plane_impl::Assembly {
        config_dir: &config_dir,
        cfg: &cfg,
        client: Arc::clone(&client),
        login: Arc::clone(&login),
        trust,
        crl,
        seal_key,
        home,
        owner: enrollment.uid,
    };
    plane_impl::run_held(
        client,
        login,
        &stop_rx,
        serve(assembly, driver_config, serve_stop),
    )
    .await
}

async fn serve(
    assembly: plane_impl::Assembly<'_>,
    driver_config: maknae_agent::task_driver::DriverConfig,
    stop_tx: tokio::sync::watch::Sender<bool>,
) -> Result<(), String> {
    let stop = stop_tx.subscribe();
    let connected = plane_impl::connect(assembly)?;
    let mut control = connected.control;
    let mut driver = TaskDriver::new(
        connected.plane,
        shutdown::TokioClock::new(stop.clone()),
        driver_config,
    );
    let handle = driver.shutdown_handle();
    let stops = driver.stops_handle();
    let stop_p = stop.clone();
    let poller = shutdown::spawn_poller(
        async move {
            poll_state(
                &mut control,
                &mut shutdown::TokioClock::new(stop_p),
                &stops,
                &mut |line: String| eprintln!("maknae-agentd: {line}"),
            )
            .await
        },
        stop,
    );
    let served = shutdown::supervise(
        driver.run(),
        &stop_tx,
        poller,
        || handle.shut_down(),
        shutdown::AGENTD_EXCHANGE_DRAIN,
    )
    .await;
    if served.ended == shutdown::Ended::Abandoned {
        eprintln!(
            "maknae-agentd: the exchange in flight did not end within {}s; its task is reported at the next start",
            shutdown::AGENTD_EXCHANGE_DRAIN.as_secs()
        );
    }
    served.poller_lost.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_unit_never_restarts_a_usage_refusal() {
        let unit = include_str!("../../../packaging/common/maknae-agent@.service");
        let prevent: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.trim().strip_prefix("RestartPreventExitStatus="))
            .collect();
        assert_eq!(prevent, [super::USAGE_EXIT.to_string()]);
    }

    /// Pinned by source order, as maknaed's is: launchd has no
    /// `UnsetEnvironment=`, so on macOS this scrub is the whole control.
    #[test]
    fn main_scrubs_the_environment_before_anything_reads_it() {
        let src = include_str!("main.rs");
        let at = |needle: &str| {
            src.find(needle)
                .unwrap_or_else(|| panic!("{needle} not in main.rs"))
        };
        let scrub = at(concat!(
            "maknae_vault::scrub_with(|k| ",
            "std::env::remove_var(k))"
        ));
        assert!(scrub < at("std::env::args()"));
        assert!(scrub < at("tokio::runtime::Builder"));
    }
}
