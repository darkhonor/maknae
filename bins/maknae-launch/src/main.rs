//! `maknae-launch --runtime-dir <dir> --state-dir <dir>`: one user's or agent's launch helper.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    let started: Result<(), String> = Err("tool execution is not built on macOS (#478)".into());
    #[cfg(target_os = "linux")]
    let started = run();
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("maknae-launch: refusing to start: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), String> {
    maknae_io::deny_core_dumps().map_err(|e| format!("core dumps cannot be denied: {e}"))?;
    let dirs = maknae_launch::boot::parse_args(std::env::args().skip(1))?;
    start(dirs)
}

#[cfg(target_os = "linux")]
fn start(dirs: maknae_launch::boot::Dirs) -> Result<(), String> {
    use maknae_config::{SectionSpec, DAEMON_SECTIONS, LAUNCH_FILE};
    use maknae_io::{AnchorRequired, StrategyPref};
    use maknae_launch::boot::{self, GateInputs};
    use std::path::Path;

    maknae_crypto::init().map_err(|e| maknae_vault::crypto_refusal_message(&e))?;
    let config_dir = Path::new("/etc/maknae");
    let specs = DAEMON_SECTIONS.map(|name| SectionSpec {
        name: name.into(),
        required: false,
    });
    let document =
        maknae_config::load_config_root_owned(config_dir, &specs).map_err(|e| e.to_string())?;
    let vault = maknae_vault::vault_config_from_document(&document).map_err(|e| e.to_string())?;
    let ca = maknae_vault::load_ca_pin(config_dir).map_err(|e| e.to_string())?;
    let trust = maknae_vault::TrustBundle::from_pins(&[&ca]).map_err(|e| e.to_string())?;
    let site = maknae_config::load_launch_file(&config_dir.join(LAUNCH_FILE))
        .map_err(|e| e.to_string())?;
    let uid = maknae_io::effective_uid();
    let account = maknae_io::host_account(uid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("uid {uid} has no account"))?;
    let agents_gid = maknae_io::maknae_agents_gid().map_err(|e| e.to_string())?;
    let is_agent = boot::is_agent(&account, agents_gid);
    let agents = match is_agent {
        true => boot::agent_uids(maknae_config::load_agents(config_dir)),
        false => Ok(Default::default()),
    };
    let runtime_dir = maknae_io::open_anchor(
        &dirs.runtime,
        AnchorRequired {
            owner: Some(uid),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    )
    .map_err(|e| e.to_string())?;
    let tmpfs = maknae_io::is_tmpfs(&runtime_dir).map_err(|e| e.to_string())?;
    let swaps = maknae_io::active_swaps().map_err(|e| e.to_string())?;
    let booted = boot::boot(
        &dirs.runtime,
        &dirs.state,
        &site,
        &swaps,
        tmpfs,
        GateInputs {
            trust,
            trust_domain: vault.deployment_id,
            uid,
            is_agent,
            agents,
            clock: boot::system_clock(),
        },
    )
    .map_err(|e| e.to_string())?;
    for warning in &booted.warnings {
        eprintln!("maknae-launch: warning: {warning}");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let served = runtime.block_on(async move {
        use maknae_launch::serve;
        use std::sync::Arc;

        booted
            .listener
            .set_nonblocking(true)
            .map_err(|e| e.to_string())?;
        let listener =
            tokio::net::UnixListener::from_std(booted.listener).map_err(|e| e.to_string())?;
        let locks = Arc::new(maknae_io::RamLocks::process().clone());
        let target = Arc::new(maknae_launch::target::NoRuntime);
        Ok::<_, String>(
            serve::serve(
                listener,
                booted.gate,
                target,
                locks,
                serve::peer_uid(),
                serve::IDLE_EXIT,
            )
            .await,
        )
    })?;
    served.map_err(|e| e.to_string())
}
