pub fn dispatch(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    match args.nth(1).as_deref() {
        Some(crate::relay::SUBCOMMAND) => crate::relay::start(args, maknae_io::cgroup::join),
        _ => run(),
    }
}

pub fn run() -> Result<(), String> {
    maknae_io::deny_core_dumps().map_err(|e| format!("core dumps cannot be denied: {e}"))?;
    let dirs = crate::boot::parse_args(std::env::args().skip(1))?;
    start(dirs)
}

fn start(dirs: crate::boot::Dirs) -> Result<(), String> {
    use crate::boot::{self, GateInputs};
    use crate::podman::exec::HostExec;
    use crate::podman::exec::HostProc;
    use crate::podman::layout::RootlessLayout;
    use crate::podman::render::{Baseline, CONFINE_BINARY};
    use crate::podman::runtime::{CATATONIT, REGISTRY_DROP_INS, SITE_KEYS_FROM, USER_NAMESPACES};
    use crate::podman::target::{Places, Podman, Site};
    use maknae_config::{LAUNCH_DIR, LAUNCH_FILE};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    maknae_crypto::init().map_err(|e| maknae_vault::crypto_refusal_message(&e))?;
    let uid = maknae_io::effective_uid();
    let runtime_dir =
        boot::open_dir("--runtime-dir", &dirs.runtime, uid).map_err(|e| e.to_string())?;
    boot::open_dir("--socket-dir", &dirs.socket, uid).map_err(|e| e.to_string())?;
    let state_dir = boot::open_dir("--state-dir", &dirs.state, uid).map_err(|e| e.to_string())?;
    let config_dir = Path::new("/etc/maknae");
    let site_file = Path::new(LAUNCH_DIR).join(LAUNCH_FILE);
    let site = maknae_config::load_launch_file_if_present(&site_file).map_err(|e| e.to_string())?;
    let existed = site.is_some();
    let site = site.unwrap_or_default();
    let proxy_uid = match maknae_io::user_by_name(maknae_io::MAKNAE_PROXY_ACCOUNT) {
        Ok(Some(user)) => user.uid.as_raw(),
        Ok(None) => {
            return Err(format!(
                "the account {} does not exist; every launch pulls through maknae-proxy",
                maknae_io::MAKNAE_PROXY_ACCOUNT
            ))
        }
        Err(e) => {
            return Err(format!(
                "the account {} could not be looked up: {e}",
                maknae_io::MAKNAE_PROXY_ACCOUNT
            ))
        }
    };
    let account = maknae_io::host_account(uid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("uid {uid} has no account"))?;
    let agents_gid = maknae_io::maknae_agents_gid().map_err(|e| e.to_string())?;
    let is_agent = boot::is_agent(&account, agents_gid);
    let agents = Ok(boot::agent_map(is_agent, uid, dirs.agent.as_ref(), |id| {
        maknae_config::load_agent_enrollment(config_dir, id)
    })
    .map_err(|e| e.to_string())?);
    let source = boot::trust_source(is_agent, uid, &agents, maknae_io::session_home())
        .map_err(|e| e.to_string())?;
    let inputs = boot::trust_inputs(&source, config_dir, maknae_config::load_agent_client)
        .map_err(|e| e.to_string())?;
    let ca = maknae_vault::load_ca_pin(&inputs.ca_dir).map_err(|e| e.to_string())?;
    let trust = maknae_vault::TrustBundle::from_pins(&[&ca]).map_err(|e| e.to_string())?;
    let tmpfs = maknae_io::is_tmpfs(&runtime_dir).map_err(|e| e.to_string())?;
    let selinux =
        boot::selinux(Path::new(maknae_io::SELINUX_ENFORCE)).map_err(|e| e.to_string())?;
    let label = boot::container_label(selinux, Path::new(OWN_CONTEXT), is_agent)?;
    let swaps = maknae_io::active_swaps().map_err(|e| e.to_string())?;
    let gate_inputs = GateInputs {
        trust,
        trust_domain: inputs.trust_domain.clone(),
        uid,
        is_agent,
        agents,
        clock: boot::system_clock(),
    };
    let (gate, warnings, listener) = match is_agent {
        true => {
            let gated = boot::boot_for_orders(
                &dirs.runtime,
                &dirs.state,
                &site,
                &swaps,
                tmpfs,
                gate_inputs,
            )
            .map_err(|e| e.to_string())?;
            (gated.gate, gated.warnings, None)
        }
        false => {
            let booted = boot::boot(
                &dirs.runtime,
                &dirs.socket,
                &dirs.state,
                &site,
                &swaps,
                tmpfs,
                gate_inputs,
            )
            .map_err(|e| e.to_string())?;
            (booted.gate, booted.warnings, Some(booted.listener))
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let warn = |warnings: &[String]| {
        for warning in warnings {
            eprintln!("maknae-launch: warning: {warning}");
        }
    };
    warn(&warnings);
    let own = Arc::new(
        maknae_io::cgroup::Cgroupfs::own().map_err(|e| boot::BootError::Cgroup(e).to_string())?,
    );
    let places = Places::open(&runtime_dir, &dirs.runtime, &state_dir, &dirs.state)
        .map_err(|e| e.to_string())?;
    let host = boot::Host {
        exec: &HostExec,
        proc: &HostProc,
        own: &*own,
        root_owner: 0,
        keys_from: Path::new(SITE_KEYS_FROM),
        drop_ins: Path::new(REGISTRY_DROP_INS),
        image_store: &places.image_store,
        pause: &CATATONIT.map(PathBuf::from),
        euid: uid,
        user_namespaces: Path::new(USER_NAMESPACES),
    };
    warn(
        &runtime
            .block_on(boot::prepare(&site, &dirs.runtime, &runtime_dir, host))
            .map_err(|e| e.to_string())?,
    );
    let target: Arc<dyn crate::target::Target> = Arc::new(Podman {
        exec: Arc::new(HostExec),
        proc: Arc::new(HostProc),
        cgroup: own,
        layout: RootlessLayout {
            places,
            baseline: Baseline::for_helper(uid, account.primary_gid, label),
        },
        runtime: site.runtime.clone(),
        site: Site::file(site_file, existed),
        cosign: Default::default(),
        drop_ins: REGISTRY_DROP_INS.into(),
        root_owner: 0,
        keys_from: SITE_KEYS_FROM.into(),
        proxy_uid,
        listener_owner: maknae_io::tcp_owner::listener_owner_uid,
        say: |line| eprintln!("{line}"),
        confine: CONFINE_BINARY.into(),
        landlock_abi: maknae_io::landlock_abi,
        #[cfg(feature = "test-support")]
        switches: Default::default(),
    });
    let Some(listener) = listener else {
        let ordered = Ordered {
            uid,
            gate,
            target,
            inputs: &inputs,
            state_dir: &state_dir,
            state_path: &dirs.state,
        };
        return Err(serve_orders(&runtime, ordered).unwrap_or_else(|why| why));
    };
    let idle = dirs.idle;
    let served = runtime.block_on(async move {
        use crate::serve;

        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = tokio::net::UnixListener::from_std(listener).map_err(|e| e.to_string())?;
        let locks = Arc::new(maknae_io::RamLocks::process().clone());
        let reporter = Arc::new(maknae_launch_gate::report::Reporter::connect(
            boot::component_socket(is_agent).into(),
            Arc::new(|line: &str| eprintln!("maknae-launch: {line}")),
        ));
        crate::notify::ready(std::env::var_os("NOTIFY_SOCKET"))
            .map_err(|e| format!("systemd cannot be told the helper is ready: {e}"))?;
        Ok::<_, String>(
            serve::serve(
                listener,
                gate,
                target,
                locks,
                serve::peer_uid(),
                idle,
                Some(reporter),
            )
            .await,
        )
    })?;
    served.map_err(|e| e.to_string())
}

struct Ordered<'a> {
    uid: u32,
    gate: std::sync::Arc<maknae_launch_gate::Gate>,
    target: std::sync::Arc<dyn crate::target::Target>,
    inputs: &'a crate::boot::TrustInputs,
    state_dir: &'a maknae_io::Anchor,
    state_path: &'a std::path::Path,
}

/// A rootless agent's helper (#874): it serves the kernel's orders on the two sockets its unit
/// passes, under its agent's AppRole login, until a socket or its leaf fails.
fn serve_orders(runtime: &tokio::runtime::Runtime, o: Ordered<'_>) -> Result<String, String> {
    use crate::ordered::{self, HelperOrders, OnTarget, Tick};
    use maknae_launch_gate::ordered::{relay_peer, OrderServer, Say, ORDER_IO_WITHIN};
    use std::sync::Arc;

    let client = o
        .inputs
        .agent
        .as_ref()
        .ok_or("an agent's helper read no client file")?;
    let login = maknae_vault::AgentLogin::from_client(&o.inputs.ca_dir, client)?;
    let control = maknae_vault::load_ca_pin(&o.inputs.ca_dir)
        .and_then(|ca| maknae_vault::ControlTrust::from_pin(&ca))
        .map_err(|e| e.to_string())?;
    let kernel_uid = ordered::kernel_uid(|name| {
        maknae_io::user_by_name(name)
            .map(|user| user.map(|user| user.uid.as_raw()))
            .map_err(std::io::Error::from)
    })?;
    let kernel = maknae_vault::KernelOnly::for_host(kernel_uid)
        .map_err(|e| format!("whether SELinux enforces cannot be read: {e}"))?;
    let say: Say = Arc::new(|line: &str| eprintln!("maknae-launch: {line}"));
    let held = ordered::held_store(o.state_dir, o.state_path, &say)?;
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let mut fds = listenfd::ListenFd::from_env();
    let (order, relay) = ordered::inherited(names.as_deref(), |n| fds.take_unix_listener(n))?;
    let orders = HelperOrders {
        uid: o.uid,
        gate: Arc::clone(&o.gate),
        launch: Arc::new(OnTarget(o.target)),
    };
    let server = OrderServer::new(
        Arc::new(orders),
        kernel,
        held,
        Arc::new(maknae_io::RamLocks::process().clone()),
        say,
        relay_peer(),
        ORDER_IO_WITHIN,
    );
    let gate = o.gate;
    runtime.block_on(async move {
        let client = maknae_vault::PlaneClient::for_helper(&login).map_err(|e| e.to_string())?;
        let tick: Tick = Arc::new(move || gate.tick());
        let served = ordered::serve_as(
            &client,
            server,
            order,
            relay,
            control,
            &login.trust_domain,
            tick,
        )
        .await;
        let _ = client.shutdown().await;
        served
    })
}

const OWN_CONTEXT: &str = "/proc/self/attr/current";
