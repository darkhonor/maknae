use maknae_launch_gate::exit::End;
use std::sync::Arc;

pub fn dispatch(mut args: impl Iterator<Item = String>) -> Result<(), End> {
    match args.nth(1).as_deref() {
        Some(crate::relay::SUBCOMMAND) => {
            crate::relay::start(args, maknae_io::cgroup::join).map_err(End::Refused)
        }
        _ => run(),
    }
}

pub fn run() -> Result<(), End> {
    maknae_io::deny_core_dumps().map_err(|e| format!("core dumps cannot be denied: {e}"))?;
    let dirs = crate::boot::parse_args(std::env::args().skip(1))?;
    start(dirs)
}

fn start(dirs: crate::boot::Dirs) -> Result<(), End> {
    use crate::boot::{self, GateInputs};
    use crate::podman::exec::HostExec;
    use crate::podman::exec::HostProc;
    use crate::podman::layout::RootlessLayout;
    use crate::podman::render::{Baseline, CONFINE_BINARY};
    use crate::podman::runtime::{CATATONIT, REGISTRY_DROP_INS, SITE_KEYS_FROM, USER_NAMESPACES};
    use crate::podman::target::{Places, Podman, Site};
    use maknae_config::{LAUNCH_DIR, LAUNCH_FILE};
    use std::path::{Path, PathBuf};

    let uid = maknae_io::effective_uid();
    let runtime_dir =
        boot::open_dir("--runtime-dir", &dirs.runtime, uid).map_err(|e| e.to_string())?;
    boot::open_dir("--socket-dir", &dirs.socket, uid).map_err(|e| e.to_string())?;
    let state_dir = boot::open_dir("--state-dir", &dirs.state, uid).map_err(|e| e.to_string())?;
    let internal = maknae_vault::init_crypto(Path::new(maknae_vault::HOST_EXTERNAL_PATH))?.internal;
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
            )
            .into())
        }
        Err(e) => {
            return Err(format!(
                "the account {} could not be looked up: {e}",
                maknae_io::MAKNAE_PROXY_ACCOUNT
            )
            .into())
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
    let own_agent = agents
        .as_ref()
        .ok()
        .and_then(|map| map.keys().next())
        .map(|id| id.as_str().to_owned());
    let source = boot::trust_source(is_agent, uid, &agents, maknae_io::session_home())
        .map_err(|e| e.to_string())?;
    let inputs = boot::trust_inputs(&source, config_dir, maknae_config::load_agent_client)
        .map_err(|e| e.to_string())?;
    let ca = boot::issuer_pin(
        &source,
        config_dir,
        0,
        Path::new("/"),
        maknae_vault::read_public_issuer,
    )
    .map_err(|e| e.to_string())?;
    let (trust, crl) = control_trust(&ca, internal)?;
    let control = Arc::clone(&trust);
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
    let (gated, listener) = boot::boot_as(
        &dirs.runtime,
        &dirs.socket,
        &dirs.state,
        &site,
        &swaps,
        tmpfs,
        gate_inputs,
    )
    .map_err(|e| e.to_string())?;
    let (gate, stops, warnings) = (gated.gate, gated.stops, gated.warnings);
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
        use crate::ordered::{self, HelperOrders, Member, OnTarget};
        let client = inputs
            .agent
            .as_ref()
            .ok_or("an agent's helper read no client file")?;
        let subject = maknae_vault::PlaneSubject::Helper(client.agent.clone());
        let say: maknae_launch_gate::ordered::Say =
            Arc::new(|line: &str| eprintln!("maknae-launch: {line}"));
        let held = ordered::held_store(&state_dir, &dirs.state, &say)?;
        let agent = own_agent.ok_or("an agent's helper resolved no agent")?;
        let orders = HelperOrders {
            uid,
            agent,
            gate: Arc::clone(&gate),
            launch: Arc::new(OnTarget(target)),
        };
        let member = Member {
            orders: Arc::new(orders),
            held,
            say,
            control,
            trust_domain: &inputs.trust_domain,
            tick: Arc::new(move || gate.tick()),
        };
        return ordered::serve_from_systemd(&runtime, member, subject);
    };
    let graph = person_graph(control, &inputs.trust_domain, uid);
    let idle = dirs.idle;
    let stops = stops.ok_or("a person's helper opened no feed for the kernel's stop state")?;
    let kernel_uid = match maknae_io::user_by_name(KERNEL_ACCOUNT) {
        Ok(Some(user)) => user.uid.as_raw(),
        Ok(None) => {
            return Err(format!(
                "the account {KERNEL_ACCOUNT} does not exist; the kernel's stop state comes from it"
            )
            .into())
        }
        Err(e) => {
            return Err(format!("the account {KERNEL_ACCOUNT} could not be looked up: {e}").into())
        }
    };
    let served = runtime.block_on(async move {
        use crate::serve;

        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = tokio::net::UnixListener::from_std(listener).map_err(|e| e.to_string())?;
        let locks = Arc::new(maknae_io::RamLocks::process().clone());
        let _standing = maknae_launch_gate::report::Standing::connect(
            maknae_proto::component::COMPONENT_SOCKET.into(),
            Arc::new(|line: &str| eprintln!("maknae-launch: {line}")),
            Arc::new(stops),
            crl,
            graph,
            maknae_launch_gate::report::served_by(kernel_uid),
        );
        crate::notify::ready(std::env::var_os("NOTIFY_SOCKET"))
            .map_err(|e| format!("systemd cannot be told the helper is ready: {e}"))?;
        Ok::<_, String>(serve::serve(listener, gate, target, locks, serve::peer_uid(), idle).await)
    })?;
    served.map_err(|e| End::Ended(e.to_string()))
}

const OWN_CONTEXT: &str = "/proc/self/attr/current";
const KERNEL_ACCOUNT: &str = "_maknae";

/// The holder of the policy graph the kernel signs for the person at `uid`.
fn person_graph(
    control: Arc<maknae_vault::ControlTrust>,
    trust_domain: &str,
    uid: u32,
) -> Arc<maknae_vault::graph_hold::GraphHold> {
    let name = maknae_proto::component::person_graph_name(uid);
    maknae_vault::graph_hold::GraphHold::new(control, trust_domain, &name)
}

/// The trust anchored on `ca` under `internal`, and the revocation list it checks against.
fn control_trust(
    ca: &maknae_vault::CaBundle,
    internal: maknae_crypto::Internal,
) -> Result<(Arc<maknae_vault::ControlTrust>, Arc<maknae_vault::Crl>), String> {
    let crl = maknae_vault::Crl::none();
    let trust = maknae_vault::ControlTrust::from_pin(ca, Arc::clone(&crl), internal)
        .map_err(|e| e.to_string())?;
    Ok((trust, crl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_persons_holder_takes_only_the_graph_named_for_its_uid() {
        maknae_crypto::init().unwrap();
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let domain = maknae_vault::test_pki::TRUST_DOMAIN;
        let hold = person_graph(ca.trust(), domain, 1000);
        let (theirs, v) = ca.kernel_graph("person-1001", domain, 1, &[]);
        let why = hold.take(hold.check(&theirs));
        assert_eq!(why, Some("it is another component's graph"));
        assert_eq!(hold.report().received, Some(v));
        assert_eq!(hold.report().applied, None);
        let (own, v) = ca.kernel_graph("person-1000", domain, 1, &[]);
        assert_eq!(hold.take(hold.check(&own)), None);
        assert_eq!(hold.report().applied, Some(v));
    }

    #[test]
    fn the_launch_helper_anchors_under_the_setting_it_is_given() {
        let anchor =
            maknae_vault::test_pki::TestCa::root_on(&maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384);
        let outside = maknae_crypto::Internal {
            own_ca: false,
            ..maknae_crypto::Internal::default()
        };
        assert!(control_trust(&anchor.pin(), outside).is_ok());
        assert_eq!(
            control_trust(&anchor.pin(), maknae_crypto::Internal::default())
                .err()
                .unwrap(),
            maknae_vault::VaultError::ControlAnchor("ecdsa-p384-sha384".into()).to_string()
        );
    }
}
