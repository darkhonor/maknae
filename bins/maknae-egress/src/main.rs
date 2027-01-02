//! `maknae-egress` — the egress deputy (#240a).
//!
//! The only process with a route out, running as `_maknae-egress`. It holds
//! its seal key, its identity key, with which it asks `maknaed` for its
//! `plane/egress` leaf at every start, its sockets and, when `minting.yaml` is
//! configured, the `maknae-egress` AppRole it signs with Transit through
//! (ADR-0038, ADR-0041). It holds
//! no policy, no provider registry, no identity map, no audit sink. It makes
//! no identity decision: the kernel decided who the subject is before the
//! frame existed, and the `key_vault_path` it is handed carries the
//! requester's user segment only so it can act on that user's behalf. It never
//! originates a call of its own.
//!
//! **Amended 2026-09-21 by #264:** the binary also links `maknae-llm`'s
//! compiled-in core prompt and baseline tool definitions, and composes them
//! into every outbound request (`call.rs`). That is not a walk-back of "no
//! policy" above: those artifacts are policy **APPROVED at design time** —
//! `include_str!`'d from reviewable text files, changed only by a reviewed
//! commit — not policy **EVALUATED at runtime**. The deputy still decides
//! nothing, holds no registry, and reads no configuration for them. The "no
//! policy" clause is about runtime state and decisions, and that is unchanged.
//! *(Recorded because misreading this exact clause as excluding the preamble
//! cost a design round on #264 and needed a maintainer ruling to unwind.)*
//!
//! Thin by design (T3, the `bins/maknaed` precedent): the decision is in
//! `handle`, the I/O in `serve`, the socket in `listen`.

use maknae_deputy::call;
use maknae_egress::turns::{Turn, Turns};
use maknae_egress::{capacity, control, listen, minting, opener, serve};

use std::path::{Path, PathBuf};
use std::sync::Arc;

const BOUNDS_PATH: &str = "/etc/maknae/egress-bounds.yaml";
/// The account the kernel runs as. The deputy speaks to nobody else.
const KERNEL_USER: &str = "_maknae";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("maknae-egress: refusing to start: {msg}");
    std::process::exit(1)
}

/// One runtime for the process. Its workers run the I/O and timer drivers;
/// each connection thread polls its own call with `Handle::block_on`, which a
/// current-thread runtime cannot drive. The pooled Vault client stays on it.
fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
}

fn main() {
    // FIRST of all, while single-threaded: nothing inherited from the
    // environment may choose where a connection goes or how it is verified.
    // "The unit's environment is clean" is not true — `DefaultEnvironment=`
    // and `systemctl set-environment` reach every service. The list, and the
    // names deliberately KEPT (`CREDENTIALS_DIRECTORY` and the `LISTEN_*` this
    // process exists to read), are `maknae_vault::{SCRUBBED_ENV,
    // NEVER_SCRUB_ENV}` — shared with `maknaed` and `maknae` since #318, held
    // disjoint by a test there.
    maknae_vault::scrub_with(|k| std::env::remove_var(k));

    let mut args = std::env::args().skip(1);
    let mut bind: Option<PathBuf> = None;
    let mut bounds_path = PathBuf::from(BOUNDS_PATH);
    while let Some(a) = args.next() {
        match a.as_str() {
            // The Linux dev/harness path AND the macOS launchd job's path
            // (#76); the shipped Linux unit socket-activates and passes no
            // bind path, a packaging test asserts that.
            "--bind" => bind = args.next().map(PathBuf::from),
            // Development only: the Vault CA, the issuer pin and the macOS
            // seal-key pointer are read from `egress/` beside the bounds file,
            // not from a fixed path.
            "--bounds" => bounds_path = args.next().map(PathBuf::from).unwrap_or(bounds_path),
            other => fail(format!("unknown argument '{other}'")),
        }
    }

    // FIRST, before any client exists: the process-default CryptoProvider.
    // `maknae-llm` and `maknae-vault` both assert `.fips()` at the moment a
    // credential rides TLS; without this install every call would refuse.
    // The same ordering as `maknae_kernel::run`.
    let settings = match maknae_vault::init_crypto(Path::new(maknae_vault::HOST_EXTERNAL_PATH)) {
        Ok(s) => s,
        Err(e) => fail(e),
    };

    // The error names the file (or the path that failed) itself.
    let (bounds, plane) = match maknae_config::load_egress_deputy(&bounds_path) {
        Ok(b) => b,
        Err(e) => fail(e),
    };

    // Resolved ONCE, at startup, fail-closed. Never per request: a name lookup
    // on the serving path is the hazard the group-lookup circuit breaker
    // exists to prevent.
    let expected_uid = match nix::unistd::User::from_name(KERNEL_USER) {
        Ok(Some(u)) => u.uid.as_raw(),
        Ok(None) => fail(format!("no such account '{KERNEL_USER}'")),
        Err(e) => fail(format!("cannot resolve '{KERNEL_USER}': {e}")),
    };

    let rt = match runtime() {
        Ok(r) => r,
        Err(e) => fail(format!("cannot start a runtime: {e}")),
    };

    let egress_dir = bounds_path
        .parent()
        .map(|p| p.join("egress"))
        .unwrap_or_else(|| PathBuf::from("/etc/maknae/egress"));
    let credentials_dir = match maknae_vault::credentials_directory_env() {
        Ok(c) => c,
        Err(e) => fail(format!("egress seal key: {e}")),
    };
    let key = match maknae_vault::read_egress_seal_key(credentials_dir.as_deref(), &egress_dir) {
        Ok(bytes) => match maknae_seal::SealPrivateKey::from_bytes(bytes.expose()) {
            Ok(k) => Arc::new(k),
            Err(e) => fail(format!("egress seal key: {e}")),
        },
        Err(e) => fail(format!("egress seal key: {e}")),
    };
    let api = match maknae_vault::VaultApi::new(
        &bounds.vault_url,
        &egress_dir.join(maknae_vault::EGRESS_VAULT_CA_FILE),
    ) {
        Ok(a) => Arc::new(a),
        Err(e) => fail(format!("vault client: {e}")),
    };
    let opener = Arc::new(opener::SealedOpener {
        key: Arc::clone(&key),
        api: Arc::clone(&api),
    });
    let mint_state = minting::minting_state(
        &egress_dir,
        credentials_dir.as_deref().map(std::path::Path::new),
        &api,
        &minting::FileReads,
    );
    let kernel = match maknae_vault::KernelOnly::for_host(expected_uid) {
        Ok(k) => k,
        Err(e) => fail(format!("the kernel's admission: {e}")),
    };
    let bounds = Arc::new(bounds);

    let (listener, control_socket) = match listen::from_init_system() {
        Ok(Some(l)) => (l.egress, control::ControlSocket::Inherited(l.control)),
        Ok(None) => match bind {
            Some(p) => {
                let kernel_gid = match nix::unistd::Group::from_name(KERNEL_USER) {
                    Ok(Some(g)) => g.gid,
                    Ok(None) => fail(format!("no such group '{KERNEL_USER}'")),
                    Err(e) => fail(format!("cannot resolve group '{KERNEL_USER}': {e}")),
                };
                let egress = match listen::bind_gated(&rt, &p, kernel_gid) {
                    Ok(l) => l,
                    Err(e) => fail(e),
                };
                let control = control::ControlSocket::Bound {
                    path: PathBuf::from(maknae_config::EGRESS_CONTROL_SOCKET),
                    group: kernel_gid,
                };
                (egress, control)
            }
            None => fail("no sockets from the init system and no --bind path"),
        },
        Err(e) => fail(e),
    };

    let stop = {
        let _rt = rt.enter();
        match control::stopped() {
            Ok(s) => Box::pin(s),
            Err(e) => fail(format!("cannot take SIGTERM or SIGINT: {e}")),
        }
    };
    let plane = match control::plane(
        &plane.trust_domain,
        &egress_dir,
        0,
        Path::new("/"),
        credentials_dir.as_deref(),
        settings.internal,
    ) {
        Ok(p) => p,
        Err(e) => fail(e),
    };
    let frames = minting::frames(
        mint_state,
        minting::Wiring {
            own_key: key,
            opener: Arc::clone(&opener),
            bounds: Arc::clone(&bounds),
            egress_dir: egress_dir.clone(),
            rt: rt.handle().clone(),
            turns: Turns::default(),
            graph: Arc::clone(&plane.graph),
            graph_within: serve::GRAPH_WITHIN,
        },
    );
    let say: control::Say = Arc::new(|l: &str| eprintln!("maknae-egress: {l}"));
    let started = control::listening(&plane, control_socket, &say);
    let (control_listener, stop) =
        match rt.block_on(control::start(&plane.client, started, stop, &say)) {
            Ok(started) => started,
            Err(code) => std::process::exit(code),
        };
    let serving = control::serve(
        control_listener,
        Arc::new(control::Control::new(
            (kernel, Arc::clone(&plane.crl), Arc::clone(&plane.graph)),
            frames.mint.clone(),
            frames.turns.clone(),
            Arc::clone(&say),
            control::ORDER_WITHIN,
        )),
    );
    let client = Arc::clone(&plane.client);
    rt.spawn(
        async move { std::process::exit(control::until_ended(client, serving, stop, &say).await) },
    );

    // Wiring, not logic: the decision is `handle::decide`, the per-connection
    // I/O and the accept loop are `serve`, and all are tested.
    let handle = rt.handle().clone();
    let call_bounds = call::CallBounds::from_bounds(&bounds);
    let fulfil = move |admitted: &maknae_deputy::handle::Admitted<'_>, turn: &Turn| {
        serve::fulfil_until_cut(&handle, admitted, turn, &*opener, call_bounds, &mut |l| {
            eprintln!("{l}")
        })
    };
    serve::accept_loop(
        listener,
        capacity::Slots::new(capacity::deputy_capacity()),
        expected_uid,
        bounds,
        serve::FRAME_IO_TIMEOUT,
        frames,
        Arc::new(fulfil),
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]

    /// The deputy's and the Agent Daemon's units each carry EVERY `[Service]`
    /// line maknaed's unit carries, except a NAMED set that differs by design,
    /// and none carries the two directives maknaed's unit records as a measured
    /// SIGSYS crash-loop for aws-lc-fips. Derived from the daemon's file, not an allowlist: a directive
    /// added to maknaed.service is held to both by default (review round 6; the
    /// first version of this test was an allowlist that already missed
    /// `AmbientCapabilities=`). Lines are trimmed, as systemd trims them.
    #[test]
    fn the_units_confinement_is_maknaeds_and_never_the_two_fips_incompatible_directives() {
        let deputy = include_str!("../../../packaging/common/maknae-egress.service");
        let agent = include_str!("../../../packaging/common/maknae-agent@.service");
        let daemon = include_str!("../../../packaging/common/maknaed.service");
        fn service_lines(unit: &str) -> Vec<&str> {
            let mut in_service = false;
            let mut out = Vec::new();
            for raw in unit.lines() {
                let l = raw.trim();
                if l.starts_with('[') {
                    in_service = l == "[Service]";
                    continue;
                }
                if in_service && !l.is_empty() && !l.starts_with('#') {
                    out.push(l);
                }
            }
            out
        }
        for unit in [deputy, agent, daemon] {
            for l in service_lines(unit) {
                assert!(
                    !l.starts_with("MemoryDenyWriteExecute="),
                    "MemoryDenyWriteExecute= crash-loops aws-lc-fips (measured)"
                );
                assert!(
                    !l.starts_with("SystemCallFilter=~"),
                    "a subtractive SystemCallFilter crash-loops aws-lc-fips (measured)"
                );
            }
        }
        // Differ by design — each named, each with its reason in the units.
        const DEPUTY_DIFFERS: &[&str] = &[
            "ExecStart=",               // its own binary
            "ExecReload=",              // the daemon's SIGHUP policy reload
            "LoadCredentialEncrypted=", // its own sealed seal key
            "LimitMEMLOCK=",            // the daemon's ToolRun credentials; the deputy locks no RAM
            "ProtectHome=",             // `yes` here, `read-only` for the daemon's read path
            "ReadWritePaths=",          // the daemon's audit sink; the deputy writes nothing
            "RestartForceExitStatus=",  // a SIGHUP before the daemon's reload handler exists
            "RuntimeDirectory=",        // the deputy's is the socket unit's
            "RuntimeDirectoryMode=",
            "StandardError=",
            "StandardOutput=",
            "StateDirectory=", // the daemon's kernel graph store; the deputy keeps no state
            "StateDirectoryMode=",
            "SupplementaryGroups=", // the daemon's socket-group gate
            "SyslogIdentifier=",
            "TimeoutStopSec=", // each covers its own stop chain
            "Type=",
            "User=",
        ];
        // The account and its home come from the drop-in enroll writes.
        const AGENT_DIFFERS: &[&str] = &[
            "ExecStart=",
            "ExecReload=",
            "LimitMEMLOCK=",
            "LoadCredentialEncrypted=",
            "ReadWritePaths=",
            "RestartForceExitStatus=",
            "RuntimeDirectory=",
            "RuntimeDirectoryMode=",
            "StateDirectory=",
            "StateDirectoryMode=",
            "SupplementaryGroups=",
            "SyslogIdentifier=",
            "TimeoutStopSec=",
            "User=",
        ];
        for (name, unit, differs, floor) in [
            ("maknae-egress.service", deputy, DEPUTY_DIFFERS, 17),
            ("maknae-agent@.service", agent, AGENT_DIFFERS, 25),
        ] {
            let lines = service_lines(unit);
            let mut held = 0;
            for line in service_lines(daemon) {
                if differs.iter().any(|p| line.starts_with(p)) {
                    continue;
                }
                assert!(
                    lines.contains(&line),
                    "maknaed.service's `{line}` is missing from {name}"
                );
                held += 1;
            }
            assert!(
                held >= floor,
                "only {held} hardening lines were held to {name}"
            );
        }
    }

    #[test]
    fn main_scrubs_first_and_loads_its_keys_before_adopting_the_listener() {
        let src = include_str!("main.rs");
        let at = |needle: &str| {
            src.find(needle)
                .unwrap_or_else(|| panic!("{needle} not in main.rs"))
        };
        let scrub = at(concat!(
            "maknae_vault::scrub_with(|k| ",
            "std::env::remove_var(k))"
        ));
        let fips = at(concat!("maknae_vault::init_crypto", "(Path::new("));
        let seal = at(concat!(
            "maknae_vault::read_egress_seal_key",
            "(credentials_dir.as_deref(), &egress_dir)"
        ));
        let parse = at(concat!(
            "maknae_seal::SealPrivateKey::from_bytes",
            "(bytes.expose())"
        ));
        let client = at(concat!("maknae_vault::VaultApi::new", "("));
        let mint_state = at(concat!("minting::minting_state", "("));
        let listener = at(concat!("listen::from_init_system", "()"));
        let signals = at(concat!("control::", "stopped()"));
        let plane = at(concat!("control::", "plane("));
        let leaf = at(concat!("rt.block_on(control::start", "(&plane.client, "));
        let leaf_refused = at(concat!("Err(code) => std::process::", "exit(code),"));
        let control = at(concat!("control::", "serve("));
        let ended = at(concat!(
            "control::until_ended",
            "(client, serving, stop, &say)"
        ));
        let mapped = at(concat!("serve::fulfil_until_", "cut(&handle, "));
        assert!(scrub < fips, "the scrub must precede the FIPS install");
        assert!(scrub < seal, "the scrub must precede reading the seal key");
        assert!(
            fips < seal,
            "the FIPS install must precede reading the seal key"
        );
        assert!(seal < parse, "the seal key is parsed from what was read");
        assert!(fips < client, "the FIPS install must precede any client");
        assert!(
            parse < listener,
            "the seal key must be parsed before the listener is adopted"
        );
        assert!(
            client < listener,
            "the Vault client must exist before the listener is adopted"
        );
        assert!(client < mint_state, "minting logs in through that client");
        assert!(
            mint_state < listener,
            "minting's state must be settled before the listener is adopted"
        );
        assert!(
            listener < signals && signals < plane,
            "the sockets are adopted and the signals taken before the plane client exists"
        );
        assert!(
            plane < leaf && leaf < leaf_refused,
            "the leaf is issued to that plane client, and a refusal after it goes through its retirement"
        );
        assert!(
            leaf_refused < control,
            "the control endpoint serves only once the leaf listens"
        );
        assert!(
            control < ended && ended < mapped,
            "the daemon retires its leaf when the endpoint, the leaf or a stop ends it, before it serves"
        );
        assert!(
            listener < mapped,
            "the accept loop's provider call is serve::fulfil_until_cut, which maps its failures"
        );
    }

    /// The signer's login is minting.rs's own, through `maknae-vault`'s own `VaultApi` login, not
    /// the third-party client's; the plane client in control.rs asks the kernel for its leaf and
    /// holds no Vault login (ADR-0038 decision 5, #874).
    #[test]
    fn the_signer_logs_in_alone_and_the_plane_client_holds_no_login() {
        fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        assert!(files.len() >= 6, "{files:?}");
        let login = concat!("approle", "_login");
        let mut holders = Vec::new();
        for f in &files {
            let text = std::fs::read_to_string(f).unwrap();
            let name = f.strip_prefix(&root).unwrap().display().to_string();
            let plane_client = concat!("Plane", "Client::with_source");
            if name == "control.rs" {
                assert!(text.contains(plane_client), "{name}");
                assert!(!text.contains(concat!("Plane", "Client::for_")), "{name}");
            } else {
                assert!(!text.contains(concat!("Plane", "Client")), "{name}");
            }
            for never in [
                concat!("Agent", "Login"),
                concat!("vault", "rs"),
                concat!("AppRole", "Auth"),
                concat!(".login", "("),
                concat!("VaultApi", "::login"),
                concat!("Operator", "Client"),
            ] {
                assert!(!text.contains(never), "{name} uses {never}");
            }
            if text.contains(login) {
                holders.push(name);
            }
        }
        assert_eq!(holders, ["minting.rs"]);
    }

    /// The shipped unit socket-activates: its ExecStart carries no --bind.
    /// (main.rs and listen.rs both said "a packaging test asserts that"; until
    /// now none did.)
    #[test]
    fn the_shipped_unit_passes_no_bind_path() {
        let unit = include_str!("../../../packaging/common/maknae-egress.service");
        let exec = unit
            .lines()
            .find_map(|l| l.strip_prefix("ExecStart="))
            .expect("ExecStart=");
        assert!(!exec.contains("--bind"), "{exec}");
        assert!(!exec.contains("--bounds"), "{exec}");
    }

    #[test]
    fn the_macos_job_binds_the_socket_the_daemon_is_told_about() {
        let plist = include_str!("../../../packaging/macos/io.maknae.maknae-egress.plist");
        let args: Vec<&str> = plist
            .split("<key>ProgramArguments</key>")
            .nth(1)
            .and_then(|s| s.split("</array>").next())
            .expect("ProgramArguments")
            .lines()
            .filter_map(|l| l.trim().strip_prefix("<string>")?.strip_suffix("</string>"))
            .collect();
        assert_eq!(
            args,
            [
                "/usr/local/bin/maknae-egress",
                "--bind",
                maknae_config::MACOS_EGRESS_SOCKET_PATH,
            ]
        );
        assert!(plist.contains("<key>UserName</key>\n  <string>_maknae-egress</string>"));
        assert!(
            plist.contains(
                "<key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>"
            ),
            "a crash exits failing, and only a restart on failure brings the deputy back"
        );
    }

    /// A fixed worker count keeps tokio from probing `/proc` and the cgroup
    /// tree for CPUs, which the deputy's AppArmor profile does not grant.
    #[test]
    fn the_runtime_has_a_fixed_worker_count_and_serves_at_the_deputys_capacity() {
        let src = include_str!("main.rs");
        assert_eq!(src.matches(concat!(".worker_threads", "(2)")).count(), 1);
        assert_eq!(
            src.matches(concat!(
                "capacity::Slots::new(capacity::",
                "deputy_capacity())"
            ))
            .count(),
            1
        );
    }

    /// Connection threads drive their calls through `Handle::block_on`. On a
    /// current-thread runtime that cannot drive timers or I/O, and every
    /// provider call would hang holding its slot.
    #[test]
    fn connection_threads_can_drive_timers_on_the_runtime_concurrently() {
        let rt = super::runtime().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let (h, tx) = (rt.handle().clone(), tx.clone());
            std::thread::spawn(move || {
                h.block_on(async {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await
                });
                let _ = tx.send(());
            });
        }
        for _ in 0..2 {
            rx.recv_timeout(std::time::Duration::from_secs(10))
                .expect("a connection thread could not drive the runtime's timer");
        }
    }

    #[test]
    fn every_provider_call_takes_its_bounds_from_the_loaded_file() {
        let src = include_str!("main.rs");
        let wired = concat!("call::CallBounds::", "from_bounds(&bounds)");
        let fixed = concat!("CallBounds::", "default()");
        assert_eq!(src.matches(wired).count(), 1);
        assert_eq!(src.matches(fixed).count(), 0);
    }
}
