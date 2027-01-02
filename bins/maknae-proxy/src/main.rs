//! `maknae-proxy` — the loopback forward proxy (#566). It embeds the proxy engine and asks
//! `maknaed` to decide every connection; it holds no policy of its own, and starts only with its
//! own plane leaf (#875).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use maknae_proxy::audit::Journal;
use maknae_proxy::policy::PeerLookup;
use maknae_proxy::{boot, control};
use tokio::net::TcpListener;

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("maknae-proxy: refusing to start: {msg}");
    std::process::exit(1)
}

fn main() {
    // First, while single-threaded: nothing inherited may choose where the plane client connects
    // or how it verifies (`maknae_vault::SCRUBBED_ENV`).
    maknae_vault::scrub_with(|k| std::env::remove_var(k));
    let mut args = std::env::args().skip(1);
    let mut path = PathBuf::from(maknae_config::PROXY_PATH);
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--config", Some(p)) => path = PathBuf::from(p),
            _ => fail(format!(
                "unknown argument '{a}'; the only one is --config <path>"
            )),
        }
    }
    let settings = maknae_vault::init_crypto(Path::new(maknae_vault::HOST_EXTERNAL_PATH))
        .unwrap_or_else(|e| fail(e));
    let file = maknae_config::load_proxy_file(&path).unwrap_or_else(|e| fail(e));
    let dir = path
        .parent()
        .map(|p| p.join("proxy"))
        .unwrap_or_else(|| PathBuf::from("/etc/maknae/proxy"));
    let plane = maknae_config::load_proxy_plane(&dir.join(maknae_config::PROXY_PLANE_FILE))
        .unwrap_or_else(|e| fail(e));
    let kernel_uid = match maknae_io::user_by_name(boot::KERNEL_USER) {
        Ok(Some(u)) => u.uid.as_raw(),
        Ok(None) => fail(format!(
            "the account '{}' does not exist",
            boot::KERNEL_USER
        )),
        Err(e) => fail(format!(
            "the account '{}' could not be read: {e}",
            boot::KERNEL_USER
        )),
    };
    let kernel_gid = match maknae_io::group_by_name(boot::KERNEL_USER) {
        Ok(Some(g)) => g.gid,
        Ok(None) => fail(format!("the group '{}' does not exist", boot::KERNEL_USER)),
        Err(e) => fail(format!(
            "the group '{}' could not be read: {e}",
            boot::KERNEL_USER
        )),
    };
    let kernel = maknae_vault::KernelOnly::for_host(kernel_uid)
        .unwrap_or_else(|e| fail(format!("the kernel's admission: {e}")));
    let credentials_dir = maknae_vault::credentials_directory_env()
        .unwrap_or_else(|e| fail(format!("the identity key: {e}")));
    let mut fds = listenfd::ListenFd::from_env();
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let bind = cfg!(target_os = "macos").then(|| {
        (
            PathBuf::from(maknae_config::PROXY_CONTROL_SOCKET),
            kernel_gid,
        )
    });
    let socket = control::control_socket(
        fds.len(),
        names.as_deref(),
        |n| fds.take_unix_listener(n),
        bind,
    )
    .unwrap_or_else(|e| fail(e));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(e));
    let lookup: PeerLookup = Arc::new(maknae_io::tcp_owner::tcp_owner_uid);
    let journal: Journal = Arc::new(|line| eprintln!("{line}"));
    let code = runtime.block_on(async move {
        let proxy = boot::proxy(&file, kernel_uid, lookup, Arc::clone(&journal))
            .unwrap_or_else(|e| fail(e));
        let stop = control::stopped()
            .unwrap_or_else(|e| fail(format!("cannot take SIGTERM or SIGINT: {e}")));
        // Held from the start: no other local process can take a port while the leaf is awaited.
        let mut listeners = Vec::with_capacity(file.listen.len());
        for addr in &file.listen {
            let listener = TcpListener::bind(addr)
                .await
                .unwrap_or_else(|e| fail(format!("cannot listen on {addr}: {e}")));
            listeners.push(listener);
        }
        let plane = control::plane(
            &plane.trust_domain,
            &dir,
            0,
            Path::new("/"),
            credentials_dir.as_deref(),
            settings.internal,
        )
        .unwrap_or_else(|e| fail(e));
        let started = control::listening(&plane, socket, &journal);
        let (endpoint, stop) =
            match control::start(&plane.client, started, Box::pin(stop), &journal).await {
                Ok(started) => started,
                Err(code) => std::process::exit(code),
            };
        eprintln!("maknae-proxy: listening on {:?}", file.listen);
        let ctl = Arc::new(control::Control::new(
            (kernel, Arc::clone(&plane.crl), Arc::clone(&plane.graph)),
            &proxy,
            Arc::clone(&journal),
        ));
        let serving = control::serve(endpoint, ctl);
        boot::run(proxy, listeners, serving, stop, |serving, stop, halt| {
            control::until_ended(plane.client, serving, stop, halt, &journal)
        })
        .await
    });
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    #[test]
    fn main_initialises_crypto_and_loads_its_plane_before_it_listens() {
        let src = include_str!("main.rs");
        let at = |needle: &str| {
            src.find(needle)
                .unwrap_or_else(|| panic!("{needle} not in main.rs"))
        };
        let scrub = at(concat!(
            "maknae_vault::scrub_with(|k| ",
            "std::env::remove_var(k))"
        ));
        let crypto = at(concat!("maknae_vault::init_crypto", "(Path::new("));
        let file = at(concat!("maknae_config::load_proxy_file", "(&path)"));
        let plane_file = at(concat!("maknae_config::load_proxy_plane", "(&dir.join("));
        let kernel = at(concat!(
            "maknae_vault::KernelOnly::for_host",
            "(kernel_uid)"
        ));
        let socket = at(concat!("control::control_socket", "("));
        let engine = at(concat!("boot::proxy", "(&file, "));
        let signals = at(concat!("control::", "stopped()"));
        let bound = at(concat!("TcpListener::bind", "(addr)"));
        let client = at(concat!("control::", "plane("));
        let leaf = at(concat!("control::start", "(&plane.client, "));
        let refused = at(concat!("Err(code) => std::process::", "exit(code),"));
        let endpoint = at(concat!("control::", "serve(endpoint, ctl)"));
        let run = at(concat!("boot::run", "(proxy, listeners, serving, stop, "));
        let ended = at(concat!(
            "control::until_ended",
            "(plane.client, serving, stop, halt, "
        ));
        assert!(scrub < crypto, "the scrub precedes the crypto install");
        assert!(crypto < plane_file, "the crypto install precedes the plane");
        assert!(
            file < plane_file,
            "the plane file is read beside the proxy's"
        );
        assert!(
            plane_file < kernel && kernel < socket && socket < engine,
            "the kernel's admission and the control socket are settled before the runtime"
        );
        assert!(
            engine < signals && signals < bound && bound < client,
            "the ports are held, and everything else that needs no leaf is done, before the plane client exists"
        );
        assert!(
            client < leaf && leaf < refused && refused < endpoint,
            "the leaf is issued, and a refusal retires it, before the endpoint serves"
        );
        assert!(endpoint < run, "the engine serves beside the endpoint");
        assert!(run < ended, "the leaf's supervisor ends the run");
    }
}
