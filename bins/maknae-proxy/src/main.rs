//! `maknae-proxy` — the loopback forward proxy (#566). It embeds the proxy engine and asks
//! `maknaed` to decide every connection; it holds no policy of its own.

mod audit;
mod boot;
mod hop;
mod kernel;
mod policy;
mod screen;
#[cfg(test)]
mod test_fakes;
mod tickets;

use std::path::PathBuf;
use std::sync::Arc;

use maknae_config::ProxyFile;
use microkosmos_proxy_engine::TcpAcceptor;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinSet;

use crate::audit::Journal;
use crate::policy::PeerLookup;

const CONFIG_PATH: &str = "/etc/maknae/proxy.yaml";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("maknae-proxy: refusing to start: {msg}");
    std::process::exit(1)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut path = PathBuf::from(CONFIG_PATH);
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--config", Some(p)) => path = PathBuf::from(p),
            _ => fail(format!(
                "unknown argument '{a}'; the only one is --config <path>"
            )),
        }
    }
    let file = maknae_config::load_proxy_file(&path).unwrap_or_else(|e| fail(e));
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
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(e));
    let lookup: PeerLookup = Arc::new(maknae_io::tcp_owner::tcp_owner_uid);
    let journal: Journal = Arc::new(|line| eprintln!("{line}"));
    if let Err(e) = runtime.block_on(serve(file, kernel_uid, lookup, journal)) {
        fail(e)
    }
}

async fn serve(
    file: ProxyFile,
    kernel_uid: u32,
    lookup: PeerLookup,
    journal: Journal,
) -> Result<(), String> {
    let proxy = boot::proxy(&file, kernel_uid, lookup, journal)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut serving = JoinSet::new();
    for addr in &file.listen {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
        let engine = proxy.engine.clone();
        serving.spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
    }
    eprintln!("maknae-proxy: listening on {:?}", file.listen);
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
        Some(ended) = serving.join_next() => {
            return Err(format!("a listener stopped: {ended:?}"));
        }
    }
    proxy.engine.shutdown();
    while serving.join_next().await.is_some() {}
    Ok(())
}
