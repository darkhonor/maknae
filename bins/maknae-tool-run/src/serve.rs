//! The runner's two sockets (#874), both passed by systemd: the order socket, where only the
//! kernel is served, over the control plane; and the relay socket each launch's credentials,
//! inputs and output travel on.
use crate::admit::Gates;
use maknae_launch_gate::ordered::OrderServer;
use maknae_vault::PlaneListener;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::time::MissedTickBehavior;

pub const SOCKET_NAMES: &str = "order:relay";
const TICK: Duration = Duration::from_secs(1);

/// The order and relay sockets, in that order, named so by their unit.
pub fn inherited(
    names: Option<&str>,
    mut take: impl FnMut(usize) -> std::io::Result<Option<std::os::unix::net::UnixListener>>,
) -> Result<(OwnedFd, std::os::unix::net::UnixListener), String> {
    if names != Some(SOCKET_NAMES) {
        return Err(format!(
            "systemd passed sockets named {names:?}, not {SOCKET_NAMES:?}; start the runner \
             through its .socket unit"
        ));
    }
    let mut taken = |n: usize, what: &str| {
        take(n)
            .map_err(|e| format!("the {what} socket systemd passes cannot be taken: {e}"))?
            .ok_or_else(|| format!("no {what} socket was passed"))
    };
    let order = taken(0, "order")?;
    let relay = taken(1, "relay")?;
    Ok((OwnedFd::from(order), relay))
}

/// Serves until either socket fails, ticking every open gate past its deadlines meanwhile.
pub async fn serve(
    server: Arc<OrderServer>,
    order: PlaneListener,
    relay: UnixListener,
    gates: Arc<Gates>,
) -> String {
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let ticker = tokio::spawn(async move {
        loop {
            ticks.tick().await;
            gates.tick();
        }
    });
    let why = tokio::select! {
        e = Arc::clone(&server).serve_orders(order) => {
            format!("the order socket stopped accepting: {e}")
        }
        e = server.serve_relays(relay) => format!("the relay socket stopped accepting: {e}"),
    };
    ticker.abort();
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sockets_are_the_ones_the_unit_names_order_and_relay() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let bind = |name: &str| std::os::unix::net::UnixListener::bind(dir.path().join(name));
        let (order, relay) = (bind("o").unwrap(), bind("r").unwrap());
        let held = std::sync::Mutex::new(vec![Some(order), Some(relay)]);
        let take = |n: usize| Ok(held.lock().unwrap()[n].take());
        let (order, relay) = inherited(Some("order:relay"), take).unwrap();
        let named = |fd: &OwnedFd| {
            std::os::unix::net::UnixListener::from(fd.try_clone().unwrap())
                .local_addr()
                .unwrap()
                .as_pathname()
                .unwrap()
                .to_path_buf()
        };
        assert_eq!(named(&order), dir.path().join("o"));
        assert_eq!(
            relay.local_addr().unwrap().as_pathname().unwrap(),
            dir.path().join("r")
        );
        for names in [
            None,
            Some("relay:order"),
            Some("order"),
            Some("maknae-tool-run.socket:maknae-tool-run.socket"),
            Some("order:relay:extra"),
        ] {
            let err = inherited(names, |_| Ok(None)).unwrap_err();
            assert!(err.contains("not \"order:relay\""), "{names:?}: {err}");
        }
        let err = inherited(Some("order:relay"), |_| Ok(None)).unwrap_err();
        assert_eq!(err, "no order socket was passed");
        let one = std::sync::Mutex::new(vec![Some(bind("p").unwrap()), None]);
        let err =
            inherited(Some("order:relay"), |n| Ok(one.lock().unwrap()[n].take())).unwrap_err();
        assert_eq!(err, "no relay socket was passed");
        let err = inherited(Some("order:relay"), |_| {
            Err(std::io::Error::other("sentinel-874"))
        })
        .unwrap_err();
        assert!(
            err.contains("order socket") && err.contains("sentinel-874"),
            "{err}"
        );
    }
    struct Nobody;

    impl maknae_launch_gate::ordered::Orders for Nobody {
        fn subject(
            &self,
            _: &maknae_proto::WireObligation,
        ) -> Result<
            maknae_launch_gate::ordered::Subject,
            maknae_proto::launch_wire::LaunchRefusalCode,
        > {
            Err(maknae_proto::launch_wire::LaunchRefusalCode::NotMine)
        }
    }

    #[tokio::test]
    async fn the_runner_stops_naming_the_socket_that_failed() {
        use maknae_crypto::rcgen;
        use maknae_vault::{Audience, ControlTrust, Plane, SanRule, ServerIdentity};
        maknae_crypto::init().unwrap();
        let r = crate::tests::fixture::runner();
        let root = maknae_vault::test_pki::TestCa::new(crate::tests::fixture::KEY);
        let int = root.intermediate("maknae-int", &rcgen::PKCS_ML_DSA_87);
        let (chain, key) = int.leaf_der(
            &Plane::Runner(Audience::People).uri_san(crate::tests::fixture::DOMAIN),
            &rcgen::PKCS_ML_DSA_87,
        );
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let held_dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let anchor = maknae_io::open_anchor(
            held_dir.path(),
            maknae_io::AnchorRequired {
                owner: Some(maknae_io::effective_uid()),
                mode_mask: Some(0o077),
            },
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        let say: maknae_launch_gate::ordered::Say = Arc::new(|_: &str| {});
        let held =
            maknae_launch_gate::held::HeldStore::open(anchor, r.rig.clock(), Arc::clone(&say))
                .unwrap();
        let server = OrderServer::new(
            Arc::new(Nobody),
            maknae_vault::KernelOnly::new(maknae_io::effective_uid(), false),
            Arc::new(held),
            Arc::new(maknae_io::RamLocks::process().clone()),
            say,
            maknae_launch_gate::ordered::relay_peer(),
            Duration::from_secs(1),
        );
        let order = OwnedFd::from(
            std::os::unix::net::UnixListener::bind(dir.path().join("order")).unwrap(),
        );
        let order = PlaneListener::control_from_inherited(
            order,
            ServerIdentity::from_leaf_for_test(chain, key),
            ControlTrust::from_pin(&root.pin_over(&int)).unwrap(),
            SanRule::for_plane(Plane::Kernel, crate::tests::fixture::DOMAIN),
        )
        .unwrap();
        let (end, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        std::io::Write::write_all(&mut peer, b"x").unwrap();
        let relay = std::os::unix::net::UnixListener::from(OwnedFd::from(end));
        relay.set_nonblocking(true).unwrap();
        let relay = UnixListener::from_std(relay).unwrap();
        let gates = Arc::new(r.gates);
        let why = tokio::time::timeout(Duration::from_secs(10), serve(server, order, relay, gates))
            .await
            .expect("serve stops when a socket fails");
        assert!(
            why.starts_with("the relay socket stopped accepting: "),
            "{why}"
        );
    }
}
