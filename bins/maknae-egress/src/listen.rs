//! Socket acquisition (#240a D4-A, maintainer ruling: option b).
//!
//! On Linux both sockets are created by systemd `.socket` units and arrive through
//! `LISTEN_FDS`, named in `LISTEN_FDNAMES`. On macOS the deputy binds them itself; see
//! [`bind_gated`].
//!
//! Adopting an inherited fd needs `unsafe`, which `[workspace.lints.rust]
//! unsafe_code = "forbid"` denies and an in-crate `#[allow]` cannot lift.
//! `forbid` is per-crate, so the adoption lives in a vetted dependency that
//! hands back an owned `UnixListener`.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::Path;

#[derive(Debug)]
pub enum ListenError {
    NoSocket(String),
    Bind(String),
}

impl std::fmt::Display for ListenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ListenError::NoSocket(m) => write!(f, "no listening socket: {m}"),
            ListenError::Bind(m) => write!(f, "cannot bind: {m}"),
        }
    }
}

/// The names the units give the two sockets (`FileDescriptorName=`), passed in `LISTEN_FDNAMES`.
pub const EGRESS_NAME: &str = "egress";
pub const CONTROL_NAME: &str = "control";

/// The data socket and the control-plane endpoint's (#874).
#[derive(Debug)]
pub struct Inherited {
    pub egress: UnixListener,
    pub control: OwnedFd,
}

/// Take the sockets the init system passed us; none passed is `Ok(None)`.
pub fn from_init_system() -> Result<Option<Inherited>, ListenError> {
    let mut fds = listenfd::ListenFd::from_env();
    if fds.len() == 0 {
        return Ok(None);
    }
    let names = std::env::var("LISTEN_FDNAMES").ok();
    inherited(names.as_deref(), |n| fds.take_unix_listener(n)).map(Some)
}

/// Each socket by its name: exactly one `egress` and one `control`, in either order.
pub fn inherited(
    names: Option<&str>,
    mut take: impl FnMut(usize) -> std::io::Result<Option<UnixListener>>,
) -> Result<Inherited, ListenError> {
    let listed: Vec<&str> = names.map(|n| n.split(':').collect()).unwrap_or_default();
    let at = |name: &str| match listed.iter().position(|l| *l == name) {
        Some(i) if listed.len() == 2 => Ok(i),
        _ => Err(ListenError::NoSocket(format!(
            "systemd passed sockets named {names:?}, not \"{EGRESS_NAME}\" and \"{CONTROL_NAME}\""
        ))),
    };
    let (egress, control) = (at(EGRESS_NAME)?, at(CONTROL_NAME)?);
    let mut taken = |n: usize, what: &str| {
        take(n)
            .map_err(|e| ListenError::NoSocket(format!("the {what} socket: {e}")))?
            .ok_or_else(|| ListenError::NoSocket(format!("no {what} socket was passed")))
    };
    Ok(Inherited {
        egress: taken(egress, EGRESS_NAME)?,
        control: OwnedFd::from(taken(control, CONTROL_NAME)?),
    })
}

/// Bind `path` through `maknae-vault`'s group-gated bind; the macOS launchd
/// job's only path (ADR-0023 decision 3).
pub fn bind_gated(
    rt: &tokio::runtime::Runtime,
    path: &Path,
    group: nix::unistd::Gid,
) -> Result<UnixListener, ListenError> {
    let bind = |e: String| ListenError::Bind(format!("{}: {e}", path.display()));
    let l = rt
        .block_on(async {
            maknae_vault::bind_group_gated_uds(path, maknae_vault::SocketAccess::Group(Some(group)))
        })
        .map_err(|e| bind(e.to_string()))?
        .into_std()
        .map_err(|e| bind(e.to_string()))?;
    l.set_nonblocking(false).map_err(|e| bind(e.to_string()))?;
    Ok(l)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    /// With no `LISTEN_FDS` in the environment there is no inherited socket,
    /// and that is `Ok(None)` — an absence to fall back from, never an error
    /// and never a silent success.
    #[test]
    fn an_absent_listen_fds_is_a_named_absence() {
        assert!(matches!(from_init_system(), Ok(None)));
    }

    #[test]
    fn the_sockets_are_taken_by_the_names_the_units_give_them() {
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let bind = |name: &str| UnixListener::bind(d.path().join(name)).unwrap();
        let named = |l: &UnixListener| l.local_addr().unwrap().as_pathname().unwrap().to_owned();
        for (names, egress_at) in [("egress:control", 0), ("control:egress", 1)] {
            let held = std::sync::Mutex::new(vec![Some(bind("a")), Some(bind("b"))]);
            let got = inherited(Some(names), |n| Ok(held.lock().unwrap()[n].take())).unwrap();
            let (egress, control) = if egress_at == 0 {
                ("a", "b")
            } else {
                ("b", "a")
            };
            assert_eq!(named(&got.egress), d.path().join(egress), "{names}");
            assert_eq!(
                named(&UnixListener::from(got.control)),
                d.path().join(control),
                "{names}"
            );
            for f in ["a", "b"] {
                std::fs::remove_file(d.path().join(f)).unwrap();
            }
        }
        for names in [
            None,
            Some("egress"),
            Some("control"),
            Some("egress:egress"),
            Some("egress:control:extra"),
            Some("maknae-egress.socket:maknae-egress-control.socket"),
        ] {
            let err = inherited(names, |_| Ok(None)).unwrap_err().to_string();
            assert!(
                err.contains("not \"egress\" and \"control\""),
                "{names:?}: {err}"
            );
        }
        let err = inherited(Some("egress:control"), |_| Ok(None))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no egress socket was passed"), "{err}");
        let one = std::sync::Mutex::new(vec![Some(bind("c")), None]);
        let err = inherited(
            Some("egress:control"),
            |n| Ok(one.lock().unwrap()[n].take()),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("no control socket was passed"), "{err}");
        let err = inherited(Some("egress:control"), |_| {
            Err(std::io::Error::other("sentinel-874"))
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("the egress socket: sentinel-874"), "{err}");
    }

    #[test]
    fn a_bound_socket_is_group_gated() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let egid = nix::unistd::getegid();
        match bind_gated(&rt, &d.path().join("nope").join("egress.sock"), egid) {
            Err(ListenError::Bind(m)) => assert!(m.contains("cannot stat"), "{m}"),
            other => panic!("expected a parent-directory refusal, got {other:?}"),
        }
        // A group the socket is NOT born with (egid on Linux, the dir's on
        // macOS), so the gid assertion fails if the chown is dropped.
        let born = [
            egid.as_raw(),
            std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(d.path()).unwrap()),
        ];
        // `id -G`: nix's `getgroups` is configured out on Apple targets.
        let ids = std::process::Command::new("id").arg("-G").output().unwrap();
        let Some(gid) = String::from_utf8(ids.stdout)
            .unwrap()
            .split_whitespace()
            .filter_map(|g| g.parse::<u32>().ok())
            .find(|g| !born.contains(g))
            .map(nix::unistd::Gid::from_raw)
        else {
            eprintln!("SKIP a_bound_socket_is_group_gated: no supplementary gid outside {born:?}");
            return;
        };
        let p = d.path().join("egress.sock");
        let _l = bind_gated(&rt, &p, gid).unwrap();
        let meta = std::fs::metadata(&p).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);
        assert_eq!(std::os::unix::fs::MetadataExt::gid(&meta), gid.as_raw());
    }

    #[test]
    fn a_group_writable_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(matches!(
            bind_gated(&rt, &d.path().join("egress.sock"), nix::unistd::getegid()),
            Err(ListenError::Bind(_))
        ));
    }

    /// Both error shapes render something an operator can act on — these
    /// strings reach the journal when the deputy refuses to start.
    #[test]
    fn both_error_shapes_render_actionably() {
        assert!(ListenError::NoSocket("bad fd".into())
            .to_string()
            .contains("no listening socket"));
        assert!(ListenError::Bind("/run/x: denied".into())
            .to_string()
            .contains("cannot bind"));
    }
}
