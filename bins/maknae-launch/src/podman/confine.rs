//! The confine ruleset compiled from a signed `tool.launch` obligation (#811).

use super::network::RELAY_PORT;
use super::render::{
    is_classified, mount_targets, volumes, workspace_parts, Params, RenderRefusal, CONTAINER_HOME,
};
use maknae_proto::launch::confine::{Forward, LandlockMode, RulesetSpec};
use maknae_proto::WireObligation;
use maknae_security::tool_launch;
use std::path::PathBuf;

const SCRATCH: [&str; 3] = ["/tmp", CONTAINER_HOME, "/dev/shm"];
const DEVICES: [&str; 5] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/tty",
    "/dev/pts",
];

pub fn compile(
    signed: &WireObligation,
    mode: LandlockMode,
    proxied: bool,
    forward: Option<Forward>,
) -> Result<RulesetSpec, RenderRefusal> {
    if signed.id != tool_launch::ID {
        return Err(RenderRefusal::Malformed("id"));
    }
    if let Some(key) = signed.params.keys().find(|k| !is_classified(k)) {
        return Err(RenderRefusal::UnknownKey(key.clone()));
    }
    let p = Params(&signed.params);
    let workspace = workspace_parts(&p)?;
    mount_targets(&p, workspace.map(|(root, _)| root))?;

    let mut write: Vec<PathBuf> = SCRATCH.iter().map(PathBuf::from).collect();
    let mut read = Vec::new();
    let mut place = |path: &str, access: &str| {
        let dst = if access == "rw" {
            &mut write
        } else {
            &mut read
        };
        dst.push(PathBuf::from(path));
    };
    if let Some((root, access)) = workspace {
        place(root, access);
    }
    for volume in volumes(&p)? {
        place(volume.path, volume.access);
    }
    write.extend(
        p.list(tool_launch::EPHEMERAL_PATH)?
            .iter()
            .map(PathBuf::from),
    );
    let mut tcp_connect = Vec::new();
    if proxied {
        tcp_connect.push(RELAY_PORT);
    }
    match &forward {
        Some(_) if !proxied => return Err(RenderRefusal::Malformed(tool_launch::NETWORK_VIA)),
        Some(f) if !tcp_connect.contains(&f.listen_port) => tcp_connect.push(f.listen_port),
        _ => {}
    }

    Ok(RulesetSpec {
        read_exec: vec![PathBuf::from("/")],
        write,
        read,
        devices: DEVICES.iter().map(PathBuf::from).collect(),
        tcp_connect,
        landlock: mode,
        forward,
        abi_floor: 0,
        status: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::launch::confine::STATUS_PATH;
    use maknae_proto::WireAttr;
    use std::collections::BTreeMap;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn s(v: &str) -> WireAttr {
        WireAttr::Str(v.to_string())
    }

    fn l(v: &[&str]) -> WireAttr {
        WireAttr::List(v.iter().map(|t| (*t).to_string()).collect())
    }

    fn launch(pairs: &[(&str, WireAttr)]) -> WireObligation {
        let mut params: BTreeMap<String, WireAttr> = [
            ("image.ref", s(&format!("reg.example/rust@sha256:{DIGEST}"))),
            ("isolation", s("container")),
            ("network.via", s("none")),
            ("workspace.mode", s("none")),
            ("workspace.mask", l(&[])),
            ("executes_workspace", WireAttr::Bool(false)),
            ("program", s("cargo")),
            ("argv", l(&["build"])),
            ("volumes.name", l(&[])),
            ("volumes.access", l(&[])),
            ("volumes.scope", l(&[])),
            ("volumes.path", l(&[])),
            ("subject.uid", WireAttr::Int(1000)),
            ("invocation.id", s("00112233445566778899aabbccddeeff")),
            ("deadline", WireAttr::Int(10)),
            ("issued", WireAttr::Int(1)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        for (k, v) in pairs {
            params.insert((*k).to_string(), v.clone());
        }
        WireObligation {
            id: "tool.launch".into(),
            params,
            signature: None,
        }
    }

    fn go(ob: &WireObligation, proxied: bool) -> RulesetSpec {
        compile(ob, LandlockMode::Required, proxied, None).unwrap()
    }

    fn paths(v: &[PathBuf]) -> Vec<&str> {
        v.iter().map(|p| p.to_str().unwrap()).collect()
    }

    #[test]
    fn a_tool_with_no_workspace_writes_only_scratch() {
        let spec = go(&launch(&[]), false);
        assert_eq!(paths(&spec.write), ["/tmp", "/home/maknae", "/dev/shm"]);
        assert!(spec.read.is_empty());
        assert_eq!(paths(&spec.read_exec), ["/"]);
        assert_eq!(spec.forward, None);
    }

    #[test]
    fn an_rw_workspace_is_writable_and_an_ro_one_is_not() {
        let rw = go(
            &launch(&[
                ("workspace.mode", s("rw")),
                ("workspace.root", s("/sentinel-811-ws")),
            ]),
            false,
        );
        assert!(rw.write.contains(&PathBuf::from("/sentinel-811-ws")));
        assert!(rw.read.is_empty());
        let ro = go(
            &launch(&[
                ("workspace.mode", s("ro")),
                ("workspace.root", s("/sentinel-811-ws")),
            ]),
            false,
        );
        assert!(!ro.write.contains(&PathBuf::from("/sentinel-811-ws")));
        assert_eq!(paths(&ro.read), ["/sentinel-811-ws"]);
    }

    #[test]
    fn rw_volumes_are_writable_and_ro_volumes_are_read_only() {
        let ob = launch(&[
            ("task", s("sentinel-811-task")),
            ("volumes.name", l(&["cache", "data"])),
            ("volumes.access", l(&["rw", "ro"])),
            ("volumes.scope", l(&["task", "task"])),
            ("volumes.path", l(&["/sentinel-811-rw", "/sentinel-811-ro"])),
        ]);
        let spec = go(&ob, false);
        assert!(spec.write.contains(&PathBuf::from("/sentinel-811-rw")));
        assert!(!spec.write.contains(&PathBuf::from("/sentinel-811-ro")));
        assert_eq!(paths(&spec.read), ["/sentinel-811-ro"]);
        assert!(!spec.read.contains(&PathBuf::from("/sentinel-811-rw")));
    }

    #[test]
    fn the_device_set_is_always_present() {
        for proxied in [false, true] {
            let spec = go(&launch(&[]), proxied);
            assert_eq!(
                paths(&spec.devices),
                [
                    "/dev/null",
                    "/dev/zero",
                    "/dev/full",
                    "/dev/tty",
                    "/dev/pts"
                ]
            );
        }
    }

    #[test]
    fn ephemeral_paths_are_writable() {
        let spec = go(
            &launch(&[("ephemeral.path", l(&["/sentinel-811-eph"]))]),
            false,
        );
        assert!(spec.write.contains(&PathBuf::from("/sentinel-811-eph")));
    }

    #[test]
    fn the_ruleset_never_grants_the_status_path() {
        let status = std::path::Path::new(STATUS_PATH);
        let grants = |spec: &RulesetSpec| {
            spec.write
                .iter()
                .chain(&spec.devices)
                .any(|p| status.starts_with(p))
        };
        let mut built = 0;
        for path in ["/", "/.maknae", STATUS_PATH, "/sentinel-848-ok"] {
            let shapes = [
                launch(&[("ephemeral.path", l(&[path]))]),
                launch(&[("workspace.mode", s("rw")), ("workspace.root", s(path))]),
                launch(&[
                    ("task", s("sentinel-848-task")),
                    ("volumes.name", l(&["cache"])),
                    ("volumes.access", l(&["rw"])),
                    ("volumes.scope", l(&["task"])),
                    ("volumes.path", l(&[path])),
                ]),
            ];
            for ob in shapes {
                for proxied in [false, true] {
                    if let Ok(spec) = compile(&ob, LandlockMode::Required, proxied, None) {
                        assert!(!grants(&spec), "{path}: {spec:?}");
                        built += 1;
                    }
                }
            }
        }
        assert_eq!(built, 6, "only the path off /.maknae compiles");
    }

    #[test]
    fn a_proxied_tool_may_connect_only_to_the_relay_port() {
        let spec = go(&launch(&[("network.via", s("maknae-proxy"))]), true);
        assert_eq!(spec.tcp_connect, [9798]);
    }

    #[test]
    fn a_tool_with_no_network_connects_nowhere() {
        assert!(go(&launch(&[]), false).tcp_connect.is_empty());
    }

    #[test]
    fn an_unclassified_key_refuses() {
        let ob = launch(&[("sentinel-811-key", s("x"))]);
        assert_eq!(
            compile(&ob, LandlockMode::Required, false, None),
            Err(RenderRefusal::UnknownKey("sentinel-811-key".into()))
        );
    }

    fn refusal(pairs: &[(&str, WireAttr)]) -> RenderRefusal {
        compile(&launch(pairs), LandlockMode::Required, false, None).unwrap_err()
    }

    #[test]
    fn an_obligation_that_is_not_a_tool_launch_refuses() {
        let mut ob = launch(&[]);
        ob.id = "sentinel-811-other".into();
        assert_eq!(
            compile(&ob, LandlockMode::Required, false, None),
            Err(RenderRefusal::Malformed("id"))
        );
    }

    #[test]
    fn a_workspace_mode_without_a_root_refuses() {
        assert_eq!(
            refusal(&[("workspace.mode", s("rw"))]),
            RenderRefusal::Workspace
        );
    }

    #[test]
    fn volume_lists_of_different_lengths_refuse() {
        assert_eq!(
            refusal(&[("volumes.name", l(&["sentinel-811-vol"]))]),
            RenderRefusal::Volume
        );
    }

    #[test]
    fn a_volume_access_that_is_neither_rw_nor_ro_refuses() {
        assert_eq!(
            refusal(&[
                ("task", s("sentinel-811-task")),
                ("volumes.name", l(&["cache"])),
                ("volumes.access", l(&["sentinel-811-access"])),
                ("volumes.scope", l(&["task"])),
                ("volumes.path", l(&["/sentinel-811-rw"])),
            ]),
            RenderRefusal::Volume
        );
    }

    #[test]
    fn an_ephemeral_path_that_is_not_a_list_refuses() {
        assert_eq!(
            refusal(&[("ephemeral.path", s("/sentinel-811-eph"))]),
            RenderRefusal::Malformed("ephemeral.path")
        );
    }

    #[test]
    fn the_mode_and_forward_pass_through() {
        let fwd = Forward {
            listen_port: 9798,
            socket: "/.maknae/proxy.sock".into(),
        };
        let spec = compile(
            &launch(&[]),
            LandlockMode::Recorded,
            true,
            Some(fwd.clone()),
        )
        .unwrap();
        assert_eq!(spec.landlock, LandlockMode::Recorded);
        assert_eq!(spec.forward, Some(fwd.clone()));
        assert_eq!(spec.tcp_connect, [9798]);
        let other = Forward {
            listen_port: 8845,
            ..fwd.clone()
        };
        let spec = compile(&launch(&[]), LandlockMode::Required, true, Some(other)).unwrap();
        assert_eq!(spec.tcp_connect, [9798, 8845]);
        assert_eq!(
            compile(&launch(&[]), LandlockMode::Required, false, Some(fwd)),
            Err(RenderRefusal::Malformed("network.via")),
            "a forward for a tool with no network"
        );
    }

    #[test]
    fn the_ruleset_matches_the_rendered_mounts() {
        use super::super::render::{render, Baseline, Layout};
        use maknae_io::mask_walk::MaskSet;
        use maknae_io::placement::PlacementView;
        use std::collections::BTreeSet;

        let ob = launch(&[
            ("workspace.mode", s("rw")),
            ("workspace.root", s("/sentinel-811-ws")),
            ("task", s("sentinel-811-task")),
            ("volumes.name", l(&["cache", "data"])),
            ("volumes.access", l(&["rw", "ro"])),
            ("volumes.scope", l(&["task", "task"])),
            ("volumes.path", l(&["/sentinel-811-rw", "/sentinel-811-ro"])),
            ("ephemeral.path", l(&["/sentinel-811-eph"])),
        ]);
        let layout = Layout {
            root: "/r/root".into(),
            runroot: "/r/runroot".into(),
            image_store: "/r/images".into(),
            cgroup_parent: "/user.slice/l-1".into(),
            volumes: "/r/volumes".into(),
            empty_file: "/r/empty".into(),
            empty_dir: "/r/empty.d".into(),
            conmon_pid: "/r/conmon.pid".into(),
            host_dirs: Vec::new(),
            confine: "/r/maknae-confine".into(),
            status: true,
            rootful: None,
        };
        let args: Vec<String> = render(
            &ob,
            &Baseline::new(1000, 1001),
            &layout,
            &PlacementView {
                dir: "/r/placed".into(),
                ..PlacementView::default()
            },
            &MaskSet::default(),
            "maknae-l-1",
            None,
        )
        .unwrap()
        .into_iter()
        .map(|a| a.into_string().unwrap())
        .collect();

        let mut rw = BTreeSet::new();
        let mut ro = BTreeSet::new();
        for v in args.iter().filter_map(|a| a.strip_prefix("--volume=")) {
            let mut parts = v.split(':');
            let dst = parts.nth(1).unwrap().to_string();
            if parts.next().unwrap().split(',').next() == Some("rw") {
                rw.insert(dst);
            } else {
                ro.insert(dst);
            }
        }
        for t in args.iter().filter_map(|a| a.strip_prefix("--tmpfs=")) {
            let path = t.split(':').next().unwrap();
            if path != "/tmp" && path != CONTAINER_HOME {
                rw.insert(path.to_string());
            }
        }

        assert!(
            rw.remove(STATUS_PATH),
            "the status file is bound rw: {rw:?}"
        );
        let spec = go(&ob, false);
        let scratch: BTreeSet<&str> = SCRATCH.into_iter().collect();
        let write: BTreeSet<String> = spec
            .write
            .iter()
            .map(|p| p.to_str().unwrap().to_string())
            .filter(|p| !scratch.contains(p.as_str()))
            .collect();
        assert_eq!(write, rw);
        assert_eq!(rw.len(), 3);
        let (confine, ro): (BTreeSet<String>, BTreeSet<String>) =
            ro.into_iter().partition(|d| d.starts_with("/.maknae/"));
        assert_eq!(
            confine,
            BTreeSet::from(["/.maknae/confine".into(), "/.maknae/maknae-confine".into()])
        );
        assert_eq!(paths(&spec.read_exec), ["/"]);
        for dst in &ro {
            assert!(spec.read.contains(&PathBuf::from(dst)), "{dst}");
        }
        assert_eq!(ro.len(), 1);
    }
}
