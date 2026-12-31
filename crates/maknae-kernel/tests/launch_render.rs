use maknae_config::{Grammar, GrammarSet, ToolsCatalog};
use maknae_io::mask_walk::MaskSet;
use maknae_io::placement::PlacementView;
use maknae_kernel::{sealed_launch_for_test, CallForTest, LaunchForTest, RootTasker, WorkForTest};
use maknae_launch::podman::render::{
    is_classified, render, Baseline, Layout, RenderRefusal, CHECKED, NOT_RENDERED, RENDERED,
};
use maknae_proto::{WireAttr, WireObligation};
use std::collections::BTreeSet;

const WS: &str = "/var/lib/maknae-agents/hobi/tasks/users/1000";
const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SHAPED: &str = r#"schema_version: 1
credential_classes:
  harbor-pull:
    kind: github-machine-user
    source: stored
tools:
  sentinel-807-shaped:
    image: { ref: "ghcr.io/example/maknae-rust-build@sha256:0000000000000000000000000000000000000000000000000000000000000000", credential: harbor-pull }
    isolation: container
    executes_workspace: false
    network: none
    workspace: ro
    output_to_model: redacted
    resources: { cpus: 1, memory: 512Mi }
    lifetime: { max: 5m }
    ephemeral: [/root]
    binds: { git: { resolver: git } }
    commands:
      gh: { grammar: gh, shapes: [pr.comment, issue.create], timeout: 2m, output: 1MiB }
"#;

fn grammar(name: &str, text: &str) -> GrammarSet {
    let mut set = GrammarSet::empty();
    set.grammars
        .insert(name.to_string(), Grammar::parse(name, text).unwrap());
    set
}

fn homelab() -> ToolsCatalog {
    ToolsCatalog::parse_with(
        include_str!("../../../packaging/common/tools-homelab.yaml"),
        &grammar(
            "gh",
            include_str!("../../../packaging/common/grammars/gh.yaml"),
        ),
    )
    .unwrap()
}

fn shaped() -> ToolsCatalog {
    let c = ToolsCatalog::parse_with(
        SHAPED,
        &grammar(
            "gh",
            include_str!("../src/testdata/tool_launch_grammar.yaml"),
        ),
    )
    .unwrap();
    assert!(c.disabled().is_empty(), "{:?}", c.disabled());
    c
}

fn agent(root: RootTasker) -> WorkForTest<'static> {
    WorkForTest::Agent {
        agent: "hobi",
        root,
    }
}

fn person() -> RootTasker {
    RootTasker::Person { uid: 1000 }
}

const BOUND: &[(&str, &str)] = &[("git.base", "octo/repo"), ("git.change", "42")];

fn sealed(
    catalog: &ToolsCatalog,
    entry: &str,
    program: &str,
    call: CallForTest,
    work: WorkForTest,
    mask: &[&str],
) -> WireObligation {
    sealed_launch_for_test(&LaunchForTest {
        catalog,
        entry,
        program,
        call,
        workspace_root: WS,
        subject_uid: 2001,
        context: matches!(work, WorkForTest::Operator { .. })
            .then_some("system_u:system_r:sentinel_874_t:s0"),
        work,
        mask,
    })
}

fn fixtures() -> Vec<WireObligation> {
    let (h, s) = (homelab(), shaped());
    vec![
        sealed(
            &h,
            "github-post",
            "gh",
            CallForTest::Shape {
                shape: "pr.comment",
                slots: &[("body", "LGTM")],
                bound: BOUND,
            },
            agent(person()),
            &["/**/.env"],
        ),
        sealed(
            &h,
            "rust-build",
            "cargo",
            CallForTest::Open(&["build", "--release"]),
            WorkForTest::Operator {
                conversation: Some("c0ffee"),
            },
            &[],
        ),
        sealed(
            &h,
            "rust-scratch",
            "cargo",
            CallForTest::Positional(&["build"]),
            agent(RootTasker::Agent {
                agent: "jin".into(),
            }),
            &[],
        ),
        sealed(
            &h,
            "github-issues-read",
            "gh",
            CallForTest::Shape {
                shape: "issue.list",
                slots: &[("state", "open")],
                bound: BOUND,
            },
            agent(person()),
            &[],
        ),
        sealed(
            &s,
            "sentinel-807-shaped",
            "gh",
            CallForTest::Shape {
                shape: "issue.create",
                slots: &[("title", "t"), ("notes", "n"), ("body", "the body")],
                bound: BOUND,
            },
            agent(person()),
            &[],
        ),
    ]
}

fn layout() -> Layout {
    Layout {
        root: "/run/maknae-launch/2001/l-1/root".into(),
        runroot: "/run/maknae-launch/2001/l-1/runroot".into(),
        image_store: "/var/lib/maknae-launch/2001/storage".into(),
        cgroup_parent: "/user.slice/launch-1".into(),
        volumes: "/var/lib/maknae-launch/2001/volumes".into(),
        conmon_pid: "/run/maknae-launch/2001/l-1/conmon.pid".into(),
        empty_file: "/run/maknae-launch/2001/empty".into(),
        empty_dir: "/run/maknae-launch/2001/empty.d".into(),
        host_dirs: vec![
            "/run/maknae-launch/2001".into(),
            "/var/lib/maknae-launch/2001".into(),
        ],
        confine: "/usr/libexec/maknae/maknae-confine".into(),
        rootful: None,
    }
}

fn placed() -> PlacementView {
    PlacementView {
        dir: "/run/maknae-launch/2001/l-1/placed".into(),
        ..PlacementView::default()
    }
}

const NETWORK: &str = "maknae-00112233445566778899aabbccddeeff";

fn go_on(
    ob: &WireObligation,
    placement: &PlacementView,
    network: Option<&str>,
) -> Result<Vec<String>, RenderRefusal> {
    render(
        ob,
        &Baseline::new(2001, 2001),
        &layout(),
        placement,
        &MaskSet::default(),
        "maknae-l-1",
        network,
    )
    .map(|args| args.into_iter().map(|a| a.into_string().unwrap()).collect())
}

fn go(ob: &WireObligation, placement: &PlacementView) -> Result<Vec<String>, RenderRefusal> {
    let proxied = text(ob, "network.via") == maknae_proto::launch::VIA_PROXY;
    go_on(ob, placement, proxied.then_some(NETWORK))
}

fn text<'a>(ob: &'a WireObligation, key: &str) -> &'a str {
    match ob.params.get(key) {
        Some(WireAttr::Str(s)) => s,
        other => panic!("{key}: {other:?}"),
    }
}

fn list(ob: &WireObligation, key: &str) -> Vec<String> {
    match ob.params.get(key) {
        Some(WireAttr::List(items)) => items.clone(),
        None => Vec::new(),
        other => panic!("{key}: {other:?}"),
    }
}

#[test]
fn every_key_of_a_sealed_obligation_is_classified() {
    let mut seen = BTreeSet::new();
    for ob in fixtures() {
        assert!(ob.signature.is_some());
        for key in ob.params.keys() {
            assert!(is_classified(key), "{key} is not classified");
            seen.insert(key.clone());
        }
    }
    let shaped = &fixtures()[4];
    assert_eq!(text(shaped, "image.credential"), "harbor-pull");
    assert_eq!(text(shaped, "image.credential.source"), "stored");
    assert_eq!(
        shaped.params.get("image.credential.delivery"),
        Some(&WireAttr::Set(vec!["pull".to_string()]))
    );
    assert_eq!(text(shaped, "image.credential.server"), "ghcr.io");
    let forge_only = [
        "credential.source",
        "credential.server",
        "credential.delivery",
    ];
    for key in RENDERED.iter().chain(&CHECKED).chain(&NOT_RENDERED) {
        assert!(
            seen.contains(*key) || forge_only.contains(key),
            "{key} is classified but no sealed launch carries it"
        );
    }
}

#[test]
fn podman_render_matches_the_obligation() {
    let fixtures = fixtures();
    let scratch = &fixtures[2];
    let got = go(scratch, &placed()).unwrap();
    let n = got.len();
    assert_eq!(
        got[n - 4..],
        [text(scratch, "image.ref"), "--", "cargo", "build"]
    );
    assert!(got.contains(&format!("--volume={WS}:{WS}:rw,nosuid,nodev")));
    assert!(got.contains(&"--network=none".to_string()));
    assert!(got.contains(&"--cpus=2".to_string()));
    assert!(got.contains(&"--memory=4294967296".to_string()));
    assert!(!got.contains(&"--interactive".to_string()));
    assert!(got.contains(&"--entrypoint=/.maknae/maknae-confine".to_string()));
    assert!(got.contains(
        &"--volume=/run/maknae-launch/2001/l-1/placed/confine:/.maknae/confine:ro".to_string()
    ));
    assert!(got.contains(&format!("--workdir={WS}")));

    let shaped = &fixtures[4];
    let paths = list(shaped, "files.path");
    let hashes = list(shaped, "files.sha384");
    assert_eq!(paths.len(), 2);
    let placement = PlacementView {
        stdin: None,
        inputs: hashes
            .iter()
            .map(|h| {
                (
                    h.clone(),
                    format!("/run/maknae-launch/2001/l-1/inputs/{h}").into(),
                )
            })
            .collect(),
        ..placed()
    };
    let got = go(shaped, &placement).unwrap();
    assert!(got.contains(&format!("--volume={WS}:{WS}:ro,noexec,nosuid,nodev")));
    for (path, hash) in paths.iter().zip(&hashes) {
        let bind = format!(
            "--volume=/run/maknae-launch/2001/l-1/inputs/{hash}:{path}:ro,noexec,nosuid,nodev"
        );
        assert!(got.contains(&bind), "{bind}");
    }
    assert!(got.contains(&"--tmpfs=/root:rw,noexec,nosuid,nodev,mode=0700,U".to_string()));
    let argv = list(shaped, "argv");
    assert_eq!(got[got.len() - argv.len()..], argv[..]);
    assert_eq!(got[got.len() - argv.len() - 2..][..2], ["--", "gh"]);

    let issues = &fixtures[3];
    let got = go(issues, &placed()).unwrap();
    assert!(got.contains(&format!("--network={NETWORK}")), "{got:?}");
    assert!(got.contains(&"--http-proxy=false".to_string()));
}

#[test]
fn the_kernel_keys_each_volume_scope_the_renderer_renders() {
    let fixtures = fixtures();
    let build = &fixtures[1];
    assert_eq!(text(build, "task.partition"), "users/2001");
    let got = go(build, &placed()).unwrap();
    let volumes: Vec<&String> = got
        .iter()
        .filter(|a| a.starts_with("--volume=/var/lib/maknae-launch"))
        .collect();
    assert_eq!(
        volumes,
        [
            "--volume=/var/lib/maknae-launch/2001/volumes/tasker-users-2001/cargo_registry:/usr/local/cargo/registry:ro,noexec,nosuid,nodev",
            "--volume=/var/lib/maknae-launch/2001/volumes/session-c0ffee/cargo_target:/var/cache/cargo-target:rw,noexec,nosuid,nodev",
            "--volume=/var/lib/maknae-launch/2001/volumes/tasker-users-2001/shared_tools:/opt/maknae-tools:ro,noexec,nosuid,nodev",
        ]
    );

    let h = homelab();
    let tasked = sealed(
        &h,
        "rust-build",
        "cargo",
        CallForTest::Open(&["test"]),
        agent(RootTasker::Agent {
            agent: "jin".into(),
        }),
        &[],
    );
    let task = text(&tasked, "task").to_string();
    let got = go(&tasked, &placed()).unwrap();
    assert!(got.contains(&format!(
        "--volume=/var/lib/maknae-launch/2001/volumes/task-{task}/cargo_target:/var/cache/cargo-target:rw,noexec,nosuid,nodev"
    )));
    assert!(got.contains(&"--volume=/var/lib/maknae-launch/2001/volumes/tasker-agents-jin/cargo_registry:/usr/local/cargo/registry:ro,noexec,nosuid,nodev".to_string()));

    let unkeyed = sealed(
        &h,
        "rust-build",
        "cargo",
        CallForTest::Open(&["test"]),
        WorkForTest::Operator { conversation: None },
        &[],
    );
    assert_eq!(go(&unkeyed, &placed()), Err(RenderRefusal::NoVolumeKey));
}

#[test]
fn podman_render_refuses_what_it_cannot_launch() {
    let fixtures = fixtures();
    let post = &fixtures[0];
    assert_eq!(text(post, "network.via"), "maknae-proxy");
    assert_eq!(
        go_on(post, &placed(), None),
        Err(RenderRefusal::Malformed("network.via"))
    );
    let mut vm = fixtures[2].clone();
    vm.params
        .insert("isolation".into(), WireAttr::Str("vm".into()));
    assert_eq!(go(&vm, &placed()), Err(RenderRefusal::Vm));
    let mut tagged = fixtures[2].clone();
    tagged.params.insert(
        "image.ref".into(),
        WireAttr::Str("registry.example/gh:latest".into()),
    );
    assert_eq!(go(&tagged, &placed()), Err(RenderRefusal::NoDigest));
    assert!(text(&fixtures[2], "image.ref").ends_with(DIGEST));
    assert_eq!(list(post, "workspace.mask"), ["/**/.env".to_string()]);
}

#[test]
fn the_launch_keys_the_gate_checks_are_the_keys_the_kernel_signs() {
    use maknae_proto::launch as proto;
    use maknae_security::tool_launch as signed;
    for (gate, kernel) in [
        (proto::CREDENTIAL_SOURCE, signed::CREDENTIAL_SOURCE),
        (proto::CREDENTIAL_SERVER, signed::CREDENTIAL_SERVER),
        (proto::CREDENTIAL_DELIVERY, signed::CREDENTIAL_DELIVERY),
        (proto::OWN_FORGE, signed::OWN_FORGE),
        (proto::IMAGE_CREDENTIAL, signed::IMAGE_CREDENTIAL),
        (
            proto::IMAGE_CREDENTIAL_DELIVERY,
            signed::IMAGE_CREDENTIAL_DELIVERY,
        ),
        (proto::PULL, signed::PULL),
        (proto::NETWORK_VIA, signed::NETWORK_VIA),
        (proto::INVOCATION_ID, signed::INVOCATION_ID),
        (proto::DEADLINE, signed::DEADLINE),
        (proto::ISSUED, signed::ISSUED),
        (proto::TASK, signed::TASK),
        (proto::SUBJECT_UID, signed::SUBJECT_UID),
        (proto::SINCE, signed::SINCE),
        (proto::WORKSPACE_ROOT, signed::WORKSPACE_ROOT),
        (proto::WORKSPACE_DEV, signed::WORKSPACE_DEV),
        (proto::WORKSPACE_INO, signed::WORKSPACE_INO),
        (proto::FILES_PATH, signed::FILES_PATH),
        (proto::STDIN_SHA384, signed::STDIN_SHA384),
        (proto::FILES_SHA384, signed::FILES_SHA384),
    ] {
        assert_eq!(gate, kernel);
    }
}
