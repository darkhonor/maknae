//! Test-only fixtures shared by the kernel's module test suites.
#![cfg(test)]
#![allow(clippy::disallowed_methods)]

use crate::baseline_check::Env;
use maknae_authz_basic::HermeticAuthorizer;
use maknae_config::{
    BaselineSections, BasicPolicy, Ceiling, ClassificationPolicy, Document, Principal,
    ReaderAccount, ReaderLookup, ToolsCatalog,
};
use maknae_security::{
    Action, AttrValue, Attributes, Context, Decided, Request, Resource, Subject,
};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::enrollment::EnrollmentView;
use crate::issue_socket::{Registered, Registry};
use crate::workspace::{DecidesPinned, MountDecision, MountMode, PinnedPolicy, SubjectFacts};

const US: &BasicPolicy = &BasicPolicy;

pub(crate) struct FakeEnv {
    pub(crate) bounds: Option<maknae_config::EgressBounds>,
    pub(crate) egress_uid: Result<Option<u32>, String>,
    pub(crate) prepared: Result<(), String>,
    pub(crate) bindable: Result<(), String>,
    pub(crate) reachable: Result<(), String>,
    pub(crate) accounts: Vec<ReaderAccount>,
    pub(crate) probed: Mutex<Vec<String>>,
    pub(crate) present: Vec<PathBuf>,
    pub(crate) unreadable: Vec<PathBuf>,
    pub(crate) vars: Vec<(String, String)>,
}

impl Default for FakeEnv {
    fn default() -> Self {
        FakeEnv {
            bounds: None,
            egress_uid: Ok(Some(981)),
            prepared: Ok(()),
            bindable: Ok(()),
            reachable: Ok(()),
            accounts: Vec::new(),
            probed: Mutex::new(Vec::new()),
            present: vec![crate::deployment::SYSTEMD_RUNNING.into()],
            unreadable: Vec::new(),
            vars: Vec::new(),
        }
    }
}

impl FakeEnv {
    pub(crate) fn with_bounds() -> Self {
        FakeEnv {
            bounds: Some(maknae_config::EgressBounds {
                call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
                kv_mount: "kv".into(),
                user_prefix: "users".into(),
                agent_prefix: None,
                vault_url: "https://v:8200".into(),
            }),
            ..FakeEnv::default()
        }
    }
    pub(crate) fn probed(&self) -> Vec<String> {
        self.probed.lock().unwrap().clone()
    }
}

impl ReaderLookup for FakeEnv {
    fn account(&self, name: &str) -> Result<Option<ReaderAccount>, String> {
        Ok(self.accounts.iter().find(|a| a.name == name).cloned())
    }
    fn daemon_gid(&self) -> Result<Option<u32>, String> {
        Ok(Some(970))
    }
    fn service_uids(&self) -> Result<Vec<u32>, String> {
        Ok(vec![970, 981])
    }
}

impl Env for FakeEnv {
    fn egress_bounds(&self) -> Result<maknae_config::EgressBounds, maknae_config::ConfigError> {
        self.bounds
            .clone()
            .ok_or_else(|| maknae_config::ConfigError::NotFound {
                path: maknae_config::EGRESS_BOUNDS_FILE.into(),
            })
    }
    fn egress_account(&self) -> Result<Option<u32>, String> {
        self.egress_uid.clone()
    }
    fn trail_prepared(&self, path: &Path) -> Result<(), String> {
        self.probed
            .lock()
            .unwrap()
            .push(format!("prepared {}", path.display()));
        self.prepared.clone()
    }
    fn listener_bindable(&self, path: &Path) -> Result<(), String> {
        self.probed
            .lock()
            .unwrap()
            .push(format!("bind {}", path.display()));
        self.bindable.clone()
    }
    fn listener_gid(&self, _: crate::baseline_check::ListenerGroup) -> Result<u32, String> {
        Ok(970)
    }
    fn deputy_reachable(&self, path: &Path) -> Result<(), String> {
        self.probed
            .lock()
            .unwrap()
            .push(format!("connect {}", path.display()));
        self.reachable.clone()
    }
    fn presence(&self, path: &Path) -> Result<bool, String> {
        if self.unreadable.iter().any(|p| p == path) {
            return Err("Permission denied (os error 13)".into());
        }
        Ok(self.present.iter().any(|p| p == path))
    }
    fn env_var(&self, key: &str) -> Option<String> {
        self.vars
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }
}

pub(crate) fn doc(pairs: &[(&str, &str)]) -> Document {
    let s: BaselineSections = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Document::from_baseline(&s).unwrap()
}
const AUDIT: &str = r#"{"jsonl_path":"/var/log/maknae/audit.jsonl"}"#;
const PRINCIPAL: &str = r#"{"name":"op","uid":1000}"#;
pub(crate) const PROVIDERS: &str =
    r#"[{"endpoint":"https://api.example.test/v1","models":["m"],"name":"openai"}]"#;
const PROXY: &str = r#"{"max_identities":64,"max_identities_per_subject":64}"#;
/// The `deployment` section this build's own host mode passes with.
pub(crate) const DEPLOYMENT: &str = if cfg!(target_os = "macos") {
    r#"{"mode":"macos-host"}"#
} else {
    r#"{"mode":"linux-host"}"#
};
pub(crate) fn write_sensitive(dir: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(maknae_config::SENSITIVE_FILE);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
}

pub(crate) fn write_tools(dir: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(maknae_config::TOOLS_FILE);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
}

/// The vendor grammar directory inside a [`fixture`]'s config dir.
pub(crate) const VENDOR_DIR: &str = "vendor";

fn policy_subdir(dir: &Path, name: &str, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let sub = dir.join(name);
    if !sub.exists() {
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    sub
}

/// `<dir>/grammars/<name>`, a site's own grammar file.
pub(crate) fn write_grammar(dir: &Path, name: &str, text: &str) {
    write_0640(
        &policy_subdir(dir, maknae_config::GRAMMARS_DIR, 0o750).join(name),
        text,
    );
}

/// Enables `<vendor_dir>/<name>` with a link in `<config_dir>/grammars/`.
pub(crate) fn link_grammar(config_dir: &Path, vendor_dir: &Path, name: &str) {
    std::os::unix::fs::symlink(
        vendor_dir.join(name),
        policy_subdir(config_dir, maknae_config::GRAMMARS_DIR, 0o750).join(name),
    )
    .unwrap();
}

pub(crate) fn write_shipped_gh_grammar(dir: &Path) {
    write_grammar(
        dir,
        "gh.yaml",
        include_str!("../../../packaging/common/grammars/gh.yaml"),
    );
}

pub(crate) fn write_tools_dropin(dir: &Path, name: &str, text: &str) {
    write_0640(
        &policy_subdir(dir, maknae_config::TOOLS_DROPIN_DIR, 0o750).join(name),
        text,
    );
}

pub(crate) fn write_empty_sensitive(dir: &Path) {
    write_sensitive(dir, "schema_version: 1\nsensitive: []\n");
}

pub(crate) const PROXY_YAML: &str =
    "proxy:\n  max_identities: 64\n  max_identities_per_subject: 64\n";
pub(crate) const DEPLOYMENT_YAML: &str = if cfg!(target_os = "macos") {
    "deployment:\n  mode: macos-host\n"
} else {
    "deployment:\n  mode: linux-host\n"
};
pub(crate) fn minimal() -> Vec<(&'static str, &'static str)> {
    vec![
        ("core", r#"{"deployment_id":"d"}"#),
        ("audit", AUDIT),
        ("principal", PRINCIPAL),
        ("deployment", DEPLOYMENT),
        ("proxy", PROXY),
    ]
}

/// A real `-basic` through the hermetic door: the production load, compile
/// and decide sequence, with only the loader's ownership requirement
/// relaxed so an unprivileged test can construct it.
pub(crate) struct DirGuard(pub(crate) PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Returns the guard SEPARATELY from the authorizer so the authorizer can
/// be moved into a `Composition` while the guard still owns the cleanup.
/// Mirrors `tests/enforce_loop.rs`'s `Fixture`: a CANONICAL 0700 home
/// (#216 -- `$TMPDIR` is under the `/var` symlink on macOS), the enrolled
/// principal IS the test euid, and bindings name `root` so the enrolled-
/// principal default role resolution is what grants (boot_gate.rs).
pub(crate) fn fixture(
    tag: &str,
    policy: &str,
    bindings: Option<&str>,
) -> (DirGuard, HermeticAuthorizer) {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("maknae_composition_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = dir.canonicalize().expect("canonicalize the fixture home");
    let paths =
        maknae_authz_basic::PolicyPaths::in_dir(&dir).with_grammar_vendor(dir.join(VENDOR_DIR));
    for (path, body) in [(&paths.authz, Some(policy)), (&paths.bindings, bindings)] {
        let Some(body) = body else { continue };
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    write_empty_sensitive(&dir);
    let principal = Principal {
        name: "operator".into(),
        uid: nix::unistd::geteuid().as_raw(),
    };
    let req = maknae_config::TargetRequired {
        owner: None,
        mode_mask: Some(0o022),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: None,
    };
    let basic = HermeticAuthorizer::new(paths, principal, req, maknae_crypto::sha384)
        .expect("fixture constructs");
    (DirGuard(dir), basic)
}

pub(crate) fn secret() -> Ceiling {
    let mut c = Ceiling::baseline_for(US);
    c.classification = US.level_of("SECRET").unwrap();
    c
}

/// The same read, with a classification MARKING stamped the way a future
/// labeler would (trust-plane side, never client-supplied).
pub(crate) fn permitted_read_marked(home: &std::path::Path, marking: Option<&str>) -> Request {
    let mut subject = Attributes::new();
    subject.insert(
        "uid",
        AttrValue::Int(i64::from(nix::unistd::geteuid().as_raw())),
    );
    subject.insert(
        maknae_security::SUBJECT_HOME,
        AttrValue::Str(home.display().to_string()),
    );
    subject.insert(
        maknae_security::SUBJECT_CHANNEL,
        AttrValue::Str(maknae_security::CHANNEL_CLIENT.into()),
    );
    let mut resource = Attributes::new();
    resource.insert(
        "path",
        AttrValue::Str(home.join("notes.txt").display().to_string()),
    );
    if let Some(m) = marking {
        resource.insert(
            maknae_security::RESOURCE_CLASSIFICATION,
            AttrValue::Str(m.into()),
        );
    }
    let mut context = Attributes::new();
    context.insert(
        maknae_security::CONTEXT_DAC_LANE,
        AttrValue::Str(maknae_security::Lane::Local.as_str().to_string()),
    );
    context.insert(
        maknae_security::CONTEXT_FS_OPERATION,
        AttrValue::Str("read".into()),
    );
    Request {
        subject: Subject(subject),
        resource: Resource(resource),
        action: Action("fs.read".into()),
        context: Context(context),
    }
}

pub(crate) const READ_POLICY: &str =
    "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny: []\n";

fn agent_dir(config: &Path, id: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let agents = config.join(maknae_config::AGENTS_DIR);
    let dir = agents.join(id);
    std::fs::create_dir_all(&dir).unwrap();
    for d in [&agents, &dir] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    dir
}

pub(crate) fn write_0640(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
}

/// `<config>/agents/<id>/enrollment.yaml`, as `maknae enroll agent` writes it.
pub(crate) fn write_agent(config: &Path, id: &str, account: &str, uid: u32, role: &str) {
    write_0640(
        &agent_dir(config, id).join(maknae_config::ENROLLMENT_FILE),
        &format!("agent_id: {id}\naccount: {account}\nuid: {uid}\nrole: {role}\n"),
    );
}

pub(crate) fn write_agent_policy(config: &Path, id: &str, yaml: &str) {
    write_0640(
        &agent_dir(config, id).join(maknae_config::POLICY_FILE),
        yaml,
    );
}

/// Host lookups that know one account, `hobi-svc` at uid 2001, no daemons and no groups.
pub(crate) const HOBI_HOSTS: maknae_authz_basic::HostLookups = maknae_authz_basic::HostLookups {
    account: hobi_account,
    daemons: no_daemons,
    group: no_group,
};

fn hobi_account(uid: u32) -> Result<Option<maknae_io::HostAccount>, String> {
    Ok((uid == 2001).then(|| maknae_io::HostAccount {
        uid,
        name: "hobi-svc".into(),
        primary_gid: uid,
        shell: "/usr/sbin/nologin".into(),
        dir: "/var/empty".into(),
        named_groups: Vec::new(),
    }))
}

pub(crate) const BTS_HOSTS: maknae_authz_basic::HostLookups = maknae_authz_basic::HostLookups {
    account: bts_account,
    daemons: no_daemons,
    group: no_group,
};

fn bts_account(uid: u32) -> Result<Option<maknae_io::HostAccount>, String> {
    let name = match uid {
        2001 => "hobi-svc",
        2002 => "jin-svc",
        2003 => "suga-svc",
        2004 => "jimin-svc",
        _ => return Ok(None),
    };
    Ok(Some(maknae_io::HostAccount {
        uid,
        name: name.into(),
        primary_gid: uid,
        shell: "/usr/sbin/nologin".into(),
        dir: "/var/empty".into(),
        named_groups: Vec::new(),
    }))
}

pub(crate) const HOBI_AND_JIN_HOSTS: maknae_authz_basic::HostLookups =
    maknae_authz_basic::HostLookups {
        account: hobi_and_jin_account,
        daemons: no_daemons,
        group: no_group,
    };

fn hobi_and_jin_account(uid: u32) -> Result<Option<maknae_io::HostAccount>, String> {
    if uid != 2002 {
        return hobi_account(uid);
    }
    Ok(Some(maknae_io::HostAccount {
        uid,
        name: "jin-svc".into(),
        primary_gid: uid,
        shell: "/usr/sbin/nologin".into(),
        dir: "/var/empty".into(),
        named_groups: Vec::new(),
    }))
}

fn no_daemons() -> Result<maknae_io::DaemonFacts, String> {
    Ok(maknae_io::DaemonFacts {
        uids: Vec::new(),
        gids: Vec::new(),
    })
}

fn no_group(_: &str) -> Result<Option<u32>, String> {
    Ok(None)
}

/// The de-enrollment act.
pub(crate) fn remove_enrollment(config: &Path, id: &str) {
    std::fs::remove_file(
        config
            .join(maknae_config::AGENTS_DIR)
            .join(id)
            .join(maknae_config::ENROLLMENT_FILE),
    )
    .unwrap();
}

const HOBI_POLICY: &str =
    "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\"]\n";

pub(crate) const AGENTS: &[(&str, u32, Option<&str>)] = &[
    ("hobi", 2001, Some(HOBI_POLICY)),
    ("jin", 2002, None),
    ("suga", 2003, Some(maknae_config::STARTER_POLICY)),
    (
        "jimin",
        2004,
        Some("schema_version: 1\npermissions:\n  allow: [\"Read(~/notes/**)\"]\n"),
    ),
];

pub(crate) fn shipped_composition() -> (
    DirGuard,
    crate::composition::Composition<HermeticAuthorizer>,
) {
    shipped_composition_with("", None)
}

pub(crate) fn shipped_composition_with(
    authz_tail: &str,
    bindings: Option<&str>,
) -> (
    DirGuard,
    crate::composition::Composition<HermeticAuthorizer>,
) {
    use maknae_authz_basic::Baseline;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let tag = format!("shipped-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let (g, basic) = fixture(
        &tag,
        &format!(
            "{}{authz_tail}",
            include_str!("../../../packaging/common/authz.yaml")
        ),
        bindings,
    );
    write_sensitive(
        &g.0,
        include_str!("../../../packaging/common/sensitive.yaml"),
    );
    basic.set_hosts(BTS_HOSTS);
    for (id, uid, policy) in AGENTS {
        write_agent(&g.0, id, &format!("{id}-svc"), *uid, "user");
        if let Some(policy) = policy {
            write_agent_policy(&g.0, id, policy);
        }
    }
    basic.install(basic.compile_from_file().unwrap());
    (
        g,
        crate::composition::Composition::with_us_baseline_ceiling(basic),
    )
}

pub(crate) fn build_tool_request(
    stamp: &crate::handler::Stamp<'_>,
    peer_uid: u32,
    home: Option<&std::path::Path>,
    lane: maknae_security::Lane,
    conversation: Option<&crate::conversation::facts::ConversationFacts>,
    call: &maknae_config::ToolCall,
    cited: Option<&crate::task::CitedTask>,
) -> maknae_security::Request {
    let mode = match call.shape {
        Some(_) => maknae_security::TOOL_MODE_SHAPE,
        None => maknae_security::TOOL_MODE_POSITIONAL,
    };
    build_tool_request_in_mode(mode, stamp, peer_uid, home, lane, conversation, call, cited)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_tool_request_in_mode(
    mode: &str,
    stamp: &crate::handler::Stamp<'_>,
    peer_uid: u32,
    home: Option<&std::path::Path>,
    lane: maknae_security::Lane,
    conversation: Option<&crate::conversation::facts::ConversationFacts>,
    call: &maknae_config::ToolCall,
    cited: Option<&crate::task::CitedTask>,
) -> maknae_security::Request {
    use maknae_security::{Action, AttrValue, Attributes, Context, Resource};
    let mut resource = Attributes::new();
    crate::handler::stamp_conversation(&mut resource, conversation);
    resource.insert(
        maknae_security::RESOURCE_TOOL_ENTRY,
        AttrValue::Str(call.entry.clone()),
    );
    resource.insert(
        maknae_security::RESOURCE_TOOL_PROGRAM,
        AttrValue::Str(call.program.clone()),
    );
    resource.insert(
        maknae_security::RESOURCE_TOOL_ARGV,
        AttrValue::List(call.argv.clone()),
    );
    resource.insert(
        maknae_security::RESOURCE_BINDING_KINDS,
        AttrValue::Set(Default::default()),
    );
    resource.insert(
        maknae_security::RESOURCE_TOOL_MODE,
        AttrValue::Str(mode.into()),
    );
    if let Some(shape) = &call.shape {
        resource.insert(
            maknae_security::RESOURCE_TOOL_SHAPE,
            AttrValue::Str(shape.clone()),
        );
    }
    if let Some(cited) = cited {
        crate::handler::stamp_work_bindings(&mut resource, &cited.bound());
    }
    maknae_security::Request {
        subject: crate::handler::stamp_subject(peer_uid, home, stamp),
        resource: Resource(resource),
        action: Action("tool.invoke".into()),
        context: Context(crate::handler::lane_context(lane)),
    }
}

/// hobi's `Working` task, tasked by uid 1000 with `bindings`, as the store resolves it.
pub(crate) fn cited_task(bindings: Vec<maknae_proto::Binding>) -> crate::task::CitedTask {
    cited_task_of("hobi", 2001, bindings)
}

/// `agent`'s `Working` task, tasked by uid 1000 with `bindings`.
pub(crate) fn cited_task_of(
    agent: &str,
    agent_uid: u32,
    bindings: Vec<maknae_proto::Binding>,
) -> crate::task::CitedTask {
    cited_task_in(&crate::task::TaskStore::new(), agent, agent_uid, bindings)
}

/// [`cited_task_of`], held in `store`.
pub(crate) fn cited_task_in(
    store: &crate::task::TaskStore,
    agent: &str,
    agent_uid: u32,
    bindings: Vec<maknae_proto::Binding>,
) -> crate::task::CitedTask {
    use crate::task::TaskObjectForTest;
    let mut task = maknae_proto::TaskObject::for_test(agent, 1000);
    task.bindings = bindings;
    let signed = maknae_proto::SignedTask {
        task,
        signature: maknae_proto::TaskSignature {
            alg: "test".into(),
            leaf: maknae_proto::Bytes::new(vec![1].into()),
            chain: Vec::new(),
            sig: maknae_proto::Bytes::new(vec![2].into()),
        },
    };
    let id = store.insert_for_test(signed, agent_uid).task.task_id;
    store.start_for_test(&id);
    store
        .working(
            &id,
            &maknae_config::AgentId::parse(agent).unwrap(),
            agent_uid,
        )
        .unwrap()
}

pub(crate) const LAUNCH_SITE_POLICY: &str = concat!(
    "schema_version: 1\n",
    "permissions:\n",
    "  allow: [\"Read(/srv/**)\", \"Write(/srv/**)\", \"Tool(github-post gh:pr.review.comment)\", \"Tool(github-read gh:pr.*)\", \"Tool(github-issues-read gh:issue.*)\", \"Tool(github-issues-write gh:issue.edit.title)\", \"Tool(rust-scratch cargo build *)\", \"Tool(rust-build cargo build *)\", \"Tool(open-credential cargo *)\"]\n",
    "  deny: [\"Read(/**/.env)\"]\n",
    "roles:\n",
    "  admin:\n",
    "    allow: [\"session.new\", \"tool.invoke\"]\n",
    "    permissions:\n",
    "      allow: [\"Tool(github-post gh:pr.comment)\", \"Tool(rust-scratch cargo test *)\"]\n",
    "      deny: [\"Tool(github-post gh:pr.review.comment)\", \"Tool(rust-scratch cargo build --offline*)\"]\n",
    "  user:\n",
    "    allow: [\"session.new\", \"tool.invoke\"]\n",
    "    permissions:\n",
    "      allow: [\"Tool(github-post gh:pr.comment)\"]\n",
);

pub(crate) const LAUNCH_HOBI_POLICY: &str = concat!(
    "schema_version: 1\n",
    "permissions:\n",
    "  allow: [\"Read(~/**)\", \"Write(~/**)\", \"Tool(github-post gh:pr.comment)\", \"Tool(github-issues-write gh:issue.edit.title)\", \"Tool(rust-scratch cargo *)\", \"Tool(github-read git fetch *)\"]\n",
);

pub(crate) const LAUNCH_JIN_POLICY: &str = concat!(
    "schema_version: 1\n",
    "permissions:\n",
    "  allow: [\"Read(~/**)\", \"Write(~/**)\"]\n",
);

pub(crate) const OPEN_CREDENTIAL_DROPIN: &str = concat!(
    "schema_version: 1\n",
    "tools:\n",
    "  open-credential:\n",
    "    executes_workspace: true\n",
    "    image: { ref: \"ghcr.io/example/maknae-rust-build@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    output_to_model: redacted\n",
    "    credential: github-read\n",
    "    commands:\n",
    "      cargo: { open: true }\n",
);

/// The shipped `gh` grammar and HomeLab `tools.yaml` under [`LAUNCH_SITE_POLICY`], agents hobi
/// and jin, with `tool.invoke` granted to admin and user.
pub(crate) fn homelab_launch_composition(
    tag: &str,
) -> (
    DirGuard,
    crate::composition::Composition<HermeticAuthorizer>,
) {
    let (g, basic) = fixture(tag, LAUNCH_SITE_POLICY, None);
    write_sensitive(
        &g.0,
        include_str!("../../../packaging/common/sensitive.yaml"),
    );
    write_tools(
        &g.0,
        include_str!("../../../packaging/common/tools-homelab.yaml"),
    );
    write_shipped_gh_grammar(&g.0);
    write_tools_dropin(&g.0, "open-credential.yaml", OPEN_CREDENTIAL_DROPIN);
    basic.set_hosts(BTS_HOSTS);
    for (id, uid, policy) in [
        ("hobi", 2001, LAUNCH_HOBI_POLICY),
        ("jin", 2002, LAUNCH_JIN_POLICY),
    ] {
        write_agent(&g.0, id, &format!("{id}-svc"), uid, "user");
        write_agent_policy(&g.0, id, policy);
    }
    basic.reload_from_file().unwrap();
    (
        g,
        crate::composition::Composition::with_us_baseline_ceiling(basic),
    )
}

/// A [`DecidesPinned`] with no snapshot of its own to pin: each call decides on its own.
pub(crate) struct Unpinned<'a, P: DecidesPinned>(pub(crate) &'a P, pub(crate) &'a ToolsCatalog);

impl<P: DecidesPinned> PinnedPolicy for Unpinned<'_, P> {
    fn tools(&self) -> &ToolsCatalog {
        self.1
    }

    fn decide(&self, req: &Request) -> Decided {
        self.0
            .decide_all_pinned(std::slice::from_ref(req))
            .0
            .swap_remove(0)
    }

    fn mount(&self, subject: &SubjectFacts<'_>, root: &str, mode: MountMode) -> MountDecision {
        subject.mount(self.0, root, mode)
    }
}

/// A kernel plane client over `ca` whose issue socket answers nothing, never minted, beside a
/// config dir holding the `tls/` pins.
/// The issuer pin [`offline_client`] wrote under `dir`.
pub(crate) fn offline_pin(dir: &Path) -> maknae_vault::CaBundle {
    maknae_vault::load_owned_ca_pin_in(&dir.join("tls"), maknae_io::effective_uid(), dir).unwrap()
}

pub(crate) fn offline_client(
    ca: &maknae_vault::test_pki::TestCa,
) -> (tempfile::TempDir, std::sync::Arc<maknae_vault::PlaneClient>) {
    use maknae_crypto::rcgen;
    use std::os::unix::fs::PermissionsExt;
    maknae_crypto::init().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    std::fs::create_dir_all(p.join("tls")).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(p.join("tls/maknae-root-ca.crt"), ca.pem()).unwrap();
    let int = ca.intermediate("maknae-int", &rcgen::PKCS_ML_DSA_87);
    std::fs::write(p.join("tls/maknae-int-ca.crt"), int.pem()).unwrap();
    std::fs::set_permissions(p.join("tls"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(
        p.join("tls/maknae-int-ca.crt"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let kernel = maknae_vault::PlaneSubject::Fixed(maknae_vault::Plane::Kernel);
    let source = maknae_vault::SocketIssuer::new(
        "/nonexistent/issue.sock".into(),
        kernel.clone(),
        maknae_vault::IdentityKey::generate().unwrap(),
        ca.trust(),
        "dev-01",
    );
    let client =
        maknae_vault::PlaneClient::with_source(kernel, "dev-01", std::sync::Arc::new(source))
            .unwrap();
    (dir, std::sync::Arc::new(client))
}

/// Serves one control handshake on `path` under `served`'s leaf, to the kernel's leaf alone.
pub(crate) fn serve_once(
    int: &maknae_vault::test_pki::TestCa,
    trust: &std::sync::Arc<maknae_vault::ControlTrust>,
    path: &std::path::Path,
    served: &str,
) -> tokio::task::JoinHandle<()> {
    use maknae_crypto::rcgen::PKCS_ML_DSA_87;
    let (chain, key) = int.leaf_der(served, &PKCS_ML_DSA_87);
    let fd = std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(path).unwrap());
    let listener = maknae_vault::PlaneListener::control_from_inherited(
        fd,
        maknae_vault::ServerIdentity::from_leaf_for_test(chain, key),
        std::sync::Arc::clone(trust),
        maknae_vault::SanRule::for_plane(maknae_vault::Plane::Kernel, "dev-01"),
    )
    .unwrap();
    tokio::spawn(async move {
        if let Ok((raw, creds)) = listener.accept_raw().await {
            let _ = listener
                .finish_handshake(raw, creds, std::time::Duration::from_secs(5))
                .await;
        }
    })
}

/// A view the test replaces, as a reload replaces the live one.
pub(crate) struct Swap(std::sync::RwLock<std::sync::Arc<dyn EnrollmentView>>);

impl Swap {
    pub(crate) fn over(v: impl EnrollmentView + 'static) -> Self {
        Self(std::sync::RwLock::new(std::sync::Arc::new(v)))
    }

    fn now(&self) -> std::sync::Arc<dyn EnrollmentView> {
        std::sync::Arc::clone(&self.0.read().unwrap())
    }

    pub(crate) fn set(&self, v: impl EnrollmentView + 'static) {
        *self.0.write().unwrap() = std::sync::Arc::new(v);
    }
}

impl EnrollmentView for Swap {
    fn agent_uid(&self, a: &maknae_config::AgentId) -> Option<u32> {
        self.now().agent_uid(a)
    }

    fn agents(&self) -> Vec<(maknae_config::AgentId, u32)> {
        self.now().agents()
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.now().is_enrolled(uid)
    }

    fn contained(&self, uid: u32) -> bool {
        self.now().contained(uid)
    }

    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        self.now().contained_uids()
    }

    fn unresolved(&self, uid: u32) -> bool {
        self.now().unresolved(uid)
    }

    fn board(&self, a: &maknae_config::AgentId) -> bool {
        self.now().board(a)
    }
}

/// Runs `test` on a current-thread runtime in a thread of its own, failing once `WAIT` of wall
/// time has passed: a task that never yields starves the runtime's own timers.
pub(crate) fn within_wait<F: std::future::Future<Output = ()> + 'static>(
    test: impl FnOnce() -> F + Send + 'static,
) {
    within_wait_on(false, test);
}

/// As `within_wait`, on paused time.
pub(crate) fn within_wait_paused<F: std::future::Future<Output = ()> + 'static>(
    test: impl FnOnce() -> F + Send + 'static,
) {
    within_wait_on(true, test);
}

fn within_wait_on<F: std::future::Future<Output = ()> + 'static>(
    paused: bool,
    test: impl FnOnce() -> F + Send + 'static,
) {
    const WAIT: std::time::Duration = std::time::Duration::from_secs(20);
    let (done, finished) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(paused)
            .build()
            .unwrap()
            .block_on(test());
        let _ = done.send(());
    });
    match finished.recv_timeout(WAIT) {
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the test did not finish within {WAIT:?}")
        }
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(panic) = thread.join() {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

pub(crate) type Material = (Vec<u8>, maknae_io::Zeroizing<Vec<u8>>);

fn make_issuer() -> Material {
    use maknae_crypto::ca::{create_root, Root, Validity};
    let now = crate::run::unix_now();
    let root = create_root("test root", Validity::from_now(now, 315_360_000)).unwrap();
    let root = Root::load(&root.certificate_der, &root.key_pkcs8).unwrap();
    let issuer = root
        .create_issuer("test issuer", Validity::from_now(now, 157_680_000))
        .unwrap();
    (issuer.certificate_der, issuer.key_pkcs8)
}

/// An internal issuer whose certificate ends `secs` from now.
pub(crate) fn issuer_ending_in(secs: u64) -> Material {
    use maknae_crypto::ca::{create_root, Root, Validity};
    let now = crate::run::unix_now();
    let root = create_root("test root", Validity::from_now(now, 315_360_000)).unwrap();
    let root = Root::load(&root.certificate_der, &root.key_pkcs8).unwrap();
    let issuer = root
        .create_issuer("test issuer", Validity::from_now(now, secs))
        .unwrap();
    (issuer.certificate_der, issuer.key_pkcs8)
}

/// An internal issuer's certificate and key, made once.
pub(crate) fn issuer_material() -> (&'static [u8], &'static [u8]) {
    static MADE: std::sync::OnceLock<Material> = std::sync::OnceLock::new();
    let (cert, key) = MADE.get_or_init(make_issuer);
    (cert, key)
}

/// Another issuer, under another root.
pub(crate) fn other_issuer_material() -> (&'static [u8], &'static [u8]) {
    static MADE: std::sync::OnceLock<Material> = std::sync::OnceLock::new();
    let (cert, key) = MADE.get_or_init(make_issuer);
    (cert, key)
}

/// A client issuer of Maknae's own CA, beside the internal one [`write_issuer`] writes.
pub(crate) fn client_issuer() -> &'static maknae_vault::test_pki::TestCa {
    static CA: std::sync::OnceLock<maknae_vault::test_pki::TestCa> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87)
    })
}

/// `config_dir/tls/maknae-internal-issuer.crt`, its anchor copy, a client issuer, and the key's
/// credential under `config_dir/credentials`, as first start leaves them; the key's source.
pub(crate) fn write_issuer(
    config_dir: &Path,
    (cert, key): (&[u8], &[u8]),
) -> maknae_vault::IssuerKeySource {
    use std::os::unix::fs::PermissionsExt;
    let tls = config_dir.join("tls");
    let creds = config_dir.join("credentials");
    for dir in [&tls, &creds] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let pem = maknae_vault::test_pki::certificate_pem(cert);
    std::fs::write(tls.join(maknae_vault::OWN_ISSUER_FILE), &pem).unwrap();
    std::fs::write(tls.join(maknae_vault::INT_CA_FILE), &pem).unwrap();
    std::fs::write(
        tls.join(maknae_vault::CLIENT_CA_FILE),
        client_issuer().pem(),
    )
    .unwrap();
    let key_file = creds.join(maknae_vault::ISSUER_KEY_CRED_NAME);
    std::fs::write(&key_file, key).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    maknae_vault::resolve_issuer_key_source(Some(&creds), config_dir).unwrap()
}

/// A registry that cannot be read.
pub(crate) struct NoKeys;

impl Registry for NoKeys {
    fn registered(&self, _: &str) -> Registered {
        Registered::Unreadable
    }
}
