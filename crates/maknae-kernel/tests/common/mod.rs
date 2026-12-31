//! Shared fixtures for the kernel integration suites. Each tests/*.rs is its
//! own crate and uses a subset of these — hence the allow (`-D warnings`
//! clippy would otherwise red on unused-in-one-crate items).
#![allow(dead_code)]
#![allow(clippy::disallowed_methods)]

use std::future::Future;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use maknae_proto::{Response, Verb};

use maknae_audit_append::{AuditEmit, AuditError, AuditRecord};
use maknae_security::{Authorizer, Obligation, Request, Verdict};

/// The labeled ALWAYS-PERMIT fixture for transport-behavior tests (read
/// timeout, frame cap, admission gating, audit-then-respond): their claims
/// are not PDP verdicts — the real-PDP proofs live in enforce_loop.rs with
/// HermeticAuthorizer. Carries the standard audit obligation so the permit
/// path exercises the discharge gate.
pub struct AlwaysPermit;

impl Authorizer for AlwaysPermit {
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        maknae_security::decide_each_cited(self, reqs)
    }

    fn decide(&self, _r: &Request) -> Verdict {
        Verdict::Permit {
            obligations: vec![Obligation {
                id: "audit".into(),
                params: maknae_security::Attributes::new(),
            }],
        }
    }
}

/// A hostile/wedged backend: sleeps synchronously (a REAL blocking sleep —
/// the decide runs on the blocking pool, where virtual time cannot reach it)
/// then permits. Drives the two-sided decide-timeout proofs.
pub struct SleepAuthorizer(pub Duration);

impl Authorizer for SleepAuthorizer {
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        maknae_security::decide_each_cited(self, reqs)
    }

    fn decide(&self, _r: &Request) -> Verdict {
        std::thread::sleep(self.0);
        AlwaysPermit.decide(_r)
    }
}

/// A backend returning an obligation the PEP has no handler for, on a cited rule.
pub struct HostileObligation;

impl Authorizer for HostileObligation {
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        maknae_security::decide_each_cited(self, reqs)
    }

    fn decide(&self, _r: &Request) -> Verdict {
        Verdict::Permit {
            obligations: vec![Obligation {
                id: "exfil".into(),
                params: maknae_security::Attributes::new(),
            }],
        }
    }

    fn decide_cited(&self, r: &Request) -> maknae_security::Decided {
        maknae_security::Decided {
            verdict: self.decide(r),
            role: None,
            rule: Some(maknae_security::RuleCitation {
                node: 1,
                key: "rule:permissions:allow:0".into(),
                section: "hostile#permissions".into(),
            }),
        }
    }
}

/// Permits with the audit obligation on a cited rule, and cannot enumerate.
pub struct CitingPermit;

impl Authorizer for CitingPermit {
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        maknae_security::decide_each_cited(self, reqs)
    }

    fn decide(&self, r: &Request) -> Verdict {
        AlwaysPermit.decide(r)
    }

    fn decide_cited(&self, r: &Request) -> maknae_security::Decided {
        maknae_security::Decided {
            verdict: self.decide(r),
            role: Some("admin"),
            rule: Some(maknae_security::RuleCitation {
                node: 7,
                key: "rule:roles.admin:allow:0".into(),
                section: "citing#roles.admin".into(),
            }),
        }
    }
}

/// Fails ONLY the Nth emit() call (1-based); records every offer
/// synchronously. n=2 fails the REQUEST record while the admission record
/// (call 1) succeeds — the deny/permit-record withhold scenarios need exactly
/// that, which neither RecEmit (fails all) nor FailFirstEmit (fails call 1 →
/// admission gate trips first) can reach.
pub struct FailNthEmit {
    recs: Mutex<Vec<AuditRecord>>,
    calls: Mutex<u32>,
    n: u32,
}

impl FailNthEmit {
    pub fn new(n: u32) -> Arc<Self> {
        Arc::new(FailNthEmit {
            recs: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            n,
        })
    }
    pub fn records(&self) -> Vec<AuditRecord> {
        self.recs.lock().unwrap().clone()
    }
}

impl AuditEmit for FailNthEmit {
    fn emit(&self, rec: &AuditRecord) -> impl Future<Output = Result<(), AuditError>> + Send {
        self.recs.lock().unwrap().push(rec.clone());
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        let fail = *calls == self.n;
        drop(calls);
        async move {
            if fail {
                Err(AuditError::WritePrimary("forced (nth call)".into()))
            } else {
                Ok(())
            }
        }
    }
}

/// The standard test principal: uid 501 matches the suites' peer_uid so the
/// bindings-absent defaults resolve `admin` where a real PDP is in play.
pub fn fixture_principal() -> maknae_config::Principal {
    maknae_config::Principal {
        name: "operator".into(),
        uid: 501,
    }
}

pub fn fixture_home() -> PathBuf {
    PathBuf::from("/home/operator")
}

/// Standard extra args for `handle()` in transport-behavior tests.
pub fn permissive_authz() -> (Arc<AlwaysPermit>, Duration) {
    (Arc::new(AlwaysPermit), Duration::from_secs(5))
}

/// A backend whose `backend_name()` PANICS. Permits, so the request reaches
/// dispatch — the kernel calls `backend_name` INLINE on the async worker, and
/// unlike `subjects` it has no `spawn_blocking` backstop, so an unguarded
/// panic there unwinds through `handle()` after the audit record already said
/// permit/authorized.
pub struct PanickingName;

impl Authorizer for PanickingName {
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        maknae_security::decide_each_cited(self, reqs)
    }

    fn decide(&self, _r: &maknae_security::Request) -> Verdict {
        Verdict::Permit {
            obligations: vec![maknae_security::Obligation {
                id: "audit".into(),
                params: maknae_security::Attributes::new(),
            }],
        }
    }
    fn backend_name(&self) -> String {
        panic!("hostile backend name")
    }
}

// ---- the composed-PDP harness (moved from mutation_loop.rs for #172; one
// harness, so the mutation and prompt suites cannot drift apart) ----

/// An `AuditEmit` that records every append and fails exactly the Nth one
/// (`fail == 0` never fails). The failure is injected AFTER the push, so the
/// failed record is still visible in `snapshot()`.
type During = Box<dyn FnOnce() + Send>;

pub struct Records {
    records: Mutex<Vec<maknae_audit_append::AuditRecord>>,
    fail: usize,
    during: Mutex<Option<(String, During)>>,
}
impl Records {
    pub fn new(fail: usize) -> Arc<Self> {
        Arc::new(Self {
            records: Mutex::new(Vec::new()),
            fail,
            during: Mutex::new(None),
        })
    }
    pub fn snapshot(&self) -> Vec<maknae_audit_append::AuditRecord> {
        self.records.lock().unwrap().clone()
    }
    /// Runs `then` while the first record whose reason is `reason` is being appended.
    pub fn during(&self, reason: &str, then: impl FnOnce() + Send + 'static) {
        *self.during.lock().unwrap() = Some((reason.to_owned(), Box::new(then)));
    }
}
impl AuditEmit for Records {
    fn emit(
        &self,
        record: &maknae_audit_append::AuditRecord,
    ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
        let due = {
            let mut during = self.during.lock().unwrap();
            match &*during {
                Some((reason, _)) if *reason == record.outcome.reason => during.take(),
                Some(_) | None => None,
            }
        };
        if let Some((_, then)) = due {
            then();
        }
        let mut records = self.records.lock().unwrap();
        records.push(record.clone());
        let fail = records.len() == self.fail;
        async move {
            if fail {
                Err(AuditError::WritePrimary(
                    "injected append/sync failure".into(),
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// The kernel admits one filesystem preparation per uid at a time (#435), and
/// every fixture is the test euid, so filesystem requests take turns.
static FS_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn takes_fs_turn(verb: &Verb) -> bool {
    maknae_kernel::is_filesystem_verb(verb)
        || matches!(verb, Verb::SessionNew { .. } | Verb::ToolInvoke { .. })
}

pub async fn fs_turn(verb: &Verb) -> Option<tokio::sync::MutexGuard<'static, ()>> {
    if takes_fs_turn(verb) {
        Some(FS_TURN.lock().await)
    } else {
        None
    }
}

/// A temp root with a real `authz.yaml` and `bindings.yaml` (binding the test
/// euid's username to `user`, so the fixture's peer uid is the `user` role) and
/// a real composed PDP over them.
pub struct Fixture {
    pub root: PathBuf,
    pub principal: maknae_config::Principal,
    pub peer_uid: u32,
    pub peer_user: Option<String>,
    pub requester_home: Option<PathBuf>,
    pub conversations: Arc<dyn maknae_kernel::ConversationStore>,
    pub take_turns: bool,
    pub signer: Option<Arc<dyn maknae_kernel::TaskSigner>>,
    /// One daemon's admission, shared by every connection the fixture serves.
    daemon: maknae_kernel::AgentAdmission,
}

pub fn conversations() -> Arc<dyn maknae_kernel::ConversationStore> {
    Arc::new(maknae_kernel::MemStore::default())
}

pub const CONV: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";

pub fn open_record(id: &str, owner: u32, cwd: &str) -> maknae_kernel::ConversationRecord {
    let id = maknae_proto::ConversationId::parse(id).expect("a conversation id");
    maknae_kernel::ConversationRecord {
        chain: maknae_kernel::ChainHead::genesis(&id),
        id,
        owner,
        cwd: cwd.into(),
        opened_at: 1,
        last_active: now(),
        full: false,
        turns: 0,
        bytes: 0,
        last_reply: None,
        fence: 0,
        provenance: maknae_kernel::Provenance::new("UNCLASSIFIED"),
        sensitive: Vec::new(),
        bindings: Vec::new(),
        forges: Vec::new(),
        loaded: Vec::new(),
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn seeded(owner: u32, cwd: &str) -> Arc<dyn maknae_kernel::ConversationStore> {
    let store = conversations();
    store.create(open_record(CONV, owner, cwd), 32).unwrap();
    store
}

/// The test euid's username. It must pass `userpass_username_is_acceptable`
/// (one safe lower-case segment), as the provider tests also require.
pub fn euid_name() -> String {
    nix::unistd::User::from_uid(nix::unistd::geteuid())
        .expect("NSS")
        .expect("the test euid has a passwd entry")
        .name
}

pub const TOOLS_771: &str = concat!(
    "schema_version: 1\n",
    "credential_classes:\n",
    "  github-issues-read:\n",
    "    kind: github-app-installation\n",
    "    source: minted-per-task\n",
    "    narrowing: provider\n",
    "    lifetime: { expires: 1h, revoke_on: task-outcome }\n",
    "    minting: trust-plane\n",
    "    delivery: [env:GH_TOKEN]\n",
    "    app: maknae-github-issues-read\n",
    "tools:\n",
    "  sentinel-771-issues:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: { via: maknae-proxy, sites: [github.com, api.github.com] }\n",
    "    workspace: none\n",
    "    credential: github-issues-read\n",
    "    output_to_model: redacted\n",
    "    lifetime: { max: 5m }\n",
    "    binds: { git: { resolver: git } }\n",
    "    commands:\n",
    "      gh: { grammar: gh, shapes: [issue.list, issue.status, issue.view], timeout: 2m }\n",
    "  sentinel-771-open:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: none\n",
    "    output_to_model: redacted\n",
    "    commands:\n",
    "      cargo: { open: true, timeout: 1m }\n",
    "  sentinel-771-git:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: none\n",
    "    output_to_model: redacted\n",
    "    commands:\n",
    "      git: { subcommands: [\"fetch *\"], timeout: 1m }\n",
    "  sentinel-771-forever:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: none\n",
    "    output_to_model: redacted\n",
    "    commands:\n",
    "      cargo: { open: true }\n",
    "  sentinel-771-rw:\n",
    "    executes_workspace: false\n",
    "    image: { ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }\n",
    "    network: none\n",
    "    workspace: rw\n",
    "    output_to_model: redacted\n",
    "    commands:\n",
    "      cargo: { open: true, timeout: 1m }\n",
);

pub const EMPTY_SENSITIVE: &str = "schema_version: 1\nsensitive: []\n";

pub fn write_0640(path: &std::path::Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
}

pub fn write_shipped_gh_grammar(config_dir: &std::path::Path) {
    let dir = config_dir.join(maknae_config::GRAMMARS_DIR);
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    write_0640(
        &dir.join("gh.yaml"),
        include_str!("../../../../packaging/common/grammars/gh.yaml"),
    );
}

pub struct DirGuard(pub PathBuf);

const MOUNTABLE_NEEDS: &str = "mount tests need a writable home outside SYSTEM_PATHS";

/// `<home>/.cache/maknae-tests`, owner-only: the mount refuses every temp directory as a
/// system one. Entries left by a test process that is gone are swept.
pub fn mountable_base() -> PathBuf {
    let home = maknae_io::session_home()
        .unwrap_or_else(|| panic!("{MOUNTABLE_NEEDS}: the test euid has no home"));
    let base = home.join(".cache").join("maknae-tests");
    let usable = |r: std::io::Result<()>| {
        if let Err(e) = r {
            panic!("{MOUNTABLE_NEEDS}: {}: {e}", base.display())
        }
    };
    usable(std::fs::create_dir_all(&base));
    usable(std::fs::set_permissions(
        &base,
        std::fs::Permissions::from_mode(0o700),
    ));
    let meta = std::fs::symlink_metadata(&base)
        .unwrap_or_else(|e| panic!("{MOUNTABLE_NEEDS}: {}: {e}", base.display()));
    let me = nix::unistd::geteuid().as_raw();
    assert!(
        meta.is_dir() && std::os::unix::fs::MetadataExt::uid(&meta) == me,
        "{MOUNTABLE_NEEDS}: {} is not a directory the test euid owns",
        base.display()
    );
    sweep_departed(&base);
    base
}

fn sweep_departed(base: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let pid = name
            .to_str()
            .and_then(|n| n.rsplit('_').next())
            .and_then(|p| p.parse::<i32>().ok());
        if pid.is_some_and(|pid| pid > 0 && !alive(pid)) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn alive(pid: i32) -> bool {
    !matches!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
        Err(nix::errno::Errno::ESRCH)
    )
}

impl std::ops::Deref for DirGuard {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn second_home(tag: &str) -> DirGuard {
    let dir = std::env::temp_dir().join(format!("home_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    DirGuard(dir.canonicalize().expect("canonicalize the second home"))
}

impl Fixture {
    pub fn new(tag: &str, allow: &str) -> Self {
        Self::with_policy(tag, allow, "")
    }
    /// `new`, then `policy_tail` appended to the policy body (a `roles:` /
    /// `destinations:` block for #172).
    /// Same as [`Fixture::with_policy`] but binds the test euid's username to
    /// the NAMED role, so a test can drive the real decision path for each of
    /// the four shipped roles (#275). The harness's peer uid is the test euid.
    pub fn with_policy_bound_to(tag: &str, allow: &str, role: &str, policy_tail: &str) -> Self {
        let f = Self::with_policy(tag, allow, policy_tail);
        let name = euid_name();
        let bindings = std::fs::read_to_string(f.paths().bindings).unwrap();
        let rebound = bindings.replace(
            &format!("bindings:\n  user: [\"{name}\"]"),
            &format!("bindings:\n  {role}: [\"{name}\"]"),
        );
        assert!(
            role == "user" || rebound != bindings,
            "the binding must actually change for {role}"
        );
        write_0640(&f.paths().bindings, &rebound);
        f
    }

    pub fn paths(&self) -> maknae_authz_basic::PolicyPaths {
        maknae_authz_basic::PolicyPaths::in_dir(&self.root)
    }

    pub fn with_policy(tag: &str, allow: &str, policy_tail: &str) -> Self {
        Self::with_rules(tag, &[allow], &[], policy_tail)
    }
    /// `allows` are capability names granted over `~/**` (the shape every
    /// existing caller used); `denies` are FULL rule strings in the `permissions:`
    /// grammar, e.g. `Read(~/.ssh/**)`.
    /// The asymmetry is deliberate: it keeps `with_policy`'s generated YAML
    /// byte-identical to what it produced before, for every existing caller.
    pub fn with_rules(tag: &str, allows: &[&str], denies: &[&str], policy_tail: &str) -> Self {
        Self::with_rules_in(&std::env::temp_dir(), tag, allows, denies, policy_tail)
    }
    /// [`Self::with_rules`], rooted under `base`.
    pub fn with_rules_in(
        base: &std::path::Path,
        tag: &str,
        allows: &[&str],
        denies: &[&str],
        policy_tail: &str,
    ) -> Self {
        let root = base.join(format!("mutation_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = root.canonicalize().unwrap();
        let principal = maknae_config::Principal {
            name: "operator".into(),
            uid: nix::unistd::geteuid().as_raw(),
        };
        let allow_lines: String = allows
            .iter()
            .map(|a| format!("    - \"{a}(~/**)\"\n"))
            .collect();
        let deny_block = if denies.is_empty() {
            "  deny: []\n".to_string()
        } else {
            format!(
                "  deny:\n{}",
                denies
                    .iter()
                    .map(|d| format!("    - \"{d}\"\n"))
                    .collect::<String>()
            )
        };
        let name = euid_name();
        let paths = maknae_authz_basic::PolicyPaths::in_dir(&root);
        write_0640(
            &paths.authz,
            &format!(
                "schema_version: 1\npermissions:\n  allow:\n{allow_lines}{deny_block}{policy_tail}"
            ),
        );
        write_0640(
            &paths.bindings,
            &format!("schema_version: 1\nbindings:\n  user: [\"{name}\"]\n"),
        );
        write_0640(&paths.sensitive, EMPTY_SENSITIVE);
        Self {
            peer_uid: nix::unistd::geteuid().as_raw(),
            peer_user: Some(name),
            requester_home: Some(root.clone()),
            conversations: seeded(nix::unistd::geteuid().as_raw(), root.to_str().unwrap()),
            take_turns: true,
            signer: None,
            daemon: maknae_kernel::AgentAdmission::none(),
            root,
            principal,
        }
    }
    pub fn with_tools(self, tools_yaml: &str) -> Self {
        write_shipped_gh_grammar(&self.root);
        write_0640(&self.root.join(maknae_config::TOOLS_FILE), tools_yaml);
        self
    }
    pub fn with_web(mut self, web: maknae_config::WebConfig) -> Self {
        self.daemon.web = Some(Arc::new(web));
        self
    }
    pub fn with_proxy_caps(mut self, max_total: usize, max_per_subject: usize) -> Self {
        self.daemon.proxies = Arc::new(maknae_kernel::ProxyIdentities::new(
            max_total,
            max_per_subject,
        ));
        self
    }
    pub fn proxies(&self) -> Arc<maknae_kernel::ProxyIdentities> {
        Arc::clone(&self.daemon.proxies)
    }
    pub fn launches(&self) -> Arc<maknae_kernel::launch_ledger::LaunchLedger> {
        Arc::clone(&self.daemon.launches)
    }
    pub fn with_launching(mut self, launching: maknae_kernel::launch_order::Launching) -> Self {
        self.daemon.launching = launching;
        self
    }
    /// The same daemon after a restart: its launch ledger is empty.
    pub fn restarted(mut self) -> Self {
        self.daemon.launches = Arc::default();
        self
    }
    pub fn with_runtime_mode(self, mode: maknae_config::RuntimeMode) -> Self {
        let file = maknae_config::LaunchFile {
            mode,
            ..maknae_config::LaunchFile::default()
        };
        *self.daemon.pulls.launch.write().unwrap() = Arc::new(file);
        self
    }
    pub fn with_view(mut self, view: Arc<dyn maknae_kernel::EnrollmentView>) -> Self {
        self.daemon.view = view;
        self
    }
    pub fn with_signer(mut self, signer: Arc<dyn maknae_kernel::TaskSigner>) -> Self {
        self.signer = Some(signer);
        self
    }
    pub fn with_requester_home(mut self, home: Option<PathBuf>) -> Self {
        self.requester_home = home;
        self
    }
    pub fn authorizer(
        &self,
    ) -> Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>> {
        self.authorizer_with_live(maknae_kernel::LiveConfig::new(Default::default(), None))
    }
    pub fn authorizer_with_live(
        &self,
        live: maknae_kernel::LiveConfig,
    ) -> Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>> {
        let basic = maknae_authz_basic::HermeticAuthorizer::new(
            self.paths(),
            self.principal.clone(),
            maknae_config::TargetRequired {
                owner: None,
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: None,
            },
            maknae_crypto::sha384,
        )
        .unwrap();
        let us = &maknae_config::BasicPolicy;
        Arc::new(
            maknae_kernel::Composition::new(
                basic,
                maknae_kernel::CeilingAuthorizer::new(maknae_config::Ceiling::baseline_for(us), us),
            )
            .with_live(live),
        )
    }
    pub fn start(
        &self,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    ) {
        self.start_with_config(
            verb,
            fd,
            records,
            maknae_config::transport_from_section(None).unwrap(),
        )
    }
    pub fn start_with_config(
        &self,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    ) {
        self.start_egress(
            verb,
            fd,
            records,
            config,
            None,
            maknae_kernel::unavailable_egress(),
        )
    }
    /// The full starter (#172): a registered provider name and an egress
    /// backend. `fd` is INCLUDED: the mutation suite delegates a real no-access
    /// descriptor through here.
    pub fn start_egress(
        &self,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    ) {
        self.start_with_authorizer(
            self.authorizer(),
            verb,
            fd,
            records,
            config,
            provider,
            egress,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_authorizer<P>(
        &self,
        authz: Arc<P>,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    )
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        self.start_with_authorizer_and_caps(
            authz,
            verb,
            fd,
            records,
            config,
            provider,
            egress,
            maknae_kernel::AttemptCaps::default(),
        )
    }
    pub fn start_with_attempt_caps(
        &self,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        attempt_caps: maknae_kernel::AttemptCaps,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    ) {
        self.start_with_authorizer_and_caps(
            self.authorizer(),
            verb,
            fd,
            records,
            maknae_config::transport_from_section(None).unwrap(),
            None,
            maknae_kernel::unavailable_egress(),
            attempt_caps,
        )
    }
    /// The starter with the PDP supplied by the caller (a wrapper around the
    /// real composition, for tests that must OBSERVE whether it was consulted).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_authorizer_and_caps<P>(
        &self,
        authz: Arc<P>,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
        attempt_caps: maknae_kernel::AttemptCaps,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    )
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        self.start_with_live(
            authz,
            Arc::new(maknae_kernel::LiveConfig::new(
                Default::default(),
                authority(provider),
            )),
            verb,
            fd,
            records,
            config,
            egress,
            attempt_caps,
        )
    }
    /// The starter with the live config supplied too, for tests that install into it.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_live<P>(
        &self,
        authz: Arc<P>,
        live: Arc<maknae_kernel::LiveConfig>,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
        egress: Arc<dyn maknae_kernel::Egress>,
        attempt_caps: maknae_kernel::AttemptCaps,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    )
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        self.start_in(
            Arc::new(self.session()),
            authz,
            live,
            verb,
            fd,
            records,
            config,
            egress,
            attempt_caps,
        )
    }
    pub fn session(&self) -> maknae_kernel::SessionRecord {
        maknae_kernel::SessionRecord::for_test(self.peer_uid, self.peer_user.clone())
            .with_session_id(718)
    }
    /// The default starter over a session the caller keeps, to read its ending.
    pub fn start_in_session(
        &self,
        session: Arc<maknae_kernel::SessionRecord>,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    ) {
        self.start_in(
            session,
            self.authorizer(),
            Arc::new(maknae_kernel::LiveConfig::new(
                Default::default(),
                authority(None),
            )),
            verb,
            fd,
            records,
            maknae_config::transport_from_section(None).unwrap(),
            maknae_kernel::unavailable_egress(),
            maknae_kernel::AttemptCaps::default(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn start_in<P>(
        &self,
        session: Arc<maknae_kernel::SessionRecord>,
        authz: Arc<P>,
        live: Arc<maknae_kernel::LiveConfig>,
        verb: Verb,
        fd: Option<OwnedFd>,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
        egress: Arc<dyn maknae_kernel::Egress>,
        attempt_caps: maknae_kernel::AttemptCaps,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    )
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        let fds = maknae_io::DelegatedFds::new(4);
        if let Some(fd) = fd {
            fds.push(fd);
        }
        let turn = self.take_turns && takes_fs_turn(&verb);
        let (client, task) = self.serve(
            session,
            authz,
            live,
            fds,
            records,
            config,
            egress,
            attempt_caps,
            turn,
        );
        let body = maknae_proto::encode_request(&maknae_proto::Request {
            task: None,
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb,
        })
        .unwrap();
        (client, task, body)
    }
    /// One connection served by the real kernel, with no request written: the
    /// caller is the client, and delegates descriptors through `fds`.
    pub fn connect_egress(
        &self,
        fds: maknae_io::DelegatedFds,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        self.serve(
            Arc::new(self.session()),
            self.authorizer(),
            Arc::new(maknae_kernel::LiveConfig::new(
                Default::default(),
                authority(provider),
            )),
            fds,
            records,
            maknae_config::transport_from_section(None).unwrap(),
            egress,
            maknae_kernel::AttemptCaps::default(),
            self.take_turns,
        )
    }
    /// [`Self::connect_egress`] under `live`.
    pub fn connect_live(
        &self,
        fds: maknae_io::DelegatedFds,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        live: Arc<maknae_kernel::LiveConfig>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        self.serve(
            Arc::new(self.session()),
            self.authorizer(),
            live,
            fds,
            records,
            maknae_config::transport_from_section(None).unwrap(),
            maknae_kernel::unavailable_egress(),
            maknae_kernel::AttemptCaps::default(),
            self.take_turns,
        )
    }
    pub fn admission(&self) -> maknae_kernel::AgentAdmission {
        let mut admission = self.daemon.clone();
        if let Some(signer) = &self.signer {
            admission.signer = Arc::clone(signer);
        }
        admission
    }
    #[allow(clippy::too_many_arguments)]
    fn serve<P>(
        &self,
        session: Arc<maknae_kernel::SessionRecord>,
        authz: Arc<P>,
        live: Arc<maknae_kernel::LiveConfig>,
        fds: maknae_io::DelegatedFds,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
        egress: Arc<dyn maknae_kernel::Egress>,
        attempt_caps: maknae_kernel::AttemptCaps,
        turn: bool,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>)
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        let (client, server) = tokio::io::duplex(65536);
        let task = self.serve_on(
            server,
            session,
            authz,
            live,
            fds,
            records,
            config,
            egress,
            attempt_caps,
            turn,
        );
        (client, task)
    }
    /// One connection served by the real kernel over `server`.
    #[allow(clippy::too_many_arguments)]
    pub fn serve_on<S, P>(
        &self,
        server: S,
        session: Arc<maknae_kernel::SessionRecord>,
        authz: Arc<P>,
        live: Arc<maknae_kernel::LiveConfig>,
        fds: maknae_io::DelegatedFds,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        config: maknae_config::TransportConfig,
        egress: Arc<dyn maknae_kernel::Egress>,
        attempt_caps: maknae_kernel::AttemptCaps,
        turn: bool,
    ) -> tokio::task::JoinHandle<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        let served = maknae_kernel::handle_with_attempt_caps(
            server,
            Some("spiffe://d/plane/cli".into()),
            session,
            maknae_kernel::FactsGate::allow_as(self.peer_user.clone(), self.requester_home.clone()),
            records,
            config,
            serde_json::json!({"mutation": "untrusted extension"}),
            authz,
            live,
            Arc::new("basic+ceiling".into()),
            Arc::new("US".into()),
            std::sync::Arc::new("ml-dsa-87".to_string()),
            std::sync::Arc::new(None),
            egress,
            Duration::from_secs(2),
            fds,
            no_baseline(),
            attempt_caps,
            Arc::clone(&self.conversations),
            self.admission(),
        );
        let task = tokio::spawn(async move {
            let _turn = match turn {
                true => Some(FS_TURN.lock().await),
                false => None,
            };
            served.await
        });
        task
    }
    /// One request served as `start` serves it, under a kernel whose stop is `stop`.
    pub fn start_until_stopped(
        &self,
        verb: Verb,
        records: Arc<impl AuditEmit + Send + Sync + 'static>,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Vec<u8>,
    ) {
        let (client, server) = tokio::io::duplex(65536);
        let served = maknae_kernel::handle_until_stopped(
            server,
            Arc::new(self.session()),
            maknae_kernel::FactsGate::allow_as(self.peer_user.clone(), self.requester_home.clone()),
            records,
            maknae_config::transport_from_section(None).unwrap(),
            self.authorizer(),
            Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
            maknae_io::DelegatedFds::new(4),
            no_baseline(),
            Arc::clone(&self.conversations),
            self.admission(),
            stop,
        );
        let body = maknae_proto::encode_request(&maknae_proto::Request {
            task: None,
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb,
        })
        .unwrap();
        (client, tokio::spawn(served), body)
    }
    pub async fn open_conversation(&self) -> String {
        let cwd = self.root.join("work");
        std::fs::create_dir_all(&cwd).unwrap();
        let fd = maknae_io::open_directory_for_delegation(&cwd).unwrap();
        let records = Records::new(0);
        let (client, task, body) = self.start(
            Verb::SessionNew {
                cwd: cwd.to_str().unwrap().into(),
                sensitive: vec![],
                bindings: Vec::new(),
                forges: Vec::new(),
            },
            Some(fd),
            Arc::clone(&records),
        );
        match Self::exchange(client, task, &body)
            .await
            .expect("a session.new frame")
            .result
        {
            maknae_proto::RespResult::Ok(maknae_proto::Payload::ConversationOpened(v)) => {
                v.conversation.as_str().to_owned()
            }
            other => panic!(
                "session.new refused: {other:?}: {:?}",
                records
                    .snapshot()
                    .iter()
                    .map(|r| r.outcome.reason.clone())
                    .collect::<Vec<_>>()
            ),
        }
    }
    /// One request, one frame back (`None` when the daemon closed frameless:
    /// the audit-failure discipline), under the default transport.
    pub async fn roundtrip(
        &self,
        verb: Verb,
        records: Arc<Records>,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
    ) -> Option<Response> {
        self.roundtrip_with_config(
            verb,
            records,
            provider,
            egress,
            maknae_config::transport_from_section(None).unwrap(),
        )
        .await
    }
    pub async fn roundtrip_with_config(
        &self,
        verb: Verb,
        records: Arc<Records>,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
        config: maknae_config::TransportConfig,
    ) -> Option<Response> {
        let (client, task, body) = self.start_egress(verb, None, records, config, provider, egress);
        Self::exchange(client, task, &body).await
    }
    /// `roundtrip` over a caller-supplied PDP.
    pub async fn roundtrip_with_authorizer<P>(
        &self,
        authz: Arc<P>,
        verb: Verb,
        records: Arc<Records>,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
    ) -> Option<Response>
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        let (client, task, body) = self.start_with_authorizer(
            authz,
            verb,
            None,
            records,
            maknae_config::transport_from_section(None).unwrap(),
            provider,
            egress,
        );
        Self::exchange(client, task, &body).await
    }
    /// `roundtrip` with the request bytes supplied RAW (a malformed frame the
    /// encoder would never produce).
    pub async fn roundtrip_raw(
        &self,
        raw_body: &[u8],
        records: Arc<Records>,
        provider: Option<&str>,
        egress: Arc<dyn maknae_kernel::Egress>,
    ) -> Option<Response> {
        let (client, task, _body) = self.start_egress(
            Verb::Ping,
            None,
            records,
            maknae_config::transport_from_section(None).unwrap(),
            provider,
            egress,
        );
        Self::exchange(client, task, raw_body).await
    }
    /// Write one frame, then read EVERYTHING the daemon sends until it closes.
    /// `None` means a CLEAN close with zero bytes; a timeout (the handler hung),
    /// a truncated frame, or an undecodable frame each PANIC, so a test that
    /// asserts `is_none()` proves frameless closure and not merely "no
    /// complete frame arrived".
    pub async fn exchange(
        client: tokio::io::DuplexStream,
        task: tokio::task::JoinHandle<()>,
        body: &[u8],
    ) -> Option<Response> {
        Self::decode_received(&Self::exchange_raw(client, task, body).await).await
    }

    /// Every byte the daemon wrote before it closed.
    pub async fn exchange_raw(
        client: tokio::io::DuplexStream,
        task: tokio::task::JoinHandle<()>,
        body: &[u8],
    ) -> Vec<u8> {
        Self::exchange_raw_within(client, task, body, Duration::from_secs(3)).await
    }

    /// [`Self::exchange_raw`], with `bound` on the close and on the handler's finish.
    pub async fn exchange_raw_within(
        mut client: tokio::io::DuplexStream,
        task: tokio::task::JoinHandle<()>,
        body: &[u8],
        bound: Duration,
    ) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        write_frame(&mut client, body).await.unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(bound, client.read_to_end(&mut received))
            .await
            .unwrap_or_else(|_| panic!("the daemon must close the connection within {bound:?}"))
            .expect("reading until close must not error");
        tokio::time::timeout(bound, task)
            .await
            .unwrap_or_else(|_| panic!("the handler must finish within {bound:?}"))
            .unwrap();
        received
    }

    pub async fn decode_received(received: &[u8]) -> Option<Response> {
        if received.is_empty() {
            return None;
        }
        let mut cursor = received;
        let frame = read_frame(&mut cursor, 65536)
            .await
            .expect("bytes on the wire must be one complete frame, never a partial one");
        assert!(cursor.is_empty(), "exactly one frame, nothing after it");
        Some(maknae_proto::decode_response(&frame).expect("the frame must decode"))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub const TEST_MODEL: &str = "test-model";
pub const TEST_USER_PREFIX: &str = "maknae/users";

pub fn authority(provider: Option<&str>) -> Option<maknae_kernel::ProviderAuthority> {
    use maknae_config::Value;
    let name = provider?;
    let set = maknae_config::providers_from_section(Some(&Value::Seq(vec![Value::Map(vec![
        ("name".into(), Value::Str(name.into())),
        (
            "endpoint".into(),
            Value::Str("http://127.0.0.1:1/v1".into()),
        ),
        (
            "models".into(),
            Value::Seq(vec![Value::Str(TEST_MODEL.into())]),
        ),
    ])])))
    .unwrap();
    Some(maknae_kernel::ProviderAuthority {
        set,
        user_prefix: TEST_USER_PREFIX.into(),
        agent_prefix: None,
    })
}

pub fn choice(provider: &str, model: &str, subpath: &str) -> maknae_proto::ProviderChoice {
    maknae_proto::ProviderChoice {
        provider: provider.into(),
        model: model.into(),
        key_subpath: subpath.into(),
        key_field: "api_key".into(),
        sealed_key: maknae_proto::SealedKey::new(vec![0x5a; maknae_proto::SEALED_KEY_MIN_BYTES])
            .unwrap(),
    }
}

pub fn test_choice() -> maknae_proto::ProviderChoice {
    choice("openai", TEST_MODEL, "openai/personal")
}

/// The subject's half of a read attempt, as `bins/maknae`'s `mutation::execute_read` performs it.
pub struct ReadRun {
    pub first: Option<Vec<u8>>,
    pub content: Option<maknae_io::Zeroizing<Vec<u8>>>,
    pub finish: Option<maknae_proto::ReportedFinish>,
    pub page: Option<maknae_io::Page>,
    pub label: Option<maknae_proto::ObjectLabel>,
}
async fn report_acked(
    client: &mut tokio::io::DuplexStream,
    report: maknae_proto::MutationReport,
) -> Option<maknae_proto::MutationAck> {
    write_frame(
        client,
        &maknae_proto::encode_mutation_report(&report).unwrap(),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), read_frame(client, 65536))
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|b| maknae_proto::decode_mutation_ack(&b).ok())
}
pub async fn read_as_subject(
    client: &mut tokio::io::DuplexStream,
    held: Option<&OwnedFd>,
) -> ReadRun {
    read_with(client, held, None).await
}
pub async fn read_page_as_subject(
    client: &mut tokio::io::DuplexStream,
    held: Option<&OwnedFd>,
    window: maknae_io::PageWindow,
) -> ReadRun {
    read_with(client, held, Some(window)).await
}
async fn read_with(
    client: &mut tokio::io::DuplexStream,
    held: Option<&OwnedFd>,
    window: Option<maknae_io::PageWindow>,
) -> ReadRun {
    use maknae_proto::{
        ByteRange, EffectEntry, LineSpan, MutationReport, MutationScope, Payload, ReportedEffect,
        ReportedFinish, RespResult,
    };
    let first = tokio::time::timeout(Duration::from_secs(2), read_frame(client, 1 << 20))
        .await
        .ok()
        .and_then(Result::ok);
    let grant = first
        .as_deref()
        .and_then(|b| maknae_proto::decode_response(b).ok())
        .and_then(|r| match r.result {
            RespResult::Ok(Payload::MutationAttempt(g)) => Some(g),
            _ => None,
        });
    let (Some(grant), Some(held)) = (grant, held) else {
        return ReadRun {
            first,
            content: None,
            finish: None,
            page: None,
            label: None,
        };
    };
    let label = Some(grant.label.clone());
    let MutationScope::Exact {
        path,
        effect: ReportedEffect::ReadFile,
    } = &grant.scope
    else {
        panic!("a read must be granted Exact ReadFile: {:?}", grant.scope)
    };
    let fd = std::os::fd::AsFd::as_fd(held);
    let target = std::path::Path::new(path);
    let deadline = std::time::Instant::now() + Duration::from_millis(grant.limits.deadline_ms);
    let read = match window {
        None => maknae_io::read_held_page(
            fd,
            target,
            maknae_io::PageWindow {
                offset_line: 1,
                limit_lines: u32::MAX,
                column: 0,
            },
            grant.limits.max_bytes,
            deadline,
        )
        .map(|mut p| {
            let bytes = std::mem::take(&mut p.content);
            (bytes, Some(p))
        }),
        Some(w) => maknae_io::read_held_page(fd, target, w, grant.limits.max_bytes, deadline).map(
            |mut p| {
                let bytes = std::mem::take(&mut p.content);
                (bytes, Some(p))
            },
        ),
    };
    match read {
        Ok((bytes, page)) => {
            let len = bytes.len() as u64;
            let start = page.as_ref().map_or(0, |p| p.start);
            let batch = MutationReport::Batch {
                id: grant.id,
                first_index: 0,
                effects: vec![EffectEntry {
                    path: path.clone(),
                    effect: ReportedEffect::ReadFile,
                    length: Some(len),
                    range: Some(ByteRange {
                        start,
                        end: start + len,
                    }),
                    lines: page.as_ref().and_then(|p| {
                        p.lines.map(|(first, last)| LineSpan {
                            first,
                            last,
                            complete_last: p.complete_last,
                        })
                    }),
                }],
            };
            let acked = report_acked(client, batch).await.map(|a| a.next_index) == Some(1)
                && report_acked(
                    client,
                    MutationReport::Finished {
                        id: grant.id,
                        next_index: 1,
                        outcome: ReportedFinish::Success,
                        stopped_at: None,
                    },
                )
                .await
                .is_some();
            ReadRun {
                first,
                content: acked.then_some(bytes),
                finish: Some(ReportedFinish::Success),
                page,
                label,
            }
        }
        Err(e) => {
            let outcome = match e.source {
                maknae_io::IoError::TargetTooLarge { .. } => ReportedFinish::LimitReached,
                maknae_io::IoError::MutationPathChanged { .. }
                | maknae_io::IoError::SizeChanged { .. } => ReportedFinish::PathChanged,
                _ => ReportedFinish::OsRefused,
            };
            report_acked(
                client,
                MutationReport::Finished {
                    id: grant.id,
                    next_index: 0,
                    outcome,
                    stopped_at: Some(path.clone()),
                },
            )
            .await;
            ReadRun {
                first,
                content: None,
                finish: Some(outcome),
                page: None,
                label,
            }
        }
    }
}

pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    body: &[u8],
) -> Result<(), maknae_proto::ProtoFrameError> {
    let class = match maknae_proto::decode_request(body) {
        Ok(r) => maknae_proto::class_of(&r.verb),
        Err(_) => maknae_proto::FrameClass::Attempt,
    };
    maknae_proto::write_frame(w, class, body).await
}

/// The next frame, past a `ToolRun`'s ask for its credentials.
pub async fn read_answer<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Vec<u8>, maknae_proto::ProtoFrameError> {
    let frame = read_frame(r, max).await?;
    match maknae_proto::decode_response(&frame).map(|r| r.result) {
        Ok(maknae_proto::RespResult::Ok(maknae_proto::Payload::RunCredentials { .. })) => {
            read_frame(r, max).await
        }
        _ => Ok(frame),
    }
}

pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Vec<u8>, maknae_proto::ProtoFrameError> {
    let caps = maknae_proto::FrameCaps {
        control: max,
        attempt: max,
        prompt: max,
        launch_input: 0,
    };
    let (_, mut body) = maknae_proto::read_frame_zeroizing(r, &caps).await?;
    Ok(std::mem::take(&mut *body))
}

/// The baseline service for tests that never call it.
pub struct NoBaseline;

impl maknae_kernel::BaselineOps for NoBaseline {
    fn show(&self) -> maknae_kernel::BoxFuture<'_, Result<maknae_proto::BaselineView, String>> {
        Box::pin(async { Err("no baseline service".to_string()) })
    }
    fn accept<'a>(
        &'a self,
        _: &'a str,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::AcceptAnswer> {
        Box::pin(async {
            maknae_kernel::AcceptAnswer::Unavailable {
                reply: "no baseline service",
                why: "no baseline service".into(),
            }
        })
    }
}

impl maknae_kernel::CertOps for NoBaseline {
    fn revoke<'a>(
        &'a self,
        _: &'a [u8],
        _: u32,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::RevokeAnswer> {
        Box::pin(async {
            maknae_kernel::RevokeAnswer {
                until: 0,
                unsaved: Some("no revocation service".into()),
                unlisted: Some("no revocation service".into()),
                unrenewed: None,
                unrecorded: None,
            }
        })
    }
}

impl maknae_kernel::ContainmentOps for NoBaseline {
    fn contain<'a>(
        &'a self,
        _: maknae_kernel::ContainRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::ContainAnswer> {
        Box::pin(async { no_containment() })
    }
    fn release<'a>(
        &'a self,
        _: maknae_kernel::ReleaseRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::ContainAnswer> {
        Box::pin(async { no_containment() })
    }
    fn held<'a>(
        &'a self,
        _: maknae_kernel::HeldRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, Result<maknae_proto::Payload, maknae_kernel::ContainAnswer>>
    {
        Box::pin(async { Err(no_containment()) })
    }
}

pub fn no_containment() -> maknae_kernel::ContainAnswer {
    maknae_kernel::ContainAnswer::Unavailable {
        reply: "no containment service",
        why: "no containment service".into(),
    }
}

pub fn no_baseline() -> Arc<dyn maknae_kernel::AdminOps> {
    Arc::new(NoBaseline)
}

pub const CORRECTIVE_RESULT: &str = "result-sentinel-5c1e";
pub const CORRECTIVE_POSTURE: &str = "posture-sentinel-5c1e";
pub const CORRECTIVE_REASON: &str = "reason-sentinel-5c1e";

/// Answers every contain and release with `outcome`, and a sentinel corrective unless it succeeded.
pub struct ScriptedContainment {
    outcome: maknae_proto::ContainmentOutcome,
    calls: std::sync::atomic::AtomicUsize,
    last_reason: Mutex<Option<String>>,
    requesters: Mutex<Vec<u32>>,
    denied: Option<&'static str>,
    actions: Mutex<Vec<maknae_security::Request>>,
    held: Mutex<Vec<SeenHeld>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenHeld {
    pub requester: u32,
    pub session: u64,
    pub list: bool,
    pub after: Option<maknae_proto::TaskCursor>,
}

pub fn scripted_held_page() -> maknae_proto::HeldPage {
    maknae_proto::HeldPage {
        entries: Vec::new(),
        next: Some(maknae_proto::TaskCursor::from_seq(41)),
    }
}

pub fn scripted_release_page() -> maknae_proto::ReleasePage {
    maknae_proto::ReleasePage {
        outcomes: vec![maknae_proto::ReleaseOutcome {
            task: maknae_proto::TaskRef::from_id(&maknae_proto::TaskId([4; 16])),
            result: maknae_proto::ReleaseResult::Released,
            state: Some(maknae_proto::TaskState::Queued),
            parent: None,
        }],
        next: Some(maknae_proto::TaskCursor::from_seq(42)),
        posts_released: 0,
        posts_held: 0,
    }
}

impl ScriptedContainment {
    pub fn held(&self) -> Vec<SeenHeld> {
        self.held.lock().unwrap().clone()
    }
    pub fn requesters(&self) -> Vec<u32> {
        self.requesters.lock().unwrap().clone()
    }
    /// The permitted request each contain or release carried.
    pub fn actions(&self) -> Vec<maknae_security::Request> {
        self.actions.lock().unwrap().clone()
    }
    pub fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub fn last_reason(&self) -> Option<String> {
        self.last_reason.lock().unwrap().clone()
    }
    fn answer(&self) -> maknae_kernel::ContainAnswer {
        use maknae_proto::ContainmentOutcome as O;
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(why) = self.denied {
            return maknae_kernel::ContainAnswer::Denied { why: why.into() };
        }
        let o = self.outcome;
        let corrective =
            (!matches!(o, O::Contained | O::Released)).then(|| maknae_kernel::Corrective {
                result: CORRECTIVE_RESULT,
                posture: CORRECTIVE_POSTURE,
                reason: CORRECTIVE_REASON.to_string(),
            });
        maknae_kernel::ContainAnswer::View {
            view: maknae_proto::ContainmentView {
                outcome: o,
                target_uid: None,
                revision: None,
            },
            corrective,
        }
    }
}

impl maknae_kernel::BaselineOps for ScriptedContainment {
    fn show(&self) -> maknae_kernel::BoxFuture<'_, Result<maknae_proto::BaselineView, String>> {
        Box::pin(async { Err("no baseline service".to_string()) })
    }
    fn accept<'a>(
        &'a self,
        _: &'a str,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::AcceptAnswer> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {
            maknae_kernel::AcceptAnswer::Unavailable {
                reply: "no baseline service",
                why: "no baseline service".into(),
            }
        })
    }
}

impl maknae_kernel::CertOps for ScriptedContainment {
    fn revoke<'a>(
        &'a self,
        _: &'a [u8],
        _: u32,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::RevokeAnswer> {
        Box::pin(async {
            maknae_kernel::RevokeAnswer {
                until: 0,
                unsaved: Some("no revocation service".into()),
                unlisted: Some("no revocation service".into()),
                unrenewed: None,
                unrecorded: None,
            }
        })
    }
}

impl maknae_kernel::ContainmentOps for ScriptedContainment {
    fn contain<'a>(
        &'a self,
        req: maknae_kernel::ContainRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::ContainAnswer> {
        *self.last_reason.lock().unwrap() = Some(req.reason.to_string());
        self.requesters.lock().unwrap().push(req.requester);
        self.actions.lock().unwrap().push(req.action.clone());
        let answer = self.answer();
        Box::pin(async move { answer })
    }
    fn release<'a>(
        &'a self,
        req: maknae_kernel::ReleaseRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::ContainAnswer> {
        self.requesters.lock().unwrap().push(req.requester);
        self.actions.lock().unwrap().push(req.action.clone());
        let answer = self.answer();
        Box::pin(async move { answer })
    }
    fn held<'a>(
        &'a self,
        req: maknae_kernel::HeldRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, Result<maknae_proto::Payload, maknae_kernel::ContainAnswer>>
    {
        let (list, after) = match req.op {
            maknae_kernel::HeldOp::List { after, .. } => (true, after),
            maknae_kernel::HeldOp::Release { after, .. } => (false, after),
        };
        self.held.lock().unwrap().push(SeenHeld {
            requester: req.requester,
            session: req.session,
            list,
            after: after.cloned(),
        });
        self.actions.lock().unwrap().push(req.action.clone());
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let answer = match (self.denied, list) {
            (Some(why), _) => Err(maknae_kernel::ContainAnswer::Denied { why: why.into() }),
            (None, true) => Ok(maknae_proto::Payload::HeldTasks(scripted_held_page())),
            (None, false) => Ok(maknae_proto::Payload::HeldReleased(scripted_release_page())),
        };
        Box::pin(async move { answer })
    }
}

pub fn scripted_containment(outcome: maknae_proto::ContainmentOutcome) -> Arc<ScriptedContainment> {
    Arc::new(ScriptedContainment {
        outcome,
        calls: Default::default(),
        last_reason: Mutex::new(None),
        requesters: Mutex::new(Vec::new()),
        denied: None,
        actions: Mutex::default(),
        held: Mutex::default(),
    })
}

/// Answers every contain and release as denied in the turn, with `why` as the PDP's reason.
pub fn denying_containment(why: &'static str) -> Arc<ScriptedContainment> {
    Arc::new(ScriptedContainment {
        outcome: maknae_proto::ContainmentOutcome::Contained,
        calls: Default::default(),
        last_reason: Mutex::new(None),
        requesters: Mutex::new(Vec::new()),
        denied: Some(why),
        actions: Mutex::default(),
        held: Mutex::default(),
    })
}

/// A PDP wrapper that COUNTS decisions and delegates everything to the real
/// composition, so a test can prove a path never consulted the PDP.
pub struct Counting<A> {
    pub inner: std::sync::Arc<A>,
    pub decisions: std::sync::atomic::AtomicUsize,
}
impl<A: maknae_security::Authorizer> maknae_security::Authorizer for Counting<A> {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.decide_reporting_role(req).0
    }
    /// Delegates the role too (#275). A wrapper that forwards only `decide`
    /// inherits the trait default and reports `None`, so the records this
    /// harness observes would say `role=none` while the real composed PDP
    /// underneath had resolved one -- the wrapper would be manufacturing the
    /// very defect the suite exists to detect. Counting happens HERE, once, so
    /// the observer stays exact.
    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.decisions
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.decide_reporting_role(req)
    }
    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        self.decisions
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.decide_cited(req)
    }
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        self.decisions
            .fetch_add(reqs.len(), std::sync::atomic::Ordering::SeqCst);
        self.inner.decide_cited_all(reqs)
    }
    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.inner.subjects()
    }
    fn backend_name(&self) -> String {
        self.inner.backend_name()
    }
}

impl<A> Counting<A> {
    pub fn new(inner: A) -> Self {
        Self {
            inner: std::sync::Arc::new(inner),
            decisions: Default::default(),
        }
    }
    pub fn calls(&self) -> usize {
        self.decisions.load(std::sync::atomic::Ordering::SeqCst)
    }
}

pub fn serving() -> tokio::sync::watch::Receiver<maknae_kernel::Drain> {
    tokio::sync::watch::channel(maknae_kernel::Drain::Serving).1
}

use maknae_kernel::session_facts::{AccountFact, AccountState};

/// Session facts answered from a script, one `Facts` per gather, each after its
/// delay; an exhausted script answers nothing, an infrastructure denial.
pub struct ScriptedFacts {
    script: Mutex<std::collections::VecDeque<(Duration, maknae_kernel::Facts)>>,
    current: Mutex<Option<maknae_kernel::Facts>>,
}

impl ScriptedFacts {
    pub fn gate(script: Vec<maknae_kernel::Facts>) -> Arc<maknae_kernel::FactsGate> {
        Self::gate_with(
            script.into_iter().map(|f| (Duration::ZERO, f)).collect(),
            Duration::from_secs(5),
        )
    }

    pub fn gate_with(
        script: Vec<(Duration, maknae_kernel::Facts)>,
        bound: Duration,
    ) -> Arc<maknae_kernel::FactsGate> {
        maknae_kernel::FactsGate::for_test(
            Arc::new(ScriptedFacts {
                script: Mutex::new(script.into_iter().collect()),
                current: Mutex::new(None),
            }),
            bound,
        )
    }

    fn answer(&self) -> Option<maknae_kernel::Facts> {
        self.current.lock().unwrap().clone()
    }
}

impl maknae_kernel::SessionFacts for ScriptedFacts {
    fn membership(
        &self,
        _admission: maknae_kernel::Admission,
        _uid: u32,
    ) -> Result<maknae_kernel::Membership, maknae_kernel::AuthzError> {
        let next = self.script.lock().unwrap().pop_front();
        if let Some((delay, _)) = &next {
            std::thread::sleep(*delay);
        }
        let facts = next.map(|(_, f)| f);
        self.current.lock().unwrap().clone_from(&facts);
        match facts {
            Some(f) => f.membership,
            None => Err(maknae_kernel::AuthzError::Resolve(
                "scripted: no answer".into(),
            )),
        }
    }

    fn account(&self, _uid: u32) -> AccountFact {
        match self.answer() {
            Some(f) => f.account,
            None => AccountFact::Checked(AccountState::Unknown("scripted: no answer".into())),
        }
    }

    fn root_presence(&self, _uid: u32) -> maknae_io::account::Presence {
        maknae_io::account::Presence::Present
    }
}

/// A member whose account state is `account`.
pub fn member_facts(account: AccountFact) -> maknae_kernel::Facts {
    maknae_kernel::Facts {
        membership: Ok(maknae_kernel::Membership {
            in_group: true,
            user: "scripted".into(),
            dir: fixture_home(),
        }),
        account,
        answered: true,
    }
}

pub fn active_member() -> maknae_kernel::Facts {
    member_facts(AccountFact::Checked(AccountState::Active))
}

pub fn non_member() -> maknae_kernel::Facts {
    let mut f = active_member();
    if let Ok(m) = f.membership.as_mut() {
        m.in_group = false;
    }
    f
}

impl maknae_kernel::CatalogNow for AlwaysPermit {
    fn catalog_now(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        Err(maknae_authz_basic::catalog::CatalogError::Build)
    }

    fn catalog_stamp(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        None
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

/// Permits every request, then finds the subject not admitted when the catalog is built:
/// a reload between the decision and the build.
pub struct PermitThenNotAdmitted;

impl Authorizer for PermitThenNotAdmitted {
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        maknae_security::decide_each_cited(self, reqs)
    }

    fn decide(&self, r: &Request) -> Verdict {
        AlwaysPermit.decide(r)
    }
}

impl maknae_kernel::CatalogNow for PermitThenNotAdmitted {
    fn catalog_now(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        Err(maknae_authz_basic::catalog::CatalogError::NotAdmitted)
    }

    fn catalog_stamp(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        None
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

impl maknae_kernel::SensitiveNow for PermitThenNotAdmitted {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        std::sync::Arc::new(maknae_config::SensitiveList::empty())
    }
}

impl maknae_kernel::SensitiveNow for AlwaysPermit {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        std::sync::Arc::new(maknae_config::SensitiveList::empty())
    }
}

impl maknae_kernel::CatalogNow for SleepAuthorizer {
    fn catalog_now(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        Err(maknae_authz_basic::catalog::CatalogError::Build)
    }

    fn catalog_stamp(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        None
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

impl maknae_kernel::SensitiveNow for SleepAuthorizer {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        std::sync::Arc::new(maknae_config::SensitiveList::empty())
    }
}

impl maknae_kernel::CatalogNow for HostileObligation {
    fn catalog_now(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        Err(maknae_authz_basic::catalog::CatalogError::Build)
    }

    fn catalog_stamp(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        None
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

impl maknae_kernel::SensitiveNow for HostileObligation {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        std::sync::Arc::new(maknae_config::SensitiveList::empty())
    }
}

impl maknae_kernel::CatalogNow for CitingPermit {
    fn catalog_now(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        Err(maknae_authz_basic::catalog::CatalogError::Build)
    }

    fn catalog_stamp(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        None
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

impl maknae_kernel::SensitiveNow for CitingPermit {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        std::sync::Arc::new(maknae_config::SensitiveList::empty())
    }
}

impl maknae_kernel::CatalogNow for PanickingName {
    fn catalog_now(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        Err(maknae_authz_basic::catalog::CatalogError::Build)
    }

    fn catalog_stamp(
        &self,
        _uid: u32,
        _forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        None
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

impl maknae_kernel::SensitiveNow for PanickingName {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        std::sync::Arc::new(maknae_config::SensitiveList::empty())
    }
}

impl<A: maknae_kernel::CatalogNow> maknae_kernel::CatalogNow for Counting<A> {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.inner.catalog_now(uid, forges)
    }

    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.inner.catalog_stamp(uid, forges)
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

impl<A: maknae_kernel::SensitiveNow> maknae_kernel::SensitiveNow for Counting<A> {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        self.inner.sensitive_now()
    }
}

/// Whether `req`'s resource bag holds `label`.
fn holds(req: &Request, label: &str) -> bool {
    req.resource.0.get(label).is_some()
}

/// Delegates every method to `inner`, then lets `adjust` replace each request's verdict.
macro_rules! board_double {
    ($name:ident) => {
        impl<P: Authorizer> Authorizer for $name<P> {
            fn decide(&self, req: &Request) -> Verdict {
                self.adjust(req, self.inner.decide(req))
            }
            fn decide_reporting_role(&self, req: &Request) -> (Verdict, Option<&'static str>) {
                let (verdict, role) = self.inner.decide_reporting_role(req);
                (self.adjust(req, verdict), role)
            }
            fn decide_cited(&self, req: &Request) -> maknae_security::Decided {
                let mut d = self.inner.decide_cited(req);
                d.verdict = self.adjust(req, d.verdict);
                d
            }
            fn decide_cited_all(&self, reqs: &[Request]) -> Vec<maknae_security::Decided> {
                self.before_all(reqs);
                self.inner
                    .decide_cited_all(reqs)
                    .into_iter()
                    .zip(reqs)
                    .map(|(mut d, r)| {
                        d.verdict = self.adjust(r, d.verdict);
                        d
                    })
                    .collect()
            }
            fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
                self.inner.subjects()
            }
            fn backend_name(&self) -> String {
                self.inner.backend_name()
            }
        }

        impl<P: maknae_kernel::CatalogNow> maknae_kernel::CatalogNow for $name<P> {
            fn catalog_now(
                &self,
                uid: u32,
                forges: &maknae_config::ForgeSet,
            ) -> Result<
                std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
                maknae_authz_basic::catalog::CatalogError,
            > {
                self.inner.catalog_now(uid, forges)
            }

            fn catalog_stamp(
                &self,
                uid: u32,
                forges: &maknae_config::ForgeSet,
            ) -> Option<maknae_proto::CatalogDigest> {
                self.inner.catalog_stamp(uid, forges)
            }

            fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
                self.inner.forge_credentials(agent_uid)
            }
        }

        impl<P: maknae_kernel::SensitiveNow> maknae_kernel::SensitiveNow for $name<P> {
            fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
                self.inner.sensitive_now()
            }
        }
    };
}

/// Denies a request holding `label` to each agent in `readers`.
pub struct DeniesLabel<P> {
    pub inner: Arc<P>,
    pub label: &'static str,
    pub readers: std::collections::BTreeSet<String>,
}

impl<P> DeniesLabel<P> {
    fn adjust(&self, req: &Request, verdict: Verdict) -> Verdict {
        let reader = req.subject.0.str(maknae_security::SUBJECT_AGENT);
        if holds(req, self.label) && reader.is_some_and(|r| self.readers.contains(r)) {
            Verdict::Deny {
                reason: "sentinel-695: label withheld".into(),
            }
        } else {
            verdict
        }
    }

    fn before_all(&self, _: &[Request]) {}
}

board_double!(DeniesLabel);

/// Sleeps `delay` in each batch of more than one request that holds `label`, as a post whose
/// decision is slow.
pub struct SlowOn<P> {
    pub inner: Arc<P>,
    pub label: &'static str,
    pub delay: Duration,
}

impl<P> SlowOn<P> {
    fn adjust(&self, _: &Request, verdict: Verdict) -> Verdict {
        verdict
    }

    fn before_all(&self, reqs: &[Request]) {
        if reqs.len() > 1 && reqs.iter().any(|r| holds(r, self.label)) {
            std::thread::sleep(self.delay);
        }
    }
}

board_double!(SlowOn);

/// Denies a request holding `label` whose subject is `uid`.
pub struct DeniesLabelTo<P> {
    pub inner: Arc<P>,
    pub label: &'static str,
    pub uid: u32,
}

impl<P> DeniesLabelTo<P> {
    fn adjust(&self, req: &Request, verdict: Verdict) -> Verdict {
        let subject = req.subject.0.get("uid");
        if holds(req, self.label)
            && subject == Some(&maknae_security::AttrValue::Int(i64::from(self.uid)))
        {
            Verdict::Deny {
                reason: "sentinel-714: label withheld".into(),
            }
        } else {
            verdict
        }
    }

    fn before_all(&self, _: &[Request]) {}
}

board_double!(DeniesLabelTo);

/// Turns a `Permit` on a request holding `label` into one whose obligation has no handler.
pub struct PermitsWithObligation<P> {
    pub inner: Arc<P>,
    pub label: &'static str,
}

impl<P> PermitsWithObligation<P> {
    fn adjust(&self, req: &Request, verdict: Verdict) -> Verdict {
        match verdict {
            Verdict::Permit { .. } if holds(req, self.label) => Verdict::Permit {
                obligations: vec![Obligation {
                    id: "sentinel-695-unhonourable".into(),
                    params: maknae_security::Attributes::new(),
                }],
            },
            other => other,
        }
    }

    fn before_all(&self, _: &[Request]) {}
}

board_double!(PermitsWithObligation);

/// Turns a `Permit` on an `action` request into one whose obligation, `id`, has no handler.
pub struct ObligesAction<P> {
    pub inner: Arc<P>,
    pub action: &'static str,
    pub id: &'static str,
}

impl<P> ObligesAction<P> {
    fn adjust(&self, req: &Request, verdict: Verdict) -> Verdict {
        match verdict {
            Verdict::Permit { .. } if req.action.0 == self.action => Verdict::Permit {
                obligations: vec![Obligation {
                    id: self.id.into(),
                    params: maknae_security::Attributes::new(),
                }],
            },
            other => other,
        }
    }

    fn before_all(&self, _: &[Request]) {}
}

board_double!(ObligesAction);

/// Answers `Indeterminate` for a request holding `label`, and only for that request.
pub struct UndecidedOnLabel<P> {
    pub inner: Arc<P>,
    pub label: &'static str,
}

impl<P> UndecidedOnLabel<P> {
    fn adjust(&self, req: &Request, verdict: Verdict) -> Verdict {
        if holds(req, self.label) {
            Verdict::Indeterminate
        } else {
            verdict
        }
    }

    fn before_all(&self, _: &[Request]) {}
}

board_double!(UndecidedOnLabel);

/// Panics in a batch that holds a request carrying `label`.
pub struct PanicsOnLabel<P> {
    pub inner: Arc<P>,
    pub label: &'static str,
}

impl<P> PanicsOnLabel<P> {
    fn adjust(&self, _: &Request, verdict: Verdict) -> Verdict {
        verdict
    }

    fn before_all(&self, reqs: &[Request]) {
        if reqs.iter().any(|r| holds(r, self.label)) {
            panic!("sentinel-695: the batch panics");
        }
    }
}

board_double!(PanicsOnLabel);

/// Marks `board` under `view` once, inside the first batch of more than one request (that
/// holds `label`, when one is given), as a containment installed while a read's posts are
/// decided.
pub struct MarksDuringBatch<P> {
    pub inner: Arc<P>,
    pub board: Arc<maknae_kernel::BoardStore>,
    pub view: maknae_kernel::Containing<maknae_kernel::FixedEnrollment>,
    pub armed: std::sync::atomic::AtomicBool,
    pub label: Option<&'static str>,
}

impl<P> MarksDuringBatch<P> {
    fn adjust(&self, _: &Request, verdict: Verdict) -> Verdict {
        verdict
    }

    fn before_all(&self, reqs: &[Request]) {
        use maknae_kernel::BoardSeam;
        let holding = self
            .label
            .is_none_or(|label| reqs.iter().any(|r| holds(r, label)));
        if reqs.len() > 1 && holding && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.board.mark(&self.view);
        }
    }
}

board_double!(MarksDuringBatch);

/// Denies every request holding `label`, and inside each batch of more than one request
/// appends to `board` a post carrying it, up to `limit` posts, as posts arriving while a
/// read is decided. Counts the batches.
pub struct AppendsDuringBatch<P> {
    pub inner: Arc<P>,
    pub board: Arc<maknae_kernel::BoardStore>,
    pub key: maknae_kernel::BoardKey,
    pub label: &'static str,
    pub labels: maknae_kernel::PostLabels,
    pub limit: usize,
    pub batches: std::sync::atomic::AtomicUsize,
}

impl<P> AppendsDuringBatch<P> {
    fn adjust(&self, req: &Request, verdict: Verdict) -> Verdict {
        if holds(req, self.label) {
            Verdict::Deny {
                reason: "sentinel-695: appended withheld".into(),
            }
        } else {
            verdict
        }
    }

    fn before_all(&self, reqs: &[Request]) {
        if reqs.len() < 2 {
            return;
        }
        let n = self
            .batches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n < self.limit {
            self.board
                .post(
                    self.key,
                    (maknae_proto::Author::Agent("hobi".into()), Some(12_101)),
                    None,
                    self.labels.clone(),
                    maknae_proto::PostDraft {
                        kind: maknae_proto::PostKind::Note,
                        to: maknae_proto::Addressee::Board,
                        in_reply_to: None,
                        body: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(
                            "sentinel-695-appended".into(),
                        )),
                        attachments: Vec::new(),
                    },
                    &maknae_kernel::FixedEnrollment(Default::default()),
                )
                .unwrap();
        }
    }
}

board_double!(AppendsDuringBatch);

/// Sets `clock` to `at` once, inside the first batch of more than one request, as time
/// passing while a read's posts are decided.
pub struct AdvancesClockDuringBatch<P> {
    pub inner: Arc<P>,
    pub clock: Arc<maknae_kernel::ManualClock>,
    pub at: i64,
    pub armed: std::sync::atomic::AtomicBool,
}

impl<P> AdvancesClockDuringBatch<P> {
    fn adjust(&self, _: &Request, verdict: Verdict) -> Verdict {
        verdict
    }

    fn before_all(&self, reqs: &[Request]) {
        if reqs.len() > 1 && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.clock.set(self.at);
        }
    }
}

board_double!(AdvancesClockDuringBatch);

/// Lifts `lifted` from post `id` on `key`'s board once, inside the first batch that holds a
/// request carrying `label`, as a release landing while a read's posts are decided.
pub struct ReleasesDuringBatch<P> {
    pub inner: Arc<P>,
    pub board: Arc<maknae_kernel::BoardStore>,
    pub key: maknae_kernel::BoardKey,
    pub id: maknae_proto::PostId,
    pub lifted: maknae_kernel::HeldFor,
    pub label: &'static str,
    pub armed: std::sync::atomic::AtomicBool,
}

impl<P> ReleasesDuringBatch<P> {
    fn adjust(&self, _: &Request, verdict: Verdict) -> Verdict {
        verdict
    }

    fn before_all(&self, reqs: &[Request]) {
        use maknae_kernel::BoardSeam;
        if reqs.iter().any(|r| holds(r, self.label))
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.board
                .release(
                    self.key,
                    self.id,
                    self.lifted,
                    &maknae_kernel::FixedEnrollment(Default::default()),
                )
                .unwrap();
        }
    }
}

board_double!(ReleasesDuringBatch);

/// Counts the post-decision batches (a base request and at least one post) and the posts in
/// them; decides through `inner`.
pub struct CountsPostBatches<P> {
    pub inner: Arc<P>,
    pub batches: std::sync::atomic::AtomicUsize,
    pub posts: std::sync::atomic::AtomicUsize,
}

impl<P> CountsPostBatches<P> {
    fn adjust(&self, _: &Request, verdict: Verdict) -> Verdict {
        verdict
    }

    fn before_all(&self, reqs: &[Request]) {
        if reqs.len() > 1 {
            self.batches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.posts
                .fetch_add(reqs.len() - 1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

board_double!(CountsPostBatches);

/// Decides through `inner`, but refuses the verb's own request (the head of a batch) in every
/// post-decision batch after the first, as a grant revoked once the first batch confirmed it.
pub struct BaseOnlyInFirstBatch<P> {
    pub inner: Arc<P>,
    pub batches: std::sync::atomic::AtomicUsize,
}

impl<P: Authorizer> Authorizer for BaseOnlyInFirstBatch<P> {
    fn decide(&self, req: &Request) -> Verdict {
        self.inner.decide(req)
    }
    fn decide_reporting_role(&self, req: &Request) -> (Verdict, Option<&'static str>) {
        self.inner.decide_reporting_role(req)
    }
    fn decide_cited(&self, req: &Request) -> maknae_security::Decided {
        self.inner.decide_cited(req)
    }
    fn decide_cited_all(&self, reqs: &[Request]) -> Vec<maknae_security::Decided> {
        let mut all = self.inner.decide_cited_all(reqs);
        let n = self
            .batches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n > 0 {
            if let Some(base) = all.first_mut() {
                base.verdict = Verdict::Deny {
                    reason: "sentinel-695: the grant is gone".into(),
                };
            }
        }
        all
    }
    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.inner.subjects()
    }
    fn backend_name(&self) -> String {
        self.inner.backend_name()
    }
}

impl<P: maknae_kernel::CatalogNow> maknae_kernel::CatalogNow for BaseOnlyInFirstBatch<P> {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.inner.catalog_now(uid, forges)
    }

    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.inner.catalog_stamp(uid, forges)
    }

    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        self.inner.forge_credentials(agent_uid)
    }
}

impl<P: maknae_kernel::SensitiveNow> maknae_kernel::SensitiveNow for BaseOnlyInFirstBatch<P> {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        self.inner.sensitive_now()
    }
}

/// Stamps another person's board on a board request before the composition decides it.
pub struct OtherBoard<P> {
    pub inner: Arc<P>,
    pub board: &'static str,
}

impl<P: Authorizer> OtherBoard<P> {
    fn restamped(&self, req: &Request) -> Request {
        let mut req = req.clone();
        if req
            .resource
            .0
            .get(maknae_security::RESOURCE_BOARD)
            .is_some()
        {
            req.resource.0.insert(
                maknae_security::RESOURCE_BOARD,
                maknae_security::AttrValue::Str(self.board.into()),
            );
        }
        req
    }
}

impl<P: Authorizer> Authorizer for OtherBoard<P> {
    fn decide(&self, req: &Request) -> Verdict {
        self.inner.decide(&self.restamped(req))
    }
    fn decide_reporting_role(&self, req: &Request) -> (Verdict, Option<&'static str>) {
        self.inner.decide_reporting_role(&self.restamped(req))
    }
    fn decide_cited(&self, req: &Request) -> maknae_security::Decided {
        self.inner.decide_cited(&self.restamped(req))
    }
    fn decide_cited_all(&self, reqs: &[Request]) -> Vec<maknae_security::Decided> {
        let reqs: Vec<Request> = reqs.iter().map(|r| self.restamped(r)).collect();
        self.inner.decide_cited_all(&reqs)
    }
    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.inner.subjects()
    }
    fn backend_name(&self) -> String {
        self.inner.backend_name()
    }
}

impl<P: maknae_kernel::CatalogNow> maknae_kernel::CatalogNow for OtherBoard<P> {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.inner.catalog_now(uid, forges)
    }

    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.inner.catalog_stamp(uid, forges)
    }

    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        self.inner.forge_credentials(agent_uid)
    }
}

impl<P: maknae_kernel::SensitiveNow> maknae_kernel::SensitiveNow for OtherBoard<P> {
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        self.inner.sensitive_now()
    }
}

/// A plane TLS connection over a Unix socket: the front end's end, the kernel's end, and the
/// socket's directory.
pub async fn tls_pair(
    ca: &maknae_vault::test_pki::TestCa,
) -> (
    maknae_vault::AuthenticatedStream,
    maknae_vault::AuthenticatedStream,
    tempfile::TempDir,
) {
    use maknae_crypto::rcgen;
    use maknae_vault::{
        Audience, ControlTrust, Plane, PlaneConnector, PlaneListener, SanRule, ServerIdentity,
    };
    maknae_crypto::init().unwrap();
    let td = maknae_vault::test_pki::TRUST_DOMAIN;
    let int = ca.intermediate("maknae-int-front", &rcgen::PKCS_ML_DSA_87);
    let trust = ControlTrust::from_pin(
        &int.pin(),
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = dir.path().join("front.sock");
    let (chain, key) = int.leaf_der(&Plane::Kernel.uri_san(td), &rcgen::PKCS_ML_DSA_87);
    let front = Plane::Runner(Audience::People);
    let bound = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let listener = PlaneListener::control_from_inherited(
        OwnedFd::from(bound),
        ServerIdentity::from_leaf_for_test(chain, key),
        Arc::clone(&trust),
        SanRule::for_plane(front, td),
    )
    .unwrap();
    let accepting = tokio::spawn(async move {
        let (raw, creds) = listener.accept_raw().await.unwrap();
        listener
            .finish_handshake(raw, creds, Duration::from_secs(5))
            .await
            .unwrap()
    });
    let (chain, key) = int.leaf_der(&front.uri_san(td), &rcgen::PKCS_ML_DSA_87);
    let expect = SanRule::for_plane(Plane::Kernel, td);
    let client = PlaneConnector::connect_control_as_for_test(&path, chain, key, &trust, expect)
        .await
        .unwrap();
    let server = accepting.await.unwrap();
    (client, server, dir)
}
