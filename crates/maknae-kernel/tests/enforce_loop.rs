//! The enforcement e2e suite (#77, spec test obligations): `handle()` driven
//! with the REAL PDP — `HermeticAuthorizer` over real policy files through
//! the requirement-parameterized seam (the PR #139/#141 pattern; nothing
//! stubbed, the loader differs from production by exactly the declared
//! requirement). Fixture identities are host-independent: the reserved
//! `root` (uid 0) plus the defaults branch keyed on the fixture principal's
//! own euid. THE point of this file: the shipped policy actually refusing, on
//! the wire and in the trail (operator ruling 1, 2026-08-28; ADR-0034).
#![cfg(unix)]
#![allow(clippy::disallowed_methods)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use maknae_authz_basic::HermeticAuthorizer;
use maknae_proto::{ContainTarget, ContainmentOutcome, Payload, ProtoErrCode, RespResult};

mod common;
use common::{
    AlwaysPermit, CitingPermit, FailNthEmit, HostileObligation, PanickingName, SleepAuthorizer,
};

// Reuse run_loop's recording emitter shape locally (each tests/*.rs is its
// own crate; RecEmit is tiny and its semantics — record synchronously, then
// optionally fail — are load-bearing for ordering assertions).
use maknae_audit_append::{AuditEmit, AuditError, AuditRecord};
use std::sync::Mutex;

struct RecEmit {
    recs: Mutex<Vec<AuditRecord>>,
}

impl RecEmit {
    fn new() -> Arc<Self> {
        Arc::new(RecEmit {
            recs: Mutex::new(Vec::new()),
        })
    }
    fn records(&self) -> Vec<AuditRecord> {
        self.recs.lock().unwrap().clone()
    }
}

impl AuditEmit for RecEmit {
    fn emit(
        &self,
        rec: &AuditRecord,
    ) -> impl std::future::Future<Output = Result<(), AuditError>> + Send {
        self.recs.lock().unwrap().push(rec.clone());
        async move { Ok(()) }
    }
}

/// The seam requirement every fixture uses: the checks are REAL (mode,
/// regular-file), only root-ownership is relaxed to what a test can build.
fn seam_req() -> maknae_config::TargetRequired {
    maknae_config::TargetRequired {
        owner: None,
        mode_mask: Some(0o022),
        nlink_exactly_one: false,
        regular_file: true,
        max_bytes: None,
    }
}

struct Fixture {
    dir: std::path::PathBuf,
    principal: maknae_config::Principal,
}

impl Fixture {
    /// A fixture home dir (0700, euid-owned) that doubles as the requester's home.
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("enforce_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Canonical: the kernel reports the resolved path, and `~` grants anchor here (#216).
        let dir = dir.canonicalize().expect("canonicalize the fixture home");
        common::write_0640(
            &dir.join(maknae_config::SENSITIVE_FILE),
            common::EMPTY_SENSITIVE,
        );
        let principal = maknae_config::Principal {
            name: "operator".into(),
            uid: nix::unistd::geteuid().as_raw(),
        };
        Fixture { dir, principal }
    }

    fn paths(&self) -> maknae_authz_basic::PolicyPaths {
        maknae_authz_basic::PolicyPaths::in_dir(&self.dir)
    }

    fn write_policy(&self, body: &str) {
        common::write_0640(&self.paths().authz, body);
    }

    fn write_sensitive(&self, body: &str) {
        common::write_0640(&self.dir.join(maknae_config::SENSITIVE_FILE), body);
    }

    fn write_bindings(&self, body: &str) {
        common::write_0640(&self.paths().bindings, body);
    }

    fn authorizer(&self) -> Arc<HermeticAuthorizer> {
        Arc::new(
            HermeticAuthorizer::new(
                self.paths(),
                self.principal.clone(),
                seam_req(),
                maknae_crypto::sha384,
            )
            .expect("fixture policy constructs"),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const EMPTY_AUTHZ: &str = "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n";
const BINDINGS_ROOT_ADMIN: &str = "schema_version: 1\nbindings:\n  admin: [\"root\"]\n";
const BINDINGS_ROOT_USER: &str = "schema_version: 1\nbindings:\n  user: [\"root\"]\n";
const BINDINGS_ROOT_ADVERSARY: &str = "schema_version: 1\nbindings:\n  adversary: [\"root\"]\n";
const BINDINGS_ROOT_ADMIN_AND_A_GHOST: &str =
    "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"no-such-user-maknae-496\"]\n";

/// The kernel graph status as boot leaves it: the identity set published from the
/// snapshot `authorizer` serves.
fn published_status(
    authorizer: &HermeticAuthorizer,
    revision: u64,
    anchor: &str,
) -> maknae_kernel::KernelGraphStatus {
    let status = maknae_kernel::KernelGraphStatus::new(revision, anchor);
    let _ = status
        .identity
        .publish(maknae_kernel::identity_report::Published::of(
            &maknae_authz_basic::Baseline::snapshot(authorizer),
            maknae_authz_basic::Baseline::principal(authorizer).uid,
            [],
        ));
    status
}

fn request_frame(verb: maknae_proto::Verb) -> Vec<u8> {
    maknae_proto::encode_request(&maknae_proto::Request {
        task: None,
        protocol_version: maknae_proto::PROTOCOL_VERSION,
        verb,
    })
    .unwrap()
}

/// Drive a read as a real client does: the subject holds a location-only descriptor,
/// then reads after the grant.
#[allow(clippy::too_many_arguments)]
async fn read_attempt<P>(
    fx_home: &std::path::Path,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    timeout: Duration,
    delegate: &std::path::Path,
) -> common::ReadRun
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    read_attempt_as(
        Some(fx_home),
        authorizer,
        emit,
        peer_uid,
        verb,
        timeout,
        delegate,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn read_attempt_as<P>(
    peer_home: Option<&std::path::Path>,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    timeout: Duration,
    delegate: &std::path::Path,
) -> common::ReadRun
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    read_attempt_with(
        peer_home,
        authorizer,
        emit,
        peer_uid,
        verb,
        timeout,
        delegate,
        None,
        || {},
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn read_page_attempt<P>(
    fx_home: &std::path::Path,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    timeout: Duration,
    delegate: &std::path::Path,
    window: maknae_io::PageWindow,
) -> common::ReadRun
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    read_attempt_with(
        Some(fx_home),
        authorizer,
        emit,
        peer_uid,
        verb,
        timeout,
        delegate,
        Some(window),
        || {},
    )
    .await
}

/// `read_attempt`, with `before_read` run after the descriptor is taken and before
/// the subject reads.
#[allow(clippy::too_many_arguments)]
async fn read_attempt_with<P>(
    peer_home: Option<&std::path::Path>,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    timeout: Duration,
    delegate: &std::path::Path,
    window: Option<maknae_io::PageWindow>,
    before_read: impl FnOnce(),
) -> common::ReadRun
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    let _turn = common::fs_turn(&verb).await;
    let held = maknae_io::open_path_for_delegation(delegate).ok();
    let fds = maknae_io::DelegatedFds::new(4);
    if let Some(fd) = &held {
        fds.push(fd.try_clone().unwrap());
    }
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let backend_name = Arc::new(maknae_security::guarded_backend_name(&*authorizer));
    let task = tokio::spawn(maknae_kernel::handle(
        server,
        Some("spiffe://d/plane/cli".to_string()),
        maknae_kernel::SessionRecord::for_test(peer_uid, None).into(),
        maknae_kernel::FactsGate::allow_as(None, peer_home.map(std::path::Path::to_path_buf)),
        emit,
        maknae_config::transport_from_section(None).unwrap(),
        serde_json::json!({}),
        authorizer,
        std::sync::Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        backend_name,
        Arc::new("US".to_string()),
        std::sync::Arc::new("ml-dsa-87".to_string()),
        std::sync::Arc::new(None),
        maknae_kernel::unavailable_egress(),
        timeout,
        fds,
        common::no_baseline(),
        common::conversations(),
        maknae_kernel::AgentAdmission::none(),
    ));
    common::write_frame(&mut client, &request_frame(verb))
        .await
        .unwrap();
    before_read();
    let run = match window {
        None => common::read_as_subject(&mut client, held.as_ref()).await,
        Some(w) => common::read_page_as_subject(&mut client, held.as_ref(), w).await,
    };
    drop(client);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the handler finishes")
        .unwrap();
    run
}

/// Drive one request through `handle()` with the given authorizer; return
/// (raw response frame if any, audit records).
async fn drive<P>(
    fx_home: &std::path::Path,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    timeout: Duration,
) -> Option<Vec<u8>>
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    drive_with(
        Some(fx_home),
        authorizer,
        emit,
        peer_uid,
        verb,
        timeout,
        maknae_io::DelegatedFds::new(0),
        Arc::new(Default::default()),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
    )
    .await
}

async fn drive_with_ops<P>(
    fx_home: &std::path::Path,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    ops: Arc<impl maknae_kernel::AdminOps + 'static>,
) -> Option<Vec<u8>>
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    drive_admin(
        Some(fx_home),
        authorizer,
        emit,
        peer_uid,
        verb,
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(Default::default()),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
        ops,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn drive_with<P>(
    peer_home: Option<&std::path::Path>,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    timeout: Duration,
    delegated: maknae_io::DelegatedFds,
    config_view: Arc<maknae_kernel::ConfigView>,
    transport: maknae_config::TransportConfig,
    classification_policy: Arc<String>,
    kernel_graph: Arc<Option<maknae_kernel::KernelGraphStatus>>,
) -> Option<Vec<u8>>
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    drive_admin(
        peer_home,
        authorizer,
        emit,
        peer_uid,
        verb,
        timeout,
        delegated,
        config_view,
        transport,
        classification_policy,
        kernel_graph,
        common::no_baseline(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn drive_admin<P>(
    peer_home: Option<&std::path::Path>,
    authorizer: Arc<P>,
    emit: Arc<impl AuditEmit + Send + Sync + 'static>,
    peer_uid: u32,
    verb: maknae_proto::Verb,
    timeout: Duration,
    delegated: maknae_io::DelegatedFds,
    // The already-redacted effective config the daemon would hold. Default
    // (empty) for every verb that is not `admin.config.show`.
    config_view: Arc<maknae_kernel::ConfigView>,
    transport: maknae_config::TransportConfig,
    // The classification SYSTEM name the daemon would hold (ADR-0022). Production
    // captures it once in run_inner from `boot()`; a status test derives it from a
    // real `boot()` of a fixture for the same reason `backend_name` below is
    // derived from the authorizer -- a literal here would make the assertion
    // tautological.
    classification_policy: Arc<String>,
    kernel_graph: Arc<Option<maknae_kernel::KernelGraphStatus>>,
    ops: Arc<dyn maknae_kernel::AdminOps>,
) -> Option<Vec<u8>>
where
    P: maknae_security::Authorizer
        + maknae_kernel::SensitiveNow
        + maknae_kernel::CatalogNow
        + Send
        + Sync
        + 'static,
{
    let _turn = common::fs_turn(&verb).await;
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    common::write_frame(&mut client, &request_frame(verb))
        .await
        .unwrap();
    // The harness plays the BOOT role: production captures this once in
    // run_inner from the same authorizer it serves with, so the test captures
    // from the authorizer it drives with -- before handle() takes it by value.
    let backend_name = Arc::new(maknae_security::guarded_backend_name(&*authorizer));
    maknae_kernel::handle(
        server,
        Some("spiffe://d/plane/cli".to_string()),
        maknae_kernel::SessionRecord::for_test(peer_uid, None).into(),
        maknae_kernel::FactsGate::allow_as(None, peer_home.map(std::path::Path::to_path_buf)),
        emit,
        transport,
        serde_json::json!({}),
        authorizer,
        Arc::new(maknae_kernel::LiveConfig::new((*config_view).clone(), None)),
        backend_name,
        classification_policy,
        std::sync::Arc::new("ml-dsa-87".to_string()),
        kernel_graph,
        maknae_kernel::unavailable_egress(),
        timeout,
        delegated,
        ops,
        common::conversations(),
        maknae_kernel::AgentAdmission::none(),
    )
    .await;
    match tokio::time::timeout(
        Duration::from_millis(300),
        common::read_frame(&mut client, 1024 * 1024),
    )
    .await
    {
        Ok(Ok(body)) => Some(body),
        _ => None,
    }
}

fn request_record(recs: &[AuditRecord]) -> &AuditRecord {
    recs.iter()
        .find(|r| r.event == "request")
        .expect("a request record must exist")
}

fn read_content(run: &common::ReadRun) -> Option<&[u8]> {
    run.content.as_ref().map(|c| c.as_slice())
}

fn mutation_of(record: &AuditRecord) -> &maknae_audit_append::MutationAudit {
    record.mutation.as_ref().expect("a mutation record")
}

const READ_PERMIT_REASON: &str = "authorized; intent alone does not establish execution";

fn read_verb(target: &std::path::Path) -> maknae_proto::Verb {
    maknae_proto::Verb::Read {
        path: target.to_string_lossy().into_owned(),
        conversation: None,
        page: None,
    }
}

fn allow_policy(allow: &str, deny: &str) -> String {
    format!("schema_version: 1\npermissions:\n  allow:\n    - \"{allow}\"\n  deny: [{deny}]\n")
}

async fn read_as_requester(
    fx: &Fixture,
    peer_home: Option<&std::path::Path>,
    target: &std::path::Path,
    emit: Arc<RecEmit>,
) -> common::ReadRun {
    read_attempt_as(
        peer_home,
        fx.authorizer(),
        emit,
        nix::unistd::geteuid().as_raw(),
        read_verb(target),
        Duration::from_secs(5),
        target,
    )
    .await
}

fn assert_unauthorized(run: &common::ReadRun) {
    assert_eq!(run.finish, None);
    let frame = run.first.as_deref().expect("a deny frame");
    match maknae_proto::decode_response(frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::Unauthorized),
        other => panic!("expected Unauthorized, got {other:?}"),
    }
}

fn assert_denied_with_prefix(emit: &RecEmit, prefix: &str) {
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert!(
        req.outcome.reason.starts_with(prefix),
        "{}",
        req.outcome.reason
    );
}

// ---------------------------------------------------------------------------
// 1-2. Permit + discharge proof; containment flip (the unique-sentinel proof).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_whoami_permits_with_both_records() {
    let fx = Fixture::new("permit");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::Whoami,
        Duration::from_secs(5),
    )
    .await
    .expect("a permitted whoami must answer");
    let resp = maknae_proto::decode_response(&frame).unwrap();
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::Whoami(_))),
        "{resp:?}"
    );

    let recs = emit.records();
    assert_eq!(recs[0].event, "connection");
    assert_eq!(recs[0].seq, 1);
    let req = request_record(&recs);
    assert_eq!(req.seq, 2);
    assert_eq!(req.action, "admin.whoami");
    assert_eq!(req.outcome.result, "permit");
    assert!(req.object.is_none(), "whoami is resource-free");
}

#[tokio::test]
async fn a_catalog_for_a_subject_not_admitted_at_build_is_refused_and_recorded() {
    let fx = Fixture::new("catalog-not-admitted");
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(common::PermitThenNotAdmitted),
        emit.clone(),
        0,
        maknae_proto::Verb::ToolCatalog {},
        Duration::from_secs(5),
    )
    .await
    .expect("a refused catalog still answers");
    let resp = maknae_proto::decode_response(&frame).unwrap();
    assert!(
        matches!(&resp.result, RespResult::Err(e) if e.code == ProtoErrCode::Unauthorized),
        "{resp:?}"
    );
    let req = request_record(&emit.records()).clone();
    assert_eq!(
        (
            req.action.as_str(),
            req.outcome.result.as_str(),
            req.outcome.reason.as_str()
        ),
        ("tool.catalog", "deny", "tool catalog subject not admitted")
    );
}

async fn whoami_on(
    fx: &Fixture,
    authorizer: Arc<HermeticAuthorizer>,
    emit: Arc<RecEmit>,
) -> Vec<u8> {
    drive(
        &fx.dir,
        authorizer,
        emit,
        0,
        maknae_proto::Verb::Whoami,
        Duration::from_secs(5),
    )
    .await
    .expect("every call gets a frame")
}

#[tokio::test]
async fn containment_flips_only_at_reload_and_reason_stays_off_the_wire() {
    // The unique-sentinel enforcement proof: the SAME authorizer instance
    // permits, the file is rewritten, and only a reload flips it to deny. The
    // deny reason reaches the trail and NEVER the frame bytes.
    let fx = Fixture::new("flip");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let authorizer = fx.authorizer();

    let first = whoami_on(&fx, authorizer.clone(), RecEmit::new()).await;
    assert!(matches!(
        maknae_proto::decode_response(&first).unwrap().result,
        RespResult::Ok(_)
    ));

    fx.write_bindings(BINDINGS_ROOT_ADVERSARY);
    let unreloaded = whoami_on(&fx, authorizer.clone(), RecEmit::new()).await;
    assert!(
        matches!(
            maknae_proto::decode_response(&unreloaded).unwrap().result,
            RespResult::Ok(_)
        ),
        "the per-request re-read is removed; a reload is the only transition"
    );

    authorizer.reload_from_file().unwrap();
    let emit2 = RecEmit::new();
    let second = whoami_on(&fx, authorizer, emit2.clone()).await;
    let resp = maknae_proto::decode_response(&second).unwrap();
    match resp.result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(
                e.message, "not authorized",
                "wire message is the fixed generic string"
            );
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    let needle = b"role=adversary";
    assert!(
        !second.windows(needle.len()).any(|w| w == needle),
        "the deny reason must NEVER appear in the frame bytes"
    );
    let req = request_record(&emit2.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert!(
        req.outcome.reason.contains("role=adversary"),
        "the trail carries the real reason: {}",
        req.outcome.reason
    );
}

#[tokio::test]
async fn an_invalid_policy_at_reload_keeps_the_old_snapshot() {
    use maknae_authz_basic::Baseline;
    let fx = Fixture::new("badreload");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let authorizer = fx.authorizer();
    let before = authorizer.snapshot();
    fx.write_policy("not: [valid");
    assert!(authorizer.reload_from_file().is_err());
    assert!(
        Arc::ptr_eq(&before, &authorizer.snapshot()),
        "a refused reload installs nothing"
    );
    let after = whoami_on(&fx, authorizer, RecEmit::new()).await;
    assert!(matches!(
        maknae_proto::decode_response(&after).unwrap().result,
        RespResult::Ok(_)
    ));
}

// ---------------------------------------------------------------------------
// 3-5. No-role deny; the whoami narrowing; the defaults branch.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unbound_uid_is_denied_everything_including_ping() {
    let fx = Fixture::new("norole");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN); // bindings PRESENT, uid 42424 unbound
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        42424,
        maknae_proto::Verb::Ping,
        Duration::from_secs(5),
    )
    .await
    .expect("deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    // Retargeted (#181): the trail now names the FACT — the subject resolves
    // to no role — rather than the mechanism ("no applicable authorizer").
    // This was the only byte-level pin of the historical string; the fallback
    // is pinned at its own unit test in verdict.rs now.
    assert!(
        req.outcome.reason.contains("subject resolves to no role"),
        "case-1 note (was the collapsed historical string): {}",
        req.outcome.reason
    );
}

#[tokio::test]
async fn user_role_pings_but_cannot_whoami() {
    let fx = Fixture::new("narrow");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_USER);
    let authorizer = fx.authorizer();

    let emit = RecEmit::new();
    let ping = drive(
        &fx.dir,
        authorizer.clone(),
        emit.clone(),
        0,
        maknae_proto::Verb::Ping,
        Duration::from_secs(5),
    )
    .await
    .expect("user ping permits");
    assert!(matches!(
        maknae_proto::decode_response(&ping).unwrap().result,
        RespResult::Ok(Payload::Pong)
    ));
    assert_eq!(request_record(&emit.records()).action, "liveness.ping");

    let emit2 = RecEmit::new();
    let whoami = drive(
        &fx.dir,
        authorizer,
        emit2.clone(),
        0,
        maknae_proto::Verb::Whoami,
        Duration::from_secs(5),
    )
    .await
    .expect("deny frame");
    match maknae_proto::decode_response(&whoami).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("whoami narrows to admin: {other:?}"),
    }
}

#[tokio::test]
async fn defaults_branch_enrolled_uid_is_admin_with_zero_nss() {
    // The shipped deployment shape: NO bindings key → enrolled uid → admin.
    let fx = Fixture::new("defaults");
    fx.write_policy("schema_version: 1\npermissions:\n  allow: []\n  deny: []\n");
    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me,
        maknae_proto::Verb::Whoami,
        Duration::from_secs(5),
    )
    .await
    .expect("enrolled uid whoami permits via defaults");
    assert!(matches!(
        maknae_proto::decode_response(&frame).unwrap().result,
        RespResult::Ok(Payload::Whoami(_))
    ));
    assert_eq!(request_record(&emit.records()).outcome.result, "permit");
}

// ---------------------------------------------------------------------------
// 6-7. THE SHIPPED SENSITIVE.YAML REFUSES (ruling 1); a permitted read returns content.
// ---------------------------------------------------------------------------

/// The shipped files, byte-identical: `Read(~/**)` allow, and the credential paths in
/// `sensitive.yaml`.
const SHIPPED_POLICY: &str = include_str!("../../../packaging/common/authz.yaml");
const SHIPPED_SENSITIVE: &str = include_str!("../../../packaging/common/sensitive.yaml");

#[tokio::test]
async fn the_shipped_sensitive_yaml_refuses_a_read_of_ssh_keys() {
    let fx = Fixture::new("denylist");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_sensitive(SHIPPED_SENSITIVE);
    std::fs::create_dir_all(fx.dir.join(".ssh")).unwrap();
    std::fs::write(fx.dir.join(".ssh/id_rsa"), b"SECRETKEYMATERIAL").unwrap();
    let target = fx.dir.join(".ssh/id_rsa").to_string_lossy().into_owned();

    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let run = read_attempt(
        &fx.dir,
        composed(&fx, "UNCLASSIFIED"),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await;
    assert_eq!(run.finish, None);
    let frame = run.first.expect("deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Protected);
            assert_eq!(
                e.message,
                maknae_proto::protected_message(maknae_proto::HOST_SENSITIVE_LIST, "~/.ssh/**")
            );
        }
        other => panic!("the shipped list MUST refuse: {other:?}"),
    }
    let needle = b"SECRETKEYMATERIAL";
    assert!(!frame.windows(needle.len()).any(|w| w == needle));

    let req = request_record(&emit.records()).clone();
    assert_eq!(req.action, "fs.read");
    assert_eq!(req.outcome.result, "deny");
    assert_eq!(req.object.as_deref(), Some(target.as_str()), "AU-3 object");
    assert_eq!(req.outcome.reason, "sensitive: host ~/.ssh/**");
    assert_eq!(req.rule, None, "no authz.yaml rule decided it");
}

#[tokio::test]
async fn a_listing_is_granted_on_the_delegated_directory_and_its_operands_are_pre_gated() {
    let fx = Fixture::new("list161");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_sensitive(SHIPPED_SENSITIVE);
    let listed = fx.dir.join("listed-161");
    std::fs::create_dir(&listed).unwrap();
    let me = nix::unistd::geteuid().as_raw();
    let list = |after: Option<&str>, conversation: Option<&str>| maknae_proto::Verb::FsList {
        path: listed.to_string_lossy().into_owned(),
        after: after.map(str::to_string),
        conversation: conversation.map(str::to_string),
    };
    let fds = maknae_io::DelegatedFds::new(1);
    fds.push(maknae_io::open_directory_for_delegation(&listed).unwrap());
    let emit = RecEmit::new();
    let frame = drive_with(
        Some(&fx.dir),
        composed(&fx, "UNCLASSIFIED"),
        emit.clone(),
        me,
        list(None, None),
        Duration::from_secs(5),
        fds,
        Arc::new(Default::default()),
        maknae_config::TransportConfig {
            read_timeout_ms: 300,
            ..maknae_config::transport_from_section(None).unwrap()
        },
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
    )
    .await
    .expect("an answer");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::MutationAttempt(grant)) => assert_eq!(
            grant.scope,
            maknae_proto::MutationScope::Exact {
                path: listed.to_string_lossy().into_owned(),
                effect: maknae_proto::ReportedEffect::ReadFile,
            }
        ),
        other => panic!("a Read(~/**) grant permits fs.list: {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.action, "fs.list");
    assert_eq!(req.outcome.result, "permit");

    for (verb, why) in [
        (
            list(None, Some("not a conversation")),
            "list fails operand pre-gate: conversation identifier not acceptable",
        ),
        (
            list(Some("a/b"), None),
            "list fails operand pre-gate: cursor not acceptable",
        ),
        (
            list(Some(".."), None),
            "list fails operand pre-gate: cursor not acceptable",
        ),
        (
            list(
                Some(&"c".repeat(maknae_proto::LIST_CURSOR_MAX_BYTES + 1)),
                None,
            ),
            "list fails operand pre-gate: cursor not acceptable",
        ),
    ] {
        let emit = RecEmit::new();
        let frame = drive(
            &fx.dir,
            composed(&fx, "UNCLASSIFIED"),
            emit.clone(),
            me,
            verb,
            Duration::from_secs(5),
        )
        .await
        .expect("an answer");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::BadRequest),
            other => panic!("refused before the PDP: {other:?}"),
        }
        assert_eq!(request_record(&emit.records()).outcome.reason, why);
    }
}

#[tokio::test]
async fn a_stat_is_decided_by_the_read_grant_and_answered_from_the_delegated_descriptor() {
    let fx = Fixture::new("stat161");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_sensitive(SHIPPED_SENSITIVE);
    let target = fx.dir.join("stat-161.txt");
    std::fs::write(&target, b"maknae-161").unwrap();
    let me = nix::unistd::geteuid().as_raw();
    let stat = |conversation: Option<String>| maknae_proto::Verb::FsStat {
        path: target.to_string_lossy().into_owned(),
        conversation,
    };
    let fds = maknae_io::DelegatedFds::new(1);
    fds.push(maknae_io::open_path_for_stat(&target).unwrap());
    let emit = RecEmit::new();
    let frame = drive_with(
        Some(&fx.dir),
        composed(&fx, "UNCLASSIFIED"),
        emit.clone(),
        me,
        stat(None),
        Duration::from_secs(5),
        fds,
        Arc::new(Default::default()),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
    )
    .await
    .expect("an answer");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::Stat(maknae_proto::StatView {
            size, kind, ..
        })) => {
            assert_eq!((size, kind), (10, maknae_proto::StatKind::File));
        }
        other => panic!("a Read(~/**) grant permits fs.stat: {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.action, "fs.stat");
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(req.object.as_deref(), target.to_str());

    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        composed(&fx, "UNCLASSIFIED"),
        emit.clone(),
        me,
        stat(Some("not a conversation".into())),
        Duration::from_secs(5),
    )
    .await
    .expect("an answer");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::BadRequest),
        other => panic!("a malformed conversation is refused before the PDP: {other:?}"),
    }
    assert_eq!(
        request_record(&emit.records()).outcome.reason,
        "stat fails operand pre-gate: conversation identifier not acceptable"
    );
}

#[tokio::test]
async fn a_mkdir_or_delete_citing_a_malformed_conversation_is_refused_before_the_pdp() {
    let fx = Fixture::new("cite158");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_sensitive(SHIPPED_SENSITIVE);
    let target = fx.dir.join("cite-158").to_string_lossy().into_owned();
    let me = nix::unistd::geteuid().as_raw();
    let bad = Some("not a conversation".to_string());
    for (verb, why) in [
        (
            maknae_proto::Verb::FsMkdir {
                path: target.clone(),
                parents: true,
                components: vec!["cite-158".into()],
                conversation: bad.clone(),
            },
            "mkdir fails operand pre-gate: conversation identifier not acceptable",
        ),
        (
            maknae_proto::Verb::FsDelete {
                path: target.clone(),
                recursive: true,
                conversation: bad.clone(),
            },
            "delete fails operand pre-gate: conversation identifier not acceptable",
        ),
    ] {
        let emit = RecEmit::new();
        let frame = drive(
            &fx.dir,
            composed(&fx, "UNCLASSIFIED"),
            emit.clone(),
            me,
            verb,
            Duration::from_secs(5),
        )
        .await
        .expect("an answer");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::BadRequest),
            other => panic!("refused before the PDP: {other:?}"),
        }
        assert_eq!(request_record(&emit.records()).outcome.reason, why);
    }
}

#[tokio::test]
async fn a_symlinked_requester_home_serves_a_read_beneath_its_target() {
    let fx = Fixture::new("symroot");
    fx.write_policy(SHIPPED_POLICY);
    let b = common::second_home("symroot");
    let content: &[u8] = b"reachable only via the link";
    std::fs::write(b.join("notes.txt"), content).unwrap();
    let link = common::DirGuard(
        b.parent()
            .expect("a canonical home has a parent")
            .join(format!("enforce_symroot_link_{}", std::process::id())),
    );
    let _ = std::fs::remove_file(&*link);
    std::os::unix::fs::symlink(&*b, &*link).unwrap();
    let peer_home = maknae_kernel::canonical_home(&link).expect("the symlinked home resolves");
    assert_eq!(peer_home.as_path(), &*b);
    assert_ne!(peer_home.as_path(), &*link);
    let target = link.join("notes.txt").to_string_lossy().into_owned();
    assert_eq!(
        std::fs::read(&target).expect("the subject can open the object through the link"),
        content
    );

    let emit = RecEmit::new();
    let run = read_attempt_as(
        Some(&link),
        fx.authorizer(),
        emit.clone(),
        nix::unistd::geteuid().as_raw(),
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await;
    assert_eq!(
        read_content(&run),
        Some(content),
        "{:?}",
        request_record(&emit.records()).outcome
    );
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(req.outcome.reason, READ_PERMIT_REASON);
    assert_eq!(
        req.object.as_deref(),
        Some(b.join("notes.txt").to_string_lossy().as_ref())
    );
    assert_eq!(req.object_requested.as_deref(), Some(target.as_str()));
}

#[tokio::test]
async fn ordinary_user_reads_approved_content_through_the_composed_pdp() {
    let fx = Fixture::new("ordinary-user-development");
    let me = nix::unistd::geteuid();
    let user_name = common::euid_name();
    fx.write_policy("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n  deny: []\n");
    fx.write_bindings(&format!(
        "schema_version: 1\nbindings:\n  user: [{:?}]\n",
        user_name
    ));
    let target = fx.dir.join("development-sentinel.txt");
    let sentinel = b"ordinary-user-development-158: genuine composed read";
    std::fs::write(&target, sentinel).unwrap();
    let emit = RecEmit::new();
    let authorizer = composed(&fx, "UNCLASSIFIED");
    let run = read_attempt(
        &fx.dir,
        authorizer.clone(),
        emit.clone(),
        me.as_raw(),
        maknae_proto::Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        &target,
    )
    .await;
    assert_eq!(
        read_content(&run),
        Some(&sentinel[..]),
        "ordinary development requires a real read"
    );
    let records = emit.records();
    let rec = request_record(&records);
    assert_eq!(rec.outcome.result, "permit");
    assert_eq!(rec.source.uid, me.as_raw());
    assert_eq!(rec.object.as_deref(), target.to_str());

    // Filesystem access grants no management authority to this same user.
    let management = drive(
        &fx.dir,
        authorizer.clone(),
        RecEmit::new(),
        me.as_raw(),
        maknae_proto::Verb::Whoami,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(
        matches!(maknae_proto::decode_response(&management).unwrap().result,
        RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized)
    );

    // Reuse the same PDP: a reloaded containment edit must bite on the next
    // read, even though the subject can still open and delegate the same object.
    fx.write_bindings(&format!(
        "schema_version: 1\nbindings:\n  adversary: [{:?}]\n",
        user_name,
    ));
    authorizer.baseline().reload_from_file().unwrap();
    let emit = RecEmit::new();
    let contained = read_attempt(
        &fx.dir,
        authorizer,
        emit.clone(),
        me.as_raw(),
        maknae_proto::Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        &target,
    )
    .await
    .first
    .unwrap();
    assert!(
        matches!(maknae_proto::decode_response(&contained).unwrap().result,
        RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized)
    );
    let records = emit.records();
    assert!(request_record(&records)
        .outcome
        .reason
        .contains("subject contained"));
}

#[tokio::test]
async fn filesystem_access_for_users_and_admins_keeps_path_refusals_and_the_os_answers_at_the_reopen(
) {
    let fx = Fixture::new("shared-filesystem-refusals");
    let me = nix::unistd::geteuid();
    let user_name = common::euid_name();
    let target = fx.dir.join("denied-development-sentinel.txt");
    let sentinel = b"158: never disclose this denied development file";
    std::fs::write(&target, sentinel).unwrap();
    for role in ["user", "admin"] {
        fx.write_policy(
            "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\"]\n  deny: [\"Read(~/denied-development-sentinel.txt)\"]\n",
        );
        fx.write_bindings(&format!(
            "schema_version: 1\nbindings:\n  {role}: [{:?}]\n",
            user_name,
        ));
        // The descriptor really arrives: this must reach the path deny,
        // not pass vacuously because the descriptor was missing.
        let emit = RecEmit::new();
        let frame = read_attempt(
            &fx.dir,
            composed(&fx, "UNCLASSIFIED"),
            emit.clone(),
            me.as_raw(),
            maknae_proto::Verb::Read {
                path: target.to_str().unwrap().into(),
                conversation: None,
                page: None,
            },
            Duration::from_secs(5),
            &target,
        )
        .await
        .first
        .unwrap();
        assert!(
            matches!(maknae_proto::decode_response(&frame).unwrap().result,
            RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized)
        );
        let records = emit.records();
        let rec = request_record(&records);
        assert!(
            rec.outcome
                .reason
                .contains("Read(~/denied-development-sentinel.txt)"),
            "{role}: {}",
            rec.outcome.reason
        );
        assert!(!frame.windows(sentinel.len()).any(|w| w == sentinel));

        // A universally allowed path still needs the subject's descriptor.
        let emit = RecEmit::new();
        let frame = drive(
            &fx.dir,
            composed(&fx, "UNCLASSIFIED"),
            emit.clone(),
            me.as_raw(),
            maknae_proto::Verb::Read {
                path: fx.dir.join("allowed.txt").to_str().unwrap().into(),
                conversation: None,
                page: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(
            matches!(maknae_proto::decode_response(&frame).unwrap().result,
            RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized)
        );
        let records = emit.records();
        assert!(
            request_record(&records)
                .outcome
                .reason
                .contains("read descriptor missing"),
            "{role}"
        );

        let allowed = fx.dir.join("allowed.txt");
        std::fs::write(&allowed, b"os-refused-sentinel").unwrap();
        std::fs::set_permissions(&allowed, std::fs::Permissions::from_mode(0o600)).unwrap();
        let emit = RecEmit::new();
        let run = read_attempt_with(
            Some(&fx.dir),
            composed(&fx, "UNCLASSIFIED"),
            emit.clone(),
            me.as_raw(),
            maknae_proto::Verb::Read {
                path: allowed.to_str().unwrap().into(),
                conversation: None,
                page: None,
            },
            Duration::from_secs(5),
            &allowed,
            None,
            || {
                std::fs::set_permissions(&allowed, std::fs::Permissions::from_mode(0o000)).unwrap();
                assert_eq!(
                    std::fs::read(&allowed).is_ok(),
                    me.is_root(),
                    "only root reads a 0000 file"
                );
            },
        )
        .await;
        std::fs::remove_file(&allowed).unwrap();
        let (finish, content, status) = if me.is_root() {
            (
                maknae_proto::ReportedFinish::Success,
                Some(&b"os-refused-sentinel"[..]),
                maknae_audit_append::MutationStatus::ReportedSuccess,
            )
        } else {
            (
                maknae_proto::ReportedFinish::OsRefused,
                None,
                maknae_audit_append::MutationStatus::ReportedOsRefused,
            )
        };
        assert_eq!(run.finish, Some(finish), "{role}");
        assert_eq!(read_content(&run), content);
        let records = emit.records();
        assert_eq!(request_record(&records).outcome.result, "permit");
        let last = mutation_of(records.last().unwrap());
        assert_eq!(last.status, status);
        assert_eq!(
            last.origin,
            maknae_audit_append::MutationOrigin::ClientReported
        );
    }
}

#[tokio::test]
async fn a_permitted_read_returns_the_file_bytes() {
    let fx = Fixture::new("readok");
    fx.write_policy(SHIPPED_POLICY);
    let content: &[u8] = &[0x4d, 0x41, 0x4b, 0xff, 0x00, 0x4e]; // non-UTF-8 is legal
    std::fs::write(fx.dir.join("notes.bin"), content).unwrap();
    std::fs::set_permissions(
        fx.dir.join("notes.bin"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let target = fx.dir.join("notes.bin").to_string_lossy().into_owned();

    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let run = read_attempt(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await;
    assert_eq!(read_content(&run), Some(content));
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(req.object.as_deref(), Some(target.as_str()));
    assert_eq!(
        req.object_requested, None,
        "asked and decided agree, so the divergence field stays absent — its presence \
         is the anomaly signal and must not be diluted by the ordinary case"
    );
    let records = emit.records();
    assert_eq!(
        mutation_of(&req).operation,
        Some(maknae_audit_append::MutationOperation::Read)
    );
    let progress = records
        .iter()
        .filter_map(|r| r.mutation.as_ref())
        .find(|m| m.phase == maknae_audit_append::MutationPhase::Progress)
        .expect("a progress record");
    assert_eq!(
        progress.effects,
        vec![maknae_audit_append::MutationEffectRecord {
            path: target.clone(),
            effect: maknae_audit_append::MutationEffectKind::ReadFile,
            length: Some(content.len() as u64),
            range: Some(maknae_audit_append::ByteRangeAudit {
                start: 0,
                end: content.len() as u64
            }),
            lines: Some(maknae_audit_append::LineSpanAudit {
                first: 1,
                last: 1,
                complete_last: true,
            }),
        }]
    );
    let last = mutation_of(records.last().unwrap());
    assert_eq!(
        last.status,
        maknae_audit_append::MutationStatus::ReportedSuccess
    );
    assert_eq!(
        last.origin,
        maknae_audit_append::MutationOrigin::ClientReported
    );
}

// ---------------------------------------------------------------------------
// 8-11. Aliases refused; the anchor boundary; oversize.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_symlink_alias_of_a_denied_file_is_refused() {
    let fx = Fixture::new("symlink");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_sensitive(SHIPPED_SENSITIVE);
    std::fs::create_dir_all(fx.dir.join(".ssh")).unwrap();
    std::fs::write(fx.dir.join(".ssh/id_rsa"), b"SECRET").unwrap();
    std::os::unix::fs::symlink(fx.dir.join(".ssh/id_rsa"), fx.dir.join("innocent")).unwrap();
    let target = fx.dir.join("innocent").to_string_lossy().into_owned();

    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let frame = read_attempt(
        &fx.dir,
        composed(&fx, "UNCLASSIFIED"),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await
    .first
    .expect("refusal frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("symlink alias must refuse: {other:?}"),
    }
    let needle = b"SECRET";
    assert!(!frame.windows(needle.len()).any(|w| w == needle));
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    // CHANGED BY ADR-0009 decision 6, and this is the improvement: the refusal is no
    // longer a blanket structural "symlink refused" that never consulted policy. The
    // subject's descriptor resolves to the real object, the kernel reports THAT path,
    // and the shipped sensitive.yaml matches it by name. The alias is defeated by the rule
    // it was trying to dodge — which also means a LEGITIMATE in-home symlink now
    // works, the deliberate loosening ADR-0009 D6 records.
    assert!(
        req.outcome.reason.contains(".ssh"),
        "the shipped list must match the RESOLVED path, not the alias: {}",
        req.outcome.reason
    );

    // The trail must be reconstructable: a reviewer has to see BOTH what the client
    // asked for and what was actually decided, because ADR-0009 D6 makes them able to
    // differ by design. `object` is the DECIDED path; `object_requested` appears only
    // when it diverges -- so its PRESENCE is itself the signal that a client named one
    // object and a different one was evaluated.
    let resolved = fx.dir.join(".ssh/id_rsa").to_string_lossy().into_owned();
    assert_eq!(
        req.object.as_deref(),
        Some(resolved.as_str()),
        "object is the path the decision was made on"
    );
    assert_eq!(
        req.object_requested.as_deref(),
        Some(target.as_str()),
        "object_requested is what the client asked for, recorded because it differs"
    );
}

#[tokio::test]
async fn a_second_hard_link_is_refused_before_the_decision() {
    let fx = Fixture::new("hardlink");
    fx.write_policy(SHIPPED_POLICY);
    std::fs::create_dir_all(fx.dir.join(".ssh")).unwrap();
    std::fs::write(fx.dir.join(".ssh/id_rsa"), b"SECRET").unwrap();
    std::fs::set_permissions(
        fx.dir.join(".ssh/id_rsa"),
        // Other-readable. Historically this kept the PEP's mode check out of the way
        // so ONLY nlink could refuse; under ADR-0009 `delegated_plan` sets the
        // target's `owner`/`mode_mask` to `None`, so mode is never evaluated here
        // and the line is now belt-and-braces (noted 2026-09-04, #216).
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::hard_link(fx.dir.join(".ssh/id_rsa"), fx.dir.join("innocent")).unwrap();
    let target = fx.dir.join("innocent").to_string_lossy().into_owned();
    // The subject CAN open the alias, so a descriptor IS delegated below and the
    // `read evidence` refusal that follows is not "no descriptor arrived".
    assert_eq!(
        std::fs::read(&target).expect("the subject can open the hard-link alias"),
        b"SECRET"
    );

    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let frame = read_attempt(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await
    .first
    .expect("refusal frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("hardlink alias must refuse (nlink_exactly_one): {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    // `nlink_exactly_one` is checked while VERIFYING the delegated descriptor, at
    // attempt preparation, before the decision.
    assert!(
        req.outcome.reason.contains("read evidence refused")
            && !req.outcome.reason.contains("descriptor missing"),
        "the refusal is the descriptor's verification: {}",
        req.outcome.reason
    );
}

/// ADR-0034: the home's own mode is no longer a proof the read needs. The object's
/// single link and its kernel-reported path are.
#[tokio::test]
async fn a_group_writable_home_does_not_refuse_a_read() {
    let fx = Fixture::new("grpwrite");
    fx.write_policy(SHIPPED_POLICY);
    std::fs::write(fx.dir.join("notes.txt"), b"x").unwrap();
    let target = fx.dir.join("notes.txt");
    let authorizer = fx.authorizer();
    std::fs::set_permissions(&fx.dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    let emit = RecEmit::new();
    let run = read_attempt(
        &fx.dir,
        authorizer,
        emit.clone(),
        nix::unistd::geteuid().as_raw(),
        read_verb(&target),
        Duration::from_secs(5),
        &target,
    )
    .await;
    std::fs::set_permissions(&fx.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        read_content(&run),
        Some(&b"x"[..]),
        "{:?}",
        request_record(&emit.records()).outcome
    );
}

#[tokio::test]
async fn an_unpaged_read_of_a_large_file_releases_the_first_page_after_a_real_permit() {
    let fx = Fixture::new("oversize");
    fx.write_policy(SHIPPED_POLICY);
    std::fs::write(fx.dir.join("big.bin"), vec![0u8; 70_000]).unwrap();
    std::fs::set_permissions(
        fx.dir.join("big.bin"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let target = fx.dir.join("big.bin").to_string_lossy().into_owned();

    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let run = read_page_attempt(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
        maknae_io::PageWindow {
            offset_line: 1,
            limit_lines: u32::MAX,
            column: 0,
        },
    )
    .await;
    let first = run.first.as_deref().expect("a grant frame");
    match maknae_proto::decode_response(first).unwrap().result {
        RespResult::Ok(Payload::MutationAttempt(grant)) => {
            assert_eq!(grant.limits.max_bytes, 65536)
        }
        other => panic!("a read is a permitted attempt with a byte limit: {other:?}"),
    }
    assert_eq!(run.finish, Some(maknae_proto::ReportedFinish::Success));
    assert_eq!(read_content(&run).map(<[u8]>::len), Some(65536));
    assert!(run.page.as_ref().unwrap().next.is_some());
    let records = emit.records();
    assert_eq!(request_record(&records).outcome.result, "permit");
    let progress = records
        .iter()
        .filter_map(|r| r.mutation.as_ref())
        .find(|m| m.phase == maknae_audit_append::MutationPhase::Progress)
        .expect("a progress record");
    assert_eq!(
        progress.effects[0].range,
        Some(maknae_audit_append::ByteRangeAudit {
            start: 0,
            end: 65536
        })
    );
    let intent = records
        .iter()
        .filter_map(|r| r.mutation.as_ref())
        .find(|m| m.phase == maknae_audit_append::MutationPhase::Intent)
        .expect("an intent record");
    assert_eq!(intent.requested_page, None);
}

// ---------------------------------------------------------------------------
// 12 (proto-owned), 13-16: withheld frame; timeout two-sided; outside-root;
// hostile obligation. Plus the pre-gate.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_failed_deny_record_append_withholds_the_error_frame() {
    let fx = Fixture::new("withhold");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_USER); // whoami under user → deny path
    let emit = FailNthEmit::new(2); // admission (1) succeeds; the deny record (2) fails
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::Whoami,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        frame.is_none(),
        "no frame may leave without a durable record of the decision"
    );
    let recs = emit.records();
    assert_eq!(
        recs.len(),
        2,
        "admission + the offered-but-failed deny record"
    );
    assert_eq!(recs[1].event, "request");
}

#[tokio::test]
async fn decide_timeout_denies_and_a_fast_decide_is_served() {
    let fx = Fixture::new("timeout");
    // (a) sleeps past the bound → deny with the timeout reason.
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(SleepAuthorizer(Duration::from_millis(300))),
        emit.clone(),
        0,
        maknae_proto::Verb::Ping,
        Duration::from_millis(100),
    )
    .await
    .expect("timeout deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("elapsed decide must deny: {other:?}"),
    }
    assert!(
        request_record(&emit.records())
            .outcome
            .reason
            .contains("timed out"),
        "the timeout reason is in the trail"
    );

    // (b) sleeps UNDER a generous bound → permitted and served (proves the
    // parameter is honored — a zero/too-small binding would fail this side).
    let emit2 = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(SleepAuthorizer(Duration::from_millis(100))),
        emit2,
        0,
        maknae_proto::Verb::Ping,
        Duration::from_millis(500),
    )
    .await
    .expect("fast decide is served");
    assert!(matches!(
        maknae_proto::decode_response(&frame).unwrap().result,
        RespResult::Ok(Payload::Pong)
    ));
}

#[tokio::test]
async fn four_concurrent_healthy_decisions_do_not_trip_the_breaker() {
    let fx = Fixture::new("healthy_concurrent");
    let authorizer = Arc::new(SleepAuthorizer(Duration::from_millis(100)));
    let timeout = Duration::from_secs(5);

    let emit1 = RecEmit::new();
    let emit2 = RecEmit::new();
    let emit3 = RecEmit::new();
    let emit4 = RecEmit::new();

    let (one, two, three, four) = tokio::join!(
        drive(
            &fx.dir,
            authorizer.clone(),
            emit1.clone(),
            0,
            maknae_proto::Verb::Ping,
            timeout
        ),
        drive(
            &fx.dir,
            authorizer.clone(),
            emit2.clone(),
            0,
            maknae_proto::Verb::Ping,
            timeout
        ),
        drive(
            &fx.dir,
            authorizer.clone(),
            emit3.clone(),
            0,
            maknae_proto::Verb::Ping,
            timeout
        ),
        drive(
            &fx.dir,
            authorizer,
            emit4.clone(),
            0,
            maknae_proto::Verb::Ping,
            timeout
        ),
    );

    for (frame, emit) in [
        (one, emit1.as_ref()),
        (two, emit2.as_ref()),
        (three, emit3.as_ref()),
        (four, emit4.as_ref()),
    ] {
        let frame = frame.expect("healthy concurrent decide should be served");
        assert!(matches!(
            maknae_proto::decode_response(&frame).unwrap().result,
            RespResult::Ok(Payload::Pong)
        ));
        assert_eq!(request_record(&emit.records()).outcome.result, "permit");
    }
}

#[tokio::test]
async fn the_connection_future_is_a_pointer_on_the_callers_stack() {
    let (_client, server) = tokio::io::duplex(64);
    let authorizer = Arc::new(AlwaysPermit);
    let served = maknae_kernel::handle(
        server,
        None,
        maknae_kernel::SessionRecord::for_test(0, None).into(),
        maknae_kernel::FactsGate::allow_as(None, None),
        RecEmit::new(),
        maknae_config::transport_from_section(None).unwrap(),
        serde_json::json!({}),
        authorizer,
        Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        Arc::new("always-permit".to_string()),
        Arc::new("US".to_string()),
        Arc::new("ml-dsa-87".to_string()),
        Arc::new(None),
        maknae_kernel::unavailable_egress(),
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        common::no_baseline(),
        common::conversations(),
        maknae_kernel::AgentAdmission::none(),
    );
    let size = std::mem::size_of_val(&served);
    assert!(
        size <= std::mem::size_of::<usize>(),
        "the connection future is {size} bytes on its caller's stack; keep it boxed at its \
         boundary (`Box::pin` in `handle_with_attempt_caps`)"
    );
}

#[tokio::test]
async fn a_permit_outside_the_home_is_served() {
    let fx = Fixture::new("outside");
    let outside_dir =
        std::env::temp_dir().join(format!("enforce_offhome_obj_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&outside_dir);
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_dir = outside_dir
        .canonicalize()
        .expect("canonicalize the outside dir");
    let outside = outside_dir.join("obj");
    std::fs::write(&outside, b"outside the requester's home").unwrap();
    fx.write_policy(&format!(
        "schema_version: 1\npermissions:\n  allow:\n    - \"Read({}/**)\"\n  deny: []\n",
        outside_dir.display()
    ));
    let emit = RecEmit::new();
    let run = read_attempt(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        nix::unistd::geteuid().as_raw(),
        read_verb(&outside),
        Duration::from_secs(5),
        &outside,
    )
    .await;
    assert_eq!(
        read_content(&run),
        Some(&b"outside the requester's home"[..]),
        "{:?}",
        request_record(&emit.records()).outcome
    );
    assert_eq!(
        request_record(&emit.records()).outcome.reason,
        READ_PERMIT_REASON
    );
    let _ = std::fs::remove_dir_all(&outside_dir);
}

#[tokio::test]
async fn an_unhonorable_obligation_fails_closed() {
    let fx = Fixture::new("oblig");
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(HostileObligation),
        emit.clone(),
        0,
        maknae_proto::Verb::Ping,
        Duration::from_secs(5),
    )
    .await
    .expect("deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("unknown obligation must deny: {other:?}"),
    }
    let records = emit.records();
    let record = request_record(&records);
    assert!(
        record
            .outcome
            .reason
            .contains("unhonorable obligation: exfil"),
        "the obligation id is in the trail"
    );
    assert_eq!(
        record.rule, None,
        "a deny written in place of a permit that was never acted on cites no rule"
    );
}

#[tokio::test]
async fn a_malformed_read_path_is_bad_request_before_the_pdp() {
    let fx = Fixture::new("pregate");
    fx.write_policy(SHIPPED_POLICY);
    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let evasive = format!("{}/../{}", fx.dir.display(), ".ssh/id_rsa");
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: evasive,
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
    )
    .await
    .expect("BadRequest frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::BadRequest);
            assert_eq!(e.message, "malformed path");
        }
        other => panic!("dot segments are the malformed-request class: {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert!(req.outcome.reason.contains("pre-gate"));
}

// ---- #67: the NOOP contract, end to end ----------------------------------
// The path this PR exists to introduce. `run.rs` is T3 and mutation-excluded,
// so without these three tests the ordering claim cannot go red at all.

/// THE security property of the NOOP contract: a subject not entitled to a term
/// must receive `Unauthorized` and learn NOTHING about whether it is built.
/// Short-circuiting to `NotImplemented` ahead of the decision would let any
/// caller enumerate the whole verb surface for free.
#[tokio::test]
async fn an_unentitled_caller_gets_unauthorized_never_notimplemented() {
    let fx = Fixture::new("noop-unauth");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_USER); // root -> user: no management grant
    for verb in [
        maknae_proto::Verb::AdminStatus,
        maknae_proto::Verb::SessionNew {
            cwd: "/work".into(),
            sensitive: vec![],
            bindings: Vec::new(),
            forges: Vec::new(),
        },
        maknae_proto::Verb::SessionList { cursor: None },
        maknae_proto::Verb::SessionClose {
            conversation: maknae_proto::ConversationId::parse(&"a".repeat(32)).unwrap(),
        },
        maknae_proto::Verb::SessionDelete {
            conversation: maknae_proto::ConversationId::parse(&"a".repeat(32)).unwrap(),
        },
        maknae_proto::Verb::FsWrite {
            path: "/home/test/x".into(),
            content_length: 0,
            mode: maknae_proto::WriteMode::Existing,
            conversation: None,
        },
    ] {
        let emit = RecEmit::new();
        let frame = drive(
            &fx.dir,
            fx.authorizer(),
            emit,
            0,
            verb.clone(),
            Duration::from_secs(5),
        )
        .await
        .expect("a frame");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => {
                assert_eq!(
                    e.code,
                    ProtoErrCode::Unauthorized,
                    "{verb:?} must deny without leaking implementation state"
                );
                assert_eq!(e.message, "not authorized", "no note may reach the wire");
            }
            other => panic!("expected Unauthorized for {verb:?}, got {other:?}"),
        }
    }
}

/// The transport a status test drives with, DELIBERATELY NON-DEFAULT.
///
/// Asserting `listener` against `transport_from_section(None)` -- the default
/// -- could not separate "reads `cfg.socket_path`" from a hardcoded literal:
/// expected and actual were the same string. Replacing both `listener` and
/// `authz_backend` with literals left the entire kernel suite GREEN, and
/// `run.rs` is in `exclude_globs`, so cargo-mutants never generated the
/// mutant either. A distinguishing input is the only thing that closes it.
fn nondefault_transport() -> maknae_config::TransportConfig {
    let mut t = maknae_config::transport_from_section(None).unwrap();
    t.socket_path = "/tmp/maknae-status-probe.sock".into();
    t
}

/// `admin.status` end to end: a real grant, a real verdict, real posture.
///
/// Every field is asserted, not just the variant. `authz_backend` is the one
/// worth naming: it is asked of the PDP rather than hardcoded, so with the
/// classification library present it reports that backend instead — an
/// operator debugging a verdict needs to know WHICH decider produced it.
#[tokio::test]
async fn a_granted_status_reports_real_posture_from_the_real_pdp() {
    let fx = Fixture::new("status-grant");
    fx.write_policy(
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.status\"]\n",
    );
    fx.write_bindings(
        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  user: [\"no-such-user-maknae-496\"]\n  adversary: [\"daemon\"]\n",
    );
    // The classification system is DERIVED from a real `boot()` of a config that
    // declares the NON-default one (ADR-0022): `policy: aus` with a PSPF ceiling.
    // A literal `"US"` here matched the production default and could not tell
    // "read from boot" apart from "hardcoded" (critical-review round 1, C1) --
    // the same distinguishing-input rule `nondefault_transport()` follows.
    let cfg = fx.dir.join("maknae.yaml");
    std::fs::write(
        &cfg,
        "core:\n  handling:\n    ceiling:\n      classification: protected\n      sci: false\n      releasable_to: []\n      cui_permitted: false\n      cui_categories_permitted: []\n      dissemination_permitted: [\"Distribution Statement A\"]\n    accreditation_ref: null\n    policy: aus\ndeployment:\n  mode: linux-host\nproxy:\n  max_identities: 64\n  max_identities_per_subject: 64\n",
    )
    .unwrap();
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
    let booted = maknae_kernel::boot_as_owner(&fx.dir).expect("the AUS fixture boots");
    assert_eq!(booted.ceiling().classification.name, "PROTECTED");
    let emit = RecEmit::new();
    let authorizer = fx.authorizer();
    let pending_hash_status = {
        let status = published_status(&authorizer, 41, "advanced");
        status.sync.set_counts(maknae_kernel::sync::SyncCounts {
            unsynced: 1,
            conflicts: 0,
        });
        let pending = maknae_kernel::baseline::pending(
            &Default::default(),
            &Err(maknae_kernel::baseline::InvalidFile {
                cause: "a cause the status never carries".into(),
                proposed: None,
            }),
        )
        .expect("an invalid file is a pending set");
        let hash = pending.hash.clone();
        status
            .baseline
            .publish(maknae_kernel::baseline::BaselineState {
                accepted: Default::default(),
                pending: Some(pending),
            });
        (status, hash)
    };
    let frame = drive_with(
        Some(&fx.dir),
        Arc::clone(&authorizer),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(Default::default()),
        nondefault_transport(),
        Arc::new(booted.classification_policy_name().to_string()),
        Arc::new(Some(pending_hash_status.0)),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::Status(s)) => {
            assert_eq!(s.protocol_version, maknae_proto::PROTOCOL_VERSION);
            assert_eq!(s.authz_backend, "maknae-authz-basic");
            assert_eq!(
                s.classification_policy, "AUS",
                "the system NAME boot selected from `core.handling.policy` -- the \
                 registry's canonical spelling, not the operator's `aus`"
            );
            // EXACT, like its siblings. This was the one field where any
            // non-empty string passed; the test crate is `maknae-kernel`, the
            // same package whose CARGO_PKG_VERSION `run.rs` expands, so the
            // distinguishing assertion is free.
            assert_eq!(s.version, env!("CARGO_PKG_VERSION"));
            assert_eq!(s.plane_key.as_deref(), Some("ml-dsa-87"));
            assert_eq!(s.kernel_graph_revision, Some(41));
            assert_eq!(s.kernel_graph_anchor.as_deref(), Some("advanced"));
            assert_eq!(
                s.identity_problem_counts,
                ["unresolved=1"],
                "#496: counts by kind, never the name"
            );
            assert_eq!(s.baseline_pending, ["baseline: 1 pending (invalid)"]);
            assert_eq!(s.identity_sync, ["unsynced=1", "conflict=0"]);
            assert_eq!(s.containment, ["subjects=1", "kernel_refused=0"]);
            for line in &s.identity_sync {
                let count = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
                let shaped = match line.split_once('=') {
                    Some(("unsynced" | "conflict", v)) => count(v),
                    _ => line == "file=lost" || line == "mirror=stale",
                };
                assert!(shaped, "a count or a flag, never a name: {line:?}");
            }
            assert!(!format!("{s:?}").contains(&pending_hash_status.1[..12]));
            // The VALUE, not merely non-empty: wiring `listener` to any other
            // non-empty config string -- the audit path, the plane socket --
            // passed the emptiness check.
            assert_eq!(
                s.listener,
                nondefault_transport().socket_path.display().to_string(),
                "listener must be READ from the running config -- a default-valued \
                 expectation could not tell that apart from a hardcoded literal"
            );
        }
        other => panic!("expected a Status payload, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.action, "admin.status");
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(req.outcome.posture, "authorized");
    let rule = req.rule.as_ref().expect("the permit cites its grant");
    assert!(rule.section.ends_with("authz.yaml#roles.admin"), "{rule:?}");
    assert_eq!(rule.key, "rule:roles.admin:allow:0", "{rule:?}");
}

/// `authz_backend` is ASKED OF THE PDP. A backend that does not name itself
/// reports `unknown`, and this is the input that proves the field is not the
/// `-basic` literal: `AlwaysPermit` does not implement `backend_name`, so it takes the
/// seam default. Two tests, two backends, two different expected strings --
/// which is what "asked, not hardcoded" actually requires.
/// The standing links' counts ride `admin.status`; a kernel that has linked nothing yet
/// reports zero of each and its own channel up.
#[tokio::test]
async fn status_reports_the_control_counts() {
    let fx = Fixture::new("status-control");
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(AlwaysPermit),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::Status(s)) => {
            assert_eq!(s.control, ["members=0", "lost=0", "kernel_channel=ok"])
        }
        other => panic!("expected a Status payload, got {other:?}"),
    }
}

#[tokio::test]
async fn status_reports_the_backend_that_actually_decided() {
    let fx = Fixture::new("status-unknown-backend");
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(AlwaysPermit),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::Status(s)) => assert_eq!(
            s.authz_backend, "unknown",
            "a backend taking the seam default must report `unknown`, not the \
             name of some other backend"
        ),
        other => panic!("expected a Status payload, got {other:?}"),
    }
}

/// A backend that PANICS in `backend_name()` is contained, on the production
/// path. The kernel calls it INLINE on the async worker -- unlike `subjects`,
/// which `spawn_blocking` would backstop -- so without the guard the panic
/// unwinds through `handle()` AFTER the audit record already said
/// permit/authorized, and the caller gets a dropped connection instead of a
/// response. `run.rs` is mutation-excluded, so nothing else would catch a
/// revert to the raw call.
#[tokio::test]
async fn a_panicking_backend_name_is_contained_on_the_production_path() {
    let fx = Fixture::new("status-panicking-name");
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(PanickingName),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame, not a dropped connection");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::Status(s)) => assert_eq!(
            s.authz_backend, "unknown",
            "a panicking name must fail closed to `unknown`, not escape"
        ),
        other => panic!("expected a Status payload, got {other:?}"),
    }
}

/// `admin.subject.list` reports what the policy file binds, end to end. That the
/// answer follows a reload is owned by `wrapper_subjects_delegate_and_follow_the_snapshot`
/// in `maknae-authz-basic`.
#[tokio::test]
async fn a_granted_subject_list_reports_the_policy_file_bindings() {
    let fx = Fixture::new("subjlist-grant");
    fx.write_policy(
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.subject.list\"]\n",
    );
    fx.write_bindings(BINDINGS_ROOT_ADMIN_AND_A_GHOST);
    let emit = RecEmit::new();
    let authorizer = fx.authorizer();
    let frame = drive_with(
        Some(&fx.dir),
        Arc::clone(&authorizer),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminSubjectList,
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(Default::default()),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new("US".to_string()),
        Arc::new(Some(published_status(&authorizer, 1, "seeded"))),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::SubjectList(b)) => {
            assert_eq!(
                b,
                [
                    maknae_proto::RoleBindingView {
                        role: "admin".into(),
                        members: vec!["uid:0".into()],
                        uid: Some(0),
                        label: "root (uid 0)".into(),
                        state: "bound admin".into(),
                        agent: None,
                        principal: false,
                    },
                    maknae_proto::RoleBindingView {
                        role: "user".into(),
                        members: vec![],
                        uid: None,
                        label: "no-such-user-maknae-496 (no account)".into(),
                        state: "unresolved (no account)".into(),
                        agent: None,
                        principal: false,
                    },
                ],
                "root resolves to uid 0 and is reported by uid; the name with no \
                 account is listed beside it, holding nothing"
            );
        }
        other => panic!("expected a SubjectList payload, got {other:?}"),
    }
    assert_eq!(request_record(&emit.records()).outcome.result, "permit");
}

/// A backend that CANNOT enumerate yields an explicit refusal, never an empty
/// list. This is the enforcement site of the claim the whole binding fix was
/// written to protect, and until now nothing tested it.
///
/// `AlwaysPermit` does not implement `subjects()`, so it takes the seam
/// default of `None` -- exactly what a backend that cannot enumerate returns,
/// and what bindings absent (no `bindings:` key in `bindings.yaml`) produces through
/// `-basic`. Replacing the kernel's `None` arm with
/// `Payload::SubjectList(vec![])` left every other test on this branch green,
/// and would tell an operator "nobody is bound" while the default-role
/// fallback was live.
#[tokio::test]
async fn a_backend_that_cannot_enumerate_refuses_rather_than_claiming_empty() {
    let fx = Fixture::new("subjlist-unavailable");
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(AlwaysPermit),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminSubjectList,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::Internal),
        RespResult::Ok(maknae_proto::Payload::SubjectList(b)) => panic!(
            "an inability to enumerate must NOT render as a binding list -- \
             an empty list is the claim `nobody is bound`, got {b:?}"
        ),
        other => panic!("expected an explicit refusal, got {other:?}"),
    }
    // And the TRAIL must not claim the disclosure happened. The pre-dispatch
    // record says permit/authorized; a second record corrects the posture.
    let last = emit.records().last().cloned().expect("a record");
    assert_eq!(last.outcome.result, "deny");
    assert_eq!(
        last.outcome.posture, "unavailable",
        "a Permit-then-not-performed must never read as a completed action"
    );
    // And the SPECIFIC condition, not just the category. Five paths reach the
    // refusal and only this one is benign -- an auditor must be able to tell
    // "this backend does not enumerate" (the shipped default's permanent
    // state) from "the policy filesystem is wedged" (an incident).
    assert!(
        last.outcome.reason.contains("does not enumerate"),
        "the reason must name WHICH refusal: {:?}",
        last.outcome.reason
    );
}

#[tokio::test]
async fn the_corrective_subject_list_record_keeps_the_permits_rule() {
    let fx = Fixture::new("subjlist-uncited");
    let emit = RecEmit::new();
    drive(
        &fx.dir,
        Arc::new(CitingPermit),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminSubjectList,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    let records = emit.records();
    let [.., permit, corrective] = records.as_slice() else {
        panic!("expected the permit and its correction, got {records:?}")
    };
    assert_eq!(
        (
            permit.outcome.result.as_str(),
            corrective.outcome.posture.as_str()
        ),
        ("permit", "unavailable")
    );
    assert_eq!(
        permit.rule.as_ref().map(|r| r.key.as_str()),
        Some("rule:roles.admin:allow:0")
    );
    assert_eq!(
        corrective.rule, permit.rule,
        "the result of a permitted action cites the rule that permitted it"
    );
}

/// Neither new term discloses without a grant. The authorization decision is
/// the gate, not the dispatch.
#[tokio::test]
async fn the_new_terms_disclose_nothing_without_a_grant() {
    for (tag, verb) in [
        ("status-nogrant", maknae_proto::Verb::AdminStatus),
        ("subjlist-nogrant", maknae_proto::Verb::AdminSubjectList),
    ] {
        let fx = Fixture::new(tag);
        fx.write_policy(EMPTY_AUTHZ);
        fx.write_bindings(BINDINGS_ROOT_ADMIN); // admin binding, no `roles:` key
        let emit = RecEmit::new();
        let frame = drive(
            &fx.dir,
            fx.authorizer(),
            emit.clone(),
            0,
            verb.clone(),
            Duration::from_secs(5),
        )
        .await
        .expect("a frame");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => {
                assert_eq!(e.code, ProtoErrCode::Unauthorized, "{verb:?}");
                assert_eq!(e.message, "not authorized", "no note may reach the wire");
            }
            other => panic!("{verb:?} disclosed without a grant: {other:?}"),
        }
        assert_eq!(request_record(&emit.records()).outcome.result, "deny");
    }
}

/// The shipped `authz.yaml` grants the enrolled principal (bindings absent: the
/// admin) exactly status, subject listing and the two baseline terms (#490).
#[tokio::test]
async fn the_shipped_policy_grants_the_principal_its_four_admin_terms_and_no_other_subject() {
    let me = nix::unistd::geteuid().as_raw();
    let hash = "a".repeat(64);
    let granted = [
        maknae_proto::Verb::AdminStatus,
        maknae_proto::Verb::AdminSubjectList,
        maknae_proto::Verb::AdminBaselineShow,
        maknae_proto::Verb::AdminBaselineAccept { hash: hash.clone() },
    ];
    for (i, verb) in granted.iter().enumerate() {
        for uid in [me, me.wrapping_add(7919)] {
            let fx = Fixture::new(&format!("shipped-admin-{i}-{uid}"));
            fx.write_policy(SHIPPED_POLICY);
            let emit = RecEmit::new();
            let frame = drive(
                &fx.dir,
                fx.authorizer(),
                emit.clone(),
                uid,
                verb.clone(),
                Duration::from_secs(5),
            )
            .await
            .expect("a frame");
            let result = maknae_proto::decode_response(&frame).unwrap().result;
            let first = request_record(&emit.records()).outcome.result.clone();
            if uid != me {
                assert!(
                    matches!(&result, RespResult::Err(e) if e.code == ProtoErrCode::Unauthorized),
                    "{verb:?} uid {uid}: {result:?}"
                );
                assert_eq!(first, "deny", "{verb:?} uid {uid}");
                continue;
            }
            assert_eq!(first, "permit", "{verb:?}");
            match (verb, &result) {
                (
                    maknae_proto::Verb::AdminStatus,
                    RespResult::Ok(maknae_proto::Payload::Status(s)),
                ) => {
                    assert!(s.baseline_pending.is_empty());
                }
                (maknae_proto::Verb::AdminSubjectList, RespResult::Err(e)) => {
                    assert_eq!(
                        e.code,
                        ProtoErrCode::Internal,
                        "no bindings file: cannot enumerate"
                    );
                }
                (
                    maknae_proto::Verb::AdminBaselineShow
                    | maknae_proto::Verb::AdminBaselineAccept { .. },
                    RespResult::Err(e),
                ) => {
                    let message = match verb {
                        maknae_proto::Verb::AdminBaselineShow => "baseline show unavailable",
                        _ => "no baseline service",
                    };
                    assert_eq!(
                        (e.code.clone(), e.message.as_str()),
                        (ProtoErrCode::Internal, message)
                    );
                    let records = emit.records();
                    let last = records.last().unwrap();
                    assert_eq!(
                        (last.outcome.result.as_str(), last.outcome.posture.as_str()),
                        ("deny", "unavailable")
                    );
                    assert!(
                        !format!("{records:?}").contains(&hash),
                        "the operand is never recorded"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    }
    let fx = Fixture::new("shipped-admin-configshow");
    fx.write_policy(SHIPPED_POLICY);
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me,
        maknae_proto::Verb::AdminConfigShow,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    assert!(matches!(
        maknae_proto::decode_response(&frame).unwrap().result,
        RespResult::Err(e) if e.code == ProtoErrCode::Unauthorized
    ));
}

/// The shipped `authz.yaml` grants the principal the two notice terms (#775), and no
/// other subject; an empty queue lists nothing and an acknowledgement clears nothing.
#[tokio::test]
async fn the_shipped_policy_grants_the_principal_the_notice_terms_and_no_other_subject() {
    let me = nix::unistd::geteuid().as_raw();
    let verbs = [
        maknae_proto::Verb::AdminNoticeList {
            kind: maknae_proto::NoticeKind::Stop,
            after: None,
        },
        maknae_proto::Verb::AdminNoticeList {
            kind: maknae_proto::NoticeKind::Incident,
            after: None,
        },
        maknae_proto::Verb::AdminNoticeAcknowledge { id: 1 },
    ];
    for (i, verb) in verbs.iter().enumerate() {
        for uid in [me, me.wrapping_add(7919)] {
            let fx = Fixture::new(&format!("shipped-notice-{i}-{uid}"));
            fx.write_policy(SHIPPED_POLICY);
            let emit = RecEmit::new();
            let frame = drive(
                &fx.dir,
                fx.authorizer(),
                emit.clone(),
                uid,
                verb.clone(),
                Duration::from_secs(5),
            )
            .await
            .expect("a frame");
            let result = maknae_proto::decode_response(&frame).unwrap().result;
            let first = request_record(&emit.records()).outcome.result.clone();
            if uid != me {
                assert!(
                    matches!(&result, RespResult::Err(e) if e.code == ProtoErrCode::Unauthorized),
                    "{verb:?} uid {uid}: {result:?}"
                );
                assert_eq!(first, "deny", "{verb:?} uid {uid}");
                continue;
            }
            assert_eq!(first, "permit", "{verb:?}");
            match (verb, &result) {
                (
                    maknae_proto::Verb::AdminNoticeList {
                        kind: maknae_proto::NoticeKind::Stop,
                        ..
                    },
                    RespResult::Ok(maknae_proto::Payload::Notices(page)),
                ) => assert_eq!((page.entries.len(), page.next), (0, None)),
                (
                    maknae_proto::Verb::AdminNoticeList {
                        kind: maknae_proto::NoticeKind::Incident,
                        ..
                    },
                    RespResult::Ok(maknae_proto::Payload::Incidents(page)),
                ) => assert_eq!((page.entries.len(), page.next), (0, None)),
                (
                    maknae_proto::Verb::AdminNoticeAcknowledge { id },
                    RespResult::Ok(maknae_proto::Payload::NoticeAcknowledged(a)),
                ) => assert_eq!((a.id, a.was), (*id, None)),
                other => panic!("{other:?}"),
            }
        }
    }
}

/// An oversized `ConfigView` is refused EXPLICITLY, not written oversized.
///
/// `ConfigView` is the only payload on that arm whose size scales with input --
/// one entry per config leaf. Without a bound the daemon writes a frame the
/// client's own reply cap then refuses as a framing
/// `Oversize`: an authorized request failing with an undiagnosable transport
/// error, after its audit record already said "permit / authorized". The read
/// PEP's stance applies unchanged -- a PERMIT whose delivery is refused is
/// refused explicitly.
///
/// Raised independently by an external reviewer after three internal rounds had
/// flagged it and it was deferred each time.
#[tokio::test]
async fn an_oversized_config_view_is_refused_explicitly_not_written_oversized() {
    let fx = Fixture::new("cfgshow-toolarge");
    fx.write_policy(
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.config.show\"]\n",
    );
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    // Enough leaves to exceed the default frame cap. Values are already
    // redacted; it is the KEY COUNT that grows the frame.
    let mut section = std::collections::BTreeMap::new();
    for i in 0..20_000 {
        section.insert(format!("key_{i:06}"), maknae_config::MASK.to_string());
    }
    let mut view = maknae_kernel::ConfigView::new();
    view.insert("vault".to_string(), section);

    let emit = RecEmit::new();
    let frame = drive_with(
        Some(&fx.dir),
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminConfigShow,
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(view),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
    )
    .await
    .expect("a frame");

    assert!(
        frame.len() <= maknae_proto::CONTROL_RESPONSE_MAX,
        "the daemon must not emit a frame its own client cannot read: {} bytes",
        frame.len()
    );
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::TooLarge),
        other => panic!("expected an explicit TooLarge refusal, got {other:?}"),
    }
    // And the TRAIL must not claim the disclosure happened. The pre-dispatch
    // record says permit/authorized; a corrective record carries the real
    // posture. `permit` is retained -- the DECISION was a permit; only the
    // delivery was refused.
    let records = emit.records();
    let [.., permit, last] = records.as_slice() else {
        panic!("expected the permit and its correction, got {records:?}")
    };
    assert_eq!(last.outcome.result, "permit");
    assert_eq!(
        last.outcome.posture, "refused-oversize",
        "a Permit-then-not-delivered must never read as a completed action"
    );
    assert!(permit.rule.is_some(), "{permit:?}");
    assert_eq!(last.rule, permit.rule);
}

/// `admin.config.show` end to end: a real `roles:` grant, a real PDP verdict,
/// and a real redacted disclosure on the wire (#162 Phase 2).
///
/// The secret is planted in the view the daemon holds and asserted ABSENT from
/// the response bytes, not merely from the decoded payload -- a redaction that
/// holds after decoding but leaks in the frame is not a redaction.
#[tokio::test]
async fn a_granted_config_show_discloses_the_redacted_view_and_nothing_else() {
    let fx = Fixture::new("cfgshow-grant");
    fx.write_policy(
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.config.show\"]\n",
    );
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    // The view is produced by the REAL redaction over a REAL Document holding a
    // REAL secret -- not hand-written to look redacted.
    //
    // The earlier version of this test built the masked view itself and then
    // asserted the secret was absent from the frame. The secret was never in
    // the input, so no mutation of the redaction rule, the boot wiring, or the
    // wire could make that assertion fail. It proved the author could type
    // maknae_config::MASK. Now `disclosable_view` runs, and widening DISCLOSABLE or
    // inverting render's allowlist check turns this red.
    let doc = maknae_config::Document::from_sections_for_test(vec![(
        "vault".to_string(),
        maknae_config::Value::Map(vec![
            (
                "addr".to_string(),
                maknae_config::Value::Str("https://vault.example:8200".into()),
            ),
            (
                "root_token".to_string(),
                maknae_config::Value::Str("hvs.THE-SECRET".into()),
            ),
        ]),
    )]);
    let view = doc.disclosable_view();
    assert_eq!(
        view["vault"]["root_token"],
        maknae_config::MASK,
        "precondition: the redaction masked it before the wire ever saw it"
    );

    let emit = RecEmit::new();
    let frame = drive_with(
        Some(&fx.dir),
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminConfigShow,
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(view),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
    )
    .await
    .expect("a frame");

    assert!(
        !String::from_utf8_lossy(&frame).contains("hvs."),
        "no secret material may appear in the response FRAME -- the secret is \
         genuinely present in the source Document, so this can fail"
    );
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::ConfigView(v)) => {
            assert_eq!(v["vault"]["root_token"], maknae_config::MASK);
            assert!(v["vault"].contains_key("addr"), "shape is disclosed: {v:?}");
        }
        other => panic!("expected a ConfigView payload, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.action, "admin.config.show");
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(
        req.outcome.posture, "authorized",
        "the term has behaviour now; assert the posture it MUST have, not merely \
         one it must not -- `assert_ne` passes for any other string"
    );
}

/// Without the grant, nothing is disclosed. This is what makes the test above
/// mean something: the authorization decision, not the dispatch, is the gate.
#[tokio::test]
async fn config_show_without_a_grant_discloses_nothing() {
    let fx = Fixture::new("cfgshow-nogrant");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN); // admin binding, no `roles:` key
    let mut vault = std::collections::BTreeMap::new();
    vault.insert("addr".to_string(), maknae_config::MASK.to_string());
    let mut view = maknae_kernel::ConfigView::new();
    view.insert("vault".to_string(), vault);

    let emit = RecEmit::new();
    let frame = drive_with(
        Some(&fx.dir),
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminConfigShow,
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(view),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("an ungranted config.show must disclose NOTHING, got {other:?}"),
    }
    // NOTE: no "the section names are absent from the frame" assertion here.
    // One was written, and it could not fail: the deny path returns before the
    // `config_view` binding is ever reached, so no mutation of the redaction
    // rule, the allowlist or the view could turn it red. It read like a control
    // and was decoration. The two assertions that remain -- Unauthorized on the
    // wire, `deny` in the audit record -- are the real ones.
    assert_eq!(request_record(&emit.records()).outcome.result, "deny");
}

// RETIRED (#162 Phase 3): `a_roles_granted_term_permits_through_the_real_pdp_
// and_still_discloses_nothing` lived here. It drove a granted `admin.status`
// and asserted `NotImplemented` -- that the grant produced a real PDP verdict
// and disclosed nothing. Its second half is now deliberately false: the term
// is built and discloses posture.
//
// Deleted rather than rewritten, because its unique claim -- that a `roles:`
// grant crosses the seam to a real verdict -- is now made by three tests that
// assert the actual disclosure
// (`a_granted_status_reports_real_posture_from_the_real_pdp`,
// `a_granted_config_show_discloses_the_redacted_view_and_nothing_else`,
// `a_granted_subject_list_reports_the_policy_file_bindings`). Keeping it retargeted at an
// ungrantable term would have tested the NOOP path, which
// `a_permitted_unbuilt_term_is_audited_then_refused` already pins.

/// The same file WITHOUT the grant refuses. This is what makes the test above
/// mean something: without it, a permit that came from anywhere else in the
/// policy would read identically.
#[tokio::test]
async fn the_same_policy_without_the_grant_does_not_permit() {
    let fx = Fixture::new("roles-nogrant");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN); // admin binding, no `roles:` key
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        // The code that was OBSERVED, not merely "not NotImplemented" -- which
        // would also pass for Internal, Timeout, or any code added later.
        RespResult::Err(e) => {
            assert_eq!(
                e.code,
                ProtoErrCode::Unauthorized,
                "without a grant this must be refused by authz, never reach dispatch"
            );
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("expected an error, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
}

/// An explicit `deny:` refuses -- and the reason NAMES the term in the audit
/// trail while the WIRE receives only the static "not authorized". The new
/// deny reason must not leak to a caller: the same hazard `decide.rs` warns
/// about for the path operand, where the reason carries a filesystem path.
#[tokio::test]
async fn a_roles_denied_term_names_the_term_in_audit_but_not_on_the_wire() {
    let fx = Fixture::new("roles-deny");
    fx.write_policy(
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.status\"]\n    deny: [\"admin.status\"]\n",
    );
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    let err = match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => e,
        other => panic!("expected an error, got {other:?}"),
    };
    assert!(
        !err.message.contains("admin.status") && !err.message.contains("role grant"),
        "the deny reason must not reach the wire: {:?}",
        err.message
    );
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert!(
        req.outcome.reason.contains("admin.status"),
        "the audit trail MUST name the term that denied: {:?}",
        req.outcome.reason
    );
    let rule = req.rule.as_ref().expect("the deny cites its grant");
    assert!(rule.section.ends_with("authz.yaml#roles.admin"), "{rule:?}");
}

/// A PERMITTED but unbuilt term is decided, audited as decided-and-NOT-performed,
/// and only then refused — with the SAME wire answer as every refusal.
/// (Operator ruling 2026-09-02, superseding the #67 NOOP contract's wire half:
/// "unauthorized is all that is published to the wire" — implementation state
/// is never a wire disclosure, on the permitted path either; an extension that
/// wants to expose not-implemented does so through its own channel. The audit
/// half stands unchanged: permit / posture not-implemented is the trail's
/// truth.) Driven with a permissive authorizer because the real PDP grants no
/// unbuilt term — this exercises the PEP's ordering, not a decision.
#[tokio::test]
async fn a_permitted_unbuilt_term_is_audited_then_refused() {
    let fx = Fixture::new("noop-permit");
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        Arc::new(AlwaysPermit),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminCredentialRotate,
        Duration::from_secs(5),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(
                e.message, "not authorized",
                "build state is not a wire disclosure"
            );
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.action, "admin.credential.rotate");
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(
        req.outcome.posture, "not-implemented",
        "a Permit-then-NOOP must never read as a completed action"
    );
}

/// The audit-then-respond invariant holds on the NOOP path too: no frame leaves
/// without a durable record. n=2 fails the REQUEST record while the admission
/// record succeeds — n=1 would trip the connection-admission gate before the
/// NOOP path is ever reached, and the test would pass for the wrong reason.
#[tokio::test]
async fn a_noop_withholds_its_frame_when_the_record_cannot_append() {
    let fx = Fixture::new("noop-withhold");
    let emit = FailNthEmit::new(2);
    let out = drive(
        &fx.dir,
        Arc::new(AlwaysPermit),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminCredentialRotate,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        out.is_none(),
        "no frame may be released when its record could not append"
    );
    assert!(
        emit.records()
            .iter()
            .any(|r| r.action == "admin.credential.rotate"),
        "the record must have been OFFERED before the frame was withheld"
    );
}

/// The CORRECTIVE record is gated on ITS OWN append, not the admission
/// record's. n=3 leaves the admission record (1) and the pre-dispatch
/// `permit / authorized` record (2) durable and fails the third — the posture
/// correction — so the only surviving statement about this request is
/// "authorized and served", for a disclosure that never happened.
///
/// The three corrective sites discarded that result (`let _ =`) and wrote the
/// frame regardless, on the argument that a guard would be a constant `if
/// true`. That argument is about the ADMISSION record's `appended`; the value
/// discarded here is a second, freshly meaningful bool. Meanwhile
/// `emit_request_outcome` printed "withholding the frame" on a path that
/// responded.
#[tokio::test]
async fn a_corrective_record_that_cannot_append_withholds_its_frame() {
    let fx = Fixture::new("subjlist-corrective-withhold");
    let emit = FailNthEmit::new(3);
    let out = drive(
        &fx.dir,
        Arc::new(AlwaysPermit),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminSubjectList,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        out.is_none(),
        "no frame may be released when the record CORRECTING its posture could not append"
    );
    // The correction must have been OFFERED -- withholding because the record
    // was never attempted would pass this test for the wrong reason.
    let recs = emit.records();
    assert!(
        recs.iter()
            .any(|r| r.outcome.posture == "unavailable" && r.outcome.result == "deny"),
        "the corrective record must have been offered before the frame was withheld, got {:?}",
        recs.iter()
            .map(|r| (r.outcome.result.clone(), r.outcome.posture.clone()))
            .collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------
// #181 — the trail distinguishes WHY an absence denied; the wire never does.
// Written RED against the un-annotated decide, turned green by the reason
// annotations. Every wire assertion is the SAME generic Unauthorized:
// the roadmap and the policy shape are audit-only disclosures.
// ---------------------------------------------------------------------------

/// Case 3: an enumerated-but-unbuilt term, asked by the role that would own
/// it. The trail states the roadmap fact; the wire stays indistinguishable
/// from unauthorized (fingerprinting denied).
#[tokio::test]
async fn an_unbuilt_term_tells_the_admin_trail_the_roadmap_fact() {
    let fx = Fixture::new("note-unbuilt-admin");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminCredentialRotate,
        Duration::from_secs(5),
    )
    .await
    .expect("a deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert_eq!(
        req.outcome.reason, "term enumerated, not implemented: admin.credential.rotate",
        "the ADMIN trail carries the roadmap fact"
    );
}

/// Case 2 for a non-admin: role-reach outranks build-state. A user asking the
/// same unbuilt term reads their OWN operational fact -- their reach -- not
/// the roadmap, which is admin-visible only.
#[tokio::test]
async fn an_unbuilt_term_tells_a_user_trail_their_reach() {
    let fx = Fixture::new("note-unbuilt-user");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_USER);
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminCredentialRotate,
        Duration::from_secs(5),
    )
    .await
    .expect("a deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(
        req.outcome.reason, "role user: no rule for admin.credential.rotate",
        "a non-admin trail reads role-reach, never build-state"
    );
}

/// Case 2 at the grant surface: a grantable term with NO grant written. The
/// absence is a policy question ("a grant could exist; none does") and the
/// trail says so by term.
#[tokio::test]
async fn a_grantable_term_with_no_grant_names_the_absent_rule() {
    let fx = Fixture::new("note-nogrant");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN); // bindings, but NO `roles:` key
    let emit = RecEmit::new();
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
    )
    .await
    .expect("a deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(
        req.outcome.reason, "role admin: no rule for admin.status",
        "a written deny would say 'denied by role grant'; an ABSENCE says this"
    );
}

/// Case 5: a delegated object that no capability entry matches.
/// Preconditions per the plan: a REAL delegated fd (without one, preparation
/// refuses first: `read descriptor missing`); the file inside the fixture home;
/// and a NARROW allow list -- under the shipped `Read(~/**)`
/// every in-home path AllowMatches and this test would Permit instead.
#[tokio::test]
async fn an_unmatched_read_names_the_missing_capability_entry() {
    let fx = Fixture::new("note-nocap");
    let me = nix::unistd::geteuid();
    let name = common::euid_name();
    fx.write_policy(
        "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/allowed/**)\"\n  deny: []\n",
    );
    fx.write_bindings(&format!(
        "schema_version: 1\nbindings:\n  admin: [\"{name}\"]\n",
    ));
    std::fs::write(fx.dir.join("outside.txt"), b"not under any entry").unwrap();
    let target = fx.dir.join("outside.txt").to_string_lossy().into_owned();
    let emit = RecEmit::new();
    let frame = read_attempt(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me.as_raw(),
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await
    .first
    .expect("a deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => {
            assert_eq!(e.code, ProtoErrCode::Unauthorized);
            assert_eq!(e.message, "not authorized", "no note may reach the wire");
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    let req = request_record(&emit.records()).clone();
    assert_eq!(
        req.outcome.reason, "role admin: no capability entry for fs.read",
        "role and term only -- no rule for fs.read EXISTS; no entry MATCHED, \
         and the path stays out of the reason"
    );
}

// ---------------------------------------------------------------------------
// #148 / #154. THE COMPOSITION, deny-overrides, per request.
// ---------------------------------------------------------------------------

/// The production PDP shape -- `Composition<Baseline>` -- built the way
/// `run_inner` builds it, over the hermetic door.
fn composed(fx: &Fixture, level: &str) -> Arc<maknae_kernel::Composition<HermeticAuthorizer>> {
    use maknae_config::ClassificationPolicy;
    const US: &maknae_config::BasicPolicy = &maknae_config::BasicPolicy;
    let mut ceiling = maknae_config::Ceiling::baseline_for(US);
    ceiling.classification = US.level_of(level).expect("a US level");
    let basic = HermeticAuthorizer::new(
        fx.paths(),
        fx.principal.clone(),
        seam_req(),
        maknae_crypto::sha384,
    )
    .expect("fixture policy constructs");
    Arc::new(maknae_kernel::Composition::new(
        basic,
        maknae_kernel::CeilingAuthorizer::new(ceiling, US),
    ))
}

/// `admin.status` under an ABOVE-BASELINE ceiling still answers -- the control
/// plane carries no content, so the ceiling abstains -- and it names BOTH
/// operands. This is the diagnosability property: an operator whose reads are
/// being refused can still ask the daemon which deciders it composes.
#[tokio::test]
async fn under_a_secret_ceiling_status_still_answers_and_names_both_operands() {
    let fx = Fixture::new("composed-status");
    fx.write_policy(
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  admin:\n    allow: [\"admin.status\"]\n",
    );
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = RecEmit::new();
    let frame = drive_with(
        Some(&fx.dir),
        composed(&fx, "SECRET"),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminStatus,
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(Default::default()),
        nondefault_transport(),
        Arc::new("US".to_string()),
        std::sync::Arc::new(None),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::Status(s)) => {
            assert_eq!(
                s.authz_backend,
                "maknae-authz-basic+maknae-ceiling+maknae-sensitive+maknae-partition"
            );
        }
        other => panic!("expected a Status payload, got {other:?}"),
    }
    assert_eq!(request_record(&emit.records()).outcome.result, "permit");
}

/// The #148 ruling, end to end: under a SECRET ceiling, a read the shipped
/// policy permits of UNMARKED content returns the bytes -- unmarked is
/// UNCLASSIFIED, at or below every ceiling. No deployment tier needs a labeler
/// to function. HONESTY NOTE: this test is invariant to the ceiling operand's
/// presence (it passes with the ceiling swapped out of the fold); it is a
/// regression guard against re-introducing the equality/deny-unlabeled
/// semantics, not a proof the operand is consulted. That proof is the status
/// test above (the composed name) and the composition unit tests with a
/// stamped label -- nothing in the request path stamps one yet.
#[tokio::test]
async fn under_a_secret_ceiling_unmarked_content_is_served_as_unclassified() {
    let fx = Fixture::new("composed-read-secret");
    fx.write_policy(SHIPPED_POLICY);
    let content: &[u8] = b"unmarked-content-is-UNCLASSIFIED";
    std::fs::write(fx.dir.join("notes.bin"), content).unwrap();
    std::fs::set_permissions(
        fx.dir.join("notes.bin"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let target = fx.dir.join("notes.bin").to_string_lossy().into_owned();

    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let run = read_attempt(
        &fx.dir,
        composed(&fx, "SECRET"),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await;
    assert_eq!(
        read_content(&run),
        Some(content),
        "a SECRET ceiling must SERVE unmarked content"
    );
    let rec = request_record(&emit.records()).clone();
    assert_eq!(rec.action, "fs.read");
    assert_eq!(rec.outcome.result, "permit");
}

/// The identity half: at BASELINE the composition decides exactly what the
/// baseline alone decides -- the same permitted read returns the same bytes.
/// Without this, a ceiling that denied everything would pass the test above.
#[tokio::test]
async fn at_baseline_the_composition_permits_what_the_baseline_permits() {
    let fx = Fixture::new("composed-read-baseline");
    fx.write_policy(SHIPPED_POLICY);
    let content: &[u8] = b"baseline-bytes";
    std::fs::write(fx.dir.join("notes.bin"), content).unwrap();
    std::fs::set_permissions(
        fx.dir.join("notes.bin"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let target = fx.dir.join("notes.bin").to_string_lossy().into_owned();
    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let run = read_attempt(
        &fx.dir,
        composed(&fx, "UNCLASSIFIED"),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: None,
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
    )
    .await;
    assert_eq!(read_content(&run), Some(content));
    assert_eq!(request_record(&emit.records()).outcome.result, "permit");
}

#[tokio::test]
async fn a_read_is_a_client_performed_attempt_and_the_daemon_never_reads() {
    let fx = common::Fixture::new("read_client_performed", "Read");
    let target = fx.root.join("unique-read-attempt-sentinel");
    std::fs::write(&target, b"SENTINEL-365-READ-CONTENT").unwrap();
    let records = common::Records::new(0);
    let held = maknae_io::open_path_for_delegation(&target).unwrap();
    let (mut client, task, body) = fx.start(
        maknae_proto::Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        },
        Some(held.try_clone().unwrap()),
        records.clone(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let run = common::read_as_subject(&mut client, Some(&held)).await;
    drop(client);
    task.await.unwrap();
    let frame = run.first.as_deref().expect("a response frame");
    let needle = b"SENTINEL-365-READ-CONTENT";
    let response = maknae_proto::decode_response(frame).unwrap();
    assert!(
        !frame.windows(needle.len()).any(|w| w == needle),
        "the daemon read the subject's file: {:?}",
        response.result
    );
    let RespResult::Ok(Payload::MutationAttempt(grant)) = &response.result else {
        panic!(
            "expected a subject-side read grant, got {:?}",
            response.result
        )
    };
    assert_eq!(
        grant.scope,
        maknae_proto::MutationScope::Exact {
            path: target.to_str().unwrap().into(),
            effect: maknae_proto::ReportedEffect::ReadFile,
        }
    );
    assert_eq!(grant.limits.max_bytes, 65536);
    assert_eq!(read_content(&run), Some(&needle[..]));
    let records = records.snapshot();
    let phase = |phase| {
        records
            .iter()
            .filter_map(|r| r.mutation.as_ref())
            .find(|m| m.phase == phase)
            .unwrap_or_else(|| panic!("a {phase:?} record"))
    };
    let intent = phase(maknae_audit_append::MutationPhase::Intent);
    assert_eq!(
        intent.origin,
        maknae_audit_append::MutationOrigin::KernelObserved
    );
    assert_eq!(
        intent.operation,
        Some(maknae_audit_append::MutationOperation::Read)
    );
    assert_eq!(intent.content_length, None);
    assert_eq!(
        grant.label,
        maknae_proto::ObjectLabel {
            level: "UNCLASSIFIED".into(),
            categories: vec![]
        }
    );
    let label = intent.label.as_ref().unwrap();
    assert_eq!(
        (label.level.as_str(), label.categories.len()),
        ("UNCLASSIFIED", 0)
    );
    let progress = phase(maknae_audit_append::MutationPhase::Progress);
    assert_eq!(
        progress.effects[0].effect,
        maknae_audit_append::MutationEffectKind::ReadFile
    );
    assert_eq!(progress.effects[0].length, Some(25));
    let completion = mutation_of(records.last().unwrap());
    assert_eq!(
        completion.origin,
        maknae_audit_append::MutationOrigin::ClientReported
    );
    assert_eq!(
        completion.status,
        maknae_audit_append::MutationStatus::ReportedSuccess
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_readable_descriptor_is_refused_before_intent() {
    let fx = common::Fixture::new("read_readable_descriptor", "Read");
    let target = fx.root.join("readable-descriptor-sentinel");
    std::fs::write(&target, b"readable descriptor bytes").unwrap();
    let records = common::Records::new(0);
    let (mut client, task, body) = fx.start(
        maknae_proto::Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        },
        Some(std::fs::File::open(&target).unwrap().into()),
        records.clone(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let run = common::read_as_subject(&mut client, None).await;
    drop(client);
    task.await.unwrap();
    let frame = run.first.as_deref().expect("a refusal frame");
    assert!(
        matches!(maknae_proto::decode_response(frame).unwrap().result,
            RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "a descriptor that confers read access must be refused"
    );
    let records = records.snapshot();
    assert!(
        records
            .iter()
            .any(|r| r.outcome.reason.contains("confers access beyond location")),
        "{records:?}"
    );
    assert!(records.iter().all(|r| r.mutation.is_none()), "{records:?}");
}

#[tokio::test]
async fn a_read_whose_report_cannot_be_recorded_is_not_acknowledged_and_ends_incomplete() {
    let fx = common::Fixture::new("read_report_unrecorded", "Read");
    let target = fx.root.join("unrecorded-read-sentinel");
    std::fs::write(&target, b"unrecorded read bytes").unwrap();
    let records = common::Records::new(3);
    let held = maknae_io::open_path_for_delegation(&target).unwrap();
    let (mut client, task, body) = fx.start(
        maknae_proto::Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        },
        Some(held.try_clone().unwrap()),
        records.clone(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let run = common::read_as_subject(&mut client, Some(&held)).await;
    drop(client);
    task.await.unwrap();
    assert_eq!(read_content(&run), None);
    assert_eq!(
        mutation_of(records.snapshot().last().unwrap()).status,
        maknae_audit_append::MutationStatus::Incomplete
    );
}

#[tokio::test]
async fn a_read_grant_accepts_only_a_read_file_report_within_its_limit() {
    let fx = common::Fixture::new("read_report_over_limit", "Read");
    let target = fx.root.join("over-limit-report-sentinel");
    std::fs::write(&target, b"over limit report bytes").unwrap();
    let records = common::Records::new(0);
    let (mut client, task, body) = fx.start(
        maknae_proto::Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        },
        Some(maknae_io::open_path_for_delegation(&target).unwrap()),
        records.clone(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(2),
        common::read_frame(&mut client, 1 << 20),
    )
    .await
    .expect("a grant frame")
    .unwrap();
    let RespResult::Ok(Payload::MutationAttempt(grant)) =
        maknae_proto::decode_response(&frame).unwrap().result
    else {
        panic!("expected a read grant")
    };
    let report = maknae_proto::MutationReport::Batch {
        id: grant.id,
        first_index: 0,
        effects: vec![maknae_proto::EffectEntry {
            path: target.to_str().unwrap().into(),
            effect: maknae_proto::ReportedEffect::ReadFile,
            length: Some(grant.limits.max_bytes + 1),
            range: None,
            lines: None,
        }],
    };
    common::write_frame(
        &mut client,
        &maknae_proto::encode_mutation_report(&report).unwrap(),
    )
    .await
    .unwrap();
    let ack = tokio::time::timeout(
        Duration::from_secs(2),
        common::read_frame(&mut client, 65536),
    )
    .await
    .ok()
    .and_then(Result::ok);
    assert_eq!(ack, None, "an over-limit report is never acknowledged");
    drop(client);
    task.await.unwrap();
    assert_eq!(
        mutation_of(records.snapshot().last().unwrap()).status,
        maknae_audit_append::MutationStatus::Incomplete
    );
}

#[tokio::test]
async fn a_paged_read_records_the_request_label_and_released_range() {
    let fx = common::Fixture::new("read_paged", "Read");
    let target = fx.root.join("paged-read-sentinel");
    std::fs::write(&target, b"l1\nl2\nl3\n").unwrap();
    let records = common::Records::new(0);
    let held = maknae_io::open_path_for_delegation(&target).unwrap();
    let page = maknae_proto::PageRequest {
        offset_line: 2,
        limit_lines: 1,
        column: 0,
    };
    let (mut client, task, body) = fx.start(
        maknae_proto::Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: Some(page),
        },
        Some(held.try_clone().unwrap()),
        records.clone(),
    );
    common::write_frame(&mut client, &body).await.unwrap();
    let run = common::read_page_as_subject(
        &mut client,
        Some(&held),
        maknae_io::PageWindow {
            offset_line: 2,
            limit_lines: 1,
            column: 0,
        },
    )
    .await;
    drop(client);
    task.await.unwrap();
    let response = maknae_proto::decode_response(run.first.as_deref().unwrap()).unwrap();
    let RespResult::Ok(Payload::MutationAttempt(grant)) = &response.result else {
        panic!("expected a read grant, got {:?}", response.result)
    };
    assert_eq!(grant.limits.max_bytes, 65536);
    assert_eq!(read_content(&run), Some(&b"l2\n"[..]));
    let records = records.snapshot();
    let phase = |phase| {
        records
            .iter()
            .filter_map(|r| r.mutation.as_ref())
            .find(|m| m.phase == phase)
            .unwrap_or_else(|| panic!("a {phase:?} record"))
    };
    let intent = phase(maknae_audit_append::MutationPhase::Intent);
    assert_eq!(
        intent.requested_page,
        Some(maknae_audit_append::PageAudit {
            offset_line: 2,
            limit_lines: 1,
            column: 0
        })
    );
    assert_eq!(intent.label.as_ref().unwrap().level, "UNCLASSIFIED");
    let progress = phase(maknae_audit_append::MutationPhase::Progress);
    assert_eq!(
        progress.effects[0].range,
        Some(maknae_audit_append::ByteRangeAudit { start: 3, end: 6 })
    );
    assert_eq!(
        progress.effects[0].lines,
        Some(maknae_audit_append::LineSpanAudit {
            first: 2,
            last: 2,
            complete_last: true
        })
    );
}

#[tokio::test]
async fn a_zero_page_request_is_bad_request_before_the_pdp() {
    let fx = Fixture::new("zeropage");
    fx.write_policy(SHIPPED_POLICY);
    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let target = format!("{}/notes.txt", fx.dir.display());
    let frame = drive(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target,
            conversation: None,
            page: Some(maknae_proto::PageRequest {
                offset_line: 0,
                limit_lines: 1,
                column: 0,
            }),
        },
        Duration::from_secs(5),
    )
    .await
    .expect("BadRequest frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::BadRequest),
        other => panic!("a zero page is the malformed-request class: {other:?}"),
    }
    let records = emit.records();
    let req = request_record(&records).clone();
    assert_eq!(req.outcome.result, "deny");
    assert!(
        req.outcome.reason.contains("page request not acceptable"),
        "{}",
        req.outcome.reason
    );
    assert!(records.iter().all(|r| r.mutation.is_none()));
}

#[tokio::test]
async fn the_shipped_sensitive_yaml_refuses_a_paged_read_of_ssh_keys() {
    let fx = Fixture::new("denylist-paged");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_sensitive(SHIPPED_SENSITIVE);
    std::fs::create_dir_all(fx.dir.join(".ssh")).unwrap();
    std::fs::write(fx.dir.join(".ssh/id_rsa"), b"SECRETKEYMATERIAL").unwrap();
    let target = fx.dir.join(".ssh/id_rsa").to_string_lossy().into_owned();
    let emit = RecEmit::new();
    let me = nix::unistd::geteuid().as_raw();
    let run = read_page_attempt(
        &fx.dir,
        composed(&fx, "UNCLASSIFIED"),
        emit.clone(),
        me,
        maknae_proto::Verb::Read {
            path: target.clone(),
            conversation: None,
            page: Some(maknae_proto::PageRequest {
                offset_line: 1,
                limit_lines: 2000,
                column: 0,
            }),
        },
        Duration::from_secs(5),
        std::path::Path::new(&target),
        maknae_io::PageWindow {
            offset_line: 1,
            limit_lines: 2000,
            column: 0,
        },
    )
    .await;
    assert_eq!(run.finish, None);
    let frame = run.first.expect("deny frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::Protected),
        other => panic!("the shipped list MUST refuse a paged read: {other:?}"),
    }
    assert!(!frame
        .windows(b"SECRETKEYMATERIAL".len())
        .any(|w| w == b"SECRETKEYMATERIAL"));
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.reason, "sensitive: host ~/.ssh/**");
}

#[tokio::test]
async fn a_second_users_tilde_read_beneath_their_own_home_is_served() {
    let fx = Fixture::new("second_subject");
    let b = common::second_home("enforce_second_subject");
    let target = b.join("notes.txt");
    std::fs::write(&target, b"b's own notes").unwrap();
    fx.write_policy(&allow_policy("Read(~/**)", ""));
    let emit = RecEmit::new();
    let run = read_as_requester(&fx, Some(&b), &target, emit.clone()).await;
    assert_eq!(
        read_content(&run),
        Some(&b"b's own notes"[..]),
        "{:?}",
        request_record(&emit.records()).outcome
    );
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(req.outcome.reason, READ_PERMIT_REASON);
}

#[tokio::test]
async fn a_second_users_tilde_grant_does_not_reach_the_enrolled_home() {
    let fx = Fixture::new("tilde_enrolled");
    let b = common::second_home("enforce_tilde_enrolled");
    let target = fx.dir.join("x");
    std::fs::write(&target, b"the enrolled user's file").unwrap();
    fx.write_policy(&allow_policy("Read(~/**)", ""));
    let emit = RecEmit::new();
    let run = read_as_requester(&fx, Some(&b), &target, emit.clone()).await;
    assert_unauthorized(&run);
    assert_denied_with_prefix(&emit, "role admin: no capability entry for fs.read");
}

/// The real call parser's `~` expansion (#596), fed to the real decision path: a
/// path routed with a user's own `maknae_io::session_home`-form home is
/// decided against that user's home, and the same routed path is refused for
/// anyone else.
fn routed_home_path(home: &std::path::Path, tilde: &str) -> std::path::PathBuf {
    let home = maknae_io::canonical_home(home).expect("the second home resolves");
    let call = maknae_proto::ProposedToolCall {
        form: None,
        name: "read_file".into(),
        call_id: "c1".into(),
        arguments: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(format!(
            r#"{{"path":"{tilde}"}}"#
        ))),
        refused: None,
    };
    match maknae_agent::call::parse(&call, home.to_str()) {
        Ok(maknae_agent::call::ToolRequest::Read { path, .. }) => path.into(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_expanded_home_path_is_decided_against_the_requesters_home() {
    let fx = Fixture::new("expanded_home");
    let b = common::second_home("enforce_expanded_home");
    std::fs::write(b.join("notes.txt"), b"b's own notes").unwrap();
    fx.write_policy(&allow_policy("Read(~/**)", ""));
    let routed = routed_home_path(&b, "~/notes.txt");
    assert_eq!(routed, b.join("notes.txt"));

    let emit = RecEmit::new();
    let run = read_as_requester(&fx, Some(&b), &routed, emit.clone()).await;
    assert_eq!(
        read_content(&run),
        Some(&b"b's own notes"[..]),
        "{:?}",
        request_record(&emit.records()).outcome
    );

    let other = common::second_home("enforce_expanded_home_other");
    let emit = RecEmit::new();
    let run = read_as_requester(&fx, Some(&other), &routed, emit.clone()).await;
    assert_unauthorized(&run);
    assert_denied_with_prefix(&emit, "role admin: no capability entry for fs.read");
}

#[tokio::test]
async fn a_symlinked_home_routes_to_its_target_and_is_served() {
    let fx = Fixture::new("expanded_symhome");
    let b = common::second_home("enforce_expanded_symhome");
    std::fs::write(b.join("notes.txt"), b"b's own notes").unwrap();
    let link = common::DirGuard(
        b.parent()
            .expect("a canonical home has a parent")
            .join(format!(
                "enforce_expanded_symhome_link_{}",
                std::process::id()
            )),
    );
    let _ = std::fs::remove_file(&*link);
    std::os::unix::fs::symlink(&*b, &*link).unwrap();
    fx.write_policy(&allow_policy("Read(~/**)", ""));
    let routed = routed_home_path(&link, "~/notes.txt");
    assert_eq!(
        routed,
        b.join("notes.txt"),
        "the routed path is the link's target"
    );

    let emit = RecEmit::new();
    let run = read_as_requester(&fx, Some(&link), &routed, emit.clone()).await;
    assert_eq!(
        read_content(&run),
        Some(&b"b's own notes"[..]),
        "{:?}",
        request_record(&emit.records()).outcome
    );
}

#[tokio::test]
async fn an_absolute_grant_reaches_beyond_the_requesters_home() {
    let fx = Fixture::new("absolute_enrolled");
    let b = common::second_home("enforce_absolute_enrolled");
    let target = fx.dir.join("x");
    std::fs::write(&target, b"the enrolled user's file").unwrap();
    fx.write_policy(&allow_policy(&format!("Read({}/**)", fx.dir.display()), ""));
    let emit = RecEmit::new();
    let run = read_as_requester(&fx, Some(&b), &target, emit.clone()).await;
    assert_eq!(
        read_content(&run),
        Some(&b"the enrolled user's file"[..]),
        "{:?}",
        request_record(&emit.records()).outcome
    );
    assert_eq!(
        request_record(&emit.records()).outcome.reason,
        READ_PERMIT_REASON
    );
}

#[tokio::test]
async fn a_maknae_deny_protects_the_requesters_own_token() {
    let fx = Fixture::new("own_token");
    let b = common::second_home("enforce_own_token");
    std::fs::create_dir(b.join(".maknae")).unwrap();
    let target = b.join(".maknae/token");
    std::fs::write(&target, b"SECRETTOKEN").unwrap();
    fx.write_policy(&allow_policy("Read(/**)", "\"Read(~/.maknae/**)\""));
    let emit = RecEmit::new();
    let run = read_as_requester(&fx, Some(&b), &target, emit.clone()).await;
    assert_unauthorized(&run);
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert!(
        req.outcome
            .reason
            .contains("denied by policy entry Read(~/.maknae/**)"),
        "{}",
        req.outcome.reason
    );
}

#[tokio::test]
async fn a_requester_with_no_home_gets_turns_but_no_files() {
    let fx = Fixture::new("no_home");
    let b = common::second_home("enforce_no_home");
    let target = b.join("x");
    std::fs::write(&target, b"unreachable without a home").unwrap();
    fx.write_policy(&allow_policy("Read(~/**)", ""));
    let emit = RecEmit::new();
    let run = read_as_requester(&fx, None, &target, emit.clone()).await;
    assert_unauthorized(&run);
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert_eq!(
        req.outcome.reason,
        "requester home unavailable: unresolvable"
    );

    for (verb, action) in [
        (maknae_proto::Verb::Ping, "liveness.ping"),
        (maknae_proto::Verb::Whoami, "admin.whoami"),
    ] {
        let emit = RecEmit::new();
        let frame = drive_with(
            None,
            fx.authorizer(),
            emit.clone(),
            nix::unistd::geteuid().as_raw(),
            verb,
            Duration::from_secs(5),
            maknae_io::DelegatedFds::new(0),
            Arc::new(Default::default()),
            maknae_config::transport_from_section(None).unwrap(),
            Arc::new("US".to_string()),
            std::sync::Arc::new(None),
        )
        .await
        .expect("a frame");
        let result = maknae_proto::decode_response(&frame).unwrap().result;
        assert!(
            matches!(
                result,
                RespResult::Ok(Payload::Pong) | RespResult::Ok(Payload::Whoami(_))
            ),
            "{action}: {result:?}"
        );
        let req = request_record(&emit.records()).clone();
        assert_eq!(req.action, action);
        assert_eq!(req.outcome.result, "permit", "{action}");
        assert_eq!(req.outcome.reason, "authorized", "{action}");
    }
}

#[tokio::test]
async fn a_root_home_is_refused_by_shape() {
    let fx = Fixture::new("root_home");
    let b = common::second_home("enforce_root_home");
    let target = b.join("x");
    std::fs::write(&target, b"not served under a root home").unwrap();
    fx.write_policy(&allow_policy("Read(/**)", ""));
    let emit = RecEmit::new();
    let root = std::path::PathBuf::from("/");
    let run = read_as_requester(&fx, Some(&root), &target, emit.clone()).await;
    assert_unauthorized(&run);
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert_eq!(
        req.outcome.reason,
        "requester home unavailable: unresolvable"
    );
}

#[tokio::test]
async fn a_grant_written_before_its_folder_exists_serves_once_the_folder_is_created() {
    let fx = Fixture::new("create_later");
    let b = common::second_home("enforce_create_later");
    fx.write_policy(&allow_policy("Read(~/later/**)", ""));
    let authorizer = fx.authorizer();
    let target = b.join("later/x");
    let me = nix::unistd::geteuid().as_raw();

    let emit = RecEmit::new();
    let run = read_attempt_as(
        Some(&b),
        Arc::clone(&authorizer),
        emit.clone(),
        me,
        read_verb(&target),
        Duration::from_secs(5),
        &target,
    )
    .await;
    assert_unauthorized(&run);
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "deny");
    assert_eq!(req.outcome.reason, "read descriptor missing");

    std::fs::create_dir(b.join("later")).unwrap();
    std::fs::write(&target, b"written later").unwrap();
    let emit = RecEmit::new();
    let run = read_attempt_as(
        Some(&b),
        authorizer,
        emit.clone(),
        me,
        read_verb(&target),
        Duration::from_secs(5),
        &target,
    )
    .await;
    assert_eq!(
        read_content(&run),
        Some(&b"written later"[..]),
        "{:?}",
        request_record(&emit.records()).outcome
    );
    let req = request_record(&emit.records()).clone();
    assert_eq!(req.outcome.result, "permit");
    assert_eq!(req.outcome.reason, READ_PERMIT_REASON);
}

/// Answers each baseline verb as the daemon's service would, by `mode`.
struct ScriptedBaseline {
    hash: String,
    mode: &'static str,
}

impl maknae_kernel::BaselineOps for ScriptedBaseline {
    fn show(&self) -> maknae_kernel::BoxFuture<'_, Result<maknae_proto::BaselineView, String>> {
        Box::pin(async move {
            Ok(maknae_proto::BaselineView {
                source: "root-file".into(),
                hash: self.hash.clone(),
                state: "pending".into(),
                apply: "live".into(),
                changes: vec!["a suppressed setting changed (not disclosed)".into()],
            })
        })
    }
    fn accept<'a>(
        &'a self,
        _: &'a str,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::AcceptAnswer> {
        let view = |state: &str| maknae_proto::BaselineView {
            source: "root-file".into(),
            hash: String::new(),
            state: state.into(),
            apply: String::new(),
            changes: Vec::new(),
        };
        let answer = match self.mode {
            "accepted" => maknae_kernel::AcceptAnswer::View {
                view: view("accepted"),
                corrective: None,
            },
            "stale" => maknae_kernel::AcceptAnswer::View {
                view: view("stale"),
                corrective: Some(
                    "baseline accept refused: the named change set is not the pending one; show it again"
                        .into(),
                ),
            },
            _ => maknae_kernel::AcceptAnswer::Unavailable {
                reply: "baseline accept unavailable",
                why: format!("baseline accept refused: the baseline check failed: {CHECK_SENTINEL}"),
            },
        };
        Box::pin(async move { answer })
    }
}

impl maknae_kernel::CertOps for ScriptedBaseline {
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

impl maknae_kernel::ContainmentOps for ScriptedBaseline {
    fn contain<'a>(
        &'a self,
        _: maknae_kernel::ContainRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::ContainAnswer> {
        Box::pin(async { common::no_containment() })
    }
    fn release<'a>(
        &'a self,
        _: maknae_kernel::ReleaseRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, maknae_kernel::ContainAnswer> {
        Box::pin(async { common::no_containment() })
    }
    fn held<'a>(
        &'a self,
        _: maknae_kernel::HeldRequest<'a>,
    ) -> maknae_kernel::BoxFuture<'a, Result<maknae_proto::Payload, maknae_kernel::ContainAnswer>>
    {
        Box::pin(async { Err(common::no_containment()) })
    }
}

const CHECK_SENTINEL: &str = "panicked at ceiling-value-7f3a";

async fn drive_baseline(
    fx: &Fixture,
    emit: Arc<RecEmit>,
    verb: maknae_proto::Verb,
    baseline: ScriptedBaseline,
) -> RespResult {
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    common::write_frame(&mut client, &request_frame(verb))
        .await
        .unwrap();
    let authorizer = fx.authorizer();
    let backend_name = Arc::new(maknae_security::guarded_backend_name(&*authorizer));
    maknae_kernel::handle(
        server,
        Some("spiffe://d/plane/cli".to_string()),
        maknae_kernel::SessionRecord::for_test(nix::unistd::geteuid().as_raw(), None).into(),
        maknae_kernel::FactsGate::allow_as(None, Some(fx.dir.clone())),
        emit,
        maknae_config::transport_from_section(None).unwrap(),
        serde_json::json!({}),
        authorizer,
        Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        backend_name,
        Arc::new("US".to_string()),
        std::sync::Arc::new("ml-dsa-87".to_string()),
        std::sync::Arc::new(None),
        maknae_kernel::unavailable_egress(),
        Duration::from_secs(5),
        maknae_io::DelegatedFds::new(0),
        Arc::new(baseline),
        common::conversations(),
        maknae_kernel::AgentAdmission::none(),
    )
    .await;
    let frame = tokio::time::timeout(
        Duration::from_secs(1),
        common::read_frame(&mut client, 1024 * 1024),
    )
    .await
    .expect("bounded")
    .expect("a frame");
    maknae_proto::decode_response(&frame).unwrap().result
}

#[tokio::test]
async fn an_accept_request_record_carries_neither_the_hash_nor_the_operand() {
    let hash = "0123456789abcdef".repeat(4);
    let windows: Vec<&str> = (0..=hash.len() - 12).map(|i| &hash[i..i + 12]).collect();
    for (mode, expect) in [
        ("accepted", ("accepted", vec![("permit", "authorized")])),
        (
            "stale",
            (
                "stale",
                vec![("permit", "authorized"), ("deny", "unauthorized")],
            ),
        ),
        (
            "busy",
            ("", vec![("permit", "authorized"), ("deny", "unavailable")]),
        ),
    ] {
        let fx = Fixture::new(&format!("baseline-accept-{mode}"));
        fx.write_policy(SHIPPED_POLICY);
        let emit = RecEmit::new();
        let result = drive_baseline(
            &fx,
            emit.clone(),
            maknae_proto::Verb::AdminBaselineAccept { hash: hash.clone() },
            ScriptedBaseline {
                hash: hash.clone(),
                mode,
            },
        )
        .await;
        match (&result, expect.0) {
            (RespResult::Ok(maknae_proto::Payload::Baseline(v)), state) => {
                assert_eq!(v.state, state, "{mode}");
                assert!(v.hash.is_empty());
            }
            (RespResult::Err(e), "") => {
                assert_eq!(e.code, ProtoErrCode::Internal);
                assert_eq!(e.message, "baseline accept unavailable");
                assert!(
                    emit.records()
                        .iter()
                        .any(|r| r.outcome.reason.contains(CHECK_SENTINEL)),
                    "the cause is recorded"
                );
            }
            other => panic!("{mode}: {other:?}"),
        }
        let records = emit.records();
        let requests: Vec<(&str, &str)> = records
            .iter()
            .filter(|r| r.event == "request")
            .map(|r| (r.outcome.result.as_str(), r.outcome.posture.as_str()))
            .collect();
        assert_eq!(requests, expect.1, "{mode}");
        for r in &records {
            let text = serde_json::to_string(r).unwrap();
            for w in &windows {
                assert!(!text.contains(w), "{mode}: {w} in {text}");
            }
        }
    }
    let fx = Fixture::new("baseline-show-hash");
    fx.write_policy(SHIPPED_POLICY);
    let emit = RecEmit::new();
    let shown = drive_baseline(
        &fx,
        emit.clone(),
        maknae_proto::Verb::AdminBaselineShow,
        ScriptedBaseline {
            hash: hash.clone(),
            mode: "accepted",
        },
    )
    .await;
    assert!(
        matches!(shown, RespResult::Ok(maknae_proto::Payload::Baseline(ref v)) if v.hash == hash)
    );
    for r in emit.records() {
        assert!(!serde_json::to_string(&r).unwrap().contains(&hash[..12]));
    }
}

#[tokio::test]
async fn under_the_shipped_policy_release_is_permitted_to_admin_and_contain_is_not() {
    let fx = Fixture::new("shipped-contain");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    for (verb, expect_permit) in [
        (
            maknae_proto::Verb::AdminContain {
                target: ContainTarget::Uid(4242),
                reason: "r".into(),
            },
            false,
        ),
        (
            maknae_proto::Verb::AdminRelease {
                target: ContainTarget::Uid(4242),
            },
            true,
        ),
    ] {
        let emit = RecEmit::new();
        let frame = drive_with_ops(
            &fx.dir,
            fx.authorizer(),
            emit.clone(),
            0,
            verb.clone(),
            common::scripted_containment(ContainmentOutcome::NotContained),
        )
        .await
        .expect("a frame");
        let req = request_record(&emit.records()).clone();
        assert_eq!(req.outcome.result == "permit", expect_permit, "{verb:?}");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) if !expect_permit => assert_eq!(
                (e.code, e.message.as_str()),
                (ProtoErrCode::Unauthorized, "not authorized")
            ),
            RespResult::Ok(maknae_proto::Payload::Containment(v)) if expect_permit => {
                assert_eq!(v.outcome, ContainmentOutcome::NotContained)
            }
            other => panic!("{verb:?}: {other:?}"),
        }
    }
    for (bindings, admin) in [(BINDINGS_ROOT_ADMIN, true), (BINDINGS_ROOT_USER, false)] {
        fx.write_bindings(bindings);
        for verb in held_verbs() {
            let ops = common::scripted_containment(ContainmentOutcome::Released);
            let emit = RecEmit::new();
            let frame = drive_with_ops(
                &fx.dir,
                fx.authorizer(),
                emit.clone(),
                0,
                verb.clone(),
                ops.clone(),
            )
            .await
            .expect("a frame");
            let req = request_record(&emit.records()).clone();
            assert_eq!(
                (req.action.as_str(), req.outcome.result == "permit"),
                ("admin.release", admin),
                "{verb:?}"
            );
            match maknae_proto::decode_response(&frame).unwrap().result {
                RespResult::Err(e) if !admin => {
                    assert_eq!(
                        (e.code, e.message.as_str()),
                        (ProtoErrCode::Unauthorized, "not authorized")
                    );
                    assert_eq!(
                        req.outcome.reason, "role user: no rule for admin.release",
                        "{verb:?}"
                    );
                }
                RespResult::Ok(
                    maknae_proto::Payload::HeldTasks(_) | maknae_proto::Payload::HeldReleased(_),
                ) if admin => {}
                other => panic!("{verb:?}: {other:?}"),
            }
            assert_eq!(ops.calls(), usize::from(admin), "{verb:?}");
        }
    }
}

#[tokio::test]
async fn a_held_operand_the_pre_gate_refuses_is_a_bad_request_and_reaches_nothing() {
    use maknae_proto::{HeldFilter, HeldTarget, Verb};
    let fx = Fixture::new("held-pregate");
    fx.write_policy(SHIPPED_POLICY);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let padded = || ContainTarget::Name(" padded".into());
    for (verb, why) in [
        (
            Verb::AdminHeldList {
                filter: Some(HeldFilter::Agent("Not An Id".into())),
                after: None,
            },
            "held fails operand pre-gate: agent not acceptable".to_string(),
        ),
        (
            Verb::AdminHeldRelease {
                target: HeldTarget::Agent("Not An Id".into()),
                after: None,
            },
            "held fails operand pre-gate: agent not acceptable".to_string(),
        ),
        (
            Verb::AdminHeldList {
                filter: Some(HeldFilter::User(padded())),
                after: None,
            },
            format!(
                "held fails operand pre-gate: {}",
                maknae_proto::OperandError::EdgeWhitespace
            ),
        ),
        (
            Verb::AdminHeldRelease {
                target: HeldTarget::User(padded()),
                after: None,
            },
            format!(
                "held fails operand pre-gate: {}",
                maknae_proto::OperandError::EdgeWhitespace
            ),
        ),
    ] {
        let ops = common::scripted_containment(ContainmentOutcome::Released);
        let emit = RecEmit::new();
        let frame = drive_with_ops(
            &fx.dir,
            fx.authorizer(),
            emit.clone(),
            0,
            verb.clone(),
            ops.clone(),
        )
        .await
        .expect("a frame");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::BadRequest, "{verb:?}"),
            other => panic!("{verb:?}: {other:?}"),
        }
        assert_eq!(request_record(&emit.records()).outcome.reason, why);
        assert_eq!(ops.calls(), 0, "{verb:?}");
    }
}

fn held_verbs() -> [maknae_proto::Verb; 2] {
    [
        maknae_proto::Verb::AdminHeldList {
            filter: Some(maknae_proto::HeldFilter::User(ContainTarget::Uid(4242))),
            after: Some(maknae_proto::TaskCursor::from_seq(7)),
        },
        maknae_proto::Verb::AdminHeldRelease {
            target: maknae_proto::HeldTarget::Agent("hobi".into()),
            after: Some(maknae_proto::TaskCursor::from_seq(9)),
        },
    ]
}

#[tokio::test]
async fn a_caller_without_the_grant_gets_unauthorized_and_no_code() {
    let fx = Fixture::new("contain-ungranted");
    fx.write_policy(EMPTY_AUTHZ);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let ops = common::scripted_containment(ContainmentOutcome::Contained);
    for (verb, action) in [
        (
            maknae_proto::Verb::AdminContain {
                target: ContainTarget::Uid(4242),
                reason: "r".into(),
            },
            "admin.contain",
        ),
        (
            maknae_proto::Verb::AdminRelease {
                target: ContainTarget::Uid(4242),
            },
            "admin.release",
        ),
    ] {
        let emit = RecEmit::new();
        let frame = drive_with_ops(&fx.dir, fx.authorizer(), emit.clone(), 0, verb, ops.clone())
            .await
            .expect("a frame");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => assert_eq!(
                (e.code, e.message.as_str()),
                (ProtoErrCode::Unauthorized, "not authorized")
            ),
            other => panic!("{action}: {other:?}"),
        }
        assert_eq!(
            request_record(&emit.records()).outcome.reason,
            format!("role admin: no rule for {action}")
        );
    }
    assert_eq!(
        ops.calls(),
        0,
        "a denied caller never reaches the containment service"
    );
}

#[tokio::test]
async fn a_contained_admin_granted_release_asking_release_is_unauthorized_with_the_containment_reason(
) {
    let fx = Fixture::new("contained-releaser");
    fx.write_policy(BOTH_GRANTED);
    fx.write_bindings(
        "schema_version: 1\nbindings:\n  admin: [\"root\"]\n  adversary:\n    - uid: 0\n",
    );
    let ops = common::scripted_containment(ContainmentOutcome::Released);
    let emit = RecEmit::new();
    let frame = drive_with_ops(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        maknae_proto::Verb::AdminRelease {
            target: ContainTarget::Uid(4242),
        },
        ops.clone(),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(
            (e.code, e.message.as_str()),
            (ProtoErrCode::Unauthorized, "not authorized")
        ),
        other => panic!("{other:?}"),
    }
    let needle = b"role=adversary";
    assert!(!frame.windows(needle.len()).any(|w| w == needle));
    assert_eq!(
        request_record(&emit.records()).outcome.reason,
        "subject contained: role=adversary"
    );
    assert_eq!(ops.calls(), 0);
}

#[tokio::test]
async fn a_containment_denied_in_the_turn_answers_unauthorized_and_records_the_pdps_reason() {
    const WHY: &str = "pdp-reason-sentinel-3b7c";
    let fx = Fixture::new("contain-reauth");
    fx.write_policy(BOTH_GRANTED);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    for (verb, action) in [
        (
            maknae_proto::Verb::AdminContain {
                target: ContainTarget::Uid(4242),
                reason: "r".into(),
            },
            "admin.contain",
        ),
        (
            maknae_proto::Verb::AdminRelease {
                target: ContainTarget::Uid(4242),
            },
            "admin.release",
        ),
    ] {
        let ops = common::denying_containment(WHY);
        let emit = RecEmit::new();
        let frame = drive_with_ops(
            &fx.dir,
            fx.authorizer(),
            emit.clone(),
            0,
            verb.clone(),
            ops.clone(),
        )
        .await
        .expect("a frame");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => assert_eq!(
                (e.code, e.message.as_str()),
                (ProtoErrCode::Unauthorized, "not authorized")
            ),
            other => panic!("{action}: {other:?}"),
        }
        assert!(!frame.windows(WHY.len()).any(|w| w == WHY.as_bytes()));
        let records = emit.records();
        let requests: Vec<(&str, &str, &str)> = records
            .iter()
            .filter(|r| r.event == "request")
            .map(|r| {
                (
                    r.outcome.result.as_str(),
                    r.outcome.posture.as_str(),
                    r.outcome.reason.as_str(),
                )
            })
            .collect();
        assert_eq!(
            requests,
            [
                ("permit", "authorized", "authorized"),
                ("deny", "unauthorized", WHY)
            ],
            "{action}"
        );
        let carried = ops.actions();
        assert_eq!(carried.len(), 1, "{action}");
        assert_eq!(carried[0].action.0, action);
        assert_eq!(
            carried[0].subject.0.get("uid"),
            Some(&maknae_security::AttrValue::Int(0))
        );
    }
}

const BOTH_GRANTED: &str = "schema_version: 1\nroles:\n  admin:\n    allow:\n      - \"admin.contain\"\n      - \"admin.release\"\n";

#[tokio::test]
async fn a_permitted_contain_and_release_each_reach_the_containment_service() {
    let fx = Fixture::new("contain-granted");
    fx.write_policy(BOTH_GRANTED);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    for (verb, outcome) in [
        (
            maknae_proto::Verb::AdminContain {
                target: ContainTarget::Uid(4242),
                reason: "r".into(),
            },
            ContainmentOutcome::Contained,
        ),
        (
            maknae_proto::Verb::AdminRelease {
                target: ContainTarget::Uid(4242),
            },
            ContainmentOutcome::Released,
        ),
    ] {
        let ops = common::scripted_containment(outcome);
        let emit = RecEmit::new();
        let frame = drive_with_ops(
            &fx.dir,
            fx.authorizer(),
            emit.clone(),
            0,
            verb.clone(),
            ops.clone(),
        )
        .await
        .expect("a frame");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Ok(maknae_proto::Payload::Containment(v)) => assert_eq!(v.outcome, outcome),
            other => panic!("{verb:?}: {other:?}"),
        }
        assert_eq!(ops.calls(), 1, "{verb:?}");
        let recs: Vec<_> = emit
            .records()
            .into_iter()
            .filter(|r| r.event == "request")
            .map(|r| (r.outcome.result, r.outcome.posture))
            .collect();
        assert_eq!(
            recs,
            [("permit".to_string(), "authorized".to_string())],
            "{verb:?}: a success writes no corrective record"
        );
    }
    let [list, release] = held_verbs();
    for (verb, list, after, payload) in [
        (
            list,
            true,
            7,
            maknae_proto::Payload::HeldTasks(common::scripted_held_page()),
        ),
        (
            release,
            false,
            9,
            maknae_proto::Payload::HeldReleased(common::scripted_release_page()),
        ),
    ] {
        let ops = common::scripted_containment(ContainmentOutcome::Released);
        let emit = RecEmit::new();
        let frame = drive_with_ops(
            &fx.dir,
            fx.authorizer(),
            emit.clone(),
            0,
            verb.clone(),
            ops.clone(),
        )
        .await
        .expect("a frame");
        assert_eq!(
            maknae_proto::decode_response(&frame).unwrap().result,
            RespResult::Ok(payload),
            "{verb:?}"
        );
        let req = request_record(&emit.records()).clone();
        assert_eq!(
            ops.held(),
            [common::SeenHeld {
                requester: 0,
                session: req.session_id,
                list,
                after: Some(maknae_proto::TaskCursor::from_seq(after)),
            }],
            "{verb:?}"
        );
        assert_eq!(ops.actions()[0].action.0, "admin.release", "{verb:?}");
        assert_eq!(
            emit.records()
                .iter()
                .filter(|r| r.event == "request")
                .count(),
            1,
            "{verb:?}: a page writes no corrective record"
        );
    }
}

#[tokio::test]
async fn the_requester_is_the_peer_credential() {
    let fx = Fixture::new("contain-requester");
    let ops = common::scripted_containment(ContainmentOutcome::Contained);
    for verb in [
        maknae_proto::Verb::AdminContain {
            target: ContainTarget::Uid(4242),
            reason: "r".into(),
        },
        maknae_proto::Verb::AdminRelease {
            target: ContainTarget::Uid(4242),
        },
    ] {
        drive_with_ops(
            &fx.dir,
            Arc::new(AlwaysPermit),
            RecEmit::new(),
            4243,
            verb,
            ops.clone(),
        )
        .await
        .expect("a frame");
    }
    assert_eq!(ops.requesters(), [4243, 4243]);
}

#[tokio::test]
async fn an_operational_refusal_returns_its_code_after_a_corrective_record() {
    let fx = Fixture::new("contain-refused");
    fx.write_policy(BOTH_GRANTED);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = RecEmit::new();
    let verb = maknae_proto::Verb::AdminContain {
        target: ContainTarget::Uid(0),
        reason: "r".into(),
    };
    let frame = drive_with_ops(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        verb,
        common::scripted_containment(ContainmentOutcome::LastReleaser),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(maknae_proto::Payload::Containment(v)) => {
            assert_eq!(v.outcome, ContainmentOutcome::LastReleaser)
        }
        other => panic!("{other:?}"),
    }
    let recs: Vec<_> = emit
        .records()
        .into_iter()
        .map(|r| {
            (
                r.action,
                r.outcome.result,
                r.outcome.posture,
                r.outcome.reason,
            )
        })
        .collect();
    assert_eq!(recs.len(), 3, "{recs:?}");
    assert_eq!(
        (recs[0].0.as_str(), recs[0].1.as_str()),
        ("connect", "permit")
    );
    assert_eq!(
        (recs[1].0.as_str(), recs[1].1.as_str(), recs[1].2.as_str()),
        ("admin.contain", "permit", "authorized")
    );
    assert_eq!(
        (recs[2].0.as_str(), recs[2].1.as_str(), recs[2].2.as_str()),
        (
            "admin.contain",
            common::CORRECTIVE_RESULT,
            common::CORRECTIVE_POSTURE
        )
    );
    assert_eq!(recs[2].3, common::CORRECTIVE_REASON);
}

#[tokio::test]
async fn a_corrective_record_that_cannot_append_withholds_the_containment_frame() {
    let fx = Fixture::new("contain-withhold");
    fx.write_policy(BOTH_GRANTED);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = FailNthEmit::new(3);
    let verb = maknae_proto::Verb::AdminContain {
        target: ContainTarget::Uid(0),
        reason: "r".into(),
    };
    let out = drive_with_ops(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        verb,
        common::scripted_containment(ContainmentOutcome::LastReleaser),
    )
    .await;
    assert!(out.is_none(), "no frame without its corrective record");
    assert!(
        emit.records()
            .iter()
            .any(|r| r.outcome.posture == common::CORRECTIVE_POSTURE),
        "the corrective record was offered"
    );
}

#[tokio::test]
async fn an_unacceptable_operand_is_a_bad_request_before_the_pdp_and_an_acceptable_one_arrives_normalised(
) {
    let fx = Fixture::new("contain-pregate");
    for (verb, why) in [
        (
            maknae_proto::Verb::AdminContain {
                target: ContainTarget::Name(String::new()),
                reason: "r".into(),
            },
            "contain fails operand pre-gate: the user name must not be empty or whitespace only"
                .to_string(),
        ),
        (
            maknae_proto::Verb::AdminContain {
                target: ContainTarget::Name("a".repeat(maknae_proto::CONTAIN_NAME_MAX_BYTES + 1)),
                reason: "r".into(),
            },
            format!(
                "contain fails operand pre-gate: the user name must be 1 to {} bytes",
                maknae_proto::CONTAIN_NAME_MAX_BYTES
            ),
        ),
        (
            maknae_proto::Verb::AdminContain {
                target: ContainTarget::Uid(1),
                reason: "a\u{202e}b".into(),
            },
            "contain fails operand pre-gate: the reason contains an invisible or formatting character (U+202E)"
                .to_string(),
        ),
        (
            maknae_proto::Verb::AdminRelease {
                target: ContainTarget::Name("a\u{202e}".into()),
            },
            "release fails operand pre-gate: the user name contains an invisible or formatting character (U+202E)"
                .to_string(),
        ),
    ] {
        let pdp = Arc::new(common::Counting::new(AlwaysPermit));
        let emit = RecEmit::new();
        let ops = common::scripted_containment(ContainmentOutcome::Contained);
        let frame = drive_with_ops(&fx.dir, Arc::clone(&pdp), emit.clone(), 0, verb, ops.clone())
            .await
            .expect("a frame");
        match maknae_proto::decode_response(&frame).unwrap().result {
            RespResult::Err(e) => assert_eq!(
                (e.code, e.message.as_str()),
                (ProtoErrCode::BadRequest, "invalid request")
            ),
            other => panic!("{other:?}"),
        }
        assert!(
            request_record(&emit.records()).outcome.reason.starts_with(&why),
            "{:?}",
            request_record(&emit.records()).outcome.reason
        );
        assert_eq!(pdp.calls(), 0, "the PDP is never consulted for a malformed operand");
        assert_eq!(ops.calls(), 0);
    }
    let pdp = Arc::new(common::Counting::new(AlwaysPermit));
    let ops = common::scripted_containment(ContainmentOutcome::Contained);
    let verb = maknae_proto::Verb::AdminContain {
        target: ContainTarget::Uid(1),
        reason: "\u{1112}\u{1161}\u{11ab}".into(),
    };
    drive_with_ops(
        &fx.dir,
        Arc::clone(&pdp),
        RecEmit::new(),
        0,
        verb,
        ops.clone(),
    )
    .await
    .expect("a frame");
    assert_eq!(pdp.calls(), 1, "the observer is live");
    assert_eq!(
        ops.last_reason().as_deref(),
        Some("\u{d55c}"),
        "the service receives the NFC text"
    );
}

#[tokio::test]
async fn an_unavailable_containment_service_answers_internal_after_an_unavailable_record() {
    let fx = Fixture::new("contain-unavailable");
    fx.write_policy(BOTH_GRANTED);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = RecEmit::new();
    let verb = maknae_proto::Verb::AdminRelease {
        target: ContainTarget::Uid(4242),
    };
    let frame = drive_with_ops(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        verb,
        Arc::new(common::NoBaseline),
    )
    .await
    .expect("a frame");
    match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Err(e) => assert_eq!(
            (e.code, e.message.as_str()),
            (ProtoErrCode::Internal, "no containment service")
        ),
        other => panic!("{other:?}"),
    }
    let recs: Vec<_> = emit
        .records()
        .into_iter()
        .filter(|r| r.event == "request")
        .map(|r| (r.outcome.result, r.outcome.posture, r.outcome.reason))
        .collect();
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert_eq!(
        (recs[0].0.as_str(), recs[0].1.as_str()),
        ("permit", "authorized")
    );
    assert_eq!(
        (recs[1].0.as_str(), recs[1].1.as_str(), recs[1].2.as_str()),
        ("deny", "unavailable", "no containment service")
    );
}

#[tokio::test]
async fn an_unavailable_answer_whose_record_cannot_append_withholds_the_frame() {
    let fx = Fixture::new("contain-unavailable-withhold");
    fx.write_policy(BOTH_GRANTED);
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    let emit = FailNthEmit::new(3);
    let verb = maknae_proto::Verb::AdminRelease {
        target: ContainTarget::Uid(4242),
    };
    let out = drive_with_ops(
        &fx.dir,
        fx.authorizer(),
        emit.clone(),
        0,
        verb,
        Arc::new(common::NoBaseline),
    )
    .await;
    assert!(out.is_none(), "no frame without its unavailable record");
    assert!(emit
        .records()
        .iter()
        .any(|r| r.outcome.posture == "unavailable"));
}

#[tokio::test]
async fn a_request_record_that_cannot_append_never_reaches_the_containment_service() {
    let fx = Fixture::new("contain-request-withhold");
    fx.write_policy("schema_version: 1\nroles:\n  admin:\n    allow:\n      - \"admin.contain\"\n      - \"admin.release\"\n      - \"admin.baseline.accept\"\n");
    fx.write_bindings(BINDINGS_ROOT_ADMIN);
    for verb in [
        maknae_proto::Verb::AdminContain {
            target: ContainTarget::Uid(4242),
            reason: "r".into(),
        },
        maknae_proto::Verb::AdminRelease {
            target: ContainTarget::Uid(4242),
        },
        maknae_proto::Verb::AdminBaselineAccept {
            hash: "0".repeat(64),
        },
        held_verbs()[1].clone(),
    ] {
        let ops = common::scripted_containment(ContainmentOutcome::Contained);
        let emit = FailNthEmit::new(2);
        let out = drive_with_ops(
            &fx.dir,
            fx.authorizer(),
            emit.clone(),
            0,
            verb.clone(),
            ops.clone(),
        )
        .await;
        assert!(
            out.is_none(),
            "{verb:?}: no frame without the request record"
        );
        assert_eq!(
            emit.records()
                .iter()
                .filter(|r| r.event == "request")
                .map(|r| r.outcome.posture.as_str())
                .collect::<Vec<_>>(),
            ["authorized"],
            "{verb:?}: the permit was offered"
        );
        assert_eq!(ops.calls(), 0, "{verb:?}: the service is never reached");
    }
}
